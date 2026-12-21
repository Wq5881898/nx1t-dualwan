"""Deploy only the reviewed WAN2-only filter under the T09 checkpoint and lock."""

import hashlib
from ipaddress import IPv4Address, IPv4Network
import json
import re
import secrets

from checkpoint import capture, prechange, publish, read, resume_state
from live_acceptance import network_observation, require_full_ping, require_oem_wan1_lease, simultaneous_pings
import observations as obs
import recovery
from router_session import ControlError, ROOT
from router_transfer import device_write_lock, serve_file
from t09_upstream import observe_upstream, require_arrival


CANDIDATES = {
    "wan2-dhcp.sh": "d3f2f283c749565697c14d118ca7041c9facab00208c96969cfed13a32c214ae",
    "wan2-diagnostics.sh": "002ba65e68bc01217a821da999c2b9b47749c0be3eb7d9be7d7458e53154be1e",
    "wan2-firewall.sh": "84385484733e37c7d5a4f2b456e4af2f75dd88bd4bd229685da8d2e1c498671b",
    "wan2.sh": "88579e6df8b70955eae15da49e0fc5a90cbda8c94dbc8be435ea05618a5acd52",
}
STAGE = obs.CANDIDATE_DIR
LAUNCH = f"WAN2_FFESKIP=1 WAN2_ALLOW_ICMP_PING=0 /bin/sh {STAGE}/wan2-firewall.sh"
PLAN = "T09 only: verify Modem LAN arrival, stage four pinned candidates, apply WAN2-only IPv4/IPv6 policy and FFESKIP once."
ROLLBACK = "On any anomaly, stop writes, preserve scoped quarantine and evidence, and inspect ownership before separately approved recovery."
FIREWALL = (
    "iptables -t filter -S", "iptables -t mangle -S", "iptables -t nat -S",
    "ip6tables -t filter -S", "ip6tables -t nat -S", "ip6tables -t mangle -S", "ebtables -L --Lc",
)
COUNTERS = (
    ("input", "iptables -t filter -nvxL NXW2_IN4_1"),
    ("prerouting", "iptables -t mangle -nvxL PREROUTING"),
    ("postrouting", "iptables -t mangle -nvxL POSTROUTING"),
    ("skip", "iptables -t mangle -nvxL NXW2_SKIP_1"),
    ("v6", "ip6tables -t filter -nvxL NXW2_V6_1"),
)


def pinned_candidates():
    data = {}
    for name, expected in CANDIDATES.items():
        path = ROOT / "reviewed-scripts" / name
        if path.is_symlink():
            raise ControlError(f"Candidate is a symlink: {name}")
        body = path.read_bytes()
        if hashlib.sha256(body).hexdigest() != expected or b"\r" in body or not body.endswith(b"\n"):
            raise ControlError(f"Candidate hash or LF format differs: {name}")
        data[name] = body
    return data


def validate_snapshot(reference, doc):
    if doc.get("complete") is not True or not doc.get("stable_reference"):
        raise ControlError("T09 requires a complete snapshot with stable legacy WAN2 and both source paths.")
    verdict = recovery.build_plan(reference, doc, mode_confirmed=True)
    if verdict["state"] != "healthy":
        raise ControlError(f"Current dual WAN baseline differs: {verdict['reasons']}")
    return validate_routed_business(doc)


def validate_routed_business(doc):
    recovery._topology(doc)
    require_oem_wan1_lease(doc)
    wan1, wan2 = (recovery._ip(doc, dev) for dev in ("nbif1", "br_wan2"))
    gateway = recovery._bound_path(doc, "br_wan2", wan2.ip)
    if (wan2.ip not in wan1.network or gateway not in wan1.network or
            gateway != recovery._bound_path(doc, "nbif1", wan1.ip)):
        raise ControlError("Expected private Modem LAN and shared gateway differ.")
    for iface in (wan1, wan2):
        _, ping = obs.source_probes(iface.ip, True)
        require_full_ping(recovery._read(doc, ping))
    for sysctl in obs.SYSCTL[-3:-1]:
        if recovery._read(doc, sysctl).strip() != "1":
            raise ControlError(f"Required bridge netfilter invocation is disabled: {sysctl}")
    return recovery._boot(doc), wan1, wan2, gateway


def fdb_guard(doc, boot):
    mac = recovery._read(doc, "cat /sys/class/net/nbif1/address").strip()
    if not re.fullmatch(r"[0-9a-f:]{17}", mac):
        raise ControlError("Unexpected OEM WAN1 MAC.")
    return (recovery._same_device(boot) + "\n"
            f"{obs.BB} awk '$1==\"{mac}\" && $3==\"nbif1\" && $4==1 {{ ok++ }} "
            "END { exit ok != 1 }' /proc/net/wan_bridge/wb_fdb || exit 42")


async def require_local_management(session):
    net = await network_observation()
    session.journal.event("t09_management_observed", evidence=json.dumps(net))
    if not net["wlan_management"] or net["source"] != session.local_ip:
        raise ControlError(f"The expected WLAN management path did not verify: {net['wlan']}")
    # The platform probe explicitly binds the control source for both connections.
    for port in ("tcp23", "tcp80"):
        if net[port] != "open":
            raise ControlError(f"LAN {port} management probe failed: {net[port]}")


async def capabilities(session, guard):
    command = f'''{guard}
[ ! -L {STAGE} ] && [ ! -e {STAGE} ] || exit 43
iptables -V && ip6tables -V && command -v wget && command -v /usr/sbin/tcpdump || exit 44
/bin/busybox flock --help 2>&1
iptables -t mangle -j FFESKIP -h || exit 44
iptables -t filter -m state -h || exit 44
iptables -t filter -p tcp -m multiport -h || exit 44'''
    result = (await session._operation(command, effect="read")).require()
    for token in ("iptables v1.4.13", "ip6tables v1.4.13", "flock [-sxun]", "--set-ffeskip", "--state", "--dports"):
        if token not in result.output:
            raise ControlError(f"Firmware did not advertise a required capability: {token}")


def check_file(path, name, body):
    return (f"[ -f {path} ] && [ ! -L {path} ] || exit 45\n"
            f'[ "$(wc -c < {path})" -eq {len(body)} ] || exit 45\n'
            f"raw=$(factory_hash {path}) || exit 45\nset -- $raw\n"
            f'case "$1" in *"=") shift;; esac\n[ "$1" = {CANDIDATES[name]} ] || exit 45\n'
            f"/bin/sh -n {path} || exit 45\n")


async def stage_candidates(session, guard, data):
    private = f"[ -d {STAGE} ] && [ ! -L {STAGE} ] || exit 43"
    await checked_write(session, guard, f"umask 077\nmkdir -m 700 {STAGE}")
    for name, body in data.items():
        target = f"{STAGE}/{name}"
        part = f"{STAGE}/.upload-{secrets.token_hex(10)}"
        with serve_file(session.local_ip, body, session.journal) as url:
            script = f"{private}\n[ ! -L {part} ] && [ ! -e {part} ] || exit 43\numask 077\nwget -O {part} {url}"
            await checked_write(session, guard, script)
        script = (f"{private}\n{recovery.OEM_HASH}\n{check_file(part, name, body)}"
                  f"chmod 700 {part} && {obs.BB} ln -T {part} {target} && rm {part}")
        await checked_write(session, guard, script)
        session.journal.event("t09_candidate_staged", path=target, size=len(body), sha256=CANDIDATES[name])


async def checked_write(session, guard, script):
    # The exit status of the write and the health of the OEM MAC are independent.
    result = await session._operation(f"{guard}\n{script}", timeout=22, effect="write")
    (await session._operation(guard, effect="read")).require()
    result.require()


def compare_originals(before, after):
    def original(output):
        return [line for line in output.splitlines() if not re.search(r"(?:^|\s)NXW2_\w+(?:\s|$)", line)]

    for query in FIREWALL:
        a, b = before["queries"].get(query), after["queries"].get(query)
        if a is None and b is None:
            continue
        if a is None or b is None or a['rc'] != b['rc']:
            raise ControlError(f"OEM firewall query availability changed: {query}")
        # ebtables prints live counters; compare its rules after removing only counters.
        mask = r", pcnt = \d+ -- bcnt = \d+"
        old, new = (re.sub(mask, "", row["output"]) if query.startswith("ebtables") else row["output"] for row in (a, b))
        if original(old) != original(new):
            raise ControlError(f"OEM firewall rules changed: {query}")
    for query in ("ip -4 addr show", "ip rule show", "ip route show table 12", "ip route show table 102",
                  "cat /proc/net/wan_bridge/wb_config", "recovery.clients", *["hash:/tmp/" + x for x in recovery.STABLE]):
        if recovery._read(before, query) != recovery._read(after, query):
            raise ControlError(f"A legacy WAN2 or OEM configuration changed: {query}")


async def read_counters(session, guard, label):
    snapshots = {}
    for field, cmd in COUNTERS:
        snapshots[field] = (await session._operation(f"{guard}\n{cmd}", effect="read")).require().output
    session.journal.event("t09_counters", stage=label, evidence=json.dumps(snapshots))
    return snapshots


def packet_count(listing, target, *, qualifier=""):
    matches = [int(m[1]) for line in listing.splitlines()
               if qualifier in line and (m := re.match(rf"\s*(\d+)\s+\d+\s+{target}(?:\s|$)", line))]
    if len(matches) != 1:
        raise ControlError(f"Expected one live counter for {target} {qualifier!r}.")
    return matches[0]


def verify_counters(before, after, evidence):
    wanted = {
        "tcp_low_drop": ("input", "DROP", "tcp dpts:1:1023", 3),
        "tcp_management_drop": ("input", "DROP", "multiport dports 3517,", 1),
        "udp_low_drop": ("input", "DROP", "udp dpts:1:1023", 1),
        "ffe_ingress": ("prerouting", "NXW2_SKIP_1", "br_wan2", len(evidence["flows"])),
        "ffe_egress": ("postrouting", "NXW2_SKIP_1", "br_wan2", 3),
        "ffe_target": ("skip", "FFESKIP", "", len(evidence["flows"]) + 3),
    }
    deltas = {}
    for name, (field, target, qualifier, minimum) in wanted.items():
        delta = packet_count(after[field], target, qualifier=qualifier) - packet_count(before[field], target, qualifier=qualifier)
        deltas[name] = delta
        if delta < minimum:
            raise ControlError(f"{name} counted {delta}, below the required {minimum} packets.")
    return deltas


async def run_t09(session, *, apply):
    state = resume_state()
    if state["block_write"] or not state["latest_stable"]:
        raise ControlError("T09 requires a stable reference with no unresolved writes.")
    reference = read(state["latest_stable"])
    data = pinned_candidates()
    baseline = await capture(session, "T09", "baseline-before-firewall", PLAN, ROLLBACK)
    boot, wan1, wan2, gateway = validate_snapshot(reference, baseline)
    guard = fdb_guard(baseline, boot)
    mac = recovery._read(baseline, "cat /sys/class/net/br_wan2/address").strip()
    await require_local_management(session)
    await capabilities(session, guard)
    upstream = await observe_upstream(session, guard, wan2.ip, gateway, "before-firewall")
    if IPv4Address(upstream["source"]) not in IPv4Network(wan1.network):
        raise ControlError("Test VM source is outside the confirmed directly connected Modem LAN.")
    require_arrival(upstream, mac)
    journal = session.journal
    outcome = {"baseline": baseline["id"], "boot": boot, "wan1": str(wan1), "wan2": str(wan2),
               "modem_gateway": str(gateway), "upstream": upstream["source"], "pre_pcap": upstream["pcap"],
               "pre_outcomes": upstream["results"], "journal": str(journal.path)}
    if not apply:
        return outcome

    with device_write_lock(journal.path.parent):
        async with prechange(session, "T09", PLAN, ROLLBACK) as before:
            if validate_snapshot(reference, before) != (boot, wan1, wan2, gateway):
                raise ControlError("The live WANs or boot changed after the upstream comparison.")
            compare_originals(baseline, before)
            await stage_candidates(session, guard, data)
            checks = "".join(check_file(f"{STAGE}/{name}", name, body) for name, body in data.items())
            await checked_write(session, guard, f"{recovery.OEM_HASH}\n{checks}{LAUNCH} apply")
            status = (await session._operation(f"{guard}\n{LAUNCH} status", effect="read")).require().output
            after = await capture(session, "T09", "after-firewall", PLAN, ROLLBACK)
            validate_snapshot(reference, after)
            compare_originals(before, after)
            await require_local_management(session)
            start = await read_counters(session, guard, "before-active-verification")
            result = await observe_upstream(session, guard, wan2.ip, gateway, "after-firewall")
            require_arrival(result, mac)
            if result["source"] != upstream["source"] or len(result["results"]) != len(result["flows"]):
                raise ControlError("The upstream comparison lost its source or produced incomplete results.")
            if any(row["outcome"] != "timeout" for row in result["results"]):
                raise ControlError(f"Unexpected upstream response: {result['results']}")
            pings = await simultaneous_pings(session, after["id"])
            end = await read_counters(session, guard, "after-active-verification")
            deltas = verify_counters(start, end, result)
            outcome.update(state="verified", write_checkpoint=before["id"], post_checkpoint=after["id"],
                           post_pcap=result["pcap"], post_outcomes=result["results"], filter_status=status.strip(),
                           dual_wan=pings, counter_deltas=deltas, sha256=CANDIDATES)
            evidence = journal.path.with_suffix(".t09-result.json")
            publish(evidence, json.dumps(outcome, indent=2).encode())
            journal.event("t09_verified", evidence=str(evidence))
    return outcome


async def status_t09(session):
    data = pinned_candidates()
    doc = await capture(session, "T09", "read-only-status", PLAN, ROLLBACK)
    boot, wan1, wan2, gateway = validate_routed_business(doc)
    guard = fdb_guard(doc, boot)
    checks = "".join(check_file(f"{STAGE}/{name}", name, body) for name, body in data.items())
    status = (await session._operation(f"{guard}\n[ ! -L {STAGE} ] || exit 43\n{recovery.OEM_HASH}\n"
                                       f"{checks}{LAUNCH} status", effect="read")).require().output
    await require_local_management(session)
    await read_counters(session, guard, "read-only-status")
    return {"checkpoint": doc["id"], "boot": boot, "wan1": str(wan1), "wan2": str(wan2),
            "modem_gateway": str(gateway), "filter_status": status.strip(), "journal": str(session.journal.path)}
