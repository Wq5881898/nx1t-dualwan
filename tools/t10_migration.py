"""Fixed T10 migration from the legacy WAN2 DHCP owner to the T09-staged release."""

from ipaddress import IPv4Address
import json
import re
import shlex

from checkpoint import capture, prechange, publish, read, resume_state
from live_acceptance import require_oem_wan1_lease, source_bound_pings
import observations as obs
import recovery
from router_session import ControlError
from router_transfer import device_write_lock
from t09_firewall import (
    CANDIDATES, FIREWALL, LAUNCH, STAGE, check_file, fdb_guard, pinned_candidates,
    read_counters, require_local_management, validate_snapshot, verify_counters,
)
from t09_upstream import observe_upstream, require_arrival


PLAN = "Verify T09, terminate the exact legacy DHCP client once, hand over its owned lease, and start the pinned candidate once."
ROLLBACK = "Preserve T09 protection and current state. Stop on unexpected or unknown outcomes and reconcile before separately authorized recovery."
LEGACY_HOOK = "/tmp/wan2-dhcp.sh"
LEGACY_LEASE = "/tmp/wan2-lease.state"
LEGACY_PID = "/tmp/wan2-udhcpc.pid"
CANONICAL_BB = "/var" + obs.BB
CANONICAL_STAGE = "/var" + STAGE
CANDIDATE = (f"WAN2_BB={CANONICAL_BB} WAN2_FFESKIP=1 WAN2_ALLOW_ICMP_PING=0 "
             f"/bin/sh {STAGE}/wan2.sh")
NEW_RUNTIME = ("generation", "client.owner", "udhcpc.pid", "lease.state", "lease.pending", "dhcp.log",
               "lifecycle.lock", "dhcp.lock")
ROUTE12 = "ip route show table 12"
ROUTE102 = "ip route show table 102"
RULES = "ip rule show"
STOCK12 = {"20015: from all fwmark 0xc lookup 12", "20016: from all fwmark 0xc lookup 12 prohibit"}

# Match whole argv entries and inspect the shell processes that can run the old hook independently.
SCAN_HOOK = r'''for task in /proc/[0-9]*; do
    [ -r "$task/comm" ] || continue
    IFS= read -r comm < "$task/comm" 2>/dev/null || { [ ! -d "$task" ] && continue; exit 46; }
    case "$comm" in sh|ash|bash|busybox*|*udhcpc*|wan2*) ;; *) continue ;; esac
    args=$(/tmp/busybox-arm-softfloat tr '\000' '\n' < "$task/cmdline" 2>/dev/null) || {
        [ ! -d "$task" ] && continue; exit 46;
    }
    if printf '%s\n' "$args" | grep -Fxq -- /tmp/wan2-dhcp.sh; then
        printf '%s\n' "${task##*/}"
    fi
done'''
ADDR = r'''ip -4 addr show dev br_wan2 | /tmp/busybox-arm-softfloat awk '$1=="inet" {print $2}' '''.strip()
NORM = f"{obs.BB} awk 'NF {{$1=$1; print}}'"


def normalized(value):
    return "\n".join(" ".join(line.split()) for line in value.splitlines() if line.strip())


def exact(query, expected):
    return f'actual=$({query}) || exit 46\n[ "$actual" = {shlex.quote(expected)} ] || exit 46\n'


def owned_rules(text):
    return {line for line in normalized(text).splitlines() if re.search(r"\b(?:lookup|table) 12\b", line)}


def shell_checks(data):
    return (f"[ -d {STAGE} ] && [ ! -L {STAGE} ] || exit 43\n{recovery.OEM_HASH}\n"
            + exact(f"readlink -f {STAGE}", CANONICAL_STAGE)
            + exact(f"readlink -f {obs.BB}", CANONICAL_BB)
            + f"[ -x {CANONICAL_BB} ] && [ ! -L {CANONICAL_BB} ] || exit 46\n"
            + f"raw=$(factory_hash {CANONICAL_BB}) || exit 46\nset -- $raw\n"
              f'case "$1" in *"=") shift;; esac\n[ "$1" = {obs.BB_SHA} ] || exit 46\n'
            + "".join(check_file(f"{STAGE}/{name}", name, body) for name, body in data.items()))


def fresh_paths():
    files = " ".join(f"{STAGE}/{name}" for name in NEW_RUNTIME)
    return f'for p in {files}; do [ ! -L "$p" ] && [ ! -e "$p" ] || exit 46; done\n'


def no_new_policy(doc):
    for query in (RULES, "ip -6 rule show"):
        rules = recovery._read(doc, query)
        if re.search(r"(?m)^\s*(?:19012|19013):|\b(?:lookup|table) 102\b", rules):
            raise ControlError(f"Reserved table/priorities are in use: {query}.")
    if recovery._read(doc, ROUTE102):
        raise ControlError("IPv4 table 102 is occupied.")


def read_legacy(doc, reference):
    boot, wan1, wan2, gateway = validate_snapshot(reference, doc)
    no_new_policy(doc)
    pid, birth = recovery._one(recovery._clients(doc), "legacy DHCP client")
    recovery._read(doc, f"dhcp.pid.{pid}.identity")
    rules = normalized(recovery._read(doc, RULES))
    stock_and_legacy = owned_rules(rules)
    owned = recovery._one(recovery._legacy_rules(doc), "legacy source rule")
    if stock_and_legacy != STOCK12 | {owned}:
        raise ControlError("The OEM table 12 rules or legacy ownership differ.")
    return boot, wan1, wan2, gateway, pid, birth, rules, owned


def process_identity(pid, birth):
    path = f"/proc/{pid}"
    ticks = rf'''{obs.BB} awk '{{sub(/^.*\) /, ""); print $20}}' {path}/stat'''
    return (exact(f"readlink {path}/exe", CANONICAL_BB)
            + f"[ {path}/exe -ef {CANONICAL_BB} ] || exit 46\n"
            + exact(ticks, birth) + obs.pid_query(pid) + " || exit 46\n" + exact(ticks, birth))


def no_legacy_process(pid):
    return (f"[ ! -d /proc/{pid} ] || exit 46\n"
            + exact(recovery.CLIENTS, "scan-complete") + exact(SCAN_HOOK, ""))


def legacy_fields(wan2, gateway, routes, rules):
    return (f"[ -f {LEGACY_LEASE} ] && [ ! -L {LEGACY_LEASE} ] || exit 46\n"
            + exact(f"cat {LEGACY_LEASE}", f"{wan2.ip} {gateway}")
            + exact(ADDR, str(wan2)) + exact(f"{ROUTE12} | {NORM}", routes)
            + exact(f"{RULES} | {NORM}", rules) + exact(ROUTE102, ""))


def cleared_fields(rules):
    return (f"[ ! -L {LEGACY_LEASE} ] && [ ! -e {LEGACY_LEASE} ] || exit 46\n" + exact(ADDR, "")
            + exact(ROUTE12, "") + exact(f"{RULES} | {NORM}", rules) + exact(ROUTE102, ""))


async def read_check(session, guard, script, timeout=16):
    return (await session._operation(f"{guard}\n{script}", timeout=timeout, effect="read")).require().output


async def write_check(session, guard, script, timeout=16):
    result = await session._operation(f"{guard}\n{script}", timeout=timeout, effect="write")
    await read_check(session, guard, "printf 'same boot, OEM FDB present\\n'")
    result.require()
    return result.output


def validate_candidate(before, after, wan1, gateway):
    if not after["complete"] or recovery._boot(after) != recovery._boot(before):
        raise ControlError("Post-handover checkpoint is incomplete or boot changed.")
    require_oem_wan1_lease(after)
    if recovery._ip(after, "nbif1") != wan1 or recovery._bound_path(after, "nbif1", wan1.ip) != gateway:
        raise ControlError("WAN1 changed during migration.")
    wan2 = recovery._ip(after, "br_wan2")
    lease = recovery._read(after, f"cat {STAGE}/lease.state").split()
    if (wan2.ip not in wan1.network or wan2.ip == wan1.ip or wan2.network.prefixlen != 32 or
            lease != ["v3", str(wan2.ip), str(gateway), "102", "19012"] or
            recovery._bound_path(after, "br_wan2", wan2.ip) != gateway):
        raise ControlError("Candidate lease or live routing disagrees with the verified Modem LAN.")
    pid = recovery._read(after, f"cat {STAGE}/udhcpc.pid")
    owner = recovery._read(after, f"cat {STAGE}/client.owner").split()
    argv = recovery._read(after, f"dhcp.candidate.pid.{pid}.identity").splitlines()
    # The PID stat records enclose the inspected argument vector.
    if (len(owner) != 2 or owner[0] != pid or len(argv) < 3 or
            any(line.rsplit(") ", 1)[-1].split()[19:20] != [owner[1]] for line in (argv[0], argv[-1])) or
            argv[-2] != f"{CANONICAL_STAGE}/wan2-dhcp.sh"):
        raise ControlError("Candidate PID/argv does not match the committed owner.")
    if after["queries"][f"cat {STAGE}/lease.pending"]["rc"] != 44:
        raise ControlError("A candidate lease transaction is pending.")
    if "lease of " + str(wan2.ip) + " obtained" not in recovery._read(after, f"cat {STAGE}/dhcp.log"):
        raise ControlError("DHCP log does not show the actual lease acquisition.")
    rules = normalized(recovery._read(after, RULES)).splitlines()
    added = {line for line in rules if re.match(r"(?:19012|19013):", line)}
    expected = {f"19012: from {wan2.ip} lookup 102", f"19013: from {wan2.ip} prohibit"}
    if ({line.replace(f"{wan2.ip}/32", str(wan2.ip)) for line in added} != expected or
            [line for line in rules if line not in added] != [line for line in normalized(recovery._read(before, RULES)).splitlines()
                                                           if not line.startswith(("20014:", "19012:", "19013:"))] or
            recovery._read(after, ROUTE12)):
        raise ControlError("The candidate and OEM RPDB ownership comparison failed.")
    routes = normalized(recovery._read(after, ROUTE102)).splitlines()
    if {x.replace(f"{gateway}/32", str(gateway)) for x in routes} != {
            f"default via {gateway} dev br_wan2 proto 242 onlink", f"{gateway} dev br_wan2 proto 242 scope link src {wan2.ip}"}:
        raise ControlError("Table 102 did not match the candidate gateway routes.")
    compare_unchanged(before, after)
    return wan2, pid


def compare_unchanged(before, after):
    def firewall_lines(output):
        counters = r", pcnt = \d+ -- bcnt = \d+"
        return [line.rstrip() for line in re.sub(counters, "", output).splitlines() if line.strip()]

    compare = (recovery.CFG, "brctl show", "ip -6 rule show",
               "ip route show table 11", "ip route show table main", "ip route show table 252",
               *obs.FFE[:5], *obs.MACS, *["hash:/tmp/" + name for name in recovery.STABLE])
    for command in compare:
        if recovery._read(before, command) != recovery._read(after, command):
            raise ControlError(f"Unrelated device state changed: {command}")
    for cmd in FIREWALL:
        old, new = (doc["queries"].get(cmd) for doc in (before, after))
        if old is None and new is None:
            continue
        if old is None or new is None or old["rc"] != new["rc"]:
            raise ControlError(f"Existing firewall query changed: {cmd}")
        if firewall_lines(old["output"]) != firewall_lines(new["output"]):
            raise ControlError(f"Existing firewall policy differs: {cmd}")


async def migrate(session, *, apply):
    state = resume_state()
    if state["block_write"] or not state["latest_stable"]:
        raise ControlError("Wan2 handover requires sealed legacy evidence and no unresolved writes.")
    reference = read(state["latest_stable"])
    data = pinned_candidates()
    journal = session.journal

    async def preflight(before):
        identity = read_legacy(before, reference)
        boot, wan1, wan2, gateway, pid, birth, rules, owned = identity
        guard = fdb_guard(before, boot)
        await require_local_management(session)
        await read_check(session, guard, shell_checks(data) + fresh_paths() + f"{LAUNCH} status || exit 46\n"
                         + exact(f"ip -6 route show table 102", "") + exact(SCAN_HOOK, pid) + process_identity(pid, birth))
        base = await observe_upstream(session, guard, wan2.ip, gateway, "t10-before")
        require_arrival(base, recovery.WAN2_MAC)
        if IPv4Address(base["source"]) not in wan1.network or len(base["results"]) != len(base["flows"]) or any(
                x["outcome"] != "timeout" for x in base["results"]):
            raise ControlError("Existing T09 protection or independent upstream path did not verify.")
        return identity, base

    if not apply:
        before = await capture(session, "T10", "read-only-preflight", PLAN, ROLLBACK)
        identity, base = await preflight(before)
        print(f"Legacy DHCP PID {identity[4]}, starttime {identity[5]}, boot {identity[0]}, upstream {base['source']}")
        return {"state": "ready", "checkpoint": before["id"], "upstream_pcap": base["pcap"]}

    with device_write_lock(journal.path.parent):
        async with prechange(session, "T10", PLAN, ROLLBACK) as before:
            identity, base = await preflight(before)
            boot, wan1, wan2, gateway, pid, birth, rules, owned = identity
            guard = fdb_guard(before, boot)
            routes = normalized(recovery._read(before, ROUTE12))
            fields = legacy_fields(wan2, gateway, routes, rules)
            cleared = cleared_fields("\n".join(line for line in rules.splitlines() if line != owned))
            gone = no_legacy_process(pid)
            journal.event("t10_legacy_term_ready", pid=pid, starttime=birth, ip=str(wan2.ip), gateway=str(gateway))
            print(f"T10 live: sending one TERM to verified legacy WAN2 DHCP PID {pid}.", flush=True)
            stop = (fields + f"[ -f {LEGACY_PID} ] && [ ! -L {LEGACY_PID} ] || exit 46\n"
                    + exact(f"cat {LEGACY_PID}", pid) + exact(recovery.CLIENTS, f"{pid} {birth} stable\nscan-complete")
                    + exact(SCAN_HOOK, pid) + process_identity(pid, birth) +
                    f"kill -TERM {pid} || exit 46\nfor n in 1 2 3 4 5 6; do [ -d /proc/{pid} ] || break; sleep 1; done\n"
                    + gone + "printf 'legacy DHCP and callback exited\\n'")
            await write_check(session, guard, stop)
            journal.event("t10_legacy_exited", pid=pid)
            print("T10 live: legacy WAN2 DHCP and callback exit verified.", flush=True)
            state_probe = f"if (\n{cleared}\n); then printf 'cleared\\n'; else (\n{fields}\n) || exit 46; printf 'owned\\n'; fi"
            observed = (await read_check(session, guard, gone + state_probe)).strip()
            if observed == "owned":
                sha = recovery.STABLE["wan2-dhcp.sh"]
                cleanup = (gone + fields + recovery.OEM_HASH + f"\nraw=$(factory_hash {LEGACY_HOOK}) || exit 46\n"
                           f'set -- $raw\ncase "$1" in *"=") shift;; esac\n[ "$1" = {sha} ] || exit 46\n'
                           f"[ -f {LEGACY_HOOK} ] && [ ! -L {LEGACY_HOOK} ] || exit 46\n"
                           f"interface=br_wan2 /bin/sh {LEGACY_HOOK} deconfig || exit 46\n" + cleared)
                await write_check(session, guard, cleanup)
            elif observed != "cleared":
                raise ControlError("Unexpected legacy lease state following TERM.")
            await read_check(session, guard, gone + cleared + f"{LAUNCH} status")
            journal.event("t10_legacy_handover_complete", cleanup=observed)
            start = (gone + cleared + shell_checks(data) + fresh_paths() + f"{LAUNCH} status || exit 46\n"
                     f"{CANDIDATE} start")
            started = await write_check(session, guard, start, timeout=48)
            journal.event("t10_candidate_started", evidence=started)
            after = await capture(session, "T10", "post-handover", PLAN, ROLLBACK)
            new_wan2, new_pid = validate_candidate(before, after, wan1, gateway)
            new_status = await read_check(session, guard, shell_checks(data) +
                                          f"[ ! -d /proc/{pid} ] || exit 46\n" + exact(SCAN_HOOK, "") +
                                          f"{CANDIDATE} status")
            await require_local_management(session)
            counters = await read_counters(session, guard, "t10-before-active-verification")
            probe = await observe_upstream(session, guard, new_wan2.ip, gateway, "t10-after")
            require_arrival(probe, recovery.WAN2_MAC)
            if probe["source"] != base["source"] or len(probe["results"]) != len(probe["flows"]) or any(
                    row["outcome"] != "timeout" for row in probe["results"]):
                raise ControlError("Post-migration real upstream blocking did not verify.")
            pings = await source_bound_pings(session, after)
            deltas = verify_counters(counters, await read_counters(session, guard, "t10-after-active-verification"), probe)
            result = {"state": "verified", "boot": boot, "before": before["id"], "after": after["id"],
                      "old_pid": pid, "old_birth": birth, "new_pid": new_pid, "cleanup": observed,
                      "wan1": str(wan1), "wan2": str(new_wan2), "gateway": str(gateway), "candidate_status": new_status,
                      "upstream_source": probe["source"], "before_pcap": base["pcap"], "after_pcap": probe["pcap"],
                      "post_probes": probe["results"], "ping": pings, "counter_deltas": deltas,
                      "sha256": CANDIDATES, "journal": str(journal.path)}
            save = journal.path.with_suffix(".t10-result.json")
            publish(save, json.dumps(result, indent=2).encode())
            journal.event("t10_verified", evidence=str(save))
    return result
