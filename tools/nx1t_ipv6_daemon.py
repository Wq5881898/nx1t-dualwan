"""24/7 RAM-only IPv6 PD + targeted RA + WAN1 ingress guard daemon for NX1-T.

Deploys an autonomous router-side odhcp6c + radvd + ip6tables daemon in
/tmp/nx1t-ipv6-daemon/ that survives laptop disconnects, auto-renews the WAN1
/56 lease, binds RA lifetimes to real lease remaining lifetimes, handles prefix
renumbering with strict tri-state guard preservation, and integrates into
power-outage recovery.

Does not write Flash, does not reboot, and leaves OEM IPv6 disabled.
"""

import argparse
import asyncio
import io
import ipaddress
import json
import os
import re
import secrets
import subprocess
import sys
import tarfile
from pathlib import Path

from checkpoint import capture, prechange, resume_state
import observations as obs
from router_session import ControlError, Credentials, Journal, ROOT, Session
from router_transfer import device_write_lock, serve_file

DAEMON_DIR = "/tmp/nx1t-ipv6-daemon"
CHAIN = "NXV6_GUARD"
REMOTE_PROBE = "/tmp/dns-transport-probe-arm"


def eui64_link_local(mac_str):
    """Derive RFC 4291 EUI-64 link-local IPv6 address from a 6-byte MAC address."""
    parts = [int(x, 16) for x in mac_str.strip().split(":")]
    if len(parts) != 6:
        raise ControlError(f"Invalid MAC address: {mac_str!r}")
    parts[0] ^= 0x02
    return str(ipaddress.IPv6Address(
        f"fe80::{(parts[0]<<8)|parts[1]:x}:{(parts[2]<<8)|0xff:x}:"
        f"{0xfe00|parts[3]:x}:{(parts[4]<<8)|parts[5]:x}"
    ))


def resolve_clients(cli_clients, clients_file=None):
    raw = list(cli_clients or [])
    if clients_file:
        for line in Path(clients_file).read_text(encoding="utf-8").splitlines():
            s = line.split("#", 1)[0].strip()
            if s:
                raw.append(s)
    if not raw:
        env_val = os.environ.get("NX1T_IPV6_CLIENTS", "").strip()
        if env_val:
            raw.extend(x.strip() for x in env_val.split(",") if x.strip())
    validated = []
    for c in raw:
        ip = ipaddress.IPv6Address(c.strip())
        if not ip.is_link_local:
            raise ControlError(f"Expected link-local IPv6 client address, got {c}")
        s = str(ip)
        if s not in validated:
            validated.append(s)
    if not validated:
        raise ControlError(
            "At least one link-local client address is required via --client, --clients-file, or NX1T_IPV6_CLIENTS."
        )
    return validated


def build_daemon_bundle(clients):
    try:
        from wan1_pd_window import bundle
    except ImportError as exc:
        raise ControlError(
            "Local ARM bundle builder 'wan1_pd_window.py' not found. "
            "Restore the local site ARM staging package (odhcp6c, radvd, busybox, libc) "
            "as documented in docs/IPV6-DAEMON-RUNBOOK.md before running start/recover."
        ) from exc

    validated = resolve_clients(clients)
    files, _ = bundle(56)
    keep = {k: v for k, v in files.items() if k not in ("once", "hold", "targets", "watchdog")}
    keep["pd-hook.sh"] = (ROOT / "tools" / "ipv6_pd_daemon_hook.sh").read_bytes().replace(b"\r\n", b"\n")
    keep["stop.sh"] = (ROOT / "tools" / "ipv6_pd_daemon_stop.sh").read_bytes().replace(b"\r\n", b"\n")
    keep["clients.list"] = ("\n".join(validated) + "\n").encode("ascii")

    lab = ROOT / ".ipv6-lab"
    wsl_root = (lab / "wsl-root.txt").read_text().strip()
    if not re.fullmatch(r"/var/tmp/nx1t-ipv6-lab\.[0-9A-Za-z]+", wsl_root):
        raise ControlError(f"Unexpected WSL runtime path: {wsl_root}")
    for dest, member in {
        "ra-loader": "lib/arm-linux-gnueabi/ld-linux.so.3",
        "libc.so.6": "lib/arm-linux-gnueabi/libc.so.6",
        "radvd": "usr/sbin/radvd",
    }.items():
        data = subprocess.check_output(
            ["wsl.exe", "-d", "Ubuntu", "-u", "root", "--exec", "cat", wsl_root + "/" + member],
            timeout=15,
        )
        if not data.startswith(b"\x7fELF"):
            raise ControlError(f"Invalid ARM ELF binary: {dest}")
        keep[dest] = data

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name in sorted(keep):
            raw = keep[name]
            ti = tarfile.TarInfo(name)
            ti.size = len(raw)
            ti.mode = 0o700 if name in ("bb", "loader", "odhcp6c", "ra-loader", "radvd", "pd-hook.sh", "stop.sh") else 0o600
            ti.mtime = 0
            tf.addfile(ti, io.BytesIO(raw))
    return validated, buf.getvalue()


def verify_guard_rules(ip6t_s_output, lan64, chain=CHAIN):
    """Strictly verify chain body, INPUT/FORWARD hooks, and ordering."""
    if not lan64:
        return False, ["missing_lan64"]
    lines = [l.strip() for l in ip6t_s_output.splitlines() if l.strip()]
    reasons = []

    chain_rules = [l for l in lines if l.startswith(f"-A {chain} ")]
    if len(chain_rules) != 2:
        reasons.append(f"guard_chain_rule_count={len(chain_rules)}")
    else:
        r0, r1 = chain_rules
        if not (
            re.fullmatch(rf"-A {re.escape(chain)} -m state --state (?:RELATED,ESTABLISHED|ESTABLISHED,RELATED) -j ACCEPT", r0)
            and r1 == f"-A {chain} -j DROP"
        ):
            reasons.append("guard_chain_body_drift")

    input_rules = [l for l in lines if l.startswith("-A INPUT ")]
    expected_in = f"-A INPUT -d {lan64} -i nbif1 -j DROP"
    expected_in_alt = f"-A INPUT -i nbif1 -d {lan64} -j DROP"
    if not input_rules or input_rules[0] not in (expected_in, expected_in_alt):
        reasons.append("input_drop_missing_or_not_first")

    fwd_rules = [l for l in lines if l.startswith("-A FORWARD ")]
    in_guard_idx = next(
        (i for i, l in enumerate(fwd_rules) if l in (
            f"-A FORWARD -d {lan64} -i nbif1 -o br0 -j {chain}",
            f"-A FORWARD -i nbif1 -o br0 -d {lan64} -j {chain}",
        )),
        None,
    )
    out_accept_idx = next(
        (i for i, l in enumerate(fwd_rules) if l in (
            f"-A FORWARD -s {lan64} -i br0 -o nbif1 -j ACCEPT",
            f"-A FORWARD -i br0 -o nbif1 -s {lan64} -j ACCEPT",
        )),
        None,
    )
    if in_guard_idx is None:
        reasons.append("forward_ingress_guard_missing")
    if out_accept_idx is None:
        reasons.append("forward_egress_accept_missing")
    # Ensure guard/egress rules sit before generic OEM jumps (e.g., macfilter/firewall)
    generic_idx = next(
        (i for i, l in enumerate(fwd_rules) if l in ("-A FORWARD -j firewall", "-A FORWARD -j macfilter")),
        len(fwd_rules),
    )
    if in_guard_idx is not None and in_guard_idx >= generic_idx:
        reasons.append("forward_ingress_guard_order_drift")

    return len(reasons) == 0, reasons


def evaluate_status_sections(sections, chain=CHAIN):
    """Pure parser for status sections; separates readback errors from absence."""
    errors = []
    for key in ("ip6tables_rc", "lan_route_rc", "t606_rc", "rules_rc"):
        rc_val = sections.get(key, "2").strip()
        if rc_val != "0":
            errors.append(f"{key}={rc_val}")
    if errors:
        return {
            "state": "readback_error",
            "healthy": False,
            "readback_errors": errors,
        }

    od_alive = sections.get("od_identity", "").strip() == "1"
    ra_alive = sections.get("ra_identity", "").strip() == "1"
    state_txt = sections.get("state", "")
    m_lan = re.search(r"LAN64='([^']+)'", state_txt)
    m_gw = re.search(r"GW_ADDR='([^']+)'", state_txt)
    lan64 = m_lan.group(1) if m_lan else ""
    gw = m_gw.group(1) if m_gw else ""

    guard_ok, guard_reasons = verify_guard_rules(sections.get("ip6tables", ""), lan64, chain=chain)
    lan_route_ok = bool(lan64 and "dev br0" in sections.get("lan_route", ""))
    t606_ok = bool(gw and f"default via {gw} dev nbif1" in sections.get("t606", ""))
    rule_ok = bool(lan64 and re.search(rf"^19061:\s+from {re.escape(lan64)} lookup 606\b", sections.get("rules", ""), re.M))

    reasons = []
    if not od_alive:
        reasons.append("odhcp6c_not_verified")
    if not ra_alive:
        reasons.append("radvd_not_verified")
    if not guard_ok:
        reasons.extend(guard_reasons)
    if not lan_route_ok:
        reasons.append("lan_route_missing")
    if not t606_ok:
        reasons.append("table_606_default_missing")
    if not rule_ok:
        reasons.append("rule_19061_missing")

    healthy = len(reasons) == 0
    return {
        "state": "healthy" if healthy else "degraded_or_stopped",
        "healthy": healthy,
        "readback_errors": [],
        "reasons": reasons,
        "odhcp6c_alive": od_alive,
        "radvd_alive": ra_alive,
        "guard_ok": guard_ok,
        "lan_route_ok": lan_route_ok,
        "has_table_606": t606_ok,
        "has_rule_19061": rule_ok,
        "lan64": lan64,
        "gateway": gw,
    }


async def inspect_status(reader):
    cmd = f"""
TR_BIN="tr"
[ -x {DAEMON_DIR}/bb ] && TR_BIN="{DAEMON_DIR}/bb tr"
check_proc() {{
    pf="$1"; needle="$2"
    [ -f "$pf" ] || {{ echo 0; return; }}
    p=$(cat "$pf" 2>/dev/null || true)
    [ -n "$p" ] && kill -0 "$p" 2>/dev/null && [ -r "/proc/$p/cmdline" ] || {{ echo 0; return; }}
    c=$($TR_BIN '\\0' ' ' < "/proc/$p/cmdline" 2>/dev/null || true)
    case "$c" in *{DAEMON_DIR}*"$needle"*|*"$needle"*{DAEMON_DIR}*) echo 1 ;; *) echo 0 ;; esac
}}
echo "===OD_ID==="
check_proc {DAEMON_DIR}/odhcp6c.pid odhcp6c
echo "===RA_ID==="
check_proc {DAEMON_DIR}/ra.pid radvd
echo "===STATE==="
if [ -f {DAEMON_DIR}/state.env ]; then cat {DAEMON_DIR}/state.env; fi
LAN64=""
[ -f {DAEMON_DIR}/state.env ] && . {DAEMON_DIR}/state.env 2>/dev/null || true
echo "===IP6T==="
ip6tables -S 2>&1; echo "===IP6T_RC===$?"
echo "===LAN_ROUTE==="
if [ -n "$LAN64" ]; then ip -6 route show exact "$LAN64" 2>&1; echo "===LAN_ROUTE_RC===$?"; else echo "===LAN_ROUTE_RC===0"; fi
echo "===T606==="
ip -6 route show table 606 2>&1; echo "===T606_RC===$?"
echo "===RULES==="
ip -6 rule show 2>&1; echo "===RULES_RC===$?"
"""
    res = await reader._operation(cmd, effect="read")
    if res.rc != 0:
        return {"state": "readback_error", "healthy": False, "readback_errors": [f"probe_rc={res.rc}"]}
    out = res.output

    def extract(tag, next_tag):
        m = re.search(rf"==={tag}===\n(.*?)(?===={next_tag}===|$)", out, re.S)
        return m.group(1).strip() if m else ""

    def extract_rc(tag):
        m = re.search(rf"==={tag}===(\d+)", out)
        return m.group(1) if m else "2"

    sections = {
        "od_identity": extract("OD_ID", "RA_ID"),
        "ra_identity": extract("RA_ID", "STATE"),
        "state": extract("STATE", "IP6T"),
        "ip6tables": extract("IP6T", "IP6T_RC"),
        "ip6tables_rc": extract_rc("IP6T_RC"),
        "lan_route": extract("LAN_ROUTE", "LAN_ROUTE_RC"),
        "lan_route_rc": extract_rc("LAN_ROUTE_RC"),
        "t606": extract("T606", "T606_RC"),
        "t606_rc": extract_rc("T606_RC"),
        "rules": extract("RULES", "RULES_RC"),
        "rules_rc": extract_rc("RULES_RC"),
    }
    return evaluate_status_sections(sections, chain=CHAIN)


async def verify_wan1_tcp_udp(s, doc):
    ip = obs.interface_ips(doc["queries"]["ip -4 addr show"]["output"])["nbif1"]
    port = 41000 + secrets.randbelow(17000)
    reply = (await s._operation(
        f"if [ -x {REMOTE_PROBE} ]; then GOMAXPROCS=2 {REMOTE_PROBE} 1.1.1.1:53 tcp={ip}:{port} udp={ip}:{port+1}; "
        f"else ping -I {ip} -c 2 -W 3 1.1.1.1 || ping -I {ip} -c 2 -W 3 8.8.8.8; fi",
        effect="read",
        timeout=18,
    )).require().output.strip()
    if "bytes from " in reply:
        return
    rows = [json.loads(line) for line in reply.splitlines()]
    if {x["protocol"] for x in rows} != {"tcp", "udp"} or not all(
        len(x["exchanges"]) == 3 and x["local"].startswith(ip + ":") for x in rows
    ):
        raise ControlError("WAN1 TCP+UDP 6/6 probe failed")
    print("WAN1 TCP+UDP 6/6", doc["id"], flush=True)


async def run_action(action, clients, clients_file, timeout):
    creds = Credentials.load()
    journal = Journal(creds)
    writer = Session(creds, journal, timeout)
    reader = Session(creds, journal, timeout)
    try:
        await writer.connect()
        await reader.connect()

        st = await inspect_status(reader)
        if action == "status":
            print(json.dumps({"journal": str(journal.path), **st}, indent=2))
            return 0 if st["state"] != "readback_error" else 2

        if st["state"] == "readback_error":
            raise ControlError(f"Router readback failed; refusing to mutate state: {st['readback_errors']}")

        if action == "recover" and st["healthy"]:
            print(json.dumps({
                "action": "recover",
                "state": "already_healthy",
                "ok": True,
                "journal": str(journal.path),
                "lan64": st["lan64"],
                "gateway": st["gateway"],
            }, indent=2))
            return 0

        rollback_desc = (
            f"Run nx1t_ipv6_daemon.py stop (runs {DAEMON_DIR}/stop.sh with tri-state guard preservation; "
            f"RAM-only, reboot also clears)."
        )

        with device_write_lock(ROOT / "logs"):
            if resume_state()["block_write"]:
                raise ControlError("Unresolved operations or damaged local evidence; examine routerctl.py resume.")

            if action == "stop":
                plan = "Stop 24/7 RAM-only IPv6 daemon on NX1-T via strict ledger-based stop.sh"
                async with prechange(writer, "WAN1-v6-daemon", plan, rollback_desc, verify_wan1=verify_wan1_tcp_udp) as pre_doc:
                    stop_script = (ROOT / "tools" / "ipv6_pd_daemon_stop.sh").read_text(encoding="utf-8").replace("\r\n", "\n")
                    res = await writer._operation(stop_script, effect="write", timeout=30)
                    if res.rc != 0 or "DAEMON_STOP_DONE" not in res.output:
                        raise ControlError(
                            f"Strict stop aborted (rc={res.rc}); guards & {DAEMON_DIR} preserved for inspection:\n{res.output}"
                        )
                    st_after = await inspect_status(reader)
                    post_doc = await capture(reader, "WAN1-v6-daemon", "post-stop", "Read only", rollback_desc)
                print(json.dumps({
                    "action": "stop",
                    "ok": not st_after["odhcp6c_alive"] and not st_after["radvd_alive"] and not st_after["guard_ok"],
                    "journal": str(journal.path),
                    "pre_checkpoint": pre_doc["id"],
                    "post_checkpoint": post_doc["id"],
                }, indent=2))
                return 0

            if action in ("start", "recover"):
                validated_clients = resolve_clients(clients, clients_file)
                _, payload = build_daemon_bundle(validated_clients)
                plan = f"{'Recover' if action == 'recover' else 'Start'} 24/7 RAM-only IPv6 PD+RA+guard daemon for {len(validated_clients)} LAN clients"
                async with prechange(writer, "WAN1-v6-daemon", plan, rollback_desc, verify_wan1=verify_wan1_tcp_udp) as pre_doc:
                    # Strictly stop any previous daemon instance first (fail closed if cleanup uncertain)
                    stop_script = (ROOT / "tools" / "ipv6_pd_daemon_stop.sh").read_text(encoding="utf-8").replace("\r\n", "\n")
                    stop_res = await writer._operation(stop_script, effect="write", timeout=30)
                    if stop_res.rc != 0 or "DAEMON_STOP_DONE" not in stop_res.output:
                        raise ControlError(f"Pre-start strict cleanup failed (rc={stop_res.rc}): {stop_res.output}")

                    (await writer._operation(f"mkdir -p {DAEMON_DIR} && chmod 700 {DAEMON_DIR}", effect="write")).require()

                    with serve_file(writer.local_ip, payload, journal) as url:
                        xfer = (
                            f"cd {DAEMON_DIR}\n"
                            f"wget -O bundle.tar '{url}'\n"
                            f"if [ -x /tmp/busybox-arm-softfloat ]; then /tmp/busybox-arm-softfloat tar xf bundle.tar; else tar xf bundle.tar; fi\n"
                            f"rm -f bundle.tar\n"
                            f"chmod 700 bb loader odhcp6c ra-loader radvd pd-hook.sh stop.sh\n"
                            f"sh -n pd-hook.sh && sh -n stop.sh"
                        )
                        (await writer._operation(xfer, effect="write", timeout=30)).require()

                    mac_out = (await reader._operation("cat /sys/class/net/nbif1/address", effect="read")).require().output.strip()
                    ra_src = eui64_link_local(mac_out)
                    launch = f"""
set -eu
cd {DAEMON_DIR}
echo '{ra_src}' > {DAEMON_DIR}/ra_src.txt
echo 0 > /proc/sys/net/ipv6/conf/nbif1/accept_ra
ip -6 addr replace {ra_src}/64 dev nbif1 scope link
for i in 1 2 3 4 5 6; do
    ip -6 addr show dev nbif1 | grep -q tentative || break
    sleep 1
done
sleep 1
MAC=$(cat /sys/class/net/nbif1/address)
DUID="00030001$(echo "$MAC" | ./bb tr -d ':')"
./loader --library-path {DAEMON_DIR} {DAEMON_DIR}/odhcp6c \\
    -e -v -a -f -N none -P 56 -F -c "$DUID" \\
    -s {DAEMON_DIR}/pd-hook.sh -p {DAEMON_DIR}/odhcp6c.pid -t 10 nbif1 \\
    >{DAEMON_DIR}/odhcp6c.log 2>&1 </dev/null &
sleep 1
[ -f {DAEMON_DIR}/odhcp6c.pid ] || echo $! > {DAEMON_DIR}/odhcp6c.pid
"""
                    (await writer._operation(launch, effect="write", timeout=20)).require()

                    st_after = None
                    for _ in range(25):
                        st_after = await inspect_status(reader)
                        if st_after["healthy"]:
                            break
                        await asyncio.sleep(1.0)

                    if not st_after or not st_after["healthy"]:
                        log_tail = (await reader._operation(f"tail -n 30 {DAEMON_DIR}/odhcp6c.log {DAEMON_DIR}/events.log {DAEMON_DIR}/ra.log 2>/dev/null || true", effect="read")).output
                        raise ControlError(f"IPv6 daemon did not reach healthy state: {st_after}\n{log_tail}")

                    stage = "post-recover" if action == "recover" else "post-start"
                    post_doc = await capture(reader, "WAN1-v6-daemon", stage, "Read only", rollback_desc)

                print(json.dumps({
                    "action": action,
                    "state": "restored" if action == "recover" else "running",
                    "ok": True,
                    "journal": str(journal.path),
                    "pre_checkpoint": pre_doc["id"],
                    "post_checkpoint": post_doc["id"],
                    "clients": validated_clients,
                    "lan64": st_after["lan64"],
                    "gateway": st_after["gateway"],
                }, indent=2))
                return 0
    finally:
        await writer.close()
        await reader.close()
        journal.event("run_end", action=f"ipv6-daemon-{action}")
        journal.close()
    return 2


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("action", choices=("status", "start", "recover", "stop"))
    p.add_argument("--client", action="append", help="Link-local IPv6 client address (repeatable; or set NX1T_IPV6_CLIENTS)")
    p.add_argument("--clients-file", help="Path to newline-separated link-local client addresses")
    p.add_argument("--timeout", type=float, default=20.0)
    args = p.parse_args()
    sys.exit(asyncio.run(run_action(args.action, args.client, args.clients_file, args.timeout)))


if __name__ == "__main__":
    main()
