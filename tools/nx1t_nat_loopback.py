"""RAM-only NAT Loopback (Hairpin NAT) manager & power-outage recovery for NX1-T.

Mirrors existing OEM `portmapp` DNAT rules from `nbif1` onto `br0` using
dedicated `NAT_LOOPBACK_PRE` / `NAT_LOOPBACK_POST` chains in the `nat` table.
Uses the repo's shared write lock, journal, and durable pre/post checkpoints.
Does not write Flash, does not reboot, and leaves WAN2 and IPv6 untouched.
"""

import argparse
import asyncio
import json
import re
import sys

from checkpoint import capture, prechange, resume_state
from router_session import ControlError, Credentials, Journal, ROOT, Session
from router_transfer import device_write_lock

PRE_CHAIN = "NAT_LOOPBACK_PRE"
POST_CHAIN = "NAT_LOOPBACK_POST"

PORTMAPP_RE = re.compile(
    r"^-A portmapp -d (?P<wan_ip>\d+\.\d+\.\d+\.\d+)/32 -i nbif1 "
    r"-p (?P<proto>tcp|udp) (?:-m (?:tcp|udp) )?--dport (?P<dport>\d+) "
    r"-j DNAT --to-destination (?P<dst_ip>\d+\.\d+\.\d+\.\d+):(?P<dst_port>\d+)\s*$"
)


def parse_portmapp_rules(nat_rules_text):
    rules = []
    for line in nat_rules_text.splitlines():
        m = PORTMAPP_RE.match(line.strip())
        if m:
            rules.append(m.groupdict())
    return rules


def parse_lan_cidr(ip4_text):
    in_br0 = False
    for line in ip4_text.splitlines():
        if re.match(r"^\d+:\s+br0:", line):
            in_br0 = True
            continue
        if in_br0 and re.match(r"^\d+:\s+", line):
            break
        if in_br0:
            m = re.search(r"inet (\d+\.\d+\.\d+\.\d+)/(\d+)", line)
            if m:
                ip_parts = [int(x) for x in m.group(1).split(".")]
                prefix = int(m.group(2))
                mask = (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF
                ip_int = (ip_parts[0] << 24) | (ip_parts[1] << 16) | (ip_parts[2] << 8) | ip_parts[3]
                net = ip_int & mask
                return f"{(net>>24)&255}.{(net>>16)&255}.{(net>>8)&255}.{net&255}/{prefix}"
    raise RuntimeError("Could not determine br0 LAN CIDR")


def expected_chain_rules(rules, lan_cidr):
    pre = [
        f"-A {PRE_CHAIN} -d {r['wan_ip']}/32 -i br0 -p {r['proto']} -m {r['proto']} "
        f"--dport {r['dport']} -j DNAT --to-destination {r['dst_ip']}:{r['dst_port']}"
        for r in rules
    ]
    post = [
        f"-A {POST_CHAIN} -s {lan_cidr} -d {r['dst_ip']}/32 -o br0 -p {r['proto']} "
        f"-m {r['proto']} --dport {r['dst_port']} -j MASQUERADE"
        for r in rules
    ]
    return pre, post


def loopback_matches(nat_rules_text, rules, lan_cidr):
    lines = [line.strip() for line in nat_rules_text.splitlines() if line.strip()]
    has_pre_jump = f"-A PREROUTING -j {PRE_CHAIN}" in lines
    has_post_jump = f"-A POSTROUTING -j {POST_CHAIN}" in lines
    actual_pre = [l for l in lines if l.startswith(f"-A {PRE_CHAIN} ")]
    actual_post = [l for l in lines if l.startswith(f"-A {POST_CHAIN} ")]
    exp_pre, exp_post = expected_chain_rules(rules, lan_cidr)
    return has_pre_jump and has_post_jump and actual_pre == exp_pre and actual_post == exp_post


def build_rollback_cmd():
    return "\n".join([
        f"while iptables -t nat -D PREROUTING -j {PRE_CHAIN} 2>/dev/null; do :; done",
        f"while iptables -t nat -D POSTROUTING -j {POST_CHAIN} 2>/dev/null; do :; done",
        f"iptables -t nat -F {PRE_CHAIN} 2>/dev/null || true",
        f"iptables -t nat -X {PRE_CHAIN} 2>/dev/null || true",
        f"iptables -t nat -F {POST_CHAIN} 2>/dev/null || true",
        f"iptables -t nat -X {POST_CHAIN} 2>/dev/null || true",
    ])


def build_apply_cmd(rules, lan_cidr):
    cmds = [
        "set -e",
        build_rollback_cmd(),
        f"iptables -t nat -N {PRE_CHAIN}",
        f"iptables -t nat -N {POST_CHAIN}",
    ]
    for r in rules:
        cmds.append(
            f"iptables -t nat -A {PRE_CHAIN} -i br0 -d {r['wan_ip']}/32 "
            f"-p {r['proto']} --dport {r['dport']} "
            f"-j DNAT --to-destination {r['dst_ip']}:{r['dst_port']}"
        )
        cmds.append(
            f"iptables -t nat -A {POST_CHAIN} -s {lan_cidr} -d {r['dst_ip']}/32 "
            f"-o br0 -p {r['proto']} --dport {r['dst_port']} -j MASQUERADE"
        )
    cmds.append(f"iptables -t nat -I PREROUTING 1 -j {PRE_CHAIN}")
    cmds.append(f"iptables -t nat -I POSTROUTING 1 -j {POST_CHAIN}")
    return "\n".join(cmds)


async def run_action(action, timeout):
    creds = Credentials.load()
    journal = Journal(creds)
    writer = Session(creds, journal, timeout)
    reader = Session(creds, journal, timeout)
    try:
        await writer.connect()
        await reader.connect()

        ip4 = (await reader._operation("ip -4 addr show", effect="read")).require().output
        nat = (await reader._operation("iptables -t nat -S", effect="read")).require().output
        lan_cidr = parse_lan_cidr(ip4)
        rules = parse_portmapp_rules(nat)
        matched = bool(rules) and loopback_matches(nat, rules, lan_cidr)

        if action == "status":
            pre = (await reader._operation(f"iptables -t nat -S {PRE_CHAIN} 2>/dev/null || true", effect="read")).output
            post = (await reader._operation(f"iptables -t nat -S {POST_CHAIN} 2>/dev/null || true", effect="read")).output
            print(json.dumps({
                "journal": str(journal.path),
                "lan_cidr": lan_cidr,
                "healthy": matched,
                "oem_portmapp_rules": rules,
                "pre_chain": pre.strip().splitlines(),
                "post_chain": post.strip().splitlines(),
            }, indent=2))
            return 0

        if action == "recover":
            if not rules:
                print(json.dumps({
                    "action": "recover",
                    "state": "no_oem_portmapp_rules",
                    "ok": True,
                    "journal": str(journal.path),
                }, indent=2))
                return 0
            if matched:
                print(json.dumps({
                    "action": "recover",
                    "state": "already_healthy",
                    "ok": True,
                    "journal": str(journal.path),
                    "lan_cidr": lan_cidr,
                    "mirrored_rules": rules,
                }, indent=2))
                return 0

        rollback_desc = (
            f"Remove {PRE_CHAIN} and {POST_CHAIN} jumps from nat PREROUTING/POSTROUTING, "
            f"flush and delete both chains (RAM-only, reboot also clears)."
        )

        with device_write_lock(ROOT / "logs"):
            if resume_state()["block_write"]:
                raise ControlError("Unresolved operations or damaged local evidence; examine routerctl.py resume.")

            if action in ("apply", "recover"):
                if not rules:
                    raise RuntimeError("No OEM portmapp DNAT rules found on nbif1")
                stage = "post-recover" if action == "recover" else "post-apply"
                plan = (
                    f"{'Recover' if action == 'recover' else 'Install'} RAM-only NAT loopback chains "
                    f"({PRE_CHAIN}/{POST_CHAIN}) mirroring {len(rules)} live OEM portmapp rules onto br0"
                )
                async with prechange(writer, "WAN1-nat-loopback", plan, rollback_desc) as pre_doc:
                    (await writer._operation(build_apply_cmd(rules, lan_cidr), effect="write")).require()
                    nat_after = (await reader._operation("iptables -t nat -S", effect="read")).require().output
                    if not loopback_matches(nat_after, rules, lan_cidr):
                        raise RuntimeError("NAT loopback readback did not match expected rules")
                    pre_out = (await reader._operation(f"iptables -t nat -S {PRE_CHAIN}", effect="read")).require().output
                    post_out = (await reader._operation(f"iptables -t nat -S {POST_CHAIN}", effect="read")).require().output
                    post_doc = await capture(reader, "WAN1-nat-loopback", stage, "Read only", rollback_desc)
                print(json.dumps({
                    "action": action,
                    "state": "restored" if action == "recover" else "applied",
                    "ok": True,
                    "journal": str(journal.path),
                    "pre_checkpoint": pre_doc["id"],
                    "post_checkpoint": post_doc["id"],
                    "lan_cidr": lan_cidr,
                    "mirrored_rules": rules,
                    "pre_chain": pre_out.strip().splitlines(),
                    "post_chain": post_out.strip().splitlines(),
                }, indent=2))
                return 0

            if action == "rollback":
                plan = f"Remove RAM-only NAT loopback chains ({PRE_CHAIN}/{POST_CHAIN}) from NX1-T nat table"
                async with prechange(writer, "WAN1-nat-loopback", plan, rollback_desc) as pre_doc:
                    (await writer._operation(build_rollback_cmd(), effect="write")).require()
                    nat_after = (await reader._operation("iptables -t nat -S", effect="read")).require().output
                    if PRE_CHAIN in nat_after or POST_CHAIN in nat_after:
                        raise RuntimeError("NAT loopback chain still present after rollback")
                    post_doc = await capture(reader, "WAN1-nat-loopback", "post-rollback", "Read only", rollback_desc)
                print(json.dumps({
                    "action": "rollback",
                    "ok": True,
                    "journal": str(journal.path),
                    "pre_checkpoint": pre_doc["id"],
                    "post_checkpoint": post_doc["id"],
                }, indent=2))
                return 0

    finally:
        await writer.close()
        await reader.close()
        journal.event("run_end", action=f"nat-loopback-{action}")
        journal.close()
    return 2


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("action", choices=("status", "apply", "recover", "rollback"))
    p.add_argument("--timeout", type=float, default=20.0)
    args = p.parse_args()
    sys.exit(asyncio.run(run_action(args.action, args.timeout)))


if __name__ == "__main__":
    main()
