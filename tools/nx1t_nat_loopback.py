"""RAM-only NAT Loopback (Hairpin NAT) manager & power-outage recovery for NX1-T.

Mirrors allowlisted OEM `portmapp` DNAT rules from `nbif1` onto `br0` using
dedicated `NAT_LOOPBACK_PRE` / `NAT_LOOPBACK_POST` chains in the `nat` table.
Uses staged chains (`_NEW`) and backup chains (`_OLD`) with commit-phase
rollback on any build or rename failure (preserving and restoring both live
chains and jumps if either rename fails), verifies jump uniqueness and
position-1 placement, and integrates with the repo's shared write lock,
journal, and durable pre/post checkpoints.
Does not write Flash, does not reboot, and leaves WAN2 and IPv6 untouched.
"""

import argparse
import asyncio
import json
import os
import re
import secrets
import sys

from checkpoint import capture, prechange, resume_state
import observations as obs
from router_session import ControlError, Credentials, Journal, ROOT, Session
from router_transfer import device_write_lock

REMOTE_PROBE = "/tmp/dns-transport-probe-arm"

PRE_CHAIN = "NAT_LOOPBACK_PRE"
POST_CHAIN = "NAT_LOOPBACK_POST"
PRE_STAGING = "NAT_LOOPBACK_PRE_NEW"
POST_STAGING = "NAT_LOOPBACK_POST_NEW"
PRE_BACKUP = "NAT_LOOPBACK_PRE_OLD"
POST_BACKUP = "NAT_LOOPBACK_POST_OLD"

PORTMAPP_RE = re.compile(
    r"^-A portmapp -d (?P<wan_ip>\d+\.\d+\.\d+\.\d+)/32 -i nbif1 "
    r"-p (?P<proto>tcp|udp) (?:-m (?:tcp|udp) )?--dport (?P<dport>\d+) "
    r"-j DNAT --to-destination (?P<dst_ip>\d+\.\d+\.\d+\.\d+):(?P<dst_port>\d+)\s*$"
)

ALLOW_EXACT_RE = re.compile(
    r"^(?P<proto>tcp|udp):(?P<dport>\d+)->(?P<dst_ip>\d+\.\d+\.\d+\.\d+):(?P<dst_port>\d+)$"
)
ALLOW_PROTO_PORT_RE = re.compile(r"^(?P<proto>tcp|udp):(?P<dport>\d+)$")
ALLOW_PORT_RE = re.compile(r"^(?P<dport>\d+)$")


def parse_portmapp_rules(nat_rules_text):
    rules = []
    for line in nat_rules_text.splitlines():
        m = PORTMAPP_RE.match(line.strip())
        if m:
            rules.append(m.groupdict())
    return rules


def parse_allow_specs(allow_args=None, allow_ports=None, env_value=None):
    """Parse allowlist entries from CLI args and/or NX1T_LOOPBACK_ALLOW env var.

    Supported entry formats:
      - ``proto:dport->dst_ip:dst_port`` (exact match)
      - ``proto:dport`` (protocol + external port)
      - ``dport`` (external port, tcp or udp)
    """
    raw_items = []
    for item in allow_args or []:
        for part in str(item).split(","):
            part = part.strip()
            if part:
                raw_items.append(part)
    if allow_ports:
        for part in str(allow_ports).split(","):
            part = part.strip()
            if part:
                raw_items.append(part)
    if not raw_items and env_value:
        for part in str(env_value).split(","):
            part = part.strip()
            if part:
                raw_items.append(part)

    specs = []
    for item in raw_items:
        m = ALLOW_EXACT_RE.match(item)
        if m:
            specs.append(("exact", m.groupdict()))
            continue
        m = ALLOW_PROTO_PORT_RE.match(item)
        if m:
            specs.append(("proto_port", m.groupdict()))
            continue
        m = ALLOW_PORT_RE.match(item)
        if m:
            specs.append(("port", m.groupdict()))
            continue
        raise ValueError(
            f"Invalid allowlist entry {item!r}; expected 'proto:dport->dst_ip:dst_port', "
            "'proto:dport', or 'dport'"
        )
    return specs


def rule_matches_allowlist(rule, specs):
    for kind, spec in specs:
        if kind == "exact":
            if (
                rule["proto"] == spec["proto"]
                and rule["dport"] == spec["dport"]
                and rule["dst_ip"] == spec["dst_ip"]
                and rule["dst_port"] == spec["dst_port"]
            ):
                return True
        elif kind == "proto_port":
            if rule["proto"] == spec["proto"] and rule["dport"] == spec["dport"]:
                return True
        elif kind == "port":
            if rule["dport"] == spec["dport"]:
                return True
    return False


def filter_portmapp_rules(rules, allow_specs=None, allow_all_oem=False):
    """Filter OEM portmapp rules against an explicit site allowlist.

    Refuses to silently mirror all OEM rules unless ``allow_all_oem=True`` is
    explicitly set or at least one ``allow_specs`` entry is supplied.
    """
    if allow_specs:
        selected = [r for r in rules if rule_matches_allowlist(r, allow_specs)]
        skipped = [r for r in rules if not rule_matches_allowlist(r, allow_specs)]
        return selected, skipped
    if allow_all_oem:
        return list(rules), []
    raise ValueError(
        "Refusing to mirror all OEM portmapp rules without an explicit allowlist. "
        "Pass --allow / --allow-ports, set NX1T_LOOPBACK_ALLOW, or explicitly opt in with --all-oem."
    )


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


def diagnose_loopback(nat_rules_text, rules, lan_cidr):
    """Validate NAT loopback jump uniqueness, position-1 order, chain bodies, and staging cleanliness."""
    lines = [line.strip() for line in nat_rules_text.splitlines() if line.strip()]
    issues = []

    pre_lines = [l for l in lines if l.startswith("-A PREROUTING ")]
    post_lines = [l for l in lines if l.startswith("-A POSTROUTING ")]
    pre_jump = f"-A PREROUTING -j {PRE_CHAIN}"
    post_jump = f"-A POSTROUTING -j {POST_CHAIN}"

    pre_jump_indices = [i for i, l in enumerate(pre_lines) if l == pre_jump]
    post_jump_indices = [i for i, l in enumerate(post_lines) if l == post_jump]

    if len(pre_jump_indices) == 0:
        issues.append("missing_prerouting_jump")
    elif len(pre_jump_indices) > 1:
        issues.append("duplicate_prerouting_jump")
    elif pre_jump_indices[0] != 0:
        issues.append("prerouting_jump_not_first")

    if len(post_jump_indices) == 0:
        issues.append("missing_postrouting_jump")
    elif len(post_jump_indices) > 1:
        issues.append("duplicate_postrouting_jump")
    elif post_jump_indices[0] != 0:
        issues.append("postrouting_jump_not_first")

    actual_pre = [l for l in lines if l.startswith(f"-A {PRE_CHAIN} ")]
    actual_post = [l for l in lines if l.startswith(f"-A {POST_CHAIN} ")]
    exp_pre, exp_post = expected_chain_rules(rules, lan_cidr)

    if actual_pre != exp_pre:
        issues.append("pre_chain_mismatch")
    if actual_post != exp_post:
        issues.append("post_chain_mismatch")

    staging_leftover = any(
        ch in l
        for l in lines
        for ch in (PRE_STAGING, POST_STAGING, PRE_BACKUP, POST_BACKUP)
    )
    if staging_leftover:
        issues.append("staging_chain_leftover")

    return {
        "ok": len(issues) == 0,
        "issues": issues,
        "pre_jump_indices": pre_jump_indices,
        "post_jump_indices": post_jump_indices,
        "staging_leftover": staging_leftover,
    }


def loopback_matches(nat_rules_text, rules, lan_cidr):
    return diagnose_loopback(nat_rules_text, rules, lan_cidr)["ok"]


def build_rollback_cmd():
    return "\n".join([
        f"while iptables -t nat -D PREROUTING -j {PRE_STAGING} 2>/dev/null; do :; done",
        f"while iptables -t nat -D POSTROUTING -j {POST_STAGING} 2>/dev/null; do :; done",
        f"iptables -t nat -F {PRE_STAGING} 2>/dev/null || true",
        f"iptables -t nat -X {PRE_STAGING} 2>/dev/null || true",
        f"iptables -t nat -F {POST_STAGING} 2>/dev/null || true",
        f"iptables -t nat -X {POST_STAGING} 2>/dev/null || true",
        f"while iptables -t nat -D PREROUTING -j {PRE_BACKUP} 2>/dev/null; do :; done",
        f"while iptables -t nat -D POSTROUTING -j {POST_BACKUP} 2>/dev/null; do :; done",
        f"iptables -t nat -F {PRE_BACKUP} 2>/dev/null || true",
        f"iptables -t nat -X {PRE_BACKUP} 2>/dev/null || true",
        f"iptables -t nat -F {POST_BACKUP} 2>/dev/null || true",
        f"iptables -t nat -X {POST_BACKUP} 2>/dev/null || true",
        f"while iptables -t nat -D PREROUTING -j {PRE_CHAIN} 2>/dev/null; do :; done",
        f"while iptables -t nat -D POSTROUTING -j {POST_CHAIN} 2>/dev/null; do :; done",
        f"iptables -t nat -F {PRE_CHAIN} 2>/dev/null || true",
        f"iptables -t nat -X {PRE_CHAIN} 2>/dev/null || true",
        f"iptables -t nat -F {POST_CHAIN} 2>/dev/null || true",
        f"iptables -t nat -X {POST_CHAIN} 2>/dev/null || true",
    ])


def build_apply_cmd(rules, lan_cidr):
    """Build a staged, multiline-safe shell script with full commit-phase rollback.

    1. Populates staging chains (`_NEW`) without touching live chains.
    2. Inserts position-1 jumps to `_NEW`, then preserves any existing live chains
       by renaming them to `_OLD` (keeping both old chains and jumps recoverable).
    3. Renames `_NEW` -> live (`PRE` then `POST`) and verifies both live jumps
       via `iptables -t nat -C`.
    4. Only AFTER commit verification succeeds, unhooks and removes `_OLD`.

    If ANY step fails before commit verification completes (including either
    `-E _NEW -> live` rename), the EXIT trap removes `_NEW`, drops any
    half-committed new live chain, and renames `_OLD` back to live so both
    original chains and jumps are restored intact.
    """
    cmds = [
        "set -e",
        "COMMITTED=0",
        "PRE_RENAMED=0",
        "POST_RENAMED=0",
        "OLD_PRE_SAVED=0",
        "OLD_POST_SAVED=0",
        "rollback_on_error() {",
        '  [ "$COMMITTED" = "1" ] && return 0',
        f"  while iptables -t nat -D PREROUTING -j {PRE_STAGING} 2>/dev/null; do :; done",
        f"  while iptables -t nat -D POSTROUTING -j {POST_STAGING} 2>/dev/null; do :; done",
        f"  iptables -t nat -F {PRE_STAGING} 2>/dev/null || true",
        f"  iptables -t nat -X {PRE_STAGING} 2>/dev/null || true",
        f"  iptables -t nat -F {POST_STAGING} 2>/dev/null || true",
        f"  iptables -t nat -X {POST_STAGING} 2>/dev/null || true",
        '  if [ "$PRE_RENAMED" = "1" ]; then',
        f"    while iptables -t nat -D PREROUTING -j {PRE_CHAIN} 2>/dev/null; do :; done",
        f"    iptables -t nat -F {PRE_CHAIN} 2>/dev/null || true",
        f"    iptables -t nat -X {PRE_CHAIN} 2>/dev/null || true",
        "  fi",
        '  if [ "$POST_RENAMED" = "1" ]; then',
        f"    while iptables -t nat -D POSTROUTING -j {POST_CHAIN} 2>/dev/null; do :; done",
        f"    iptables -t nat -F {POST_CHAIN} 2>/dev/null || true",
        f"    iptables -t nat -X {POST_CHAIN} 2>/dev/null || true",
        "  fi",
        '  if [ "$OLD_PRE_SAVED" = "1" ]; then',
        f"    iptables -t nat -E {PRE_BACKUP} {PRE_CHAIN} 2>/dev/null || true",
        "  fi",
        '  if [ "$OLD_POST_SAVED" = "1" ]; then',
        f"    iptables -t nat -E {POST_BACKUP} {POST_CHAIN} 2>/dev/null || true",
        "  fi",
        "}",
        "trap rollback_on_error EXIT",
        f"while iptables -t nat -D PREROUTING -j {PRE_STAGING} 2>/dev/null; do :; done",
        f"while iptables -t nat -D POSTROUTING -j {POST_STAGING} 2>/dev/null; do :; done",
        f"iptables -t nat -F {PRE_STAGING} 2>/dev/null || true",
        f"iptables -t nat -X {PRE_STAGING} 2>/dev/null || true",
        f"iptables -t nat -F {POST_STAGING} 2>/dev/null || true",
        f"iptables -t nat -X {POST_STAGING} 2>/dev/null || true",
        f"while iptables -t nat -D PREROUTING -j {PRE_BACKUP} 2>/dev/null; do :; done",
        f"while iptables -t nat -D POSTROUTING -j {POST_BACKUP} 2>/dev/null; do :; done",
        f"iptables -t nat -F {PRE_BACKUP} 2>/dev/null || true",
        f"iptables -t nat -X {PRE_BACKUP} 2>/dev/null || true",
        f"iptables -t nat -F {POST_BACKUP} 2>/dev/null || true",
        f"iptables -t nat -X {POST_BACKUP} 2>/dev/null || true",
        f"iptables -t nat -N {PRE_STAGING}",
        f"iptables -t nat -N {POST_STAGING}",
    ]
    for r in rules:
        cmds.append(
            f"iptables -t nat -A {PRE_STAGING} -i br0 -d {r['wan_ip']}/32 "
            f"-p {r['proto']} --dport {r['dport']} "
            f"-j DNAT --to-destination {r['dst_ip']}:{r['dst_port']}"
        )
        cmds.append(
            f"iptables -t nat -A {POST_STAGING} -s {lan_cidr} -d {r['dst_ip']}/32 "
            f"-o br0 -p {r['proto']} --dport {r['dport']} -j MASQUERADE"
        )
    cmds.extend([
        f"iptables -t nat -I PREROUTING 1 -j {PRE_STAGING}",
        f"iptables -t nat -I POSTROUTING 1 -j {POST_STAGING}",
        f"if iptables -t nat -L {PRE_CHAIN} >/dev/null 2>&1; then",
        f"  iptables -t nat -E {PRE_CHAIN} {PRE_BACKUP}",
        "  OLD_PRE_SAVED=1",
        "fi",
        f"if iptables -t nat -L {POST_CHAIN} >/dev/null 2>&1; then",
        f"  iptables -t nat -E {POST_CHAIN} {POST_BACKUP}",
        "  OLD_POST_SAVED=1",
        "fi",
        f"iptables -t nat -E {PRE_STAGING} {PRE_CHAIN}",
        "PRE_RENAMED=1",
        f"iptables -t nat -E {POST_STAGING} {POST_CHAIN}",
        "POST_RENAMED=1",
        f"iptables -t nat -C PREROUTING -j {PRE_CHAIN}",
        f"iptables -t nat -C POSTROUTING -j {POST_CHAIN}",
        "COMMITTED=1",
        "trap - EXIT",
        'if [ "$OLD_PRE_SAVED" = "1" ]; then',
        f"  while iptables -t nat -D PREROUTING -j {PRE_BACKUP} 2>/dev/null; do :; done",
        f"  iptables -t nat -F {PRE_BACKUP} 2>/dev/null || true",
        f"  iptables -t nat -X {PRE_BACKUP} 2>/dev/null || true",
        "fi",
        'if [ "$OLD_POST_SAVED" = "1" ]; then',
        f"  while iptables -t nat -D POSTROUTING -j {POST_BACKUP} 2>/dev/null; do :; done",
        f"  iptables -t nat -F {POST_BACKUP} 2>/dev/null || true",
        f"  iptables -t nat -X {POST_BACKUP} 2>/dev/null || true",
        "fi",
    ])
    return "\n".join(cmds)


async def verify_wan1_tcp_udp(s, doc):
    """Verify WAN1 IPv4 health via TCP+UDP 6/6 probe (or source-bound ICMP fallback)."""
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


async def run_action(action, timeout, allow_specs=None, allow_all_oem=False):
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
        oem_rules = parse_portmapp_rules(nat)

        if action == "status":
            if allow_specs or allow_all_oem:
                selected_rules, skipped_rules = filter_portmapp_rules(
                    oem_rules, allow_specs=allow_specs, allow_all_oem=allow_all_oem
                )
                policy_mode = "allowlist" if allow_specs else "all_oem"
            else:
                selected_rules, skipped_rules = oem_rules, []
                policy_mode = "unfiltered_inspect"
            diag = diagnose_loopback(nat, selected_rules, lan_cidr) if selected_rules else {
                "ok": False, "issues": ["no_selected_rules"],
            }
            pre = (await reader._operation(f"iptables -t nat -S {PRE_CHAIN} 2>/dev/null || true", effect="read")).output
            post = (await reader._operation(f"iptables -t nat -S {POST_CHAIN} 2>/dev/null || true", effect="read")).output
            print(json.dumps({
                "journal": str(journal.path),
                "lan_cidr": lan_cidr,
                "policy_mode": policy_mode,
                "healthy": bool(selected_rules) and diag["ok"],
                "diagnosis": diag,
                "oem_portmapp_rules": oem_rules,
                "selected_rules": selected_rules,
                "skipped_rules": skipped_rules,
                "pre_chain": pre.strip().splitlines(),
                "post_chain": post.strip().splitlines(),
            }, indent=2))
            return 0

        if action in ("apply", "recover"):
            selected_rules, skipped_rules = filter_portmapp_rules(
                oem_rules, allow_specs=allow_specs, allow_all_oem=allow_all_oem
            )
            matched = bool(selected_rules) and loopback_matches(nat, selected_rules, lan_cidr)
            if action == "recover":
                if not selected_rules:
                    print(json.dumps({
                        "action": "recover",
                        "state": "no_matching_oem_portmapp_rules",
                        "ok": True,
                        "journal": str(journal.path),
                        "oem_portmapp_rules": oem_rules,
                        "skipped_rules": skipped_rules,
                    }, indent=2))
                    return 0
                if matched:
                    print(json.dumps({
                        "action": "recover",
                        "state": "already_healthy",
                        "ok": True,
                        "journal": str(journal.path),
                        "lan_cidr": lan_cidr,
                        "mirrored_rules": selected_rules,
                        "skipped_rules": skipped_rules,
                    }, indent=2))
                    return 0

        rollback_desc = (
            f"Remove {PRE_CHAIN}/{POST_CHAIN} (and any staging chains) from nat PREROUTING/POSTROUTING, "
            f"flush and delete both chains (RAM-only, reboot also clears)."
        )

        with device_write_lock(ROOT / "logs"):
            if resume_state()["block_write"]:
                raise ControlError("Unresolved operations or damaged local evidence; examine routerctl.py resume.")

            if action in ("apply", "recover"):
                if not selected_rules:
                    raise RuntimeError("No allowlisted OEM portmapp DNAT rules found on nbif1")
                stage = "post-recover" if action == "recover" else "post-apply"
                plan = (
                    f"{'Recover' if action == 'recover' else 'Install'} RAM-only NAT loopback chains "
                    f"({PRE_CHAIN}/{POST_CHAIN}) mirroring {len(selected_rules)}/{len(oem_rules)} "
                    f"allowlisted live OEM portmapp rules onto br0"
                )
                async with prechange(
                    writer, "WAN1-nat-loopback", plan, rollback_desc, verify_wan1=verify_wan1_tcp_udp
                ) as pre_doc:
                    (await writer._operation(build_apply_cmd(selected_rules, lan_cidr), effect="write")).require()
                    nat_after = (await reader._operation("iptables -t nat -S", effect="read")).require().output
                    diag = diagnose_loopback(nat_after, selected_rules, lan_cidr)
                    if not diag["ok"]:
                        raise RuntimeError(f"NAT loopback readback failed: {diag['issues']}")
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
                    "mirrored_rules": selected_rules,
                    "skipped_rules": skipped_rules,
                    "diagnosis": diag,
                    "pre_chain": pre_out.strip().splitlines(),
                    "post_chain": post_out.strip().splitlines(),
                }, indent=2))
                return 0

            if action == "rollback":
                plan = f"Remove RAM-only NAT loopback chains ({PRE_CHAIN}/{POST_CHAIN}) from NX1-T nat table"
                async with prechange(
                    writer, "WAN1-nat-loopback", plan, rollback_desc, verify_wan1=verify_wan1_tcp_udp
                ) as pre_doc:
                    (await writer._operation(build_rollback_cmd(), effect="write")).require()
                    nat_after = (await reader._operation("iptables -t nat -S", effect="read")).require().output
                    for ch in (PRE_CHAIN, POST_CHAIN, PRE_STAGING, POST_STAGING, PRE_BACKUP, POST_BACKUP):
                        if ch in nat_after:
                            raise RuntimeError(f"NAT loopback chain {ch} still present after rollback")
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
    p.add_argument(
        "--allow",
        action="append",
        default=[],
        help="Allowlist entry: 'proto:dport->dst_ip:dst_port', 'proto:dport', or 'dport' (repeatable)",
    )
    p.add_argument(
        "--allow-ports",
        default=None,
        help="Comma-separated external destination ports to allow (e.g. 80,443)",
    )
    p.add_argument(
        "--all-oem",
        action="store_true",
        help="Explicitly opt in to mirroring ALL parsed OEM portmapp rules without an allowlist",
    )
    p.add_argument("--timeout", type=float, default=20.0)
    args = p.parse_args()
    allow_specs = parse_allow_specs(
        allow_args=args.allow,
        allow_ports=args.allow_ports,
        env_value=os.environ.get("NX1T_LOOPBACK_ALLOW"),
    )
    sys.exit(asyncio.run(run_action(args.action, args.timeout, allow_specs, args.all_oem)))


if __name__ == "__main__":
    main()
