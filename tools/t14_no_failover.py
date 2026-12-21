"""Prove that the T13 test client's WAN2 flows fail closed with table 102 empty."""

import asyncio
from contextlib import ExitStack
from copy import deepcopy
from ipaddress import IPv4Address
import json
import re
import secrets
import socket
import struct
import time

from checkpoint import capture, prechange, publish, read, reconcile, resume_state
from live_acceptance import source_bound_pings
import observations as obs
import recovery
from router_session import ControlError, Session, utc
from router_transfer import device_write_lock
from t09_firewall import LAUNCH, fdb_guard, pinned_candidates, require_local_management, validate_routed_business
from t10_migration import CANDIDATE, ROUTE102, RULES, compare_unchanged, exact, normalized, read_check, shell_checks, write_check
from t11_lifecycle import DHCP_LOG, active, missing, stopped, wan1_checks
from t12_transport import INTERFACES, PORT, RESOLVER, capture_iface
from t13_lan_nat import (
    LAN, QUESTION, TABLES, WAN2_DIRECT_RESOLVER, forwarding_query, lines, measure,
    owned_changes, remove_overlay, test_commands, verify_nat,
)


PLAN = "T14: verify the T13 LAN policy, stop only WAN2 DHCP and its owned routes, test no fallback, then restart and verify WAN2."
ROLLBACK = "Preserve T09 firewall and WAN1. Keep the test prohibit rule until WAN2 recovery is verified. Never replay an uncertain write."
DESTINATIONS = {"nbif1": RESOLVER, "br_wan2": WAN2_DIRECT_RESOLVER}


def policy_for(client, sources, phases):
    flows = [item for batch in phases.values() for item in batch]
    rules, xtables, scope = test_commands(client, sources, flows, DESTINATIONS, True)
    # Keep even a wrongly routed test flow visible on WAN1.
    for _, proto, _, port in phases["outage"]:
        xtables.append(("mangle", f"POSTROUTING -o nbif1 -s {client}/32 -d {WAN2_DIRECT_RESOLVER}/32 "
                                 f"-p {proto} --sport {port} --dport {PORT} -j FFESKIP --set-ffeskip 1"))
    return rules, xtables, scope


def mutations(rules, xtables):
    adds = [*(f"ip rule add {rule}" for rule in rules), *(f"iptables -t {t} -A {r}" for t, r in xtables)]
    removes = [*(f"iptables -t {t} -D {r}" for t, r in reversed(xtables)),
               *(f"ip rule del {rule}" for rule in reversed(rules))]
    return adds, removes


def attempt_blocked(tcp, udp, resolver, ids):
    tcp.settimeout(2.2)
    try:
        tcp.connect((resolver, PORT))
    except OSError as exc:
        tcp_outcome = {"connected": False, "error": str(exc)}
    else:
        tcp_outcome = {"connected": True}
    for ident in ids:
        query = struct.pack("!6H", ident, 0x0100, 1, 0, 0, 0) + QUESTION
        udp.sendto(query, (resolver, PORT))
        time.sleep(0.15)
    udp.settimeout(1.6)
    try:
        data, peer = udp.recvfrom(4096)
    except OSError as exc:
        udp_outcome = {"received": False, "error": str(exc)}
    else:
        udp_outcome = {"received": bool(data), "peer": peer}
    return {"tcp": tcp_outcome, "udp": udp_outcome, "ids": ids}


def verify_absence(captures, flows, outcomes, client_mac):
    if outcomes["tcp"]["connected"] or outcomes["udp"]["received"]:
        raise ControlError("A pinned WAN2 client socket succeeded while WAN2 was stopped.")
    _, _, client, tcp_port = flows[0]
    udp_port = flows[1][3]
    lan = [p for p in captures[LAN]["packets"] if p["src"] == client and p["src_mac"] == client_mac and
           p["dst"] == WAN2_DIRECT_RESOLVER and p["dport"] == PORT]
    syn = sum(p["proto"] == "tcp" and p["sport"] == tcp_port and (p["tcp_flags"] or 0) & 0x12 == 2 for p in lan)
    udp_ids = {p.get("dns_id") for p in lan if p["proto"] == "udp" and p["sport"] == udp_port}
    if not syn or udp_ids != set(outcomes["ids"]):
        raise ControlError("The LAN capture does not contain the blocked TCP SYN and all three UDP requests.")
    for dev in INTERFACES:
        if captures[dev]["packets"]:
            raise ControlError(f"Pinned WAN2 test packets appeared on {dev} while WAN2 was stopped.")
    return {"lan_tcp_syn": syn, "lan_udp_queries": len(udp_ids), "nbif1": 0, "br_wan2": 0}


async def outage_probe(session, readers, guard, flows, sockets, client_mac):
    label = "t14-wan2-stopped"
    tcp_port, udp_port = (f[3] for f in flows)
    tasks = {dev: asyncio.create_task(capture_iface(reader, guard, dev, flows, label, event_prefix="t14",
                                                    resolver=WAN2_DIRECT_RESOLVER)) for dev, reader in readers.items()}
    try:
        await asyncio.sleep(1)
        if any(task.done() for task in tasks.values()):
            raise ControlError("An outage capture ended before the LAN stimulus.")
        outcomes = await asyncio.to_thread(attempt_blocked, sockets[("tcp", tcp_port)], sockets[("udp", udp_port)],
                                           WAN2_DIRECT_RESOLVER, list(range(udp_port, udp_port + 3)))
        captures = dict(zip(tasks, await asyncio.gather(*tasks.values()), strict=True))
        path = session.journal.path.with_suffix(f".{label}.json")
        publish(path, json.dumps({"captures": captures, "outcomes": outcomes, "flows": flows}, indent=2).encode())
        result = verify_absence(captures, flows, outcomes, client_mac)
        return {"evidence": str(path), "counts": result, "outcomes": outcomes,
                "captures": {dev: value["file"] for dev, value in captures.items()}}
    finally:
        await asyncio.gather(*tasks.values(), return_exceptions=True)


def stopped_with_lease(doc, before, reference, overlay, old, wan1, gateway):
    clean = remove_overlay(doc, before, overlay)
    wan1_checks(clean, reference, wan1, gateway)
    compare_unchanged(before, clean)
    for query in ("ip -4 addr show", RULES, ROUTE102, "cat /tmp/wan2-reviewed/lease.state", "cat /tmp/wan2-reviewed/client.owner"):
        if normalized(recovery._read(before, query)) != normalized(recovery._read(clean, query)):
            raise ControlError(f"The partially stopped state differs at {query}.")
    if recovery._read(clean, "recovery.clients") != "scan-complete" or not all(
            missing(clean, name) for name in ("generation", "udhcpc.pid", "lease.pending")):
        raise ControlError("The old client exit or unmodified lease status cannot be proven.")
    if recovery._read(clean, f"cat {obs.CANDIDATE_DIR}/client.owner") != f"{old['pid']} {old['birth']}":
        raise ControlError("The stale owner does not match the old DHCP client.")
    if not recovery._read(clean, DHCP_LOG).endswith("udhcpc: received SIGTERM"):
        raise ControlError("The old DHCP log does not prove TERM.")


def resume_evidence(journal, arguments):
    name, observation = arguments
    if not re.fullmatch(r"\d{8}T\d{6}\.\d{6}Z-[a-f0-9]{8}\.jsonl", name):
        raise ControlError("Supply the exact original T14 journal basename.")
    original = journal.path.parent / name
    events = [json.loads(line) for line in original.read_text(encoding="utf8").splitlines()]
    if (not events or events[0].get("action") != "t14-no-failover" or events[-1].get("event") != "run_end" or
            events[-1].get("rc") in (0, None)):
        raise ControlError("This journal is not the known T14 lease cleanup failure.")
    prepared = [row for row in resume_state()["unverified_changes"] if row["journal"] == str(original)
                and "reconciled_by" not in row and row["plan"] == "Stop reviewed WAN2 DHCP and its owned routes"]
    item = recovery._one(prepared, "known incomplete stop transaction")
    writes = [row for row in events if row.get("operation_id") == item["operation_id"] and
              row.get("effect") == "write" and row["event"] == "command_result"]
    write = recovery._one(writes, "completed T14 stop command result")
    if write["rc"] != 1 or "foreign or duplicate RPDB rule" not in write["output"]:
        raise ControlError("The stop result does not prove the known cleanup rejection.")
    first_change = next(row for row in events if row["event"] == "change_verified")
    path = original.with_suffix(".t14-plan.json")
    return original, read(observation), item, read(first_change["checkpoint_id"]), json.loads(path.read_bytes()), write["utc"]


async def verify_no_failover(session, reference_id, *, apply, resume_from=None):
    if resume_from and not apply:
        raise ControlError("Resuming the stopped phase requires --apply.")
    if not resume_from and resume_state()["block_write"]:
        raise ControlError("Unresolved changes are present; inspect resume.")
    reference = read(reference_id)
    if (reference.get("experiment"), reference.get("stage")) != ("T13", "post-test-cleanup"):
        raise ControlError("Use the accepted T13 final checkpoint.")
    boot, wan1, wan2, gateway = validate_routed_business(reference)
    guard = fdb_guard(reference, boot)
    journal = session.journal
    checks = shell_checks(pinned_candidates()) + f"{LAUNCH} status || exit 46\n"
    client = str(IPv4Address(session.local_ip))
    if client == str(recovery._ip(reference, LAN).ip) or IPv4Address(client) not in recovery._ip(reference, LAN).network:
        raise ControlError("The workstation is outside the NX1-T LAN.")
    neighbor = await read_check(session, guard, f"ip neigh show to {client} dev {LAN}")
    client_mac = recovery._one(re.findall(r"\blladdr ([\da-f:]{17})\b", neighbor), "LAN client neighbor MAC")
    macs = {dev: recovery._read(reference, f"cat /sys/class/net/{dev}/address") for dev in INTERFACES}
    sources = {"nbif1": str(wan1.ip), "br_wan2": str(wan2.ip)}
    await require_local_management(session)
    await read_check(session, guard, checks + (f"{CANDIDATE} status" if not resume_from else "exit 0"))
    forwarding = (await read_check(session, guard, forwarding_query())).strip()
    if forwarding.splitlines() != ["0", "1", "1", "1"]:
        raise ControlError("Interface forwarding changed from the T13 experiment.")

    def up(doc):
        lease = active(doc, reference, wan1, gateway)
        if lease["address"] != sources["br_wan2"]:
            raise ControlError("The WAN2 lease changed address from the accepted test fingerprint.")
        return lease

    async def take(label):
        return await capture(session, "T14", label, PLAN, ROLLBACK)

    if not apply:
        doc = await take("read-only-plan")
        return {"state": "ready", "checkpoint": doc["id"], "client": client, "wan2": up(doc)}

    interrupted = resume_evidence(journal, resume_from) if resume_from else None
    if interrupted:
        _, observation, item, before_resume, saved_plan, _ = interrupted
        planned_phases = saved_plan["phases"]
        expected_phases = {"before": "br_wan2", "outage": "br_wan2", "wan1-control": "nbif1", "restored": "br_wan2"}
        if set(planned_phases) != set(expected_phases):
            raise ControlError("The saved experiment phases changed.")
        used_ports = set()
        for phase, dev in expected_phases.items():
            flows = planned_phases[phase]
            if len(flows) != 2:
                raise ControlError("Expected two sockets per saved phase.")
            for row, proto in zip(flows, ("tcp", "udp"), strict=True):
                if (len(row) != 4 or row[:3] != [dev, proto, client] or not isinstance(row[3], int) or
                        not 24000 <= row[3] < 32000 or row[3] in used_ports):
                    raise ControlError("The saved T14 phase contains an invalid socket.")
                used_ports.add(row[3])
        _, expected_xtables, expected_scope = policy_for(client, sources, planned_phases)
        before_values = {key: recovery._read(observation, key) for key in (*TABLES.values(), RULES)}
        expected_overlay = owned_changes(before_resume, before_values, expected_xtables, client,
                                         WAN2_DIRECT_RESOLVER, expected_scope)
        stopped_with_lease(observation, before_resume, reference, expected_overlay, up(before_resume), wan1, gateway)
        receipt = reconcile(item["operation_id"], observation["id"], True,
                            disposition="verified_t14_old_dhcp_exit_and_unchanged_lease_after_cleanup_rejection")
        journal.event("t14_partial_stop_reconciled", evidence=str(receipt), original_journal=resume_from[0])

    readers = {dev: Session(session.credentials, journal, session.timeout) for dev in (LAN, *INTERFACES)}
    try:
        for reader in readers.values():
            await reader.connect()
            if reader.local_ip != client:
                raise ControlError("The capture session used a different LAN source.")
        with device_write_lock(journal.path.parent), ExitStack() as stack:
            sockets, phases = {}, {}
            ports = iter(secrets.SystemRandom().sample(range(24000, 32000, 4), 8))
            for phase, iface in (("before", "br_wan2"), ("outage", "br_wan2"), ("wan1-control", "nbif1"),
                                 ("restored", "br_wan2")):
                phases[phase] = []
                for proto, sock_type in (("tcp", socket.SOCK_STREAM), ("udp", socket.SOCK_DGRAM)):
                    port = interrupted[4]["phases"][phase][len(phases[phase])][3] if interrupted else next(ports)
                    if not isinstance(port, int) or not 24000 <= port < 32000:
                        raise ControlError("The saved T14 socket port is invalid.")
                    if not interrupted or phase != "before":
                        sock = stack.enter_context(socket.socket(socket.AF_INET, sock_type))
                        sock.bind((client, port))
                        sockets[(proto, port)] = sock
                    phases[phase].append((iface, proto, client, port))
            rules, xtables, scope = policy_for(client, sources, phases)
            adds, removes = mutations(rules, xtables)
            exact_rules = "\n".join(f"iptables -t {t} -C {r} || exit 46" for t, r in xtables) + "\n"
            plan = journal.path.with_suffix(".t14-plan.json")
            policy = {"add": adds, "remove": removes, "phases": phases}
            publish(plan, json.dumps(policy, indent=2).encode())
            if interrupted:
                _, observation, _, before, previous_plan, _ = interrupted
                if json.loads(json.dumps(policy)) != previous_plan:
                    raise ControlError("The saved policy differs from the fixed test plan.")
                old = up(before)
                observed = {cmd: recovery._read(observation, cmd) for cmd in (*TABLES.values(), RULES)}
                overlay = owned_changes(before, observed, xtables, client, WAN2_DIRECT_RESOLVER, scope)
                stopped_with_lease(observation, before, reference, overlay, old, wan1, gateway)
            else:
                async with prechange(session, "T14", "Install the scoped T13 test policy", f"{ROLLBACK} Exact rules: {plan}", validate=up) as before:
                    old = up(before)
                    for cmd in adds:
                        (await session._operation(f"{guard}\n{cmd}", effect="write")).require()
                    await read_check(session, guard, checks + exact_rules)
                    observed = {cmd: await read_check(session, guard, cmd) for cmd in (*TABLES.values(), RULES)}
                    overlay = owned_changes(before, observed, xtables, client, WAN2_DIRECT_RESOLVER, scope)

            offline_ref = deepcopy(before)
            offline_ref["queries"][RULES]["output"] = "\n".join(
                row for row in normalized(recovery._read(before, RULES)).splitlines() if not row.startswith(("19012:", "19013:")))

            def with_policy_up(doc):
                return up(remove_overlay(doc, before, overlay))

            def with_policy_stopped(doc):
                stopped(remove_overlay(doc, offline_ref, overlay), reference, wan1, gateway)

            async def verify_path(label, dev):
                print(f"T14 live: {label} ({dev})", flush=True)
                return await measure(session, readers, guard, phases[label], sockets, sources, macs, client_mac,
                                     f"t14-{label}", DESTINATIONS[dev])

            if interrupted:
                path = interrupted[0].with_suffix(".t14-before.json")
                raw = json.loads(path.read_bytes())
                records = {(row["protocol"], int(row["source"].rsplit(":", 1)[-1])): row for row in raw["client"]}
                initial = {"evidence": str(path), "flows": verify_nat(phases["before"], records, raw["captures"],
                                                                           sources, macs, client_mac, WAN2_DIRECT_RESOLVER)}
            else:
                initial = await verify_path("before", "br_wan2")
            await require_local_management(session)
            # Keep the guard in place while temporarily removing the extra lookup,
            # which the DHCP callback's ownership validator correctly refuses.
            lookup = rules[1]
            extra_lookup = next(line for line in overlay[RULES] if line.startswith("19014:"))
            without_lookup = {**overlay, RULES: [line for line in overlay[RULES] if line != extra_lookup]}
            remove_lookup = f"ip rule del {lookup} || exit 46\n"
            add_lookup = f"ip rule add {lookup} || exit 46\n"
            validate_stop = with_policy_up
            if interrupted:
                validate_stop = lambda doc: stopped_with_lease(doc, before, reference, overlay, old, wan1, gateway)
            stop_plan = "Complete verified stale lease cleanup" if interrupted else "Stop reviewed WAN2 DHCP and its owned routes"
            async with prechange(session, "T14", stop_plan, ROLLBACK, validate=validate_stop) as pre_stop:
                sent_stop = interrupted[5] if interrupted else utc()
                print("T14 live: removing the WAN2 lease and taking table 102 offline.", flush=True)
                current_rules = normalized(recovery._read(pre_stop, RULES))
                precheck = checks + exact_rules + exact(f"{RULES} | {obs.BB} awk 'NF {{$1=$1; print}}'", current_rules)
                after_remove = "\n".join(line for line in current_rules.splitlines() if line != extra_lookup)
                without = exact(f"{RULES} | {obs.BB} awk 'NF {{$1=$1; print}}'", after_remove)
                no_proc = (f"[ ! -d /proc/{old['pid']} ] || exit 46\n" + exact(recovery.CLIENTS, "scan-complete")) if interrupted else ""
                output = await write_check(session, guard, precheck + remove_lookup + without + no_proc +
                                           f"{CANDIDATE} stop", timeout=30)
                if "WAN2 client stopped" not in output:
                    raise ControlError("WAN2 stop did not provide its expected result.")
                cold = await take("stopped-with-guard")
                stopped(remove_overlay(cold, offline_ref, without_lookup), reference, wan1, gateway)
                await write_check(session, guard, checks + exact(ROUTE102, "") + add_lookup)
                down = await take("post-stop")
                with_policy_stopped(down)
                await read_check(session, guard, checks + f"[ ! -d /proc/{old['pid']} ] || exit 46")
                route = await session._operation(f"{guard}\nip route get {WAN2_DIRECT_RESOLVER} from {client} iif {LAN}", effect="read")
                if route.rc == 0 or re.search(r"\bdev (?:nbif1|br_wan2)\b", route.output):
                    raise ControlError("The configured WAN2 client route did not fail closed with table 102 empty.")
                journal.event("t14_wan2_stopped", checkpoint=down["id"], rejected_route=route.output.strip())

            # Preserve a known negative test result and restore the authorized WAN2 service
            # after a fresh stopped-state checkpoint. Unknown writes or lost management still stop the run.
            failure = None
            try:
                blocked = await outage_probe(session, readers, guard, phases["outage"], sockets, client_mac)
            except ControlError as exc:
                blocked, failure = None, str(exc)
            control = await verify_path("wan1-control", "nbif1")
            await require_local_management(session)
            async with prechange(session, "T14", "Restart the reviewed WAN2 DHCP client once", ROLLBACK,
                                 validate=with_policy_stopped) as before_start:
                prior_log = recovery._read(before_start, DHCP_LOG)
                sent_start = utc()
                print("T14 live: restoring WAN2.", flush=True)
                await write_check(session, guard, checks + exact_rules + remove_lookup + f"{CANDIDATE} start", timeout=48)
                recovered_at = utc()
                base_restored = await take("post-start-with-guard")
                new_lease = up(remove_overlay(base_restored, before, without_lookup))
                await read_check(session, guard, checks + f"{CANDIDATE} status")
                await write_check(session, guard, checks + add_lookup)
                restored = await take("post-start")
                lease = with_policy_up(restored)
                if lease != new_lease:
                    raise ControlError("The restored lease changed while attaching the test lookup.")
                log = recovery._read(restored, DHCP_LOG)
                added = log.removeprefix(prior_log)
                if (lease["pid"] == old["pid"] or lease["generation"] == old["generation"] or not log.startswith(prior_log) or
                        any(field not in added for field in ("udhcpc: started", f"lease of {lease['address']} obtained", "WAN2 DHCP: bound"))):
                    raise ControlError("Restart did not prove a fresh WAN2 DHCP lease and generation.")

            final_flow = await verify_path("restored", "br_wan2")
            async with prechange(session, "T14", "Remove only T14 temporary policy and NAT", ROLLBACK, validate=with_policy_up):
                await read_check(session, guard, checks + exact_rules)
                for cmd in removes:
                    (await session._operation(f"{guard}\n{cmd}", effect="write")).require()
                await read_check(session, guard, checks + f"{CANDIDATE} status")
                for command in (*TABLES.values(), RULES):
                    if lines(await read_check(session, guard, command)) != lines(recovery._read(before, command)):
                        raise ControlError(f"Original state did not return for {command}.")
                if (await read_check(session, guard, forwarding_query())).strip() != forwarding:
                    raise ControlError("Forwarding sysctls changed during T14.")

            after = await take("post-test-cleanup")
            if up(after) != lease:
                raise ControlError("Recovered DHCP identity changed during cleanup.")
            pings = await source_bound_pings(session, after)
            await require_local_management(session)
            result = {"state": "failed-no-leak-check" if failure else "verified", "boot": boot, "client": client,
                      "wan1": str(wan1), "wan2": lease, "before": before["id"], "down": down["id"], "after": after["id"],
                      "restored": restored["id"], "initial": initial, "outage": blocked, "wan1_control": control,
                      "after_restore": final_flow, "route_rejection": route.output.strip(), "route_rejection_rc": route.rc,
                      "stop_utc": sent_stop, "start_utc": sent_start, "restored_utc": recovered_at,
                      "temporary_policy_removed": True, "pings": pings, "plan": str(plan), "journal": str(journal.path)}
            if failure:
                result["failure"] = failure
            path = journal.path.with_suffix(".t14-result.json")
            publish(path, json.dumps(result, indent=2).encode())
            if failure:
                raise ControlError(failure)
            journal.event("t14_verified", evidence=str(path))
            return result
    finally:
        await asyncio.gather(*(reader.close() for reader in readers.values()), return_exceptions=True)


async def finish_restored(session, reference_id, arguments):
    """Complete the measured run after stock status rejected the temporary lookup."""
    first_name, second_name, observation_id = arguments
    journal = session.journal
    for name in (first_name, second_name):
        if not re.fullmatch(r"\d{8}T\d{6}\.\d{6}Z-[a-f0-9]{8}\.jsonl", name):
            raise ControlError("Supply exact T14 journal basenames.")
    first, second = (journal.path.parent / name for name in (first_name, second_name))
    original_events, resumed_events = ([json.loads(line) for line in path.read_text(encoding="utf8").splitlines()]
                                       for path in (first, second))
    if (not original_events or not resumed_events or any(events[0].get("action") != "t14-no-failover" or
            events[-1].get("event") != "run_end" for events in (original_events, resumed_events)) or
            "foreign or duplicate RPDB rule" not in resumed_events[-1].get("reason", "")):
        raise ControlError("The cited runs do not match the known restored status rejection.")
    item = recovery._one([row for row in resume_state()["unverified_changes"] if row["journal"] == str(second) and
                          "reconciled_by" not in row and row["plan"] == "Restart the reviewed WAN2 DHCP client once"],
                         "known interrupted restart transaction")
    writes = [row for row in resumed_events if row.get("operation_id") == item["operation_id"] and
              row.get("effect") == "write" and row["event"] == "command_result"]
    if len(writes) != 2 or any(row["rc"] for row in writes):
        raise ControlError("The restart and test lookup did not both return a successful write result.")
    reference = read(reference_id)
    before = read(next(row["checkpoint_id"] for row in original_events if row["event"] == "change_verified"))
    boot, wan1, wan2, gateway = validate_routed_business(reference)
    guard = fdb_guard(reference, boot)
    sources = {"nbif1": str(wan1.ip), "br_wan2": str(wan2.ip)}
    macs = {name: recovery._read(reference, f"cat /sys/class/net/{name}/address") for name in INTERFACES}
    client = str(IPv4Address(session.local_ip))
    neighbor = await read_check(session, guard, f"ip neigh show to {client} dev {LAN}")
    client_mac = recovery._one(re.findall(r"\blladdr ([\da-f:]{17})\b", neighbor), "LAN client neighbor MAC")
    policy = json.loads(second.with_suffix(".t14-plan.json").read_bytes())
    phases = policy["phases"]
    if (set(phases) != {"before", "outage", "wan1-control", "restored"} or
            any(row[2] != client or not isinstance(row[3], int) or not 24000 <= row[3] < 32000
                for rows in phases.values() for row in rows)):
        raise ControlError("The saved T14 client sockets differ from this LAN session.")
    rules, xtables, scope = policy_for(client, sources, phases)
    adds, removes = mutations(rules, xtables)
    if adds != policy["add"] or removes != policy["remove"]:
        raise ControlError("The saved policy does not match the fixed T14 rule set.")
    current = read(observation_id)
    values = {key: recovery._read(current, key) for key in (*TABLES.values(), RULES)}
    overlay = owned_changes(before, values, xtables, client, WAN2_DIRECT_RESOLVER, scope)

    def restored(doc):
        return active(remove_overlay(doc, before, overlay), reference, wan1, gateway)

    new = restored(current)
    old = active(before, reference, wan1, gateway)
    post_docs = {doc["stage"]: doc for doc in (read(row["checkpoint_id"]) for row in resumed_events
                                              if row["event"] == "checkpoint_saved")}
    down = post_docs["post-stop"]
    without_lookup = {**overlay, RULES: [rule for rule in overlay[RULES] if not rule.startswith("19014:")]}
    if new != active(remove_overlay(post_docs["post-start-with-guard"], before, without_lookup), reference, wan1, gateway):
        raise ControlError("The live DHCP identity differs from the verified restart checkpoint.")
    if new["pid"] == old["pid"] or new["generation"] == old["generation"] or new["address"] != sources["br_wan2"]:
        raise ControlError("The live WAN2 lease is not the expected new generation.")
    paused = deepcopy(before)
    paused["queries"][RULES]["output"] = "\n".join(row for row in normalized(recovery._read(before, RULES)).splitlines()
                                                   if not row.startswith(("19012:", "19013:")))
    stopped(remove_overlay(down, paused, overlay), reference, wan1, gateway)
    outage_path = second.with_suffix(".t14-wan2-stopped.json")
    outage = json.loads(outage_path.read_bytes())
    counts = verify_absence(outage["captures"], phases["outage"], outage["outcomes"], client_mac)

    def previous(path, phase, resolver):
        bundle = json.loads(path.read_bytes())
        records = {(row["protocol"], int(row["source"].rsplit(":", 1)[-1])): row for row in bundle["client"]}
        evidence = verify_nat(phases[phase], records, bundle["captures"], sources, macs, client_mac, resolver)
        return {"evidence": str(path), "flows": evidence}

    initial = previous(first.with_suffix(".t14-before.json"), "before", WAN2_DIRECT_RESOLVER)
    control = previous(second.with_suffix(".t14-wan1-control.json"), "wan1-control", RESOLVER)
    await require_local_management(session)
    checks = shell_checks(pinned_candidates()) + f"{LAUNCH} status || exit 46\n"
    exact_rules = "\n".join(f"iptables -t {t} -C {r} || exit 46" for t, r in xtables) + "\n"
    await read_check(session, guard, checks + exact_rules)
    receipt = reconcile(item["operation_id"], current["id"], True,
                        disposition="verified_t14_restart_and_test_lookup_completed_before_stock_status_rejection")
    journal.event("t14_restart_reconciled", evidence=str(receipt), original_journal=second_name)

    readers = {name: Session(session.credentials, journal, session.timeout) for name in (LAN, *INTERFACES)}
    try:
        for reader in readers.values():
            await reader.connect()
            if reader.local_ip != client:
                raise ControlError("Capture session used a different LAN source.")
        with device_write_lock(journal.path.parent), ExitStack() as stack:
            sockets = {}
            for _, proto, _, port in phases["restored"]:
                kind = socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM
                sock = stack.enter_context(socket.socket(socket.AF_INET, kind))
                sock.bind((client, port))
                sockets[(proto, port)] = sock
            await read_check(session, guard, checks + exact_rules)
            final = await measure(session, readers, guard, phases["restored"], sockets, sources, macs, client_mac,
                                  "t14-restored", WAN2_DIRECT_RESOLVER)

            def validate_cleanup(doc):
                if restored(doc) != new:
                    raise ControlError("The restored DHCP identity changed before cleanup.")

            async with prechange(session, "T14", "Remove the verified temporary policy after measured recovery", ROLLBACK,
                                 validate=validate_cleanup):
                await read_check(session, guard, checks + exact_rules)
                for cmd in removes:
                    (await session._operation(f"{guard}\n{cmd}", effect="write")).require()
                await read_check(session, guard, checks + f"{CANDIDATE} status")
                if (await read_check(session, guard, forwarding_query())).strip().splitlines() != ["0", "1", "1", "1"]:
                    raise ControlError("The IPv4 forwarding controls changed.")
                for command in (*TABLES.values(), RULES):
                    if lines(await read_check(session, guard, command)) != lines(recovery._read(before, command)):
                        raise ControlError(f"Original rule listing did not return for {command}.")
            after = await capture(session, "T14", "post-test-cleanup", PLAN, ROLLBACK)
            if active(after, reference, wan1, gateway) != new:
                raise ControlError("The recovered WAN2 process or lease changed during cleanup.")
            await require_local_management(session)
            pings = await source_bound_pings(session, after)
            rejected = next(row["rejected_route"] for row in resumed_events if row["event"] == "t14_wan2_stopped")
            result = {"state": "verified", "boot": boot, "client": client, "client_mac": client_mac, "wan1": str(wan1),
                      "wan2": new, "before": before["id"], "down": down["id"], "after": after["id"], "initial": initial,
                      "outage": {"evidence": str(outage_path), "counts": counts, "outcomes": outage["outcomes"]},
                      "wan1_control": control, "after_restore": final, "route_rejection": rejected,
                      "restored": current["id"], "restored_utc": writes[0]["utc"], "temporary_policy_removed": True,
                      "pings": pings, "plan": str(second.with_suffix(".t14-plan.json")),
                      "initial_journal": str(first), "resumed_journal": str(second), "journal": str(journal.path)}
            output = journal.path.with_suffix(".t14-result.json")
            publish(output, json.dumps(result, indent=2).encode())
            journal.event("t14_verified", evidence=str(output))
            return result
    finally:
        await asyncio.gather(*(reader.close() for reader in readers.values()), return_exceptions=True)
