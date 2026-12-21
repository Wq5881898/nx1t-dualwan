"""Verify real LAN-client forwarding, NAT, and symmetric return on the NX1-T."""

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

from checkpoint import capture, prechange, publish, read
from live_acceptance import source_bound_pings
import observations as obs
import recovery
from router_session import ControlError, Session
from router_transfer import device_write_lock
from t09_firewall import LAUNCH, fdb_guard, packet_count, pinned_candidates, require_local_management, validate_routed_business
from t10_migration import RULES, exact, normalized, read_check, shell_checks
from t11_lifecycle import active
from t12_transport import INTERFACES, PORT, RESOLVER, capture_iface


LAN = "br0"
WAN1_MARK = "0xb"
WAN2_MARK = "0x200/0x200"
WAN2_DIRECT_RESOLVER = "1.0.0.1"
TABLES = {"mangle": "iptables -t mangle -S", "nat": "iptables -t nat -S"}
QUESTION = b"\x07example\x03com\x00\x00\x01\x00\x01"
PLAN = "T13: apply exact test-flow LAN marks and WAN2 NAT, test both paths, then remove the temporary rules."
ROLLBACK = "Restore only the individually verified T13 rules in reverse order. Uncertain writes require observation first."


def lines(value):
    return [line.rstrip() for line in value.splitlines() if line.strip()]


def forwarding_query():
    files = " ".join(f"/proc/sys/net/ipv4/conf/{iface}/forwarding" for iface in (LAN, *INTERFACES))
    return f"cat /proc/sys/net/ipv4/ip_forward {files}"


def test_commands(client, source_ips, flows, destinations, direct):
    scope = f"from {client}/32 to {destinations['br_wan2']}/32"
    if not direct:
        scope += f" iif {LAN} fwmark {WAN2_MARK}"
    routes = [f"pref 19015 {scope} prohibit", f"pref 19014 {scope} lookup 102"]
    rules, marks = [], []
    for iface, proto, _, port in flows:
        destination = destinations[iface]
        base = f"-s {client}/32 -d {destination}/32"
        match = f"-p {proto} --sport {port} --dport {PORT}"
        if iface == "br_wan2":
            nat_mark = "" if direct else f" -m mark --mark {WAN2_MARK}"
            rules.append(("nat", f"POSTROUTING -o {iface} {base} {match}{nat_mark} -j MASQUERADE"))
            if direct:
                continue
        else:
            # Skip offload only for the selected WAN1 test flows, so both directions are observable.
            rules.append(("mangle", f"POSTROUTING -o {iface} {base} {match} -j FFESKIP --set-ffeskip 1"))
            rules.append(("mangle", f"PREROUTING -i {iface} -s {destination}/32 -d {source_ips[iface]}/32 "
                                    f"-p {proto} --sport {PORT} --dport {port} -j FFESKIP --set-ffeskip 1"))
        mark = WAN1_MARK if iface == "nbif1" else WAN2_MARK
        marks.append(("mangle", f"PREROUTING -i {LAN} {base} {match} -j MARK --set-xmark {mark}"))
    return routes, [*rules, *marks], scope.replace(f"{client}/32", client).replace(f"{destinations['br_wan2']}/32", destinations["br_wan2"])


def owned_changes(before, observed, rules, client, resolver, scope):
    additions = {}
    for table, key in TABLES.items():
        baseline = lines(recovery._read(before, key))
        live = lines(observed[key])
        projected = [line for line in live if line in baseline]
        extra = [line for line in live if line not in baseline]
        if projected != baseline or len(extra) != sum(name == table for name, _ in rules) or len(set(extra)) != len(extra):
            raise ControlError(f"Unexpected {table} change outside the isolated test rules.")
        additions[key] = extra
    raw = normalized(observed[RULES]).splitlines()
    selected = [line for line in raw if re.match(r"1901[45]:", line)]
    if [line for line in raw if line not in selected] != normalized(recovery._read(before, RULES)).splitlines():
        raise ControlError("A pre-existing RPDB rule changed during the experiment.")
    actual = [sorted(line.replace(f"{client}/32", client).replace(f"{resolver}/32", resolver).split()) for line in selected]
    wanted = [sorted(f"19014: {scope} lookup 102".split()), sorted(f"19015: {scope} prohibit".split())]
    if actual != wanted:
        raise ControlError(f"Temporary rules are missing or unexpectedly scoped: {selected}")
    additions[RULES] = selected
    return additions


def remove_overlay(doc, before, additions):
    clean = deepcopy(doc)
    for key, extra in additions.items():
        original = normalized(recovery._read(before, key)).splitlines() if key == RULES else lines(recovery._read(before, key))
        current = normalized(recovery._read(doc, key)).splitlines() if key == RULES else lines(recovery._read(doc, key))
        if [line for line in current if line in extra] != extra or [line for line in current if line not in extra] != original:
            raise ControlError(f"Cannot prove exact ownership of the live test changes in {key}.")
        clean["queries"][key]["output"] = "\n".join(original)
    return clean


def receive_exact(sock, length):
    result = bytearray()
    while len(result) < length:
        chunk = sock.recv(length - len(result))
        if not chunk:
            raise ControlError("Early TCP EOF in DNS reply.")
        result.extend(chunk)
    return bytes(result)


def client_probe(sock, proto, bound, resolver):
    peer = (resolver, PORT)
    sock.settimeout(2.4)
    sock.connect(peer)
    if sock.getsockname() != bound:
        raise ControlError("The actual LAN socket source differs from the reserved client address and port.")
    replies = []
    for turn in range(3):
        ident = bound[1] + turn
        query = struct.pack("!6H", ident, 0x0100, 1, 0, 0, 0) + QUESTION
        sent = time.monotonic()
        if proto == "tcp":
            sock.sendall(struct.pack("!H", len(query)) + query)
            reply = receive_exact(sock, struct.unpack("!H", receive_exact(sock, 2))[0])
        else:
            sock.sendall(query)
            reply = sock.recv(4096)
        arrived = time.monotonic()
        if len(reply) < len(query) or reply[12:len(query)] != QUESTION:
            raise ControlError("Malformed DNS application reply to the real LAN client.")
        reply_id, flags, questions, answers = struct.unpack_from("!4H", reply)
        if reply_id != ident or flags & 0x820F != 0x8000 or questions != 1 or not answers:
            raise ControlError(f"Unexpected DNS reply for query {ident}.")
        replies.append({"id": ident, "answers": answers, "round_trip_ms": round((arrived-sent)*1000, 3)})
    return {"protocol": proto, "source": f"{bound[0]}:{bound[1]}", "replies": replies}


def verify_nat(flows, records, captures, source_ips, macs, client_mac, resolver):
    result = []
    for iface, proto, client, port in flows:
        response = records[(proto, port)]
        outgoing = (client, port, resolver, PORT)
        translated = (source_ips[iface], port, resolver, PORT)
        other = next(dev for dev in INTERFACES if dev != iface)

        def flow_packets(dev, endpoint, *, reverse=False):
            expected = (*endpoint[2:], *endpoint[:2]) if reverse else endpoint
            return [p for p in captures[dev]["packets"] if p["proto"] == proto and
                    (p["src"], p["sport"], p["dst"], p["dport"]) == expected]

        if any(p["proto"] == proto and port in (p["sport"], p["dport"]) for p in captures[other]["packets"]):
            raise ControlError(f"Flow {client}:{port} was observed on unexpected WAN interface {other}.")
        lan_out = flow_packets(LAN, outgoing)
        wan_out = flow_packets(iface, translated)
        wan_in = flow_packets(iface, translated, reverse=True)
        lan_in = flow_packets(LAN, outgoing, reverse=True)
        for reply in response["replies"]:
            ident = reply["id"]
            legs = [(lan_out, False, "src_mac", client_mac), (wan_out, False, "src_mac", macs[iface]),
                    (wan_in, True, "dst_mac", macs[iface]), (lan_in, True, "dst_mac", client_mac)]
            if any(not any(p.get("dns_id") == ident and p.get("dns_reply") is reverse and p[mac_field] == mac
                           for p in packets) for packets, reverse, mac_field, mac in legs):
                raise ControlError(f"DNS ID {ident} did not verify all four LAN/NAT/return packet legs on {iface}.")
        result.append({"interface": iface, "protocol": proto, "client": f"{client}:{port}",
                       "after_snat": f"{source_ips[iface]}:{port}", "dns_round_trips": len(response["replies"])})
    return result


async def measure(session, readers, guard, flows, sockets, source_ips, macs, client_mac, label, resolver):
    tasks = {iface: asyncio.create_task(capture_iface(reader, guard, iface, flows, label, event_prefix="t13", resolver=resolver))
             for iface, reader in readers.items()}
    sessions = {}
    try:
        await asyncio.sleep(1.0)
        if any(task.done() for task in tasks.values()):
            raise ControlError("A LAN/WAN capture ended before the client probes started.")
        sessions = {(proto, port): asyncio.create_task(asyncio.to_thread(
            client_probe, sockets[(proto, port)], proto, (client, port), resolver)) for _, proto, client, port in flows}
        captures = await asyncio.gather(*tasks.values(), return_exceptions=True)
        outputs = await asyncio.gather(*sessions.values(), return_exceptions=True)
        error = next((x for x in [*captures, *outputs] if isinstance(x, BaseException)), None)
        if error:
            raise ControlError(f"{label} capture or client traffic failed: {error}") from error
        evidence = dict(zip(tasks, captures, strict=True))
        records = dict(zip(sessions, outputs, strict=True))
        path = session.journal.path.with_suffix(f".{label}.json")
        publish(path, json.dumps({"captures": evidence, "client": outputs}, indent=2).encode())
        result = verify_nat(flows, records, evidence, source_ips, macs, client_mac, resolver)
        session.journal.event("t13_path_verified", phase=label, evidence=str(path), proof=json.dumps(result))
        return {"phase": label, "flows": result, "evidence": str(path), "captures": {k: v["file"] for k, v in evidence.items()}}
    finally:
        await asyncio.gather(*tasks.values(), *sessions.values(), return_exceptions=True)


async def verify_lan_nat(session, reference_id, *, apply, direct=True):
    reference = read(reference_id)
    if (reference.get("experiment"), reference.get("stage")) != ("T12", "pre-change"):
        raise ControlError("Use the hardware-accepted T12 final checkpoint.")
    boot, wan1, wan2, gateway = validate_routed_business(reference)
    guard = fdb_guard(reference, boot)
    data = pinned_candidates()
    checks = shell_checks(data) + f"{LAUNCH} status || exit 46\n"
    journal = session.journal
    client = str(IPv4Address(session.local_ip))
    if IPv4Address(client) not in recovery._ip(reference, LAN).network or client == str(recovery._ip(reference, LAN).ip):
        raise ControlError("The test client is not on the actual NX1-T LAN subnet.")
    source_ips = {"nbif1": str(wan1.ip), "br_wan2": str(wan2.ip)}
    destinations = {"nbif1": RESOLVER, "br_wan2": WAN2_DIRECT_RESOLVER if direct else RESOLVER}
    macs = {dev: recovery._read(reference, f"cat /sys/class/net/{dev}/address") for dev in INTERFACES}
    neighbor = await read_check(session, guard, f"ip neigh show to {client} dev {LAN}")
    matches = re.findall(r"\blladdr ([0-9a-f:]{17})\b", neighbor)
    client_mac = recovery._one(matches, "LAN client neighbor MAC")
    forwarding = (await read_check(session, guard, forwarding_query())).strip()
    if forwarding != "0\n1\n1\n1":
        raise ControlError("Global/interface forwarding settings differ from the verified test plan.")
    await require_local_management(session)
    await read_check(session, guard, checks)

    def original(doc):
        candidate = active(doc, reference, wan1, gateway)
        if candidate["address"] != source_ips["br_wan2"] or re.search(r"(?m)^1901[45]:", recovery._read(doc, RULES)):
            raise ControlError("WAN2 address changed or a test priority is occupied.")
        return candidate

    if not apply:
        baseline = await capture(session, "T13", "read-only-plan", PLAN, ROLLBACK)
        original(baseline)
        return {"state": "ready", "client": client, "client_mac": client_mac, "checkpoint": baseline["id"]}

    readers = {dev: Session(session.credentials, journal, session.timeout) for dev in (LAN, *INTERFACES)}
    try:
        for reader in readers.values():
            await reader.connect()
            if reader.local_ip != client:
                raise ControlError("Capture connection did not use the planned LAN source.")
        with device_write_lock(journal.path.parent), ExitStack() as stack:
            sockets, flows = {}, []
            available = iter(secrets.SystemRandom().sample(range(24000, 32000, 4), 4))
            for iface in INTERFACES:
                for proto, kind in (("tcp", socket.SOCK_STREAM), ("udp", socket.SOCK_DGRAM)):
                    port = next(available)
                    sock = stack.enter_context(socket.socket(socket.AF_INET, kind))
                    sock.bind((client, port))
                    sockets[(proto, port)] = sock
                    flows.append((iface, proto, client, port))
            rules, xtables, scope = test_commands(client, source_ips, flows, destinations, direct)
            adds = [*(f"ip rule add {rule}" for rule in rules), *(f"iptables -t {t} -A {r}" for t, r in xtables)]
            deletes = [*(f"iptables -t {t} -D {r}" for t, r in reversed(xtables)),
                       *(f"ip rule del {rule}" for rule in reversed(rules))]
            spec = journal.path.with_suffix(".t13-plan.json")
            publish(spec, json.dumps({"flows": flows, "add": adds, "remove": deletes, "source_ips": source_ips,
                                      "destinations": destinations, "direct": direct}, indent=2).encode())
            rule_checks = "\n".join(f"iptables -t {t} -C {r} || exit 46" for t, r in xtables)

            async with prechange(session, "T13", PLAN, ROLLBACK + f" Exact rules are in {spec}.", validate=original) as before:
                lease = original(before)
                for cmd in adds:
                    (await session._operation(f"{guard}\n{cmd}", effect="write")).require()
                await read_check(session, guard, checks + rule_checks)
                observed = {cmd: await read_check(session, guard, cmd) for cmd in (*TABLES.values(), RULES)}
                overlay = owned_changes(before, observed, xtables, client, destinations["br_wan2"], scope)
                routes = {}
                for iface, mark in zip(INTERFACES, (WAN1_MARK, WAN2_MARK.split("/")[0]), strict=True):
                    destination = destinations[iface]
                    use_mark = "" if direct and iface == "br_wan2" else f" mark {mark}"
                    route = (await read_check(session, guard, f"ip route get {destination} from {client} iif {LAN}{use_mark}")).strip()
                    prefix = f"{destination} from {client} via {gateway} dev {iface} "
                    if not (route.splitlines()[0].strip() + " ").startswith(prefix):
                        raise ControlError(f"The intended client route did not select {iface}.")
                    ret = (await read_check(session, guard, f"ip route get {client} from {destination} iif {iface}")).strip()
                    if not re.search(r"\bdev br0\b", ret):
                        raise ControlError(f"Reverse route from {iface} did not select the LAN.")
                    routes[iface] = {"forward": route, "return": ret}

            async def counters():
                queries = {"wan1_nat": "iptables -t nat -nvxL wansrcnat", "nat": "iptables -t nat -nvxL POSTROUTING",
                           "wan2_forward": "iptables -t filter -nvxL NXW2_FWD4_1",
                           "skip": "iptables -t mangle -nvxL NXW2_SKIP_1"}
                return {key: await read_check(session, guard, cmd) for key, cmd in queries.items()}

            first = await counters()
            runs = []
            failure = None
            try:
                for iface in INTERFACES:
                    print(f"T13 live: {iface}, LAN client {client}.", flush=True)
                    runs.append(await measure(session, readers, guard, [f for f in flows if f[0] == iface],
                                              sockets, source_ips, macs, client_mac, f"t13-{iface}", destinations[iface]))
            except ControlError as exc:
                # A known traffic failure does not prevent undoing only our verified test configuration.
                failure = exc
            last = await counters()
            await require_local_management(session)

            def changed(doc):
                if original(remove_overlay(doc, before, overlay)) != lease:
                    raise ControlError("DHCP owner or lease changed; preserve the test configuration for review.")

            async with prechange(session, "T13", "Remove the exact temporary LAN routing and NAT test rules", ROLLBACK,
                                 validate=changed) as deployed:
                await read_check(session, guard, checks + rule_checks)
                for cmd in deletes:
                    (await session._operation(f"{guard}\n{cmd}", effect="write")).require()
                await read_check(session, guard, checks)
                for cmd in (*TABLES.values(), RULES):
                    after_rules = await read_check(session, guard, cmd)
                    if lines(after_rules) != lines(recovery._read(before, cmd)):
                        raise ControlError(f"Pre-test configuration did not return: {cmd}.")
                if (await read_check(session, guard, forwarding_query())).strip() != forwarding:
                    raise ControlError("IP forwarding controls changed during the test.")

            after = await capture(session, "T13", "post-test-cleanup", PLAN, ROLLBACK)
            if original(after) != lease:
                raise ControlError("Post-test state does not match the verified lease and owner.")
            pings = await source_bound_pings(session, after)
            delta = {key: packet_count(last[name], target, qualifier=qualifier) - packet_count(first[name], target, qualifier=qualifier)
                     for key, name, target, qualifier in (
                         ("wan1_oem_masquerade", "wan1_nat", "MASQUERADE", "nbif1"),
                         ("wan2_forward_return", "wan2_forward", "RETURN", "state ESTABLISHED"),
                         ("wan2_ffeskip", "skip", "FFESKIP", ""),
                     )}
            for iface, proto, _, port in flows:
                if iface == "br_wan2":
                    qualifier = f"{proto} spt:{port} dpt:{PORT}"
                    delta[f"wan2_masquerade_{proto}"] = packet_count(last["nat"], "MASQUERADE", qualifier=qualifier)
            outcome = {"state": "verified" if not failure else "probe-failed", "client": client, "client_mac": client_mac,
                       "boot": boot, "before": before["id"], "with_rules": deployed["id"], "after": after["id"],
                       "routes": routes, "resolvers": destinations, "direct_policy": direct,
                       "runs": runs, "counter_deltas": delta, "dual_wan": pings,
                       "temporary_rules_removed": True, "plan": str(spec), "journal": str(journal.path)}
            if failure:
                outcome["failure"] = str(failure)
            path = journal.path.with_suffix(".t13-result.json")
            publish(path, json.dumps(outcome, indent=2).encode())
            if failure:
                raise failure
            journal.event("t13_lan_nat_verified", evidence=str(path))
            return outcome
    finally:
        await asyncio.gather(*(reader.close() for reader in readers.values()), return_exceptions=True)
