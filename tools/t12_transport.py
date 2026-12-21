"""Source-bound TCP and UDP tests with independent interface captures."""

import asyncio
import base64
from decimal import Decimal
import json
from pathlib import Path
import re
import secrets
import shlex

from checkpoint import capture, prechange, publish, read
import observations as obs
import recovery
from router_session import ControlError, ROOT, Session
from router_transfer import device_write_lock, digest, fingerprint, serve_file
from t09_firewall import LAUNCH, fdb_guard, pinned_candidates, read_counters, require_local_management, validate_routed_business
from t09_upstream import pcap_packets
from t10_migration import exact, read_check, shell_checks
from t11_lifecycle import active


RESOLVER = "1.1.1.1"
PORT = 53
PLAN = "Check TCP and UDP over each bound WAN IPv4, followed by four overlapping flows with both interface captures."
ROLLBACK = "Stop on unexpected results. Keep existing network settings and preserve any probe artifacts."
INTERFACES = ("nbif1", "br_wan2")


def binary_bytes(filename):
    path = Path(filename).resolve(strict=True)
    if not path.is_relative_to(ROOT) or not path.is_file():
        raise ControlError("Choose the local probe built under codexwork.")
    data = path.read_bytes()
    if not 52 <= len(data) <= 4 * 1024 * 1024 or data[:6] != b"\x7fELF\x01\x01" or data[18:20] != b"\x28\0":
        raise ControlError("The probe is not a bounded 32-bit little-endian ARM executable.")
    return data


def capture_filter(flows, resolver=RESOLVER, port=PORT):
    ports = " or ".join(f"({proto} and port {port})" for _, proto, _, port in flows)
    return f"ip and host {resolver} and port {port} and ({ports})"


async def capture_iface(session, guard, iface, flows, label, *, event_prefix="t12", resolver=RESOLVER, port=PORT):
    predicate = shlex.quote(capture_filter(flows, resolver, port))
    command = (f"{guard}\n{obs.BB} timeout -s INT -k 2 12 /usr/sbin/tcpdump -p -U -ni {iface} "
               f"-s 256 -w - {predicate} 2>/dev/null | /bin/base64")
    res = (await session._operation(command, timeout=17, payload=True, effect="read")).require()
    try:
        body = base64.b64decode("".join(res.output.split()), validate=True)
    except ValueError as exc:
        raise ControlError(f"Invalid capture transfer on {iface}.") from exc
    path = session.journal.path.with_suffix(f".{label}.{iface}.pcap")
    publish(path, body)
    _, sha = digest(body)
    session.journal.event(f"{event_prefix}_capture_saved", phase=label, interface=iface, evidence=str(path), sha256=sha)
    return {"file": str(path), "sha256": sha, "packets": list(pcap_packets(body, dns=True, dns_port=port))}


def verify_wire(batch, flows, captures, macs, *, resolver=RESOLVER, remote_port=PORT):
    if len(batch) != len(flows):
        raise ControlError("The test process did not return one result per socket.")
    by_socket = {(row["protocol"], row["local"]): row for row in batch}
    confirmed = []
    for iface, protocol, source, port in flows:
        local = f"{source}:{port}"
        row = by_socket.get((protocol, local), {})
        if row.get("error") or row.get("remote") != f"{resolver}:{remote_port}" or len(row.get("exchanges", ())) != 3:
            raise ControlError(f"Three application replies were not received over {iface} {protocol}: {row}")
        packets = {}
        for dev, cap in captures.items():
            out, incoming = [], []
            for pkt in cap["packets"]:
                if pkt["proto"] != protocol:
                    continue
                endpoints = (pkt["src"], pkt["sport"], pkt["dst"], pkt["dport"])
                if endpoints == (source, port, resolver, remote_port):
                    out.append(pkt)
                elif endpoints == (resolver, remote_port, source, port):
                    incoming.append(pkt)
            packets[dev] = (out, incoming)
        other = next(dev for dev in INTERFACES if dev != iface)
        if any(packets[other]):
            raise ControlError(f"Observed {protocol} flow {local} from {iface} on unexpected interface {other}.")
        out, incoming = packets[iface]
        if protocol == "tcp" and (not any((p["tcp_flags"] or 0) & 0x12 == 2 for p in out) or
                                  not any((p["tcp_flags"] or 0) & 0x12 == 0x12 for p in incoming)):
            raise ControlError(f"The TCP handshake was not captured in both directions on {iface}.")
        requests, replies = [], []
        for exchange in row["exchanges"]:
            ident = exchange["id"]
            sent = [p for p in out if p.get("dns_id") == ident and p.get("dns_reply") is False
                    and p["src_mac"] == macs[iface]]
            received = [p for p in incoming if p.get("dns_id") == ident and p.get("dns_reply") is True
                        and p["dst_mac"] == macs[iface]]
            if not sent or not received:
                raise ControlError(f"Missing DNS request or reply {ident} with the expected MAC on {iface}.")
            requests.append(Decimal(sent[0]["ts"]))
            replies.append(Decimal(received[0]["ts"]))
        confirmed.append({"interface": iface, "protocol": protocol, "source": local,
                          "first_request": str(min(requests)), "last_reply": str(max(replies)),
                          "dns_round_trips": len(requests), "peer_mac": incoming[0]["src_mac"]})
    overlap = min(Decimal(row["last_reply"]) for row in confirmed) - max(Decimal(row["first_request"]) for row in confirmed)
    if len(flows) > 2 and overlap <= 0:
        raise ControlError("The four on-wire flow windows did not overlap.")
    return confirmed, round(float(overlap) * 1000, 3)


async def run_phase(session, readers, label, flows, macs, guard, remote, *, resolver=RESOLVER, port=PORT):
    journal = session.journal
    journal.event("t12_phase_start", phase=label, endpoints=json.dumps(flows))
    tasks = {iface: asyncio.create_task(capture_iface(reader, guard, iface, flows, label, resolver=resolver, port=port))
             for iface, reader in zip(INTERFACES, readers, strict=True)}
    try:
        await asyncio.sleep(1.0)
        # Let the kernel select the route from the bound address.
        arguments = " ".join(shlex.quote(f"{proto}={source}:{local_port}") for _, proto, source, local_port in flows)
        call = f"{guard}\nGOMAXPROCS=2 {remote} {resolver}:{port} {arguments}"
        result = await session._operation(call, timeout=13, effect="read")
        values = await asyncio.gather(*tasks.values(), return_exceptions=True)
        for value in values:
            if isinstance(value, BaseException):
                raise value
        captures = dict(zip(tasks, values, strict=True))
        raw = {"phase": label, "program_output": result.output, "socket_flows": flows, "captures": captures}
        evidence = journal.path.with_suffix(f".{label}.json")
        publish(evidence, json.dumps(raw, indent=2).encode())
        result.require()
        matches, overlap = verify_wire([json.loads(line) for line in result.output.splitlines() if line.strip()],
                                       flows, captures, macs, resolver=resolver, remote_port=port)
        journal.event("t12_phase_pass", phase=label, evidence=str(evidence), flow_windows_ms=overlap)
        return {"phase": label, "evidence": str(evidence), "overlap_ms": overlap, "flows": matches,
                "captures": {dev: cap["file"] for dev, cap in captures.items()}}
    finally:
        await asyncio.gather(*tasks.values(), return_exceptions=True)


async def verify_transport(session, reference_id, filename):
    reference = read(reference_id)
    if (reference.get("experiment"), reference.get("stage")) != ("T11", "post-renew"):
        raise ControlError("Use the accepted T11 post-renew checkpoint.")
    body = binary_bytes(filename)
    expected = digest(body)
    data = pinned_candidates()
    boot, wan1, wan2, gateway = validate_routed_business(reference)
    guard = fdb_guard(reference, boot)
    journal = session.journal
    macs = {dev: recovery._read(reference, f"cat /sys/class/net/{dev}/address") for dev in INTERFACES}
    source_ips = dict(zip(INTERFACES, (str(wan1.ip), str(wan2.ip)), strict=True))
    stage = "/tmp/.nx1t-t12-" + secrets.token_hex(10)
    remote = stage + "/dns-transport-probe"
    checks = shell_checks(data) + f"{LAUNCH} status || exit 46\n"
    routes = {}
    for dev, ip in source_ips.items():
        query = f"ip route get {RESOLVER} from {ip}"
        route = (await read_check(session, guard, query)).strip()
        if recovery._bound_gateway(route, dev, ip) != gateway:
            raise ControlError(f"The source route for {ip} does not select the verified gateway.")
        routes[dev] = route

    def require_running(doc):
        lease = active(doc, reference, wan1, gateway)
        if lease["address"] != source_ips["br_wan2"]:
            raise ControlError("The WAN2 source address changed during the transport test.")
        return lease

    readers = [Session(session.credentials, journal, session.timeout) for _ in INTERFACES]
    try:
        with device_write_lock(journal.path.parent):
            async with prechange(session, "T12", PLAN, ROLLBACK, validate=require_running) as before:
                lease = require_running(before)
                await require_local_management(session)
                await read_check(session, guard, checks + f"[ ! -e {stage} ] && [ ! -L {stage} ]")
                (await session._operation(f"{guard}\numask 077\nmkdir -m 700 {stage}", effect="write")).require()
                with serve_file(session.local_ip, body, journal) as url:
                    (await session._operation(f"{guard}\numask 077\nwget -O {remote} {url}", effect="write")).require()
                if await fingerprint(session, remote, obs.BB + " ") != expected:
                    raise ControlError("Probe upload failed SHA256 or size checks.")
                (await session._operation(f"{guard}\nchmod 700 {remote}", effect="write")).require()
                journal.event("t12_probe_verified", remote=remote, size=expected[0], sha256=expected[1])

            for reader in readers:
                await reader.connect()
                if reader.local_ip != session.local_ip:
                    raise ControlError("Capture and test sessions use different management paths.")
            flow_ports = iter(secrets.SystemRandom().sample(range(24000, 30000, 4), 8))
            phases = (("wan1-only", ("nbif1",)), ("wan2-only", ("br_wan2",)), ("parallel", INTERFACES))
            runs = []
            counters_start = await read_counters(session, guard, "t12-before")
            for label, selected in phases:
                flows = [(dev, proto, source_ips[dev], next(flow_ports)) for dev in selected for proto in ("tcp", "udp")]
                print(f"T12 live: {label}", flush=True)
                runs.append(await run_phase(session, readers, label, flows, macs, guard, remote))
                await read_check(session, guard, checks)
            counters_end = await read_counters(session, guard, "t12-after")
            await require_local_management(session)
            async with prechange(session, "T12", "Remove only the verified temporary TCP/UDP probe", ROLLBACK,
                                 validate=require_running) as after:
                if require_running(after) != lease:
                    raise ControlError("Candidate DHCP ownership changed during transport verification.")
                if await fingerprint(session, remote, obs.BB + " ") != expected:
                    raise ControlError("The temporary probe changed; preserve it for review.")
                (await session._operation(f"{guard}\nrm {remote} && rmdir {stage}", effect="write")).require()
                await read_check(session, guard, f"[ ! -e {stage} ] && [ ! -L {stage} ]")
            outcome = {"state": "verified", "boot": boot, "before": before["id"], "after": after["id"],
                       "resolver": f"{RESOLVER}:{PORT}", "routes": routes, "gateway": str(gateway),
                       "source_ips": source_ips, "runs": runs, "probe_sha256": expected[1],
                       "temporary_probe_removed": True, "counters_before": counters_start,
                       "counters_after": counters_end, "journal": str(journal.path)}
            evidence = journal.path.with_suffix(".t12-result.json")
            publish(evidence, json.dumps(outcome, indent=2).encode())
            journal.event("t12_transport_verified", evidence=str(evidence))
            return outcome
    finally:
        await asyncio.gather(*(reader.close() for reader in readers), return_exceptions=True)
