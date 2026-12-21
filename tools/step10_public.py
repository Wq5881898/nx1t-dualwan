"""Check the existing WANs across an operator-controlled Modem bridge window."""

import argparse
import asyncio
import base64
import ipaddress
import json
import os
import re
import secrets
import shlex
import socket
import struct
import sys
import time
from contextlib import asynccontextmanager
from urllib.request import ProxyHandler, build_opener

import observations as obs
import recovery
from checkpoint import capture, prechange, publish, read, resume_state
from live_acceptance import source_bound_pings
from router_session import ControlError, Credentials, Journal, ROOT, Session
from router_transfer import device_write_lock, digest, fingerprint, serve_file
from t09_firewall import LAUNCH, fdb_guard, pinned_candidates, read_counters, require_local_management, validate_routed_business
from t09_upstream import PORTS, pcap_packets, require_arrival
from t10_migration import shell_checks
from t12_transport import INTERFACES, binary_bytes, run_phase


EXTERNAL_HOST = os.environ.get("NX1T_PUBLIC_TEST_SSH", "")
EXTERNAL_IP = os.environ.get("NX1T_PUBLIC_TEST_IPV4", "")
PROBE_PATH = ROOT / ".t12-build" / "dns-transport-probe-arm"
PROBE_SHA = "bb9ae34fdb887e94c3cb8d3a44d8c8a197c648c19c27ff657201de228be2cb17"
REMOTE_PROBE = "/tmp/nx1t-step10-dns-probe"
WAN1_RULE = "-A INPUT -i nbif1 -p tcp -m tcp --dport 23 -j DROP"
PLAN = "Validate two public IPv4 leases, bound TCP/UDP paths and independent WAN2 inbound drops."
ROLLBACK = "Operator disables Bridge Mode using the Modem management page. Preserve WAN2 defense and verify routed LAN/WAN recovery."
QUERY = bytes.fromhex("09a301000001000000000000076578616d706c6503636f6d0000010001")
MANAGEMENT_PORTS = (*PORTS, ("udp", 3517))

# Only the literal validation query from the expected addresses receives a reply.
# No recursive resolver or permanent server configuration is used.
RESPONDER = r'''
import json, signal, socket, socketserver, struct, sys, threading

host, allowed = json.loads(sys.argv[1])
question = bytes.fromhex('076578616d706c6503636f6d0000010001')

def answer(query, peer, proto):
    if peer[0] not in allowed or len(query) != 12 + len(question) or query[2:] != bytes.fromhex('01000001000000000000') + question:
        return b''
    print(json.dumps({'protocol': proto, 'source': peer[0], 'port': peer[1], 'id': int.from_bytes(query[:2], 'big')}), flush=True)
    return query[:2] + bytes.fromhex('81800001000100000000') + question + bytes.fromhex('c00c00010001000000000004c000020a')

class TCPHandler(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(2)
        for _ in range(3):
            try:
                header = self.rfile.read(2)
                if not header or struct.unpack('!H', header)[0] != 12 + len(question):
                    return
                reply = answer(self.rfile.read(12 + len(question)), self.client_address, 'tcp')
                if not reply:
                    return
                self.wfile.write(struct.pack('!H', len(reply)) + reply)
            except (OSError, struct.error):
                return

class UDPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        request, sock = self.request
        reply = answer(request, self.client_address, 'udp')
        if reply:
            sock.sendto(reply, self.client_address)

with socketserver.ThreadingTCPServer((host, 0), TCPHandler) as tcp:
    tcp.daemon_threads = True
    port = tcp.server_address[1]
    with socketserver.UDPServer((host, port), UDPHandler) as udp:
        threading.Thread(target=tcp.serve_forever, daemon=True).start()
        threading.Thread(target=udp.serve_forever, daemon=True).start()
        print(json.dumps({'host': host, 'port': port}), flush=True)
        # A live SSH controller may close early. Hard expiry is 75 seconds.
        signal.alarm(75)
        sys.stdin.readline()
'''

INGRESS = r'''
import concurrent.futures, json, socket, sys

source, wan1, wan2, ports, query = json.loads(sys.argv[1])
flows = []
for target, protocol, port in [(target, p, n) for target in (wan1, wan2) for p, n in ports]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM if protocol == 'tcp' else socket.SOCK_DGRAM)
    sock.settimeout(2)
    sock.bind((source, 0))
    flows.append((target, protocol, port, sock))
print(json.dumps([[target, p, d, sock.getsockname()[1]] for target, p, d, sock in flows]), flush=True)
if sys.stdin.readline().strip() != 'go':
    sys.exit('Capture is not armed')

def probe(flow):
    target, protocol, port, sock = flow
    result = {'target': target, 'proto': protocol, 'port': port, 'sport': sock.getsockname()[1]}
    try:
        with sock:
            sock.connect((target, port))
            if protocol == 'udp':
                sock.send(bytes.fromhex(query) if port == 53 else b'')
                sock.recv(512)
            result['outcome'] = 'response'
    except TimeoutError:
        result['outcome'] = 'timeout'
    except OSError as exc:
        result.update(outcome='socket_error', errno=exc.errno)
    return result

with concurrent.futures.ThreadPoolExecutor(max_workers=len(flows)) as pool:
    for result in pool.map(probe, flows):
        print(json.dumps(result), flush=True)
'''


async def external(script, arguments):
    command = f"python3 -u -c {shlex.quote(script)} {shlex.quote(json.dumps(arguments))}"
    return await asyncio.create_subprocess_exec(
        "ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=6",
        "-o", "ConnectionAttempts=1", EXTERNAL_HOST, command, stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
    )


async def start_line(proc):
    line = await asyncio.wait_for(proc.stdout.readline(), timeout=10)
    if not line:
        reason = (await proc.stderr.read()).decode().strip()
        raise ControlError(f"Independent probe could not start: {reason}")
    return json.loads(line)


@asynccontextmanager
async def external_responder(sources):
    proc = await external(RESPONDER, [EXTERNAL_IP, sources])
    try:
        endpoint = await start_line(proc)
        if endpoint["host"] != EXTERNAL_IP or not 1024 <= endpoint["port"] <= 65535:
            raise ControlError("Independent responder returned an unexpected endpoint.")
        yield endpoint["port"], proc
    finally:
        if proc.returncode is None:
            proc.stdin.close()
            try:
                await asyncio.wait_for(proc.wait(), timeout=4)
            except TimeoutError:
                proc.kill()
                await proc.wait()


def baseline_handshake(port):
    address = (EXTERNAL_IP, port)
    with socket.create_connection(address, timeout=3) as tcp:
        tcp.sendall(struct.pack("!H", len(QUERY)) + QUERY)
        with tcp.makefile("rb") as stream:
            size = struct.unpack("!H", stream.read(2))[0]
            tcp_reply = stream.read(size)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.settimeout(3)
        udp.connect(address)
        udp.send(QUERY)
        udp_reply = udp.recv(512)
    if any(reply[:4] != QUERY[:2] + b"\x81\x80" for reply in (tcp_reply, udp_reply)):
        raise ControlError("Independent baseline handshake returned an unexpected reply.")


async def external_check(journal):
    opener = build_opener(ProxyHandler({}))
    with opener.open("https://www.cloudflare.com/cdn-cgi/trace", timeout=5) as reply:
        trace = dict(line.split("=", 1) for line in reply.read().decode().splitlines() if "=" in line)
    source = str(ipaddress.IPv4Address(trace["ip"]))
    if source == EXTERNAL_IP:
        raise ControlError("The Modem LAN and test server selected the same public source.")
    async with external_responder([source]) as (port, proc):
        await asyncio.to_thread(baseline_handshake, port)
        lines, _ = await asyncio.wait_for(proc.communicate(b"done\n"), timeout=5)
        events = [json.loads(line) for line in lines.splitlines()]
    if {row["protocol"] for row in events if row["source"] == source} != {"tcp", "udp"}:
        raise ControlError("Independent server did not observe both direct protocol exchanges.")
    journal.event("step10_external_ready", host=EXTERNAL_HOST, address=EXTERNAL_IP, observed=events)
    print(json.dumps({"endpoint": EXTERNAL_IP, "events": events}), flush=True)


def probe_binary():
    body = binary_bytes(PROBE_PATH)
    if digest(body)[1] != PROBE_SHA:
        raise ControlError("The ARM probe does not match the T12 acceptance hash.")
    return body


async def stage_probe(session):
    body = probe_binary()
    expected = digest(body)
    async with prechange(session, "T15", "Stage the previously validated ARM probe in /tmp", ROLLBACK) as before:
        boot, *_ = validate_routed_business(before)
        guard = fdb_guard(before, boot)
        (await session._operation(f"{guard}\n[ ! -e {REMOTE_PROBE} ] && [ ! -L {REMOTE_PROBE} ]", effect="read")).require()
        with serve_file(session.local_ip, body, session.journal) as url:
            command = (f"{guard}\nset -C\numask 077\n: > {REMOTE_PROBE} || exit 46\n"
                       f"wget -O {REMOTE_PROBE} {shlex.quote(url)}")
            (await session._operation(command, effect="write", timeout=20)).require()
        if await fingerprint(session, REMOTE_PROBE, obs.BB + " ") != expected:
            raise ControlError("Staged probe failed hash verification.")
        (await session._operation(f"{guard}\nchmod 700 {REMOTE_PROBE}", effect="write")).require()
    session.journal.event("step10_probe_ready", remote=REMOTE_PROBE, sha256=PROBE_SHA, size=expected[0])
    print(f"Temporary verified probe ready at {REMOTE_PROBE}", flush=True)


def require_private_ipv6(addresses, routes):
    for candidate in re.findall(r"(?m)^\s*inet6 ([0-9a-fA-F:]+)/\d+\b", addresses):
        ip = ipaddress.IPv6Address(candidate)
        if ip.is_global and not ip.is_multicast:
            raise ControlError(f"Unexpected global IPv6 address {ip}. Restore route mode.")
    if re.search(r"(?m)^\s*default(?:\s|$)", routes):
        raise ControlError("An IPv6 default route is present. Restore route mode.")


def public_addresses(doc, ref):
    if not doc["complete"] or recovery._boot(doc) != recovery._boot(ref):
        raise ControlError("Public checkpoint incomplete or router boot changed.")
    sources = {dev: recovery._ip(doc, dev).ip for dev in INTERFACES}
    if any(not ip.is_global or ip.is_multicast for ip in sources.values()) or len(set(sources.values())) != 2:
        raise ControlError(f"Two distinct global IPv4 leases not verified: {sources}.")
    require_private_ipv6(recovery._read(doc, "ip -6 addr show"), recovery._read(doc, "ip -6 route show table all"))
    for dev, ip in sources.items():
        recovery._bound_path(doc, dev, ip)
    if WAN1_RULE not in recovery._read(doc, "iptables -t filter -S").splitlines():
        raise ControlError("Scoped WAN1 TCP 23 protection is missing.")
    lease = recovery._read(doc, f"cat {obs.CANDIDATE_DIR}/lease.state")
    table = recovery._read(doc, "ip route show table 102")
    rules = recovery._read(doc, "ip rule show")
    if (not re.search(rf"(?<![\d.]){re.escape(str(sources['br_wan2']))}(?![\d.])", lease)
            or not re.search(r"(?m)^default .*\bdev br_wan2\b", table)
            or not re.search(r"(?m)^19012:.*\blookup 102\b", rules)
            or not re.search(r"(?m)^19013:.*\bprohibit\b", rules)):
        raise ControlError("WAN2 lease and table 102 policy are not consistent.")
    return {dev: str(ip) for dev, ip in sources.items()}


async def ingress_test(readers, guard, sources, macs):
    journal = readers[0].journal
    proc = await external(INGRESS, [EXTERNAL_IP, *sources.values(), MANAGEMENT_PORTS, QUERY.hex()])
    captures = []
    try:
        flows = await start_line(proc)
        planned = {(ip, p, n) for ip in sources.values() for p, n in MANAGEMENT_PORTS}
        if ({(ip, p, d) for ip, p, d, _ in flows} != planned or len(flows) != len(planned)
                or any(not 1024 <= sport <= 65535 for _, _, _, sport in flows)):
            raise ControlError("Unexpected independent ingress probe scope.")
        for reader, iface in zip(readers, INTERFACES, strict=True):
            destination = sources[iface]
            ports = " or ".join(f"({p} src port {s} and dst port {d})" for ip, p, d, s in flows if ip == destination)
            bpf = shlex.quote(f"ip and src host {EXTERNAL_IP} and dst host {destination} and ({ports})")
            command = (f"{guard}\n{obs.BB} timeout -s INT -k 2 9 /usr/sbin/tcpdump -p -U -ni {iface} "
                       f"-s 96 -w - {bpf} 2>/dev/null | /bin/base64")
            captures.append(asyncio.create_task(reader._operation(command, timeout=14, payload=True, effect="read")))
        await asyncio.sleep(1)
        if any(task.done() for task in captures):
            raise ControlError("At least one inbound capture stopped before probing.")
        lines, error = await asyncio.wait_for(proc.communicate(b"go\n"), timeout=8)
        if proc.returncode:
            raise ControlError(f"External probes failed: {error.decode().strip()}")
        outcomes = [json.loads(line) for line in lines.splitlines()]
        saved = []
        for iface, result in zip(INTERFACES, await asyncio.gather(*captures), strict=True):
            body = base64.b64decode("".join(result.require().output.split()), validate=True)
            path = journal.path.with_suffix(f".public-inbound.{iface}.pcap")
            publish(path, body)
            target = sources[iface]
            saved.append({"source": EXTERNAL_IP, "target": target, "pcap": str(path), "mac": macs[iface],
                          "flows": [[p, d, s] for ip, p, d, s in flows if ip == target],
                          "packets": list(pcap_packets(body))})
        path = journal.path.with_suffix(".public-inbound.json")
        publish(path, json.dumps({"outcomes": outcomes, "captures": saved}, indent=2).encode())
        if len(outcomes) != len(planned) or any(row["outcome"] != "timeout" for row in outcomes):
            raise ControlError(f"An external probe did not time out. Inspect {path} and roll back.")
        for record in saved:
            require_arrival(record, record["mac"])
        return str(path)
    finally:
        if proc.returncode is None:
            proc.kill()
            await proc.wait()
        await asyncio.gather(*captures, return_exceptions=True)


async def verify_public(session, reference):
    doc = await capture(session, "T15", "public-lease-observation", PLAN, ROLLBACK)
    sources = public_addresses(doc, reference)
    guard = fdb_guard(reference, recovery._boot(reference))
    checks = shell_checks(pinned_candidates()) + f"{LAUNCH} status || exit 46"
    (await session._operation(f"{guard}\n{checks}", effect="read")).require()
    if await fingerprint(session, REMOTE_PROBE, obs.BB + " ") != digest(probe_binary()):
        raise ControlError("The staged public transport probe changed.")
    await require_local_management(session)
    readers = [Session(session.credentials, session.journal, session.timeout) for _ in INTERFACES]
    macs = {dev: recovery._read(reference, f"cat /sys/class/net/{dev}/address").strip() for dev in INTERFACES}
    try:
        for reader in readers:
            await reader.connect()
            if reader.local_ip != session.local_ip:
                raise ControlError("Different local path for capture session.")
        before = await read_counters(session, guard, "public-before-ingress")
        count_cmd = "iptables -t filter -nvxL INPUT --line-numbers"
        async def wan1_drops():
            out = (await session._operation(count_cmd, effect="read")).require().output
            hits = re.findall(r"(?m)^\s*2\s+(\d+)\s+\d+\s+DROP\s+tcp\s+--\s+nbif1\s+\*.*tcp dpt:23\s*$", out)
            if len(hits) != 1:
                raise ControlError("WAN1 TCP 23 rule counter is missing.")
            return int(hits[0])

        wan1_before = await wan1_drops()
        ingress = await ingress_test(readers, guard, sources, macs)
        if await wan1_drops() <= wan1_before:
            raise ControlError("There was no observed WAN1 TCP 23 DROP increment.")
        from t09_firewall import packet_count
        after = await read_counters(session, guard, "public-after-ingress")
        for qualifier, minimum in (("tcp dpts:1:1023", 3), ("multiport dports 3517,", 1),
                                   ("udp dpts:1:1023", 1), ("multiport dports 1900,3517,5353", 1)):
            if packet_count(after["input"], "DROP", qualifier=qualifier) - packet_count(before["input"], "DROP", qualifier=qualifier) < minimum:
                raise ControlError(f"WAN2 DROP counter did not confirm {qualifier}.")
        pings = await source_bound_pings(session, doc)
        flow_ports = iter(secrets.SystemRandom().sample(range(24000, 30000, 4), 8))
        runs, expected_sources = [], {}
        async with external_responder(list(sources.values())) as (port, proc):
            for label, selected in (("wan1", INTERFACES[:1]), ("wan2", INTERFACES[1:]), ("parallel", INTERFACES)):
                flows = [(dev, proto, sources[dev], next(flow_ports)) for dev in selected for proto in ("tcp", "udp")]
                for _, proto, ip, local_port in flows:
                    expected_sources[proto, ip, local_port] = set(range(local_port, local_port + 3))
                runs.append(await run_phase(session, readers, "public-" + label, flows, macs, guard,
                                            REMOTE_PROBE, resolver=EXTERNAL_IP, port=port))
            lines, _ = await asyncio.wait_for(proc.communicate(b"done\n"), timeout=5)
        seen = {}
        for line in lines.splitlines():
            row = json.loads(line)
            seen.setdefault((row["protocol"], row["source"], row["port"]), set()).add(row["id"])
        if seen != expected_sources:
            raise ControlError("Independent server did not observe the exact public sources and transactions.")
        public_log = session.journal.path.with_suffix(".public-result.json")
        publish(public_log, json.dumps({"checkpoint": doc["id"], "sources": sources, "ping": pings, "ingress": ingress,
                                       "egress": runs, "external": [json.loads(line) for line in lines.splitlines()]}, indent=2).encode())
        print(f"Public checks verified. Restore Modem route mode now. Evidence: {public_log}", flush=True)
    finally:
        await asyncio.gather(*(reader.close() for reader in readers), return_exceptions=True)


async def wait_for_public(session, ref, seconds):
    deadline = time.monotonic() + seconds
    guard = fdb_guard(ref, recovery._boot(ref))
    last = None
    while time.monotonic() < deadline:
        commands = (f"{guard}\nip -6 addr show || exit 46\n"
                    "ip -6 route show table all || exit 46\n"
                    "ip -4 addr show")
        result = (await session._operation(commands, effect="read", timeout=5)).require()
        require_private_ipv6(result.output, result.output)
        addresses = obs.interface_ips(result.output)
        sources = {dev: addresses.get(dev) for dev in INTERFACES}
        if sources != last:
            session.journal.event("step10_wait_public", sources=sources)
            print(f"Live lease addresses: {sources}", flush=True)
            last = sources
        ips = [ipaddress.IPv4Address(addr) for addr in sources.values() if addr]
        if len(set(ips)) == 2 and all(ip.is_global and not ip.is_multicast for ip in ips):
            return
        await asyncio.sleep(4)
    raise ControlError(f"Dual public leases did not converge within {seconds}s: {last}. Restore route mode.")


async def verify_return(session, reference):
    doc = await capture(session, "T15", "route-mode-return", PLAN, ROLLBACK)
    boot, wan1, wan2, gateway = validate_routed_business(doc)
    if boot != recovery._boot(reference):
        raise ControlError("Router boot changed during window. Observe recovery state first.")
    await require_local_management(session)
    guard = fdb_guard(doc, boot)
    (await session._operation(f"{guard}\n{LAUNCH} status", effect="read")).require()
    if WAN1_RULE not in recovery._read(doc, "iptables -t filter -S").splitlines():
        raise ControlError("WAN1 protection is missing after returning to route mode.")
    await source_bound_pings(session, doc)
    async with prechange(session, "T15", "Remove only the verified temporary step 10 probe", ROLLBACK):
        if await fingerprint(session, REMOTE_PROBE, obs.BB + " ") != digest(probe_binary()):
            raise ControlError("Temporary step 10 probe changed. Preserve it for inspection.")
        (await session._operation(f"{guard}\nrm {REMOTE_PROBE}", effect="write")).require()
        (await session._operation(f"[ ! -e {REMOTE_PROBE} ] && [ ! -L {REMOTE_PROBE} ]", effect="read")).require()
    session.journal.event("step10_routed_verified", checkpoint=doc["id"], wan1=str(wan1), wan2=str(wan2), gateway=str(gateway))
    print(f"Routed dual WAN verified; probe cleaned. Checkpoint {doc['id']}", flush=True)


async def main(action, reference_id, wait_seconds):
    if action in ("external-check", "public-test"):
        try:
            public = ipaddress.IPv4Address(EXTERNAL_IP).is_global
        except ValueError:
            public = False
        if not public or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", EXTERNAL_HOST):
            print("Set NX1T_PUBLIC_TEST_SSH and NX1T_PUBLIC_TEST_IPV4 to your own authorized external test host.",
                  file=sys.stderr)
            return 125
    credentials = Credentials.load()
    journal = Journal(credentials)
    session = Session(credentials, journal)
    print(f"Log: {journal.path}", flush=True)
    journal.event("run_start", action="step10-" + action)
    try:
        if action == "external-check":
            await external_check(journal)
        else:
            if resume_state()["block_write"]:
                raise ControlError("Unresolved operations in the local journal.")
            await session.connect()
            with device_write_lock(journal.path.parent):
                if action == "stage":
                    await stage_probe(session)
                elif action == "public-test":
                    reference = read(reference_id)
                    await wait_for_public(session, reference, wait_seconds)
                    await verify_public(session, reference)
                else:
                    await verify_return(session, read(reference_id))
        journal.event("run_end", rc=0, conclusion="verified")
        return 0
    except (ControlError, OSError, ValueError, KeyError, TimeoutError) as exc:
        journal.event("run_end", rc=125, conclusion="stopped", reason=str(exc))
        print(credentials.redact(str(exc)), file=sys.stderr, flush=True)
        return 125
    finally:
        await session.close()
        journal.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("external-check", "stage", "public-test", "verify-return"))
    parser.add_argument("--reference", help="verified routed checkpoint after WAN1 TCP 23 hardening")
    parser.add_argument("--wait-seconds", type=int, default=240)
    args = parser.parse_args()
    if args.action in ("public-test", "verify-return") and not args.reference:
        parser.error("--reference is required for live window verification")
    if not 1 <= args.wait_seconds <= 300:
        parser.error("--wait-seconds must be between 1 and 300")
    raise SystemExit(asyncio.run(main(args.action, args.reference, args.wait_seconds)))
