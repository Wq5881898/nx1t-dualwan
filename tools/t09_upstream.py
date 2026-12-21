"""Bounded WAN2 probes from the existing Modem LAN test VM."""

import asyncio
import base64
from ipaddress import IPv4Address
import json
import os
import re
import shlex
import struct

from checkpoint import publish
from observations import BB
from router_session import ControlError


HOST_ALIAS = os.environ.get("NX1T_UPSTREAM_TEST_SSH", "")
VM_INTERFACE = os.environ.get("NX1T_UPSTREAM_TEST_INTERFACE", "ens3")
PORTS = (("tcp", 23), ("tcp", 80), ("tcp", 443), ("tcp", 3517), ("udp", 53))
REMOTE_PROBE = r'''
import json, socket, subprocess, sys, time

target, iface, gateway, tests = json.loads(sys.argv[1])
def ip(*args):
    return json.loads(subprocess.check_output(('ip', '-j', '-4', *args)))

route, = ip('route', 'get', target)
default = ip('route', 'show', 'default', 'dev', iface)
source = route['prefsrc']
if route['dev'] != iface or 'gateway' in route or source == target or not any(
        row.get('gateway') == gateway for row in default):
    sys.exit('No direct Modem LAN path on the expected test interface')

probes = []
for proto, port in tests:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM if proto == 'tcp' else socket.SOCK_DGRAM)
    s.bind((source, 0))
    s.settimeout(1.0)
    probes.append((s, proto, port))
print(json.dumps({'route': route, 'default': default, 'source': source,
                  'flows': [[proto, port, s.getsockname()[1]] for s, proto, port in probes]}), flush=True)
if sys.stdin.readline().strip() != 'go':
    sys.exit('Capture was not armed')

# One valid recursive A query. No service credentials are transmitted.
query = bytes.fromhex('09a301000001000000000000076578616d706c6503636f6d0000010001')
for s, proto, port in probes:
    started = time.monotonic()
    row = {'proto': proto, 'port': port, 'source_port': s.getsockname()[1]}
    try:
        s.connect((target, port))
        if proto == 'udp':
            s.send(query)
            reply = s.recv(512)
            row['outcome'] = 'dns_reply' if len(reply) >= 12 and reply[:2] == query[:2] and reply[2] & 128 else 'udp_reply'
        else:
            row['outcome'] = 'connected'
    except TimeoutError:
        row['outcome'] = 'timeout'
    except OSError as exc:
        row.update(outcome='socket_error', errno=exc.errno, detail=str(exc))
    finally:
        s.close()
    row['elapsed_s'] = round(time.monotonic() - started, 3)
    print(json.dumps(row), flush=True)
'''


def pcap_packets(body, *, dns=False, dns_port=53):
    magic = body[:4]
    if magic not in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4") or len(body) < 24:
        raise ControlError("tcpdump did not return a complete classic pcap header.")
    order = "<" if magic[0] == 0xd4 else ">"
    if struct.unpack_from(order + "I", body, 20)[0] != 1:
        raise ControlError("WAN2 capture is not Ethernet.")
    offset = 24
    while offset < len(body):
        if len(body) - offset < 16:
            raise ControlError("Truncated pcap packet header.")
        ts, usec, size, _ = struct.unpack_from(order + "IIII", body, offset)
        offset += 16
        frame = body[offset:offset + size]
        if len(frame) != size:
            raise ControlError("Truncated pcap packet.")
        offset += size
        if len(frame) < 34 or frame[12:14] != b"\x08\x00":
            continue
        transport = 14 + (frame[14] & 15) * 4
        proto = {6: "tcp", 17: "udp"}.get(frame[23])
        if proto is None or len(frame) < transport + 4:
            continue
        sport, dport = struct.unpack_from("!HH", frame, transport)
        packet = {"ts": f"{ts}.{usec:06}", "dst_mac": frame[:6].hex(":"), "src_mac": frame[6:12].hex(":"),
                  "src": str(IPv4Address(frame[26:30])), "dst": str(IPv4Address(frame[30:34])),
                  "proto": proto, "sport": sport, "dport": dport,
                  "tcp_flags": frame[transport + 13] if proto == "tcp" and len(frame) > transport + 13 else None}
        if dns and dns_port in (sport, dport):
            end = 14 + struct.unpack_from("!H", frame, 16)[0]
            if proto == "udp":
                start = transport + 8
            else:
                # A short DNS query fits in one TCP segment. Inspect the DNS header
                # only, never store packet payloads in the decoded evidence.
                start = transport + (frame[transport + 12] >> 4) * 4 + 2 if len(frame) > transport + 12 else end
            if start + 12 <= min(end, len(frame)):
                packet["dns_id"] = struct.unpack_from("!H", frame, start)[0]
                packet["dns_reply"] = bool(frame[start + 2] & 128)
        yield packet


async def observe_upstream(session, boot_guard, target, gateway, label):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", HOST_ALIAS):
        raise ControlError("Set NX1T_UPSTREAM_TEST_SSH to your own authorized upstream test host.")
    target = str(IPv4Address(target))
    params = json.dumps([target, VM_INTERFACE, str(IPv4Address(gateway)), PORTS])
    command = "python3 -u -c " + shlex.quote(REMOTE_PROBE) + " " + shlex.quote(params)
    journal = session.journal
    journal.event("t09_upstream_prepare", host=HOST_ALIAS, stage=label, target=target, probes=str(PORTS))
    proc = await asyncio.create_subprocess_exec(
        "ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=8",
        "-o", "ConnectionAttempts=1", HOST_ALIAS, command, stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
    )
    capture = None
    try:
        async with asyncio.timeout(25):
            ready = await proc.stdout.readline()
            if not ready:
                raise ControlError("Upstream SSH probe could not start: " + (await proc.stderr.read()).decode().strip())
            data = json.loads(ready)
            source = str(IPv4Address(data["source"]))
            flows = {(proto, port): sport for proto, port, sport in data["flows"]}
            if set(flows) != set(PORTS) or any(not 1024 <= v <= 65535 for v in flows.values()):
                raise ControlError("Unexpected ephemeral probe flows.")
            parts = [f"({proto} src port {flows[(proto, p)]} and dst port {p})" for proto, p in PORTS]
            bpf = f"ip and src host {source} and dst host {target} and (" + " or ".join(parts) + ")"
            script = (f"{boot_guard}\n"
                      f"{BB} timeout -s INT -k 2 9 /usr/sbin/tcpdump -p -U -ni br_wan2 "
                      f"-s 96 -w - {shlex.quote(bpf)} 2>/dev/null | /bin/base64")
            capture = asyncio.create_task(session._operation(script, timeout=14, payload=True, effect="read"))
            await asyncio.sleep(1)
            if capture.done():
                capture.result().require()
                raise ControlError("The WAN2 capture exited before the upstream probe.")
            proc.stdin.write(b"go\n")
            await proc.stdin.drain()
            stdout, stderr = await proc.communicate()
            result = (await capture).require()
            if proc.returncode:
                raise ControlError(f"Upstream test VM exited {proc.returncode}: {stderr.decode().strip()}")
            body = base64.b64decode("".join(result.output.split()), validate=True)
            pcap = journal.path.with_suffix(f".{label}.pcap")
            publish(pcap, body)
            data.update(stage=label, target=target, pcap=str(pcap),
                        results=[json.loads(x) for x in stdout.splitlines()], packets=list(pcap_packets(body)))
            path = journal.path.with_suffix(f".{label}.upstream.json")
            publish(path, json.dumps(data, indent=2).encode())
            journal.event("t09_upstream_observed", stage=label, evidence=str(path), pcap=str(pcap))
            return data
    except (ValueError, KeyError, TimeoutError) as exc:
        raise ControlError(f"Upstream probe/capture failed: {exc}") from exc
    finally:
        if proc.returncode is None:
            proc.kill()
            await proc.wait()
        if capture is not None and not capture.done():
            await asyncio.gather(capture, return_exceptions=True)


def require_arrival(evidence, mac):
    for proto, port, source_port in evidence["flows"]:
        if not any(p["dst_mac"] == mac and p["src"] == evidence["source"] and p["dst"] == evidence["target"]
                   and (p["proto"], p["dport"], p["sport"]) == (proto, port, source_port)
                   for p in evidence["packets"]):
            raise ControlError(f"No capture of upstream {proto}/{port} delivered to the WAN2 MAC on br_wan2.")
