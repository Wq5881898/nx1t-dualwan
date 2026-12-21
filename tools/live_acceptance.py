"""T06-R2 single-reboot handoff, Windows management observations and live checks."""

import asyncio
import hashlib
from ipaddress import IPv4Address
import json
from pathlib import Path
import re
import secrets
import socket
import subprocess
import time

import observations as obs
import recovery
from checkpoint import capture, host_route, publish, read, reconcile, resume_state
from router_session import ControlError, Deadline, LinkLost, HOST, ROOT, Session, utc
from router_transfer import device_write_lock


EXPERIMENT = "T06-R2"
REBOOT_RECORD = ROOT / "recovery" / "T06-R2-reboot.json"
WLAN = r"""
$w = Get-NetAdapter -Name 'WLAN' -ErrorAction Stop
$ip = @(Get-NetIPAddress -InterfaceIndex $w.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.AddressState -eq 'Preferred' } | Select-Object -ExpandProperty IPAddress)
[pscustomobject]@{index=$w.ifIndex; wireless=($w.PhysicalMediaType.ToString() -eq 'Native 802.11');
    connected=($w.MediaConnectionState.ToString() -eq 'Connected'); addresses=$ip} |
    ConvertTo-Json -Compress
"""


def wlan_state():
    try:
        out = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", WLAN],
                             capture_output=True, text=True, timeout=8, check=True,
                             creationflags=subprocess.CREATE_NO_WINDOW)
        return json.loads(out.stdout)
    except (subprocess.SubprocessError, OSError, ValueError):
        return {"error": "Windows WLAN adapter query did not complete"}


def tcp_status(port, source):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.8)
        try:
            sock.bind((source, 0))
            sock.connect((HOST, port))
            return "open"
        except ConnectionRefusedError:
            return "refused"
        except TimeoutError:
            return "timeout"
        except OSError as exc:
            return "os_error_" + str(getattr(exc, "winerror", None) or exc.errno)


def ip_replies():
    try:
        result = subprocess.run(["ping.exe", "-n", "1", "-w", "750", HOST], capture_output=True,
                                timeout=2, creationflags=subprocess.CREATE_NO_WINDOW)
        return bool(re.search(rb"\bTTL\s*=", result.stdout, re.I))
    except (subprocess.SubprocessError, OSError):
        return False


async def network_observation():
    route = host_route()
    wifi = asyncio.to_thread(wlan_state)
    tasks = [wifi]
    if route["management_route"]:
        tasks += [asyncio.to_thread(tcp_status, port, route["source"]) for port in (23, 80, 443)]
        tasks.append(asyncio.to_thread(ip_replies))
    wlan, *reachability = await asyncio.gather(*tasks)
    telnet, http, https, echo = reachability or ("not_probed", "not_probed", "not_probed", False)
    return {
        **route, "wlan": wlan,
        "wlan_management": bool(route["management_route"] and wlan.get("wireless") and wlan.get("connected")
                                and route.get("source") in wlan.get("addresses", [])),
        "tcp23": telnet, "tcp80": http, "tcp443": https, "icmp_reply": echo,
        "management_ip": echo or "open" in (telnet, http, https),
    }


def release_evidence():
    payloads = recovery._release_files()
    return {name: {"size": len(body), "sha256": hashlib.sha256(body).hexdigest()} for name, body in payloads.items()}


def stable_reference(identifier):
    doc = read(identifier)
    if doc.get("experiment") != EXPERIMENT or doc.get("stage") not in ("pre-reboot", "authorized-pre-reboot"):
        raise ControlError("Use a sealed T06-R2 pre-reboot checkpoint.")
    plan = recovery.build_plan(doc, doc, mode_confirmed=True)
    if plan["state"] != "healthy" or not plan["boot_id"]:
        raise ControlError("The T06-R2 reference is not a healthy, boot-identified stable checkpoint.")
    return doc, plan


def require_oem_wan1_lease(snapshot):
    evidence = recovery._read(snapshot, obs.OEM_DHCP)
    clients = [
        dict(re.findall(r"(?m)^\*{4}([A-Za-z0-9_]+)\s*=\s*([^\n]+)", stanza))
        for stanza in re.split(r"(?m)^\*+inst\[\d+\]\*+.*$", evidence)[1:]
    ]
    client = recovery._one([row for row in clients if row.get("ifname", "").strip() == "nbif1"], "OEM nbif1 DHCP client")
    address = recovery._ip(snapshot, "nbif1").ip
    gateway = recovery._bound_path(snapshot, "nbif1", address)
    if (client.get("state", "").strip() != "BOUND" or client.get("ipaddr", "").strip() != str(address)
            or client.get("gateway", "").strip() != str(gateway)):
        raise ControlError("OEM WAN1 DHCP is not BOUND to the observed source address and gateway.")
    try:
        dhcp_server = IPv4Address(client["serverAddr"].strip())
        if not recovery._private(dhcp_server) or int(client["leasetime"]) <= 0:
            raise ValueError("invalid lease")
    except (KeyError, ValueError) as exc:
        raise ControlError("OEM WAN1 server or lease time did not verify.") from exc
    return client


async def preflight(session, reference):
    previous, plan = stable_reference(reference)
    if resume_state()["block_write"]:
        raise ControlError("Unresolved write or damaged evidence. Reboot preflight stopped.")
    archive = release_evidence()
    net = await network_observation()
    if not net["wlan_management"] or net["source"] != session.local_ip:
        raise ControlError("The verified Telnet session is not using the NX1-T WLAN management path.")
    wan1 = recovery._ip(previous, "nbif1").ip
    native = obs.source_probes(wan1, False)[1]
    commands = {
        "boot": obs.BOOT,
        "dependencies": "for tool in reboot wget wc; do command -v \"$tool\" || exit 42; done",
        "oem_hash": recovery.OEM_HASH + "\nfactory_hash /tmp/busybox-arm-softfloat",
        "tmp_inventory": "ls -la /tmp/",
        "gateway_neighbours": "ip neigh show dev nbif1",
        "native_wan1_ping": native,
    }
    values = {}
    for label, script in commands.items():
        res = await session._operation(script, effect="read")
        res.require()
        values[label] = res.output.strip()
    if values["boot"] != plan["boot_id"]:
        raise ControlError("The live boot changed since the checkpoint.")
    if recovery.STABLE["busybox-arm-softfloat"] not in values["oem_hash"]:
        raise ControlError("Could not establish an independent OEM hash before reboot.")
    require_full_ping(values["native_wan1_ping"])
    result = {
        "reference": reference, "boot_id": plan["boot_id"], "network": net,
        "mode": "modem-routed-private", "release": recovery.RELEASE, "files": archive,
        "pre_reboot_plan": plan["state"], "native_wan1_ping": values["native_wan1_ping"],
        "tmp_inventory": values["tmp_inventory"], "gateway_neighbours": values["gateway_neighbours"],
        "cold_boot_candidate_actions": [*("install:" + name for name in archive),
                                        "start:baseline", "verify:both-wans"],
    }
    session.journal.event("live_preflight", evidence=json.dumps(result))
    return result


def reboot_script(boot):
    return recovery._same_device(boot) + "\nreboot"


async def watch_reboot(journal, disconnected, *, seconds=180):
    started = time.monotonic()
    until = started + seconds
    outage, closed_samples = False, 0
    previous = None
    while time.monotonic() < until:
        facts = await network_observation()
        journal.event("reboot_network_sample", **facts)
        if facts != previous:
            print("reboot sample: " + json.dumps(facts), flush=True)
            previous = facts
        if not facts["management_ip"] or not facts["wlan_management"] or facts["tcp23"] != "open":
            outage = True
        # A dropped original session can precede the system going down.
        if (outage or (disconnected.is_set() and time.monotonic() - started >= 15)) and (
                facts["wlan_management"] and facts["management_ip"]):
            if facts["tcp23"] == "open":
                return "telnet_port_ready"
            if "open" in (facts["tcp80"], facts["tcp443"]):
                closed_samples += 1
                if closed_samples >= 3:
                    return "check_manual_telnet_enablement"
            else:
                closed_samples = 0
        else:
            closed_samples = 0
        await asyncio.sleep(2)
    return "management_recovery_unverified"


async def _wait_for_eof(session, disconnected):
    try:
        async with asyncio.timeout(40):
            while await session.wire.reader.read(16384):
                pass
    except TimeoutError:
        session.journal.event("reboot_telnet_eof_unobserved")
        return
    except OSError:
        pass
    disconnected.set()
    session.journal.event("reboot_telnet_disconnected")
    print("original Telnet connection disconnected", flush=True)


async def reboot_once(session, reference, approved_boot):
    previous, accepted = stable_reference(reference)
    if accepted["boot_id"] != approved_boot:
        raise ControlError("The reboot approval does not match the pre-reboot boot.")
    release_evidence()
    journal = session.journal
    with device_write_lock(journal.path.parent):
        if REBOOT_RECORD.exists() or resume_state()["block_write"]:
            raise ControlError("A reboot attempt is already recorded or there is an unresolved write.")
        route = await network_observation()
        if not route["wlan_management"] or route["source"] != session.local_ip:
            raise ControlError("Expected the same verified Windows WLAN management path.")
        before = await capture(session, EXPERIMENT, "authorized-pre-reboot", "One normal reboot",
                               "Wait for OEM WAN1; read the new boot before any independent recovery approval.")
        plan = recovery.build_plan(previous, before, mode_confirmed=True)
        if plan["state"] != "healthy" or plan["boot_relation"] != "same_boot" or plan["boot_id"] != approved_boot:
            raise ControlError("The live pre-reboot configuration or boot changed after approval.")
        require_oem_wan1_lease(before)
        operation = secrets.token_hex(14)
        record = {"utc": utc(), "operation_id": operation, "preflight_reference": reference,
                  "reference": before["id"], "old_boot": approved_boot, "journal": str(journal.path)}
        publish(REBOOT_RECORD, json.dumps(record, indent=2).encode())
        journal.event("change_intent", operation_id=operation, checkpoint_id=before["id"], boot_id=approved_boot,
                      plan="T06-R2: one normal reboot")
        journal.event("reboot_network_before", **route)
        disconnected = asyncio.Event()
        watch = asyncio.create_task(watch_reboot(journal, disconnected))
        session.write_checkpoint, session.operation_id = before["id"], operation
        try:
            try:
                answer = await session._operation(reboot_script(approved_boot), timeout=18, effect="write", classify=False)
                answer.require()
            except (OSError, LinkLost):
                disconnected.set()
                journal.event("reboot_telnet_disconnected")
                print("original Telnet connection disconnected", flush=True)
            except Deadline:
                journal.event("reboot_exit_unknown_no_replay")
                await _wait_for_eof(session, disconnected)
            else:
                await _wait_for_eof(session, disconnected)
            disposition = await watch
        finally:
            session.write_checkpoint = session.operation_id = None
            if not watch.done():
                watch.cancel()
                await asyncio.gather(watch, return_exceptions=True)
        journal.event("reboot_monitor_finished", disposition=disposition)
    return {**record, "monitor": disposition}


def reconcile_reboot(observation):
    token = json.loads(REBOOT_RECORD.read_bytes())
    original, plan = stable_reference(token["reference"])
    current = read(observation)
    if plan["boot_id"] != token["old_boot"] or current["utc"] <= token["utc"]:
        raise ControlError("The checkpoints are not bound to this reboot.")
    if (current.get("experiment"), current.get("stage")) != (EXPERIMENT, "post-reboot-oem"):
        raise ControlError("Use a sealed T06-R2 cold OEM checkpoint.")
    ready = recovery.build_plan(original, current, mode_confirmed=True)
    files = recovery._files(current)
    if ready["state"] != "ready" or ready["boot_relation"] != "new_boot" or set(files.values()) != {"absent"}:
        raise ControlError("Cold-boot postconditions, OEM WAN1, or boot ID do not verify.")
    require_oem_wan1_lease(current)
    journal = Path(token["journal"])
    if journal.parent != ROOT / "logs":
        raise ControlError("Reboot journal is outside the workspace.")
    rows = [json.loads(line) for line in journal.read_bytes().splitlines()]
    writes = [r for r in rows if r.get("event") == "command_start" and r.get("effect") == "write"]
    if (len(writes) != 1 or writes[0].get("command") != reboot_script(token["old_boot"])
            or writes[0].get("operation_id") != token["operation_id"]
            or writes[0].get("checkpoint_id") != token["reference"]
            or not any(r.get("event") == "command_sent" and r.get("command_id") == writes[0]["command_id"] for r in rows)):
        raise ControlError("The journal does not prove one transport submission of the approved reboot.")
    receipt = reconcile(token["operation_id"], observation, True,
                        disposition="authorized_reboot_verified_by_changed_boot_id_and_cold_oem_snapshot")
    return {"reference": original["id"], "observation": observation, "old_boot": token["old_boot"],
            "new_boot": ready["boot_id"], "receipt": str(receipt)}


def require_full_ping(text):
    if not re.search(r"\b3 packets? transmitted,\s*3 (?:packets? )?received\b", text):
        raise ControlError("A source-bound acceptance ping did not return all three replies.")


async def simultaneous_pings(session, reference):
    doc = read(reference)
    if doc.get("complete") is not True or recovery.build_plan(doc, doc)["state"] != "healthy":
        raise ControlError("Use a verified restored checkpoint for simultaneous pings.")
    return await source_bound_pings(session, doc)


async def source_bound_pings(session, doc):
    if not doc.get("complete"):
        raise ControlError("Source probes require a complete checkpoint.")
    boot = recovery._boot(doc)
    guard = recovery._same_device(boot)
    second = Session(session.credentials, session.journal, session.timeout)

    async def probe(shell, dev):
        address = recovery._ip(doc, dev).ip
        route, ping = obs.source_probes(address, True)
        # Report the live route next to the ping in that interface's own PTY.
        result = (await shell._operation(f"{guard}\n{route} || exit 43\n{ping}", effect="read")).require()
        recovery._bound_gateway(result.output, dev, address)
        require_full_ping(result.output)
        return f"{dev} ({address})\n{result.output.rstrip()}"

    try:
        await second.connect()
        if second.local_ip != session.local_ip:
            raise ControlError("The two sessions used different management paths.")
        results = await asyncio.gather(probe(session, "nbif1"), probe(second, "br_wan2"),
                                       return_exceptions=True)
        for result in results:
            if isinstance(result, BaseException):
                raise result
    finally:
        await second.close()
    session.journal.event("simultaneous_probes_verified", checkpoint_id=doc["id"],
                          boot_id=boot, wan1_session=session.sid, wan2_session=second.sid)
    return session.credentials.redact("\n\n".join(results))
