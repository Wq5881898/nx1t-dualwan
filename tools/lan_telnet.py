"""Optional NX1-T vendor Telnet enablement on the directly attached management LAN."""

import asyncio
from datetime import datetime, timezone
from http.client import HTTPConnection, HTTPException
from ipaddress import IPv4Address, IPv4Network
import json
import secrets
import subprocess
from urllib.parse import urlencode

from checkpoint import resume_state, save
from live_acceptance import tcp_status
from router_session import ControlError, Deadline, HOST, PORT, utc
from router_transfer import device_write_lock


MANAGEMENT_LAN = IPv4Network("192.168.2.0/24")
SUCCESS = b"Open telnet successfully!"
BODY_LIMIT = 8192
ENABLE_PLAN = "Enable only the OEM NX1-T LAN Telnet service once, then verify UID 0."
ROUTE_QUERY = f"""
$ErrorActionPreference = 'Stop'
Find-NetRoute -RemoteIPAddress '{HOST}' | ForEach-Object {{
    [pscustomobject]@{{type=$_.CimClass.CimClassName; source=$_.IPAddress;
        nextHop=$_.NextHop; index=$_.InterfaceIndex}}
}} | ConvertTo-Json -Compress
"""


def direct_route():
    try:
        process = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ROUTE_QUERY],
                                 capture_output=True, text=True, timeout=8, check=True,
                                 creationflags=subprocess.CREATE_NO_WINDOW)
        rows = json.loads(process.stdout)
        address, = (row for row in rows if row["type"] == "MSFT_NetIPAddress")
        route, = (row for row in rows if row["type"] == "MSFT_NetRoute")
        source = IPv4Address(address["source"])
        if (source not in MANAGEMENT_LAN or source in (MANAGEMENT_LAN.network_address,
                                                       MANAGEMENT_LAN.broadcast_address, IPv4Address(HOST))
                or route["nextHop"] != "0.0.0.0" or address["index"] != route["index"]
                or not isinstance(address["index"], int) or address["index"] <= 0):
            raise ValueError("route is not directly attached")
        return {"source": str(source), "interface_index": address["index"], "next_hop": route["nextHop"]}
    except (OSError, subprocess.SubprocessError, TypeError, KeyError, ValueError):
        raise ControlError("A directly attached Windows NX1-T management LAN route could not be verified.") from None


def send_enablement(source, password):
    query = urlencode({"enable": "true", "user": "useradmin", "pwd": password})
    try:
        # Direct, source-bound HTTP. HTTPConnection neither resolves proxies nor follows redirects.
        connection = HTTPConnection(HOST, 80, timeout=4, source_address=(source, 0))
        try:
            connection.request("GET", "/cgi-bin/telnet?" + query, headers={"Connection": "close"})
            with connection.getresponse() as response:
                body = response.read(BODY_LIMIT + 1) if response.status == 200 else b""
                return response.status, len(body) <= BODY_LIMIT and SUCCESS in body
        finally:
            connection.close()
    except TimeoutError:
        raise Deadline("OEM Telnet CGI timed out. Delivery is unknown. No request was repeated.") from None
    except (OSError, HTTPException):
        raise ControlError("OEM Telnet CGI transport failed. Delivery is unknown. No request was repeated.") from None


async def wait_for_telnet(source):
    try:
        async with asyncio.timeout(6):
            while True:
                status = await asyncio.to_thread(tcp_status, PORT, source)
                if status == "open":
                    return
                if status != "refused":
                    raise ControlError(f"Telnet readiness is uncertain ({status}). Check the management LAN.")
                await asyncio.sleep(0.4)
    except TimeoutError:
        raise Deadline("OEM CGI reported success, but the Telnet listener did not open in time.") from None


async def connect_with_enablement(session):
    route = await asyncio.to_thread(direct_route)
    source = route["source"]
    telnet = await asyncio.to_thread(tcp_status, PORT, source)
    journal = session.journal
    journal.event("lan_telnet_precheck", **route, tcp23=telnet)
    if telnet == "open":
        return await session.connect(source=source)
    if telnet != "refused":
        raise ControlError(f"TCP 23 did not explicitly refuse the LAN probe ({telnet}). CGI skipped.")
    if not session.credentials.cgi:
        raise ControlError("The Windows credential store must contain the OEM CGI password.")

    with device_write_lock(journal.path.parent):
        if await asyncio.to_thread(direct_route) != route:
            raise ControlError("The management LAN route changed before enablement.")
        telnet = await asyncio.to_thread(tcp_status, PORT, source)
        if telnet == "open":
            return await session.connect(source=source)
        if telnet != "refused":
            raise ControlError(f"The TCP 23 recheck was inconclusive ({telnet}). CGI skipped.")
        if await asyncio.to_thread(tcp_status, 80, source) != "open":
            raise ControlError("The OEM management HTTP listener is unavailable. CGI skipped.")
        if resume_state(logs=journal.path.parent)["block_write"]:
            raise ControlError("The local journal has unresolved writes or damaged evidence. CGI skipped.")

        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ-")
        checkpoint = stamp + secrets.token_hex(5)
        save({"id": checkpoint, "utc": utc(), "experiment": "NX1-T LAN Telnet recovery",
              "stage": "pre-cgi-management-only", "complete": False, "stable_reference": False,
              "plan": ENABLE_PLAN, "rollback": "Preserve the LAN path and keep WAN isolated while reconciling.",
              "queries": {"route": route, "tcp23": "refused", "tcp80": "open"}})
        operation = secrets.token_hex(12)
        fields = {"operation_id": operation, "checkpoint_id": checkpoint}
        journal.event("change_intent", **fields, plan=ENABLE_PLAN)
        command = {**fields, "command_id": secrets.token_hex(16), "effect": "write"}
        journal.event("command_start", **command, command="OEM LAN Telnet enable CGI", outcome="prepared")
        try:
            http_status, confirmed = await asyncio.to_thread(send_enablement, source, session.credentials.cgi)
            journal.event("telnet_cgi_response", **fields, http_status=http_status, success_marker=confirmed)
            if not confirmed:
                raise ControlError(f"OEM CGI response did not confirm enablement (HTTP {http_status}).")
        except ControlError as error:
            journal.event("command_failure", **command, rc=None, outcome="unknown", replayed=False, detail=str(error))
            raise
        journal.event("command_result", **command, rc=0, outcome="known", conclusion="oem_success_marker")

        await wait_for_telnet(source)
        identity = await session.connect(source=source)
        journal.event("change_verified", **fields)
        return identity
