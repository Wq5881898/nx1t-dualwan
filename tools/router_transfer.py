"""Single-file, no-overwrite transfers and the phase-one hardware acceptance run."""

import base64
import binascii
from contextlib import contextmanager
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import IPv4Address, IPv4Network
import os
from pathlib import Path
import re
import secrets
import tempfile
import threading

from router_session import ControlError, Deadline, HOST, ROOT


BUSYBOX = "/tmp/busybox-arm-softfloat"
BUSYBOX_SHA = "98fb02116495550c10073f3b793ca84cdbafb65b1bba0ae3f76f3105f4f85572"
FILE_LIMIT = 16 * 1024 * 1024
NAME = r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,119}"


def remote_path(path, *, upload):
    directory = r"/tmp/" if upload else r"(?:/tmp/(?:wan2-reviewed/)?|/var/log/)"
    if not re.fullmatch(directory + NAME, path, re.ASCII):
        raise ControlError("Expected one plain filename under /tmp" +
                           ("." if upload else ", /tmp/wan2-reviewed or /var/log."))
    name = path.rsplit("/", 1)[1]
    if upload and (name.startswith(("wan2", "busybox", "udhcpc")) or name.endswith((".sh", ".pid", ".lock"))):
        raise ControlError("Reserved runtime/script name. A script handover requires a later phase.")
    return path


def local_destination(value):
    given = Path(value)
    path = given.parent.resolve() / given.name
    if (not path.is_relative_to(ROOT) or not given.name or given.name in (".", "..")
            or any(":" in part or os.path.isreserved(part) for part in path.relative_to(ROOT).parts)
            or path.exists() or path.is_symlink()):
        raise ControlError("Choose a new regular file inside codexwork for the download.")
    return path


@contextmanager
def device_write_lock(directory):
    """OS-owned lock shared by processes on this management laptop."""
    import msvcrt

    with (directory / "192.168.2.1.write.lock").open("a+b") as lock:
        lock.seek(0, 2)
        if lock.tell() == 0:
            lock.write(b"0")
            lock.flush()
        lock.seek(0)
        try:
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError as exc:
            raise ControlError("Another routerctl write task holds the device lock.") from exc
        try:
            yield
        finally:
            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)


@contextmanager
def serve_file(local_ip, content, journal):
    network = IPv4Network("192.168.2.0/24")
    if IPv4Address(local_ip) not in network.hosts() or local_ip == HOST:
        raise ControlError(f"Unexpected management source address: {local_ip}")
    route = "/" + secrets.token_hex(24)

    class FileHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.client_address[0] != HOST or self.path != route:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            self.wfile.write(content)

        def log_message(self, *args):
            pass  # The journal records the scoped listener and the verified transfer.

    with ThreadingHTTPServer((local_ip, 0), FileHandler) as server:
        port = server.server_port
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        try:
            journal.event("http_open", bind_ip=local_ip, port=port, allowed_peer=HOST)
            yield f"http://{local_ip}:{port}{route}"
        finally:
            server.shutdown()
            thread.join()
            server.server_close()
            journal.event("http_closed", bind_ip=local_ip, port=port)


async def applets(session):
    # The project supplies this exact build. An OEM-only installation can use
    # its native applets if they supply the requested transfer operations.
    command = (f"if [ -L {BUSYBOX} ]; then exit 1\n"
               f"elif [ ! -e {BUSYBOX} ]; then printf 'native\\n'\n"
               f"elif [ ! -f {BUSYBOX} ] || [ ! -x {BUSYBOX} ]; then exit 1\n"
               f"elif command -v sha256sum >/dev/null 2>&1; then sha256sum < {BUSYBOX}\n"
               f"elif /bin/busybox sha256sum < {BUSYBOX} 2>/dev/null; then :\n"
               f"elif command -v openssl >/dev/null 2>&1; then openssl dgst -sha256 < {BUSYBOX}\n"
               "else printf 'verify-bytes\\n'\nfi")
    result = (await session._operation(command, effect="read")).require().output.strip()
    if result == "native":
        return ""
    if result == "verify-bytes":
        # Verify the temporary helper with OEM tools before executing it.
        script = (f"if command -v base64 >/dev/null 2>&1; then base64 < {BUSYBOX}\n"
                  f"else /bin/busybox base64 < {BUSYBOX}\nfi")
        encoded = await session._operation(script, payload=True, effect="read")
        if encoded.rc:
            raise ControlError("OEM SHA256 and Base64 unavailable for verifying the temporary BusyBox.")
        result = hashlib.sha256(base64.b64decode("".join(encoded.output.split()), validate=True)).hexdigest()
    if not re.fullmatch(r"(?:(?:SHA2?-?256)?\(stdin\)=\s*)?" + BUSYBOX_SHA + r"(?:\s+-)?", result, re.I):
        raise ControlError("The temporary BusyBox fingerprint differs from the project baseline.")
    return BUSYBOX + " "


async def fingerprint(session, path, bb):
    parent = path.rsplit("/", 1)[0]
    guard = f"[ ! -L {parent} ] && " if parent == "/tmp/wan2-reviewed" else ""
    result = await session._operation(guard + f"[ -f {path} ] && [ ! -L {path} ] &&\n"
                                   f"{bb}wc -c < {path} &&\n{bb}sha256sum < {path}", effect="read")
    match = re.fullmatch(r"\s*(\d+)\s*\n([a-f0-9]{64})(?:[ \t]+-)?\s*", result.require().output)
    if not match:
        raise ControlError("Unrecognized remote byte count or SHA256 output.")
    return int(match[1]), match[2]


def digest(content):
    return len(content), hashlib.sha256(content).hexdigest()


async def upload(session, local, remote=None):
    source = Path(local)
    target = remote_path(remote if remote is not None else "/tmp/" + source.name, upload=True)
    if not source.is_file():
        raise ControlError("The upload source must be a regular file.")
    with source.open("rb") as file:
        content = file.read(FILE_LIMIT + 1)
    if len(content) > FILE_LIMIT:
        raise ControlError("The phase-one transfer limit is 16 MiB.")
    expected = digest(content)
    with device_write_lock(session.journal.path.parent):
        bb = await applets(session)
        # Refuse existing paths, including dangling symlinks. ln -T enforces
        # no-overwrite again atomically, even if another process wins this race.
        if (await session._operation(f"[ ! -e {target} ] && [ ! -L {target} ]", effect="read")).rc:
            raise ControlError(f"Remote destination already exists: {target}")
        from checkpoint import prechange
        async with prechange(session, "upload", f"Create new file {target}",
                             f"Verify its hash before removing only {target} and this run staging directory."):
            stage = "/tmp/.routerctl-" + secrets.token_hex(16)
            part = stage + "/payload"
            try:
                (await session._operation(f"umask 077\nmkdir {stage}")).require()
            except (OSError, ControlError):
                if not session.verified:
                    session.journal.event("cleanup_deferred", path=stage, reason="mkdir outcome unknown")
                raise
            try:
                with serve_file(session.local_ip, content, session.journal) as url:
                    (await session._operation(f"umask 077\nwget -O {part} {url}")).require()
                if await fingerprint(session, part, bb) != expected:
                    raise ControlError("Upload failed size/SHA256 verification before publication.")
                (await session._operation(f"{bb}ln -T {part} {target}")).require()
                if await fingerprint(session, target, bb) != expected:
                    raise ControlError("Published upload failed size/SHA256 verification.")
            finally:
                if session.verified:
                    (await session._operation(f"rm -f {part} && rmdir {stage}")).require()
                else:
                    session.journal.event("cleanup_deferred", path=stage, reason="session unverified")
    session.journal.event("uploaded", local=str(source.resolve()), remote=target,
                          size=expected[0], sha256=expected[1])
    print(f"upload {target}  {expected[0]} bytes  SHA256 {expected[1]}", flush=True)
    return expected


async def download(session, remote, local):
    path = remote_path(remote, upload=False)
    target = local_destination(local)
    bb = await applets(session)
    expected = await fingerprint(session, path, bb)
    if expected[0] > FILE_LIMIT:
        raise ControlError("The phase-one transfer limit is 16 MiB.")
    guard = "[ ! -L /tmp/wan2-reviewed ] && " if path.startswith("/tmp/wan2-reviewed/") else ""
    result = await session._operation(f"{guard}[ -f {path} ] && [ ! -L {path} ] &&\n{bb}base64 < {path}",
                                      payload=True, effect="read")
    if result.rc:
        raise ControlError(f"Remote Base64 encoder exited with status {result.rc}.")
    try:
        content = base64.b64decode("".join(result.output.split()), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ControlError("Invalid Base64 file stream.") from exc
    if digest(content) != expected or await fingerprint(session, path, bb) != expected:
        raise ControlError("Download differs from its remote fingerprint or source changed.")
    if any(secret.encode() in content for secret in session.credentials.secret_forms()):
        raise ControlError("Download contains a management credential. Cleartext publication refused.")
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=target.parent, prefix=".routerctl-", delete=False) as file:
        temp = Path(file.name)
        try:
            file.write(content)
            file.flush()
            os.fsync(file.fileno())
            file.close()
            os.link(temp, target)
        finally:
            file.close()
            temp.unlink(missing_ok=True)
    session.journal.event("downloaded", remote=remote, local=str(target),
                          size=expected[0], sha256=expected[1])
    print(f"download {target}  {expected[0]} bytes  SHA256 {expected[1]}", flush=True)
    return expected


def stable_state(report):
    keys = ("ip link show", "ip -4 addr show", "brctl show", "ip rule show")
    return {k: re.sub(r"\b(?:valid_lft|preferred_lft) \d+sec", "lease-timer", report[k])
            for k in keys}


def check_management(report):
    blocks = re.split(r"(?m)(?=^\d+: )", report["ip -4 addr show"])
    def has_address(interface, address):
        return any(re.match(rf"\d+: {interface}(?:@[^:]+)?: <[^>]*\bUP\b", block)
                   and re.search(rf"\binet {address}/", block) for block in blocks)
    if not has_address("br0", re.escape(HOST)) or not has_address("nbif1", r"[0-9.]+"):
        raise ControlError("Management br0 or primary WAN nbif1 is down or lacks its expected IPv4 address.")
    if not re.search(r"(?im)^[0-9a-f:]{17}\s+\d+\s+nbif1\s+1[ \t]*$", report["cat /proc/net/wan_bridge/wb_fdb"]):
        raise ControlError("The WAN bridge FDB lacks a local entry on primary WAN nbif1.")


async def verify(session, diagnose):
    journal = session.journal
    journal.event("snapshot", point="before")
    before = await diagnose(session, display=False)
    check_management(before)
    print("8 read-only checks passed.", flush=True)
    missing = await session.command("ip link show dev nxctl_absent")
    if not missing.rc or not missing.output.strip():
        raise ControlError("Nonzero exit-code control did not produce the expected error.")
    journal.event("nonzero_verified", rc=missing.rc, conclusion="pass")
    try:
        await session.command("id", timeout=0.000001)
    except Deadline as exc:
        if str(exc) != "command_overran_deadline":
            raise
    else:
        raise ControlError("The controlled id deadline did not expire.")
    old = session.sid
    await session.connect()
    journal.event("reconnect_verified", previous=old, current=session.sid, conclusion="pass")
    print("Nonzero exit, controlled deadline, and new root session verified.", flush=True)
    remote = "/tmp/routerctl-proof-" + secrets.token_hex(10) + ".bin"
    payload = b"NX1-T phase 1\r\n\x00" + bytes(range(256)) * 257 + secrets.token_bytes(32)
    with tempfile.TemporaryDirectory(prefix="proof-", dir=journal.path.parent) as directory:
        source = Path(directory) / "source.bin"
        copy = Path(directory) / "roundtrip.bin"
        source.write_bytes(payload)
        expected = await upload(session, source, remote)
        try:
            if await download(session, remote, copy) != expected or copy.read_bytes() != payload:
                raise ControlError("Round-trip bytes differ from the test fixture.")
        finally:
            if session.verified:
                # Clean only this run's UUID-named proof, after checking its identity again.
                with device_write_lock(journal.path.parent):
                    from checkpoint import prechange
                    async with prechange(session, "verify-cleanup", f"Remove verified proof {remote}",
                                         "The generated test bytes can be recreated locally."):
                        if await fingerprint(session, remote, await applets(session)) != expected:
                            raise ControlError("Proof file changed before cleanup. Stopped.")
                        (await session._operation(f"rm {remote} && [ ! -e {remote} ] && [ ! -L {remote} ]")).require()
            else:
                journal.event("cleanup_deferred", path=remote, reason="session unverified")
        journal.event("roundtrip_verified", remote=remote, bytes=expected[0], sha256=expected[1],
                      bytewise_equal=True, remote_proof_removed=True)
    journal.event("snapshot", point="after")
    after = await diagnose(session, display=False)
    check_management(after)
    states = stable_state(before), stable_state(after)
    changed = [key for key in states[0] if states[0][key] != states[1][key]]
    journal.event("snapshot_comparison", changed=", ".join(changed),
                  conclusion="changed" if changed else "equal")
    if changed:
        raise ControlError("Configuration observations changed during the test: " + ", ".join(changed))
    print("PASS: binary round trip, cleanup, and before/after observations.", flush=True)
