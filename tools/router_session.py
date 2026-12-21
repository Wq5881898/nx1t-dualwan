"""Framed, non-replaying Telnet sessions for the NX1-T management port."""

import asyncio
from dataclasses import dataclass, field
from datetime import datetime, timezone
import getpass
import json
import os
from pathlib import Path
import re
import secrets
import sys
import time
from urllib.parse import quote, quote_plus

import telnetlib3
from observations import compile_query


ROOT = Path(__file__).resolve().parents[1]
HOST, PORT = "192.168.2.1", 23
LOGIN = re.compile(rb"(?:^|[\r\n])[^\r\n]{0,100}(?:login|username|user name)\s*:[ \t]*\Z", re.I)
PASSWORD = re.compile(rb"(?:^|[\r\n])[^\r\n]{0,80}password\s*:[ \t]*\Z", re.I)
SHELL = re.compile(rb"(?:^|[\r\n])[^\r\n]{0,120}[#$>][ \t]*\Z")
ROOT_ID = re.compile(r"(?m)^uid=0(?:\(|\s|$)")
MAX_CAPTURE = 32 * 1024 * 1024
DIAGNOSTICS = (
    "id", "uname -a", "uptime", "ip link show", "ip -4 addr show",
    "brctl show", "ip rule show", "cat /proc/net/wan_bridge/wb_fdb",
)


class ControlError(Exception):
    """A reported failure. Retrying a command is always a caller decision."""


class LinkLost(ControlError):
    pass


class Deadline(ControlError):
    pass


def read_script(text):
    # Emit only canonical phase-one queries, including callers of the Python API.
    commands = []
    for part in text.split("&&"):
        words = " ".join(part.split())
        rendered = compile_query(words)
        if rendered is None:
            raise ControlError("Command is outside the reviewed read-only list.")
        commands.append(rendered)
    return " &&\n".join(commands)


@dataclass(repr=False)
class Credentials:
    login: str = field(repr=False)
    root: str = field(repr=False)
    cgi: str | None = field(default=None, repr=False)

    @classmethod
    def load(cls, *, saved_only=False):
        from credential_store import CredentialStoreError, PROMPTS, load_store, valid

        supplied = {name: None if saved_only else os.environ.get(name) for name, _ in PROMPTS}
        try:
            stored = load_store() if not all(supplied.values()) else {}
        except CredentialStoreError as exc:
            raise ControlError(str(exc)) from exc
        if saved_only and not stored:
            raise ControlError("The current Windows user has no saved NX1-T credentials.")

        def secret(name, prompt):
            value = supplied[name] or stored.get(name)
            if not value:
                if not sys.stdin.isatty():
                    raise ControlError(f"The local credential file, an interactive console, or {name} is required.")
                value = getpass.getpass(prompt)
            if not valid(value):
                raise ControlError("Expected a nonempty printable ASCII Telnet password.")
            return value

        cgi = supplied["NX1T_CGI_PASSWORD"] or stored.get("NX1T_CGI_PASSWORD")
        if cgi and not valid(cgi):
            raise ControlError("Expected a printable ASCII Web CGI password.")
        return cls(secret("NX1T_LOGIN_PASSWORD", "Telnet password: "),
                   secret("NX1T_SU_PASSWORD", "su password: "), cgi)

    def secret_forms(self):
        return {form for value in (self.login, self.root, self.cgi) if value
                for form in (value, quote(value, safe=""), quote_plus(value, safe=""))}

    def redact(self, text):
        for value in sorted(self.secret_forms(), key=len, reverse=True):
            text = text.replace(value, "[redacted]")
        return text


def utc():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


class Journal:
    def __init__(self, credentials, directory=None):
        directory = directory or ROOT / "logs"
        directory.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
        self.path = directory / f"{stamp}-{secrets.token_hex(4)}.jsonl"
        self.file = self.path.open("x", encoding="utf-8", buffering=1)
        self.credentials = credentials

    def event(self, event, **fields):
        # Redact before JSON escaping, including tails from protocol failures.
        record = {"utc": utc(), "event": event, **fields}
        for key, value in record.items():
            if isinstance(value, str):
                record[key] = self.credentials.redact(value)
        self.file.write(json.dumps(record, ensure_ascii=False) + "\n")
        self.file.flush()
        os.fsync(self.file.fileno())

    def close(self):
        self.file.close()


@dataclass
class Result:
    output: str
    rc: int

    def require(self):
        if self.rc:
            raise ControlError(f"Remote exit {self.rc}: {self.output.strip()[:300]}")
        return self


def decode(data):
    return re.sub(rb"\r+\n", b"\n", data).replace(b"\r\x00", b"\r").decode("utf-8", "replace")


class Wire:
    def __init__(self, reader, writer):
        self.reader, self.writer = reader, writer
        self.pending = bytearray()

    async def until(self, pattern, limit=MAX_CAPTURE):
        offset = 0
        while True:
            match = pattern.search(self.pending, offset)
            if match:
                before = bytes(self.pending[:match.start()])
                matched = bytes(match.group())
                del self.pending[:match.end()]
                return before, matched
            if len(self.pending) > limit:
                raise ControlError(f"Telnet capture exceeded {limit} bytes.")
            offset = max(0, len(self.pending) - 512)
            chunk = await self.reader.read(16384)
            if not chunk:
                raise LinkLost("Telnet EOF before the expected response.")
            self.pending.extend(chunk)

    async def send(self, text):
        self.writer.write(text.replace("\n", "\r\n").encode("ascii") + b"\r\n")
        await self.writer.drain()


class Frame:
    def __init__(self, script):
        self.token = secrets.token_hex(16)
        start, end = (f"NX1T_{kind}_{self.token}" for kind in ("BEGIN", "END"))
        # The two halves never form a literal marker in the echoed shell input.
        def halves(marker):
            return f"'{marker[:-16]}' '{marker[-16:]}'"

        self.script = ("{\n" + f"printf '\\n%s%s\\n' {halves(start)}\n"
                       + "(\n" + script + "\n)\n"
                       + f"printf '\\n%s%s %d\\n' {halves(end)} \"$?\"\n" + "}")
        self.start = re.compile(rb"(?:^|\n)" + start.encode() + rb"\r*\n")
        self.end = re.compile(rb"(?:\r*\n)" + end.encode() + rb" [0-9]{1,3}\r*\n")
        self.started = False

    async def collect(self, wire):
        if not self.started:
            await wire.until(self.start)
            self.started = True
        data, marker = await wire.until(self.end)
        return Result(decode(data), int(marker.split()[-1]))


class Session:
    def __init__(self, credentials, journal, timeout=12.0):
        self.credentials, self.journal, self.timeout = credentials, journal, timeout
        self.wire = None
        self.verified = False
        self.local_ip = None
        self.sid = None
        self.write_checkpoint = None
        self.operation_id = None

    async def connect(self, *, source=None):
        await self.close()
        self.sid = secrets.token_hex(4)
        stage = "TCP/Telnet negotiation"
        try:
            reader, writer = await asyncio.wait_for(telnetlib3.open_connection(
                HOST, PORT, encoding=False, term="dumb", cols=160, rows=48,
                connect_timeout=5, connect_minwait=0.05, connect_maxwait=0.6,
                compression=False, send_environ=(), local_addr=(source, 0) if source else None,
            ), 7)
            self.wire = Wire(reader, writer)
            self.local_ip = writer.get_extra_info("sockname")[0]
            if source and self.local_ip != source:
                raise ControlError("Telnet did not bind the verified LAN source.")
            self.journal.event("connected", session=self.sid, source=self.local_ip,
                               host=HOST, port=PORT, library=telnetlib3.__version__)
            async with asyncio.timeout(10):
                stage = "login prompt"
                await self.wire.until(LOGIN, 65536)
                await self.wire.send("useradmin")
                stage = "login password prompt"
                await self.wire.until(PASSWORD, 65536)
                await self.wire.send(self.credentials.login)
                stage = "user shell prompt"
                await self.wire.until(SHELL, 65536)
                stage = "su password prompt"
                await self.wire.send("su")
                await self.wire.until(PASSWORD, 65536)
                await self.wire.send(self.credentials.root)
                stage = "privileged shell prompt"
                await self.wire.until(SHELL, 65536)
            stage = "root id"
            identity = await self._execute("id", 5, classify=False)
            if identity.rc or not ROOT_ID.search(identity.output):
                raise ControlError("id did not verify UID 0.")
            self.verified = True
            self.journal.event("root_verified", session=self.sid)
            return identity
        except (OSError, TimeoutError, ControlError) as exc:
            message = str(exc) or type(exc).__name__
            # Prompt excerpts before/after secrets are deliberately never persisted.
            if self.wire and stage == "login prompt":
                message += " | greeting: " + decode(bytes(self.wire.pending[-350:]))
            self.journal.event("connection_failure", session=self.sid, stage=stage, detail=message)
            await self.close()
            raise ControlError(f"{stage}: {message}") from exc

    async def close(self):
        self.verified = False
        self.write_checkpoint = None
        self.operation_id = None
        if self.wire:
            writer, self.wire = self.wire.writer, None
            writer.close()
            try:
                await asyncio.wait_for(writer.wait_closed(), 1)
            except (OSError, TimeoutError):
                pass

    async def command(self, query, timeout=None):
        return await self._operation(read_script(query), timeout, effect="read")

    async def _operation(self, script, timeout=None, *, payload=False, effect="write", classify=True):
        """Only for fixed internal transfer templates and validated read-only queries."""
        if not self.verified:
            raise ControlError("An independently verified root session is required.")
        if effect not in ("read", "write") or (effect == "write" and not self.write_checkpoint):
            raise ControlError("A durable pre-change checkpoint is required for writes.")
        return await self._execute(script, self.timeout if timeout is None else timeout,
                                   classify=classify, payload=payload, effect=effect)

    async def _execute(self, script, timeout, *, classify, payload=False, effect="read"):
        frame = Frame(script)
        started = time.monotonic()
        log = self.journal.event
        fields = {"session": self.sid, "command_id": frame.token, "effect": effect,
                  "checkpoint_id": self.write_checkpoint, "operation_id": self.operation_id}
        log("command_start", **fields, command=script, timeout_s=timeout, outcome="prepared")

        def record(result, verdict):
            output = "[file payload omitted]" if payload else result.output
            log("command_result", **fields, rc=result.rc, output=output,
                elapsed_s=round(time.monotonic() - started, 6), conclusion=verdict, outcome="known")

        try:
            # Hand off the frame once; a drain timeout has an unknown delivery state.
            async with asyncio.timeout(timeout):
                await self.wire.send(frame.script)
                if effect == "write":
                    log("command_sent", **fields, outcome="unknown")
                result = await frame.collect(self.wire)
            record(result, "ok" if result.rc == 0 else "remote_nonzero")
            return result
        except TimeoutError:
            self.verified = False
            partial = decode(bytes(self.wire.pending)) if frame.started and not payload else ""
            log("deadline", **fields, begin_seen=frame.started, partial_output=partial,
                elapsed_s=round(time.monotonic() - started, 6), rc=None, outcome="unknown")
            try:
                async with asyncio.timeout(2):
                    late = await frame.collect(self.wire)
                record(late, "completed_after_deadline")
                cause = "command_overran_deadline"
            except (TimeoutError, OSError, ControlError):
                cause = await self._probe(frame.started) if classify else "no_root_shell_response"
            log("timeout_classification", **fields, conclusion=cause, replayed=False)
            raise Deadline(cause)
        except (OSError, ControlError) as exc:
            self.verified = False
            partial = decode(bytes(self.wire.pending)) if frame.started and not payload else ""
            log("command_failure", **fields, rc=None, partial_output=partial,
                elapsed_s=round(time.monotonic() - started, 6), detail=str(exc), replayed=False, outcome="unknown")
            if classify and isinstance(exc, (LinkLost, OSError)):
                evidence = await self._probe(frame.started, disconnected=True)
                log("disconnect_classification", **fields, conclusion=evidence, replayed=False)
            raise

    async def _probe(self, begin_seen, *, disconnected=False):
        # One independent, read-only login/id. Never send a probe into the busy PTY.
        probe = Session(self.credentials, self.journal)
        try:
            await probe.connect()
        except ControlError as exc:
            if str(exc).startswith("TCP/Telnet negotiation:"):
                return f"management_transport_unavailable ({exc})"
            return f"transport_open_login_or_shell_unresponsive ({exc})"
        finally:
            await probe.close()
        if disconnected:
            return "telnet_session_lost_new_root_shell_verified"
        if begin_seen:
            return "independent_shell_ok_original_command_still_running_or_blocked"
        return "independent_shell_ok_original_shell_did_not_start_frame"
