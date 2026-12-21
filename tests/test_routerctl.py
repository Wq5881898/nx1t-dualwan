import asyncio
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import AsyncMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from routerctl import DIAGNOSTICS, read_script
from router_session import ControlError, Credentials, Deadline, Frame, Journal, LinkLost, Session, Wire
from router_transfer import device_write_lock, local_destination, remote_path


class Reader:
    def __init__(self, chunks):
        self.chunks = iter(chunks)

    async def read(self, _):
        return next(self.chunks, b"")


class GuardTests(unittest.TestCase):
    def test_only_phase_one_commands(self):
        for command in DIAGNOSTICS:
            self.assertEqual(read_script(command), command)
        self.assertEqual(read_script("id    && uptime"), "id &&\nuptime")
        self.assertEqual(read_script("ip link show dev br0"), "ip link show dev br0")
        self.assertEqual(read_script("iptables -t filter -S"), "iptables -t filter -S")
        self.assertEqual(read_script("ip route show table 102"), "ip route show table 102")
        for forbidden in ("brctl delbr br_wan2", "ip link del br_wan2", "brctl delif x y",
                          "cat /proc/tm/l2", "siswitch -showport", "siswitch -getacl",
                          "iptables -F", "reboot", "id; reboot", "id && reboot",
                          "ip6tables -t filter -A INPUT -j DROP", "cat /tmp/wan2-reviewed/../../etc/passwd",
                          "id\nuptime", "id > /tmp/value", "ip link show dev br0$(id)",
                          "cat /proc/net/wan_bridge/../../tm/l2", "id | sh", "id\u0000"):
            with self.subTest(forbidden=forbidden), self.assertRaises(ControlError):
                read_script(forbidden)

    def test_paths_and_lock(self):
        for path in ("/tmp/../x", "/tmp/wan2-dhcp.sh", "/tmp/-o", "/tmp/a;b", "/tmp/busybox-arm-softfloat",
                     "/tmp/udhcpc.log", "/tmp/", "/etc/a", "/tmp/dir/a", "/tmp/$(id)"):
            with self.subTest(path=path), self.assertRaises(ControlError):
                remote_path(path, upload=True)
        self.assertEqual(remote_path("/tmp/a.bin", upload=True), "/tmp/a.bin")
        self.assertEqual(remote_path("/var/log/dhcp.log", upload=False), "/var/log/dhcp.log")
        for target in (Path(__file__), Path(__file__).resolve().parents[2] / "sibling.txt"):
            with self.assertRaises(ControlError):
                local_destination(target)
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            with device_write_lock(directory), self.assertRaises(ControlError):
                with device_write_lock(directory):
                    self.fail("a second writer acquired the lock")
            with device_write_lock(directory):
                pass

    def test_redaction_precedes_serialization(self):
        credentials = Credentials('long"fictional!', 'long"fictional')
        with tempfile.TemporaryDirectory() as directory:
            log = Journal(credentials, Path(directory))
            log.event("test", detail=credentials.login + " " + credentials.root)
            log.close()
            self.assertEqual(json.loads(log.path.read_text())["detail"], "[redacted] [redacted]")


class FrameTests(unittest.IsolatedAsyncioTestCase):
    async def test_public_session_rejects_mutation_before_transport(self):
        s = Session(Credentials("fictional", "testing"), None)
        s.verified = True
        with self.assertRaisesRegex(ControlError, "read-only"):
            await s.command("ip link set br0 down")
        with self.assertRaisesRegex(ControlError, "checkpoint"):
            await s._operation("echo test", effect="write")

    async def test_command_intent_survives_eof_with_unknown_outcome(self):
        class Writer:
            def write(self, data):
                rows = [json.loads(line) for line in journal.path.read_text().splitlines()]
                self.last = rows[-1]

            async def drain(self):
                return

        with tempfile.TemporaryDirectory() as tmp:
            c = Credentials("fictional", "testing")
            journal = Journal(c, Path(tmp))
            s = Session(c, journal)
            writer = Writer()
            s.wire, s.verified = Wire(Reader([]), writer), True
            try:
                with patch.object(s, "_probe", new=AsyncMock(return_value="independent root reachable")):
                    with self.assertRaises(LinkLost):
                        await s.command("uptime")
                self.assertEqual(writer.last["outcome"], "prepared")
                rows = [json.loads(line) for line in journal.path.read_text().splitlines()]
                self.assertEqual([r["event"] for r in rows], ["command_start", "command_failure", "disconnect_classification"])
                self.assertEqual(rows[1]["outcome"], "unknown")
                self.assertIsNone(rows[1]["rc"])
                self.assertFalse(s.verified)
            finally:
                journal.close()

    async def test_fragmented_echo_and_binary_boundaries(self):
        frame = Frame("id")
        start = ("NX1T_BEGIN_" + frame.token).encode()
        end = ("NX1T_END_" + frame.token).encode()
        self.assertNotIn(start, frame.script.encode())
        self.assertNotIn(end, frame.script.encode())
        echo = b"# " + frame.script.encode() + b"\r\n"
        chunks = echo + start + b"\r\nfirst\r\n# not a prompt\r\n" + end + b" 37\r\n# "
        for width in (1, 7, 32768):
            frame.started = False
            wire = Wire(Reader(chunks[i:i+width] for i in range(0, len(chunks), width)), None)
            result = await frame.collect(wire)
            self.assertEqual((result.output, result.rc), ("first\n# not a prompt", 37))

    async def test_long_script_and_large_output(self):
        frame = Frame(read_script(" && ".join(["id"] * 2048)))
        self.assertLess(max(map(len, frame.script.splitlines())), 160)
        # Feed the actual POSIX shell when Git for Windows supplies bash.
        bash = Path("C:/Program Files/Git/bin/bash.exe")
        if bash.exists():
            short = Frame("printf 'abc'\n(exit 19)")
            shell = subprocess.run([str(bash), "--noprofile", "--norc"], input=short.script.encode(),
                                   capture_output=True, timeout=10, check=True)
            parsed = await short.collect(Wire(Reader([shell.stdout]), None))
            self.assertEqual((parsed.output, parsed.rc), ("abc", 19))
            script = b"id() { printf 'fixture\\n'; }\n" + frame.script.encode()
            shell = subprocess.run([str(bash), "--noprofile", "--norc"], input=script,
                                   capture_output=True, timeout=10, check=True)
            parsed = await frame.collect(Wire(Reader([shell.stdout]), None))
            self.assertEqual((parsed.output, parsed.rc), ("fixture\n" * 2048, 0))
            frame.started = False
        body = b"a" * (1024 * 1024) + b"\r\n"
        chunks = [f"NX1T_BEGIN_{frame.token}\r\n".encode()]
        chunks += [body[i:i+10001] for i in range(0, len(body), 10001)]
        chunks += [f"\r\nNX1T_END_{frame.token} 0\r\n".encode()]
        result = await frame.collect(Wire(Reader(chunks), None))
        self.assertEqual(result.output, "a" * (1024 * 1024) + "\n")
        self.assertEqual(result.rc, 0)

    async def test_eof_is_never_a_success_marker(self):
        frame = Frame("id")
        wire = Wire(Reader([f"NX1T_BEGIN_{frame.token}\npartial".encode()]), None)
        with self.assertRaises(LinkLost):
            await frame.collect(wire)

    async def test_timeout_is_not_replayed(self):
        class SlowReader:
            async def read(self, _):
                await asyncio.sleep(0.04)
                return output
        sent = []
        class Writer:
            def write(self, data):
                nonlocal output
                sent.append(data)
                token = re.search(rb"'NX1T_BEGIN_([0-9a-f]+)' '([0-9a-f]+)'", data)
                key = token[1] + token[2]
                output = b"NX1T_BEGIN_" + key + b"\nlate\n\nNX1T_END_" + key + b" 0\n"
            async def drain(self):
                pass
        output = b""
        with tempfile.TemporaryDirectory() as directory:
            c = Credentials("fictional", "testing")
            journal = Journal(c, Path(directory))
            s = Session(c, journal)
            s.wire, s.verified = Wire(SlowReader(), Writer()), True
            try:
                with self.assertRaisesRegex(Deadline, "overran"):
                    await s.command("id", timeout=0.001)
                with self.assertRaises(ControlError):
                    await s.command("uptime")
                self.assertEqual(len(sent), 1)
            finally:
                journal.close()

    async def test_control_channel_evidence(self):
        s = Session(Credentials("fictional", "testing"), None)
        with patch.object(Session, "connect", new=AsyncMock(return_value=None)):
            self.assertIn("still_running_or_blocked", await s._probe(True))
            self.assertIn("did_not_start", await s._probe(False))
        for error, verdict in [("TCP/Telnet negotiation: timeout", "transport_unavailable"),
                               ("root id: deadline", "shell_unresponsive")]:
            with patch.object(Session, "connect", new=AsyncMock(side_effect=ControlError(error))):
                self.assertIn(verdict, await s._probe(False))


if __name__ == "__main__":
    unittest.main()
