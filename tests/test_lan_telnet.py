import asyncio
from contextlib import contextmanager, redirect_stdout
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import StringIO
import json
from pathlib import Path
import re
import sys
from tempfile import TemporaryDirectory
from threading import Thread
import unittest
from unittest.mock import AsyncMock, patch
from urllib.parse import parse_qs, urlsplit

import telnetlib3

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import checkpoint
import lan_telnet
import router_session
from router_session import ControlError, Credentials, Deadline, Journal, Session
from routerctl import dispatch, parser


FAKE = Credentials("fake-login", "fake-su", "fake cgi&secret!")
ROUTE = {"source": "127.0.0.1", "interface_index": 1, "next_hop": "0.0.0.0"}


@contextmanager
def http_fixture(status=200, payload=lan_telnet.SUCCESS):
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            requests.append(urlsplit(self.path))
            self.send_response(status)
            if status == 302:
                self.send_header("Location", "/redirect-must-not-run")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *_args):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        thread.start()
        try:
            def loopback_connection(host, port, *, timeout, source_address):
                if (host, port, source_address) != ("192.168.2.1", 80, ("127.0.0.1", 0)):
                    raise AssertionError("Expected a source-bound request to the fixed management endpoint")
                return HTTPConnection("127.0.0.1", server.server_port, timeout=timeout, source_address=source_address)

            with patch.object(lan_telnet, "HTTPConnection", side_effect=loopback_connection):
                yield requests
        finally:
            server.shutdown()
            thread.join()


class LocalPrerequisitesTests(unittest.TestCase):
    def test_saved_credentials_ignore_environment_override(self):
        saved = {"NX1T_CGI_PASSWORD": FAKE.cgi, "NX1T_LOGIN_PASSWORD": FAKE.login, "NX1T_SU_PASSWORD": FAKE.root}
        with patch("credential_store.load_store", return_value=saved), patch.dict("os.environ", {
            "NX1T_CGI_PASSWORD": "ignore-cgi", "NX1T_LOGIN_PASSWORD": "ignore-login", "NX1T_SU_PASSWORD": "ignore-su",
        }):
            self.assertEqual(Credentials.load(saved_only=True), FAKE)
        with patch("credential_store.load_store", return_value={}), self.assertRaisesRegex(ControlError, "no saved"):
            Credentials.load(saved_only=True)

    def test_route_requires_on_link_management_address_on_same_interface(self):
        source = {"type": "MSFT_NetIPAddress", "source": "192.168.2.62", "index": 5}
        route = {"type": "MSFT_NetRoute", "nextHop": "0.0.0.0", "index": 5}
        with patch.object(lan_telnet.subprocess, "run") as run:
            run.return_value.stdout = json.dumps([source, route])
            self.assertEqual(lan_telnet.direct_route()["source"], "192.168.2.62")
            for rows in ([source, {**route, "nextHop": "192.168.2.253"}],
                         [source, {**route, "index": 6}], [{**source, "source": "10.0.0.5"}, route]):
                run.return_value.stdout = json.dumps(rows)
                with self.assertRaisesRegex(ControlError, "directly attached"):
                    lan_telnet.direct_route()

    def test_http_redirect_is_not_followed_even_with_success_text(self):
        with http_fixture(status=302) as requests:
            self.assertEqual(lan_telnet.send_enablement(ROUTE["source"], FAKE.cgi), (302, False))
        self.assertEqual([request.path for request in requests], ["/cgi-bin/telnet"])


class EnablementTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        directory = self.enterContext(TemporaryDirectory())
        self.directory = Path(directory)
        self.checkpoints = self.directory / "checkpoints"
        self.logs = self.directory / "logs"
        self.enterContext(patch.object(checkpoint, "CKDIR", self.checkpoints))
        self.journal = Journal(FAKE, self.logs)
        self.addCleanup(self.journal.close)
        self.session = Session(FAKE, self.journal)
        self.addAsyncCleanup(self.session.close)
        self.enterContext(patch.object(lan_telnet, "direct_route", return_value=ROUTE))

    def events(self):
        return [json.loads(line) for line in self.journal.path.read_text(encoding="utf-8").splitlines()]

    async def test_explicit_cli_refused_cgi_ready_telnet_su_and_uid_zero(self):
        received = []

        async def shell(reader, writer):
            for prompt in (b"login: ", b"Password: ", b"user$ ", b"Password: "):
                writer.write(prompt)
                await writer.drain()
                received.append((await reader.readline()).strip().decode())
            writer.write(b"root# ")
            await writer.drain()
            script = []
            while line := await reader.readline():
                script.append(line)
                if line.strip() == b"}":
                    break
            received.append(b"\n".join(script).decode())
            markers = re.findall(rb"'(NX1T_(?:BEGIN|END)_[0-9a-f]+)' '([0-9a-f]+)'", b"".join(script))
            start, end = [b"".join(token) for token in markers]
            writer.write(b"\r\n" + start + b"\r\nuid=0(root) gid=0(root)\r\n" + end + b" 0\r\nroot# ")
            await writer.drain()

        server = await telnetlib3.create_server(host="127.0.0.1", port=0, shell=shell, encoding=False)
        try:
            port = server.sockets[0].getsockname()[1]
            options = parser().parse_args(["check", "--enable-telnet"])
            out = StringIO()
            with (http_fixture(payload=b"<p>" + lan_telnet.SUCCESS + b"</p>" + FAKE.cgi.encode()) as requests,
                  patch.object(lan_telnet, "tcp_status", side_effect=["refused", "refused", "open", "refused", "open"]),
                  patch.object(router_session, "HOST", "127.0.0.1"), patch.object(router_session, "PORT", port),
                  redirect_stdout(out)):
                self.assertEqual(await dispatch(options, self.session), 0)
            self.assertEqual(len(requests), 1)
            self.assertEqual(parse_qs(requests[0].query), {"enable": ["true"], "user": ["useradmin"], "pwd": [FAKE.cgi]})
            self.assertEqual(received[:4], ["useradmin", FAKE.login, "su", FAKE.root])
            self.assertIn("id", received[4].splitlines())
            self.assertIn("uid=0", out.getvalue())
            self.assertTrue(self.session.verified)
            rows = self.events()
            names = [row["event"] for row in rows]
            self.assertLess(names.index("root_verified"), names.index("change_verified"))
            pre_change = checkpoint.read(next(row["checkpoint_id"] for row in rows if row["event"] == "change_intent"))
            self.assertEqual(pre_change["queries"]["tcp23"], "refused")
            self.assertFalse(pre_change["complete"])
            self.assertFalse(checkpoint.resume_state(logs=self.logs)["block_write"])
            all_output = out.getvalue() + json.dumps(rows) + json.dumps(pre_change)
            for field in (*FAKE.secret_forms(), "pwd="):
                self.assertNotIn(field, all_output)
        finally:
            await self.session.close()
            server.close()
            await server.wait_closed()

    async def test_open_listener_remains_read_only(self):
        with (patch.object(lan_telnet, "tcp_status", return_value="open"),
              patch.object(lan_telnet, "send_enablement") as send,
              patch.object(self.session, "connect", new=AsyncMock(return_value="root")) as connect):
            self.assertEqual(await lan_telnet.connect_with_enablement(self.session), "root")
        send.assert_not_called()
        connect.assert_awaited_once_with(source=ROUTE["source"])

    async def test_ambiguous_port_probe_never_calls_cgi(self):
        with (patch.object(lan_telnet, "tcp_status", return_value="timeout"),
              patch.object(lan_telnet, "send_enablement") as send,
              self.assertRaisesRegex(ControlError, "did not explicitly refuse")):
            await lan_telnet.connect_with_enablement(self.session)
        send.assert_not_called()

    async def test_timeout_is_durable_unknown_and_blocks_a_second_attempt(self):
        with (patch.object(lan_telnet, "tcp_status", side_effect=["refused", "refused", "open"] * 2),
              patch.object(lan_telnet, "send_enablement", side_effect=Deadline("test timeout")) as send):
            with self.assertRaises(Deadline):
                await lan_telnet.connect_with_enablement(self.session)
            state = checkpoint.resume_state(logs=self.logs)
            self.assertTrue(state["block_write"])
            self.assertEqual(state["unknown_commands"][0]["effect"], "write")
            with self.assertRaisesRegex(ControlError, "unresolved writes"):
                await lan_telnet.connect_with_enablement(self.session)
        send.assert_called_once()

    async def test_http_success_does_not_close_intent_if_root_check_fails(self):
        with (patch.object(lan_telnet, "tcp_status", side_effect=["refused", "refused", "open", "open"]),
              patch.object(lan_telnet, "send_enablement", return_value=(200, True)),
              patch.object(self.session, "connect", new=AsyncMock(side_effect=ControlError("id did not verify UID 0"))),
              self.assertRaisesRegex(ControlError, "did not verify UID 0")):
            await lan_telnet.connect_with_enablement(self.session)
        self.assertNotIn("change_verified", [row["event"] for row in self.events()])
        self.assertTrue(checkpoint.resume_state(logs=self.logs)["block_write"])
