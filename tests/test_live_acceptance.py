import asyncio
from contextlib import contextmanager, redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import AsyncMock, Mock, patch

from test_recovery import FIXTURE_BUSYBOX, FIXTURE_BUSYBOX_SHA, ROOT, OLD, snapshot

import live_acceptance as live
import recovery
from router_session import Credentials, ControlError, Journal, LinkLost, Result


class LiveAcceptanceTests(unittest.IsolatedAsyncioTestCase):
    def test_oem_lease_requires_bound_and_actual_source_address(self):
        before = snapshot()
        query = "sidbg 1 dhcp4c all"
        good = ("**********inst[0]*********\n****ifname = nbif1\n****state = BOUND\n"
                "****ipaddr = 10.0.0.59\n****gateway = 10.0.0.1\n****serverAddr = 10.0.0.1\n"
                "****leasetime = 172800\n")
        before["queries"][query] = {"output": good, "rc": 0}
        self.assertEqual(live.require_oem_wan1_lease(before)["state"], "BOUND")
        for case in (good.replace("BOUND", "SELECTING"), good.replace("10.0.0.59", "10.0.0.60")):
            before["queries"][query]["output"] = case
            with self.assertRaises(ControlError):
                live.require_oem_wan1_lease(before)

    async def test_reboot_eof_retains_intent_and_prevents_second_send(self):
        before = {**snapshot(), "experiment": live.EXPERIMENT, "stage": "authorized-pre-reboot"}
        planned = recovery.build_plan(before, before, mode_confirmed=True)
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            journal = Journal(Credentials("test-login", "test-su"), path)
            session = Mock(journal=journal, local_ip="192.168.2.2")
            session._operation = AsyncMock(side_effect=LinkLost("mock EOF"))
            observer = {"source": session.local_ip, "wlan_management": True, "management_ip": True}
            try:
                with (patch.object(live, "REBOOT_RECORD", path / "intent.json"),
                      patch.object(live, "stable_reference", return_value=(before, planned)),
                      patch.object(live, "release_evidence", return_value={}),
                      patch.object(live, "resume_state", return_value={"block_write": False}),
                      patch.object(live, "capture", new=AsyncMock(return_value=before)),
                      patch.object(live, "require_oem_wan1_lease"),
                      patch.object(live, "network_observation", new=AsyncMock(return_value=observer)),
                      patch.object(live, "watch_reboot", new=AsyncMock(return_value="telnet_port_ready")),
                      redirect_stdout(io.StringIO())):
                    first = await live.reboot_once(session, before["id"], OLD)
                    with self.assertRaisesRegex(ControlError, "already recorded"):
                        await live.reboot_once(session, before["id"], OLD)
                    self.assertEqual(first["old_boot"], OLD)
                    self.assertEqual(session._operation.await_count, 1)
                    self.assertEqual(session._operation.call_args.args[0].splitlines()[-1], "reboot")
                    events = [json.loads(line) for line in journal.path.read_bytes().splitlines()]
                    self.assertIn("reboot_telnet_disconnected", {r["event"] for r in events})
                    self.assertNotIn("change_verified", {r["event"] for r in events})
                    self.assertIsNone(session.write_checkpoint)
            finally:
                journal.close()

    async def test_watch_waits_for_departure_and_distinguishes_closed_telnet(self):
        up = {"wlan_management": True, "management_ip": True, "tcp23": "open", "tcp80": "open", "tcp443": "open"}
        lost = dict(up, wlan_management=False, management_ip=False, tcp23="not_probed",
                    tcp80="not_probed", tcp443="not_probed")
        ready_except_telnet = dict(up, tcp23="refused")
        with (patch.object(live, "network_observation",
                           new=AsyncMock(side_effect=[up, lost, *[ready_except_telnet]*3])),
              patch.object(live.asyncio, "sleep", new=AsyncMock()), redirect_stdout(io.StringIO())):
            journal = Mock()
            verdict = await live.watch_reboot(journal, asyncio.Event())
            self.assertEqual(verdict, "check_manual_telnet_enablement")
            self.assertEqual(journal.event.call_count, 5)

    async def test_first_install_preserves_busybox_executable_prefix_and_readback(self):
        name = "busybox-arm-softfloat"
        session = Mock(local_ip="192.168.2.2")
        session._operation = AsyncMock(return_value=Result("", 0))

        @contextmanager
        def server(*args):
            yield "http://192.168.2.2:4567/fixture"

        with (patch.object(recovery, "serve_file", server),
              patch.dict(recovery.STABLE, {name: FIXTURE_BUSYBOX_SHA})):
            await recovery._install(session, name, FIXTURE_BUSYBOX, OLD)
        transfer = session._operation.call_args_list
        self.assertEqual(len(transfer), 4)
        self.assertRegex(transfer[1].args[0], r"wget -O /tmp/\.nx1t-restore-[0-9a-f]+/busybox-arm-softfloat ")
        self.assertRegex(transfer[2].args[0], r"(?m)^/tmp/\.nx1t-restore-[0-9a-f]+/busybox-arm-softfloat ln -T ")
        self.assertIn("factory_hash /tmp/busybox-arm-softfloat", transfer[3].args[0])
        self.assertEqual(transfer[3].kwargs["effect"], "read")

    async def test_simultaneous_probes_require_both_full_summaries(self):
        doc = snapshot()
        ok = "3 packets transmitted, 3 packets received, 0% packet loss\n"
        session = Mock(credentials=Credentials("test-login", "test-su"), local_ip="192.168.2.2", sid="wan1")
        second = Mock(local_ip=session.local_ip, sid="wan2", connect=AsyncMock(), close=AsyncMock())
        arrived, both_running = set(), asyncio.Event()

        def runner(dev, address):
            async def operation(script, *, effect):
                self.assertEqual(effect, "read")
                self.assertIn(f"ip route get 1.1.1.1 from {address}", script)
                self.assertIn(f"ping -I {address}", script)
                arrived.add(dev)
                if len(arrived) == 2:
                    both_running.set()
                await asyncio.wait_for(both_running.wait(), 1)
                return Result(f"1.1.1.1 from {address} via 10.0.0.1 dev {dev}\n{ok}", 0)
            return AsyncMock(side_effect=operation)

        session._operation = runner("nbif1", "10.0.0.59")
        second._operation = runner("br_wan2", "10.0.0.12")
        with patch.object(live, "read", return_value=doc), patch.object(live, "Session", return_value=second):
            output = await live.simultaneous_pings(session, doc["id"])
            self.assertEqual(output.count(ok.strip()), 2)
            self.assertEqual(arrived, {"nbif1", "br_wan2"})
            session.journal.event.assert_called_once_with("simultaneous_probes_verified", checkpoint_id=doc["id"],
                                                          boot_id=OLD, wan1_session="wan1", wan2_session="wan2")
            second._operation = AsyncMock(return_value=Result(
                "1.1.1.1 from 10.0.0.12 via 10.0.0.1 dev br_wan2\n" + ok.replace("3 packets received", "1 packets received"), 0))
            with self.assertRaisesRegex(ControlError, "three replies"):
                await live.simultaneous_pings(session, doc["id"])
