import copy
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
from shlex import quote
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import checkpoint
import recovery as rec
from router_session import ControlError, Credentials, Journal, LinkLost, Result

OLD = "11111111-1111-4111-8111-111111111111"
NEW = "22222222-2222-4222-8222-222222222222"
REF = "20261124T120000.000000Z-0000000000"
MAC = "02:11:22:33:44:55"
FIXTURE_BUSYBOX = b"BusyBox byte fixture for local recovery tests"
FIXTURE_BUSYBOX_SHA = hashlib.sha256(FIXTURE_BUSYBOX).hexdigest()
STOCK_RULES = ("0: from all lookup local\n20015: from all fwmark 0xc lookup 12\n"
               "20016: from all fwmark 0xc lookup 12 prohibit\n32766: from all lookup main\n")


def row(output, rc=0):
    return {"output": output, "rc": rc}


def snapshot(boot=OLD, *, cold=False):
    link = lambda n, name, flags, mac, extra="": f"{n}: {name}: <{flags}> mtu 1500 {extra}\n    link/ether {mac}\n"
    addr = lambda n, name, value: f"{n}: {name}: <UP,LOWER_UP> mtu 1500\n    inet {value} scope global {name}\n"
    files = {n: ("absent" if cold else s + ":x") for n, s in rec.STABLE.items()}
    files.update({n: "absent" if cold else "regular" for n in rec.RUNTIME})
    links = link(9, "br0", "UP,LOWER_UP", MAC) + link(33, "nbif1", "UP,LOWER_UP", MAC)
    ips = addr(9, "br0", "192.168.2.1/24") + addr(33, "nbif1", "10.0.0.59/24")
    links += link(34, "nbif2", "BROADCAST" if cold else "UP,LOWER_UP", MAC, "" if cold else "master br_wan2")
    if not cold:
        links += link(35, "br_wan2", "UP,LOWER_UP", rec.WAN2_MAC)
        ips += addr(35, "br_wan2", "10.0.0.12/32")
    q = {
        "id": row("uid=0(root) gid=0(root)"), rec.BOOT: row(boot),
        rec.UPTIME: row("80000.00 120000.00" if boot == OLD else "67.00 101.00"),
        "ip link show": row(links), "ip -4 addr show": row(ips), "ip -6 addr show": row(""),
        rec.FDB: row(f"WanBridge:pon0\n{MAC} 0 nbif1 1\n"),
        rec.CFG: row("IF Name: nbif2\nIF Attr: " + ("Route" if cold else "Bridge") + " port"),
        "brctl show": row("bridge name bridge id STP enabled interfaces\nbr0 8000.aa no eth1\n" +
                          ("" if cold else "br_wan2 8000.00d0d0000006 no nbif2\n")),
        "ip rule show": row(STOCK_RULES + ("" if cold else "20014: from 10.0.0.12 lookup 12")),
        "ip route show table 12": row("" if cold else "default via 10.0.0.1 dev br_wan2 onlink\n"
                                      "10.0.0.1 dev br_wan2 scope link src 10.0.0.12\n"),
        "recovery.files": row("".join(f"{n} {v}\n" for n, v in files.items())),
        "recovery.clients": row(("" if cold else "2924 84021 stable\n") + "scan-complete\n"),
        "cat /tmp/wan2-udhcpc.pid": row("" if cold else "2924", int(cold)),
        "cat /tmp/wan2-lease.state": row("" if cold else "10.0.0.12 10.0.0.1", int(cold)),
    }
    for dev, ip in [("nbif1", "10.0.0.59")] + ([] if cold else [("br_wan2", "10.0.0.12")]):
        q[f"ip route get 1.1.1.1 from {ip}"] = row(f"1.1.1.1 from {ip} via 10.0.0.1 dev {dev}")
        q[f"ping -I {ip} -c 3 -W 3 1.1.1.1"] = row("3 packets transmitted, 3 packets received, 0% packet loss")
    return {"id": REF, "complete": True, "stable_reference": not cold,
            "stable_profile": rec.RELEASE, "queries": q}


class PlanTests(unittest.TestCase):
    def test_same_boot_healthy_or_dhcp_lost(self):
        old = snapshot()
        self.assertEqual(rec.build_plan(old, old)["state"], "healthy")
        missing = copy.deepcopy(old)
        missing["queries"]["recovery.clients"] = row("scan-complete")
        result = rec.build_plan(old, missing, mode_confirmed=True)
        self.assertEqual(result["state"], "blocked")
        self.assertIn("DHCP client is absent", result["reasons"][0])
        self.assertEqual(result["actions"], [])

    def test_new_boot_all_tmp_missing_and_approval_binding(self):
        old, new = snapshot(), snapshot(NEW, cold=True)
        self.assertEqual(rec.build_plan(old, new)["state"], "blocked")
        plan = rec.build_plan(old, new, mode_confirmed=True)
        self.assertEqual(plan["boot_relation"], "new_boot")
        self.assertEqual(plan["actions"], ["install:" + n for n in rec.STABLE] + ["start:baseline", "verify:both-wans"])
        new["queries"]["recovery.files"]["output"] = new["queries"]["recovery.files"]["output"].replace(
            "busybox-arm-softfloat absent", "busybox-arm-softfloat " + rec.STABLE["busybox-arm-softfloat"] + ":x")
        self.assertNotEqual(rec.build_plan(old, new, mode_confirmed=True)["digest"], plan["digest"])

    def test_missing_boot_id_detects_uptime_reset_without_write(self):
        old, new = snapshot(), snapshot(NEW, cold=True)
        del new["queries"][rec.BOOT]
        p = rec.build_plan(old, new, mode_confirmed=True)
        self.assertEqual((p["boot_relation"], p["actions"]), ("uptime_reset_without_boot_id", []))

    def test_blocked_evidence(self):
        for change, replace, value in (
            ("recovery.files", "wan2-dhcp.sh absent", "wan2-dhcp.sh " + "f"*64 + ":x"),
            ("recovery.files", "wan2-dhcp.sh absent", "wan2-dhcp.sh unsafe"),
            ("recovery.files", "wan2-lease.state absent", "wan2-lease.state regular"),
            ("recovery.clients", "scan-complete", "200 123 conflict\nscan-complete"),
            ("ip rule show", "0: from all lookup local", "20014: from all lookup 12"),
            ("ip route show table 12", "", "default dev nbif1"),
            ("ip -4 addr show", "10.0.0.59", "8.8.8.8"),
            ("ip -6 addr show", "", "33: nbif1: <UP> mtu 1500\n    inet6 2001:db8::1/64 scope global"),
            ("ping -I 10.0.0.59 -c 3 -W 3 1.1.1.1", "3 packets received", "0 packets received"),
            (rec.FDB, "nbif1 1", "nbif2 1"),
        ):
            with self.subTest(change=change, value=value):
                old, new = snapshot(), snapshot(NEW, cold=True)
                new["queries"][change]["output"] = new["queries"][change]["output"].replace(replace, value)
                self.assertEqual(rec.build_plan(old, new, mode_confirmed=True)["state"], "blocked")
        old["stable_profile"] = "untested-candidate"
        self.assertEqual(rec.build_plan(old, snapshot(NEW, cold=True), mode_confirmed=True)["state"], "blocked")

    def test_transport_shell_and_wan1_are_separate(self):
        for facts, answer in [
            ({"management_path": False}, "wlan_or_management_path_down"),
            ({"tcp23": True, "shell": True, "command": "eof"}, "telnet_session_lost_new_shell_healthy"),
            ({"tcp23": True, "shell": False}, "telnet_open_shell_unresponsive_or_session_limit"),
            ({"command": "timeout"}, "command_timeout_outcome_unknown"),
            ({"command": "completed_after_deadline"}, "command_completed_after_deadline"),
            ({"shell": True, "wan1_ok": False}, "wan1_business_probe_failed"),
            ({"management_path": True, "tcp23": False}, "telnet_unavailable_check_listener_and_restart_evidence"),
            ({}, "inconclusive"),
        ]:
            self.assertEqual(rec.classify_management(**facts), answer)

    def test_corrupt_checkpoint_and_reference_eligibility(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            p = checkpoint.save(snapshot(), directory)
            envelope = json.loads(p.read_text(encoding="utf-8"))
            envelope["data"]["complete"] = False
            p.write_text(json.dumps(envelope), encoding="utf-8")
            with self.assertRaises(ControlError):
                checkpoint.read(REF, directory)
            self.assertTrue(checkpoint.resume_state(directory, directory)["block_write"])
        previous = snapshot()
        previous["stable_reference"] = False
        self.assertEqual(rec.build_plan(previous, snapshot(NEW, cold=True), mode_confirmed=True)["actions"], [])

    def test_process_exit_leaves_unknown_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            code = """import os, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from router_session import Credentials, Journal
j=Journal(Credentials('test-only', 'test-only'), Path(sys.argv[2]))
j.event('run_start', action='mock-recovery')
j.event('change_intent', operation_id='fixture-op', checkpoint_id='fixture')
j.event('command_start', command_id='fixture-write', effect='write', checkpoint_id='fixture')
os._exit(23)"""
            proc = subprocess.run([sys.executable, "-c", code, str(ROOT / "tools"), str(directory)],
                                  capture_output=True, timeout=15)
            self.assertEqual(proc.returncode, 23, proc.stderr)
            resumed = checkpoint.resume_state(directory, directory)
            self.assertTrue(resumed["block_write"])
            self.assertEqual(resumed["unknown_commands"][0]["outcome"], "unknown")
            self.assertEqual(len(resumed["unfinished_runs"]), 1)
            self.assertTrue(resumed["unverified_changes"])

    def test_owner_reconciliation_keeps_original_unknown_result(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            checks, logs = base / "checkpoints", base / "logs"
            op = "a" * 24
            journal = Journal(Credentials("secret-placeholder", "root-placeholder"), logs)
            journal.event("change_intent", operation_id=op, checkpoint_id=REF)
            journal.event("command_start", operation_id=op, command_id="one", effect="write")
            journal.close()
            old_bytes = journal.path.read_bytes()
            observed = {**snapshot(), "utc": "2099-01-01T00:00:00.000+00:00"}
            checkpoint.save(observed, checks)
            with self.assertRaises(ControlError):
                checkpoint.reconcile(op, REF, False, directory=checks, logs=logs)
            self.assertTrue(checkpoint.resume_state(checks, logs)["block_write"])
            path = checkpoint.reconcile(op, REF, True, directory=checks, logs=logs)
            self.assertTrue(path.is_file())
            state = checkpoint.resume_state(checks, logs)
            self.assertFalse(state["block_write"])
            self.assertEqual(state["unknown_commands"][0]["outcome"], "unknown")
            self.assertEqual(state["unknown_commands"][0]["reconciled_by"], REF)
            self.assertEqual(journal.path.read_bytes(), old_bytes)

    def test_pinned_archive_detects_local_payload_changes(self):
        source = ROOT / "recovery" / "releases" / rec.RELEASE
        if (source / "busybox-arm-softfloat").is_file():
            self.assertEqual(set(rec._release_files()), set(rec.STABLE))
        else:
            with self.assertRaisesRegex(ControlError, "incomplete"):
                rec._release_files()
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "release"
            shutil.copytree(source, target)
            (target / "busybox-arm-softfloat").write_bytes(FIXTURE_BUSYBOX)
            with patch.dict(rec.STABLE, {"busybox-arm-softfloat": FIXTURE_BUSYBOX_SHA}):
                (target / "SHA256SUMS").write_text(
                    "".join(f"{sha}  {name}\n" for name, sha in rec.STABLE.items()), encoding="ascii",
                )
                self.assertEqual(set(rec._release_files(target)), set(rec.STABLE))
                (target / "wan2-dhcp.sh").write_text("unverified artifact")
                with self.assertRaisesRegex(ControlError, "SHA256"):
                    rec._release_files(target)

    @unittest.skipUnless(os.name != "nt" or shutil.which("wsl.exe"), "Linux shell fixture")
    def test_guarded_start_shell_checks_fdb_before_second_link(self):
        if os.name == "nt":
            try:
                installed = subprocess.run(["wsl.exe", "--list", "--quiet"], capture_output=True, timeout=8, check=True)
            except (OSError, subprocess.SubprocessError):
                self.skipTest("The Linux shell fixture needs an installed WSL distribution.")
            if not installed.stdout.replace(b"\x00", b"").strip():
                self.skipTest("The Linux shell fixture needs an installed WSL distribution.")

        def posix(path):
            path = path.as_posix()
            return "/mnt/" + path[0].lower() + path[2:] if os.name == "nt" else path

        with tempfile.TemporaryDirectory(prefix="restore-shell-", dir=ROOT / "tests") as tmp:
            base = Path(tmp)
            temp = base / "volatile"
            shutil.copytree(ROOT / "recovery" / "releases" / rec.RELEASE, temp)
            (temp / "busybox-arm-softfloat").write_bytes(FIXTURE_BUSYBOX)
            for n in rec.STABLE:
                (temp / n).chmod(0o700)
            runner = base / "softbox-runner"
            runner.write_bytes(b'#!/bin/sh\nif [ "$1" = udhcpc ]; then printf "dhcp\\n" >> "$TRACE"; exit; fi\nexec "$@"\n')
            runner.chmod(0o700)
            proc, net = base / "proc", base / "net"
            (proc / "sys/kernel/random").mkdir(parents=True)
            (proc / "sys/kernel/random/boot_id").write_bytes((NEW+"\n").encode())
            (proc / "net/wan_bridge").mkdir(parents=True)
            (net / "nbif1").mkdir(parents=True)
            (net / "nbif2").mkdir()
            (net / "nbif1/address").write_bytes((MAC + "\n").encode())
            (net / "nbif2/flags").write_bytes(b"0x1002\n")
            trace = base / "trace"
            prelude = r'''
export PATH=/usr/bin:/bin
softbox() { command "$@"; }
ip() {
    case "$*" in
        'route show table 12') return 0;;
        'rule show') printf '20015: from all fwmark 0xc lookup 12\n20016: from all fwmark 0xc lookup 12 prohibit\n';;
        'link set dev br_wan2 address 00:d0:d0:00:00:06') printf '%s\n' "$6" > "$NET/br_wan2/address";;
        'link set dev nbif2 up')
            printf 'nbif2 up\n' >> "$TRACE"
            if [ "$FAIL_FDB" = 1 ]; then : > "$PROC/net/wan_bridge/wb_fdb"; fi;;
        'link set dev br_wan2 up') printf 'br_wan2 up\n' >> "$TRACE";;
        *) return 99;;
    esac
}
brctl() {
    case "$*" in
        'addbr br_wan2') mkdir "$NET/br_wan2";;
        'addif br_wan2 nbif2') printf 'IF Name: nbif2\nIF Attr: Bridge port\n' > "$PROC/net/wan_bridge/wb_config";;
        *) return 99;;
    esac
}
'''
            with patch.dict(rec.STABLE, {"busybox-arm-softfloat": FIXTURE_BUSYBOX_SHA}):
                actual = rec._start_script(NEW)
            actual = actual.replace("BB=/tmp/busybox-arm-softfloat", "BB=" + quote(posix(runner)))
            actual = actual.replace("/tmp/busybox-arm-softfloat awk", "softbox awk")
            actual = actual.replace("/tmp/", posix(temp) + "/").replace("/proc/", posix(proc) + "/")
            actual = actual.replace("/sys/class/net/", posix(net) + "/")
            argv = ["wsl.exe", "--exec", "/bin/sh", "-s"] if os.name == "nt" else ["/bin/sh", "-s"]
            for failed in ("0", "1"):
                shutil.rmtree(net / "br_wan2", ignore_errors=True)
                (temp / "wan2-dhcp.log").unlink(missing_ok=True)
                trace.write_bytes(b"")
                (proc / "net/wan_bridge/wb_config").write_bytes(b"IF Name: nbif2\nIF Attr: Route port\n")
                (proc / "net/wan_bridge/wb_fdb").write_bytes((MAC+" 0 nbif1 1\n").encode())
                variables = {"TRACE": posix(trace), "NET": posix(net), "PROC": posix(proc), "FAIL_FDB": failed}
                settings = "\n".join(f"export {name}={quote(value)}" for name, value in variables.items()) + "\n"
                completed = subprocess.run(argv, input=(settings + prelude + actual + "\nwait\n").encode(),
                                           capture_output=True, timeout=30)
                self.assertEqual(completed.returncode, 0 if failed == "0" else 45,
                                 (completed.stdout, completed.stderr))
                trace_lines = trace.read_text().splitlines()
                log = temp / "wan2-dhcp.log"
                self.assertEqual(trace_lines, ["nbif2 up", "br_wan2 up", "dhcp"] if failed == "0" else ["nbif2 up"],
                                 log.read_text() if log.exists() else "")


class FakeSession:
    def __init__(self, directory):
        self.verified, self.write_checkpoint, self.local_ip = True, None, "192.168.2.2"
        self.journal = Journal(Credentials("mock-login", "mock-root"), directory)


class ApplyTests(unittest.IsolatedAsyncioTestCase):
    async def run_case(self, *, failure=False, stale=False, settling=None):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            ck, logs = directory / "checkpoint", directory / "logs"
            session = FakeSession(logs)
            self.addCleanup(session.journal.close)
            old, live = snapshot(), snapshot(NEW, cold=True)
            checkpoint.save(old, ck)
            plan = rec.build_plan(old, live, mode_confirmed=True)
            calls, ids = [], []
            async def observe():
                state = copy.deepcopy(live)
                if settling and calls and calls[-1] == "start:baseline" and len(ids) == len(calls):
                    state.update(complete=False, configuration_equal=False, same_boot_during_capture=True,
                                 local_fdb_equal=True, missing_required=[])
                    q = state["queries"]
                    for name in (rec.BOOT, "ip link show", "ip -4 addr show", "brctl show", rec.CFG, "ip rule show"):
                        q["after:" + name] = copy.deepcopy(q[name])
                    for name in ("ip link show", "ip -4 addr show"):
                        q[name]["output"] = q[name]["output"].replace("br_wan2: <UP,LOWER_UP>", "br_wan2: <NO-CARRIER,UP>")
                    if settling == "primary_changed":
                        q["after:ip -4 addr show"]["output"] = q["after:ip -4 addr show"]["output"].replace(
                            "10.0.0.59/24", "10.0.0.60/24")
                state["id"] = f"20261124T130000.000000Z-{len(ids)+1:010x}"
                ids.append(state["id"])
                checkpoint.save(state, ck)
                return state
            async def act(s, action, artifacts, boot):
                self.assertIn(s.write_checkpoint, ids)
                self.assertTrue(checkpoint.read(s.write_checkpoint, ck)["complete"])
                calls.append(action)
                if failure:
                    raise LinkLost("mock EOF after transmission")
                if action == "start:baseline":
                    live.update(snapshot(NEW))
                else:
                    name = action.split(":")[1]
                    r = live["queries"]["recovery.files"]
                    r["output"] = r["output"].replace(name+" absent", name+" "+rec.STABLE[name]+":x")
            # Use real sealing, disk rereads, OS lock, intent journal, planning,
            # and step reconciliation. Only the physical write and data feed are mocked.
            original_resume = checkpoint.resume_state
            with (patch.object(checkpoint, "CKDIR", ck),
                  patch.object(checkpoint, "resume_state", side_effect=lambda: original_resume(ck, logs)),
                  patch.object(rec, "_release_files", return_value={}),
                  patch.object(rec, "_run_action", side_effect=act)):
                kwargs = dict(checkpoint_id=REF, approved_boot=NEW, approved_digest=("0"*64 if stale else plan["digest"]),
                              mode_confirmed=True, unknown_writes=False, session=session)
                try:
                    if failure or stale or settling == "primary_changed":
                        with self.assertRaises(ControlError):
                            await rec.apply_plan(old, observe, **kwargs)
                    else:
                        result = await rec.apply_plan(old, observe, **kwargs)
                        self.assertEqual(result["state"], "restored")
                    state = original_resume(ck, logs)
                    self.assertEqual(state["block_write"], failure or settling == "primary_changed")
                    self.assertEqual(calls, [] if stale else plan["actions"][:1] if failure else plan["actions"][:-1])
                    if settling:
                        self.assertEqual(len(ids), len(calls) + (2 if settling == "wan2_only" else 1))
                        self.assertFalse(checkpoint.read(ids[len(calls)], ck)["complete"])
                    self.assertIsNone(session.write_checkpoint)
                    if failure:
                        with self.assertRaisesRegex(ControlError, "Unresolved"):
                            await rec.apply_plan(old, observe, **kwargs)
                        self.assertEqual(len(calls), 1)
                finally:
                    session.journal.close()

    async def test_restores_missing_baseline_after_reboot(self):
        await self.run_case()

    async def test_disconnect_after_send_no_replay(self):
        await self.run_case(failure=True)

    async def test_wrong_approval_cannot_write(self):
        await self.run_case(stale=True)

    async def test_wan2_transition_allows_only_a_fresh_read(self):
        await self.run_case(settling="wan2_only")

    async def test_primary_change_does_not_allow_another_readback_attempt(self):
        await self.run_case(settling="primary_changed")
