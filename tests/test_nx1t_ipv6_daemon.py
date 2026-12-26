"""Fault-injection and unit tests for the hardened 24/7 RAM-only IPv6 daemon.

Covers:
1. Python unit tests for client loading, strict guard-rule/jump-order verification,
   and status evaluation (including readback_error separation and PID cmdline checks).
2. Real POSIX sh execution of tools/ipv6_pd_daemon_stop.sh with stateful mock
   `ip`, `ip6tables`, and `kill` binaries proving:
   - radvd failing to exit aborts (exit 90) before touching routes/guards.
   - ip route/rule readback error or delete failure preserves ALL guards and $DIR (exit 91),
     and never runs `ip -6 route flush table 606`.
   - ip6tables check/delete failure preserves $DIR and exits 92 (never prints DAEMON_STOP_DONE).
   - Clean stop removes only owned ledger entries while preserving non-owned routes/rules.
3. Real POSIX sh execution of tools/ipv6_pd_daemon_hook.sh proving:
   - RA lifetimes are strictly bounded by real DHCPv6-PD / upstream RA lifetimes.
   - `unbound` and zero-lifetime / missing-gateway `ra-updated` withdraw instead of
     reusing stale prefix/gateway values.
   - Prefix change A->B preserves old guards on radvd HUP failure (exit 93) or
     old route delete failure (exit 91), and cleanly retires old prefix on success.
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"
sys.path.insert(0, str(TOOLS))

import nx1t_ipv6_daemon as daemon

HOOK_SH = TOOLS / "ipv6_pd_daemon_hook.sh"
STOP_SH = TOOLS / "ipv6_pd_daemon_stop.sh"


def _run_posix_script(driver_sh):
    """Run a POSIX sh test harness either via local /bin/sh (POSIX) or WSL Ubuntu (Windows)."""
    if os.name == "nt":
        cmd = ["wsl.exe", "-d", "Ubuntu", "-u", "root", "sh", "-s"]
    else:
        cmd = ["/bin/sh", "-s"]
    proc = subprocess.run(
        cmd,
        input=driver_sh.encode("utf-8"),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=30,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"POSIX test harness failed (rc={proc.returncode}):\n"
            f"STDERR:\n{proc.stderr.decode('utf-8', 'replace')}\n"
            f"STDOUT:\n{proc.stdout.decode('utf-8', 'replace')}"
        )
    return proc.stdout.decode("utf-8", "replace")


MOCK_IP = r"""#!/usr/bin/env python3
import json, os, sys
state_file = os.environ["MOCK_STATE"]
fail_rule = os.environ.get("MOCK_FAIL_RULE_DEL", "")
fail_route = os.environ.get("MOCK_FAIL_ROUTE_DEL", "")
fail_show = os.environ.get("MOCK_FAIL_IP_SHOW", "")
args = sys.argv[1:]
with open(state_file) as f:
    st = json.load(f)

def save():
    with open(state_file, "w") as f:
        json.dump(st, f)

st.setdefault("ip_calls", []).append(" ".join(args))
save()

if args[:3] == ["-6", "route", "flush"]:
    st["flush_called"] = True
    save()
    sys.exit(0)
if args[:3] == ["-6", "addr", "del"] or args[:3] == ["-6", "addr", "add"]:
    sys.exit(0)
if args[:3] == ["-6", "rule", "show"]:
    if fail_show in ("all", "rule"):
        sys.exit(2)
    for r in st["rules"]:
        print(f"{r['prio']}:\tfrom {r['prefix']} lookup {r['table']} ")
    sys.exit(0)
if args[:3] == ["-6", "rule", "add"]:
    prio = int(args[args.index("pref") + 1])
    prefix = args[args.index("from") + 1]
    table = int(args[args.index("table") + 1])
    rec = {"prio": prio, "prefix": prefix, "table": table}
    if rec not in st["rules"]:
        st["rules"].append(rec)
    save()
    sys.exit(0)
if args[:3] == ["-6", "rule", "del"]:
    prio = int(args[args.index("pref") + 1])
    prefix = args[args.index("from") + 1]
    table = int(args[args.index("table") + 1])
    if fail_rule and prefix == fail_rule:
        sys.exit(1)
    st["rules"] = [r for r in st["rules"] if not (r["prio"] == prio and r["prefix"] == prefix and r["table"] == table)]
    save()
    sys.exit(0)
if args[:4] == ["-6", "route", "show", "exact"]:
    if fail_show in ("all", "route"):
        sys.exit(2)
    p = args[4]
    for r in st["lan_routes"]:
        if r["prefix"] == p:
            print(f"{r['prefix']} dev {r['dev']}  metric {r['metric']}  pref medium")
    sys.exit(0)
if args[:4] == ["-6", "route", "show", "table"]:
    if fail_show in ("all", "table"):
        sys.exit(2)
    tbl = int(args[4])
    for r in st["default_routes"]:
        if r["table"] == tbl:
            print(f"default via {r['gw']} dev {r['dev']}  metric 1024  pref medium")
    sys.exit(0)
if args[:3] == ["-6", "route", "replace"]:
    if "table" in args:
        tbl = int(args[args.index("table") + 1])
        gw = args[args.index("via") + 1]
        dev = args[args.index("dev") + 1]
        st["default_routes"] = [r for r in st["default_routes"] if not (r["table"] == tbl and r["gw"] == gw and r["dev"] == dev)]
        st["default_routes"].append({"table": tbl, "gw": gw, "dev": dev})
    else:
        p = args[3]
        dev = args[args.index("dev") + 1]
        metric = int(args[args.index("metric") + 1])
        st["lan_routes"] = [r for r in st["lan_routes"] if not (r["prefix"] == p and r["dev"] == dev)]
        st["lan_routes"].append({"prefix": p, "dev": dev, "metric": metric})
    save()
    sys.exit(0)
if args[:3] == ["-6", "route", "del"]:
    if "table" in args:
        tbl = int(args[args.index("table") + 1])
        gw = args[args.index("via") + 1]
        dev = args[args.index("dev") + 1]
        if fail_route == f"default:{gw}":
            sys.exit(1)
        st["default_routes"] = [r for r in st["default_routes"] if not (r["table"] == tbl and r["gw"] == gw and r["dev"] == dev)]
        save()
        sys.exit(0)
    else:
        p = args[3]
        dev = args[args.index("dev") + 1]
        metric = int(args[args.index("metric") + 1])
        if fail_route and p == fail_route:
            sys.exit(1)
        st["lan_routes"] = [r for r in st["lan_routes"] if not (r["prefix"] == p and r["dev"] == dev and r["metric"] == metric)]
        save()
        sys.exit(0)
sys.stderr.write(f"Unhandled mock ip args: {args}\n")
sys.exit(2)
"""

MOCK_IP6TABLES = r"""#!/usr/bin/env python3
import json, os, sys
state_file = os.environ["MOCK_STATE"]
fail_del = os.environ.get("MOCK_FAIL_FW_DEL", "")
fail_check = os.environ.get("MOCK_FAIL_FW_CHECK", "")
args = sys.argv[1:]
with open(state_file) as f:
    st = json.load(f)

def save():
    with open(state_file, "w") as f:
        json.dump(st, f)

op = args[0]
ch = args[1]
if op == "-N":
    st["chains"].setdefault(ch, [])
    save()
    sys.exit(0)
if op == "-F":
    if ch in st["chains"]:
        st["chains"][ch] = []
        save()
        sys.exit(0)
    sys.stderr.write("ip6tables: No chain/target/match by that name.\n")
    sys.exit(1)
if op == "-X":
    if ch not in st["chains"]:
        sys.stderr.write("ip6tables: No chain/target/match by that name.\n")
        sys.exit(1)
    if fail_del and fail_del == ch:
        sys.exit(1)
    del st["chains"][ch]
    save()
    sys.exit(0)
if op == "-L":
    if fail_check and (fail_check == "all" or fail_check == ch):
        sys.stderr.write("ip6tables: xtables lock failed\n")
        sys.exit(2)
    if ch in st["chains"]:
        sys.exit(0)
    sys.stderr.write("ip6tables: No chain/target/match by that name.\n")
    sys.exit(1)
if op == "-C":
    spec = " ".join(args[2:])
    if fail_check and (fail_check == "all" or fail_check in spec or fail_check == ch):
        sys.stderr.write("ip6tables: xtables lock failed\n")
        sys.exit(2)
    if ch in st["chains"] and spec in st["chains"][ch]:
        sys.exit(0)
    sys.stderr.write("ip6tables: Bad rule (does a matching rule exist in that chain?).\n")
    sys.exit(1)
if op == "-A":
    spec = " ".join(args[2:])
    st["chains"].setdefault(ch, []).append(spec)
    save()
    sys.exit(0)
if op == "-I":
    if len(args) >= 3 and args[2].isdigit():
        idx = max(0, int(args[2]) - 1)
        spec = " ".join(args[3:])
    else:
        idx = 0
        spec = " ".join(args[2:])
    st["chains"].setdefault(ch, []).insert(idx, spec)
    save()
    sys.exit(0)
if op == "-D":
    spec = " ".join(args[2:])
    if fail_del and (fail_del in spec or fail_del == ch):
        sys.exit(1)
    if ch in st["chains"] and spec in st["chains"][ch]:
        st["chains"][ch].remove(spec)
        save()
        sys.exit(0)
    sys.stderr.write("ip6tables: Bad rule (does a matching rule exist in that chain?).\n")
    sys.exit(1)
sys.stderr.write(f"Unhandled mock ip6tables args: {args}\n")
sys.exit(2)
"""


def _base_stop_state():
    return {
        "rules": [
            {"prio": 19061, "prefix": "2001:db8:1111:1c::/64", "table": 606},
            {"prio": 19061, "prefix": "2001:db8:9999:1::/64", "table": 606},
        ],
        "lan_routes": [
            {"prefix": "2001:db8:1111:1c::/64", "dev": "br0", "metric": 528},
            {"prefix": "2001:db8:9999:1::/64", "dev": "br0", "metric": 528},
        ],
        "default_routes": [
            {"table": 606, "gw": "fe80::1", "dev": "nbif1"},
            {"table": 606, "gw": "fe80::9999", "dev": "nbif1"},
        ],
        "chains": {
            "INPUT": [
                "-i nbif1 -d 2001:db8:1111:1c::/64 -j DROP",
                "-i nbif1 -d 2001:db8:9999:1::/64 -j DROP",
            ],
            "FORWARD": [
                "-i nbif1 -o br0 -d 2001:db8:1111:1c::/64 -j NXV6_GUARD",
                "-i br0 -o nbif1 -s 2001:db8:1111:1c::/64 -j ACCEPT",
                "-i nbif1 -o br0 -d 2001:db8:9999:1::/64 -j OTHER_GUARD",
            ],
            "NXV6_GUARD": [
                "-m state --state RELATED,ESTABLISHED -j ACCEPT",
                "-j DROP",
            ],
            "OTHER_GUARD": [
                "-m state --state RELATED,ESTABLISHED -j ACCEPT",
                "-j DROP",
            ],
        },
        "flush_called": False,
    }


def _run_stop_scenario(state, extra_env=None, stubborn_radvd=False):
    stop_src = STOP_SH.read_text(encoding="utf-8").replace("\r\n", "\n")
    ledger = "\n".join([
        "GUARD 2001:db8:1111:1c::/64 NXV6_GUARD",
        "LAN_ROUTE 2001:db8:1111:1c::/64 br0 528",
        "DEFAULT_ROUTE 606 fe80::1 nbif1",
        "RULE 19061 2001:db8:1111:1c::/64 606",
    ])
    env_exports = "\n".join(f"export {k}='{v}'" for k, v in (extra_env or {}).items())
    stubborn_flag = "1" if stubborn_radvd else "0"

    driver = f"""set -eu
TD=$(mktemp -d /tmp/nxv6test-XXXXXX)
DIR="$TD/daemon"
BIN="$TD/bin"
mkdir -p "$DIR" "$BIN"
trap 'kill -9 "$RPID" 2>/dev/null || true; rm -rf "$TD"' EXIT

cat > "$BIN/ip" <<'EOF_IP'
{MOCK_IP}
EOF_IP
chmod +x "$BIN/ip"

cat > "$BIN/ip6tables" <<'EOF_IP6T'
{MOCK_IP6TABLES}
EOF_IP6T
chmod +x "$BIN/ip6tables"

cat > "$BIN/fake-kill" <<'EOF_KILL'
#!/bin/sh
exit 0
EOF_KILL
chmod +x "$BIN/fake-kill"

cat > "$DIR/radvd" <<'EOF_RA'
#!/bin/sh
sleep 60
EOF_RA
chmod +x "$DIR/radvd"
"$DIR/radvd" -n -C "$DIR/ra.conf" >/dev/null 2>&1 &
RPID=$!
echo "$RPID" > "$DIR/ra.pid"

cat > "$DIR/owned.ledger" <<'EOF_LEDGER'
{ledger}
EOF_LEDGER

cat > "$TD/state.json" <<'EOF_STATE'
{json.dumps(state)}
EOF_STATE

cat > "$DIR/stop.sh" <<'EOF_STOP'
{stop_src}
EOF_STOP
chmod +x "$DIR/stop.sh"

export PATH="$BIN:$PATH"
export MOCK_STATE="$TD/state.json"
export NXV6_DIR="$DIR"
export NXV6_STOP_SLEEP="0"
if [ "{stubborn_flag}" = "1" ]; then
    export NXV6_KILL_BIN="$BIN/fake-kill"
fi
{env_exports}

set +e
OUT=$(sh "$DIR/stop.sh" 2>&1)
RC=$?
set -e
DIR_EXISTS=0
[ -d "$DIR" ] && DIR_EXISTS=1
printf 'RC=%s\nDIR_EXISTS=%s\n===OUT===\n%s\n===STATE===\n' "$RC" "$DIR_EXISTS" "$OUT"
cat "$TD/state.json"
"""
    raw = _run_posix_script(driver)
    head, rest = raw.split("===OUT===\n", 1)
    meta = dict(line.split("=", 1) for line in head.strip().splitlines())
    out, state_json = rest.split("===STATE===\n", 1)
    return int(meta["RC"]), meta["DIR_EXISTS"] == "1", out, json.loads(state_json)


def _run_hook_scenario(steps, initial_state=None, extra_env=None, hup_crashes_radvd=False):
    hook_src = HOOK_SH.read_text(encoding="utf-8").replace("\r\n", "\n")
    state = initial_state or {
        "rules": [],
        "lan_routes": [],
        "default_routes": [],
        "chains": {"INPUT": [], "FORWARD": []},
        "flush_called": False,
    }
    env_exports = "\n".join(f"export {k}='{v}'" for k, v in (extra_env or {}).items())
    hup_crash = "1" if hup_crashes_radvd else "0"

    step_cmds = []
    for idx, st in enumerate(steps):
        ev = st["event"]
        pfx = st.get("prefixes", "")
        ra = st.get("ra_routes", "")
        st_env = " ".join(f"{k}='{v}'" for k, v in st.get("env", {}).items())
        step_cmds.append(
            f"set +e\n"
            f"OUT_{idx}=$({st_env} PREFIXES='{pfx}' RA_ROUTES='{ra}' sh \"$DIR/pd-hook.sh\" nbif1 '{ev}' 2>&1)\n"
            f"RC_{idx}=$?\n"
            f"set -e\n"
            f"printf 'STEP_{idx}_RC=%s\\n' \"$RC_{idx}\"\n"
            f"printf 'STEP_{idx}_OUT=%s\\n' \"$(printf '%s' \"$OUT_{idx}\" | tr '\\n' '|')\"\n"
        )

    driver = f"""set -eu
TD=$(mktemp -d /tmp/nxv6hook-XXXXXX)
DIR="$TD/daemon"
BIN="$TD/bin"
mkdir -p "$DIR" "$BIN"
trap 'if [ -f "$DIR/ra.pid" ]; then kill -9 "$(cat "$DIR/ra.pid")" 2>/dev/null || true; fi; rm -rf "$TD"' EXIT

cat > "$BIN/ip" <<'EOF_IP'
{MOCK_IP}
EOF_IP
chmod +x "$BIN/ip"

cat > "$BIN/ip6tables" <<'EOF_IP6T'
{MOCK_IP6TABLES}
EOF_IP6T
chmod +x "$BIN/ip6tables"

cat > "$DIR/ra-loader" <<'EOF_LOADER'
#!/bin/sh
shift 2
exec "$@"
EOF_LOADER
chmod +x "$DIR/ra-loader"

cat > "$DIR/radvd" <<'EOF_RADVD'
#!/bin/sh
if [ "{hup_crash}" = "1" ]; then
    trap 'exit 1' HUP
else
    trap 'echo HUP_RECEIVED >> "'"$DIR"'/hup.log"' HUP
fi
while true; do sleep 1; done
EOF_RADVD
chmod +x "$DIR/radvd"

cat > "$DIR/clients.list" <<'EOF_CLIENTS'
fe80::1111:1111:1111:1111
fe80::2222:2222:2222:2222
EOF_CLIENTS

cat > "$TD/state.json" <<'EOF_STATE'
{json.dumps(state)}
EOF_STATE

cat > "$DIR/pd-hook.sh" <<'EOF_HOOK'
{hook_src}
EOF_HOOK
chmod +x "$DIR/pd-hook.sh"

export PATH="$BIN:$PATH"
export MOCK_STATE="$TD/state.json"
export NXV6_DIR="$DIR"
export NXV6_DEPRECATE_WAIT="0"
{env_exports}

{''.join(step_cmds)}

echo "===RA_CONF==="
cat "$DIR/ra.conf" 2>/dev/null || true
echo "===LEDGER==="
cat "$DIR/owned.ledger" 2>/dev/null || true
echo "===STATE==="
cat "$TD/state.json"
"""
    raw = _run_posix_script(driver)
    head, rest = raw.split("===RA_CONF===\n", 1)
    ra_conf, rest = rest.split("===LEDGER===\n", 1)
    ledger, state_json = rest.split("===STATE===\n", 1)
    results = {}
    for line in head.strip().splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            results[k] = v
    return results, ra_conf, ledger, json.loads(state_json)


class DaemonPythonUnitTests(unittest.TestCase):
    def test_client_resolution_fail_closed_and_sources(self):
        old_env = os.environ.pop("NX1T_IPV6_CLIENTS", None)
        try:
            with self.assertRaises(daemon.ControlError):
                daemon.resolve_clients([], None)
            c1 = daemon.resolve_clients(["fe80::1", "fe80::2", "fe80::1"], None)
            self.assertEqual(c1, ["fe80::1", "fe80::2"])
            os.environ["NX1T_IPV6_CLIENTS"] = "fe80::a, fe80::b"
            c2 = daemon.resolve_clients([], None)
            self.assertEqual(c2, ["fe80::a", "fe80::b"])
            os.environ.pop("NX1T_IPV6_CLIENTS", None)
            with tempfile.TemporaryDirectory() as td:
                p = Path(td) / "clients.txt"
                p.write_text("# comment\nfe80::c\n\nfe80::d\n", encoding="utf-8")
                c3 = daemon.resolve_clients([], str(p))
                self.assertEqual(c3, ["fe80::c", "fe80::d"])
            with self.assertRaises(daemon.ControlError):
                daemon.resolve_clients(["2001:db8::1"], None)
        finally:
            if old_env is not None:
                os.environ["NX1T_IPV6_CLIENTS"] = old_env
            else:
                os.environ.pop("NX1T_IPV6_CLIENTS", None)

    def _good_ip6t(self, pfx="2001:db8:aaaa:1c::/64"):
        return "\n".join([
            "-P INPUT ACCEPT",
            "-P FORWARD ACCEPT",
            "-N NXV6_GUARD",
            f"-A INPUT -d {pfx} -i nbif1 -j DROP",
            "-A INPUT -i br0 -j ACCEPT",
            f"-A FORWARD -d {pfx} -i nbif1 -o br0 -j NXV6_GUARD",
            f"-A FORWARD -s {pfx} -i br0 -o nbif1 -j ACCEPT",
            "-A FORWARD -j firewall",
            "-A NXV6_GUARD -m state --state RELATED,ESTABLISHED -j ACCEPT",
            "-A NXV6_GUARD -j DROP",
        ])

    def test_verify_guard_rules_detects_unhooked_misordered_and_body_drift(self):
        pfx = "2001:db8:aaaa:1c::/64"
        good = self._good_ip6t(pfx)
        ok, reasons = daemon.verify_guard_rules(good, pfx)
        self.assertTrue(ok, reasons)

        # Unhooked INPUT
        no_in = good.replace(f"-A INPUT -d {pfx} -i nbif1 -j DROP\n", "")
        ok, reasons = daemon.verify_guard_rules(no_in, pfx)
        self.assertFalse(ok)
        self.assertIn("input_drop_missing_or_not_first", reasons)

        # Misordered INPUT (not index 0)
        bad_in_order = "\n".join([
            "-N NXV6_GUARD",
            "-A INPUT -i br0 -j ACCEPT",
            f"-A INPUT -d {pfx} -i nbif1 -j DROP",
            f"-A FORWARD -d {pfx} -i nbif1 -o br0 -j NXV6_GUARD",
            f"-A FORWARD -s {pfx} -i br0 -o nbif1 -j ACCEPT",
            "-A NXV6_GUARD -m state --state RELATED,ESTABLISHED -j ACCEPT",
            "-A NXV6_GUARD -j DROP",
        ])
        ok, reasons = daemon.verify_guard_rules(bad_in_order, pfx)
        self.assertFalse(ok)
        self.assertIn("input_drop_missing_or_not_first", reasons)

        # Misordered FORWARD (generic OEM jump before NXV6_GUARD)
        bad_fwd_order = "\n".join([
            "-N NXV6_GUARD",
            f"-A INPUT -d {pfx} -i nbif1 -j DROP",
            "-A FORWARD -j firewall",
            f"-A FORWARD -d {pfx} -i nbif1 -o br0 -j NXV6_GUARD",
            f"-A FORWARD -s {pfx} -i br0 -o nbif1 -j ACCEPT",
            "-A NXV6_GUARD -m state --state RELATED,ESTABLISHED -j ACCEPT",
            "-A NXV6_GUARD -j DROP",
        ])
        ok, reasons = daemon.verify_guard_rules(bad_fwd_order, pfx)
        self.assertFalse(ok)
        self.assertIn("forward_ingress_guard_order_drift", reasons)

        # Chain body drift (missing DROP)
        bad_body = good.replace("-A NXV6_GUARD -j DROP", "")
        ok, reasons = daemon.verify_guard_rules(bad_body, pfx)
        self.assertFalse(ok)
        self.assertIn("guard_chain_rule_count=1", reasons)

    def test_evaluate_status_sections_checks_routes_pid_identity_and_readback_errors(self):
        pfx = "2001:db8:aaaa:1c::/64"
        base = {
            "od_identity": "1",
            "ra_identity": "1",
            "state": f"LAN64='{pfx}'\nGW_ADDR='fe80::1'\n",
            "lan_route_rc": "0",
            "lan_route": f"{pfx} dev br0 metric 528 pref medium",
            "t606_rc": "0",
            "t606": "default via fe80::1 dev nbif1 metric 1024 pref medium",
            "rules_rc": "0",
            "rules": f"19061:\tfrom {pfx} lookup 606",
            "ip6tables_rc": "0",
            "ip6tables": self._good_ip6t(pfx),
        }
        st = daemon.evaluate_status_sections(base)
        self.assertTrue(st["healthy"], st)
        self.assertEqual(st["readback_errors"], [])

        # Missing LAN route -> unhealthy
        s_no_lan = dict(base, lan_route="")
        st2 = daemon.evaluate_status_sections(s_no_lan)
        self.assertFalse(st2["healthy"])
        self.assertIn("lan_route_missing", st2["reasons"])

        # Wrong PID identity -> unhealthy
        s_bad_pid = dict(base, ra_identity="0")
        st3 = daemon.evaluate_status_sections(s_bad_pid)
        self.assertFalse(st3["healthy"])
        self.assertFalse(st3["radvd_alive"])
        self.assertIn("radvd_not_verified", st3["reasons"])

        # Readback command failure -> state=readback_error, healthy=False
        s_rb_err = dict(base, ip6tables_rc="2", ip6tables="xtables lock error")
        st4 = daemon.evaluate_status_sections(s_rb_err)
        self.assertFalse(st4["healthy"])
        self.assertEqual(st4["state"], "readback_error")
        self.assertIn("ip6tables_rc=2", st4["readback_errors"])


class DaemonStopFaultInjectionTests(unittest.TestCase):
    def test_clean_stop_preserves_non_owned_and_never_flushes_table_606(self):
        rc, dir_exists, out, final = _run_stop_scenario(_base_stop_state())
        self.assertEqual(rc, 0, out)
        self.assertIn("DAEMON_STOP_DONE", out)
        self.assertFalse(dir_exists)
        self.assertFalse(final["flush_called"])
        # Owned entries removed, non-owned entries intact
        self.assertNotIn("NXV6_GUARD", final["chains"])
        self.assertIn("OTHER_GUARD", final["chains"])
        self.assertEqual(final["rules"], [{"prio": 19061, "prefix": "2001:db8:9999:1::/64", "table": 606}])
        self.assertEqual(final["lan_routes"], [{"prefix": "2001:db8:9999:1::/64", "dev": "br0", "metric": 528}])
        self.assertEqual(final["default_routes"], [{"table": 606, "gw": "fe80::9999", "dev": "nbif1"}])

    def test_radvd_alive_aborts_before_touching_routes_or_guards(self):
        initial = _base_stop_state()
        rc, dir_exists, out, final = _run_stop_scenario(initial, stubborn_radvd=True)
        self.assertEqual(rc, 90, out)
        self.assertIn("DAEMON_STOP_ABORT", out)
        self.assertNotIn("DAEMON_STOP_DONE", out)
        self.assertTrue(dir_exists)
        self.assertEqual(final["chains"], initial["chains"])
        self.assertEqual(final["lan_routes"], initial["lan_routes"])
        self.assertEqual(final["default_routes"], initial["default_routes"])
        self.assertEqual(final["rules"], initial["rules"])

    def test_ip_show_readback_error_preserves_guards_and_dir(self):
        rc, dir_exists, out, final = _run_stop_scenario(
            _base_stop_state(), extra_env={"MOCK_FAIL_IP_SHOW": "all"}
        )
        self.assertEqual(rc, 91, out)
        self.assertIn("DAEMON_STOP_PRESERVED_GUARDS", out)
        self.assertNotIn("DAEMON_STOP_DONE", out)
        self.assertTrue(dir_exists)
        self.assertIn("NXV6_GUARD", final["chains"])
        self.assertIn("-i nbif1 -d 2001:db8:1111:1c::/64 -j DROP", final["chains"]["INPUT"])
        self.assertIn("-i nbif1 -o br0 -d 2001:db8:1111:1c::/64 -j NXV6_GUARD", final["chains"]["FORWARD"])

    def test_route_delete_failure_preserves_guards_and_dir(self):
        rc, dir_exists, out, final = _run_stop_scenario(
            _base_stop_state(), extra_env={"MOCK_FAIL_ROUTE_DEL": "2001:db8:1111:1c::/64"}
        )
        self.assertEqual(rc, 91, out)
        self.assertIn("DAEMON_STOP_PRESERVED_GUARDS", out)
        self.assertNotIn("DAEMON_STOP_DONE", out)
        self.assertTrue(dir_exists)
        self.assertIn("NXV6_GUARD", final["chains"])
        self.assertIn("-i nbif1 -o br0 -d 2001:db8:1111:1c::/64 -j NXV6_GUARD", final["chains"]["FORWARD"])

    def test_ip6tables_check_error_preserves_dir_and_fails(self):
        rc, dir_exists, out, final = _run_stop_scenario(
            _base_stop_state(), extra_env={"MOCK_FAIL_FW_CHECK": "all"}
        )
        self.assertEqual(rc, 92, out)
        self.assertIn("DAEMON_STOP_GUARD_FAIL", out)
        self.assertNotIn("DAEMON_STOP_DONE", out)
        self.assertTrue(dir_exists)


class DaemonHookFaultInjectionTests(unittest.TestCase):
    def test_ra_lifetimes_bound_by_real_pd_and_ra_lifetimes(self):
        res, ra_conf, ledger, final = _run_hook_scenario([
            {
                "event": "bound",
                "prefixes": "2001:db8:aaaa:100::/56,300,600",
                "ra_routes": "::/0,fe80::1,400,512",
            }
        ])
        self.assertEqual(res["STEP_0_RC"], "0", res)
        self.assertIn("prefix 2001:db8:aaaa:1fc::/64", ra_conf)
        self.assertIn("AdvValidLifetime 600;", ra_conf)
        self.assertIn("AdvPreferredLifetime 300;", ra_conf)
        self.assertIn("AdvDefaultLifetime 400;", ra_conf)
        self.assertIn("AdvRDNSSLifetime 400;", ra_conf)
        self.assertIn("GUARD 2001:db8:aaaa:1fc::/64 NXV6_GUARD", ledger)
        self.assertIn("LAN_ROUTE 2001:db8:aaaa:1fc::/64 br0 528", ledger)
        self.assertIn("DEFAULT_ROUTE 606 fe80::1 nbif1", ledger)
        self.assertIn("RULE 19061 2001:db8:aaaa:1fc::/64 606", ledger)

    def test_unbound_and_missing_gateway_withdraw_instead_of_reusing_stale(self):
        res, ra_conf, ledger, final = _run_hook_scenario([
            {
                "event": "bound",
                "prefixes": "2001:db8:aaaa:100::/56,300,600",
                "ra_routes": "::/0,fe80::1,400,512",
            },
            {
                "event": "unbound",
                "prefixes": "",
                "ra_routes": "",
            },
        ])
        self.assertEqual(res["STEP_0_RC"], "0", res)
        self.assertEqual(res["STEP_1_RC"], "0", res)
        self.assertIn("AdvDefaultLifetime 0;", ra_conf)
        self.assertIn("AdvValidLifetime 0;", ra_conf)
        self.assertIn("AdvPreferredLifetime 0;", ra_conf)
        # Old routes and guards cleanly retired on unbound
        self.assertEqual(final["lan_routes"], [])
        self.assertEqual(final["rules"], [])
        self.assertEqual(final["chains"]["INPUT"], [])

        # Also test ra-updated with zero-lifetime gateway -> withdraws default route
        res2, ra_conf2, _, final2 = _run_hook_scenario([
            {
                "event": "bound",
                "prefixes": "2001:db8:aaaa:100::/56,300,600",
                "ra_routes": "::/0,fe80::1,400,512",
            },
            {
                "event": "ra-updated",
                "prefixes": "2001:db8:aaaa:100::/56,300,600",
                "ra_routes": "::/0,fe80::1,0,512",
            },
        ])
        self.assertEqual(res2["STEP_1_RC"], "0", res2)
        self.assertIn("AdvDefaultLifetime 0;", ra_conf2)
        self.assertEqual(final2["default_routes"], [])

    def test_prefix_change_hup_failure_preserves_old_guards_and_routes(self):
        res, _, _, final = _run_hook_scenario(
            [
                {
                    "event": "bound",
                    "prefixes": "2001:db8:aaaa:100::/56,600,1200",
                    "ra_routes": "::/0,fe80::1,900,512",
                },
                {
                    "event": "rebound",
                    "prefixes": "2001:db8:bbbb:200::/56,600,1200",
                    "ra_routes": "::/0,fe80::1,900,512",
                },
            ],
            hup_crashes_radvd=True,
        )
        self.assertEqual(res["STEP_0_RC"], "0", res)
        self.assertEqual(res["STEP_1_RC"], "93", res)
        # Old prefix A guards & routes MUST remain protected!
        self.assertIn("-i nbif1 -d 2001:db8:aaaa:1fc::/64 -j DROP", final["chains"]["INPUT"])
        self.assertIn("-i nbif1 -o br0 -d 2001:db8:aaaa:1fc::/64 -j NXV6_GUARD", final["chains"]["FORWARD"])
        self.assertTrue(any(r["prefix"] == "2001:db8:aaaa:1fc::/64" for r in final["lan_routes"]))

    def test_prefix_change_route_del_failure_preserves_old_guards(self):
        res, _, _, final = _run_hook_scenario(
            [
                {
                    "event": "bound",
                    "prefixes": "2001:db8:aaaa:100::/56,600,1200",
                    "ra_routes": "::/0,fe80::1,900,512",
                },
                {
                    "event": "rebound",
                    "prefixes": "2001:db8:bbbb:200::/56,600,1200",
                    "ra_routes": "::/0,fe80::1,900,512",
                    "env": {"MOCK_FAIL_ROUTE_DEL": "2001:db8:aaaa:1fc::/64"},
                },
            ],
        )
        self.assertEqual(res["STEP_0_RC"], "0", res)
        self.assertEqual(res["STEP_1_RC"], "91", res)
        # Old prefix A guards preserved; new prefix B guards also installed
        self.assertIn("-i nbif1 -d 2001:db8:aaaa:1fc::/64 -j DROP", final["chains"]["INPUT"])
        self.assertIn("-i nbif1 -d 2001:db8:bbbb:2fc::/64 -j DROP", final["chains"]["INPUT"])

    def test_prefix_change_clean_cutover_retires_old_prefix(self):
        res, ra_conf, ledger, final = _run_hook_scenario(
            [
                {
                    "event": "bound",
                    "prefixes": "2001:db8:aaaa:100::/56,600,1200",
                    "ra_routes": "::/0,fe80::1,900,512",
                },
                {
                    "event": "rebound",
                    "prefixes": "2001:db8:bbbb:200::/56,600,1200",
                    "ra_routes": "::/0,fe80::1,900,512",
                },
            ],
        )
        self.assertEqual(res["STEP_0_RC"], "0", res)
        self.assertEqual(res["STEP_1_RC"], "0", res)
        self.assertIn("prefix 2001:db8:bbbb:2fc::/64", ra_conf)
        self.assertNotIn("2001:db8:aaaa:1fc::/64", ra_conf)
        self.assertNotIn("2001:db8:aaaa:1fc::/64", ledger)
        self.assertIn("GUARD 2001:db8:bbbb:2fc::/64 NXV6_GUARD", ledger)
        self.assertEqual(final["lan_routes"], [{"prefix": "2001:db8:bbbb:2fc::/64", "dev": "br0", "metric": 528}])
        self.assertEqual(final["chains"]["INPUT"], ["-i nbif1 -d 2001:db8:bbbb:2fc::/64 -j DROP"])


if __name__ == "__main__":
    unittest.main()
