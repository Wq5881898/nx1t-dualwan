"""Unit and fault-injection tests for NX1-T RAM-only NAT loopback."""

import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import nx1t_nat_loopback as lb


SAMPLE_IP4 = """\
1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536
    inet 127.0.0.1/8 scope host lo
9: br0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500
    inet 192.0.2.1/24 brd 192.0.2.255 scope global br0
38: nbif1: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500
    inet 198.51.100.10/22 brd 198.51.103.255 scope global nbif1
"""

SAMPLE_NAT_BASE = """\
-P PREROUTING ACCEPT
-P POSTROUTING ACCEPT
-N portmapp
-A PREROUTING -j portmapp
-A portmapp -d 198.51.100.10/32 -i nbif1 -p tcp -m tcp --dport 443 -j DNAT --to-destination 192.0.2.5:443
-A portmapp -d 198.51.100.10/32 -i nbif1 -p tcp -m tcp --dport 80 -j DNAT --to-destination 192.0.2.5:80
-A portmapp -d 198.51.100.10/32 -i nbif1 -p tcp -m tcp --dport 2222 -j DNAT --to-destination 192.0.2.9:22
"""

SAMPLE_NAT_APPLIED_80_443 = """\
-P PREROUTING ACCEPT
-P POSTROUTING ACCEPT
-N NAT_LOOPBACK_POST
-N NAT_LOOPBACK_PRE
-N portmapp
-A PREROUTING -j NAT_LOOPBACK_PRE
-A PREROUTING -j portmapp
-A POSTROUTING -j NAT_LOOPBACK_POST
-A NAT_LOOPBACK_PRE -d 198.51.100.10/32 -i br0 -p tcp -m tcp --dport 443 -j DNAT --to-destination 192.0.2.5:443
-A NAT_LOOPBACK_PRE -d 198.51.100.10/32 -i br0 -p tcp -m tcp --dport 80 -j DNAT --to-destination 192.0.2.5:80
-A NAT_LOOPBACK_POST -s 192.0.2.0/24 -d 192.0.2.5/32 -o br0 -p tcp -m tcp --dport 443 -j MASQUERADE
-A NAT_LOOPBACK_POST -s 192.0.2.0/24 -d 192.0.2.5/32 -o br0 -p tcp -m tcp --dport 80 -j MASQUERADE
-A portmapp -d 198.51.100.10/32 -i nbif1 -p tcp -m tcp --dport 443 -j DNAT --to-destination 192.0.2.5:443
-A portmapp -d 198.51.100.10/32 -i nbif1 -p tcp -m tcp --dport 80 -j DNAT --to-destination 192.0.2.5:80
-A portmapp -d 198.51.100.10/32 -i nbif1 -p tcp -m tcp --dport 2222 -j DNAT --to-destination 192.0.2.9:22
"""

MOCK_IPTABLES = r"""#!/usr/bin/env python3
import json, os, re, sys
state_file = os.environ["MOCK_STATE"]
fail_on = os.environ.get("MOCK_FAIL_ON", "")
args = sys.argv[1:]
with open(state_file) as f:
    st = json.load(f)

def save():
    with open(state_file, "w") as f:
        json.dump(st, f)

cmd_str = " ".join(args)
if fail_on and fail_on in cmd_str:
    sys.stderr.write(f"Injected failure on: {cmd_str}\n")
    sys.exit(1)

assert args[:2] == ["-t", "nat"], f"Unexpected table args: {args}"
op = args[2]
ch = args[3]
if op == "-N":
    if ch in st["chains"]:
        sys.exit(1)
    st["chains"][ch] = []
elif op == "-F":
    if ch not in st["chains"]:
        sys.exit(1)
    st["chains"][ch] = []
elif op == "-X":
    if ch not in st["chains"] or st["chains"][ch]:
        sys.exit(1)
    del st["chains"][ch]
elif op == "-L":
    if ch not in st["chains"]:
        sys.exit(1)
elif op == "-C":
    spec = " ".join(args[4:])
    if ch not in st["chains"] or spec not in st["chains"][ch]:
        sys.exit(1)
elif op == "-E":
    new_ch = args[4]
    if ch not in st["chains"] or new_ch in st["chains"]:
        sys.exit(1)
    st["chains"][new_ch] = st["chains"].pop(ch)
    for k, rules in st["chains"].items():
        st["chains"][k] = [re.sub(rf"(-j ){re.escape(ch)}(?=$|\s)", rf"\g<1>{new_ch}", r) for r in rules]
elif op == "-A":
    st["chains"][ch].append(" ".join(args[4:]))
elif op == "-I":
    idx = int(args[4]) - 1
    st["chains"][ch].insert(idx, " ".join(args[5:]))
elif op == "-D":
    spec = " ".join(args[4:])
    if ch not in st["chains"] or spec not in st["chains"][ch]:
        sys.exit(1)
    st["chains"][ch].remove(spec)
else:
    sys.stderr.write(f"Unhandled mock iptables op: {args}\n")
    sys.exit(2)
save()
sys.exit(0)
"""


def _run_apply_script_in_mock(apply_script, initial_chains, fail_on=""):
    driver = f"""set -eu
TD=$(mktemp -d /tmp/nxlb-XXXXXX)
BIN="$TD/bin"
mkdir -p "$BIN"
trap 'rm -rf "$TD"' EXIT

cat > "$BIN/iptables" <<'EOF_IPT'
{MOCK_IPTABLES}
EOF_IPT
chmod +x "$BIN/iptables"

cat > "$TD/state.json" <<'EOF_STATE'
{json.dumps({"chains": initial_chains})}
EOF_STATE

cat > "$TD/apply.sh" <<'EOF_APPLY'
{apply_script}
EOF_APPLY

export PATH="$BIN:$PATH"
export MOCK_STATE="$TD/state.json"
export MOCK_FAIL_ON='{fail_on}'

set +e
sh "$TD/apply.sh" >"$TD/out.txt" 2>&1
RC=$?
set -e
printf 'RC=%s\n===STATE===\n' "$RC"
cat "$TD/state.json"
"""
    cmd = ["wsl.exe", "-d", "Ubuntu", "-u", "root", "sh", "-s"] if os.name == "nt" else ["/bin/sh", "-s"]
    proc = subprocess.run(cmd, input=driver.encode("utf-8"), stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.decode("utf-8", "replace"))
    out = proc.stdout.decode("utf-8", "replace")
    rc_line, state_json = out.split("===STATE===\n", 1)
    return int(rc_line.strip().split("=", 1)[1]), json.loads(state_json)["chains"]


class TestNatLoopback(unittest.TestCase):
    def test_parse_lan_cidr_and_portmapp(self):
        self.assertEqual(lb.parse_lan_cidr(SAMPLE_IP4), "192.0.2.0/24")
        rules = lb.parse_portmapp_rules(SAMPLE_NAT_BASE)
        self.assertEqual(len(rules), 3)
        self.assertEqual(rules[0]["wan_ip"], "198.51.100.10")
        self.assertEqual(rules[0]["dport"], "443")
        self.assertEqual(rules[0]["dst_ip"], "192.0.2.5")

    def test_allowlist_filtering_and_fail_closed(self):
        rules = lb.parse_portmapp_rules(SAMPLE_NAT_BASE)
        with self.assertRaises(ValueError):
            lb.filter_portmapp_rules(rules, allow_specs=[], allow_all_oem=False)

        specs_ports = lb.parse_allow_specs(allow_ports="80,443")
        sel, skip = lb.filter_portmapp_rules(rules, allow_specs=specs_ports)
        self.assertEqual([r["dport"] for r in sel], ["443", "80"])
        self.assertEqual([r["dport"] for r in skip], ["2222"])

        specs_exact = lb.parse_allow_specs(allow_args=["tcp:443->192.0.2.5:443"])
        sel2, skip2 = lb.filter_portmapp_rules(rules, allow_specs=specs_exact)
        self.assertEqual(len(sel2), 1)
        self.assertEqual(sel2[0]["dport"], "443")
        self.assertEqual(len(skip2), 2)

        all_sel, all_skip = lb.filter_portmapp_rules(rules, allow_specs=[], allow_all_oem=True)
        self.assertEqual(len(all_sel), 3)
        self.assertEqual(all_skip, [])

        with self.assertRaises(ValueError):
            lb.parse_allow_specs(allow_args=["invalid-spec"])

    def test_diagnose_detects_order_duplicates_stale_ip_and_staging_leftover(self):
        rules = lb.parse_portmapp_rules(SAMPLE_NAT_BASE)
        sel, _ = lb.filter_portmapp_rules(rules, allow_specs=lb.parse_allow_specs(allow_ports="80,443"))

        self.assertFalse(lb.loopback_matches(SAMPLE_NAT_BASE, sel, "192.0.2.0/24"))
        self.assertTrue(lb.loopback_matches(SAMPLE_NAT_APPLIED_80_443, sel, "192.0.2.0/24"))

        # Duplicate PREROUTING jump
        dup = SAMPLE_NAT_APPLIED_80_443.replace(
            "-A PREROUTING -j NAT_LOOPBACK_PRE",
            "-A PREROUTING -j NAT_LOOPBACK_PRE\n-A PREROUTING -j NAT_LOOPBACK_PRE",
        )
        diag_dup = lb.diagnose_loopback(dup, sel, "192.0.2.0/24")
        self.assertFalse(diag_dup["ok"])
        self.assertIn("duplicate_prerouting_jump", diag_dup["issues"])

        # PREROUTING jump not at position 1
        misordered = SAMPLE_NAT_APPLIED_80_443.replace(
            "-A PREROUTING -j NAT_LOOPBACK_PRE\n-A PREROUTING -j portmapp",
            "-A PREROUTING -j portmapp\n-A PREROUTING -j NAT_LOOPBACK_PRE",
        )
        diag_order = lb.diagnose_loopback(misordered, sel, "192.0.2.0/24")
        self.assertFalse(diag_order["ok"])
        self.assertIn("prerouting_jump_not_first", diag_order["issues"])

        # Leftover staging chain
        leftover = SAMPLE_NAT_APPLIED_80_443 + "\n-N NAT_LOOPBACK_PRE_NEW\n"
        diag_stage = lb.diagnose_loopback(leftover, sel, "192.0.2.0/24")
        self.assertFalse(diag_stage["ok"])
        self.assertIn("staging_chain_leftover", diag_stage["issues"])

        # WAN1 DHCPv4 IP change
        stale = SAMPLE_NAT_APPLIED_80_443.replace(
            "-A portmapp -d 198.51.100.10/32",
            "-A portmapp -d 198.51.100.20/32",
        )
        new_sel, _ = lb.filter_portmapp_rules(
            lb.parse_portmapp_rules(stale), allow_specs=lb.parse_allow_specs(allow_ports="80,443")
        )
        self.assertFalse(lb.loopback_matches(stale, new_sel, "192.0.2.0/24"))

    def test_atomic_apply_swap_and_transactional_rollback_on_partial_failure(self):
        rules = lb.parse_portmapp_rules(SAMPLE_NAT_BASE)
        sel, _ = lb.filter_portmapp_rules(rules, allow_specs=lb.parse_allow_specs(allow_ports="80,443"))
        apply_cmd = lb.build_apply_cmd(sel, "192.0.2.0/24")
        for line in apply_cmd.splitlines():
            self.assertLess(len(line), 200)

        existing_live = {
            "PREROUTING": ["-j NAT_LOOPBACK_PRE", "-j portmapp"],
            "POSTROUTING": ["-j NAT_LOOPBACK_POST"],
            "NAT_LOOPBACK_PRE": ["OLD_PRE_RULE"],
            "NAT_LOOPBACK_POST": ["OLD_POST_RULE"],
        }

        # 1. Inject failure mid-build (while adding port 80 rule to staging chain):
        #    Must exit non-zero, clean staging chains, and leave existing live chains 100% untouched!
        rc_fail, chains_after_fail = _run_apply_script_in_mock(
            apply_cmd, existing_live, fail_on="--dport 80"
        )
        self.assertNotEqual(rc_fail, 0)
        self.assertNotIn("NAT_LOOPBACK_PRE_NEW", chains_after_fail)
        self.assertNotIn("NAT_LOOPBACK_POST_NEW", chains_after_fail)
        self.assertEqual(chains_after_fail, existing_live)

        # 2. Clean staged swap replaces old chains cleanly with zero leftover _NEW/_OLD chains
        rc_ok, chains_after_ok = _run_apply_script_in_mock(apply_cmd, existing_live)
        self.assertEqual(rc_ok, 0)
        for ch in ("NAT_LOOPBACK_PRE_NEW", "NAT_LOOPBACK_POST_NEW", "NAT_LOOPBACK_PRE_OLD", "NAT_LOOPBACK_POST_OLD"):
            self.assertNotIn(ch, chains_after_ok)
        self.assertEqual(chains_after_ok["PREROUTING"], ["-j NAT_LOOPBACK_PRE", "-j portmapp"])
        self.assertEqual(chains_after_ok["POSTROUTING"], ["-j NAT_LOOPBACK_POST"])
        self.assertEqual(len(chains_after_ok["NAT_LOOPBACK_PRE"]), 2)
        self.assertEqual(len(chains_after_ok["NAT_LOOPBACK_POST"]), 2)

    def test_commit_phase_prerouting_rename_failure_restores_both_old_chains(self):
        rules = lb.parse_portmapp_rules(SAMPLE_NAT_BASE)
        sel, _ = lb.filter_portmapp_rules(rules, allow_specs=lb.parse_allow_specs(allow_ports="80,443"))
        apply_cmd = lb.build_apply_cmd(sel, "192.0.2.0/24")

        existing_live = {
            "PREROUTING": ["-j NAT_LOOPBACK_PRE", "-j portmapp"],
            "POSTROUTING": ["-j NAT_LOOPBACK_POST"],
            "NAT_LOOPBACK_PRE": ["OLD_PRE_RULE"],
            "NAT_LOOPBACK_POST": ["OLD_POST_RULE"],
        }

        rc, chains = _run_apply_script_in_mock(
            apply_cmd, existing_live, fail_on="-E NAT_LOOPBACK_PRE_NEW NAT_LOOPBACK_PRE"
        )
        self.assertNotEqual(rc, 0)
        self.assertEqual(chains, existing_live)

    def test_commit_phase_postrouting_rename_failure_restores_both_old_chains_and_fresh_install_clean(self):
        rules = lb.parse_portmapp_rules(SAMPLE_NAT_BASE)
        sel, _ = lb.filter_portmapp_rules(rules, allow_specs=lb.parse_allow_specs(allow_ports="80,443"))
        apply_cmd = lb.build_apply_cmd(sel, "192.0.2.0/24")

        # Case A: existing live loopback -> POSTROUTING rename failure must revert PRE too and restore both old chains
        existing_live = {
            "PREROUTING": ["-j NAT_LOOPBACK_PRE", "-j portmapp"],
            "POSTROUTING": ["-j NAT_LOOPBACK_POST"],
            "NAT_LOOPBACK_PRE": ["OLD_PRE_RULE"],
            "NAT_LOOPBACK_POST": ["OLD_POST_RULE"],
        }
        rc_a, chains_a = _run_apply_script_in_mock(
            apply_cmd, existing_live, fail_on="-E NAT_LOOPBACK_POST_NEW NAT_LOOPBACK_POST"
        )
        self.assertNotEqual(rc_a, 0)
        self.assertEqual(chains_a, existing_live)

        # Case B: fresh install (no previous loopback) -> POSTROUTING rename failure leaves zero half-applied chains
        fresh_base = {
            "PREROUTING": ["-j portmapp"],
            "POSTROUTING": [],
        }
        rc_b, chains_b = _run_apply_script_in_mock(
            apply_cmd, fresh_base, fail_on="-E NAT_LOOPBACK_POST_NEW NAT_LOOPBACK_POST"
        )
        self.assertNotEqual(rc_b, 0)
        self.assertEqual(chains_b, fresh_base)


if __name__ == "__main__":
    unittest.main()
