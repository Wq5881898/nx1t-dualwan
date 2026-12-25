"""Unit tests for NX1-T RAM-only NAT loopback parsing and idempotent recovery."""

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
"""

SAMPLE_NAT_APPLIED = """\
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
"""


class TestNatLoopback(unittest.TestCase):
    def test_parse_lan_cidr_and_portmapp(self):
        self.assertEqual(lb.parse_lan_cidr(SAMPLE_IP4), "192.0.2.0/24")
        rules = lb.parse_portmapp_rules(SAMPLE_NAT_BASE)
        self.assertEqual(len(rules), 2)
        self.assertEqual(rules[0]["wan_ip"], "198.51.100.10")
        self.assertEqual(rules[0]["dport"], "443")
        self.assertEqual(rules[0]["dst_ip"], "192.0.2.5")

    def test_loopback_matches_detects_missing_applied_and_stale_wan_ip(self):
        rules = lb.parse_portmapp_rules(SAMPLE_NAT_BASE)
        self.assertFalse(lb.loopback_matches(SAMPLE_NAT_BASE, rules, "192.0.2.0/24"))
        self.assertTrue(lb.loopback_matches(SAMPLE_NAT_APPLIED, rules, "192.0.2.0/24"))

        # Simulate WAN1 DHCPv4 lease change: portmapp updated to .20, loopback still at .10
        stale_nat = SAMPLE_NAT_APPLIED.replace(
            "-A portmapp -d 198.51.100.10/32",
            "-A portmapp -d 198.51.100.20/32",
        )
        new_rules = lb.parse_portmapp_rules(stale_nat)
        self.assertFalse(lb.loopback_matches(stale_nat, new_rules, "192.0.2.0/24"))

    def test_build_commands_use_multiline_safe_shell(self):
        rules = lb.parse_portmapp_rules(SAMPLE_NAT_BASE)
        cmd = lb.build_apply_cmd(rules, "192.0.2.0/24")
        self.assertTrue(cmd.startswith("set -e\n"))
        self.assertIn("iptables -t nat -I PREROUTING 1 -j NAT_LOOPBACK_PRE", cmd)
        self.assertIn("iptables -t nat -I POSTROUTING 1 -j NAT_LOOPBACK_POST", cmd)
        for line in cmd.splitlines():
            self.assertLess(len(line), 200)


if __name__ == "__main__":
    unittest.main()
