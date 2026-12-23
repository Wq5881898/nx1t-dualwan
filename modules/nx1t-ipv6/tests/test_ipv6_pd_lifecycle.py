import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from ipv6_pd_lifecycle import observation, transition


class PrefixLifecycle(unittest.TestCase):
    def lease(self, prefix="2001:4860:abcd:1200::/56", now=100, via="fe80::1"):
        return observation("nbif1", f"{prefix},90,120", f"::/0,{via},30,512", now)

    def test_renewal_keeps_lan(self):
        old, new = self.lease(), self.lease(now=110)
        self.assertEqual(old.lan, new.lan)
        self.assertEqual(transition(old, new, 110), ("refresh_lifetimes",))
        self.assertEqual(new.lifetimes(139), (1,14,26))

    def test_renumber_precedes_ra_with_guard(self):
        old, new = self.lease(), self.lease(prefix="2001:4860:abce:3400::/56")
        self.assertNotEqual(old.lan, new.lan)
        self.assertEqual(transition(old,new,101), (
            "install_new_filters","install_new_routes","verify",
            "deprecate_old_and_advertise_new","remove_old_routes","remove_old_filters"))

    def test_expiry_and_policy_drift(self):
        old = self.lease()
        self.assertEqual(transition(old,old,130)[0],"withdraw_ra")
        self.assertIsNone(observation("nbif1","","::/0,fe80::1,30,512",100))
        self.assertEqual(transition(None,None,100),())
        self.assertEqual(transition(old,self.lease(via="fe80::2"),101)[0],"withdraw_ra")
        with self.assertRaises(ValueError):
            observation("nbif2","2001:4860:abcd:1200::/56,90,120","::/0,fe80::1,30,512",100)


if __name__ == "__main__":
    unittest.main()
