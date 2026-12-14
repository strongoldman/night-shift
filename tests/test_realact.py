"""The opt-in real actuator: dry run by default, refused in tests, same verification and rollback rules.
No real firewall is touched: a fake runner stands in for the commands."""
import os
import unittest
from unittest import mock

from nightshift import realact
from nightshift.realact import RealActuator
from nightshift.shapes import Decision


class Kill:
    def __init__(self, on=False):
        self.on = on

    def active(self):
        return self.on, "t"


def dec(ip="203.0.113.60"):
    return Decision(alert_id=1, alert_type="brute_force", rule="brute_force", confidence=0.95,
                    candidate_action="block", source=ip, ttl_s=60, permission_key="brute_force")


class FakeF2B:
    def __init__(self, lands=True):
        self.banned, self.lands, self.argv = set(), lands, []

    def __call__(self, argv):
        self.argv.append(argv)
        if argv[3] == "banip":
            if self.lands:
                self.banned.add(argv[4])
            return 0, "1"
        if argv[3] == "unbanip":
            self.banned.discard(argv[4])
            return 0, "1"
        return 0, " ".join(sorted(self.banned))


class RealActTest(unittest.TestCase):
    def test_dry_run_default_and_refused_in_tests(self):
        a = RealActuator("fail2ban")
        calls = []
        r = a.block(dec(), calls, Kill())
        self.assertEqual(r["code"], "dry_run")
        self.assertEqual(calls[0]["result"], "dry_run")
        self.assertEqual(calls[0]["request"]["argv"], ["fail2ban-client", "set", "sshd", "banip", "203.0.113.60"])
        with mock.patch.dict(os.environ, {"NIGHTSHIFT_REAL_ACTUATOR": "1"}):
            a = RealActuator("fail2ban", really=True)
            self.assertFalse(a.really)                     # unittest is loaded: never live in tests
            self.assertIn("never inside tests", a.why_dry)

    def live(self, runner, backend="fail2ban"):
        a = RealActuator(backend, runner=runner)
        a.really, a.why_dry = True, None                   # simulate the guards passing; the runner is fake
        return a

    def test_verified_ban_and_ttl(self):
        f = FakeF2B()
        a = self.live(f)
        r = a.block(dec(), [], Kill())
        self.assertTrue(r["ok"])
        self.assertEqual(r["verified"]["listed"], True)
        a.expiry["203.0.113.60"] = 0
        self.assertEqual(a.expire_due(), ["203.0.113.60"])
        self.assertNotIn("203.0.113.60", f.banned)

    def test_unlisted_is_rolled_back_and_protected_refused(self):
        a = self.live(FakeF2B(lands=False))
        r = a.block(dec(), [], Kill())
        self.assertEqual(r["code"], "unverified_action")
        self.assertTrue(r["verified"]["rolled_back"])
        self.assertEqual(a.block(dec("127.0.0.1"), [], Kill())["code"], "bad_target")

    def test_stop_after_ban_takes_it_back(self):
        f = FakeF2B()
        a = self.live(f)
        k = Kill()
        orig = a._listed

        def listed_then_stop(ip, calls):
            k.on = True
            return orig(ip, calls)
        a._listed = listed_then_stop
        r = a.block(dec(), [], k)
        self.assertEqual(r["code"], "kill_switch")
        self.assertEqual(f.banned, set())

    def test_nft_commands(self):
        a = RealActuator("nftables")
        self.assertEqual(a._cmd("ban", "203.0.113.5", 60)[:4], ["nft", "add", "element", "inet"])
        self.assertIn("blocked6", a._cmd("ban", "2001:db8::5", 60))
