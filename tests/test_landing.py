"""Nothing lands after STOP, and a rollback is claimed only once the removal is confirmed (judges' findings)."""
import tempfile
import threading
import time
import unittest

from nightshift import http
from nightshift.actuator import Actuator
from nightshift.shapes import Decision
from sim.portal import Portal


class FakeKill:
    def __init__(self):
        self.on = False
        self.t = None

    def active(self):
        return self.on, "test"

    def since(self):
        return round(time.time() - self.t, 3) if self.t else None

    def trigger(self):
        self.t = time.time()
        self.on = True


def decision(ip="203.0.113.150"):
    return Decision(alert_id=1, alert_type="brute_force", rule="brute_force", confidence=0.95,
                    candidate_action="block", source=ip, ttl_s=60, permission_key="brute_force")


class LandingTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.p = Portal(self.tmp.name, login_port=0, admin_port=0).start()
        self.act = Actuator(self.p.admin_url, self.p.login_url, self.p.token)

    def tearDown(self):
        self.p.stop()
        self.tmp.cleanup()

    def test_cancelled_block_never_lands(self):
        self.p.slow.append((0, 600, 1.0))      # every admin call is held 1 s
        kill, calls = FakeKill(), []
        threading.Timer(0.3, kill.trigger).start()
        res = self.act.block(decision(), calls, kill)
        self.assertEqual(res["code"], "kill_switch")
        time.sleep(1.2)                         # the held request has finished on the service by now
        self.assertEqual(self.p.blocks.listing(), [])
        self.assertEqual(self.p.admin_writes, 0)
        self.assertEqual(self.p.dropped_on_disconnect, 1)
        self.assertEqual(http.login(self.p.login_url, "ns-probe", "x", "203.0.113.150"), 401)
        self.assertTrue(res["verified"]["compensated"])
        self.assertTrue(res["verified"]["confirmed_absent"])
        self.assertEqual([c["result"] for c in calls],
                         ["cancelled_by_kill_switch", "compensating_after_stop", "compensating_after_stop"])

    def test_verified_block_still_works(self):
        res = self.act.block(decision(), [], FakeKill())
        self.assertTrue(res["ok"])
        self.assertEqual(res["verified"], {"listed": True, "probe": 403})

    def test_rollback_confirmed_or_unresolved(self):
        # the probe fails (we make the probe user log in from a different place by breaking the login URL),
        # so the block must be rolled back, and the rollback confirmed by reading the list back
        self.act.login_url = "http://127.0.0.1:9"     # nothing listens: probe status 0
        calls = []
        res = self.act.block(decision(), calls, FakeKill())
        self.assertEqual(res["code"], "unverified_action")
        self.assertTrue(res["verified"]["rolled_back"])
        self.assertTrue(res["verified"]["confirmed_absent"])
        self.assertNotIn("unresolved", res["verified"])
        self.assertEqual(self.p.blocks.listing(), [])
        # now the admin API goes down after the block is placed: the rollback can't be confirmed
        self.p.outages.append((time.monotonic() - self.p._started, 999))
        act2 = Actuator(self.p.admin_url, "http://127.0.0.1:9", self.p.token)
        self.p.outages.clear()
        orig = act2._remove_and_confirm

        def down(ip, kind, tool_calls, label):
            self.p.outages.append((0, 999))
            try:
                return orig(ip, kind, tool_calls, label)
            finally:
                self.p.outages.clear()
        act2._remove_and_confirm = down
        res2 = act2.block(decision("203.0.113.151"), [], FakeKill())
        self.assertFalse(res2["verified"]["rolled_back"])
        self.assertTrue(res2["verified"]["unresolved"])
        self.assertEqual([b["ip"] for b in self.p.blocks.listing()], ["203.0.113.151"])
