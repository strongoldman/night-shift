import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from nightshift import rules
from nightshift.actuator import Actuator
from nightshift.builder import Builder
from nightshift.gate import Gate, StaticPermissions
from nightshift.skeptic import LoginDomain, skeptic
from nightshift.reader import InputAlert
from nightshift.shapes import Alert, Event, LineRef
from nightshift.trace import Trace
from sim.portal import Portal

T0 = datetime(2026, 11, 27, 6, 0, tzinfo=timezone.utc)


def ev(i, src, user, outcome="failure", step=2):
    return Event(time=T0 + timedelta(seconds=i * step), source=src, user=user, outcome=outcome,
                 ref=LineRef("t", i, i))


class Rig:
    def __init__(self, actuator=None, promoted=("brute_force", "password_spray", "user_typo", "shared_ip")):
        self.tmp = tempfile.TemporaryDirectory()
        root = self.tmp.name
        self.run = os.path.join(root, "out", "r")
        os.makedirs(self.run)
        self.trace = Trace(os.path.join(self.run, "trace.jsonl"))
        self.b = Builder()
        self.gate = Gate(root, self.run, self.trace, StaticPermissions(promoted), actuator, LoginDomain(self.b))
        self.records = []

    def feed(self, events):
        out = []
        for e in events:
            for a in self.b.ingest(e):
                out.append(self.gate.process(rules.decide(a), a, a.window_end or e.time))
        self.records += out
        return out

    def close(self):
        self.trace.close()
        self.tmp.cleanup()


class FakeAct:
    def __init__(self):
        self.calls = []

    def block(self, d, tc, kill):
        self.calls.append(("block", d.source))
        tc.append({"tool": "admin.block"})
        return {"ok": True, "verified": {"listed": True, "probe": 403}}

    def throttle(self, d, tc, kill):
        self.calls.append(("throttle", d.source))
        tc.append({"tool": "admin.throttle"})
        return {"ok": True, "verified": {"listed": True, "probe": 429}}


class RuleTests(unittest.TestCase):
    def setUp(self):
        self.act = FakeAct()
        self.rig = Rig(self.act)

    def tearDown(self):
        self.rig.close()

    @staticmethod
    def types(recs):
        return [(r["type"], r["final_action"]) for r in recs]

    def test_brute_force_and_spray_block(self):
        r = self.rig.feed([ev(i, "203.0.113.20", "root") for i in range(10)])
        self.assertIn(("brute_force", "block"), self.types(r))
        r = self.rig.feed([ev(i, "203.0.113.21", f"u{i}") for i in range(8)])
        self.assertIn(("password_spray", "block"), self.types(r))

    def test_rul_p2_success_after_failures_beats_typo(self):
        evs = [ev(i, "192.0.2.70", "carol") for i in range(6)] + [ev(7, "192.0.2.70", "carol", "success")]
        r = self.rig.feed(evs)
        self.assertEqual((r[-1]["type"], r[-1]["final_action"]), ("success_after_failures", "escalate"))

    def test_typo_closes_only_from_known_network(self):
        r = self.rig.feed([ev(0, "192.0.2.70", "dan"), ev(1, "192.0.2.70", "dan", "success")])
        self.assertEqual((r[-1]["type"], r[-1]["final_action"]), ("user_typo", "close"))
        r = self.rig.feed([ev(10, "203.0.113.70", "erin"), ev(11, "203.0.113.70", "erin", "success")])
        self.assertEqual((r[-1]["rule"], r[-1]["final_action"]), ("user_typo_gray", "escalate"))

    def test_rul_p3_shared_never_blocks(self):
        r = self.rig.feed([ev(i, "198.51.100.9", "root") for i in range(30)])
        self.assertTrue(r)
        self.assertTrue(all(x["final_action"] != "block" for x in r))
        self.assertEqual(self.act.calls, [])

    def test_cafe_not_blocked(self):
        self.rig.feed([ev(0, "203.0.113.30", "cust1", "success")])
        r = self.rig.feed([ev(i + 1, "203.0.113.30", "root") for i in range(12)])
        self.assertTrue(any(x["refusal"] == "collateral" for x in r))
        self.assertEqual(self.act.calls, [])

    def test_stuffing_guard(self):
        self.rig.feed([ev(i, "203.0.113.31", f"v{i}", "success") for i in range(5)])
        r = self.rig.feed([ev(10 + i, "203.0.113.31", "root") for i in range(12)])
        self.assertTrue(any(x["refusal"] == "stuffing" and "T1110.004" in x["tags"] for x in r))

    def test_40_addresses_on_admin_named_high(self):
        r = self.rig.feed([ev(i, f"203.0.113.{100 + i}", "admin") for i in range(40)])
        hits = [x for x in r if x["type"] == "distributed_brute_force"]
        self.assertTrue(hits)
        self.assertEqual(hits[0]["priority"], "high")
        self.assertIn("rotation", hits[0]["reasons"][0])

    def test_ipv6_rotation(self):
        r = self.rig.feed([ev(i, f"2001:db8:1:2::{i + 1:x}", f"w{i % 3}") for i in range(25)])
        self.assertTrue(any(x["type"] == "distributed_brute_force" and "/64" in x["reasons"][0] for x in r))

    def test_distributed_spray(self):
        evs, i = [], 0
        for s in range(3):
            for u in range(8):
                evs.append(ev(i, f"203.0.113.{50 + s}", f"acct{u}"))
                i += 1
        r = self.rig.feed(evs)
        self.assertIn("distributed_spray", [x["type"] for x in r])

    def test_lying_rule_caught_by_skeptic(self):
        evs = [ev(i, "203.0.113.40", "root") for i in range(3)]
        a = Alert(alert_id=99, kind="src_user", key="x", events=evs, window_start=evs[0].time,
                  window_end=evs[-1].time)
        d = rules.decide(a)
        d.alert_type, d.rule, d.candidate_action, d.confidence = "brute_force", "brute_force", "block", 0.99
        d.permission_key, d.source = "brute_force", "203.0.113.40"
        self.assertFalse(skeptic(d, a))
        self.assertEqual(self.rig.gate.process(d, a, a.window_end)["refusal"], "skeptic")

    def test_ws05_mixed_alert_split(self):
        evs = [ev(i, "203.0.113.60", "root", step=1) for i in range(25)]
        evs += [ev(30 + i, f"198.51.100.{i + 1}", f"staff{i}") for i in range(6)]
        r = self.rig.feed([InputAlert(LineRef("a", 0, 1), evs, [])])
        self.assertEqual([x["source"] for x in r if x["final_action"] == "block"], ["203.0.113.60"])
        self.assertEqual(len({x["saw"].get("parent_alert_id") for x in r}), 1)
        self.assertEqual(len(r), 7)


class WS04Test(unittest.TestCase):
    def test_ws04_decoys_then_real_attackers(self):
        tmp = tempfile.TemporaryDirectory()
        portal = Portal(tmp.name, login_port=0, admin_port=0).start()
        rig = Rig(Actuator(portal.admin_url, portal.login_url, portal.token))
        try:
            t = 0
            for k in range(12):
                rig.feed([ev(t + i, f"203.0.113.{10 + k}", f"decoy{k}") for i in range(10 + k % 2)])
                t += 20
            r1 = rig.feed([ev(t + i, "203.0.113.200", "admin", step=1) for i in range(30)])
            r2 = rig.feed([ev(t + 40 + i, "203.0.113.201", "admin", step=1) for i in range(30)])
            r3 = rig.feed([ev(t + 80 + i, "203.0.113.202", "admin", step=1) for i in range(30)])
            self.assertIn("block", [x["final_action"] for x in r1])
            self.assertIn("block", [x["final_action"] for x in r2])     # the 2nd reserve block
            thr = [x for x in r3 if x["final_action"] == "throttle"]
            self.assertTrue(thr)
            self.assertEqual(thr[0]["verified"]["probe"], 429)
            self.assertEqual(rig.gate.alarms[0]["priority"], "high")
            acted = [x["source"] for x in rig.records if x["final_action"] in ("block", "throttle")]
            self.assertFalse([a for a in acted if a.startswith(("192.0.2.", "198.51.100.", "127."))])
        finally:
            rig.close()
            portal.stop()
            tmp.cleanup()
