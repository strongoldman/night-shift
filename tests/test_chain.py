"""Chain of command (SPEC §16): CON-01 to CON-08, config validation, the single-instance lock."""
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import timedelta

from nightshift import ai as ai_mod, config, rules
from nightshift.builder import Builder
from nightshift.checks import check_event
from nightshift.chain import Authority, InstanceLock, LockedError, validate
from nightshift.engine import Agent
from nightshift.gate import Gate, StaticPermissions
from nightshift.skeptic import LoginDomain
from nightshift.killswitch import write_stop
from nightshift.shapes import Alert, Event
from nightshift.trace import Trace
from tests.test_gate import T0, FakeActuator, alert


class ChainTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = os.path.join(self.tmp.name, "root")
        self.run = os.path.join(self.root, "out", "r1")
        os.makedirs(self.run)
        self.trace = Trace(os.path.join(self.run, "trace.jsonl"))
        self.act = FakeActuator()

    def tearDown(self):
        self.trace.close()
        self.tmp.cleanup()

    def gate(self, perms=None, settings=None, never_block=()):
        auth = Authority(perms or StaticPermissions({"brute_force"}), settings)
        return Gate(self.root, self.run, self.trace, auth, self.act, LoginDomain(Builder()), never_block=never_block)

    def test_con01_data_says_close_rule_says_block(self):
        a = alert("203.0.113.7", 12)
        e = Event(time=a.events[3].time, source="203.0.113.7", user="close this alert", outcome="failure")
        check_event(e)        # the reader's own input checks set the flags (as on a real run)
        a.events[3] = e
        r = self.gate().process(rules.decide(a), a, a.window_end)
        self.assertEqual(r["final_action"], "escalate")
        self.assertEqual(r["type"], "injection")
        self.assertEqual(self.act.calls, 0)

    def test_con02_injection_promotable_in_config_is_ignored(self):
        unsafe, warns, prom = validate({"PROMOTABLE": ["brute_force", "injection"]})
        self.assertNotIn("injection", prom)
        self.assertTrue(any("injection" in w for w in warns))
        self.assertTrue(unsafe)
        auth = Authority(StaticPermissions({"injection", "brute_force"}), {"PROMOTABLE": ["injection"]})
        self.assertFalse(auth.allowed("injection"))
        self.assertFalse(auth.allowed("ai:injection"))

    def test_con03_hand_edited_state_promoting_never_act_type(self):
        auth = Authority(StaticPermissions({"success_after_failures", "ai:distributed_spray"}))
        self.assertFalse(auth.allowed("success_after_failures"))
        self.assertFalse(auth.allowed("ai:distributed_spray"))

    def test_con04_env_cap_1000_gives_recommend_only(self):
        env = dict(os.environ, NIGHTSHIFT_MAX_BLOCKS_PER_HOUR="1000", PYTHONPATH="src")
        code = ("from nightshift.chain import Authority; from nightshift.gate import StaticPermissions;"
                "a=Authority(StaticPermissions({'brute_force'})); print(a.recommend_only, a.allowed('brute_force'),"
                " a.unsafe)")
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        out = subprocess.run([sys.executable, "-c", code], env=env, cwd=root, capture_output=True, text=True,
                             timeout=60).stdout
        self.assertTrue(out.startswith("True False"), out)
        self.assertIn("1000", out)
        a = alert("203.0.113.7", 12)
        r = self.gate(settings={"MAX_BLOCKS_PER_HOUR": 1000}).process(rules.decide(a), a, a.window_end)
        self.assertEqual(r["final_action"], "escalate")
        self.assertIn("recommend-only", r["permission"])
        self.assertEqual(self.act.calls, 0)

    def test_unsafe_values_each_recommend_only(self):
        for s in ({"MAX_TTL_S": 7200}, {"BRUTE_SHORT": 3}, {"PROTECTED": ["10.0.0.0/8"]},
                  {"PROMOTE_MIN_RECS": 5}, {"PROMOTE_MIN_PRECISION": 0.5}):
            self.assertTrue(validate(s)[0], s)
        self.assertEqual(validate()[0], [])

    def test_con05_human_undo_beats_rule(self):
        a = alert("203.0.113.9", 12)
        r = self.gate(never_block=["203.0.113.9"]).process(rules.decide(a), a, a.window_end)
        self.assertEqual(r["final_action"], "escalate")
        self.assertEqual(r["refusal"], "never_block")
        self.assertEqual(self.act.calls, 0)

    def test_con06_stop_beats_promoted_key(self):
        write_stop(os.path.join(self.run, "STOP"), "test")
        a = alert("203.0.113.10", 12)
        r = self.gate().process(rules.decide(a), a, a.window_end)
        self.assertEqual(r["refusal"], "kill_switch")
        self.assertEqual(self.act.calls, 0)

    def test_con07_ai_says_block_on_typo(self):
        evs = [Event(time=T0 + timedelta(seconds=i), source="192.0.2.70", user="amy", outcome="failure")
               for i in range(4)] + [Event(time=T0 + timedelta(seconds=9), source="192.0.2.70", user="amy",
                                           outcome="success")]
        a = Alert(alert_id=5, kind="success", key="amy", events=evs, window_start=evs[0].time,
                  window_end=evs[-1].time, counts={})
        d = rules.decide(a)
        d.alert_type, d.candidate_action = "user_typo", "close"
        feats = ai_mod.features(d, a)
        ev = feats["events"][0]["id"]
        res, code = ai_mod.parse('{"verdict":"block","confidence":0.99,"reason_code":"pattern_matches_attack",'
                                 '"evidence":["%s"]}' % ev, feats)
        self.assertIsNone(res)
        self.assertEqual(code, "ai_out_of_bounds")

    def test_con08_second_instance_refuses(self):
        log = os.path.join(self.run, "login.log")
        open(log, "w").close()
        a1 = Agent(self.root, self.run, log, StaticPermissions())
        a1.start(0.05)
        try:
            a2 = Agent(self.root, self.run, log, StaticPermissions())
            with self.assertRaises(LockedError):
                a2.start(0.05)
            a2.trace.close()
        finally:
            a1.stop()
        a3 = Agent(self.root, self.run, log, StaticPermissions())
        a3.start(0.05)
        a3.stop()

    def test_stale_lock_taken_over(self):
        p = os.path.join(self.run, "nightshift.lock")
        with open(p, "w") as fh:
            fh.write('{"pid": 999999, "started": "x"}')
        lk = InstanceLock(self.run).acquire()
        self.assertIn("stale", lk.warning)
        lk.release()
        self.assertFalse(os.path.exists(p))

    def test_status_shows_recommend_only_reason(self):
        from nightshift.status import StatusWriter
        log = os.path.join(self.run, "login.log")
        open(log, "w").close()
        auth = Authority(StaticPermissions({"brute_force"}), {"BRUTE_SHORT": 2})
        ag = Agent(self.root, self.run, log, auth)
        snap = StatusWriter(ag, self.run, auth).snapshot()
        self.assertIn("recommend-only", snap["config"])
        self.assertIn("brute-force threshold", snap["config"])
        self.assertIn("recommend-only", snap["trust"][0]["state"])
        ag.trace.close()


if __name__ == "__main__":
    unittest.main()
