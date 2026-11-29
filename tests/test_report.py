"""Step 16: morning report, explanations, morning review, unblock and verdicts loaded next shift."""
import os
import tempfile
import time
import unittest

from nightshift import config, report, review, rules
from nightshift.actuator import Actuator
from nightshift.engine import Agent
from nightshift.trust import Trust


def quiet(*_):
    pass


def shift(root, name, trust, state_dir, ip="203.0.113.140", tries=14):
    from sim.portal import Portal
    from sim import traffic
    run_dir = os.path.join(root, "out", name)
    os.makedirs(run_dir)
    portal = Portal(run_dir, login_port=0, admin_port=0).start()
    agent = Agent(root, run_dir, portal.log_path, trust, Actuator(portal.admin_url, portal.login_url, portal.token),
                  ttl_s=config.DEMO_BLOCK_TTL_S, state_dir=state_dir)
    try:
        agent.start(0.05)
        traffic.attacker(portal, ip=ip, tries=tries, gap=0.05, say=quiet)
        time.sleep(0.4)
    finally:
        agent.stop()
        portal.stop()
    return agent, run_dir


class ReviewTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = self.tmp.name
        self.sd = os.path.join(self.root, "state")
        os.makedirs(self.sd)
        self.saved_nets = dict(rules.APPROVED_NETWORKS)
        self.addCleanup(lambda: (rules.APPROVED_NETWORKS.clear(), rules.APPROVED_NETWORKS.update(self.saved_nets)))

    def promoted_trust(self):
        t = Trust(os.path.join(self.sd, "trust.json"))
        k = t._k("brute_force")
        k.promoted, k.recs, k.correct = True, config.PROMOTE_MIN_RECS, config.PROMOTE_MIN_RECS   # a backed record
        t.save()
        return Trust(os.path.join(self.sd, "trust.json"))

    def test_undo_demotes_next_shift_and_never_blocks_again(self):
        t1 = self.promoted_trust()
        self.assertTrue(t1.allowed("brute_force"))
        a1, run1 = shift(self.root, "night1", t1, self.sd)
        blocks = [r for r in a1.decisions if r.get("final_action") == "block"]
        self.assertEqual(len(blocks), 1)
        self.assertTrue(os.path.isfile(os.path.join(run1, "report.md")))
        out = []
        self.assertEqual(review.cmd_review(self.root, ["--run", "night1", "--undo", "1", "--state", self.sd],
                                           say=out.append), 0)
        self.assertIn("203.0.113.140", review.never_block(self.sd))
        # next shift: the verdict is loaded at the start → demoted; the address is never auto-blocked again
        t2 = Trust(os.path.join(self.sd, "trust.json"))
        self.assertTrue(t2.allowed("brute_force"))            # not applied until a shift starts
        a2, run2 = shift(self.root, "night2", t2, self.sd)
        self.assertFalse(t2.allowed("brute_force"))
        self.assertEqual(t2.changes[0][1], "DEMOTED")
        self.assertIn("203.0.113.140", a2.gate.never_block)
        self.assertFalse([r for r in a2.decisions if r.get("final_action") == "block"])
        # even with the key re-promoted by hand, rank 3 (never-block list) wins
        k = t2._k("brute_force")
        k.promoted, k.recs, k.correct = True, config.PROMOTE_MIN_RECS, config.PROMOTE_MIN_RECS
        t2.save()
        t3 = Trust(os.path.join(self.sd, "trust.json"))
        a3, _ = shift(self.root, "night3", t3, self.sd)
        self.assertTrue(t3.allowed("brute_force"))            # applied once only (persistent store)
        recs = [r for r in a3.decisions if r.get("source") == "203.0.113.140" and r.get("would_do") != "close"]
        self.assertTrue(recs)
        self.assertFalse([r for r in recs if r.get("final_action") == "block"])
        self.assertIn("never_block", {r.get("refusal") for r in recs})

    def test_unblock_command(self):
        out = []
        self.assertEqual(review.cmd_unblock(self.root, ["203.0.113.9", "--state", self.sd], say=out.append), 0)
        self.assertEqual(review.never_block(self.sd), ["203.0.113.9"])
        t = self.promoted_trust()
        never, said = review.load_for_shift(self.sd, t)
        self.assertIn("203.0.113.9", never)
        self.assertFalse(t.allowed("brute_force"))
        self.assertEqual(review.cmd_unblock(self.root, ["not-an-ip"], say=out.append), 2)

    def test_review_refuses_during_a_shift(self):
        from nightshift.chain import InstanceLock
        d = os.path.join(self.root, "out", "live")
        os.makedirs(d)
        lock = InstanceLock(d).acquire()
        self.addCleanup(lock.release)
        out = []
        self.assertEqual(review.cmd_review(self.root, [], say=out.append), 2)
        self.assertIn("never runs during a shift", out[0])


def rec(seq, **k):
    base = {"alert_id": seq, "seq": seq, "type": "brute_force", "final_action": "escalate", "reasons": ["x"],
            "saw": {"users": ["admin"], "failures": 6, "window": ["2026-11-29T01:00:00+00:00"] * 2}}
    base.update(k)
    return base


class ReportTest(unittest.TestCase):
    def records(self):
        script = "<script>alert(1)</script>"
        return [
            rec(1, source="203.0.113.5", type="injection", tags=["AML.T0051"],
                saw={"users": [script], "failures": 2, "flags": ["injection_text"], "sample": {"user": script}}),
            rec(2, source="203.0.113.6", type="success_after_failures", priority="high",
                saw={"users": ["mia"], "failures": 6}),
            rec(3, source="203.0.113.7", final_action="block", key="brute_force",
                verified={"listed": True, "probe": 403}),
            {"type": "run_summary", "decisions": 3, "escalated": 2, "closed": 0, "refused": {}, "mode": "mock"},
        ]

    def test_script_user_is_text_and_first_lines_plain(self):
        with tempfile.TemporaryDirectory() as d:
            path, s = report.write(d, self.records(), [("brute_force", "PROMOTED", "30 graded")])
            md = open(path, encoding="utf-8").read()
            page = open(os.path.join(d, "report.html"), encoding="utf-8").read()
        self.assertNotIn("<script>", page)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", page)
        first3 = md.splitlines()[:3]
        for line in first3:
            self.assertRegex(line, r"^[A-Z0-9][^#*`|<>\[\]]*$")      # plain words: no markup
        self.assertTrue(first3[1].startswith("While you were away"))
        order = ["## 1.", "## 2. Possible break-ins", "## 3. Blocks", "## 4. Waiting", "## 5. Hostile",
                 "## 6. Trust", "## 7. Kill switch", "## 8. Numbers"]
        pos = [md.index(h) for h in order]
        self.assertEqual(pos, sorted(pos))
        self.assertIn("--undo 1", md)
        self.assertIn("unblock 203.0.113.7", md)
        self.assertIn(report.TEMPLATE_LABEL, md)                    # mock mode: labelled template

    def test_explanation_checked_against_facts(self):
        facts = {"kind": "block", "source": "203.0.113.7", "failures": 12, "users": ["admin"]}
        self.assertTrue(report.explanation_ok("203.0.113.7 failed 12 times on user admin.", facts))
        self.assertFalse(report.explanation_ok("203.0.113.7 failed 13 times.", facts))        # invented number
        self.assertFalse(report.explanation_ok("203.0.113.8 failed 12 times.", facts))        # invented address
        self.assertFalse(report.explanation_ok("It hit user bob 12 times.", facts))           # invented user
        self.assertFalse(report.explanation_ok("", facts))

    def test_live_explainer_falls_back_to_template(self):
        class Client:
            def __init__(self, text):
                self.text = text

            def write(self, prompt, facts):
                return self.text, None, {}

        class Live:
            mode = "live"

            def __init__(self, text):
                self.client = Client(text)

        f = {"kind": "block", "source": "203.0.113.7", "type": "brute_force"}
        good = report.Explainer(Live("203.0.113.7 kept guessing, so it was blocked.")).explain(f)
        self.assertIn("AI explanation", good)
        bad = report.Explainer(Live("203.0.113.7 guessed 999 times.")).explain(f)
        self.assertIn(report.TEMPLATE_LABEL, bad)


if __name__ == "__main__":
    unittest.main()
