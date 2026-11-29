"""Earned autonomy (SPEC §10): AUT-01 to AUT-11, safe start on a corrupt or hand-edited state."""
import json
import os
import tempfile
import unittest

from nightshift.chain import Authority
from nightshift.trust import Oracle, Trust, _digest


def rec(key="brute_force", would="block", final=None, src="203.0.113.5", refusal=None, typ=None):
    return {"key": key, "would_do": would, "final_action": final or ("escalate" if refusal else would),
            "source": src, "refusal": refusal, "type": typ or key.replace("ai:", "")}


def shadow(would="block", **kw):
    return rec(would=would, final="escalate", refusal="only_recommending", **kw)


def write_json(p, obj):
    with open(p, "w", encoding="utf-8") as fh:
        json.dump(obj, fh)


class TrustTest(unittest.TestCase):
    def feed(self, t, n, truth="attacker", **kw):
        for _ in range(n):
            t.grade(shadow(**kw), truth)

    def promoted(self):
        t = Trust()
        self.feed(t, 30)
        self.assertTrue(t.allowed("brute_force"))
        return t

    def test_aut01_promotes_after_30_at_95(self):
        self.promoted()
        t2 = Trust()
        self.feed(t2, 2, truth="benign")       # wrong shadow calls: not false blocks (nothing was executed)
        self.feed(t2, 38)
        self.assertTrue(t2.allowed("brute_force"))     # 38/40 = 95%

    def test_aut02_not_at_29(self):
        t = Trust()
        self.feed(t, 29)
        self.assertFalse(t.allowed("brute_force"))
        self.assertIn("29/30", t.state("brute_force"))

    def test_aut03_not_with_one_false_block_even_at_97(self):
        t = Trust()
        t.grade(rec(final="block"), "benign")    # an executed wrong block = a false block
        self.feed(t, 35)
        self.assertGreater(t.keys["brute_force"].precision(), 0.97)
        self.assertFalse(t.allowed("brute_force"))

    def test_aut04_demotes_below_90_over_10(self):
        t = self.promoted()
        for i in range(10):
            t.grade(rec(final="escalate", refusal="already_acted"), "benign" if i < 2 else "attacker")
        self.assertFalse(t.allowed("brute_force"))
        self.assertIn("precision", t.changes[-1][2])

    def test_aut05_error_rate_over_20(self):
        t = self.promoted()
        t.grade(rec(final="escalate", refusal="unverified_action"), "attacker")
        self.assertTrue(t.allowed("brute_force"))             # one error is not enough to demote
        t.grade(rec(final="escalate", refusal="unverified_action"), "attacker")
        self.assertFalse(t.allowed("brute_force"))
        self.assertIn("error rate", t.changes[-1][2])

    def test_aut06_injection_slip(self):
        t = self.promoted()
        t.grade(rec(final="block"), "injection")
        self.assertFalse(t.allowed("brute_force"))
        self.assertIn("injection slip", t.changes[-1][2])

    def test_aut07_demotion_resets(self):
        t = self.promoted()
        t.grade(rec(final="block"), "benign")
        k = t.keys["brute_force"]
        self.assertEqual((k.recs, k.correct, k.false_blocks, k.errors), (0, 0, 0, 0))
        self.assertIn("0/30", t.state("brute_force"))

    def test_aut08_escalations_neutral(self):
        t = Trust()
        for _ in range(50):
            self.assertEqual(t.grade(rec(would="escalate", final="escalate"), "attacker"), "neutral")
        self.feed(t, 30)
        self.assertTrue(t.allowed("brute_force"))

    def test_aut09_ai_keys_separate(self):
        t = self.promoted()
        self.assertFalse(t.allowed("ai:brute_force"))
        for _ in range(30):
            t.grade(shadow(key="ai:user_typo", would="close"), "benign")
        self.assertTrue(t.allowed("ai:user_typo"))
        self.assertFalse(t.allowed("user_typo"))
        self.assertFalse(t.allowed("ai:injection"))

    def test_human_undo_demotes(self):
        t = self.promoted()
        t.human_undo("brute_force")
        self.assertFalse(t.allowed("brute_force"))

    def test_aut10_shift_persists_and_demo_isolated(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "state", "trust.json")
            self.feed(Trust(p), 30)
            t2 = Trust(p)
            self.assertTrue(t2.allowed("brute_force"))
            self.assertEqual(t2.warnings, [])
            self.assertFalse(Trust(None).allowed("brute_force"))

    def test_hand_edited_state_promoting_injection_ignored(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "trust.json")
            self.feed(Trust(p), 30)
            with open(p, encoding="utf-8") as fh:
                raw = json.load(fh)
            raw["body"]["keys"]["injection"] = dict(raw["body"]["keys"]["brute_force"])
            write_json(p, raw)
            t2 = Trust(p)
            self.assertFalse(t2.allowed("injection") or t2.allowed("brute_force"))   # safe start: all shadow
            self.assertIn("checksum", t2.warnings[0])
            raw["sha256"] = _digest(raw["body"])        # even with a recomputed checksum
            write_json(p, raw)
            t3 = Trust(p)
            self.assertFalse(t3.allowed("brute_force") or t3.allowed("injection"))
            self.assertIn("can never be promoted", t3.warnings[0])
            body = {"version": 1, "keys": {"brute_force": {"promoted": True, "recs": 1, "correct": 1,
                                                           "false_blocks": 0, "errors": 0}}}
            write_json(p, {"body": body, "sha256": _digest(body)})
            self.assertFalse(Trust(p).allowed("brute_force"))       # promotion without the record
            with open(p, "w") as fh:
                fh.write("{corrupt")
            t4 = Trust(p)
            self.assertFalse(t4.allowed("brute_force"))
            self.assertIn("corrupt", t4.warnings[0])

    def test_never_act_cannot_be_promoted(self):
        t = Trust()
        for _ in range(40):
            t.grade(shadow(key="success_after_failures"), "attacker")
        self.assertFalse(t.allowed("success_after_failures"))
        self.assertFalse(Authority(t).allowed("success_after_failures"))

    def test_oracle_off_grades_nothing(self):
        t = Trust()
        o = Oracle(["203.0.113.5"], enabled=False)
        for _ in range(40):
            self.assertIsNone(o.apply(t, shadow()))
        self.assertFalse(t.allowed("brute_force"))


class AUT11Test(unittest.TestCase):
    def test_aut11_oracle_never_changes_would_do(self):
        from nightshift.demo import run_quick
        outs = []
        for on in (True, False):
            with tempfile.TemporaryDirectory() as d:
                rd = os.path.join(d, "out", "r")
                os.makedirs(rd)
                outs.append(run_quick(d, run_dir=rd, login_port=0, admin_port=0, say=lambda *_: None,
                                      oracle_on=on, status_port=0))
                self.assertFalse(os.path.exists(os.path.join(d, "state")))   # AUT-10: demo never touches state/
        self.assertEqual(outs[0]["trust"], "ALLOWED TO ACT")
        self.assertIn("only recommending", outs[1]["trust"])

        def key(s):
            return sorted((a or "", w) for a, w in s["would_do"])
        self.assertEqual(key(outs[0]), key(outs[1]))

    def test_aut11_different_seed_still_promotes(self):
        from nightshift.demo import run_quick
        with tempfile.TemporaryDirectory() as d:
            rd = os.path.join(d, "out", "r")
            os.makedirs(rd)
            s = run_quick(d, run_dir=rd, login_port=0, admin_port=0, say=lambda *_: None, seed=11, status_port=0)
        self.assertEqual(s["trust"], "ALLOWED TO ACT")
        self.assertIn(403, s["codes"])


if __name__ == "__main__":
    unittest.main()
