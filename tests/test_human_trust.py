"""Trust earned from human review verdicts (no simulator answer key): grade recommendations right or wrong."""
import json
import os
import tempfile
import unittest

from nightshift import config, review
from nightshift.trust import Trust


def fake_run(root, n=32):
    run = os.path.join(root, "out", "run-1")
    os.makedirs(run)
    with open(os.path.join(run, "trace.jsonl"), "w", encoding="utf-8") as fh:
        for i in range(n):
            fh.write(json.dumps({"seq": i + 1, "type": "brute_force", "rule": "brute_force", "key": "brute_force",
                                 "source": f"203.0.113.{i + 1}", "would_do": "block", "final_action": "escalate",
                                 "refusal": "only_recommending", "reasons": ["10 failed passwords"]}) + "\n")
    return run


class HumanTrustTest(unittest.TestCase):
    def test_grades_promote_and_count_once(self):
        with tempfile.TemporaryDirectory() as root:
            fake_run(root)
            sd = os.path.join(root, "state")
            out = []
            self.assertEqual(review.cmd_review(root, ["--recommendations"], out.append), 0)
            self.assertIn("R32", "\n".join(out))
            self.assertEqual(review.cmd_review(root, ["--right", "1-31"], out.append), 0)
            vf = os.path.join(root, "v.txt")
            with open(vf, "w", encoding="utf-8") as fh:
                fh.write("# morning review\nR32 right\n")
            self.assertEqual(review.cmd_review(root, ["--verdicts", vf], out.append), 0)
            self.assertEqual(review.cmd_review(root, ["--wrong", "3"], out.append), 2)     # first verdict stands
            t = Trust(os.path.join(sd, "trust.json"))
            self.assertFalse(t.allowed("brute_force") if hasattr(t, "allowed") else t._k("brute_force").promoted)
            _, said = review.load_for_shift(sd, t)
            self.assertEqual(sum("graded right" in s for s in said), 32)
            self.assertTrue(t._k("brute_force").promoted)
            # the next shift does not count the same grades again
            t2 = Trust(os.path.join(sd, "trust.json"))
            recs = t2._k("brute_force").recs
            _, said2 = review.load_for_shift(sd, t2)
            self.assertFalse([s for s in said2 if "graded" in s])
            self.assertEqual(t2._k("brute_force").recs, recs)

    def test_wrong_grades_block_promotion(self):
        with tempfile.TemporaryDirectory() as root:
            fake_run(root)
            sd = os.path.join(root, "state")
            review.cmd_review(root, ["--right", "1-28", "--wrong", "29-32"], lambda *_: None)
            t = Trust(os.path.join(sd, "trust.json"))
            review.load_for_shift(sd, t)
            k = t._k("brute_force")
            self.assertEqual(k.recs, 32)
            self.assertLess(k.precision(), config.PROMOTE_MIN_PRECISION)
            self.assertFalse(k.promoted)

    def test_bad_input_refused(self):
        with tempfile.TemporaryDirectory() as root:
            fake_run(root, 3)
            say = []
            self.assertEqual(review.cmd_review(root, ["--right", "9"], say.append), 2)
            self.assertEqual(review.cmd_review(root, ["--right", "x"], say.append), 2)
            vf = os.path.join(root, "v.txt")
            with open(vf, "w", encoding="utf-8") as fh:
                fh.write("R1 maybe\n")
            self.assertEqual(review.cmd_review(root, ["--verdicts", vf], say.append), 2)
