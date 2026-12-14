"""Gray-case settling: a gray brute force that goes on to a block is superseded, never escalated twice;
a gray case that stops short is still decided as gray (AI or a human)."""
import unittest

from nightshift.settle import Settler
from nightshift.shapes import Decision


def dec(rule, action, src="203.0.113.7", n=1):
    return Decision(alert_id=n, alert_type="brute_force", rule=rule, confidence=0.6, candidate_action=action,
                    source=src)


class SettleTest(unittest.TestCase):
    def test_superseded_by_a_firm_decision(self):
        s = Settler(settle_s=300, wall=None)
        g = dec("brute_force_gray", "escalate")
        self.assertIs(s.hold(g, None, 100.0), True)
        out = s.firm(dec("brute_force", "block", n=2), 116.0)
        self.assertEqual(len(out), 1)
        self.assertEqual(g.rule, "brute_force_superseded")
        self.assertEqual(g.candidate_action, "close")
        self.assertIn("alert 2", g.reasons[-1])
        # a later gray case from the same source in the same window is closed at once
        g2 = dec("brute_force_gray", "escalate", n=3)
        self.assertEqual(s.hold(g2, None, 200.0), "superseded")
        # ... but not after the window
        g3 = dec("brute_force_gray", "escalate", n=4)
        self.assertIs(s.hold(g3, None, 500.0), True)

    def test_stopped_short_stays_gray(self):
        s = Settler(settle_s=300, wall=None)
        g = dec("brute_force_gray", "escalate")
        self.assertEqual(s.firm(g, 100.0), [])          # a gray case never counts as firm, even for itself
        s.hold(g, None, 100.0)
        self.assertEqual(s.due(250.0), [])
        out = s.due(401.0)
        self.assertEqual([d.rule for d, _, _ in out], ["brute_force_gray"])

    def test_never_superseded_by_a_close_or_other_source(self):
        s = Settler(settle_s=300, wall=None)
        g = dec("brute_force_gray", "escalate")
        s.hold(g, None, 100.0)
        self.assertEqual(s.firm(dec("shared_ip", "close", n=2), 110.0), [])
        self.assertEqual(s.firm(dec("brute_force", "block", src="203.0.113.8", n=3), 110.0), [])
        self.assertEqual([d.rule for d, _, _ in s.due(flush=True)], ["brute_force_gray"])

    def test_only_listed_gray_rules_held(self):
        s = Settler(settle_s=300, wall=None)
        self.assertIs(s.hold(dec("user_typo_gray", "close"), None, 1.0), True)
        self.assertIs(s.hold(dec("brute_force", "block"), None, 1.0), False)
        self.assertIs(Settler(settle_s=0, wall=None).hold(dec("brute_force_gray", "escalate"), None, 1.0), False)
