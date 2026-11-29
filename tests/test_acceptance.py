"""End-to-end acceptance: the real portal, the real log, the agent, the gate and the actuator (step 6)."""
import json
import os
import re
import tempfile
import unittest

from nightshift.demo import run_quick

FAKE_KEY = "sk" + "-or-" + "v1-" + "f00d" * 8


def quiet(*_):
    pass


class AcceptanceTest(unittest.TestCase):
    def run_demo(self, outages=()):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        run_dir = os.path.join(tmp.name, "out", "r")
        os.makedirs(run_dir)
        s = run_quick(tmp.name, run_dir=run_dir, outages=outages, login_port=0, admin_port=0, say=quiet)
        with open(os.path.join(run_dir, "trace.jsonl"), encoding="utf-8") as fh:
            text = fh.read()
        return s, text, [json.loads(l) for l in text.splitlines()]

    def test_attacker_blocked_and_verified(self):
        s, text, recs = self.run_demo()
        codes = s["codes"]
        first403 = codes.index(403)
        self.assertTrue(9 <= first403 <= 12, codes)
        self.assertTrue(all(c == 401 for c in codes[:first403]))
        blocks = [r for r in recs if r.get("final_action") == "block" and r.get("source") == "203.0.113.140"]
        self.assertEqual(len(blocks), 1)
        self.assertEqual(s["trust"], "ALLOWED TO ACT")      # earned during the warm-up, graded afterwards
        b = blocks[0]
        self.assertEqual(b["verified"], {"listed": True, "probe": 403})            # TRC-01
        self.assertEqual([c["tool"] for c in b["tool_calls"]], ["admin.block", "admin.list", "probe.login"])
        self.assertTrue(all("response" in c and "ms" in c for c in b["tool_calls"]))
        self.assertEqual(recs[-1]["type"], "run_summary")
        # TRC-04: no token or password anywhere in the trace
        self.assertNotIn(s["token"], text)
        for pw in s["passwords"].values():
            self.assertNotIn(pw, text)
        self.assertFalse(re.search(r"Bearer\s+\S{20,}", text))

    def test_admin_outage_rolls_back(self):
        s, _, recs = self.run_demo(outages=[(0, 600)])
        self.assertNotIn(403, s["codes"])
        rb = [r for r in recs if r.get("refusal") == "unverified_action"]
        self.assertGreaterEqual(len(rb), 1)
        self.assertTrue(rb[0]["verified"]["rolled_back"])
        self.assertIn("admin.unblock", [c["tool"] for c in rb[0]["tool_calls"]])
        self.assertGreaterEqual(s["errors"].get("brute_force", 0), 1)
        self.assertEqual(sum(1 for r in recs if r.get("final_action") == "block"), 0)

    def test_trace_scanner_catches_planted_fake(self):
        from nightshift.check import find_secrets
        self.assertTrue(find_secrets(json.dumps({"x": FAKE_KEY})))
