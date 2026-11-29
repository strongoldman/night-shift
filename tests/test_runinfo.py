"""run.py status / blocks / report (SPEC §20) on a copied real demo trace."""
import json
import os
import shutil
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from nightshift import runinfo

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class RunInfoTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.run = os.path.join(self.tmp.name, "out", "demo-x")
        os.makedirs(self.run)
        shutil.copy(os.path.join(ROOT, "traces", "demo", "trace.jsonl"), self.run)

    def tearDown(self):
        self.tmp.cleanup()

    def test_status_blocks_report(self):
        out = []
        self.assertEqual(runinfo.cmd_status(self.tmp.name, [], say=out.append), 0)
        self.assertIn("Decisions: 84 (4 acted", " ".join(out))
        self.assertIn("Kill switch: off", " ".join(out))
        out = []
        self.assertEqual(runinfo.cmd_blocks(self.tmp.name, [], say=out.append), 0)
        self.assertIn("none active", out[-1])                 # the committed demo's blocks expired long ago
        self.assertEqual(runinfo.cmd_report(self.tmp.name, ["--rebuild"], say=out.append), 0)
        self.assertTrue(os.path.isfile(os.path.join(self.run, "report.md")))
        self.assertEqual(runinfo.cmd_status(self.tmp.name, ["--run", "nope"], say=out.append), 2)
        self.assertEqual(runinfo.cmd_status(os.path.join(self.tmp.name, "empty"), [], say=out.append), 2)

    def test_active_blocks_uses_expiry_and_undo(self):
        now = datetime(2026, 11, 29, 18, 0, tzinfo=timezone.utc)
        later = (now + timedelta(seconds=60)).isoformat()

        def call(tool, ip, result="ok"):
            return {"tool_calls": [{"tool": tool, "request": {"ip": ip}, "result": result,
                                    "response": {"expires_at": later}}]}
        recs = [call("admin.block", "203.0.113.1"), call("admin.block", "203.0.113.2"),
                call("admin.unblock", "203.0.113.2"), call("admin.block", "203.0.113.3", "error"),
                call("admin.throttle", "203.0.113.4")]
        rows = runinfo.active_blocks(json.loads(json.dumps(recs)), now)
        self.assertEqual([(r[0], r[1], r[3]) for r in rows], [("203.0.113.1", "block", 60), ("203.0.113.4", "throttle", 60)])


if __name__ == "__main__":
    unittest.main()
