"""After the kill switch, the morning report's briefing is refreshed, never the stale mid-shift one."""
import os
import tempfile
import unittest

from nightshift.engine import Agent
from nightshift.gate import StaticPermissions


class FreshBriefingTest(unittest.TestCase):
    def test_briefing_refreshed_after_stop(self):
        with tempfile.TemporaryDirectory() as root:
            run = os.path.join(root, "out", "r")
            os.makedirs(run)
            log = os.path.join(run, "auth.log")
            open(log, "w").close()
            a = Agent(root, run, log, StaticPermissions())
            first = a.run_analyst()
            a.analyst_result = first
            self.assertFalse(a._analyst_stale())
            a.gate.kill.trigger("test: kill switch after the mid-shift briefing")
            self.assertTrue(a._analyst_stale())
            a.stop()
            with open(a.report_path, encoding="utf-8") as fh:
                text = fh.read()
            self.assertIn("Halted at", text)
            self.assertIn("Earlier briefing", text)
