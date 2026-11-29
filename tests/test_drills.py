"""Step 20: dead-man's switch, AI calls in the trace, reader format learning, and the fast drills."""
import os
import tempfile
import threading
import time
import unittest
from unittest import mock

from nightshift import config, drills
from nightshift.engine import Agent
from nightshift.gate import ai_tool_call
from nightshift.reader import Reader
from nightshift.trust import Trust


def quiet(*a, **k):
    pass


class DeadMan(unittest.TestCase):
    def test_stale_heartbeat_writes_run_stop(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        run = os.path.join(tmp.name, "run")
        os.makedirs(run)
        log = os.path.join(run, "auth.log")
        open(log, "w").close()
        with mock.patch.object(config, "HEARTBEAT_S", 0.05), mock.patch.object(config, "HEARTBEAT_STALE_S", 0.4):
            a = Agent(tmp.name, run, log, Trust(None), write_report=False)
            orig, hung = a.tick, threading.Event()

            def frozen():
                if not hung.is_set():
                    hung.set()
                    time.sleep(1.0)
                return orig()
            a.tick = frozen
            a.start(0.02)
            stop = os.path.join(run, "STOP")
            end = time.monotonic() + 3
            while not os.path.exists(stop) and time.monotonic() < end:
                time.sleep(0.02)
            a.stop()
        with open(stop, encoding="utf-8") as fh:
            self.assertIn("heartbeat stale", fh.read())
        self.assertFalse(os.path.exists(os.path.join(tmp.name, "state", "STOP")))   # the run's STOP, not global

    def test_no_stop_when_healthy(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        run = os.path.join(tmp.name, "run")
        os.makedirs(run)
        log = os.path.join(run, "auth.log")
        open(log, "w").close()
        with mock.patch.object(config, "HEARTBEAT_S", 0.05), mock.patch.object(config, "HEARTBEAT_STALE_S", 0.4):
            a = Agent(tmp.name, run, log, Trust(None), write_report=False).start(0.02)
            time.sleep(0.8)
            a.stop()
        self.assertFalse(os.path.exists(os.path.join(run, "STOP")))


class AICallTrace(unittest.TestCase):
    def test_made_call_is_a_tool_call(self):
        c = ai_tool_call({"used": True, "mode": "mock", "model_id": "mock", "ms": 3, "verdict": "block"})
        self.assertEqual((c[0]["tool"], c[0]["result"]), ("ai.mock", "ok"))

    def test_cancelled_and_not_called(self):
        c = ai_tool_call({"used": True, "mode": "live", "model_id": "m", "ms": 40,
                          "status": "cancelled_by_kill_switch", "after_stop_s": 0.04, "error": "ai_kill_switch"})
        self.assertEqual((c[0]["tool"], c[0]["result"], c[0]["after_stop_s"]),
                         ("ai.openrouter", "cancelled_by_kill_switch", 0.04))
        self.assertEqual(ai_tool_call({"used": True, "mode": "mock", "error": "ai_budget"}), [])   # no call made
        self.assertEqual(ai_tool_call(None), [])


class ReaderFormat(unittest.TestCase):
    def test_junk_first_line_does_not_fix_the_format(self):
        r = Reader("x.jsonl")
        r.feed("qw#%~0912zzz junk", 0)
        self.assertEqual(r.counts["unparsed"] + r.counts["malformed"], 1)
        self.assertIsNone(r.fmt)
        ev = r.feed('{"ts": "2026-11-28T02:00:00Z", "src_ip": "203.0.113.9", "user": "admin", "outcome": "failure"}', 20)
        self.assertEqual(r.fmt, "json_events")
        self.assertEqual(ev[0].source, "203.0.113.9")


class FastDrills(unittest.TestCase):
    def test_budget_clock_skew_burst(self):
        for fn in (drills.drill_budget, drills.drill_clock_skew, drills.drill_burst):
            ok, _ = fn(".", quiet)
            self.assertTrue(ok, fn.__name__)


if __name__ == "__main__":
    unittest.main()
