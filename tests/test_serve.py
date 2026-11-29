"""Step 17: serve (earned trust, Ready, Ctrl+C-style shutdown), attack, and the rehearse checker."""
import os
import tempfile
import threading
import time
import unittest

from nightshift import config, serve, show
from nightshift.trust import Trust


class ServeTest(unittest.TestCase):
    def test_serve_ready_attack_blocked_then_clean_shutdown(self):
        with tempfile.TemporaryDirectory() as root:
            sd = os.path.join(root, "state")
            os.makedirs(sd)
            t = Trust(os.path.join(sd, "trust.json"))
            k = t._k("brute_force")
            k.promoted, k.recs, k.correct = True, config.PROMOTE_MIN_RECS, config.PROMOTE_MIN_RECS
            t.save()
            stop, out, box = threading.Event(), [], {}
            th = threading.Thread(target=lambda: box.update(a=serve.run_serve(
                root, say=out.append, stop_event=stop, login_port=0, admin_port=0, status_port=0)), daemon=True)
            th.start()
            for _ in range(100):
                if os.path.exists(serve.ready_path(root)):
                    break
                time.sleep(0.1)
            self.assertTrue(any("Ready: brute force ALLOWED TO ACT" in line for line in out), out[-5:])
            said = []
            self.assertEqual(serve.cmd_attack(root, ["brute"], say=said.append), 0)
            self.assertIn("403", " ".join(said))                       # the judge got blocked
            self.assertEqual(serve.cmd_attack(root, ["nope"], say=said.append), 2)
            stop.set()
            th.join(20)
            agent = box["a"]
            self.assertTrue([r for r in agent.decisions if r.get("final_action") == "block"])
            self.assertFalse(os.path.exists(serve.ready_path(root)))
            self.assertFalse(os.path.exists(os.path.join(root, "state", "STOP")))   # a normal stop writes no STOP
            self.assertTrue(os.path.isfile(os.path.join(serve.serve_dir(root), "report.md")))

    def test_attack_without_serve_says_so(self):
        with tempfile.TemporaryDirectory() as root:
            said = []
            self.assertEqual(serve.cmd_attack(root, ["brute"], say=said.append, wait_s=0), 2)
            self.assertIn("isn't running or isn't Ready", said[0])


class RehearseCheckTest(unittest.TestCase):
    def result(self, gap=4.5, seconds=75.0):
        beats = [{"beat": n, "t": i * gap, "banner": b} for i, (n, b) in enumerate(show.BEATS)]
        return {"beats": beats, "seconds": seconds, "kill": {"cancelled": 1, "latency_s": 0.05},
                "tool_calls_after_stop": 0}

    def test_checks(self):
        self.assertEqual(show.check_run(self.result()), [])
        self.assertTrue(show.check_run(self.result(gap=3.0)))
        self.assertTrue(show.check_run(self.result(seconds=90)))
        r = self.result()
        r["beats"][3], r["beats"][4] = r["beats"][4], r["beats"][3]
        self.assertTrue(show.check_run(r))
        r = self.result()
        r["tool_calls_after_stop"] = 1
        self.assertTrue(show.check_run(r))


if __name__ == "__main__":
    unittest.main()
