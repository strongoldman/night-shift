"""Step 18: crash recovery. Replay stops exactly at the saved offset (L17); decided alerts are never repeated;
blocks are read back from the service and never re-applied."""
import json
import os
import tempfile
import time
import unittest

from nightshift import config, fileio, http
from nightshift.actuator import Actuator
from nightshift.engine import Agent
from nightshift.trust import Trust


def promoted(path):
    t = Trust(path)
    k = t._k("brute_force")
    k.promoted, k.recs, k.correct = True, config.PROMOTE_MIN_RECS, config.PROMOTE_MIN_RECS
    t.save()
    return Trust(path)


class RecoveryTest(unittest.TestCase):
    def setUp(self):
        from sim.portal import Portal
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.run_dir = os.path.join(self.tmp.name, "run")
        self.portal = Portal(self.run_dir, login_port=0, admin_port=0).start()
        self.addCleanup(self.portal.stop)

    def agent(self, recover=True):
        p = self.portal
        return Agent(self.run_dir, self.run_dir, p.log_path, promoted(os.path.join(self.run_dir, "trust.json")),
                     Actuator(p.admin_url, p.login_url, p.token), ttl_s=120, recover=recover, write_report=False)

    def tries(self, ip, n):
        for i in range(n):
            http.login(self.portal.login_url, "admin", f"g{i}", ip)

    def records(self):
        with open(os.path.join(self.run_dir, "trace.jsonl"), encoding="utf-8") as fh:
            return [json.loads(l) for l in fh]

    def test_replay_stops_at_saved_offset_L17(self):
        self.tries("203.0.113.71", 6)
        a = self.agent()
        a.tick()
        a.trace.close()
        a.lock.release()
        saved = json.loads(fileio.read_text(a.offset_path))["offset"]
        self.tries("203.0.113.71", 6)            # the crossing (10th failure) is written while nobody is on duty
        b = self.agent()
        self.assertEqual(b.recovery["replayed_to_offset"], saved)
        b.tick()
        blocks = [r for r in b.decisions if r.get("final_action") == "block"]
        self.assertEqual(len(blocks), 1)          # not lost
        # negative control: replaying PAST the offset (to the end) would have swallowed the crossing (L17)
        fileio.atomic_write_json(os.path.join(self.run_dir, "offset.json"),
                                 {"offset": os.path.getsize(self.portal.log_path)})
        b.trace.close()
        b.lock.release()
        self.portal.blocks.remove("203.0.113.71")
        c = self.agent()
        fps_before = {r.get("fp") for r in self.records() if r.get("fp")}
        c.tick()
        self.assertFalse([r for r in c.decisions if r.get("final_action") == "block"])
        self.assertEqual({r.get("fp") for r in self.records() if r.get("fp")}, fps_before)

    def test_no_duplicates_and_blocks_not_reapplied(self):
        self.tries("203.0.113.72", 12)
        a = self.agent()
        a.tick()
        a.trace.close()
        a.lock.release()
        os.remove(a.offset_path)                  # worst case: the offset was never saved
        b = self.agent()
        b.tick()
        self.assertEqual(b.recovery["blocks_read_back"], ["203.0.113.72"])
        self.assertFalse([r for r in b.decisions if r.get("final_action") == "block"])
        self.assertGreater(b.duplicates_skipped, 0)
        fps = [r["fp"] for r in self.records() if r.get("fp")]
        self.assertEqual(len(fps), len(set(fps)))
        seqs = [r["seq"] for r in self.records()]
        self.assertEqual(len(seqs), len(set(seqs)))  # the restarted trace continues the numbering

    def test_block_placed_just_before_a_crash_is_reported(self):
        st, _, _ = http.call("POST", self.portal.admin_url + "/block", {"ip": "203.0.113.73", "ttl_seconds": 60},
                             {"Authorization": "Bearer " + self.portal.token})
        self.assertEqual(st, 200)
        b = self.agent()
        self.assertEqual(b.recovery["orphan_blocks"], ["203.0.113.73"])
        self.assertEqual(b.recovery["priority"], "high")


if __name__ == "__main__":
    unittest.main()
