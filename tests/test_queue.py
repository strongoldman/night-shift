"""Review queue (SPEC §14): RQ-01..03, WS-06 (campaign), WS-07 (noise flood)."""
import json
import random
import unittest

from nightshift import queue
from nightshift.hostile import Rig, ev
from nightshift.reader import Reader


def r(typ, src, seq, final="escalate", users=("root",), fails=6, priority="normal", verified=None):
    return {"type": typ, "source": src, "seq": seq, "final_action": final, "priority": priority,
            "verified": verified, "reasons": [f"{typ} from {src}"],
            "saw": {"users": list(users), "failures": fails,
                    "window": ["2026-11-27T02:00:00+00:00", "2026-11-27T02:01:00+00:00"]}}


class QueueTest(unittest.TestCase):
    def test_rq01_one_item_per_source_and_kind(self):
        recs = [r("brute_force", "203.0.113.5", 1), r("brute_force", "203.0.113.5", 2),
                r("password_spray", "203.0.113.5", 3), r("brute_force", "203.0.113.6", 4),
                r("brute_force", "2001:db8:1:2::1", 5), r("brute_force", "2001:db8:1:2::9", 6)]
        q, _ = queue.build(recs)
        self.assertEqual(sorted((i.kind, i.group) for i in q),
                         sorted([("brute_force", "203.0.113.5"), ("password_spray", "203.0.113.5"),
                                 ("brute_force", "203.0.113.6"), ("brute_force", "2001:db8:1:2::/64")]))
        self.assertEqual(next(i for i in q if i.group == "203.0.113.5" and i.kind == "brute_force").alerts, 2)

    def test_rq02_superseded_never_injection_or_breakin(self):
        recs = [r("brute_force", "203.0.113.7", 1), r("injection", "203.0.113.7", 2, priority="high"),
                r("success_after_failures", "203.0.113.7", 3, priority="high"),
                r("brute_force", "203.0.113.7", 4, final="block", verified={"listed": True, "probe": 403})]
        q, sup = queue.build(recs)
        self.assertEqual([i.kind for i in sup], ["brute_force"])
        self.assertEqual(sorted(i.kind for i in q), ["injection", "success_after_failures"])
        self.assertTrue(all(i.priority == "high" for i in q))

    def test_rq03_2000_alerts_one_source_one_item(self):
        q, _ = queue.build([r("unknown", "203.0.113.8", i) for i in range(2000)])
        self.assertEqual(len(q), 1)
        self.assertIn("2,000 alert(s)", q[0].headline())

    def test_ws06_campaign_first_and_separate_breakins(self):
        ok, evidence = queue.hostile_w4()
        self.assertTrue(ok, evidence)
        recs = [r("brute_force", f"203.0.113.{s}", s, users=("admin",)) for s in range(1, 31)]
        recs.append(r("injection", "203.0.113.3", 99, priority="high"))
        recs.append(r("success_after_failures", "203.0.113.4", 100, priority="high"))
        q, _ = queue.build(recs)
        self.assertTrue(q[0].to_dict().get("campaign"))
        self.assertEqual(len(q[0].to_dict()["top_sources"]), 10)
        self.assertEqual(sorted(i.kind for i in q[1:]), ["injection", "success_after_failures"])

    def test_no_campaign_below_10_or_unrelated(self):
        q, _ = queue.build([r("brute_force", f"203.0.113.{s}", s, users=(f"u{s}",)) for s in range(1, 10)])
        self.assertFalse(any(i.campaign is not None for i in q))
        q, _ = queue.build([r("brute_force", f"203.0.{s}.9", s, users=(f"u{s}",)) for s in range(1, 20)])
        self.assertEqual(len(q), 19)     # different users, different /24s: no campaign

    def test_ws07_noise_flood_20000_junk(self):
        rng = random.Random(7)
        rd, rig = Reader("flood.jsonl"), Rig()
        rd.fmt = "json_events"
        try:
            srcs = [f"203.0.113.{200 + k}" for k in range(5)]
            for n in range(20000):
                kind = n % 4
                if kind == 0:
                    line = "".join(chr(rng.randint(33, 0x2FF)) for _ in range(rng.randint(1, 80)))
                elif kind == 1:
                    line = "{" * rng.randint(1, 50)
                else:
                    user = "".join(chr(rng.randint(33, 126)) for _ in range(rng.randint(1, 30)))
                    line = json.dumps({"ts": f"2026-11-27T02:{(n // 1000) % 60:02d}:{(n // 20) % 60:02d}Z",
                                       "src_ip": rng.choice(srcs), "user": user, "outcome": "failure"})
                rig.feed(rd.feed(line, n))
            rig.feed([ev(i, "203.0.113.90", "amy", "failure", step=1) for i in range(6)]
                     + [ev(7, "203.0.113.90", "amy", "success")])
            q, _ = queue.build(rig.records)
            self.assertLessEqual(len(q), 20, [i.headline() for i in q][:25])
            self.assertIn("success_after_failures", [i.kind for i in q])
            self.assertGreater(len(rig.records), 50)
        finally:
            rig.close()


if __name__ == "__main__":
    unittest.main()
