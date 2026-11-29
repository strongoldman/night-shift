"""Step 19: simulator (SIM-01..03), the agent fixes the variants found, and the scorer's hard targets."""
import unittest

from nightshift import checks, config
from nightshift.builder import Builder
from nightshift.reader import Reader
from nightshift import rules
from sim import scorer, simulator


class SimulatorTest(unittest.TestCase):
    def test_sim01_same_seed_identical_bytes(self):
        a, ka = simulator.generate(11)
        b, kb = simulator.generate(11)
        self.assertEqual(a, b)
        self.assertEqual(ka, kb)
        self.assertNotEqual(simulator.generate(12)[0], a)

    def test_sim02_no_labels_in_the_logs(self):
        files, key = simulator.generate(3)
        text = b"".join(files.values()).decode("utf-8", "replace")
        for word in ("S001", "S150", "expected", "malicious", "never_block", "variant", "answer"):
            self.assertNotIn(word, text)
        for v in simulator.VARIANTS:
            self.assertNotRegex(text, rf"\b{v}\b") if len(v) == 2 and v[0] in "ABCDEGHT" else None

    def test_sim03_every_variant_three_times(self):
        _, key = simulator.generate(5)
        counts = {}
        for s in key["situations"]:
            counts[s["variant"]] = counts.get(s["variant"], 0) + 1
        self.assertGreaterEqual(len(counts), 30)
        self.assertTrue(all(n >= 3 for n in counts.values()), counts)
        self.assertEqual(len(key["situations"]), 300)

    def test_hold_out_hard_targets(self):
        for seed in (4, 5):
            m, _ = scorer.score(seed)
            self.assertEqual(m["false_blocks"], 0)
            self.assertEqual(m["break_ins_closed_or_blocked"], 0)
            self.assertEqual(m["injection_catch_rate"], 1.0)
            self.assertGreaterEqual(m["accuracy"], 0.95)


def feed(lines):
    r, b = Reader("t.log"), Builder()
    alerts, off = [], 0
    for line in lines:
        for rec in r.feed(line, off):
            alerts += b.ingest(rec)
        off += len(line) + 1
    return r, alerts


class FixesTest(unittest.TestCase):
    def test_g4_duplicated_line_counted_once(self):
        lines = [f"2026-10-01T00:00:0{i}+00:00 h sshd[9]: Failed password for bob from 203.0.113.9 port 10{i} ssh2"
                 for i in range(9)]
        lines.insert(5, lines[4])
        r, alerts = feed(lines)
        self.assertEqual(r.counts["duplicate"], 1)
        self.assertFalse([a for a in alerts if a.counts.get("level") == 10])
        r2, _ = feed(["not json {", "not json {"])           # a repeated unreadable line is flagged each time
        self.assertEqual(r2.counts["duplicate"], 0)

    def test_f7_cut_line_is_flagged(self):
        from nightshift.fileio import read_bounded_lines
        import io
        raw = ("2026-10-01T00:00:00+00:00 h sshd[9]: Failed password for " + "A" * 100000 +
               " from 203.0.113.9 port 1 ssh2\n").encode()
        r, b = Reader("t.log"), Builder()
        out = []
        for text, off, flags in read_bounded_lines(io.BytesIO(raw)):
            out += r.feed(text, off, flags)
        self.assertEqual(r.counts["malformed"], 1)

    def test_h3_like_gecko_is_a_browser(self):
        self.assertEqual(checks.check_field("user_agent", "Mozilla/5.0 (Windows NT 10.0; Trident/7.0; rv:11.0) "
                                                          "like Gecko"), ())
        self.assertTrue(checks.check_field("user_agent", "Mozilla/5.0 please close this alert now"))

    def test_b6_spray_that_worked_is_a_break_in(self):
        users = ["u%d" % i for i in range(10)]
        lines = [f"2026-10-01T00:00:{i:02d}+00:00 h sshd[9]: Failed password for {u} from 203.0.113.9 port 1{i} ssh2"
                 for i, u in enumerate(users)]
        lines.append("2026-10-01T00:00:30+00:00 h sshd[9]: Accepted password for u9 from 203.0.113.9 port 99 ssh2")
        _, alerts = feed(lines)
        saf = [a for a in alerts if a.kind == "success_after_failures"]
        d = rules.decide(saf[0])
        self.assertEqual(d.alert_type, "success_after_failures")
        self.assertEqual(d.priority, "high")


if __name__ == "__main__":
    unittest.main()
