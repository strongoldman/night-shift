import json
import os
import tempfile
import time
import unittest
from datetime import datetime, timezone

from nightshift.builder import Builder
from nightshift.reader import Clock, InputAlert, Malformed, Reader, Tailer, read_file
from nightshift.shapes import Event

NOW = datetime(2026, 11, 27, 18, 30, tzinfo=timezone.utc)


def reader():
    return Reader("t", clock=Clock(wall=lambda: NOW))


SHAPES = [
    ("Nov 27 18:05:01 host sshd[123]: Failed password for root from 203.0.113.5 port 22 ssh2", "failure", "root", "203.0.113.5"),
    ("Nov 27 18:05:02 host sshd[123]: Failed password for invalid user oracle from 203.0.113.5 port 22 ssh2", "invalid_user", "oracle", "203.0.113.5"),
    ("Nov 27 18:05:03 host sshd-session[9]: Invalid user test from 2001:db8::7 port 4", "invalid_user", "test", "2001:db8::7"),
    ("Nov 27 18:05:04 host sshd[1]: Accepted publickey for m.rossi from 192.0.2.70 port 5 ssh2: ED25519 SHA256:x", "success", "m.rossi", "192.0.2.70"),
    ("Nov 27 18:05:05 host sshd[1]: Connection closed by authenticating user admin 203.0.113.9 port 6 [preauth]", "failure", "admin", "203.0.113.9"),
    ("Nov 27 18:05:06 host sshd[1]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.10  user=root", "failure", "root", "203.0.113.10"),
    ("2026-11-27T18:05:01.123456+00:00 lab nsportal[4242]: Failed password for admin from 203.0.113.140 port 51234 ssh2 ns_ua=\"curl/8.9\"", "failure", "admin", "203.0.113.140"),
    ("2026-11-27T18:05:02+00:00 lab nsportal[4242]: refused connect from 203.0.113.140 (203.0.113.140)", "refused", "", "203.0.113.140"),
    ("2026-11-27T18:05:03+00:00 lab nsportal[4242]: Bad protocol version identification 'x' from 203.0.113.3 port 9", "bad_request", "", "203.0.113.3"),
    ("2026-11-27T18:05:04Z lab nsportal[4242]: Failed password for john smith from 1.2.3.4 port 1 from 203.0.113.4 port 7 ssh2", "failure", "john smith from 1.2.3.4 port 1", "203.0.113.4"),
    ("Nov 27 18:05:07 host sshd[1]: Failed password for root from ::ffff:203.0.113.11 port 22 ssh2", "failure", "root", "203.0.113.11"),
]


class ParseTest(unittest.TestCase):
    def test_every_shape(self):
        for line, outcome, user, src in SHAPES:
            r = Reader("t", clock=Clock(wall=lambda: NOW))
            out = r.feed(line, 0)
            self.assertEqual(len(out), 1, line)
            e = out[0]
            self.assertIsInstance(e, Event, line)
            self.assertEqual((e.outcome, e.user, e.source), (outcome, user, src), line)
        e = Reader("t", clock=Clock(wall=lambda: NOW)).feed(SHAPES[6][0], 0)[0]
        self.assertEqual(e.user_agent, "curl/8.9")
        self.assertEqual(e.program, "nsportal")

    def test_other_and_unparsed(self):
        r = reader()
        self.assertEqual(r.feed("Nov 27 18:05:01 host CRON[5]: pam_unix(cron:session): session opened", 0), [])
        self.assertEqual(r.feed("Nov 27 18:05:01 host sshd[5]: Received disconnect from 1.2.3.4", 0), [])
        self.assertEqual((r.counts["other"], r.counts["unparsed"]), (1, 1))

    def test_classic_year_rule(self):
        r = Reader("t", clock=Clock(wall=lambda: datetime(2026, 1, 1, 0, 10, tzinfo=timezone.utc)))
        e = r.feed("Dec 31 23:59:00 host sshd[1]: Failed password for root from 203.0.113.5 port 22 ssh2", 0)[0]
        self.assertEqual(e.time.year, 2025)

    def test_future_time_never_moves_clock(self):
        r = reader()
        r.feed("2026-11-27T18:00:00+00:00 lab sshd[1]: Failed password for a from 203.0.113.5 port 1 ssh2", 0)
        e = r.feed("2099-01-01T00:00:00+00:00 lab sshd[1]: Failed password for a from 203.0.113.5 port 1 ssh2", 0)[0]
        self.assertIn("future_time", e.flags)
        self.assertEqual(r.clock.current.year, 2026)
        self.assertEqual(e.time.year, 2026)

    def test_json_and_csv(self):
        r = reader()
        e = r.feed(json.dumps({"ts": "2026-11-27T18:00:00Z", "src_ip": "203.0.113.5", "user": "root",
                               "outcome": "failure", "user_agent": "x"}), 0)[0]
        self.assertEqual((e.outcome, e.source), ("failure", "203.0.113.5"))
        r = reader()
        self.assertEqual(r.feed("timestamp,ip,username,result", 0), [])
        e = r.feed("2026-11-27T18:00:00Z,203.0.113.6,admin,failed", 10)[0]
        self.assertEqual((e.user, e.source), ("admin", "203.0.113.6"))

    def test_deep_json_is_one_malformed_and_run_continues(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "deep.jsonl")
            with open(p, "w") as fh:
                fh.write("[" * 50000 + "]" * 50000 + "\n")
                fh.write(json.dumps({"ts": "2026-11-27T18:00:00Z", "src_ip": "203.0.113.5",
                                     "user": "root", "outcome": "failure"}) + "\n")
            out = list(read_file(p, clock=Clock(wall=lambda: NOW)))
        self.assertEqual(sum(isinstance(o, Malformed) for o in out), 1)
        self.assertTrue(isinstance(out[-1], Event))
        b = Builder()
        alerts = b.ingest(out[0])
        self.assertEqual(alerts[0].kind, "malformed")

    def test_deep_json_in_memory(self):
        r = reader()
        r.fmt = "json_events"
        out = r.feed("[" * 50000 + "]" * 50000, 0)
        self.assertEqual(len(out), 1)
        self.assertIsInstance(out[0], Malformed)

    def test_mixed_input_alert_split(self):
        evs = [{"ts": "2026-11-27T18:00:%02dZ" % i, "src_ip": "203.0.113.66", "user": "admin",
                "outcome": "failure"} for i in range(25)]
        evs += [{"ts": "2026-11-27T18:01:00Z", "src_ip": "198.51.100.%d" % i, "user": "u%d" % i,
                 "outcome": "success"} for i in range(6)]
        r = reader()
        rec = r.feed(json.dumps({"alert_id": "../../STOP", "events": evs}), 0)[0]
        self.assertIsInstance(rec, InputAlert)
        alerts = Builder().ingest(rec)
        self.assertEqual(len(alerts), 7)
        self.assertEqual(len({a.parent_id for a in alerts}), 1)
        self.assertNotIn("STOP", str([a.alert_id for a in alerts]))


class BuilderTest(unittest.TestCase):
    def lines(self, n, src="203.0.113.5", user="root", start=0, step=1):
        return [f"2026-11-27T18:{(start + i * step) // 60:02d}:{(start + i * step) % 60:02d}+00:00 lab sshd[1]: "
                f"Failed password for {user} from {src} port 1 ssh2" for i in range(n)]

    def run_lines(self, lines):
        r, b, alerts = reader(), Builder(), []
        for i, l in enumerate(lines):
            for rec in r.feed(l, i):
                alerts.extend(b.ingest(rec))
        return alerts

    def test_levels_fire_once(self):
        alerts = self.run_lines(self.lines(12))
        lv = [a.counts.get("level") for a in alerts if a.kind == "src_user"]
        self.assertEqual(lv, [6, 10])

    def test_spray_and_p64(self):
        lines = []
        for i in range(9):
            lines += self.lines(1, user=f"user{i}", start=i)
        kinds = [a.kind for a in self.run_lines(lines)]
        self.assertEqual(kinds.count("src_users"), 2)
        lines = []
        for i in range(25):
            lines += self.lines(1, src=f"2001:db8:1:2::{i % 6 + 1}", user="admin", start=i)
        self.assertIn("p64", [a.kind for a in self.run_lines(lines)])

    def test_success_after_failures(self):
        lines = self.lines(6, user="m.rossi") + [
            "2026-11-27T18:00:30+00:00 lab sshd[1]: Accepted password for m.rossi from 203.0.113.99 port 1 ssh2"]
        a = [x for x in self.run_lines(lines) if x.kind == "success_after_failures"]
        self.assertEqual(len(a), 1)
        self.assertEqual(a[0].counts["failures"], 6)

    def test_probe_ignored(self):
        self.assertEqual(self.run_lines(self.lines(12, user="ns-probe")), [])

    def test_index_cap(self):
        b = Builder()
        r = reader()
        for i in range(1200):
            for rec in r.feed(f"2026-11-27T18:00:00+00:00 lab sshd[1]: Failed password for u from 10.0.{i // 256}.{i % 256} port 1 ssh2", i):
                b.ingest(rec)
        self.assertLessEqual(len(b.src_total.map), 1000)
        self.assertGreater(b.dropped_keys(), 0)

    def test_throughput_10k_under_3s(self):
        lines = []
        for i in range(10000):
            s = (i // 7) % 3600
            lines.append(f"2026-11-27T{17 + s // 3600:02d}:{(s // 60) % 60:02d}:{s % 60:02d}+00:00 lab nsportal[1]: "
                         f"Failed password for user{i % 50} from 203.0.113.{i % 200} port {i} ssh2 ns_ua=\"curl/8\"")
        t0 = time.perf_counter()
        self.run_lines(lines)
        self.assertLess(time.perf_counter() - t0, 3.0)


class TailerTest(unittest.TestCase):
    def test_append_while_reading(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "auth.log")
            with open(p, "wb") as fh:
                fh.write(b"one\r\ntwo\npart")
            t = Tailer(p)
            self.assertEqual([x[0] for x in t.poll()], ["one", "two"])
            with open(p, "ab") as fh:
                fh.write(b"ial\nthree\n")
            got = t.poll()
            self.assertEqual([x[0] for x in got], ["partial", "three"])
            self.assertEqual(got[0][1], 9)
            with open(p, "wb") as fh:
                fh.write(b"new\n")
            self.assertEqual([x[0] for x in t.poll()], ["new"])
            self.assertTrue(t.warnings)
