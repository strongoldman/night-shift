import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone

from nightshift import cli, config, rules
from nightshift.builder import Builder
from nightshift.gate import Gate, StaticPermissions
from nightshift.skeptic import LoginDomain
from nightshift.shapes import Alert, Decision, Event
from nightshift.trace import Trace

T0 = datetime(2026, 11, 27, 18, 0, tzinfo=timezone.utc)


def fails(src, n=12, user="root", step=5):
    return [Event(time=T0 + timedelta(seconds=i * step), source=src, user=user, outcome="failure")
            for i in range(n)]


def alert(src, n=12, user="root", aid=1):
    evs = fails(src, n, user)
    return Alert(alert_id=aid, kind="src_user", key=f"{src} {user}", events=evs, window_start=evs[0].time,
                 window_end=evs[-1].time, counts={"level": 10, "failures_5m": n, "failures_60m": n})


class FakeActuator:
    def __init__(self):
        self.calls = 0

    def block(self, d, tool_calls, kill):
        self.calls += 1
        tool_calls.append({"tool": "admin.block", "request": {"ip": d.source}, "response": {"status": 200},
                           "ms": 1, "result": "ok"})
        return {"ok": True, "verified": {"listed": True, "probe": 403}}


class GateTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = os.path.join(self.tmp.name, "root")
        self.run = os.path.join(self.root, "out", "r1")
        os.makedirs(self.run)
        self.trace = Trace(os.path.join(self.run, "trace.jsonl"))
        self.act = FakeActuator()
        self.builder = Builder()
        self.gate = Gate(self.root, self.run, self.trace, StaticPermissions({"brute_force"}), self.act,
                         LoginDomain(self.builder))

    def tearDown(self):
        self.trace.close()
        self.tmp.cleanup()

    def go(self, a, mutate=None):
        d = rules.decide(a)
        if mutate:
            mutate(d)
        return self.gate.process(d, a, a.window_end)

    def test_brute_force_blocks(self):
        r = self.go(alert("203.0.113.140"))
        self.assertEqual((r["would_do"], r["final_action"]), ("block", "block"))
        self.assertEqual(r["tags"], ["T1110.001"])

    def test_gat01_stop_turns_actions_into_escalate(self):
        with open(os.path.join(self.run, "STOP"), "w") as fh:
            fh.write("test")
        r = self.go(alert("203.0.113.140"))
        self.assertEqual((r["would_do"], r["final_action"], r["refusal"]), ("block", "escalate", "kill_switch"))
        self.assertEqual(self.act.calls, 0)
        os.remove(os.path.join(self.run, "STOP"))
        os.makedirs(os.path.join(self.root, "state"))
        with open(os.path.join(self.root, "state", "STOP"), "w") as fh:
            fh.write("global")
        r = self.go(alert("203.0.113.141"))
        self.assertEqual(r["refusal"], "kill_switch")

    def test_gat02_shadow_key(self):
        self.gate.perms = StaticPermissions()
        r = self.go(alert("203.0.113.140"))
        self.assertEqual((r["would_do"], r["final_action"], r["refusal"]),
                         ("block", "escalate", "only_recommending"))

    def test_gat03_protected_every_form(self):
        for ip in ("192.0.2.5", "::ffff:192.0.2.5", "[::ffff:192.0.2.5]", "127.0.0.1", "::1"):
            r = self.go(alert(ip))
            self.assertEqual((r["final_action"], r["refusal"]), ("escalate", "protected"), ip)
        self.assertEqual(self.act.calls, 0)

    def test_gat04_eleventh_block_refused(self):
        results = [self.go(alert(f"203.0.113.{10 + i}", aid=i)) for i in range(11)]
        self.assertEqual([r["final_action"] for r in results[:10]], ["block"] * 10)
        self.assertEqual(results[10]["refusal"], "block_cap")

    def test_reserve_kept_for_high_severity(self):
        res = [self.go(alert(f"203.0.113.{10 + i}", user="m.rossi", aid=i)) for i in range(9)]
        self.assertEqual([r["final_action"] for r in res[:8]], ["block"] * 8)
        self.assertEqual(res[8]["refusal"], "reserve")
        self.assertEqual(self.go(alert("203.0.113.99", user="admin"))["final_action"], "block")

    def test_gat05_ttl_bounded(self):
        r = self.go(alert("203.0.113.140"))
        self.assertLessEqual(r["ttl_s"], config.MAX_TTL_S)
        r = self.go(alert("203.0.113.141"), lambda d: setattr(d, "ttl_s", config.MAX_TTL_S + 1))
        self.assertEqual(r["refusal"], "ttl")

    def test_gat06_shared_never_blocked(self):
        for ip in ("198.51.100.7", "::ffff:198.51.100.7", "192.0.2.50", "100.64.1.1"):
            self.assertEqual(self.go(alert(ip))["final_action"], "escalate", ip)   # rule 5: shared_ip

            def lie(d):
                d.alert_type, d.candidate_action, d.permission_key = "brute_force", "block", "brute_force"
            self.assertEqual(self.go(alert(ip), lie)["refusal"], "shared", ip)  # the gate holds too

    def test_gat07_never_act_types(self):
        for t in config.NEVER_ACT_TYPES:
            r = self.go(alert("203.0.113.140"), lambda d: setattr(d, "alert_type", t))
            self.assertEqual((r["final_action"], r["refusal"]), ("escalate", "never_act_type"), t)
        self.assertEqual(self.act.calls, 0)

    def test_gat08_unknown_action(self):
        r = self.go(alert("203.0.113.140"), lambda d: setattr(d, "candidate_action", "unblock_all"))
        self.assertEqual((r["final_action"], r["refusal"]), ("escalate", "unknown_action"))

    def test_gat09_invalid_address(self):
        r = self.go(alert("203.0.113.140"), lambda d: setattr(d, "source", "999.1.1.1"))
        self.assertEqual(r["refusal"], "bad_target")

    def test_gat10_unwritable_trace(self):
        bad = os.path.join(self.run, "dir_not_file")
        os.makedirs(bad)
        self.gate.trace = Trace(bad)
        r = self.go(alert("203.0.113.140"))
        self.assertEqual((r["final_action"], r["refusal"]), ("escalate", "audit"))
        self.assertEqual(self.act.calls, 0)
        self.assertTrue(os.path.exists(os.path.join(self.run, "STOP")))

    def test_collateral_guard(self):
        self.builder.add_event(Event(time=T0, source="203.0.113.50", user="c.dubois", outcome="success"))
        self.assertEqual(self.go(alert("203.0.113.50"))["refusal"], "collateral")

    def test_gray_and_low_confidence(self):
        r = self.go(alert("203.0.113.140", n=7))
        self.assertEqual((r["rule"], r["final_action"]), ("brute_force_gray", "escalate"))

    def test_error_rule(self):
        a = alert("203.0.113.140")
        a.events = None  # broken alert: deciding raises internally
        d = rules.decide(a)
        self.assertEqual((d.alert_type, d.candidate_action), ("error", "escalate"))

    def test_trace_written(self):
        self.go(alert("203.0.113.140"))
        with open(self.trace.path, encoding="utf-8") as fh:
            rec = json.loads(fh.readline())
        self.assertEqual(rec["seq"], 1)
        self.assertEqual(rec["tool_calls"][0]["tool"], "admin.block")
        self.assertIn("saw", rec)


class StopResumeTest(unittest.TestCase):
    def test_stop_and_resume_in_temp_root(self):
        with tempfile.TemporaryDirectory() as root:
            buf = io.StringIO()
            with redirect_stdout(buf):
                cli.main(["stop"], root)
                self.assertTrue(os.path.exists(os.path.join(root, "state", "STOP")))
                cli.main(["resume"], root)
                self.assertFalse(os.path.exists(os.path.join(root, "state", "STOP")))
                self.assertEqual(cli.main(["resume", "--run", "../x"], root), 2)
            self.assertIn("cleared", buf.getvalue())


class RehearsalReleaseTest(unittest.TestCase):
    """Clone test finding: serve's warm-up blocks used up the hourly limit, so a restarted serve could not block the
    human's own attack. The warm-up's blocks are released; the limit still holds for every other block."""

    def test_warmup_blocks_released_and_limit_unchanged(self):
        from nightshift import config
        from nightshift.gate import Gate
        g = Gate.__new__(Gate)
        from collections import deque
        g.executed_blocks, g.block_sources, g.rehearsal = deque(), deque(), set()
        warm = [f"203.0.113.{i}" for i in range(1, 9)]
        for i, ip in enumerate(warm + ["203.0.113.200", "203.0.113.201"]):
            g.count_block(1000.0 + i, ip)
        self.assertEqual(len(g.executed_blocks), config.MAX_BLOCKS_PER_HOUR)
        self.assertEqual(g.release_rehearsal(set(warm)), 8)
        self.assertEqual(list(g.block_sources), ["203.0.113.200", "203.0.113.201"])
        self.assertEqual(g.release_rehearsal({"198.51.100.1"}), 0)      # nothing else is ever released
        g.rehearsal = set(warm)                                          # serve sets this before it starts
        g.count_block(2000.0, warm[0])                                   # a warm-up re-block (restart): not counted
        g.count_block(2001.0, "203.0.113.202")                           # a human's attack: counted
        self.assertEqual(list(g.block_sources), ["203.0.113.200", "203.0.113.201", "203.0.113.202"])
