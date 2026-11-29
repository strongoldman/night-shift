"""The agent loop: tail the log → read → build alerts → rules → gate (→ actuator). Runs unattended.

`Agent.tick()` handles everything new in the log once; `run_forever` calls it in a thread with a heartbeat.
"""
import os
import threading
import time

from nightshift import config, review, rules
from nightshift.builder import Builder
from nightshift.chain import Authority, InstanceLock
from nightshift.gate import Gate
from nightshift.reader import Reader, Tailer
from nightshift.trace import Trace


class Agent:
    def __init__(self, root, run_dir, log_path, permissions, actuator=None, ttl_s=None, on_decision=None,
                 mode="mock", model_id="none (rules only)", ai=None, state_dir=None, write_report=True):
        self.root, self.run_dir = root, run_dir
        self.trace = Trace(os.path.join(run_dir, "trace.jsonl"))
        self.builder = Builder()
        self.reader = Reader(os.path.basename(log_path))
        self.tailer = Tailer(log_path)
        self.actuator = actuator
        self.authority = permissions if isinstance(permissions, Authority) else Authority(permissions)
        self.lock = InstanceLock(run_dir)
        # rank 3: human verdicts from earlier morning reviews, loaded at the START of the shift (never during it)
        self.state_dir = state_dir
        inner = getattr(self.authority, "inner", permissions)
        never, said = review.load_for_shift(state_dir, inner) if state_dir else (set(), [])
        self.gate = Gate(root, run_dir, self.trace, self.authority, actuator, self.builder, never_block=never)
        for line in said:
            self.trace.write({"type": "human_verdicts", "final_action": "escalate", "reasons": [line],
                              "tool_calls": []})
        self._nb_mtime = self._never_block_mtime()
        self.write_report = write_report
        self.report_path = None
        self.report = None
        for w in self.authority.warnings:
            self.trace.write({"type": "config_warning", "final_action": "escalate", "reasons": [w], "tool_calls": []})
        if self.authority.recommend_only:
            self.trace.write({"type": "config_unsafe", "final_action": "escalate", "priority": "high",
                              "reasons": ["recommend-only: " + "; ".join(self.authority.unsafe)], "tool_calls": []})
        self.ttl_s = ttl_s
        self.on_decision = on_decision
        self.mode, self.model_id = mode, model_id
        self.decisions = []
        self.heartbeat = time.time()
        self.current_step = "starting"
        self._stop = threading.Event()
        self._thread = None
        self._lock = threading.Lock()
        self._gate_lock = threading.Lock()
        self.ai = ai
        self.worker = None
        if ai is not None:
            from nightshift.ai import Worker
            self.worker = Worker(ai, self._decided)
            self.mode, self.model_id = ai.mode, ai.model_id

    def _decided(self, d, alert, now):
        with self._gate_lock:
            record = self.gate.process(d, alert, now)
            self.decisions.append(record)
        if self.on_decision:
            self.on_decision(record)

    def _never_block_mtime(self):
        try:
            return os.path.getmtime(os.path.join(self.state_dir, "never_block.json")) if self.state_dir else None
        except OSError:
            return None

    def _human_unblocks(self):
        """`run.py unblock IP` during a shift: drop our block on the service and never block it again."""
        m = self._never_block_mtime()
        if m == self._nb_mtime:
            return
        self._nb_mtime = m
        for ip in set(review.never_block(self.state_dir)) - self.gate.never_block:
            self.gate.never_block.add(ip)
            calls = []
            if self.actuator is not None and ip in self.gate.active:
                self.actuator.unblock(ip, calls)
                self.gate.active.pop(ip, None)
            self.trace.write({"type": "human_unblock", "source": ip, "final_action": "escalate",
                              "reasons": ["a human unblocked this address; it is on the never-block list"],
                              "tool_calls": calls})

    def tick(self):
        with self._lock:
            if self.state_dir:
                self._human_unblocks()
            self.current_step = "reading the login log"
            for text, off, flags in self.tailer.poll():
                for rec in self.reader.feed(text, off, flags):
                    for alert in self.builder.ingest(rec):
                        self.current_step = f"deciding alert {alert.alert_id}"
                        d = rules.decide(alert, self.ttl_s)
                        now = alert.window_end or self.reader.clock.current
                        if self.worker is not None and d.rule.endswith("_gray"):
                            self.worker.submit(d, alert, now)     # gray → AI thread; rules keep flowing
                            continue
                        self._decided(d, alert, now)
            self.heartbeat = time.time()
            self.current_step = "watching the login log"

    def _loop(self, interval):
        while not self._stop.is_set():
            try:
                self.tick()
            except Exception as e:  # noqa: BLE001 - the loop never dies; the error goes to the trace
                try:
                    self.trace.write({"type": "error", "final_action": "escalate",
                                      "reasons": [f"agent loop error ({type(e).__name__})"], "tool_calls": []})
                except Exception:  # noqa: BLE001
                    pass
            self._stop.wait(interval)

    def start(self, interval=0.1):
        self.lock.acquire()          # a second copy on the same folder raises LockedError and never runs
        if self.lock.warning:
            self.trace.write({"type": "lock_warning", "final_action": "escalate", "reasons": [self.lock.warning],
                              "tool_calls": []})
        self._thread = threading.Thread(target=self._loop, args=(interval,), daemon=True)
        self._thread.start()
        return self

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)
        self.tick()  # drain what is left, then write the run summary line
        if self.worker is not None:
            self.worker.drain(config.AI_TIMEOUT_S * 3)
            self.worker.stop()
        g = self.gate.counts
        self.trace.write({"type": "run_summary", "mode": self.mode, "model_id": self.model_id,
                          "decisions": g["decisions"], "acted": g["acted"], "escalated": g["escalated"],
                          "closed": g["closed"], "refused": g["refused"],
                          "errors": dict(self.actuator.errors) if self.actuator else {},
                          "reader": dict(self.reader.counts), "builder_dropped_keys": self.builder.dropped_keys(),
                          "approvals": "none (a run never waits for a human)", "tool_calls": []})
        self.trace.close()
        self.lock.release()
        if self.write_report:
            self.write_morning_report()

    def write_morning_report(self, analyst=None):
        from nightshift import report
        from nightshift.ai import AI
        kill = []
        on, why = self.gate.kill.active()
        if on:
            kill.append(f"HALTED: {why}")
        try:
            self.report_path, self.report = report.write(
                self.run_dir, review.read_trace(self.run_dir), getattr(self.authority, "changes", []) or [],
                kill, report.Explainer(self.ai if isinstance(self.ai, AI) else None), analyst)
        except OSError as e:
            self.report_path = None
            self.report = {"error": type(e).__name__}
        return self.report_path
