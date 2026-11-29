"""The agent loop: tail the log → read → build alerts → rules → gate (→ actuator). Runs unattended.

`Agent.tick()` handles everything new in the log once; `run_forever` calls it in a thread with a heartbeat.
"""
import os
import threading
import time

from nightshift import config, rules
from nightshift.builder import Builder
from nightshift.chain import Authority, InstanceLock
from nightshift.gate import Gate
from nightshift.reader import Reader, Tailer
from nightshift.trace import Trace


class Agent:
    def __init__(self, root, run_dir, log_path, permissions, actuator=None, ttl_s=None, on_decision=None,
                 mode="mock", model_id="none (rules only)", ai=None):
        self.root, self.run_dir = root, run_dir
        self.trace = Trace(os.path.join(run_dir, "trace.jsonl"))
        self.builder = Builder()
        self.reader = Reader(os.path.basename(log_path))
        self.tailer = Tailer(log_path)
        self.actuator = actuator
        self.authority = permissions if isinstance(permissions, Authority) else Authority(permissions)
        self.lock = InstanceLock(run_dir)
        self.gate = Gate(root, run_dir, self.trace, self.authority, actuator, self.builder)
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

    def tick(self):
        with self._lock:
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
