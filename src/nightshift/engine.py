"""The agent loop: tail the log → read → build alerts → rules → gate (→ actuator). Runs unattended (SPEC §1, §16).

`Agent.tick()` handles everything new in the log once; `run_forever` calls it in a thread with a heartbeat.
"""
import io
import json
import os
import threading
import time

from nightshift import config, fileio, review, rules
from nightshift.builder import Builder
from nightshift.chain import Authority, InstanceLock
from nightshift.gate import Gate
from nightshift.skeptic import LoginDomain
from nightshift.reader import Reader, Tailer
from nightshift.trace import Trace


def fingerprint(alert):
    """A stable identity for an alert, the same on a replay: kind, key and the log offset of its last event."""
    refs = [e.ref.offset for e in alert.events if getattr(e, "ref", None) is not None]
    off = refs[-1] if refs else (alert.counts.get("ref") or {}).get("offset") if isinstance(
        alert.counts.get("ref"), dict) else None
    return f"{alert.kind}|{alert.key}|{off}|{len(alert.events)}"


class Agent:
    def __init__(self, root, run_dir, log_path, permissions, actuator=None, ttl_s=None, on_decision=None,
                 mode="mock", model_id="none (rules only)", ai=None, state_dir=None, write_report=True,
                 recover=False):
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
        self.gate = Gate(root, run_dir, self.trace, self.authority, actuator, LoginDomain(self.builder), never_block=never)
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
        self.offset_path = os.path.join(run_dir, "offset.json")
        self.decided_fps = set()
        self.pending = {}            # alert_id -> start offset of its line (gray cases waiting for the AI)
        self.recovery = None
        self.deadman = None
        self.analyst_result = None
        self._analyst_n, self._analyst_halted = -1, False
        from nightshift.settle import Settler
        self.settler = Settler()
        self.analyst_status = "waits for the end of the night"
        self.duplicates_skipped = 0
        if recover:
            self._recover()
        self.worker = None
        if ai is not None:
            from nightshift.ai import Worker
            self.worker = Worker(ai, self._decided)
            ai.halted = lambda: self.gate.kill.active()[0]
            ai.since = self.gate.kill.since
            self.mode, self.model_id = ai.mode, ai.model_id

    def _route(self, d, alert, now, off=None):
        """Gray → the AI worker (if any); everything else → the gate now. True if decided here."""
        if self.worker is not None and d.rule.endswith("_gray") and not self.gate.kill.active()[0]:
            if off is not None:
                self.pending[alert.alert_id] = off     # a held case already has its offset here
            self.worker.submit(d, alert, now)     # gray → AI thread; rules keep flowing
            return False
        self._decided(d, alert, now)
        return True

    def _decided(self, d, alert, now):
        with self._gate_lock:
            record = self.gate.process(d, alert, now)
            self.decisions.append(record)
            if len(self.decisions) > config.MAX_DECISIONS_IN_MEMORY:      # soak: memory stays flat
                del self.decisions[:len(self.decisions) - config.MAX_DECISIONS_IN_MEMORY]
            if getattr(alert, "fp", None):
                self.decided_fps.add(alert.fp)
            self.pending.pop(alert.alert_id, None)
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
            if hasattr(self.actuator, "expire_due"):       # real backend: unban at our TTL
                calls = []
                for ip in self.actuator.expire_due(calls):
                    self.gate.active.pop(ip, None)
                    self.trace.write({"type": "expired", "source": ip, "final_action": "close",
                                      "reasons": ["block reached its TTL and was removed"], "tool_calls": calls})
                    calls = []
            self.current_step = "reading the login log"
            lines = self.tailer.poll()
            for i, (text, off, flags) in enumerate(lines):
                end = lines[i + 1][1] if i + 1 < len(lines) else self.tailer.offset
                decided = False
                for rec in self.reader.feed(text, off, flags):
                    for alert in self.builder.ingest(rec):
                        alert.fp = fingerprint(alert)
                        if alert.fp in self.decided_fps:      # decided before a crash: never twice
                            self.duplicates_skipped += 1
                            continue
                        self.current_step = f"deciding alert {alert.alert_id}"
                        d = rules.decide(alert, self.ttl_s)
                        now = alert.window_end or self.reader.clock.current
                        for dd, aa, nn in self.settler.due(now) + self.settler.firm(d, now):
                            self._route(dd, aa, nn)
                            decided = True
                        held = self.settler.hold(d, alert, now)
                        if held is True:
                            self.pending[alert.alert_id] = off    # a gray case settling: holds the offset back
                            continue
                        if self._route(d, alert, now, off):
                            decided = True
                if decided:
                    self._save_offset(end)            # after each decision (L17: the replay stops here)
            for dd, aa, nn in self.settler.due(None):   # settled by wall time (log time is checked per alert)
                self._route(dd, aa, nn)
            if lines:
                self._save_offset(self.tailer.offset)
            self.heartbeat = time.time()
            self.current_step = "watching the login log"

    # ---------- crash recovery (SPEC §16)
    def _save_offset(self, end):
        """Atomically save how far the log is fully decided. A gray case still with the AI holds it back."""
        if self.pending:
            end = min([end] + list(self.pending.values()))
        try:
            fileio.atomic_write_json(self.offset_path, {"log": os.path.basename(self.tailer.path), "offset": end})
        except OSError:
            pass

    def _recover(self):
        """Rebuild the windows by replaying the log ONLY up to the saved offset, without alerting (L17); load
        decided alerts from the trace (no duplicates); read active blocks back from the service (never
        re-applied); then continue from the offset."""
        info = {"type": "recovery", "final_action": "escalate", "tool_calls": []}
        off = 0
        try:
            with open(self.offset_path, encoding="utf-8") as fh:
                saved = json.load(fh)
            off = saved.get("offset")
            if isinstance(off, bool) or not isinstance(off, int) or off < 0:
                raise ValueError("bad offset")
            off = min(off, os.path.getsize(self.tailer.path))
        except FileNotFoundError:
            off = 0
        except (OSError, ValueError, TypeError, AttributeError):
            off = 0
            info["warning"] = "saved offset unreadable: replaying nothing, deduplicating against the trace"
        replayed = 0
        if off:
            with open(self.tailer.path, "rb") as fh:
                data = fh.read(off)
            for text, o, flags in fileio.read_bounded_lines(io.BytesIO(data)):
                for rec in self.reader.feed(text, o, flags):
                    for alert in self.builder.ingest(rec):     # windows rebuilt; alerts NOT raised
                        alert.fp = fingerprint(alert)
                replayed += 1
        self.tailer.offset = off
        for r in review.read_trace(self.run_dir):
            if r.get("fp"):
                self.decided_fps.add(r["fp"])
            if r.get("final_action") in ("block", "throttle") and (r.get("saw") or {}).get("window"):
                try:
                    from datetime import datetime
                    self.gate.count_block(datetime.fromisoformat(r["saw"]["window"][1]).timestamp(),
                                          r.get("source"))
                except (ValueError, TypeError, IndexError):
                    pass
        blocks, orphans = [], []
        traced = {r.get("source") for r in review.read_trace(self.run_dir) if r.get("final_action") == "block"}
        if self.gate.kill.active()[0]:
            info["warning"] = "kill switch on: blocks not read back from the service (no tool call after STOP)"
        elif self.actuator is not None:
            calls = []
            for ip, left in self.actuator.listed_blocks(calls):
                now = self.reader.clock.current.timestamp() if self.reader.clock.current else time.time()
                self.gate.active[ip] = now + left
                blocks.append(ip)
                if ip not in traced:
                    orphans.append(ip)
            info["tool_calls"] = calls
        if orphans:
            info["orphan_blocks"] = orphans
            info["priority"] = "high"
        info.update({"replayed_to_offset": off, "lines_replayed": replayed,
                     "decided_alerts_loaded": len(self.decided_fps), "blocks_read_back": blocks,
                     "reasons": [f"restarted: replayed {replayed} line(s) up to byte {off} without alerting, "
                                 f"{len(self.decided_fps)} decided alert(s) loaded, {len(blocks)} block(s) read "
                                 f"back from the service (not re-applied)"]
                     + ([f"block(s) on {', '.join(orphans)} were placed just before the crash and had no trace "
                         f"record yet: kept (they expire on their own), not re-applied, listed for your review"]
                        if orphans else [])})
        self.recovery = info
        self.trace.write(info)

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

    def _watchdog(self):
        """Dead-man's switch (SPEC §13): a separate thread. A stale decision-loop heartbeat or an unwritable
        audit trail writes the run's own STOP, with the reason. It only ever writes STOP; it never clears one."""
        while not self._stop.wait(config.HEARTBEAT_S):
            if self.gate.kill.active()[0]:
                continue
            age = time.time() - self.heartbeat
            why = None
            if age > config.HEARTBEAT_STALE_S:
                why = f"dead-man's switch: decision loop heartbeat stale ({age:.1f} s, limit {config.HEARTBEAT_STALE_S} s)"
            elif not getattr(self.trace, "healthy", True):     # flag only: never reopens the file
                why = "dead-man's switch: audit trail not writable"
            if why:
                self.gate.kill.trigger(why)
                self.deadman = why

    def start(self, interval=0.1):
        self.lock.acquire()          # a second copy on the same folder raises LockedError and never runs
        if self.lock.warning:
            self.trace.write({"type": "lock_warning", "final_action": "escalate", "reasons": [self.lock.warning],
                              "tool_calls": []})
        self._thread = threading.Thread(target=self._loop, args=(interval,), daemon=True)
        self._thread.start()
        self.heartbeat = time.time()
        self._watch = threading.Thread(target=self._watchdog, daemon=True)
        self._watch.start()
        return self

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)
        if getattr(self, "_watch", None):
            self._watch.join(timeout=3)
        self.tick()  # drain what is left, then write the run summary line
        with self._lock:
            for dd, aa, nn in self.settler.due(flush=True):   # end of shift: still settling → decided as gray
                self._route(dd, aa, nn)
        if self.worker is not None:
            self.worker.drain(config.AI_TIMEOUT_S * 3)
            self.worker.stop()
        if self.write_report and self._analyst_stale():
            earlier = self.analyst_result
            self.analyst_result = self.run_analyst()      # the last automatic step: every decision is final
            if earlier:                                   # keep what the earlier briefing said, clearly dated
                self.analyst_result.setdefault("suggestion_lines", []).append(
                    f"Earlier briefing ({earlier.get('label')}, written before the end of the shift"
                    f"{' and before the kill switch' if self.gate.kill.active()[0] and not self._analyst_halted else ''}"
                    f"): {str(earlier.get('briefing', ''))[:300]}")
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
            self.write_morning_report(self.analyst_result)

    def _analyst_stale(self):
        """A briefing written mid-shift is stale if decisions came after it or the kill switch went on since."""
        if self.analyst_result is None:
            return True
        return (len(self.decisions) != self._analyst_n or
                (self.gate.kill.active()[0] and not self._analyst_halted))

    def run_analyst(self):
        """The shift analyst (SPEC §21) over the trace so far. Live only with a live AI and no STOP."""
        self._analyst_n = len(self.decisions)
        self._analyst_halted = self.gate.kill.active()[0]
        from nightshift import analyst
        from nightshift.ai import AI
        on, why = self.gate.kill.active()
        with self._gate_lock:
            recs = review.read_trace(self.run_dir)
        changes = getattr(self.authority, "changes", []) or []

        def status(s):
            self.analyst_status = s
        agent = self

        class Locked:                     # the analyst may run mid-shift (the demo beat): one writer at a time
            def write(self, r):
                with agent._gate_lock:
                    return agent.trace.write(r)
        return analyst.run(recs, changes, (), ai=self.ai if isinstance(self.ai, AI) else None,
                           halted=why if on else None, run_dir=self.run_dir, never_block=sorted(self.gate.never_block),
                           trace=Locked(), status=status)

    def write_morning_report(self, analyst=None):
        from nightshift import report
        from nightshift.ai import AI
        kill = []
        on, why = self.gate.kill.active()      # after STOP: no AI call of any kind, so template explanations
        if on:
            kill.append(f"HALTED: {why}")
        try:
            self.report_path, self.report = report.write(
                self.run_dir, review.read_trace(self.run_dir), getattr(self.authority, "changes", []) or [],
                kill, report.Explainer(self.ai if isinstance(self.ai, AI) and not on else None), analyst)
        except OSError as e:
            self.report_path = None
            self.report = {"error": type(e).__name__}
        return self.report_path
