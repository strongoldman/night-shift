"""Trace writer (SPEC §2, §14): append-only JSON lines, the receipt of every run.

Each record: seq, ts, the whole decision, `saw` (trigger, counts, line refs, flags; raw values escaped and
truncated), `tool_calls` (one per external action, never a key or token), and duration. No approval records.
"""
import os
import time
from datetime import datetime, timezone

from nightshift import config
from nightshift.fileio import Appender
from nightshift.text import esc


class TraceError(Exception):
    pass


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def saw_from_alert(alert):
    refs, flags = [], set()
    for e in alert.events[:20]:
        if e.ref:
            refs.append({"file": esc(e.ref.file, 80), "offset": e.ref.offset, "line": e.ref.line_no})
        flags.update(e.flags)
    first = alert.events[0] if alert.events else None
    counts = {k: (esc(v) if isinstance(v, str) else v) for k, v in alert.counts.items()
              if k not in ("raw", "ref")}
    saw = {"trigger": alert.kind, "key": esc(alert.key, 160), "events": len(alert.events),
           "truncated": alert.truncated, "counts": counts, "line_refs": refs, "flags": sorted(flags)}
    if "ref" in alert.counts:
        saw["line_refs"] = [alert.counts["ref"]]
    if "raw" in alert.counts:
        saw["raw"] = esc(alert.counts["raw"], 200)
    if first is not None:
        saw["sample"] = {"user": esc(first.user, config.LIMIT_USER), "source": esc(first.raw_source, 80),
                         "user_agent": esc(first.user_agent, 120)}
    users = sorted({esc(e.user, config.LIMIT_USER) for e in alert.events if e.user})
    saw["users"] = users[:20]
    saw["failures"] = sum(1 for e in alert.events if e.outcome in ("failure", "invalid_user"))
    if alert.parent_id is not None:
        saw["parent_alert_id"] = alert.parent_id
    if alert.window_start is not None:
        saw["window"] = [alert.window_start.isoformat(), alert.window_end.isoformat()]
    return saw


def _last_seq(path):
    """The highest seq already in a trace file (0 if none). Reads the tail only."""
    import json
    try:
        with open(path, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            fh.seek(max(0, size - 256 * 1024))
            tail = fh.read().decode("utf-8", "replace").splitlines()
    except OSError:
        return 0
    for line in reversed(tail):
        try:
            seq = json.loads(line).get("seq")
        except (ValueError, AttributeError, RecursionError):
            continue
        if isinstance(seq, int):
            return seq
    return 0


class Trace:
    def __init__(self, path):
        self.path = path
        self.seq = _last_seq(path)     # a restarted agent continues the numbering (no duplicate seqs)
        self._app = None
        self.healthy = True

    def _open(self):
        if self._app is None:
            self._app = Appender(self.path)

    def writable(self):
        """Gate step 5: can we write the audit trail right now?"""
        try:
            self._open()
            return self.healthy and os.access(self.path, os.W_OK)
        except OSError:
            self.healthy = False
            return False

    def write(self, record):
        try:
            self._open()
            self.seq += 1
            rec = {"seq": self.seq, "ts": now_iso()}
            rec.update(record)
            self._app.write_json(rec)
            return self.seq
        except (OSError, ValueError, TypeError) as e:
            self.healthy = False
            raise TraceError(type(e).__name__) from e

    def close(self):
        if self._app is not None:
            self._app.close()


class ToolCalls:
    """Collects one entry per external action, in order. Request summaries never hold a key or token."""

    def __init__(self):
        self.calls = []

    def add(self, tool, request, response, ms, ok, status=None):
        entry = {"tool": tool, "request": request, "response": response, "ms": ms,
                 "result": "ok" if ok else "error"}
        if status:
            entry["result"] = status
        self.calls.append(entry)
        return entry

    def timed(self):
        return time.monotonic()
