"""Trace writer (SPEC §2, §14): append-only JSON lines, the receipt of every run.

Each record: seq, ts, the whole decision, `saw` (trigger, counts, line refs, flags; raw values escaped and
truncated), `tool_calls` (one per external action, never a key or token), and duration. No approval records.
"""
import os
import time
from datetime import datetime, timezone

from nightshift.fileio import Appender


class TraceError(Exception):
    pass


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


GENESIS = "0" * 64


def record_hash(prev, rec):
    """sha256 over the previous record's hash and this record (without its own `h`), canonical JSON."""
    import hashlib
    import json
    body = {k: v for k, v in rec.items() if k != "h"}
    return hashlib.sha256((prev + json.dumps(body, sort_keys=True, separators=(",", ":"),
                                             ensure_ascii=False)).encode("utf-8")).hexdigest()


def _last_hash(path):
    import json
    try:
        with open(path, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            fh.seek(max(0, fh.tell() - 256 * 1024))
            tail = fh.read().decode("utf-8", "replace").splitlines()
    except OSError:
        return GENESIS
    for line in reversed(tail):
        try:
            h = json.loads(line).get("h")
        except (ValueError, AttributeError, RecursionError):
            continue
        if isinstance(h, str):
            return h
    return GENESIS


def verify(path):
    """Check the hash chain of a trace. Returns (ok, records checked, problem or None)."""
    import json
    prev, n = GENESIS, 0
    try:
        fh = open(path, encoding="utf-8")
    except OSError as e:
        return False, 0, f"cannot open: {type(e).__name__}"
    with fh:
        for i, line in enumerate(fh, 1):
            line = line.rstrip("\r\n")
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except ValueError:
                return False, n, f"line {i}: not JSON"
            if "h" not in rec:
                return False, n, f"line {i}: no hash (record written before hash chaining, or stripped)"
            if rec.get("prev") != prev:
                return False, n, f"line {i} (seq {rec.get('seq')}): chain broken (a record before it was removed or changed)"
            if record_hash(prev, rec) != rec["h"]:
                return False, n, f"line {i} (seq {rec.get('seq')}): contents changed after writing"
            prev, n = rec["h"], n + 1
    return True, n, None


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
        self.prev = _last_hash(path)   # ... and the hash chain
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
            rec.pop("h", None)
            import json
            rec = json.loads(json.dumps(rec, default=str))    # hash exactly what is written
            rec["prev"] = self.prev
            rec["h"] = record_hash(self.prev, rec)
            self._app.write_json(rec)
            self.prev = rec["h"]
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
