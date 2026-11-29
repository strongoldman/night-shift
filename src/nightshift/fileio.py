"""Windows-safe file helpers: atomic write with retry, append-and-flush, bounded line reading (L11, L26; SPEC §16)."""
import json
import os
import tempfile
import threading
import time

from nightshift import config


def atomic_write(path, data, retry_s=1.0):
    """Write to a temp file, then os.replace; retry up to retry_s if the target is locked."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    d = os.path.dirname(os.path.abspath(path))
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".tmp-", suffix=".part")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        deadline = time.monotonic() + retry_s
        while True:
            try:
                os.replace(tmp, path)
                return
            except PermissionError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.02)
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass


def atomic_write_json(path, obj):
    atomic_write(path, json.dumps(obj, ensure_ascii=False, indent=1, default=str))


class Appender:
    """Append lines, flush each one, fsync at most once per FSYNC_MIN_INTERVAL_S."""

    def __init__(self, path):
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self.path = path
        self._fh = open(path, "a", encoding="utf-8", newline="\n")
        self._last_sync = 0.0
        self._lock = threading.Lock()

    def write_line(self, text):
        line = text.replace("\r", "").replace("\n", "\\n") + "\n"
        with self._lock:
            self._fh.write(line)
            self._fh.flush()
            now = time.monotonic()
            if now - self._last_sync >= config.FSYNC_MIN_INTERVAL_S:
                os.fsync(self._fh.fileno())
                self._last_sync = now

    def write_json(self, obj):
        self.write_line(json.dumps(obj, ensure_ascii=False, separators=(",", ":"), default=str))

    def close(self):
        with self._lock:
            try:
                self._fh.flush()
                os.fsync(self._fh.fileno())
            except (OSError, ValueError):
                pass
            self._fh.close()

    def __del__(self):
        # an Appender dropped without close() still closes its file (no ResourceWarning, nothing lost: every line
        # was already flushed)
        fh = getattr(self, "_fh", None)
        if fh is not None and not fh.closed:
            fh.close()


def read_text(path, mode="r"):
    """The whole file, closed at once ("rb" gives bytes)."""
    with open(path, mode, **({} if "b" in mode else {"encoding": "utf-8"})) as fh:
        return fh.read()


def read_bounded_lines(fh, limit=None):
    """Yield (text, byte_offset, flags) from a binary file handle.

    Lines over `limit` bytes are cut and flagged 'oversize_line'; undecodable bytes are replaced and
    flagged 'undecodable'; CR is stripped. Never reads a whole huge line into memory. A final line
    without a newline is still yielded (the tailer handles partial lines itself).
    """
    limit = limit or config.LIMIT_LINE_BYTES
    offset = fh.tell()
    while True:
        chunk = fh.readline(limit + 1)
        if not chunk:
            return
        start = offset
        offset += len(chunk)
        flags = []
        if len(chunk) > limit and not chunk.endswith(b"\n"):
            flags.append("oversize_line")
            chunk = chunk[:limit]
            while True:  # skip the rest of the long line in bounded pieces
                rest = fh.readline(65536)
                offset += len(rest)
                if not rest or rest.endswith(b"\n"):
                    break
        raw = chunk.rstrip(b"\n").replace(b"\r", b"")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            text = raw.decode("utf-8", "replace")
            flags.append("undecodable")
        yield text, start, flags
