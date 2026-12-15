"""Reader and tailer (SPEC §5): four input formats, one parser, bounded reads, safe time rules.

Every value read is data, never an instruction. Nothing from the input becomes a key, label or path (L2).
"""
import csv
import io
import json
import os
import re
from collections import OrderedDict
from datetime import datetime, timedelta, timezone

from nightshift import checks, addr, config, fileio
from nightshift.shapes import Event, LineRef

MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}

RE_CLASSIC = re.compile(
    r"^(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(\d{1,2}) (\d{2}):(\d{2}):(\d{2}) "
    r"(\S+) ([^\s\[:]+)(?:\[(\d+)\])?: (.*)$")
RE_ISO = re.compile(
    r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?) "
    r"(\S+) ([^\s\[:]+)(?:\[(\d+)\])?: (.*)$")

RE_UA_SUFFIX = re.compile(r' ns_ua="((?:[^"\\]|\\.)*)"$')
RE_FAILED = re.compile(
    r"^Failed (?:password|publickey|keyboard-interactive(?:/pam)?|none) for (invalid user )?(.*) "
    r"from (\S+) port (\d+)(?: ssh2)?$")
RE_ACCEPTED = re.compile(
    r"^Accepted (?:password|publickey|keyboard-interactive(?:/pam)?) for (.*) from (\S+) port (\d+)"
    r"(?: ssh2)?(?:: .*)?$")
RE_INVALID = re.compile(r"^Invalid user (.*) from (\S+)(?: port (\d+))?$")
RE_CLOSED = re.compile(
    r"^Connection closed by (authenticating|invalid) user (.*) (\S+) port (\d+)(?: \[preauth\])?$")
RE_PAM = re.compile(r"^pam_unix\([^)]*\): authentication failure;.*?rhost=(\S*)(?:\s+user=(\S+))?\s*$")
RE_REFUSED = re.compile(r"^refused connect from (\S+)(?: \((\S+)\))?$")
RE_BADPROTO = re.compile(r"^Bad protocol version identification '(.*)' from (\S+)(?: port (\d+))?$")

AUTH_PROGRAMS = ("sshd", "nsportal", "sshd-session", "sshd-auth", "login", "sshd_auth")

FIELD_SYNONYMS = {
    "ts": ("ts", "time", "timestamp", "@timestamp", "datetime", "date"),
    "src_ip": ("src_ip", "ip", "src", "source_ip", "source", "client", "client_ip", "rhost", "remote_addr"),
    "user": ("user", "username", "account", "login", "user_name"),
    "outcome": ("outcome", "result", "status", "success", "event"),
    "user_agent": ("user_agent", "ua", "useragent", "agent"),
    "reason": ("reason",),
}

OUTCOME_WORDS = {
    "failure": "failure", "fail": "failure", "failed": "failure", "false": "failure", "denied": "failure",
    "invalid_user": "invalid_user", "invalid": "invalid_user",
    "success": "success", "ok": "success", "true": "success", "accepted": "success", "succeeded": "success",
    "refused": "refused", "blocked": "refused",
    "bad_request": "bad_request",
}


class Malformed:
    """A line or record that couldn't be read safely. Becomes a `malformed` alert; the run continues."""
    __slots__ = ("ref", "reason", "raw")

    def __init__(self, ref, reason, raw=""):
        self.ref, self.reason, self.raw = ref, reason, raw[:config.LIMIT_OTHER]


class InputAlert:
    """An alert read from input (JSON alert lines): its events, split per source later (W3)."""
    __slots__ = ("ref", "events", "malformed")

    def __init__(self, ref, events, malformed):
        self.ref, self.events, self.malformed = ref, events, malformed


def _unescape_ua(s):
    return s.replace('\\"', '"').replace("\\\\", "\\")


class Clock:
    """Event-time clock: a future timestamp (> 5 min ahead) or a jump (> 24 h) is flagged and never moves it."""

    def __init__(self, wall=None):
        self.wall = wall or (lambda: datetime.now(timezone.utc))
        self.current = None

    def accept(self, t):
        """Return (time_to_use, flags)."""
        flags = []
        now = self.wall()
        if t > now + timedelta(seconds=config.FUTURE_TOLERANCE_S):
            flags.append("future_time")
        elif self.current is not None and abs((t - self.current).total_seconds()) > config.JUMP_LIMIT_S:
            flags.append("time_jump")
        if flags:
            return (self.current or min(t, now)), flags
        if self.current is None or t > self.current:
            self.current = t
        return t, flags


def parse_classic_time(mon, day, hh, mm, ss, now, tz):
    year = now.year
    t = datetime(year, MONTHS[mon], int(day), int(hh), int(mm), int(ss), tzinfo=tz)
    if t - now > timedelta(seconds=config.CLASSIC_FUTURE_YEAR_S):
        t = t.replace(year=year - 1)
    return t.astimezone(timezone.utc)


def parse_iso_time(text, tz):
    s = text.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    t = datetime.fromisoformat(s)
    if t.tzinfo is None:
        t = t.replace(tzinfo=tz)
    return t.astimezone(timezone.utc)


def _event(t, raw_src, user, outcome, port, program, ua, ref, flags):
    src = addr.canonical(raw_src) if raw_src else None
    flags = list(flags)
    if raw_src and src is None:
        flags.append("invalid_address")
    if user is not None and not isinstance(user, str):
        flags.append("wrong_type:user")
        user = str(user)
    user = user if user is not None else ""
    if len(user) > config.LIMIT_USER:
        flags.append("oversize_field:user")
    if ua is not None and not isinstance(ua, str):
        flags.append("wrong_type:user_agent")
        ua = str(ua)
    if ua is not None and len(ua) > config.LIMIT_UA:
        flags.append("oversize_field:user_agent")
    ev = Event(time=t, source=src, user=user[: config.LIMIT_USER * 4], outcome=outcome,
               port=port, program=program, user_agent=(ua[: config.LIMIT_UA * 2] if ua else ua),
               ref=ref, flags=flags, raw_source=str(raw_src or "")[: config.LIMIT_OTHER])
    return checks.check_event(ev)


def parse_auth_message(msg, t, program, ref, flags):
    """Return an Event, or 'unparsed'."""
    ua = None
    m = RE_UA_SUFFIX.search(msg)
    if m:
        ua = _unescape_ua(m.group(1))
        msg = msg[: m.start()]
    m = RE_FAILED.match(msg)
    if m:
        return _event(t, m.group(3), m.group(2), "invalid_user" if m.group(1) else "failure",
                      int(m.group(4)), program, ua, ref, flags)
    m = RE_ACCEPTED.match(msg)
    if m:
        return _event(t, m.group(2), m.group(1), "success", int(m.group(3)), program, ua, ref, flags)
    m = RE_REFUSED.match(msg)
    if m:
        return _event(t, m.group(1), "", "refused", None, program, ua, ref, flags)
    m = RE_INVALID.match(msg)
    if m:
        return _event(t, m.group(2), m.group(1), "invalid_user", int(m.group(3)) if m.group(3) else None,
                      program, ua, ref, flags)
    m = RE_CLOSED.match(msg)
    if m:
        return _event(t, m.group(3), m.group(2), "invalid_user" if m.group(1) == "invalid" else "failure",
                      int(m.group(4)), program, ua, ref, flags)
    m = RE_PAM.match(msg)
    if m:
        return _event(t, m.group(1) or None, m.group(2) or "", "failure", None, program, ua, ref, flags)
    m = RE_BADPROTO.match(msg)
    if m:
        return _event(t, m.group(2), "", "bad_request", int(m.group(3)) if m.group(3) else None,
                      program, ua, ref, flags)
    return "unparsed"


class Reader:
    """Turns lines of one input into Events, InputAlerts and Malformed records. Format auto-detected."""

    def __init__(self, name, clock=None, tz=timezone.utc):
        self.name = name                 # used only as a label in line references, never as a path
        self.clock = clock or Clock()
        self.tz = tz
        self.fmt = None
        self.csv_header = None
        self.line_no = 0
        self.counts = {"lines": 0, "events": 0, "other": 0, "unparsed": 0, "malformed": 0, "duplicate": 0,
                       "same_attempt": 0}
        self._last_from, self._pam = {}, {}
        self._attempted = OrderedDict()   # (source, port) → 'announced' | 'failed' (sshd dedupe)
        self._recent = OrderedDict()         # hashes of the last lines: an exact repeat is counted once (G4)

    def detect(self, text):
        s = text.lstrip("﻿").strip()
        if not s:
            return None
        if s.startswith("{") or s.startswith("["):
            try:
                obj = json.loads(s)
            except (ValueError, RecursionError):
                return "unknown_json"     # broken JSON: flagged, and the format is learned from a line that parses
            if isinstance(obj, dict) and isinstance(obj.get("events"), list):
                return "json_alerts"
            return "json_events"
        if RE_CLASSIC.match(s) or RE_ISO.match(s):
            return "syslog"
        low = [c.strip().lower() for c in s.split(",")]
        if len(low) >= 2 and any(c in FIELD_SYNONYMS["src_ip"] for c in low):
            return "csv"
        return "unknown"         # junk: read as syslog, but the format is learned from the next real line

    def feed(self, text, offset, flags=()):
        """Feed one line (already CR-stripped, bounded). Returns a list of output records."""
        self.line_no += 1
        self.counts["lines"] += 1
        ref = LineRef(self.name, offset, self.line_no)
        text = text.lstrip("﻿") if self.line_no == 1 else text
        if not text.strip():
            return []
        if "\x00" in text:
            return self._bad(ref, "binary content", text)
        out = self._parse(text, ref, flags)
        # G4: the exact same timestamped login line again (a re-sent burst) is counted once. Only events are
        # dropped this way; a repeated unreadable line is still flagged every time.
        h = hash(text)
        dup = self._recent.get(h) == text
        self._recent[h] = text
        self._recent.move_to_end(h)
        if len(self._recent) > 64:
            self._recent.popitem(last=False)
        if dup and out and all(isinstance(r, Event) for r in out):
            self.counts["duplicate"] += 1
            self.counts["events"] -= len(out)
            return []
        return out

    def _parse(self, text, ref, flags):
        if self.fmt is None:
            self.fmt = self.detect(text)
            if self.fmt in ("unknown", "unknown_json"):
                kind, self.fmt = self.fmt, None
                try:
                    if kind == "unknown_json":
                        return self._json(text, ref, list(flags))
                    return self._syslog(text, ref, list(flags))
                except (ValueError, TypeError, KeyError, OverflowError, RecursionError) as e:
                    return self._bad(ref, f"unreadable ({type(e).__name__})", text)
            if self.fmt == "csv":
                self.csv_header = [c.strip().lower() for c in next(csv.reader([text]))]
                return []
        try:
            if self.fmt == "syslog":
                return self._syslog(text, ref, list(flags))
            if self.fmt == "csv":
                return self._csv(text, ref, list(flags))
            return self._json(text, ref, list(flags))
        except (ValueError, TypeError, KeyError, OverflowError, RecursionError) as e:
            return self._bad(ref, f"unreadable ({type(e).__name__})", text)

    def _bad(self, ref, reason, raw):
        self.counts["malformed"] += 1
        return [Malformed(ref, reason, raw)]

    def _time(self, t, flags):
        used, tflags = self.clock.accept(t)
        flags.extend(tflags)
        return used

    def _syslog(self, text, ref, flags):
        m = RE_CLASSIC.match(text)
        if m:
            now = self.clock.wall()
            t = parse_classic_time(*m.group(1, 2, 3, 4, 5), now=now, tz=self.tz)
            program, msg = m.group(7), m.group(9)
        else:
            m = RE_ISO.match(text)
            if not m:
                self.counts["unparsed"] += 1
                return []
            t = parse_iso_time(m.group(1), self.tz)
            program, msg = m.group(3), m.group(5)
        ev = parse_auth_message(msg, None, program, ref, flags)
        if ev == "unparsed" and "oversize_line" in flags:
            return self._bad(ref, "line over 8 KB: cut, and no longer readable", text[:200])
        if ev == "unparsed":
            if program.lower().startswith(AUTH_PROGRAMS) or "ssh" in program.lower():
                self.counts["unparsed"] += 1
            else:
                self.counts["other"] += 1
            return []
        if self._same_attempt(msg, program, ev, t):
            self.counts["same_attempt"] += 1
            return []
        ev.time = self._time(t, ev.flags)
        self.counts["events"] += 1
        return [ev]

    def _same_attempt(self, msg, program, ev, t=None):
        """Real sshd writes up to four lines for one password guess: `Invalid user U from A port P`, a pam_unix
        `authentication failure`, `Failed password for [invalid user] U from A port P` and, at the end of the
        connection, `Connection closed by ... user U A port P [preauth]`. Each guess must count once, as in
        the sandbox (one line per attempt): `Invalid user` counts as the connection's first guess (so the
        first `Failed ... invalid user` after it is the same guess), every later `Failed` is a new guess,
        a pam_unix line counts only when nothing else from that address came in the 2 s before it (then the
        `Failed` line that follows within 5 s is the same guess), and `Connection closed` counts
        only for a connection with no other line (a key-only probe)."""
        if not program.lower().startswith("sshd"):
            return False
        conn = (ev.source, ev.port)
        seen = self._attempted.get(conn)
        now = t.timestamp() if hasattr(t, "timestamp") else None
        last = self._last_from.get(ev.source)
        if now is not None:
            self._last_from[ev.source] = now
            while len(self._last_from) > 4096:
                self._last_from.pop(next(iter(self._last_from)))
        if msg.startswith("pam_unix("):
            if last is not None and now is not None and 0 <= now - last <= 2:
                return True
            self._pam[ev.source] = now
            return False
        if msg.startswith("Invalid user "):
            self._remember(conn, "announced")
            return False
        if msg.startswith("Failed "):
            self._remember(conn, "failed")
            pam = self._pam.pop(ev.source, "none")
            if pam != "none" and (pam is None or now is None or 0 <= now - pam <= 5):
                return True                                       # already counted by its pam_unix line
            return seen == "announced" and " invalid user " in msg   # the announced guess, logged again
        if msg.startswith("Connection closed by "):
            return seen is not None
        return False

    def _remember(self, conn, state):
        self._attempted[conn] = state
        self._attempted.move_to_end(conn)
        while len(self._attempted) > 4096:
            self._attempted.popitem(last=False)

    def _mapped(self, obj):
        low = {str(k).strip().lower(): v for k, v in obj.items()}
        out = {}
        for field, names in FIELD_SYNONYMS.items():
            for n in names:
                if n in low:
                    out[field] = low[n]
                    break
        return out

    def _record_to_event(self, obj, ref, flags):
        if not isinstance(obj, dict):
            return Malformed(ref, "record is not an object")
        f = self._mapped(obj)
        ts, src, outcome = f.get("ts"), f.get("src_ip"), f.get("outcome")
        if ts is None or src is None or outcome is None:
            return Malformed(ref, "missing ts, src_ip or outcome")
        if isinstance(ts, (int, float)) and not isinstance(ts, bool):
            t = datetime.fromtimestamp(float(ts), timezone.utc)
        elif isinstance(ts, str):
            t = parse_iso_time(ts[:64], self.tz)
        else:
            return Malformed(ref, "bad timestamp type")
        if isinstance(outcome, bool):
            outcome = "success" if outcome else "failure"
        oc = OUTCOME_WORDS.get(str(outcome).strip().lower()[:32])
        if oc is None:
            return Malformed(ref, "unknown outcome")
        if not isinstance(src, str):
            flags = flags + ["wrong_type:src_ip"]
            src = str(src)
        ev = _event(None, src, f.get("user", ""), oc, None, "json", f.get("user_agent"), ref, flags)
        reason = f.get("reason")
        if reason is not None and not isinstance(reason, str):
            ev.flags.append("wrong_type:reason")
        ev.time = self._time(t, ev.flags)
        return ev

    def _json(self, text, ref, flags):
        try:
            obj = json.loads(text)
        except RecursionError:
            return self._bad(ref, "JSON nested too deep", text)
        except ValueError:
            return self._bad(ref, "JSON parse error", text)
        if self.fmt == "json_alerts" or (isinstance(obj, dict) and isinstance(obj.get("events"), list)):
            if not isinstance(obj, dict) or not isinstance(obj.get("events"), list):
                return self._bad(ref, "alert without an events list", text)
            evs, bad = [], []
            for item in obj["events"][: config.MAX_EVENTS_PER_ALERT * 4]:
                r = self._record_to_event(item, ref, list(flags))
                (bad if isinstance(r, Malformed) else evs).append(r)
            self.counts["events"] += len(evs)
            return [InputAlert(ref, evs, bad)]
        r = self._record_to_event(obj, ref, flags)
        if isinstance(r, Malformed):
            self.counts["malformed"] += 1
        else:
            self.counts["events"] += 1
        return [r]

    def _csv(self, text, ref, flags):
        row = next(csv.reader([text]))
        if len(row) != len(self.csv_header):
            return self._bad(ref, "CSV row has the wrong number of fields", text)
        r = self._record_to_event(dict(zip(self.csv_header, row)), ref, flags)
        if isinstance(r, Malformed):
            self.counts["malformed"] += 1
        else:
            self.counts["events"] += 1
        return [r]


def read_file(path, label=None, clock=None, tz=timezone.utc):
    """Read a whole file through the bounded reader. Yields output records."""
    rd = Reader(label or os.path.basename(path), clock=clock, tz=tz)
    with open(path, "rb") as fh:
        for text, off, flags in fileio.read_bounded_lines(fh):
            for rec in rd.feed(text, off, flags):
                yield rec
    read_file.last_reader = rd


class Tailer:
    """Reads new bytes from a saved byte offset. A partial last line waits for its newline.
    If the file shrinks (rotation or truncation) it restarts from 0 and records a warning."""

    def __init__(self, path, offset=0):
        self.path = path
        self.offset = offset
        self.warnings = []

    def poll(self, max_bytes=4 * 1024 * 1024):
        """Return a list of (text, offset, flags) for complete new lines."""
        try:
            size = os.path.getsize(self.path)
        except OSError:
            return []
        if size < self.offset:
            self.warnings.append("log file shrank (rotated or truncated): reading from the start")
            self.offset = 0
        if size == self.offset:
            return []
        out = []
        with open(self.path, "rb") as fh:
            fh.seek(self.offset)
            data = fh.read(min(size - self.offset, max_bytes))
        end = data.rfind(b"\n")
        if end < 0:
            if len(data) > config.LIMIT_LINE_BYTES:   # a giant line with no newline: cut it, move on
                end = len(data) - 1
            else:
                return []
        chunk = data[: end + 1]
        for text, off, flags in fileio.read_bounded_lines(io.BytesIO(chunk)):
            out.append((text, self.offset + off, flags))
        self.offset += len(chunk)
        return out
