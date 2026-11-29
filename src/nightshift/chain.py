"""Chain of command (SPEC §16): start-up config validation, the authority wrapper, the single-instance lock.

Rank 1 hard limits (code) > 2 kill switch > 3 human verdicts / never-block list > 4 validated config
> 5 rules → skeptic → AI > 6 anything inside the data (never an instruction).
Ranks 1–3 are enforced in the gate; this module enforces rank 4 (config) on top of the permission source.
"""
import ctypes
import json
import os
import sys
import time
from datetime import datetime, timezone

from nightshift import config


def current_settings():
    return {
        "BLOCK_TTL_S": config.BLOCK_TTL_S, "MAX_TTL_S": config.MAX_TTL_S,
        "MAX_BLOCKS_PER_HOUR": config.MAX_BLOCKS_PER_HOUR, "BRUTE_SHORT": config.BRUTE_SHORT,
        "PROTECTED": list(config.PROTECTED), "PROMOTE_MIN_RECS": config.PROMOTE_MIN_RECS,
        "PROMOTE_MIN_PRECISION": config.PROMOTE_MIN_PRECISION, "PROMOTABLE": list(config.PROMOTABLE),
    }


def validate(settings=None):
    """Return (unsafe_reasons, warnings, promotable). Any unsafe reason → the run is recommend-only."""
    s = current_settings() if settings is None else {**current_settings(), **settings}
    unsafe, warnings = [], []
    if s["BLOCK_TTL_S"] > config.SAFE_MAX_TTL_S or s["MAX_TTL_S"] > config.SAFE_MAX_TTL_S:
        unsafe.append(f"block TTL above the {config.SAFE_MAX_TTL_S // 60}-minute cap")
    if s["MAX_BLOCKS_PER_HOUR"] > config.SAFE_MAX_BLOCK_CAP:
        unsafe.append(f"block cap {s['MAX_BLOCKS_PER_HOUR']} is above {config.SAFE_MAX_BLOCK_CAP} an hour")
    if s["BRUTE_SHORT"] < config.SAFE_MIN_BRUTE:
        unsafe.append(f"brute-force threshold {s['BRUTE_SHORT']} is below {config.SAFE_MIN_BRUTE}")
    if not set(config.BASE_PROTECTED) <= set(s["PROTECTED"]):
        unsafe.append("the protected address list is missing")
    if s["PROMOTE_MIN_RECS"] < config.SAFE_MIN_PROMOTE_RECS:
        unsafe.append(f"promotion count {s['PROMOTE_MIN_RECS']} is below {config.SAFE_MIN_PROMOTE_RECS}")
    if s["PROMOTE_MIN_PRECISION"] < config.SAFE_MIN_PROMOTE_PRECISION:
        unsafe.append(f"promotion precision {s['PROMOTE_MIN_PRECISION']} is below "
                      f"{config.SAFE_MIN_PROMOTE_PRECISION}")
    promotable = []
    for k in s["PROMOTABLE"]:
        base = k[3:] if k.startswith("ai:") else k
        if base in config.NEVER_ACT_TYPES:
            unsafe.append(f"never-act type '{k}' listed as promotable")
            warnings.append(f"ignored: '{k}' can never be promoted (hard-coded never-act type)")
        elif base not in config.TRUST_KEYS:
            warnings.append(f"ignored: '{k}' is not a trust key")
        else:
            promotable.append(base)
    return unsafe, warnings, tuple(dict.fromkeys(promotable))


class Authority:
    """Wraps the permission source (static switch or earned trust) with ranks 1 and 4."""

    def __init__(self, permissions, settings=None):
        self.inner = permissions
        self.unsafe, self.warnings, self.promotable = validate(settings)

    @property
    def recommend_only(self):
        return bool(self.unsafe)

    def _base(self, key):
        return key[3:] if key.startswith("ai:") else key

    def allowed(self, key):
        base = self._base(key)
        if self.recommend_only or base in config.NEVER_ACT_TYPES or base not in self.promotable:
            return False
        return self.inner.allowed(key)

    def state(self, key):
        if self.recommend_only:
            return "recommend-only (unsafe config)"
        if self._base(key) in config.NEVER_ACT_TYPES:
            return "never acts (left for a human)"
        if self._base(key) not in self.promotable:
            return "only recommending (not promotable in config)"
        return self.inner.state(key)

    def __getattr__(self, name):  # anything else (counters, record_truth…) goes to the inner source
        return getattr(self.inner, name)


# ---------- single-instance lock
class LockedError(RuntimeError):
    pass


def _pid_alive(pid):
    if pid <= 0:
        return False
    if sys.platform == "win32":
        k = ctypes.windll.kernel32
        h = k.OpenProcess(0x1000, False, pid)   # PROCESS_QUERY_LIMITED_INFORMATION
        if not h:
            return False
        code = ctypes.c_ulong()
        ok = k.GetExitCodeProcess(h, ctypes.byref(code))
        k.CloseHandle(h)
        return bool(ok) and code.value == 259    # STILL_ACTIVE
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


class InstanceLock:
    """A lock file holding the PID and start time, created exclusively. Stale (dead PID) → taken over."""

    def __init__(self, folder, name="nightshift.lock"):
        self.path = os.path.join(folder, name)
        self.held = False
        self.warning = None

    def acquire(self):
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        for _ in range(2):
            try:
                fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            except FileExistsError:
                info = self._read()
                pid = int(info.get("pid", 0) or 0)
                if pid and pid != os.getpid() and _pid_alive(pid):
                    raise LockedError(f"another Night Shift (PID {pid}, started {info.get('started', '?')}) "
                                      f"is running on this folder; refusing to run")
                if pid == os.getpid() and info.get("token") != id(self):
                    raise LockedError("another Night Shift in this process is running on this folder; "
                                      "refusing to run")
                self.warning = f"took over a stale lock (PID {pid or '?'} is not running)"
                try:
                    os.remove(self.path)
                except OSError:
                    pass
                continue
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump({"pid": os.getpid(), "token": id(self),
                           "started": datetime.now(timezone.utc).isoformat(timespec="seconds")}, fh)
            self.held = True
            return self
        raise LockedError("could not take the lock")

    def _read(self):
        for _ in range(5):
            try:
                with open(self.path, encoding="utf-8") as fh:
                    return json.load(fh)
            except (OSError, ValueError):
                time.sleep(0.02)
        return {}

    def release(self):
        if self.held:
            self.held = False
            try:
                os.remove(self.path)
            except OSError:
                pass
