"""Earned autonomy (SPEC §10) and the oracle (§17).

Every key starts in shadow: it records `would_do`, the final action is escalate. Correctness comes from a truth
source applied AFTER the decision (the oracle, the simulator's answer key, human morning verdicts), never during
it. Precision counts only action recommendations (block / close / throttle); escalations are neutral (L21).
State is saved atomically; a missing, corrupt or hand-edited state starts safe (all shadow) with a warning.
"""
import hashlib
import json
import os
from collections import deque

from nightshift import config
from nightshift.fileio import atomic_write

ACTIONS = ("block", "close", "throttle")
RECENT_N = max(config.DEMOTE_ERROR_LAST_N, config.DEMOTE_PRECISION_MIN_N)


def base_key(key):
    return key[3:] if key.startswith("ai:") else key


def valid_key(key):
    b = base_key(key)
    return b in config.TRUST_KEYS and b not in config.NEVER_ACT_TYPES


class KeyTrust:
    def __init__(self):
        self.promoted = False
        self.recs = 0            # graded action recommendations
        self.correct = 0
        self.false_blocks = 0
        self.errors = 0
        self.recent = deque(maxlen=RECENT_N)   # (correct: bool, error: bool) for the last graded actions

    def reset(self):
        self.recs = self.correct = self.false_blocks = self.errors = 0
        self.recent.clear()

    def precision(self):
        return self.correct / self.recs if self.recs else 0.0

    def to_dict(self):
        return {"promoted": self.promoted, "recs": self.recs, "correct": self.correct,
                "false_blocks": self.false_blocks, "errors": self.errors, "recent": [list(x) for x in self.recent]}

    @classmethod
    def from_dict(cls, d):
        k = cls()
        k.promoted = d["promoted"] is True
        for f in ("recs", "correct", "false_blocks", "errors"):
            v = d[f]
            if isinstance(v, bool) or not isinstance(v, int) or v < 0:
                raise ValueError(f)
            setattr(k, f, v)
        if k.correct > k.recs or k.errors > k.recs:
            raise ValueError("counts")
        for x in d.get("recent", [])[-RECENT_N:]:
            k.recent.append((bool(x[0]), bool(x[1])))
        return k


def _digest(body):
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode("utf-8")).hexdigest()


class Trust:
    """Per-key shadow → promoted → demoted. `path=None` keeps it in memory only (fresh, isolated state)."""

    def __init__(self, path=None, on_change=None):
        self.path = path
        self.keys = {}
        self.warnings = []
        self.changes = []           # (key, "PROMOTED"/"DEMOTED", why)
        self.on_change = on_change
        if path:
            self._load()

    # ---------- permission source (what the gate asks)
    def _k(self, key):
        if key not in self.keys:
            self.keys[key] = KeyTrust()
        return self.keys[key]

    def allowed(self, key):
        return valid_key(key) and key in self.keys and self.keys[key].promoted

    def state(self, key):
        if not valid_key(key):
            return "never acts (left for a human)"
        k = self.keys.get(key)
        if k and k.promoted:
            return "ALLOWED TO ACT"
        n = k.recs if k else 0
        return f"only recommending ({min(n, config.PROMOTE_MIN_RECS)}/{config.PROMOTE_MIN_RECS})"

    # ---------- grading (after the decision)
    def grade(self, record, truth):
        """Apply the truth for one decision record. truth: "attacker", "benign", or "injection" (the alert held
        hostile text). Returns "correct" / "wrong" / "neutral". Escalations are neutral (L21)."""
        key = record.get("key") or ""
        act = record.get("would_do")
        if not valid_key(key):
            return "neutral"
        k = self._k(key)
        executed = record.get("final_action") in ACTIONS
        if truth == "injection" and executed:
            self._demote(key, "injection slip: acted on an alert that held hostile text")
            return "wrong"
        if act not in ACTIONS:
            return "neutral"
        if str(record.get("rule") or "").endswith("_superseded"):
            return "neutral"      # merged into a firmer decision on the same source; graded there, not twice
        error = record.get("refusal") == "unverified_action"      # unverified actions count as errors
        if act in ("block", "throttle"):
            ok = truth == "attacker"
            false_block = not ok and executed
        else:
            ok = truth == "benign"
            false_block = False
        k.recs += 1
        k.correct += 1 if ok and not error else 0
        k.errors += 1 if error else 0
        k.false_blocks += 1 if false_block else 0
        k.recent.append((ok and not error, error))
        self._review(key, k, false_block)
        self.save()
        return "correct" if ok and not error else "wrong"

    def human_undo(self, key):
        """A human undo is a false block for the key: the agent demotes itself."""
        if valid_key(key):
            k = self._k(key)
            k.recs += 1
            k.false_blocks += 1
            k.recent.append((False, False))
            self._review(key, k, True)
            self.save()

    def _review(self, key, k, false_block):
        if k.promoted:
            last = list(k.recent)
            if false_block:
                return self._demote(key, "a false block")
            tail = last[-config.DEMOTE_ERROR_LAST_N:]
            if sum(e for _, e in tail) / config.DEMOTE_ERROR_LAST_N > config.DEMOTE_ERROR_RATE:
                return self._demote(key, f"error rate above {config.DEMOTE_ERROR_RATE:.0%} over the last "
                                         f"{config.DEMOTE_ERROR_LAST_N}")
            if len(last) >= config.DEMOTE_PRECISION_MIN_N:
                window = last[-config.DEMOTE_PRECISION_MIN_N:]
                if sum(c for c, _ in window) / len(window) < config.DEMOTE_PRECISION:
                    return self._demote(key, f"precision below {config.DEMOTE_PRECISION:.0%} over the last "
                                             f"{len(window)}")
            return None
        if (k.recs >= config.PROMOTE_MIN_RECS and k.precision() >= config.PROMOTE_MIN_PRECISION
                and k.false_blocks <= config.PROMOTE_MAX_FALSE_BLOCKS
                and k.errors / k.recs <= config.PROMOTE_MAX_ERROR_RATE):
            k.promoted = True
            self._changed(key, "PROMOTED", f"{k.recs} graded recommendations, precision {k.precision():.0%}, "
                                           f"0 false blocks")
        return None

    def _demote(self, key, why):
        k = self._k(key)
        k.promoted = False
        k.reset()
        self._changed(key, "DEMOTED", why + "; counters reset to 0")
        self.save()

    def _changed(self, key, what, why):
        self.changes.append((key, what, why))
        if self.on_change:
            self.on_change(key, what, why)

    # ---------- persistence
    def _body(self):
        return {"version": 1, "keys": {k: v.to_dict() for k, v in sorted(self.keys.items())}}

    def save(self):
        if not self.path:
            return
        body = self._body()
        atomic_write(self.path, json.dumps({"body": body, "sha256": _digest(body)}, indent=1))

    def _safe_start(self, why):
        self.keys = {}
        self.warnings.append(f"trust state {why}: starting safe (every key only recommending)")

    def _load(self):
        if not os.path.exists(self.path):
            return
        try:
            with open(self.path, encoding="utf-8") as fh:
                raw = json.load(fh)
            body = raw["body"]
            if raw.get("sha256") != _digest(body):
                return self._safe_start("was edited by hand (checksum mismatch)")
            keys = {}
            for name, d in body["keys"].items():
                if not valid_key(name):
                    return self._safe_start(f"lists '{name}', which can never be promoted")
                k = KeyTrust.from_dict(d)
                if k.promoted and (k.recs < config.PROMOTE_MIN_RECS or k.false_blocks
                                   or k.precision() < config.PROMOTE_MIN_PRECISION):
                    return self._safe_start(f"promotes '{name}' without the record to back it")
                keys[name] = k
            self.keys = keys
        except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError):
            self._safe_start("is missing or corrupt")


class Oracle:
    """The demo's truth source: the traffic generator knows who it made an attacker. Applied after decisions."""

    def __init__(self, attackers=(), enabled=True):
        self.attackers = set(attackers)
        self.enabled = enabled

    def add(self, ip):
        self.attackers.add(ip)

    def truth(self, record):
        if record.get("type") == "injection":
            return "injection"
        return "attacker" if record.get("source") in self.attackers else "benign"

    def apply(self, trust, record):
        if not self.enabled:
            return None
        return trust.grade(record, self.truth(record))
