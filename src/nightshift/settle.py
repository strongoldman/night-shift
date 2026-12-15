"""Gray-case settling: wait a moment before calling a case unclear.

Every brute-force attacker passes through the 6-9 failure "unclear" band on its way to the block threshold.
Counting each pass as an unclear case sent most of them to the AI or to a human for nothing (49% of alerts on
real data). A gray decision is now held for `config.GRAY_SETTLE_S` seconds (log time, and wall time in a live
shift). If a firmer decision (block, throttle or escalate) arrives for the same source in that time, the gray
case is closed as superseded by it, and the trace says so. Otherwise it is released unchanged (AI, or
escalated). No threshold moves, and a superseded case is never closed by a weaker decision.
"""
import time

from nightshift import config

SETTLE_RULES = ("brute_force_gray", "password_spray_gray", "user_typo_gray")
FIRM = ("block", "throttle", "escalate")


class Settler:
    def __init__(self, settle_s=None, wall=time.monotonic):
        self.settle_s = config.GRAY_SETTLE_S if settle_s is None else settle_s
        self.wall = wall or (lambda: None)   # wall=None: log time only (the scorer replays faster than real time)
        self.held = {}        # source -> [(d, alert, now, wall_at)]
        self.firm_at = {}     # source -> (log time, wall time, decision) of its last firm decision
        self.superseded = 0

    def hold(self, d, alert, now):
        """True if the gray decision is held (don't decide it yet); "superseded" if it is closed at once
        (decide it now: it was rewritten as superseded); False if it is not a case to settle."""
        if self.settle_s <= 0 or d.rule not in SETTLE_RULES or not d.source:
            return False
        f = self.firm_at.get(d.source)
        if f is not None and ((now is not None and f[0] is not None and 0 <= _secs(now, f[0]) < self.settle_s)
                              or (f[1] is not None and self.wall() - f[1] < self.settle_s)):
            self._supersede(d, f[2])                  # the source already got a firm decision this window
            return "superseded"
        self.held.setdefault(d.source, []).append((d, alert, now, self.wall()))
        return True

    def firm(self, d, now=None):
        """A firm decision for a source: the gray cases it was holding are superseded by it."""
        if d.candidate_action not in FIRM or not d.source or d.rule.endswith(("_gray", "_superseded")):
            return []                                 # a gray case is never "firm", not even for itself
        self.firm_at[d.source] = (now, self.wall(), d)
        while len(self.firm_at) > 4096:
            self.firm_at.pop(next(iter(self.firm_at)))
        out = []
        for gd, alert, t, _ in self.held.pop(d.source, []):
            self._supersede(gd, d)
            out.append((gd, alert, t))
        return out

    def _supersede(self, gd, d):
        gd.rule = gd.rule[: -len("_gray")] + "_superseded"
        gd.candidate_action = "close"
        gd.confidence = max(gd.confidence, d.confidence)   # closed on the firm decision's evidence, not its own
        gd.reasons.append(f"superseded: the same source crossed a firm threshold in the same window "
                          f"({d.rule} → {d.candidate_action}, alert {d.alert_id}); decided there")
        self.superseded += 1

    def due(self, now=None, flush=False):
        """Held gray cases whose settle time has passed (log time `now`, or wall time): decide them as gray."""
        out, w = [], self.wall()
        for src in list(self.held):
            keep = []
            for item in self.held[src]:
                gd, alert, t, wall_at = item
                late = (now is not None and t is not None and _secs(now, t) >= self.settle_s) or \
                       (w is not None and wall_at is not None and w - wall_at >= self.settle_s)
                (out if flush or late else keep).append(item)
            if keep:
                self.held[src] = keep
            else:
                del self.held[src]
        return [(gd, alert, t) for gd, alert, t, _ in out]


def _secs(a, b):
    try:
        return (a - b).total_seconds()
    except AttributeError:
        try:
            return float(a) - float(b)
        except (TypeError, ValueError):
            return 0.0
