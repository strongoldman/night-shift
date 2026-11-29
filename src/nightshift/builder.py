"""Indexed alert builder (SPEC §5, §3 levels): per-key sliding windows, constant cost per line (L8).

Never rescans a window. Fires an alert once per level per window. Each index is capped at INDEX_KEY_CAP keys;
the oldest key is dropped and counted. Alert ids are an internal counter, never taken from input (L2).
"""
from collections import OrderedDict, deque
from datetime import timedelta

from nightshift import addr, config
from nightshift.reader import InputAlert, Malformed
from nightshift.shapes import Alert

FLAG_ALERT_PREFIXES = ("invalid_address", "future_time", "time_jump", "oversize", "undecodable",
                       "wrong_type", "injection")


class Window:
    """Events in a sliding time span, with counts by an item value. Eviction is amortised O(1)."""
    __slots__ = ("span", "items", "counts", "fired")

    def __init__(self, span_s):
        self.span = timedelta(seconds=span_s)
        self.items = deque()      # (time, value, event)
        self.counts = {}
        self.fired = set()        # levels already fired in this window

    def push(self, t, value, event):
        self.items.append((t, value, event))
        self.counts[value] = self.counts.get(value, 0) + 1

    def evict(self, now):
        edge = now - self.span
        while self.items and self.items[0][0] < edge:
            _, v, _ = self.items.popleft()
            c = self.counts[v] - 1
            if c:
                self.counts[v] = c
            else:
                del self.counts[v]

    def __len__(self):
        return len(self.items)

    def distinct(self):
        return len(self.counts)

    def events(self):
        return [e for _, _, e in self.items]

    def crossed(self, level, value):
        """True once when value reaches level; re-arms when it falls below."""
        if value >= level:
            if level not in self.fired:
                self.fired.add(level)
                return True
            return False
        self.fired.discard(level)
        return False


class Index:
    """key -> Window, capped; the least recently used key is dropped and counted."""

    def __init__(self, span_s, cap=None):
        self.span_s = span_s
        self.cap = cap or config.INDEX_KEY_CAP
        self.map = OrderedDict()
        self.dropped = 0

    def get(self, key):
        w = self.map.get(key)
        if w is None:
            w = Window(self.span_s)
            self.map[key] = w
            if len(self.map) > self.cap:
                self.map.popitem(last=False)
                self.dropped += 1
        else:
            self.map.move_to_end(key)
        return w

    def peek(self, key):
        return self.map.get(key)


class Builder:
    def __init__(self):
        m = 60
        self.next_id = 1
        self.src_user_short = Index(config.WINDOW_SHORT_MIN * m)
        self.src_user_long = Index(config.WINDOW_LONG_MIN * m)
        self.src_users = Index(config.WINDOW_SPRAY_MIN * m)       # value = user
        self.src_total = Index(config.WINDOW_LONG_MIN * m)
        self.user_across = Index(config.WINDOW_SPRAY_MIN * m)     # value = source
        self.p64 = Index(config.WINDOW_SPRAY_MIN * m)             # value = source
        self.user_fail_long = Index(config.WINDOW_LONG_MIN * m)   # for success-after-failures
        self.src_success = Index(config.WINDOW_LONG_MIN * m)      # value = user (collateral / stuffing)
        self.after_refused = Index(config.REPEAT_WINDOW_MIN * m)  # failures after a refused connect
        self.flagged = Index(config.WINDOW_SHORT_MIN * m)
        self.multi_src_users = OrderedDict()                      # user -> time it reached >= 3 sources
        self.dist_spray_last = None
        self.refused_seen = OrderedDict()                         # source -> last refused time
        self.counts = {"events": 0, "alerts": 0, "ignored_probe": 0}

    # ---------- helpers
    def _alert(self, kind, key, events, start, end, counts=None, parent=None):
        evs = list(events)
        truncated = len(evs) > config.MAX_EVENTS_PER_ALERT
        if truncated:
            evs = evs[-config.MAX_EVENTS_PER_ALERT:]
        a = Alert(alert_id=self.next_id, kind=kind, key=key, events=evs, window_start=start, window_end=end,
                  truncated=truncated, parent_id=parent, counts=dict(counts or {}))
        self.next_id += 1
        self.counts["alerts"] += 1
        return a

    def dropped_keys(self):
        return sum(ix.dropped for ix in (self.src_user_short, self.src_user_long, self.src_users,
                                         self.src_total, self.user_across, self.p64, self.user_fail_long,
                                         self.src_success, self.after_refused, self.flagged))

    def successes_from(self, source, t):
        """Distinct users who succeeded from this source in the last 60 min (for the gate guards)."""
        w = self.src_success.peek(source)
        if w is None:
            return set()
        w.evict(t)
        return set(w.counts)

    def _dist_spray(self, t):
        """>= 3 sources that each hit the same >= 8 users in 30 min (SPEC §3). Checked when a user first
        reaches 3 sources, so the cost stays bounded."""
        span = config.WINDOW_SPRAY_MIN * 60
        if self.dist_spray_last and (t - self.dist_spray_last).total_seconds() < span:
            return []
        live = {}
        for u in list(self.multi_src_users):
            w = self.user_across.peek(u)
            if w is None:
                del self.multi_src_users[u]
                continue
            w.evict(t)
            if w.distinct() < config.DIST_SPRAY_SOURCES:
                del self.multi_src_users[u]
                continue
            live[u] = w
        if len(live) < config.DIST_SPRAY_USERS:
            return []
        hits = {}
        for u, w in live.items():
            for s in w.counts:
                hits[s] = hits.get(s, 0) + 1
        srcs = [s for s, n in hits.items() if n >= config.DIST_SPRAY_USERS]
        if len(srcs) < config.DIST_SPRAY_SOURCES:
            return []
        self.dist_spray_last = t
        evs = [e for w in live.values() for e in w.events() if e.source in srcs]
        evs.sort(key=lambda e: e.time)
        users = {e.user for e in evs}
        return [self._alert("dist_spray", f"{len(srcs)} sources", evs, evs[0].time, t,
                            {"sources": len(srcs), "users": len(users)})]

    # ---------- input
    def ingest(self, rec):
        """Feed one reader record; returns a list of Alerts."""
        if isinstance(rec, Malformed):
            return [self._malformed(rec)]
        if isinstance(rec, InputAlert):
            return self._input_alert(rec)
        return self.add_event(rec)

    def _malformed(self, rec):
        a = self._alert("malformed", "line", [], None, None, {"reason": rec.reason})
        a.counts["ref"] = {"file": rec.ref.file, "offset": rec.ref.offset, "line_no": rec.ref.line_no}
        a.counts["raw"] = rec.raw
        return a

    def _input_alert(self, rec):
        """Split a mixed input alert into one sub-alert per canonical source (W3)."""
        parent = self.next_id
        self.next_id += 1
        out = []
        groups = OrderedDict()
        for e in rec.events:
            groups.setdefault(e.source or "(invalid address)", []).append(e)
        for src, evs in groups.items():
            ts = [e.time for e in evs]
            fails = sum(1 for e in evs if e.failed)
            a = self._alert("input_alert", src, evs, min(ts), max(ts),
                            {"failures": fails, "users": len({e.user for e in evs})}, parent=parent)
            out.append(a)
        for bad in rec.malformed:
            a = self._malformed(bad)
            a.parent_id = parent
            out.append(a)
        if not out:
            out.append(self._alert("malformed", "input_alert", [], None, None,
                                   {"reason": "alert with no events"}, parent=parent))
        return out

    def add_event(self, e):
        if e.user == config.PROBE_USER:
            self.counts["ignored_probe"] += 1
            return []
        self.counts["events"] += 1
        t, src, out = e.time, e.source, []

        bad = [f for f in e.flags if f.startswith(FLAG_ALERT_PREFIXES)]
        if bad or src is None:
            w = self.flagged.get((src, tuple(sorted(set(bad)))))
            w.evict(t)
            w.push(t, e.user, e)
            if w.crossed(1, len(w)):
                out.append(self._alert("flagged", src or "(invalid address)", w.events(), t, t,
                                       {"flags": sorted(set(bad))}))
            if src is None:
                return out

        if e.outcome == "refused":
            self.refused_seen[src] = t
            self.refused_seen.move_to_end(src)
            if len(self.refused_seen) > config.INDEX_KEY_CAP:
                self.refused_seen.popitem(last=False)
            w = self.after_refused.peek(src)
            if w is not None:
                w.items.clear(); w.counts.clear(); w.fired.clear()
            return out

        if e.outcome == "success":
            ws = self.src_success.get(src)
            ws.evict(t)
            ws.push(t, e.user, e)
            wf = self.user_fail_long.peek(e.user)
            if wf is not None:
                wf.evict(t)
                if len(wf):
                    wu = self.src_users.peek(src)
                    if wu is not None:
                        wu.evict(t)
                    out.append(self._alert("success_after_failures", e.user, wf.events() + [e],
                                           wf.items[0][0], t, {"failures": len(wf),
                                                               "sources": wf.distinct(), "success_from": src,
                                                               "source_failed_users": wu.distinct() if wu else 0}))
                    wf.items.clear(); wf.counts.clear(); wf.fired.clear()
            return out

        if not e.failed:
            return out

        su = (src, e.user)
        ws = self.src_user_short.get(su); ws.evict(t); ws.push(t, None, e)
        wl = self.src_user_long.get(su); wl.evict(t); wl.push(t, None, e)
        lv = config.LEVEL_SRC_USER
        for level in lv[:2]:
            if ws.crossed(level, len(ws)):
                out.append(self._alert("src_user", f"{src} {e.user}", ws.events(), ws.items[0][0], t,
                                       {"level": level, "failures_5m": len(ws), "failures_60m": len(wl)}))
        if wl.crossed(lv[2], len(wl)):
            out.append(self._alert("src_user", f"{src} {e.user}", wl.events(), wl.items[0][0], t,
                                   {"level": lv[2], "failures_5m": len(ws), "failures_60m": len(wl)}))

        wu = self.src_users.get(src); wu.evict(t); wu.push(t, e.user, e)
        for level in config.LEVEL_SRC_DISTINCT_USERS:
            if wu.crossed(level, wu.distinct()):
                out.append(self._alert("src_users", src, wu.events(), wu.items[0][0], t,
                                       {"level": level, "users": wu.distinct(), "failures_30m": len(wu)}))

        wt = self.src_total.get(src); wt.evict(t); wt.push(t, e.user, e)
        if wt.crossed(config.LEVEL_SRC_TOTAL, len(wt)):
            out.append(self._alert("src_total", src, wt.events(), wt.items[0][0], t,
                                   {"level": config.LEVEL_SRC_TOTAL, "failures_60m": len(wt),
                                    "users": wt.distinct()}))

        wa = self.user_across.get(e.user); wa.evict(t); wa.push(t, src, e)
        nf, ns = config.LEVEL_USER_ACROSS
        if wa.crossed(nf, len(wa) if wa.distinct() >= ns else 0):
            out.append(self._alert("user_across", e.user, wa.events(), wa.items[0][0], t,
                                   {"failures_30m": len(wa), "sources": wa.distinct()}))

        if wa.distinct() >= config.DIST_SPRAY_SOURCES:
            entered = e.user not in self.multi_src_users
            self.multi_src_users[e.user] = t
            self.multi_src_users.move_to_end(e.user)
            if len(self.multi_src_users) > config.INDEX_KEY_CAP:
                self.multi_src_users.popitem(last=False)
            if entered:
                out += self._dist_spray(t)

        p = addr.prefix64(src)
        if p:
            wp = self.p64.get(p); wp.evict(t); wp.push(t, src, e)
            nf, na = config.LEVEL_P64
            if wp.crossed(nf, len(wp) if wp.distinct() >= na else 0):
                out.append(self._alert("p64", p, wp.events(), wp.items[0][0], t,
                                       {"failures_30m": len(wp), "addresses": wp.distinct()}))

        wf = self.user_fail_long.get(e.user); wf.evict(t); wf.push(t, src, e)

        if src in self.refused_seen:
            wr = self.after_refused.get(src); wr.evict(t); wr.push(t, e.user, e)
            if wr.crossed(config.REPEAT_FAILS, len(wr)):
                out.append(self._alert("repeat", src, wr.events(), wr.items[0][0], t,
                                       {"failures_after_block": len(wr)}))
        return out
