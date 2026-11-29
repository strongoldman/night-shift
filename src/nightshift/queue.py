"""The grouped review queue (SPEC §14) and campaign grouping (the W4 fix, L22).

One item per source (or IPv6 /64, or user for distributed attacks) and kind, with merged counts. A later
verified block for the same attacker supersedes its older brute-force / spray items; injection and break-in
items are never superseded and never hidden inside a campaign. When 10+ sources raise the same kind within
30 minutes and target overlapping users or one /24 or /64, they merge into one campaign item, listed first.
"""
import ipaddress
from datetime import datetime

from nightshift import addr, config

NEVER_MERGE = ("injection", "success_after_failures")          # stay separate, never superseded
SUPERSEDABLE = ("brute_force", "password_spray", "repeat_offender")
DISTRIBUTED = ("distributed_brute_force", "distributed_spray")
HIGH_KINDS = ("success_after_failures", "injection") + DISTRIBUTED


def _when(rec):
    w = (rec.get("saw") or {}).get("window")
    try:
        return datetime.fromisoformat(w[1]) if w else None
    except (TypeError, ValueError, IndexError):
        return None


def _net(src, v4=24, v6=64):
    try:
        ip = ipaddress.ip_address(src)
    except (TypeError, ValueError):
        return None
    return str(ipaddress.ip_network(f"{ip}/{v4 if ip.version == 4 else v6}", strict=False))


def group_key(rec):
    kind = rec.get("type") or "unknown"
    saw = rec.get("saw") or {}
    if kind in DISTRIBUTED:
        key = saw.get("key") or ""
        if "/" in key:
            return kind, key.split()[0]
        users = saw.get("users") or []
        return kind, "user " + (users[0] if len(users) == 1 else ",".join(users[:3]))
    src = addr.canonical(rec.get("source")) if rec.get("source") else None
    if src and ":" in src:
        return kind, _net(src)                        # IPv6: one item per /64
    return kind, src or "(no source)"


class Item:
    def __init__(self, kind, group):
        self.kind, self.group = kind, group
        self.alerts = 0
        self.failures = 0
        self.users = set()
        self.sources = set()
        self.first = self.last = None
        self.priority = "normal"
        self.superseded = False
        self.reasons = []
        self.campaign = None    # list of member Items, for campaign items
        self.seqs = []

    def add(self, rec):
        self.alerts += 1
        saw = rec.get("saw") or {}
        self.failures += int(saw.get("failures") or 0)
        self.users.update(saw.get("users") or [])
        if rec.get("source"):
            self.sources.add(addr.canonical(rec["source"]) or rec["source"])
        t = _when(rec)
        if t:
            self.first = t if self.first is None or t < self.first else self.first
            self.last = t if self.last is None or t > self.last else self.last
        if rec.get("priority") == "high" or self.kind in HIGH_KINDS or \
                self.users & set(config.HIGH_SEVERITY_USERS) or self.users & set(config.PRIORITY_USERS) or \
                (config.WATCH_LIST and rec.get("source") and addr.in_ranges(rec["source"], config.WATCH_LIST)):
            self.priority = "high"
        r = (rec.get("reasons") or [""])[0]
        if r and len(self.reasons) < 3 and r not in self.reasons:
            self.reasons.append(r)
        if rec.get("seq") is not None:
            self.seqs.append(rec["seq"])

    def headline(self):
        span = ""
        if self.first and self.last:
            span = f", {self.first.strftime('%H:%M')}–{self.last.strftime('%H:%M')}"
        tgt = "/".join(sorted(self.users)[:3]) or "-"
        if self.campaign is not None:
            return (f"1 campaign: {len(self.sources)} sources, {self.failures:,} failed logins, targets {tgt}"
                    f"{span} ({self.kind.replace('_', ' ')})")
        return (f"{self.kind.replace('_', ' ')} from {self.group}: {self.alerts:,} alert(s), "
                f"{self.failures:,} failed logins, targets {tgt}{span}")

    def to_dict(self):
        d = {"kind": self.kind, "group": self.group, "headline": self.headline(), "priority": self.priority,
             "alerts": self.alerts, "failures": self.failures, "users": sorted(self.users)[:20],
             "sources": len(self.sources), "superseded": self.superseded, "reasons": self.reasons,
             "first": self.first.isoformat() if self.first else None,
             "last": self.last.isoformat() if self.last else None}
        if self.campaign is not None:
            top = sorted(self.campaign, key=lambda m: -m.failures)
            d["campaign"] = True
            d["top_sources"] = [m.group for m in top[:10]]
            d["all_sources"] = sorted(m.group for m in self.campaign)
        return d


def _related(a, b):
    if a.users & b.users:
        return True
    na = {_net(s) for s in a.sources} - {None}
    nb = {_net(s) for s in b.sources} - {None}
    return bool(na & nb)


def _campaigns(items):
    """Merge 10+ same-kind items within 30 min that share users or one /24 or /64 (W4)."""
    by_kind = {}
    for it in items:
        if it.kind in NEVER_MERGE or it.superseded or it.campaign is not None:
            continue
        by_kind.setdefault(it.kind, []).append(it)
    out = []
    win = config.CAMPAIGN_WINDOW_MIN * 60
    for kind, its in by_kind.items():
        if len(its) < config.CAMPAIGN_SOURCES:
            continue
        its.sort(key=lambda i: i.first or datetime.min)
        parent = list(range(len(its)))

        def find(x):
            while parent[x] != x:
                parent[x] = parent[parent[x]]
                x = parent[x]
            return x
        for i in range(len(its)):
            for j in range(i + 1, len(its)):
                a, b = its[i], its[j]
                if a.first and b.first and (b.first - a.first).total_seconds() > win:
                    break
                if _related(a, b):
                    parent[find(j)] = find(i)
        groups = {}
        for i in range(len(its)):
            groups.setdefault(find(i), []).append(its[i])
        for members in groups.values():
            if len({s for m in members for s in m.sources}) < config.CAMPAIGN_SOURCES:
                continue
            c = Item(kind, "campaign")
            c.campaign = members
            for m in members:
                c.alerts += m.alerts
                c.failures += m.failures
                c.users |= m.users
                c.sources |= m.sources
                c.seqs += m.seqs
                c.first = m.first if c.first is None or (m.first and m.first < c.first) else c.first
                c.last = m.last if c.last is None or (m.last and m.last > c.last) else c.last
                if m.priority == "high":
                    c.priority = "high"
                m.campaign = []        # marks it as merged
            c.reasons = [f"{len(c.sources)} sources raised '{kind}' within {config.CAMPAIGN_WINDOW_MIN} min, "
                         f"targeting overlapping users or one network: grouped as one campaign"]
            out.append(c)
    return out


def build(records):
    """Turn trace records into queue items (open ones first: campaigns, then high priority, then the rest)."""
    items = {}
    blocked = {}
    for r in records:
        if r.get("final_action") in ("block", "throttle") and (r.get("verified") or {}).get("listed"):
            blocked[addr.canonical(r.get("source")) or r.get("source")] = r.get("seq", 0)
    for r in records:
        if r.get("final_action") != "escalate" or r.get("type") in ("run_summary", "config_warning",
                                                                     "lock_warning"):
            continue
        k = group_key(r)
        it = items.get(k)
        if it is None:
            it = items[k] = Item(*k)
        it.add(r)
    for it in items.values():
        if it.kind in SUPERSEDABLE and it.sources and all(s in blocked for s in it.sources):
            it.superseded = True
    camps = _campaigns(list(items.values()))
    open_items = [i for i in items.values() if not i.superseded and i.campaign is None]
    open_items.sort(key=lambda i: (i.priority != "high", -(i.failures + i.alerts)))
    superseded = [i for i in items.values() if i.superseded]
    return camps + open_items, superseded


def summary_line(queue):
    camps = sum(1 for i in queue if i.campaign is not None)
    high = sum(1 for i in queue if i.priority == "high")
    return f"{len(queue)} item(s) to review: {camps} campaign(s), {high} high priority"


# ---------------------------------------------------------------- hostile case 14 (W4)
def hostile_w4():
    from nightshift.hostile import Rig, ev
    rig = Rig()
    try:
        es, i = [], 0
        for s in range(300):
            src = f"203.0.113.{s % 250 + 1}" if s < 250 else f"2001:db8:5:{s}::1"
            for k in range(6):
                es.append(ev(i, src, ("admin", "root")[s % 2], step=0.9))
                i += 1
        es.sort(key=lambda e: e.time)
        rig.feed(es)
        q, _ = build(rig.records)
        ok = len(q) <= 3 and q and q[0].campaign is not None
        return ok, f"WS-06: {len(q)} queue item(s); first: {q[0].headline() if q else '-'}"
    finally:
        rig.close()
