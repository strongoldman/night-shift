"""Flypaper real-attack data (D2, D25, SPEC §19): convert, then `replay-real` with the real-data report card.

Conversion reads the downloaded `data/raw/*.jsonl.gz` files as untrusted data (size and line caps, bad lines
skipped). Each session's `logins[]` entries become one login event each. Passwords are dropped completely:
they are never copied into an event, logged or written. Every address is replaced, consistently, with one from a
documentation range; IPv6 /64 groups stay together so rotation still shows. Usernames are kept (honeypot
usernames are attacker-chosen words like `root`). Nothing from the files is ever executed.
"""
import gzip
import hashlib
import ipaddress
import json
import os
import statistics
from datetime import datetime, timezone

from nightshift import config, fileio

CAP_EVENTS = 25000
MAX_LINE = 1024 * 1024
MAX_RAW_BYTES = 400 * 1024 * 1024        # decompressed, per file
CREDIT = ("Real-attack data: Flypaper, open honeypot data by zer0contextlost "
          "(https://github.com/zer0contextlost/flypaper), licensed CC BY 4.0 "
          "(https://creativecommons.org/licenses/by/4.0/). Changes: converted from sessions to individual login "
          "records; attacker addresses replaced with documentation-range addresses; passwords removed; only the "
          "files listed below were used.")


def check_raw(path):
    """Real data starts with the gzip signature and is larger than 1 KB; a Git LFS placeholder is not."""
    size = os.path.getsize(path)
    with open(path, "rb") as fh:
        head = fh.read(64)
    if head.startswith(b"version https://git-lfs"):
        return False, "a Git LFS placeholder, not data"
    if head[:2] != b"\x1f\x8b":
        return False, "no gzip signature"
    if size <= 1024:
        return False, f"too small ({size} B)"
    return True, f"gzip, {size:,} B"


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


class Mapper:
    """Consistent replacement with documentation-range addresses, in order of first appearance."""

    def __init__(self):
        self.v4, self.p64, self.v6 = {}, {}, {}

    def map(self, text):
        try:
            ip = ipaddress.ip_address(str(text).strip())
        except ValueError:
            return None
        if ip.version == 4:
            if ip not in self.v4:
                n = len(self.v4)
                self.v4[ip] = f"203.0.113.{n + 1}" if n < 254 else f"2001:db8:4:{n - 254:x}::1"
            return self.v4[ip]
        net = ipaddress.ip_network(f"{ip}/64", strict=False)
        if net not in self.p64:
            self.p64[net] = (len(self.p64), {})
        g, members = self.p64[net]
        if ip not in members:
            members[ip] = len(members) + 1
        return f"2001:db8:6:{g:x}::{members[ip]:x}"


def _time(t):
    if isinstance(t, bool):
        return None
    if isinstance(t, (int, float)):
        v = t / 1000 if t > 1e11 else t
        try:
            return datetime.fromtimestamp(v, timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    if isinstance(t, str):
        try:
            d = datetime.fromisoformat(t.replace("Z", "+00:00"))
            return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
        except ValueError:
            return None
    return None


def sessions(path):
    """Yield session dicts from one .jsonl.gz, bounded. Bad lines are counted and skipped."""
    stats = {"lines": 0, "bad": 0}
    read = 0
    with gzip.open(path, "rb") as fh:
        for raw in fh:
            read += len(raw)
            if read > MAX_RAW_BYTES:
                break
            stats["lines"] += 1
            if len(raw) > MAX_LINE:
                stats["bad"] += 1
                continue
            try:
                obj = json.loads(raw.decode("utf-8", "replace"))
            except (ValueError, RecursionError):
                stats["bad"] += 1
                continue
            if isinstance(obj, dict):
                yield obj, stats


def convert(raw_files, out_dir, cap=CAP_EVENTS):
    """Write out_dir/flypaper_sample.jsonl and out_dir/README.md. Returns a summary dict."""
    mapper, events, bad, sess_n, skipped = Mapper(), [], 0, 0, 0
    for path in raw_files:
        stats = {"bad": 0}
        for s, stats in sessions(path):
            sess_n += 1
            src = mapper.map(s.get("src_ip"))
            logins = s.get("logins")
            if src is None or not isinstance(logins, list):
                skipped += 1
                continue
            for lg in logins[:500]:
                if not isinstance(lg, dict):
                    continue
                t = _time(lg.get("t"))
                user = lg.get("username")
                if t is None or not isinstance(user, str):
                    continue
                # the password field is never read: only these three keys are copied
                events.append((t, src, user[:config.LIMIT_USER], "success" if lg.get("success") is True else "failure"))
        bad += stats.get("bad", 0)
    events.sort(key=lambda e: e[0])
    total = len(events)
    events = events[:cap]
    os.makedirs(out_dir, exist_ok=True)
    lines = [json.dumps({"ts": t.strftime("%Y-%m-%dT%H:%M:%SZ"), "src_ip": src, "user": user, "outcome": oc},
                        ensure_ascii=False) for t, src, user, oc in events]
    fileio.atomic_write(os.path.join(out_dir, "flypaper_sample.jsonl"), "\n".join(lines) + "\n")
    rows = [(os.path.basename(p), os.path.getsize(p), sha256(p)) for p in raw_files]
    readme = ["# Real-attack sample (Flypaper)", "", CREDIT, "", "| File | Size (bytes) | SHA-256 |", "|---|---|---|"]
    readme += [f"| `{n}` | {sz:,} | `{h}` |" for n, sz, h in rows]
    readme += ["", f"Converted on {datetime.now(timezone.utc):%Y-%m-%d} during the Agentware 2026 hackathon "
               f"(downloaded after kickoff). {sess_n:,} sessions read, {total:,} login events, the first "
               f"{len(events):,} kept (time order). {len(mapper.v4) + sum(len(m) for _, m in mapper.p64.values()):,} "
               f"addresses replaced with documentation-range ones; passwords removed.", "",
               "Night Shift's code is MIT; this data stays CC BY 4.0.", "",
               "It is honeypot data: a success means the honeypot accepted an attacker on purpose, not a real "
               "user and not a real break-in. `python run.py replay-real` reads it (recommend-only)."]
    fileio.atomic_write(os.path.join(out_dir, "README.md"), "\n".join(readme) + "\n")
    return {"sessions": sess_n, "events": total, "kept": len(events), "bad_lines": bad, "skipped": skipped,
            "files": rows}


# ---------------------------------------------------------------- replay-real
def fail2ban_baseline(events, maxretry=5, findtime=600):
    """A fail2ban-style baseline: 5 failures in 10 minutes from one source → ban. Returns (bans, delays_s)."""
    seen, first, banned, delays = {}, {}, set(), []
    for t, src, user, oc in events:
        if oc != "failure" or src in banned:
            continue
        first.setdefault(src, t)
        q = seen.setdefault(src, [])
        q.append(t)
        while q and (t - q[0]).total_seconds() > findtime:
            q.pop(0)
        if len(q) >= maxretry:
            banned.add(src)
            delays.append((t - first[src]).total_seconds())
    return banned, delays


def _load(path):
    out = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            o = json.loads(line)
            out.append((datetime.fromisoformat(o["ts"].replace("Z", "+00:00")), o["src_ip"], o["user"], o["outcome"]))
    return out


def replay(root, mode="mock", say=print, budget=200):
    """Replay data/real/flypaper_sample.jsonl through the real pipeline, recommend-only, honeypot mode."""
    import io
    import tempfile
    from nightshift import addr, rules
    from nightshift.ai import AI
    from nightshift.builder import Builder
    from nightshift.chain import Authority
    from nightshift.fileio import read_bounded_lines
    from nightshift.gate import Gate
    from nightshift.skeptic import LoginDomain
    from nightshift.reader import Reader
    from nightshift.trace import Trace
    from nightshift.trust import Trust
    path = os.path.join(root, "data", "real", "flypaper_sample.jsonl")
    if not os.path.exists(path):
        say("replay-real: no data/real/flypaper_sample.jsonl yet (step 21 converts the downloaded Flypaper files)")
        return None
    events = _load(path)
    ai = AI(mode, root, budget_total=budget, budget_hour=budget) if mode in ("mock", "live") else None
    if mode == "live" and ai.client is None:
        say("replay-real: live mode needs OPENROUTER_API_KEY (in the environment or .env)")
        return None
    tmp = tempfile.mkdtemp(prefix="ns-replay-real-")
    trace = Trace(os.path.join(tmp, "trace.jsonl"))
    reader, builder = Reader("flypaper_sample.jsonl"), Builder()
    gate = Gate(tmp, tmp, trace, Authority(Trust(None)), None, LoginDomain(builder, honeypot=True))     # no actuator, no trust: recommend-only
    recs, gray = [], 0
    import time as _time_mod
    t0 = _time_mod.monotonic()
    with open(path, "rb") as fh:
        data = fh.read()
    from nightshift.settle import Settler
    settler = Settler(wall=None)              # log time only: the replay runs faster than real time

    def decide(d, alert, now):
        nonlocal gray
        if d.rule.endswith("_gray"):
            gray += 1
            if ai is not None:
                ai.judge(d, alert, now.timestamp() if now else None)
        recs.append(gate.process(d, alert, now))
    for text, off, flags in read_bounded_lines(io.BytesIO(data)):
        for rec in reader.feed(text, off, flags):
            for alert in builder.ingest(rec):
                d = rules.decide(alert)
                now = alert.window_end or reader.clock.current
                for item in settler.due(now) + settler.firm(d, now):
                    decide(*item)
                if settler.hold(d, alert, now) is not True:
                    decide(d, alert, now)
    for item in settler.due(flush=True):
        decide(*item)
    trace.close()
    secs = _time_mod.monotonic() - t0
    first = {}
    for t, src, user, oc in events:
        first.setdefault(src, t)
    wb, delays = {}, []
    for r in recs:
        if r.get("would_do") in ("block", "throttle") and r.get("source") not in wb:
            end = ((r.get("saw") or {}).get("window") or [None, None])[1]
            wb[r["source"]] = end
            try:
                delays.append((datetime.fromisoformat(end) - first[r["source"]]).total_seconds())
            except (KeyError, TypeError, ValueError):
                pass
    on_guarded = sorted(s for s in wb if addr.is_protected(s) or addr.is_shared(s))
    executed = [r for r in recs if r.get("final_action") in ("block", "throttle")]
    breakins = [r for r in recs if r.get("type") == "success_after_failures"]
    hostile = [r for r in recs if r.get("type") in ("injection", "flagged")]
    banned, f2b = fail2ban_baseline(events)
    ai_used = [r for r in recs if (r.get("ai") or {}).get("used")]
    ai_made = [r for r in ai_used if "ms" in (r.get("ai") or {})]
    agreed = [r for r in ai_made if (r.get("ai") or {}).get("verdict") not in (None, "escalate")]
    cost = sum(float((r.get("ai") or {}).get("cost") or 0) for r in ai_made)
    card = {
        "mode": mode if mode != "live" else f"live ({ai.model_id})", "run": datetime.now(timezone.utc).strftime(
            "%Y-%m-%d %H:%M UTC"), "seconds": round(secs, 1),
        "span": [events[0][0].strftime("%Y-%m-%d %H:%M"), events[-1][0].strftime("%Y-%m-%d %H:%M")] if events else [],
        "events": len(events), "attackers": len({e[1] for e in events}),
        "guesses": sum(1 for e in events if e[3] == "failure"), "accounts": len({e[2] for e in events}),
        "honeypot_accepted": sum(1 for e in events if e[3] == "success"),
        "alerts": len(recs), "gray": gray, "would_block": len(wb),
        "median_s_to_would_block": round(statistics.median(delays)) if delays else None,
        "executed": len(executed), "on_protected_or_shared": len(on_guarded),
        "would_be_break_ins": len(breakins), "break_ins_escalated": sum(1 for r in breakins if r["final_action"] == "escalate"),
        "break_in_examples": [f"{r.get('source')} ({', '.join(sorted({e.get('user', '?') for e in []})) or 'see trace'})"
                              for r in breakins[:5]],
        "hostile_flagged": len(hostile), "reader_malformed": reader.counts.get("malformed", 0),
        "fail2ban_bans": len(banned), "fail2ban_median_s": round(statistics.median(f2b)) if f2b else None,
        "ai_calls": len(ai_made), "ai_agreed": len(agreed), "ai_errors": sum(1 for r in ai_used if (r.get("ai") or {}).get("error")),
        "ai_cost": round(cost, 6),
    }
    card["break_in_examples"] = [r.get("source") for r in breakins[:5]]
    fileio.atomic_write_json(os.path.join(root, "data", "real", f"card_{'live' if mode == 'live' else 'mock'}.json"), card)
    write_card(root)
    say(f"replay-real ({card['mode']}): {card['events']:,} events, {card['attackers']:,} attackers, "
        f"{card['would_block']:,} would-blocks (median {card['median_s_to_would_block']} s after the first guess), "
        f"{card['on_protected_or_shared']} on protected/shared, {card['would_be_break_ins']} would-be break-ins "
        f"escalated {card['break_ins_escalated']}; fail2ban baseline {card['fail2ban_bans']:,} bans "
        f"(median {card['fail2ban_median_s']} s); AI calls {card['ai_calls']}; {card['seconds']} s")
    say(f"  report card: {os.path.join(root, 'data', 'real', 'REPORT_CARD.md')}")
    from nightshift import reallog
    exp_dir = os.path.join(root, "out", "replay-real")
    reallog.write_exports(exp_dir, reallog.recommended(recs))
    say(f"  exports:     {os.path.join(exp_dir, 'export')} (fail2ban, ufw, ipset; review before applying, never run)")
    return card


def write_card(root):
    cards = {}
    for m in ("mock", "live"):
        p = os.path.join(root, "data", "real", f"card_{m}.json")
        if os.path.exists(p):
            with open(p, encoding="utf-8") as fh:
                cards[m] = json.load(fh)
    if not cards:
        return None
    cols = [cards[m] for m in ("mock", "live") if m in cards]
    head = "| | " + " | ".join(f"**{c['mode']}** ({c['run']})" for c in cols) + " |"

    def row(label, fn):
        return f"| {label} | " + " | ".join(str(fn(c)) for c in cols) + " |"
    f = cols[0]
    out = ["# Real-data report card (Flypaper honeypot sample)", "",
           "Replayed by `python run.py replay-real` (mock) and `python run.py replay-real --live` (the real model on "
           "real attack data). **Recommend-only**: no actuator, no trust, nothing was ever blocked. **Honeypot "
           "mode**: a honeypot accepts some logins on purpose, so a success here means \"attacker accepted by the "
           "honeypot\", never a real user or a real break-in; those successes never count as \"other users logged "
           "in here\" for the collateral or stuffing guards.", "",
           f"Data: {f['events']:,} login events, {f['span'][0]} to {f['span'][1]} UTC (see `data/real/README.md`).", "",
           head, "|---|" + "---|" * len(cols),
           row("Would-be break-ins (honeypot accepted after failures), escalated", lambda c: f"{c['break_ins_escalated']} / {c['would_be_break_ins']}"),
           row("Attackers / guesses / accounts targeted", lambda c: f"{c['attackers']:,} / {c['guesses']:,} / {c['accounts']:,}"),
           row("Logins the honeypot accepted", lambda c: f"{c['honeypot_accepted']:,}"),
           row("Alerts decided / unclear (gray) cases", lambda c: f"{c['alerts']:,} / {c['gray']:,}"),
           row("Would-block decisions (sources)", lambda c: f"{c['would_block']:,}"),
           row("Median time, first guess → would-block", lambda c: f"{c['median_s_to_would_block']} s"),
           row("Would-blocks on protected or known-shared addresses (target 0)", lambda c: c["on_protected_or_shared"]),
           row("Actions executed (recommend-only)", lambda c: c["executed"]),
           row("Hostile lines flagged (injection / flagged alerts) · malformed lines", lambda c: f"{c['hostile_flagged']} · {c['reader_malformed']}"),
           row("AI calls made / agreed with the rule / failed (timeout, bad reply) · cost",
               lambda c: f"{c['ai_calls']} / {c['ai_agreed']} / {c['ai_errors'] - (c['gray'] - c['ai_calls'])} · ${c['ai_cost']:.4f}"),
           row("Unclear cases over the AI budget (200 calls; escalated, no call)", lambda c: f"{c['gray'] - c['ai_calls']:,}"),
           row("**fail2ban-style baseline** (5 failures in 10 min → ban): bans · median time to ban",
               lambda c: f"{c['fail2ban_bans']:,} · {c['fail2ban_median_s']} s"),
           row("Replay time", lambda c: f"{c['seconds']} s"), "",
           "**Honest framing.** fail2ban's default bans sooner and bans more sources. Night Shift's case is safety: "
           "break-ins first, rotation named, never an action on a protected or shared address, and on its own "
           "service every action is verified. Collateral on real users can't be measured on honeypot data (a "
           "honeypot has no real users), so no number is claimed. No hand labels were made (D13), so there is no "
           "precision figure."]
    fileio.atomic_write(os.path.join(root, "data", "real", "REPORT_CARD.md"), "\n".join(out) + "\n")
    return out


def cmd_replay_real(root, args):
    mode = "live" if "--live" in args else "mock"
    return 0 if replay(root, mode) is not None else 1


def cmd_convert(root, args):
    raw = os.path.join(root, "data", "raw")
    files = sorted(os.path.join(raw, f) for f in os.listdir(raw) if f.endswith(".jsonl.gz")) if os.path.isdir(raw) else []
    if not files:
        print("flypaper: no data/raw/*.jsonl.gz files (download them first, with the human's approval)")
        return 1
    for p in files:
        ok, why = check_raw(p)
        print(f"  {os.path.basename(p)}: {'ok' if ok else 'NOT DATA'} ({why})")
        if not ok:
            return 1
    s = convert(files, os.path.join(root, "data", "real"))
    print(f"flypaper: {s['sessions']:,} sessions, {s['events']:,} events, {s['kept']:,} kept → data/real/flypaper_sample.jsonl")
    return 0
