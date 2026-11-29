"""`run.py status`, `blocks` and `report` (SPEC §20): plain-text views of a run, read-only except `report
--rebuild`. They read the run folder (`status.json`, `trace.jsonl`, `report.md`); they never call the admin
API and never print the admin token.
"""
import json
import os
from datetime import datetime, timezone

from nightshift import fileio
from nightshift.killswitch import KillSwitch
from nightshift.review import latest_run, read_trace


def _run_dir(root, args, say):
    if "--run" in args:
        i = args.index("--run")
        if i + 1 >= len(args):
            say("usage: --run NAME (a folder in out/)")
            return None
        d = args[i + 1] if os.path.isdir(args[i + 1]) else os.path.join(root, "out", args[i + 1])
    else:
        d = latest_run(root)
    if "--run" in args and not os.path.isfile(os.path.join(d, "trace.jsonl")):
        say(f"No run {args[args.index('--run') + 1]!r} in out/ (no trace.jsonl there).")
        return None
    if not d or not os.path.isfile(os.path.join(d, "trace.jsonl")):
        say("No run found yet (run `python run.py demo` or `serve` first).")
        return None
    return d


def _status_json(run_dir):
    try:
        with open(os.path.join(run_dir, "status.json"), encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def cmd_status(root, args, say=print):
    d = _run_dir(root, args, say)
    if d is None:
        return 2
    on, why = KillSwitch(root, d).active()
    st = _status_json(d) or {}
    recs = [r for r in read_trace(d) if "final_action" in r]
    acted = sum(1 for r in recs if r.get("final_action") in ("block", "throttle"))
    say(f"Run: {os.path.basename(d)} (status as of {st.get('updated', 'unknown')})")
    say(f"Kill switch: {'ON: ' + str(why) if on else 'off'}")
    if st.get("story"):
        say(f"Story: {st['story']}")
    for t in st.get("trust") or []:
        say(f"Trust: {t.get('label')}: {t.get('state')}")
    say(f"Decisions: {len(recs)} ({acted} acted, {sum(1 for r in recs if r.get('final_action') == 'escalate')} "
        f"escalated, {sum(1 for r in recs if r.get('final_action') == 'close')} closed)")
    q = st.get("queue") or {}
    if isinstance(q, dict) and isinstance(q.get("summary"), str):
        say(f"Morning queue: {q['summary']}")
    say(f"Report: {os.path.join(d, 'report.md')}" if os.path.isfile(os.path.join(d, "report.md"))
        else "Report: not written yet (the run is still going, or `python run.py report --rebuild`)")
    return 0


def active_blocks(records, now=None):
    """Blocks and throttles whose expiry (from the service's own reply) is still ahead, minus undone ones."""
    now = now or datetime.now(timezone.utc)
    live = {}
    for r in records:
        for tc in r.get("tool_calls") or []:
            ip = (tc.get("request") or {}).get("ip")
            if tc.get("tool") in ("admin.block", "admin.throttle") and tc.get("result") == "ok":
                live[ip] = (tc["tool"].split(".")[1], (tc.get("response") or {}).get("expires_at"))
            elif tc.get("tool") in ("admin.unblock", "admin.unthrottle") and ip in live:
                live.pop(ip)
    out = []
    for ip, (kind, exp) in sorted(live.items()):
        try:
            left = (datetime.fromisoformat(exp) - now).total_seconds()
        except (TypeError, ValueError):
            continue
        if left > 0:
            out.append((ip, kind, exp, int(left)))
    return out


def cmd_blocks(root, args, say=print):
    d = _run_dir(root, args, say)
    if d is None:
        return 2
    rows = active_blocks(read_trace(d))
    say(f"Active blocks and throttles from run {os.path.basename(d)} (from the trace; the service expires them itself):")
    for ip, kind, exp, left in rows:
        say(f"  {kind:8} {ip:40} expires {exp} (in {left} s)")
    if not rows:
        say("  none active")
    return 0


def cmd_report(root, args, say=print):
    d = _run_dir(root, args, say)
    if d is None:
        return 2
    path = os.path.join(d, "report.md")
    if "--rebuild" in args or not os.path.isfile(path):
        from nightshift import report
        on, why = KillSwitch(root, d).active()
        analyst = None
        try:
            with open(os.path.join(d, "analyst.json"), encoding="utf-8") as fh:
                analyst = json.load(fh)
        except (OSError, ValueError):
            pass
        if not isinstance(analyst, dict) or "briefing" not in analyst:
            analyst = None
        report.write(d, read_trace(d), (), [f"HALTED: {why}"] if on else [], report.Explainer(None), analyst)
        say(f"Report rebuilt from the trace (template wording): {path}")
    else:
        say(f"Report: {path} (and report.html). `--rebuild` rewrites it from the trace.")
    for line in fileio.read_text(path).splitlines()[:12]:
        say("  " + line)
    return 0
