"""`run.py timeline RUN [--from T --to T]` (SPEC §20): the Audit Trail. Replays a run's trace as a readable,
step-by-step story: what it saw, what it decided, which tools it called and what came back (cancelled calls
included). Every line comes from one trace field; nothing is invented. Trace values are data, printed escaped.
"""
import json
import os

from nightshift.text import esc


def find_trace(root, run):
    """RUN may be a trace file, a run folder, or a run name under out/ or traces/."""
    cands = [run, os.path.join(run, "trace.jsonl")]
    for base in ("out", "traces"):
        cands += [os.path.join(root, base, run, "trace.jsonl"), os.path.join(root, base, run)]
    for c in cands:
        if os.path.isfile(c):
            return c
    return None


def read_trace(path):
    rows = []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.rstrip("\r\n")
            if line.strip():
                try:
                    rows.append(json.loads(line))
                except ValueError:
                    rows.append({"type": "unreadable trace line", "seq": None, "ts": ""})
    return rows


def _when(ts):
    return (ts or "")[11:23] or "?"


def _in_range(ts, t_from, t_to):
    def cut(t):     # "HH:MM:SS" compares on the time of day; a full ISO time compares as given
        return (ts or "")[11:11 + len(t)] if len(t) <= 12 else (ts or "")[:len(t)]
    return (not t_from or cut(t_from) >= t_from) and (not t_to or cut(t_to) <= t_to)


def _short(obj, n=160):
    s = esc(json.dumps(obj, ensure_ascii=False, sort_keys=True) if not isinstance(obj, str) else obj)
    return s if len(s) <= n else s[:n - 1] + "…"


def tool_line(tc):
    return (f"      tool  {esc(str(tc.get('tool')))} {_short(tc.get('request'))} -> {esc(str(tc.get('result')))}"
            f" {_short(tc.get('response'))} ({tc.get('ms')} ms)")


def story(rec):
    """The lines for one trace record, in the order things happened."""
    seq, t, typ = rec.get("seq"), _when(rec.get("ts")), esc(str(rec.get("type")))
    head = f"[{t}] #{seq} "
    if typ == "run_summary":
        return [head + f"END OF RUN: {rec.get('decisions')} decisions, {rec.get('acted')} acted, "
                f"{rec.get('escalated')} escalated, {rec.get('closed')} closed; refused {_short(rec.get('refused'))}"]
    if "final_action" not in rec:
        out = [head + f"{typ.upper()} ({esc(str(rec.get('mode', '')))})"]
        out += [f"      why   {esc(str(r))}" for r in rec.get("reasons") or []]
        return out + [tool_line(tc) for tc in rec.get("tool_calls") or []]
    saw = rec.get("saw") or {}
    out = [head + f"SAW {typ} from {esc(str(rec.get('source')))}: {saw.get('events')} event(s)"
           + (f", flags {_short(saw.get('flags'))}" if saw.get("flags") else "")]
    out += [f"      why   {esc(str(r))}" for r in rec.get("reasons") or []]
    gate = " ".join(f"{esc(str(g.get('step')))}:{'ok' if g.get('ok') else 'NO'}" for g in rec.get("gate_steps") or [])
    out.append(f"      gate  wanted {esc(str(rec.get('would_do')))}; {esc(str(rec.get('permission')))}; {gate}"
               + (f"; refused: {esc(str(rec.get('refusal')))}" if rec.get("refusal") else ""))
    ai = rec.get("ai") or {}
    if ai.get("used"):
        out.append(f"      ai    {_short({k: v for k, v in ai.items() if k != 'used'})}")
    out += [tool_line(tc) for tc in rec.get("tool_calls") or []]
    out.append(f"      => {esc(str(rec.get('final_action'))).upper()} (priority {esc(str(rec.get('priority')))}"
               f", verified {_short(rec.get('verified'))})")
    return out


def render(rows, t_from=None, t_to=None):
    lines = []
    for rec in rows:
        if _in_range(rec.get("ts"), t_from, t_to):
            lines += story(rec)
    return lines


def cmd_timeline(root, args, say=print):
    usage = "usage: python run.py timeline RUN [--from HH:MM:SS] [--to HH:MM:SS]   (RUN: e.g. demo, or a run folder)"
    if not args or args[0].startswith("-"):
        say(usage)
        return 2
    run, opts, rest = args[0], {}, args[1:]
    while rest:
        if rest[0] in ("--from", "--to") and len(rest) > 1:
            opts[rest[0]] = rest[1]
            rest = rest[2:]
        else:
            say(usage)
            return 2
    path = find_trace(root, run)
    if path is None:
        where = f"out/{run}/ and traces/{run}/" if not (os.sep in run or "/" in run) else "that path"
        say(f"No trace found for {run!r} (looked in {where}). {usage}")
        return 2
    rows = read_trace(path)
    lines = render(rows, opts.get("--from"), opts.get("--to"))
    say(f"Timeline of {path} ({len(rows)} trace records; every line below is one trace field)")
    for line in lines:
        say(line)
    if not lines:
        say("(nothing in that time range)")
    return 0
