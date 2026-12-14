"""Morning report (SPEC §14): `report.md` and `report.html`, every value escaped, in the §14 order.

1 shift analyst (template wording until §21 / step 22b) · 2 possible break-ins · 3 blocks with verification and
an undo command · 4 waiting for your review · 5 hostile content flagged · 6 trust changes · 7 kill switch events ·
8 numbers. The first three lines are plain words.

AI explanations (W6): in live mode the model writes 1-3 plain sentences per item from a facts object; every number
must appear in the facts and no address or user may appear that isn't in them, otherwise the template is used.
Explanations never affect a decision. In mock mode a template is used, labelled as such.
"""
import html
from datetime import datetime, timezone
import json
import os
import re

from nightshift import addr, config, fileio
from nightshift.review import items as review_items
from nightshift.text import esc

TEMPLATE_LABEL = "(template explanation)"
RE_NUM = re.compile(r"\d+(?:[.,]\d+)*")
RE_IPV4 = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
RE_IPV6 = re.compile(r"\b[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{0,4}){2,7}\b")
EXPLAIN_PROMPT = (
    "You write a morning report for a login-security tool. From the JSON facts only, write 1 to 3 short plain "
    "sentences for a non-expert saying what happened and what the human might check. Use no number, address or "
    "user name that is not in the facts. No markdown, no lists.")


def _t(value, limit=None):
    return esc(value, limit or config.LIMIT_OTHER) if value is not None else "-"


# ---------- explanations
def template_explanation(f):
    k = f.get("kind")
    src = f.get("source") or "the source"
    if k == "block":
        return (f"{src} kept failing to log in ({str(f.get('type')).replace('_', ' ')}), so Night Shift blocked it and proved the block "
                f"with a refused probe login. If that address is yours, undo it. {TEMPLATE_LABEL}")
    if k == "break_in":
        return (f"Someone logged in after {f.get('failures', 0)} failed tries. That can be a stolen password, so "
                f"Night Shift left it for you instead of acting. Check with the account owner. {TEMPLATE_LABEL}")
    return f"Night Shift did not act on this; it waits for your verdict. {TEMPLATE_LABEL}"


def _numbers(obj):
    return set(n.replace(",", "") for n in RE_NUM.findall(json.dumps(obj)))


def explanation_ok(text, facts):
    """Every number in `text` must appear in the facts; no address or user that isn't in them."""
    if not isinstance(text, str) or not text.strip() or len(text) > 600:
        return False
    fact_text = json.dumps(facts)
    allowed = _numbers(facts)
    if any(n.replace(",", "") not in allowed for n in RE_NUM.findall(text)):
        return False
    for ip in RE_IPV4.findall(text) + RE_IPV6.findall(text):
        if addr.canonical(ip) and ip not in fact_text:
            return False
    users = set(facts.get("users") or [])
    for word in re.findall(r"\b[uU]ser\s+['\"]?([\w.@-]+)", text):
        if word.rstrip(".,;:!?") not in users:
            return False
    return True


class Explainer:
    """Mock: the template. Live: one model call per item (capped), checked against the facts."""

    def __init__(self, ai=None, max_calls=config.EXPLAIN_MAX_CALLS):
        self.client = getattr(ai, "client", None) if ai is not None and getattr(ai, "mode", "") == "live" else None
        self.max_calls = max_calls
        self.calls = 0
        self.used = {"live": 0, "template": 0, "rejected": 0}

    def explain(self, facts):
        if self.client is not None and self.calls < self.max_calls and hasattr(self.client, "write"):
            self.calls += 1
            text, err, _ = self.client.write(EXPLAIN_PROMPT, facts)
            if not err and explanation_ok(text, facts):
                self.used["live"] += 1
                return " ".join(text.split()) + " (AI explanation, checked against the facts)"
            self.used["rejected"] += 1
        self.used["template"] += 1
        return template_explanation(facts)


# ---------- sections
def sections(records, trust_changes=(), kill_events=(), run_name="", explainer=None, analyst=None):
    ex = explainer or Explainer()
    summary = next((r for r in reversed(records) if r.get("type") == "run_summary"), {})
    decs = [r for r in records if r.get("alert_id") is not None]
    its = review_items(records)
    blocks = [i for i in its if i["kind"] == "block"]
    open_q = [i for i in its if i["kind"] == "queue"]
    break_ins = [r for r in decs if r.get("type") == "success_after_failures"]
    hostile = [r for r in decs if r.get("type") == "injection" or (r.get("saw") or {}).get("flags")]
    out = {"run": run_name, "blocks": blocks, "queue": open_q, "break_ins": [], "hostile": [], "kill": [],
           "trust": [], "numbers": {}}
    # 1. shift analyst (template until step 22b)
    if analyst and "todo_lines" in analyst:
        analyst = dict(analyst, todo=analyst["todo_lines"] or ["Nothing waiting."],
                       suggestions=analyst["suggestion_lines"] or ["No suggestions for the next shift."])
    out["analyst"] = analyst or {
        "briefing": (f"While you were away, Night Shift made {len(decs)} decisions: {len(blocks)} verified "
                     f"block(s), {len(open_q)} item(s) waiting for you, {len(break_ins)} possible break-in(s)."),
        "todo": ([f"Check the possible break-in on {b.get('source')}" for b in break_ins[:3]] +
                 [f"Review: {i['headline']}" for i in open_q if i.get("priority") == "high"][:3] +
                 ([f"Confirm or undo {len(blocks)} block(s)"] if blocks else []))[:6] or ["Nothing urgent."],
        "suggestions": ["Template wording: no AI shift analyst ran for this report."],
        "label": "template"}
    for r in break_ins:
        f = {"kind": "break_in", "source": r.get("source"), "failures": (r.get("saw") or {}).get("failures", 0),
             "users": (r.get("saw") or {}).get("users", [])}
        out["break_ins"].append({"source": r.get("source"), "users": f["users"], "failures": f["failures"],
                                 "explanation": ex.explain(f)})
    for b in blocks:
        f = {"kind": "block", "source": b["source"], "type": b.get("type")}
        b["explanation"] = ex.explain(f)
        b["undo"] = f"python run.py review --run {run_name} --undo {b['n']}"
        b["unblock"] = f"python run.py unblock {b['source']}"
        b["verification"] = b["headline"].split("(", 1)[-1].rstrip(")")
    for q in open_q:
        q["explanation"] = ex.explain({"kind": "queue", "headline": q["headline"], "users": q.get("users", [])})
    for r in hostile:
        out["hostile"].append({"source": r.get("source"), "type": r.get("type"),
                               "tags": r.get("tags") or [], "flags": (r.get("saw") or {}).get("flags", []),
                               "sample_user": ((r.get("saw") or {}).get("sample") or {}).get("user"),
                               "action": r.get("final_action")})
    out["trust"] = [{"key": k, "what": w, "why": y} for k, w, y in trust_changes]
    for r in decs:
        if r.get("refusal") == "kill_switch":
            out["kill"].append(f"refused {r.get('would_do')} on {r.get('source')}: kill switch")
        for c in r.get("tool_calls") or []:
            if c.get("result") == "cancelled_by_kill_switch":
                out["kill"].append(f"call {c.get('tool')} for {r.get('source')} cancelled by the kill switch")
            v = r.get("verified") or {}
            if v.get("interrupted_by_kill_switch"):
                if v.get("confirmed_absent"):
                    out["kill"].append(f"block on {r.get('source')} interrupted by the kill switch: taken back, "
                                       "and the service confirms it is not listed")
                else:
                    out["kill"].append(f"block on {r.get('source')} interrupted by the kill switch: NOT confirmed "
                                       "removed (see Unresolved)")
    out["unresolved"] = []
    for r in decs:
        v = r.get("verified") or {}
        if v.get("unresolved"):
            out["unresolved"].append({"source": r.get("source"), "why": (
                "a block cut short by the kill switch could not be confirmed removed"
                if v.get("interrupted_by_kill_switch") else
                "an unproven block could not be confirmed rolled back"),
                "fix": f"python run.py unblock {r.get('source')}"})
    out["kill"] = list(dict.fromkeys(list(kill_events) + out["kill"]))
    out["numbers"] = {"decisions": len(decs), "verified blocks": len(blocks),
                      "escalated": summary.get("escalated", sum(1 for r in decs if r.get("final_action") == "escalate")),
                      "closed": summary.get("closed", sum(1 for r in decs if r.get("final_action") == "close")),
                      "refused": sum((summary.get("refused") or {}).values()) if summary.get("refused") else
                      sum(1 for r in decs if r.get("refusal")),
                      "review items": len(open_q), "hostile flagged": len(hostile),
                      "unresolved actions": len(out["unresolved"]),
                      "AI mode": summary.get("mode", "mock"), "explanations": dict(ex.used)}
    return out


# ---------- rendering
def to_markdown(s):
    now = datetime.now(timezone.utc)
    local = now.astimezone()
    L = [f"Night Shift morning report for run {_t(s['run'])}.",
         s["analyst"]["briefing"] if s["analyst"]["briefing"].startswith("While you were away")
         else "While you were away: " + s["analyst"]["briefing"],
         f"Written {now:%Y-%m-%d %H:%M} UTC ({local:%H:%M} your local time, UTC{local:%z}). "
         "Times in the items below are UTC.", ""]
    L += [f"## 1. Shift analyst ({_t(s['analyst'].get('label'))})", "", "To do:"]
    L += [f"{i}. {_t(t)}" for i, t in enumerate(s["analyst"]["todo"], 1)] + ["", "Suggestions:"]
    L += [f"- {_t(t)}" for t in s["analyst"]["suggestions"]] + ["", "## 2. Possible break-ins", ""]
    L += [f"- {_t(b['source'])}: {b['failures']} failures then a success (users {_t(', '.join(b['users']))}). "
          f"{_t(b['explanation'], 700)}" for b in s["break_ins"]] or ["- none"]
    L += ["", "## 3. Blocks (each verified)", ""]
    L += [f"- {b['n']}. {_t(b['headline']).replace('_', ' ')}. {_t(b['explanation'], 700)}\n"
          f"  undo: `{_t(b['undo'])}` or `{_t(b['unblock'])}`" for b in s["blocks"]] or ["- none"]
    L += ["", "### Unresolved: may still be on the service", ""]
    L += [f"- {_t(u['source'])}: {_t(u['why'])}. Check and fix: `{_t(u['fix'])}`"
          for u in s.get("unresolved", [])] or ["- none (every rollback and kill-switch undo was confirmed)"]
    L += ["", "## 4. Waiting for your review", ""]
    L += _queue_lines(s["queue"]) or ["- nothing waiting"]
    L += ["", "## 5. Hostile content flagged", ""]
    L += [f"- {_t(h['source'])}: {_t(h['type'])}, found by: {_t(_flag_words(h['flags']))}, tags "
          f"{_t(', '.join(h['tags']))}, user field shown as data: `{_t(h['sample_user'], 80)}` → {_t(h['action'])}"
          for h in s["hostile"]] or ["- none"]
    L += ["", "## 6. Trust changes", ""]
    L += [f"- {_t(t['what'])}: {_t(t['key']).replace('_', ' ')} ({_t(t['why'])})" for t in s["trust"]] or ["- none"]
    L += ["", "## 7. Kill switch events", ""] + ([f"- {_utc(_t(k))}" for k in s["kill"]] or ["- none"])
    L += ["", "## 8. Numbers", ""] + [f"- {k}: {_t(v)}" for k, v in s["numbers"].items()]
    return "\n".join(L) + "\n"


_DIST = re.compile(r"^distributed brute force from user (.+?): 1 alert\(s\), (\d+) failed logins")


def _queue_lines(queue):
    """One line per item; a run of 3+ per-user distributed brute-force items folds into one line (no walls)."""
    out, i = [], 0
    while i < len(queue):
        q, j = queue[i], i
        while j < len(queue) and _DIST.match(queue[j]["headline"]) and queue[j]["priority"] == q["priority"]:
            j += 1
        if j - i >= 3:
            run = queue[i:j]
            users = ", ".join(_DIST.match(r["headline"]).group(1) for r in run)
            fails = sum(int(_DIST.match(r["headline"]).group(2)) for r in run)
            out.append(f"- {run[0]['n']}-{run[-1]['n']}. [{_t(q['priority'])}] distributed brute force against "
                       f"{len(run)} users ({_t(users)}): {fails} failed logins from many addresses. Night Shift "
                       "did not act on these; they wait for your verdict (one item number per user).")
            i = j
            continue
        out.append(f"- {q['n']}. [{_t(q['priority'])}] {_t(q['headline'])}. {_t(q['explanation'], 700)}")
        i += 1
    return out


def _flag_words(flags):
    """'injection:c3_user_shape:user' → 'user shape (user field)': plain words for the reader."""
    out = []
    for f in flags:
        parts = str(f).split(":")
        what = re.sub(r"^c\d+_", "", parts[1] if len(parts) > 1 else parts[0]).replace("_", " ")
        out.append(what + (f" ({parts[2]} field)" if len(parts) > 2 else ""))
    return ", ".join(dict.fromkeys(out)) or "-"


def _utc(text):
    """'2026-11-29T17:57:09+00:00' → '2026-11-29 17:57:09 UTC'."""
    return re.sub(r"(\d{4}-\d\d-\d\d)T(\d\d:\d\d:\d\d)(?:\.\d+)?\+00:00", r"\1 \2 UTC", text)


def to_html(md):
    """Every value is already escaped for text; this escapes it again for HTML and adds light structure."""
    body = []
    for line in md.splitlines():
        h = re.sub(r"`([^`]*)`", r"<code>\1</code>", html.escape(line, quote=True))
        if line.startswith("## "):
            body.append(f"<h2>{h[3:]}</h2>")
        elif line.startswith("  undo: "):
            body.append(f"<p class=undo>{h.strip()}</p>")
        elif line.startswith("- "):
            body.append(f"<p class=item>{h[2:]}</p>")
        elif re.match(r"^\d+\. ", line):
            body.append(f"<p class=item>{h}</p>")
        elif line.strip():
            body.append(f"<p>{h}</p>")
    return ("<!doctype html><meta charset=utf-8><title>Night Shift morning report</title>"
            "<style>body{font:16px/1.55 system-ui,-apple-system,Segoe UI,sans-serif;max-width:900px;margin:28px auto;"
            "padding:0 20px;background:#fff;color:#16181d}h2{margin-top:30px;padding-bottom:4px;font-size:21px;"
            "border-bottom:2px solid #e3e6eb}p:first-of-type{font-size:22px;font-weight:700}"
            ".item{margin:6px 0 6px 12px;padding-left:14px;border-left:3px solid #c9ced6}.undo{margin:2px 0 12px 29px;font-size:14px}code{font:14px ui-monospace,Consolas,monospace;background:#f1f3f6;"
            "padding:1px 5px;border-radius:4px;user-select:all}@media(prefers-color-scheme:dark){body{"
            "background:#121417;color:#eceff3}h2{border-color:#2c3138}code{background:#22262c}}</style>\n" + "\n".join(body) + "\n")


def write(run_dir, records, trust_changes=(), kill_events=(), explainer=None, analyst=None):
    s = sections(records, trust_changes, kill_events, os.path.basename(run_dir), explainer, analyst)
    md = to_markdown(s)
    fileio.atomic_write(os.path.join(run_dir, "report.md"), md)
    fileio.atomic_write(os.path.join(run_dir, "report.html"), to_html(md))
    return os.path.join(run_dir, "report.md"), s
