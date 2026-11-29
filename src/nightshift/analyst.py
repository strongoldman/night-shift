"""The shift analyst (SPEC §21): at the end of every run, the AI reads the night's FACTS and writes the human's
morning to-do list. It runs after every decision is final, so it can't influence any decision or action.

- The facts object holds numbers and labels only, never attacker-written text: users become `u1`, `u2`…, and
  an address is shown only if it is in a documentation range (otherwise `a1`, `a2`…).
- The template analyst (rules-based ranking plus template sentences) is the default, the mock mode and the
  fallback. The live analyst (OpenRouter) must return one JSON object with exactly `briefing`, `todo`,
  `suggestions`, every id real, every action and suggestion kind from the fixed lists, every number and name
  present in the facts. Anything else → the template, labelled "template". Never an error.
- At most ANALYST_RESERVE calls per run, a reserve of their own. After the kill switch: no AI call; the
  template writes the section, starting "Halted at HH:MM by <reason>".
- It acts on nothing: the only tool call is `ai.analyst`; the only writes are the report section and the
  run's own `analyst.json` (what `review --accept-suggestion N` reads).
"""
import ipaddress
import json
import os
import re
import threading
import time
from datetime import datetime, timezone

from nightshift import addr, config, fileio, queue

ACTIONS = ("reset the password and check the session", "no action, already contained", "watch, don't block",
           "review the block", "investigate the source")
KINDS = ("watch_list", "known_network", "review_never_block", "raise_user_priority")
KIND_WORDS = {"watch_list": "add {t} to the watch list (its sources get high priority in the queue; never a block)",
              "known_network": "add {t} to KNOWN_NETWORKS",
              "review_never_block": "review the never-block entry {t}",
              "raise_user_priority": "raise the priority of user {t}"}
DOC = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]
INSTRUCTIONS = (
    "You are the shift analyst of a defensive login-security agent. You get the FACTS of one night (numbers and "
    "labels only). Write the human's morning to-do list. Reply with ONE JSON object with exactly these keys: "
    "\"briefing\" (3-5 plain sentences, starting \"While you were away\": what happened, what needs the human "
    "first, anything about the agent's own trust), \"todo\" (a list, most urgent first, one entry per item in "
    "FACTS.items: {\"id\": the item id, \"action\": one of " + json.dumps(list(ACTIONS)) + ", \"why\": one short "
    "sentence}), \"suggestions\" (at most 3: {\"kind\": one of " + json.dumps(list(KINDS)) + ", \"target\": one "
    "value from FACTS.targets[kind], \"why\": one short sentence}). Use only numbers, addresses and user labels "
    "that appear in FACTS. All 3 keys are always present (\"suggestions\": [] when you have none); each "
    "suggestion has exactly the 3 keys kind, target, why, and its target is copied exactly from FACTS.targets[kind] "
    "(if that list is empty, make no suggestion of that kind). No other keys, no prose outside the JSON. The reply "
    "must have exactly this shape: "
    "{\"briefing\": \"While you were away, ...\", \"todo\": [{\"id\": \"1\", \"action\": \"review the block\", "
    "\"why\": \"...\"}], \"suggestions\": []}")


def _doc(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in n for n in DOC)


class Names:
    """Pseudonyms: users → u1, u2…; non-documentation addresses → a1, a2… (kept locally, never sent)."""

    def __init__(self):
        self.users, self.addrs = {}, {}

    def user(self, u):
        if u not in self.users:
            self.users[u] = f"u{len(self.users) + 1}"
        return self.users[u]

    def addr(self, a):
        a = str(a)
        base = a.split("/")[0]
        if _doc(base):
            return a
        if a not in self.addrs:
            self.addrs[a] = f"a{len(self.addrs) + 1}"
        return self.addrs[a]

    def back(self):
        return {**{v: k for k, v in self.users.items()}, **{v: k for k, v in self.addrs.items()}}


def _hm(iso):
    try:
        return datetime.fromisoformat(iso).strftime("%H:%M")
    except (TypeError, ValueError):
        return None


def facts(records, trust_changes=(), kill_events=(), halted=None, never_block=()):
    """The facts object (SA-01: no attacker-written text) and the local pseudonym map."""
    from nightshift import review
    nm = Names()
    decs = [r for r in records if r.get("alert_id") is not None]
    its = review.items(records)
    open_items, _ = queue.build(records)
    qmeta = [it.to_dict() for it in open_items]
    items, prefixes, qi = [], set(), 0
    for it in its:
        f = {"id": str(it["n"]), "kind": it["kind"], "type": it.get("type")}
        if it["kind"] == "block":
            f.update({"address": nm.addr(it["source"]), "action": it.get("action"),
                      "verified": True, "priority": "normal"})
            srcs = [it["source"]]
        else:
            d = qmeta[qi] if qi < len(qmeta) else {}
            qi += 1
            grp = str(it.get("group") or "")
            if grp.startswith("user "):
                label = "user " + nm.user(grp[5:])
            elif addr.canonical(grp.split("/")[0]):
                label = nm.addr(grp)
            else:
                label = "campaign" if grp == "campaign" else "a group"
            f.update({"group": label, "priority": it.get("priority"),
                      "alerts": d.get("alerts"), "failed_logins": d.get("failures"), "sources": d.get("sources"),
                      "users": [nm.user(u) for u in (it.get("users") or [])[:10]],
                      "first": _hm(d.get("first")), "last": _hm(d.get("last")),
                      "campaign": "campaign" in str(d.get("headline", ""))[:12]})
            srcs = it.get("sources") or []
        for s in srcs:
            net = queue._net(s)
            if net and _doc(str(net).split("/")[0]):
                prefixes.add(str(net))
        items.append(f)
    blocks = sum(1 for it in its if it["kind"] == "block")
    break_ins = sum(1 for r in decs if r.get("type") == "success_after_failures")
    injections = sum(1 for r in decs if r.get("type") == "injection")
    out = {
        "totals": {"decisions": len(decs), "verified_blocks": blocks,
                   "escalated": sum(1 for r in decs if r.get("final_action") == "escalate"),
                   "closed": sum(1 for r in decs if r.get("final_action") == "close"),
                   "open_items": len(items) - blocks, "possible_break_ins": break_ins, "injections": injections,
                   "kill_switch_events": len(list(kill_events)) or sum(1 for r in decs if r.get("refusal") == "kill_switch")},
        "items": items,
        "trust_changes": [{"key": k, "change": w, "why": re.sub(r"[^\w %./,:()=<>-]", "", str(y))[:160]}
                          for k, w, y in trust_changes],
        "halted": bool(halted),
        "targets": {"watch_list": sorted(prefixes), "known_network": sorted(prefixes),
                    "review_never_block": sorted(nm.addr(a) for a in never_block)[:20],
                    "raise_user_priority": sorted(set(nm.users.values()))},
    }
    return out, nm


# ---------------------------------------------------------------- template analyst
def _rank(f):
    t = f.get("type") or ""
    if t == "success_after_failures":
        return 0
    if t == "injection":
        return 1
    if f.get("priority") == "high":
        return 2
    if f["kind"] == "queue":
        return 3
    return 4


def _action(f):
    t = f.get("type") or ""
    if t == "success_after_failures":
        return ACTIONS[0]
    if f["kind"] == "block":
        return ACTIONS[3]
    if t in ("shared_ip", "collateral") or "shared" in t:
        return ACTIONS[2]
    if t == "injection" or t.startswith("distributed") or f.get("campaign"):
        return ACTIONS[4]
    return ACTIONS[4]


def _why(f):
    t = (f.get("type") or "alert").replace("_", " ")
    if f["kind"] == "block":
        return f"verified block on {f['address']} ({t}); confirm it or undo it"
    who = f.get("group")
    n = f.get("failed_logins")
    if who == "campaign":
        bits = f"{t} campaign: {f.get('sources')} sources" + (f", {n} failed logins" if n else "")
    else:
        bits = f"{t} from {who}" + (f", {n} failed logins" if n else "")
    if f.get("type") == "success_after_failures":
        return bits + ": a login succeeded after failures"
    if f.get("type") == "injection":
        return bits + ": the data held an instruction, which was ignored"
    return bits


def template(fx, halted_line=None):
    items = sorted(fx["items"], key=lambda f: (_rank(f), int(f["id"])))
    tot = fx["totals"]
    first = items[0] if items else None
    b = [halted_line] if halted_line else []
    b.append(f"While you were away, Night Shift had made {tot['decisions']} decisions by the time of this briefing: {tot['verified_blocks']} "
             f"verified block(s), {tot['open_items']} item(s) waiting for you, {tot['possible_break_ins']} "
             f"possible break-in(s).")
    if first is not None:
        b.append(f"Start with item {first['id']}: {_why(first)}.")
    if fx["trust_changes"]:
        t = fx["trust_changes"][-1]
        b.append(f"Trust: {t['key'].replace('_', ' ')} was {t['change'].lower()} ({t['why']}).")
    if tot["kill_switch_events"]:
        b.append(f"The kill switch stopped {tot['kill_switch_events']} action(s); nothing ran after it.")
    todo = [{"id": f["id"], "action": _action(f), "why": _why(f)} for f in items]
    sug = []
    camp = [f for f in items if f.get("campaign") or (f.get("type") or "").startswith("distributed")]
    if camp and fx["targets"]["watch_list"]:
        sug.append({"kind": "watch_list", "target": fx["targets"]["watch_list"][0],
                    "why": "repeated or distributed attacks came from this range"})
    bi = [f for f in items if f.get("type") == "success_after_failures" and f.get("users")]
    if bi:
        sug.append({"kind": "raise_user_priority", "target": bi[0]["users"][0],
                    "why": "a login for this user succeeded after failures"})
    if fx["targets"]["review_never_block"]:
        sug.append({"kind": "review_never_block", "target": fx["targets"]["review_never_block"][0],
                    "why": "a human put it there; check it is still right"})
    return {"briefing": " ".join(b), "todo": todo, "suggestions": sug[:3], "label": "template"}


# ---------------------------------------------------------------- live analyst: strict validation
RE_NUM = re.compile(r"(?<![\w.])\d[\d,]*(?:\.\d+)?")
RE_IP = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?:/\d+)?\b|\b[0-9a-f]{1,4}(?::[0-9a-f]{0,4}){2,7}(?:/\d+)?\b", re.I)
RE_LABEL = re.compile(r"\b([ua]\d+)\b")


def _fact_tokens(fx):
    text = json.dumps(fx)
    nums = {n.replace(",", "") for n in RE_NUM.findall(text)}
    labels = set(RE_LABEL.findall(text))
    return text, nums, labels


def _text_ok(s, fx, tokens, limit=900):
    if not isinstance(s, str) or not s.strip() or len(s) > limit:
        return False
    text, nums, labels = tokens
    if any(n.replace(",", "") not in nums for n in RE_NUM.findall(s)):
        return False
    if any(ip not in text for ip in RE_IP.findall(s) if addr.canonical(ip.split("/")[0])):
        return False
    return all(lab in labels for lab in RE_LABEL.findall(s))


def validate(obj, fx):
    """Return (analyst dict, None) or (None, reason). SA-03."""
    if not isinstance(obj, dict) or set(obj) != {"briefing", "todo", "suggestions"}:
        got = sorted(re.sub(r"\W", "", str(k))[:20] for k in obj)[:6] if isinstance(obj, dict) else [type(obj).__name__]
        return None, "keys " + ",".join(got)
    tokens = _fact_tokens(fx)
    if not _text_ok(obj["briefing"], fx, tokens):
        return None, "briefing"
    ids = {f["id"] for f in fx["items"]}
    todo, seen = [], set()
    if not isinstance(obj["todo"], list):
        return None, "todo"
    for t in obj["todo"]:
        if not isinstance(t, dict) or set(t) != {"id", "action", "why"}:
            return None, "todo entry"
        tid = str(t["id"])
        if tid not in ids or tid in seen:
            return None, "unknown item id"
        if t["action"] not in ACTIONS:
            return None, "action not in the fixed list"
        if not _text_ok(t["why"], fx, tokens, 300):
            return None, "todo text"
        seen.add(tid)
        fact = next(f for f in fx["items"] if f["id"] == tid)
        if t["action"] == ACTIONS[0] and _action(fact) != ACTIONS[0]:
            # rule check: a password reset only fits an item where a login succeeded; the rules' action wins
            todo.append({"id": tid, "action": _action(fact),
                         "why": t["why"] + " (action set by the rules: no login succeeded here)"})
            continue
        todo.append({"id": tid, "action": t["action"], "why": t["why"]})
    missing = [f for f in sorted(fx["items"], key=lambda f: (_rank(f), int(f["id"]))) if f["id"] not in seen]
    todo += [{"id": f["id"], "action": _action(f), "why": _why(f) + " (added by the template: the AI left it out)"}
             for f in missing]
    sug = obj["suggestions"]
    if not isinstance(sug, list) or len(sug) > 3:
        return None, "suggestions"
    out_s = []
    for s in sug:
        if not isinstance(s, dict) or set(s) != {"kind", "target", "why"}:
            return None, "suggestion entry"
        if s["kind"] not in KINDS:
            return None, "suggestion kind not in the fixed list"
        if s["target"] not in fx["targets"].get(s["kind"], []):
            return None, "suggestion target not in the facts"
        if not _text_ok(s["why"], fx, tokens, 300):
            return None, "suggestion text"
        out_s.append(dict(s))
    return {"briefing": obj["briefing"], "todo": todo, "suggestions": out_s}, None


_PLAIN_NAME = re.compile(r"^[A-Za-z0-9._-]{1,32}$")


def _unmasker(back):
    """u1/a1 → the real user or address for the local report, only when it is a plain name; an unusual one
    (it could be attacker text) keeps its pseudonym."""
    def show(text):
        def one(m):
            real = str(back.get(m.group(0), m.group(0)))
            return real if _PLAIN_NAME.match(real) else m.group(0)
        return re.sub(r"\b[ua]\d+\b", one, str(text))
    return show


_DIST_TODO = re.compile(r"^item (\d+): (.+?) \(distributed brute force from user (.+?), (\d+) failed logins\)$")


def _fold_todo(lines):
    """Three or more to-do lines in a row for per-user distributed brute force become one line."""
    out, i = [], 0
    while i < len(lines):
        j = i
        while j < len(lines) and _DIST_TODO.match(lines[j]) and \
                _DIST_TODO.match(lines[j]).group(2) == (_DIST_TODO.match(lines[i]) or [None] * 3)[2]:
            j += 1
        if j - i >= 3:
            ms = [_DIST_TODO.match(x) for x in lines[i:j]]
            out.append(f"items {ms[0].group(1)}-{ms[-1].group(1)}: {ms[0].group(2)} (distributed brute force "
                       f"against {len(ms)} users: {', '.join(m.group(3) for m in ms)}; "
                       f"{sum(int(m.group(4)) for m in ms)} failed logins)")
            i = j
        else:
            out.append(lines[i])
            i += 1
    return out


# ---------------------------------------------------------------- run it
def run(records, trust_changes=(), kill_events=(), ai=None, halted=None, run_dir=None, never_block=(),
        trace=None, status=None):
    """Write the analyst section. Returns the analyst dict for the report (it always has a result)."""
    say_status = status or (lambda s: None)
    say_status("reading the night…")
    fx, nm = facts(records, trust_changes, kill_events, halted, never_block)
    halted_line = None
    if halted:
        why = str(halted).split(" (at ")[0][:120]
        halted_line = f"Halted at {datetime.now(timezone.utc):%H:%M} UTC by {why}."
    call, res, why_template = None, None, None
    live = ai is not None and getattr(ai, "mode", "") == "live" and getattr(ai, "client", None) is not None
    if halted:
        why_template = "kill switch on: no AI call after STOP"
    elif not live:
        why_template = "mock mode" if ai is None or getattr(ai, "mode", "mock") != "live" else "no key"
    elif getattr(ai, "analyst_calls", 0) >= config.ANALYST_RESERVE:
        why_template = "analyst budget used up"
    else:
        call, res, why_template = _live(ai, fx)
    if res is None:
        res = template(fx, halted_line)
        res["label"] = "template"
        res["why_template"] = why_template
    else:
        res["label"] = f"live: {ai.model_id}"
    show = _unmasker(nm.back())                       # the human's report shows real names; the AI never saw them
    res["briefing"] = show(res["briefing"])
    res["todo_lines"] = _fold_todo([show(f"item {t['id']}: {t['action']} ({t['why']})") for t in res["todo"]])
    res["suggestion_lines"] = [
        show(f"{i}. {KIND_WORDS[s['kind']].format(t=s['target'])} ({s['why']}). Accept: "
             f"`python run.py review --accept-suggestion {i}`") for i, s in enumerate(res["suggestions"], 1)]
    if run_dir:
        back = nm.back()
        local = {"label": res["label"], "suggestions": [
            {**s, "n": i, "resolved": back.get(s["target"], s["target"])} for i, s in enumerate(res["suggestions"], 1)]}
        try:
            fileio.atomic_write_json(os.path.join(run_dir, "analyst.json"), local)
        except OSError:
            pass
    if trace is not None:
        rec = {"type": "analyst", "mode": "live" if call else "template",
               "reasons": [f"shift analyst: {res['label']}" + (f" ({why_template})" if why_template else "")],
               "tool_calls": [call] if call else []}
        try:
            trace.write(rec)
        except Exception:  # noqa: BLE001 - the report is still written
            pass
    say_status(f"briefing written ({res['label']})")
    return res


def _live(ai, fx):
    """One strict AI call (a second only if the facts are too large for one). Returns (tool_call, result|None,
    why_template|None). Cancelled the moment the kill switch appears."""
    body = fx
    if len(json.dumps(fx)) > 12000:                    # too large: the top items only, in one call
        body = dict(fx, items=sorted(fx["items"], key=lambda f: (_rank(f), int(f["id"])))[:40])
    ai.analyst_calls = getattr(ai, "analyst_calls", 0) + 1
    box = {}

    def go():
        box["r"] = ai.client._post([{"role": "system", "content": INSTRUCTIONS},
                                    {"role": "user", "content": json.dumps(body)}], json_mode=True,
                                   max_tokens=3000)   # reasoning tokens count too
    t0 = time.monotonic()
    th = threading.Thread(target=go, daemon=True)
    th.start()
    end = t0 + config.AI_TIMEOUT_S + 5
    cancelled = False
    while th.is_alive() and time.monotonic() < end:
        if ai.halted():
            cancelled = True
            break
        th.join(0.02)
    ms = round((time.monotonic() - t0) * 1000)
    call = {"tool": "ai.analyst", "request": {"model": ai.model_id, "facts_bytes": len(json.dumps(body))},
            "ms": ms}
    if cancelled:
        call.update({"response": {"status": None, "cancelled": True}, "result": "cancelled_by_kill_switch",
                     "after_stop_s": ai.since()})
        return call, None, "cancelled by the kill switch"
    text, err, meta = box.get("r", (None, "timeout", {}))
    if meta.get("cost") is not None:
        call["cost"] = meta["cost"]
    if err:
        call.update({"response": {"error": err}, "result": "error"})
        return call, None, f"AI error ({err})"
    try:
        obj = json.loads(text)
    except (TypeError, ValueError, RecursionError):
        call.update({"response": {"validation": "not JSON"}, "result": "error"})
        return call, None, "AI reply not JSON"
    res, why = validate(obj, fx)
    call.update({"response": {"validation": why or "ok"}, "result": "ok" if res else "error"})
    return call, res, (f"AI reply refused ({why})" if why else None)


# ---------------------------------------------------------------- review --accept-suggestion N
def apply_check(s):
    """Hard limits (SA-04): a suggestion can never touch a protected range, never make a never-act type
    promotable, never loosen a cap. Returns None if allowed, else the reason it is refused."""
    kind, target = s.get("kind"), str(s.get("resolved") or s.get("target") or "")
    if kind not in KINDS:
        return f"'{kind}' is not a suggestion kind Night Shift accepts (it can never promote a type or loosen a cap)"
    if kind in ("watch_list", "known_network"):
        try:
            net = ipaddress.ip_network(target, strict=False)
        except ValueError:
            return "not a network"
        for p in config.PROTECTED:
            if net.overlaps(ipaddress.ip_network(p, strict=False)):
                return f"{target} overlaps the protected range {p}"
        if kind == "known_network":
            for p in config.KNOWN_SHARED:
                if net.overlaps(ipaddress.ip_network(p, strict=False)):
                    return f"{target} overlaps the known-shared range {p}"
    if kind == "raise_user_priority" and not re.fullmatch(r"[\w.@-]{1,64}", target):
        return "not a user name"
    return None


def accept(root, run_dir, n, state_dir, say=print):
    p = os.path.join(run_dir, "analyst.json")
    try:
        with open(p, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        say(f"No analyst suggestions in {os.path.basename(run_dir)}.")
        return 2
    sug = [s for s in data.get("suggestions") or [] if isinstance(s, dict)]
    if not n.isdigit() or not 1 <= int(n) <= len(sug):
        say(f"No suggestion {n!r}: pick 1-{len(sug)}" if sug else "This run's analyst made no suggestions.")
        return 2
    s = sug[int(n) - 1]
    bad = apply_check(s)
    if bad:
        say(f"Refused (hard limit): {bad}. Nothing was stored.")
        return 3
    from nightshift import review
    review._store(state_dir, {"verdict": "suggestion", "run": os.path.basename(run_dir), "n": int(n),
                              "kind": s["kind"], "target": s["resolved"]})
    say(f"Accepted suggestion {n}: {KIND_WORDS[s['kind']].format(t=s['resolved'])}. Stored as a human verdict; "
        f"it applies at the start of the next shift.")
    return 0


def apply_at_shift(v):
    """Called by review.load_for_shift for each accepted suggestion (rank 3). Re-checks the hard limits."""
    if apply_check({"kind": v.get("kind"), "resolved": v.get("target")}):
        return None
    k, t = v["kind"], v["target"]
    if k == "watch_list" and t not in config.WATCH_LIST:
        config.WATCH_LIST.append(t)
    elif k == "known_network" and t not in config.KNOWN_NETWORKS:
        config.KNOWN_NETWORKS.append(t)
    elif k == "raise_user_priority" and t not in config.PRIORITY_USERS:
        config.PRIORITY_USERS.append(t)
    return f"accepted suggestion: {KIND_WORDS[k].format(t=t)}"
