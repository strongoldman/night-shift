"""Morning review, unblock and human verdicts (SPEC §14, authority rank 3).

`run.py review` lists a finished run's open items with numbers; `--approve N` / `--undo N` store a verdict in
`state/verdicts.jsonl`. `run.py unblock IP` removes a block and puts the address on the human never-block list.
Verdicts are loaded at the START of the next shift (never during one): an undo or unblock counts as a false block
for the key that blocked (the agent demotes itself), and that address is never auto-blocked again.
"""
import glob
import hashlib
import json
import os
from datetime import datetime, timezone

from nightshift import addr, fileio, queue, rules
from nightshift.chain import _pid_alive


def state_dir(root):
    return os.path.join(root, "state")


def read_trace(run_dir):
    out = []
    try:
        with open(os.path.join(run_dir, "trace.jsonl"), encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.replace("\r", "").strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except (ValueError, RecursionError):
                    continue
                if isinstance(rec, dict):
                    out.append(rec)
    except OSError:
        pass
    return out


def items(records):
    """Numbered review items: verified blocks first (each can be undone), then the grouped queue."""
    out = []
    for r in records:
        if r.get("final_action") in ("block", "throttle") and (r.get("verified") or {}).get("listed"):
            out.append({"kind": "block", "action": r["final_action"], "source": r.get("source"),
                        "key": r.get("key") or r.get("type"), "type": r.get("type"), "seq": r.get("seq"),
                        "headline": f"{r['final_action']} on {r.get('source')} ({r.get('type')}, "
                                    f"probe refused {(r.get('verified') or {}).get('probe')})"})
    open_items, _ = queue.build(records)
    for it in open_items:
        d = it.to_dict()
        out.append({"kind": "queue", "type": it.kind, "group": it.group, "priority": it.priority,
                    "users": d["users"], "sources": sorted(it.sources)[:20], "headline": d["headline"]})
    for n, it in enumerate(out, 1):
        it["n"] = n
    return out


# ---------- the human never-block list and verdict file
def _path(sd, name):
    return os.path.join(sd, name)


def never_block(sd):
    try:
        with open(_path(sd, "never_block.json"), encoding="utf-8") as fh:
            data = json.load(fh)
        return [a for a in (addr.canonical(x) for x in data if isinstance(x, str)) if a]
    except (OSError, ValueError, TypeError):
        return []


def _add_never_block(sd, ip):
    cur = never_block(sd)
    ip = addr.canonical(ip)
    if ip and ip not in cur:
        cur.append(ip)
        fileio.atomic_write_json(_path(sd, "never_block.json"), sorted(cur))
    return ip


def verdicts(sd):
    out = []
    try:
        with open(_path(sd, "verdicts.jsonl"), encoding="utf-8", errors="replace") as fh:
            for line in fh:
                try:
                    v = json.loads(line.replace("\r", ""))
                except (ValueError, RecursionError):
                    continue
                if isinstance(v, dict) and v.get("id") and v.get("verdict") in ("approve", "undo", "unblock", "suggestion"):
                    out.append(v)
    except OSError:
        pass
    return out


def _store(sd, v):
    v["at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    v["id"] = hashlib.sha256(json.dumps(v, sort_keys=True).encode()).hexdigest()[:16]
    os.makedirs(sd, exist_ok=True)
    a = fileio.Appender(_path(sd, "verdicts.jsonl"))
    a.write_json(v)
    a.close()
    return v


def load_for_shift(sd, trust):
    """Apply human verdicts at the start of a shift. Returns (never-block set, lines to say/trace).

    Undo/unblock verdicts are applied to a persistent trust store once (their ids are remembered); for an
    in-memory store they are applied every shift. Approvals of a typo from a new network teach the rules that
    network for that user (L3: filled only from human verdicts)."""
    if not sd:
        return set(), []
    applied_path = _path(sd, "verdicts_applied.json")
    try:
        with open(applied_path, encoding="utf-8") as fh:
            applied = set(json.load(fh))
    except (OSError, ValueError, TypeError):
        applied = set()
    persistent = getattr(trust, "path", None) is not None
    said = []
    for v in verdicts(sd):
        if v["verdict"] in ("undo", "unblock"):
            if persistent and v["id"] in applied:
                continue
            key = v.get("key") or "brute_force"
            trust.human_undo(key)
            said.append(f"human verdict: {v['verdict']} on {v.get('source')} counted as a false block for {key}")
            applied.add(v["id"])
        elif v["verdict"] == "suggestion":
            from nightshift import analyst
            line = analyst.apply_at_shift(v)
            if line:
                said.append(line)
        elif v["verdict"] == "approve" and v.get("type") == "user_typo":
            for u in v.get("users") or []:
                for s in v.get("sources") or []:
                    net = queue._net(s)
                    if net and net not in rules.APPROVED_NETWORKS.setdefault(u, []):
                        rules.APPROVED_NETWORKS[u].append(net)
    if persistent:
        fileio.atomic_write_json(applied_path, sorted(applied))
    nb = set(never_block(sd))
    if nb:
        said.append(f"human never-block list: {len(nb)} address(es)")
    return nb, said


# ---------- commands
def latest_run(root):
    runs = [d for d in glob.glob(os.path.join(root, "out", "*")) if os.path.isfile(os.path.join(d, "trace.jsonl"))]
    return max(runs, key=os.path.getmtime) if runs else None


def shift_running(root):
    for lock in glob.glob(os.path.join(root, "out", "*", "nightshift.lock")):
        try:
            with open(lock, encoding="utf-8") as fh:
                pid = int(json.load(fh).get("pid", 0) or 0)
        except (OSError, ValueError, TypeError):
            continue
        if pid and _pid_alive(pid):
            return os.path.basename(os.path.dirname(lock))
    return None


def _opt(args, name):
    if name in args:
        i = args.index(name)
        return args[i + 1] if i + 1 < len(args) else ""
    return None


def cmd_review(root, args, say=print):
    sd = _opt(args, "--state") or state_dir(root)
    running = shift_running(root)
    if running:
        say(f"A shift is running ({running}). The morning review never runs during a shift; try after it ends.")
        return 2
    name = _opt(args, "--run")
    run_dir = os.path.join(root, "out", name) if name else latest_run(root)
    if not run_dir or not os.path.isfile(os.path.join(run_dir, "trace.jsonl")):
        say("No finished run to review (looked in out/). Run a demo first: python run.py demo")
        return 2
    its = items(read_trace(run_dir))
    run = os.path.basename(run_dir)
    n = _opt(args, "--accept-suggestion")
    if n is not None:
        from nightshift import analyst
        return analyst.accept(root, run_dir, n, sd, say)
    for flag, verdict in (("--approve", "approve"), ("--undo", "undo")):
        n = _opt(args, flag)
        if n is None:
            continue
        if not n.isdigit() or not 1 <= int(n) <= len(its):
            say(f"No item {n!r} in {run}: pick 1-{len(its)} (python run.py review --run {run})")
            return 2
        it = its[int(n) - 1]
        v = {"verdict": verdict, "run": run, "n": it["n"], "item": it["kind"], "type": it.get("type"),
             "key": it.get("key") or it.get("type"), "source": it.get("source") or it.get("group"),
             "users": it.get("users") or [], "sources": it.get("sources") or []}
        if verdict == "undo" and it["kind"] == "block":
            _add_never_block(sd, it["source"])
            say(f"Undone: {it['source']} unblocked and put on the never-block list; "
                f"{v['key']} counts a false block and demotes at the start of the next shift.")
        elif verdict == "undo":
            say(f"Recorded: item {n} was wrong; the next shift counts it against {v['key']}.")
        else:
            say(f"Approved item {n}: {it['headline']}")
        _store(sd, v)
        return 0
    say(f"Morning review of {run}: {len(its)} item(s). Verdicts apply at the start of the next shift.")
    for it in its:
        undo = f"   undo: python run.py review --run {run} --undo {it['n']}" if it["kind"] == "block" else ""
        say(f"{it['n']:>3}. [{it.get('priority', 'block')}] {it['headline']}{undo}")
    if its:
        say(f"Approve: python run.py review --run {run} --approve N · undo: --undo N")
    return 0


def cmd_unblock(root, args, say=print):
    sd = _opt(args, "--state") or state_dir(root)
    ip = addr.canonical(args[0]) if args and not args[0].startswith("--") else None
    if not ip:
        say("usage: python run.py unblock IP   (removes the block and adds IP to the never-block list)")
        return 2
    key = "brute_force"
    run = latest_run(root)
    if run:
        for r in read_trace(run):
            if r.get("final_action") == "block" and addr.canonical(r.get("source")) == ip:
                key = r.get("key") or key
    _add_never_block(sd, ip)
    _store(sd, {"verdict": "unblock", "source": ip, "key": key})
    say(f"Unblocked {ip} and added it to the never-block list. A running shift removes its block within a "
        f"second; {key} counts a false block (the agent demotes itself) at the next shift start.")
    return 0
