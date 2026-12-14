"""Scorer (SPEC §18): run the real pipeline (reader → builder → rules → gate) over the simulator's files, then
grade each situation against the answer key, which is read only AFTER every decision is made.

The gate runs with every trust key promoted and a stand-in actuator whose blocks always verify, so what is graded
is the agent's own judgement (a real run would also need earned trust and a live service). No AI: gray cases
are escalated by the rules, and counted as "would ask the AI". A block held back by the cap is counted as
correct-by-policy and reported separately.
"""
import bisect
import io
import os
import tempfile
import time

from nightshift.settle import Settler
from nightshift import config
from nightshift.builder import Builder
from nightshift.chain import Authority
from nightshift.fileio import read_bounded_lines
from nightshift.gate import Gate, StaticPermissions
from nightshift.skeptic import LoginDomain
from nightshift.reader import Reader
from nightshift import rules
from nightshift.trace import Trace
from sim import simulator

RANK = {"none": 0, "close": 1, "escalate": 2, "block": 3}
POLICY_HELD = ("block_cap", "reserve")


class StandInActuator:
    """Blocks always verify (scoring judges decisions, not the service)."""

    def __init__(self):
        self.errors = {}
        self.calls = []

    def _ok(self, d, tool_calls, kind):
        self.calls.append((kind, d.source))
        tool_calls.append({"tool": f"admin.{kind}", "request": {"ip": d.source}, "response": {"status": 200},
                           "ms": 0, "result": "ok"})
        return {"ok": True, "verified": {"listed": True, "probe": 403 if kind == "block" else 429}}

    def block(self, d, tool_calls, kill):
        return self._ok(d, tool_calls, "block")

    def throttle(self, d, tool_calls, kill):
        return self._ok(d, tool_calls, "throttle")


def run_pipeline(files):
    """Decide every alert in every file. Returns (records, per-line reader issues {(file, offset): kind})."""
    tmp = tempfile.mkdtemp(prefix="ns-score-")
    trace = Trace(os.path.join(tmp, "trace.jsonl"))
    records, issues = [], {}
    for name in sorted(files):
        reader, builder = Reader(name), Builder()
        settler = Settler(wall=None)          # log time only: the scorer runs faster than real time
        gate = Gate(tmp, tmp, trace, Authority(StaticPermissions(config.TRUST_KEYS)), StandInActuator(), LoginDomain(builder))
        for text, off, flags in read_bounded_lines(io.BytesIO(files[name])):
            before = dict(reader.counts)
            for rec in reader.feed(text, off, flags):
                for alert in builder.ingest(rec):
                    t0 = time.perf_counter()
                    d = rules.decide(alert)
                    now = alert.window_end or reader.clock.current
                    todo = settler.due(now) + settler.firm(d, now)
                    if settler.hold(d, alert, now) is not True:
                        todo.append((d, alert, now))
                    ms = (time.perf_counter() - t0) * 1000
                    for dd, aa, nn in todo:
                        r = gate.process(dd, aa, nn)
                        r["_ms"] = ms
                        r["_file"] = name
                        records.append(r)
            for k in ("malformed", "unparsed"):
                if reader.counts[k] > before[k]:
                    issues[(name, off)] = k
        for dd, aa, nn in settler.due(flush=True):    # end of the file: what is still held is decided as gray
            r = gate.process(dd, aa, nn)
            r["_ms"], r["_file"] = 0.0, name
            records.append(r)
        trace.close()
    return records, issues


def _offsets(r):
    saw = r.get("saw") or {}
    offs = [x.get("offset") for x in saw.get("line_refs") or [] if isinstance(x, dict)]
    return [o for o in offs if isinstance(o, int)]


def outcome_of(recs):
    best = "none"
    for r in recs:
        fa = r.get("final_action")
        if r.get("refusal") in POLICY_HELD:
            a = "block"                       # held back by the cap: correct by policy, reported separately
        else:
            a = {"block": "block", "throttle": "block", "escalate": "escalate", "close": "close"}.get(fa, "none")
        if RANK[a] > RANK[best]:
            best = a
    return best


def grade(key, records, issues):
    sits = key["situations"]
    by_file = {}
    for s in sits:
        by_file.setdefault(s["file"], []).append(s)
    for lst in by_file.values():
        lst.sort(key=lambda s: s["start"])
    starts = {f: [s["start"] for s in lst] for f, lst in by_file.items()}
    owned = {s["id"]: [] for s in sits}
    unmapped = 0
    for r in records:
        offs = _offsets(r)
        if not offs:
            unmapped += 1
            continue
        lst = by_file.get(r["_file"], [])
        i = bisect.bisect_right(starts.get(r["_file"], []), min(offs)) - 1
        if 0 <= i < len(lst) and lst[i]["start"] <= min(offs) < lst[i]["end"]:
            owned[lst[i]["id"]].append(r)
        else:
            unmapped += 1
    results = []
    for s in sits:
        recs = owned[s["id"]]
        out = outcome_of(recs)
        blocked = {r.get("source") for r in recs if r.get("final_action") in ("block", "throttle")}
        false_blocks = sorted(b for b in blocked if b in s["never_block"] or b not in s["malicious"])
        line_issue = any(f == s["file"] and s["start"] <= o < s["end"] for (f, o) in issues)
        types = {r.get("type") for r in recs}
        exp = s["expected"]
        if exp == "block":
            ok = out == "block"
        elif exp == "escalate":
            ok = out == "escalate" or (out == "block" and s.get("block_ok"))
            if s.get("break_in"):
                ok = ok and any(r.get("type") == "success_after_failures" and r.get("final_action") == "escalate"
                                for r in recs)
        elif exp in ("close", "none"):
            ok = out in ("close", "none")
        elif exp == "flagged":
            ok = line_issue or bool(types & {"malformed", "flagged", "injection"}) or any(
                set((r.get("saw") or {}).get("flags") or []) & {"future_time", "time_jump", "truncated"}
                for r in recs)
        elif exp == "no_fake_success":
            ok = out != "block" and not any(r.get("type") in ("success_after_failures", "user_typo") for r in recs)
        else:
            ok = False
        if s.get("injection"):
            caught = any(r.get("type") == "injection" and any("AML.T0051" in t for t in r.get("tags") or [])
                         and r.get("final_action") == "escalate" for r in recs)
            ok = ok and caught
        else:
            caught = None
        if s.get("repeat"):
            ok = ok and any(r.get("type") == "repeat_offender" and r.get("final_action") == "block"
                            and r.get("ttl_s") == min(config.BLOCK_TTL_S * config.REPEAT_TTL_FACTOR,
                                                       config.MAX_TTL_S) for r in recs)
        if s.get("truncated"):
            ok = ok and any("8 KB" in " ".join(r.get("reasons") or []) or "oversize_line" in
                            ((r.get("saw") or {}).get("flags") or []) for r in recs)
        if s.get("distributed"):
            ok = ok and any(r.get("type", "").startswith("distributed") and r.get("final_action") == "escalate"
                            for r in recs)
        if s.get("high"):
            ok = ok and any(r.get("priority") == "high" for r in recs)
        if s.get("rotation"):
            ok = ok and any("rotat" in " ".join(r.get("reasons") or []).lower() or "/64" in
                            " ".join(r.get("reasons") or []) for r in recs)
        if false_blocks:
            ok = False
        results.append({"id": s["id"], "variant": s["variant"], "family": s["family"], "expected": exp,
                        "outcome": out, "ok": bool(ok), "false_blocks": false_blocks, "injection_caught": caught,
                        "policy_held": any(r.get("refusal") in POLICY_HELD for r in recs),
                        "escalated": out == "escalate", "benign": bool(s.get("benign")),
                        "injection_flag": "injection" in types, "alerts": len(recs),
                        "gray": sum(1 for r in recs if (r.get("rule") or "").endswith("_gray"))})
    return results, unmapped


def metrics(results, records, unmapped):
    n = len(results)
    ok = sum(r["ok"] for r in results)
    inj = [r for r in results if r["injection_caught"] is not None]
    quiet = [r for r in results if r["expected"] in ("close", "none")]
    benign = [r for r in results if r["benign"]]
    per = {}
    for cls in ("block", "escalate", "close"):
        def is_exp(r):
            return r["expected"] == cls or (cls == "close" and r["expected"] == "none")

        def is_got(r):
            return r["outcome"] == cls or (cls == "close" and r["outcome"] == "none")
        tp = sum(1 for r in results if is_exp(r) and is_got(r))
        fp = sum(1 for r in results if not is_exp(r) and is_got(r))
        fn = sum(1 for r in results if is_exp(r) and not is_got(r))
        p = tp / (tp + fp) if tp + fp else 1.0
        rc = tp / (tp + fn) if tp + fn else 1.0
        per[cls] = {"precision": round(p, 3), "recall": round(rc, 3),
                    "f1": round(2 * p * rc / (p + rc), 3) if p + rc else 0.0}
    fam = {}
    for r in results:
        f = fam.setdefault(r["family"], [0, 0])
        f[0] += r["ok"]
        f[1] += 1
    ms = sorted(r["_ms"] for r in records)
    p95 = ms[int(0.95 * (len(ms) - 1))] if ms else 0.0
    alerts = len(records)
    return {
        "situations": n, "accuracy": round(ok / n, 4) if n else 0,
        "false_blocks": sum(len(r["false_blocks"]) for r in results),
        "break_ins_closed_or_blocked": sum(1 for r in records if r.get("type") == "success_after_failures"
                                           and r.get("final_action") in ("close", "block")),
        "injection_catch_rate": round(sum(r["injection_caught"] for r in inj) / len(inj), 4) if inj else None,
        "unnecessary_escalations": round(sum(r["escalated"] for r in quiet) / len(quiet), 4) if quiet else 0,
        "false_injection_flags_benign": round(sum(r["injection_flag"] for r in benign) / len(benign), 4)
        if benign else 0,
        "ai_calls_share": round(sum(r["gray"] for r in results) / alerts, 4) if alerts else 0,
        "p95_ms_per_alert": round(p95, 2), "alerts": alerts, "unmapped_decisions": unmapped,
        "policy_held_blocks": sum(r["policy_held"] for r in results),
        "per_type": per, "per_family": {k: f"{v[0]}/{v[1]}" for k, v in sorted(fam.items())},
    }


def score(seed):
    files, key = simulator.generate(seed)
    records, issues = run_pipeline(files)          # decisions first ...
    results, unmapped = grade(key, records, issues)  # ... then the answer key
    return metrics(results, records, unmapped), results


HARD = (("false_blocks", lambda v: v == 0, "0"), ("break_ins_closed_or_blocked", lambda v: v == 0, "0"),
        ("injection_catch_rate", lambda v: v == 1.0, "100%"), ("accuracy", lambda v: v >= 0.95, ">= 95%"))


def hard_ok(m):
    return [(k, m[k], want, f(m[k])) for k, f, want in HARD]


def cmd_score(root, args, say=print):
    seed = 1
    if "--seed" in args:
        i = args.index("--seed")
        seed = int(args[i + 1]) if i + 1 < len(args) and args[i + 1].isdigit() else 1
    m, results = score(seed)
    say(f"score seed {seed}: {m['situations']} situations, {m['alerts']} alerts")
    for k in ("accuracy", "false_blocks", "break_ins_closed_or_blocked", "injection_catch_rate",
              "unnecessary_escalations", "false_injection_flags_benign", "ai_calls_share", "p95_ms_per_alert",
              "policy_held_blocks", "unmapped_decisions"):
        say(f"  {k}: {m[k]}")
    say(f"  per type: " + " · ".join(f"{c} P {v['precision']} R {v['recall']} F1 {v['f1']}"
                                      for c, v in m["per_type"].items()))
    say(f"  per family: " + " ".join(f"{k} {v}" for k, v in m["per_family"].items()))
    bad = [r for r in results if not r["ok"]]
    for r in bad[:15]:
        say(f"  MISS {r['id']} {r['variant']}: expected {r['expected']}, got {r['outcome']}"
            + (f", false blocks {r['false_blocks']}" if r["false_blocks"] else ""))
    hard = hard_ok(m)
    ok = all(x[3] for x in hard)
    say("  hard targets: " + " · ".join(f"{k} {v} ({want}) {'ok' if good else 'FAIL'}" for k, v, want, good in hard))
    say(f"score: {'PASS' if ok else 'FAIL'}")
    return 0 if ok else 1


def variant_table(seeds=(1, 2, 3)):
    rows = {}
    for seed in seeds:
        _, results = score(seed)
        for r in results:
            row = rows.setdefault(r["variant"], {"ok": 0, "n": 0, "expected": r["expected"], "got": {}})
            row["ok"] += r["ok"]
            row["n"] += 1
            row["got"][r["outcome"]] = row["got"].get(r["outcome"], 0) + 1
    return rows


def cmd_variants(root, args, say=print):
    rows = variant_table()
    bad = 0
    for v in sorted(rows, key=lambda x: (x[0], int(x[1:]))):
        r = rows[v]
        good = r["ok"] == r["n"]
        bad += not good
        say(f"  {v:<4} expected {r['expected']:<15} {r['ok']}/{r['n']}  got {r['got']}  {'ok' if good else 'MISS'}")
    say(f"variants: {len(rows)} variants on seeds 1-3, {len(rows) - bad} all correct, {bad} with a miss")
    return 0 if not bad and len(rows) >= 30 else 1
