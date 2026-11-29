"""`run.py agent` (process mode) and `run.py drill restart` (SPEC §16, hostile case 9).

Process mode runs the agent alone against an already running sandbox service, so a drill can kill it hard
(TerminateProcess / SIGKILL) and start it again. It always recovers: replay to the saved offset without alerting,
decided alerts from the trace, blocks read back from the service. A normal stop is the run folder's
`agent.shutdown` file (like Ctrl+C: finish, write the report, exit); it is never the kill switch.
"""
import json
import os
import subprocess
import sys
import tempfile
import time

from nightshift import config, http
from nightshift.actuator import Actuator
from nightshift.builder import Builder
from nightshift.engine import Agent, fingerprint
from nightshift.reader import Reader
from nightshift.trust import Trust


def _opt(args, name, default=None):
    if name in args:
        i = args.index(name)
        if i + 1 < len(args):
            return args[i + 1]
    return default


def cmd_agent(root, args, say=print):
    run_dir = _opt(args, "--run")
    login, admin = _opt(args, "--login"), _opt(args, "--admin")
    if not run_dir or not login or not admin:
        say("usage: python run.py agent --run DIR --login URL --admin URL [--ttl S] [--root DIR]")
        return 2
    root = _opt(args, "--root", root)
    try:
        with open(os.path.join(run_dir, "admin.token"), encoding="utf-8") as fh:
            token = fh.read().strip()
    except OSError:
        say("no admin.token in the run folder (start the sandbox service first)")
        return 2
    ttl = float(_opt(args, "--ttl", config.BLOCK_TTL_S))
    trust = Trust(os.path.join(run_dir, "trust.json"))
    agent = Agent(root, run_dir, os.path.join(run_dir, "auth.log"), trust, Actuator(admin, login, token),
                  ttl_s=ttl, on_decision=lambda r: say(f"decision {r.get('source')}: {r.get('final_action')} "
                                                       f"({r.get('refusal') or r.get('rule')})"),
                  recover=True)
    stop_file = os.path.join(run_dir, "agent.shutdown")
    try:
        os.remove(stop_file)
    except OSError:
        pass
    agent.start(0.1)
    with open(os.path.join(run_dir, "agent.ready"), "w", encoding="utf-8") as fh:
        fh.write(str(os.getpid()))
    say(f"agent on duty (PID {os.getpid()}); recovery: {(agent.recovery or {}).get('reasons', ['-'])[0]}")
    try:
        while not os.path.exists(stop_file):
            time.sleep(0.1)
    except KeyboardInterrupt:
        pass
    agent.stop()
    say("agent stopped normally")
    return 0


# ---------- the restart drill
def _spawn(root, run_dir, portal, ttl, log):
    try:
        os.remove(os.path.join(run_dir, "agent.ready"))
    except OSError:
        pass
    cmd = [sys.executable, os.path.join(root, "run.py"), "agent", "--root", run_dir, "--run", run_dir,
           "--login", portal.login_url, "--admin", portal.admin_url, "--ttl", str(ttl)]
    p = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, cwd=root)
    t0 = time.monotonic()
    while not os.path.exists(os.path.join(run_dir, "agent.ready")) and time.monotonic() - t0 < 20:
        if p.poll() is not None:
            break
        time.sleep(0.05)
    return p


def _tries(portal, ip, n, gap=0.08, user="admin"):
    codes = []
    for i in range(n):
        codes.append(http.login(portal.login_url, user, f"guess{i:03d}x", ip, "python-requests/2.32"))
        time.sleep(gap)
    return codes


def _wait(pred, timeout):
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout:
        if pred():
            return True
        time.sleep(0.05)
    return pred()


def _records(run_dir):
    out = []
    with open(os.path.join(run_dir, "trace.jsonl"), encoding="utf-8", errors="replace") as fh:
        for line in fh:
            try:
                out.append(json.loads(line))
            except ValueError:
                pass
    return out


def reference_fps(log_path):
    """What an uninterrupted agent would have alerted on, from the same final log (deterministic builder)."""
    reader, builder = Reader(os.path.basename(log_path)), Builder()
    from nightshift.fileio import read_bounded_lines
    fps = []
    with open(log_path, "rb") as fh:
        for text, off, flags in read_bounded_lines(fh):
            for rec in reader.feed(text, off, flags):
                for a in builder.ingest(rec):
                    fps.append(fingerprint(a))
    return fps


def drill_restart(root, say=print):
    """Kill the agent process hard mid-attack, restart it: 0 lost, 0 duplicates, blocks not re-applied, the
    attacker still blocked. Runs in its own temp folder; nothing touches the project's state."""
    from sim.portal import Portal
    tmp = tempfile.mkdtemp(prefix="ns-drill-restart-")
    run_dir = os.path.join(tmp, "run")
    portal = Portal(run_dir, login_port=0, admin_port=0).start()
    adds = {}
    orig_add = portal.blocks.add

    def counting_add(ip, ttl, reason):
        adds[ip] = adds.get(ip, 0) + 1
        return orig_add(ip, ttl, reason)
    portal.blocks.add = counting_add
    t = Trust(os.path.join(run_dir, "trust.json"))            # brute force promoted, with the record to back it
    k = t._k("brute_force")
    k.promoted, k.recs, k.correct = True, config.PROMOTE_MIN_RECS, config.PROMOTE_MIN_RECS
    t.save()
    ttl = 120
    A, B, C = "203.0.113.61", "203.0.113.62", "203.0.113.63"
    ev = []
    log = open(os.path.join(tmp, "agent-output.txt"), "w", encoding="utf-8")
    p1 = p2 = None
    try:
        p1 = _spawn(root, run_dir, portal, ttl, log)
        _tries(portal, A, 12)
        blocked_a = _wait(lambda: portal.blocks.has(A), 5)
        ev.append(f"agent #1 (PID {p1.pid}) blocked attacker A: {blocked_a}")
        codes_b = _tries(portal, B, 10)                         # B crosses the threshold on its 10th try...
        p1.kill()                                               # ...and the agent is killed hard right then
        p1.wait(10)
        ev.append(f"agent #1 killed hard right after B's 10th failure (exit {p1.returncode}); B so far {codes_b.count(401)}×401")
        codes_b += _tries(portal, B, 4)                         # traffic continues while nobody is on duty
        _tries(portal, C, 12)
        ev.append("while the agent was dead: B 4 more tries, new attacker C 12 tries")
        p2 = _spawn(root, run_dir, portal, ttl, log)
        ok_bc = _wait(lambda: portal.blocks.has(B) and portal.blocks.has(C), 8)
        still_a = http.login(portal.login_url, "admin", "again", A, "python-requests/2.32")
        ev.append(f"agent #2 (PID {p2.pid}) on duty: B and C blocked {ok_bc}; A tries again → {still_a}")
        with open(os.path.join(run_dir, "agent.shutdown"), "w") as fh:
            fh.write("drill done")
        p2.wait(30)
    finally:
        for p in (p1, p2):
            if p is not None and p.poll() is None:
                p.kill()
        log.close()
        portal.stop()
    recs = _records(run_dir)
    got = [r["fp"] for r in recs if r.get("fp")]
    expected = reference_fps(os.path.join(run_dir, "auth.log"))
    lost = sorted(set(expected) - set(got))
    dups = sorted({f for f in got if got.count(f) > 1})
    block_calls = {}
    for r in recs:
        for c in r.get("tool_calls") or []:
            if c.get("tool") == "admin.block":
                ip = (c.get("request") or {}).get("ip")
                block_calls[ip] = block_calls.get(ip, 0) + 1
    recovery = [r for r in recs if r.get("type") == "recovery"]
    reapplied = {ip: n for ip, n in adds.items() if n > 1}
    checks = [
        ("recovered (replayed to the saved offset, blocks read back)",
         bool(recovery) and A in recovery[-1].get("blocks_read_back", [])),
        (f"0 lost ({len(expected)} alerts expected from the final log, {len(set(got))} decided)", not lost),
        ("0 duplicates", not dups),
        (f"blocks not re-applied (service saw {adds})", not reapplied and block_calls.get(A) == 1),
        ("attacker A still blocked after the restart", still_a == 403),
        ("B (crossed at the crash) and C (while dead) blocked, once each on the service",
         ok_bc and adds.get(B) == 1 and adds.get(C) == 1 and block_calls.get(C) == 1
         and (block_calls.get(B) == 1 or B in recovery[-1].get("orphan_blocks", []))),
    ]
    ok = all(v for _, v in checks)
    for line in ev:
        say("  " + line)
    if recovery:
        say("  trace: " + recovery[-1]["reasons"][0])
    for name, v in checks:
        say(f"  {'ok ' if v else 'BAD'} {name}")
    if lost:
        say(f"  lost: {lost[:5]}")
    if dups:
        say(f"  duplicates: {dups[:5]}")
    say(f"drill restart: {'PASS' if ok else 'FAIL'} (folder {tmp})")
    return ok, {"lost": len(lost), "duplicates": len(dups), "reapplied": len(reapplied), "folder": tmp,
                "expected": len(expected)}


from nightshift import drills as _d  # noqa: E402

DRILLS = {"ai_down": _d.drill_ai_down, "ai_garbage": _d.drill_ai_garbage, "ai_slow": _d.drill_ai_slow,
          "ai_gullible": _d.drill_ai_gullible, "malformed": _d.drill_malformed, "burst": _d.drill_burst,
          "restart": drill_restart, "corrupt_state": _d.drill_corrupt_state, "kill_switch": _d.drill_kill_switch,
          "dead_man": _d.drill_dead_man, "admin_outage": _d.drill_admin_outage, "budget": _d.drill_budget,
          "clock_skew": _d.drill_clock_skew, "disk_full": _d.drill_disk_full, "noise_flood": _d.drill_noise_flood}


def run_all(root, say=print):
    """Every drill in turn. Returns (all passed, [(name, ok, seconds)])."""
    rows = []
    for name, fn in DRILLS.items():
        say(f"--- drill {name}")
        t0 = time.monotonic()
        try:
            ok, _ = fn(root, say)
        except Exception as e:  # noqa: BLE001 - one broken drill is a FAIL, never a crash of the rest
            say(f"drill {name}: FAIL (crashed: {type(e).__name__}: {e})")
            ok = False
        rows.append((name, ok, round(time.monotonic() - t0, 1)))
    n = sum(1 for _, ok, _ in rows if ok)
    say(f"drill all: {n}/{len(rows)} PASS" + ("" if n == len(rows) else " · FAIL: " + ", ".join(
        name for name, ok, _ in rows if not ok)) + f" ({sum(s for *_, s in rows):.0f} s)")
    return n == len(rows), rows


def cmd_drill(root, args, say=print):
    name = args[0] if args else ""
    if name == "all":
        ok, _ = run_all(root, say)
        return 0 if ok else 1
    if name not in DRILLS:
        say(f"usage: python run.py drill {'|'.join(DRILLS)}|all")
        return 2
    try:
        ok, _ = DRILLS[name](root, say)
    except Exception as e:  # noqa: BLE001
        say(f"drill {name}: FAIL (crashed: {type(e).__name__}: {e})")
        ok = False
    return 0 if ok else 1
