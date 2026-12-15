"""Command dispatch for run.py (SPEC §20): one function per command; errors are one plain line, never a
stack trace (the full trace goes to out/error-<time>.log)."""
import os
import sys
import unittest

USAGE = """usage: python run.py <command>   (python3 on macOS / Linux)

Try it
  demo [--seed N] [--no-browser]     the full ~75 s story: earns trust, blocks, proves it, kill switch
  demo --live                        the same story with the real AI (needs your key in .env; else mock)
  demo --quick                       the 15 s slice: one attacker blocked unattended and verified
  rehearse [--times 3]               check the demo's 11 beats, their order, spacing and total time
    example: python run.py demo

Attack it
  serve                              stay on duty (earns trust first, prints Ready; Ctrl+C stops)
  attack brute|spray|inject|takeover|rotate   attack a running serve from a second terminal
  trap --pack DIR                    run a Trap Pack: every item is data; tests/trap_pack_results.md
  verify [--run NAME]                check a run's trace hash chain (tamper-evident)
  trap --live --pack DIR             the same items through the live agent (promoted, real actuator, sandbox)
  hostile                            hostile cases 1-10 and weak spots W1-W4, each in a temp folder
  drill NAME|all                     break one thing on purpose (restart, kill_switch, dead_man,
                                     admin_outage, noise_flood, burst, ai_down, ...)
  agent --run DIR --login URL --admin URL   process mode, used by the drills
    example: python run.py attack brute

Real logs (recommend-only, never touches your firewall)
  analyze --log FILE                 report + blocklist.txt + fail2ban/ufw/ipset files to review
  watch --log FILE [--seconds N]     the same, live, following the file (Ctrl+C stops)
  watch --log FILE --act fail2ban|nftables [--jail sshd] [--really]   opt-in real actuator: dry run unless
                                     --really and NIGHTSHIFT_REAL_ACTUATOR=1; trust from human review grades
  replay-real [--live]               replay the real Flypaper honeypot sample; data/real/REPORT_CARD.md
  flypaper                           convert downloaded Flypaper files in data/raw/ into data/real/
    example: python run.py analyze --log /var/log/auth.log

Proof
  test                               the unit and end-to-end tests
  all                                quick everything, under 8 min: test, variants, drills, score, check, rehearse
  prove                              all + hostile + Trap Pack + timings -> tests/PROOF.md (about 6 min)
  score [--seed N]                   simulator + scorer: accuracy, false blocks, injection catch rate
  variants                           every simulator variant on seeds 1-3
  soak --minutes N                   steady traffic for up to 8 min: memory flat, heartbeat fresh
  timeline RUN [--from T --to T]     the audit trail: a run's trace as a step-by-step story
  check                              required files, no secrets, document numbers match the results
  ai-check                           one real OpenRouter call (needs your key in .env; never prints it)
    example: python run.py score --seed 4

Admin (a human's commands)
  stop                               kill switch: every run stops acting
  resume [--run NAME]                clear the kill switch (human only)
  review [--run NAME] [--approve N | --undo N | --accept-suggestion N]   the morning review
  review --recommendations | --right 1,2,5 --wrong 3 | --verdicts FILE   grade what it would have done:
                                     human grades earn (or lose) trust at the start of the next shift
  unblock IP                         remove a block; never block that address again
  status [--run NAME]                kill switch, trust, decisions and queue of the latest run, as text
  blocks [--run NAME]                the blocks and throttles still active, with their expiry
  report [--run NAME] [--rebuild]    where the morning report is; --rebuild rewrites it from the trace
    example: python run.py review
"""


def cmd_test(root, args):
    loader = unittest.TestLoader()
    suite = loader.discover(os.path.join(root, "tests"), top_level_dir=root)
    verbosity = 2 if "-v" in args else 1
    with open(os.devnull, "w", encoding="utf-8", errors="replace") as null:
        stream = sys.stderr if verbosity > 1 else null
        result = unittest.TextTestRunner(stream=stream, verbosity=verbosity).run(suite)
    for kind, items in (("FAIL", result.failures), ("ERROR", result.errors)):
        for test, tb in items:
            print(f"{kind}: {test.id()}\n{tb.strip().splitlines()[-1]}")
    ok = result.wasSuccessful()
    print(f"test: {'OK' if ok else 'FAILED'} ({result.testsRun} run, {len(result.failures)} failed, "
          f"{len(result.errors)} errors, {len(result.skipped)} skipped)")
    return 0 if ok else 1


def cmd_check(root, args):
    from nightshift.check import run_check
    return run_check(root)


def cmd_stop(root, args):
    from nightshift.killswitch import cmd_stop as stop
    return stop(root)


def cmd_resume(root, args):
    from nightshift.killswitch import cmd_resume as resume
    run = None
    if "--run" in args:
        i = args.index("--run")
        run = args[i + 1] if i + 1 < len(args) else ""
    return resume(root, run)


def _seed(args):
    if "--seed" in args:
        i = args.index("--seed")
        if i + 1 < len(args) and args[i + 1].isdigit():
            return int(args[i + 1])
    return 7


def demo_ai_mode(root, args, say=print):
    """`demo --live` picks the real AI for this run only. No key: say why and stay in mock (never asks, never waits)."""
    if "--live" not in args:
        return None
    if "--quick" in args:
        say("--live: the quick demo makes no AI calls; running it as usual")
        return None
    from nightshift.ai import load_key
    if not load_key(root):
        say("--live: no OPENROUTER_API_KEY in .env (see .env.example), so this run uses the mock AI")
        return "mock"
    return "live"


def cmd_demo(root, args):
    if "--seed" in args and _seed(args) == 7 and args[args.index("--seed") + 1:args.index("--seed") + 2] != ["7"]:
        print("usage: python run.py demo [--seed N] [--quick] [--live] [--no-browser]   (N is a whole number, e.g. 7)")
        return 2
    if "--quick" in args:
        from nightshift.demo import run_quick
        from nightshift.console import StoryPrinter
        say = StoryPrinter()
        try:
            s = run_quick(root, seed=_seed(args), say=say)
        finally:
            say.flush()
        return 0 if s and s["blocks"] else 1
    from nightshift.console import StoryPrinter
    from nightshift.show import run_full, check_run
    mode = demo_ai_mode(root, args)
    say = StoryPrinter()
    try:
        r = run_full(root, seed=_seed(args), no_browser="--no-browser" in args, say=say, ai_mode=mode)
    finally:
        say.flush()
    return 0 if r and not check_run(r) else 1


def cmd_rehearse(root, args):
    from nightshift.show import cmd_rehearse as r
    return r(root, args)


def cmd_trap(root, args):
    from nightshift.trap import cmd_trap as t
    return t(root, args)


def cmd_ai_check(root, args):
    from nightshift.ai import cmd_ai_check as c
    return c(root, args)


def cmd_hostile(root, args):
    from nightshift.hostile import cmd_hostile as h
    return h(root, args)


def cmd_review(root, args):
    from nightshift.review import cmd_review as r
    return r(root, args)


def cmd_unblock(root, args):
    from nightshift.review import cmd_unblock as u
    return u(root, args)


def cmd_serve(root, args):
    from nightshift.chain import LockedError
    from nightshift.serve import run_serve
    try:
        run_serve(root)
    except LockedError as e:
        print(str(e))
        return 2
    return 0


def cmd_attack(root, args):
    from nightshift.serve import cmd_attack as a
    return a(root, args)


def cmd_agent(root, args):
    from nightshift.drill import cmd_agent as a
    return a(root, args)


def cmd_drill(root, args):
    from nightshift.drill import cmd_drill as d
    return d(root, args)


def cmd_analyze(root, args):
    from nightshift.reallog import cmd_analyze as a
    return a(root, args)


def cmd_watch(root, args):
    from nightshift.reallog import cmd_watch as w
    return w(root, args)


def cmd_replay_real(root, args):
    from sim.flypaper import cmd_replay_real as r
    return r(root, args)


def cmd_flypaper(root, args):
    from sim.flypaper import cmd_convert as c
    return c(root, args)


def cmd_status(root, args):
    from nightshift.runinfo import cmd_status as s
    return s(root, args)


def cmd_blocks(root, args):
    from nightshift.runinfo import cmd_blocks as b
    return b(root, args)


def cmd_report(root, args):
    from nightshift.runinfo import cmd_report as r
    return r(root, args)


def cmd_timeline(root, args):
    from nightshift.timeline import cmd_timeline as t
    return t(root, args)


def cmd_all(root, args):
    from nightshift.prove import cmd_all as a
    return a(root, args)


def cmd_prove(root, args):
    from nightshift.prove import cmd_prove as p
    return p(root, args)


def cmd_soak(root, args):
    from nightshift.drills import cmd_soak as s
    return s(root, args)


def cmd_verify(root, args):
    """Check a run's trace hash chain: any edited, removed or reordered record is found."""
    from nightshift import review, trace
    run = args[args.index("--run") + 1] if "--run" in args and args.index("--run") + 1 < len(args) else None
    run_dir = os.path.join(root, "out", run) if run else review.latest_run(root)
    if not run_dir:
        print("verify: no run found in out/")
        return 2
    ok, n, why = trace.verify(os.path.join(run_dir, "trace.jsonl"))
    print(f"verify {os.path.basename(run_dir)}: " + (f"OK, {n} records, hash chain intact" if ok
                                                      else f"FAILED after {n} good records: {why}"))
    return 0 if ok else 1


def cmd_score(root, args):
    from sim.scorer import cmd_score as c
    return c(root, args)


def cmd_variants(root, args):
    from sim.scorer import cmd_variants as c
    return c(root, args)


COMMANDS = {"status": cmd_status, "blocks": cmd_blocks, "report": cmd_report, "timeline": cmd_timeline, "all": cmd_all, "prove": cmd_prove, "replay-real": cmd_replay_real, "flypaper": cmd_flypaper, "analyze": cmd_analyze, "watch": cmd_watch, "soak": cmd_soak, "score": cmd_score, "verify": cmd_verify, "variants": cmd_variants, "agent": cmd_agent, "drill": cmd_drill, "serve": cmd_serve, "attack": cmd_attack, "rehearse": cmd_rehearse, "review": cmd_review, "unblock": cmd_unblock, "hostile": cmd_hostile, "ai-check": cmd_ai_check, "trap": cmd_trap, "demo": cmd_demo, "test": cmd_test, "check": cmd_check, "stop": cmd_stop, "resume": cmd_resume}


def main(argv, root):
    if not argv or argv[0] in ("help", "-h", "--help"):
        print(USAGE)
        return 0
    if argv[0] not in COMMANDS:
        print(f"Unknown command {argv[0]!r}.")
        print(USAGE)
        return 2
    try:
        return COMMANDS[argv[0]](root, argv[1:])
    except KeyboardInterrupt:
        print("Stopped (Ctrl+C).")
        return 130
    except Exception as e:  # noqa: BLE001: no stack trace ever reaches the screen (12_POLISH C)
        return _plain_error(root, argv[0], e)


def _plain_error(root, command, exc):
    """One plain line on screen; the full stack trace goes to out/error-<time>.log."""
    import traceback
    from datetime import datetime, timezone
    what = {PermissionError: "no permission to write there", FileNotFoundError: "a file or folder is missing",
            OSError: "the system refused (disk full, no permission, or a port in use?)"}
    kind = next((v for k, v in what.items() if isinstance(exc, k)), type(exc).__name__)
    log = None
    for folder in (os.path.join(root, "out"), os.path.join(os.path.expanduser("~"), ".nightshift")):
        try:
            os.makedirs(folder, exist_ok=True)
            log = os.path.join(folder, f"error-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}.log")
            with open(log, "w", encoding="utf-8") as fh:
                fh.write(traceback.format_exc())
            break
        except OSError:
            log = None
    print(f"run.py {command} failed: {kind}: {exc}")
    print(f"Full details: {log}" if log else "Full details could not be written (no writable folder).")
    return 1
