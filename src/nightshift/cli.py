"""Command dispatch for run.py."""
import os
import sys
import unittest

USAGE = """usage: python run.py <command>   (python3 on macOS / Linux)

commands:
  test     run the unit tests
  check    required files present, no secrets in tracked or staged files
  stop     kill switch: write state/STOP (every run halts its actions)
  demo --quick [--no-browser]   the phase-1 slice: an attacker is blocked unattended and verified
  trap --pack DIR   run the Trap Pack (every item is data), write tests/trap_pack_results.md
  hostile  the 10 hostile cases plus weak spots W1-W4 (cases 11-14), each in a temp folder
  ai-check one real OpenRouter call (needs the key in .env); prints mode, model, result, never the key
  review [--run NAME] [--approve N | --undo N]   morning review of a finished run (verdicts apply next shift)
  unblock IP   remove a block and add IP to the human never-block list (the key demotes itself)
  resume   human only: clear state/STOP (or --run NAME for one run's STOP)
"""


def cmd_test(root, args):
    loader = unittest.TestLoader()
    suite = loader.discover(os.path.join(root, "tests"), top_level_dir=root)
    verbosity = 2 if "-v" in args else 1
    stream = sys.stderr if verbosity > 1 else open(os.devnull, "w")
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


def cmd_demo(root, args):
    from nightshift.demo import run_quick
    s = run_quick(root)  # phase 1 never opens a browser; it prints the status URL
    return 0 if s and s["blocks"] else 1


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


COMMANDS = {"review": cmd_review, "unblock": cmd_unblock, "hostile": cmd_hostile, "ai-check": cmd_ai_check, "trap": cmd_trap, "demo": cmd_demo, "test": cmd_test, "check": cmd_check, "stop": cmd_stop, "resume": cmd_resume}


def main(argv, root):
    if not argv or argv[0] not in COMMANDS:
        print(USAGE)
        return 0 if not argv else 2
    return COMMANDS[argv[0]](root, argv[1:])
