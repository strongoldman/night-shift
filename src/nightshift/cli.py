"""Command dispatch for run.py."""
import os
import sys
import unittest

USAGE = """usage: python run.py <command>   (python3 on macOS / Linux)

commands:
  test     run the unit tests
  check    required files present, no secrets in tracked or staged files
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


COMMANDS = {"test": cmd_test, "check": cmd_check}


def main(argv, root):
    if not argv or argv[0] not in COMMANDS:
        print(USAGE)
        return 0 if not argv else 2
    return COMMANDS[argv[0]](root, argv[1:])
