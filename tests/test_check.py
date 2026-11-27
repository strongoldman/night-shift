import os
import sys
import tempfile
import unittest

from nightshift import check

# Fake keys are built at run time from pieces, so no file ever holds a full fake key (D24).
FAKE_OR = "sk" + "-or-" + "v1-" + "a1b2c3d4" * 4
FAKE_ANT = "sk" + "-ant-" + "Z9" * 15
FAKE_BEARER = "Bear" + "er " + "tok_" + "x7" * 12


class SecretScanTest(unittest.TestCase):
    def test_fake_keys_are_found(self):
        for fake in (FAKE_OR, FAKE_ANT, FAKE_BEARER):
            self.assertTrue(check.find_secrets(f"value = {fake}\n"), fake[:6])

    def test_bare_mentions_are_fine(self):
        self.assertEqual(check.find_secrets("keys start with `sk-or-` or `sk-ant-`; send a Bearer token"), [])

    def test_check_fails_on_planted_key_and_passes_without(self):
        with tempfile.TemporaryDirectory() as d:
            for req in check.REQUIRED:
                p = os.path.join(d, req)
                if "." in os.path.basename(req) or req in ("LICENSE",):
                    os.makedirs(os.path.dirname(p) or d, exist_ok=True)
                    open(p, "w").close()
                else:
                    os.makedirs(p, exist_ok=True)
            devnull = open(os.devnull, "w")
            old, sys.stdout = sys.stdout, devnull
            try:
                self.assertEqual(check.run_check(d), 0)
                with open(os.path.join(d, "src", "nightshift", "leak.py"), "w") as fh:
                    fh.write(f"KEY = '{FAKE_OR}'\n")
                self.assertEqual(check.run_check(d), 1)
            finally:
                sys.stdout = old
                devnull.close()
