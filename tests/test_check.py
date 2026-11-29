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


class PolishChecksTest(unittest.TestCase):
    """12_POLISH G/H/I: the three polish tools inside `check`."""

    def _repo(self, d, readme, proof, code="import os\n\nprint(os.sep)\n", toml='name = "x"\n'):
        for rel, text in {"README.md": readme, "tests/PROOF.md": proof, "src/nightshift/m.py": code,
                          ".agentware.toml": toml}.items():
            os.makedirs(os.path.dirname(os.path.join(d, rel)) or d, exist_ok=True)
            with open(os.path.join(d, rel), "w", encoding="utf-8") as fh:
                fh.write(text)

    def test_readme_number_missing_from_proof_is_reported(self):
        from nightshift import polish
        with tempfile.TemporaryDirectory() as d:
            self._repo(d, "latency 0.027 s, accuracy 100.0%\n", "| latency | 0.027 s | 100.0% |\n")
            self.assertEqual(polish.number_problems(d), [])
            self._repo(d, "latency 0.021 s\n", "| latency | 0.027 s |\n")
            self.assertEqual(len(polish.number_problems(d)), 1)

    def test_unused_import_and_unused_private_function_are_reported(self):
        from nightshift import polish
        with tempfile.TemporaryDirectory() as d:
            self._repo(d, "", "", code="import os\nimport json\n\n\ndef _never():\n    return os.sep\n")
            found = " ".join(polish.code_problems(d))
            self.assertIn("unused import json", found)
            self.assertIn("_never is never used", found)
            self.assertNotIn("import os", found)

    def test_agentware_toml_parses_with_tomllib(self):
        from nightshift import polish
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        self.assertEqual(polish.toml_problems(root), [])
        with tempfile.TemporaryDirectory() as d:
            self._repo(d, "", "", toml='name = "unterminated\n')
            self.assertTrue(polish.toml_problems(d))
