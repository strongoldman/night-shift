import io
import os
import subprocess
import sys
import tempfile
import threading
import unittest

from nightshift import addr, config, fileio

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class AddrTest(unittest.TestCase):
    def test_mapped_protected(self):
        self.assertTrue(addr.is_protected("::ffff:192.0.2.5"))
        self.assertTrue(addr.is_protected("[::ffff:192.0.2.5]"))
        self.assertTrue(addr.is_protected("::1"))
        self.assertFalse(addr.is_protected("203.0.113.140"))

    def test_canonical_forms(self):
        self.assertEqual(addr.canonical("::FFFF:192.0.2.5"), "192.0.2.5")
        self.assertEqual(addr.canonical("[2001:DB8::1]"), "2001:db8::1")
        self.assertEqual(addr.canonical("fe80::1%eth0"), "fe80::1")
        self.assertIsNone(addr.canonical("not-an-ip"))
        self.assertIsNone(addr.canonical(None))
        self.assertEqual(addr.prefix64("2001:db8:1:2:3::9"), "2001:db8:1:2::/64")
        self.assertIsNone(addr.prefix64("203.0.113.5"))

    def test_shared(self):
        self.assertTrue(addr.is_shared("::ffff:198.51.100.7"))
        self.assertTrue(addr.is_shared("192.0.2.50"))
        self.assertFalse(addr.is_shared("203.0.113.140"))


class FileTest(unittest.TestCase):
    def test_atomic_write_with_reader_open(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "status.json")
            fileio.atomic_write(p, "one")
            fh = open(p, "rb")  # a reader holds the file open
            release = threading.Timer(0.3, fh.close)
            release.start()
            try:
                fileio.atomic_write(p, "two", retry_s=2.0)
            finally:
                release.join()
                if not fh.closed:
                    fh.close()
            with open(p) as fh2:
                self.assertEqual(fh2.read(), "two")

    def test_crlf_lines_clean(self):
        data = b"alpha\r\nbeta\r\n\xff\xfe bad\r\n" + b"x" * 9000 + b"\nlast"
        lines = list(fileio.read_bounded_lines(io.BytesIO(data)))
        self.assertEqual([l[0] for l in lines[:2]], ["alpha", "beta"])
        self.assertIn("undecodable", lines[2][2])
        self.assertIn("oversize_line", lines[3][2])
        self.assertEqual(len(lines[3][0]), config.LIMIT_LINE_BYTES)
        self.assertEqual(lines[4][0], "last")
        self.assertEqual(lines[4][1], len(data) - 4)

    def test_appender(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "t.jsonl")
            a = fileio.Appender(p)
            a.write_json({"x": "a\nb"})
            a.write_line("two\r\nlines")
            a.close()
            with open(p, encoding="utf-8") as fh:
                self.assertEqual(len(fh.read().splitlines()), 2)


class ConsoleTest(unittest.TestCase):
    def test_arrow_through_pipe(self):
        code = ("import sys; sys.path.insert(0, 'src'); from nightshift.console import setup_console; "
                "setup_console(); print('a \\u2192 b')")
        env = dict(os.environ, PYTHONIOENCODING="cp1252")
        out = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, env=env, timeout=30)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("→".encode("utf-8"), out.stdout)
