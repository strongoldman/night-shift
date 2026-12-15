"""The trace is hash-chained: editing, removing or reordering a record is detected."""
import os
import tempfile
import unittest

from nightshift import trace


class ChainTest(unittest.TestCase):
    def write(self, path, n, start=0):
        t = trace.Trace(path)
        for i in range(n):
            t.write({"type": "x", "i": start + i, "reasons": ["a → b"]})
        t.close()

    def test_intact_and_restart_continues(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "trace.jsonl")
            self.write(p, 3)
            self.write(p, 2, 3)              # a restarted agent continues the chain
            self.assertEqual(trace.verify(p), (True, 5, None))

    def test_tampering_found(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "trace.jsonl")
            self.write(p, 4)
            with open(p, encoding="utf-8") as fh:
                lines = fh.readlines()
            for bad in ([lines[0], lines[1].replace('"i":1', '"i":9'), *lines[2:]],   # edited
                        [lines[0], *lines[2:]],                                      # removed
                        [lines[1], lines[0], *lines[2:]]):                           # reordered
                with open(p, "w", encoding="utf-8") as fh:
                    fh.writelines(bad)
                ok, _, why = trace.verify(p)
                self.assertFalse(ok)
                self.assertTrue(why)
