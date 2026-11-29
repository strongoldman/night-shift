"""Step 21: the committed real-data sample holds only documentation-range addresses and no password field."""
import gzip
import ipaddress
import json
import os
import re
import tempfile
import unittest

from nightshift import fileio

from sim import flypaper

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REAL = os.path.join(ROOT, "data", "real")
DOC = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]
IP = re.compile(r"(?<![\w.:])(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{0,4}){2,7})(?![\w.:])")


def doc_only(text):
    bad = []
    for m in IP.findall(text):
        try:
            ip = ipaddress.ip_address(m)
        except ValueError:
            continue
        if not any(ip in n for n in DOC):
            bad.append(m)
    return bad


class RealData(unittest.TestCase):
    @unittest.skipUnless(os.path.isdir(REAL), "no data/real yet")
    def test_no_real_address_and_no_password_anywhere(self):
        for name in os.listdir(REAL):
            with open(os.path.join(REAL, name), encoding="utf-8") as fh:
                text = fh.read()
            self.assertEqual(doc_only(text), [], name)
            self.assertNotIn('"password"', text.lower(), name)
            self.assertNotIn("\\users\\", text.lower(), name)          # no local paths
        with open(os.path.join(REAL, "flypaper_sample.jsonl"), encoding="utf-8") as fh:
            for line in fh:
                self.assertEqual(sorted(json.loads(line)), ["outcome", "src_ip", "ts", "user"])
        readme = fileio.read_text(os.path.join(REAL, "README.md"))
        self.assertIn(flypaper.CREDIT, readme)
        self.assertRegex(readme, r"`[0-9a-f]{64}`")

    def test_convert_drops_passwords_and_maps_addresses(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        raw = os.path.join(tmp.name, "s.jsonl.gz")
        sess = [{"src_ip": "8.8.8.8", "logins": [{"t": "2026-11-20T00:00:01Z", "username": "root",
                                                  "password": "SECRET-PW-1", "success": False}]},
                {"src_ip": "2a00:1450::1", "logins": [{"t": "2026-11-20T00:00:02Z", "username": "admin",
                                                       "password": "SECRET-PW-2", "success": True}]},
                {"src_ip": "2a00:1450::2", "logins": [{"t": 1763596803, "username": "admin", "password": "x",
                                                       "success": False}]}]
        with gzip.open(raw, "wt", encoding="utf-8") as fh:
            fh.write("\n".join(json.dumps(s) for s in sess) + "\nnot json\n" + os.urandom(1500).hex() + "\n")
        self.assertTrue(flypaper.check_raw(raw)[0])
        out = os.path.join(tmp.name, "real")
        s = flypaper.convert([raw], out)
        self.assertEqual(s["kept"], 3)
        text = fileio.read_text(os.path.join(out, "flypaper_sample.jsonl"))
        self.assertNotIn("SECRET-PW", text)
        self.assertEqual(doc_only(text), [])
        rows = [json.loads(x) for x in text.splitlines()]
        v6 = [r["src_ip"] for r in rows if ":" in r["src_ip"]]
        self.assertEqual(len({ipaddress.ip_network(a + "/64", strict=False) for a in v6}), 1)   # /64 kept together

    def test_lfs_placeholder_rejected(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        p = os.path.join(tmp.name, "x.jsonl.gz")
        with open(p, "w", encoding="utf-8") as fh:
            fh.write("version https://git-lfs.github.com/spec/v1\noid sha256:abc\nsize 9\n")
        self.assertFalse(flypaper.check_raw(p)[0])


if __name__ == "__main__":
    unittest.main()
