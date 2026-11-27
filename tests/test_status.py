import json
import os
import tempfile
import time
import unittest
import urllib.request

from nightshift.demo import run_quick
from nightshift.status import render

_OPEN = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def fetch(url):
    with _OPEN.open(url, timeout=3) as r:
        return r.read().decode("utf-8")


class StatusPageTest(unittest.TestCase):
    def test_demo_page_heartbeat_block_and_halted(self):
        seen = {}

        def during(url, run_dir):
            time.sleep(1.2)
            seen["page"] = fetch(url)
            seen["json"] = json.loads(fetch(url + "/status.json"))
            with open(os.path.join(run_dir, "STOP"), "w") as fh:
                fh.write("scheduled kill-switch test")
            time.sleep(1.3)
            seen["halted"] = fetch(url)

        with tempfile.TemporaryDirectory() as root:
            rd = os.path.join(root, "out", "r")
            os.makedirs(rd)
            run_quick(root, run_dir=rd, login_port=0, admin_port=0, status_port=0, say=lambda *a: None,
                      during=during)
            self.assertTrue(os.path.exists(os.path.join(rd, "status.json")))
        st = seen["json"]
        self.assertLess(st["heartbeat_age_s"], 3)
        self.assertEqual(st["blocks"][0]["ip"], "203.0.113.140")
        self.assertIn("expires_in_s", st["blocks"][0])
        self.assertIn("heartbeat", seen["page"])
        self.assertIn("203.0.113.140: blocked, expires in", seen["page"])
        self.assertIn("ALLOWED TO ACT", seen["page"])
        self.assertIn("http-equiv='refresh' content='1'", seen["page"])
        self.assertIn("HALTED", seen["halted"])
        self.assertNotIn("HALTED", seen["page"])

    def test_script_user_shown_as_text(self):
        page = render({"story": "x", "last_decisions": ["waiting for your review: user <script>alert(1)</script>"],
                       "trust": [{"label": "<script>", "state": "only recommending"}], "halted": True,
                       "halt_reason": "<script>bad()</script>"})
        self.assertNotIn("<script>", page)
        self.assertIn("&lt;script&gt;", page)
