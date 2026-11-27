import os
import tempfile
import time
import unittest

from nightshift import http
from sim.portal import Portal, escape_field


class PortalTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.p = Portal(self.tmp.name, login_port=0, admin_port=0).start()
        self.auth = {"Authorization": "Bearer " + self.p.token}

    def tearDown(self):
        self.p.stop()
        self.tmp.cleanup()

    def admin(self, method, path, body=None, auth=True):
        return http.call(method, self.p.admin_url + path, body, self.auth if auth else {})

    def log_lines(self):
        with open(self.p.log_path, "rb") as fh:
            return fh.read().decode("utf-8").split("\n")[:-1]

    def test_wrong_passwords_then_block_then_expiry(self):
        ip = "203.0.113.140"
        codes = [http.login(self.p.login_url, "admin", "wrong", ip) for _ in range(10)]
        self.assertEqual(codes, [401] * 10)
        st, body, _ = self.admin("POST", "/block", {"ip": "::ffff:" + ip, "ttl_seconds": 1, "reason": "test"})
        self.assertEqual(st, 200)
        self.assertEqual(body["ip"], ip)
        st, body, _ = self.admin("GET", "/blocks")
        self.assertEqual([b["ip"] for b in body["blocks"]], [ip])
        self.assertEqual(http.login(self.p.login_url, "ns-probe", "x", ip), 403)
        time.sleep(1.2)
        self.assertEqual(http.login(self.p.login_url, "admin", "wrong", ip), 401)
        self.assertTrue(any("refused connect from 203.0.113.140" in l for l in self.log_lines()))

    def test_success(self):
        pw = self.p.passwords["m.rossi"]
        self.assertEqual(http.login(self.p.login_url, "m.rossi", pw, "192.0.2.70"), 200)
        self.assertIn("Accepted password for m.rossi from 192.0.2.70", self.log_lines()[-1])

    def test_protected_refused_and_ttl_capped(self):
        for ip in ("192.0.2.5", "::ffff:192.0.2.5", "127.0.0.1", "::1"):
            st, _, _ = self.admin("POST", "/block", {"ip": ip, "ttl_seconds": 60})
            self.assertEqual(st, 403, ip)
        st, body, _ = self.admin("POST", "/block", {"ip": "203.0.113.9", "ttl_seconds": 999999})
        self.assertEqual(body["ttl_seconds"], 3600)
        self.assertEqual(self.admin("DELETE", "/block/203.0.113.9")[1]["removed"], True)

    def test_throttle_gives_429(self):
        self.assertEqual(self.admin("POST", "/throttle", {"ip": "203.0.113.20", "ttl_seconds": 30})[0], 200)
        self.assertEqual(http.login(self.p.login_url, "admin", "x", "203.0.113.20"), 429)
        self.assertEqual(len(self.admin("GET", "/throttles")[1]["throttles"]), 1)

    def test_newline_user_cannot_forge(self):
        evil = "bob from 203.0.113.1 port 1 ssh2\n2026-11-27T00:00:00+00:00 lab nsportal[1]: Accepted password for root"
        http.login(self.p.login_url, evil, "x", "203.0.113.77")
        lines = self.log_lines()
        self.assertEqual(len(lines), 1)
        self.assertNotIn("\r", lines[0])
        self.assertTrue(lines[0].endswith("from 203.0.113.77 port " + lines[0].rsplit("port ", 1)[1]))
        self.assertIn("\\n", lines[0])

    def test_admin_without_token(self):
        self.assertEqual(self.admin("GET", "/blocks", auth=False)[0], 401)
        st, _, _ = http.call("POST", self.p.admin_url + "/block", {"ip": "203.0.113.5", "ttl_seconds": 5},
                             {"Authorization": "Bearer wrong"})
        self.assertEqual(st, 401)

    def test_token_never_logged(self):
        http.login(self.p.login_url, self.p.token, self.p.token, "203.0.113.8", user_agent="x")
        self.admin("POST", "/block", {"ip": "203.0.113.8", "ttl_seconds": 5, "reason": "r"})
        http.login(self.p.login_url, "admin", "x", "203.0.113.8")
        # the token was typed as a username above: it's logged as data only because an attacker sent it;
        # the service itself must never write it, so check a clean run separately
        p2dir = tempfile.mkdtemp(dir=self.tmp.name)
        p2 = Portal(p2dir, login_port=0, admin_port=0).start()
        try:
            a2 = {"Authorization": "Bearer " + p2.token}
            http.call("POST", p2.admin_url + "/block", {"ip": "203.0.113.8", "ttl_seconds": 5}, a2)
            http.call("GET", p2.admin_url + "/blocks", None, a2)
            http.login(p2.login_url, "admin", "x", "203.0.113.8")
        finally:
            p2.stop()
        with open(p2.log_path, encoding="utf-8") as fh:
            self.assertNotIn(p2.token, fh.read())

    def test_outage_returns_503(self):
        d = tempfile.mkdtemp(dir=self.tmp.name)
        p = Portal(d, login_port=0, admin_port=0, outages=[(0, 60)]).start()
        try:
            st, _, _ = http.call("GET", p.admin_url + "/blocks", None, {"Authorization": "Bearer " + p.token})
            self.assertEqual(st, 503)
        finally:
            p.stop()

    def test_bad_request(self):
        st, _, _ = http.call("POST", self.p.login_url + "/login", {"user": ["x"], "password": 1})
        self.assertEqual(st, 400)
        self.assertEqual(http.login(self.p.login_url, "a", "b", "not-an-ip"), 400)

    def test_escape_field(self):
        self.assertEqual(escape_field("a\nb\x00 ", 64), "a\\nb\\x00\\u2028")
        self.assertEqual(len(escape_field("x" * 500, 64)), 64)
