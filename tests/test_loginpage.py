"""SVC-07: the human login page. Wrong passwords typed through the form -> the page says "blocked by Night Shift"."""
import os
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request

from nightshift import config, serve
from nightshift.trust import Trust
from sim import portal


def _post_form(url, fields):
    data = urllib.parse.urlencode(fields).encode()
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/x-www-form-urlencoded"})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.headers.get("Content-Type"), r.read().decode()
    except urllib.error.HTTPError as e:
        with e:
            return e.code, e.headers.get("Content-Type"), e.read().decode()


class LoginPageTest(unittest.TestCase):
    def test_page_escapes_every_value(self):
        page = portal.login_page("<b>x</b>", "<script>alert(1)</script>'\"", "\"><img src=x>").decode()
        self.assertNotIn("<script>", page)
        self.assertNotIn("<img", page)
        self.assertNotIn("<b>x", page)
        self.assertIn("&lt;script&gt;", page)
        self.assertNotIn("src=\"http", page)        # no scripts from outside

    def test_svc07_typed_wrong_passwords_get_blocked(self):
        with tempfile.TemporaryDirectory() as root:
            sd = os.path.join(root, "state")
            os.makedirs(sd)
            t = Trust(os.path.join(sd, "trust.json"))
            k = t._k("brute_force")
            k.promoted, k.recs, k.correct = True, config.PROMOTE_MIN_RECS, config.PROMOTE_MIN_RECS
            t.save()
            stop, box = threading.Event(), {}
            th = threading.Thread(target=lambda: box.update(a=serve.run_serve(
                root, say=lambda *_: None, stop_event=stop, login_port=0, admin_port=0, status_port=0)), daemon=True)
            th.start()
            for _ in range(100):
                if os.path.exists(serve.ready_path(root)):
                    break
                time.sleep(0.1)
            base = serve._ready(root)["login_url"].rsplit("/login", 1)[0]
            with urllib.request.urlopen(base + "/", timeout=5) as r:
                page = r.read().decode()
            self.assertIn("<form method='post' action='/login'>", page)
            self.assertIn(portal.PAGE_IP, page)
            self.assertNotIn("<script", page)
            last = ""
            for _ in range(40):
                code, ctype, last = _post_form(base + "/login", {"user": "admin", "password": "wrong<pw>",
                                                                 "ip": "203.0.113.77"})
                self.assertIn("text/html", ctype)
                if code == 403:
                    break
                time.sleep(0.3)
            stop.set()
            th.join(20)
            self.assertEqual(code, 403, last[-300:])
            self.assertIn("blocked by Night Shift, verified at", last)
            self.assertRegex(last, r"expires in \d+ s")
            # judge review: a hand attack after Ready has no answer key, so it must not demote the key
            self.assertTrue(Trust(os.path.join(sd, "trust.json")).allowed("brute_force"))


if __name__ == "__main__":
    unittest.main()
