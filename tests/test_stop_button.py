"""The status page's STOP button turns on the kill switch; forged or cross-site posts are refused."""
import http.client
import os
import re
import tempfile
import unittest

from nightshift.status import StatusServer


class StopButtonTest(unittest.TestCase):
    def post(self, port, body, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
        h = {"Content-Type": "application/x-www-form-urlencoded"}
        h.update(headers or {})
        c.request("POST", "/stop", body=body, headers=h)
        r = c.getresponse()
        r.read()
        c.close()
        return r.status

    def test_button(self):
        with tempfile.TemporaryDirectory() as d:
            stops = []
            srv = StatusServer(d, port=0, on_stop=stops.append).start()
            port = srv.server.server_address[1]
            try:
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
                c.request("GET", "/")
                page = c.getresponse().read().decode()
                c.close()
                # the page renders "Starting" until status.json exists; write one
                with open(os.path.join(d, "status.json"), "w", encoding="utf-8") as fh:
                    fh.write('{"story": "x", "halted": false}')
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
                c.request("GET", "/")
                page = c.getresponse().read().decode()
                c.close()
                token = re.search(r"name='token' value='([^']+)'", page).group(1)
                self.assertEqual(self.post(port, "token=wrong"), 403)
                self.assertEqual(self.post(port, "token=" + token, {"Origin": "http://evil.example"}), 403)
                self.assertEqual(stops, [])
                self.assertEqual(self.post(port, "token=" + token, {"Origin": f"http://127.0.0.1:{port}"}), 303)
                self.assertEqual(stops, ["STOP button on the status page"])
            finally:
                srv.stop()

    def test_no_button_without_on_stop(self):
        with tempfile.TemporaryDirectory() as d:
            srv = StatusServer(d, port=0).start()
            try:
                self.assertEqual(self.post(srv.server.server_address[1], "token=x"), 404)
            finally:
                srv.stop()
