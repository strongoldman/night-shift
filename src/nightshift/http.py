"""Tiny HTTP client for 127.0.0.1 calls (standard library only). Never logs headers or bodies (SPEC §9, §12)."""
import http.client
import json
import socket
import threading
import time
from urllib.parse import urlsplit
import urllib.error
import urllib.request

# Never route 127.0.0.1 calls through a system proxy.
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


CANCELLED = -1


def call(method, url, body=None, headers=None, timeout=3.0, cancel=None):
    """Return (status, parsed_json_or_None, ms). status 0 means a connection error.

    With `cancel` (a no-argument callable checked every 20 ms), the call runs on its own connection and is
    abandoned the moment `cancel()` is true: the socket is closed, the result discarded, status CANCELLED."""
    if cancel is not None:
        return _cancellable(method, url, body, headers, timeout, cancel)
    data = None
    hdrs = dict(headers or {})
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
    t0 = time.monotonic()
    try:
        with _OPENER.open(req, timeout=timeout) as resp:
            status, raw = resp.status, resp.read(65536)
    except urllib.error.HTTPError as e:
        with e:
            status, raw = e.code, e.read(65536) if e.fp else b""
    except (urllib.error.URLError, socket.timeout, ConnectionError, OSError):
        return 0, None, round((time.monotonic() - t0) * 1000, 1)
    try:
        parsed = json.loads(raw.decode("utf-8", "replace")) if raw else None
    except ValueError:
        parsed = None
    return status, parsed, round((time.monotonic() - t0) * 1000, 1)


def login(base_url, user, password, client_ip=None, user_agent=None, timeout=3.0):
    headers = {}
    if client_ip:
        headers["X-Sim-Client-IP"] = client_ip
    if user_agent:
        headers["User-Agent"] = user_agent
    status, _, ms = call("POST", base_url + "/login", {"user": user, "password": password}, headers, timeout)
    return status


def _cancellable(method, url, body, headers, timeout, cancel):
    t0 = time.monotonic()

    def ms():
        return round((time.monotonic() - t0) * 1000, 1)
    if cancel():
        return CANCELLED, None, ms()
    u = urlsplit(url)
    conn = http.client.HTTPConnection(u.hostname, u.port, timeout=timeout)
    hdrs = dict(headers or {})
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    box = {}

    def run():
        try:
            conn.request(method, u.path + (("?" + u.query) if u.query else ""), body=data, headers=hdrs)
            resp = conn.getresponse()
            box["r"] = (resp.status, resp.read(65536))
        except (OSError, http.client.HTTPException, AttributeError):
            box["r"] = (0, b"")

    th = threading.Thread(target=run, daemon=True)
    th.start()
    while th.is_alive():
        if cancel():
            try:
                if conn.sock is not None:
                    conn.sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            conn.close()
            return CANCELLED, None, ms()
        th.join(0.02)
    conn.close()
    status, raw = box.get("r", (0, b""))
    try:
        parsed = json.loads(raw.decode("utf-8", "replace")) if raw else None
    except ValueError:
        parsed = None
    return status, parsed, ms()
