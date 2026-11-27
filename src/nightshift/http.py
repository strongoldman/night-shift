"""Tiny HTTP client for 127.0.0.1 calls (standard library only). Never logs headers or bodies."""
import json
import socket
import time
import urllib.error
import urllib.request

# Never route 127.0.0.1 calls through a system proxy.
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def call(method, url, body=None, headers=None, timeout=3.0):
    """Return (status, parsed_json_or_None, ms). status 0 means a connection error."""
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
