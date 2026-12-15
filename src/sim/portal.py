"""The sandbox login service (SPEC §4): the server Night Shift protects. 127.0.0.1 only.

Login endpoint (port 8765) and admin API (port 8766, Bearer token per run). Every attempt writes one
OpenSSH-format log line with program name `nsportal`. The log writer escapes every control character, so a
newline in a field can never forge a line.
"""
import hmac
import json
import os
import secrets
import select
import socket
import threading
import time
import unicodedata
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from html import escape as _h
from urllib.parse import parse_qs, unquote

from nightshift import addr, config

DEFAULT_USERS = [
    "admin", "root", "m.rossi", "a.okafor", "j.chen", "s.patel", "l.novak", "k.mensah", "e.garcia",
    "t.nguyen", "r.silva", "f.adeyemi", "p.kowalski", "h.tanaka", "d.ibrahim", "c.dubois", "n.osei",
    "b.larsen", "y.cohen", "g.moreau", "o.bello", "i.horvat",
]


def escape_field(value, limit):
    """Backslash-escape control and line-breaking characters, then truncate. Never raises."""
    if not isinstance(value, str):
        value = str(value)
    out = []
    for ch in value[: limit * 2]:
        o = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif o < 32 or o == 127 or 0x80 <= o < 0xA0 or o in (0x2028, 0x2029, 0x85) or \
                unicodedata.category(ch) in ("Cc", "Zl", "Zp"):
            out.append("\\x%02x" % o if o < 256 else "\\u%04x" % o)
        else:
            out.append(ch)
    s = "".join(out)
    return s[:limit]


class AuthLog:
    """Append-only OpenSSH-format log; one line per call, `\\n` endings only, never fails on any character."""

    def __init__(self, path, host="lab"):
        self.path = path
        self.host = host
        self.pid = 4242
        self._lock = threading.Lock()
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self._fh = open(path, "ab")

    def write(self, message):
        ts = datetime.now(timezone.utc).isoformat(timespec="microseconds")
        line = f"{ts} {self.host} nsportal[{self.pid}]: {message}"
        line = line.replace("\r", "\\r").replace("\n", "\\n")
        data = (line + "\n").encode("utf-8", "replace")
        with self._lock:
            try:
                self._fh.write(data)
                self._fh.flush()
            except (OSError, ValueError):
                pass

    def close(self):
        with self._lock:
            try:
                self._fh.close()
            except OSError:
                pass


class _Table:
    """Blocks or throttles: canonical ip -> (expires_monotonic, expires_wall, reason). Expire on their own."""

    def __init__(self):
        self._items = {}
        self._added = {}
        self._lock = threading.Lock()

    def add(self, ip, ttl, reason):
        now_m, now_w = time.monotonic(), time.time()
        with self._lock:
            self._items[ip] = (now_m + ttl, now_w + ttl, reason)
            self._added[ip] = now_w
        return now_w + ttl

    def info(self, ip):
        """(added_wall, seconds_left) for an active entry, else None (for the human login page)."""
        now = time.monotonic()
        with self._lock:
            item = self._items.get(ip)
            if not item or item[0] <= now:
                return None
            return self._added.get(ip, item[1]), max(0, int(item[0] - now))

    def remove(self, ip):
        with self._lock:
            return self._items.pop(ip, None) is not None

    def has(self, ip):
        now = time.monotonic()
        with self._lock:
            item = self._items.get(ip)
            if item and item[0] <= now:
                del self._items[ip]
                return False
            return item is not None

    def listing(self):
        now = time.monotonic()
        with self._lock:
            for ip in [k for k, v in self._items.items() if v[0] <= now]:
                del self._items[ip]
            return [{"ip": ip, "expires_at": datetime.fromtimestamp(v[1], timezone.utc).isoformat(timespec="seconds"),
                     "expires_in_s": round(v[0] - now, 1), "reason": v[2]} for ip, v in sorted(self._items.items())]


def _bind(handler, port):
    """Bind on 127.0.0.1:port; if busy, take a free port (D21)."""
    try:
        srv = ThreadingHTTPServer((config.BIND_HOST, port), handler)
    except OSError:
        srv = ThreadingHTTPServer((config.BIND_HOST, 0), handler)
    srv.handle_error = lambda request, client_address: None   # a client that hung up is not an error here
    return srv


class Portal:
    def __init__(self, run_dir, login_port=None, admin_port=None, outages=(), users=None, seed=None):
        """outages: list of (start_s, end_s) offsets from start() during which the admin API returns 503."""
        self.run_dir = run_dir
        os.makedirs(run_dir, exist_ok=True)
        self.log_path = os.path.join(run_dir, "auth.log")
        self.log = AuthLog(self.log_path)
        rng = secrets.SystemRandom()
        self.passwords = {u: "".join(rng.choice("abcdefghjkmnpqrstuvwxyz23456789") for _ in range(14))
                          for u in (users or DEFAULT_USERS)}
        self.token = secrets.token_hex(32)
        self.token_path = os.path.join(run_dir, "admin.token")
        with open(self.token_path, "w", encoding="utf-8") as fh:
            fh.write(self.token)
        self.blocks = _Table()
        self.throttles = _Table()
        self.outages = list(outages)
        self.slow = []                 # (start_s, end_s, delay_s): the admin API answers late (demo kill beat)
        self.admin_in_flight = 0
        self.admin_requests = 0        # every admin API request received (drills: none after STOP)
        self.admin_writes = 0          # POSTs that changed a table (drills: none after STOP)
        self.dropped_on_disconnect = 0 # POSTs not committed because the caller had already hung up
        self._login_port = config.PORT_SERVICE if login_port is None else login_port
        self._admin_port = config.PORT_ADMIN if admin_port is None else admin_port
        self._servers = []
        self._started = None
        self.counts = {"200": 0, "401": 0, "403": 0, "429": 0, "400": 0}

    # ---- lifecycle
    def start(self):
        self._started = time.monotonic()
        self.login_server = _bind(_make_login_handler(self), self._login_port)
        self.admin_server = _bind(_make_admin_handler(self), self._admin_port)
        for srv in (self.login_server, self.admin_server):
            srv.daemon_threads = True
            t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
            t.start()
            self._servers.append(srv)
        return self

    def stop(self):
        for srv in self._servers:
            srv.shutdown()
            srv.server_close()
        self._servers = []
        self.log.close()

    @property
    def login_port(self):
        return self.login_server.server_address[1]

    @property
    def admin_port(self):
        return self.admin_server.server_address[1]

    @property
    def login_url(self):
        return f"http://{config.BIND_HOST}:{self.login_port}"

    @property
    def admin_url(self):
        return f"http://{config.BIND_HOST}:{self.admin_port}"

    def rel(self):
        return 0.0 if self._started is None else time.monotonic() - self._started

    def slow_delay(self):
        t = self.rel()
        return max([d for a, b, d in self.slow if a <= t < b] or [0])

    def in_outage(self):
        if self._started is None:
            return False
        t = time.monotonic() - self._started
        return any(a <= t < b for a, b in self.outages)

    # ---- login
    def attempt(self, ip_text, user, password, ua, peer_port):
        """Returns the HTTP status; writes exactly one log line."""
        ip = addr.canonical(ip_text) if ip_text is not None else "127.0.0.1"
        port = peer_port or 0
        ua_suffix = f' ns_ua="{escape_field(ua, config.LIMIT_UA)}"' if ua else ""
        if ip is None:
            self.log.write(f"Bad protocol version identification '{escape_field(ip_text, config.LIMIT_OTHER)}' "
                           f"from 0.0.0.0 port {port}")
            return self._count(400)
        if not isinstance(user, str) or not isinstance(password, str):
            self.log.write(f"Bad protocol version identification 'bad login request' from {ip} port {port}")
            return self._count(400)
        blocked = self.blocks.has(ip)
        if blocked or self.throttles.has(ip):
            self.log.write(f"refused connect from {ip} ({ip})")
            return self._count(403 if blocked else 429)
        u = escape_field(user, config.LIMIT_USER)
        real = self.passwords.get(user)
        if real is None:
            self.log.write(f"Failed password for invalid user {u} from {ip} port {port} ssh2{ua_suffix}")
            return self._count(401)
        if hmac.compare_digest(real.encode(), password.encode("utf-8", "replace")):
            self.log.write(f"Accepted password for {u} from {ip} port {port} ssh2{ua_suffix}")
            return self._count(200)
        self.log.write(f"Failed password for {u} from {ip} port {port} ssh2{ua_suffix}")
        return self._count(401)

    def _count(self, status):
        self.counts[str(status)] = self.counts.get(str(status), 0) + 1
        return status


def _read_body(handler):
    try:
        n = int(handler.headers.get("Content-Length") or 0)
    except ValueError:
        return None
    if n < 0 or n > config.LIMIT_BODY_BYTES:
        return None
    return handler.rfile.read(n) if n else b""


class _Base(BaseHTTPRequestHandler):
    server_version = "nsportal/1"
    sys_version = ""

    def log_message(self, fmt, *args):  # quiet; and never logs headers (the token)
        pass

    def _send(self, status, obj, ctype="application/json"):
        body = obj if isinstance(obj, bytes) else json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        try:
            self.wfile.write(body)
        except OSError:
            pass


PAGE_IP = "203.0.113.200"
_MSG = {200: "200: logged in", 401: "401: wrong user or password", 429: "429: slow down (throttled by Night Shift)",
        400: "400: bad request"}


def login_page(result="", user="", ip=PAGE_IP):
    """The login page for humans (SPEC §4): static HTML, no scripts, every value escaped."""
    note = f'<p class="r" id="result">{_h(result)}</p>' if result else ""
    return ("<!doctype html><html lang='en'><head><meta charset='utf-8'><title>Night Shift sandbox login</title>"
            "<style>body{font-family:system-ui,sans-serif;max-width:30em;margin:3em auto;padding:0 1em}"
            "label{display:block;margin:.8em 0 .2em}input{width:100%;padding:.4em;font-size:1em}"
            "button{margin-top:1em;padding:.5em 1.5em;font-size:1em}.r{padding:.8em;background:#eee;"
            "font-weight:bold}small{color:#555}</style></head><body>"
            "<h1>Sandbox login</h1><p><small>The test server Night Shift protects. Invented accounts only: "
            "type wrong passwords and watch Night Shift block you.</small></p>" + note +
            "<form method='post' action='/login'>"
            f"<label for='user'>User</label><input id='user' name='user' value='{_h(user)}'>"
            "<label for='password'>Password</label><input id='password' name='password' type='password'>"
            "<label for='ip'>Pretend I'm connecting from</label>"
            f"<input id='ip' name='ip' value='{_h(ip)}'>"
            "<button type='submit'>Log in</button></form></body></html>").encode("utf-8")


def _make_login_handler(portal):
    class LoginHandler(_Base):
        def do_POST(self):
            if self.path.split("?")[0] != "/login":
                return self._send(404, {"error": "not found"})
            raw = _read_body(self)
            user = password = None
            is_form = False
            ip_text = None
            if self.client_address[0] == "127.0.0.1":
                ip_text = self.headers.get("X-Sim-Client-IP")
            if raw is not None:
                ctype = (self.headers.get("Content-Type") or "").lower()
                try:
                    if "application/x-www-form-urlencoded" in ctype:
                        form = parse_qs(raw.decode("utf-8", "replace"), max_num_fields=10)
                        user = form.get("user", [None])[0]
                        password = form.get("password", [None])[0]
                        is_form = True
                        if self.client_address[0] == "127.0.0.1":
                            ip_text = form.get("ip", [ip_text or PAGE_IP])[0] or PAGE_IP
                    else:
                        body = json.loads(raw.decode("utf-8", "replace"))
                        if isinstance(body, dict):
                            user, password = body.get("user"), body.get("password")
                except (ValueError, RecursionError):
                    user = password = None
            status = portal.attempt(ip_text, user, password, self.headers.get("User-Agent"),
                                    self.client_address[1])
            if is_form:
                return self._send(status, login_page(self._words(status, ip_text), user or "",
                                                     ip_text or PAGE_IP), "text/html; charset=utf-8")
            msg = {200: "ok", 401: "wrong user or password", 403: "blocked", 429: "slow down",
                   400: "bad request"}[status]
            self._send(status, {"status": status, "result": msg})

        def _words(self, status, ip_text):
            if status != 403:
                return _MSG[status]
            info = portal.blocks.info(addr.canonical(ip_text) if ip_text else "127.0.0.1")
            if not info:
                return "403: blocked by Night Shift"
            at = datetime.fromtimestamp(info[0], timezone.utc).strftime("%H:%M:%S")
            return f"403: blocked by Night Shift, verified at {at} UTC, expires in {info[1]} s"

        def do_GET(self):
            if self.path.split("?")[0] in ("/", "/index.html"):
                return self._send(200, login_page(), "text/html; charset=utf-8")
            self._send(404, {"error": "not found"})

    return LoginHandler


def _make_admin_handler(portal):
    tables = {"block": portal.blocks, "throttle": portal.throttles}

    class AdminHandler(_Base):
        def _authorised(self):
            got = self.headers.get("Authorization") or ""
            want = "Bearer " + portal.token
            return hmac.compare_digest(got.encode("utf-8", "replace"), want.encode())

        def _pre(self):
            self._body = _read_body(self)  # always drain first, or Windows resets the connection
            portal.admin_requests += 1
            if not self._authorised():
                self._send(401, {"error": "unauthorised"})
                return False
            if portal.in_outage():
                self._send(503, {"error": "admin API unavailable (scheduled outage)"})
                return False
            delay = portal.slow_delay()
            if delay:
                portal.admin_in_flight += 1
                try:
                    time.sleep(delay)
                finally:
                    portal.admin_in_flight -= 1
            return True

        def _route(self):
            parts = [unquote(p) for p in self.path.split("?")[0].strip("/").split("/")]
            return parts

        def do_GET(self):
            if not self._pre():
                return
            parts = self._route()
            if parts in (["blocks"], ["throttles"]):
                return self._send(200, {parts[0]: tables[parts[0][:-1]].listing()})
            self._send(404, {"error": "not found"})

        def do_POST(self):
            if not self._pre():
                return
            parts = self._route()
            if len(parts) != 1 or parts[0] not in tables:
                return self._send(404, {"error": "not found"})
            raw = self._body
            try:
                body = json.loads(raw.decode("utf-8", "replace")) if raw else None
            except (ValueError, RecursionError):
                body = None
            if not isinstance(body, dict):
                return self._send(400, {"error": "bad request"})
            ip = addr.canonical(body.get("ip"))
            ttl = body.get("ttl_seconds")
            if ip is None or not isinstance(ttl, (int, float)) or isinstance(ttl, bool) or ttl <= 0:
                return self._send(400, {"error": "bad ip or ttl"})
            if addr.is_protected(ip):
                return self._send(403, {"error": "refused: protected address", "ip": ip})
            ttl = min(float(ttl), config.MAX_TTL_S)
            reason = escape_field(body.get("reason") or "", config.LIMIT_OTHER)
            if _client_gone(self.connection):
                # the caller cancelled (kill switch) while we were working: commit nothing
                portal.dropped_on_disconnect += 1
                self.close_connection = True
                return
            exp = tables[parts[0]].add(ip, ttl, reason)
            portal.admin_writes += 1
            self._send(200, {"ok": True, "ip": ip, "ttl_seconds": ttl,
                             "expires_at": datetime.fromtimestamp(exp, timezone.utc).isoformat(timespec="seconds")})

        def do_DELETE(self):
            if not self._pre():
                return
            parts = self._route()
            if len(parts) != 2 or parts[0] not in tables:
                return self._send(404, {"error": "not found"})
            ip = addr.canonical(parts[1])
            if ip is None:
                return self._send(400, {"error": "bad ip"})
            removed = tables[parts[0]].remove(ip)
            self._send(200, {"ok": True, "ip": ip, "removed": removed})

    return AdminHandler


def _client_gone(sock):
    """True if the client closed its side of the connection (a cancelled request): checked before committing."""
    try:
        readable, _, _ = select.select([sock], [], [], 0)
        if not readable:
            return False
        return sock.recv(1, socket.MSG_PEEK) == b""
    except (OSError, ValueError):
        return True


def port_free(port):
    with socket.socket() as s:
        try:
            s.bind((config.BIND_HOST, port))
            return True
        except OSError:
            return False
