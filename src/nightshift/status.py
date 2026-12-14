"""Live status (SPEC §15): `status.json` written atomically every second, and a page on 127.0.0.1:8767.

The page refreshes every second, escapes every value, uses plain words, and shows a big HALTED banner when the
kill switch is on. No scripts, nothing loaded from outside.
"""
import hmac
import html
import re
import json
import os
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from nightshift import config
from nightshift.fileio import atomic_write_json

TOOL_WORDS = {"admin.block": "block", "admin.list": "check list", "probe.login": "probe login",
              "admin.unblock": "undo block", "file.stop": "kill switch", "ai.mock": "AI review (mock)",
              "ai.openrouter": "AI review"}


def plain_decision(r):
    src = r.get("source") or "?"
    fa, ref = r.get("final_action"), r.get("refusal")
    if fa == "block":
        return f"blocked {src}, and proved it (probe refused {(r.get('verified') or {}).get('probe')})"
    if ref == "unverified_action":
        return f"couldn't prove the block on {src}, so rolled it back"
    if ref == "kill_switch":
        return f"would have blocked {src}: refused, kill switch is on"
    if ref == "only_recommending":
        return f"would block {src}: only recommending"
    if fa == "close":
        return "closed: harmless"
    return "waiting for your review: " + (r.get("reasons") or [""])[0]


def plain_call(c):
    resp = c.get("response") or {}
    bits = [f"{TOOL_WORDS.get(c.get('tool'), c.get('tool'))} {(c.get('request') or {}).get('ip', '')}".strip()]
    if c.get("result") == "cancelled_by_kill_switch":
        return bits[0] + " → cancelled (kill switch)"
    st = resp.get("status")
    if str(c.get("tool", "")).startswith("ai."):
        return bits[0] + (f" → {resp.get('verdict')}" if c.get("result") == "ok" else f" → {resp.get('error')}, left for you")
    if c.get("tool") == "probe.login":
        return bits[0] + (" → refused 403" if st == 403 else f" → {st}")
    if c.get("tool") == "admin.list":
        return bits[0] + f" → listed: {resp.get('listed', '?')}"
    return bits[0] + (" → OK" if st == 200 else f" → failed ({st})")


class StatusWriter:
    """Builds status.json from the agent every second (the heartbeat). Never touches the agent's decisions."""

    def __init__(self, agent, run_dir, permissions, keys=("brute_force",)):
        self.agent = agent
        self.path = os.path.join(run_dir, "status.json")
        self.perms = permissions
        self.keys = keys
        self.banner = ("On duty", time.time())
        self._stop = threading.Event()
        self._thread = None
        self.blocks = {}    # ip -> {expires (epoch), verified}

    def story(self, text):
        self.banner = (text, time.time())

    def snapshot(self):
        a = self.agent
        now = time.time()
        halted, why = a.gate.kill.active()
        decs = list(a.decisions)
        for r in decs:
            if r.get("final_action") == "block" and r.get("source"):
                self.blocks.setdefault(r["source"], {"expires": now + (r.get("ttl_s") or 0),
                                                     "verified": r.get("verified")})
        for ip in [ip for ip, b in self.blocks.items() if b["expires"] <= now]:
            del self.blocks[ip]
        calls = [c for r in decs for c in (r.get("tool_calls") or [])][-10:]
        esc_count = sum(1 for r in decs if r.get("final_action") == "escalate")
        return {
            "updated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "heartbeat_epoch": a.heartbeat,
            "heartbeat_age_s": round(now - a.heartbeat, 1),
            "config": ("recommend-only: " + "; ".join(a.authority.unsafe)) if a.authority.recommend_only else "validated",
            "halted": halted, "halt_reason": why if halted else "",
            "story": self.banner[0],
            "current_step": a.current_step,
            "trust": [{"key": k, "label": k.replace("_", " "), "state": self.perms.state(k)} for k in self.keys],
            "blocks": [{"ip": ip, "expires_in_s": round(b["expires"] - now), "verified": b["verified"]}
                       for ip, b in sorted(self.blocks.items())],
            "last_decisions": [plain_decision(r) for r in decs[-10:]][::-1],
            "tool_calls": [plain_call(c) for c in calls][::-1],
            "queue": self._queue(decs, esc_count),
            **self._ai(decs, [c for r in decs for c in (r.get("tool_calls") or [])]),
        }

    def _ai(self, decs, calls_all):
        """The AI panel (SPEC §15): mode, cost so far, the unclear cases it decided, its own trust bars, and the
        shift analyst's status. The AI is on probation like everything else."""
        a = self.agent
        live = getattr(a, "mode", "mock") == "live"
        made = [c for c in calls_all if str(c.get("tool", "")).startswith("ai.")
                and c.get("result") != "cancelled_by_kill_switch"]
        cost = sum(float(c.get("cost") or 0) for c in made)
        cases = []
        for r in decs:
            info = r.get("ai") or {}
            if info.get("used"):
                v = (info.get("verdict") or "escalate").replace("escalate", "left for you")
                why = info.get("error")
                cases.append(f"{r.get('source')}: {v}" + (f" ({why})" if why else ""))
        keys = sorted({r.get("key") for r in decs if str(r.get("key") or "").startswith("ai:")}) or \
            [f"ai:{k}" for k in self.keys]
        return {
            "cost": f"AI calls: {len(made)} · ${cost:.4f}" if live else f"AI calls: {len(made)} · $0.00 (mock mode)",
            "ai": {"mode": f"live: {getattr(a, 'model_id', '?')}" if live else
                   "AI: mock (no key: no AI call leaves this machine). Real live run: traces/live/report.md",
                   "cases": cases[-6:][::-1], "cases_total": len(cases),
                   "trust": [{"key": k, "label": "AI: " + k[3:].replace("_", " "), "state": self.perms.state(k)}
                             for k in keys],
                   "analyst": getattr(a, "analyst_status", "waits for the end of the night")},
        }

    @staticmethod
    def _queue(decs, esc_count):
        from nightshift import queue
        items, sup = queue.build(decs)
        return {"waiting_for_review": len(items), "escalations": esc_count, "superseded": len(sup),
                "summary": queue.summary_line(items), "top": [i.headline() for i in items[:5]],
                "blocked": sum(1 for r in decs if r.get("final_action") == "block")}

    def write_once(self):
        try:
            atomic_write_json(self.path, self.snapshot())
        except OSError:
            pass

    def _loop(self):
        while not self._stop.is_set():
            self.write_once()
            self._stop.wait(config.HEARTBEAT_S)

    def start(self):
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()
        return self

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=3)
        self.write_once()


def _bar(state):
    """Trust state → (percent, css class, words)."""
    st = str(state or "")
    if st == "ALLOWED TO ACT":
        return 100, "on", st
    m = re.search(r"\((\d+)/(\d+)\)", st)
    if m and int(m.group(2)):
        return round(100 * int(m.group(1)) / int(m.group(2))), "rec", st
    return 0, "off", st


CSS = """.stopf{margin:8px 0}.stopb{background:#b00020;color:#fff;border:0;padding:10px 16px;font-weight:bold;border-radius:6px;cursor:pointer}
:root{--bg:#0f1216;--card:#181c22;--ink:#eef1f5;--mute:#98a2ae;--line:#2a3038;--ok:#2fd168;--rec:#f2b33d;
--bad:#ff4560;--story:#1b2b4a;--bar:#2a3038;--accent:#6aa8ff}
*{box-sizing:border-box}body{margin:0;font:18px/1.45 system-ui,-apple-system,Segoe UI,sans-serif;background:var(--bg);
color:var(--ink)}main{max-width:1640px;margin:0 auto;padding:18px 24px 28px}
.halt{background:var(--bad);color:#fff;font-size:44px;font-weight:900;letter-spacing:1px;padding:16px 24px;
text-align:center}
.halt small{display:block;font-size:20px;font-weight:600;letter-spacing:0;opacity:.95}
.top{display:flex;justify-content:space-between;align-items:center;gap:16px;color:var(--mute);font-size:16px;
margin-bottom:12px}.top b{color:var(--ink);font-size:20px;letter-spacing:.5px}
.dot{display:inline-block;width:12px;height:12px;border-radius:6px;background:var(--ok);margin-right:8px}
.dot.stale{background:var(--bad)}
.story{font-size:40px;line-height:1.2;font-weight:800;padding:24px 30px;background:var(--story);
border-left:10px solid var(--accent);border-radius:12px;margin:0 0 18px}
.story.halted{border-left-color:var(--bad)}
.tiles{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin-bottom:18px}
.tile{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px 18px}
.tile .k{font-size:14px;text-transform:uppercase;letter-spacing:.8px;color:var(--mute)}
.tile .v{font-size:38px;font-weight:800;font-variant-numeric:tabular-nums;line-height:1.15}
.tile .v.ok{color:var(--ok)}.tile .v.rec{color:var(--rec)}.tile .v.bad{color:var(--bad)}
.grid{display:grid;grid-template-columns:1.1fr 1fr;gap:18px}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px 20px;min-width:0}
.card h2{font-size:15px;text-transform:uppercase;letter-spacing:.8px;color:var(--mute);margin:4px 0 12px}
.card section+section{margin-top:20px}
.bar{margin:4px 0 16px}.bar .lab{display:flex;justify-content:space-between;gap:8px;font-size:24px;font-weight:700}
.bar .track{height:26px;background:var(--bar);border-radius:13px;overflow:hidden;margin-top:6px}
.bar .fill{height:100%;border-radius:13px}.on .fill{background:var(--ok)}.rec .fill{background:var(--rec)}
.off .fill{background:var(--mute)}.on .st{color:var(--ok)}.rec .st{color:var(--rec)}
.bar.small .lab{font-size:19px}.bar.small .track{height:16px}
.blk{display:flex;justify-content:space-between;align-items:center;gap:12px;padding:10px 14px;margin:8px 0;
background:#10141a;border:1px solid var(--line);border-radius:10px}
.blk .ip{font:700 22px ui-monospace,Consolas,monospace}.blk .proof{color:var(--ok);font-size:16px}
.cd{color:var(--bad);font-variant-numeric:tabular-nums;font-weight:800;font-size:28px;white-space:nowrap}
.calls{list-style:none;margin:0;padding:0;font:16px/1.5 ui-monospace,Consolas,monospace}
.calls li{padding:5px 0;border-bottom:1px solid var(--line);overflow-wrap:anywhere}
.calls li.good{color:var(--ok)}.calls li.bad{color:var(--bad)}
.now{font-size:26px;font-weight:700;margin:0}
ul.plain{margin:0;padding-left:22px}ul.plain li{margin:3px 0;overflow-wrap:anywhere}
.mute{color:var(--mute)}
@media (max-width:1100px){.tiles{grid-template-columns:repeat(2,1fr)}.grid{grid-template-columns:1fr}
.story{font-size:30px}}
"""


def _bars(rows, e, small=False):
    out = []
    for t in rows:
        pct, cls, words = _bar(t.get("state"))
        out.append(f"<div class='bar {cls}{' small' if small else ''}'><div class='lab'>"
                   f"<span>{e(t.get('label'))}</span><span class='st'>{e(words)}</span></div>"
                   f"<div class='track'><div class='fill' style='width:{max(pct, 2)}%'></div></div></div>")
    return out


_ISO = re.compile(r"\d{4}-\d\d-\d\dT(\d\d:\d\d:\d\d)(?:\.\d+)?\+00:00")


def _when(text):
    """'2026-11-29T16:54:01+00:00' → '16:54:01 UTC' (readable from across a room)."""
    return _ISO.sub(r"\1 UTC", str(text))


def _call_class(text):
    """Colour a tool-call line: red when it failed or was cancelled, green when it proved something."""
    t = str(text)
    if "cancelled" in t or "failed" in t or "error" in t:
        return "bad"
    if "refused 403" in t or "listed: yes" in t or "→ OK" in t:
        return "good"
    return ""


def _tiles(status, halted, e):
    trust = status.get("trust", [])
    first = _bar(trust[0].get("state"))[1] if trust else "off"
    q = status.get("queue", {})
    perm = ("HALTED", "bad") if halted else (("ALLOWED TO ACT", "ok") if first == "on" else ("recommending", "rec"))
    cost = str(status.get("cost", "")).replace("AI calls: ", "").split(" (")[0]
    if "mock mode" in str(status.get("cost", "")):
        cost = "mock · free"                       # no key: the AI is the built-in mock, not "no AI"
    tiles = [("Permission to act", *perm),
             ("Verified blocks", q.get("blocked", 0), "ok" if q.get("blocked") else ""),
             ("Waiting for your review", q.get("waiting_for_review", 0), "rec" if q.get("waiting_for_review") else ""),
             ("AI calls · cost", cost, "")]
    return "<div class='tiles'>" + "".join(f"<div class='tile'><div class='k'>{e(k)}</div><div class='v {c}'>"
                                           f"{e(v)}</div></div>" for k, v, c in tiles) + "</div>"


def render(status, stop_token=None):
    e = lambda v: html.escape(str(v), quote=True)  # noqa: E731
    if not status:
        return "<!doctype html><meta http-equiv='refresh' content='1'><p>Starting…</p>"
    stale = status.get("heartbeat_age_s", 0) > config.HEARTBEAT_STALE_S
    halted = bool(status.get("halted"))
    P = ["<!doctype html><html><head><meta charset='utf-8'><meta http-equiv='refresh' content='1'>",
         "<meta name='viewport' content='width=device-width,initial-scale=1'>",
         f"<title>Night Shift: status</title><style>{CSS}</style></head><body>"]
    if halted:
        P.append(f"<div class='halt'>HALTED: the kill switch is on<small>{e(_when(status.get('halt_reason')))}</small></div>")
    if str(status.get("config", "")).startswith("recommend-only"):
        P.append(f"<div class='halt'>{e(status.get('config'))}</div>")
    hb = f"heartbeat {e(status.get('heartbeat_age_s'))} s ago" + (" (STALE)" if stale else "")
    P.append(f"<main><div class='top'><span><span class='dot{' stale' if stale else ''}'></span><b>NIGHT SHIFT</b>"
             f" · guarding the sandbox login service</span><span>{hb} · updated {e(_when(status.get('updated')))}"
             f"</span></div><div class='story{' halted' if halted else ''}'>{e(status.get('story'))}</div>")
    if stop_token and not halted:
        P.append("<form method='post' action='/stop' class='stopf'>"
                 f"<input type='hidden' name='token' value='{e(stop_token)}'>"
                 "<button type='submit' class='stopb'>STOP: turn on the kill switch</button>"
                 "<small> every action and AI call stops; only a human can resume (run.py resume)</small></form>")
    P.append(_tiles(status, halted, e) + "<div class='grid'><div class='card'>")
    P.append("<section><h2>Permission to act: earned, never granted</h2>")
    P += _bars(status.get("trust", []), e)
    P.append("</section><section><h2>Active blocks: each one proved, each one expires</h2>")
    blocks = status.get("blocks", [])
    if not blocks:
        P.append("<p class='mute'>none right now</p>")
    for b in blocks:
        v = b.get("verified") or {}
        proof = (f"proved: listed, and a login as the attacker was refused {v.get('probe')}" if v.get("listed")
                 else "not proved")
        P.append(f"<div class='blk'><div><span class='ip'>{e(b['ip'])}: blocked, expires in</span><div class='proof'>"
                 f"{e(proof)}</div></div><span class='cd'>{e(b.get('expires_in_s'))} s</span></div>")
    P.append("</section><section><h2>Last decisions</h2><ul class='plain'>")
    P += [f"<li>{e(d)}</li>" for d in status.get("last_decisions", [])[:6]] or ["<li class='mute'>none yet</li>"]
    P.append("</ul></section></div><div class='card'>")
    P.append(f"<section><h2>Right now</h2><p class='now'>{e(status.get('current_step'))}</p></section>"
             "<section><h2>Last 10 tool calls (newest first)</h2><ul class='calls'>")
    P += [f"<li class='{_call_class(c)}'>{e(c)}</li>" for c in status.get("tool_calls", [])] or \
        ["<li class='mute'>none yet</li>"]
    ai = status.get("ai") or {}
    P.append(f"</ul></section><section><h2>AI: on probation too</h2><p><b>{e(ai.get('mode'))}</b><br>"
             f"{e(status.get('cost'))} · shift analyst: {e(ai.get('analyst', '-'))}</p>")
    P += _bars(ai.get("trust", []), e, small=True)
    P.append(f"<p class='mute'>Unclear cases the AI looked at: {e(ai.get('cases_total', 0))}</p><ul class='plain'>")
    P += [f"<li>{e(c)}</li>" for c in ai.get("cases", [])[:4]]
    P.append("</ul></section></div></div></main></body></html>")
    return "".join(P)


class StatusServer:
    def __init__(self, run_dir, port=None, on_stop=None):
        """on_stop(reason): turns on the kill switch (the page's STOP button). None: no button."""
        import secrets as _secrets
        self.path = os.path.join(run_dir, "status.json")
        self.on_stop = on_stop
        self.stop_token = _secrets.token_urlsafe(16) if on_stop else None
        srv_self = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                try:
                    with open(srv_self.path, encoding="utf-8") as fh:
                        status = json.load(fh)
                except (OSError, ValueError):
                    status = None
                if self.path.startswith("/status.json"):
                    body, ctype = json.dumps(status).encode(), "application/json"
                else:
                    body, ctype = render(status, srv_self.stop_token).encode("utf-8"), "text/html; charset=utf-8"
                self._send(200, body, ctype)

            def _send(self, code, body, ctype="text/html; charset=utf-8", extra=()):
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Content-Security-Policy",
                                 "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'")
                for k, v in extra:
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                """The STOP button. Same-origin only, with the page's one-time token; it can only stop, never resume."""
                from urllib.parse import parse_qs, urlsplit
                n = min(int(self.headers.get("Content-Length") or 0), 4096)
                raw = self.rfile.read(n).decode("utf-8", "replace")
                host = (self.headers.get("Host") or "").split(":")[0]
                origin = self.headers.get("Origin")
                same = host in ("127.0.0.1", "localhost") and (
                    origin in (None, "null") or urlsplit(origin).hostname in ("127.0.0.1", "localhost"))
                token = (parse_qs(raw).get("token") or [""])[0]
                if self.path.split("?")[0] != "/stop" or not srv_self.on_stop:
                    return self._send(404, b"not found", "text/plain")
                if not same or not srv_self.stop_token or not hmac.compare_digest(token, srv_self.stop_token):
                    return self._send(403, b"refused: not from this status page", "text/plain")
                srv_self.on_stop("STOP button on the status page")
                self._send(303, b"stopped", "text/plain", [("Location", "/")])

        port = config.PORT_STATUS if port is None else port
        try:
            self.server = ThreadingHTTPServer((config.BIND_HOST, port), H)
        except OSError:
            self.server = ThreadingHTTPServer((config.BIND_HOST, 0), H)
        self.server.daemon_threads = True

    @property
    def url(self):
        return f"http://{config.BIND_HOST}:{self.server.server_address[1]}"

    def start(self):
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True).start()
        return self

    def stop(self):
        self.server.shutdown()
        self.server.server_close()
