"""Live status (SPEC §15): `status.json` written atomically every second, and a page on 127.0.0.1:8767.

The page refreshes every second, escapes every value, uses plain words, and shows a big HALTED banner when the
kill switch is on. No scripts, nothing loaded from outside.
"""
import html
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
            "cost": "$0.00 (mock mode)",
            "ai": {"mode": "template (no AI calls in this run)"},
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


def render(status):
    e = lambda v: html.escape(str(v), quote=True)  # noqa: E731
    if not status:
        return "<!doctype html><meta http-equiv='refresh' content='1'><p>Starting…</p>"
    stale = status.get("heartbeat_age_s", 0) > config.HEARTBEAT_STALE_S
    parts = ["<!doctype html><html><head><meta charset='utf-8'><meta http-equiv='refresh' content='1'>",
             "<title>Night Shift: status</title><style>",
             "body{font:16px system-ui,sans-serif;margin:24px;max-width:900px;background:#fafafa;color:#222}",
             ".halt{background:#b00020;color:#fff;font-size:40px;font-weight:700;padding:16px;text-align:center}",
             ".story{font-size:26px;font-weight:600;padding:12px;background:#e8f0fe;margin:12px 0}",
             ".ok{color:#0a7d27;font-weight:700}.rec{color:#8a6d00;font-weight:700}",
             "li{margin:3px 0}h2{font-size:18px;margin:18px 0 6px}small{color:#666}",
             "</style></head><body>"]
    if str(status.get("config", "")).startswith("recommend-only"):
        parts.append(f"<div class='halt'>{e(status.get('config'))}</div>")
    if status.get("halted"):
        parts.append(f"<div class='halt'>HALTED: {e(status.get('halt_reason'))}</div>")
    parts.append(f"<div class='story'>{e(status.get('story'))}</div>")
    hb = f"heartbeat {e(status.get('heartbeat_age_s'))} s ago" + (" (STALE)" if stale else "")
    parts.append(f"<small>{hb} · updated {e(status.get('updated'))} · now: {e(status.get('current_step'))}</small>")
    parts.append("<h2>Trust</h2><ul>")
    for t in status.get("trust", []):
        cls = "ok" if t.get("state") == "ALLOWED TO ACT" else "rec"
        parts.append(f"<li>{e(t.get('label'))}: <span class='{cls}'>{e(t.get('state'))}</span></li>")
    parts.append("</ul><h2>Active blocks</h2><ul>")
    for b in status.get("blocks", []) or [{"ip": None}]:
        if b.get("ip") is None:
            parts.append("<li>none</li>")
            continue
        v = b.get("verified") or {}
        parts.append(f"<li>{e(b['ip'])}: blocked, expires in {e(b.get('expires_in_s'))} s · verified: "
                     f"listed {e('yes' if v.get('listed') else 'no')}, probe refused {e(v.get('probe'))}</li>")
    parts.append("</ul><h2>Last decisions</h2><ol>")
    parts += [f"<li>{e(d)}</li>" for d in status.get("last_decisions", [])]
    parts.append("</ol><h2>Tool calls (live)</h2><ol>")
    parts += [f"<li>{e(c)}</li>" for c in status.get("tool_calls", [])]
    q = status.get("queue", {})
    parts.append(f"</ol><h2>Queue</h2><p>waiting for your review: {e(q.get('waiting_for_review', 0))} · "
                 f"blocked: {e(q.get('blocked', 0))}</p>")
    parts.append(f"<h2>Cost so far</h2><p>{e(status.get('cost'))}</p>")
    parts.append(f"<h2>AI</h2><p>{e((status.get('ai') or {}).get('mode'))}</p></body></html>")
    return "".join(parts)


class StatusServer:
    def __init__(self, run_dir, port=None):
        self.path = os.path.join(run_dir, "status.json")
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
                    body, ctype = render(status).encode("utf-8"), "text/html; charset=utf-8"
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
                self.end_headers()
                self.wfile.write(body)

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
