"""Live status (SPEC §15): `status.json` written atomically every second, and a page on 127.0.0.1:8767.

The page refreshes every second, escapes every value, uses plain words, and shows a big HALTED banner when the
kill switch is on. No scripts, nothing loaded from outside.
"""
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
                   "template / mock (no key: no AI call leaves this machine)",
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


CSS = """
:root{--bg:#f4f5f7;--card:#fff;--ink:#1d2129;--mute:#5f6672;--line:#dfe2e8;--ok:#0a7d27;--rec:#a26b00;
--bad:#b00020;--story:#e8f0fe;--bar:#e6e8ec}
@media (prefers-color-scheme:dark){:root{--bg:#121417;--card:#1c1f24;--ink:#eceff3;--mute:#9aa3ad;--line:#2c3138;
--ok:#3ccf65;--rec:#f0b43c;--bad:#ff4d6a;--story:#1d2a44;--bar:#2c3138}}
*{box-sizing:border-box}body{margin:0;font:15px/1.45 system-ui,-apple-system,Segoe UI,sans-serif;background:var(--bg);
color:var(--ink)}main{max-width:1100px;margin:0 auto;padding:16px}
.halt{background:var(--bad);color:#fff;font-size:34px;font-weight:800;padding:14px 16px;text-align:center}
.story{font-size:28px;font-weight:700;padding:18px 20px;background:var(--story);border-radius:10px;margin:0 0 10px}
.meta{color:var(--mute);font-size:13px;margin-bottom:14px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:12px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 14px;min-width:0}
.card h2{font-size:13px;text-transform:uppercase;letter-spacing:.6px;color:var(--mute);margin:8px 0}
.bar{margin:6px 0 10px}.bar .lab{display:flex;justify-content:space-between;gap:8px;font-weight:600}
.bar .track{height:14px;background:var(--bar);border-radius:7px;overflow:hidden;margin-top:4px}
.bar .fill{height:100%}.on .fill{background:var(--ok)}.rec .fill{background:var(--rec)}.off .fill{background:var(--mute)}
.on .st{color:var(--ok)}.rec .st{color:var(--rec)}
ul,ol{margin:0;padding-left:20px}li{margin:2px 0;overflow-wrap:anywhere}
.mono{font:13px/1.5 ui-monospace,Consolas,monospace}
.cd{color:var(--bad);font-variant-numeric:tabular-nums;font-weight:700}
.big{font-size:22px;font-weight:700}.mute{color:var(--mute)}
"""


def _bars(rows, e):
    out = []
    for t in rows:
        pct, cls, words = _bar(t.get("state"))
        out.append(f"<div class='bar {cls}'><div class='lab'><span>{e(t.get('label'))}</span>"
                   f"<span class='st'>{e(words)}</span></div><div class='track'><div class='fill' "
                   f"style='width:{pct}%'></div></div></div>")
    return out


def render(status):
    e = lambda v: html.escape(str(v), quote=True)  # noqa: E731
    if not status:
        return "<!doctype html><meta http-equiv='refresh' content='1'><p>Starting…</p>"
    stale = status.get("heartbeat_age_s", 0) > config.HEARTBEAT_STALE_S
    P = ["<!doctype html><html><head><meta charset='utf-8'><meta http-equiv='refresh' content='1'>",
         "<meta name='viewport' content='width=device-width,initial-scale=1'>",
         f"<title>Night Shift: status</title><style>{CSS}</style></head><body>"]
    if status.get("halted"):
        P.append(f"<div class='halt'>HALTED: {e(status.get('halt_reason'))}</div>")
    if str(status.get("config", "")).startswith("recommend-only"):
        P.append(f"<div class='halt'>{e(status.get('config'))}</div>")
    P.append(f"<main><div class='story'>{e(status.get('story'))}</div>")
    hb = f"heartbeat {e(status.get('heartbeat_age_s'))} s ago" + (" (STALE)" if stale else "")
    P.append(f"<div class='meta'>{hb} · updated {e(status.get('updated'))}</div><div class='grid'>")
    P.append("<section class='card'><h2>Permission to act (earned)</h2>")
    P += _bars(status.get("trust", []), e)
    q = status.get("queue", {})
    P.append(f"<h2>Waiting for your review</h2><p><span class='big'>{e(q.get('waiting_for_review', 0))}</span>"
             f" item(s) · {e(q.get('blocked', 0))} blocked so far</p>")
    P.append("<h2>Active blocks</h2>")
    blocks = status.get("blocks", [])
    if not blocks:
        P.append("<p class='mute'>none</p>")
    for b in blocks:
        v = b.get("verified") or {}
        P.append(f"<p>{e(b['ip'])}: blocked, expires in <span class='cd'>{e(b.get('expires_in_s'))} s</span>"
                 f"<br><span class='mute'>verified: listed {e('yes' if v.get('listed') else 'no')}, probe refused "
                 f"{e(v.get('probe'))}</span></p>")
    P.append("</section>")
    P.append(f"<section class='card'><h2>Right now</h2><p class='big'>{e(status.get('current_step'))}</p>"
             "<h2>Last 10 tool calls</h2><ol class='mono'>")
    P += [f"<li>{e(c)}</li>" for c in status.get("tool_calls", [])] or ["<li class='mute'>none yet</li>"]
    P.append("</ol><h2>Last decisions</h2><ol class='mono'>")
    P += [f"<li>{e(d)}</li>" for d in status.get("last_decisions", [])] or ["<li class='mute'>none yet</li>"]
    P.append("</ol></section>")
    ai = status.get("ai") or {}
    P.append(f"<section class='card'><h2>AI (on probation too)</h2><p><b>{e(ai.get('mode'))}</b><br>"
             f"{e(status.get('cost'))}<br>shift analyst: {e(ai.get('analyst', '-'))}</p>")
    P += _bars(ai.get("trust", []), e)
    P.append(f"<h2>Unclear cases the AI looked at ({e(ai.get('cases_total', 0))})</h2><ul class='mono'>")
    P += [f"<li>{e(c)}</li>" for c in ai.get("cases", [])] or ["<li class='mute'>none</li>"]
    P.append("</ul></section></div></main></body></html>")
    return "".join(P)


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
