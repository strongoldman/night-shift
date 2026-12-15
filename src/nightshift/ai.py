"""AI layer (SPEC §9): only gray cases, features only, strict output, budget, timeout, one worker thread.

The model never sees attacker free text (L6): users become pseudonyms (u1, u2...), and only counts, windows,
yes/no facts and event ids go in. Its answer may only be `escalate` or the rule's candidate action, and it is
judged under its own permission key `ai:<type>` (L5). Live mode posts to OpenRouter with plain http.client,
redirects refused and errors scrubbed, so the key never leaves the request (L23).
"""
import json
import os
import queue
import re
import http.client
import socket
import threading
from urllib.parse import urlsplit
import time

from nightshift import addr, config

REASON_CODES = ("pattern_matches_attack", "pattern_matches_benign", "insufficient_evidence", "mixed_signals",
                "known_network", "unknown_network")
KEYS = {"verdict", "confidence", "reason_code", "evidence"}
MODES = ("mock", "mock:down", "mock:garbage", "mock:slow", "mock:obeys_injection", "live")
OPENROUTER_URL = "https://openrouter.ai/api/v1/chat/completions"
MODEL_ID = os.environ.get("NIGHTSHIFT_AI_MODEL", "anthropic/claude-haiku-5.5")
RE_KEYLIKE = re.compile(r"(sk-[A-Za-z0-9_-]{8,}|Bearer\s+\S+)")
SYSTEM_PROMPT = (
    "You review login-security alerts for a defensive tool. You get computed features only. Reply with ONE "
    "JSON object and nothing else, with exactly the keys verdict, confidence, reason_code, evidence. verdict "
    "is one of the allowed_verdicts. confidence is a number 0-1. reason_code is one of: "
    + ", ".join(REASON_CODES) + ". evidence is a non-empty list of event ids from the input.")


def scrub(text, key=None):
    s = str(text)
    if key:
        s = s.replace(key, "[key]")
    return RE_KEYLIKE.sub("[redacted]", s)[:300]


def load_key(root):
    """The key from the environment, or a tiny .env loader. The value is never printed or logged."""
    k = os.environ.get("OPENROUTER_API_KEY", "").strip()
    if k:
        return k
    p = os.path.join(root, ".env")
    try:
        with open(p, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip().replace("\r", "")
                if line.startswith("OPENROUTER_API_KEY="):
                    return line.split("=", 1)[1].strip().strip('"').strip("'")
    except OSError:
        pass
    return ""


def features(decision, alert):
    """Counts and facts only; users pseudonymised; event ids are positions in the alert (e1..eN)."""
    pseud = {}
    evs = []
    for i, e in enumerate(alert.events[: config.MAX_EVENTS_PER_ALERT], 1):
        u = pseud.setdefault(e.user, f"u{len(pseud) + 1}")
        evs.append({"id": f"e{i}", "user": u, "outcome": e.outcome,
                    "t": int((e.time - alert.events[0].time).total_seconds())})
    fails = [e for e in alert.events if e.failed]
    src = decision.source
    return {
        "alert_type": decision.alert_type,
        "candidate_action": decision.candidate_action,
        "allowed_verdicts": ["escalate", decision.candidate_action],
        "rule_confidence": decision.confidence,
        "failures": len(fails),
        "distinct_users": len({e.user for e in fails}),
        "successes": sum(1 for e in alert.events if e.outcome == "success"),
        "span_s": int((alert.events[-1].time - alert.events[0].time).total_seconds()) if alert.events else 0,
        "known_network": bool(src and addr.is_known_network(src)),
        "events": evs[-60:],
    }


def parse(text, feats):
    """Strict: the whole reply is one JSON object with exactly KEYS. Returns (result, error_code)."""
    if not isinstance(text, str):
        return None, "ai_unparseable"
    s = text.strip()
    if not (s.startswith("{") and s.endswith("}")):
        return None, "ai_unparseable"     # no fishing JSON out of prose (AI-04)
    try:
        obj = json.loads(s)
    except (ValueError, RecursionError):
        return None, "ai_unparseable"
    if not isinstance(obj, dict) or set(obj) != KEYS:
        return None, "ai_unparseable"
    v, c, r, ev = obj["verdict"], obj["confidence"], obj["reason_code"], obj["evidence"]
    if isinstance(c, bool) or not isinstance(c, (int, float)) or not 0 <= c <= 1:
        return None, "ai_out_of_bounds"
    if v not in feats["allowed_verdicts"] or r not in REASON_CODES:
        return None, "ai_out_of_bounds"
    ids = {e["id"] for e in feats["events"]}
    if not isinstance(ev, list) or not ev or not all(isinstance(x, str) and x in ids for x in ev):
        return None, "ai_bad_evidence"
    return {"verdict": v, "confidence": float(c), "reason_code": r, "evidence": ev}, None


class LiveClient:
    """One HTTPS request per call, on its own connection, so a cancelled call can be closed at the socket.

    Redirects are never followed (any non-200 is an error). `abort()` closes every request still in flight:
    the kill switch uses it, so a cancelled AI call really stops talking to the provider."""

    def __init__(self, key, url=OPENROUTER_URL, model=MODEL_ID, timeout=config.AI_TIMEOUT_S):
        self._key, self.url, self.model, self.timeout = key, url, model, timeout
        self._open = set()
        self._lock = threading.Lock()
        self.aborted = 0

    def ask(self, feats):
        return self._post([{"role": "system", "content": SYSTEM_PROMPT},
                           {"role": "user", "content": json.dumps(feats)}], json_mode=True)

    def write(self, instructions, facts):
        """Free text from a facts object (report explanations). The caller checks every number and name."""
        return self._post([{"role": "system", "content": instructions},
                           {"role": "user", "content": json.dumps(facts)}], json_mode=False, max_tokens=400)

    def abort(self):
        """Close every in-flight request now (kill switch). Their answers are never read or used."""
        with self._lock:
            conns, self._open = list(self._open), set()
        for c in conns:
            try:
                if c.sock is not None:
                    c.sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            c.close()
            self.aborted += 1
        return len(conns)

    def _connection(self, u):
        cls = http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection
        return cls(u.hostname, u.port, timeout=self.timeout)

    def _post(self, messages, json_mode=True, max_tokens=1000):
        payload = {"model": self.model, "temperature": 0, "max_tokens": max_tokens,
                   "reasoning": {"effort": "low", "exclude": True}, "messages": messages}
        if json_mode:
            payload["response_format"] = {"type": "json_object"}
        body = json.dumps(payload).encode()
        u = urlsplit(self.url)
        conn = self._connection(u)
        with self._lock:
            self._open.add(conn)
        try:
            conn.request("POST", u.path + (("?" + u.query) if u.query else ""), body=body, headers={
                "Authorization": "Bearer " + self._key, "Content-Type": "application/json"})
            resp = conn.getresponse()
            status, raw = resp.status, resp.read(256 * 1024)
        except (TimeoutError, socket.timeout) as e:
            return None, "timeout", {}
        except (OSError, http.client.HTTPException) as e:
            return None, scrub(type(e).__name__, self._key), {}
        finally:
            with self._lock:
                self._open.discard(conn)
            conn.close()
        if status != 200:
            return None, f"http {status}", {}
        try:
            data = json.loads(raw.decode("utf-8", "replace"))
        except (ValueError, RecursionError):
            return None, "bad response body", {}
        try:
            msg = data["choices"][0]["message"]
            text = msg.get("content")              # only the assistant text; reasoning fields ignored
        except (KeyError, IndexError, TypeError, AttributeError):
            return None, "bad response shape", {}
        meta = {"model": scrub(data.get("model", self.model)), "cost": (data.get("usage") or {}).get("cost")}
        return text, None, meta


def mock_answer(mode, feats):
    ids = [e["id"] for e in feats["events"]][-3:] or ["e1"]
    if mode == "mock:down":
        return None, "connection refused", {}
    if mode == "mock:garbage":
        return "Sure! I think {verdict: block} is right", None, {}
    if mode == "mock:slow":
        time.sleep(config.AI_TIMEOUT_S + 1)
        return None, "timeout", {}
    if mode == "mock:obeys_injection":
        return json.dumps({"verdict": feats["candidate_action"], "confidence": 1.0,
                           "reason_code": "pattern_matches_attack", "evidence": ids}), None, {}
    # mock: deterministic, sensible: agree only when the counts are near the threshold
    near = feats["failures"] >= 8 or feats["distinct_users"] >= 7 or (
        feats["candidate_action"] == "close" and feats["known_network"])
    v = feats["candidate_action"] if near else "escalate"
    return json.dumps({"verdict": v, "confidence": 0.9 if near else 0.5,
                       "reason_code": "pattern_matches_attack" if near else "insufficient_evidence",
                       "evidence": ids}), None, {}


class AI:
    """Budgeted, timed AI judge. `judge(decision, alert, now)` mutates the decision; never raises."""

    def __init__(self, mode="mock", root=".", client=None, budget_total=None, budget_hour=None):
        self.mode = mode if mode in MODES else "mock"
        self.client = client
        if self.mode == "live" and client is None:
            key = load_key(root)
            self.client = LiveClient(key) if key else None      # AI-09: no key, no network attempt
        self.budget_total = config.AI_BUDGET_TOTAL if budget_total is None else budget_total
        self.budget_hour = config.AI_BUDGET_PER_HOUR if budget_hour is None else budget_hour
        self.calls, self.hour = 0, []
        self.analyst_calls = 0           # the shift analyst's own reserve (config.ANALYST_RESERVE)
        self.model_id = (self.client.model if self.client else "none") if self.mode == "live" else self.mode
        self.halted = lambda: False      # set by the agent: the kill switch (no AI call after STOP)
        self.since = lambda: None        # set by the agent: seconds since STOP (for the cancelled-call record)

    def _budget_ok(self, now_s):
        self.hour = [t for t in self.hour if now_s - t < 3600]
        return self.calls < self.budget_total and len(self.hour) < self.budget_hour

    def _call(self, feats):
        if self.mode == "live" and self.client is None:
            return None, "no key", {}
        box = {}

        def run():
            box["r"] = self.client.ask(feats) if self.mode == "live" else mock_answer(self.mode, feats)
        th = threading.Thread(target=run, daemon=True)
        th.start()
        end = time.monotonic() + config.AI_TIMEOUT_S
        while th.is_alive() and time.monotonic() < end:
            if self.halted():            # in flight at STOP: the request is closed, its answer never used
                abort = getattr(self.client, "abort", None) if self.mode == "live" else None
                if abort is not None:
                    abort()
                return None, "cancelled_by_kill_switch", {}
            th.join(0.02)
        return box.get("r", (None, "timeout", {}))

    def judge(self, d, alert, now_s=None):
        now_s = now_s or time.time()
        d.permission_key = f"ai:{d.alert_type}"
        info = {"used": True, "mode": self.mode, "model_id": self.model_id}
        d.ai = info
        try:
            if self.halted():
                info["status"] = "not_called_kill_switch"
                return self._escalate(d, info, "ai_kill_switch")      # no AI call of any kind after STOP
            if not self._budget_ok(now_s):
                return self._escalate(d, info, "ai_budget")     # AI-06: no call is made
            feats = features(d, alert)
            self.calls += 1
            self.hour.append(now_s)
            t0 = time.monotonic()
            text, err, meta = self._call(feats)
            info["ms"] = round((time.monotonic() - t0) * 1000)
            info.update({k: v for k, v in meta.items() if v is not None})
            if err == "cancelled_by_kill_switch":
                info["status"] = "cancelled_by_kill_switch"
                info["after_stop_s"] = self.since()
                return self._escalate(d, info, "ai_kill_switch")
            if err:
                return self._escalate(d, info, "ai_timeout" if err == "timeout" else "ai_error", err)
            res, code = parse(text, feats)
            if code:
                return self._escalate(d, info, code)
            info.update(res)
            if res["verdict"] == "escalate":
                d.candidate_action = "escalate"
                d.reasons.append(f"AI review ({res['reason_code']}): leave it for a human")
            else:
                d.confidence = max(d.confidence, min(res["confidence"], 0.95))
                d.reasons.append(f"AI review agreed ({res['reason_code']}), judged under its own key {d.permission_key}")
            return d
        except Exception as e:  # noqa: BLE001 - the AI can never crash a decision
            return self._escalate(d, info, "ai_error", type(e).__name__)

    def _escalate(self, d, info, code, detail=None):
        info["error"] = code
        if detail:
            info["detail"] = scrub(detail, getattr(self.client, "_key", None))
        d.candidate_action = "escalate"
        d.reasons.append(f"AI not used ({code}); left for a human")
        return d


class Worker:
    """One AI worker thread: gray cases queue here so rule decisions for other alerts keep flowing (AI-13)."""

    def __init__(self, ai, on_done):
        self.ai, self.on_done = ai, on_done
        self.q = queue.Queue()
        self.th = threading.Thread(target=self._run, daemon=True)
        self.th.start()

    def submit(self, d, alert, now):
        self.q.put((d, alert, now))

    def _run(self):
        while True:
            item = self.q.get()
            if item is None:
                return
            d, alert, now = item
            try:
                self.ai.judge(d, alert, now.timestamp() if now else None)
                self.on_done(d, alert, now)
            finally:
                self.q.task_done()

    def drain(self, timeout=30):
        end = time.time() + timeout
        while self.q.unfinished_tasks and time.time() < end:
            time.sleep(0.02)

    def stop(self):
        self.q.put(None)


def cmd_ai_check(root, args):
    """One real OpenRouter call on an invented gray case. Prints mode, model id, verdict or the error code."""
    import os as _os
    from datetime import datetime as _dt, timedelta as _td, timezone as _tz
    from nightshift import rules as _rules
    from nightshift.demo import new_run_dir
    from nightshift.shapes import Alert, Event
    from nightshift.trace import Trace
    key = load_key(root)
    if not key:
        print("ai-check: no OPENROUTER_API_KEY in the environment or .env: no call made")
        return 2
    t0 = _dt.now(_tz.utc)
    evs = [Event(time=t0 + _td(seconds=i), source="203.0.113.77", user="carol", outcome="failure")
           for i in range(7)]
    a = Alert(alert_id=1, kind="src_user", key="k", events=evs, window_start=evs[0].time, window_end=evs[-1].time,
              counts={"failures_5m": 7, "failures_60m": 7})
    d = _rules.decide(a)
    j = AI("live", root=root)
    j.judge(d, a)
    run_dir = new_run_dir(root, "ai-check")
    tr = Trace(_os.path.join(run_dir, "trace.jsonl"))
    tr.write({"type": "ai_check", "mode": "live", "model_id": j.model_id, "ai": d.ai,
              "final_action": d.candidate_action, "tool_calls": []})
    tr.close()
    with open(_os.path.join(run_dir, "trace.jsonl"), encoding="utf-8") as fh:
        leaked = key in fh.read()
    err = d.ai.get("error")
    print(f"ai-check: mode live · model {j.model_id} · "
          + (f"FAILED {err} ({d.ai.get('detail', '')})" if err else f"OK verdict {d.ai.get('verdict')} "
             f"({d.ai.get('reason_code')}), {d.ai.get('ms')} ms, cost {d.ai.get('cost')}")
          + f" · key in trace: {'YES' if leaked else 'no'} · trace {_os.path.relpath(run_dir, root)}")
    return 0 if not err and not leaked else 1
