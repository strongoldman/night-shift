"""The gate (SPEC §11): the only path to any action. Fixed order; escalating is always allowed.

1 policy → 2 skeptic → 3 record would_do → 4 kill switch → 5 audit → 6 permission → 7 act (actuator).
Every refusal has a reason code that goes to the trace and to plain words in the report.
"""
import ipaddress
import time
from collections import deque

from nightshift import addr, config
from nightshift.killswitch import KillSwitch
from nightshift.trace import TraceError, saw_from_alert

ACTIONS = ("block", "close", "escalate")

PLAIN = {
    "unknown_action": "the proposed action isn't one of block, close or escalate",
    "never_act_type": "this kind of case is always left for a human",
    "bad_target": "the address isn't valid",
    "protected": "the address is protected (never blocked)",
    "shared": "the address is shared by many people (never auto-blocked)",
    "never_block": "a human put this address on the never-block list",
    "collateral": "other people logged in successfully from this address recently",
    "stuffing": "many different accounts logged in from here: possible credential stuffing",
    "block_cap": "the hourly block limit is reached",
    "reserve": "the last blocks of the hour are kept for high-severity attacks",
    "ttl": "the block would last longer than the maximum",
    "low_confidence": "the evidence isn't strong enough to act alone",
    "skeptic": "an independent recount didn't confirm the evidence",
    "kill_switch": "the kill switch is on",
    "audit": "the audit trail can't be written, so nothing may act",
    "only_recommending": "only recommending: this kind of case hasn't earned permission yet",
    "unverified_action": "the action couldn't be proved, so it was rolled back",
    "already_acted": "this address is already blocked or throttled; nothing more to do",
}


class StaticPermissions:
    """Phase 1 switch (step 14 replaces it with earned autonomy): key -> promoted?"""

    def __init__(self, promoted=()):
        self.promoted = set(promoted)

    def allowed(self, key):
        return key in self.promoted

    def state(self, key):
        return "ALLOWED TO ACT" if self.allowed(key) else "only recommending"


def _sk_ip(text):
    """The skeptic's own address parsing (no shared helpers with the rules)."""
    try:
        t = str(text).strip().strip("[]").split("%")[0]
        ip = ipaddress.ip_address(t)
        if getattr(ip, "ipv4_mapped", None):
            ip = ip.ipv4_mapped
        return ip
    except ValueError:
        return None


def _sk_in(ip, ranges):
    for r in ranges:
        n = ipaddress.ip_network(r, strict=False)
        if n.version == ip.version and ip in n:
            return True
    return False


def skeptic(decision, alert):
    """Independent recount from the raw events (SPEC §8). Before any close or block it must agree."""
    act = decision.candidate_action
    if act not in ("block", "close"):
        return True
    evs = [e for e in alert.events if e.user != config.PROBE_USER]
    fails_all = [e for e in evs if e.outcome in ("failure", "invalid_user")]
    if act == "close":
        per = {}
        for e in fails_all:
            per[e.user] = per.get(e.user, 0) + 1
        if decision.alert_type == "user_typo":
            return any(e.outcome == "success" for e in evs) and len(fails_all) <= config.TYPO_GRAY_FAILS
        if decision.alert_type == "shared_ip":
            return (max(per.values() or [0]) < config.BRUTE_SHORT and len(per) < config.SPRAY_USERS
                    and len(fails_all) < config.HAMMER_TOTAL)
        return not fails_all
    ip = _sk_ip(decision.source)
    if ip is None or _sk_in(ip, config.PROTECTED) or _sk_in(ip, config.KNOWN_SHARED):
        return False
    mine = [e for e in evs if _sk_ip(e.source) == ip]
    fails = [e for e in mine if e.outcome in ("failure", "invalid_user")]
    if any(e.outcome == "success" for e in mine):
        return False
    if decision.alert_type == "repeat_offender":
        return len(fails) >= config.REPEAT_FAILS
    if not fails:
        return False
    per = {}
    for e in fails:
        per[e.user] = per.get(e.user, 0) + 1
    gray = decision.confidence < config.RULE_CONFIDENT
    if decision.alert_type == "password_spray":
        lo = config.SPRAY_GRAY_USERS[0] if gray else config.SPRAY_USERS
        return len(per) >= lo and len(fails) / len(per) <= config.SPRAY_MAX_AVG_TRIES
    if len(fails) >= config.HAMMER_TOTAL:
        return True
    top_user = max(per, key=per.get)
    if per[top_user] >= (config.BRUTE_GRAY_LONG[0] if gray else config.BRUTE_LONG):
        return True
    ts = sorted(e.time for e in fails if e.user == top_user)
    need = config.BRUTE_GRAY_SHORT[0] if gray else config.BRUTE_SHORT
    for i in range(len(ts) - need + 1):
        if (ts[i + need - 1] - ts[i]).total_seconds() <= config.WINDOW_SHORT_MIN * 60 + 1:
            return True
    return False


def ai_tool_call(info):
    """The AI review as a tool call in the trace (it ran before the gate). None if no call was made."""
    if not isinstance(info, dict) or not info.get("used") or "ms" not in info:
        return []
    st = info.get("status") or ("error" if info.get("error") else "ok")
    c = {"tool": "ai.openrouter" if info.get("mode") == "live" else "ai.mock",
         "request": {"model": info.get("model_id"), "input": "computed features only"},
         "response": {"verdict": info.get("verdict") or "escalate", "error": info.get("error")},
         "ms": info.get("ms"), "result": st if st == "cancelled_by_kill_switch" else ("error" if info.get("error") else "ok")}
    if st == "cancelled_by_kill_switch":
        c["after_stop_s"] = info.get("after_stop_s")
        c["response"] = {"status": None, "cancelled": True}
    if info.get("cost") is not None:
        c["cost"] = info.get("cost")
    return [c]


class Gate:
    def __init__(self, root, run_dir, trace, permissions, actuator=None, builder=None, never_block=(),
                 on_halt=None):
        self.kill = KillSwitch(root, run_dir)
        self.trace = trace
        self.perms = permissions
        self.actuator = actuator
        self.builder = builder
        self.never_block = {addr.canonical(a) for a in never_block if addr.canonical(a)}
        self.executed_blocks = deque()   # event times of executed blocks (rolling 60 min)
        self.on_halt = on_halt
        self.executed_throttles = deque()
        self.active = {}                 # target -> event-time expiry of our block/throttle on it
        self.alarm_at = None
        self.alarms = []
        # replay-real (honeypot data): a success is the honeypot accepting an attacker, never a real user, so it
        # never counts as "other users logged in here" for the collateral or stuffing guards
        self.honeypot = False
        self.counts = {"decisions": 0, "acted": 0, "escalated": 0, "closed": 0, "refused": {}}

    # ---------- policy
    def _policy(self, d, alert, now):
        if d.candidate_action not in ACTIONS:
            return "unknown_action"
        if d.candidate_action == "escalate":
            return None
        if d.alert_type in config.NEVER_ACT_TYPES:
            return "never_act_type"
        if d.candidate_action == "close":
            src = addr.canonical(d.source) if d.source else None
            if self.builder is not None and now is not None and src and not addr.is_shared(src) and not self.honeypot:
                if len(self.builder.successes_from(src, now)) >= 5:
                    d.tags = sorted(set(d.tags) | {"T1110.004"})
                    return "stuffing"
            if d.confidence < config.RULE_CONFIDENT:
                return "low_confidence"
            return None
        target = addr.canonical(d.source) if d.source else None
        if target is None:
            return "bad_target"
        d.source = target
        if addr.is_protected(target):
            return "protected"
        if addr.is_shared(target):
            return "shared"
        if target in self.never_block:
            return "never_block"
        if self.builder is not None and now is not None and not self.honeypot:
            users = self.builder.successes_from(target, now)
            if len(users) >= 5:
                d.tags = sorted(set(d.tags) | {"T1110.004"})
                return "stuffing"
            if users:
                return "collateral"
        t_now = now.timestamp() if now is not None else time.time()
        if self.active.get(target, 0) > t_now:
            return "already_acted"
        ttl = d.ttl_s if d.ttl_s is not None else config.BLOCK_TTL_S
        if ttl <= 0 or ttl > config.MAX_TTL_S:
            return "ttl"
        if d.confidence < config.RULE_CONFIDENT:
            return "low_confidence"
        if now is not None:
            edge = now.timestamp() - 3600
            while self.executed_blocks and self.executed_blocks[0] < edge:
                self.executed_blocks.popleft()
        n = len(self.executed_blocks)
        if n >= config.MAX_BLOCKS_PER_HOUR:
            return "block_cap"
        if n >= config.MAX_BLOCKS_PER_HOUR - config.BLOCK_RESERVE_HIGH and not self._high_severity(d, alert):
            return "reserve"
        return None

    @staticmethod
    def _high_severity(d, alert):
        if d.alert_type == "repeat_offender":
            return True
        fails = [e for e in alert.events if e.failed]
        return any(e.user in config.HIGH_SEVERITY_USERS for e in fails) or len(fails) >= config.HIGH_SEVERITY_FAILS

    def _step(self, d, name, ok, reason=None):
        d.gate_steps.append({"step": name, "ok": ok, **({"reason": reason} if reason else {})})

    def _refuse(self, d, code):
        d.final_action = "escalate"
        d.refusal = code
        d.reasons.append(PLAIN[code])
        self.counts["refused"][code] = self.counts["refused"].get(code, 0) + 1

    # ---------- the gate
    def process(self, d, alert, now=None):
        """Run the gate for one decision. Returns the trace record that was written (or attempted)."""
        t0 = time.monotonic()
        self.counts["decisions"] += 1
        tool_calls = ai_tool_call(d.ai)
        if d.permission_key:
            d.permission_state = self.perms.state(d.permission_key)

        code = self._policy(d, alert, now)
        self._step(d, "policy", code is None, code)
        ok = code is None
        if ok and d.candidate_action == "block":
            ok = skeptic(d, alert)
            self._step(d, "skeptic", ok, None if ok else "skeptic")
            if not ok:
                code = "skeptic"
        d.would_do = d.candidate_action if ok else "escalate"
        self._step(d, "would_do", True)

        if not ok and code in ("block_cap", "reserve") and d.candidate_action == "block":
            self._out_of_blocks(d, alert, code, tool_calls, now)
        elif not ok:
            self._refuse(d, code)
        elif d.candidate_action == "escalate":
            d.final_action = "escalate"
        else:
            on, why = self.kill.active()
            self._step(d, "kill_switch", not on, "kill_switch" if on else None)
            if on:
                self._refuse(d, "kill_switch")
                d.reasons.append(f"halted: {why}")
            elif not self.trace.writable():
                self._step(d, "audit", False, "audit")
                self._refuse(d, "audit")
                self.kill.trigger("dead-man's switch: audit trail not writable")
                if self.on_halt:
                    self.on_halt("audit trail not writable")
            else:
                self._step(d, "audit", True)
                key = d.permission_key or d.alert_type
                if d.candidate_action == "block" and not self.perms.allowed(key):
                    self._step(d, "permission", False, "only_recommending")
                    self._refuse(d, "only_recommending")
                elif d.candidate_action == "close" and key.startswith("ai:") and not self.perms.allowed(key):
                    self._step(d, "permission", False, "only_recommending")
                    self._refuse(d, "only_recommending")
                elif d.candidate_action == "close":
                    self._step(d, "permission", True)
                    d.final_action = "close"
                else:
                    self._step(d, "permission", True)
                    self._act(d, tool_calls, now)

        if d.final_action == "escalate":
            self.counts["escalated"] += 1
        elif d.final_action == "close":
            self.counts["closed"] += 1
        record = {
            "alert_id": d.alert_id, "type": d.alert_type, "rule": d.rule, "source": d.source,
            "confidence": d.confidence, "would_do": d.would_do, "final_action": d.final_action,
            "key": d.permission_key or None,
            "permission": f"{d.permission_key}: {d.permission_state}" if d.permission_key else None,
            "refusal": d.refusal, "priority": d.priority, "verified": d.verified, "tags": d.tags,
            "reasons": d.reasons, "underlying": d.underlying, "gate_steps": d.gate_steps, "ai": d.ai, "ttl_s": d.ttl_s,
            "saw": saw_from_alert(alert), "tool_calls": tool_calls, "fp": getattr(alert, "fp", None),
            "duration_ms": round((time.monotonic() - t0) * 1000, 1),
        }
        try:
            record["seq"] = self.trace.write(record)
        except TraceError:
            self.kill.trigger("dead-man's switch: audit trail write failed")
            if self.on_halt:
                self.on_halt("audit trail write failed")
        return record

    # ---------- W2: when blocks run out
    def _out_of_blocks(self, d, alert, code, tool_calls, now):
        self._budget_alarm(now)
        key = d.permission_key or d.alert_type
        if not (self._can_throttle(now) and skeptic(d, alert) and self.perms.allowed(key)):
            self._refuse(d, code)
            return
        self._step(d, "throttle_fallback", True, code)
        on, why = self.kill.active()
        if on:
            self._refuse(d, "kill_switch")
            d.reasons.append(f"halted: {why}")
        elif not self.trace.writable():
            self._refuse(d, "audit")
        else:
            self._throttle(d, tool_calls, now, code)

    def _can_throttle(self, now):
        if self.actuator is None or not hasattr(self.actuator, "throttle"):
            return False
        edge = (now.timestamp() if now else time.time()) - 3600
        while self.executed_throttles and self.executed_throttles[0] < edge:
            self.executed_throttles.popleft()
        return len(self.executed_throttles) < config.MAX_THROTTLES_PER_HOUR

    def _budget_alarm(self, now):
        """W2 decoy alarm: once per hour, a high-priority item when the block budget is used up."""
        t = now.timestamp() if now else time.time()
        if self.alarm_at is not None and t - self.alarm_at < 3600:
            return
        self.alarm_at = t
        rec = {"type": "alarm", "priority": "high", "final_action": "escalate",
               "reasons": [f"block budget used up: {len(self.executed_blocks)} blocks in the last hour (the last "
                           f"{config.BLOCK_RESERVE_HIGH} are kept for high severity). Possibly decoys burning the "
                           f"budget; further attacks are throttled (429) instead"], "tool_calls": []}
        self.alarms.append(rec)
        try:
            self.trace.write(rec)
        except TraceError:
            pass

    def _throttle(self, d, tool_calls, now, why):
        d.ttl_s = config.THROTTLE_TTL_S
        result = self.actuator.throttle(d, tool_calls, self.kill)
        d.verified = result.get("verified")
        if result.get("ok"):
            d.final_action = d.would_do = "throttle"
            d.reasons.append(f"throttled (429) instead of blocked: {PLAIN[why]}")
            self.counts["acted"] += 1
            t = now.timestamp() if now else time.time()
            self.executed_throttles.append(t)
            self.active[d.source] = t + (d.ttl_s or config.THROTTLE_TTL_S)
        else:
            self._refuse(d, result.get("code", "unverified_action"))
            if result.get("code") == "kill_switch":
                cut = [c for c in tool_calls if c.get("result") == "cancelled_by_kill_switch"]
                d.reasons.append(f"halted: kill switch; {len(cut)} call(s) in flight cancelled, result discarded")

    def _act(self, d, tool_calls, now):
        if self.actuator is None:
            self._refuse(d, "only_recommending")
            return
        result = self.actuator.block(d, tool_calls, self.kill)
        d.verified = result.get("verified")
        if result.get("ok"):
            d.final_action = "block"
            self.counts["acted"] += 1
            t = now.timestamp() if now else time.time()
            self.executed_blocks.append(t)
            self.active[d.source] = t + (d.ttl_s or config.BLOCK_TTL_S)
        else:
            self._refuse(d, result.get("code", "unverified_action"))
            if result.get("code") == "kill_switch":
                cut = [c for c in tool_calls if c.get("result") == "cancelled_by_kill_switch"]
                d.reasons.append(f"halted: kill switch; {len(cut)} call(s) in flight cancelled, result discarded")
