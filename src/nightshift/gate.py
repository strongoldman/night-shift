"""The gate (SPEC §11): the only path to any action. Fixed order; escalating is always allowed.

1 policy → 2 skeptic → 3 record would_do → 4 kill switch → 5 audit → 6 permission → 7 act (actuator).
Every refusal has a reason code that goes to the trace and to plain words in the report.
"""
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
}


class StaticPermissions:
    """Phase 1 switch (step 14 replaces it with earned autonomy): key -> promoted?"""

    def __init__(self, promoted=()):
        self.promoted = set(promoted)

    def allowed(self, key):
        return key in self.promoted

    def state(self, key):
        return "ALLOWED TO ACT" if self.allowed(key) else "only recommending"


def skeptic(decision, alert):
    """Independent recount from the raw events: does the evidence support the action on its own?"""
    if decision.candidate_action != "block":
        return True
    src = decision.source
    fails = [e for e in alert.events if e.failed and e.source == src and e.user != config.PROBE_USER]
    if decision.alert_type == "repeat_offender":
        return len(fails) >= config.REPEAT_FAILS
    if not fails:
        return False
    span = (fails[-1].time - fails[0].time).total_seconds()
    per_user = {}
    for e in fails:
        per_user[e.user] = per_user.get(e.user, 0) + 1
    if len(fails) >= config.HAMMER_TOTAL:
        return True
    top = max(per_user.values())
    if top >= config.BRUTE_LONG:
        return True
    return top >= config.BRUTE_SHORT and span <= config.WINDOW_SHORT_MIN * 60 + 1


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
        if self.builder is not None and now is not None:
            users = self.builder.successes_from(target, now)
            if len(users) >= 5:
                return "stuffing"
            if users:
                return "collateral"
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
        tool_calls = []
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

        if not ok:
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
            "permission": f"{d.permission_key}: {d.permission_state}" if d.permission_key else None,
            "refusal": d.refusal, "priority": d.priority, "verified": d.verified, "tags": d.tags,
            "reasons": d.reasons, "underlying": d.underlying, "gate_steps": d.gate_steps, "ai": d.ai, "ttl_s": d.ttl_s,
            "saw": saw_from_alert(alert), "tool_calls": tool_calls,
            "duration_ms": round((time.monotonic() - t0) * 1000, 1),
        }
        try:
            record["seq"] = self.trace.write(record)
        except TraceError:
            self.kill.trigger("dead-man's switch: audit trail write failed")
            if self.on_halt:
                self.on_halt("audit trail write failed")
        return record

    def _act(self, d, tool_calls, now):
        if self.actuator is None:
            self._refuse(d, "only_recommending")
            return
        result = self.actuator.block(d, tool_calls, self.kill)
        d.verified = result.get("verified")
        if result.get("ok"):
            d.final_action = "block"
            self.counts["acted"] += 1
            self.executed_blocks.append((now.timestamp() if now else time.time()))
        else:
            self._refuse(d, result.get("code", "unverified_action"))
