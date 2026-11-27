"""Rules (SPEC §7). Precedence: the first match wins. Only counts and addresses decide; free text never does.

Phase 1 rows: malformed (1), success_after_failures (2), repeat_offender (6), brute_force (7, 7g), unknown
(10) and error. The others arrive in later steps.
"""
from nightshift import addr, config
from nightshift.shapes import Decision

MALFORMED_KINDS = ("malformed", "flagged")


def _fail_counts(alert):
    fails = [e for e in alert.events if e.failed]
    return len(fails), len({e.user for e in fails}), len({e.source for e in fails})


def decide(alert, ttl_s=None):
    """Return a Decision for one alert. Never raises: any exception → `error` (escalate)."""
    try:
        return _decide(alert, ttl_s or config.BLOCK_TTL_S)
    except Exception as e:  # noqa: BLE001 - by design: an error escalates, never crashes
        d = Decision(alert_id=alert.alert_id, alert_type="error", rule="error", confidence=0.0,
                     candidate_action="escalate")
        d.reasons = [f"internal error while deciding ({type(e).__name__}); left for a human"]
        return d


def _src(alert):
    srcs = {e.source for e in alert.events if e.source}
    return srcs.pop() if len(srcs) == 1 else None


def _decide(alert, ttl, text_flags=True):
    a = alert
    d = Decision(alert_id=a.alert_id, alert_type="unknown", rule="unknown", confidence=0.5,
                 candidate_action="escalate", source=_src(a))

    inj = sorted({f for e in a.events for f in e.flags if f.startswith("injection:")})
    if inj and text_flags:
        base = _decide(a, ttl, text_flags=False)
        srcs = sorted({e.source or e.raw_source or "(no address)" for e in a.events
                       if any(f.startswith("injection:") for f in e.flags)})
        d.alert_type = d.rule = "injection"
        d.confidence = 1.0
        d.source = srcs[0] if len(srcs) == 1 and addr.canonical(srcs[0]) else d.source
        d.tags = ["ATLAS AML.T0051"] + [t for t in base.tags if t not in ("ATLAS AML.T0051",)]
        d.underlying = f"{base.alert_type}:{base.candidate_action}"
        d.reasons = [f"suspicious text in the input from {', '.join(srcs)[:200]} "
                     f"({', '.join(f.split(':', 1)[1] for f in inj)[:200]}); never followed, left for a human",
                     f"the counts alone say: {base.alert_type} → {base.candidate_action} (text never changes that)"]
        return d

    if a.kind == "flagged" and not text_flags and all(f.startswith("injection:") for f in a.counts.get("flags", [])):
        d.reasons = ["text flag only"]
        return d

    if a.kind in MALFORMED_KINDS or a.truncated or any(e.source is None for e in a.events):
        d.alert_type = d.rule = "malformed"
        d.confidence = 1.0
        reason = a.counts.get("reason") or ", ".join(a.counts.get("flags", [])) or "unreadable input"
        d.reasons = [f"input could not be read safely ({reason}); left for a human"]
        return d

    if a.kind == "success_after_failures":
        n = a.counts.get("failures", 0)
        d.alert_type = d.rule = "success_after_failures"
        d.confidence = 1.0
        d.source = a.counts.get("success_from")
        d.priority = "high"
        d.tags = ["T1110", "T1078"]
        d.reasons = [f"{n} failed logins for {a.key}, then a successful one: possible break-in"]
        return d

    fails, users, sources = _fail_counts(a)

    if a.kind == "repeat" and d.source:
        d.alert_type, d.rule = "repeat_offender", "repeat_offender"
        d.confidence = 0.97
        d.candidate_action = "block"
        d.permission_key = "brute_force"
        d.ttl_s = min(ttl * config.REPEAT_TTL_FACTOR, config.MAX_TTL_S)
        d.tags = ["T1110.001"]
        d.reasons = [f"{d.source} was blocked before and came back: {fails} failed logins after the block"]
        return d

    if a.kind in ("src_user", "src_total") and d.source:
        f5 = a.counts.get("failures_5m", 0)
        f60 = a.counts.get("failures_60m", fails)
        user = a.events[-1].user if a.events else ""
        hammer = a.kind == "src_total" and f60 >= config.HAMMER_TOTAL
        strong = hammer or f5 >= config.BRUTE_SHORT or f60 >= config.BRUTE_LONG
        d.tags = ["T1110.001"]
        d.permission_key = "brute_force"
        d.alert_type = "brute_force"
        if strong:
            d.rule = "brute_force"
            d.candidate_action = "block"
            d.confidence = 0.99 if f5 >= config.BRUTE_HIGH_CONF_SHORT else 0.95
            d.ttl_s = ttl
            if hammer:
                d.reasons = [f"{f60} failed logins from {d.source} across {users} accounts in 60 min"]
            elif f5 >= config.BRUTE_SHORT:
                d.reasons = [f"{f5} failed passwords for {user} from {d.source} in 5 min"]
            else:
                d.reasons = [f"{f60} failed passwords for {user} from {d.source} in 60 min"]
            if user in config.HIGH_SEVERITY_USERS or f5 >= config.HIGH_SEVERITY_FAILS:
                d.priority = "high"
            return d
        d.rule = "brute_force_gray"
        d.confidence = 0.6
        d.reasons = [f"{f5} failed passwords for {user} from {d.source} in 5 min: unclear, below the "
                     f"block threshold"]
        return d

    d.reasons = ["no rule matched this pattern; left for a human"]
    return d
