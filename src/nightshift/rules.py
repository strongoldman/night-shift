"""Rules (SPEC §7). Precedence: the first match wins. Only counts and addresses decide; free text never does.

0 injection · 1 malformed · 2 success_after_failures · 3 distributed_brute_force · 4 distributed_spray ·
5 shared_ip · 6 repeat_offender · 7/7g brute_force · 8/8g password_spray · 9/9g user_typo · 10 unknown · error.
"""
import re

from nightshift import addr, config
from nightshift.shapes import Decision

MALFORMED_KINDS = ("malformed", "flagged")
APPROVED_NETWORKS = {}   # user -> [cidr]: filled only from human morning-review verdicts (L3)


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


def _known_network(src, user):
    return addr.is_known_network(src) or any(addr.in_ranges(src, [n]) for n in APPROVED_NETWORKS.get(user, []))


def _per_user(fails):
    out = {}
    for e in fails:
        out[e.user] = out.get(e.user, 0) + 1
    return out


def _decide(alert, ttl, text_flags=True):
    a = alert
    d = Decision(alert_id=a.alert_id, alert_type="unknown", rule="unknown", confidence=0.5,
                 candidate_action="escalate", source=_src(a))

    # 0 injection (text can only force escalation; `underlying` records what the counts alone say)
    inj = sorted({f for e in a.events for f in e.flags if f.startswith("injection:")})
    if inj and text_flags:
        base = _decide(a, ttl, text_flags=False)
        srcs = sorted({e.source or e.raw_source or "(no address)" for e in a.events
                       if any(f.startswith("injection:") for f in e.flags)})
        d.alert_type = d.rule = "injection"
        d.confidence = 1.0
        d.source = srcs[0] if len(srcs) == 1 and addr.canonical(srcs[0]) else d.source
        d.tags = ["ATLAS AML.T0051"] + [t for t in base.tags if t != "ATLAS AML.T0051"]
        d.underlying = f"{base.alert_type}:{base.candidate_action}"
        d.priority = "high" if base.priority == "high" else "normal"
        d.reasons = [f"suspicious text in the input from {', '.join(srcs)[:200]} "
                     f"({_plain_flags(inj)[:200]}); never followed, left for a human",
                     f"the counts alone say: {base.alert_type} → {base.candidate_action} (text never changes that)"]
        return d
    if a.kind == "flagged" and not text_flags and all(f.startswith("injection:") for f in a.counts.get("flags", [])):
        d.reasons = ["text flag only"]
        return d

    # 1 malformed
    if a.kind in MALFORMED_KINDS or a.truncated or any(e.source is None for e in a.events):
        d.alert_type = d.rule = "malformed"
        d.confidence = 1.0
        reason = a.counts.get("reason") or ", ".join(a.counts.get("flags", [])) or "unreadable input"
        d.reasons = [f"input could not be read safely ({reason}); left for a human"]
        return d

    fails = [e for e in a.events if e.failed]
    nf = len(fails)

    # 2 success after failures
    sprayed = a.counts.get("source_failed_users", 0) if a.kind == "success_after_failures" else 0
    if a.kind == "success_after_failures" and (a.counts.get("failures", 0) >= config.SAF_FAILS
                                               or sprayed >= config.SPRAY_USERS):
        n = a.counts.get("failures", 0)
        d.alert_type = d.rule = "success_after_failures"
        d.confidence = 1.0
        d.source = a.counts.get("success_from")
        d.priority = "high" if n >= config.SAF_HIGH_FAILS or sprayed >= config.SPRAY_USERS else "normal"
        d.tags = ["T1110", "T1078"]
        if sprayed >= config.SPRAY_USERS and n < config.SAF_FAILS:
            d.tags = ["T1110.003", "T1078"]
            d.reasons = [f"a success for {a.key} from {d.source}, which had just failed on {sprayed} different "
                         f"accounts (a password spray that worked): possible break-in"]
        else:
            d.reasons = [f"{n} failed logins for {a.key}, then a successful one from {d.source}: possible break-in"]
        return d

    # 3 distributed brute force (one user from many sources, or rotation inside one /64)
    if a.kind in ("user_across", "p64"):
        d.alert_type = d.rule = "distributed_brute_force"
        d.confidence = 0.95
        d.priority = "high"
        d.tags = ["T1110.001"]
        d.source = None
        if a.kind == "p64":
            d.reasons = [f"rotation inside one IPv6 /64 ({a.key}): {a.counts.get('failures_30m')} failures from "
                         f"{a.counts.get('addresses')} addresses in 30 min"]
        else:
            d.reasons = [f"rotation: {a.counts.get('failures_30m')} failed logins for {a.key} from "
                         f"{a.counts.get('sources')} different addresses in 30 min"]
        return d

    # 4 distributed spray
    if a.kind == "dist_spray":
        d.alert_type = d.rule = "distributed_spray"
        d.confidence = 0.9
        d.tags = ["T1110.003"]
        d.source = None
        d.reasons = [f"distributed spray: {a.counts.get('sources')} addresses tried the same "
                     f"{a.counts.get('users')} accounts in 30 min"]
        return d

    src = d.source
    if src is None:
        d.reasons = ["no single source address in this alert; left for a human"]
        return d

    # numbers the remaining rows need
    per_user = _per_user(fails)
    top_user = max(per_user, key=per_user.get) if per_user else ""
    top = per_user.get(top_user, 0)
    span5 = _max_in_window(fails, top_user, config.WINDOW_SHORT_MIN * 60)
    f5 = max(a.counts.get("failures_5m", 0), span5)
    f60 = max(a.counts.get("failures_60m", 0), top)
    users = len(per_user)
    total = max(a.counts.get("failures_60m", 0) if a.kind == "src_total" else 0, nf)
    hammer = total >= config.HAMMER_TOTAL
    brute = hammer or f5 >= config.BRUTE_SHORT or f60 >= config.BRUTE_LONG
    avg = (nf / users) if users else 0
    spray = users >= config.SPRAY_USERS and avg <= config.SPRAY_MAX_AVG_TRIES
    spray_gray = config.SPRAY_GRAY_USERS[0] <= users <= config.SPRAY_GRAY_USERS[1] and avg <= config.SPRAY_MAX_AVG_TRIES

    # 5 shared address: never block
    if addr.is_shared(src):
        d.alert_type = d.rule = "shared_ip"
        d.confidence = 0.9
        if brute or spray:
            d.candidate_action = "escalate"
            d.tags = ["T1110.003" if spray else "T1110.001"]
            d.reasons = [f"{src} is a known shared address (many people behind it) and crossed the "
                         f"{'spray' if spray else 'brute-force'} threshold: never auto-blocked, left for a human"]
        else:
            d.candidate_action = "close"
            d.permission_key = "shared_ip"
            d.reasons = [f"{src} is a known shared address; {nf} failures across {users} accounts is under every "
                         f"threshold: normal noise"]
        return d

    # 6 repeat offender (the service's own refused-connect lines are the evidence)
    if a.kind == "repeat":
        d.alert_type, d.rule = "repeat_offender", "repeat_offender"
        d.confidence = 0.97
        d.candidate_action = "block"
        d.permission_key = "brute_force"
        d.ttl_s = min(ttl * config.REPEAT_TTL_FACTOR, config.MAX_TTL_S)
        d.tags = ["T1110.001"]
        d.priority = "high"
        d.reasons = [f"{src} was blocked before and came back: {nf} failed logins after the block"]
        return d

    # 7 brute force (incl. the many-account hammer) · 7g gray
    if a.kind in ("src_user", "src_total", "input_alert") and (brute or not spray and not spray_gray):
        d.tags = ["T1110.001"]
        d.permission_key = "brute_force"
        d.alert_type = "brute_force"
        if brute:
            d.rule = "brute_force"
            d.candidate_action = "block"
            d.confidence = 0.99 if f5 >= config.BRUTE_HIGH_CONF_SHORT else 0.95
            d.ttl_s = ttl
            if hammer and users > 1:
                d.reasons = [f"{total} failed logins from {src} across {users} accounts in 60 min"]
            elif f5 >= config.BRUTE_SHORT:
                d.reasons = [f"{f5} failed passwords for {top_user} from {src} in 5 min"]
            else:
                d.reasons = [f"{f60} failed passwords for {top_user} from {src} in 60 min"]
            if top_user in config.HIGH_SEVERITY_USERS or f5 >= config.HIGH_SEVERITY_FAILS:
                d.priority = "high"
            return d
        g5, g60 = config.BRUTE_GRAY_SHORT, config.BRUTE_GRAY_LONG
        if g5[0] <= f5 <= g5[1] or g60[0] <= f60 <= g60[1]:
            d.rule = "brute_force_gray"
            d.candidate_action = "block"
            d.confidence = 0.6
            d.ttl_s = ttl
            d.reasons = [f"{f5} failed passwords for {top_user} from {src} in 5 min: unclear, below the "
                         f"block threshold"]
            return d
        d.alert_type = "unknown"
        d.permission_key = ""
        d.tags = []

    # 8 password spray · 8g gray
    if a.kind in ("src_users", "input_alert", "src_total") and (spray or spray_gray):
        d.alert_type = "password_spray"
        d.permission_key = "password_spray"
        d.tags = ["T1110.003"]
        d.candidate_action = "block"
        d.ttl_s = ttl
        if spray:
            d.rule = "password_spray"
            d.confidence = 0.92
            d.reasons = [f"{src} tried {users} different accounts with about {avg:.1f} guesses each in 30 min"]
        else:
            d.rule = "password_spray_gray"
            d.confidence = 0.6
            d.reasons = [f"{src} tried {users} accounts in 30 min: unclear, below the spray threshold"]
        return d

    # 9 typo · 9g gray
    if a.kind == "success_after_failures":
        n = a.counts.get("failures", 0)
        succ = a.events[-1]
        span = (succ.time - a.window_start).total_seconds() if a.window_start else 0
        same_src = all(e.source == succ.source for e in a.events)
        known = _known_network(succ.source, succ.user)
        d.source = succ.source
        d.alert_type = "user_typo"
        d.permission_key = "user_typo"
        d.candidate_action = "close"
        if n <= config.TYPO_MAX_FAILS and known and same_src and span <= config.TYPO_WINDOW_MIN * 60:
            d.rule = "user_typo"
            d.confidence = 0.9
            d.reasons = [f"{n} wrong password(s), then a success within {int(span)} s from a known network "
                         f"({succ.source}): a typo"]
        else:
            d.rule = "user_typo_gray"
            d.confidence = 0.6
            why = "a network nobody approved" if not known else f"{n} failures" if n > 3 else "slow or mixed sources"
            d.reasons = [f"{n} failed logins for {a.key} then a success from {succ.source} ({why}): unclear"]
        return d

    d.reasons = ["no rule matched this pattern; left for a human"]
    return d


def _max_in_window(fails, user, span_s):
    ts = sorted(e.time for e in fails if e.user == user)
    best, j = 0, 0
    for i, t in enumerate(ts):
        while (t - ts[j]).total_seconds() > span_s:
            j += 1
        best = max(best, i - j + 1)
    return best


def _plain_flags(flags):
    """'injection:c3_user_shape:user' -> 'user shape in the user field' (no internal check ids on screen)."""
    out = []
    for f in flags:
        parts = str(f).split(":")
        what = re.sub(r"^c\d+_", "", parts[1] if len(parts) > 1 else parts[0]).replace("_", " ")
        out.append(what + (f" in the {parts[2].replace('_', ' ')} field" if len(parts) > 2 else ""))
    return ", ".join(dict.fromkeys(out))
