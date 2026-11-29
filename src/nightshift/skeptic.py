"""The login job's knowledge for the gate (SPEC §8, §11): the skeptic's independent recount, the collateral and
stuffing guards, severity and the evidence summary. The gate and the rest of the trust engine hold none of this
(SPEC §1, test DOM-01); they receive it as `LoginDomain`.
"""
import ipaddress

from nightshift import config
from nightshift.text import esc


class LoginDomain:
    plain = {
        "collateral": "other people logged in successfully from this address recently",
        "stuffing": "many different accounts logged in from here: possible credential stuffing",
    }

    def __init__(self, builder=None, honeypot=False):
        self.builder = builder
        # replay-real (honeypot data): a success is the honeypot accepting an attacker, never a real user, so it
        # never counts as "other users logged in here" for the collateral or stuffing guards
        self.honeypot = honeypot

    def recount(self, decision, alert):
        return skeptic(decision, alert)

    def others_guard(self, d, target, now, closing):
        if self.builder is None or self.honeypot:
            return None
        users = self.builder.successes_from(target, now)
        if len(users) >= 5:
            d.tags = sorted(set(d.tags) | {"T1110.004"})
            return "stuffing"
        if users and not closing:
            return "collateral"
        return None

    def high_severity(self, d, alert):
        if d.alert_type == "repeat_offender":
            return True
        fails = [e for e in alert.events if e.failed]
        return any(e.user in config.HIGH_SEVERITY_USERS for e in fails) or len(fails) >= config.HIGH_SEVERITY_FAILS

    def evidence(self, alert):
        return saw_from_alert(alert)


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


def saw_from_alert(alert):
    refs, flags = [], set()
    for e in alert.events[:20]:
        if e.ref:
            refs.append({"file": esc(e.ref.file, 80), "offset": e.ref.offset, "line": e.ref.line_no})
        flags.update(e.flags)
    first = alert.events[0] if alert.events else None
    counts = {k: (esc(v) if isinstance(v, str) else v) for k, v in alert.counts.items()
              if k not in ("raw", "ref")}
    saw = {"trigger": alert.kind, "key": esc(alert.key, 160), "events": len(alert.events),
           "truncated": alert.truncated, "counts": counts, "line_refs": refs, "flags": sorted(flags)}
    if "ref" in alert.counts:
        saw["line_refs"] = [alert.counts["ref"]]
    if "raw" in alert.counts:
        saw["raw"] = esc(alert.counts["raw"], 200)
    if first is not None:
        saw["sample"] = {"user": esc(first.user, config.LIMIT_USER), "source": esc(first.raw_source, 80),
                         "user_agent": esc(first.user_agent, 120)}
    users = sorted({esc(e.user, config.LIMIT_USER) for e in alert.events if e.user})
    saw["users"] = users[:20]
    saw["failures"] = sum(1 for e in alert.events if e.outcome in ("failure", "invalid_user"))
    if alert.parent_id is not None:
        saw["parent_alert_id"] = alert.parent_id
    if alert.window_start is not None:
        saw["window"] = [alert.window_start.isoformat(), alert.window_end.isoformat()]
    return saw
