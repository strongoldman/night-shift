"""Actuator (SPEC §12): verified block. block → listed → probe 403, otherwise roll back.

The kill switch is checked right before every external call; once it is on, the sequence stops there.
Request summaries in tool_calls hold the target and TTL only, never the token.
"""
import secrets

from nightshift import config, http


class Actuator:
    def __init__(self, admin_url, login_url, token):
        self.admin_url = admin_url
        self.login_url = login_url
        self._auth = {"Authorization": "Bearer " + token}
        self.errors = {}      # permission key -> count of unverified actions
        self.timeout = 2.0
        self.undo_timeout = 6.0   # taking back our own action may wait longer than placing one

    def _call(self, tool_calls, tool, method, path, body, request_summary, kill=None, timeout=None):
        cancel = (lambda: kill.active()[0]) if kill is not None else None
        st, resp, ms = http.call(method, self.admin_url + path, body, self._auth, timeout or self.timeout,
                                 cancel=cancel)
        if st == http.CANCELLED:
            tool_calls.append(self._cancelled(tool, request_summary, ms, kill))
            return st, None
        tool_calls.append({"tool": tool, "request": request_summary,
                           "response": {"status": st, **_summary(tool, resp, request_summary)},
                           "ms": ms, "result": "ok" if st == 200 else "error"})
        return st, resp

    @staticmethod
    def _cancelled(tool, request_summary, ms, kill):
        """An in-flight call cut off by the kill switch: connection closed, result discarded, never used."""
        return {"tool": tool, "request": request_summary, "response": {"status": None, "cancelled": True},
                "ms": ms, "result": "cancelled_by_kill_switch", "after_stop_s": kill.since()}

    def _halted(self, kill, tool_calls, step):
        on, why = kill.active()
        if on:
            tool_calls.append({"tool": "file.stop", "request": {"before": step}, "response": {"stop": True},
                               "ms": 0, "result": "cancelled_by_kill_switch"})
        return on

    def block(self, d, tool_calls, kill):
        return self._place(d, tool_calls, kill, "block", 403)

    def throttle(self, d, tool_calls, kill):
        return self._place(d, tool_calls, kill, "throttle", 429)

    def listed_blocks(self, tool_calls):
        """Read active blocks back from the service (crash recovery): [(ip, seconds left)]."""
        st, resp = self._call(tool_calls, "admin.list", "GET", "/blocks", None, {"ip": "*"})
        if st != 200 or not isinstance(resp, dict):
            return []
        return [(b.get("ip"), float(b.get("expires_in_s") or 0)) for b in resp.get("blocks", []) if b.get("ip")]

    def unblock(self, ip, tool_calls):
        """A human unblock (rank 3): remove our block on the service."""
        st, resp = self._call(tool_calls, "admin.unblock", "DELETE", f"/block/{ip}", None, {"ip": ip})
        return st == 200

    def _remove_and_confirm(self, ip, kind, tool_calls, label):
        """Undo our own block or throttle, then read the list back: removal is claimed only once confirmed.

        This is the one call allowed after STOP: it only takes back an action of ours (it can never add one),
        so the service ends as if the cancelled action never happened. `label` marks it in the trace."""
        t = self.undo_timeout
        st, _ = self._call(tool_calls, f"admin.un{kind}", "DELETE", f"/{kind}/{ip}", None, {"ip": ip}, timeout=t)
        tool_calls[-1]["result"] = label
        tool_calls[-1]["ok"] = st == 200
        st2, resp2 = self._call(tool_calls, "admin.list", "GET", f"/{kind}s", None, {"ip": ip}, timeout=t)
        still = st2 != 200 or any(b.get("ip") == ip for b in (resp2 or {}).get(f"{kind}s", []))
        tool_calls[-1]["result"] = label
        tool_calls[-1]["ok"] = st2 == 200
        tool_calls[-1]["response"]["listed"] = "unknown" if st2 != 200 else ("yes" if still else "no")
        return not still

    def _halt_undo(self, ip, kind, tool_calls, verified):
        """STOP cut the sequence after the action may have reached the service: take it back and confirm."""
        gone = self._remove_and_confirm(ip, kind, tool_calls, "compensating_after_stop")
        verified.update({"interrupted_by_kill_switch": True, "compensated": True, "confirmed_absent": gone})
        if not gone:
            verified["unresolved"] = True
        return {"ok": False, "code": "kill_switch", "verified": verified}

    def _place(self, d, tool_calls, kill, kind, want):
        ip = d.source
        ttl = int(d.ttl_s or (config.THROTTLE_TTL_S if kind == "throttle" else config.BLOCK_TTL_S))
        if self._halted(kill, tool_calls, f"admin.{kind}"):
            return {"ok": False, "code": "kill_switch", "verified": None}
        st, resp = self._call(tool_calls, f"admin.{kind}", "POST", f"/{kind}",
                              {"ip": ip, "ttl_seconds": ttl, "reason": f"night shift: {d.rule}"},
                              {"ip": ip, "ttl_s": ttl}, kill)
        if st == http.CANCELLED:
            # the request may already be on the service: never leave a block we didn't stand behind
            return self._halt_undo(ip, kind, tool_calls, {"listed": None, "probe": None, "sent": True})
        placed = st == 200
        listed = False
        probe = None
        if placed:
            if self._halted(kill, tool_calls, "admin.list"):
                return self._halt_undo(ip, kind, tool_calls, {"listed": None, "probe": None})
            st2, resp2 = self._call(tool_calls, "admin.list", "GET", f"/{kind}s", None, {"ip": ip}, kill)
            if st2 == http.CANCELLED:
                return self._halt_undo(ip, kind, tool_calls, {"listed": None, "probe": None})
            listed = st2 == 200 and any(b.get("ip") == ip for b in (resp2 or {}).get(f"{kind}s", []))
            tool_calls[-1]["response"]["listed"] = "yes" if listed else "no"
        if placed and listed:
            if self._halted(kill, tool_calls, "probe.login"):
                return self._halt_undo(ip, kind, tool_calls, {"listed": True, "probe": None})
            probe, _, ms = http.call("POST", self.login_url + "/login",
                                     {"user": config.PROBE_USER, "password": secrets.token_hex(8)},
                                     {"X-Sim-Client-IP": ip}, self.timeout, cancel=lambda: kill.active()[0])
            if probe == http.CANCELLED:
                tool_calls.append(self._cancelled("probe.login", {"ip": ip, "user": config.PROBE_USER}, ms, kill))
                return self._halt_undo(ip, kind, tool_calls, {"listed": True, "probe": None})
            tool_calls.append({"tool": "probe.login", "request": {"ip": ip, "user": config.PROBE_USER},
                               "response": {"status": probe, "probe": probe}, "ms": ms,
                               "result": "ok" if probe == want else "error"})
        verified = {"listed": listed, "probe": probe}
        if placed and listed and probe == want:
            return {"ok": True, "verified": verified}
        # roll back: never claim an action we can't prove, and claim the rollback only once it's confirmed
        gone = self._remove_and_confirm(ip, kind, tool_calls, "rollback")
        refused = st not in (200, 0)          # the service answered "no": nothing was placed
        verified["placed"] = placed or (None if st == 0 else False)
        verified["rolled_back"] = gone or refused
        verified["confirmed_absent"] = gone
        if not verified["rolled_back"]:
            verified["unresolved"] = True     # still on the service (or unknown): the report says so
        key = d.permission_key or d.alert_type
        self.errors[key] = self.errors.get(key, 0) + 1
        return {"ok": False, "code": "unverified_action", "verified": verified}


def _summary(tool, resp, req):
    if not isinstance(resp, dict):
        return {}
    if tool in ("admin.block", "admin.throttle"):
        return {k: resp[k] for k in ("ok", "ttl_seconds", "expires_at", "error") if k in resp}
    if tool in ("admin.unblock", "admin.unthrottle"):
        return {k: resp[k] for k in ("removed", "error") if k in resp}
    if tool == "admin.list":
        for k in ("blocks", "throttles"):
            if k in resp:
                return {"count": len(resp[k])}
        return {}
    return {}
