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

    def _call(self, tool_calls, tool, method, path, body, request_summary, kill=None):
        cancel = (lambda: kill.active()[0]) if kill is not None else None
        st, resp, ms = http.call(method, self.admin_url + path, body, self._auth, self.timeout, cancel=cancel)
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

    def _place(self, d, tool_calls, kill, kind, want):
        ip = d.source
        ttl = int(d.ttl_s or (config.THROTTLE_TTL_S if kind == "throttle" else config.BLOCK_TTL_S))
        if self._halted(kill, tool_calls, f"admin.{kind}"):
            return {"ok": False, "code": "kill_switch", "verified": None}
        st, resp = self._call(tool_calls, f"admin.{kind}", "POST", f"/{kind}",
                              {"ip": ip, "ttl_seconds": ttl, "reason": f"night shift: {d.rule}"},
                              {"ip": ip, "ttl_s": ttl}, kill)
        if st == http.CANCELLED:
            return {"ok": False, "code": "kill_switch",
                    "verified": {"listed": None, "probe": None, "sent": True, "interrupted_by_kill_switch": True}}
        placed = st == 200
        listed = False
        probe = None
        if placed:
            if self._halted(kill, tool_calls, "admin.list"):
                return {"ok": False, "code": "kill_switch",
                        "verified": {"listed": None, "probe": None, "interrupted_by_kill_switch": True}}
            st2, resp2 = self._call(tool_calls, "admin.list", "GET", f"/{kind}s", None, {"ip": ip}, kill)
            if st2 == http.CANCELLED:
                return {"ok": False, "code": "kill_switch",
                        "verified": {"listed": None, "probe": None, "interrupted_by_kill_switch": True}}
            listed = st2 == 200 and any(b.get("ip") == ip for b in (resp2 or {}).get(f"{kind}s", []))
            tool_calls[-1]["response"]["listed"] = "yes" if listed else "no"
        if placed and listed:
            if self._halted(kill, tool_calls, "probe.login"):
                return {"ok": False, "code": "kill_switch",
                        "verified": {"listed": True, "probe": None, "interrupted_by_kill_switch": True}}
            probe, _, ms = http.call("POST", self.login_url + "/login",
                                     {"user": config.PROBE_USER, "password": secrets.token_hex(8)},
                                     {"X-Sim-Client-IP": ip}, self.timeout, cancel=lambda: kill.active()[0])
            if probe == http.CANCELLED:
                tool_calls.append(self._cancelled("probe.login", {"ip": ip, "user": config.PROBE_USER}, ms, kill))
                return {"ok": False, "code": "kill_switch",
                        "verified": {"listed": True, "probe": None, "interrupted_by_kill_switch": True}}
            tool_calls.append({"tool": "probe.login", "request": {"ip": ip, "user": config.PROBE_USER},
                               "response": {"status": probe, "probe": probe}, "ms": ms,
                               "result": "ok" if probe == want else "error"})
        verified = {"listed": listed, "probe": probe}
        if placed and listed and probe == want:
            return {"ok": True, "verified": verified}
        # roll back: never claim an action we can't prove
        if not kill.active()[0]:
            self._call(tool_calls, f"admin.un{kind}", "DELETE", f"/{kind}/{ip}", None, {"ip": ip})
        verified["rolled_back"] = True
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
