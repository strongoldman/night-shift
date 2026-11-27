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

    def _call(self, tool_calls, tool, method, path, body, request_summary):
        st, resp, ms = http.call(method, self.admin_url + path, body, self._auth, self.timeout)
        tool_calls.append({"tool": tool, "request": request_summary,
                           "response": {"status": st, **_summary(tool, resp, request_summary)},
                           "ms": ms, "result": "ok" if st == 200 else "error"})
        return st, resp

    def _halted(self, kill, tool_calls, step):
        on, why = kill.active()
        if on:
            tool_calls.append({"tool": "file.stop", "request": {"before": step}, "response": {"stop": True},
                               "ms": 0, "result": "cancelled_by_kill_switch"})
        return on

    def block(self, d, tool_calls, kill):
        ip, ttl = d.source, int(d.ttl_s or config.BLOCK_TTL_S)
        if self._halted(kill, tool_calls, "admin.block"):
            return {"ok": False, "code": "kill_switch", "verified": None}
        st, resp = self._call(tool_calls, "admin.block", "POST", "/block",
                              {"ip": ip, "ttl_seconds": ttl, "reason": f"night shift: {d.rule}"},
                              {"ip": ip, "ttl_s": ttl})
        placed = st == 200
        listed = False
        probe = None
        if placed:
            if self._halted(kill, tool_calls, "admin.list"):
                return {"ok": False, "code": "kill_switch",
                        "verified": {"listed": None, "probe": None, "interrupted_by_kill_switch": True}}
            st2, resp2 = self._call(tool_calls, "admin.list", "GET", "/blocks", None, {"ip": ip})
            listed = st2 == 200 and any(b.get("ip") == ip for b in (resp2 or {}).get("blocks", []))
            tool_calls[-1]["response"]["listed"] = "yes" if listed else "no"
        if placed and listed:
            if self._halted(kill, tool_calls, "probe.login"):
                return {"ok": False, "code": "kill_switch",
                        "verified": {"listed": True, "probe": None, "interrupted_by_kill_switch": True}}
            probe, _, ms = http.call("POST", self.login_url + "/login",
                                     {"user": config.PROBE_USER, "password": secrets.token_hex(8)},
                                     {"X-Sim-Client-IP": ip}, self.timeout)
            tool_calls.append({"tool": "probe.login", "request": {"ip": ip, "user": config.PROBE_USER},
                               "response": {"status": probe, "probe": probe}, "ms": ms,
                               "result": "ok" if probe == 403 else "error"})
        verified = {"listed": listed, "probe": probe}
        if placed and listed and probe == 403:
            return {"ok": True, "verified": verified}
        # roll back: never claim an action we can't prove
        if not kill.active()[0]:
            self._call(tool_calls, "admin.unblock", "DELETE", f"/block/{ip}", None, {"ip": ip})
        verified["rolled_back"] = True
        key = d.permission_key or d.alert_type
        self.errors[key] = self.errors.get(key, 0) + 1
        return {"ok": False, "code": "unverified_action", "verified": verified}


def _summary(tool, resp, req):
    if not isinstance(resp, dict):
        return {}
    if tool == "admin.block":
        return {k: resp[k] for k in ("ok", "ttl_seconds", "expires_at", "error") if k in resp}
    if tool == "admin.unblock":
        return {k: resp[k] for k in ("removed", "error") if k in resp}
    if tool == "admin.list":
        return {"count": len(resp.get("blocks", []))} if "blocks" in resp else {}
    return {}
