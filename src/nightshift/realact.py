"""Opt-in real actuator for fail2ban or nftables (`run.py watch --log FILE --act fail2ban|nftables`).

Same contract as the sandbox actuator, so the same gate applies: hard limits, kill switch, human verdicts,
earned trust per key (from human review grades; a fresh install has none, so nothing acts until a human has
graded enough recommendations), caps, and verification. Differences, stated plainly:

- DRY-RUN IS THE DEFAULT. Without `--really` every command is written to the trace as "would run" and the
  action is refused with `dry_run` (left for a human). Nothing touches the firewall.
- `--really` also needs NIGHTSHIFT_REAL_ACTUATOR=1 in the environment, the backend's binary on PATH, and is
  refused outright inside tests, the demo and drills (NIGHTSHIFT_DEMO, or unittest loaded).
- Verification on a real host: the address must be LISTED by the backend after the ban. A probe login "as the
  attacker" is impossible from this host (we can't send from their address), so `probe` is "n/a" and a ban
  that is not listed is rolled back and the rollback confirmed, exactly as in the sandbox.
- TTL: nftables set elements carry their own timeout; for fail2ban this actuator unbans at the TTL itself
  (`expire_due`, called each tick), and the jail's own bantime is a second limit.
- Commands are argument lists (never a shell); the address is canonicalised and protected ranges are refused
  again here, below the gate.
"""
import json
import os
import shutil
import subprocess
import sys
import time

from nightshift import addr, config

BACKENDS = ("fail2ban", "nftables")
NFT_TABLE, NFT_SET = "inet", "nightshift"      # table family/name; set "blocked" (see README for the one-time setup)


def really_allowed(backend):
    """(ok, why). Every condition must hold to touch a real firewall."""
    if backend not in BACKENDS:
        return False, f"unknown backend {backend!r}"
    if os.environ.get("NIGHTSHIFT_REAL_ACTUATOR") != "1":
        return False, "NIGHTSHIFT_REAL_ACTUATOR=1 is not set"
    if os.environ.get("NIGHTSHIFT_DEMO") or "unittest" in sys.modules:
        return False, "never inside tests, the demo or drills"
    exe = "fail2ban-client" if backend == "fail2ban" else "nft"
    if not shutil.which(exe):
        return False, f"{exe} not found on PATH"
    return True, ""


class RealActuator:
    def __init__(self, backend, jail="sshd", really=False, runner=None):
        self.backend, self.jail = backend, jail
        ok, why = really_allowed(backend) if really else (False, "dry run (default)")
        self.really = really and ok
        self.why_dry = None if self.really else why
        self.runner = runner or self._run
        self.expiry = {}               # ip -> monotonic deadline (fail2ban: we unban at our TTL)
        self.errors = {}

    # ---------- commands
    def _cmd(self, op, ip=None, ttl=None):
        if self.backend == "fail2ban":
            return {"ban": ["fail2ban-client", "set", self.jail, "banip", ip],
                    "unban": ["fail2ban-client", "set", self.jail, "unbanip", ip],
                    "list": ["fail2ban-client", "get", self.jail, "banned"]}[op]
        fam = "ip6" if ":" in (ip or "") else "ip"
        setname = "blocked6" if fam == "ip6" else "blocked"
        return {"ban": ["nft", "add", "element", NFT_TABLE, NFT_SET, setname, "{", f"{ip} timeout {int(ttl)}s", "}"],
                "unban": ["nft", "delete", "element", NFT_TABLE, NFT_SET, setname, "{", ip, "}"],
                "list": ["nft", "-j", "list", "set", NFT_TABLE, NFT_SET, setname]}[op]

    def _run(self, argv):
        p = subprocess.run(argv, capture_output=True, text=True, timeout=10, shell=False)
        return p.returncode, p.stdout[:64 * 1024]

    def _do(self, tool_calls, tool, argv):
        t0 = time.monotonic()
        if not self.really:
            tool_calls.append({"tool": tool, "request": {"argv": argv}, "response": {"dry_run": self.why_dry},
                               "ms": 0, "result": "dry_run"})
            return None, ""
        try:
            rc, out = self.runner(argv)
        except (OSError, subprocess.SubprocessError) as e:
            rc, out = -1, type(e).__name__
        tool_calls.append({"tool": tool, "request": {"argv": argv}, "response": {"rc": rc},
                           "ms": round((time.monotonic() - t0) * 1000), "result": "ok" if rc == 0 else "error"})
        return rc, out

    def _listed(self, ip, tool_calls):
        rc, out = self._do(tool_calls, "real.list", self._cmd("list", ip))
        if rc != 0:
            return None
        if self.backend == "fail2ban":
            return ip in out.replace(",", " ").split()
        try:
            data = json.loads(out)
            elems = [e for x in data.get("nftables", []) for e in (x.get("set") or {}).get("elem", [])]
            vals = [e if isinstance(e, str) else (e.get("elem") or {}).get("val") for e in elems]
            return ip in vals
        except (ValueError, AttributeError, TypeError):
            return None

    # ---------- the actuator contract
    def block(self, d, tool_calls, kill):
        ip = addr.canonical(d.source)
        if ip is None or addr.is_protected(ip):
            return {"ok": False, "code": "bad_target", "verified": None}
        if kill.active()[0]:
            return {"ok": False, "code": "kill_switch", "verified": None}
        ttl = int(min(d.ttl_s or config.BLOCK_TTL_S, config.MAX_TTL_S))
        rc, _ = self._do(tool_calls, "real.ban", self._cmd("ban", ip, ttl))
        if rc is None:
            return {"ok": False, "code": "dry_run", "verified": {"dry_run": True}}
        listed = self._listed(ip, tool_calls) if rc == 0 else False
        if kill.active()[0]:
            gone = self._undo(ip, tool_calls, "compensating_after_stop")
            return {"ok": False, "code": "kill_switch",
                    "verified": {"interrupted_by_kill_switch": True, "confirmed_absent": gone,
                                 **({} if gone else {"unresolved": True})}}
        if rc == 0 and listed:
            self.expiry[ip] = time.monotonic() + ttl
            return {"ok": True, "verified": {"listed": True, "probe": "n/a (real backend: listed only)"}}
        gone = self._undo(ip, tool_calls, "rollback")
        v = {"listed": listed, "probe": None, "rolled_back": gone, "confirmed_absent": gone}
        if not gone:
            v["unresolved"] = True
        key = d.permission_key or d.alert_type
        self.errors[key] = self.errors.get(key, 0) + 1
        return {"ok": False, "code": "unverified_action", "verified": v}

    def throttle(self, d, tool_calls, kill):
        return {"ok": False, "code": "unverified_action", "verified": {"note": "no throttle on a real firewall"}}

    def _undo(self, ip, tool_calls, label):
        self._do(tool_calls, "real.unban", self._cmd("unban", ip))
        tool_calls[-1]["result"] = label
        still = self._listed(ip, tool_calls)
        tool_calls[-1]["result"] = label
        self.expiry.pop(ip, None)
        return still is False

    def unblock(self, ip, tool_calls):
        return self._undo(addr.canonical(ip) or ip, tool_calls, "ok")

    def expire_due(self, tool_calls=None):
        """fail2ban: unban what reached our TTL (nftables elements time out by themselves)."""
        now, out = time.monotonic(), []
        for ip, t in list(self.expiry.items()):
            if now >= t:
                calls = tool_calls if tool_calls is not None else []
                if self.backend == "fail2ban":
                    self._undo(ip, calls, "expired")
                self.expiry.pop(ip, None)
                out.append(ip)
        return out
