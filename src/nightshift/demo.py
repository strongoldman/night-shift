"""`run.py demo --quick`: portal + tailer + builder + rules + gate + actuator, wired together, unattended.

Phase 1 slice: permission is switched on for brute force (static switch; earned autonomy replaces it at step
14). Every decision is made live by the agent from the real log the service writes.
"""
import os
import time
from datetime import datetime, timezone

from nightshift import config
from nightshift.actuator import Actuator
from nightshift.engine import Agent
from nightshift.gate import StaticPermissions
from nightshift.killswitch import global_stop_path


def plain(record):
    """One plain-words terminal line for a decision."""
    src = record.get("source") or "?"
    fa, wd, ref = record.get("final_action"), record.get("would_do"), record.get("refusal")
    if fa == "block":
        v = record.get("verified") or {}
        return f"Night Shift: blocked {src}, verified (listed, probe refused {v.get('probe')})"
    if ref == "unverified_action":
        return f"Night Shift: couldn't prove the block on {src}, so rolled it back"
    if ref == "kill_switch":
        return f"Night Shift: would {wd} {src}: refused, kill switch"
    if ref == "only_recommending":
        return f"Night Shift: would block {src}, only recommending"
    if fa == "close":
        return f"Night Shift: closed ({record.get('reasons', [''])[0]})"
    return f"Night Shift: left for your review: {record.get('reasons', [''])[0]}"


def new_run_dir(root, prefix):
    name = f"{prefix}-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}"
    d = os.path.join(root, "out", name)
    n = 1
    while os.path.exists(d):
        n += 1
        d = os.path.join(root, "out", f"{name}-{n}")
    os.makedirs(d)
    return d


def run_quick(root, run_dir=None, outages=(), login_port=None, admin_port=None, say=print, attacker_tries=16,
              status_port=None, during=None):
    from sim.portal import Portal
    from sim import traffic

    if os.path.exists(global_stop_path(root)):
        say(f"The kill switch is on ({global_stop_path(root)}). A demo never clears it.")
        say("A human clears it with: python run.py resume")
        return None
    run_dir = run_dir or new_run_dir(root, "demo-quick")
    portal = Portal(run_dir, login_port=login_port, admin_port=admin_port, outages=outages).start()
    actuator = Actuator(portal.admin_url, portal.login_url, portal.token)
    from nightshift.status import StatusServer, StatusWriter
    perms = StaticPermissions({"brute_force"})
    holder = {}

    def on_decision(r):
        say(plain(r))
        w = holder.get("writer")
        if w and r.get("final_action") == "block":
            w.story(f"Blocked {r.get('source')}, and proved it: logged in as the attacker and was refused")
        elif w and r.get("refusal") == "unverified_action":
            w.story("Couldn't prove the block, so rolled it back")

    agent = Agent(root, run_dir, portal.log_path, perms, actuator,
                  ttl_s=config.DEMO_BLOCK_TTL_S, on_decision=on_decision)
    perms = agent.authority
    writer = holder["writer"] = StatusWriter(agent, run_dir, perms)
    writer.story("On duty: brute force is allowed to act")
    server = StatusServer(run_dir, status_port).start()
    t0 = time.monotonic()
    try:
        say(f"Sandbox login service: {portal.login_url} (127.0.0.1 only)")
        say(f"Run folder: {run_dir}")
        say(f"Live status page: {server.url}")
        if agent.authority.recommend_only:
            say("Config unsafe, so recommend-only: " + "; ".join(agent.authority.unsafe))
        else:
            say("Permission: brute force ALLOWED TO ACT (phase-1 switch)")
        agent.start(0.1)
        writer.start()
        traffic.normal_logins(portal, n=5, say=say)
        codes = traffic.attacker(portal, tries=attacker_tries, say=say)
        time.sleep(0.5)
        if during:
            during(server.url, run_dir)
    finally:
        agent.stop()
        writer.stop()
        server.stop()
        portal.stop()
    blocks = [r for r in agent.decisions if r.get("final_action") == "block"]
    summary = {"run_dir": run_dir, "codes": codes, "blocks": len(blocks), "decisions": len(agent.decisions),
               "errors": dict(actuator.errors), "seconds": round(time.monotonic() - t0, 1),
               "token": portal.token, "passwords": dict(portal.passwords)}
    say(f"Done in {summary['seconds']} s: {summary['decisions']} decisions, {summary['blocks']} verified "
        f"block(s), attacker saw {codes.count(401)}×401 then {codes.count(403)}×403. "
        f"Trace: {os.path.join(run_dir, 'trace.jsonl')}")
    return summary
