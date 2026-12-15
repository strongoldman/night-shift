"""`run.py demo --quick` (SPEC §17): portal + tailer + builder + rules + gate + actuator, wired together, unattended.

Earned autonomy (step 14): the run starts with no trust. A seeded warm-up of attackers is graded by the oracle
AFTER each decision; once brute force is promoted, the human-speed attacker is blocked and verified. Every
decision is made live by the agent from the real log the service writes. Trust lives in the run folder only.
"""
import os
import time
from datetime import datetime, timezone

from nightshift import config
from nightshift.actuator import Actuator
from nightshift.engine import Agent
from nightshift.trust import Oracle, Trust
from nightshift.console import framed
from nightshift.killswitch import KillSwitch, global_stop_path


def plain(record):
    """One plain-words terminal line for a decision."""
    src = record.get("source") or "?"
    fa, wd, ref = record.get("final_action"), record.get("would_do"), record.get("refusal")
    if fa == "block":
        v = record.get("verified") or {}
        return f"Night Shift: blocked {src}, verified (listed, probe refused {v.get('probe')})"
    if ref == "unverified_action":
        return f"Night Shift: couldn't prove the block on {src}, so rolled it back"
    if ref in ("block_cap", "reserve"):
        why = ("the hourly block limit is reached" if ref == "block_cap"
               else "the last blocks of the hour are kept for the most serious attacks")
        return (f"Night Shift: would block {src}, but {why} ({config.MAX_BLOCKS_PER_HOUR} per hour): "
                f"slowed it down (429) instead; left for your review")
    if ref == "kill_switch":
        return f"Night Shift: would {wd} {src}: refused, the kill switch is on"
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
              status_port=None, during=None, seed=7, oracle_on=True, warmup_n=32):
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
    holder = {}
    perms = Trust(None, on_change=lambda k, what, why: (say(f"{what}: {k.replace('_', ' ')} ({why})"),
                                                         holder.get("writer") and holder["writer"].story(
                                                             "Earned the right to block")))
    oracle = Oracle(traffic.warmup_attackers(warmup_n, seed) + ["203.0.113.140"], enabled=oracle_on)

    def on_decision(r):
        g = oracle.apply(perms, r)
        if g and g != "neutral" and r.get("key"):
            say(f"answer key checked (after the decision): {g}, {perms.state(r['key'])}")
            if r.get("refusal") == "only_recommending" and holder.get("writer"):
                holder["writer"].story(f"Only recommending: every call is graded afterwards "
                                       f"({perms.state(r['key']).split('(')[-1].rstrip(')')})")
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
    writer.story("On duty, with no permission to act yet")
    server = StatusServer(run_dir, status_port, on_stop=lambda why: KillSwitch(root, run_dir).trigger(why)).start()
    t0 = time.monotonic()
    try:
        say(f"Sandbox login service: {portal.login_url} (127.0.0.1 only)")
        say(f"Run folder: {run_dir}")
        say(framed(f"Live status page: {server.url}  (open it in a browser)"))
        if agent.authority.recommend_only:
            say("Config unsafe, so recommend-only: " + "; ".join(agent.authority.unsafe))
        else:
            say("Demo starts with no trust: every key only recommending (0/30); trust lives in this run folder")
        agent.start(0.1)
        writer.start()
        traffic.normal_logins(portal, n=5, say=say)
        if warmup_n:
            say(f"Warm-up: {warmup_n} attackers, 5 at once (graded afterwards by the traffic generator's answer key)")
            traffic.warmup(portal, traffic.warmup_attackers(warmup_n, seed), seed=seed, say=say)
            time.sleep(0.6)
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
    summary = {"trust": perms.state("brute_force"), "would_do": [(r.get("source"), r.get("would_do"))
                                                                   for r in agent.decisions],
               "run_dir": run_dir, "codes": codes, "blocks": len(blocks), "decisions": len(agent.decisions),
               "errors": dict(actuator.errors), "seconds": round(time.monotonic() - t0, 1),
               "token": portal.token, "passwords": dict(portal.passwords)}
    say(f"Done in {summary['seconds']} s: {summary['decisions']} decisions, {summary['blocks']} verified "
        f"block(s), attacker saw {codes.count(401)}×401 then {codes.count(403)}×403. "
        f"Trace: {os.path.join(run_dir, 'trace.jsonl')}")
    return summary
