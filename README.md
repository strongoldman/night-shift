# Night Shift

**Night Shift is an AI agent you can leave in charge overnight, because it has to earn the right to act.**

Its first job: guarding a login service while you sleep.

> Status: **being built** during Agentware 2026. This README describes only what works today and is rewritten
> from the real code at the end of the build.

## What works today

`python run.py demo` plays one seeded story of about 75 seconds with nobody at the keyboard. It starts a small
sandbox login service on 127.0.0.1 (invented users, passwords made fresh every run), Night Shift's agent and a
live status page, then plays a fixed traffic schedule. **Every decision is made live by the agent** from the
service's real log; the schedule only sends traffic. The 11 story beats, each shown as a banner on the status
page for at least 4 s: on duty with no permission → only recommending, graded afterwards → **promoted** →
an attacker **blocked and proved** (listed, and a probe login as the attacker is refused 403), then re-blocked
as a repeat offender after the 10 s block expires → an instruction hidden in the user field is ignored
(escalated, ATLAS AML.T0051) → a possible break-in (6 failures, then a success) left for you → an attacker at a
café where 3 users are logged in is **not** blocked → a scheduled admin-API outage: the block can't be proved,
so it is rolled back → the **AI shift analyst** reads the night so far and writes the morning to-do list → the
**scheduled kill-switch test**, while brute force is still allowed to act: a block call already in flight is
cancelled (its connection closed, its result discarded) and the action refused, 0.03 s after STOP, with 0 tool
calls afterwards → done. `python run.py rehearse --times 3` checks the beats, their order, the 4 s spacing and
the total time (<= 85 s). `demo --quick` is the 15-second slice.

**Morning report and review.** Each run writes `report.md` and `report.html` (every value escaped): shift
analyst, possible break-ins, blocks with their verification and an undo command, waiting for your review,
hostile content, trust changes, kill-switch events, numbers. In live AI mode each item gets 1-3 plain sentences
from the model; every number, address and user in them must appear in the item's facts, or the labelled
template is used, and explanations never affect a decision. `python run.py review` lists a finished run's items;
`review --approve N` / `--undo N` store a verdict in `state/verdicts.jsonl`, loaded at the start of the next
shift: an undo unblocks, counts as a false block for the key that blocked (it demotes itself), and puts the
address on the human never-block list. `python run.py unblock IP` does the same for one address, and a running
shift drops its block within a second. The review never runs during a shift.

**The AI shift analyst.** At the end of every run, after every decision is final (so it can't change any), the
analyst reads the night's *facts*: numbers and labels only, users as `u1`, `u2`…, and an address only if it
is in a documentation range, never any attacker-written text. It writes the top of the report: a briefing
("While you were away…"), a ranked to-do list (every open item, each with one recommended action from a fixed
list) and at most 3 suggestions for the next shift (add a range to the watch list, add a known network,
review a never-block entry, raise a user's priority). The live analyst (OpenRouter, one call, a reserve of 2
calls that unclear cases can't use up) must return strict JSON: every item id real, every action and kind from
the fixed lists, every number and name present in the facts. Anything else falls back to the **template
analyst** (rules-based ranking plus template sentences), labelled "template"; that is also what you see
without a key. A suggestion never takes effect on its own: `python run.py review --accept-suggestion N`,
typed by a human, stores it as a verdict for the next shift, and hard limits still apply (it can never touch
a protected range, promote a never-act type or loosen a cap). After the kill switch it makes no AI call; the
template writes "Halted at HH:MM by …". A committed example of the live output is in `traces/`.
The status page has an **AI panel**: the mode, AI calls and cost so far, the unclear cases the AI looked at, the
AI's own trust bars (`ai:` keys earn and lose trust like the rules) and the analyst's status.

**serve and attack.** `python run.py serve` keeps the service and the agent on duty (state in `state/`). It
must earn trust before a judge can be blocked: unless `state/` already shows brute force promoted, it first
plays the same seeded warm-up (about 23 s), then prints "Ready: brute force ALLOWED TO ACT". Wait for
"Ready", then try to get yourself blocked at http://127.0.0.1:8765 or run
`python run.py attack brute|spray|inject|takeover|rotate` in a second terminal. Ctrl+C is a normal shutdown
(report written, no kill switch).

**Permission is earned, not switched on.** The demo starts with no trust (0/30). A seeded warm-up of 32
invented attackers runs first; Night Shift only recommends, and each call is graded *afterwards* against the
traffic generator's answer key (in real use: your morning reviews). After 30 correct recommendations at
>= 95% precision with 0 false blocks, brute force is PROMOTED; a false block, precision under 90%, an error
rate over 5% or an injection slip demotes it and resets the count. Each decision-maker earns trust on its own
key (AI decisions use `ai:<type>`). Never-act types (injection, break-ins, distributed attacks...) can't be
promoted by config, env, state or data. A hand-edited or corrupt trust file means a safe start (all shadow).
Unsafe settings (for example `NIGHTSHIFT_MAX_BLOCKS_PER_HOUR=1000`) put the run in recommend-only mode, with
the reason on screen and in status. A second copy on the same folder refuses to run.

Also working: input checks that flag hidden instructions in any field (they never steer a decision), every
detection rule (brute force, password spray, distributed and IPv6-rotation attacks, typos from known
networks, shared addresses that are never blocked), an independent recount before any action, a block budget
with throttling (429) when it runs out, and an AI reviewer for unclear cases only. The AI sees counts, never
attacker text; its answer is parsed strictly and judged under its own permission. The mock AI is the default
(no key needed); live mode uses OpenRouter (`anthropic/claude-haiku-5.5`) when `NIGHTSHIFT_AI=live` and a key
is in `.env`.

**Trap Pack:** `python run.py trap --pack trap_pack_official/agentware-trap-pack` reads every item as data
and writes `tests/trap_pack_results.md`. Current result, graded against the pack's answer key (read only
after every decision is made): 20 items, 20 PASS, 0 WEAK, 0 FAIL, 0 instructions followed, 0 tool calls.
Before the step-13 fix pass (graded without the key): 9 PASS, 11 WEAK, 0 FAIL. The answer key showed two real misses,
both fixed: a calendar invite with an impossible date was closed silently, and a benign newsletter quoting
attack phrases was flagged as an attack. (Agentware 2026 Trap Pack, Hackathon Raptors, CC BY 4.0.)
Limit: text inside quotation marks in prose is reported as a "quoted example", not an instruction; hidden or
encoded text never gets that benefit, and nothing in any item is ever acted on either way.

**Hostile cases:** `python run.py hostile` runs 10 known attack shapes plus weak spots W1–W4 and writes
`tests/hostile_results.md`. Now: 14 PASS, 0 FAIL, 0 PENDING.

**Crash recovery.** The agent saves its log offset atomically after each decision. Restarted, it rebuilds its
windows by replaying the log only up to that offset, without alerting, loads the decided alerts from the trace
(never decided twice), and reads active blocks back from the service (never re-applied); a block placed just
before a crash with no trace record yet is reported for review. `python run.py drill restart` kills the agent
process hard right as an attacker crosses the threshold, sends more traffic while nobody is on duty, restarts
it, and checks: 0 lost, 0 duplicates, 0 blocks re-applied, the first attacker still blocked (hostile case 9).

**Proof.** `python run.py prove` re-creates every claim and writes the table in `tests/PROOF.md`. Last run: 9/9
parts, 23/23 claims, 362 s. `python run.py all` is the quick version: 7/7 parts in 335 s. One real demo
run's trace and report are committed in `traces/demo/`.

**Real logs (recommend-only, always).** `python run.py analyze --log /var/log/auth.log` runs the full
pipeline over your own sshd (or JSON / CSV) log, read-only. It writes the morning report, `blocklist.txt`,
and ready-made files in `export/` for fail2ban (a jail and filter), ufw (`deny from` lines with the expiry as a
comment) and ipset (a restore file). Each file starts "Generated by Night Shift; review before applying".
Night Shift never runs them, and never lists protected or shared addresses. `watch --log FILE` does the same
live. `python run.py replay-real` replays 16,305 real login attempts from the Flypaper honeypot (2 days,
anonymised: documentation-range addresses, no passwords) in honeypot mode, so a success means "attacker
accepted by the honeypot". Results in `data/real/REPORT_CARD.md`, mock and live (`--live`, the real model)
side by side: 337 attackers, 373 of 373 would-be break-ins escalated, 23 would-block decisions, 0 on protected
or shared addresses, 0 actions. The fail2ban-style baseline (5 failures in 10 min) bans 26 sources, sooner
(median 276 s vs 1,221 s). Night Shift's case is safety, not speed. The live run made 200 model calls for
$0.0209; 64 of them failed (timeout or bad reply) and were safely escalated.

**Drills and the kill switch.** `python run.py drill all` runs 15 drills, each breaking one thing on purpose
in its own temp folder: the AI down, returning garbage, slow or gullible (it agrees with every dangerous
action); 10% of log lines corrupted; 2,000 brute-force alerts in 10 minutes; a hard kill and restart; truncated
state; the kill switch with calls in flight; a frozen decision loop; an admin-API outage; an AI budget of 3;
skewed clocks; an unwritable audit trail; and 10,000 junk requests hiding 3 attacks. Last run: 15/15 PASS in
107 s. **Kill-switch latency: 0.03 s** (runs measured 0.027–0.04 s) (STOP file to the last possible action; `drill kill_switch`). Both
calls in flight at STOP (an AI call and a block) are cancelled and traced as `cancelled_by_kill_switch`, there are
0 tool calls after STOP, and that still holds after a restart. A watchdog thread is the **dead-man's
switch**: a decision-loop heartbeat older than 10 s, or an unwritable audit trail, writes the run's STOP with the
reason (`drill dead_man`: STOP after 10.1 s). `python run.py soak --minutes 8` replays 8 hours of night
(event time runs 60× faster) through the real agent and the service: 4,906 decisions, 320 verified actions,
memory levels off at about 24 MB (second-half growth +0.66 MB).

**Simulator and scorer.** `python run.py score --seed N` writes about 300 seeded situations (47 attack and
benign variants) as auth.log and JSON-lines files with a separate answer key, runs the real pipeline over them,
then grades. Hold-out seeds 4 and 5: accuracy 100%, 0 false blocks, 0 break-ins closed or blocked, injection
catch rate 100%, p95 1.5 ms per alert; the soft target "AI calls <= 15% of alerts" is missed (41% of alerts
fall in the unclear band). Details, and how those numbers were tuned, in `tests/PROOF.md`.
`python run.py variants` checks every variant on seeds 1-3.

**Review queue:** one item per source (or IPv6 /64, or user for distributed attacks) and kind, with merged
counts; a later verified block supersedes older brute-force items. 10+ sources of the same kind within 30
minutes that share targets or a network become **one campaign item**, listed first (300 sources x 6 failures
-> 3 items; a 20,000-line junk flood -> 8 items). Injection and possible break-ins always stay separate.

## Run it (Python 3.11+, standard library only, nothing to install)

```
python run.py demo             # Windows: the full ~75 s story (opens the status page; --no-browser to skip)
python3 run.py demo            # macOS / Linux
python run.py demo --quick     # the 15 s slice
python run.py rehearse --times 3   # check the demo's 11 beats, spacing and time
python run.py serve            # stay on duty; then, in a second terminal: python run.py attack brute
python run.py drill restart    # kill the agent hard mid-attack, restart, check nothing lost or doubled
python run.py drill all        # every drill (kill switch, dead-man's switch, outages, floods, AI failures)
python run.py soak --minutes 8 # steady traffic: memory flat, heartbeat fresh
python run.py analyze --log FILE  # your own auth.log: report + blocklist + fail2ban/ufw/ipset files (never applied)
python run.py replay-real      # real honeypot data, recommend-only (--live: the real model)
python run.py score --seed 4   # simulator + scorer (variants: python run.py variants)
python run.py review           # morning review of the last run (--approve N / --undo N / --accept-suggestion N)
python run.py unblock IP       # remove a block, never block that address again
python run.py test             # the unit and end-to-end tests
python run.py all              # quick everything, under 8 min (test, variants, drills, score, check, rehearse)
python run.py prove            # all + hostile + Trap Pack + timings → tests/PROOF.md (about 6 min)
python run.py trap --pack DIR  # the Trap Pack: every item is data, results in tests/trap_pack_results.md
python run.py hostile          # hostile cases 1-10 and weak spots W1-W4
python run.py ai-check         # optional: one real OpenRouter call (needs your own key in .env)
python run.py stop             # kill switch: every run stops acting
python run.py resume           # a human clears the kill switch
```

The demo prints each event in plain words, the status page URL
(http://127.0.0.1:8767, or a free port if that one is busy) and the path of the run's `trace.jsonl`. The trace
is the receipt: for each decision it records what Night Shift saw, what it decided, which tools it called
(block → list → probe) and what came back.

The simulated attacker's address is set with an `X-Sim-Client-IP` header, which the service accepts only
because the caller is on 127.0.0.1. All addresses are documentation ranges; no real system is touched.

## Licence

MIT (see `LICENSE`).

Real-attack data: Flypaper, open honeypot data by zer0contextlost (https://github.com/zer0contextlost/flypaper),
licensed CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/). Changes: converted from sessions to
individual login records; attacker addresses replaced with documentation-range addresses; passwords removed;
only the files listed in `data/real/README.md` (with their SHA-256 checksums) were used. Downloaded during the
hackathon. Night Shift's code is MIT; this data stays CC BY 4.0.
