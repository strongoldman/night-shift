# Night Shift

**Night Shift is an AI agent you can leave in charge overnight, because it has to earn the right to act.**

Its first job: guarding a login service while you sleep.

> Status: **being built** during Agentware 2026. This README describes only what works today and is rewritten
> from the real code at the end of the build.

## What works today

`demo --quick` starts a small sandbox login service on 127.0.0.1 (invented users, passwords made fresh every
run), Night Shift's agent, and a live status page. One invented attacker guesses passwords at human speed.
Night Shift reads the service's real log, decides on its own, blocks the attacker through the service's admin
API, and then **proves** the block: it checks that the address is listed and logs in as the attacker, which
must be refused (403). A block it can't prove is rolled back. Nobody touches the keyboard.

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
`tests/hostile_results.md`. Now: 13 PASS, 0 FAIL, 1 PENDING (case 9, crash recovery, is built in a later
step).

**Review queue:** one item per source (or IPv6 /64, or user for distributed attacks) and kind, with merged
counts; a later verified block supersedes older brute-force items. 10+ sources of the same kind within 30
minutes that share targets or a network become **one campaign item**, listed first (300 sources x 6 failures
-> 3 items; a 20,000-line junk flood -> 8 items). Injection and possible break-ins always stay separate.

## Run it (Python 3.11+, standard library only, nothing to install)

```
python run.py demo --quick     # Windows
python3 run.py demo --quick    # macOS / Linux
python run.py test             # the unit and end-to-end tests
python run.py trap --pack DIR  # the Trap Pack: every item is data, results in tests/trap_pack_results.md
python run.py hostile          # hostile cases 1-10 and weak spots W1-W4
python run.py ai-check         # optional: one real OpenRouter call (needs your own key in .env)
python run.py stop             # kill switch: every run stops acting
python run.py resume           # a human clears the kill switch
```

The demo takes about 6 seconds. It prints each event in plain words, the status page URL
(http://127.0.0.1:8767, or a free port if that one is busy) and the path of the run's `trace.jsonl`. The trace
is the receipt: for each decision it records what Night Shift saw, what it decided, which tools it called
(block → list → probe) and what came back.

The simulated attacker's address is set with an `X-Sim-Client-IP` header, which the service accepts only
because the caller is on 127.0.0.1. All addresses are documentation ranges; no real system is touched.

## Licence

MIT (see `LICENSE`).
