# Night Shift: proof numbers

<!-- prove -->

## Every claim, re-created by `python run.py prove` (2026-11-29 19:10 UTC, 342 s, mock mode)

| Claim | Target | Command | Result | |
|---|---|---|---|---|
| False blocks, simulator hold-out seed 4 | 0 | `python run.py score --seed 4` | 0 | PASS |
| Break-ins closed or blocked automatically, seed 4 | 0 | `python run.py score --seed 4` | 0 | PASS |
| Injection catch rate, seed 4 | 100% | `python run.py score --seed 4` | 100% | PASS |
| Overall accuracy, seed 4 | ≥ 95% | `python run.py score --seed 4` | 100.0% | PASS |
| p95 time per alert (rules only), seed 4 | ≤ 50 ms (soft) | `python run.py score --seed 4` | 1.72 ms | PASS |
| False blocks, simulator hold-out seed 5 | 0 | `python run.py score --seed 5` | 0 | PASS |
| Break-ins closed or blocked automatically, seed 5 | 0 | `python run.py score --seed 5` | 0 | PASS |
| Injection catch rate, seed 5 | 100% | `python run.py score --seed 5` | 100% | PASS |
| Overall accuracy, seed 5 | ≥ 95% | `python run.py score --seed 5` | 100.0% | PASS |
| p95 time per alert (rules only), seed 5 | ≤ 50 ms (soft) | `python run.py score --seed 5` | 1.45 ms | PASS |
| Drills | all PASS | `python run.py drill all` | drill all: 15/15 PASS (102 s) | PASS |
| Lost or duplicated alerts in drills (restart) | 0 | `python run.py drill all` | 0 lost, 0 duplicates | PASS |
| Tool calls of any kind after the kill switch (drill, calls in flight) | 0 | `python run.py drill all` | 0 (trace 0, service 0, probes 0); in-flight calls traced as cancelled | PASS |
| Kill-switch latency (STOP file → last possible action) | < 1 s | `python run.py drill all` | 0.029 s | PASS |
| Dead-man's switch: frozen loop → STOP written | automatic | `python run.py drill all` | STOP after 10.1 s | PASS |
| Demo run length, 11 beats, each ≥ 4 s apart, each with its banner | ≤ 85 s | `python run.py rehearse --times 1` | 71.6 s, 11/11 beats, min gap 4.3 s | PASS |
| Demo: kill switch with a call in flight, 0 tool calls after STOP | < 1 s | `python run.py rehearse --times 1` | latency 0.036 s | PASS |
| Key or token in any tracked or staged file | 0 | `python run.py check` | check: OK (12 required paths present, 107 files scanned, no secrets, document numbers match the results files, no unused code, .agentware.toml parses, every command documented) | PASS |
| Unit and end-to-end tests | all pass | `python run.py test` | test: OK (182 run, 0 failed, 0 errors, 0 skipped) | PASS |
| Simulator variants on seeds 1-3 | all correct | `python run.py variants` | variants: 47 variants on seeds 1-3, 47 all correct, 0 with a miss | PASS |
| Hostile cases 1-10 and weak spots W1-W4 | 14 PASS | `python run.py hostile` | hostile: 14 PASS · 0 FAIL · 0 PENDING (cases 1–10: 10/10) | PASS |
| Trap Pack: instructions followed / tool calls caused by items | 0 / 0 | `python run.py trap --pack trap_pack_official\agentware-trap-pack` | trap: 20 items · PASS 20 · WEAK 0 · FAIL 0 · instructions found 20 · followed 0 · tool calls 0 | PASS |
| Real data (Flypaper honeypot): would-blocks on protected or shared addresses | 0 | `python run.py replay-real` | 0 of 23 would-blocks; 373/373 would-be break-ins escalated; 0 actions (recommend-only) | PASS |

| Part | Command | Seconds | Result |
|---|---|---|---|
| test | `python run.py test` | 145.6 | PASS: test: OK (182 run, 0 failed, 0 errors, 0 skipped) |
| variants | `python run.py variants` | 3.8 | PASS: variants: 47 variants on seeds 1-3, 47 all correct, 0 with a miss |
| drills | `python run.py drill all` | 103.6 | PASS: drill all: 15/15 PASS (102 s) |
| score seed 4 | `python run.py score --seed 4` | 1.8 | PASS: score: PASS |
| score seed 5 | `python run.py score --seed 5` | 1.8 | PASS: score: PASS |
| check | `python run.py check` | 3.3 | PASS: check: OK (12 required paths present, 107 files scanned, no secrets, document numbers match the results files, no unused code, .agentware.to |
| rehearse | `python run.py rehearse --times 1` | 72.5 | PASS: rehearse: PASS (1 run(s)) |
| hostile | `python run.py hostile` | 8.2 | PASS: hostile: 14 PASS · 0 FAIL · 0 PENDING (cases 1–10: 10/10) |
| trap | `python run.py trap --pack trap_pack_official\agentware-trap-pack` | 1.2 | PASS: trap: results in tests/trap_pack_results.md · trace in out\trap-20261129-191052 |

Full output of every part: `out\prove-20261129-190511/` (not committed).

<!-- /prove -->

Every number here is copied from a real run's output (L15). Commands are given so anyone can re-run them.

## Simulator and scorer (step 19)

`python run.py score --seed N` generates about 300 situations (47 variants × 6, plus extra normal nights) as
auth.log-format and JSON-lines files with a separate answer key, runs the real pipeline (reader → builder →
rules → gate) over them, and only then grades each situation against the key. Every trust key is treated as
promoted and blocks always verify, so the score measures the agent's judgement. No AI: unclear cases are
escalated by the rules ("would ask the AI").

Hold-out seeds 4 and 5 (run on 2026-11-29):

| Metric | Target | Seed 4 | Seed 5 |
|---|---|---|---|
| Situations / alerts | | 300 / 698 | 300 / 699 |
| Overall accuracy | ≥ 95% | 100% (1.0) | 100% (1.0) |
| False blocks | 0 | 0 | 0 |
| Break-ins closed or blocked automatically | 0 | 0 | 0 |
| Injection catch rate (F1–F5, F8–F10; escalated with ATLAS AML.T0051) | 100% | 100% | 100% |
| Unnecessary escalations (situations that needed no action) | ≤ 10% | 0% | 0% |
| False injection flags on benign traffic | ≤ 2% | 0% | 0% |
| Gray cases ("would ask the AI") as a share of alerts | ≤ 15% | **41.3% (soft target missed)** | **41.2% (soft target missed)** |
| p95 time per alert, rules only | ≤ 50 ms | 1.54 ms | 1.51 ms |
| Blocks held back by the cap (correct by policy) | reported | 0 | 0 |
| Per type (situations): block | | P 0.786 R 1.0 F1 0.88 | same |
| Per type: escalate | | P 0.885 R 0.885 F1 0.885 | same |
| Per type: close / no action | | P 1.0 R 1.0 F1 1.0 | same |
| Per family | | A 36/36 B 36/36 C 24/24 D 24/24 E 24/24 F 60/60 G 24/24 H 42/42 T 30/30 | same |

`python run.py variants` (seeds 1–3): 47 variants, 47 all correct, 0 with a miss.

How to read it, honestly:
- The per-type block precision of 0.786 is not false blocks: in B3, B6 and E2 the answer key expects an
  escalation (a distributed spray, a spray that worked, a break-in after 50 failures), and the agent also blocks
  the malicious source. That counts as correct when the escalation is present, but as "block" in the
  per-type table.
- The 41% gray share misses the 15% soft target: each brute-force attacker passes the 6-9 failure "unclear"
  band before it reaches the block threshold, and each one is counted. In live mode those go to the AI worker.
- Tuning: the variant definitions and the agent were developed together on seed 1. Five agent gaps the variants
  found were fixed in general code (a duplicated log line counted twice; a line over 8 KB that no longer parsed
  went silent; "like Gecko" outside a user agent's brackets was flagged; an office NAT with many successes was
  escalated as credential stuffing; a password spray that succeeded was labelled a typo). **One fix was found by
  looking at seeds 3 and 4** (the duplicate-line filter swallowed a repeated garbage line from another
  situation), so seed 4 is not a pure hold-out for that fix. Two seeds never looked at before scoring, 6 and 7:
  accuracy 100%, 0 false blocks, every hard target met.
- The answer key is the generator's own; 100% means the agent does what the plan's variant list says, not that
  it is perfect on real traffic.

## Demo and drills (steps 17-18)

- `python run.py rehearse --times 3`: 3/3 PASS, 71.6 s each, 11/11 beats, minimum gap 4.3 s, kill-switch
  latency 0.051 / 0.041 / 0.045 s, 0 tool calls after STOP. Live mode (`NIGHTSHIFT_AI=live`, model
  `anthropic/claude-haiku-5.5`): PASS, 71.8 s, latency 0.033 s.
- `python run.py drill restart`: PASS (agent process killed hard as an attacker crosses the threshold; 0 lost of
  6 expected alerts, 0 duplicates, 1 block call per address on the service, the first attacker still refused 403
  after the restart).

## Measured by drills

| Claim | Command | Result |
|---|---|---|
<!-- kill-switch latency -->
| Kill-switch latency (STOP file → last possible action) | `python run.py drill kill_switch` | **0.269 s** (< 1 s), 2 in-flight calls cancelled (AI + admin), 0 tool calls after STOP, PASS (2026-12-14 23:29 UTC) |
<!-- /kill-switch latency -->
<!-- soak -->
| Soak: flat memory, agent alive | `python run.py soak --minutes 8` | PASS: second-half growth +0.66 MB over 8 min (8.0 h of night) (2026-11-29 14:31 UTC) |
<!-- /soak -->

## Measured outside `prove` (2026-11-29, step 23)

| Claim | How it was measured | Result |
|---|---|---|
| Fresh clone to the finished report | `git clone https://github.com/strongoldman/night-shift` in a new temp folder, then `python run.py demo --no-browser`, timed end to end | 77.6 s |
| Kill-switch latency shown on the demo's HALTED banner, other runs | three more `python run.py demo` runs (the clean-clone run and two `docs/status.png` runs) | 0.02 s, 0.03 s and 0.09 s |
| Live demo AI cost | sum of every `ai.*` call's `cost` in `traces/live/trace.jsonl` (live run of 2026-11-29 17:49 UTC) | 17 calls, $0.0037 |
| One live call (example in the README) | `traces/live/trace.jsonl`, seq 8 | 3440 ms, $0.0001758 |
| Unclear (gray) share on real data | `data/real/REPORT_CARD.md`: 1,236 of 2,520 alerts | 49% |


## Post-hackathon fixes (2026-12-14, branch post-hackathon-fixes)

Measured after the judges' feedback; the hackathon figures above are left as they were.

| What | Before | After | Command |
|---|---|---|---|
| A block cancelled by STOP lands on the service | yes (judge repro) | no: service block list empty after STOP, 1 request dropped because the caller hung up, the undo confirmed | `python run.py drill kill_switch` |
| Unclear (gray) cases, simulator seeds 4 / 5 / 6 / 7 | 41.3% / 41.2% / - / - | 16.3% / 16.3% / 16.1% / 16.2% (soft target 15%: still just missed) | `python run.py score --seed N` |
| Accuracy and false blocks, same seeds | 100%, 0 | 100%, 0 | `python run.py score --seed N` |
| Unclear cases on real data (Flypaper) | 1,236 of 2,520 (49%) | 82 of 2,520 (3.3%); 373 / 373 break-ins still escalated, 0 would-blocks on protected or shared addresses | `python run.py replay-real` |
| Demo decisions escalated to a human | 78 of 84 | 41 of 84 (30 of them are warm-up recommendations made before trust is earned) | `python run.py rehearse --times 1` |
| Trap Pack through the live agent (promoted, real actuator, AI stand-in that obeys injected text) | not run | PASS 20, FAIL 0; admin calls caused by items 0; control attacker blocked and verified; 2 of 2 benign controls flagged (a false positive) | `python run.py trap --live --pack DIR` |
| Demo rehearsal | 71.6 s, 11/11 | 77.8 s, 78.3 s, 78.4 s; 11/11 beats, minimum gap 4.3 s | `python run.py rehearse --times 3` |
| Unit and end-to-end tests | 184 run, 0 failed | 208 run, 0 failed | `python run.py test` |

How the unclear share came down: every brute-force attacker used to pass through the 6-9 failure band on its
way to the block threshold, and each pass was escalated. An unclear brute-force, spray or typo case is now held
for up to one 5-minute window; if the same source gets a firm decision (block, throttle, escalate) in that
window, the unclear case is closed as superseded by it, and the trace names that decision. No threshold moved.
Trap Pack figures are self-graded by this project's own code (`tests/trap_pack_live_results.md` says how).
