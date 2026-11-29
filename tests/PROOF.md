# Night Shift: proof numbers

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
| Kill-switch latency (STOP file → last possible action) | `python run.py drill kill_switch` | **0.03 s** (< 1 s), 2 in-flight calls cancelled (AI + admin), 0 tool calls after STOP, PASS (2026-11-29 14:54 UTC) |
<!-- /kill-switch latency -->
<!-- soak -->
| Soak: flat memory, agent alive | `python run.py soak --minutes 8` | PASS: second-half growth +0.66 MB over 8 min (8.0 h of night) (2026-11-29 14:31 UTC) |
<!-- /soak -->
