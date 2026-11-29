# AGENT.md: models and tools

## The agent loop

- **Observes:** the login log of the sandbox service (or, read-only, a real `auth.log` / JSON / CSV log).
  Every line is data.
- **Decides:** reader → alert builder → hostile-text checks → rules → skeptic → (optional) AI for unclear
  cases → the gate, which applies hard limits, the kill switch, human verdicts, validated config and earned
  trust, in that order.
- **Does:** block or throttle an address on the sandbox service, verify it (listed, and a probe login as the
  attacker is refused), roll it back if it can't be proved, and write the trace, the review queue, the status
  page and the morning report.

## Models

| Mode | Model | Settings |
|---|---|---|
| **mock** (default) | deterministic in-process mock (`ai.mock`) | no network, no key, free |
| live (optional) | `anthropic/claude-haiku-5.5` through OpenRouter's chat completions API | strict JSON reply, reasoning low and excluded, 10 s timeout, no redirects, budget 50 calls per run and 20 per hour, 2 calls kept for the shift analyst |

What the model receives: computed features only (counts, rates, labels, users as `u1`, `u2`…, documentation-range
addresses). Never attacker-written text. What it may answer: `escalate`, or the rule's own candidate action,
with evidence ids from the facts it was given. Anything else is refused and the case is escalated.
Live mode is on when `.env` has `NIGHTSHIFT_AI=live` and `OPENROUTER_API_KEY`; `python run.py ai-check` tests it.

## Tools the agent uses

| Tool (as named in the trace) | What it does |
|---|---|
| `admin.block`, `admin.throttle`, `admin.unblock`, `admin.list` | the sandbox service's admin API on 127.0.0.1 (token-protected) |
| `probe.login` | a login attempt as the blocked address, which must be refused (403) |
| `ai.mock`, `ai.openrouter` | the second opinion on unclear cases |
| `ai.analyst` | the shift analyst's one call at the end of the run |
| file writes | `trace.jsonl`, `queue.json`, `status.json`, `report.md` / `report.html`, the `STOP` kill-switch file |
| real logs only | read-only file access; writes `blocklist.txt` and fail2ban / ufw / ipset files, never applied |

## What it may and may not do

| Trust key | May act once promoted? | Action |
|---|---|---|
| `brute_force` | yes | block (TTL), verify |
| `password_spray` | yes | block (TTL), verify |
| `user_typo` | yes | close (no action) |
| `shared_ip` | yes | no block; escalate |
| `ai:brute_force`, `ai:…` | judged separately; the AI's answer still passes the gate | escalate or agree |
| `injection` | **never** (never-act type) | escalate, high priority |
| `success_after_failures` (possible break-in) | **never** (never-act type) | escalate, high priority |

Protected and shared addresses are never blocked, by any key. Promotion needs 30 graded calls at ≥ 95% precision
and 0 false blocks; one false block demotes.

## The shift analyst

- **Input:** the night's facts only (numbers, labels, item ids, users as `u1`…, documentation-range addresses),
  after every decision is final.
- **Output:** a briefing, a ranked to-do list (every open item, one action from a fixed list each) and at most
  3 suggestions for the next shift.
- **Validation:** strict JSON; every id must be real, every action and kind from the fixed lists, every number
  and name present in the facts. Otherwise the labelled template analyst is used.
- **Suggestions** apply only after a human types `python run.py review --accept-suggestion N`, and hard limits
  still apply. After the kill switch it makes no AI call.

## How it was built

Built during Agentware 2026 with Claude Code (AI coding tool), from a written plan. No code was written before
kickoff.
