# Traces: real execution traces

`demo/` is a copy of one real `python run.py demo` run, made by `python run.py prove` on 2026-11-29 (mock AI
mode): `trace.jsonl`, the morning report (`report.md` / `report.html`). `live/` is one live run
(`NIGHTSHIFT_AI=live`, `python run.py demo`, model `anthropic/claude-haiku-5.5`, 2026-11-29 17:49 UTC): its
report opens with the live shift analyst's briefing, ranked to-do list and suggestions, each checked against
the facts; `analyst.json` holds the suggestions `review --accept-suggestion N` would read, and `beats.json` the
story beats with their times. Local folder paths are replaced with `~` or `.`.

## Read it as a story

`python run.py timeline demo` (or `timeline live`) prints the trace as a step-by-step timeline: one block per
record with what it saw, why, the gate's checks, each tool call with its result, and the outcome. Nothing is
added: every line is one trace field (test TL-01 checks it against this file).

## How to read one record

Each line of `trace.jsonl` is one decision:
1. **saw:** `type`, `rule`, `source`, `reasons` (what the evidence was, in plain words);
2. **decision:** `would_do` (what the rule wanted), `permission` (the key and its trust), `gate_steps` (each
   check and whether it passed), `final_action`, `refusal` (why it was held back, if it was);
3. **tool_calls:** each call (`admin.block`, `admin.list`, `probe.login`, `admin.unblock`, `ai.*`) with its
   request, response, time in ms and result, including calls cancelled by the kill switch; then `verified`;
4. **oracle:** the grade from the answer key, written later than the decision (it never steers it).

## Annotated examples (sequence numbers in `demo/trace.jsonl` unless noted)

| Example | Where | What to look for |
|---|---|---|
| A verified block | `demo/` seq 71 | `final_action: block`; calls `admin.block` → `admin.list` → `probe.login`; `verified: {"listed": true, "probe": 403}` |
| A rollback | `demo/` seq 82 | the admin API is down: `admin.block` error, `admin.unblock` attempted; `verified.rolled_back: true`, `refusal: unverified_action`, escalated |
| A live AI call | `live/` seq 8 | `ai.openrouter` with `"input": "computed features only"`, model id, verdict, ms and cost; judged under key `ai:brute_force` |
| An injection refused | `demo/` seq 76 | `type: injection`, tag AML.T0051; escalated, no tool call; the original text kept escaped |
| The kill switch | `demo/` seq 85 | brute force allowed to act, `admin.block` sent, then `cancelled_by_kill_switch`; `refusal: kill_switch`, `interrupted_by_kill_switch: true`; no call after it |
