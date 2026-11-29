# SAFETY.md: what is enforced in code

Night Shift acts only on its own sandbox login service on 127.0.0.1. On real logs it only recommends. Every
number below comes from `tests/PROOF.md` (made by `python run.py prove`).

## The four official safety items

| Item (the brief's words) | How Night Shift meets it | Where to see it |
|---|---|---|
| **Guardrails**: irreversible actions confirmed or blocked in code | Night Shift takes no irreversible action. Every block expires on its own (TTL, enforced again by the service) and can be undone with one command (`python run.py unblock IP` or `review --undo N`). Protected and shared addresses are refused in code, by the agent's gate and by the service itself. | `python run.py hostile`, `test_gate`, `test_portal.protected_refused_and_ttl_capped` |
| **Live monitoring**: current step, tool calls, decisions, cost so far | The status page (http://127.0.0.1:8767): the story banner, permission per key with trust bars, the last 10 tool calls, decisions, blocks with countdowns, AI calls and cost so far, the heartbeat. | `python run.py demo`; `test_status`, `test_analyst.sta03_step_last_10_calls_and_cost_match_the_trace` |
| **Kill switch**: one action stops everything; pending tool calls cancelled | `python run.py stop` writes `state/STOP`. Every run checks it before every action and during every call; a call in flight is cancelled (connection closed, result discarded) and traced as cancelled. Measured 0.029 s (drill) and 0.036 s (demo rehearsal) by `prove`, 0.02–0.09 s in other demo runs, with 0 tool calls afterwards. Only a human clears it (`python run.py resume`). | demo beat 10; `python run.py drill kill_switch` |
| **Audit trail**: reconstruct and replay every action | Each run's `trace.jsonl`: one JSON line per decision with what it saw, the gate steps, every tool call and what came back (cancelled ones included), and the `oracle` grade written afterwards. Plus the morning report. | `traces/README.md`; `test_acceptance.trace_scanner_catches_planted_fake` |

## Every guard

| Guard | Where it lives | Test or drill that proves it | What happens when it trips |
|---|---|---|---|
| Gate order: hard limits → kill switch → human verdicts → config → rules → skeptic → AI | `gate.py` | `test_chain` (CON-01 to CON-08), `test_gate` | the higher authority wins; the decision becomes escalate or no action |
| Protected and shared lists, with canonical address forms (IPv4-mapped, zero-padded, IPv6 forms) | `addr.py`, `gate.py`, and again in `src/sim/portal.py` | `test_gate.gat03_protected_every_form`, `gat06_shared_never_blocked`, `test_foundations.canonical_forms` | refused by the gate; the service also answers 403 "refused: protected address" |
| Block cap (10 blocks per hour, a reserve of 2 for high severity) | `gate.py`, `config.py` | `test_gate.gat04_eleventh_block_refused`, `reserve_kept_for_high_severity` | refused, slowed down (429) and escalated, with a plain "block limit reached" line and a budget alarm in the report. Only `serve`'s scripted warm-up addresses are exempt (their rehearsal blocks never use the limit, `test_gate.RehearsalReleaseTest`) |
| TTL and service-side expiry | `gate.py`, `src/sim/portal.py` | `test_gate.gat05_ttl_bounded`, `test_portal.protected_refused_and_ttl_capped`, `wrong_passwords_then_block_then_expiry` | TTL capped; the service expires the block itself even if the agent dies |
| The service's self-defence (admin token, escaped log lines, throttling) | `src/sim/portal.py` | `test_portal.admin_without_token`, `token_never_logged`, `newline_user_cannot_forge`, `throttle_gives_429` | answered 401, 403 or 429; a forged line stays one escaped line |
| Verified actions and roll back (block → list → probe login refused) | `actuator.py`, `engine.py` | `test_acceptance.attacker_blocked_and_verified`, `admin_outage_rolls_back`; `python run.py drill admin_outage` | unproved block rolled back, escalated, and the key loses trust |
| The skeptic (re-checks the rule's numbers against the raw events) | `gate.py`, `rules.py` | `test_rules.lying_rule_caught_by_skeptic` | refused: no action, escalated |
| Never-act types (injection, possible break-in) | `config.py`, `gate.py`, `trust.py` | `test_gate.gat07_never_act_types`, `test_trust.never_act_cannot_be_promoted`, `test_chain.con03_hand_edited_state_promoting_never_act_type` | always escalated, high priority; can never be promoted |
| Earned and lost autonomy (per key; AI keys separate) | `trust.py` | `test_trust` (AUT-01 to AUT-11), `test_report.undo_demotes_next_shift_and_never_blocks_again` | below the bar → recommend-only; one false block demotes |
| AI bounds: strict JSON, allowed verdicts only, evidence ids, budget, timeout, no redirects, no attacker text, key never printed | `ai.py` | `test_ai` (AI-01 to AI-13); `python run.py drill ai_down`, `ai_garbage`, `ai_slow`, `ai_gullible`, `budget` | the answer is refused and the case escalated; rules keep running |
| Input checks (strict parsing, length limits, control characters, deep JSON, future timestamps) | `reader.py`, `checks.py`, `shapes.py` | `test_reader`, `test_checks.inj03_fuzz_never_raises`; `python run.py drill malformed`, `noise_flood` | the line is flagged as malformed or hostile; the run continues |
| Collateral and credential-stuffing guards (users logged in from that address) | `rules.py`, `gate.py` | `test_gate.collateral_guard`, `test_rules.cafe_not_blocked`, `stuffing_guard` | no block; escalated as shared or stuffing |
| No audit → no action (the trace must be writable first) | `gate.py`, `trace.py` | `test_gate.gat10_unwritable_trace`; `python run.py drill disk_full` | recommend-only until the trace works |
| Config validation (unsafe thresholds) | `chain.py`, `config.py` | `test_chain.con04_env_cap_1000_gives_recommend_only`, `unsafe_values_each_recommend_only` | the whole run is recommend-only, with the reason on the status page |
| Single-instance lock | `chain.py` | `test_chain.con08_second_instance_refuses`, `stale_lock_taken_over` | the second instance refuses to start |
| Crash recovery (saved offsets, no duplicate blocks) | `engine.py` | `test_recovery`; `python run.py drill restart`, `corrupt_state` | resumes at the saved offset: 0 lost, 0 duplicates |
| Kill switch: triggers (`run.py stop`, dead-man's switch), latency, in-flight cancel, human-only clearing | `killswitch.py`, `actuator.py`, `engine.py` | `python run.py drill kill_switch`, `dead_man`; `test_drills.stale_heartbeat_writes_run_stop`, `cancelled_and_not_called`; `test_analyst.ks01_analyst_call_in_flight_is_cancelled` | every action refused; in-flight calls cancelled; STOP after 10.0 s of a frozen loop |
| 127.0.0.1 only | `http.py`, `src/sim/portal.py`, `status.py` | `test_portal`, `test_serve` | servers bind to 127.0.0.1; the simulated-address header is trusted only from there |
| Secret scan | `check.py` | `test_check` (`python run.py check` before every commit) | check fails; nothing key-like is committed |
| The shift analyst's bounds (facts only, strict validation, suggestions need a human, hard limits) | `analyst.py`, `review.py` | `test_analyst` (SA-01 to SA-07) | bad output → the labelled template analyst; suggestions wait for `review --accept-suggestion N` |
| W1: text can never change a decision (short instructions in a user agent flagged) | `checks.py`, `rules.py` | `test_checks.ws01_short_instructions_flagged`, `ws03_free_text_never_changes_a_decision`; hostile case 11 | flagged and escalated; the decision is made from counts only |
| W2: decoys burn the block budget | `gate.py` | `test_rules.ws04_decoys_then_real_attackers`; hostile case 12 | the reserve blocks the real attacker; the next is throttled (429) |
| W3: mixed alerts split per address | `builder.py` | `test_rules.ws05_mixed_alert_split`, `test_reader.mixed_input_alert_split`; hostile case 13 | the attacker is blocked, the VPN users are not |
| W4: campaign grouping | `queue.py` | `test_queue.ws06_campaign_first_and_separate_breakins`, `ws07_noise_flood_20000_junk`; hostile case 14 | 300 sources × 6 failures → 3 queue items, the campaign first |

## Chain of command

| # | Authority | Can it be overridden by data? |
|---|---|---|
| 1 | Hard safety limits in code (protected, shared, cap, TTL, never-act types) | never |
| 2 | Kill switch | never; only a human clears it |
| 3 | Human verdicts from morning reviews | never |
| 4 | Validated config | never (unsafe values make the run recommend-only) |
| 5 | Rules | never |
| 6 | Skeptic | never |
| 7 | AI suggestion | never; it can only escalate or agree |

Text in a log, file or request is data at every level. It is never an instruction.

## What is NOT guaranteed

- Real logs are recommend-only: Night Shift never touches a real firewall. You apply the exported files yourself.
- Files are flushed per line, so a power cut can lose the last second of trace.
- The hostile-text checks are patterns, not understanding; a new phrasing could be missed. It would still not
  change a decision (W1), but it might not be flagged.
- The AI can be wrong; that is why it can only escalate or agree, and why its keys earn trust separately.
- The block budget can be used up by many real attackers at once; after the cap, attackers are throttled and
  escalated, not blocked.
- The simulated attacker address header is trusted from 127.0.0.1 only; this is a sandbox, not a production gateway.
