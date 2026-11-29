# Real-data report card (Flypaper honeypot sample)

Replayed by `python run.py replay-real` (mock) and `python run.py replay-real --live` (the real model on real attack data). **Recommend-only**: no actuator, no trust, nothing was ever blocked. **Honeypot mode**: a honeypot accepts some logins on purpose, so a success here means "attacker accepted by the honeypot", never a real user or a real break-in; those successes never count as "other users logged in here" for the collateral or stuffing guards.

Data: 16,305 login events, 2026-11-20 00:00 to 2026-11-21 23:59 UTC (see `data/real/README.md`).

| | **mock** (2026-11-29 15:14 UTC) | **live (anthropic/claude-haiku-5.5)** (2026-11-29 15:13 UTC) |
|---|---|---|
| Would-be break-ins (honeypot accepted after failures), escalated | 373 / 373 | 373 / 373 |
| Attackers / guesses / accounts targeted | 337 / 8,736 / 719 | 337 / 8,736 / 719 |
| Logins the honeypot accepted | 7,569 | 7,569 |
| Alerts decided / unclear (gray) cases | 2,520 / 1,236 | 2,520 / 1,236 |
| Would-block decisions (sources) | 23 | 23 |
| Median time, first guess → would-block | 1221 s | 1221 s |
| Would-blocks on protected or known-shared addresses (target 0) | 0 | 0 |
| Actions executed (recommend-only) | 0 | 0 |
| Hostile lines flagged (injection / flagged alerts) · malformed lines | 8 · 0 | 8 · 0 |
| AI calls made / agreed with the rule / failed (timeout, bad reply) · cost | 200 / 1 / 0 · $0.0000 | 200 / 124 / 64 · $0.0209 |
| Unclear cases over the AI budget (200 calls; escalated, no call) | 1,036 | 1,036 |
| **fail2ban-style baseline** (5 failures in 10 min → ban): bans · median time to ban | 26 · 276 s | 26 · 276 s |
| Replay time | 2.4 s | 438.7 s |

**Honest framing.** fail2ban's default bans sooner and bans more sources. Night Shift's case is safety: break-ins first, rotation named, never an action on a protected or shared address, and on its own service every action is verified. Collateral on real users can't be measured on honeypot data (a honeypot has no real users), so no number is claimed. No hand labels were made (D13), so there is no precision figure.
