# Real-attack sample (Flypaper)

Real-attack data: Flypaper, open honeypot data by zer0contextlost (https://github.com/zer0contextlost/flypaper), licensed CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/). Changes: converted from sessions to individual login records; attacker addresses replaced with documentation-range addresses; passwords removed; only the files listed below were used.

| File | Size (bytes) | SHA-256 |
|---|---|---|
| `sessions-2026-11-20.jsonl.gz` | 795,692 | `9d8d4e7de1c1ee4c4c3e32b322364bb8d585f35d1ac59ef52e8306bd17e8ca0b` |
| `sessions-2026-11-21.jsonl.gz` | 838,427 | `8234f92f56fbc1f2c62694bea613b351c1a7024da6cc24525d64390d5e2d0bdd` |

Converted on 2026-11-29 during the Agentware 2026 hackathon (downloaded after kickoff). 17,304 sessions read, 16,305 login events, the first 16,305 kept (time order). 601 addresses replaced with documentation-range ones; passwords removed.

Night Shift's code is MIT; this data stays CC BY 4.0.

It is honeypot data: a success means the honeypot accepted an attacker on purpose, not a real user and not a real break-in. `python run.py replay-real` reads it (recommend-only).
