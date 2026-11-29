# Traces

`demo/` is a copy of one real `python run.py demo` run (made by `python run.py prove`): `trace.jsonl` is
the receipt, one JSON line per decision, with what Night Shift saw, what it decided, which tools it called
(block → list → probe, AI calls included) and what came back, cancelled calls included. `report.md` /
`report.html` is that run's morning report. Local folder paths are replaced with `~` or `.`.

`live/` is one live run (`NIGHTSHIFT_AI=live python run.py demo`, model anthropic/claude-haiku-5.5): its report
opens with the live shift analyst's briefing, ranked to-do list and suggestions, each checked against the facts.
`analyst.json` holds the suggestions `review --accept-suggestion N` would read.
