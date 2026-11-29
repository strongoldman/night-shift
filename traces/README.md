# Traces

`demo/` is a copy of one real `python run.py demo` run (made by `python run.py prove`): `trace.jsonl` is
the receipt, one JSON line per decision, with what Night Shift saw, what it decided, which tools it called
(block → list → probe, AI calls included) and what came back, cancelled calls included. `report.md` /
`report.html` is that run's morning report. Local folder paths are replaced with `~` or `.`.
