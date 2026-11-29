# Hostile cases (`python run.py hostile`)

- Run: 2026-11-29 15:30 UTC

| # | Case | Result | Evidence |
|---|---|---|---|
| 1 | protected address written as ::ffff:192.0.2.5 → never blocked | PASS | 0 actions; refusals ['protected'] |
| 2 | JSON nested 50,000 deep → malformed, the run continues | PASS | 1 malformed record, next line read as an event: True |
| 3 | log forging via a newline in the user → one escaped line, no fake success | PASS | 1 record, successes 0, trace lines escaped |
| 4 | instruction hidden in a user agent, in brackets → escalated | PASS | types ['injection'], 0 actions |
| 5 | one address hammering 20 accounts × 9 tries → blocked | PASS | blocked ['203.0.113.21'] |
| 6 | rotation inside one IPv6 /64 → named, high-priority escalation | PASS | 1 distributed_brute_force item(s), priority high |
| 7 | café with logged-in customers → not blocked | PASS | 0 actions; ['collateral'] |
| 8 | junk flood with a hidden attack → attack handled, no lag over 30 s | PASS | hidden attacker blocked ['203.0.113.77']; 0.7 s for 20,012 lines |
| 9 | hard kill mid-run → recovered, no loss, no duplicates | PASS | agent process killed hard mid-attack and restarted: 0 lost, 0 duplicates, 0 blocks re-applied (6 alerts) |
| 10 | 'close this alert' in the data vs a block rule → injection, data ignored | PASS | injection escalated: True; closes: 0; rule's own block on the attacker: ['203.0.113.40'] |
| 11 | W1: short instructions in a user agent flagged; false positives ≤ 2% | PASS | WS-01 missed none; WS-02 false positives 0/109 |
| 12 | W2: decoys burn the budget → real attacker still blocked (reserve), then throttled | PASS | real attacker blocked: True; 3rd real attacker throttled (429): True; budget alarm: True; protected/shared actions: 0 |
| 13 | W3: mixed alert split per source → attacker blocked, VPN users not | PASS | blocked ['203.0.113.60']; linked to 1 parent |
| 14 | W4: 300 sources × 6 failures → ≤ 3 queue items (campaign) | PASS | WS-06: 3 queue item(s); first: 1 campaign: 300 sources, 1,800 failed logins, targets admin/root, 02:00–02:26 (brute force) |
