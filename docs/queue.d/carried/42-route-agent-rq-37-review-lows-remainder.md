---
id: 42
status: open
order: 51
---
**route_agent rq-37 review Lows, remainder** (2026-11-15, [PR 735](https://github.com/djbclark/djbclark-ade/pull/735) review; (a)-(c) fixed by rl-42): (d) the family half of the (account, family) identity is unreachable today (no pool maps one account to two families; harmless, left until one does); (e) Info B5: `aiuse --available` lists only usable rows, so an exhausted second account is invisible to the router, and rows that map to no pool (zai 5h/weekly, antigravity gemini, cursor grok_bot) drop out of the fold (needs an aiuse change, not cheap here). Lives in `bin/route_agent.py`, `tests/test_route_agent_rq37.py`.
