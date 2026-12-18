---
id: 36
status: open
order: 49
---
**Model prices from models.dev** (operator, 2026-11-14): install the `~/src/paseo-plugins/model-pricing` Paseo
    plugin (sidebar price table; reads [models.dev](https://models.dev) and OpenRouter, no keys) and feed the same
    catalog into routing. Today `bin/route_agent.py` routes on quota headroom and quality rank only; no per-token
    price enters it. Use list price where it is the real cost: API-billed pools (Bedrock, OpenRouter, Cursor
    Cloud API price, Claude API credits via Pi, OpenCode Go), the dollar side of item 23's token-efficiency
    measure, and `aiuse` cost estimates. Subscription pools (Claude, Codex, Antigravity) keep quota headroom as the
    constraint, list price only a tie-break. models.dev is community data: cache it with its fetch date, bound
    sanity (drop a price that moves >5x between fetches), never fail a route on a missing row. Next: install the
    plugin (operator asked), then a design note in `docs/model-routing.md` and a `route_agent.py` price reader.
