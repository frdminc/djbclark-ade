### Changed

- Changed `bin/route_agent.py` and `config/ade.toml` so Cursor routing (`cursor` Composer 2.5 and `cursor-auto`) prefers Paseo's native `cursor` ACP provider (`cursor/composer-2.5`, `cursor/default`) when `paseo provider ls` shows `cursor` available, and falls back to `pi/cursor/*` with a `dispatch_warnings` entry only when native `cursor` is unavailable and `pi` is available (#1841)
- Because `cursor` now shares Paseo's native `cursor` adapter with `cursor-grok` (`shares_pool = "cursor"`), `pool_fits` and configured estimates for `cursor-grok` now inherit `cursor`'s measured `research` history on the shared pool (#1841)
- Excluded `pi/xai-oauth/*` (pi Grok) from automatic routing via `PI_EXCLUDED_NAMESPACES`, `candidate_block`, and `[routing].never_route` so xAI subscription work uses Paseo's native `grok` ACP provider; queued retirement of `pi-cursor-provider`, `bin/pi-cursor-agent`, and `pi-grok` in `docs/queue.md` (#1841)
