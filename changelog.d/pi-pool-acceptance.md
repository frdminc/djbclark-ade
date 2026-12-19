### Changed

- Accepted Pi's Anthropic API pool (`[pools.anthropic] accepted = true` in `config/pi-pool-acceptance.toml`) and replaced the retired `omp` routing row in `config/ade.toml` with the routable Pi `anthropic` service (`agent = "pi"`, `pool = ["omp", "claude"]`, `api-only` r1, `judgment` r2, `code` r13, `bulk` r35, no `frontier` row) backed by the Claude Max monthly API credit grant; kept `"pi"` and added `"omp"` in `[routing].never_route` and kept `"omp"` in `[routing.adjust].never_target` (#1660)

### Fixed

- Mapped `aiuse`'s `omp`/`claude` (`anthropic:claude_api`) credit grant via `pool = ["omp", "claude"]` and updated `map_agent_to_provider` / `AIUSE_POOL_ID_ALIASES` so `route_agent` reads fresh Anthropic API credit headroom and ignores familyless `paseo usage` `omp:opencode-go.*` reports (#1660)
