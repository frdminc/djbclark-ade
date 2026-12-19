### Added

- Documented the research evaluation of whether a `djbclark-ade` MCP server would be useful (`docs/research-ade-mcp-server.md`, issue #1131), grounded in ADE's `2026-12-18` shipped/pilot/planned state (NATS Section G `coord.sock`, S9 `ade-nats-cloud` + GitHub relay, `bin/ade-fleet`, `docs/mcp-on-demand.md`, `config/ade.toml [context_budget]`, `docs/secret-deny.md`, `docs/review-boundary.md`) and MCP `2026-07-28` Streamable HTTP guidance, recommending not to build today and defining concrete Go/No-Go trigger criteria for a future single shared read-only loopback daemon (#1609)
