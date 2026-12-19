### Changed

- `config/mcp-registry.toml` and `docs/mcp-servers.md`: the `firecrawl` entry gained a note on where its listener runs. The listener came from the site `shared_mcp` role. vps-hub had no listener and no remote route while the Hermes migration was held, which was expected. The vps-hub endpoint was left to be verified during the authorized staging of site PR 386 (#1670).
