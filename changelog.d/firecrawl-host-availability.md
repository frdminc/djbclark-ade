### Changed

- `config/mcp-registry.toml` and `docs/mcp-servers.md`: the `firecrawl` entry now says where its listener runs. The site `shared_mcp` role installs it. vps-hub has no listener and no remote route while the Hermes migration is held, which is expected. The vps-hub endpoint is to be verified during the authorized staging of site PR 386 (#1670).
