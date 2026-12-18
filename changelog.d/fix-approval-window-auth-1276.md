### Fixed

- Fix the approval-window responder on password-enabled Paseo installations: after an HTTP 401 on the MCP route it falls back to the authenticated `/ws` connection (token from `~/.paseo/local-credential`), reads pending requests from agent snapshots there, accepts a local unix socket URL (dropping a `#mcp` pin) and confirms a `/ws` allow only when the daemon's resolved outcome matches the decision sent; `docs/approval-window.md` section IV describes it (#1277)
