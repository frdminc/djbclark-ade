### Changed

- Documented standing operator authorization (2026-12-07) for agents to start or restart agents they need while preserving the separate requirement for explicit operator permission before restarting the main Paseo daemon, and added the full-UUID verification/readback check on `Agent not found` send failures before reporting a peer unavailable (`docs/orchestration-practices.md`, `docs/agent-identity.md`, `AGENTS.md`) (#1391)
