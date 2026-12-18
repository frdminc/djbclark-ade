### Added

- Added the `ade-codex-plan` Paseo plugin (`plugins/ade-codex-plan/`) to enable Codex `plan_mode` automatically before `/loose` and `/steps` (via client slash commands and server `agent.prompt.before` when supported) and toggle `plan_mode` off once questions are complete via `ade_codex_exit_plan_mode` or turn-end cleanup (#1406).
- Registered the `paseo-agent-prompt-before-hook` fork pick (`frdminc/paseo` branch `feat/agent-prompt-before-hook`) in `config/fork-picks.toml` for Paseo fork builds (#1406).
