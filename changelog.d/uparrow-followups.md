### Added

- Fork picks: registered the merged Fork 14 picks `frdminc/paseo#33` (cherry-pick of upstream `#12797`), `#34` (dispatch failure holds only human prompts and retries non-human messages after `5 s`/`15 s`/`45 s`) and `#35` (`paseo send --origin` / `PASEO_SEND_ORIGIN` / MCP origin) in `config/fork-picks.toml` (#1512)

### Changed

- Recorded the 2026-12-17 operator ruling "Class 3 soft-steers after 10 min" and the cross-host aged soft-steer promotion by class in `AGENTS.md` order 10, `docs/messaging-architecture.md` and the Plan C status of `docs/agent-operations-roadmap.md` (pending the Paseo fork change, not live); `AGENTS.md` shrank by 166 bytes (#1512)
- `config/fork-picks.toml`: dropped `paseo-upstream-durable-agent-subscriptions` (deferred to the next upstream rebase) and `paseo-upstream-invalid-session-mode-drop` (superseded by the fork cherry-pick `frdminc/paseo#33`) (#1512)
- `docs/scheduling.md`: named the `com.djbclark.aiuse-sample` job as the exception to wrapper-routed jobs (it runs `aiuse sample` directly) (#1512)

### Fixed

- `claude/hooks/bash_habits_gate.py`: the bare `open` to `bin/open-clean` denial and rewrite now applies on macOS only, like the BSD rules, since `open-clean` exits 2 elsewhere; added Linux and macOS tests (#1512)
