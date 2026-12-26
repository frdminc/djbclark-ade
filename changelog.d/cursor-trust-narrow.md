### Added

- Added `bin/ade-cursor-trust` (`bin/ade_cursor_trust.py`) with `mark`, `check`, `list`, and `doctor` subcommands to atomically manage per-workspace Cursor CLI trust markers (`~/.cursor/projects/<slug>/.workspace-trusted`), failing closed on symlinks, unknown marker formats, `/`, `$HOME`, container roots (`~/src`, `~/ops`), paths outside allowed roots, and third-party git remotes (#1879)
- Added `settings/cursor-trust` check in `bin/ade-install doctor` (`observe_cursor_trust`) to flag `--trust` in Paseo `agents.providers.cursor*` `command`/`args` (printing key paths only, never config values) and detect `.workspace-trusted` format drift (#1879)

### Changed

- Wired owned-folder Cursor trust marking into `bin/ade-new-worktree` (new owned worktrees), `bin/ade-worker-run` (native `cursor` providers before launch), and `bin/ade_lead_of.py` (`launch_top_level_lead` for local `cursor` leads), and updated `docs/model-routing.md` section B4b with the narrowed trust model, usage, and rollback steps (#1879)
