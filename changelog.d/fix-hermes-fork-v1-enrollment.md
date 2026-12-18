### Fixed
- Updated `hermes-agent` in `config/forks.toml` from stale `djbclark/hermes-agent` (`channel = "main"`) to `https://github.com/frdminc/hermes-agent` (`channel = "stable"`), matching `bin/ade_fork_sync.py` channel validation and upstream semver release tags. (#1446)
- Updated `hermes-acp-goal-parity` in `config/fork-picks.toml` to `frdminc/hermes-agent` and added `hermes-acp-surface-failed-turns` (`NousResearch/hermes-agent#160149`). (#1446)
