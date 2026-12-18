### Changed
- The install catalog doc now sets Herald's speech engine per host (headless Linux daemon hosts use `web`, not the macOS-only default `say` that failed on every announcement) and says to install `session-recovery` once per host (an existing install is left to the held fork policy in `config/forks.toml`, never an ad hoc `plugin update`) (`docs/install-catalog.md`) (#1482).
