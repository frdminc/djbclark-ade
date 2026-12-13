### Changed
- The install catalog doc now sets Herald's speech engine per host (headless Linux daemon hosts use `web`, not the macOS-only default `say` that failed on every announcement) and says to install `session-recovery` once per host (`plugin update` when `plugin ls` already lists it) (`docs/install-catalog.md`) (#1482).
