### Added

- Added `bin/ade-cloud-profile` (`plan`, `install`, `verify`) and `just install --profile cloud` routing in `justfile` for S9 Phase 1 cloud sandboxes: installs only `AGENTS.md` (with `CLAUDE.md -> AGENTS.md` symlink), read-only policy docs, key-less item-24 signing/safety CLIs, and a cloud-safe skills allowlist while fail-closed refusing secrets, operator keys/approval CLIs, scheduled jobs, system installs, Paseo daemon pairing, secret-bearing source files, and escaping symlinks (#1361)
