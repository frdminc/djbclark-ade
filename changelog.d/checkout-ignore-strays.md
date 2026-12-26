### Fixed
- `.gitignore` now ignores `.claude/settings.local.json`, `uv.lock` and a root `error.log`, the per-machine leftovers that made `ade-fleet doctor` report `fleet.checkout_dirty` on vps-hub. (#1773)
