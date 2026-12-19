### Added

- Added `--npm-bin PATH` (plus `NPM_BIN` and `node_deps(..., npm_bin=...)`) to `bin/ade-new-worktree` so tests and callers can inject an explicit npm binary path without rewriting `PATH` (#1597).
