### Added

- `bin/ade-new-worktree`: added `--issue N` duplicate-work guard that checks local/remote branches and open GitHub PRs before creating a worktree, refusing (exit 2) unless `--allow-duplicate` is passed (#1405)
