### Fixed

- `bin/ade-new-worktree`: allowed optional ASCII spaces after explicit semver comparator operators (for example `>= 4.21.0`) in `_COMPARATOR` so valid npm registry lockfiles pass `--node-deps` validation (#1966)
