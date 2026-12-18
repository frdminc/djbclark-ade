### Added
- `bin/ade-new-worktree`: creates and claims `~/src/<repo>-<slug>-wt` from the remote's real default branch (the remote's own HEAD, else `refs/remotes/origin/HEAD`, else `origin/main`, then `origin/master`, else refuses), after a timed `git fetch origin`; prints one JSON line with path, branch, base and claim id (#1293).

### Changed
- `AGENTS.md` order 9, `skills/fan-out/SKILL.md` section 3, `docs/git-guard.md` and `docs/paseo-workspace-setup.md` no longer hard-code `origin/master` in worktree examples; they point at the helper or at `origin/<default branch from origin/HEAD>` (#1293).
