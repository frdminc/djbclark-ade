---
id: 134
status: open
---
**Worktree isolation guard refuses `git-commit-own` inside Agent-tool worktrees** (operator ruling via /loose, 2026-11-29; seen on the PR 1085 fix worker; queued only): an Agent-tool sub-agent working in its own `isolation: worktree` checkout is refused by the worktree isolation guard when it runs `git-commit-own`, so workers fall back to a bare `git commit`, which skips the own-paths staging and publish rules (`~/CLAUDE.md` item 21). Fix in a claimed worktree with a PR, adversary review and the merge gate: let `git-commit-own` run in the sub-agent's own claimed worktree (and test it), rather than teaching workers to commit by hand.
