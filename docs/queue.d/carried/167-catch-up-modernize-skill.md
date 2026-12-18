---
id: 167
status: open
---
**Add `/catch-up` and semantic `modernize` skill for stale branches/PRs** (2026-12-18; from [t3code/tstack evaluation](t3code-tstack-evaluation.md), #1626): adapt MIT `t3dotgg/tstack` `catch-up` + `modernize` into `skills/catch-up/SKILL.md` using native ADE/Paseo primitives (`bin/ade-request-archive`, `bin/ade-tidy`, `gh-pr-wait cleanup`, `bin/ade-git-guard`, `bin/ade-merge-ready`) to verify live `origin`/GitHub state, decide `DROP` vs `MODERNIZE` vs `REWORK` on conceptual base-branch drift with `git range-diff` + `--force-with-lease` + handle-only process cleanup, and emit a 15-second 4-bullet ELI5 summary; also feed this disposition check into Carried 148 `bin/ade-rebase-worker` (`docs/parallel-dev.md` §V).
