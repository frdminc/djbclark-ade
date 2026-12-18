---
id: 170
status: open
---
**Enhance `bin/gh-pr-wait` with base-branch file-overlap drift alerts and persisted baseline state** (2026-12-18; from [t3code/tstack evaluation](t3code-tstack-evaluation.md), #1626): keep GitHub Event Streams SSE and `>= 60 s` quota-safe fallback (never adopt `tstack` `pr-wait` 20 s polling), and add (1) detection when new commits on the base branch touch files modified by the watched PR (catching latent semantic/merge conflicts before `DIRTY`), and (2) an optional per-PR lockfile + persisted baseline state file so a restarted waiter replays events missed while offline (`bin/gh-pr-wait`, `skills/gh-event-streams/SKILL.md`, `tests/test_gh_pr_wait.py`).
