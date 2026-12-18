---
id: 81
status: open
order: 6
---
**Upstream graft/trail should accept Cursor's session event itself** (agent 22d61b88 via lead f0012d80, 2026-11-18; [PR 798](https://github.com/djbclark/djbclark-ade/pull/798)): `@nanonets/graft`'s installed `dist/claude/hooks.js` knows only Claude's `session-start`, so this repo's `graft-hooks.cjs` has to run that event and re-shape its `hookSpecificOutput` into Cursor's `additional_context` on every Cursor session start. **Reported upstream 2026-11-19: [trailhq/Trail-Code#866](https://github.com/trailhq/Trail-Code/issues/866)** (same issue as 82). Local change: the repo helper (order 8). Upstream: add the event to `hooks.js` so the wrapper can go, and report it on the package's tracker with the version that lacks it (0.30.1 here). Evidence: the last `bin/review-pr` round on #798 and the helper's `reshaped()` branch.
