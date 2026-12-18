---
id: 102
status: open
order: 1
---
**SessionEnd graft hook cancelled on Claude Code exit** (operator, 2026-11-21; queued at the lead's request): repro: run `claude` in `~/ops`, do work, press Ctrl-D; Claude Code prints `SessionEnd hook [/Users/djbclark/ops/site-public-djbclark/macos/graft-hook-timeout-fix/graft-hook-guard.sh node "/Users/djbclark/.claude/helpers/graft-hooks.cjs" session-end || exit 0] failed: Hook cancelled`. The `|| exit 0` guard cannot help: Claude Code cancels the hook itself, most likely because SessionEnd hooks get only a short time limit at exit (check the hooks docs for that limit and the `timeout` field). Not yet investigated. Next: (a) find the root cause: what `session-end` does in that helper and how long it takes (time it by hand; does it rebuild or refresh the graph?); (b) whether the work can be detached (spawn and return at once) or moved to SessionStart or a Stop hook; (c) the guard script lives in site-public-djbclark, so a change there needs the operator's yes (AGENTS.md order 11); (d) if graft or Claude Code is at fault, search their issues for a duplicate and file upstream (order 8, `~/CLAUDE.md` item 43).
