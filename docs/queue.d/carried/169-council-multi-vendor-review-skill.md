---
id: 169
status: open
---
**Add lightweight multi-provider `skills/council` quality-review skill** (2026-12-18; from [t3code/tstack evaluation](t3code-tstack-evaluation.md), #1626): adapt MIT `t3dotgg/tstack` `council` + `sol-loop` into `skills/council/SKILL.md` for bounded parallel 2–3 vendor read-only code-quality reviews routed via `bin/route_agent.py` + `bin/ade-worker-run` (`blocker`/`should`/`nit` format, max 3 rounds or 5 for security/concurrency, anti-test-bloat and scope-creep stops, PR score table), strictly beside — never replacing — our confined `bin/review-launch` / `bin/review-pr` security adversary (`docs/code-review.md`).
