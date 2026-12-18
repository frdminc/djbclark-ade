---
id: 168
status: open
---
**Adopt `tstack` PR and review discipline rules** (2026-12-18; from [t3code/tstack evaluation](t3code-tstack-evaluation.md), #1626): fold four low-cost MIT `tstack` conventions into `docs/code-review.md`, `skills/macroscope-review/SKILL.md`, and `docs/orchestration-practices.md`: (1) WIP-on-pushback (immediately convert an open PR to draft + `WIP:` prefix and confirm auto-merge off on operator pushback before editing); (2) separate disposable repro proofs (`Tests kept: none` + proof output) from permanent CI tests and stop if review fixes meaningfully inflate PR size; (3) problem-first PR descriptions and contributor `Co-Authored-By`/authorship preservation on takeovers; and (4) read `.macroscope/check-run-agents/*.md` when present before replying to Macroscope findings.
