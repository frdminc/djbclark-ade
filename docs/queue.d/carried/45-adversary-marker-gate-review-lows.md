---
id: 45
status: open
order: 53
---
**Adversary-marker gate review Lows** (2026-11-15, lead review of [PR 734](https://github.com/djbclark/djbclark-ade/pull/734), merged; report `~/.local/state/agent-reports/af841d47-3dcd-4fb5-959d-de9839639e78/lead-adversary-review-pr-734-report.md`; the false allows are pre-existing, while 734 added the over-claiming rule 14 text (a); former (c), the vacuous RecursionError test, and the review's D1 leaf-path fix shipped in [PR 741](https://github.com/djbclark/djbclark-ade/pull/741), cq-45c): (a) `docs/code-review.md` rule 14 says a later `D=decoy` reassignment is handled, but `cd $D` after one still reads the wrong dir and allows (B1); (b) `cd -P`, `cd --`, `{ cd`, `if cd` and `builtin cd` are not followed, so a body file only under that dir is not read and a live marker is allowed, and rule 14 does not list it (B2); (d) padding a `--input` payload past 256 KB in a key GitHub ignores still allows (B4, Info, documented); the GraphQL-escape clause of this item is now Carried 52. Lives in `claude/hooks/adversary_marker_gate.py`, `tests/test_adversary_marker_gate.py`.
