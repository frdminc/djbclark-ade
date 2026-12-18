---
id: 51
status: open
order: 55
---
**rv-741: adversary-marker gate review Lows** (2026-11-15, review of [PR 741](https://github.com/djbclark/djbclark-ade/pull/741), merged; report `~/.local/state/agent-reports/df8239f6-f47d-45e3-81a2-70e1f2111f9a/lead-adversary-review-pr-741-report.md`; all pre-existing except (a)): (a) the allow-tests ignore stderr, so a diagnostic or traceback there goes unnoticed; (b) a UTF-8 BOM before `{` in a `--input` payload is not handled (D4; whether GitHub accepts it is unverified); (c) a program's output or a decoder (`base64 -d`, `gzip -dc`) piped into `gh api --input -` is outside the gate's model (D5); (d) the operand-cap `truncated` path and the past-`MAX_STARTS` leaf path still use the single-decode `mentions_approve`; switch both to `mentions_approve_decoded` (D6, one line). Lives in `claude/hooks/adversary_marker_gate.py`, `tests/test_adversary_marker_gate.py`.
