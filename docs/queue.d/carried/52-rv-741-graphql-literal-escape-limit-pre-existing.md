---
id: 52
status: open
order: 56
---
**rv-741: GraphQL literal-escape limit, pre-existing** (2026-11-15, review of [PR 741](https://github.com/djbclark/djbclark-ade/pull/741), merged; its B2, Info; moved here from Carried 45 (d)): a GraphQL string literal with `\u003c`/`\u003e` escapes and `\"` is allowed, both inline (`-f query=`) and through `-F query=@file`; GitHub's parser decodes the escapes, so the stored comment would carry a live marker. `docs/code-review.md` rule 14 names only the inline `gh api graphql -f query=` form, not `-F query=@file`; the PR 741 lead review report is `~/.local/state/agent-reports/df8239f6-f47d-45e3-81a2-70e1f2111f9a/lead-adversary-review-pr-741-report.md`. Next: decode GraphQL string escapes in a `query` text before `live_approve`, and name the `-F query=@file` form in rule 14. Lives in `claude/hooks/adversary_marker_gate.py`.
