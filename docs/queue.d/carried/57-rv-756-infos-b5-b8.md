---
id: 57
status: open
order: 60
---
**rv-756 Infos B5-B8** (2026-11-15, review of [PR 756](https://github.com/djbclark/djbclark-ade/pull/756), merged; report `~/.local/state/agent-reports/ef15e9a4-c37a-4eba-9f29-8f1f1ddd6b42/lead-adversary-review-pr-756-r2-report.md`): (B5) `Choice.skipped` and the no-choice JSON `skipped` spell the same note two ways (`<pool>: no model profile for <kind>` vs `<pool> skipped: ...`; display only); (B6) the `route` CLI no-choice JSON (`bin/route_agent.py` ~L3769, new `reason`/`skipped`) has no CLI-level test; (B7) a leftover conflict marker in rebased middle commit 3e692979 (squash merge dropped it); (B8) `profile_skips` runs its own eligibility pass, so it can disagree with `route` in a rare case (note stays true).
