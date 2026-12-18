---
id: 58
status: open
order: 61
---
**rv-757 B6 Info: trust-model notes** (2026-11-15, review of [PR 757](https://github.com/djbclark/djbclark-ade/pull/757), merged; report `~/.local/state/agent-reports/c111e1ab-722a-47fb-a226-8363543bfeac/lead-adversary-review-pr-757-report.md`, B6): (a) replay: an old archived A->B record lets B, on a `finish` re-run, take claims a revived A created later (no record-age bound); (b) TOCTOU on the parent directory (`p.parent.resolve()` compared, then `os.open(p)` re-walks); already documented, Info.
