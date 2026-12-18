---
id: 133
status: open
---
**load-watch: a stale repo-wide local CI decision is still active** (2026-11-29, found while working on #1062; queued only): `load-watch ci check ~/src/djbclark-ade` still answers `local` for a finished PR 842/846 review; confirm and remove it, and consider expiring `ci decide` records ([issue 1073](https://github.com/djbclark/djbclark-ade/issues/1073)).
