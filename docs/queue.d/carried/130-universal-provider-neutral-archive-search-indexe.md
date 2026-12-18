---
id: 130
status: open
---
**Universal provider-neutral archive-search indexer (`session-finder` / Paseo `agent.archived`)** (2026-11-29, coordinated with `15b8395c` after [PR #1050](https://github.com/djbclark/djbclark-ade/pull/1050); single owner: `djbclark-ade` lead): `bigmac` holds 6,414 main Claude transcripts (4.82 GiB), so full first-refresh took several minutes before returning newly archived sessions; build an opt-in local indexer across all supported Paseo providers that listens to Paseo plugin lifecycle `agent.archived` (persisted at `agent-manager.ts:1954`, not per-request `agent_archived` replies) as a targeted refresh hint, reconciles missed events against persisted `archivedAt` records at startup, distinguishes stale index state from no-match, keeps ordinary searches read-only and private transcript ingestion opt-in, and never puts private logs in CI or public trackers.
