### Added
- Add `ade-fleet frontier migrate` (`--dry-run`, `--allow-settling`, `--ledger`, `--json`) and `[fleet].frontier_nats_ledger` config support to migrate local frontier ledger watermarks and settling rows into shared NATS CAS state without bricking on `.nats-mirror.json` (#1430)
