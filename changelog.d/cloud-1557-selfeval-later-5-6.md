### Added
- Added `permit-error-repeat` (approval-window `error` records) and `guard-stopped-for-good` (load-watch `guard.jsonl` `stopped-for-good` events) detectors, `--since` windowing on `blocked-repeat`, and stale-cause pruning (`--prune-after`, default `30d`, skipped on unreadable sources and zero-write under `--dry-run`) to `bin/ade_selfeval.py` (#1564).
