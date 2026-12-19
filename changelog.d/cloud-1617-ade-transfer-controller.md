### Added

- Added `bin/ade-transfer` and `bin/ade_transfer.py` (`docs/ade-transfer.md`), a resumable, atomic-ledger-backed cross-host agent transfer controller wrapping `ade-host-parity`, `ade-tell-all-local`, `paseo-set-model`, `ade-coord`, `ade-lead-of`, and `ade_send_guard.py` across six idempotent, fail-closed stages with `--dry-run`, `--apply`, `--resume`, and `status` support (#1651)
