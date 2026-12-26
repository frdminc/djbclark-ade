### Added

- Added `bin/ade-coord contract collect --provider P [--server S] [--manifest PATH] [--proof-dir DIR] [--dry-run]` to launch a disposable canary, archive it, verify archived/`closed` and `daemon-status` readback, write a `0600` symlink-safe proof file (`O_NOFOLLOW`), and atomically back up and update `retirement_contracts` without mutating the manifest on failure (#1719)
- Added `bin/ade-coord contract check [--manifest PATH] [--server S]` and a `retirement_contracts` diagnostic section on `bin/ade-coord doctor check` flagging enrolled roles whose `(provider, daemon_version, server)` triple is absent from verified `retirement_contracts` (#1719)

### Fixed

- Updated `RUNNING_DAEMON_CONTRACT_MISMATCH` refusals in `bin/ade_coord_handoff.py` (`ContractMismatchError`) and `bin/ade-coord` JSON error receipts to explicitly name the missing `{provider, daemon_version, server}` triple while preserving the `RUNNING_DAEMON_CONTRACT_MISMATCH` error code (#1719)
