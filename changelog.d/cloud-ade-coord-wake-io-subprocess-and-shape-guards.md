### Fixed

- Hardened `bin/ade_coord_wake.py` with strict JSON parsing and serialization (rejecting duplicate keys and non-finite constants), validated `state_dir` coercion and tilde/`HOME` handling, `ADE_PASEO_BIN`/`argv`/`stdin=subprocess.DEVNULL`/UTF-8/4 MiB stdout guards in `native()`, symlink/non-regular/sidecar checks and `fchmod(0o600)` with guarded descriptor close in `database()`, and defensive token and payload shape checks across `wake()`, `reconcile()`, and `reconcile_epoch_for_recovery()`, with regression tests in `tests/test_ade_coord_wake.py` (#1772).
