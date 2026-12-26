### Fixed
- Hardened `bin/ade_coord_resources.py` against malformed ledger JSON, unsafe lock/database/marker file paths (symlinks, FIFOs, non-regular sidecars, and missing `O_NONBLOCK`/`O_CLOEXEC`/`O_NOFOLLOW`/`O_DIRECTORY` flags), unguarded subprocess calls, and invalid process/admission/job inputs, preserving existing concurrency and ledger contracts (#1777).

### Added
- Added regression tests in `tests/test_ade_coord_resources.py` covering strict JSON decoding, process-group and non-Linux identity subprocess guards, `same_process` type/key checks, admission lock and marker safety, `Resources` path/sidecar/FIFO rejection, and pre-mutation validation in `intent`, `complete`, `reconcile_not_started`, and `run_job` (#1777).
