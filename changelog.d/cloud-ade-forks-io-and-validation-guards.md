### Fixed

- Hardened `bin/ade_forks.py` policy reads with `O_NOFOLLOW`, `O_NONBLOCK`, `O_CLOEXEC`, regular-file verification, a 1 MiB read cap, strict UTF-8 decoding, and `RecursionError` handling, and added policy path validation rejecting empty, whitespace-padded, trailing-separator, `.`/`..`, control-character, non-string/`bytes`/`bool`, and unexpandable `~` paths without a valid `HOME`. (#1774)
- Rejected C0/DEL/C1 control characters and unsafe segments in `upstream`/`fork` URLs and `patch_manifest`, failed closed on invalid `installer_hold` component IDs, validated `inspect_policy` inputs, changed `--policy` to raw string parsing with `allow_nan=False` JSON output, sanitized error/display output, and returned exit code `130` on `KeyboardInterrupt`. (#1774)

### Added

- Added regression tests in `tests/test_ade_forks.py` covering symlink, FIFO, directory, oversized, and invalid UTF-8 policy reads, path coercion, URL and `patch_manifest` control-character and traversal checks, `installer_hold` and `inspect_policy` guards, stderr sanitization, `KeyboardInterrupt` exit handling, and real `config/forks.toml` status loading. (#1774)
