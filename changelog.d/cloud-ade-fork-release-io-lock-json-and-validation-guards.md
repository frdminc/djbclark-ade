### Fixed

- Hardened `bin/ade_fork_release.py` JSON parsing and canonicalization with pre-parse UTF-8 byte (`64 MiB`, matching `ade_fork_plugins.MAX_BYTES`), nesting-depth (128), node-count (250,000), and integer-digit (4,300) caps, non-finite float rejection (`parse_constant` and `parse_float`), lone-surrogate and duplicate-key rejection, cycle detection, `RecursionError` wrapping, `16 MiB` receipt and `1 MiB` journal caps, and exact `type(...) is` primitive checks (#1822)
- Hardened `Journal` directory/group validation, `dir_fd`/`O_NOFOLLOW`/`O_CLOEXEC`/`O_NONBLOCK` traversal (with guarded macOS root-owned `/var`, `/tmp`, and `/etc` alias handling), `0o700` directory creation with `os.fsync()`, `0o600` lockfile handling with `LOCK_UN` cleanup, bounded single-link regular-file reads, and atomic `mkstemp` writes with `fchmod(0o600)` before `fsync`, `dir_fd` replacement, and safe pre-replace temp cleanup (#1822)
- Added a linear-time error sanitizer in `bin/ade_fork_release.py` for `ContractError` messages and adapter reasons covering URL credentials/queries/fragments (including nested, `go_`, percent-encoded, and bare `#id_token=` forms), single- and two-token `Authorization`/`Proxy-Authorization` headers, 128-char-bounded PEM header scans, and multiline 7-bit/C1 ANSI and control sequences (`\x1b/def` preserved as `/def`) (#1822)

### Added

- Added regression tests and linear-time scrubber/parser checks in `tests/test_ade_fork_release.py` covering JSON limits, strict type and path/group guards, symlink/FIFO/hardlink/growing-file/atomic-write/macOS-alias checks, and sanitizer edge cases (#1822)
