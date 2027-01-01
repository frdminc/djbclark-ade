### Security

- Hardened `claude/hooks/quota_nudge.py` file and stdin I/O with bounded `O_NOFOLLOW`/`O_NONBLOCK`/`O_CLOEXEC` regular-file reads (rejecting symlinks, hardlinks, FIFOs, and `..` segments), bounded strict UTF-8 stdin draining, `dir_fd`-scoped lock opens with `0o600` permissions, and atomic `mkstemp`/`fchmod(0o600)`/`fsync`/`os.replace` writes plus parent-directory `fsync` that re-raises `EIO` and `ENOSPC` while preserving fail-open exit `0` hook semantics (#1880)
- Added iterative O(N) strict JSON pre-parse and post-parse checks (`_prescan_json_strict`, `_parse_json_strict`), exact-type/control/`HOME`/`session_id`/timestamp validation, and a linear-time idempotent diagnostic sanitizer (`_sanitize_diag`) wired into `[quota-guard <level>]` advice output (#1880)
