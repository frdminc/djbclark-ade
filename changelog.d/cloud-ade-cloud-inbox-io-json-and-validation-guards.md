### Security

- Hardened `bin/ade_cloud_inbox.py` with `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` and `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` path/SQLite/sidecar/lock/projection I/O guards, `mkstemp` + `fchmod(0o600)` + `fsync` + `dir_fd` `os.replace` + strict directory `fsync` atomic writes, iterative O(N) RFC 8259 JSON pre-parsing, exact-type/control/`HOME` validation, and an O(N) idempotent diagnostic sanitizer (#1887)
