### Security

- Hardened the coordination daemon lock with descriptor-relative access, regular-file and owner checks, inode re-verification, and complete PID writes. Validated arguments and reported fixed diagnostics without echoing input (#1891).
