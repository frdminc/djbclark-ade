### Security

- Hardened `bin/firecrawl_wiley_tdm.py` with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` bounded regular-file reads, `dir_fd` + `O_EXCL` + `fchmod`-before-`fsync` atomic temp-file writes and symlink-safe iterative cleanup, strict URL/redirect/header/TLS validation, bounded iterative JSON validation rejecting non-finite constants and duplicate keys, Unicode `Cc`/`Cf`/`Cs`/`Zl`/`Zp` filtering, `KeyboardInterrupt` exit `130` handling, and a linear `O(N)` idempotent `sanitize_diagnostic()` redactor (#1933)
