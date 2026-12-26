### Fixed

- Hardened `bin/ade_effect_ledger.py` path and `HOME` validation, `-journal` sidecar and symlinked parent directory checks, and exclusive `O_NOFOLLOW`/`O_NONBLOCK`/`O_CLOEXEC` database creation. (#1781)
- Hardened `bin/ade_effect_ledger.py` JSON decoding against duplicate keys, non-finite numbers, overflowed floats, and recursion errors, guarded `lease_s` and `_settle()` inputs, and hardened CLI `--db` parsing, strict JSON output, stderr control-character sanitization, and `KeyboardInterrupt` exit handling. (#1781)
