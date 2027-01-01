### Fixed

- Hardened `bin/ade_settings_apply.py` with strict `dir_fd` regular-file checks (preserving dotfiles symlinks for `live`), bounded 4 MiB reads, strict JSON parsing (UTF-8 byte cap, non-finite numbers, duplicate keys, depth 64, and lone surrogates), atomic `fchmod`-before-write and `fsync`ed backup/replace writers, cycle- and depth-bounded tree walks, strict `HOME`/CLI argument validation, and sanitized stderr handling (#1800).
