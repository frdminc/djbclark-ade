### Fixed

- Hardened `bin/ade_pi_pools.py` to fall back on blank `PI_POOL_ACCEPTANCE`, reject embedded NUL bytes and wrap `expanduser()` `RuntimeError` as `ValueError`, validate acceptance mapping shape/keys and coerce malformed role lists and notes safely, sanitize control characters in non-JSON `ls`/`check` and error output, and return exit code `1` on `TypeError`/`RecursionError` and `130` on `KeyboardInterrupt`. (#1758)
