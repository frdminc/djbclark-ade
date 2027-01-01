### Fixed

- Hardened `bin/ade_mcp_on_demand.py` against malformed registries, non-dict user-scope configs, invalid UTF-8, NUL bytes, temp-file fd leaks, unreadable existing Claude configs, and unhandled `OSError`/`KeyboardInterrupt` exits (#1750)
