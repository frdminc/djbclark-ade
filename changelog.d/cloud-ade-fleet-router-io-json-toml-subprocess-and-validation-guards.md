### Fixed

- Hardened `bin/ade_fleet_router.py` against symlink traversal, oversized or malformed JSON/TOML payloads, invalid `HOME` and user path inputs, unsafe Paseo CLI subprocess invocations, non-finite or huge-digit numeric values, and malformed host, dispatch, or repository constraint inputs (#1809).
