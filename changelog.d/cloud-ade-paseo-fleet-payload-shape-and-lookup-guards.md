### Fixed

- Hardened `bin/ade_paseo_fleet.py` against malformed Paseo payloads, invalid or unhashable server and agent lookup inputs, control characters in server IDs and ack parameters, uninitialized `Fleet` lookups, and `OSError` raised during `root.close()` cleanup on `__enter__` failure, with regression tests in `tests/test_ade_paseo_fleet.py` (#1765).
