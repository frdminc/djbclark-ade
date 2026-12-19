### Fixed

- Resolved `time.monotonic` and `time.sleep` at call time in `bin/ade_uparrow_smoke.py` `Smoke.__init__` and forwarded an optional `clock` keyword argument in `main()`, so `tests/test_ade_uparrow_smoke.py` runs on the fake virtual clock instead of busy-spinning real wall time for ~9 minutes (#1707)
