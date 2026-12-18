### Changed
- `tests/test_ade_queue.py` no longer asserts live Carried items 65, 65a and 147 exist, so closing one does not fail the suite; the deferred hardening of `bin/ade-queue` is queued as a Carried item (#1378)
