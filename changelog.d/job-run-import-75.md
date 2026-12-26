### Fixed

- `ade-job-run` exits 75 when it cannot import `ade_sched`, one line on stderr and no traceback. A findings job treats exit 1 as success, so a broken wrapper stays an infra failure. (#1811)
