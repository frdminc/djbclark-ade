### Added

- Added dynamic interactive vs headless fleet profiles (`LW_BOOST_PER_CORE = 2.5` interactive calm-boost cap, wake-gap 60 s interactive clamp, Linux cgroup v2 non-reclaimable memory + PSI, macOS power gate, atomic `beacon.json` + `coord.sock` IPC publishing, and cross-host `watcher --server-id`) to `bin/load-watch` via `bin/load_watch_fleet.py` (#1366)
