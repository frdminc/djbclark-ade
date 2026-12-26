### Added

- Added private temp-path `launchctl` stub fixtures in `tests/test_load_watch_ade_sched.py` covering `load-watch guard reset` for an actual reset, simulated `launchctl enable` failure (with and without a plist), and missing or stale plists (marked `xfail(strict=True)` for Queue 137) (#1705)
