### Fixed

- Point agents at `~/.local/bin/bgrun`, the stable entry point, instead of the nonexistent `~/ops/site-private{,-djbclark}/bin/bgrun` in skills, docs, the `bg_test_gate` and Cargo gate denial messages, `bin/pytest`, `bin/herdr-skill-refresh` and the `load-watch` approval-ticket fallback; the gates still accept the old paths. (#1484)
