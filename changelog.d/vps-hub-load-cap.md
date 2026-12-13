### Changed
- The headless fleet profile now admits new workers and builds only below `2.0` load per core (was `5.0`; calm boost `2.0`, steer line `3.0`, `bg_max_load_per_core` `2.0`), so a Paseo-daemon host such as the 8-core Linux box stops accepting work before its event loop starves; a host needing another line keeps the per-host `admit_per_core_headless` override (`config/fleet.toml`, `bin/load_watch_fleet.py`, `bin/ade_fleet_router.py`) (#PR).

### Fixed
- Fleet placement no longer falls back to the caller's own host when every host, that one included, is over its load ceiling: `select_host_for_slice` returns a `deferred` placement and `route_agent.py plan` blocks the slice with a `DEFER` dispatch warning and `"deferred": true` in its JSON, instead of piling more work onto the overloaded host (`bin/ade_fleet_router.py`, `bin/route_agent.py`) (#PR).
