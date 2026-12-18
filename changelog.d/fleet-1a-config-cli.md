### Added

- Added fleet load-distribution defaults (`config/fleet.toml`), strict overlay and `.ade/fleet.toml` loader (`bin/ade_fleet_config.py`), interactive-host state manager with `(hlc_ms, nats_seq, writer_host)` ordering and beacon validation (`bin/ade_fleet_state.py`), `bin/ade-fleet` CLI (`interactive show|set|_apply-mirror`, `status`, `probe`, `gc`, `check-repo`), and `skills/fleet-host/SKILL.md` (#1370)
