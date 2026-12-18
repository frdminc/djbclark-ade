### Added
- Wire `ADE_FLEET_LEADS_V1` single-epoch CAS standby-before-CAS lead placement into `bin/ade-lead-of ensure` (auto-stamping `ade.lead_mode=headless` and honoring `.ade/fleet.toml` `lead_host`) and 4-phase fenced cross-host handoff (`--headless`, `--migrate-host auto|local`, Tier-1 `SESSION_LOG.md` bundling, atomic `accept` CAS, and `rollback-fleet`) into `bin/ade-self-session` (#1440)
