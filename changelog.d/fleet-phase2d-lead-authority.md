### Added
- Add disjoint `ADE_FLEET_LEADS_V1` NATS stream (`fleet lead get|cas|list`), `.ade/fleet.toml` `lead_host = "auto" | "local"` config, and `bin/ade_fleet_leads.py` single-epoch CAS standby-before-CAS lead creation and 4-phase fenced cross-host handoff state machine (#1436)
