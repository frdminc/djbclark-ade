### Fixed
- Degrade cleanly in `bin/ade_send_guard.py` and `bin/ade_fleet_leads.py` when a running pre-Phase-2D `ade-coord` daemon returns `INVALID` for `fleet lead list`/`get` (verified via `daemon stats` lacking `"fleet_leads_v1"` in `capabilities`), and advertise `capabilities: ["fleet_leads_v1"]` in `lib/ade-coord/daemon.js` `stats()` so upgraded daemons fail closed (#1441)
