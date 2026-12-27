### Fixed

- Routed remote `ade-tell-all-local` queued delivery always over the local daemon's authenticated registered Paseo link, and added a validated `Fleet.get` registered-route fallback in `ade_send_guard` only when the Paseo CLI lacks `--server` (#1959)

### Added

- Added `--include-collected` (opt-in sweep of unarchived `closed` idle-collected agents in live workspaces) and `--max-running N` (per-box in-flight concurrency cap) to `ade-tell-all-local idle` and documented both in `skills/loose-all/SKILL.md` (#1959)
