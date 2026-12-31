### Fixed

- Opted `ade-tell-all-local` / `RemoteIdleClient` into `include_archived=False` on `WsClient.list_pending_permissions()` / `PaseoClient.list_pending_permissions()` (preventing 14–41 s remote permission RPCs during `loose-all` sweeps while preserving `include_archived=True` as the default for approval-window/auto-permit parity) (#2011)
- Cached coordinator quota snapshots across remote targets with a 60 s TTL and shared one snapshot across all boxes in `FleetIdleSweep` (#2011)
- Passed `allow_closed`/`require_live_workspace` in `Monitor.report("plan")` so `--include-collected --dry-run` previews `quota_checks` and `planned_model` for collected closed tabs (#2011)
- Parallelized `FleetIdleSweep.report()` across connected boxes and isolated per-box `DaemonError`/`OSError` failures into `unavailable_hosts` (#2011)

### Added

- Added `--jitter SECS` to `ade-tell-all-local idle` for bounded randomized per-send stagger (`0..SECS`) before the first send on each box and on top of `--delay` between subsequent sends to prevent synchronized provider bursts, and documented `--max-running`, `--jitter`, and Exit-2 `--resume` guidance in `skills/loose-all/SKILL.md` and `skills/tell-all-local/SKILL.md` (#2011)
