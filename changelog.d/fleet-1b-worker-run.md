### Added

- Add Phase 1B-3b remote worker launch and archive orchestration (`bin/ade_fleet_worker_run.py`, `bin/ade-worker-run --target-host`, `--force-remote`, `--lead-host`, `--lead-server-id`, `--remote-frontier-claim-token`, `--defer-wake-to-sync`, and `archive-window --target-host`) with brief local-path auto-pinning, git clean/push verification, target-side admission/footer/stub ownership, and `.remote.json` sidecar sync (#1376).
