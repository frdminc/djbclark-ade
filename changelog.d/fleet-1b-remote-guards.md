### Added

- **Fleet remote guards, worktree provisioning, report sync, and cross-host `--lead-ack`**: Close the `--host` remote bypass in `bin/ade_send_guard.py`, `bin/ade-paseo-guard`, and `claude/hooks/archived_send_gate.py` (fail-closed remote `Archived` check); add `bin/ade-remote-worktree` (collision-free branch allocation via `git ls-remote` + `--ownerless` claims), `bin/ade-remote-sync` + `bin/wait-file` `.remote.json` hook, and `.remote.json`-aware `bin/completion-notice --lead-ack` mirroring `<remoteDonePath>.ack` (#1369).
