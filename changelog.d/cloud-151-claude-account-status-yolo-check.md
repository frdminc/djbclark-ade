### Added

- `bin/ade_claude_account.py`, `tests/test_ade_claude_account.py`, `docs/claude-account-profiles.md`: added read-only `ade_yolo_provider_registered()` and wired `ade_yolo_registered` into `ade-claude-account status` so readiness required the provider id in both `YOLO_MODE_BY_PROVIDER` (`bin/paseo_yolo.py`, parsed via `ast.parse`) and `YOLO_BY_PROVIDER` (`plugins/ade-yolo/server/yolo-lib.mjs`, bounded block/key parse ignoring comments), failed closed when either file or entry was missing, unreadable, or malformed, and directed operators to both tables in `next_step()` (#1729)
