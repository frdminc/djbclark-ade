### Added

- Added a Node-backed parity test in `tests/test_paseo_yolo.py` tying `bin/paseo_yolo.py` `YOLO_MODE_BY_PROVIDER` to `plugins/ade-yolo/server/yolo-lib.mjs` `YOLO_BY_PROVIDER` (pinning the single existing PR #1472 `hermes` exception), plus refusal invariants in `tests/test_paseo_yolo.py` and `tests/test_ade_yolo_plugin.py` keeping `claude-mcp-chrome-devtools` excluded from both planners (#1704)
- Added a non-destructive `ade-yolo` table check and warning in `bin/ade-claude-account status` (stdout warning line and `ade_yolo_missing` JSON field) when a configured Claude account provider lacks an entry in `YOLO_MODE_BY_PROVIDER` or `YOLO_BY_PROVIDER`, without changing readiness or exit codes (#1704)
