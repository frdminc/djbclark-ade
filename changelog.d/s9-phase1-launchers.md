### Added

- Extended `bin/cursor-cloud` and `tests/test_cursor_cloud.py` with v1 lifecycle verbs `stop` (`POST /v1/agents/{id}/runs/{runId}/cancel`), `archive` (`POST /v1/agents/{id}/archive`), and `--yes`-guarded `delete` (`DELETE /v1/agents/{id}`), disabling argparse option abbreviation (`allow_abbrev=False`), adding strict path-segment ID validation, and restricting HTTP error diagnostics to allowlisted provider status codes without echoing server response prose (#1357)
