### Fixed

- Hardened `lib/ade_lint/lang_actionlint.py` to neutralize legacy `##[`, leading `::`, and control-character GitHub workflow commands across `actionlint` stdout/stderr (switching from `core.run_tool` to `core.read_tool` with `_emit_cleaned`), `actionlint -version` probe stderr, and `zizmor` error details and finding lines (#1735)
