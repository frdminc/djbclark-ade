### Fixed

- Hardened `lib/ade_lint/lang_python.py` to neutralize legacy `##[`, leading `::`, and control-character GitHub workflow commands across `ruff check` stdout/stderr (switching from `core.run_tool` to `core.read_tool` with `_emit_cleaned`) and `ruff --version` probe stderr (#1736)
