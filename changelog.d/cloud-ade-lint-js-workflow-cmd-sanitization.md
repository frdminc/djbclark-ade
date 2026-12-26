### Fixed

- Hardened `lib/ade_lint/lang_js.py` to neutralize legacy `##[`, leading `::`, and embedded CR/LF/control-character GitHub workflow commands across diagnostic fields in `_show()`, probe stderr in `_tool_version()`, failure output in `_oxlint()`, and syntax-error output and filenames in `_node_check()` (#1734)
