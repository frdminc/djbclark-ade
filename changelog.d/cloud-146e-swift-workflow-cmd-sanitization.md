### Fixed

- Hardened `lib/ade_lint/lang_swift.py` to neutralize legacy `##[` and leading `::` GitHub workflow commands in untrusted tool output and finding paths, sanitize `swiftc`/`swiftlint` probe stderr and finding line/character fields, and emit a symmetric `::warning title=ade-lint swift::` annotation on `GITHUB_ACTIONS=true` when `swiftc` is unavailable (#1730)
