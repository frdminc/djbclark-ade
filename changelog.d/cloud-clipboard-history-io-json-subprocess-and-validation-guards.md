### Fixed

- Hardened `skills/clipboard-history/scripts/clipboard_history.py` with `O_NOFOLLOW`/directory-fd bounded reads, symlinked database and bundle checks (including `ENOTDIR` symlink detection on Linux), strict UTF-8 decoding, SQLite `PRAGMA query_only = ON`, escaped `LIKE` filtering, canonical CopyClip ID validation, finite `--since-minutes` validation, atomic `mkstemp`/`fsync`/`os.link`/`os.replace` writes (`0600` files, `0700` newly created parent directories), validated `HOME`/env/executable handling, bounded non-blocking subprocess execution with timeout and output limits, and removal of a production `assert` (#1856)
- Added an iterative O(N) JSON pre-parse gate enforcing byte, nesting-depth, node-count, and scalar bounds plus duplicate-key (`dup_key`) and non-standard constant rejection on OctoClip `info.clipsummary` files (#1856)
- Added a linear-time diagnostic sanitizer covering ANSI/control/format/separator stripping, auth headers and schemes (`Bearer`, `Basic`, `Digest`, `Hawk`, custom, quoted, and JSON-escaped `\"`), URL userinfo, protocol-relative and bare `@/` credentials, single/double percent-encoded query/fragment delimiters (`%5f`/`%255f`, `%23`/`%2523`, `%3d`/`%253d`), matrix `jsessionid` parameters, redaction-smuggling vectors (quotes, `[[...]]`, marker spoofing), PEM blocks, and known token prefixes, while fixing a ReDoS risk in `looks_secret()` (#1856)

### Added

- Expanded `tests/test_clipboard_history.py` with hermetic coverage for safe I/O, JSON pre-parse and `dup_key` rejection, subprocess timeout/output/error/argv and `HOME` control-char validation, diagnostic sanitizer vectors, benign-text preservation, and 50k-character linear-time performance assertions (#1856)
