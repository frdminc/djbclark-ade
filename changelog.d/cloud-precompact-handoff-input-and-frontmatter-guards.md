### Fixed

- Hardened `claude/hooks/precompact_handoff.py` against non-dict JSON stdin, deleted working directories (`os.getcwd()` raising `OSError`), YAML frontmatter control-char and key injection (via `_yaml_scalar`), raw file descriptor leaks if `os.fdopen` fails during sidecar writes, invalid or NUL-containing `transcript_path` values, and symlinked `enrich.log` targets (opened with `O_NOFOLLOW`, mode `0o600`, and `log_fd` cleanup on `os.fdopen` failure), with regression tests in `claude/hooks/handoff-tools/tests/test_precompact_handoff.py` (#1742).
