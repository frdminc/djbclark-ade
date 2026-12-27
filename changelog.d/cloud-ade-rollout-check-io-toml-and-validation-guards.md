### Security

- Hardened `bin/ade_rollout_check.py` file I/O with bounded reads, `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, `stat.S_ISREG` checks, and `dir_fd`-based `.ade` traversal in `--repo` mode so symlinks, FIFOs, directories, and oversized files are rejected without blocking or leaking descriptors (#1930)
- Hardened TOML and JSON handling in `bin/ade_rollout_check.py` to reject non-finite floats (`NaN`/`Infinity`), enforce iterative nesting/node caps, require strict integer `schema`, serialize JSON with `allow_nan=False`, and guard `command_words`, regex anchors (`\A`/`\Z`), `tail` backtracking, and NUL bytes (#1930)
- Added strict CLI path, `HOME`, and tilde validation in `bin/ade_rollout_check.py` (#1930)
- Delegated parser and diagnostic output sanitization to shared `lib/ade_diag_redact.py` (#1930)
- Expanded credential refusal shapes in `bin/ade_rollout_check.py` (#1930)
- Handled `KeyboardInterrupt` in `bin/ade_rollout_check.py` with exit code `130` (#1930)
