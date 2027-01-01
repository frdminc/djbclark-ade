### Security

- Hardened `bin/gui_hog_sources.py` with exact builtin type, ASCII PID, numeric finiteness, and `Cc`/`Cf`/`Cs`/`Zl`/`Zp` environment-path validation, bounded read-only `lsof` execution (`errors="replace"`, minimal sanitized `env`, hard timeout, output cap, strict `\n` parsing), fail-closed `can_freeze` checks, and an O(N) idempotent diagnostic sanitizer applied to working-directory labels and `snapshot_rows` `where` values (#1853).
