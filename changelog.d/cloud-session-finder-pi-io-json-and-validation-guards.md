### Security

- Hardened `skills/session-finder/adapters/pi.py` with `from __future__ import annotations`, idempotent `sys.path` setup, safe `ROOT` fallback when `Path.home()` fails, and strict `RESUME()` / env-var / path validation rejecting non-string, NUL, control, and unexpanded `~` values (#1907)
- Replaced `root.glob(...)` with `O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC` + `os.scandir` directory traversal, regular-file checks, directory-loop guards, scan file/bucket caps, resolved-key deduplication, per-entry error isolation, and pinned TOCTOU-checked bounded JSONL reads preserving intact transcript text (#1907)
- Delegated `sanitize_diagnostic()` error formatting to shared `lib/ade_diag_redact.py` with the standalone `skill-everywhere` copy fallback chain (checkout `lib/` -> `.skill-everywhere` `source=` -> `ADE_ROOT/lib` -> minimal inline fallback) (#1907)
