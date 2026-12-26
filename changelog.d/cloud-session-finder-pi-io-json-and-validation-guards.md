### Security

- Hardened `skills/session-finder/adapters/pi.py` with `from __future__ import annotations`, idempotent `sys.path` setup, safe `ROOT` fallback when `Path.home()` fails, and strict `RESUME()` / env-var / path validation rejecting non-string, NUL, control, and unexpanded `~` values (#1907)
- Replaced `root.glob(...)` with `O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC` + `os.scandir` directory traversal, regular-file checks, directory-loop guards, scan file/bucket caps, resolved-key deduplication, per-entry error isolation, and pinned TOCTOU-checked bounded JSONL reads preserving intact transcript text (#1907)
- Added a linear-time, idempotent `sanitize_diagnostic()` helper for error formatting covering ANSI/terminal controls, BiDi/zero-width/lone surrogates, PEM/PPK/DER keys, webhooks, percent-encoded URI userinfo, HTTP Digest/headers, CLI flags, OVH signatures, encrypted envelopes, and token formats (#1907)
