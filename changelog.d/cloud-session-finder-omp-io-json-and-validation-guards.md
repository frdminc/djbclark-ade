### Security

- Hardened the `omp` session-finder adapter with `O_NOFOLLOW`/`O_DIRECTORY`/`O_CLOEXEC` directory scanning, regular-file checks, traversal caps, bounded transcript reading, strict JSON parsing, input validation for `RESUME` and `live_among` (isolating invalid IDs as unknown instead of failing the batch), `Path.home()` fallback, and `sanitize_diagnostic` delegation to `lib/ade_diag_redact.py` (#1905)
