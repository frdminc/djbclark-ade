### Fixed

- Sanitized `lib/ade_lint/lang_paseo.py` diagnostic lines against GitHub Actions workflow-command injection, caught `ValueError` and `RecursionError` during checking, and flushed trailing shell line continuations at EOF (#1737)
