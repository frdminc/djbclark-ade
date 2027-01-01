### Fixed
- `bin/ade_agent_mode.py`: hardened `native()`, `audit()`, and `main()` with argv, home, and token validation, `stdin=DEVNULL` and UTF-8 replacement decoding, nonzero returncode checks before JSON parsing, an 8 MiB stdout limit, `RecursionError` and shape guards, `allow_nan=False` JSON output, plain-text control-char sanitization, and `KeyboardInterrupt` exit code `130` (#1761).
