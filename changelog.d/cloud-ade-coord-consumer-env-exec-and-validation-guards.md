### Security

- Hardened `bin/ade_coord_consumer.py` with testable `build_env` and `main` helpers, strict validation of `ADE_NATS_TOKEN`, `ADE_NATS_URL`, `ADE_COORD_TARGET_URL`, allowlisted env values, and `argv`, guarded `os.execvpe` failures returning `127`/`126` with sanitized `EXEC_FAILED` JSON errors, and a linear `sanitize_diagnostic` helper (#1925)
