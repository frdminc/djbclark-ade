### Security

- Hardened `bin/go_model_policy.py` with bounded `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` regular-file I/O, strict JSON parsing guards (size cap, digit cap, finite floats, duplicate-key rejection, recursion handling, and `bool` rejection for numeric policy fields), strict model, path, context, timeout, and permission validation using Unicode `Cc`/`Cf`/`Cs`/`Zl`/`Zp` filtering and length limits, and `_sanitize_diagnostic()` delegation to shared `lib/ade_diag_redact.py` (#1900)
