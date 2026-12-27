### Security

- Hardened `skills/operator-script/templates/operator_script.py` with a compact, linear O(N), idempotent `sanitize_diagnostic()` helper redacting provider tokens, JWTs, webhook secret path segments, URL userinfo, PEM/SSH/PPK private key blocks, auth/cookie/sensitive headers, standalone Bearer/Basic, CLI auth flags, KV/JSON/env secret assignments, and ANSI/C0/C1/bidi/invisible/surrogate sequences (#1926)
- Hardened template file I/O with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` bounded regular-file reads and `O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC` `0o600` atomic writes with `fsync`, `os.replace`, parent `fsync`, and temp cleanup on error (#1926)
- Added strict JSON and TOML shape/size/constant/depth/node validation, path/`HOME`/tilde guards, bounded `DEVNULL`-stdin subprocess execution, `KeyboardInterrupt` exit code `130`, and Python 3.10+ typing without type-ignore suppression comments (#1926)
