### Security

- Hardened `skills/operator-script/templates/operator_script.py` with a linear O(N) `sanitize_diagnostic()` helper redacting provider tokens, JWTs, cookies, age keys, PEM/PPK/DER PKCS#8 keys, percent-encoded and smuggling URI userinfo, webhooks (Discord and Slack standard/short/gov), OVH credentials, trailing CLI flags, and ANSI/ISO-2022/bidi/invisible/surrogate sequences (#1926)
- Hardened template file I/O with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` bounded regular-file reads and `O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC` `0o600` atomic writes with `fsync`, `os.replace`, parent `fsync`, and temp cleanup on error (#1926)
- Added strict JSON and TOML shape/size/constant/depth/node validation, path/`HOME`/tilde guards, bounded `DEVNULL`-stdin subprocess execution, `KeyboardInterrupt` exit code `130`, and Python 3.10+ typing without type-ignore suppression comments (#1926)
