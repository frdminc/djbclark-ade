### Security

- Hardened `.github/scripts/pytest-shadow-evidence.py` file reads with `O_NOFOLLOW`/`O_NONBLOCK` regular-file and hardlink (`st_nlink == 1`) checks, bounded reads, path validation rejecting control/bidi/surrogate/traversal/flag-injection inputs, and atomic `0o600` JSON writes via `mkstemp`, `fsync`, and `os.replace` (#1893)
- Added bounded JSON pre-parse depth checking, Python 3.10-safe `parse_int` and `parse_float` length caps, non-finite constant rejection, and non-recursive lone-surrogate rejection alongside duplicate-key rejection (#1893)
- Added an O(N) diagnostic sanitizer and safe argument parser error handler stripping 7-bit/8-bit C1 ANSI, ISO-2022, bidi, and control characters while redacting PEM/OpenSSH/PuTTY keys, DER PKCS#8 blobs, raw and percent-encoded URI/bare userinfo, RFC 7616 Digest, Bearer/Token/Basic, API-key headers, CLI flags, JSON/YAML/query/env secrets, chained smuggled tails, and Discord/Slack webhooks (#1893)
