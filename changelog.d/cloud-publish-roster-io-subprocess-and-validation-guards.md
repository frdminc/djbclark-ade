### Security

- Hardened `.github/scripts/publish-roster.py` with `O_NOFOLLOW | O_NONBLOCK` regular-file verification and bounded reads for `bin/ade-roster`, strict `--root`/`HOME`/OID/env validation (including UTF-8 byte caps, control/surrogate rejection, and git/Python environment sanitization with `core.fsmonitor` and `core.hooksPath` disabled), session-isolated bounded subprocess execution with explicit timeouts and `killpg` reaping, `KeyboardInterrupt` exit 130, and an O(N) idempotent diagnostic sanitizer for stderr (#1895)
