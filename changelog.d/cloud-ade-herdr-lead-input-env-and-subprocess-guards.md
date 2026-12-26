### Fixed

- Hardened `bin/ade_herdr_lead.py` with input type checks, environment mapping validation, `ADE_XMSG_BIN` path validation, sanitized subprocess environment filtering, explicit `stdin=subprocess.DEVNULL` and UTF-8 `errors="replace"` decoding, bounded JSON stdout parsing handling `RecursionError`, strict string checks on `agentId`, and control-character sanitization in error messages (#1762)
