### Security

- Hardened `bin/ade_ci_pools.py` with a non-recursive O(N) JSON pre-parse gate,
  strict `json.loads` hooks, `dir_fd` + `O_NOFOLLOW`/`O_NONBLOCK`/`O_CLOEXEC`
  file I/O with macOS root-alias verification and atomic `0o600` writes, strict
  environment/timeout/HTTPS/API-endpoint validation, bounded process-group
  `Popen` execution, linear-time regex checks, strict `\n` line splitting, exact
  primitive type checks, and an O(N) idempotent ANSI/control/secret diagnostic
  sanitizer (#1830)
