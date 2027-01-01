### Fixed

- Hardened `bin/claude_identity.py` PID parsing, `config_dir()`, `pid_alive()`, `proc_start_matches()`, `ancestor_pids()`, and session JSON reads with strict ASCII/bounded PID checks, NUL/whitespace fallback, `ps` returncode and UTF-8 replacement handling, cycle protection, `O_NOFOLLOW`/`O_NONBLOCK` regular-file and 1 MiB bounded reads, strict UTF-8 decoding, `RecursionError` handling, and exact `int` PID matching (#1753).
- Added unit tests in `tests/test_claude_identity.py` covering Unicode/oversized PIDs, invalid `pid_alive()` inputs and `OverflowError`, non-UTF-8/failing/cyclic `ps` output, oversized/FIFO/symlink/invalid-UTF-8/`RecursionError` session reads, float/bool `pid` rejection, and `config_dir()` fallback behavior (#1753).
