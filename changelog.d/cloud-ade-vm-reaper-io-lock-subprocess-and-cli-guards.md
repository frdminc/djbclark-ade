### Fixed

- Hardened `bin/ade_vm_reaper.py` with strict `HOME`/`XDG_STATE_HOME` path validation, `dir_fd`-pinned lock, state, and audit I/O with symlink/FIFO/size/mode guards, strict bounded JSON parsing, sanitized subprocess/probe errors, finite non-bool timestamp/grace/identifier checks, and CLI `KeyboardInterrupt`/error handling (#1798).
