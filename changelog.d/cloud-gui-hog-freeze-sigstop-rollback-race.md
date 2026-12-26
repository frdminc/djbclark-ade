### Fixed

- Waited boundedly for asynchronous `SIGSTOP` delivery to reach state `T` after stopping a process and before declaring a `SIGCONT` target `"not-stopped"` (and forced `SIGCONT` on confirmed in-flight `SIGSTOP`s during mid-freeze rollback), preventing rollback or an immediate thaw from skipping `SIGCONT` and deleting `frozen.json` before a pending `SIGSTOP` landed (`bin/gui_hog_freeze.py`) (#1708)
