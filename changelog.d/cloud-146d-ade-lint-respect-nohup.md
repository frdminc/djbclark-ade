### Fixed

- Preserved `SIG_IGN` on `SIGHUP` in `ade_lint.core.terminate_on_signals()` so `nohup bin/ade-lint` and callers ignoring `SIGHUP` keep ignoring it while `SIGTERM` remains handled (Carried 146(d)). (#1726)
