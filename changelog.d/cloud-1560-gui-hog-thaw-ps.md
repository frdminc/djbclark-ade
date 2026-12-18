### Fixed

- Fixed `gui-hog thaw --all --stopped-apps` raising a traceback or collapsing `ps` errors to `"OSError"` when `ps` fails, times out, is killed, or cannot run; it now exits `9` with a clear one-line JSON refusal naming the `ps` failure; it also exits `9` with `ok: false` naming the pids (ids only) when a listed app's identity read or signal fails, instead of reporting `ok: true` with nothing resumed (#1563)
