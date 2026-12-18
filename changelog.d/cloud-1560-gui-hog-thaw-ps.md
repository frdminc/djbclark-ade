### Fixed

- Fixed `gui-hog thaw --all --stopped-apps` raising a traceback or collapsing `ps` errors to `"OSError"` when `ps` fails, times out, is killed, or cannot run; it now exits `9` with a clear one-line JSON refusal naming the `ps` failure (#1563)
