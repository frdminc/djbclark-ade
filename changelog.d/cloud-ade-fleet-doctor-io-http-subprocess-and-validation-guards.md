### Fixed

- `bin/ade_fleet_doctor.py`: hardened `run()` and `git()` with strict argv/env/cwd/kwargs validation, bounded finite timeouts, 1 MiB incremental stdout capture with `stdin=DEVNULL`, and `--` option-injection guards on Git ref and target commands (#1821)
- `bin/ade_fleet_doctor.py`: replaced direct JSON and unit file reads with `dir_fd`/`O_NOFOLLOW`/`O_NONBLOCK`/`O_CLOEXEC` bounded regular-file reads (including guarded macOS root `/var`, `/tmp`, `/etc -> private/<part>` checks), single-fd metadata verification, and strict pre-parse JSON byte, depth (128), node, digit (4,300), duplicate-key, non-finite float, and lone-surrogate checks (#1821)
- `bin/ade_fleet_doctor.py`: restricted `latest_release()` to credential-free `https://` URLs with redirect blocking, bounded 256 KiB reads, strict JSON parsing, and exact `tag_name` type checking, and capped `version()` segments to 20 ASCII digits (#1821)
- `bin/ade_fleet_doctor.py`: enforced fail-closed validation on present-invalid `HOME`, `PASEO_HOME`, `ADE_COORD_ENROLLMENT_MARKER`, `ADE_COORD_CONFIG`, `secretspec_pool`, and systemd unit/property inputs, hardened `0o700` state directory creation, sidecar locking, and `atomic_write()` (`fchmod(0o600)` before `fsync`, `dir_fd` replace/fsync, `allow_nan=False`), added exact `type(...) is` primitive/return-code guards and finite timestamp bounds, and returned exit code `130` on `KeyboardInterrupt` (#1821)

### Added

- `bin/ade_fleet_doctor.py`: added linear-time ANSI/control (`0x20..0x2E` nF range, multiline 7-bit/C1 OSC/DCS/SOS/PM/APC), bounded PEM header, two-token/single-token `Authorization:`/`Proxy-Authorization:`, `str.find("://")` URL credential/query/fragment (nested, `go_`, percent-encoded, bare `#id_token=`), and token-shape sanitization across findings, details, notifications, stderr, and JSON output (#1821)
- `tests/test_ade_fleet_doctor.py`: added 30 regression tests covering subprocess, Git option injection, `dir_fd`/macOS symlink, strict JSON, HTTP redirect/size, env fail-closed, private atomic writes, systemd validation, finite timestamps, `KeyboardInterrupt`, and 50k-character linear-time sanitizer benchmarks (#1821)
