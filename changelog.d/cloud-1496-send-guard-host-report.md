### Fixed

- `bin/ade_send_guard.py` and `bin/ade-paseo-guard` now report the verified target `host` and `server_id` (`serverId`) across local, `--server`, `--host`, fleet/transfer redirect, and registered-host sends (additive JSON fields plus stderr reporting on pass/redirect), so `queued` delivery receipts are never ambiguous (#1876)
