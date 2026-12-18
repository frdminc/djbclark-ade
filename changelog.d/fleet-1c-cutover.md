### Added

- Enabled automatic cross-host fleet distribution by default (`config/fleet.toml` `enabled = true`) after Phase 1C canary verification across `bigmac`, `mac`, and `vps-hub` (#1380).
- Documented automatic fleet planning flags (`--host`, `--os`, `--require-cap`, `--local-only`), `.remote.json` report materialization, cross-host `--lead-ack`, remote `archive-window`, and `bgrun` fleet offload in `skills/fan-out/SKILL.md` (#1380).
- Appended NixOS system and per-user profile `bin` directories to `bin/ade_sched.py` systemd and cron `PATH` entries when `/run/current-system/sw/bin` is present (#1380).
