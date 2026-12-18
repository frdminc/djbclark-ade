### Changed
- `skills/rollout/SKILL.md`, `skills/rollout/references/lessons.md`, `docs/rollout.md`, and `skills/rollout/examples/paseo.rollout.toml`: folded in the generic macOS cutover procedure and lessons from the Fork 10 Mac cutover (rev 39–42): physical Terminal / `tmux` operator console workflow with fresh Allow + `sudo -k` prompts (never automated Quit), outcome-only offline gate (IPv4/IPv6 IP-literal + update-host HTTPS, DNS, and CFNetwork system-proxy probes; routes/VPNs as diagnostics only) with bounded retry in place and a final full re-probe immediately before manual Quit, and the two-phase `mac_wait_ready.py` `--capture` / `--before` readiness contract including `--capture --allow-stopped` for stopped-daemon rollback (#1360).

### Fixed
- `bin/ade_rollout_check.py`: `_norm_target` now canonicalizes bare `$VAR` to `${VAR}` instead of stripping braces, keeping `${NAME}x` and `$NAMEx` distinct, with a regression test in `tests/test_ade_rollout_check.py` (#1360).
- `skills/rollout/examples/paseo.rollout.toml`: `mac-updater-online-quit` now specifies capturing the live fork supervisor before quitting the GUI rather than after (#1360).
