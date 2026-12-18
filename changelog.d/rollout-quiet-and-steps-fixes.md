### Fixed

- Fell back to macOS `KERN_PROCARGS2` `envp` lookup in `bin/ade_tell_all_local.py` when `ps eww` omits `PASEO_AGENT_ID`, and excluded PID-1 `hermes gateway` background service daemons from standalone TUI quiet-gate blocking. (#1499)

### Changed

- Updated `skills/rollout/SKILL.md` to always automatically ask running agents on the target host to quiesce gently without losing work and to keep prompting via `/steps` until the rollout process is totally done. (#1499)
