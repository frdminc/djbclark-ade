### Fixed

- Read legacy claim records (`owner` as a plain agent-id string, workspace path under `worktree`) in `ade_claims._sanitize`, so they keep their owner and path: `successor-of` rebinds them on self-handoff, the git guard protects their path, and `claim ls` shows the real owner. (#1641)
