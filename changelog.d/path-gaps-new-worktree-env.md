### Fixed

- `ade-update` now links `ade-new-worktree` into `~/.local/bin` (`BIN_LINKS`), so the order-9 worktree helper is on PATH on every host, Linux included; `skills/self-handoff` Step 6 says to use `env -C` on Linux, where the macOS name `genv` does not exist (#1639)
