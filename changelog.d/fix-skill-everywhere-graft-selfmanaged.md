### Fixed

- `skill-everywhere` no longer links the `graft` skill into `~/.gemini/skills` (and unlinks a link of its own there). graft's Antigravity host rewrites that file in place on every init or version bump, and through the link it overwrote the tracked `skills/graft/SKILL.md` with its stock text, dropping our local rules. (#1290)
