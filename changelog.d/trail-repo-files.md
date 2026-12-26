### Added
- `.trail/` now holds the portable Trail files (README, `.gitignore`, hook script; not wired), `.cursor/hooks.json` runs its graft hook by relative path instead of a `/Users/...` path, and Trail's duplicate Cursor rule and hook are ignored; the graft-to-Trail migration is queued as an operator decision. (#1779)
