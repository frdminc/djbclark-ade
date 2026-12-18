### Changed

- `skills/steps` rule 3a and orchestration practices item 12: native Antigravity `ask_question` works on `agy 1.6.0`. The hang seen on mac and bigmac came from a PreToolUse hook answering `{"decision":"ask"}` on `agy` 1.5.27 or later (google-antigravity/antigravity-cli#2395). The hook was a leftover pre-1.4.266 Orca hook, now patched. The note says how to check for such a hook. The stale `elicitationForms` note is retired (2026-12-18). (#1586)
