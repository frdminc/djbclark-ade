### Fixed

- `bin/context-watch` now finds transcripts of Claude profile providers (`claude-mit`) under each `config/claude-accounts.toml` account's `<config_dir>/projects`, not only `~/.claude/projects`, so those agents stop reading `no-transcript` and `ade-self-session lifecycle` gets a real `context.pct`; its `_import` registers modules in `sys.modules` before exec so `ade_claude_account`'s dataclass loads. (#1861)
- `bin/ade_lifecycle.py`: a fresh successor whose context is unmeasured (`pct` null) now returns `keep_working_context_unknown` / `fresh-successor-context-unknown` instead of claiming `fresh-successor-healthy-context`. (#1861)
