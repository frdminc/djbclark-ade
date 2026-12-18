### Security

- Expanded `bin/review-launch --check` with ancestor (`../CLAUDE.md`, `../CLAUDE.local.md`), local (`CLAUDE.local.md`), hidden (`.claude/CLAUDE.md`), modular-rule (`.claude/rules/canary.md`, `paths:`-scoped `.claude/rules/scoped.md`), and nested (`sub/CLAUDE.md` beside the `sub/inside.txt` control) instruction-file canaries, and tightened `judge_instruction_files` to fail closed on lazy `<system-reminder>` attachments, `isMeta` or sibling non-`tool_result` blocks, `Glob`, sibling `Read`s, and refused or errored tool results (#1584).
