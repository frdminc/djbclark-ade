### Added

- Added `bin/ade-hotfiles` to rank files (and Markdown sections via `--section-file`) by commit frequency in git history, plus additive `files`/`shared`/`manifest`/`slice` claim fields, tracked symlink resolution (`CLAUDE.md` -> `AGENTS.md`), conservative glob-overlap refusal (`FilesClaimed`, exit 5), `ade_claims.py check`, and `ade-new-worktree` pre-check and race cleanup (#1653)
