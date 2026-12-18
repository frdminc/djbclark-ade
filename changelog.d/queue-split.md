### Added
- `bin/ade-queue` (`build`, `build --check`, `validate`, `new`, `split`): `docs/queue.md` is now generated from one fragment per item in `docs/queue.d/`, so PRs that queue or change different items edit different files (the generated file can still conflict, and `bin/ade-queue build` resolves it); item numbers are unchanged apart from the second Carried 65, now `65a`, and the file renders as before apart from a generated-file note, two header sentences and a blank line between items; `bin/ade-queue split --from` repeats the migration, and `docs/queue.d/README.md` says how an open PR migrates (#1377)

### Changed
- CI job `context-policy` runs `bin/ade-queue build --check`; AGENTS.md row for `docs/queue.md` and `skills/retro` say to add items with `bin/ade-queue new` (#1377)
