### Added

- Added an advisory `--check-citations` (and `--strict-citations`) option to `bin/ade-queue validate` to report queue citations in `docs/*.md` that moved to another section or are missing from `docs/queue.d/`, safely skipping symlinked docs and fenced code blocks. (#1721)
