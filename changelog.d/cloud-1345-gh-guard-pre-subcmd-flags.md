### Fixed

- Audited `gh api` writes whose flags precede `api` in `bin/ade-gh-guard` while ignoring non-`api` pre-subcommand flag values, handling short-flag clusters, and skipping stray empty or bare `-` positionals after flag splitting so flag values such as `-R ""` stay paired with their flags (#1531)
