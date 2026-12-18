### Fixed
- `bin/wait-file` falls back to plain `grep`/`tail` when the Homebrew `ggrep`/`gtail` are missing, so `--match` works on Linux hosts such as vps-hub instead of only timing out (#1522).
