### Fixed

- Protected `@getpaseo/cli` (including versioned specs like `@getpaseo/cli@0.21.1`) in `bin/ade_fork_guard.py` via `PROTECTED_APP_IDS`, `_npm_pkg_name` normalization, and an optional validated `npm_packages` field in `config/forks.toml` / `bin/ade_forks.py` so `10-npm-agents` and Pi extension guards cannot overwrite the Paseo fork (#1565).
