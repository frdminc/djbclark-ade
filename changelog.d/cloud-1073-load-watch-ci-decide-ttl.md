### Added

- Added optional `--ttl` and `--expires-at` expiry flags on `load-watch ci decide`, persisting an optional `expires_at` UTC column in `ci-only.tsv` with backward compatibility for existing permanent rows, treating expired or unparseable rows as inactive in `ci check`/`ci status`/`ci-only`/incident briefs, marking expired rows in `ci list`, and requiring fresh approval before editing time-limited `local`/`pending` rows (#1538).
