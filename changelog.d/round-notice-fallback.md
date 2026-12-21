### Fixed
- `bin/completion-notice`: fell back to a queued `paseo send --json --no-wait --behavior queue` (same two-line `done:` message and `--msg-id`, logged to stderr, never for `main` or `team-lead`) when the NATS broker refuses with `PRODUCER_ASSIGNMENT_REQUIRED`, recording `"route"` (`"broker"`, `"paseo"`, `"paseo-fallback"`, `"registered-hosts"`, `"registered-hosts-fallback"`) in JSON output while preserving exit 4 without fallback for every other broker error (#1840).

### Added
- `bin/ade-revive retask`: added a one-step round-N re-task subcommand (with `--dry-run` and `--json`) that checks ownership/succession (reviving archived workers if needed), binds a fresh completion ID via `bin/ade-coord role assign-worker` (`new_round: true`), rotates `<report>`, `<report>.done` and `<report>.done.ack` to `.round<N-1>` with atomic no-clobber moves, writes a `STATUS: working` stub, and sends `--prompt-file` with the new message ID appended (#1840).
- `bin/ade-no-report-watch`: added an at-most-once `UNACKED-DONE` lead notice (`--unacked-done-s`, default `1800` s) when a worker's `.done` sits without `.done.ack` for more than 30 minutes (#1840).
