### Added

- `bin/ade-queue-age`: a read-only observer of Paseo agent message queues (Plan C `WATCH all` queue-age observer). It reads
  `paseo agent queue --json` on each host and reports `held-idle`, `stuck-idle` and `aged-running` items with scrubbed previews in the table and JSON;
  `--notify` sends each new finding once, batched, to the standing watcher (a validated, live, unarchived agent, sent through the archived-send guard; else `hermes-ping`), with no queued text in the message. It never resends, steers, cancels or
  clicks anything; docs in `docs/queue-age.md` (#1505)
