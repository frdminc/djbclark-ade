### Added
- Added `bin/ade-fleet-schedule-run`, a standalone best-effort multi-box failover and staggered-dedup runner for idempotent scheduled ADE jobs with monotonic single-file state publication, pre-dispatch journaling and peer reconciliation, anchor-to-leaf trusted dirfd checks, compact framed SSH execution, physical target-side zero-agent hold enforcement, and typed reason codes (#1955).
