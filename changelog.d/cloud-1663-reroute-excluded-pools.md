### Fixed

- `ade-self-session reroute`: only added `previous_pool` to `excluded_pools` when the new route resolved to a different pool, so same-pool and thinking-only reroutes no longer over-exclude a still-valid pool during later `--work-profile` replacements (#1691).

### Added

- Tests for `ade-self-session reroute` same-pool exclusion preservation, redacted/bounded `route_changes[].operator_attested` storage, and `handoff()` forwarding and persisting `excluded_pools` during automatic replacements (#1691).
