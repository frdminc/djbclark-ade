### Fixed

- Fixed `bin/deadline` sweep: the "k more notices deferred" summary ping is sent whenever a real pass deferred notices, even when a live record errored (#1521)
- Fixed `bin/deadline` sweep: a never-stamped host with one record that errors on every pass now gets its first `.sweep-stamp` as soon as one live record is evaluated without error, so it no longer treats every old deadline as backlog forever; a host that already has a stamp still never advances it past a live record that errored, and a pass where every live record errored never advances it (#1521)
- Added tests for the `state` field on `_sweep_records` error rows and for `load-watch`'s `work_repos` setting `ci_implicit`, and corrected the CI note of the `paseo-cross-host-peer-120s-floor` fork pick (#1521)
