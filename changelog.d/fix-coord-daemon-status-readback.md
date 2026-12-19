### Fixed

- NATS role handoff and recovery now re-read `paseo daemon status --json` while a busy daemon answers without `daemonVersion` (`DAEMON_REQUEST_TIMEOUT` or a connection timeout), and report `DAEMON_STATUS_UNAVAILABLE` if it never answers, instead of the misleading `RUNNING_DAEMON_CONTRACT_MISMATCH`. A complete readback with another version is still a mismatch.
