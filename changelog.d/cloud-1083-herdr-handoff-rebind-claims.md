### Fixed

- Fixed `ade-herdr-handoff` so launched Herdr successors can atomically rebind the predecessor's active `ade_claims` entries via `--rebind-claims <record> --confirm-ownership` after ownership confirmation, with pane/process-tree verification, conflict reporting, temp-state tests, and updated `docs/self-session.md` Section H documentation (#1540)
