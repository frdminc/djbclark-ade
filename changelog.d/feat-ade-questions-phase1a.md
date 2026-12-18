### Added

- Added `plugins/ade-questions/` Phase 1a (Queue 67 bounded no-action pilot): a private WAL SQLite question ledger with single-writer fencing, non-blocking single and batch enqueue with a compact receipt, a repeatable owner read and ACK with one wake per owner, a fail-closed Tier A settlement boundary (`authorizes: []`), and a central Action view plus read-only Fleet view. Not installed or enrolled anywhere (#1503)
