### Fixed

- `ade-self-session finish` replaces a repo-lead record whose lead is archived with no live successor (`finish-stale-takeover`, with the replaced lead recorded) when the finishing chain is a lead of the same repo; a live lead is still never overwritten (any live non-worker agent of the repo, labelled or not, blocks the takeover), and unreadable Paseo state keeps the guard. (#1315)

### Added

- `ade-lead-of check [--notify]` flags stale repo-lead records (exit 4, remedy printed) and the five-minute `ade-agent-sweep` runs it as a notify-only step that pings only a stale record with a live lead the record does not name (never an idle repo or a lead Paseo cannot resolve), once per record, and fails the run instead of repeating pings when its ledger is unwritable. (#1315)
