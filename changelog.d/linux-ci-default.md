### Changed

- `load-watch` treats an undecided directory as decided `ci` on a host that is not macOS and has no `sudo-ask`, where `local` and `pending` could never be recorded: `ci check` prints it with the key `implicit:DIR`, the new `ci status DIR [--json]` labels it implicit, an explicit row still wins, macOS is unchanged, and `ci decide ... local` there no longer sends the agent to a dead-end approval prompt (#1509)
