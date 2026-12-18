### Security

- Inspected Codex `cmd` payloads alongside `command` in `claude/hooks/secret_read_gate.py`, failing closed on both string and list values (disabling the C5a ssh-key-use exception for `cmd` and dual-field payloads), with regression tests and updated `docs/secret-deny.md` C5a (#1525).
