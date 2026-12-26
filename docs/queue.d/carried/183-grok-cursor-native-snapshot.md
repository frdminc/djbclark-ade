---
id: 183
status: open
---
**Native session-snapshot coverage for grok and cursor transfer seats** (2026-12-24, Dann runner-parity #1839 follow-up, measured twice: a live grok seat and a closed cursor seat both come back snap.skipped: unsupported_provider, forcing cross_host_handoff_required and the manual JSONL path for what should be native transfers). NATIVE in bin/ade_tell_all_local.py is {claude, codex}; the manifest now documents the limit (native_transfer_limits) and docs/ade-transfer.md names it, but real coverage needs a grok (and cursor) session snapshot/importer path at least as strong as the claude/codex one — investigate grok's session storage shape first, and do not widen NATIVE without it.
