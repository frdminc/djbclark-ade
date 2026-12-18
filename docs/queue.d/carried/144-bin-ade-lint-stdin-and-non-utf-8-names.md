---
id: 144
status: open
---
**`bin/ade-lint` stdin and non-UTF-8 names** (2026-12-02, round-2 adversary notes on PR 1184; queued only): a linter could still read the caller's stdin, so pass `/dev/null` (`lib/ade_lint/core.py`, the subprocess call); on Linux `--list` exits 2 on a file name that is not valid UTF-8 (already true before round 2; macOS refuses such names), so decide between `surrogateescape` output and a clear refusal.
