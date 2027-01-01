### Fixed

- Hardened `claude/hooks/handoff-tools/enrich_checkpoint.py` (`transcript_text` and `amain`): opened transcripts with `os.O_NONBLOCK` and refused non-regular files (FIFOs, directories, devices) via `stat.S_ISREG(os.fstat(fd).st_mode)`, bounded reads to the last 8 MiB (`MAX_READ_BYTES`) decoded as UTF-8 with `errors="replace"`, skipped non-dict JSONL lines and non-dict `message` payloads, validated non-empty string `role` (falling back to `type` or `"?"`) and string `text` blocks, and replaced predictable `.tmp` writes with atomic `tempfile.mkstemp`, `os.fchmod(fd, 0o600)`, `os.fdopen(..., encoding="utf-8", errors="replace")`, `flush()`, `os.replace()`, parent directory creation, and fd/temp cleanup on error (#1748)

### Added

- Added unit tests in `claude/hooks/handoff-tools/tests/test_enrich_checkpoint.py` covering malformed JSONL shapes, non-regular file refusal (FIFO and directory), bounded tail reads on oversized transcripts, atomic `0o600` writes with parent directory creation, lone surrogate output tolerance, fd close and temp cleanup on `fchmod`/`fdopen`/`os.replace` failures, and `main()` exit code `2` on wrong argc (#1748)
