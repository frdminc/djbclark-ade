### Fixed

- Hardened `claude/hooks/doorbell_inbox_hook.py` to fail closed silently on invalid inputs and runtime failures: validated `str`, length, ASCII, and control-character bounds in `_canonical_uuid()` before calling `uuid.UUID`; rejected non-`str`, blank/whitespace-only, and NUL-containing paths and caught `(OSError, RuntimeError, ValueError)` in `_resolve_state_dir()` (and avoided falling back to `Path.home()` when `ADE_DOORBELL_STATE_DIR` is explicitly set blank); handled `None` and moved `is_symlink()`/`is_dir()` checks inside `try/except (OSError, ValueError)` in `_has_unacked_candidate()`; wrapped lazy `ade_doorbell` import and `format_inbox_context()` in `try/except Exception` with a `str` check; and guarded `main()` around `run_hook()` and stdout writes (`BrokenPipeError`, closed/invalid streams, `ensure_ascii=True`) to exit `0` (#1745).

### Added

- Added `tests/test_doorbell_inbox_hook.py` covering UUID validation, state-directory resolution, filesystem error handling, lazy import and context formatting failures, and `main()` stdio/encoding guards (#1745).
