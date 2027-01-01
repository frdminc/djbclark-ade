### Fixed

- Hardened `lib/ade_lint/lang_shell.py` by applying `_clean_line()` consistently across `_emit_cleaned()` and `_info_pass()` to neutralize leading `::`, legacy `##[`, and control characters, catching `RecursionError` in `_info_pass()`, opening `.shellcheckrc` with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` plus `fstat()` regular-file validation, a 256 KiB read cap, and strict UTF-8 decoding in `_config_args()`, and bounding `_shell_shebang()` expansion loops at 64 steps (#1747)
