### Fixed

- Hardened `bin/ade_config_export.py` file I/O with bounded regular-file read helpers that reject embedded NUL paths,
  symlinks, FIFOs, oversized files, and invalid UTF-8 with `ExportError` across `generate_unified`, `prove_equivalence`,
  and `check_unified`, replacing `shutil.copy2` in `prove_equivalence` with regular-file byte copies (#1783)
- Hardened `write_unified` to reject symlink/non-directory `config/` parents and existing targets (including dangling
  symlinks) before temp-file creation, set `0o644` with `os.fchmod` on the open descriptor, fsync the parent directory,
  and close/unlink temp resources on all exit paths including `BaseException` (#1783)
- Wrapped `tomllib.loads` (`TOMLDecodeError`, `ValueError`, `RecursionError`) and header/bracket scanner failures in
  `_sections`, `_trailer`, and `_render` into `ExportError`, rejecting empty, unclosed, nested, or trailing-token
  headers (#1783)
