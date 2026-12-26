### Fixed
- `bin/ade-tidy`: `report_for()` now reuses `reports_for_slice()` to match `<slice>-report.md` and `<slice>-N-report.md` (picking the newest regular non-symlink file by mtime) alongside `unit-<slice>.md`, and `verdict()` enforces `NO-REPORT:` / `STATUS: working` / `BLOCKED:` fail-closed checks across all slice reports and the log tail (#1939).
