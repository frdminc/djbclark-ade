### Changed

- `ref` now prints every minted line as `Ref: <BOT>-<id> YYYY-MM-DD_HH:MM:SS`, a US/New York 24-hour
  timestamp; `ref-append`, the Ref integrity hook, and `ref lookup` accept the timestamp and still
  accept the older bare `Ref: <BOT>-<id>` form (#1918)
