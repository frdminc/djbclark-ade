### Changed

- Check each idle session's exact quota pool before sending `/loose`, with verified in-place Pi switches and one fallback after a confirmed cap. (#1767)
- Configure the ClinePass primary aiuse label for idle sweep quota checks and preserve the existing dispatch bindings. (#1767)
- Expire dispatch latches from daemon errors without a stated reset after `latch_ttl_seconds` (default 3600), measured from inspection when a current error lacks `updatedAt`. (#1767)
