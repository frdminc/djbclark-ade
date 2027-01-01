### Fixed

- Hardened `bin/ade_lead_profiles.py` with bounded regular-file reads (no-follow on Paseo config writes and re-checks),
  path/provider/entry validation, `allow_nan=False` JSON serialization, `KeyboardInterrupt` exit 130 handling,
  `load_lead_launch()` shape validation, and single-line control-character sanitization for CLI errors (#1763)
