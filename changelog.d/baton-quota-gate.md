### Added

- Added the `ade-baton-quota-gate` Paseo plugin: Baton `[Handoff writer]` creations are refused when
  the target provider's pool has no headroom above its floor in a fresh `aiuse` reading, fail closed on
  an unreadable reading, with `ADE_BATON_QUOTA_GATE=off` as the kill switch (#1919)
