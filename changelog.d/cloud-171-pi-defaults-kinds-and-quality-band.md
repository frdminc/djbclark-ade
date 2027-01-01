### Fixed

- Added fresh `age_s: 0` readings to `measured_only` `cursor` and `zai` entries in `TestQualityBand.CASE` so `Service.eligible()` reaches `pool_fits(..., min_headroom=15.0)`, and added coverage for `zai`'s eligible kinds (`bulk`, `mechanical`, `research`) alongside a cross-check of `pi-extensions/dynamic-defaults/index.mjs` `KINDS` against `config/ade.toml`. (#1723)
- Removed unsupported `frontier` from `/ade-task` `KINDS` in `pi-extensions/dynamic-defaults/index.mjs`, updated `docs/pi-defaults.md` to exclude `frontier` and clarify that `api-only` is SDK-only, and added Node regression tests in `tests/pi_dynamic_extension.mjs` accepting the five supported Pi kinds and rejecting `frontier` and `api-only`. (#1723)
