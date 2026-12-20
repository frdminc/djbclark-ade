### Added

- Reloaded changed enabled directory-installed Paseo plugins under the canonical checkout automatically during `bin/ade-update` (and `bin/ade-update-auto` rollback/unhold via `--plugin-reload-from`), with `--check` "would reload" reporting, quiet skip when `paseo` is missing or unreachable, and loud exit-4 recovery guidance if `enable` fails after `disable` (#1802).
- Added a read-only stale checkout-plugin check to `bin/ade-install doctor` comparing each enabled in-checkout directory plugin's newest commit against Paseo's daemon start time (`paseo daemon status --json` `startedAt`, falling back to `ps` process start time) with the `paseo plugin disable <id> && paseo plugin enable <id>` fix hint (#1802).
