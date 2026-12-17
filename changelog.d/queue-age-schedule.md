### Added
- `config/launchd/com.djbclark.ade-queue-age.plist` + `config/ade.toml [install.jobs]` `ade-queue-age`: `bin/ade-queue-age --notify` runs every 300 s on Mac and Linux hosts through `ade-job-run`, so aged or held peer messages reach the watcher without anyone checking by hand (operator `/steps` 2026-12-17) (#1516).
