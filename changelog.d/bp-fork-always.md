### Fixed
- `bin/ade-paseo-plugins`: a reconcile migration (`paseo plugin remove`, then install) no longer wipes the plugin's saved settings. It backs up `<paseo home>/plugin-settings/<id>/` to a private 0700 temp dir before the remove and restores it atomically (modes kept) after the install, restores it after a failed install too, never removes when the backup fails, and on a failed restore stops with the backup path in the receipt detail (#1674).

### Changed
- `config/paseo-plugins.toml` can declare plugin settings (`[plugin.settings.<id>]`); `better-paseo` now declares `turnReferences = true` and `turnReferencesDir = "~/.local/state/djbclark-ade/refs"` (expanded to each host's absolute home), so every host stays on the fork with turn references on. Verify reports `settings_drift`; reconcile merges only the declared keys into `presentation.json` (atomic, 0600, other values kept, unknown `version` refused) and a settings write does not set `restart_required` (#1674).
