# Paseo fleet plugin convergence

Starting with Fork 15, every fork rollout checks the plugin policy on mac, bigmac, vps-hub and dann. The 2026-12-18 ruling skipped Fork 14 r7. The ADE checkout supplies the manifest and CLI. The Paseo fork rollout kit consumes their receipts and owns any daemon restart.

## Manifest

`config/paseo-plugins.toml` uses `schema_version = 1` and one `[[plugin]]` table per runtime ID.

| Field | Meaning |
|---|---|
| `id`, `kind` | Unique Paseo runtime ID and one of `ade`, `owned`, or `upstream`. |
| `source` | `local`, explicit `git`, or `registry` (includes explicit `npm:` sources). |
| `url` | HTTPS Git remote, HTTPS registry URL with the registry's `owner/slug` appended, or an `npm:` specifier. Local directories use an empty URL. |
| `ref` | Git branch, tag or commit. Empty means the source default at install time. |
| `path` | Absolute or home-relative local directory, or repository-relative plugin directory (`.` for the root). |
| `fork` | Boolean updater protection for a fork. ADE and owned entries also get protection by kind. |
| `pin` | Optional native daemon lock. Defaults to true for protected explicit Git installs. Other explicit Git or npm entries can opt in. Registry bindings and local directories cannot use it. |
| `enabled`, `state` | Desired enablement. Off entries set `enabled = false` and may record `state = "off"`. An absent off plugin satisfies the policy. Reconcile removes a protected off installation with a forbidden registry or remote binding. |
| `host_scope` | Optional host allowlist. Omission applies the entry on every host. |
| `verify` | `"mac"` marks incomplete source evidence. An active unresolved entry blocks convergence and installation. |
| `settings` | Optional `[plugin.settings.<id>]` tables of declared plugin settings (see below). Needs an enabled plugin. |

Owned Git installs use explicit HTTPS remotes under `github.com/frdminc/`. Any `registry` field on a protected install is drift, including a null value. The background updater derives protected runtime IDs from this same manifest alongside `config/forks.toml`, even when the current install reports an upstream source or the legacy catalog is overridden. The fork catalog retains its existing schema.

`ade-coord` uses the installed `coord/current` plugin directory when present. `go-to-session` installs from the operator-approved public frdminc repository on every host. The 2026-12-18 four-host audit found 14 plugins off everywhere. The manifest also excludes herdr-sleeper. An enabled plugin missing from the manifest blocks verification and requires an inventory decision.

## Plugin settings

Paseo keeps a plugin's saved settings in `<paseo home>/plugin-settings/<id>/<settings id>.json` (envelope `{"version": 1, "values": {...}}`) and reads them on every call, so a file write takes effect with no daemon restart.

**Preserved across migration.** `paseo plugin remove` deletes `plugin-settings/<id>/` as well as the managed checkout, so a migration (remove, then install) would wipe every saved setting. Before the remove, reconcile copies that directory to a private temp directory (mode 0700, `ade-plugin-settings-<id>-*`). After a successful install it restores the copy atomically (staged beside the target, then renamed into place; file modes such as 0600 are kept, and a directory the install created is merged into) and checks the bytes. If the backup fails, the remove never runs. If the install fails, the settings are restored anyway, so a retry finds them. If the restore fails, the action is `failed` and the batch stops. The receipt detail names the temp directory (`backup kept at PATH`), which reconcile leaves in place. After a clean restore reconcile deletes the backup. A dry-run writes nothing and only notes that settings would be preserved.

**Declared settings.** A plugin can declare values reconcile enforces, one table per settings id:

```toml
[plugin.settings.presentation]
turnReferences = true
turnReferencesDir = "~/.local/state/djbclark-ade/refs"
```

Values are booleans, numbers or strings. A string starting with `~/` (or exactly `~`) expands to the host's absolute home when applied, so the saved value is absolute. `better-paseo` declares the two keys above: `claude/hooks/ref_integrity_gate.py` (`paseo_owns_turn_ref`) treats Paseo as the owner of turn reference IDs only with `turnReferences` true and an absolute `turnReferencesDir`, and `bin/ref` uses `<home>/.local/state/djbclark-ade/refs` as its directory. Verify reports an installed, otherwise converged plugin whose saved value differs, is missing, or has a different JSON type as state `settings_drift`, with the keys in `detail` and the expanded values in the row's `settings`. Reconcile merges only the declared keys into the existing envelope and keeps every other value. It writes atomically with mode 0600 and creates `{"version": 1, "values": {}}` first when the file is missing. It refuses an unreadable file, an unrecognized envelope, a symlink or any `version` other than 1 (action `failed`, exit 4, file untouched), and it validates every declared file before writing any. **Gate: settings follow a running install of the manifest source.** The Stop hook trusts the settings file, so `turnReferences` must never turn on while a different source (or nothing) is running. Declared settings are written only for a row whose fresh inventory, re-read after this run's installs and migrations, is `ok` apart from its settings. Every other state (`missing`, `upstream_binding` after a failed source preflight or a migration that left the old remote, `disabled`, `errored`, which includes a daemon whose global `pluginsEnabled` is off, and any other drift) leaves the saved settings exactly as they are, sets the row's `settings_state` to `blocked_<state>`, and adds `settings_blocked_<state>` to its detail. Verify reports the same `settings_state` (`ok`, `drift` or `blocked_<state>`). A verify-only plugin and an out-of-scope host are never written. A settings write does not set `restart_required` and records the action `settings_applied` (or adds `settings applied: ...` to the detail of an install or migration).

## CLI

```text
ade-paseo-plugins verify    --manifest PATH [--paseo-home DIR] [--host NAME] --json
ade-paseo-plugins reconcile --manifest PATH [--paseo-home DIR] [--host NAME] [--dry-run] --json
ade-paseo-plugins check     --manifest PATH
ade-paseo-plugins ack-restart --host H
```

`check` lints the manifest without contacting Paseo. Host commands default to the short local hostname and `PASEO_HOME` or `~/.paseo`. An explicit home selects the matching local daemon. The first live use on each host is `reconcile --dry-run`. Run and review the read-only dry-runs on mac and bigmac before applying any live reconcile. Test with a disposable home and fake Paseo CLI.

Reconcile uses Paseo's CLI to install, enable, disable and replace plugins. Paseo rejects installing an already-configured ID, so a migration removes the old installation before installing the replacement. Before removing an installation for replacement, reconcile checks the target source: a local manifest file, the Git remote and ref, or the registry artifact and its backing Git or npm source. A registry install uses its reviewed artifact's plugin path, and preflight checks that path against the fleet manifest. An unresolved Git ref or a failed source preflight leaves the existing installation in place. A failed mutation stops the batch and leaves a receipt for diagnosis and retry. On a daemon advertising `pluginSourcePinning`, reconcile installs protected Git sources with `--pin`. An unpinned installation or a mismatched ref is replaced at the manifest source and ref. Older daemons report `pin_unsupported` in the detail and retain ordinary source verification. Local directories and registry-bound installs never receive the flag. After a successful `install --pin`, a still-unpinned row reports `pin_not_reflected`. Reconcile remembers the affected target and skips another reinstall while it remains unpinned. The guard clears when Paseo reflects the pin or the manifest changes that plugin’s target. A dry-run computes those actions without applying them. The tool reports `restart_required` after applying or attempting mutations.

| Exit | Meaning |
|---|---|
| 0 | Converged, or manifest check passed. |
| 1 | Drift remains, including a dry-run that would make changes. |
| 2 | Invalid arguments or bad or unreadable manifest. |
| 3 | Unreadable state or receipt failure before mutation. |
| 4 | An action failed or its result could not be verified after mutation. |

## Receipt and rollout gate

The CLI prints `ade.paseo-plugins.receipt/v1` JSON and atomically saves the same object under `~/.local/state/djbclark-ade/paseo-plugins/`. Verify uses `receipt-<host>.verify.json`, reconcile uses `receipt-<host>.reconcile.json`, and dry-run uses `receipt-<host>.dry-run.json` with `mode: reconcile` in the receipt. Verify and dry-run preserve the reconcile receipt and its restart flag. A no-op reconcile retains `restart_required`, the original `restart_required_since`, and the pending `mutation_summary`. A reachable daemon with `startedAt` later than `restart_required_since` clears the pending restart on the next reconcile. After restarting the daemon, the rollout kit can also run `bin/ade-paseo-plugins ack-restart --host H` to acknowledge it explicitly. Acknowledgement clears the pending restart fields in the reconcile receipt and keeps pin convergence evidence. It does not contact the daemon. It includes the host, Paseo home, manifest path and SHA-256, UTC timestamp, mode, `ok`, `restart_required`, per-plugin expected and actual state, action and detail, plus counts for converged, drifted, failed and out-of-scope entries. The receipt includes `pin_capable`, and `actual.pinned` requires agreement between the daemon inventory and the disk record. State values are `ok`, `missing`, `disabled`, `errored`, `drift_source`, `drift_ref`, `unknown_ref`, `upstream_binding`, `unpinned`, `pin_not_reflected`, `settings_drift` and `should_be_off`. Actions are `none`, `installed`, `migrated`, `enabled`, `disabled`, `removed`, `settings_applied`, `failed` and `skipped_dry_run`.

The rollout kit calls the CLI on each host and checks its exit status and receipt for the expected host and manifest digest. Rollout completes only after a fresh verify reports convergence on all four hosts. Live reconciliation and a daemon restart are separate rollout steps.
