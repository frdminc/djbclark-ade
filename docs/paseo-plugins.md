# Paseo fleet plugin convergence

Starting with Fork 15, every fork rollout checks the plugin policy on mac, bigmac, vps-hub and dann. Fork 14 r7 was skipped. The ADE checkout supplies the manifest and CLI. The Paseo fork rollout kit consumes their receipts and owns any daemon restart.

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
| `enabled`, `state` | Desired enablement. Off entries set `enabled = false` and may record `state = "off"`. An absent off plugin satisfies the policy. |
| `host_scope` | Optional host allowlist. Omission applies the entry on every host. |
| `verify` | `"mac"` marks incomplete source evidence. An active unresolved entry blocks convergence and installation. |

Owned Git installs use explicit HTTPS remotes under `github.com/frdminc/`. Any `registry` field on a protected install is drift, including a null value. The background updater derives protected runtime IDs from this same manifest alongside `config/forks.toml`, even when the current install reports an upstream source or the legacy catalog is overridden. The fork catalog retains its existing schema.

`ade-coord` uses the installed `coord/current` plugin directory when present. `go-to-session` installs from the operator-approved public frdminc repository on every host. The four-host audit found 14 plugins off everywhere. The manifest also excludes herdr-sleeper. An enabled plugin missing from the manifest blocks verification and requires an inventory decision.

## CLI

```text
ade-paseo-plugins verify    --manifest PATH [--paseo-home DIR] [--host NAME] --json
ade-paseo-plugins reconcile --manifest PATH [--paseo-home DIR] [--host NAME] [--dry-run] --json
ade-paseo-plugins check     --manifest PATH
```

`check` lints the manifest without contacting Paseo. Host commands default to the short local hostname and `PASEO_HOME` or `~/.paseo`. An explicit home selects the matching local daemon. Only verification and dry-run are suitable for read-only inspection of a live instance. Test with a disposable home and fake Paseo CLI.

Reconcile uses Paseo's CLI to install, enable, disable and replace plugins. Paseo rejects installing an already-configured ID, so a migration removes the old installation before installing the replacement. A failed command stops the batch and leaves a receipt for diagnosis and retry. On a daemon advertising `pluginSourcePinning`, reconcile installs protected Git sources with `--pin`. An unpinned installation or a mismatched ref is replaced at the manifest source and ref. Older daemons report `pin_unsupported` in the detail and retain ordinary source verification. Local directories and registry-bound installs never receive the flag. A dry-run computes those actions without applying them. The tool reports `restart_required` after applying or attempting mutations.

| Exit | Meaning |
|---|---|
| 0 | Converged, or manifest check passed. |
| 1 | Drift remains, including a dry-run that would make changes. |
| 2 | Invalid arguments or bad or unreadable manifest. |
| 3 | Unreadable state or receipt failure before mutation. |
| 4 | An action failed or its result could not be verified after mutation. |

## Receipt and rollout gate

The CLI prints `ade.paseo-plugins.receipt/v1` JSON and atomically saves the same object at `~/.local/state/djbclark-ade/paseo-plugins/receipt-<host>.json`. It includes the host, Paseo home, manifest path and SHA-256, UTC timestamp, mode, `ok`, `restart_required`, per-plugin expected and actual state, action and detail, plus counts for converged, drifted, failed and out-of-scope entries. The receipt includes `pin_capable`, and `actual.pinned` requires agreement between the daemon inventory and the disk record. State values are `ok`, `missing`, `disabled`, `errored`, `drift_source`, `drift_ref`, `upstream_binding`, `unpinned` and `should_be_off`. Actions are `none`, `installed`, `migrated`, `enabled`, `disabled`, `failed` and `skipped_dry_run`.

The rollout kit calls the CLI on each host and checks its exit status and receipt for the expected host and manifest digest. Rollout completes only after a fresh verify reports convergence on all four hosts. Live reconciliation and a daemon restart are separate rollout steps.
