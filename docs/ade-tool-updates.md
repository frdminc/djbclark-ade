# ADE tool and plugin updates (`bin/ade-tool-updates`, 2026-11-28)

`bin/ade-tool-updates` runs modular, fork-safe drop-in updaters for all non-Homebrew
AI TUIs, Pi extensions, Paseo plugins, Claude Code plugins/marketplaces, Codex CLI/marketplaces,
and other ADE agent CLIs. Host/OS package managers (Homebrew formulae & casks, including
the `paseo` fork hold and Homebrew-installed agent casks, plus `uv` and non-ADE packages)
stay in the host layer (`site-public-djbclark`'s `host-updates` + `host-updates.d/`,
moving to `tendcf` once its executor is deployed), so `djbclark-ade` stays 100% Homebrew-free
and cross-platform on macOS and Linux.

## Drop-in directory contract (`libexec/ade-updates.d/`)

Follows strict Unix `run-parts` + systemd `*.d` drop-in conventions:

- **Primary directory:** `<ADE_ROOT>/libexec/ade-updates.d/`
- **Local override/mask directory:** `~/.config/ade/updates.d/` (only an executable regular
  file/symlink overrides a repo unit, or a symlink to `/dev/null` masks/disables it; non-executable
  files or dangling symlinks are ignored with a stderr warning).
- **Host-updater coordination:** skips cleanly (exit `0`) when the host updater (`brew_flock.py`
  for `host-updates` / `brew-fast-upgrade`) holds its advisory flock.
- **Naming & ordering:** executable regular files or symlinks matching
  `^[A-Za-z0-9][A-Za-z0-9_-]*$` (two-digit numeric prefix `NN-name`; no extensions,
  dotfiles, or `~` backups), run in strict ASCII lexical order.
- **Isolation:** each unit runs non-interactively (`stdin` from `/dev/null`) in its own
  process group (`start_new_session=True`) with its own timeout (default 600 s; timeouts
  `SIGTERM` then `SIGKILL` the entire process group so no grandchildren outlive the lock)
  and log file (`~/.local/state/djbclark-ade/tool-updates/<unit>.log`).
  A failed or timed-out unit does not stop later units; the runner exits `1` if any unit failed.
- **Structured stdout markers:** `UPDATED <detail>`, `WOULD_UPDATE <detail>`,
  `SKIPPED <detail>`, `WARNING <detail>`, `FAILED <detail>`, `FAILED_ONCE <cause>`.
  For a unit that exits 3 with only `FAILED_ONCE` errors, `--notify` records each cause
  after a successful ping and skips repeat notices in the same updater state directory.
  The unit still appears as failed in subsequent runs.
  A full run (no `--only`/`--skip`, no timed-out or hard-failed unit) prunes the receipts of
  causes absent from that run, so a cause that is fixed and later recurs is notified again
  (no TTL); any other run keeps every receipt. Pruning removes only 64-hex regular files
  and never follows a symlinked `notified-failures` directory or entry. An unreadable receipt directory is treated as
  "not yet notified" and never aborts the run.

## Built-in drop-in units

| Unit | What it updates | Fork & safety guards |
|---|---|---|
| `10-npm-agents` | Outdated global npm packages in `~/.local` (`pi`, `pi-acp`, ACP servers, `zcode-app-cli`, etc.) | Skips `npm`, `@djbclark/*`, `@frdminc/*`, protected apps (`@getpaseo/cli`, `paseo`, `hermes`), `config/forks.toml` entries (including `npm_packages`, matching plain, `npm:`-prefixed, and versioned `@<spec>` forms), unparseable/non-registry npm specs (fail closed), symlinked (`npm link`) installs, and non-registry `_resolved` (git/file) installs; never touches `/opt/homebrew`. |
| `20-pi-extensions` | Installs a missing required package ([Pi services](pi-services.md), question cards), then updates every non-fork package in `~/.pi/agent/settings.json` (`pi update --extension <src> --no-approve`) + `pi update --models --no-approve` | Runs with `cwd=Path.home()` and `--no-approve` so repo-local Pi packages are never picked up; skips local `extensions`, local paths, `djbclark/*`, `frdminc/*`, protected apps (`@getpaseo/cli`), and `config/forks.toml` slugs/`npm_packages` (matching plain and versioned `npm:<pkg>@*` specs such as `npm:pi-goal@*` and `npm:@getpaseo/cli@*`), failing closed on unparseable or non-registry `npm:` specs (tarball URLs, `npm:` aliases, `npm:github:...`, malformed `npm:@scope/`). Whenever `pi-goal` is configured, verifies `continuation-pacing.ts` (and its import in `index.ts`) under `<pi-agent-dir>/npm/node_modules/pi-goal/` (`Michaelliv/pi-goal#19`, Issue #1157), failing closed even in `--dry-run` if missing. |
| `30-paseo-plugins` | All installed non-fork Paseo plugins (enabled & disabled) via per-plugin `paseo plugin update <id> --yes` | Parses `paseo plugin update --all --check --json` stdout even on rc 1; skips `directory` plugins, `config/forks.toml` (`baton`, `pr-radar`, `session-recovery`, `ade-*`), and `djbclark/*`/`frdminc/*` remotes. Note: `paseo plugin update` tracks a git plugin's default-branch tip, so mask or list any third-party PR-branch install in `config/forks.toml`. Disabled check errors log `WARNING`; never touches `Paseo.app` or restarts the daemon. |
| `40-claude-plugins` | Remote non-fork Claude Code marketplaces + installed non-fork plugins | Skips `local`, `djbclark-ade`, `macroscope-local`, `directory` marketplaces, and owned/forked repos. **Never passes `-y`/`--yes`** to `claude plugin update`. |
| `50-codex` | Standalone native Codex CLI, local Paseo model catalog, and `codex plugin marketplace upgrade` | Runs the standalone installer only for `~/.codex/packages/standalone/` and fails closed on CLI and marketplace updates if `config/forks.toml` is missing. Uses `paseo provider diagnostic codex --json` after installation and to retry pending catalog refreshes. |
| `55-codex-doc-budget` | Raises `project_doc_max_bytes` in `$CODEX_HOME/config.toml` to the instruction-size target (raise-only; [codex-doc-budget.md](codex-doc-budget.md)) | Edits only that one top-level key, atomically, with a `tomllib` check and a backup; skips a host without `~/.codex`, fails on malformed TOML without writing, leaves a limit of `0` (project docs off) alone. |
| `60-other-agent-clis` | `@deepseek-ai/dsh` (+ native binding repair + `~/.dsh/profiles/*`), `macroscope` (`MACROSCOPE_REQUIRE_CHECKSUM=1`, requires install state), `chrome-use` (+ ff-only pull if non-fork), `venicecode` | Explicitly skips `~/.hermes/hermes-agent` fork, fails closed on unreadable `chrome-use` `origin` remote, and skips any `djbclark/*`/`frdminc/*` remote. |
| `65-secretspec-skills` | Refreshes the `secretspec` and `sudo-secretspec` skills after package upgrades | Skips when the broker is unavailable and warns when the skills are missing. Uses the [skill-everywhere](skill-everywhere.md) ownership ledger, reports changes, and honors dry-run. A foreign destination is a failure with one notice per distinct conflict. |

## Disable the secretspec skill refresh

Mask `65-secretspec-skills` before intentionally removing both skills. With the
default override directory, run:

```sh
mkdir -p "${XDG_CONFIG_HOME:-$HOME/.config}/ade/updates.d"
ln -s /dev/null "${XDG_CONFIG_HOME:-$HOME/.config}/ade/updates.d/65-secretspec-skills"
skill-everywhere --remove secretspec sudo-secretspec
```

Remove that mask symlink to enable the daily refresh again. For a custom override
directory, put the symlink in the directory the updater uses.

## Shared fork guard (`bin/ade_fork_guard.py`)

Drop-ins that update forkable tools import `ade_fork_guard` (injected via `PYTHONPATH`), reading `config/forks.toml`
(failing closed if missing or if `npm_packages` is invalid) and enforcing the same protection across
Pi, Paseo, Claude, npm, and git.

## Retry a Codex catalog refresh

After a successful standalone install, the updater gives the local Paseo diagnostic 110 seconds
to report Codex as ready with a positive model count. It preserves the local profile and drops
the remote host override. A failed refresh, including a missing Paseo CLI, emits
`FAILED codex-catalog (refresh-needed: …)` with a bounded diagnostic summary where available.
The updater atomically saves `codex-catalog-refresh-needed.json` in the state directory with the
local Paseo home, Codex executable path, failure reason, and UTC timestamp. A successful refresh
clears the record. Later runs retry the recorded profile even if the installer fails or is skipped.
Use a separate state directory per profile when running against multiple local Paseo instances.

To retry through the normal runner locks with just the diagnostic step, use the same state
directory as the original run. The refresh happens in the running daemon.

```sh
ADE_CODEX_REFRESH_ONLY=1 ade-tool-updates --only 50-codex
```

## Usage & scheduling (`ade-sched`)

```sh
ade-tool-updates --list
ade-tool-updates --dry-run
ade-tool-updates --only 20-pi-extensions --only 30-paseo-plugins --dry-run
ade-tool-updates --json
```

Scheduled via `ade-sched` (`config/launchd/com.djbclark.ade-tool-updates.plist`, daily at `04:30`,
well after `03:10` `host-updates`, `03:30` `mac-dns-apply`, `03:50` `context-budget`, and `04:20`
`ade-backup-stores`):

```sh
bin/ade-sched install config/launchd/com.djbclark.ade-tool-updates.plist \
  --ade ~/src/djbclark-ade \
  --set __STATE__=$HOME/.local/state/djbclark-ade/tool-updates
```

## Local Paseo directory plugins

`bin/ade-update --check --json` reports local directory plugins from the
default Paseo profile. It adds these fields to the checkout report.

- `plugin_schema` is the JSON schema version, currently 1.
- `plugin_fingerprint_scheme` identifies the checkout fingerprint algorithm.
- `plugin_daemon_epoch` identifies the server, profile, supervisor start and
  PID, and worker PID when both status queries around the listing agree.
  An unavailable or changed daemon epoch is JSON null.
- `plugins` lists configured source, enablement, runtime status, checkout
  revision and fingerprint, and `loaded_digest`. Loaded digests are JSON null
  until Paseo can attest to the inputs it loaded.
- `plugin_observation_error` reports unavailable or malformed observations.
  A row’s `fingerprint_issue` describes an unavailable checkout fingerprint.

Plugin observation reads daemon status and the plugin list. Checkout and link
results continue to determine the command's exit code.

The versioned `ade-plugin-deploy-v1` SHA-256 fingerprint covers relative paths,
Git executable modes and file content in each ADE plugin’s deploy scopes.
It includes entrypoints, assets, and explicitly owned helpers such as
`bin/ade_ws_autoname.py` and `bin/ade_ws_names.py`. It excludes documented
test, README and cache paths. A dirty byte, missing file, unexpected link,
or untracked or ignored input in those scopes makes the checkout fingerprint
unknown. An ADE coordination package’s archive SHA, when available from the
configured managed release’s installer receipt, is exposed separately as
`dependency_artifact`. This includes the installer's `current` pointer when
it consistently names a managed release. The field describes the configured
archive on disk.

### Automatic reload and doctor staleness check

When `bin/ade-update` (apply mode, canonical checkout) moves `HEAD` from `OLD`
to `NEW` — or when `bin/ade-update-auto` rollback/unhold passes
`--plugin-reload-from OLD` after moving `HEAD` — step 3f inspects
`paseo plugin ls --json` for enabled directory-installed plugins whose resolved
path lives inside that checkout. For each plugin with changed files under its
directory (`git diff --name-only -z --no-renames OLD NEW -- :(literal)<dir>`),
it runs `paseo plugin disable <id>` then `paseo plugin enable <id>` via argv
lists (never a shell) and reports results in human output and JSON
`plugin_reloads`. `--check` reports `would_reload` without mutating Paseo.
Git-installed plugins, operator-disabled plugins, and directory plugins outside
the checkout are untouched (note: a plugin carrying an `ade-update`
`disabled_plugins` marker is re-enabled automatically on the next run until
uninstalled or removed from `plugin-reloads.json`). If `paseo` is missing or the daemon is unreachable,
the step skips with a note and records `pending_from_rev` in
`~/.local/state/djbclark-ade/plugin-reloads.json` (mode `0600`) so the next
`ade-update` run retries the reload. Per-plugin `reloaded_at` revisions prevent
healthy plugins from being re-cycled on retries; while a broken plugin keeps
failing `enable`, subsequent `ade-update` runs continue to exit 4 (and daily
`ade-update-auto --promote` rolls back and holds until it is fixed). If `disable` fails or times out,
`ade-update` re-reads `paseo plugin ls --json` rather than guessing whether the
plugin stayed enabled, and includes `paseo plugin enable <id>` whenever the
state is disabled or unknown. If `enable` fails after `disable` succeeded,
`ade-update` persists a `disabled_plugins` marker, exits 4 with an explicit
error naming the plugin and `paseo plugin enable <id>`, and `ade-update-auto`
surfaces that exact recovery command in its row, hold record, and ping (and
rollback/unhold retries re-enabling plugins marked in `disabled_plugins`).

`bin/ade-install doctor` includes a read-only `paseo-plugin` check for
directory-installed plugins under the checkout:
- Disabled in-checkout directory plugins are flagged with the `paseo plugin
  enable <id>` command (`error`, failing doctor exit 1, when marked as left
  disabled by `ade-update`; advisory `warn` otherwise).
- Enabled in-checkout directory plugins honor post-daemon-start `ade-update`
  reload records (`reloaded_at` in `plugin-reloads.json`), check git reflog
  `HEAD@{<daemon_iso>}` to catch late pulls of older-dated commits, and fall
  back to comparing the newest commit (`git log -1 --format=%ct %H --
  :(literal)<dir>`) against the Paseo daemon start time from `paseo daemon
  status --json` (`startedAt`, or `ps -o lstart= -p <workerPid|pid>` in UTC
  when `startedAt` is absent). Note: a manual `paseo plugin disable && enable`
  outside `ade-update` does not change daemon `startedAt` or
  `plugin-reloads.json`, so its warning persists until the next `ade-update`
  reload or daemon restart.
- Manual `ade-update` and `ade-update-auto --apply-checkout` do not run the
  mid-turn busy-fleet preflight that `--apply` and `--promote` enforce, so a
  manual reload mid-turn can briefly drop plugin hooks during the disable/enable
  window.
