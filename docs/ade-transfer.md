# `ade-transfer`: Resumable Cross-Host Agent Transfer Controller

`bin/ade-transfer` (backed by library module `bin/ade_transfer.py`) is ADE's thin, resumable, atomic-ledger-backed cross-host agent transfer controller. It wraps ADE's existing transfer primitives across six idempotent, fail-closed stages instead of duplicating their logic.

For the underlying operational runbook and manual fallback steps, see `skills/paseo-fleet-transfer/SKILL.md` and `docs/research-fleet-sync-transfer-offload.md` (Part 2, §§2.2–2.4).

## Wrapped Primitives

`bin/ade-transfer` invokes every existing primitive via argv lists (never `shell=True`) with explicit CLI path overrides or `ADE_TRANSFER_*` environment variables (never mutating `PATH`):

| Stage | Primitive | CLI Flag | Env Override |
|---|---|---|---|
| 1. `preflight_parity` | `bin/ade-host-parity` (destination transport), `bin/ade-tell-all-local` (`transfer-plan`, source), `config/fleet.toml` `[fleet.sync_deny]`, `config/secret_deny_policy.json` | `--ade-host-parity`, `--ade-tell-all-local`, `--dest-ssh`, `--dest-cmd`, `--dest-ade-root`, `--local-dest`, `--fleet-config`, `--secret-deny-policy` | `ADE_TRANSFER_HOST_PARITY_BIN`, `ADE_TRANSFER_TELL_ALL_BIN`, `ADE_TRANSFER_DEST_SSH`, `ADE_TRANSFER_DEST_CMD`, `ADE_TRANSFER_DEST_ADE_ROOT`, `ADE_TRANSFER_FLEET_CONFIG`, `ADE_TRANSFER_SECRET_DENY_POLICY` |
| 2. `quiesce_fence` | `bin/ade-tell-all-local` (`quiet`, source), `paseo agent inspect` / `bin/paseo-set-model` (source model + permission mode capture) | `--ade-tell-all-local`, `--paseo-bin`, `--paseo-set-model` | `ADE_TRANSFER_TELL_ALL_BIN`, `ADE_TRANSFER_PASEO_BIN`, `ADE_TRANSFER_PASEO_SET_MODEL_BIN` |
| 3. `sync_repo_worktrees` | `git`, `rsync` (optional), `ssh` (optional), `bin/ade-transfer rewrite-dest` (destination transport) | `--git-bin`, `--rsync-bin`, `--ssh-bin`, `--ade-transfer`, `--dest-head-cmd` | `ADE_TRANSFER_GIT_BIN`, `ADE_TRANSFER_RSYNC_BIN`, `ADE_TRANSFER_SSH_BIN`, `ADE_TRANSFER_BIN`, `ADE_TRANSFER_DEST_HEAD_BIN` |
| 4. `stage_transcripts_import` | Pure-Python JSONL `cwd` + Claude slug rewriter, optional fenced importer, `bin/paseo-set-model`, `paseo agent inspect` | `--import-cmd`, `--paseo-set-model`, `--paseo-bin` | `ADE_TRANSFER_IMPORT_BIN`, `ADE_TRANSFER_PASEO_SET_MODEL_BIN`, `ADE_TRANSFER_PASEO_BIN` |
| 5. `rebind_labels_coord` | `bin/ade-transfer stage-manifest` + `bin/ade-tell-all-local` (`transfer-rebind`, destination transport), `bin/ade-coord` (`handoff transfer`, source/controller) | `--ade-tell-all-local`, `--ade-coord`, `--dest-ssh`, `--dest-cmd` | `ADE_TRANSFER_TELL_ALL_BIN`, `ADE_TRANSFER_COORD_BIN`, `ADE_TRANSFER_DEST_SSH`, `ADE_TRANSFER_DEST_CMD` |
| 6. `verify_retire_source` | `bin/ade-lead-of` (`get --json`), `bin/ade_send_guard.py`, `paseo agent inspect`/`archive` or `--retire-cmd` | `--ade-lead-of`, `--ade-send-guard`, `--paseo-bin`, `--retire-cmd`, `--retire-via-paseo-archive` | `ADE_TRANSFER_LEAD_OF_BIN`, `ADE_TRANSFER_SEND_GUARD_BIN`, `ADE_TRANSFER_PASEO_BIN`, `ADE_TRANSFER_RETIRE_BIN` |

Controller subprocesses run with `PASEO_AGENT_ID` unset per `skills/paseo-fleet-transfer/SKILL.md` Phase 5.

## Host Routing & Destination Transport

Host-local primitives are strictly routed to the host whose local Paseo daemon they inspect:

- **Source host (controller local):** `ade-tell-all-local transfer-plan`, `ade-tell-all-local quiet`, source `paseo agent inspect` / `paseo agent archive`, source `git rev-parse HEAD`, `ade-coord`, `ade-lead-of`, `ade_send_guard.py`, and `--retire-cmd`.
- **Destination host (via explicit destination transport):** `ade-host-parity --expect-server <dest-server-id>`, `ade-transfer rewrite-dest`, `ade-transfer stage-manifest` (over SSH), `ade-tell-all-local transfer-rebind`, destination `git rev-parse HEAD`, and destination `paseo agent inspect`.

Configure the destination transport with one of:

- `--dest-ssh [user@]host` (optionally with `--dest-ade-root /path/to/ade`) — invokes destination commands over `ssh -o BatchMode=yes` with `shlex`-quoted arguments (never `shell=True`).
- `--dest-cmd <runner>` — invokes `<runner> --dest-host <dest-host> -- <remote_argv...>` (useful for custom transports and test harnesses).
- `--local-dest` — explicitly opts into local execution (otherwise local execution is allowed only when `--source-host == --dest-host`).

Remote transfers (`--source-host != --dest-host`) without an explicit destination transport fail closed instead of running destination-local checks against the source daemon (Stage 1 may validate a pre-collected `--dest-parity-report`, while remote Stages 3 and 5 still require a destination transport).

## Six Idempotent Stages

1. **`preflight_parity`** — Loads and validates `[fleet.sync_deny]` from `config/fleet.toml` plus `config/secret_deny_policy.json`. Runs `ade-host-parity --expect-server <dest-server-id> --json` via the destination transport (or validates `--dest-parity-report`) and runs `ade-tell-all-local transfer-plan --dest-server <dest-server-id> --dest-root <dest-root> --dest-parity-report <path> --output <manifest> --json` on the source host. Fails closed if parity fails, server IDs mismatch, workspace mappings are invalid/escaping, or `eligible_for_native_set` is not `true`.
2. **`quiesce_fence`** — Runs `ade-tell-all-local quiet` (`--dry-run` when not applying) to verify running turns, pending permissions, and pending questions are drained, captures each transferred agent's explicit source `model` and permission `Mode` via `paseo agent inspect <id> --json` (with `paseo-set-model get` fallback for `model`, or explicit manifest fields when present; fails closed if either cannot be captured), and records the pre-transfer checkpoint (`<state-dir>/<transfer-id>.checkpoint.json`, mode `0600`) in the ledger.
3. **`sync_repo_worktrees`** — Copies each selected manifest workspace from its exact `source_cwd`/`cwd` directly into its manifest `destination_cwd` (e.g. `<dest-root>/<slug>-<workspace-id>`), filtering trees against `[fleet.sync_deny]`, `config/secret_deny_policy.json`, and build caches (`.venv`, `venv`, `node_modules`, `__pycache__`, `target`, `build`, `.pytest_cache`, etc.) and refusing symlinks targeting secret-denied paths or escaping the root. In both `local` and `rsync` (`-rltDz --executability --no-perms`) modes, executes destination-side path rewrites (`ade-transfer rewrite-dest --mapping-stdin --json` over the destination transport for remote transfers) using the exact manifest `(source_cwd, destination_cwd)` mapping table to atomically rewrite `.git` pointer files, `.git/worktrees/*/gitdir` backlinks, Bash hook shebangs (`#!/usr/bin/env bash`), and absolute source symlinks **before** verifying exact `git rev-parse --verify HEAD` parity across source and destination.
4. **`stage_transcripts_import`** — Rewrites provider transcript JSONL `cwd` values and computes Claude Code's sanitized project directory slug from each workspace's exact manifest `destination_cwd` (matching `ade_tell_all_local.claude_project`, including UTF-16LE hashing for paths over 200 characters) without mutating outside the target directory; fails closed on malformed JSON. Imports sessions under the destination fence, then verifies and restores every transferred agent's captured source `model` (`paseo-set-model get` / `set` + readback, issue `#1474`) and destination permission `Mode` (querying destination `paseo agent inspect` when `paseo-set-model get` omits mode); fails closed on any missing capture, restore failure, or mode mismatch.
5. **`rebind_labels_coord`** — Stages the manifest privately (`0600`) on destination when using `--dest-ssh` (`ade-transfer stage-manifest`) and runs `ade-tell-all-local transfer-rebind` via the destination transport (`--apply` only when applying; refuses any non-empty `blockers`). Drives `ade-coord handoff transfer` over stdin JSON only for `resource_free: true` roles with empty `source_claim_ids`. Verifies bidirectional `ade.transferred_from` and `ade.transferred_to` (plus `ade.retired_to` when present) proof across every moved agent (pass `--source-proof <json>` to supply source-side transfer labels when `transfer-rebind` runs destination-only).
6. **`verify_retire_source`** — Calls `ade-lead-of get <repo> --json` and requires `verified: true`, `host == dest_host`, `server_id == dest_server_id`, and a matching destination lead ID; calls `ade_send_guard.py <old_id>` and requires exit `3` (`action: "redirect"`, matching `target` and `dest_server_id`). **Only after both checks pass** does it perform/verify source retirement: runs `--retire-cmd` (and verifies source archival via `paseo agent inspect` when `--paseo-bin` is configured), runs `paseo agent archive <id>` + readback verification when `--retire-via-paseo-archive` is passed, or verifies via source `paseo agent inspect` that every transferred source agent is already archived and non-active. If `--retire-cmd` is omitted and any source agent remains live/unarchived, Stage 6 fails closed (never recording `source_retired: true` or `done`).

## Atomic Ledger & Concurrency

Ledgers live in a private `0700` state directory (configured via `--state-dir`, `ADE_TRANSFER_STATE_DIR`, or `$XDG_STATE_HOME/djbclark-ade/transfers`). Each transfer uses:

- `<state-dir>/<transfer-id>.lock` (`0600`, `O_NOFOLLOW`, non-blocking `fcntl.flock` `LOCK_EX | LOCK_NB`) — concurrent runs for the same `transfer_id` fail closed immediately with exit code `3`.
- `<state-dir>/<transfer-id>.json` (`0600`, `O_NOFOLLOW`, sibling temp file + `fsync` + `os.replace`) with schema `ade-transfer-ledger-v1`:
  - Top-level fields: `schema`, `transfer_id`, `repo`, `source_host`, `dest_host`, `source_server_id`, `dest_server_id`, `source_root`, `dest_root`, `mode`, `created_at`, `updated_at`, `checkpoint`, `stages`.
  - Per-stage record (`preflight_parity` through `verify_retire_source`): `status` (`pending | done | failed | skipped_dry_run`), `started_at`, `finished_at`, `summary`, `artifacts`, `error`.

Symlinks for the state directory, lock file, or ledger file are refused. Overly permissive modes (any group/other permission bits) and invalid `transfer_id` values (path separators, `..`, control characters) are rejected fail-closed.

## CLI Usage

```bash
# Compute and print the deterministic 6-stage transfer plan (no mutations)
bin/ade-transfer plan \
  --repo my-repo \
  --source-host host-a \
  --dest-host host-b \
  --dest-ssh ops@host-b \
  --dest-server-id srv-dest \
  --source-root /srv/src-root \
  --dest-root /srv/dst-root \
  --json

# Dry-run the controller (default mode; performs no source/dest mutations)
bin/ade-transfer run \
  --transfer-id xfer-001 \
  --repo my-repo \
  --source-host host-a \
  --dest-host host-b \
  --dest-ssh ops@host-b \
  --dest-server-id srv-dest \
  --source-root /srv/src-root \
  --dest-root /srv/dst-root \
  --sync-mode rsync \
  --json

# Execute mutating stages explicitly (with built-in source archival after verification)
bin/ade-transfer run --apply \
  --transfer-id xfer-001 \
  --repo my-repo \
  --source-host host-a \
  --dest-host host-b \
  --dest-ssh ops@host-b \
  --dest-server-id srv-dest \
  --source-root /srv/src-root \
  --dest-root /srv/dst-root \
  --sync-mode rsync \
  --retire-via-paseo-archive

# Resume from the first non-done stage without re-running completed stages
bin/ade-transfer run --apply --resume xfer-001 --dest-ssh ops@host-b

# Run destination-side path rewrites directly from a manifest or mapping JSON
bin/ade-transfer rewrite-dest --manifest /srv/state/xfer-001.manifest.json --json

# Inspect ledger state and per-stage outcomes
bin/ade-transfer status --transfer-id xfer-001 --json
```

## Exit Codes

| Code | Meaning |
|---|---|
| `0` | Success (`plan`, `run`, `status`, `rewrite-dest`, or `stage-manifest` completed cleanly) |
| `1` | Stage execution or fail-closed verification error (recorded in ledger) |
| `2` | CLI usage, schema, path-traversal, symlink, or permission validation error |
| `3` | Concurrent transfer lock contention (`flock` held by another run) |
