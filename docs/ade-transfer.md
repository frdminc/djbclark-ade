# `ade-transfer`: Resumable Cross-Host Agent Transfer Controller

`bin/ade-transfer` (backed by library module `bin/ade_transfer.py`) is ADE's thin, resumable, atomic-ledger-backed cross-host agent transfer controller. It wraps ADE's existing transfer primitives across six idempotent, fail-closed stages instead of duplicating their logic.

For the underlying operational runbook and manual fallback steps, see `skills/paseo-fleet-transfer/SKILL.md` and `docs/research-fleet-sync-transfer-offload.md` (Part 2, §§2.2–2.4).

## Wrapped Primitives

`bin/ade-transfer` invokes every existing primitive via argv lists (never `shell=True`) with explicit CLI path overrides or `ADE_TRANSFER_*` environment variables (never mutating `PATH`):

| Stage | Primitive | CLI Flag | Env Override |
|---|---|---|---|
| 1. `preflight_parity` | `bin/ade-host-parity` (destination transport), `bin/ade-tell-all-local` (`transfer-plan`, source), `config/fleet.toml` `[fleet.sync_deny]`, `config/secret_deny_policy.json` | `--ade-host-parity`, `--ade-tell-all-local`, `--dest-ssh`, `--dest-cmd`, `--dest-ade-root`, `--local-dest`, `--fleet-config`, `--secret-deny-policy` | `ADE_TRANSFER_HOST_PARITY_BIN`, `ADE_TRANSFER_TELL_ALL_BIN`, `ADE_TRANSFER_DEST_SSH`, `ADE_TRANSFER_DEST_CMD`, `ADE_TRANSFER_DEST_ADE_ROOT`, `ADE_TRANSFER_FLEET_CONFIG`, `ADE_TRANSFER_SECRET_DENY_POLICY` |
| 2. `quiesce_fence` | `bin/ade-tell-all-local` (`quiet`, source; default timeout `660`s), `paseo agent inspect` / `bin/paseo-set-model` (source model + permission mode capture) | `--ade-tell-all-local`, `--quiet-timeout`, `--paseo-bin`, `--paseo-set-model` | `ADE_TRANSFER_TELL_ALL_BIN`, `ADE_TRANSFER_PASEO_BIN`, `ADE_TRANSFER_PASEO_SET_MODEL_BIN` |
| 3. `sync_repo_worktrees` | `git`, `rsync` (optional, with `--delete`), `ssh` (optional), `bin/ade-transfer check-dest-empty` / `rewrite-dest` / `hash-files` (destination transport) | `--git-bin`, `--rsync-bin`, `--ssh-bin`, `--ade-transfer`, `--allow-nonempty-dest`, `--dest-head-cmd` (refused in `--apply`) | `ADE_TRANSFER_GIT_BIN`, `ADE_TRANSFER_RSYNC_BIN`, `ADE_TRANSFER_SSH_BIN`, `ADE_TRANSFER_BIN`, `ADE_TRANSFER_DEST_HEAD_BIN` |
| 4. `stage_transcripts_import` | Pure-Python JSONL `cwd` + Claude slug rewriter, `bin/ade-transfer stage-transcript` (destination transport), optional fenced importer, `bin/paseo-set-model`, `paseo agent inspect` | `--import-cmd`, `--importer-handles-transcripts`, `--paseo-set-model`, `--paseo-bin` | `ADE_TRANSFER_IMPORT_BIN`, `ADE_TRANSFER_PASEO_SET_MODEL_BIN`, `ADE_TRANSFER_PASEO_BIN` |
| 5. `rebind_labels_coord` | `bin/ade-transfer stage-manifest` (`--apply` over any non-local transport: `--dest-ssh` or `--dest-cmd`) + `bin/ade-tell-all-local` (`transfer-rebind`, destination transport), live destination/source `paseo agent inspect`, `bin/ade-coord` (`handoff transfer`, source/controller) | `--ade-tell-all-local`, `--ade-coord`, `--paseo-bin`, `--dest-ssh`, `--dest-cmd` | `ADE_TRANSFER_TELL_ALL_BIN`, `ADE_TRANSFER_COORD_BIN`, `ADE_TRANSFER_PASEO_BIN`, `ADE_TRANSFER_DEST_SSH`, `ADE_TRANSFER_DEST_CMD` |
| 6. `verify_retire_source` | `bin/ade-lead-of` (`get --json`), `bin/ade-tell-all-local` (`quiet` pre-retire), `paseo agent inspect`/`update`/`archive` or `--retire-cmd`, `bin/ade_send_guard.py` (post-retire redirect readback) | `--ade-lead-of`, `--ade-send-guard`, `--paseo-bin`, `--retire-cmd`, `--retire-via-paseo-archive`, `--allow-archive-worktree-with-excluded`, `--quiet-timeout` | `ADE_TRANSFER_LEAD_OF_BIN`, `ADE_TRANSFER_SEND_GUARD_BIN`, `ADE_TRANSFER_PASEO_BIN`, `ADE_TRANSFER_RETIRE_BIN` |

At startup, the controller captures the caller's `PASEO_AGENT_ID` (before scrubbing child environments) and refuses fail-closed if the caller is one of the source agents being transferred (preventing self-quiesce / self-archive). All child subprocesses run with `PASEO_AGENT_ID`, `PASEO_AGENT_CWD`, and `PASEO_WORKSPACE_ID` scrubbed per `skills/paseo-fleet-transfer/SKILL.md` Phase 5.

## Host Routing & Destination Transport

Host-local primitives are strictly routed to the host whose local Paseo daemon they inspect:

- **Source host (controller local):** `ade-tell-all-local transfer-plan`, `ade-tell-all-local quiet`, source `paseo agent inspect` / `update` / `archive`, source `git rev-parse HEAD` / `git ls-files` / `git status` / `git diff` / `git for-each-ref`, `ade-coord`, `ade-lead-of`, `ade_send_guard.py`, and `--retire-cmd`.
- **Destination host (via explicit destination transport):** `ade-host-parity --expect-server <dest-server-id>`, `ade-transfer check-dest-empty`, `ade-transfer rewrite-dest`, `ade-transfer hash-files`, `ade-transfer stage-transcript`, `ade-transfer stage-manifest` (`--apply` over `--dest-ssh` or `--dest-cmd`), `ade-tell-all-local transfer-rebind`, destination `git rev-parse HEAD` / `git ls-files` / `git status` / `git diff` / `git for-each-ref`, and destination `paseo agent inspect`.

Configure the destination transport with one of:

- `--dest-ssh [user@]host` (optionally with `--dest-ade-root /path/to/ade`) — invokes destination commands over `ssh -o BatchMode=yes` with `shlex`-quoted arguments (never `shell=True`).
- `--dest-cmd <runner>` — invokes `<runner> --dest-host <dest-host> -- <remote_argv...>` (useful for custom transports and test harnesses). When using `--sync-mode rsync` with `--dest-cmd`, pass an explicit `--rsync-bin` matching the custom transport; default plain-SSH `rsync` is refused to avoid mismatched transports.
- `--local-dest` — explicitly opts into local execution (otherwise local execution is allowed only when `--source-host == --dest-host`).

Remote transfers (`--source-host != --dest-host`) without an explicit destination transport fail closed instead of running destination-local checks against the source daemon (Stage 1 may validate a pre-collected `--dest-parity-report`, while remote Stages 3, 4, and 5 still require a destination transport).

## Six Idempotent Stages

1. **`preflight_parity`** — Loads and validates `[fleet.sync_deny]` from `config/fleet.toml` plus `config/secret_deny_policy.json`. Runs `ade-host-parity --expect-server <dest-server-id> --json` via the destination transport (or validates `--dest-parity-report`) and runs `ade-tell-all-local transfer-plan --dest-server <dest-server-id> --dest-root <dest-root> --dest-parity-report <path> --output <manifest> --json` on the source host. Fails closed if parity fails, server IDs mismatch, workspace mappings are invalid/escaping, `eligible_for_native_set` is not `true`, or the caller's `PASEO_AGENT_ID` is in the source transfer set. Records the manifest's SHA-256 hash in the ledger for tamper detection on subsequent stages and resumes.

**Native-transfer provider limit (runner parity #1839 follow-up, 2026-12-24).** Only `claude` and `codex` seats have native session-snapshot coverage (`NATIVE` in `bin/ade_tell_all_local.py`); a `grok` or `cursor` seat is classified `cross_host_handoff_required` by design and transfers through the acknowledged cross-host handoff path. The manifest carries this as `native_transfer_limits` (`native_providers` plus a routing note) so controllers can route around it knowingly; do not widen `NATIVE` without real snapshot coverage for the added provider.
2. **`quiesce_fence`** — Runs `ade-tell-all-local quiet` (`--dry-run` when not applying) under a generous timeout (`--quiet-timeout`, default `660`s / 11 minutes rather than the general `120`s command timeout) to verify running turns, pending permissions, and pending questions are drained, captures each transferred agent's explicit source `model` and permission `Mode` via `paseo agent inspect <id> --json` (with `paseo-set-model get` fallback for `model`, or explicit manifest fields when present; fails closed if either cannot be captured), and records the pre-transfer checkpoint (`<state-dir>/<transfer-id>.checkpoint.json`, mode `0600`) and quiet timestamp in the ledger.
3. **`sync_repo_worktrees`** — Refuses `--dest-head-cmd` in `--apply` (HEAD-only checks omit tracked-file, content diff, and ref parity). Verifies every unowned workspace's `destination_cwd` is absent or an empty directory before syncing (unless `--allow-nonempty-dest` is explicitly passed) so stale destination files cannot survive. Computes pre-copy source workspace fingerprints **before** copying, persists Stage 3 `in_progress` with `owned_dest_transfer_id` and `owned_dest_cwds` in the ledger **before** mutating any verified-empty `destination_cwd` (so `--resume` after a mid-Stage-3 failure or crash automatically accepts its own partial destination without requiring `--allow-nonempty-dest`, while unrelated pre-populated directories still fail closed; in both `local` and `rsync` modes, `--resume` into an owned partial destination prunes stale destination-only files, directories, and symlinks via `O_NOFOLLOW` dir-FDs / `rsync --delete` without following symlinks so stale files cannot survive), and re-verifies source fingerprints **after** copy and parity so concurrent edits during the copy fail closed immediately. Copies each selected manifest workspace from its exact `source_cwd`/`cwd` directly into its manifest `destination_cwd` (e.g. `<dest-root>/<slug>-<workspace-id>`):
   - **Top-level `.git` metadata protection:** Only the workspace's **top-level** `.git` (`/.git` and `/.git/***` in `rsync`, including `.git/refs/**`, `.git/logs/**`, `.git/objects/**`, and `.git/packed-refs`) is exempt from build-cache and name-glob deny rules so local branches such as `build`, `fix/target`, `release/dist`, or `feat/secret-note` and their reflogs survive intact in both `local` and `rsync` modes. Nested `*/.git/...` directories (such as `sub/.git/.env`, `<repo>/vendor/.git/secret`, or `<repo>/tests/fixtures/.git/build`) remain subject to normal build-cache and secret-deny filtering.
   - **Tracked vs. untracked secret-deny policy:** Untracked files are filtered against the full `[fleet.sync_deny]` + `config/secret_deny_policy.json` rules and untracked build-cache excludes. Git-tracked files are preserved even inside cache directories or broad prose/doc substring matches (such as `docs/secret-deny.md` or `config/secret_deny_policy.json`), while obviously secret/credential-material tracked filenames (`.env`, `.env.*` except `.env.example`/`.env.sample`/`.env.template`, `*.key`, `*.pem`, `*.p12`, `*.pfx`, `id_rsa*`, `id_ed25519*`, `.npmrc`, `.netrc`, `auth.json`, `credentials.json`, `secrets.json`, etc.) fail closed. **Important:** The tracked-file secret check is a **best-effort guardrail / early warning**, **not** a cryptographic security barrier against leaking already-committed secrets — git-tracked content and history already travel inside top-level `.git/objects`, and narrower names such as `<repo>/config/secrets.yaml`, `k8s/secret.yaml`, or `client_secret_*.json` are not blocked by tracked-file filename rules (rotate/scrub committed secrets and rewrite git history before transferring if needed). Both file and directory symlinks are rejected if they target secret-denied/home-relative (`~/...`) paths or escape the workspace root.
   - **Wire transfer & destination rewrites:** In `rsync` mode (`-rltDz -s --delete --executability --no-perms -e "<ssh> -o BatchMode=yes"`), remote destination paths are validated against shell metacharacters. In both `local` and `rsync` modes, executes destination-side path rewrites (`ade-transfer rewrite-dest --mapping-stdin --json` over the destination transport for remote transfers) to atomically rewrite `.git` pointer files, `.git/worktrees/*/gitdir` backlinks, Bash hook shebangs (`#!/usr/bin/env bash`), and absolute source symlinks **before** parity checks.
   - **Local resume ownership:** Records each workspace with `owned_dest_sync_mode` (`local` or `rsync`) and `owned_dest_transport` (`local`, `ssh:<dest_ssh>`, or `dest_cmd:<dest_cmd>`) only after checking emptiness through the same open directory descriptor used for the copy, before writing any workspace entries. For local destinations (both `local` mode and `rsync` with `--local-dest`), the receipt also binds each claimed path to `owned_dest_dir_ids` (`st_dev`, `st_ino` from `os.fstat` on that open directory descriptor). Untyped legacy receipts, omitted or mismatched `owned_dest_transport` (e.g. `local -> ssh` or `ssh host-a -> ssh host-b`), sync-mode changes on resume, missing identity fields, and replacement directories at the same path all fail closed and cannot bypass the empty-destination check or authorize pruning / `rsync --delete`. An empty destination or explicit `--allow-nonempty-dest` permits retry.
   - **Content, ref, and extras parity & fingerprints:** Verifies across source and destination: `git rev-parse --verify HEAD`, `git ls-files -z`, `git status --porcelain=v1 -z -uno`, `git diff HEAD --binary`, `git diff --cached --binary`, every source ref via `git for-each-ref --format='%(refname) %(objectname)'`, AND post-rewrite byte-size + SHA-256 (or rewritten symlink target) parity of every copied untracked and gitignored non-cache file (`ade-transfer hash-files`). Deterministically rewritten metadata files (nested `.git` pointer files, `.git/worktrees/*/gitdir` or `commondir`, and non-sample `.git/hooks/*` shebangs) are verified against their exact expected rewritten bytes derived from the source file and path mappings, while all other regular files require exact raw-byte parity. Git status and diff checks use `--no-optional-locks` to avoid refreshing copied indexes. In `local` mode (without `--allow-nonempty-dest`), Stage 3 also verifies that no unexpected destination-only entries remain outside the expected copied file set (excluding top-level `.git/` metadata already verified by ref/HEAD parity). Records source workspace fingerprints (`HEAD`, `git for-each-ref`, `git status`, `git diff HEAD --binary`, `git diff --cached --binary`, and all copied untracked + gitignored non-cache files) in the ledger for Stage 6 freshness verification.
4. **`stage_transcripts_import`** — For `claude`-provider agents in `--apply`, requires `--src-claude-dir` and `--dest-claude-dir` unless `--importer-handles-transcripts` is explicitly passed and `--import-cmd` attests `"transcripts_handled": true`. Rewrites provider transcript JSONL `cwd` values and computes Claude Code's sanitized project directory slug from each workspace's exact manifest `destination_cwd` (matching `ade_tell_all_local.claude_project`, including UTF-16LE hashing for paths over 200 characters); for remote destinations, ships staged transcripts privately via `ade-transfer stage-transcript` over the destination transport rather than writing to a local directory. Records source transcript size + SHA-256 fingerprints keyed by `session_id` (replacing on re-stage, never carrying dry-run fingerprints into `--apply`). Invokes `--import-cmd` with `--transfer-id <id>` and immediately persists `agent_map` + `import_completed: true` in the ledger **before** model/mode verification so `--resume` never re-invokes `--import-cmd` if a post-import check fails. Verifies and restores every transferred agent's captured source `model` (`paseo-set-model get` / `set` + readback, issue `#1474`) and destination permission `Mode` (querying destination `paseo agent inspect` when `paseo-set-model get` omits mode); fails closed on any missing capture, restore failure, or mode mismatch.
   - **Transcript freshness coverage:** Source transcript size + SHA-256 freshness fingerprinting applies to **Claude (`provider: "claude"`)** transcripts staged by `ade-transfer`. Non-Claude providers (such as **Codex** and **Pi**) and runs using `--importer-handles-transcripts` are **not** transcript-fingerprinted by `ade-transfer`; their transcript freshness relies on Stage 2 / Stage 6 `ade-tell-all-local quiet` quiescence and the configured importer.
5. **`rebind_labels_coord`** — During `--apply` over any non-local transport (`--dest-ssh` or `--dest-cmd`), stages the manifest privately (`0600`) on destination via `ade-transfer stage-manifest` and passes the destination staged path to `transfer-rebind` (skipped during `--dry-run`). Runs `ade-tell-all-local transfer-rebind` via the destination transport (`--apply` only when applying; refuses any non-empty `blockers`). **Before** transferring coordination ownership, verifies live destination `ade.transferred_from` labels (and checks live source labels for conflicts) via `paseo agent inspect` on each daemon (never self-attesting from `transfer-rebind` stdout or trusting `--source-proof` in `--apply`). Only after live label proof passes does it drive `ade-coord handoff transfer` over stdin JSON for `resource_free: true` roles with empty `source_claim_ids`, persisting each completed `role_id` incrementally in the ledger so `--resume` skips already-handed-off roles.
6. **`verify_retire_source`** — Runs in strict fail-closed order during `--apply`:
   1. Verifies destination live state: `ade-lead-of get <repo> --json` must report `verified: true`, `host == dest_host`, `server_id == dest_server_id`, and a matching destination lead ID, and destination `paseo agent inspect` must confirm every destination agent is live (`Archived: false`) with matching `ade.transferred_from`.
   2. Re-verifies source quiescence, freshness, and destination refs: re-runs `ade-tell-all-local quiet` on source (`--quiet-timeout`), recomputes every source workspace fingerprint (`HEAD` + `git for-each-ref` + `git status` + `git diff HEAD` + `git diff --cached` + copied untracked/gitignored non-cache files) and every staged Claude source transcript fingerprint (size + SHA-256) against Stages 3 and 4, and re-verifies every source git ref exists on destination with the identical object hash before retiring source. If drift is detected after Stage 5 (`rebind_labels_coord`) has already moved destination labels and coordination ownership, Stage 6 refuses retirement and instructs the operator **not** to blindly re-sync over the live destination — inspect and manually reconcile source/destination commits, worktree changes, and transcripts (or roll back/archive the destination transfer and start a fresh transfer ID) before retiring source agents. If Stage 5 has not completed yet, start a fresh transfer ID (or reset the ledger via `ade-transfer plan --write-ledger --force` and run a fresh `--apply` into a clean destination).
   3. Checks managed worktree retirement safety: if a source workspace has `source_isolation=worktree` (from manifest or source inspect) and holds excluded secret or gitignored files recorded in Stage 3, refuses retirement fail-closed unless `--allow-archive-worktree-with-excluded` is explicitly passed.
   4. Stamps source retirement labels (`ade.transferred_to=<dest_server_id>:<new_id>`, `ade.retired_to=<new_id>`, `ade.retired=1`) and archives every moved source agent (via `--retire-via-paseo-archive` using `paseo agent update` + `paseo agent archive`, persisting each labeled and archived `agent_id` incrementally so `--resume` finishes only remaining unarchived agents; or via `--retire-cmd` which must return an explicit `retired` list matching all moved source IDs; if neither is passed, fails closed if any source agent is still live or missing retirement labels), then **always** verifies readback via source `paseo agent inspect` (`Archived: true`, non-active status, and all three retirement labels present) and asserts every source `source_cwd` directory still exists after archival (unless managed worktree teardown was explicitly allowed).
   5. Verifies live bidirectional transfer proof (`ade.transferred_from`, `ade.transferred_to`, `ade.retired_to`) from live inspect readback of both daemons.
   6. Runs `ade_send_guard.py <old_id>` as a **post-condition readback** verifying exit `3` (`action: "redirect"`, matching `target` and `dest_server_id`) now that source agents are labeled and archived.

## Filesystem & Symlink Safety Scope

Local Python copy, rewrite, ledger, and transcript staging paths open directory hierarchies component-by-component from `/` using `O_NOFOLLOW | O_DIRECTORY` file descriptors (rejecting user-controlled symlinked ancestors as well as intermediate symlink targets), stream-copy source files in 64 KiB chunks after `fstat` regular-file checks, refuse TOCTOU file-to-symlink swaps or symlink-target changes mid-copy, and write atomically via `O_CREAT | O_EXCL` temp files + `fsync` + `os.replace`. On macOS (`darwin`), standard system root symlink aliases (`/tmp` -> `/private/tmp`, `/var` -> `/private/var`, `/etc` -> `/private/etc`) are canonicalized only when their exact `realpath` matches the trusted system prefix; component-by-component `O_NOFOLLOW` is still strictly enforced for every component below that prefix. In `--sync-mode rsync`, source-tree filtering, empty-destination checks (`check-dest-empty`), destination-side rewrites (`rewrite-dest`), and post-copy file hashing (`hash-files`) enforce the same Python checks, while the wire transfer itself relies on `rsync` (`-rltDz -s --delete`) and the configured SSH/transport semantics.

## Dry-Run Behavior

`ade-transfer run` defaults to `--dry-run`: it is non-mutating on source and destination workspaces, transcripts, agents, coordination roles, and remote staged manifests, while still invoking read-only or `--dry-run` checks on source and destination tools (`ade-host-parity`, `ade-tell-all-local transfer-plan`, `ade-tell-all-local quiet --dry-run`, `--import-cmd --dry-run`, and local `transfer-rebind` without `--apply`; remote `stage-manifest` and remote `transfer-rebind` over `--dest-ssh`/`--dest-cmd` are skipped during `--dry-run`). It writes local private (`0600`) ledger/plan/manifest/checkpoint artifacts under `--state-dir` on the controller host with stage status `skipped_dry_run`. When promoted to `--apply --resume <transfer-id>`, all `skipped_dry_run` stage artifacts and dry-run checkpoints are cleared before Stage 1 runs so dry-run state never leaks into `--apply`.

## Atomic Ledger & Concurrency

Ledgers live in a private `0700` state directory (configured via `--state-dir`, `ADE_TRANSFER_STATE_DIR`, or `$XDG_STATE_HOME/djbclark-ade/transfers`). Each transfer uses:

- `<ledger-path>.lock` (i.e. `<state-dir>/<transfer-id>.json.lock`, mode `0600`, `O_NOFOLLOW`, non-blocking `fcntl.flock` `LOCK_EX | LOCK_NB`) — derived directly from the resolved ledger file path and acquired **before** loading the ledger, so concurrent runs for the same ledger (including `--ledger` passed with a different `--state-dir`) fail closed immediately with exit code `3`.
- `<state-dir>/<transfer-id>.json` (`0600`, `O_NOFOLLOW`, sibling temp file + `fsync` + `os.replace`) with schema `ade-transfer-ledger-v1`:
  - Top-level fields: `schema`, `transfer_id`, `repo`, `source_host`, `dest_host`, `source_server_id`, `dest_server_id`, `source_root`, `dest_root`, `mode`, `created_at`, `updated_at`, `checkpoint`, `stages`.
  - Per-stage record (`preflight_parity` through `verify_retire_source`): `status` (`pending | in_progress | done | failed | skipped_dry_run`), `started_at`, `finished_at`, `summary`, `artifacts`, `error`.

New ledgers (`plan --write-ledger` and `run` without `--resume`) are created with `O_CREAT | O_EXCL` and refuse to overwrite an existing ledger. Pass `--force` to `plan --write-ledger` to explicitly replace an existing ledger; the prior ledger is preserved first as a timestamped `0600` backup (`<transfer-id>.json.bak.<timestamp>.<hex>`). On load, all persisted agent UUIDs are re-validated, ledger artifact paths (`manifest_path`, `checkpoint_path`) must remain directly inside `state_dir` without symlinks, and the manifest SHA-256 hash is verified against the ledger.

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

# Dry-run the controller (default mode; non-mutating checks and local ledger/manifest only)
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

# Promote the dry-run ledger to --apply via --resume (clears dry-run stage artifacts automatically;
# or pass a fresh --transfer-id without --resume for a new apply ledger)
bin/ade-transfer run --apply \
  --resume xfer-001 \
  --dest-ssh ops@host-b \
  --src-claude-dir /srv/src-claude \
  --dest-claude-dir /srv/dst-claude \
  --sync-mode rsync \
  --retire-via-paseo-archive

# Resume after a stage failure from the first non-done stage without re-running completed stages
bin/ade-transfer run --apply --resume xfer-001 --dest-ssh ops@host-b

# Run destination-side path rewrites directly from a manifest or mapping JSON
bin/ade-transfer rewrite-dest --manifest /srv/state/xfer-001.manifest.json --json

# Inspect ledger state and per-stage outcomes
bin/ade-transfer status --transfer-id xfer-001 --json
```

## Exit Codes

| Code | Meaning |
|---|---|
| `0` | Success (`plan`, `run`, `status`, `rewrite-dest`, `stage-manifest`, `stage-transcript`, `check-dest-empty`, or `hash-files` completed cleanly) |
| `1` | Stage execution or fail-closed verification error (recorded in ledger) |
| `2` | CLI usage, schema, path-traversal, symlink, or permission validation error |
| `3` | Concurrent transfer lock contention (`flock` held by another run) |
