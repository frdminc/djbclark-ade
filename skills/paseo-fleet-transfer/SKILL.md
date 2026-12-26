---
name: paseo-fleet-transfer
description: Migrate a fleet of Paseo agent chains and worktrees across hosts using copy, verified session import, and source retirement. Use for cross-host cutover, including macOS to NixOS and enrolled NATS ade-coord roles.
---

# Paseo fleet transfer

Use one controller outside the chains being moved. For automated, resumable
execution of these phases with an atomic per-stage ledger, use
`bin/ade-transfer` (contract and CLI flags in
[docs/ade-transfer.md](../../docs/ade-transfer.md)), which wraps
`ade-host-parity`, `ade-tell-all-local`, `paseo-set-model`, `ade-coord`,
`ade-lead-of`, and `ade_send_guard.py`. Keep a private ledger of
source and destination server IDs, workspace paths, HEADs, session and agent
IDs, and role owners. Copy and verify before retiring originals. Keep
destination execution fenced until the source runtimes are closed and
role ownership has transferred. Reconcile the ledger against both hosts before retrying a partial
transfer.

## Phase 1 — Provision destination parity

- Before copying or importing, run `ade-host-parity --expect-server SERVER_ID`
  on the destination as the Paseo user. Run it from the destination Paseo
  environment on macOS and pass `--claude-config-dir` for every named Claude
  profile being moved. The check confirms the Linux daemon process's PATH.
  Save its JSON privately, require exit 0, and pass the report to
  `ade-tell-all-local transfer-plan --dest-parity-report PATH`. When moving a
  subset of seats from a mixed workspace, combine with `--agents ID[,ID...]`
  (full UUIDs or unique >=8-hex prefixes checked across the full source host;
  fails closed on short, unknown, or ambiguous IDs) and/or `--live-only` (skips
  archived, closed, and `ade.retired=1` rows) so destination parity
  requirements are derived from the selected set only and dropped rows are
  recorded in `excluded` as `{agent_id, reason}`. Excluded live siblings in a
  copied workspace still trigger `active_agents_require_quiesce`, and active
  coordination roles owned by excluded members remain in
  `excluded_coordination_roles` and block `eligible_for_native_set`. A report is
  valid for 15 minutes and binds to one destination server ID. Repair any
  finding and rerun before import.
- Deploy the matching Paseo fork and plugins. On NixOS, check the
  `services.paseo` configuration and verify agent processes land in
  `agents.slice`. Install Pi and the providers used by the source chains.
- Mirror missing declarations from `sudo-secretspec export-declarations`.
  Replicate authorized nonempty values through a direct source
  `sudo-secretspec run` to destination `sudo-secretspec set` stdin pipe.
  Use an authenticated transport, argv-based subprocesses and cleaned child
  environments. Keep values out of terminal output, command arguments,
  logs and files. Verify destination declarations with `sudo-secretspec check`
  and verify the audit trail with `sudo-secretspec audit-verify`.
- In destination `~/.pi/agent/auth.json`, rewrite macOS command references to
  `!/run/current-system/sw/bin/sudo-secretspec` and preserve mode `0600`.
  Verify the destination's authorized provider auth and cache inputs.
  Use `bun install` for `catalog:` workspace dependencies such as PR Radar.
- Check the CodexBar CLI version and its adjacent
  `CodexBar_CodexBarCore.bundle`. The tested Linux x86_64 combination was
  v0.84.0 with the matching musl release bundle. v0.85.0 segfaulted while
  loading the bundle during this transfer. Compare `aiuse --live --json`
  and `paseo provider models pi --json` on both hosts for expected provider
  coverage and model prefixes. The observed fleet had 22 aiuse lines and
  18 Pi prefixes. Recompute expectations for the fleet being moved.

## Phase 2 — Classify and quiesce the source

1. Inventory agents on the explicit source daemon with `paseo agent ls -g --json`. Exclude Herald helpers
   identified by `herald.role=summarizer` or the exact title `Herald summary`.
   Use structured roles, reporting links and workspace boxes to classify
   quiet sets, active chains and closed finished workers.
2. Pause dispatch and drain active chains with the scoped
   [tell-all-local procedure](../tell-all-local/SKILL.md). Check queued
   messages and acknowledgments explicitly, including idle leads that may
   leave a queued message unprocessed. Keep pending questions, permissions
   and unconsumed work visible to the controller.
3. Before copying, verify agents are idle or closed, active file writers
   are zero, and Git state is pushed. Regenerate the inventory after the
   drain and record each selected worktree and its HEAD. Use `--agents` and/or
   `--live-only` on `transfer-plan` when excluding historical archived, closed,
   or `ade.retired=1` rows from a mixed workspace; inspect `excluded` in the
   manifest to confirm every omitted row.

## Phase 3 — Sync workspaces and rewrite paths

1. Use `rsync -rltDz --executability --no-perms` for cross-OS copies. This
   preserves symlinks and executable status without applying macOS symlink
   modes on Linux. Exclude `node_modules`, `.venv`, `venv`, `target`,
   `build`, `.dev`, `graft/.cache` and other generated build/cache
   directories. Scope `git worktree list --porcelain` to the inventory and
   relevant active roots instead of copying historical worktrees.
2. Review a copy manifest that includes untracked and ignored paths. Exclude
   local credentials, environment files with secrets, and secret-bearing
   caches. Replicate authorized secrets via Phase 1. Before copying, check
   the ownership and restrictive permissions of private destination paths,
   including existing files that `--no-perms` will leave unchanged. Stage
   transcripts and reports under owner-only directories.
3. Copy only chain-relevant `~/.local/state/agent-reports/<uuid>/` directories
   with `--max-size=5m`. Reconcile omitted files if a chain still needs
   them. Use a private destination for transcripts and reports.
4. Rewrite each destination worktree's `.git` pointer and the common
   `.git/worktrees/*/gitdir` backlink. Check hook target paths and migrate
   Bash hooks to `#!/usr/bin/env bash`. Repair transferred symlinks with
   source home prefixes, including Pi's `AGENTS.md` and repo instruction
   links. Preserve executable bits and verify Git runs with a trusted Bash
   on its PATH.
5. Compare `git rev-parse HEAD` on both hosts for every repo and worktree.
   Verify worktree registration and check for expected working changes.
   Stage Claude, Codex and Pi transcripts in the destination provider
   directories with rewritten `cwd` fields. Derive Claude's sanitized
   project slug from the destination cwd before locating its session JSONL.

## Phase 4 — Stage, fence, and import

1. On Paseo 0.18.2 or newer, verify the installed package layout. The tested
   0.18.2 fork exposes `createHostClient` at
   `@getpaseo/client/dist/node/index.js` and `waitForDaemonReady` and
   `readLocalCredentialForTarget` at
   `@getpaseo/server/dist/server/server/daemon-instance.js`. Pass an
   explicit nonempty `clientId` and verify the destination server identity.
2. Stage destination workspaces and pins. Treat `importAgent` as a runtime
   open. For an import before positive source closure, require enforceable
   destination isolation from shared resources, schedules, dispatch and
   inbound work. If neither inert registration nor isolation is available,
   defer import until the source runtime is verified closed. Keep the
   destination fenced through role transfer, mode verification, and explicit
   model verification. If an
   enrolled role needs a successor before the source can close, stop that
   role's migration until the controller can provide the required fence
   or follow the documented closed-owner recovery contract.
3. Import each chain's LEAD first,
   then workers. Stamp `ade.transferred_from=<source_server_id>:<old_id>`
   and use that provenance to resolve retries. Rebind workers' `ade.lead`
   to the imported lead UUID and retain the prior ID in `ade.previous_lead`.
4. Preserve provider-native modes on the initial open where the import API
   supports them. Verify readback and restore any missing mode while the
   destination remains fenced. Examples include Claude `bypassPermissions` and Codex
   `full-access` for sessions already configured for those modes. On an
   unpatched daemon affected by #1266, scope any temporary ade-yolo disable
   to the initial imports, restore modes, re-enable the plugin, and verify
   its status is `running` before proceeding. Check the same status on
   patched hosts.
5. After `paseo agent import` (or `importAgent`), verify each imported agent's
   explicit `model` against the Phase 2 source inventory while the destination
   remains fenced (`bin/paseo-set-model get <new_id> [--host <dest_host>]` or
   `bin/paseo-set-model list --json [--host <dest_host>]`). Because
   `paseo agent import` can leave an agent on the provider default instead of
   its prior explicit model, restore every mismatch with
   `bin/paseo-set-model set <new_id> <model> [--host <dest_host>]` (passing
   `--host <dest_host>` when running from a remote controller) and require
   exit 0 so post-set readback confirms the restored model before releasing
   the destination fence.
6. Keep finished closed workers closed. Archive any imported copies of those
   workers and include their source originals in the retirement ledger.

## Phase 5 — Transfer ownership, retire source, and activate destination

1. With `PASEO_AGENT_ID` unset for controller operations, verify source
   owners are still drained and destination execution remains fenced. For
   enrolled `controlled_pilot: true`, `resource_free: true` roles, follow
   the [NATS coordination contract](../../docs/nats-coordination.md).
   For an idle live owner, use `ade-coord role update-policy` and
   `ade-coord handoff transfer` with `bind_successor_alias: true` and the
   required `runtime.close_contract`. For a closed owner, archive it and use
   `ade-coord role recover` under the recovery contract. Use `retire: true`
   for historical roles that will stay retired. Verify the resulting owner
   and epoch before stamping `ade.coord.role=<role_id>` on the destination.
2. Stamp source agents with `ade.retired=1`,
   `ade.retired_to=<new_id>` and
   `ade.transferred_to=<dest_server_id>:<new_id>` wherever there is an
   imported counterpart. Archive the source originals, including closed
   workers with no imported copy. Verify the archive flag, closed runtime
   status and zero remaining source writers before releasing the destination
   fence. Complete any deferred import after source closure and record its
   destination ID in the retirement labels before activation. If cutover stops partway through,
   keep the destination dormant until source retirement and role ownership
   agree with the ledger.
3. Send the destination cutover prompt through argv (such as
   `subprocess.run` with a list) or stdin JSON. Never put backticks or
   interpolated prompt text inside `su -c "…"`. Use `--no-wait` for an
   idle or closed destination and queue behavior for an already running
   destination. Confirm the new lead acknowledges the cutover. Verify the
   replacement `WATCH all` coordinator and a normal destination worker
   route before declaring the fleet live.
4. Check host connectivity in each direction. During bigmac → vps-hub,
   vps-hub could register bigmac in Paseo yet still see it offline because
   bigmac's Tailscale ingress on ports 7263 and 3333 required membership in
   `ipset:paseo-mac-clients`. Treat reverse access as an independent ACL
   decision and leave policy changes to the operator.
