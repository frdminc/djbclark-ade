---
name: loose-all
description: >-
  Run /loose directly across eligible idle agents, including dispatched workers.
  Staggers sends per connected Paseo box and audits timeline coverage.
---

# loose-all — fleet-wide `/loose` across idle agents

Contact eligible idle agents directly (operator ruling, 2026-12-08). This
includes lead and interactive tabs and real dispatched workers on every online
connected Paseo box. Dann runs its own sweep. Use `--local-only` for this box,
or `--non-worker` when the operator asks for that narrower sweep.

## Procedure

1. **Check quota, host headroom, and preview targets.**
   Verify local headroom (`~/src/djbclark-ade/bin/load-watch admit --json` or `ade-fleet status --json`) and preview eligibility and exact-pool quota with the same merged readings as the router:
   ```bash
   ~/src/djbclark-ade/bin/ade-tell-all-local idle --codex-plan-mode --max-running 4 --jitter 3 --dry-run --json \
     --message '/loose
   Follow ~/src/djbclark-ade/skills/loose/SKILL.md for this session.'
   ```
   Review `plan`, `quota_checks`, `closed_depleted`, `skipped`, and `unavailable_hosts`.
   `--include-collected --dry-run` previews exact `quota_checks` and `planned_model`
   for collected `closed` tabs in live workspaces too.
   A planned model is a preview. The live sweep checks quota and confirmed-failure
   latches again. Closed sessions with confirmed depletion are listed separately.

2. **Direct idle sweep.**
   Launch once in the background (`run_in_background: true`,
   `NotificationTimeoutSeconds: 660`):
   ```bash
   ~/src/djbclark-ade/bin/ade-tell-all-local idle --codex-plan-mode --max-running 4 --jitter 3 --json \
     --message '/loose
   Follow ~/src/djbclark-ade/skills/loose/SKILL.md for this session.'
   ```
   - Each box has its own stagger (`--delay 10` seconds by default, plus optional
     randomized `--jitter SECS` in `[0, SECS]` before the first send on each box
     and on top of `--delay` between subsequent sends to avoid synchronized
     provider bursts). The sweep rechecks eligibility before each send. Reports
     identify each box by its registered server ID and show unavailable boxes.
   - The sweep checks the model's exact account or quota family before each
     `/loose`. A depleted Pi session can switch in place to an accepted,
     in-scope model with fresh headroom. It verifies the new model before
     sending. If the switched turn reports a confirmed cap, the sweep latches
     the pool and tries at most one fallback.
   - The coordinator's merged quota applies to the same account on every box.
     Missing or stale readings hold remote Pi sends. Confirmed failure latches
     from the coordinator, the target, and fleet coordination exclude a Pi pool.
     Without fleet coordination, the sweep needs an authenticated read of the
     target's local latches before it can send to a remote Pi session.
   - Remote inventory, checks, and queued delivery always use the local daemon's
     authenticated registered Paseo route (no CLI `--server` flag needed;
     requires a local `PASEO_AGENT_ID` for sender attribution). For send-guard
     checks only, `ade_send_guard` falls back to raw `Fleet.get` inspection over
     that registered route when the Paseo CLI lacks `--server`. A remote Pi
     switch verifies the direct endpoint and reads the model back on that host
     before queuing the audit. Unavailable authentication or readback holds the
     send.
   - Pass `--include-collected` to also sweep unarchived agents Paseo unloaded
     after an idle hour (`status == "closed"` with a live workspace; archived
     workspaces stay skipped), resuming them on delivery. Pass `--max-running N`
     to cap concurrent in-flight sweep sends per box (holding remaining targets
     until running/settling sends free a slot).
   - Native sessions with unverified readings or positive quota below their
     dispatch floor receive the audit unchanged. Depleted native sessions
     are listed with the [rung 1 or self-handoff path](../../docs/quota-recovery.md).
     Use `--no-quota-switch` to explicitly bypass quota checks and switching.
   - `--codex-plan-mode` leaves the leading slash invocation for eligible
     non-worker Codex tabs so a daemon-side Plan Mode plugin can own the turn.
     Hosts without the prompt hook receive the sweep in their current mode.
     `plan_mode: "plugin-requested"` records that the slash invocation was sent.
     If a previous sweep left a tab
     stuck, run `ade-tell-all-local reset-plan-mode <UUID>` on its box once it is
     idle with no pending permissions or cards.
   - Coverage uses exact timeline ACKs, including from workers that later
     self-archive. Recipients put the ACK in their final response.
   - On exit `2` (pending targets after Report 3/3), continue monitoring without
     re-sending already-notified agents by passing `--max-reports 1 --resume`
     with the same flags and `--message` (see [tell-all-local](../tell-all-local/SKILL.md)).
   - Always include `Follow ~/src/djbclark-ade/skills/loose/SKILL.md` in
     `--message` because peer `<agent-message>` envelopes do not auto-expand
     `/loose` on every provider.

3. **Post-sweep coverage audit.**
   After the direct pass, audit eligible sessions across:
   - The sweep report across all boxes (`hosts`, `skipped` and
     `unavailable_hosts`). Verify missing ACKs in the agent's own timeline.
     Discovery uses `paseo host ls --json`. Leave closed tabs closed.
   - `herdr pane list` (read-only; never type into `herdr` panes,
     [skills/agent-surfaces/SKILL.md](../agent-surfaces/SKILL.md)).

   For any eligible `idle` Paseo agent still missed (e.g.,
   became idle during the sweep), use the same mode and eligibility checks,
   then rerun the quota-aware sweep with coverage from the previous report. For a `herdr` terminal agent without a Paseo bridge, use
   the documented `skills/agent-surfaces/SKILL.md` fallback routes
   (`SendMessage` or a receiver-named reply file — do not require a Paseo
   timeline ACK), and explicitly report any unreachable agent.

4. **Archive finished/unneeded workers and empty non-LEAD workspaces.**
   Check for finished/unneeded workers and any resulting empty non-LEAD
   workspaces and archive them strictly under
   [skills/tidy/SKILL.md](../tidy/SKILL.md) §G safety preconditions (verify
   completed/handled work, zero running agents, zero pending cards, zero open
   terminals, zero active worktree claims in `ade_claims.py`, and for
   `isolation=worktree` verify merged/clean branch with no local-only edits;
   never archive LEAD windows, running/paid work, or standing watchers).

   A standalone worker can request agent-only cleanup under `loose` Rule 4.
   If its owning lead still needs it, use `bin/ade-revive <WORKER_UUID> --message TEXT`
   or a direct queued `paseo send` to resume the existing session. Recheck its
   workspace and claim before re-tasking. Report full Paseo designations for archived
   items and any remaining pending, skipped, or errored sessions.
