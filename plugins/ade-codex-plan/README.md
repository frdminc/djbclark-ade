# ade-codex-plan — automatic Codex Plan Mode for `/loose` and `/steps`

Paseo plugin (client + server) that puts Codex agents into Plan Mode (`plan_mode: true`) before `/loose` and `/steps` start so Codex's `request_user_input` picklist cards work, then toggles `plan_mode` back off once questions are complete and Codex is ready to begin implementation.

## How it works

1. **Enter Plan Mode before the turn starts:**
   - **UI composer (`index.client.ts`):** registers `/loose` and `/steps` via `client.addSlashCommand`. On Codex agents not already in `plan_mode`, calls `setOptions({ plan_mode: true })`, marks `ade-codex-plan.active` in agent metadata (and `ade-codex-plan.pendingTurn` when queued behind an active turn), and forwards the slash command. Non-Codex agents pass through untouched.
   - **Daemon-wide (`index.server.ts`, `agent.prompt.before`):** when the host Paseo daemon supports `agent.prompt.before`, intercepts `/loose` and `/steps` across UI (including attachments), CLI `paseo send`, `ade-tell-all-local`, MCP `send_agent_prompt`, and peer sends. Degrades cleanly on Paseo builds without `agent.prompt.before`.
2. **Exit Plan Mode when questions are complete:**
   - **Explicit handoff (`ade_codex_exit_plan_mode` tool):** injected on interactive Codex opens (`agent.open.before`; strict-host safe, `tools` only). Refuses unless `ade-codex-plan.active` is set (never exiting manual Plan Mode), `pendingTurn` is cleared, and zero pending `question` or `plan` permissions remain. When Codex finishes `/steps` questions and is ready to implement, calling `ade_codex_exit_plan_mode` sets `plan_mode: false` for the next turn and (by default) triggers a one-shot continuation prompt on `agent.turn.after` so implementation starts immediately in normal mode.
   - If the next turn needs a recap, pass a few action bullets in `summary` (at most 1,200 UTF-16 code units). Omit `summary` if the conversation already records the next steps.
   - **Turn-end safety net (`agent.turn.after`):** if the plugin auto-enabled `plan_mode` (never touching manually toggled Plan Mode) and a turn completes with zero pending `question` or `plan` permissions, `plan_mode` is toggled back off automatically.

## Install & test

```sh
node --test plugins/ade-codex-plan/client/commands.test.mjs plugins/ade-codex-plan/server/codex-plan-lib.test.mjs
paseo plugin install /Users/djbclark/src/djbclark-ade/plugins/ade-codex-plan
```
