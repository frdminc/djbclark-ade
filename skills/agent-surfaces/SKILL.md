---
name: agent-surfaces
description: >-
  Locate and drive an agent across the two surfaces, Paseo and herdr, and know
  which to use. Use whenever a task says "in tab xyz", "the worker in pane N",
  "another agent", or needs to find, message or run a command in a session that
  is not this one. Check Paseo workspaces/agents/tabs AND herdr
  workspace/tab/pane names together; then route by harness. Not for dispatching
  new work (fan-out), tidying Paseo windows (tidy), or GUI screenshots
  (ade-paseo-gui).
---

# agent-surfaces — find and drive an agent across Paseo and herdr

"in tab xyz" is ambiguous: the name may be a Paseo workspace/window/tab or a
herdr workspace/tab. Resolve against BOTH, then pick the harness that actually
holds the session.

## Resolve the name

1. **Paseo** — `paseo workspace ls --json` (name, project), `paseo ls -a -g
   --json` (agents), `paseo agent inspect <id> --json` (status, cwd, model).
   A Paseo agent's window is its workspace; there is no separate window/tab
   field in the CLI.
2. **herdr** — `herdr workspace list`, `herdr tab list`, `herdr pane list`
   (labels and ids). A terminal agent (Claude Code) lives in a pane with an
   `agent_session.value` = its session id.
3. **Same name in both?** A "LEAD <repo>" tab in herdr and a Paseo workspace
   can share a label. Check which one holds the agent id you actually mean.

## Route by harness

- **To a Paseo agent (from a Paseo agent)**: `paseo send --json --no-wait <id> --prompt '…'`. Ask
  for `ack <your id>`; the queue is acceptance, not proof.
- **Across registered Paseo hosts**: use `~/src/djbclark-ade/bin/ade-send-registered <full-id> --prompt '…'`.
  Use the receipt's effective agent, server, and message IDs for the
  provenance-checked acknowledgement. [Registered-host messaging](../../docs/cross-harness-messaging.md#paseo-agents-on-registered-hosts)
- **To a Paseo agent (from a herdr terminal agent)**: use `xmsg to-paseo --from-herdr <id> '…'`
  (binds/reuses your own pane via `herdr-pi`/`herdr-generic` and stamps `PASEO_AGENT_ID` so the
  target receives a verified `kind="agent-message"` and can reply directly via `paseo send`), or
  if `herdr-harness` is unavailable for a Claude Code session, `xmsg to-paseo --reply-file <path>
  --reply-name <SendMessage name> <id> '…'`. Never run bare `paseo send` without `PASEO_AGENT_ID`
  or a reply route — it arrives as an anonymous `user-message` with no return address.
- **To a herdr terminal agent** (Pi, Claude Code, Codex in a pane): message it, never type
  into its pane (the herdr skill's ADE rules say the same).
  1. **Preferred (`herdr-harness` / `paseo4herdr` bridge)**: resolve or bind the live pane
     idempotently with `ID=$(xmsg herdr-bind --tab <label>)` (or `--pane` / `--terminal`), then
     message it natively with `paseo send --json --no-wait "$ID" --prompt '…'`. No new process
     is started and Pi receives prompts over its companion Unix socket.
  2. Fallback for a local Claude session without `herdr-harness`: `SendMessage` by the name
     `ListAgents` shows.
  3. Fallback from any sender without `herdr-harness`: an atomic reply file the *receiver* names
     in its own message (`xmsg to-claude <path-it-named> '…'`; never an invented
     `agent-reports/<id>/inbox/` path, which nobody reads: docs/cross-harness-messaging.md).
  Ask for the reply on both routes when using the file fallback (SendMessage and a reply file); an ack file is
  written only by the receiver. **Never `herdr agent prompt`, `send-keys` or
  `pane run` into an agent pane as a message**: the receiver sees operator
  keystrokes, and `pane run` has no blocked-dialog check, so its text would
  answer a permission card. Typing into a pane is for a pane the operator
  names, and answering a card stays the operator's call. If the session is not
  reachable by any route above, say so rather than typing.
- **Which to drive**: drive the session on its own harness (or through its `herdr-pi` / `herdr-generic`
  Paseo binding via `xmsg herdr-bind`). Do not ask Paseo to message an unbound herdr session by raw
  pane ID or ask herdr to message a Paseo agent.

## The skills

- `herdr` — control the terminal multiplexer (tabs, panes, workspaces).
- `paseo` — control Paseo (agents, workspaces, permissions).
- This skill is the thin resolver between them; it does not re-document either.
