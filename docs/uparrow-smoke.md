# uparrow-smoke: the per-host "never press up-arrow" gate (2026-12-18)

`bin/ade-uparrow-smoke` (wrapper) + `bin/ade_uparrow_smoke.py` (module) + `bin/ade_send_origin.py` (shared helper).

Operator ruling 2026-12-18: *"We need to make sure that the djbclark-ade and the next paseo fork release fully fix the up arrow issue. I want
to never have to manually hit an up arrow."* In `/steps` the operator picked "everything auto-drains": even their own queued typed text goes in
once the agent is idle after a Stop. A Stop halts only the current turn. The daemon half is `frdminc/paseo` Fork 15 (`#35` `--origin`, `#33`,
`#34`, `#36`, `#37`, `#38`, and the removal of the human-item Stop-hold). This repo owns two things: ADE's own senders mark their sends so they are
never mistaken for a human prompt, and a per-host test proves the whole chain without a GUI action. Nothing is "live" on a host until this
tool exits 0 there.

## I. The CLI

```
ade-uparrow-smoke run --host NAME [--peer-host URL --self-url URL] [--quick] [--json]
                      [--provider claude/haiku] [--mode M] [--class1-wait 120] [--class3-wait S] [--idle-wait 60] [--poll 3]
                      [--sender AGENT-UUID] [--paseo BIN] [--out FILE]
```

| Exit | Meaning |
|---|---|
| 0 | case `c` ran and every case that ran was delivered with no click, and the final `ade-queue-age` scan shows 0 `held-idle` and 0 `stuck-idle` |
| 1 | case `c` was skipped, a case was not delivered, a case failed to set up, or the scan found a `held-idle` or `stuck-idle` item |
| 2 | usage error (nothing started) |
| 3 | fail closed: the daemon is unreadable (`paseo daemon status --json`) or the scratch agent could not start |

`held-closed`, `held-error`, `held-initializing` and `held-other` are not counted. A closed or errored agent is not an up-arrow failure ([queue-age.md](queue-age.md)).

`--host local` (or this machine's name) uses the local daemon; any other value is a daemon URL passed as `paseo --host`. `--quick` skips case `e`
(600 s). `--class3-wait S` shortens case `e` through the fork's `--max-queue-wait`. Run it in the background with a long timeout: a full run is
about 15 minutes, `--quick` about 6.

**It sends only to its own scratch agents.** It starts a throwaway agent (default `claude/haiku`, the cheapest tier, label `ade.kind=smoke`,
a unique scratch directory under `~/.local/state/djbclark-ade/uparrow-smoke/` and a `--new-workspace local` workspace, found again by that directory when the run output carries no workspace id), and a second scratch agent as the peer sender when
neither `--sender` nor `$PASEO_AGENT_ID` names one. A `finally` block always archives the agents and their workspaces (falling back to `agent stop`
then `archive --force`, then `workspace archive`) and removes the scratch directory, even when a case fails or the tool is interrupted. It never
restarts a daemon and never touches another agent's queue; the final `ade-queue-age` scan is read-only and host-wide, so a stranded item of
another agent also fails the gate (that is the point: nobody should need to click).

## II. Cases

| Id | Kind | What it proves | Expected on fork 13 (`vps-hub` baseline) |
|---|---|---|---|
| `a` | `peer_idle` | a peer message to an idle agent drains by itself (`idle_drain`) | pass |
| `b` | `peer_long_class1` | a Class 1 peer message during a long turn (many separate `sleep 20` tool calls, so tool boundaries exist) soft-steers at about 120 s (`soft_steer`) | pass |
| `c` | `sourceless_after_stop` | a send with no `PASEO_AGENT_ID` (a script or launchd job), marked through `ade_send_origin`, queued during a long turn that is then Stopped, drains once the agent is idle | **skip** (system origin unavailable, exit 1) |
| `d` | `human_after_stop` | a human-source prompt (no origin at all) queued during a long turn that is then Stopped drains once idle: the operator's "everything auto-drains" | **fail** (held until the GUI click) |
| `e` | `peer_long_class3` | a Class 3 peer item during a long turn soft-steers at about 600 s (skipped by `--quick`) | fail (queue-only) |
| `f` | `cross_host` | a cross-host peer item, sent with an explicit `--delivery-class 1`, is promoted (needs `--peer-host` and `--self-url`; skipped otherwise; not verifiable until a Fork 15 pair exists) | fail (queue-only) |

Cases `c` and `d` queue the item **while a long turn runs and then Stop it** (`paseo agent stop`): that is the moment a fork 13 daemon holds
a human-source item for the GUI up-arrow (an item sent to an agent that is already idle just starts a turn and would prove nothing; the first
draft of this tool did that and wrongly passed on fork 13). A case that cannot set that up is reported `delivered: false` with the reason in
`detail`, never silently passed.

**Delivered** means the case's nonce is in the agent's timeline (`paseo logs`) and no `paseo agent queue` item still carries it. Cases `b`,
`e` and `f` (the promotion cases) also need **`promoted: true`**: the item reached the long turn while it was still running, shown by the turn
carrying on after the item (a further `sleep` tool call, or the turn's own `long-done <marker>` assistant reply, later in the timeline than the
item; the prompt quotes `long-done`, so only an assistant message counts). The look-out time is 80 s after delivery (`CONTINUE_S`). The **mechanism** is `soft_steer`
(the agent `canSteer`) or `doorbell` only for a promoted item; an item that arrived after the long turn had ended (the model batched the sleeps,
gave up, hit a tool error) is an `idle_drain`, the case fails with "no promotion shown" (`promoted: false`, `delivered: true`), and so does a long
turn that never ran as designed; an undelivered item is `none`. This keeps a host without Class 3 or cross-host promotion from passing `e`/`f`
by a plain idle drain.

## III. Receipt

Written atomically with mode 0600 to `~/.local/state/djbclark-ade/uparrow-smoke/receipt-<host>-<run>.json` (or `--out`); `--json` also prints it.

```
{"schema": "ade.uparrow-smoke.receipt/v1", "run_id", "host", "provider", "quick", "started_at", "finished_at", "duration_s",
 "daemon": {"daemonVersion", "forkBuild", "serverId", "hostname", "queueReadinessApi", "systemMessageOrigin"},
 "cases": [{"id", "kind", "nonce", "sent_at", "delivered_at", "delivered": true|false|null, "mechanism", "promoted" (b/e/f only), "wait_s", "detail",
            "skipped", "receipt": {"status", "extra"}}],
 "failed": ["c", "d"], "queue_age": {"ok", "held_idle", "stuck_idle", "findings", "scratch_held_or_stuck", "agents"},
 "cleanup": [{"role", "agent", "workspace", "scratch_dir", "agent_archived", "workspace_archived"}],
 "result": "pass" | "fail" | "error", "exit": 0|1|3, "error": "..."}
```

`delivered: null` with `skipped: true` is a case that was not asked for (`--quick`, no `--peer-host`); it never counts as a pass or a failure.
A rollout gate should require `exit == 0`, `daemon.systemMessageOrigin == true`, and (for a release that claims cross-host) case `f` delivered.

## IV. The `--origin` helper

`bin/ade_send_origin.py` decides whether a send may be marked as a non-human `system` origin. Fork 15's `paseo send --origin LABEL`
(`PASEO_SEND_ORIGIN`) queues the item, never Stop-holds it, drains it on idle and does not un-archive its target. The helper:

- **Client compatibility:** `[messaging].system_origin_hosts` in `config/ade.toml` is empty by default. Add the target's exact
  `--host` or `PASEO_HOST` selector, or the machine's short lowercase hostname for a local send. Each entry must identify exactly
  one host. Loopback addresses, local aliases, empty entries, and wildcards disable the allowlist. Enable a host only after
  every client that connects to its daemon (desktop, mobile, and web) runs a build whose validator accepts
  `sender.kind="system"`. Verify those clients before any Fork 15 rollout that can emit system items.
  An older client can reject
  both `agent.queue.sync.response` and `agent.queue.update` and hide the queue. ADE leaves registry-routed `--server` sends
  unmarked automatically because those sends can target a different daemon.
  The allowlist gates ADE's injection of an origin. The shared helper preserves an origin already supplied
  by its caller. The ADE shim separately strips caller-supplied origins on unapproved sends that pass through it.
  Explicit producers that send directly to Paseo must remain disabled until client compatibility is verified.
  `ADE_SEND_ORIGIN_OFF=1` disables ADE's injection.
- **Feature detection without `--help`** (home rule 6): `paseo [--host H] daemon status --json` must report `features.systemMessageOrigin: true`.
  The verdict is memoised per process and cached on disk (`$ADE_STATE_DIR/send-origin/capability.json`, 0600, atomic; 60 s for either verdict, in memory too; keyed by the paseo binary, host and
  `PASEO_HOME`/`PASEO_HOST`), because the probe takes about 4 s. The host is read from `--host` / `--host=URL` anywhere in the send argv.
- **Silent fallback:** on an unapproved host, an older daemon, an unreadable status, a bad label or any error it returns the environment unchanged, so the send goes
  out exactly as before; the helper itself never raises. One residual risk is stated, not hidden: the Fork 15 CLI **errors** when a marked send
  reaches a daemon without the feature (for example a rollback to Fork 13 inside the 60 s cache window). The `paseo` shim catches that one error
  (the fork's full message "Update the Paseo host to send messages with a system origin"), clears the cache and sends again unmarked; the other senders rely on the short TTL, and a rollback procedure
  (`skills/rollout`) runs `bin/ade_send_origin.py clear`. `ADE_SEND_ORIGIN_OFF=1` turns the helper off (the test suite sets it).
- **Environment, not a flag:** it sets `PASEO_SEND_ORIGIN=<label>`. The fork CLI uses it only when `PASEO_AGENT_ID` is unset, so a tool run by an
  agent keeps that agent as the sender and an old CLI ignores the variable; with `PASEO_AGENT_ID` set the helper returns at once without probing.
  The shim preserves caller-supplied origins for approved hosts and drops them with a stderr notice for unapproved hosts.
- **Labels** are `ade:<tool>` (`^[a-z0-9][a-z0-9:._-]{0,47}$`).
- **Shim fallback:** `libexec/agent-bin/paseo` (via `bin/ade-paseo-guard`) adds `ade:cli` to any send that has no agent id and no origin, so a
  sender this repo does not own (a Hermes-side script, a hand-written loop) is covered on approved hosts with the shim on `PATH`
  and daemon support. Until the host is listed, a sourceless send queued before a Stop stays held for the GUI up-arrow,
  and `ade-queue-age` reports it as `held-idle`. The shim skips the origin when
  the guard decision is a resume of an archived agent (`ade.lead` launcher resume, or `ADE_ALLOW_ARCHIVED_SEND`): a system origin never
  un-archives, so such a send stays a human-style send.
  A marked send runs as a child process (so the one refusal can be retried): signals to the shim go on to the child, a child killed by a
  signal exits `128 + signal`, and stderr streams through. A send that already carries `PASEO_SEND_ORIGIN` gets the same retry; an archived
  resume drops a preset one; a `--prompt-file` that is not a regular file (`/dev/stdin`, `<(...)`) is never marked by the shim, since a retry could not
  re-read it (a preset origin still applies, with no retry).
- CLI: `ade_send_origin.py value LABEL [--host H]` prints the label only when supported (for shell callers); `status [--host H]` prints JSON.

Senders migrated (each passes `env=origin_env_for_argv("ade:<tool>", argv, env)` or the bash equivalent): `ade-revive` (`ade:revive`),
`ade_subagent_stalls` (`ade:subagent-stalls`), `ade-net-resume` (`ade:net-resume`), `ade_cloud_intake` (`ade:cloud-intake`), `ade_lead_of`
(`ade:lead-of`), `completion-notice` (`ade:completion-notice`), `deadline` (`ade:deadline`), `fable-wait` (`ade:fable-wait`), `ade-progress`
(`ade:progress`), `load-watch` (`ade:load-watch`), `ade-gh-ro-app-setup` (`ade:gh-ro-app-setup`), `ade-operator-run` (`ade:operator-run`),
`ade-unstick-ask` (`ade:unstick-ask`), `ade_coord_wake` (`ade:coord-wake`), `xmsg` (`ade:xmsg`), `ade_tell_all_local` (`ade:tell-all-local`),
`ade_queue_age` (`ade:queue-age`), `ade-supervisor-scan` (`ade:supervisor-scan`).

Not migrated, on purpose: `ade_request_archive`, `ade-send-registered`, `ade_doorbell`, `ade-tidy` (they send as an agent: `PASEO_AGENT_ID` is
set, so they are peer messages already); `ade-cloud-relay` (GitHub comments, not a Paseo send); `ade_paseo_client.send_agent_prompt` (MCP, no caller);
`hermes-ping` and `hermes send` live in `site-private-djbclark`, outside this repo (order 11): **proposal** for that repo, export
`PASEO_SEND_ORIGIN=$(python3 ~/src/djbclark-ade/bin/ade_send_origin.py value hermes:ping)` before its `paseo send`, or rely on the shim fallback.

## V. Fork 13 baseline and expectations

Run against `vps-hub` (fork 13, no `systemMessageOrigin`) before Fork 15: cases `a` and `b` pass, `c` is skipped, `d` fails (held), and `e` and `f` are expected
to fail or be skipped. The final scan shows the held item as `held-idle`. On Fork 15, case `c` is also skipped if the client
compatibility gate is off. A skipped `c` exits 1 even if all other cases pass. The same command must exit 0 on a Fork 15 host
with the client compatibility gate enabled. The recorded baseline of the first run is in the PR that added this tool.

**What changes for a marked send on Fork 15 (read before rollout).** (1) *Default behaviour:* an origin send queues, where a human-style send
defaults to `interrupt`; senders that passed no `--behavior` (`ade-operator-run`, `ade_cloud_intake`, any sourceless shim send) stop interrupting.
That is the intent of the ruling; pass `--behavior interrupt` explicitly where an interrupt was the point. (2) *Framing:* the agent receives
`<paseo-system version="1" kind="system" source-label="ade:<tool>" message-id=...>` instead of plain user text. It is trusted like the operator's own scripts
(AGENTS.md Trust section, [peer-trust.md](peer-trust.md)); `claude/hooks/peer_trust_gate.py` adds no "verified peer" note for it, because the block carries no
sender agent id and expects no `paseo send` reply. (3) *Archived targets:* never un-archived by a marked send, see the shim bullet above.

Case `f` is best-effort and **unverified**: it sends from the local CLI to the local daemon over `--host <self-url>` with a borrowed agent id, and starts
the peer's scratch agent with a local scratch path as `--cwd`, so a real two-daemon pair has to prove it; until then treat a `skipped` or failed case `f`
as "cross-host promotion not shown", never as a pass.

Related: [messaging-architecture.md](messaging-architecture.md) (classes, promotion), [queue-age.md](queue-age.md) (the `held-idle` alert),
[peer-trust.md](peer-trust.md).
