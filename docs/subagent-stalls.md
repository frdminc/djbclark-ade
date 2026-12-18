# Stalled sub-agent detector (2026-11-22)

`bin/ade-subagent-stalls` (module `bin/ade_subagent_stalls.py`) finds Agent-tool sub-agents that died mid-run and tells the operator and the
parent. It only reports and notifies: it never resumes, restarts, archives or kills anything itself (a live idle parent is told to resume, at most once per sub-agent and never after a quota or login death: see Classes below). Zero model tokens.

## Why

Operator, 2026-11-22: "Build it in djbclark-ade instead", with fleet-watch calling it. On 2026-11-21/22 a background `adversary` sub-agent of
a parent session was killed mid-run (its last tool result was `Exit code 144`, no output, no later API request) while the parent sat idle, and
nobody noticed for about 14 hours. One `SendMessage` resumed it from its transcript and nothing was lost but the time. Who killed it is
unknown (the Paseo daemon logs had rotated); the evidence file is
`~/.local/state/agent-reports/1703aef2-a7df-47c4-89a1-9adc6102d2f5/subagent-abort-evidence-20261122.md`, whose "fix 1" is this tool. The same
day's first scan found 17 more sub-agents orphaned about 20 hours earlier, each with a tool result as its last record (for the one inspected,
`Exit code 137`), so this is not rare.

## What counts as stalled

A **stub** is an agent-report file `~/.local/state/agent-reports/<session>/<name>-report.md` whose first line is `STATUS: working` and that has
no `<report>.done` (the delivery footer, [dispatch-footer.md](dispatch-footer.md), makes every sub-agent write one first). A stub is
**stalled** when the transcript that writes it, `~/.claude/projects/<proj>/<session>/subagents/agent-<id>.jsonl`:

1. has not been written for more than `--stale-min` minutes (default 10), and
2. its last *message* record (a `user` or `assistant` record; attachments, `api-request` and the like are bookkeeping) is not a final assistant
   message of a real model (`stop_reason` `end_turn` or `stop_sequence`). Claude Code's *synthetic* assistant records (`model: "<synthetic>"`,
   also `stop_reason: stop_sequence`) are not finishes: an API-error ending ("out of usage credits", "Failed to authenticate", the common way
   to die on a tight quota) is last record kind `api_error` and is stalled at `--stale-min`; the REPL and Poll tools' inner tool calls are
   synthetic `tool_use` records and count as a pending tool call (below). A pending `tool_use` is looked for before the stop reason.

Stubs whose file is older than `--max-age-h` (default 48) are skipped, and so is a stub with a `<report>.stall-ack` file beside it: **the mute**
(`touch <report>.stall-ack` when the stall is known and will not be resumed).

**A pending tool call gets a grace period.** When the last message is an assistant `tool_use`, the tool may still be running (a 25-minute
`bgrun` test run, `wait-file --timeout 1500`), and the transcript does not grow while it does. That case waits `--tool-grace-min` (default 35,
just over the 30-minute foreground cap) or the call's own `timeout` plus 5 minutes, whichever is longer. A death while a tool runs is still
found, 35 minutes later instead of 10; a tool result as the last record (the 2026-11-22 case) is found at `--stale-min`.

## Linking a stub to its transcript (never a guess)

`agent_footer_gate.py` derives the report path from the launch (`<session>/<slug(description)>-report.md`, or a path the prompt labels), and
puts it in the prompt as the footer's delivery line. A stub is linked to a transcript when:

1. the transcript's first record (the sub-agent's prompt) names the stub's absolute path as its **own** report: the footer's
   ``deliverable to `<path>` `` line or a `Report path:` / `Report:` label (link `path`), or, with no label in the prompt, the only
   `*-report.md` path it names (link `path-mention`). A path mentioned as background next to another own report does not link, and once any
   transcript names the stub as its own report, `path-mention` links are dropped: a footerless agent told "read X-report.md" that finishes
   must not hide the writer's death; or
2. only when that prompt names no `*-report.md` path at all, the transcript is in the stub's session directory and the `description` in its
   `.meta.json` slugs (same `slug` as the hook; `tests/test_subagent_stalls.py` pins the parity) to the stub's name.

No link: the stub is reported as **unlinked** (a `paseo run` worker's stub, or a transcript that is gone). Several transcripts for one stub (a
resumed or relaunched agent): the stub is stalled only when every one of them is, and the newest is named.

## Output and exit codes

`ade-subagent-stalls [--json] [--stale-min N] [--max-age-h N] [--tool-grace-min N] [--home DIR] [--daemon-url URL] [--no-report-dir DIR] [--waits-dir DIR]`

- Plain text: `STALLED sub-agent ...` blocks for stalled sub-agents, `WAIT-DELAYED (<kind>) ...` blocks for stubs whose live `WAITING:`
  line has passed its Delayed bound (2026-12-18, [wait-kinds.md](wait-kinds.md)), `unlinked stub ...` lines, and a summary line
  (including `, <N> wait-delayed` when any delayed waits are present).
- `--json`: a single JSON list containing stall rows followed by `wait-delayed` rows (2026-12-18).
  - **Stall row:** `{report, session_id, agent_id, transcript, idle_min, parent_session, parent_paseo_agent_id, parent_live, last_record,
    link, suggested_action, class, exit_code, last_command, last_command_side_effect}`. `parent_paseo_agent_id` is the Paseo agent whose
    Claude session is the transcript's session (read from `~/.paseo/agents/*/*.json`; null when none). `suggested_action` is
    `SendMessage to <agent_id> from session <parent> to resume`, or, when the parent is a live (not archived) Paseo agent,
    `paseo send --json --no-wait --behavior queue -- <parent> "..."` (unless held by class or guard).
  - **Delayed-wait row (`state: "wait-delayed"`, 2026-12-18):** `{state, report, wait_kind, wait_what, wait_until, wait_key, first_seen,
    age_min, bound_min, bound_source, agent_id, transcript, session_id, parent_paseo_agent_id, parent_live, link}`. Check
    `row.get("state") == "wait-delayed"` to distinguish a delayed healthy wait from a dead worker (stall rows omit `state` and carry
    `class`). `wait_what` is token-scrubbed and cut to 80 characters; `link` is `"receipt"` for a `paseo run` worker joined through its
    launch receipt, `"none"` when unjoined, or the transcript link kind (`"path"`, `"session+description"`, etc.) for an Agent-tool
    sub-agent.
- Exit `0` nothing stalled and no `wait-delayed` stubs (unlinked stubs alone do not count), `1` at least one stalled sub-agent **or**
  `wait-delayed` stub (2026-12-18; inspect `state == "wait-delayed"` in `--json` or `WAIT-DELAYED` vs `STALLED` in plain text to tell a
  delayed wait from a dead worker), `2` error (bad option, `hermes-ping` missing with `--notify`).
- The resume itself is the lead's act: `SendMessage` to the sub-agent id, "resume from where you stopped" (the Agent tool's resume path;
  the footer hook's resume guard tells the same story at the next launch). A `wait-delayed` stub never gets a resume notice.

## `--notify`

For each **new** stall (state `~/.local/state/djbclark-ade/subagent-stalls/seen.json`, written atomically under a lock):

1. `hermes-ping "djbclark-ade: stalled sub-agent <agent_id> (report <path>), idle <n> min; parent <id>"`;
2. when the parent is a live Paseo agent: `paseo agent inspect --json -- <parent>`, and only when it reads `Archived: false` and
   `Status: idle`, ONE `paseo send --json --no-wait -- <parent> "<the resume instruction>"` listing all of that parent's stalled
   sub-agents (at most 10 named). The send goes through the ADE send guard shim `libexec/agent-bin/paseo` of this checkout, by absolute path
   (`--paseo-guard`; the shim finds the real paseo through `ADE_REAL_PASEO`, set to `--paseo`), so a handed-off parent is redirected to its
   successor and an archived one refused (docs/archived-send-guard.md). A busy parent is never sent to (a sourceless send to a running agent
   interrupts its turn) and an archived one never woken; the send is retried on the next run until it goes through. Between the inspect and the
   send a parent can start a turn and be interrupted: the window is a few milliseconds and cannot be closed from outside.
   Before sending, the tool asks the guard in-process (`ade_send_guard.guard`, with `PASEO_AGENT_ID`, `ADE_ALLOW_ARCHIVED_SEND` and
   `ADE_ALLOW_REPLACED_SEND` removed from its environment and from the shim's): a parent that was handed off (completed or acknowledged
   handoff) gets **no send**, because the shim would redirect it to a successor nobody checked for idleness and the resume needs the
   predecessor's own session; the hermes ping then says "parent was handed off to X". A refusal also sends nothing. Either is decided once
   and not retried every run. The shim stays the backstop. `paseo agent inspect` and in-process send-guard probes are capped at
   `--max-inspects` (default 40) per run, and none follow the first timeout or unreachable-Paseo failure of a run (including a
   timed-out or failed in-process guard inspect); when the cap or unreachable stop cuts a run short, `seen.json` records a
   `send_cursor` so the next run resumes from the first waiting parent instead of starving later parents.
   A stub is linked to its transcript through the prompt's own footer delivery line, its own `Report:` label, a label in an owned
   `*-brief.md` (`Your brief ...` / `Brief:`), a label in a `*-brief.md` merely mentioned as input or a bare path mention, or the
   description slug, and only the strongest kind present counts, so a finished reviewer that merely lists the writer's report as
   `Report:` context or mentions the writer's `*-brief.md` does not hide the dead writer (64 KiB read per brief under the reports
   directory, at most 3 briefs).

Each action repeats for the same stall at most once per `--repeat-h` (default 6) and at most `--max-notices` times in all (default 2: the first
announcement and one repeat, then silence). A failed ping or send is not recorded, so it is retried. A stall that is no longer stalled is
dropped from the state, so a recurrence pings as new. `--max-pings` (default 5) caps hermes pings per run AND parent sends per run, repeats
included, so a mass orphaning drains over several runs, both at first and at the repeat; a stall without a slot keeps waiting;
`--dry-run` prints what would be sent and writes nothing; **`--baseline`** records every stall found now as known and announces nothing, for
the run that switches the watcher on (otherwise the first run pings every orphan of the last 48 hours). Both tools are called by the absolute paths `~/.local/bin/hermes-ping` and `~/.local/bin/paseo` (override: `--hermes-ping`, `--paseo`); nothing looks at PATH (the guard shim gets a fixed one, `/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin`, for its python3). When `--paseo` is omitted and `ADE_PASEO_TRANSPORT` is not `cli`, parent-idle inspects and in-process send-guard probes talk directly to Paseo's loopback daemon API via `bin/ade_paseo_client.py` (override target with `--daemon-url` or `ADE_PASEO_URL`), avoiding `paseo` CLI subprocesses; `--paseo` still selects the CLI binary path (used both for explicit CLI mode and for the actual `paseo send`). `suggested_action` is a shell-quoted command (`shlex.join`).

## Classes and the gated resume notice (2026-12-05)

Operator ruling on [issue 1297](https://github.com/djbclark/djbclark-ade/issues/1297) finding 4, after a consult: classify every stall,
and let the class decide whether the parent is told to resume. The tool still resumes nothing itself; the parent, told, does. The idea
comes from the AutoCraft pipeline's outcome rules (a first stop without progress continues once; the next one is a failure), described in
our own words.

| Class (`class` in `--json`) | Read from | Ping | Resume notice to the parent |
|---|---|---|---|
| `progress-stop` | any other stall: a tool result, an unfinished assistant turn, a pending call past its grace | yes | once per agent id |
| `infra-kill` | the last tool result starts `Exit code 137` or `Exit code 144` (a killed process) | yes, with the exit code | once per agent id, naming the kill |
| `api-error-quota` | Claude Code's synthetic API-error ending (credits, quota, login) | yes, "do not resume it until that is fixed" | never |
| `work-failure` | the agent stalled again after its resume notice (its transcript was written after the notice) | yes, "stopped again" | never |

- **Once per agent id.** A sent notice is recorded under `resumed` in `seen.json` (agent id, time, the transcript's mtime then) and is kept
  14 days, even after the stall clears, so a die-resume-die loop cannot repeat the notice. The hermes ping still repeats per `--repeat-h`
  and `--max-notices`; only the parent send is once. A change of class on the same stall entry (an agent that was resumed and stopped
  again before any scan saw it healthy) is a new episode: its ping goes out at once with a fresh `--repeat-h`/`--max-notices` budget.
- **Held notices.** Also no notice: a stub linked only by a bare path mention (`path-mention`), and every stall under `--no-resume-send`
  (the off switch; pings continue).
- **Check before resuming.** Every notice tells the parent to check `git status` and the report stub before the sub-agent repeats any
  command that pushes, posts or sends. When the last Bash command matches a side-effect pattern (`git push`, a `gh` write, `gh api` with a
  write method or fields, `paseo send`/`run`/`agent archive`, `sudo`, `curl` with a write method), the notice also names which pattern
  it matched (judged on the command's whole text, every line, with backslash-continued lines joined into one), as a fixed label ("git push", "a gh write", ...), never the command's own text: that text is model-written and can carry
  what an untrusted PR or page put in the sub-agent's context, and the parent treats this notice as a peer request (Cursor security
  review, PR 1307). `--json` shows the command on one line, cut to 160 characters, as `last_command`, with `last_command_side_effect`, for a person who looks.
- **Audit.** Each decision is one JSONL line in `~/.local/state/djbclark-ade/subagent-stalls/stall-audit.jsonl` (mode 0600): time,
  agent id, report path, class, parent, action (`pinged`, `ping-failed`, `resume-sent`, `resume-send-failed`, `resume-held`) and a short
  detail. No transcript text goes there. A held reason is logged once, not every run. It is the stall-frequency source the planned
  `bin/ade-selfeval` will read.
- **Not verified on real transcripts yet:** the exit-code text is read as Claude Code's Bash tool writes a failure ("Exit code N" first);
  the tests use that shape. If a real kill shows a different shape, it stays `progress-stop`, which still gets the one notice.

## Wait-kinds (`WAITING:`) support (2026-12-18)

Per [wait-kinds.md](wait-kinds.md) migration step 2 (issue #1554), `bin/ade_subagent_stalls.py` reads an optional
`WAITING: <kind> <what> [until <UTC ISO-8601, Z>]` line on lines 1–5 of a live `STATUS: working` stub (no `.done`, not ending in
`DONE`):

- **Bounds and state:** bounds come from `~/.local/state/djbclark-ade/waits/bounds.json` (override `--waits-dir`), falling back to the
  seeds in [wait-kinds.md](wait-kinds.md) when missing, unreadable, or re-seeded. Active wait start times, delivery state, and terminal
  tombstones (retained until the report's `WAITING:` line changes or ends so an unchanged dead `tool` wait cannot restart its lifecycle)
  live under `waits` in `seen.json`. A tombstone is kept only when the wait ended by itself or a sub-agent's `tool`/`backoff` wait
  died or was cancelled; a transient end of a `paseo run` worker (`closed`, `errored`, archived then unarchived, `lost`) leaves none, so
  the standing line re-arms (2026-12-18). Saved entries that lack the fields the notify pass reads are dropped on load.
- **Which kinds apply to an Agent-tool sub-agent (2026-12-18):** only `tool` and `backoff`, and only while a tool call is pending.
  Any other kind on a linked sub-agent's stub is ignored (today's rule), so it never masks a sub-agent that died mid tool call.
  `ade-tidy` reads `WAITING: lead`/`operator` from the newest report of a slice, with bounds from `ADE_WAITS_DIR` (default the
  same waits directory).
- **Delayed notices (`--notify`):** a wait past its bound is reported as `wait-delayed` (never as a stall and never sent a resume
  notice). Its informational notice goes through `ade_no_report.make_sender` (not the stall resume route) to the Paseo parent (for
  Agent-tool sub-agents with a pending tool call) or the launch-receipt lead (`~/.local/state/djbclark-ade/no-report/receipts/<agent>.json`,
  override `--no-report-dir`, for `paseo run` workers). No receiver, a guard `refused`, an `unknown` send outcome (persisted before
  attempting fallback so Paseo is never retried even if `hermes-ping` fails or hits `--max-pings`), or a `later` hold past
  `min(bound, 1 h)` falls back to `hermes-ping`; an `operator` wait sends at most one `hermes-ping` in the `crossed` sweep.
- **Event log:** `--notify` appends `crossed`, `sent` (with `route`: `"paseo"` or `"hermes-ping"`), and `ended` (`self`, `death`,
  `cancelled`, or `lost`) records to `<waits-dir>/waits.jsonl` (mode `0600`, never recording `<what>` text).
- **Backward compatibility:** a stub with no `WAITING:` line (or an invalid one) is judged identically to before.

## Scheduling

On macOS, [`bin/ade-agent-sweep`](../bin/ade-agent-sweep) runs `ade-subagent-stalls --notify`
as its third step through [`com.djbclark.ade-agent-sweep.plist`](../launchd/com.djbclark.ade-agent-sweep.plist).
See the [macOS cutover](scheduling.md#macos-cutover) for installation. If the deployed
`fleet-watch` still calls `ade-subagent-stalls --notify`, remove that call through the
separate ops rollout before enabling the sweep. Both entry points use the same notification
ledger. To record already-known stalls and active waits without sending notices at cutover, optionally run:

```sh
~/src/djbclark-ade/bin/ade-subagent-stalls --notify --baseline
```

A normal notification scan can exit 1 when stalls or `wait-delayed` stubs exist. The sweep records that status and the
scanner's output in its launchd logs, and (2026-12-18) counts a non-zero exit as a failed step: a healthy late `operator` wait
makes `ade-agent-sweep` report a failed step on every 5-minute run until the wait ends, as a stalled sub-agent already did (the
notice itself goes out once). The scan reads the 48-hour window of stubs and the matching
transcripts. A run took 5 to 8 seconds on 2026-11-22 with 30 working stubs in the window.

## Limits

- Detection is by silence: a sub-agent that is alive but blocked for more than the threshold in a non-tool wait (a very long single model
  response) reads as stalled. The ping says "idle <n> min"; the resume `SendMessage` to a live agent is harmless but unneeded.
- Without a live `WAITING:` line, only Agent-tool sub-agents are linked and a `paseo run` worker's stub is "unlinked" (those have their
  own tooling: `ade-tidy`, `bin/deadline`). With a live `WAITING:` line, a `paseo run` worker joins its launch receipt (`link: "receipt"`,
  2026-12-18).
- A parent that is a Claude session outside Paseo has no `parent_paseo_agent_id`: only the hermes-ping goes out.
- It does not say who or what killed the sub-agent. The evidence file's fix 2 (a durable log of agent process exits, interrupts and cancels)
  is separate and not built here.
