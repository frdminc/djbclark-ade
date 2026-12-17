# queue-age: read-only observer of Paseo agent message queues (2026-12-17)

`bin/ade-queue-age` (wrapper) + `bin/ade_queue_age.py` (module). This is the "`WATCH all` queue-age observer" of Plan C in
[agent-operations-roadmap.md](agent-operations-roadmap.md) and step 3 of the "Implementation order" in
[messaging-architecture.md](messaging-architecture.md). It reads each agent's queue and reports queued messages that sit too long. It is the
detector half of the 2026-12-08 stall class; the daemon fixes (passive idle drain, `max_queue_wait` soft steer) belong to the Paseo fork.

```
ade-queue-age [--json] [--host H ...] [--no-local] [--notify [--dry-run]] [--grace 60] [--stuck-after 120]
              [--budget-class0 30] [--budget-class1 120] [--budget-class2 300] [--budget-other 1800]
              [--timeout 20] [--workers 4] [--state-file F] [--paseo BIN] [--paseo-guard BIN] [--load-watch BIN] [--hermes-ping BIN]
```

## I. Observe-only, on purpose

It **never** promotes, resends, steers, interrupts, cancels, archives, answers a card or clicks anything (the roadmap says the same: "must
not blindly resend, click the UI, or cancel an active run"). It calls only `paseo daemon status --json`, `paseo ls -a -g --json`,
`paseo agent queue --json -- <id>` and, for `--notify`, `paseo agent inspect --json [--host H] -- <watcher id>` plus, when the watcher record carries a `server_id`, `paseo status --json` and `paseo host ls --json` (all reads). Its only writes are its own dedup state and one batched notice, and only under `--notify`.
A plain run writes nothing; `--dry-run` writes and sends nothing even with `--notify`.

## II. Data source

Needs a daemon with `features.queueReadinessApi=true` (Paseo 0.21.1 "djbclark fork 13", verified 2026-12-17 on vps-hub and on the Mac daemon).
Per host: `paseo daemon status --json`, then `paseo ls -a -g --json` (archived agents are skipped), then one `paseo agent queue <id> --json` per
agent (4 in parallel, 20 s timeout each; the id follows `--`, and an id that is not `[A-Za-z0-9][A-Za-z0-9_.:-]*` is never handed to the CLI and
counts as a failed queue read). A host whose status call fails, that lacks the feature, whose agent list fails, or whose every queue
call fails is reported `unavailable` (with a reason) and is not fatal. The local daemon is always checked unless `--no-local`; `--host H`
(repeatable, a value `paseo --host` accepts such as `wss://mac.greyhound-sidemirror.ts.net:7263`) adds more. There is no config file yet.

## III. Findings

One finding per queued item (`state` absent or `queued`), with the stable key `host|agentId|itemId`, and a `kind`:

| Kind | Rule | Meaning |
|---|---|---|
| `held-idle` | `held=true`, agent not running or compacting, item older than `--grace` (60 s) | needs a human up-arrow click or a new prompt |
| `stuck-idle` | not held, agent idle, no pending permission, item older than `--stuck-after` (120 s) | the idle drain did not happen |
| `aged-running` | agent running or compacting, item older than its delivery-class budget | class 0: 30 s, 1: 120 s, 2: 300 s, class 3 or none: 1800 s (flags above) |

Comparisons are strictly greater-than, so an item exactly at a threshold is not reported. "Agent not running for more than the grace" is
approximated by the item's age because the queue payload carries no idle-since time. Context printed with each finding:
`steerBlockedReason`, `pendingPermissionsCount`, the sender kind (an item with `sender.kind=user` is what a `paseo send` without
`PASEO_AGENT_ID` makes, for example from a launchd script; the 2026-12-17 smoke test showed these stay held after a Stop until a human clicks),
the delivery class and the age. If a payload has no `readiness`, the agent's `ls` status stands in for it. An item with an unparseable
`enqueuedAt` is ignored. A `pendingPermissionsCount` that is not an integer reads as unknown, and an unknown count is never reported
as `stuck-idle`. Every displayed field (agent name, item id, agent id, sender kind, steer reason) is reduced to one clean line: control
characters (ESC, CR, LF and the like) become spaces, ids keep only `[A-Za-z0-9_.:-]`, and everything is length-capped, so a hostile daemon
payload cannot forge a line or an escape sequence. The agent id is the one from `paseo ls`, not the one inside the queue payload.

Item text is never printed in full: at most a 60-character one-line preview in the table and JSON (never in a `--notify` message, section V),
control characters removed and scrubbed first (long hex, `sk-`, `ghp_`/`gho_`/..., `github_pat_`, `xox...`, `AKIA...`/`ASIA...`, Google `AIza...`
keys, Hugging Face `hf_...` tokens, `user:password@` in a URL, `Basic <base64>`, PEM `PRIVATE KEY` headers, JWT shapes, `Bearer ...`,
`token=`/`password=` pairs, and 40+ character base64-like runs become `[REDACTED]`) and cut after, so a token cut in half cannot survive.
Text is collapsed to one line first (control characters and runs of blanks), then cut to 1024 characters, then scrubbed: the regex work stays bounded on huge messages, leading blanks cannot push a secret past the cut, and only about 60 characters ever reach the output. This is a shape filter, not a guarantee.

## IV. Output and exit codes

Human table by default (per-host line, then one row per finding, then the steer context); `--json` gives `generatedAt`, `exit`,
`thresholds`, `hosts` and `findings` (each with its `key`, and `notify` under `--notify`).

| Exit | Meaning |
|---|---|
| 0 | no findings |
| 1 | findings |
| 2 | usage error, state or lock error, a `--notify` notice that could not be sent by either route, or any unexpected runtime error (malformed daemon data and the like; never Python's own exit 1, which would read as "findings") |
| 3 | no host reachable (checked before findings) |

## V. `--notify`

Sends each **new** finding once. State: `~/.local/state/djbclark-ade/queue-age/seen.json` (mode 0600, directory 0700, temp file beside then
`os.replace`, `flock` on `seen.json.lock` so two runs do not double-send). The dedup key is the finding key plus its kind, so an item that
changes from `aged-running` to `held-idle` is a new finding, and an item whose agent keeps starting and stopping notifies again at each kind
flip (intended). Keys that are no longer present are pruned, except keys of a host that was unavailable or not passed in this run and keys of an
agent whose queue read failed in this run (so a recovery does not re-notify); those survive for 30 days after first being seen, then expire, so
a host that is never passed again cannot grow the file. A corrupt state file warns and reads as empty.

One batched message per run (at most 20 lines, then "and N more"). The watcher is the one named by `bin/load-watch watcher show --json`
(`channel` `paseo`, id in `target`), and it is used only when `target` is a full agent UUID **and** `paseo agent inspect --json -- <target>` reads
`Archived: false` (an error, bad JSON or a missing key reads as not live): a message would un-archive an archived agent (`AGENTS.md` order 10,
[archived-send-guard.md](archived-send-guard.md)), so this tool never sends to one. The send goes through the ADE guard shim
(`libexec/agent-bin/paseo` of this checkout, `--paseo-guard BIN` to change it, `--paseo-guard ''` for none), which redirects a handed-off
watcher to its successor, with `PASEO_AGENT_ID` and the operator send overrides removed from the environment and `ADE_REAL_PASEO` set. Argv:
`paseo send --json --no-wait --behavior queue [--host H] -- <target> <text>`. A watcher record with a `server_id` lives on that
daemon: it is matched against `paseo status --json` (local, no `--host`) and then `paseo host ls --json` (`--host` is that row's
`targetDescription`, refused when empty or starting with `-`), the same probes as `bin/load-watch`; the inspect and the send both carry it.
An unresolvable host (no match, a failed probe, or a label that is not a reachable address, such as a password-protected websocket, ssh or
relay host) is never replaced by the local daemon: the notice goes to hermes-ping. With no live watcher, or if the send fails,
`hermes-ping "djbclark-ade:
queue-age N new ..."`.

The message carries counts, kinds, ids, ages and the sanitized (JSON-quoted) agent name only: **no queued message text at all**, because the
notice reaches the watcher as a user-kind prompt and would give another agent's (possibly untrusted) text operator authority. Its first
paragraph says it is tool-generated status data, not an instruction. `queued` is admission, not acknowledgement (`AGENTS.md` order 10). If neither
route works the run exits 2 and those findings are not recorded, so the next run retries.

A notice sent from a script without `PASEO_AGENT_ID` is itself a `sender.kind=user` item and can be held. The observer therefore reports
its own notices (text starting `ade-queue-age:`) in the table and JSON, marked `self_notice`, but never notifies about them, so it cannot
chain notices.

## VI. Not done here

No scheduler (use `bin/ade-sched`, [scheduling.md](scheduling.md), and `--notify`), no config file, no per-item `maxQueueWaitMs` use, no
action of any kind on a finding. Tests: `tests/test_ade_queue_age.py` (fake runner, fixed clock, no real paseo).
