# queue-age: read-only observer of Paseo agent message queues (2026-12-17)

`bin/ade-queue-age` (wrapper) + `bin/ade_queue_age.py` (module). This is the "`WATCH all` queue-age observer" of Plan C in
[agent-operations-roadmap.md](agent-operations-roadmap.md) and step 3 of the "Implementation order" in
[messaging-architecture.md](messaging-architecture.md). It reads each agent's queue and reports queued messages that sit too long. It is the
detector half of the 2026-12-08 stall class; the daemon fixes (passive idle drain, `max_queue_wait` soft steer) belong to the Paseo fork.

```
ade-queue-age [--json] [--host H ...] [--no-local] [--notify [--dry-run]] [--grace 60] [--stuck-after 120]
              [--budget-class0 30] [--budget-class1 120] [--budget-class2 300] [--budget-other 1800]
              [--timeout 20] [--workers 4] [--state-file F] [--paseo BIN] [--load-watch BIN] [--hermes-ping BIN]
```

## I. Observe-only, on purpose

It **never** promotes, resends, steers, interrupts, cancels, archives, answers a card or clicks anything (the roadmap says the same: "must
not blindly resend, click the UI, or cancel an active run"). It calls only `paseo daemon status --json`, `paseo ls -a -g --json` and
`paseo agent queue <id> --json` (all reads). Its only writes are its own dedup state and one batched notice, and only under `--notify`.
A plain run writes nothing; `--dry-run` writes and sends nothing even with `--notify`.

## II. Data source

Needs a daemon with `features.queueReadinessApi=true` (Paseo 0.21.1 "djbclark fork 13", verified 2026-12-17 on vps-hub and on the Mac daemon).
Per host: `paseo daemon status --json`, then `paseo ls -a -g --json` (archived agents are skipped), then one `paseo agent queue <id> --json` per
agent (4 in parallel, 20 s timeout each). A host whose status call fails, that lacks the feature, whose agent list fails, or whose every queue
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
`enqueuedAt` is ignored.

Item text is never printed in full: at most a 60-character one-line preview, scrubbed first (long hex, `sk-`, `ghp_`/`gho_`/..., `github_pat_`,
`xox...`, `AKIA...`, JWT shapes, `Bearer ...`, `token=`/`password=` pairs, and 40+ character base64-like runs become `[REDACTED]`) and cut
after, so a token cut in half cannot survive. This is a shape filter, not a guarantee.

## IV. Output and exit codes

Human table by default (per-host line, then one row per finding, then the steer context); `--json` gives `generatedAt`, `exit`,
`thresholds`, `hosts` and `findings` (each with its `key`, and `notify` under `--notify`).

| Exit | Meaning |
|---|---|
| 0 | no findings |
| 1 | findings |
| 2 | usage error, state or lock error, or a `--notify` notice that could not be sent by either route |
| 3 | no host reachable (checked before findings) |

## V. `--notify`

Sends each **new** finding once. State: `~/.local/state/djbclark-ade/queue-age/seen.json` (mode 0600, directory 0700, temp file beside then
`os.replace`, `flock` on `seen.json.lock` so two runs do not double-send). The dedup key is the finding key plus its kind, so an item that
changes from `aged-running` to `held-idle` is a new finding. Keys that are no longer present are pruned, except keys of a host that was
unavailable in this run (so a host that comes back does not re-notify). A corrupt state file warns and reads as empty.

One batched message per run (at most 20 lines, then "and N more"): to the standing watcher named by `bin/load-watch watcher show --json`
(`channel` `paseo`, id in `target`) with argv `paseo send --json --no-wait --behavior queue -- <target> <text>`; with no watcher, or if that
send fails, `hermes-ping "djbclark-ade: queue-age N new ..."`. `queued` is admission, not acknowledgement (`AGENTS.md` order 10). If neither
route works the run exits 2 and those findings are not recorded, so the next run retries.

A notice sent from a script without `PASEO_AGENT_ID` is itself a `sender.kind=user` item and can be held. The observer therefore reports
its own notices (text starting `ade-queue-age:`) in the table and JSON, marked `self_notice`, but never notifies about them, so it cannot
chain notices.

## VI. Not done here

No scheduler (use `bin/ade-sched`, [scheduling.md](scheduling.md), and `--notify`), no config file, no per-item `maxQueueWaitMs` use, no
action of any kind on a finding. Tests: `tests/test_ade_queue_age.py` (fake runner, fixed clock, no real paseo).
