# queue-age: read-only observer of Paseo agent message queues (2026-12-17)

`bin/ade-queue-age` (wrapper) + `bin/ade_queue_age.py` (module). This is the "`WATCH all` queue-age observer" of Plan C in
[agent-operations-roadmap.md](agent-operations-roadmap.md) and step 3 of the "Implementation order" in
[messaging-architecture.md](messaging-architecture.md). It reads each agent's queue and reports queued messages that sit too long. It is the
detector half of the 2026-12-08 stall class; the daemon fixes (passive idle drain, `max_queue_wait` soft steer) belong to the Paseo fork.

```
ade-queue-age [--json] [--host H ...] [--no-local] [--notify [--dry-run]] [--grace 0] [--stuck-after 120] [--dispatching-after 120]
              [--budget-class0 30] [--budget-class1 120] [--budget-class2 300] [--budget-other 1800] [--renotify-after 3600]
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

At most one finding per queue item, with the stable key `host|agentId|itemId`, and a `kind`:

| Kind | Rule | Meaning |
|---|---|---|
| `held-idle` | `held=true`, agent not running or compacting, and the `paseo ls` status is `idle`, or readiness is present and not busy while `ls` still says `running` or `initializing` (that word can be older than the queue read). Age above `--grace` (default 0 since 2026-12-18) | **ALERT** (severity `alert`): on Fork 15+ an idle agent auto-drains, so this is a bug there; on an older daemon it needs the click or a new prompt (pass `--grace 60` to keep the old latency). This is the only alert kind |
| `held-closed` | same, status `closed` | **warn**: a closed agent does not drain until it is reopened. The notice says the target is closed and needs reopening, and that this is not an up-arrow. Notified once per item under the same dedup and `--renotify-after` rules |
| `held-error` | same, status `error` | **warn**: the agent is in error and will not drain until that is cleared. Not an up-arrow. Warn, so a quota or crash error is not mistaken for the up-arrow alert |
| `held-initializing` | same, status `initializing`, and the queue has no readiness object | **warn**: the agent has not reached idle yet, so a held item is expected. Not an up-arrow. When readiness is present and says not busy, a stale `initializing` word is `held-idle` instead |
| `held-other` | same, a status that is missing or unknown | **warn**: never labeled idle. The notice names the cleaned status. Never used for `running` or `initializing` when readiness says the agent is not busy |
| `stuck-idle` | not held, agent idle, no pending permission, item older than `--stuck-after` (120 s) | the idle drain did not happen |
| `stuck-dispatching` | `state=dispatching`, age exceeds `--dispatching-after` (120 s), regardless of whether the agent is running | dispatch started and has yet to complete |
| `aged-running` | agent running or compacting, item older than its delivery-class budget | class 0: 30 s, 1: 120 s, 2: 300 s, class 3 or none: 1800 s (flags above) |

The status word is the agent's `paseo ls` status, stripped and lowercased. The known words are `initializing`, `idle`, `running`, `error` and `closed` (the same set `bin/pi_defaults.py` accepts). Queue readiness still decides busy versus not: a running or compacting agent stays on the `aged-running` budget even when `ls` says `closed`. When readiness is present and says the agent is not busy, a stale `running` or `initializing` word is `held-idle`: readiness wins, because the list snapshot is older than the queue read. With no readiness object, `ls` status `running` is busy and `initializing` is `held-initializing`. `closed` and `error` keep their warn kinds whether or not readiness is present. A missing or unknown word is `held-other`. `--grace` applies to every held non-busy kind, not only `held-idle`.

`ade-uparrow-smoke` counts only `held-idle` and `stuck-idle`. The warn kinds above do not fail that gate. `ade-selfeval` does not read these kinds.

The kinds other than `stuck-dispatching` apply when `state` is absent or `queued`. Comparisons are strictly greater-than, so an item exactly at a threshold is not reported (`held-idle` with the default grace of 0 reports any held item on an idle agent; `--grace N` restores the threshold for every held non-busy kind). Each finding and the JSON carry `severity`; `--notify` text and the `hermes-ping` line start with `ALERT ` only for a `held-idle` item. "Agent not running for more than the grace" is
approximated by the item's age because the queue payload carries no idle-since time. Context printed with each finding:
`steerBlockedReason`, `pendingPermissionsCount`, the sender kind (an item with `sender.kind=user` is what a `paseo send` without
`PASEO_AGENT_ID` makes, for example from a launchd script; the 2026-12-17 smoke test showed these stay held after a Stop until a human clicks),
the delivery class and the age. If a payload has no `readiness`, the agent's `ls` status stands in for it. For a dispatching item, the observer supports a valid
`dispatchAttemptedAt` or `dispatchStartedAt`, in that order, if a future daemon exposes either field. Paseo records
`dispatchAttemptedAt` internally, and the current public queue payload exposes only `enqueuedAt`. The observer uses
it with `age_from=enqueued` and explains that the age may include queue wait. Items without a
usable timestamp are ignored. A `pendingPermissionsCount` that is not an integer reads as unknown, and an unknown count is never reported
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
`thresholds` (including `dispatchingAfterS`), `hosts` and `findings` (each with its `key`, and `notify` under `--notify`).
The table and each item line in a watcher notice show `pos=8/12` for the eighth item in a queue of twelve.
JSON findings include the 1-based `position`, total `depth`, and `age_from` (`dispatch` or `enqueued` for dispatching
findings). Position follows the queue payload order and counts items that did not generate findings.

| Exit | Meaning |
|---|---|
| 0 | no findings |
| 1 | findings |
| 2 | usage error, state or lock error, a `--notify` notice that could not be sent by either route, or any unexpected runtime error (malformed daemon data and the like; never Python's own exit 1, which would read as "findings") |
| 3 | no host reachable (checked before findings) |

## V. `--notify`

Sends each **new** finding once. State: `~/.local/state/djbclark-ade/queue-age/seen.json` (mode 0600, directory 0700, temp file beside then
`os.replace`, `flock` on `seen.json.lock` so two runs do not double-send). The dedup key is the finding key plus its kind, so an item that
changes from `aged-running` to `held-idle` is a new finding. Keys that are no longer present are pruned, except keys of a host that was
unavailable or not passed in this run and keys of an agent whose queue read failed in this run (so a recovery does not re-notify); those
survive for 30 days after first being seen, then expire, so a host that is never passed again cannot grow the file. A corrupt state file
warns and reads as empty.

**Per-item cooldown (`--renotify-after S`, default 3600, 0 = off).** An item that keeps changing kind (its agent keeps starting and stopping
while the message stays queued) would be a new finding at every flip, up to one notice per run. So the same item, `host|agentId|itemId`
whatever its kind, is notified at most once per cooldown, except that a finding whose severity is higher than the severity last sent for that item is not held back: a warn that becomes an alert goes out at once. Each `notified` value is `{"at": iso, "severity": "warn"|"alert"}`. A file that still stores a bare ISO timestamp keeps that cooldown and has no severity to compare, so it does not escalate; the next successful send rewrites the entry. A file written before the cooldown existed has no `notified` map and reads as empty. A flip inside the cooldown is **deferred, not dropped**: it is not
marked seen, so when the cooldown ends it is a new finding again and is notified if it still exists; a flip that persists is reported late
(at most one cooldown late), never lost. A failed send does not start the cooldown. Entries of `notified` expire after the same 30 days as
stale keys. `--json` shows `notify.heldBack` (findings held by the cooldown this run) and `notify.new` counts only the findings not held back.

One batched message per run (at most 20 lines, then "and N more"). The watcher is the one named by `bin/load-watch watcher show --json`
(`channel` `paseo`, id in `target`), and it is used only when `target` is a full agent UUID **and** `paseo agent inspect --json -- <target>` reads
`Archived: false` (an error, bad JSON or a missing key reads as not live): a message would un-archive an archived agent (`AGENTS.md` order 10,
[archived-send-guard.md](archived-send-guard.md)), so this tool never sends to one. The send goes through the ADE guard shim
(`libexec/agent-bin/paseo` of this checkout, `--paseo-guard BIN` to change it; `--paseo-guard ''` is the only way to send with plain `paseo`, an explicit opt-out), which redirects a handed-off
watcher to its successor, with `PASEO_AGENT_ID` and the operator send overrides removed from the environment and `ADE_REAL_PASEO` set. Argv:
`paseo send --json --no-wait --behavior queue [--host H] -- <target> <text>`. A watcher record with a `server_id` lives on that
daemon: it is matched against `paseo status --json` (local, no `--host`) and then `paseo host ls --json` (`--host` is that row's
`targetDescription`, refused when empty or starting with `-`), the same probes as `bin/load-watch`; the inspect and the send both carry it.
An unresolvable host (no match, a failed probe, or a label that is not a reachable address, such as a password-protected websocket, ssh or
relay host) is never replaced by the local daemon: the notice goes to hermes-ping. With no live watcher, or if the send fails,
`hermes-ping "djbclark-ade:
queue-age N new ..."`.

The message carries counts, kinds, ids, queue positions, ages, timestamp sources and the sanitized (JSON-quoted) agent name only: **no queued message text at all**, because the
notice reaches the watcher as a user-kind prompt and would give another agent's (possibly untrusted) text operator authority. Its first
paragraph says it is tool-generated status data, not an instruction. `queued` is admission, not acknowledgement (`AGENTS.md` order 10). If neither
route works the run exits 2 and those findings are not recorded, so the next run retries.

A notice sent from a script without `PASEO_AGENT_ID` is itself a `sender.kind=user` item and can be held. The observer therefore reports
its own notices (text starting `ade-queue-age:`) in the table and JSON, marked `self_notice`, but never notifies about them, so it cannot
chain notices.

## VI. Scheduling, and not done here

Scheduled (2026-12-17, operator `/steps`) by the job `com.djbclark.ade-queue-age` (`config/ade.toml [install.jobs]` `ade-queue-age`,
`config/launchd/com.djbclark.ade-queue-age.plist`, [scheduling.md](scheduling.md)): `bin/ade-queue-age --notify` every 300 s through
`ade-job-run`. The job has no host filter: `ade-sched reconcile --yes` installs it on **every Mac and Linux host that runs reconcile from this
repo** (a launchd agent on a Mac, a systemd user timer on Linux, NixOS included), and each host watches only its own local daemon. A host with
no registered watcher falls back to `hermes-ping` for every new batch. The job log (`run.log`) is in `~/.local/state/djbclark-ade/queue-age-job/`,
apart from the tool's own 0700 state directory `queue-age/`. Exit 1 (findings) is normal. The job's `SuccessExitStatus` of 1 makes the systemd unit successful and the cron wrapper exit 0; exit 2 and 3 still fail. Launchd records the real exit code and does not mark the job failed (see
scheduling.md). The send guard shim needs python3: the job hands it this interpreter's directory, `/run/current-system/sw/bin` and an absolute
`ADE_PYTHON`, and if the guard cannot run (the shim file is missing from the checkout or from `--paseo-guard BIN`, no python3, or no `bin/ade-paseo-guard`) the notice goes to `hermes-ping`, never through an
unguarded `paseo send` (unless `--paseo-guard ''` was given).

Not done: no config file, no per-item `maxQueueWaitMs` use, no
action of any kind on a finding. Tests: `tests/test_ade_queue_age.py` (fake runner, fixed clock, no real paseo).
