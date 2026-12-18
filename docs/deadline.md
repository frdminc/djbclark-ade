# deadline: a registered maximum run time, enforced from outside

2026-11-01. A deadline is a rule every agent and script follows, whatever it runs, so it has its own page that AGENTS-level
text can link.

## The rule

**Before any command or wait that may run longer than ~2 min, register a deadline, or use `deadline run`.**
Hours were lost on 2026-11-01 to waits with no bound (`load-watch admit --wait` up to 2 h, a review wait of 2 h, a PR waiter unbounded,
a lead blocked in a wait). A deadline names the maximum, an owner who is told when it passes, and what happens then.

## Commands (`bin/deadline`; `deadline --help` is the reference)

```sh
bin/gh-pr-checks 123 --watch --required --interval 60                                      # self-registers (default budget 20m); or:
deadline run --budget 20m --owner "$PASEO_AGENT_ID" -- gh pr checks 123 --watch --required --interval 60  # register, run, deregister (raw gh)
deadline start review-123 --budget 2h --owner "$PASEO_AGENT_ID" --on-expire relay          # a wait with no process to kill
deadline beat review-123 --checkpoint /abs/path/state.json                                  # heartbeat + latest checkpoint
deadline extend review-123 --by 30m --reason "reviewer still running"                       # BEFORE expiry only; capped (default cap = budget)
deadline done review-123                                                                     # deregister (run does this itself)
deadline ls [--agents]                                                                      # records; --agents shows the Paseo idle reading
deadline sweep [--dry-run] [--json]                                                         # the enforcer; launchd or a systemd user timer runs it every 60 s
deadline install [--ade DIR] [--dry-run] [--backend auto|launchd|systemd|cron] [--agents auto|on|off] [--allow-no-linger]  |  deadline uninstall [--backend ...]   # the sweep job
```

`--on-expire`: `kill` (default: SIGTERM to the process group, SIGKILL after `--grace`, default 60 s; Hermes is pinged), `notify` (owner and Hermes
only, nothing killed), `relay` (kill, then queue an owner notice through Paseo with the name, budget, overrun and checkpoint).
Tests can substitute the `DEADLINE_RELAY` hook. `reroute:RECORD`
was retired on 2026-11-07 (slim-down E7; the dispatch shim had no `reroute`, and it was deleted 2026-11-14): `start` and `run` refuse it with exit 2 pointing at `relay`,
whose owner re-dispatches the slice on the next rung (`model-routing` D2). A record registered with it before then is stopped, nothing is
dispatched, and the owner and the operator are told "reroute FAILED ... nothing replaced it".
**A budget is enforced, never only announced.** The one named exception is the announce-only wait: a record with no `--pid`/`--pgid` has
nothing to kill, so `start` refuses the default `kill` for it (exit 2) and it must say `--on-expire notify` or `relay`
explicitly; `--on-expire notify` with a pid is likewise the operator's explicit choice.
**`--holder PID` (2026-11-02; announce-only `notify`/`relay` records, so no `--pid`/`--pgid`: exit 2 otherwise, or for a pid that is not running).** An announce-only record has
no process of its own, so nothing tells the sweep that the party meant to heartbeat it has died. `--holder` names that party: the process whose
beats keep the record. If the holder is gone (same pid AND start time, the same verification as every pid here; a zombie is gone) and `done` was
never called, the record was **abandoned**, not overdue: the sweep retires it as state `abandoned` (terminal, pruned after 7 days), prints one
`abandoned (holder N gone)` line to `sweep.log`, and tells nobody: no owner notice, no Hermes ping, no recovery. This wins over an expired
budget on the same pass. The holder is **never signalled**, so the registration refusal for a pid that is the caller's own ancestor (which exists to
stop a process from killing itself) does not apply to it: `bg`'s watcher and `bg` itself are legal holders. A record without `--holder` behaves
exactly as before; an announce-only wait with no heartbeating process is legitimate and still announces when it expires.
A record expires on its budget plus granted extensions, or, with `--heartbeat`, on that long without a `beat`. Recovery runs once; it is
written `started` before it runs, so a pass that dies midway never repeats it.
**A stop that did not happen is never recorded as a stop.** If the process is alive and the signal could not be delivered (the OS refused it,
the target is unsafe) or it survives SIGKILL plus a 2 s wait, the record goes to `kill-failed`: not terminal, the owner is relayed
"COULD NOT BE STOPPED" whatever the action (and nothing is rerouted: the work is still running), the sweep retries SIGKILL silently every pass, and
it becomes `expired` if the process finally dies. `deadline done NAME` acknowledges it and frees the name.

`deadline run` returns the command's rc (a signal death as 128+N), or 124 when the enforcer stopped the command (whoever did it, `run` or
the sweep), and enforces its own budget as a backstop; if the `run` process itself is killed, the sweep still enforces the record. A child that
exits between two `run` polls is not `lost`: while its `run` registrar is alive the sweep leaves the record for it to close. It exports
`DEADLINE_NAME` so the command can `deadline beat "$DEADLINE_NAME"`.

## Safety

1. A pid is signalled only if its start time (`ps -o lstart=`, or `/proc/PID/stat` on Linux) equals the one recorded at registration; a
   different start time is `lost` (pid reuse), never signalled. `start` refuses (exit 2) a pid that is not running or whose start time cannot be
   read, and a record that somehow has a pid but no start time is `lost (unverified)`, never signalled.
2. The group is signalled only when the registered pid leads its own group (or `--pgid` was given and `--pid` is in it); otherwise only the pid.
   Never pid 1, never the sweep's own group. A `--pgid` whose leader has already exited is anchored on a live member (its pid and start time are
   recorded as the record's pid); once that anchor is gone the record is `lost (unverified)`, because a bare group id could be recycled.
3. A top-level agent session is the operator's: `start` refuses (exit 2) any `--pid` that is the caller's own parent or an ancestor, and any
   group that is the caller's group or session or contains the caller or an ancestor, so an agent cannot register its own TUI or shell
   for a kill. (Fails closed: if `ps` cannot be read, it refuses.)
4. A record with a missing or non-numeric required key, or invalid JSON, is moved aside to `NAME.json.corrupt` and reported ONCE (the launchd log
   would otherwise grow every minute; `deadline ls` still lists it, and it is removed after 7 days). Each subprocess the sweep runs has a timeout; a
   record being advanced by another enforcer (`run` loop) is skipped (per-record `flock`). `sweep.log` is truncated past 1 MB. Names must match
   `[A-Za-z0-9_][A-Za-z0-9._-]{0,99}` and not be `agents` (the agent-check state file).
5. A watched process that is gone without `done` becomes `lost` and the owner is told. A `--holder` that is gone without `done`, or a `deadline run --stateless` waiter that vanishes together with its registrar before `done`, makes the record `abandoned`, silently (above and below).
6. Terminal records are pruned after 7 days, with orphan lock files; one that still owes a notice (a deferred recovery order no worker
   claimed, or a `lost` record's notice never tried) is kept until it is sent. State: `~/.local/state/deadlines/` (`DEADLINE_STATE_DIR`), one JSON file per name.

## Waiters register themselves (2026-11-02)

`bin/load-watch admit --wait S` (S > 0; a pure check waits for nothing) and `bin/gh-pr-wait` register a deadline for their own
wait by default, through `deadline run --stateless` (B9 rule 2; budgets are the plan's B9 rule 3). A waiter holds no work or checkpoint, so on expiry the action is `kill` of
**its own process group** and nothing else: nothing is lost, and the caller sees exit 124 (re-run it). Passing `--stateless` ensures that if a TUI task killer `SIGKILL`s the whole waiter tree (supervisor, `deadline run` registrar, and inner waiter) before `done` is recorded, the sweep retires the vanished record silently as `abandoned` (`abandoned (stateless waiter gone)` in `sweep.log`, no owner notice or Hermes ping) while budget or heartbeat expiry of a still-running waiter still runs `kill` -> `expired` normally.
One exception: `load-watch admit`'s callers (`bg`, any launcher) fail OPEN on an exit they do not know, so a deadline stop is
answered as **exit 75, "still too hot"** (with a stderr line), the answer the wait would have given had it run out.

|waiter|name|budget|heartbeat|
|---|---|---|---|
|`load-watch admit --wait S`|`admit-wait-<pid>`|min(S, 30 min) + 60 s (the admission class maximum)|per poll; timeout 5 min|
|`gh-pr-wait`|`gh-pr-wait-<pid>`|`--timeout` (default 35 min) + 60 s|per event/poll; `max(5 min, --safety-interval + 60 s)`|

The 60 s margin lets the waiter's own timeout path (it writes its result files) finish before the enforcer can fire; a registered waiter therefore
never outlives its own `--timeout`/`--wait` by more than the margin plus the sweep's worst overrun (about two minutes). Owner: the caller's
`PASEO_AGENT_ID`, else none (`-`: the sweep pings Hermes). `deadline run --stateless` sets `"stateless": true` on the record; otherwise it is the same `kind: run` record as any `deadline run`.

`bin/acp-dispatch-wait` (bash; exit **76** vs 124) was deleted 2026-11-14 with the `acp-dispatch` shim (Wave 6 follow-up), and the older PR waiter was removed 2026-11-06 (E8); `load-watch admit --wait` and `gh-pr-wait` share `bin/deadline_wait.py`.

1. **Why a supervisor.** `deadline start --pid` refuses the registrar's own parent (safety rule 3), so a process cannot register itself. The waiter
   runs *itself* under `deadline run --stateless --name N --budget B --heartbeat H --on-expire kill -- SELF ARGS` and returns its exit code; the inner copy
   waits. `done` on every exit path (success, failure, signals: the supervisor forwards SIGTERM/SIGINT/SIGHUP
   once) is `deadline run`'s own bounded stop, while `--stateless` prevents false `lost` alerts if an uncatchable `SIGKILL` kills both the supervisor and `deadline run`. `bin/deadline_wait.py` is the Python waiter's code. The price is one resident `deadline run` Python process per registered waiter (`--no-deadline` skips registration).
   Names carry the supervisor's pid (each run leaves one terminal record file until `prune` removes it after 7 days), so a second admission wait is never refused as "name already live".
2. **Opt out and nesting.** `--no-deadline` on the waiter. A waiter started under `deadline run` (env `DEADLINE_NAME` set, even empty) does not register
   again and does not beat the caller's record; the inner copy of a supervised waiter sees the same variable, which is also what stops a loop. The inner
   copy removes `DEADLINE_WAIT_NAME/MARK/SUPERVISOR` from its environment on entry (it keeps its identity in process state), so what it starts
   inherits only `DEADLINE_NAME`: its waiters skip registration and can neither beat this record nor touch the start mark.
3. **Never costs the wait.** The inner copy touches `$DEADLINE_WAIT_MARK` on its way in. If the supervised run never got there (the deadline tool is
   missing or not executable, crashed, or refused: the name is already live) the supervisor warns ONCE on stderr and waits in its own process,
   unregistered. A failing heartbeat (3 misses in a row) is one warning and no more beats; the wait goes on. Test seams: `DEADLINE_BIN`,
   `DEADLINE_WAIT_BEAT_EVERY`. The start mark lives in a private `mkdtemp` directory (0700), removed on every path.
   **Signals.** SIGTERM/INT/HUP to the supervisor stop the wait with the bounded stop of `deadline run`.
   `done` holds for every *catchable* exit; a SIGKILLed supervisor cannot stop its child, so the supervised copy checks the supervisor's pid on every
   poll (beat) and ends itself with 143: no orphaned wait. The enforcer still bounds it.
4. **Tests** (`tests/test_deadline_wrappers.py`) run the live waiter against a temp `DEADLINE_STATE_DIR` (and still cover the DELETE shim waiter until Wave 6 removes it); `tests/conftest.py` exports an empty
   `DEADLINE_NAME` so no other test registers in the real state directory.

## Known gaps (follow-ups)

1. **Sweep owner delivery still names "relay"** (2026-11-09, after slim-down E8 and Wave 6 #340): `--on-expire relay` and expiry notices use
   the native sourceless `paseo send` below (the `skills/session-finder/relay.py` shim was deleted 2026-11-14).
   `bin/deadline_wait.py` never called relay; only `load-watch admit --wait` self-registers after the shared PR waiter
   was removed (E8) and `acp-dispatch-wait` went with its shim.

Shipped (kept here so the Known gaps history is searchable): `bin/gh-pr-checks --watch` self-registers (#448);
`bin/review-pr` wraps its Claude step in `deadline run` by default (#361 / #393; `--no-deadline` opts out; no
`--heartbeat` because review-launch does not emit beats).

## `bg` records and the holder (2026-11-02)

`bg` (site-djbclark's `bin/bgrun`, `~/ops/site-public-djbclark/bin/bgrun`; the site-private path is a symlink to it; alert-only) registers two `--on-expire notify` records, each with a `--holder`: `bg-wait-PID-T` for the load/slot
wait (holder: `bg` itself, which beats it) and `bg-run-PID-T` for the run (holder: the detached watcher, which beats it). The run record is registered
only once the run has started: `bg` writes a private marker file just before it execs the command, and the watcher registers when it sees it; if `bg` is
gone first, nothing is registered. Before the holder existed, a watcher killed with its process group (or a `bg` SIGKILLed, so its EXIT trap never ran)
left a record nobody would ever close, and 30 min later the sweep told the owner "expired ... Recover: rerun the unfinished part" for work that never
ran (seen 2026-11-02, about 17 such records). Now the sweep retires such a record as `abandoned`, silently. `bg` cannot use `--pid` for this:
`deadline start` refuses a pid that is its own caller's ancestor (it would be signalled), and a holder is never signalled.

## Backlog guard (2026-12-17)

On 2026-12-17 the sweep timer was installed on `vps-hub` for the first time. The state directory held 723 records, 55 of them still
`running` although 137 to 337 hours old and with long-archived owners. The first pass spawned about 60 `_work` children at once
(1.4 GB RSS), expired 46 records as "budget exceeded", sent every owner a notice and the operator a Hermes ping, then queued
"owner notice retry 2/5" for each. Four guards stop that, all in `bin/deadline`:

1. **Staleness cutoff** (`DEADLINE_STALE`, default `24h`; `0` turns it off). A `running` record is stale when its deadline (budget
   plus extensions, or the heartbeat timeout if that came first) passed longer ago than the cutoff **and a sweeper had its chance**:
   the deadline passed before the start of the previous sweep pass (`.sweep-stamp` in the state directory: the pass START time,
   written once a real pass finishes; a pass counts only when no live record errored, since a live record that errored was never
   seen by an enforcer and must not later read as backlog. The one exception is a host with no stamp yet: there the first stamp is
   written once at least one live record was evaluated without error, so one record that errors on every pass cannot hold a
   never-stamped host in backlog mode forever. A pass in which every live record errored (or every record did) never advances it; clamped to now if a clock step put it in the future), or there is no previous pass on record (the first sweep on a host is a backlog). **Only a sweep pass may
   quiet-retire**: `deadline run` checks its own record outside any pass, so a run whose machine slept past the cutoff still gets
   its stop and its notice. A deadline that passed after
   the previous pass began was never visible to any sweeper (the timer or the machine was down), so it is announced as news however
   long ago it passed. A stale record is retired as state `abandoned` with one `abandoned (stale backlog: overdue Nh, more than
   24h00m)` line in `sweep.log`, and nobody is told: no owner notice, no Hermes ping. This covers an announce-only record (`notify`,
   or no pid) and a record whose process is gone or reused or unverifiable (instead of `lost`), and costs no burst budget. **A
   verified, still-live process under `kill` or `relay` is still stopped** (SIGTERM, then SIGKILL after the grace): the cutoff
   silences the news, not the enforcement. That stop writes `recovery.suppressed = "stale backlog"` and no ping or notice, unless
   the stop FAILED (`kill-failed` still tells the owner: the process is still running). An unclaimed recovery order older than the
   cutoff (an orphan of a worker that never started) is dropped quietly the same way; a **deferred** one (see the burst cap) is
    never aged out, because the summary ping promised it. `sweep --dry-run` says `would retire` or
   `would stop ... (stale backlog: notices suppressed)`. Format: `0` or a duration with a unit and at least `1h` (`36h`, `2d`); a
   bare `24` (which would mean 24 seconds), anything shorter than an hour, or text is ignored with one stderr warning and the
   default is used.
2. **Burst cap** (`DEADLINE_MAX_NOTICES`, default `5`, a whole number of at least 1). One sweep pass sends at most that many
   notifications; each new expiry (its owner notice and Hermes ping together) and each notice retry counts one. Records are visited
   live-first, so a new expiry is served before any retry. A **stop that failed** ("COULD NOT BE STOPPED") is always sent: it
   spends the budget but is never held back. Past the cap an ordinary expiry is still enforced and recorded, but its notice and
   ping are **deferred, never dropped**: the order is saved unclaimed (`recovery.deferred`) and handed to a worker on a later pass
   (`retry_recovery`; a `lost` record keeps its wanted notice for `retry_notice`). The pass logs
   `NAME: ... [notice deferred to a later pass: burst cap]` for each and ends with ONE ping `deadline sweep: K more notices
   deferred (burst cap N per pass), sent on the next passes; see sweep.log`. A `lost` record whose owner is archived tells nobody
   (the terminal refusal below), unlike the earlier "owner NOT reached" ping.
3. **Concurrency bound** (`DEADLINE_MAX_WORKERS`, default `4`, a whole number of at least 1). The detached `deadline _work`
   processes (the slow ping and relay I/O) hold one of that many `flock` slot files (`.work-N.slot` in the state directory) for as
   long as they live; the worker inherits the descriptor and the kernel frees it if the worker dies. With every slot busy
   `spawn_worker` starts nothing and returns False; the order stays in the record, and a later pass hands it over again
   (`retry_notice` for an owner notice, `retry_recovery` for an unclaimed recovery; both are still claimed at most once under the
   record lock).
4. **Only a definitive refusal is terminal.** The owner notice goes through the send guard, `paseo agent inspect` and `paseo send`.
   `relay_rc` returns `REFUSED` (3), and the worker marks the notice `done` with `refused: true` (`deadline ls --json`:
   `notice_refused`), one attempt and no "owner NOT reached" ping, only when a lookup proves the owner **archived** (also what a
   replaced or handed-off owner with no live successor is) or **nonexistent**: the daemon's structured `AgentNotFoundError` for
   that very id (on the default MCP transport, whose not-found message names no id, the WebSocket `fetch_agent` lookup must
   confirm it by naming the id; a renamed tool that confirms nothing is not final), or (CLI) a "not found" error that names the
   id. The guard's refusals are final only when it says so (`Decision.final`: archived with no handoff, or a successor that is
   archived too); it also refuses fail-closed on transient conditions ("transferring; retry once handoff commits", successor
   pending, "authority unavailable"), and an owner archived while its handoff is still in progress keeps the retry schedule. After
   a guard refusal a fresh inspect decides, and a nonexistent owner is final whatever the guard said. A missing binary, a renamed tool, a timeout, a pending permission
   card or an agent that is not idle stay rc 2 and keep the 5-attempt retry.

Bad values of these variables (text, zero, negatives, units on a count) never disable enforcement: each warns once on stderr and
the default is used.

Why these defaults: the cutoff is a guess about a first sweep after a long gap; the previous-pass stamp keeps it from silencing
news that no sweeper could have delivered. The cap of 5 keeps a real storm (many jobs failing together) visible as 5 notices plus
one summary, with the rest following one batch per minute. Four workers is well under an 8-core host's headroom and above the 1 to
3 notices a normal minute has.

## Agent-session no-progress check (alert only)

Every sweep (throttled to one scan per 5 min) lists running Paseo agents, background workspaces included (`paseo ls -g --background --json`), and reads each one's `UpdatedAt` from
`paseo inspect ID --json` (the `paseo logs` timeline carries no timestamps; `UpdatedAt` moved on every observed turn of a live agent). An
agent idle more than `DEADLINE_AGENT_IDLE` (default 30 min) that owns no live deadline record gets ONE `hermes-ping` and one relay, at most once
per agent per hour (`agents.json` in the state dir). It is never stopped: only a registered budget stops a process. An agent whose last
activity cannot be read is skipped, and `deadline ls --agents` says so; nothing is guessed. Limit: a single model turn longer than the threshold
that emits nothing reads as idle, so the message asks, not accuses.

## Prior art

Temporal Start-To-Close and Heartbeat timeouts with the checkpoint in the heartbeat; systemd `RuntimeMaxSec`, `WatchdogSec` and
`EXTEND_TIMEOUT_USEC`; Celery soft then hard time limits; enforcement, not notification (deepseek-harness discussion 11258); respect the
declared budget, no global staleness guess (Trinity issue 869); the enforcer lives outside what it watches. Links in the `bin/deadline` docstring.
This is the interim piece: the plan's B9 launchd watchdog absorbs it (`docs/paseo-only-rearchitecture.md`).

## Install

`deadline install` reads `config/launchd/com.djbclark.deadline-sweep.plist`, fills `__ADE__`, `__HOME__` and `__STATE__` into the parsed plist and installs
it through the shared scheduler (`bin/ade_sched.py`, [scheduling.md](scheduling.md)); it refuses from a linked worktree unless `--ade DIR` names the
canonical checkout. The lead installs it after review. Options:

- `--backend auto|launchd|systemd|cron` (default `auto`: launchd on macOS, a systemd user timer on Linux, cron when there is no systemd).
- `--agents auto|on|off` (default `auto`): `off` appends `--no-agents` to the sweep argv. `auto` is `on` only if `paseo` is found on the PATH the *job*
  runs with (the plist's `PATH` plus `~/.local/bin`), else `off`; the install prints which it chose and why.
- `--allow-no-linger` (systemd): install although `loginctl` reports `Linger=no`. Without it that is exit 69, because a user manager without linger stops
  its timers at the last logout.
- `--dry-run`: print every file and command, change nothing.

Exit codes: 0 done; 1 an activation command failed; 2 a bad job, a linked worktree, or a bad plist; 69 no usable scheduler (none found, the systemd user
manager unreachable, `Linger=no` without `--allow-no-linger`, or cron asked to do what it cannot). `deadline uninstall [--backend ...]` removes the job
(not installed is exit 0); records are kept.

### Linux (2026-11-04)

macOS: `~/Library/LaunchAgents/com.djbclark.deadline-sweep.plist`, as before. Linux: `com.djbclark.deadline-sweep.service` and `.timer` in
`~/.config/systemd/user` (`OnUnitActiveSec=60s`, `KillMode=process` so the detached workers survive the sweep, `DEADLINE_STATE_DIR` in the environment),
activated with `systemctl --user daemon-reload` and `enable` of the timer. Check with `bin/ade-sched status com.djbclark.deadline-sweep` and
`systemctl --user list-timers`.

**The bot box today** runs `deadline sweep --no-agents` from monit every 5 minutes. After `deadline install` on that box, remove the monit entry by
hand: two schedulers are safe (every record is under its own flock) but they double the agent scan. `deadline` never edits monit configuration.

## Delivery and ownership details (PR 223 review, 2026-11-01)

1. The owner notice is tracked apart from the at-most-once kill (the reroute went 2026-11-07, E7; a pre-2026-11-07 reroute record is item 22's case): a relay that exits non-zero stays `notice.done = false` in the record and later
   sweeps retry it (at most 5 times, 60 s x attempt apart; `deadline ls --json` shows it; an archived, replaced or nonexistent owner is a terminal refusal after one attempt, see the Backlog guard). Recovery is marked done when the kill ran, not
   when the owner was reached.
2. `deadline run` reserves its name (a `starting` placeholder, left alone by the sweep for 60 s) BEFORE it starts the command, so a refused name never
   ran the command; and it only advances or finishes the record carrying its own `reg_id`, so an old `run` whose terminal name was registered again
   cannot mark the new registration done.
3. The owner notice follows the [messaging policy](messaging-architecture.md#ordinary-messages).
   Resolve a handed-off owner before sending. Inspect the exact recipient and require it to be unarchived,
   with status `idle`, `running`, or `closed` and no pending permission or question card. Then send
   `paseo send OWNER --prompt-file PATH --behavior queue --no-wait --json`.
   A structured `queued` status confirms the daemon accepted the notice and ends submission retries.
   `sent` and `completed` confirm delivery. Other outcomes stay pending and are retried.
   The `DEADLINE_RELAY` test hook runs a stand-in program as `PROGRAM OWNER --message-file -`.
   `RELAY_SENDER_NAME` is set for a launchd job with no Paseo id.
4. A stop is confirmed only when the target is `gone` (or its pid was recycled). `unverified` (a leaderless group whose anchor exited while other
   members may still run) is never a confirmed stop: the record goes to `kill-failed`, the owner is told, nothing is rerouted. An empty group is `gone`.
5. `deadline run` keeps enforcing after its command's leader exits: while the process group has survivors it sends SIGKILL after the grace and runs the
   recovery itself before returning 124.
6. Lock files are unlinked by `prune` only while it holds them; every acquirer re-checks that its locked inode is still the file on disk and retries
   otherwise, so two registrars never hold different inodes of "the same" lock. Terminal records are deleted under their lock after a fresh reload.
7. Recovery I/O (hermes-ping, owner relay up to 90 s) runs in a detached `deadline _work NAME` process, never inside the 60 s
   enforcement pass: the record is saved with the recovery order (`recovery.claimed` makes it at-most-once, and the worker claims it under the record lock
   before any call) and later records and SIGKILL escalations stay on schedule. `DEADLINE_INLINE_WORKER=1` runs the worker inline (tests).
8. `deadline run` starts its command behind a handshake: the command is exec'd only after its record (pid and start time) is persisted. If `run` dies or is
   interrupted in between, the pipe closes without "go" and the held child exits 111 without having run the command.
9. A live pid vouches for its process group only while `getpgid(pid)` still equals the recorded group; a process that left it makes the target
   `unverified` (never signalled). A failed `ps` read (non-zero exit other than the normal "no such pid", or stderr text) is `ProcUnknown`, never "gone".
10. The idle-agent alerts (ping + relay per agent) also go to a detached worker (`deadline _alert`), never inline in the enforcement pass. Workers
    and every relay call run without any inherited session identity (`PASEO_AGENT_ID`, `HERDR_PANE_ID`, `CLAUDE_CODE_SESSION_ID`, `HERMES_SESSION_ID`
    removed, `RELAY_SENDER_NAME=deadline` declared) and double-fork, so an owner that is the very agent that ran `deadline run` still receives its notice.
11. A recycled NON-leader anchor pid never confirms its group gone: the group is re-checked (`unverified` while other members live). A worker's
    result is merged only into the record carrying the `reg_id` it started from.
12. Interrupting `deadline run` (SIGTERM, SIGINT, SIGHUP) is a bounded stop: the record goes to `stopping` (`cancelled`), the command's group gets SIGTERM, then
    SIGKILL after `--grace` (a second signal escalates to SIGKILL at once). Nothing is announced or rerouted; `run` exits 128+signal.
13. The agent scan (`paseo ls` + `paseo inspect` per running agent) runs in a detached `deadline _agents` worker (throttled to one per 5 min, stamped at
    dispatch, one scan at a time by a lock), never inside the enforcement pass; `deadline ls --agents` still reads it synchronously.
    (`--on-expire reroute:PATH` stored PATH resolved against the registering shell's directory; the mode was retired 2026-11-07.) Interrupting `deadline run` after a notify-only
    expiry still stops the command (SIGTERM, then SIGKILL after `--grace`).
14. Cancelling `deadline run` keeps going until the whole process group is gone (also after the leader exited, bounded 10 s after SIGKILL), and
    a cancellation during an expiry stop is recorded (`cancelled`, grace clock kept) so no recovery or reroute runs. A terminal name whose owner notice
    is undelivered (retries left) or whose recovery order is unfinished cannot be registered again until settled (work untouched for 30 min no longer
    pins it). Corrupt records are quarantined only after a fresh read under their lock.
15. Start times are compared for zombies too (a recycled pid or leader that is already an unreaped zombie is `reused`, never an authorisation to
    `killpg` its live children). `extend` and `beat` are refused (exit 2) once the heartbeat timeout has elapsed, like the budget: a late call
    does not revive an expired deadline between sweeps.
16. `deadline run` does not mark a record `done` while members of the command's process group outlive its leader: the budget keeps binding them
    (stopped with 124 on expiry); once the group is empty it is `done` with the leader's rc. Registration records the start time it verified and refuses
    (exit 2) a target that vanished or changed meanwhile, never crashes.
17. A process group whose leader has exited is signalled only with a verified member: one seen alive earlier (`anchor`, pid + start time, refreshed on
    every pass while the leader is verified, and still in the group) or a live `deadline run` registrar; otherwise it is `unverified` (a recycled group id
    cannot be told from the original survivors). Start times differ after a reboot, so stale records never match. A `run` cancelled after its record was
    persisted but before the command was released removes that record (the command never ran: no lost-process notice).
18. On Linux the process identity token is `<boot_id>:<start tick>` (`/proc/sys/kernel/random/boot_id`), so a record from before a reboot never matches a
    new process with the same pid and tick. macOS `ps -o lstart=` is an absolute time and needs no boot id.
19. `deadline install` renders the state directory it was run with (`DEADLINE_STATE_DIR` or the default) into the job's environment and log paths, so the job
    sweeps the same records the registrations wrote. A `kill-failed` record queues its notice retry and still retries SIGKILL in the same pass.
20. `start` records a live non-leader member as the group's anchor at registration (not only on the first pass), so a leader that exits before the first
    sweep does not turn the registration into `lost`. When the owner stays unreachable through all 5 notice attempts, one Hermes ping says so (`notice.escalated`).
21. Names are compared case-insensitively (reserved `agents`, and two names differing only in case are refused: one file on a case-insensitive volume). The sweep
    advances only the record it re-reads under the lock; one deleted since its snapshot is skipped, never resurrected from the stale copy.
22. A record that still carries the retired reroute action is never silent: the worker queues a tracked owner notice (retried like any other) and
    pings the operator once ("reroute FAILED ... nothing replaced it"); nothing is dispatched. `deadline ls --json` shows the recovery outcome and whether
    the owner notice was delivered.
23. (Retired 2026-11-07 with the reroute action: the "outcome UNKNOWN" report of a reroute still running after `DEADLINE_REROUTE_WAIT`.)
