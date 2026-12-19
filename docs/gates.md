# The frontier allowance: `config/ade.toml [gates.frontier]` (2026-10-27; trimmed 2026-11-07)

`config/ade.toml [gates.frontier]` holds the frontier-model allowance; the other gate families were retired on
2026-11-07 (slim-down E7). Since 2026-11-09, `ade_gates.load_frontier` reads through `ade_config.load_effective`
(the unified file became the production source on 2026-11-16; frozen legacy fixtures retain the projection-format
acceptance tests, and `GATES_TOML` still isolates the gates domain for tests). Consumed by
`bin/route_agent.py` (frontier quota floors) and `claude/hooks/frontier_agent_gate.py` (Agent-tool Fable calls;
the `bin/acp-dispatch --frontier-reason` grant left with that shim, 2026-11-14). The Claude quota gates that shared the file
(the fleet governor's `[governor]` and the quota guard's `[quota_guard]` thresholds, the temporary gate profiles with
their floors, the `away` profile and the `conserve` alert rule) were deleted with their scripts; pausing at a quota limit
and resuming after the reset is the session-guard and usage-auto-resume Paseo plugins' job (PLAN D4). The 2026-10-26
text of this page is in git history.

## A. Loading the gate (`bin/ade_gates.py`)

A1. `ade_gates.load_frontier()` returns `(thresholds, info)`. The code default, `ade_gates.FRONTIER_DEFAULTS`, is the
fail-safe for the judged allowance. The Agent-tool hook asks before launching a frontier call. It applies when the selected gates source is missing, unreadable, not a regular file, or its frontier table is
missing or holds a non-number (`info["toml_error"]` says why), so the hook asks.
A2. The standing allowance is the `[gates.frontier]` baseline. A "higher is looser" key (every key but `*_min_left`) may
rise to its `[gates.floors.frontier]` numeric `bound` and takes the code default above it; a `*_min_left` key is never looser
(lower) than its code default, whatever the floors say. A replaced value is listed in `info["baseline_guarded"]`. The
direction comes from the code, never from a floor entry's `loosen`.
A3. **No env override of the numbers** (an agent can set an environment variable; the allowance must not widen that way).
`GATES_TOML` still redirects the file, so a CLI consumer started by an agent can be pointed at a self-written file: a
`frontier_judged` record in a dispatch record is an audit trail, not proof of a grant. The Claude Code hook takes its
environment from the Claude process. Same-user edits of the file (or of the shared checkout the hook's symlink resolves
through) widen it unlogged: the internal-trust ruling of 2026-11-07 accepts that.

| key | code default (fail-safe) | baseline (standing) | floor bound | meaning |
| --- | --- | --- | --- | --- |
| `frontier1_judged` | 0 | 1 | 1 | 1: an agent MAY pick the claude frontier model (Fable) on its own judgment, with a reason |
| `frontier2_judged` | 0 | 1 | 1 | the same for the codex frontier model (gpt-6-astra) |
| `frontier1_agent_calls_per_day` | 0 | 4 | 4 | Agent-tool Fable calls allowed without asking per America/New_York day |
| `frontier1_min_left` | 15 | 15 | (code default) | percent of the Fable cap that must be left (15 since 2026-11-07: the old guard's `watch_fable` stop); below it claude is not offered for `frontier` and the slice waits for the Fable window or goes to another frontier family (2026-11-13: never Opus; `bin/fable-wait`) |
| `frontier1_window_min_left` | 30 | 30 | (code default) | percent left on the tightest Claude window (the old quota guard's tight level: the stop signal) |
| `frontier2_min_left` | 60 | 60 | (code default) | percent left on the codex binding window |

## B. The Claude reading (2026-11-07)

B1. `ade_gates.read_guard_state()` (its name kept for its importers) returns `route_agent.claude_quota_state()`: the
merged quota snapshot's `claude` entry (`aiuse --available --json` first, `paseo usage ls --json` second;
`docs/model-routing.md` D) as `checked_at` (now minus that reading's own age), `remaining` (the tightest window),
`fable_left` (the Fable sublimit), `windows`, `source`, and `unknown` (why there is no reading: nothing reports claude, or
only a Paseo report whose status is not `available`). It replaced the quota guard's state file.
B2. `ade_gates.judged_guard_block(state, t, now)` blocks, in order: a missing state; an `unknown` one; no usable
`checked_at`; a reading older than 30 minutes (`GUARD_STATE_MAX_AGE_S`) or more than a minute in the future; no window
percentage; a tightest window under `frontier1_window_min_left`; no Fable reading; a Fable cap under `frontier1_min_left`.
Both sources already drop a non-exhausted window older than 25 minutes, so a reading between 25 and 30 minutes old
blocks as "no window percentage". An unknown Paseo report beside a fresh aiuse reading does not block: aiuse is the primary
reading, and the fail-closed rule applies when no source reports Claude.
B2a. **What changed from the quota guard (2026-11-07):** its `conserve` alerts (aiuse's pace projections, which could raise
the level to tight) are gone, so a projected exhaustion no longer stops judged use on its own; the window floor is one
number for the tightest window, so the 5-hour floor rose from the guard's 10 (critical) to 30, and the weekly floor stays
at 30 (the guard's tight); the Fable floor stays at the guard's 15. The Agent-tool hook uses `judged_guard_block`. Routing and reservations check the measured pool floors described in D3.
B3. The hook bounds its two quota reads to 5 s each (`ROUTE_AGENT_AIUSE_TIMEOUT`, `ROUTE_AGENT_PASEO_TIMEOUT` defaults it
sets) so it stays inside its 15 s settings timeout.

## C. What a granted allowance is

While the effective gate allows it (the standing baseline), an agent MAY use a frontier model where it judges it
significantly better than Opus 5.5, if it states why in one line. The checks, in order:

| step | `claude/hooks/frontier_agent_gate.py` (Agent tool, Fable) |
| --- | --- |
| gate | `frontier1_judged` and `frontier1_agent_calls_per_day` at least 1, else ask |
| reading | `judged_guard_block` (B2) passes, else ask |
| reason | a `frontier-reason: TEXT` line in the prompt, 10-200 characters, one line, no control or format character; else ask |
| cap | allowed-judged calls today (NY) below `frontier1_agent_calls_per_day`, counted from the log AND `agent-calls-day.json` (the larger) |
| record | log row `decision: allowed-judged` and the reason |

C1. **Operator ruling (2026-12-18).** “3. No count cap” for Astra and “We should also remove any other agent parallel limits.” Routing has no agent-count cap. Quota headroom, frontier floors, and machine-load admission govern dispatch.
C2. Unchanged by the allowance, as standing instructions (**not enforced by code since 2026-11-14**: those checks were `bin/acp-dispatch`'s `gate_policy`, which left with the shim): a frontier slice is advise-only (an exec role needed `ACP_OPERATOR_APPROVED=frontier-exec`), Fable at `xhigh`/`max` needs the operator's approval (it was `fable-xhigh`; `config/ade.toml [dispatch].fable_gated_efforts` still lists the efforts), and a frontier model is launched with `ade.kind=frontier` / through the Agent-tool hook; the stop signal (a short, stale or unknown Claude reading keeps the closed rules) is still enforced by `route_agent.py` and the hook.
Only the Agent-tool hook asks for a reason (the `acp-dispatch` grant path left with the shim, 2026-11-14).
C3. **Antigravity Gemini frontier slices (`antigravity-neon`, `antigravity-carbon`):** `antigravity-argon` retired on
2026-11-30 and was removed from `[dispatch].frontier_models`; `antigravity-neon` and `antigravity-carbon` are listed in
`[dispatch].frontier_slice_models` (`gemini-*-neon`, `gemini-*-carbon`) and draw shared quota when used
for `--kind frontier`.
C4. The hook, once a call is identified as a frontier call, asks on any error in its own state (state directory, lock,
log append, counter); the lock is polled for 5 s. The log, lock and counter are opened `O_NOFOLLOW|O_NONBLOCK` and checked
with `fstat` on the opened fd; the counter is written before the log row. Its settings entry carries `"timeout": 15` and
`"onFailure": "block"` (2026-10-27): a hook that cannot start blocks every Agent/Task call, and the live hook path is a
symlink into the shared `~/src/djbclark-ade` checkout.
C5. **To close the allowance:** a PR setting `[frontier]` back to the code defaults (`frontier1_judged`,
`frontier2_judged`, `frontier1_agent_calls_per_day` 0).

## D. Frontier reservations: the machine-wide ledger (2026-12-05)

D1. **Why.** Concurrent plans can see the same headroom. The ledger records each estimate at
`~/.local/state/djbclark-ade/frontier-reservations.json` (`ADE_FRONTIER_RESERVATIONS` overrides it for tests).
Writers use an exclusive flock, a temporary file, fsync, and atomic replacement.
D2. **Commands** (`bin/route_agent.py`; all take `--json`): `reserve --kinds frontier --pool POOL --holder ID --repo R --slice S
--ttl SECONDS [--estimate PCT (finite, 0-100)] [--consumer ID]... [--origin-server-id SID] [--target-server-id SID] [--operator-override REASON]` prints the reservation id (exit 0), 75 when refused (headroom, timed-out unreconciled settling row, or unreadable Paseo census), 1 when
the ledger is unreadable, 2 usage; `release ID [--unused]` (`--unused`, the launch never happened, drops a `held` row ONLY when it has neither a pending `launch_claim` nor bound `consumers`; an attached consumer must use normal settling `release`; a row already released has spent and is kept; 75 when a `launch_claim` is pending or `--unused` is passed on a row with bound `consumers`; 66: no such active reservation, or `--unused` on a released one); `renew ID --ttl S`; `attach ID
--consumer ID` (refused while a `launch_claim` is pending; `release`, `renew` and `attach` take an optional `--holder ID` that refuses a row another lead holds); `recover ID (--consumer AGENT_ID | --settle --operator-confirmed) [--holder ID] [--ttl S]` (holder-authorized recovery for a stuck pending `launch_claim`, even past original `until`: `--consumer` verifies via Paseo census that `AGENT_ID` carries `ade.launch_claim=<claim_token>`, binds `consumers=[AGENT_ID]`, clears `launch_claim`, and sets `until = max(until, t_commit + (ttl or DEFAULT_TTL_S))` from the post-verification commit clock so the recovered hold is never committed expired; `--settle --operator-confirmed` requires explicit operator attestation that neither the launcher process nor a daemon creation request is still in flight — because Paseo CLI lacks a server-side create receipt, an empty census alone cannot free an unresolved slot — verifies via live Paseo census that no live agent carries `ade.launch_claim=<claim_token>`, clears `launch_claim`, and transitions the row to `settling` at `t_commit` so its estimate stays charged until a verified post-release quota reading arrives, never dropping without settling; exit 75 fail-closed on missing `--operator-confirmed`, unreadable census, wrong holder, or mismatch); `ls [--pool P] [--check-holders]` (lists active reservations AND any unreserved live Paseo frontier consumers as `state: "unreserved"` rows; exit 1 on an unreadable ledger or unreadable Paseo census). `POOL` is a service name (`codex`, `claude`,
`antigravity-neon`); services sharing one quota pool (`shares_pool`: Neon and Carbon) share one slot. `--holder` defaults to `$PASEO_AGENT_ID`; `--estimate` defaults to the planner's slice estimate for that pool and repo
(measured history, `[dispatch.estimate_floor]` / repo overrides, or the 3% no-history fallback when unfloored; an
explicit `--estimate 0` stays `0`).
D3. **Reservation admission.** Under the ledger lock or NATS compare-and-swap, reserve checks release watermarks
and settlement deadlines, reads the Paseo census, and subtracts every active reservation and unreserved live frontier consumer
from pool headroom. Each held row covers at most one live consumer. The pool must be ready, the quota readable, the
applicable min-left floors satisfied, and both the default and requested estimate must fit. The
`frontier2_min_left` floor applies to every non-Claude frontier pool, including Codex,
Antigravity Neon and Carbon, and Cursor Grok. Named Claude accounts use the Claude floors. Admission checks the live reading after
existing held and unreconciled settling estimates and census charges. The requested estimate must fit the
available headroom. The last admission can take a pool below its floor by up to one slice estimate. The default scalar debit conservatively covers the applicable window estimates, including inherited estimates for shared pools. Fleet placement checks a proposed pool change against the wave's charges and preserves headroom for the remaining picks.
Fable sublimit and enough of it to cover the request. The settlement deadline is checked again after the census.

**Logged override (operator 2026-12-18, “1. Yes, logged override (Recommended)”).** Pass
`--operator-override "<reason quoting the operator>"` to `route_agent.py reserve`. It can bypass
`frontier1_min_left`, `frontier1_window_min_left`, and `frontier2_min_left`. Readiness, estimate fit, quota readability,
ledger integrity, settlement and the census still apply. The test census override is refused against the production
ledger. The reservation carries an override marker, and `ade-worker-run` automatically labels the agent
`ade.frontier_override=1`. Its optional `--operator-override REASON` records explicit operator authorization at launch
and requires an override reservation. Both commands refuse blank reasons. Each accepted flag writes one JSONL record
at `~/.local/state/djbclark-ade/frontier-overrides.jsonl` (0600, atomic append), with UTC time,
holder, pool, model, bypassed gates, reason, operation, reservation ID, caller `PASEO_AGENT_ID`, parent
PID, and working directory. Reasons over 500 characters are truncated and marked. A reservation is charged
before auditing and cannot launch until the audit is complete. The caller fields are audit provenance.
The flag records the caller's claim of operator authorization under ADE's peer-trust model.
D4. **Planning.** `plan` and `adjust` read the ledger and the live Paseo census and fail closed for frontier
slices if either is unreadable. They subtract each other holder's active estimate, all unreconciled settling estimates,
all unreserved frontier consumers, and each frontier slice picked earlier in the wave from
the pool's headroom. The planner unroutes `frontier` on any pool (and its `shares_pool` peers) with a timed-out unreconciled `settling` row (checked against a fresh post-census clock) or an unverified pruned-release reconciliation watermark, naming the cause and `aiuse --available --live` when `frontier` ends up unrouted. For `frontier` slices, placed `Choice.dispatch` emits `--reservation '<reservation>'` before `--` (and warns in `dispatch_warnings` until `--reservation ID` is bound). The holder's own `held` rows are skipped so a re-plan for the slice it already holds does not block itself;
`reserve` still counts every row, so a holder cannot over-reserve. `adjust` reads the same ledger and live census (`adjust --holder`, default `$PASEO_AGENT_ID`) and fails closed the same way. **Fail closed:** a ledger that exists but is not valid
(JSON, schema, duplicate ids, invalid `reconciled_at` watermarks) is never read as empty and never overwritten: every `frontier` slice of the plan comes back
unrouted with the reason, and `reserve` exits 1; non-frontier kinds plan as before with a warning. An unreadable/indeterminate Paseo census fails `frontier` slices closed in `plan`/`adjust`, exits 75 in `reserve`, and exits 1 in `ls`. A missing ledger file is empty.
D5. **Held through completion (not just launch).** A reservation stays `held` until `release` (the consumer finished) or its
`until` (the `--ttl` ceiling, default 3 h, max 24 h; `renew` extends). It is not released by launching. Archive or close the finished frontier worker when releasing its reservation so it does not remain counted as an unreserved live frontier consumer. Expiry is the backstop for
a holder that died; `ls --check-holders` adds `holder_live` from `paseo ls` for a human to judge, and does not reap.
**Auto-release when every consumer has finished (Issue #1631, 2026-12-18).** A holder that forgets `release` no longer keeps
the slot for the whole TTL. Lazily, at the start of `ls`, frontier `plan`/`adjust` (never a code or judgment plan) and `reserve`, `route_agent.py` reads a ledger snapshot and,
for each live `held` row that has bound `consumers`, no pending `launch_claim` and no pending operator override, takes a
`paseo ls -a -g` census (fresh, not memoised; the paired peer's census for a `<server_id>:<agent_id>` consumer). When EVERY
consumer is `closed` or archived (`archived` / `archivedAt`), the row becomes `settling` exactly as
`release` does (`released_at` = now, estimate kept until a post-release reading, D6) and carries
`auto_released = {at, consumers: {id: status}}`; one JSONL line (`reservation`, `pool`, `holder`, `consumers` with their
statuses, `operation: "auto-release"`) is appended to `frontier-auto-releases.jsonl` beside the ledger, and a stderr note names
the reservation and consumers. It fails closed: a consumer that is `running`, `idle` or `initializing` keeps the row held
(quiet, the normal case); a consumer that is missing from the census, listed twice, malformed, in any other status (`error`
included: only `closed` and archived are terminal), unreachable (host offline, unreadable `paseo ls`) or a bare id on a row that
targets another host leaves the row held and the stderr note gives the reason (a bare id on a row whose `target_server_id` is this host's own server id, as named-Claude and NATS rows record, is looked up in the local census; the local server id is verified first, else the row stays held); a row with zero consumers is never touched (use
`release`). The census runs OUTSIDE the ledger lock (it is slow: `paseo ls -a`, a peer host), so it never starves `attach`/`renew`/`release`/`reserve`; a short transaction then re-reads the ledger and settles a row only if it is still exactly the snapshot row, so a row that was attached, renewed, released or claimed meanwhile stays held until the next pass. There is no daemon and no hook. An already settling row is not a candidate, so a second pass changes nothing, and a
later manual `release` is the usual no-op. `ls --json` shows the settled row as `state: "settling"`.
D6. **Refreshed reconciliation (Issue #1348).** `release` turns a row `settling`: the estimate keeps being subtracted from headroom until a quota reading OF THAT POOL, CAPTURED AFTER the release, exists (`reading_at >= released_at`; the pool's own
`age_s` gives its capture time, only when `load_snapshot` marked it `age_own`: an age copied from the payload or the snapshot file proves nothing, and a missing age never reconciles; the clock is taken before the snapshot load, since the age is measured inside it). An unreconciled `settling` row is **never silently dropped on timeout**: once `SETTLE_MAX_S` (30 minutes, `settle_until <= now`) passes without a verified post-release reading, its estimate stays subtracted AND admission fails closed (`reserve` exits 75 and `plan`/`adjust` unroute `frontier` on that pool and its `shares_pool` peers, naming the timed-out reservation id(s) and telling the caller to run `aiuse --available --live`). **Pruning invariant & reconciliation watermark:** a write (`reserve`, `release`, `renew`, `attach`) prunes a `settling` row ONLY when it is BOTH `reconciled(row, reading_at)` AND past `settle_until` (never early before `settle_until`, and never on timeout while unreconciled), and advances the pool's `reconciled_at` watermark in the ledger to `max(released_at)` of pruned releases so another in-flight caller holding an older or unverified quota snapshot still fails closed until its own reading covers the watermark. While any release is unreconciled (or a watermark is newer than the reading), `plan` and `adjust`
re-read the quota past `route_agent`'s 30 s memo instead of trusting the reserved estimate; once a newer reading arrives the
row stops counting and the reading alone is trusted. aiuse's cache refreshes every 15 minutes, so run `aiuse --available --live`
to shorten the wait or clear a timed-out unreconciled hold.
D7. **Consumer identity and launch enforcement.** Each row records `holder` (the lead that owns the slot), `repo`, `slice` and `consumers` (the full agent
ids that actually draw on the pool; `--consumer` at reserve time, `attach` after launch, held-only). The ledger rejects symlink ledger/lock paths (`LedgerError`), canonicalizes the parent directory (`parent.resolve() / name`) so read, flock, and atomic replace always target one canonical file, and treats a path as an isolated test fixture ONLY when it lives in a different directory from `~/.local/state/djbclark-ade/` (rejecting APFS case-variant basenames, same-directory files, and hardlinks as production). **Production daemon pinning:** when operating on the production ledger, both `route_agent.py` (census/reserve/plan/adjust/recover) and `bin/ade-worker-run` (frontier/`--reservation` launch) refuse any non-default Paseo daemon target or binary override (`PASEO_HOME != ~/.paseo`, `PASEO_HOST`, `PASEO_DAEMON_URL`, `PASEO_TARGET`, `ADE_WORKER_RUN_PASEO`, `ADE_PASEO_BIN`, `ROUTE_AGENT_PASEO`, `ROUTE_AGENT_PASEO_BIN`, `ROUTE_AGENT_PASEO_LS_JSON`), pinning census, admission, launch, and recovery end-to-end to the local `~/.paseo` production daemon. `bin/ade-worker-run` parses the entire passthrough argv canonically (refusing post-positional options, ambiguous flags, blank briefs, spoofed `--label ade.launch_claim=...`, malformed `--env`/`-e` without `KEY=VALUE`, billing/backend/account `--env`/`-e` selectors such as `CLAUDE_CODE_USE_BEDROCK`/`CLAUDE_CODE_USE_VERTEX`/`CLAUDE_CODE_USE_FOUNDRY`/`ANTHROPIC_BASE_URL`/`OPENAI_BASE_URL`/`AWS_*`/`GOOGLE_CLOUD_PROJECT`/`CLOUD_ML_REGION`/`CLAUDE_CONFIG_DIR`/`CODEX_HOME`/API keys even before non-frontier classification, any non-allowlisted `--env`/`-e` key on frontier launches — redacting inline values and never echoing env values in diagnostics — and conflicting `--provider`/`--model` even under `--no-footer`). As a test-harness isolation guard, whenever `ADE_FRONTIER_RESERVATIONS` is set to an isolated directory, `ade-worker-run` refuses frontier launches unless `ADE_WORKER_RUN_PASEO` resolves to a different executable than installed `paseo`, `PASEO_HOME` resolves to a directory distinct from `~/.paseo`, `PASEO_HOST` is unset, and `PASEO_DAEMON_URL`/`PASEO_TARGET` do not point at local `:7263` loopback (this env guard prevents accidental rehearsal-ledger use against the local production daemon; it is a test-boundary check, not a sandbox against a custom test launcher deliberately dialing another endpoint). `ade-worker-run` enforces `--reservation <ID>` at launch whenever dispatching `--label ade.kind=frontier` or a `[dispatch].frontier_models` worker (`gpt-*-astra`, `fable`), fails closed on unresolved frontier-capable selections (unset model on `codex`/`claude` or unmapped named profiles such as `claude-mit/fable`, checking registered profile ancestry before `-mcp-*` stripping and Paseo's native `models[].isDefault` schema only), atomically binds each held slot to **one** owner-authorized launch (`holder` in `lineage(lead)`, `launch_claim` written under the ledger flock, stamped onto the launched worker as `--label ade.launch_claim=<claim_token>`, kept charged across `release`/`release --unused`/TTL expiry and released ONLY on definite pre-exec failure — never on a nonzero `paseo run` exit or ambiguous post-exec outcome; because Paseo CLI lacks a server-side create receipt, an ambiguous post-exec failure keeps both slot and headroom held fail-closed until either the created agent appears and is bound via `route_agent.py recover <ID> --holder <RECORDED_HOLDER> --consumer <AGENT_ID>` or the operator confirms that the launcher has exited and cannot still submit and no creation request is in flight on the daemon and runs `route_agent.py recover <ID> --holder <RECORDED_HOLDER> --settle --operator-confirmed`, which still retains the estimate in `settling` until a post-release reading arrives), prints shell-quoted (`shlex.join`) reserve/recovery commands (or prose when unresolved), and automatically calls `ade_frontier_reservations.attach(..., claim_token=...)` (requiring active unexpired `held` state, matching `launch_claim`, and no competing consumers, clearing `launch_claim` atomically; tokenless `attach` is refused while `launch_claim` is pending) with the spawned `agentId` after `paseo run` returns (warning loudly on stderr and recording `reservationAttached: false` + `reservationAttachError` in JSON if attach fails, never hiding `agentId`). Once a consumer is bound to a held row, `release --unused` is refused (exit 75) and normal settling `release` is required. `ls --pool POOL --json` lists every
active reservation row AND every unreserved live Paseo frontier consumer (`state: "unreserved"`, including excess live consumers beyond 1 per held row, charged conservatively at `max(global_floor, repo_floor)` so an uncorroborated `ade.repo` label cannot lower the estimate) on the pool and its `shares_pool` peers, so one coordinator can prove pool-wide coverage before it launches.
D8. **Limits.** The estimate is a planning number, not a measurement: the next reading is the truth (D6). For Claude frontier accounting, reservations and unreserved consumers subtract their estimate from `remaining`, measured `windows`, and `sublimits.fable`. Nested Fable sublimit entries never borrow their parent pool's capture age when they lack their own verified `age_own` (unknown provenance stays `None`). `reserve` requires fresh Fable sublimit provenance, and `reading_epoch()` requires post-release provenance to
reconcile Claude reservations and watermarks. Only frontier work uses this ledger. **Bypass defense:** `bin/ade-worker-run` enforces single-launch owner-authorized `--reservation <ID>` claiming at launch and auto-attaches the spawned consumer id, and the live Paseo census in `reserve`, `plan`, `adjust`, and `ls` accounts for any live frontier consumer launched outside `ade-worker-run` (e.g. direct `paseo run`) or excess live IDs attached to one held row against headroom (failing closed if Paseo cannot be queried, if live rows are malformed/indeterminate, or if `ROUTE_AGENT_PASEO_LS_JSON` is set against the production ledger). A consumer started completely outside Paseo (not visible to `paseo ls`) or spawned concurrently after the census snapshot remains outside the census. Non-`frontier_models` slice models (`gemini-*-neon`, `gemini-*-carbon`, `grok-*`) count in the census and require `--reservation` only when labelled `ade.kind=frontier` (ordinary `code`/`judgment`/`research` workers and interactive leads on Neon/Carbon are not frontier slices). Unreadable or hostile ledger
contents (bad JSON or UTF-8, nesting, NaN, out-of-range or too-large numbers, invalid `reconciled_at` watermarks) are `LedgerError`s: exit 1, never a traceback and never empty.
D9. **Cross-host shared NATS CAS ledger (`ADE_FLEET_FRONTIER_NATS=1`, 2026-12-06).** When `ADE_FLEET_FRONTIER_NATS=1` is set on an enrolled host (with `ADE_FLEET_STATE_V1` provisioned via `ade-coord broker provision-fleet --confirm ADE_FLEET_V1` and a live `ade-coord` daemon; ignored when `ADE_FRONTIER_RESERVATIONS` points to an isolated test ledger), `CoordNatsLedgerBackend` stores the ledger as a single JSON record at key `frontier.ledger` (subject to `ade-coord`'s 24 KiB `MAX_STATE_BYTES` cap, roughly 50–60 concurrent/settling rows) through `ade_coord.call("fleet state get" | "fleet state cas")` with compare-and-swap retry (`NATS_CAS_MAX_RETRIES = 8` on `ade_coord.FleetConflict`) and mirrors committed writes into a separate sibling file (`<ledger>.nats-mirror.json`) under its own flock without overwriting the local ledger file (reads/`view()` stay unlocked); if the local ledger file still contains active rows or watermarks, NATS mode fails closed with `LedgerError` until local reservations are drained and the empty local file is moved aside after quota refreshes (`aiuse --available --live`), so mixed-mode runs never silently drop holds. Any broker/daemon failure also raises `LedgerError` and fails admission closed. Every NATS-mode row always stamps both `origin_server_id` and `target_server_id` (`route_agent.py reserve` accepts `--origin-server-id` / `--target-server-id` and auto-resolves the local pinned Paseo `serverId` when omitted in NATS mode, failing closed if unreadable); `ade_frontier_reservations.py` provides the `claim_launch` / `verify_remote_claim` / `attach(..., expected_target_server_id=...)` handshake wired into `bin/ade-worker-run` (`--target-host`, `--remote-frontier-claim-token`, `--lead-server-id`), all NATS/cross-host `settling` rows require a `+5.0 s` clock-skew reconciliation margin (`CLOCK_SKEW_MARGIN_S`), and cross-host `route_agent.py recover` requires host-qualified `<target_server_id>:<agent_id>` and queries the target server's live Paseo census via the pinned production `~/.paseo` daemon (`paseo host ls` / `--host`), failing closed whenever the target host is offline, unreachable, or overridden via `PASEO_HOME`/`ROUTE_AGENT_PASEO_BIN` (see [docs/fleet-load-distribution.md](fleet-load-distribution.md) §VIII).

D10. **Migrating local ledgers & config-driven activation (`ade-fleet frontier migrate`, `[fleet].frontier_nats_ledger`, 2026-12-09).** Rather than relying on per-shell `ADE_FLEET_FRONTIER_NATS=1` exports, NATS mode can be activated persistently via `[fleet].frontier_nats_ledger = true` in `config/fleet.toml` or `~/.config/djbclark-ade/fleet.toml` (defaults to `false`; explicit `ADE_FLEET_FRONTIER_NATS` env var still overrides config, with `0`/`false`/`no` forcing local mode and corrupt fleet config failing closed with `LedgerError`). To cut a host over cleanly without hitting the `D9` unmigrated-local-watermarks guard:
1. Run `ade-fleet frontier migrate --dry-run [--allow-settling] [--ledger PATH] [--json]` to inspect what would be merged.
2. Run `ade-fleet frontier migrate [--allow-settling] [--ledger PATH] [--json]`:
   - Exits **`0`** on `already_clean` (no local ledger), `dry_run`, or `migrated`.
   - Exits **`75`** (`Refused`) fail-closed whenever any local `held` row or pending `launch_claim` exists, or when `settling` rows exist without `--allow-settling`.
   - Exits **`1`** on `LedgerError` / NATS / I/O failures.
   - When `--allow-settling` carries local settling rows into NATS, each row is stamped with `origin_server_id`/`target_server_id` so the `+5.0 s` cross-host `CLOCK_SKEW_MARGIN_S` applies on every peer host.
   - Monotonically merges `reconciled_at` watermarks (`max(remote, local)`) via CAS on `ade.fleet.v1.frontier.ledger`, strictly writes sibling `<ledger>.nats-mirror.json`, and atomically archives the local ledger to `<ledger>.migrated-<YYYYMMDDTHHMMSSZ>` (mode `0600`, collision-safe).
3. **Activation ordering:** Because step 2 creates `<ledger>.nats-mirror.json` (which intentionally blocks local-mode admission to prevent split-brain), immediately enable `[fleet].frontier_nats_ledger = true` in the host's fleet config (or export `ADE_FLEET_FRONTIER_NATS=1`) right after migrating every enrolled host that has passed `ade-coord fleet doctor`.
