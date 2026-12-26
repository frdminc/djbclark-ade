# Failsafe quota recovery and in-time handoff (design, 2026-12-19)

Status: design only. No code, schedule or config changes ship with this doc. Revised 2026-12-19 after the adversary
review of PR #1683 at head `057d2ddf` (findings H1, H2, M1 to M8, L1 to L7), the operator rulings in section VII, and
the round-2 review at `3670e5c9` (N0 to N11, the L2 remainder), and the round-3 review at `5753ed93` (M1, M2,
L1 to L7: `ade-worker-run` now reserves the worktree before it launches, and every lock state has a lease), and the
round-4 review at `f8ad4f29` (N1 to N6: an uncertain reservation is kept until its agent can no longer appear,
every launch leaves a worktree history entry, and the brief check is mandatory).

Operator directive, 2026-12-19: "We need to have a robust, failsafe system to recover whenever an agent runs out of
quota, and also to try to do handoffs in time". Standing directive, Carried 70 (2026-11-17): re-handoff a stuck,
broken or errored session to a healthy pool on its own, without asking the operator first.

Trigger incident (issue #1677, vps-hub, 2026-12-19): three tendcf Pi workers on `pi` / `anthropic/claude-opus-5-5`
died with HTTP 400 `invalid_request_error` "You have reached your specified API usage limits. You will regain access
on 2027-01-01 at 00:00 UTC." aiuse still showed the pool usable (credits, not the Console spend cap). The lead latched
the pool by hand and the owning lead re-dispatched by hand. PR #1678 automates the latch for that one case; it merged
on 2026-12-19 as `90777d82`. This doc builds the rest around it.

Umbrella item: Carried 173 (`docs/queue.d/carried/173-failsafe-quota-recovery.md`). It folds in Carried 59, 65, 68, 69, 70, 73, 82, 156 and 159.

**Invariant: never two writers in one worktree.** Every rung first wins the worktree's arbitration (IV.L) against
the lead's own manual recovery: the pass and `ade-worker-run` take the same leased lock file before they act or
launch, so the pass never acts on a worker the lead already replaced, resumed or is replacing right now. A recovery
then either continues the same agent (rung 0, III.A) or starts a successor only after a durable tombstone (IV.J) and
a process fence (IV.K) prove the old agent cannot resume and nothing of it still writes. Until the tombstone slice
(slice T) and the daemon-side guard check (slice 4b) land, the pass may not start a second agent: it observes,
latches and notifies (VI).

## I. What exists today (verified 2026-12-19 against `origin/master` 4aca41bc; #1678 re-checked at `90777d82`)

### A. Detection

1. **Launch receipts and the NO-REPORT watcher.** `bin/ade-worker-run` writes one receipt per launch
   (`bin/ade-worker-run:2613` calls `write_receipt`, `bin/ade_no_report.py:131-154`) under
   `~/.local/state/djbclark-ade/no-report/` (`bin/ade_no_report.py:69-73`). The receipt holds `launch_id`, agent, lead,
   cwd, slice, workspace, report and done paths (`:148-150`). It does not hold the brief, the kind, the role, the effort
   or the model. It is written only when the report still holds just the stub (`bin/ade-worker-run:2606-2612`). The
   watcher reads `Status` from `paseo agent inspect` (`bin/ade_no_report.py:208-224`), writes a `NO-REPORT:` done marker
   and sends one notice. It never retries (`bin/ade_no_report.py:1-17`). Its job is `chosen = false` and macOS only
   (`config/ade.toml:1835-1846`): it runs nowhere by default.
2. **Sub-agent stalls.** `bin/ade_subagent_stalls.py:138-142` defines four classes. `CLASS_API = "api-error-quota"`
   is set when the last transcript record is Claude Code's synthetic API-error ending (`isApiErrorMessage` or
   `model: "<synthetic>"`, `:805-817`, `classify` at `:1036-1044`). It is never resumed (`:1018-1021`). Verified
   2026-12-19: this class lumps credits, quota **and authentication** together (`:140`, `:806`). It cannot tell a spend
   wall from a logged-out account.
3. **Agent sweep.** `bin/ade-agent-sweep:15-20` runs `ade-supervisor-scan`, `ade-progress scan --yes`,
   `ade-subagent-stalls --notify` and `ade-lead-of check --notify` every 300 s, each step under one shared
   `STEP_TIMEOUT = 180` (`:22`). It is **macOS only** (`config/ade.toml:1807-1818`). On Linux only
   `ade-progress scan --yes` is scheduled (`config/ade.toml:1794-1804`).
4. **Supervisor scan and re-handoff.** `bin/ade-pi-stuck:1-22` flags live Pi agents on an exhausted account and any
   agent in `error`, **on every provider**. Non-Pi agents get no alternative (quality downgrade and cross-vendor data
   move). `bin/ade-supervisor-scan:1-18` turns that into a once-per-finding lead message. It **runs on macOS as step 1
   of `ade-agent-sweep`** (`bin/ade-agent-sweep:16`); only its standalone job is retired (`config/ade.toml:1955-1960`).
   Only `bin/ade-supervisor-rehandoff:1-16` is Pi-only: it drives `ade-self-session handoff --predecessor UUID
   --route-kind code` for Pi entries, needs `PASEO_AGENT_ID` (a launchd run fails closed), and nothing schedules it.
   So error detection runs on macOS for every provider; automatic re-handoff runs nowhere; on Linux neither runs.
5. **Queue age.** `bin/ade-queue-age` (docs/queue-age.md) reads stranded queued messages. It sees a message held by a
   dead agent, not the death.
6. **Burn alert.** Verified 2026-12-19: `agent_stats.py` is not in this repo. It is
   `~/ops/site-public-djbclark/bin/agent_stats.py`. `burn()` (`:450`) projects hours-to-empty linearly from the worst
   window over 72 h, but only for `HERMES_POOLS = ("opencode-zen", "clinepass")` (`:447`). It is called from a report
   at `:400` and the `burn` subcommand at `:646`. No 6 h scheduler exists in djbclark-ade, site-public or site-private
   (the adversary review of PR #1683 searched all three). So **AGENTS.md standing order 7 is stale** where it says the
   "`agent_stats.py burn` alert (every 6h, 48h ahead) governs pool exhaustion": nothing runs it. Order 7 is
   operator-issued text, so this doc does not edit it; Carried 173 carries the correction as a follow-up, and slice 6
   is the replacement.
7. **Quota signals.** `bin/quota_signals.py` (read-only) already projects each window's remaining percent at its reset:
   `projected = left - ratio * 100 / duration * minutes` (`:172`), `conserve` when the deficit passes
   `conserve_deficit_percent` (`:174`, `config/quota-signals.toml`, 5). Unknown never grants quota (`:66-95`). It is
   advisory and nothing acts on it. `bin/quota_nudge.py` prints the same advice at batch boundaries
   (docs/quota-advisory.md).

### B. Prevention

1. **Routing.** `bin/route_agent.py plan` has `--exclude` and `--exclude-pool` (`:6538-6548`), so a re-route can skip
   the failed pool and its shared-quota siblings. `adjust` moves kinds off a pool under its floor with hysteresis
   (`:6568`, `config/ade.toml:179-187`: `restore_margin = 10`, `min_dwell_seconds = 900`). `[routing].never_route`
   (`config/ade.toml:120`) holds `hermes`, so `plan` and `--auto-route` never pick a Hermes successor.
2. **Pi latch.** `pi_blocked_services()` reads the host-local
   `~/.local/state/ade/pi-defaults/blocks.json`. A malformed file blocks Pi routes.
   Latches key on the Pi service or its exact configured account namespace.
   A daemon-error latch expires at the stated UTC reset or, when no reset
   is stated, one configured TTL after the snapshot's `updatedAt`. A current
   error inspected by the dispatch detector or CLI may use inspection time
   when the daemon omitted the timestamp. A repeated idle observation still
   needs its original timestamp when the provider supplies no reset. Manual
   and legacy latches without an expiry remain until cleared. See [Pi defaults](pi-defaults.md#c-failure-and-recovery).
3. **PR #1678** (merged 2026-12-19 as `90777d82`) adds `classify_cap()` (`bin/pi_defaults.py:133`): an HTTP status plus JSON envelope from
   the daemon's `lastError`, matched to three rules: a 400 `invalid_request_error` whose message starts with "You have
   reached your specified API usage limits.", a 402/429 `billing_error` with cap wording, and a 402/429
   `insufficient_quota`. `latch_from_snapshot()` (`:164`) maps the model to a Pi service and calls `update_block`.
   `_latch_worker_cap()` (`bin/ade_no_report.py:563`) joins receipts to errored Pi snapshots.
   `ade-progress scan --yes` calls it unconditionally (`latch_only=True`) every five minutes, so on Linux the latch
   now fires. It latches. It does not re-dispatch and does not parse the reset date. **Gaps in #1678** (a
   follow-up, covered by slice 1, II.B.1 and II.B.3): it does not match Anthropic's 400 "credit balance is too low"
   envelope, nor the "workspace API usage limits" wording, which its `startswith` misses. Issue #1679 (a bare
   `opencode-go/` model can latch the whole go service) is its other open follow-up; slice 2 fixes it or depends on it.

### C. Recovery and handoff

1. **`bin/ade-self-session`** (docs/self-session.md). **Carried 59 is mostly superseded.** Cross-provider handoff now
   exists: `--provider PROVIDER/MODEL` (docs/self-session.md section C), `--work-profile` / `--auto-route` through
   `route_agent plan` (section I, `:1226`), and cross-agent `--predecessor AGENT_ID`, which accepts a predecessor in
   `error` (`bin/ade_self_session.py:2367`, docs/self-session.md:112-125). What is left:
   - `--route-kind` supports a Pi destination only (docs/self-session.md:935-936).
   - Non-Pi to Pi handoffs are refused outside `--route-kind` / `appoint` (`:25`).
   - Hermes is a same-provider successor only (`bin/ade_self_session.py:1628`), and `--auto-route` cannot pick Hermes
     (I.B.1). Leads are moving to Hermes (`config/ade.toml:293-298`).
   - Frontier models are never inherited automatically (`bin/ade_self_session.py:2590`).
   - A dead incumbent is out of scope: "This is coordinated takeover, not autonomous recovery of an unavailable or
     dead incumbent; such a case remains blocked without a separate verified observer"
     (docs/self-session.md:1003-1005).
   - A checkpoint must be written by someone who knows the work (section A). A lead that is already dead cannot
     write one.
2. **Send guard and `bin/ade-revive`.** `ade_send_guard.decide()` (`bin/ade_send_guard.py:336`) redirects a send only
   for a completed or acknowledged self-handoff record (`handoff-<predecessor>.json`, read by
   `bin/ade_lead_succession.py:129-158`). It lets a send to an archived agent through when the **sender owns it**
   (`owner_proof`, `:266`; operator ruling 2026-11-21) or `allow_archived` is set. It does not read the `ade.retired_to`
   label. `bin/ade-revive` calls the same `decide()` (`:14-19`): it refuses replaced or handed-off agents and revives an
   owned archived worker. So **today an archived, fenced worker can be revived by its own lead** with one message.
   This is the hole H1 found; IV.J closes it.
3. **`bin/ade-net-resume --quota`** resumes a Pi agent stopped by a provider window once aiuse shows the reset. It
   covers the z.ai 5-hour code-1308 line only (`bin/ade-net-resume:60-65`). Windows over 360 minutes never qualify,
   and auth, billing, credit and balance lines are excluded (docs/net-resume.md:148-237). `--transition-below` sends a
   preventive transition request below a remaining percent (`:105-147`). The template is not loaded and no margin is
   approved. A lead that replaces a quota-stopped agent must archive it, or the agent may be resumed later (`:234`).
4. **Daemon plugins** (Paseo; they run inside the daemon, so no PATH shim or Claude hook sees them). Source read on
   vps-hub, 2026-12-19:
   - **usage-auto-resume** (v1.4.5): its `agent.archive.after` hook forgets the agent (`index.server.ts:70-73`), and
     the due-time gate cancels a pending resume when the agent is archived (`server/decisions.ts:105`) or its provider
     or model changed (`:106-107`). It never resumes an archived agent.
   - **paseo-session-guard** (0.5.1): pause restore and resume skip an agent with `archivedAt` and cancel the pause
     when the agent is archived, closed, or changed provider or `lastUserMessageAt` (`server/engine.ts:233`,
     `:412-416`). It checks at its own evaluation time, so a pending pause is not cleared at the moment of archive: if
     another path un-archives the agent first, the pause can still fire. Live read, 20:15Z: `enabled: true`, no pauses,
     `usedPct: null` for every provider, so on vps-hub it has no usage to act on.
   - **session-recovery** continues unfinished sessions after a daemon restart; `archived` is a terminal reason
     (`shared/contracts.ts:28`, `:42`; `index.server.ts:23`).
   - **reopen-archived** is an operator UI action (⌘K) that un-archives an agent (`index.server.ts:13`). It reads no
     ADE state.
   - **ade-retired-guard** (this repo, `plugins/ade-retired-guard`, #1160, docs/archived-send-guard.md section 7) is
     ADE's own daemon guard. It hooks `agent.open.before` and throws on an interactive open of an agent labelled
     `ade.retired=1`, so Paseo rolls back `archivedAt`. That covers prompts from MCP (`send_agent_prompt` from any
     client), WebSocket and CLI, which no PATH shim or Claude hook sees. Read-only history opens pass; the escape
     hatches are `ade.retired=0` or `ADE_ALLOW_RETIRED_OPEN=<exact uuid>`. `bin/ade-archive-retired` (scheduled through
     `bin/ade-pin-sweep`) re-archives retired agents as a backstop, **on macOS only**: the `ade-pin-sweep` job row
     has `platforms = ["mac"]` (`config/ade.toml:1821-1833`), so on vps-hub, where #1677 happened, nothing
     re-archives and the plugin alone covers these opens (slice 4b adds a Linux job). Not verified here: that it is installed on every
     host, and that `agent.open.before` fires for reopen-archived's `unarchiveAgent` and for `paseo agent reload`
     (`refresh_agent_request`, `bin/ade-revive:23-25`).
   The third-party plugins read none of ADE's ledgers and honour only `archivedAt`, so they are safe only while the
   agent stays archived; ade-retired-guard keeps a `ade.retired=1` agent archived against prompts.
5. **`bin/paseo-set-model set <agent> <model>`** switches a live agent's model in place through the daemon's
   `set_agent_model_request`: same agent id, same session, also mid-turn (`bin/paseo-set-model:1-12`). It refuses a
   provider other than the agent's, so it changes pools only where one provider spans several pools: Pi namespaces
   (`anthropic/`, `go/`, `zai/`, ...) and per-model sublimits. Venice targets are refused by `ade_venice_guard`. It
   re-fetches the agent and exits 4 when the model did not change. Whether it works on an agent in `error` is not
   verified (slice 4).
6. **Context.** `claude/hooks/context_size_nudge.py` prompts compaction or handoff by context size. `bin/context-watch`
   reports it (docs/context-hygiene.md). Neither reads quota.
7. **Claims.** `bin/ade_claims.py` has `delegate` (lead to worker, `:3777-3781`), `successor-of` (self-handoff,
   `:3782-3786`) and `rebind-owner`, which is for the plugin only (`:3770-3776`). No sanctioned command moves a dead
   worker's claim to its replacement. `ade-git-guard` refuses git writes into a workspace another owner has claimed
   (docs/git-guard.md).
8. **Watcher lifecycle.** `skills/watch/SKILL.md:156-164` (section 3b) defines single-instance watchers and the
   `RETIRING` / `RETIRED` sequence. AGENTS.md order 14 makes the djbclark-ade LEAD keep a watcher live.
   `bin/load-watch watcher show` names the registered watcher per host.
9. **`bin/ade-worker-run` report paths and directories.** For a generated (unlabelled) report it never reuses an
   existing report: it takes `<slice>-N-report.md` (`:51-52`, `:1090-1097`). A labelled report is reused only when its
   `.done` does not exist (`:1059-1063`). A worker joins the lead's existing box with `--workspace` and opens a new
   `--new-workspace local` box only when there is none (`:25`, `:2370`); either way the box is local. The worker
   **starts in the window's primary checkout**, not in its linked worktree: the worktree travels in the brief by
   absolute path (`:2318-2348`), and the receipt records the primary checkout as `cwd` (`eff_cwd`, `:2572`). The
   worktree claim handover runs at launch (`claimId`, `claimAction`, `:39`, `:1216`).

### D. The gap in one line

We detect most deaths. We latch one Pi case (#1678). We forecast without acting. We never re-dispatch a worker,
never recover a dead lead without a person, nothing stops an archived agent from being revived beside its
replacement, and on Linux most detectors do not run.

### E. Queue items this design folds in

1. **Carried 59** (same-provider self-session): mostly done (I.C.1). The rest goes to slice 5: non-Pi first-turn
   adapters, and a dead-predecessor path.
2. **Carried 65** (continuation after network loss): out of scope for quota. This design keeps quota and auth apart
   from transient errors, as 65 asks. `rate-limit` stays with the retry path (II.D).
3. **Carried 68** (quota-probe freshness): a hard input. Stale or unknown readings never qualify a re-route and never
   trigger a preemptive act (IV.C, V.A).
4. **Carried 69** (workspace layout): the successor reuses the dead worker's workspace and window, so recovery adds no
   windows (IV.E).
5. **Carried 70** (automatic re-handoff of stuck sessions): slices 3 to 5 build it for the quota classes.
   `unknown-error` keeps the stuck-session path.
6. **Carried 73** (pool pin and successor verification): routing gates (IV.C); first-real-turn proof for every
   successor (slice 5); the go-accounts catch-all is `auth`, not quota (II.B.10).
7. **Carried 82** (quota walls strand agents): dead lead recovery (III.B.2); the classifier names the provider and
   the class (slice 1).
8. **Carried 156** (fallbacks other than claude): decides which pools a judgment or frontier slice may move to
   (ruling 4).
9. **Carried 159** (pre-reserve handoff): the forecast tiers (V).

## II. Failure taxonomy

Each class has a fixed id. The classifier returns one class, a confidence level and a rule id. Raw provider text is
never stored. Evidence is the rule id, the HTTP status, the error type and a SHA-256 of `lastError`.

### A. Classes

| Class | Meaning | Action | Latch |
|---|---|---|---|
| `spend-cap` | a hard cap until a date (Console spend limit, tier monthly cap) | re-route now | until the parsed date, else until the operator clears it |
| `window` | a rolling 5 h, daily or weekly window with a reset time | wait if the reset is soon and a resumer covers it (II.D), else re-route | until the reset plus grace; expires by itself |
| `balance` | a prepaid balance or credit pool at zero | re-route now | until the operator clears it (a top-up is not proof, pi-defaults C4) |
| `rate-limit` | a transient 429, 529 or overload | retry in place with backoff; never re-route on one | none; only a breaker after repeats (II.D) |
| `auth` | 401, 403, failed login, missing managed credential | **never latch, never re-route silently**; notify lead and operator | none |
| `unknown-error` | an error state with no matching rule | Carried 70 stuck path: probe resumability, then notify | none |

### B. Per-provider signatures

Confidence: **confirmed** means a structured envelope matched (status, type and fixed wording). **corroborated** means
text matched and aiuse or `paseo usage` shows the same pool exhausted. **suspected** means text only. Only confirmed
or corroborated quota classes may latch or re-route. Suspected ones notify.

1. **Anthropic API spend limit (via Pi `anthropic`, or any API-key client).** HTTP 400 `invalid_request_error`,
   message starts "You have reached your specified API usage limits". The "workspace API usage limits" variant is the
   same class. Class `spend-cap`. Parse "regain access on YYYY-MM-DD at HH:MM UTC" as `until`. Anthropic documents
   that the Claude Code workspace may return 429 for the same limit. Source: `lastError` on the Paseo snapshot.
   Confirmed. #1678 matches the first wording only (its `startswith` misses the workspace variant); slice 1 matches
   both on the fixed phrase "API usage limits" inside a 400 `invalid_request_error` or 429 envelope.
   On 2026-12-20 at 14:15:26 UTC, aiuse showed 74.73% remaining for
   `anthropic:claude_api` while Anthropic returned HTTP 400 with this
   signature and a reset of 2027-01-01 at 00:00 UTC. The existing vps-hub
   latch took precedence over displayed headroom. The Pi latch stores the
   parsed UTC expiry when the response states one.

2. **Anthropic tier cap.** HTTP 429 `rate_limit_error` naming `enforced_spend_limit_reached`. Class `spend-cap`,
   `until` 00:00 UTC on the first of next month. Without that name a 429 `rate_limit_error` is `rate-limit`.
3. **Anthropic credits.** HTTP **400 `invalid_request_error`**, "Your credit balance is too low to access the
   Anthropic API" (this repo's own record: docs/slim/tui-retire-plan.md:21; Claude Code issue reports show the same
   envelope; an SDK issue debates whether it should be 402). Class `balance`. **#1678 does not match it**: its 400 rule
   needs the spend-limit wording, and its `billing_error` rule needs 402 or 429. Slice 1 must cover it, as the 400 form
   and, defensively, a 402 `billing_error` with the same wording. Until slice 1 lands, this death falls through to
   `unknown-error` and is notify-only.
4. **OpenAI API.** HTTP 429 `insufficient_quota` (prepaid at zero or billing hard limit). Class `balance`. A plain 429
   `rate_limit_exceeded` is `rate-limit`.
5. **Codex with ChatGPT login.** "You've hit your usage limit" with either "try again at TIME" (class `window`,
   `until` = TIME) or "try again later" (class `window`, no reset: treat as unknown reset and re-route). Community
   reports (2026) show this message while `/status` reads plenty left. So it is **suspected** unless aiuse
   corroborates. Source: the Paseo snapshot `lastError` or the timeline's last `error` item; verify which one carries
   it in slice 1.
6. **xAI Grok.** HTTP 402 "Grok Build usage balance exhausted" (Carried 82, docs/pi-services.md:47). Class `balance`.
7. **z.ai.** 429 code `1308` "Usage limit reached for 5 hour" (`bin/ade-net-resume:61`). Class `window`; the reset is
   from aiuse. Code `1302` is a rate limit. `1113` is a balance (`bin/ade-net-resume:73`).
8. **Gemini and Antigravity.** HTTP 429 `RESOURCE_EXHAUSTED`. The `QuotaFailure` detail names the metric: a
   per-minute metric is `rate-limit`; a per-day metric or a spend cap is `window` or `spend-cap`. `RetryInfo` is a hint
   only: Google forum reports show a `1s` delay on a daily limit. A bare "Resource has been exhausted" with no detail
   is suspected `window` with unknown reset.
9. **Claude Code synthetic ending** (any Claude Code session or Agent-tool sub-agent). The last transcript record has
   `isApiErrorMessage` or `model: "<synthetic>"` (`bin/ade_subagent_stalls.py:805-817`). Today one class. Slice 1
   splits it by the record's text: a usage limit with "resets TIME" is `window`; "out of usage credits" or "credit
   balance" is `balance`; "Failed to authenticate", "invalid API key" or "/login" is `auth`; anything else is
   `unknown-error`.
10. **Pi RPC `error` state.** Snapshot `status: "error"` with `lastError` framed as `HTTP NNN {json}` and an optional
    `(stopReason=error, model=...)` suffix (parsed by #1678). Rules 1-8 apply to the JSON. A Pi error without a
    matching envelope is `unknown-error`. "Managed Go credential unavailable" is `auth` and proves nothing about the
    upstream (Carried 73 d).
11. **Auth everywhere.** 401, 403, "API key auth failed", "Failed to authenticate", OAuth refresh failures. Class
    `auth`. It never latches a pool and never moves work to another pool: a re-route would hide a credential problem
    and move data across accounts. It notifies the lead and pings the operator, deduplicated (IV.G).

### C. Where each signal is read

1. Paseo snapshot (`paseo agent inspect --json`, or the daemon list used by #1678): `status`, `lastError`, `provider`,
   `model`, `UpdatedAt`, `PendingPermissions`, `Archived`, labels. Primary for Pi and Paseo-run agents.
2. Paseo timeline: the last `error` item, read with `iter_agent_timeline_pages` (a method of the Paseo client,
   `bin/ade_paseo_client.py:1503`, used by `_turn_ended` in `bin/ade_no_report.py:227-251`). A fallback when
   `lastError` is empty.
3. Claude Code transcript JSONL: the synthetic record. Sub-agents and Claude sessions.
4. Launch receipts: who launched the agent, the slice, the report and done paths, and (after slice 4) the routing
   inputs (III.A.7).
5. aiuse and `paseo usage ls --json`: **corroboration only, never the trigger.** The incident shows aiuse can read
   usable while the Console cap blocks every call.

### D. Wait or re-route (operator ruling 3)

1. `spend-cap` and `balance`: re-route now.
2. `window` with a known reset: wait only when **both** hold:
   - the reset is within `wait_max_minutes` (30 for a worker, 20 for a lead; ruling 3);
   - a **verified resumer covers that pool on that host**: `ade-net-resume --quota` for the z.ai 1308 window, only
     where its job is loaded; usage-auto-resume or session-guard for Claude and Codex, only where the plugin is enabled
     and its live status shows non-null usage for that provider. The pass reads coverage live each run, never from
     config.

   Otherwise re-route. A waiting episode has a deadline, the reset plus 15 minutes. If the agent has not resumed by
   then, the pass re-routes. Slice 3 tests an uncovered pool (no resumer: re-route at once) and a missed deadline.
3. `window` with an unknown reset: re-route.
4. `rate-limit`: the provider client and Paseo retry. The recovery pass acts only when the same agent has had three or
   more `rate-limit` errors in 30 minutes and is now `error`. It then treats the agent as `unknown-error`. It never
   latches on a rate limit.

## III. Recovery per role

One scripted pass, `bin/ade-quota-recover` (module `bin/ade_quota_recover.py`), does detection, classification,
latching and worker recovery. It never calls a model. It runs as **its own step** with its own timeout: a new step in
`ade-agent-sweep` on macOS, and its own `ade-sched` job on Linux (not inside `ade-progress`, whose 180 s step budget a
fence plus launches can overrun; L4).

### A. Worker (dispatched by `bin/ade-worker-run`)

1. **Detect.** A receipt joins an agent whose snapshot is `error` with a classifiable `lastError`, with no pending
   permission, archived false, and a receipt younger than 48 h. Classification happens while the agent is in `error`:
   daemon idle collection turns `error` into `closed` and drops `lastError` (docs/net-resume.md:150-152), so a
   `closed` agent continues only an episode opened earlier; a `closed` agent with no episode is `unknown-error`.
2. **Classify** (II). Stop at `auth` or `unknown-error`: notify only.
3. **Latch** the failed service with its `until` (IV.B). Pi services use #1678's writer; the same file gains non-Pi
   services in slice 2.
4. **Tell the lead at once.** One queued message at detection, before any act: "quota-recover holds episode X for
   worker Y in worktree Z; do not re-dispatch it. To handle it yourself, run `ade-quota-recover episode preempt
   --episode X`, or launch with `ade-worker-run --preempt-recovery X`." The pass has no `PASEO_AGENT_ID`, so it sends
   through the shared `--origin` helper (`bin/ade_send_origin.py`, label `ade:quota-recover`) as a Class 2 item
   (actionable asynchronous, docs/messaging-architecture.md). On fork 13 an unmarked script send stays held after a
   Stop, and a script cannot promote its own message to a soft steer, so a busy lead may read it late. The pass acts
   at the earliest on its next run after `act_grace_minutes = 5`. **The grace is a courtesy window, not a safety
   property:** nothing depends on the lead reading the notice in time. Safety rests on the worktree lock that the
   pass and `ade-worker-run` both take (IV.L).
5. **Wait or re-route** (II.D). On wait, record the resumer and the deadline in the episode, and stop.
6. **Win the worktree arbitration** (IV.L) and hold the worktree's episode lock (IV.A.4). If the lock cannot be
   created because an `ade-worker-run` reservation holds it, the pass has lost (IV.L.4). With the lock held, the
   arbitration facts are read again right before every act (before the rung 0 `set`, before the rung 0 continue
   message, before the rung 1 tombstone, and before the rung 1 launch) and re-validated under the state lock with
   local reads only (IV.A.1). Any check that fails makes the pass stand down: it closes the episode as `preempted`
   (the lead or another agent acted) or `self-recovered` (step 13), moves the lock to history (IV.A.4), acts no
   further, and tells the lead which check failed.
7. **Receipt inputs (needed by every rung).** Slice 4 extends the receipt with:
   - `kind`, `role`, `work_profile`, `thinking`, and the original `provider`, `model` and `service`;
   - the brief: its path and SHA-256, or, for an inline brief, its text in the receipt (mode 0600);
   - **`worktree`**: the realpath of the linked worktree the worker was given (the `--cwd` it was asked for, not
     `eff_cwd`, I.C.9), and **`claim_id`**, the worktree claim handed to it at launch.

   **When any of these is missing, the pass recovers nothing and only notifies.** Every receipt written before slice 4
   is therefore notify-only. The `worktree` is cross-checked against the claim record (`ade_claims.py`, the same path
   by `same_path`) and must be a linked worktree, never a primary checkout; a mismatch is notify-only. The fence, the
   patch, the claim transfer and `route_agent plan --cwd` all use this `worktree`, never the receipt's `cwd`. The
   routing inputs also keep a judgment, frontier or security slice from being re-routed as `code` below its floor
   (M2, ruling 4).
8. **Re-route, rung 0: switch the model in place.** Same agent, so no fence, no claim transfer and no report change.
   It applies when all hold:
   - the agent's provider has another pool for the slice's kind: today Pi (another namespace) or a per-model sublimit
     (a `window` on one model, not the account);
   - `route_agent plan --kinds <kind> --role <role> --exclude-pool <failed service> --cwd <worktree>` restricted to the
     same provider returns a model at the kind's quality floor that passes acceptance (Pi pool acceptance),
     `ade_venice_guard` and fresh headroom (Carried 68);
   - the arbitration (step 6) holds.

   The pass marks `acting:set` (rung 0's point of no return, IV.L.3), runs `paseo-set-model set <agent> <model>`,
   requires exit 0 and the re-fetched model, re-checks the arbitration, marks `acting:continue`, then sends one
   queued continue message to the same agent (`paseo send --json --no-wait --behavior
   queue`): the class, the old and new model, "verify the tree, then continue the slice from where you stopped".
   usage-auto-resume cancels its own pending resume on a model change (I.C.4), and session-guard cancels on the new
   `lastUserMessageAt`, so nothing resumes it a second time. Slice 4 verifies, on a fake and then in the canary, that
   `set` works on an agent in `error` **and** that the queued message starts a turn there. If `set` refuses, exits 4,
   the message does not start a turn, or no same-provider pool passes, the pass goes to rung 1. Rung 0 honours
   `~/CLAUDE.md` item 9 (resume before relaunch).
   An explicit `/loose-all` applies the in-place switch and readback to eligible
   idle Pi sessions on the coordinator and registered boxes. It checks each
   exact account against the coordinator's fresh merged router quota. It checks
   local, target-host, and fleet confirmed-failure latches. If fleet state is
   unavailable, the remote action needs a target-local latch read over the
   configured fleet SSH alias. Missing or stale quota, an unverified latch
   check, or an unverified model switch holds the send.

   Confirmed Pi caps write host-local state and merge into
   `ade.fleet.v1.quota.latches`. The fleet merge preserves the longer active
   latch. A daemon error expires at its stated reset or one configured TTL
   after the observed error time. A stated reset more than 31 days after the
   observation is clamped to that horizon. A local clear records a cutoff so a
   sweep cannot replay an older timestamped error on that coordinator, at any
   age of the cutoff. The cutoff record is kept until it is older than the
   longer of the latch TTL and that 31-day horizon. A timestamp-less inspection
   may proceed once the cutoff is older than the TTL. Clear the host-local
   copies before removing that fleet entry with the coordination state CAS.
   An enrolled host can publish pre-existing latches by running its own sweep.
   The sweep lists closed depleted sessions and leaves them closed. It permits
   one recovery attempt if a delivered audit turn hits a newly confirmed cap.
   The scheduled recovery pass and rung 1 remain separate.

9. **Rung 1: fence, then relaunch.** Only when rung 0 does not apply, and only after slices T and 4b (VI).
   1. Re-read the snapshot: still `error` or `closed`, no pending card, archived false. Re-run the arbitration. No
      agent carries `ade.recovery_episode=<episode>` (the successor label, step 9.9).
   2. Refuse (`fence-failed`) unless the workspace kind is local (`local_checkout` or `directory`). Archiving the last
      agent of a managed `worktree` workspace can remove its directory (AGENTS.md order 15).
   3. Re-validate the arbitration and mark `acting:fence` under the state lock: rung 1's point of no return
      (IV.L.3) comes **before** the tombstone, so a preempt never leaves a `fenced` tombstone without a successor.
      Then write the tombstone `fenced` (IV.J). From here every ADE resume path refuses this agent.
   4. Set labels `ade.retired=1` (ade-retired-guard now refuses every interactive open, I.C.4) and
      `ade.recovery_fenced=<episode>` on the old agent, then archive it with `paseo agent archive` (no `--force`). The
      third-party resumers now cancel any pending resume.
   5. Check session-guard for a pending pause on the old agent. If one is listed, wait for the plugin to cancel it at
      its next evaluation; if it is still listed after 10 minutes, or the pass cannot read session-guard status for a
      Claude or Codex agent, `fence-failed`.
   6. Run the process fence (IV.K) on the receipt's `worktree`: nothing of the old agent may still run or write there.
   7. Write a `superseded` row to the `ade-net-resume` ledger.
   8. Preserve work: in the `worktree` only, record HEAD, `git status --porcelain`, `git diff --stat` and the commits
      since the slice base. Save `git diff` and the untracked file list to `<state>/episodes/<id>/worktree.patch`
      (mode 0600). Never stash, reset, commit or clean the tree. The successor works in the same tree.
   9. **Launch.** Re-read the arbitration facts and the successor label, then, under the state lock, re-validate
      them, mark `acting:launch` and record `launch_started` in the episode. Then launch through `bin/ade-worker-run --recover-from <old agent> --episode
      <id>` (a new recovery mode, slice 4), with the labels `ade.recovery_episode=<episode>` and
      `ade.recovery_of=<old id>`, into the same box, with the same `worktree` in the brief. Plan with
      `route_agent.py plan --kinds <kind> --role <role> --exclude-pool <failed service> --lead <lead> --slice <slice>
      --cwd <worktree>` (thinking and work profile from the receipt); its gates hold (freshness, floors, acceptance,
      `dispatch_warnings`, ruling 4). No healthy pool means no launch: notify the lead and escalate (IV.G). A create
      that times out has an unknown effect (a client timeout bounds only the call, not the daemon's create; the
      `paseo run` timeout of `ade-worker-run` is 300 s, `bin/ade-worker-run:2463-2465`): the pass
      never launches again for that episode; later runs look for the `ade.recovery_episode` label and adopt that
      agent, or escalate after 10 minutes.
   10. Record the successor in the tombstone (`superseded`, `successor=<id>`) and set `ade.retired_to=<id>` on the old
       agent. The send guard now redirects to the successor.
10. **The recovery mode of `ade-worker-run`** (slice 4; today's code does not do this, I.C.9):
    - it reuses the original report and `.done` paths, generated or labelled, and refuses when that `.done` exists;
    - it accepts a report that holds progress, not just the stub;
    - it always writes a receipt, with `recovered_from: {agent, launch_id, episode}`, the root `launch_id` of the
      chain, the `worktree` and the `claim_id`, so the pass sees the successor's own death;
    - the lead's `wait-file` on the original `.done` keeps working.

    The brief is the original brief (from the receipt) plus a recovery preamble: predecessor id, class and time, HEAD,
    diff stat, commits since base, the report's current text, and a bounded transcript tail (the last assistant
    messages, at most 8 KB, through the existing secret scrub). The preamble says: verify the tree first, do not redo
    committed work, do not repeat outward acts (pushes, PRs, messages) without checking that they already happened.
11. **Transfer the claim** to the successor. A new `ade_claims.py recover-transfer --id <claim_id> --from-agent DEAD
    --owner-agent NEW --episode ID` records the dead owner's proof (tombstone `fenced`, archived, error class) in
    `history`. It refuses when the old owner is live, not archived, not tombstoned for that episode, or not the
    claim's owner. (`rebind-owner` already accepts `--owner-state archived`, `bin/ade_claims.py:592`; the new command
    reuses that check and adds the episode proof.)
12. **Notify the lead** once more after the act: `paseo send --json --no-wait --behavior queue`, with the old and new
    ids (or the model switch), class, pool left and pool chosen, and `Please reply: ack <id> <msg-id>`.
13. **Self-recovered.** If the agent leaves `error` on its own before the pass acts (a window reset, session-recovery
    after a daemon restart, the lead's own message), the step 6 re-check sees it. The pass closes the episode as
    `self-recovered`, releases the lock, tells the lead in one line and pings nobody. This is not `fence-failed`.
14. **Bound.** One automatic recovery per launch chain (the root `launch_id`), counting rung 0 and rung 1 together.
    If the continued or new agent also dies on a quota class, the pass latches that pool too, does not recover again,
    and escalates. Never a third agent.

**Never a duplicate writer.** The arbitration (IV.L) runs before every act, and `ade-worker-run` holds the same lock
file while it launches, so the pass never acts on a worker the lead already replaced, is replacing, resumed or
preempted. This holds while the pass is on: with `STOP` or `mode` other than `act`, `ade-worker-run` ignores the
pass's locks (IV.A.4) and the lead is back on today's manual practice. Rung 0 keeps one agent. Rung 1 launches only after the tombstone, the
archive, the plugin check and the process fence have all passed, re-reading the snapshot before the archive and again
before the launch, and never launches twice for one episode. Any failure stops the pass at `fence-failed` and notifies;
the old agent stays archived, `ade.retired=1` and tombstoned `fenced`, so nothing resumes it until the lead
deliberately lifts the fence (`ade-quota-recover unfence --episode ID`, logged).

### B. Lead (operator ruling 2)

1. **Before the wall** (the normal case, V). The lead hands off itself. A Claude or Codex lead runs
   `ade-self-session handoff --auto-route` (or `--work-profile`); that path re-routes across providers and refuses a
   scarce pool. A **Hermes lead** cannot use `--auto-route` (`[routing].never_route` holds `hermes`, I.B.1): it runs
   `handoff --provider hermes/<model>`, with the model chosen as in B.3.
2. **Dead lead: watcher first, scheduled pass as failsafe.** A lead in `error` on a quota class cannot run a turn
   (Carried 82). The episode is host-local, and this is enforced: the pass detects leads only among agents of its own
   daemon (never `paseo ls -g` alone), and `episode claim` refuses unless the episode file is on this host and the
   claimant agent runs on this daemon. The watcher registered on that host (`load-watch watcher show`) is the primary
   actor. A cross-host successor is out of scope for this design.

   **The idempotency anchor is the existing handoff transaction.** `ade-self-session handoff --predecessor X` runs
   inside `transaction('handoff-' + X)` (`bin/ade_self_session.py:2128`): a non-blocking flock that refuses a second
   caller with "session transaction busy" (`:1334-1347`). It saves a durable intent record before the create (`:2948`),
   and any later handoff for the same predecessor returns that record or refuses: "duplicate/ambiguous creation is
   never replayed" (`:2275-2327`). A timed-out create is an unknown effect that the record and the
   `ade.handoff=<token>` label probe reconcile (`:2148`, `:3251-3253`, `:3489-3490`). The watcher and the pass both
   launch through this command, in the same state directory on the lead's host, so the second actor cannot create a
   second successor. The episode lock below decides **who** acts; the transaction guarantees **at most one** create.
   1. **Detect.** The pass classifies the death, latches the pool, opens the episode (`detected_at`) and sends the
      host's watcher one queued message naming the episode id. It does not take the lock.
   2. **Watcher claims.** The watcher runs `ade-quota-recover episode claim --episode ID --owner <watcher id>`. The
      claim is an atomic create of the episode lock (IV.A.4), with a 10-minute lease. If the lock exists, the watcher
      stops: someone else holds the episode. While it works it renews the lease at least every 5 minutes.
   3. **Pre-launch check** (`ade-quota-recover episode precheck --episode ID --generation N`), run by whichever actor
      holds the lock, right before the fence and again right before the launch:
      - the lease is held with at least 2 minutes left (renew first if not), and the generation matches;
      - the dead lead is still in `error` or `closed` (else `self-recovered`, A.13);
      - **any** `handoff-<lead>.json` exists, including an intent record that names no successor yet: in flight, do
        not launch; if it names a successor, adopt it;
      - no agent carries `ade.recovery_episode=<episode>` (`paseo ls -a --json --label
        ade.recovery_episode=<episode>` on this daemon); if one does, adopt it and do not launch. Ruling 2's label
        `ade.recovery_episode` goes **on the successor only**; the predecessor carries `ade.recovery_fenced=<episode>`
        instead, so it is never mistaken for its own successor.
   4. **Fence the dead lead** as in A.9 steps 1 to 6: tombstone `fenced`, `ade.retired=1` and
      `ade.recovery_fenced=<episode>`, archive, plugin check, process fence. The archive matters for a lead too: after
      a window reset usage-auto-resume or session-guard would otherwise resume the old lead beside its successor.
   5. **Launch.** Record `launch_started` (with the generation) in the lock record under the state lock, then run the
      cross-agent handoff: `ade-self-session handoff --predecessor <lead> --checkpoint <rolling checkpoint>
      --quiesced --label ade.recovery_episode=<episode> --label ade.recovery_of=<lead> --episode ID
      --episode-generation N`, with `--auto-route` for a Claude or Codex lead and `--provider hermes/<model>` for a
      Hermes lead. Inside its transaction, immediately before the create, the command re-verifies the lease and the
      generation, and refuses when `launch_started` is older than 10 minutes minus 90 s (the 30 s client timeout of
      `ade-self-session`, `:1251`, plus a 60 s margin; `ade-worker-run` launches have their own 300 s bound, IV.L.3). Record `successor=<id>` after it returns.
   6. **Close.** The successor's first real turn (slice 5 adapters) is the proof. Then the tombstone becomes
      `superseded` with the successor, the handoff record completes (the send guard already redirects on it), and the
      episode closes. A dead lead that recovers before the fence closes the episode as `self-recovered` (A.13).
   7. **Failsafe takeover by the pass** (on every run, for each open lead episode):
      - **no lock** and `detected_at` is 10 minutes old or more: the pass claims the lock itself (the same atomic
        create; if the watcher wins the race, the pass stops);
      - **lock held, lease expired, no successor proven**, and either no `launch_started` or a `launch_started`
        older than 10 minutes: under the state lock the pass re-reads the lock, confirms the same owner and the
        expired lease, and replaces it with `owner=pass`, `generation=N+1`, `takeover_from=<old owner>`. It then runs
        the pre-launch check: a handoff record or a successor-labelled agent from the old holder is adopted, never
        duplicated. A fence the watcher already completed is not redone: the takeover continues from the episode's
        last recorded step.
      - The pass then continues (fence, launch, close) as the watcher would, with the service mode of
        `ade-self-session` (slice 5: runs without `PASEO_AGENT_ID`, records the actor `quota-recover@<host>` in the
        handoff record, and goes through the same transaction and state directory, never around them).
      - An adopted successor that shows no first real turn within 30 minutes, or a lock that cannot be read, pings
        the operator (IV.G).
   8. **Why this is race-free.** Two layers; the second does not depend on time.
      - **Who acts:** only the episode lock holder. The lock is created atomically and replaced only after expiry,
        under the state lock, with a generation number that every renew and launch re-checks. This layer uses the wall
        clock (one host, one clock), so host sleep or an NTP step can make a lease expire early; that only lets a
        second actor try.
      - **At most one create:** the handoff transaction. Its flock serializes the two actors, its intent record is
        written before the create and is never replayed, and the precheck treats any `handoff-<lead>.json` as in
        flight. The only time bound in the code is the 30 s client timeout of the create call
        (`bin/ade_self_session.py:1251`); the daemon's own create is unbounded, so no part of this proof rests on
        launch timing. `launch_started` and its 10-minute block only keep a slow first holder from being taken over
        while its create settles.
      - **No revived predecessor:** the tombstone is written before the archive and read by every ADE resume path
        (IV.J), and `ade.retired=1` makes ade-retired-guard refuse daemon-side opens.
3. **Changes `ade-self-session` needs** (slice 5):
   - **Rolling checkpoint.** A lead refreshes a checkpoint file at each batch boundary and at each forecast tier
     (V.B) through a new `ade-self-session checkpoint --rolling` (the same checkpoint rules, section A). A
     cross-agent handoff for a dead predecessor may use the newest rolling checkpoint younger than 6 h, plus a
     generated appendix: live workers labelled `ade.lead=<lead>`, their receipts and report states, the lead's open
     PRs, and the Tier 1 pointer. The appendix holds ids and paths only.
   - **First-turn evidence for non-Pi successors.** `--route-kind` and the `verify-turn` adapter support Pi only. Add
     Claude, Codex and Hermes adapters, so a routed successor on any provider proves its first real turn
     (Carried 73 b, e).
   - **Hermes leads.** The successor model comes from `route_agent.py hermes-chain` (`:6594`): the first entry whose
     pool is not the failed pool or a shared-quota sibling, at the lead quality floor, with fresh headroom. The handoff
     passes it as `--provider hermes/<model>` (a same-provider handoff, allowed today). No entry qualifies: no launch,
     escalate.
   - **Episode flags.** `--label`, `--episode` and `--episode-generation` pass-through; accept a predecessor that this
     episode archived and tombstoned, and skip the finish step's archive for it. All of this stays inside the existing
     `handoff-<predecessor>` transaction and state directory (B.2), never around them.
   - **Service mode** for the failsafe (B.2.7).
   - **Worker custody.** `finish` already rebinds claims (`successor-of`). It must also repoint every live worker's
     `ade.lead` label and `<report>.done` waiter to the successor. The send guard already redirects messages.
4. **When no pool passes routing**, or the fence fails: `hermes-ping` the operator once, naming the lead, the class,
   and `until`.

### C. Standing watcher

1. The watcher must sit on a different pool from the lead it watches. Routing for the watcher excludes the lead's
   pool (decided default).
2. A watcher in quota `error` is detected by the pass and reported to the djbclark-ade LEAD (order 14). The LEAD
   starts a fresh watcher on another pool, registers it with `bin/load-watch watcher set --paseo <id>`, and runs the
   section 3b retirement sequence on the old one. An episode the dead watcher held expires and the pass takes it over
   (B.2.7).
3. If the LEAD is the dead one, the watcher handles it (B.2). If the watcher is dead too, the pass's failsafe still
   runs; the operator is pinged only if that also fails.

### D. Agent-tool sub-agent

1. A sub-agent runs on its parent's account. A quota death in a sub-agent means the parent's pool is at the wall too.
2. `ade-subagent-stalls` reports the split class (II.B.9). The pass never re-dispatches a sub-agent: it has no Paseo
   id and no receipt.
3. The parent is told: do not resume the sub-agent; write a rolling checkpoint now; move the sub-agent's work to a
   Paseo worker on another pool (`ade-worker-run`), or self-hand off. The pass marks the parent's pool as at the wall
   for forecasting (V).

## IV. Failsafe properties

### A. Pass mechanics

1. **Scripted.** No recurring model prompt. Two locks, both `fcntl` (the pattern of `bin/ade_no_report.py`):
   - the **run lock** `<state>/run.lock`, held for a whole pass; a held run lock skips the run;
   - the **state lock** `<state>/state.lock`, held only for one read-check-write of an episode or lock record, with
     a bounded blocking wait of 5 s. Under it a holder does **local file reads and writes only**: never a `paseo`
     call, a claim or receipt scan through a subprocess, a fence or a launch, so it lasts milliseconds. Every
     `ade-quota-recover episode ...` command, every `ade-worker-run` reservation and the pass's own record writes
     take it, so the watcher and the lead never wait on a running pass.
   - **Snapshot, then re-validate.** A check that needs the daemon or the claim and receipt records (the
     arbitration of IV.L.2, the lead precheck of III.B.2) runs outside the state lock, and only while the actor
     already holds its episode lock. The snapshot records the lock's `generation` and `changed_at` at its start.
     Under the state lock the actor then re-reads the lock record (a local file), requires the same owner,
     `generation` and `changed_at` and an unexpired lease, and marks `acting:<step>`; otherwise it discards the
     snapshot and reads again. A launch through `ade-worker-run` cannot slip between the snapshot and the mark: it
     must create or convert the same lock file first (IV.L.3), which either fails or changes `generation`. The
     residual window is a launch that takes no lock, a bare `paseo run` or a hand-moved claim, issued between the
     snapshot and the mark (IV.L.3).
2. **State** in `~/.local/state/djbclark-ade/quota-recovery/` (0700): `episodes/<episode>.json` (0600, atomic
   replace), `episodes/<lock key>.lock.json`, `episodes/history/`, `audit.jsonl`, `run.lock`, `state.lock`, `STOP`.
3. **Episode key:** `sha256(agent_id, model, class)`, computed once at detection while the agent is in `error`.
   Neither `UpdatedAt` nor `lastError` is in the key: idle collection turns `error` into `closed` and drops
   `lastError` (docs/net-resume.md:150-152), so both change on the same death. The `lastError` SHA-256 is kept as
   evidence in the episode, not as identity. An agent has at most one open episode per (model, class); a closed one
   re-opens only if the agent has finished a successful turn since it closed. A second pass reads the episode and
   continues from its last recorded step. A step that started and was not confirmed is never repeated blindly: the
   pass first looks for its effect (the successor label, the model, the tombstone), the `sending` pattern of
   `bin/ade_no_report.py:52`.
4. **Episode lock** (ruling 2; workers and leads alike).
   - **Key and file.** The lock key is `sha256(realpath(worktree))` of the receipt's `worktree` for a worker (so a
     manual re-dispatch into the same tree meets the same file, IV.L), and `sha256(agent id)` for a lead. The file is
     `episodes/<lock key>.lock.json`; the record keeps the plain path or id for people. The creator writes the full
     record to a temp file and `link()`s it to that name: the link is atomic and fails if the file exists, so a crash
     never leaves a half-written lock.
   - **Record.** `kind` (`episode` or `reservation`), `owner` (`watcher:<agent id>`, `lead:<agent id>` or
     `pass:<host>:<pass_id>`), `episode` (none for a plain reservation), `launch_id` (a reservation), `generation`,
     `acquired_at`, `changed_at`, `lease_expires`, `launch_started`, `successor`, `state`. Renew, takeover, preempt,
     convert and release go through `ade-quota-recover episode` (or the same library in `ade-worker-run`) under the
     state lock, by temp file and rename, and each checks owner and generation first. A lock file that does not
     parse is a fail-closed state: nobody acts on that episode, `ade-worker-run` refuses that worktree and names the
     file, and the operator is pinged once.
   - **Every state has a lease** (`lease_minutes = 10` unless named):

     | State | Holder | Renewed by | When the lease expires |
     |---|---|---|---|
     | `open` | pass, watcher or lead | the holder, at least every 5 min | takeover by a claimant (generation + 1), III.B.2 step 7 |
     | `acting:<step>` (`set`, `continue`, `fence`, `launch`) | the pass or watcher that marked it | each pass run while the step lasts (a fence that waits across runs, IV.K.3) | resolved by its effect (below), never repeated blindly |
     | `manual` | `ade-worker-run`, the lead's launch (IV.L.3) | a renewal thread every 15 s (lease 45 s, the `ActiveLaunchLease` pattern), for at most `manual_hold_max_seconds = 360` | resolved like `acting:launch` (below), never simply released |
     | `uncertain` | a `manual` reservation whose `paseo run` failed, timed out or named no agent | nobody (the `stop_uncertain()` case) | resolved like `acting:launch` (below) |
     | `preempted` | the lead (`lead:<id>`) | nobody; `preempt_lease_minutes = 30` | resolved (below) |

   - **Resolving an expired `acting:<step>` lock** (`ade-quota-recover episode resolve`, also called by
     `ade-worker-run`, so a dead pass never locks the lead out). It reads the step's effect and records it:
     - `set`: the agent's model is the new one: the switch happened. The lock is released and the lead is told
       "model switched to X, no continue sent". The continue is a new act: a later pass in `act` mode sends it only
       after it takes a fresh lock (`link()`), passes the full IV.L.2 checks (the lead may have re-dispatched while
       the pass was off) and marks `acting:continue`; a failed check stands it down. The old model: nothing
       happened; release.
     - `continue`: the message receipt or a running agent: the rung is done, close; neither: as `set` with the switch.
     - `fence`: the tombstone and archive state as found; a running pass continues the fence from its last recorded
       step; with the pass off, the tombstone stays `fenced`, the lock is released, and the lead is told plainly:
       the old agent is fenced but the process fence did not finish, so **its processes may still be writing in the
       worktree** (pids and `argv[0]` from the last scan). A re-dispatch into that tree is then the lead's knowing
       choice; `unfence` resumes the old agent instead (IV.J.5).
     - `launch`: an agent labelled `ade.recovery_episode=<episode>`: adopt it as the successor; none 10 minutes after
       `launch_started`: release and escalate (IV.G).
   - **Resolving an expired `manual` or an `uncertain` reservation**, the way `acting:launch` is resolved. Look on
     this daemon for an agent labelled `ade.launch_id=<launch_id>` (every `ade-worker-run` launch carries it,
     IV.L.3). Found: the launch happened; the reservation goes to history as `spawned` with that agent id, and the
     pass stands down for good (`preempted`). Not found: the reservation keeps blocking until `acquired_at +
     manual_hold_max_seconds + launch_settle_minutes` (`launch_settle_minutes = 10`, the settle time `acting:launch`
     uses), and the pass only waits until then. After that it goes to history as `no-agent`, still naming its
     `launch_id`. The daemon's own create is unbounded, so every pass run keeps looking for agents with the
     `launch_id` of a `no-agent` or `uncertain` entry from the last 24 h (IV.L.2). One that appears after the pass
     acted is reported to the lead and the operator at once, like a revived tombstoned agent (IV.J.4).
   - **Resolving an expired `preempted` lock.** A receipt or a live agent newer than the preempt that names the
     worktree: the lead acted; release. Neither: the lead preempted and then launched nothing (it may have died on
     the same wall): re-notify the lead and the host's watcher once, release the lock, and return the episode to
     `detected`, so the pass may claim it again after a fresh `act_grace_minutes`.
   - **Terminal states remove the file.** `closed`, `self-recovered`, `fence-failed`, a stand-down as `preempted`,
     and a finished reservation (`spawned`, `failed` before spawn, or `no-agent`) rename the lock file, under the state lock, to
     `episodes/history/<lock key>-<generation>-<UTC>.json`. The episode file keeps the outcome. The next episode or
     launch on the same worktree can therefore always `link()` a fresh lock. Each pass run deletes history entries
     older than `history_keep_days = 30`; the competitor checks read only the last 24 h (IV.L.2).
   - **The pass publishes whether it is on.** Every run writes `<state>/mode.json` (`mode`, `act_rungs`, `host`,
     `pass_id`, `at`; 0600, atomic replace) with its effective mode. `ade-worker-run` reads that file and
     `<state>/STOP`, never the `config/ade.toml` of its own checkout, which may be a branch worktree whose config
     differs from the running pass's. The pass counts as **off** when `STOP` exists, or when `mode.json` is fresh (its
     `at` within `mode_fresh_minutes = 15`, three sweep intervals) and names a mode other than `act`. A missing,
     stale or unreadable `mode.json` counts as `act`, so the locks are honoured (fail closed); expired locks are
     still resolved as above, so nothing stays locked.
   - **The kill switch never locks a lead out.** While the pass is off, `ade-worker-run` still tries to take its
     reservation by `link()`. "Ignore" means only that it does not refuse because of the pass's own `open`,
     `preempted` or expired lock: if that lock is what makes the link fail, it launches without a reservation and
     says so on stderr and in `audit.jsonl` (`ignored lock <key>: STOP` or `mode=<mode>`). It still writes the
     worktree history entry (IV.L.3). The one lock it still honours is an unexpired
     `acting:<step>`, because an act already under way cannot be interrupted: it **refuses**, naming the step and the
     lease end, at most `lease_minutes` away (a stopped pass does not renew). The lead runs it again after that
     time, when the expired lock is resolved as above. It never waits inside the call.
   - For a worker the pass is the only automatic actor.
5. **Real bound:** one automatic recovery per launch chain (the receipt's root `launch_id`), whatever the episodes,
   and at most one per `(lead, slice)` in 24 h.
6. **Rate bounds:** at most `max_actions_per_run = 3` and `max_actions_per_hour = 6` recoveries fleet-wide per host.
   A breaker opens after two failed recoveries in an hour and holds until the operator or the LEAD clears it.

### B. Latch with expiry

1. The latch file moves to schema 2: `{service: {reason, at, until, rule, episode}}`. `until` is optional.
2. `route_agent` reads it for every service, not only Pi. A v1 file still reads. A malformed file still blocks.
3. A `window` latch expires at `until` plus 5 minutes. A `spend-cap` latch with a parsed date expires at that date.
   `balance` and `spend-cap` without a date need `pi-default --clear-block` (renamed `ade-pool-latch clear` with an
   alias).
4. A latch names a service only when the model maps to it unambiguously; a bare model id never latches a whole
   service (issue #1679).
5. **Known invisible caps.** Meters cannot see a Console spend limit. `config/ade.toml [quota_recovery.known_caps]`
   lets the operator record one (service, monthly USD, date entered). The forecast treats the pool as capped at
   that spend. Until it is recorded, the first failure is the only signal and costs one launch.
   The forecast (V) reads the same table.

### C. Routing (operator ruling 4)

Fail closed. A re-route uses `route_agent plan` with all its gates. Stale, unknown or approval-required pools never
qualify (Carried 68). A pin never relabels stale headroom as fresh (Carried 73 a). A judgment, frontier or
security-review slice moves across families only to a pool at the kind's quality floor (docs/model-routing.md), in
the order Carried 156 sets; otherwise it is queued and the lead is notified. Never below the floor.

### D. Never discard paid work

The pass never deletes a worktree, a branch, a report or a transcript. It never kills a running agent or process: a
background job of a dead agent is waited out, never killed (IV.K). It archives only an agent in `error` or `closed`.
The archive is reversible, but only through `unfence` (IV.J). The worktree patch is a copy, not a move.

### E. Preserve identity

Worktree, claims (transferred, not released), `ade.lead` and chain labels, report and done paths, and the workspace
stay the same. Under rung 0 even the agent id stays. A rung 1 successor's title is the old title with a
`(recovered)` suffix (docs/workspace-layout.md applies).

### F. Audit log

`audit.jsonl`, one line per decision, 0600, rotated at 1 MiB: `ts`, `host`, `pass_id`, `episode`, `generation`,
`agent`, `role`, `provider`, `model`, `service`, `class`, `confidence`, `rule`, `error_sha256`, `rung`, `action`,
`outcome`, `successor`, `attempt`, `latch_until`. No raw error text, no brief text, no prompt text.

### G. Notify and escalate

1. The owning lead gets one queued message per episode and an ack request (AGENTS.md order 10). Several episodes for
   one lead in one pass go in one message. An episode the pass stands down on for the same reason
   `stand_down_escalate_after = 3` runs in a row (an unreadable timeline, an unresolved reservation) is reported
   once more, to the lead and the host's watcher.
2. The operator gets a `hermes-ping` only when: no healthy pool exists, the class is `auth`, the breaker opens, the
   lead, the watcher and the failsafe have all failed, a fence fails, a tombstoned agent is seen live (IV.J), an
   adopted lead successor shows no first real turn within 30 minutes, or a lock record is malformed (IV.A.4).
   Pings are **deduplicated by (service, class) per 6 h**, not per episode: a fleet-wide auth failure (a
   sudo-secretspec outage, the go-accounts catch-all) pings once, listing the count of agents.

### H. Kill switch

`config/ade.toml`:

```toml
[quota_recovery]
mode = "latch"            # off | observe | latch | act
act_rungs = []            # rungs allowed in act mode: "0", "1"; empty until the canaries (VI)
roles = ["worker"]        # roles allowed to act; "lead" needs slice 5
act_grace_minutes = 5     # detection notice to the lead, then no act before this (III.A.4)
wait_max_minutes_worker = 30
wait_max_minutes_lead = 20
lease_minutes = 10        # every lock state (IV.A.4)
preempt_lease_minutes = 30
manual_hold_max_seconds = 360  # ade-worker-run's 300 s paseo run timeout plus 60 s (IV.L.3)
launch_settle_minutes = 10     # how long an uncertain create may still produce its agent (IV.A.4)
mode_fresh_minutes = 15        # mode.json older than this counts as act (IV.A.4)
stand_down_escalate_after = 3  # same-reason stand-downs in a row before the lead and watcher hear (IV.G)
history_keep_days = 30         # episodes/history/ retention (IV.A.4)
max_actions_per_run = 3
max_actions_per_hour = 6
```

`off` stops everything. `observe` classifies, logs and notifies. `latch` also writes latches. `act` also recovers,
only for the rungs in `act_rungs`.

1. **#1678's latch ignores `mode` today:** `ade-progress scan --yes` calls it unconditionally. Slice 2 routes it
   through `mode`; the shipped default is `latch` so #1678's behaviour does not regress, and `off` or `observe` then
   stop it too.
2. **The real emergency switch is the `STOP` file**, `<state>/STOP`, which forces `off` without a commit. It is per
   host: a fleet stop is one `STOP` file on each host. A `config/ade.toml` change needs a PR (master is PR-only), so it
   is for planned changes, not emergencies.
3. **Off never strands a lock.** With `STOP`, or a fresh `<state>/mode.json` that names a mode other than `act`,
   `ade-worker-run` still takes its reservation but does not refuse on the pass's own locks, except an unexpired
   `acting:<step>` (which it refuses, with the time it ends), and logs that it did (IV.A.4). It never reads `mode` from its own checkout's config.

### I. The lead is the one out of quota

The pass does not need the lead: it runs from the host scheduler. It latches and notifies the watcher (III.B.2). A
worker that finishes while its lead is dead keeps its `.done` and report. The successor lead reads them on takeover.
Workers of a dead lead are not re-dispatched by the pass unless they died themselves.

### J. Tombstone (H1)

1. **Record.** Before the archive, the episode holder writes `recovery-<dead agent>.json` (kind `quota-recovery`,
   0600, atomic) in the self-session state directory, beside the `handoff-*.json` ledger: `agent`, `episode`,
   `generation`, `status` (`fenced`, then `superseded`), `successor`, `at`, `actor`.
2. **Readers** (slice T). A reader checks the tombstone **before** anything else, by the full agent UUID, so that
   `decide()`'s fail-open when Paseo cannot inspect or does not know the target (`bin/ade_send_guard.py:346-351`)
   never skips it:
   - `ade_send_guard.decide()`: `superseded` redirects to the successor, like a completed handoff; `fenced` refuses,
     **including a send from the owner** (`owner_proof` is not enough) and `allow_archived`. Only an operator-set
     `ADE_ALLOW_TOMBSTONED=<full id>` passes, like `ADE_ALLOW_REPLACED_SEND` today.
   - `bin/ade-revive` refuses either state through the same `decide()` call; `--allow-any` does not override it.
   - the PATH shim `libexec/agent-bin/paseo` and `claude/hooks/archived_send_gate.py` through `decide()` (a Claude
     MCP `send_agent_prompt` included). The shim also refuses `paseo agent reload <id>` of a tombstoned agent: reload
     un-archives through `refresh_agent_request` (`bin/ade-revive:23-25`), and today the shim judges only `send`
     (`bin/ade-paseo-guard:5`).
   - `bin/ade_lead_succession.py` follows `superseded` like a completed handoff, so chain lookups and `ade-tidy` see
     the successor;
   - `bin/ade-net-resume` refuses a tombstoned agent (in addition to its own `superseded` row).

   The tombstone file lives on the agent's host. A sender on another host cannot read it, so a cross-host send relies
   on the daemon guard on the agent's host (J.3), which reads the `ade.retired=1` label, not a file.
3. **Daemon-side paths** (no shim or hook sees them):
   - usage-auto-resume and session-guard honour `archivedAt`, not the tombstone. Covered by the archive plus the
     pending-pause check (III.A.9 step 5), as long as nothing un-archives the agent.
   - Prompts from any MCP client, WebSocket or CLI, including a human prompt typed into the archived agent's tab, are
     already refused in the daemon by **`plugins/ade-retired-guard`** (I.C.4): the fence sets `ade.retired=1`
     before the archive, and the guard throws on every interactive open of such an agent, so Paseo rolls back
     `archivedAt`. `bin/ade-archive-retired` re-archives as a backstop, but only on macOS (`ade-pin-sweep` is
     `platforms = ["mac"]`, I.C.4); on vps-hub the plugin is the only daemon-side cover until slice 4b adds a
     Linux job.
   - **Slice 4b** is the gap ade-retired-guard may leave, not a new guard:
     - verify that the plugin is installed and enabled on every host that runs workers or leads (a rung 1 or lead
       recovery on a host without it is refused, checked each run);
     - verify that `agent.open.before` fires for reopen-archived's `unarchiveAgent` (`index.server.ts:13`) and for
       `paseo agent reload` / `refresh_agent_request`; where it does not, extend the plugin with the hook that does,
       or fall back to a Paseo fork change (outside this repo: operator yes under order 11, upstream under order 8);
     - optionally have the plugin also refuse an agent labelled `ade.recovery_fenced`, so an operator who sets
       `ade.retired=0` by habit still meets the episode;
     - schedule `bin/ade-archive-retired --apply` on Linux too (a job row with `platforms = ["linux"]`), or refuse
       rung 1 and lead recovery on a host where no re-archive backstop runs.
   - Until 4b lands, rung 1 stays off (`act_rungs` without `"1"`). Rung 0 needs neither T nor 4b: it starts no second
     agent.
4. **Detection backstop.** Every pass checks each tombstoned agent: if it reads `Archived: false` or `running`, the
   pass notifies the lead and pings the operator at once. It does not kill it (IV.D). The claim already belongs to the
   successor, so `ade-git-guard` refuses the revived agent's git writes.
5. **Lifting.** `ade-quota-recover unfence --episode ID` (the lead or the operator, logged; built in slice T, VI)
   removes a `fenced` tombstone that has no successor (after `fence-failed`, or a fence the resolver left unfinished,
   IV.A.4; a preempt can no longer cause one, IV.L.3), sets `ade.retired=0` and removes `ade.recovery_fenced`, so the old agent can be
   revived by hand. A `superseded` tombstone is permanent.

### K. Process fence (H2)

Paseo `error` means the last turn failed, not that the agent's processes exited. A Codex or Pi worker runs long jobs
with `nohup sh -c '...' &` (dispatch footer rule 10), and Claude Code `run_in_background` shells are children of a
session that may still be alive. Neither shows in Paseo terminals or `bgrun`.

1. **Find.** After the archive, the fence collects every process of the operator's uid that belongs to the old agent
   or touches its worktree. "The worktree" is the receipt's `worktree` (III.A.7), never the receipt's `cwd`: a worker
   starts in the window's shared primary checkout (I.C.9), where the lead and other workers live.
   - The agent's **process tree or session**, walked from its pid. This is **required**: because the worker's own cwd
     is the primary checkout, a background job it started there and that writes into the worktree by path has no cwd
     or long-lived open file under the worktree. Slice T finds where the daemon exposes the provider process's pid;
     if it does not, the fence fails closed and rung 1 stays off.
   - On Linux, every `/proc/<pid>` whose `cwd` or an open `fd` resolves under the worktree's real path.
   - On macOS, the same through `proc_pidinfo` (cwd) and `lsof -a -u <uid> +D <worktree>`, each under `timeout`.
   - Paseo terminals of the agent, and `bgrun` jobs whose cwd is the worktree or that the agent's tree started.

   Excluded, by exact pid only: the Paseo daemon, the pass itself, and indexers named in config
   (`[quota_recovery].fence_ignore`, for example a file watcher). Anything else counts.
2. **Quiet period.** No file under the worktree (tracked, untracked, and `.git/HEAD`, refs and index) changes mtime
   for `fence_quiet_seconds = 120`, and `.git/index.lock` is absent.
3. **Wait it out.** A found process or a changing tree puts the episode in `fencing`. Later passes re-check. The pass
   never kills a process.
4. **Fail closed.** If processes remain or the tree keeps changing after `fence_wait_max_minutes = 30`, or a scan
   errors, times out, cannot read a `/proc` entry of the operator's uid, or the platform is unsupported, the fence
   fails: `fence-failed`, the old agent stays archived and tombstoned `fenced`, the lead and the operator are told
   (pids and `argv[0]` only), and nothing is re-dispatched.
5. **Tests** (slice T): a fake `nohup` child with its cwd in the worktree blocks; a fake child of the agent with its
   cwd in the primary checkout blocks through the tree walk; a fake process with an open file there blocks; a writer
   that stops after 60 s passes after the quiet period; an unreadable scan or a missing agent pid fails closed; a
   receipt whose `worktree` is the primary checkout is refused before any scan.

### L. Worktree arbitration (N0)

The lead hears of a death on its own, and often first: supervisor-scan and the NO-REPORT watcher notify it
(I.A.1, I.A.4), and in #1677 the lead re-dispatched by hand. Without arbitration the pass could switch or relaunch a
worker the lead already replaced, and two agents would edit one tree; `ade-git-guard` refuses only the git writes of
the agent that does not own the claim, never its file edits.

1. **One lock file per worktree, two kinds of holder.** The file is keyed by `sha256(realpath(worktree))`
   (IV.A.4). The pass creates it as an episode lock; `ade-worker-run` creates it as a `manual` reservation before it
   launches (item 3). Both use `link()`, so whoever links first wins and the other finds the file.
2. **Checks.** Gathered outside the state lock while the pass holds the lock, then re-validated under the state lock
   with local reads (IV.A.1), before every act (III.A.6). All must hold, else the pass stands down. "The pass's own"
   below means the successor labelled `ade.recovery_episode=<this episode>` and the receipt of its own
   `ade-worker-run --recover-from <dead> --episode <this episode>` launch; they carry `ade.lead` and `slice` like
   every launch (`bin/ade-worker-run:37`) and are never competitors.
   - the worktree claim (`claim_id`) is active and its owner is still the dead agent;
   - no live agent other than the dead one and the pass's own carries `ade.lead=<lead>` and `slice=<slice>`;
   - no agent other than the dead one and the pass's own **names the same worktree**, whatever its slice name.
     All three sources are read on every check:
     - the **worktree history** (IV.L.3): every `ade-worker-run` entry for this worktree newer than the dead
       agent's launch. A live, unarchived agent with its agent id or its `ade.launch_id` is a competitor, and so is
       an entry still `manual` or `uncertain`, or `no-agent` within its settle time (IV.A.4);
     - the **cwd** of every live agent on this daemon, compared by realpath (`same_path`, `bin/ade_claims.py:957`);
     - the **brief** (mandatory): for every live agent on this daemon created after the dead agent's launch, the
       first user message of its timeline, read with `iter_agent_timeline_pages` to the oldest page, the reader
       `_turn_ended` already uses (`bin/ade_no_report.py:227-251`). It names the worktree when it holds the
       worktree's path (the `names_path` test of `bin/ade-worker-run:2332-2344`). That code already refuses a
       linked-worktree launch whose worker starts elsewhere and whose brief does not name the worktree, so every
       ADE launch into the tree is found by its cwd or its brief. A timeline that cannot be read (a daemon error, a
       timeout, more pages than the bound) is a failed check: the pass stands down for this run and tries again
       on the next. After `stand_down_escalate_after = 3` consecutive stand-downs of one episode for the same
       reason, the pass tells the lead and the host's watcher once, naming the reason and the agent (IV.G).
   - no receipt newer than the dead agent's names the same `worktree`, except the pass's own;
   - no `handoff-<dead>.json` record and no tombstone from another episode exists for the dead agent;
   - the dead agent is still in `error` or `closed` (else `self-recovered`, III.A.13);
   - the lock file is still the pass's own episode lock, with the `generation` and `changed_at` the snapshot began
     with, an unexpired lease and a state other than `preempted`.
3. **The lead's manual path takes the same lock.**
   - **Reservation.** `ade-worker-run` (slice 4), for every launch into a linked worktree (its `--cwd`, or the
     worktree its brief names), takes a `manual` reservation **before `paseo run`**: owner `lead:<id>`, its
     `launch_id`, created by `link()`. It reuses the pattern of `ActiveLaunchLease`
     (`bin/ade_fleet_state.py:1014-1166`), which already wraps the same `paseo run`
     (`bin/ade-worker-run:2444-2518`): a daemon thread renews the 45 s lease every 15 s, so a long blocking call
     does not let it lapse, and the hold is capped at `manual_hold_max_seconds = 360` (the 300 s `paseo run`
     timeout, `:2463-2465`, plus 60 s), so a hung process cannot hold the worktree for ever. The launch carries the
     label `ade.launch_id=<launch_id>`, which ties the agent to its reservation. Two traits of today's wrap are
     **not** carried over: the reservation fails closed (a reservation that cannot be written for any reason other
     than an existing lock refuses the launch, unless the pass is off), where `ActiveLaunchLease` is best-effort
     (`:2448-2455`); and `--on-behalf-of-lead` launches take it too, where the lease is skipped for them (`:2446`).
   - **Outcome.** A definite pre-spawn failure (`PreExecRefused`, the `release_pre_spawn()` case) moves the
     reservation to history as `failed`. An agent id moves it to history as `spawned`, with that id, once the claim
     handover is done. A nonzero exit, a timeout, or output with no agent id keeps it as `uncertain` (the
     `stop_uncertain()` case): the renewer stops, but the file stays until it is resolved like `acting:launch`
     (IV.A.4).
   - **A worktree history entry for every launch.** The history entry (`launch_id`, `agent_id` when known,
     `worktree`, `lead`, `slice`, outcome, `at`) is written for **every** linked-worktree launch, whatever the
     report state, also a launch made while the pass is off with no reservation. That covers the three cases in which `ade-worker-run` writes no receipt today: a report that
     already holds more than the stub (`:2606-2612`, the usual manual re-dispatch, which reuses the dead worker's
     report), no report at all (`--no-footer`), and a worker the claim handover stopped (`:2571`). The pass sees a
     launch as its reservation while it runs, as its history entry afterwards, and also through the cwd and brief
     checks (IV.L.2); the receipt is not relied on. The claim cannot give this check: without `--rebind-claim` the
     new worker leaves the dead agent's claim untouched, and `--rebind-claim` refuses on it (`:1248-1250`).
   - **If the link fails**, `ade-worker-run` reads the lock:
     - the pass's own recovery launch (`--recover-from <dead> --episode <holder's episode>`, run by the holder):
       exempt; it launches under the pass's lock and takes no reservation;
     - another `manual` or `uncertain` reservation that is not yet resolved: refuse (two launches into one tree);
     - an episode lock in `open`: refuse and name the episode, unless the lead passes `--preempt-recovery <episode>`;
       that preempts and converts the lock into this launch's `manual` reservation in one write under the state lock
       (`generation + 1`), so the pass's next re-validation fails;
     - an episode lock in `acting:<step>`: refuse; the pass is past its point of no return, and the message says what
       it did (model switched, or old agent fenced and the successor id when known);
     - an expired lock: resolve it (IV.A.4), then retry the link once;
     - the pass is off (`STOP`, or a fresh `mode.json` other than `act`): ignore it as IV.A.4 says, and log that.
   - **Preempt without a launch.** `ade-quota-recover episode preempt --episode X` sets `state = preempted`, owner
     `lead:<id>`, with `preempt_lease_minutes`, under the state lock, **only before the point of no return**.
   - **Points of no return.** Rung 0: `acting:set`, marked just before the `paseo-set-model set` call. Rung 1:
     `acting:fence`, marked just before the tombstone write (III.A.9 step 3), so a preempt can never strand a `fenced`
     tombstone without a successor. Preempt, conversion and the mark all run under the state lock, so they are
     serialized. After the mark the pass finishes the rung or stops at `fence-failed`.
   - A lead that resumes the dead worker itself with a message is safe: under rung 0 it is the same agent, and once
     rung 1 has written the tombstone the send guard refuses the message.
   - **Residual window.** Some agents take no lock: a lead's bare `paseo run`, a claim moved by hand, an
     `ade-self-session` handoff into the worktree, or an agent the operator starts from the UI. The label, cwd,
     brief and claim-owner checks see them at the pass's next re-check. Only one created between the pass's last
     snapshot and its `acting:<step>` mark can slip through, and so can an `ade-worker-run` create that the
     daemon settles after its settle time (IV.A.4), which is reported at once. So can a launch that started
     while the pass was off and the pass's own lock blocked its reservation, if the pass is turned back on while
     that `paseo run` is still in flight and acts before the agent or its history entry appears; this needs a mode
     flip inside one launch and an episode past its grace. Leads launch through
     `ade-worker-run` (`~/CLAUDE.md` item 26, `Choice.dispatch`), so the first case breaks a rule; it is not
     normal operation.
4. **Who wins and how the loser stands down.** The first `link()` wins.
   - The lead's reservation first: the pass cannot create its lock and only waits while the reservation is `manual`,
     or `uncertain` within its settle time. Once an agent with the reservation's `ade.launch_id` appears, the pass
     records `preempted` for the episode, keeps the latch, acts no further, and sends the lead one line. Only a
     reservation resolved as `no-agent` or `failed` lets the pass try again on its next run.
   - The pass's lock first: the lead's `ade-worker-run` refuses, unless it preempts before the point of no return.
     Then the lead wins: the pass's re-validation sees the new `generation` and owner, and it stands down as above.
   - After the point of no return the lead is refused, and uses the pass's successor or model switch.
   - Neither side ever reverses the other's act.
5. **Tests** (slice 4; the lock lifecycle cases are slice 3):
   - the lead's `ade-worker-run` is in flight (reservation held, no receipt yet, the claim still on the dead agent,
     a new slice name) when the pass reaches its check: the pass stands down;
   - the lead re-dispatched first and finished: the pass only notifies;
   - an agent under another slice name whose cwd or brief names the worktree: the pass stands down;
   - the pass's own successor and its own `--recover-from` launch are neither competitors nor refused;
   - the lead preempts during the grace window; `--preempt-recovery` converts the lock and the pass stands down;
   - a preempt after `acting:set`, or after `acting:fence` (no tombstone written yet), is refused, and no `fenced`
     tombstone is left without a successor;
   - a bare `paseo run` between two re-checks makes the second re-check stand down before the tombstone;
   - the lead's `paseo run` times out and its agent appears 6 minutes later: the pass has not acted (the
     reservation is `uncertain` and within its settle time), and then stands down for good;
   - a re-dispatch that reuses the dead worker's report (no receipt) is found by its history entry and its brief;
   - a timeline that cannot be read stands the pass down for that run;
   - after a `set` resolved while the pass was off, the next pass re-arbitrates before the continue and stands down
     when the lead re-dispatched meanwhile;
   - with `STOP`, `ade-worker-run` ignores an `open` lock and logs it, and refuses an unexpired `acting:set`, naming
     the step and the lease end;
   - a stale `mode.json` that says `latch` counts as `act`: the lock is honoured.


## V. In time: before the wall

### A. Forecast per pool

1. A new read-only `bin/ade_quota_forecast.py` extends `bin/quota_signals.py`. It adds burn rate from aiuse history:
   percentage points per hour over the worst window, from at least three samples in 3 h, the method of
   `agent_stats.burn()` (`~/ops/site-public-djbclark/bin/agent_stats.py:450`) applied to every routable pool.
2. Per pool it outputs `remaining`, `burn_per_hour`, `hours_to_empty`, `hours_to_reset` and the binding window.
3. A pool **hits the wall** when `hours_to_empty < hours_to_reset`. Unknown or stale readings produce no preemptive
   act: only the reactive path (III) runs.
4. Known invisible caps (IV.B.5) count as a window that resets on the first of the month.

### B. Thresholds per role

1. **Lead.** Measure the handoff cost: median wall time from `handoff` to `finish` in the self-session records
   (`H`, seeded at 15 minutes until measured). Tier 1 at `hours_to_empty <= 4 H` or `remaining <= conserve`
   (docs/quota-advisory.md: floor x 3): write a rolling checkpoint and stop starting new long work on this pool.
   Tier 2 at `hours_to_empty <= 2 H` or `remaining <= critical` (floor x 1): self-hand off (III.B.1: `--auto-route`,
   or `--provider hermes/<model>` for a Hermes lead). The lead's own context tier (`context_size_nudge`) and the quota
   tier feed one decision, `ade-self-session lifecycle`, so a lead never hands off twice for two reasons.
2. **Worker.** Tier 1: the lead tells it once to commit work in progress to its own branch and update its report.
   A running worker is not moved preemptively. New dispatches already avoid the pool through the router floors.
3. **Delivery.** The forecast runs inside the same pass. A tier crossing is one queued message to the lead with the
   numbers, once per depletion episode (the rule of docs/net-resume.md:118-127).

### C. No thrash

1. A successor pool must have `hours_to_empty >= 4 H` by the same forecast, or the handoff is not made.
2. A lead does not hand off for quota twice within 60 minutes unless it died.
3. Hysteresis: a pool cleared for a tier stays cleared until it falls `restore_margin` (10 points) below the line
   again (`config/ade.toml [routing.adjust]`).
4. One request per depletion episode. A changed reset string alone never re-arms (docs/net-resume.md:125-127).
5. A latch that expires lets the pool back only through the normal routing gates and a fresh reading.

### D. Testing

1. Fake clock and aiuse time-series fixtures: steady burn, burst burn (the clinepass case of Carried 159, 0 to 87 % in
   21 minutes), stale readings, an invisible cap.
2. Assert tier crossings, single delivery per episode, no act on stale data, and no handoff onto a pool that the
   forecast says will also hit the wall.

## VI. Build plan

Every slice ships behind `mode` (IV.H), uses fake Paseo and fake provider errors only, and never touches a live pool.
`act` stays off until the gates in the last column pass.

| Slice | What | Files | Tests | Acceptance evidence | Needs |
|---|---|---|---|---|---|
| 1 Classifier | one provider-agnostic table (II.B), reset-date parsing, confidence, rule ids; covers the #1678 gaps (400 credit balance, workspace variant); `ade_subagent_stalls` keeps class `api-error-quota` and adds a `subclass` field (`quota`, `auth`, `unknown`) | new `bin/ade_quota_classify.py`; `bin/pi_defaults.py` (calls it); `bin/ade_subagent_stalls.py`; `docs/subagent-stalls.md` (`:122`); the AGENTS.md subagent-stalls row | fixture per signature in II.B, including the issue #1677 string, the 400 credit-balance and workspace-variant envelopes, a bare 429, an auth 401, a Codex "try again later", a Gemini per-minute vs per-day `QuotaFailure`; `tests/test_subagent_stalls.py:924-927` unchanged | all fixtures green; #1678's tests unchanged | #1678 (merged 2026-12-19, `90777d82`) |
| 2 Latch v2 | `until`, `rule`, `episode`; all services; expiry; `known_caps`; #1678's latch under `mode`; no whole-service latch from a bare model (#1679) | `bin/pi_defaults.py`, `bin/route_agent.py`, `bin/ade-progress`, `config/ade.toml`, `docs/pi-defaults.md` | v1 file still reads; malformed blocks all; expiry by fake clock; non-Pi service skipped by `plan`; `mode = off` writes no latch | `route_agent.py plan` JSON names the latched pool under `skipped` | slice 1; #1679 fixed here or before |
| 3 Observe pass | own sweep step and Linux job; run lock and state lock (local reads only; snapshot then re-validate); episodes and the episode lock CLI (`claim`, `renew`, `precheck`, `takeover`, `preempt`, `resolve`, `release`) with `link()` creation, `sha256(realpath)` keys, a lease on every state and terminal states moved to `history/`; `mode.json` published each run; local-daemon-only detection; detection notice to the lead; resumer coverage read (II.D); audit; kill switch; deduped notices | new `bin/ade-quota-recover`, `bin/ade_quota_recover.py`; `bin/ade-agent-sweep`; `config/ade.toml` (job row) | two passes, one notice; state-lock contention never waits on a running pass; lease expiry and takeover by fake clock; stale generation refused; malformed lock fails closed and pings; an expired `acting:set` resolved by the model it finds, never repeated; an expired `acting:launch` adopts the labelled successor; an expired `preempted` lock with no launch re-notifies the lead and the watcher, is released, and the episode re-opens after the grace; an expired `manual` or `uncertain` reservation is resolved by its `ade.launch_id` and blocks until `acquired_at + manual_hold_max_seconds + launch_settle_minutes`; consecutive stand-downs for one reason escalate after `stand_down_escalate_after`; `history/` pruned after `history_keep_days`; every terminal state leaves no lock file and the next `link()` succeeds; claim from another host refused; `STOP` file; uncovered pool re-routes; `error` then `closed` keeps one episode; audit has no raw text | one week of `observe` logs on vps-hub and mac | slices 1, 2 |
| T Tombstone and fence | `recovery-<agent>.json`; readers in the send guard (tombstone first, by full UUID), `ade-revive`, the shim and hook (`send` and `agent reload`), the succession ledger, `ade-net-resume`; session-guard pending-pause read; the process fence (IV.K) with the required agent-pid tree walk; `unfence` | new `bin/ade_recovery_fence.py` (its own module); `bin/ade-quota-recover` (slice 3's CLI, for the `unfence` verb only, wired after slice 3 lands); `bin/ade_send_guard.py`, `bin/ade-paseo-guard`, `bin/ade-revive`, `bin/ade_lead_succession.py`, `bin/ade-net-resume`, `claude/hooks/archived_send_gate.py`, `docs/archived-send-guard.md` | owner send to a `fenced` agent refused, to a `superseded` one redirected, also when Paseo cannot inspect the target; `ade-revive --allow-any` and `paseo agent reload` refused; IV.K.5 fence fixtures | fixtures green; a manual tombstone on a scratch agent refuses its lead's send | none of 1 to 3 for the readers and the fence (in parallel with 3); slice 3 for the `unfence` verb |
| 4 Worker recovery | receipt inputs including `worktree` and `claim_id` (III.A.7); worktree arbitration, the `manual` reservation in `ade-worker-run` before `paseo run` (the `ActiveLaunchLease` pattern, `uncertain` kept until resolved, the `ade.launch_id` label), a worktree history entry for every linked-worktree launch, the history, cwd and mandatory timeline-brief competitor checks, `--preempt-recovery`, and the `STOP` / `mode.json` bypass (IV.L, IV.A.4); rung 0 through `paseo-set-model` (verify `set` and a turn-starting continue on an `error` agent); rung 1 with `ade-worker-run --recover-from` and the `ade.recovery_episode` / `ade.recovery_fenced` label split; worktree patch; `recover-transfer`; net-resume `superseded`; local workspace kinds only; chain bound | `bin/ade-worker-run`, `bin/ade_no_report.py`, `bin/ade_claims.py`, `bin/ade-net-resume`, `bin/ade_quota_recover.py` | fake daemon: rung 0 switch then continue; `set` refused falls to rung 1; missing receipt input or a primary-checkout `worktree` notifies only; IV.L.5 arbitration cases, including the in-flight `ade-worker-run` and the agent that appears 6 minutes after a `paseo run` timeout; `ade-worker-run` with `STOP` ignores a lock and writes the stderr and audit line; rung 1 launches although the old agent carries `ade.recovery_fenced`; a timed-out create is never retried; fence failure stops; second death escalates; recovery mode reuses report and `.done` and always writes a receipt; `worktree` workspace refused | rung 0: one operator-approved canary (a throwaway Pi slice with an injected 402), then `act_rungs = ["0"]`; rung 1: a second canary after 4b | slice 3, slice T |
| 4b Daemon-side guard check | close the gap `plugins/ade-retired-guard` may leave (IV.J.3): install status on every host, `agent.open.before` coverage of reopen-archived and `paseo agent reload`, optional `ade.recovery_fenced` read, a Linux job for `bin/ade-archive-retired` | `plugins/ade-retired-guard`, `docs/archived-send-guard.md`, `config/ade.toml` (job row); a Paseo fork change only if the hook cannot cover a path (operator yes, order 11; upstream, order 8) | on a scratch agent with `ade.retired=1`: an MCP send, the UI reopen action and `paseo agent reload` are refused or rolled back | live check on each host | slice T |
| 5 Lead and watcher | rolling checkpoint; non-Pi first-turn adapters; Hermes explicit provider; episode flags and service mode inside the existing `handoff-<predecessor>` transaction; precheck treating any handoff record as in flight; watcher claim flow; worker repoint; watcher pool diversity | `bin/ade_self_session.py`, `docs/self-session.md`, `skills/watch/SKILL.md`, `bin/load-watch` | fake runner: dead Claude lead to Codex successor with first-turn proof; Hermes to Hermes by `hermes-chain`; watcher claims and launches; watcher fences then dies, the pass takes over and launches (the fenced predecessor is not adopted); watcher's create in flight, the pass meets the transaction and adopts; a second handoff for the same predecessor refused; both dead pings | canary on a scratch lead chain, then `roles` gains `"lead"` | slices 3, T, 4b |
| 6 In-time forecast | burn rate, tiers, worker checkpoint notice, no-thrash rules; then the lead tiers through `lifecycle` | new `bin/ade_quota_forecast.py`; `bin/quota_signals.py`; `bin/ade_quota_recover.py`; then `bin/ade_self_session.py` | V.D fixtures | forecast lines in the pass log match aiuse within one sample for a week | slice 3 for the forecast and worker notices; **slice 5** for the lead tiers (rolling checkpoint) |

Order: 1, 2, 3 in sequence on top of #1678 (merged); T in parallel with 3 (its own module), except its `unfence` verb, which goes into slice 3's `bin/ade-quota-recover` after 3 lands; 4 after 3 and T; 4b after T; 5 after 4b. Slice 6 ships its
forecast and worker parts after 3, and its lead part only after 5: both edit `bin/ade_self_session.py`, a merge
hot spot (docs/parallel-dev.md), so they never run in parallel.

## VII. Operator rulings (2026-12-19)

1. **Worker recovery without a lead ack: yes, after a canary.** Automatic for workers once slice 4 has passed one
   operator-approved canary (a throwaway slice with an injected 402). Until then the pass observes and notifies only.
   The lead is told and can stop it with `mode`. In this design the canary gates each rung separately (VI, slice 4),
   and rung 1 also waits for slices T and 4b.
2. **Dead lead recovery: both, one as the other's failsafe.** Primary: the standing watcher runs the cross-agent
   `ade-self-session handoff`. Failsafe: the scheduled pass launches the successor itself only if no watcher has
   claimed the episode within 10 minutes of detection, or the watcher's claim lease (10 minutes, renewed while it
   works) has expired with no successor proven. Race avoidance: one per-episode lock record (atomic create, owner,
   lease expiry); only the holder acts; the successor launch is idempotent on the episode id (label
   `ade.recovery_episode=<id>`, checked before launch); a takeover only after lease expiry, re-checking that no
   successor with that label exists; first-real-turn proof closes the episode. Designed in III.B.2 and IV.A.4, and
   bound to the tombstone in IV.J.
3. **Short rolling window:** wait if the reset is within 30 minutes for a worker or 20 minutes for a lead, otherwise
   re-route. `spend-cap` and `balance` always re-route. II.D adds: wait only where a verified resumer covers the pool.
4. **Cross-family re-route for judgment, frontier and security-review:** only to a pool at the kind's quality floor
   (docs/model-routing.md), in Carried 156 order; otherwise queue and notify; never below the floor (IV.C).

**Standing rules this design departs from, by name.** The rulings authorize recovery without a person; these are the
specific rules the scripted pass then does not follow, and why.

1. **AGENTS.md order 15** allows lifecycle archiving "only from a top-level lead session", after the skills/tidy §G
   preconditions (a `DONE` report, `.done`, handling proof), and never of a LEAD. Rung 1 archives a dead worker, and
   the lead path archives a dead lead, from the scheduled pass, with no `DONE` report. Why: an agent dead on a capped
   pool can neither finish nor be resumed, and `archivedAt` is the only state the daemon resumers honour (I.C.4), so
   without the archive a reset would resume it beside its successor. Kept from order 15: no running process (IV.K), no
   pending card, local workspace kinds only, the worktree and all work preserved. The lead archive is a consequence of
   ruling 2 that the slice 5 canary puts in front of the operator explicitly.
2. **`~/CLAUDE.md` item 9** says resume before relaunch. Rung 1 relaunches. Why: resuming on the capped pool fails by
   construction. Rung 0 is the resume path and runs first wherever the provider allows a same-agent model switch; rung 1
   runs only when it does not, and the successor gets the predecessor's worktree, report and transcript tail, so no
   paid work is discarded.

## VIII. Sources

Prior art / docs checked: WebSearch (built-in Google not available in this runtime; Firecrawl down per memory,
2026-12-19) for the Anthropic spend-limit error (platform.claude.com/docs/en/api/errors: 400 `invalid_request_error`
"You have reached your specified API usage limits", Claude Code workspace may return 429; tier cap 429
`enforced_spend_limit_reached`), the Anthropic "credit balance is too low" error (reported as HTTP 400
`invalid_request_error` in Claude Code issue reports; an Anthropic SDK issue debates 400 vs 402), Codex "You've hit
your usage limit" (community.openai.com reports, with "try again later" and timestamped variants, and false positives
against `/status`), Gemini 429 `RESOURCE_EXHAUSTED` and `RetryInfo` (ai.google.dev troubleshooting,
discuss.ai.google.dev reports of misleading `retryDelay`), and LiteLLM router cooldowns and fallbacks
(docs.litellm.ai reliability: per-deployment cooldown, `allowed_fails_policy` per error type). Local: the files cited
above, the PR #1678 diff and its merge `90777d82`, issues #1677 and #1679 (author `djbclark`), the adversary reviews of
PR #1683 at `057d2ddf`, `3670e5c9`, `5753ed93` and `f8ad4f29`, `ActiveLaunchLease` (`bin/ade_fleet_state.py:1014-1166`),
the timeline reader `_turn_ended` (`bin/ade_no_report.py:227-251`), `plugins/ade-retired-guard` and docs/archived-send-guard.md section 7, the handoff transaction in
`bin/ade_self_session.py` (`:1251`, `:1334-1347`, `:2128`, `:2275-2327`, `:2948`),
the Paseo plugin sources of usage-auto-resume, paseo-session-guard, session-recovery and reopen-archived on vps-hub,
and a live `session_guard_status` read on vps-hub.
