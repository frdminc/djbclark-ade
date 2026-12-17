# Agent operations roadmap: names, attention, delivery, and cleanup

**Status:** proposed design, 2026-12-08 (amended 2026-12-10 for ratified 4-class queue-to-steer and Plan C/F execution rulings). This document records the operator's connected roadmap; it does not claim that
the proposed observer, queue API, or unattended lifecycle actions are implemented. Paseo owns daemon-level queue behavior.

- **Already shipped in `djbclark-ade`:** `ade-window-name`, `ade_ws_autoname.py`, `docs/workspace-layout.md` box/label
  rules, `ade-subagent-stalls`, `ade-no-report-watch`, `ade-selfeval`, `load-watch`, `gui-hog`, and `skills/tidy` §G
  archival proofs.
- **Proposed (not yet implemented):** the shared title-policy helper module (Plan A), the event-driven title/attention
  observer and low-cost classifier (Plan B), Paseo's queue/readiness API and ADE's queue-age observer (Plan C), Hermes
  script-orchestration wiring (Plan D), automated worker/empty-workspace archival (Plan E), and the Codex skill-catalog
  canary / `Compact` busy-state handling (Plan F).

## Goals

Keep live agent tabs and windows scannable, surface operator-only blockers even without question cards, deliver queued
peer work when a recipient becomes ready, coordinate existing watchers without duplicating them, and clean up completed
workers and their empty boxes under the existing safety rules. Keep recurring work deterministic and cheap; use a model
only after a script detects a meaningful change.

## Plan A — one naming policy for generators and agents

Create one small, deterministic title-policy module and have `ade-window-name`, `ade_ws_autoname.py`, a future tab
renamer, worker launch rules, agent skills, and the global instructions all refer to it. The policy lives in
[`workspace-layout.md`](workspace-layout.md) until the module is implemented.

1. Put the most distinctive subject or entity first (`Hermes move`, not `Move to Hermes`). Preserve required structural
   prefixes such as `LEAD` and `WORKER`; use the remaining visible task-title budget well.
2. Aim for the first ~18 tab characters and ~21 window characters to identify the work. Rank common dictionary words
   below specific nouns and names. Omit `the`, `a`, `an`, `to`, `for`, and `of` unless the complete title already fits
   inside the initial visible budget.
3. Use familiar abbreviations and unambiguous symbols or emoji (`PR`, `CI`, `Auth`, `WS`, `→`, `&`, `🔒`, `🐛`, `📦`,
   `🚀`) where they improve the visible signal.
4. Treat the result as a human label only. Ownership, role, repo, retirement, and placement continue to come from
   structured Paseo labels and durable ADE records.

## Plan B — event-driven name and human-attention observer

Use deterministic scripts to consume timeline deltas, turn-state changes, and other explicit events. Never run a
recurring raw-LLM polling loop. A script decides whether a changed item is relevant and deduplicates it before any
optional low-cost model call; the model sees only the bounded context needed to name the work or classify a possible
operator blocker. Persist the last event/id and decision so a restart does not repeat work.

The observer can propose or apply a title through `paseo agent update --name` and `update_workspace` only after checking
the target's current title, labels, role, and workspace ownership. It should not overwrite a fresh human title, a LEAD
identity, or a RETIRING/RETIRED lifecycle label. Names must follow Plan A.

The attention detector looks beyond open `ask_question`/`AskUserQuestion` cards. Candidate signals include an agent that
goes idle after reporting an operator-only action (YubiKey PIN, `sudo loginctl enable-linger`, an account/OAuth login, or
a human post), a durable auth or tool error, a silent stall, or a report that explicitly says it cannot continue without
the operator. First use scripts and structured status; call a cheap classifier only for ambiguous new text. Surface one
deduplicated, actionable notice with the agent, workspace, blocker, and evidence. Keep low-confidence cases in an
inspectable queue, not a repeated alert; resolve them when the agent resumes or the blocker is acknowledged.

## Plan C — idle-time message delivery with WATCH fallback

Paseo's daemon must expose a reliable queue API/event for pending agent-to-agent messages and PR `change-request-update`
messages, plus a safe idle/readiness signal. On a recipient's idle transition, drain eligible messages in order with
stable message IDs and receipts. A queued status means admitted, not delivered; preserve named ACKs and idempotence.
Do not invoke destructive `replaceRunning` / `session.interrupt()`, do not steer Class 3 messages before they have aged `600 s` (2026-12-17 ruling), and do not promote or
deliver a steer while a provider adapter is mid-tool-execution, inside Codex native `Compact`, on a non-steerable
adapter (use ADE's `PostToolUse` doorbell instead), while a permission or `ask_question`/`elicitation:*` card is open,
or while an `ade.nosteer_until` lease holds.

A 2026-12-08 Antigravity queue stall is the motivating case: several queued PR `change-request-update` notifications
remained held in the queue UI until manually nudged. Keep two separate upstream/fork tracks distinct: the earlier Fork 7
cherry-pick (`paseo-antigravity-deferred-queue-deadlock`, upstream `getpaseo/paseo#11339`) addressed an earlier
v0.18.1 deferred-queue deadlock, whereas the later v0.19.2 / Fork 12 regression involves distinct queue-drain gaps
(`delivery.ts` persisting `inbox.phase='held'` without passive idle auto-drain for peer/system messages, turns held open
by active tools, and pending compaction/readiness gates). On `2026-12-10` (`/steps`), the operator ratified: (1) shipping a
carried `frdminc/paseo` fork pick for `getpaseo/paseo#12576` scoping `Stop`-hold to `source === null` human prompts while
auto-draining `source !== null` peer/system messages on `idle`; (2) implementing the 4-class `max_queue_wait` cooperative
tool-boundary soft-steer promotion (`120 s` Class 1, `240–300 s` batched Class 2, queue-only Class 3 until the 2026-12-17 ruling moved it to `600 s`) paired with ADE's
`PostToolUse` / `ade-doorbell` `{inbox}` hook for non-steerable providers (`antigravity`, Codex `Compact`) so active
streams are never aborted; and (3) advancing Plan C's daemon queue/readiness API + ADE's deterministic `WATCH all`
queue-age observer alongside it. The Paseo repo lead owns the daemon fixes and queue API; ADE owns the `PostToolUse`
doorbell and queue-age observer. It must not blindly resend, click the UI, or cancel an active run.

**Status 2026-12-17 (LEAD djbclark-ade 62c08694, smoke test on vps-hub).** Fork picks `frdminc/paseo#18` and `#19` are
merged to the fork's main and live in "djbclark fork 13" (0.21.1, `features.queueReadinessApi=true`) on vps-hub and mac (mac verified by a `paseo agent queue --json` readiness readback, not by the smoke test).
Upstream treats the Stop hold as intended: `getpaseo/paseo#12576` is still open, and the readiness API is fork-only. A
live test queued two messages behind a running turn and then pressed Stop. The agent-sent one (`sender.kind=agent_message`)
was delivered as soon as the agent went idle, with no click. The one sent with no `PASEO_AGENT_ID` (`sender.kind=user`)
stayed `held=true` (record: `~/.local/state/agent-reports/62c08694-cea9-41ca-b694-e4ef8cff0eb9/uparrow-smoke-2026-12-17.md`
on vps-hub). Open, all with the Paseo lead (fae60843) unless noted:
1. Non-human origin for sends with no sending agent (`packages/cli/src/commands/agent/send.ts` takes the source from
   `PASEO_AGENT_ID` only), so script, launchd and Hermes sends are not Stop-held and default to `queue`, not `interrupt`;
   then ADE senders adopt the flag (ADE).
2. A failed or rejected dispatch calls `hold()` without `humanOnly` (`delivery.ts`), so it strands peer messages too.
   Done in the fork: `frdminc/paseo#33` (cherry-pick of upstream `getpaseo/paseo#12797`, fixes `#12768`, invalid
   `sessionMode`) and `frdminc/paseo#34` (`humanOnly` hold plus a bounded 5 s/15 s/45 s retry), both carried in
   `config/fork-picks.toml`; live once a fork build with them runs.
3. `getpaseo/paseo#13335` (durable agent subscriptions): dropped from Fork 14, deferred to the next upstream rebase.
4. The `WATCH all` queue-age observer (`bin/ade-queue-age`, ADE) is in review. It is observe-only.
5. Upstream the fork behaviour and items 1–2 (Paseo: issues for bugs, Discussions for features).
6. Operator ruling 2026-12-17 (`/steps` to the djbclark-ade lead): "Class 3 soft-steers after 10 min". Acks and FYIs
   never interrupt early, but after about `600 s` queued a Class 3 item promotes to cooperative tool-boundary soft
   steer (never `session.interrupt()`) with the same guards as Class 1/2 (no pending card, no `ade.nosteer_until`
   lease). Cross-host Paseo peer messages (paired-host daemons) get the same aged promotion by class. Today the fork's
   `soft-steer.ts` (`frdminc/paseo` main `bf0ec3e4b`, `computeSteerEligibleAt`) returns `null` for `hasRemoteServerId`,
   a non-local `originTransport` and Class 3, which is why the operator still clicked the up arrow for cross-host
   messages. Status: requested from the Paseo-lane agent 2026-12-17, pending the Paseo fork change; not live.
   Fork picks since the smoke test (all merged, see `config/fork-picks.toml`): `frdminc/paseo#33` (upstream `#12797`),
   `#34` (dispatch failure holds `humanOnly`, retries `5 s`/`15 s`/`45 s`, sender notice) and `#35` (`paseo send
   --origin <label>` / `PASEO_SEND_ORIGIN` / MCP origin), which cover items 1 and 2 on the fork side.

## Plan D — Hermes coordinates scripts; it does not own polling loops

Use Hermes as the overall development orchestrator only through finite script, hook, and event-triggered jobs. Scripts
remain the authority for state collection, thresholds, deduplication, locking, and safe mutations. Hermes can sequence
`/loose-all` sweeps, summarize detector output, and coordinate bounded work, but must not hold a second long-running
observer loop or duplicate a registered watcher. This respects `~/AGENTS.md` item 13 (and
[`docs/scheduling.md`](scheduling.md)) for script-first recurring work and `djbclark-ade` `AGENTS.md` standing order 14
for the single-instance standing watch/unstick agent.

Wire the proposed orchestration into the already-shipped `ade-subagent-stalls`, `ade-no-report-watch`, `ade-selfeval`,
`load-watch`, `gui-hog`, and archive helpers through their documented interfaces. `WATCH all` remains the single owner
of the relevant watch functions; handoffs transfer those functions explicitly, rename the replaced tab
`RETIRING`/`RETIRED`, and archive it only after its other duties, children, claims, and pending messages are clear.
Dann's own watchers retain their self-sufficiency boundary.

## Plan E — safe automatic worker and empty-workspace cleanup

Drive cleanup from `skills/tidy` §G proofs, not from idle status alone. Before archiving, establish that the current round
is `DONE`, `.done` exists, handling is proven by `.done.ack` or `--handled`, and a live recheck finds no running agent,
pending permission/question, open terminal, active claim, live lead, or unowned/other-lead agent in the workspace.
Completed or handled work must not be lost. Never archive a LEAD, standing watcher, active paid work, or a workspace in
the middle of a handoff.

After archiving a worker, close/archive an empty non-LEAD workspace only if all of its agents and terminals are gone and
ownership is clear. `isolation=local` is safe to archive without deleting its files. A managed worktree workspace is
eligible only after its change is merged or pushed and the worktree is clean of staged, unstaged, untracked, and relevant
ignored deliverables. Preserve evidence and fail closed when any check is unreadable.

## Rollout order

1. Land Plan A's shared policy and references in both generated-name and self-naming instructions.
2. Define Paseo queue/readiness API and fix daemon passive drain with the Paseo lead; test Antigravity deferred tools and
   pending compactions before ADE enables automatic actions.
3. Add script-only event capture, queue-age detection, deduplication, and silent-attention signals; initially observe-only.
4. Add the low-cost classifier behind deterministic event gates, then the script-mediated title and attention actions.
5. Integrate Hermes and `/loose-all` by invoking the scripts and existing watcher interfaces; preserve single-instance
   watcher registration.
6. Enable worker and empty-workspace archival only after tidy §G checks pass in observe mode and every destructive
   boundary is revalidated immediately before action.

## Plan F — preserve Codex discovery and input across compaction

Treat a missing Codex skill catalog and failed input submission during native compaction as separate symptoms to
reproduce against the effective Paseo app-server profile before changing configuration. In the 2026-12-08 diagnostic
sample (Paseo 0.19.2, Codex app-server 0.174.0, provider Codex), `agent logs --json` recorded two warning-level provider
notifications reporting removed descriptions and distinct omitted-skill counts (34 and 66), while `daemon.log` recorded
neither notification. `config/read` showed no active model-context-window, skills-budget, or catalog-deltas override.
The app-server `skills/list` returned 319 enabled rows with 3 discovery errors, while offline local debug rendered 301
rows at both default and 10,000-token budgets (18 inventory rows absent by name multiplicity). These are separate
discovery surfaces and should not be conflated.

Across two measured profiles, the smaller-window model (`gpt-6-luna`, 272k raw window, 5,440-token default skill
metadata budget) dropped skill descriptions and omitted skills once the catalog grew past budget (266 name/path rows
before remote plugin hydration, dropping to 252 of 318 afterwards with core skills such as `steps` omitted). The
larger-window model (`gpt-6.2-sol`, 500k raw window, 10,000-token default budget) retained all 318 names with shortened
descriptions. A bare 318-skill catalog plus its root table already needs ~6,641 tokens before descriptions, and remote
plugin hydration adds further catalog cost. Use an inventory/curation profile canary: keep core skills visible and offer
optional packs on demand. Consider a temporary per-profile budget bridge only if the canary needs it. Add local typed
notifications and rollout retention metrics; Hermes escalation is deduplicated and event-triggered.

A separate sanitized live-input trace captured native `Compact` rejecting both a queued peer input (~14 ms after start)
and a direct session input (~19 s after start) before compaction completed (~22 s after start). Both `turn/start`
failures returned `-32603` with `ActiveTurnNotSteerable { turn_kind: Compact }`. Codex rejects before input mutation,
while the generic RPC wrapper prevents Paseo from recognizing a structured busy result; Paseo starts compaction out of
band without marking the adapter busy. Prior art in Paseo issue #11278 / PR #11915 retains queued messages on hold but
does not prevent the failed input; that change is already in v0.19.2. PR #12143 is orthogonal. Keep the initial input
regression and fix scoped to `Compact`; do not broaden to other turn kinds until this case is fixed. Preserve these as
reported evidence and reproduce them on the effective profile before changing configuration.

The Paseo repo lead owns advancing the `codex-compact-rejected-input-recovery` branch (`4b59c9878`) to a `frdminc/paseo`
PR and carried fork pick (operator `/steps` ruling `2026-12-10`), alongside the Plan C app-server and queue/session-input
fixes. The reporting agent completed the read-only local
reproduction, source trace, and frontier consultation. ADE owns monitoring and coordination: record only privacy-safe
profile/version/catalog-count and sanitized failure-class telemetry, deduplicate incidents, and use Hermes as a
script-triggered escalation/orchestration path rather than a second polling loop.

Hermes telemetry may contain only normalized counts, reason, build, and profile; never skill descriptions or names.
Deduplicate repeated notifications before escalation.

Acceptance requires an accepted native `Compact` to be treated as busy before its start notification and until correlated
terminal completion. Preserve stable IDs and FIFO for queued peer and direct operator inputs, then drain once. Handle
only the definitive Compact-specific rejection safely; timeouts, disconnects, malformed acknowledgments, and unknown RPC
errors remain ambiguous and must be reconciled before replay. Cover delayed or absent notifications, rejection before
admission, both input types during compaction, duplicates, restart, and timeout. Also show the expected core and optional
skills under the effective profile/canary. Keep configuration unchanged until profile-specific reproduction identifies
a root cause.
