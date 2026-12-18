# Research: Pizza Bot for the ADE Operator Inbox (Issue #1422)

- **Date:** 2026-12-18
- **Issue:** `frdminc/djbclark-ade#1422` ("Investigate Pizza Bot for the ADE operator inbox")
- **Status:** Research-only evaluation (zero code or config changes)
- **Target evaluated:** [`pizza-bot-app/pizza-bot`](https://github.com/pizza-bot-app/pizza-bot) (`main` @ `0e3b98b87d5237ac5391bfa43ce501d7b07864c4`, release `v1.5.0`, Apache-2.0)
- **Scope exclusions (per #1422):** Live agent runs, runtime permission routing, and live notifications are outside this investigation.

---

## Executive summary & recommendation

**Recommendation: Reject Option 1 (read-only bridge) and Option 2 (scoped answer bridge); adopt Option 3 — borrow Pizza Bot's `Unread`/`Action` interaction patterns inside ADE's own Paseo plugin (`plugins/ade-questions/`) and keep Paseo + ADE's SQLite/Ed25519 ledger as the sole execution and decision authority.**

Source inspection of `pizza-bot-app/pizza-bot` (`v1.5.0`, commit `0e3b98b`) establishes three decisive findings:

1. **No supported external-inbox API or UI plugin seam exists.** Pizza Bot is a vertically integrated DeepAgents/LangGraph agent runtime behind a narrow, thread-centric HTTP/SSE API (`apps/api-server`) and a declarative-only plugin contract (`pizza-bot/v1`). Its HTTP API cannot mark an externally owned thread as `awaitingAction` (`PATCH /threads/:id` omits `awaitingAction`; `POST /threads/:id/state` writes raw LangGraph checkpoint state without updating `ThreadStore` or SSE streams), its command endpoint (`POST /threads/:id/commands` `input.respond`) always invokes LangGraph `Command({ resume })` through `ProtocolRunManager`, and its plugin manifest explicitly supports only MCP servers and `SKILL.md` bundles while dropping UI contribution fields (`pizzaBot.ui`).
2. **Its transport and approval model violates ADE's security and idempotency invariants.** Pizza Bot binds to `127.0.0.1` with zero authentication by default, uses a single shared bearer token (`PIZZA_API_TOKEN`) for remote deployments (published to browser clients via `dist/pizza-config.js` when serving web assets), carries no per-principal or human-presence attestation, has no idempotency key or revision/context-hash compare-and-swap (CAS) on `input.respond`, clears `awaitingAction` eagerly before resume confirmation, and keeps SSE `since` replay buffers only in volatile process memory (4,000-event ring buffer, 60-second post-run eviction, `seqCounter` reset to `0` on restart).
3. **ADE's `docs/central-questions-plan.md` (v3, 2026-12-13) already captures the high-value UX split without a second daemon.** Requirement A3 forbids introducing a replacement controller, daemon, server, or port alongside Paseo. Borrowing Pizza Bot's proven inbox ergonomics—global `Unread` vs `Action` views orthogonal to grouping filters, cursor-based terminal-activity streams, explicit filter-scope visibility, and daemon-owned durable state—directly into `plugins/ade-questions/` yields 100% of the UX benefit with zero runtime duplication or trust-boundary regression.

---

## 1. What Pizza Bot is (source-verified baseline)

Verified against `pizza-bot-app/pizza-bot` `main` (`0e3b98b87d5237ac5391bfa43ce501d7b07864c4`, 2026-12-14, `v1.5.0`, 588 stars, 71 forks, Apache-2.0; originally developed inside Amazon and open-sourced in September 2026):

- **Product model:** A local-first, email-like inbox for long-running background AI work. Users start or schedule runs (manual prompt, cron, or webhook), walk away while `api-server` keeps running, and return to completed work in **Unread** and durable human-in-the-loop (HITL) tool-approval pauses in **Action** (`README.md`, `docs/ARCHITECTURE.md` §§1, 9).
- **Process and client topology (`docs/ARCHITECTURE.md` §§2, 6, 10):**
  - `apps/api-server` (Node.js 24+, Hono HTTP/SSE server, default `127.0.0.1:8080`).
  - `apps/desktop-shell` (Electron app that forks and supervises `api-server` as a sidecar, manages `safeStorage` secrets, and runs a headless app-scope SSE listener for native OS notifications).
  - `apps/web` (Vite + React frontend speaking `@langchain/langgraph-sdk` `Client`/`StreamController` over HTTP/SSE, rendering via vendored AI Elements `Confirmation` and `Reasoning` components).
  - `apps/cli` (thin ANSI REPL talking to `api-server` over the same HTTP/SSE endpoints).
- **Agent runtime (`packages/runtime-langgraph`, `docs/ARCHITECTURE.md` §§4, 11):**
  - Single built-in orchestrator identity (`ASSISTANT_ID = "pizza-bot"`) compiled via DeepAgents (`createDeepAgent`) on LangGraph.
  - Skills (`SKILL.md` + declared `mcp:<server>:<tool>` refs) compile into tool-scoped subagents invoked via the `task` tool.
  - HITL approvals are declared per skill via `interruptOn: { toolRef: { allowedDecisions } }` using LangGraph's `HumanInTheLoopMiddleware`. Resuming sends `Command({ resume })` and re-runs the interrupted graph node from the top (requiring pre-interrupt tool side effects to be idempotent).
- **Local persistence (`packages/storage`, `docs/ARCHITECTURE.md` §5, `SECURITY.md`):**
  - Three SQLite databases under `<PIZZA_DATA_ROOT>` (default `~/.pizza-bot-oss`):
    - `checkpoints.sqlite` (`SqliteSaver` — LangGraph thread state, messages, HITL interrupts).
    - `store.sqlite` (`SqliteStore` — cross-thread long-term memory).
    - `app.sqlite` (single shared `better-sqlite3` WAL handle for `threads`, folders, triggers, `thread_activity`, capability preferences, FTS search index, and attachment metadata).
  - Single-process local SQLite constraint: `SECURITY.md` explicitly warns against mounting one data root across multiple containers, replicas, or hosts.

---

## 2. Question 1: Can Pizza Bot display externally owned questions and completions through a supported API or plugin?

**Answer: No.** Pizza Bot provides no supported HTTP endpoint, SSE ingestion contract, or plugin seam for displaying externally owned questions, approvals, or completions while Paseo remains the execution and decision authority.

### 2.1 HTTP/SSE API surface audit (`apps/api-server/src/`)

| Route | Source file | What it accepts | Why it cannot host externally owned ADE questions/completions |
|---|---|---|---|
| `POST /threads` | `routes-langgraph.ts` | `{ thread_id?, metadata?: { folder_id? } }` | Creates a thread row (only when `folder_id` is given) initialized with `unread: false, awaitingAction: false`. No question, choice, digest, or external owner fields. |
| `POST /threads/:id/state` | `routes-langgraph.ts` | `{ values?, as_node? }` | Calls `host.agent.updateState()` directly on LangGraph's `checkpoints.sqlite`. Does **not** create/update `app.sqlite`'s `threads` table, does **not** set `unread` or `awaitingAction`, and emits **neither** `/threads/events` nor `/threads/activity/events`. |
| `PATCH /threads/:id` | `routes-threads.ts` | `{ pinned?, title?, unread?, folderId? }` | Explicitly omits `awaitingAction`. An external bridge can toggle `unread`, but **cannot** place a thread into the `Action` queue over HTTP. |
| `POST /threads/:id/commands` | `routes-protocol.ts`, `protocol-commands.ts` | `run.start`, `input.respond`, `run.stop`, `state.get` | Every `run.start` and `input.respond` calls `runs.start()` → `LangGraphAgent.streamProtocol()` (DeepAgents/LangGraph). Unknown commands return `422 unknown_command`. Cannot route `input.respond` to an external Paseo callback without modifying `api-server`. |
| `POST /threads/:id/stream/events` | `routes-protocol.ts`, `protocol-run-manager.ts` | `{ channels, namespaces?, depth?, since? }` | Replays in-memory `ProtocolEvent` frames (`DEFAULT_BUFFER_CAP = 4000`, `DEFAULT_EVICT_AFTER_MS = 60_000`) emitted by local `LangGraphAgent` runs; read-only for clients. |
| `GET /threads/events` & `GET /threads/activity/events` | `routes-threads.ts` | Read-only SSE streams (`ready`/`changed`/`heartbeat`, cursor-based `activity`) | Driven exclusively by `ThreadStore`, `FolderStore`, and `ProtocolRunManager.onEnd()` (`agent-host.ts` lines 433–474). No external event-ingestion endpoint exists. |
| `POST /triggers/:id/invoke` | `routes-triggers.ts` | Per-trigger secret + JSON body | Launches a new LangGraph agent run via `TriggerService.invokeWebhook()` (consuming model tokens); cannot post a passive completion card or hold an external decision. |

### 2.2 Plugin contract audit (`packages/plugin-api/src/manifest.ts`, `docs/ARCHITECTURE.md` §8)

Pizza Bot's `pizza-bot/v1` plugin contract (`PluginManifest`) is strictly **declarative resource packaging** modeled on a subset of Claude Code's `.claude-plugin/plugin.json`:

- **Supported contributions:** `skills` (`SKILL.md` bundles) and `mcpServers` (stdio/http/sse MCP servers), plus an optional `extensions["dev.pizzabot.materializer"]` Node script that generates those same declarative files on install/startup/manual sync.
- **Explicitly unsupported:**
  - **No web-UI contribution kind:** `docs/ARCHITECTURE.md` §8 and §11 state explicitly that there is no executable web-UI contribution kind and that `pizzaBot.ui` slot/tool-view blocks and `commands` are parsed and dropped.
  - **No backend HTTP route or runtime-adapter hook:** Plugins cannot register Hono routes, replace `LangGraphAgent`, intercept `input.respond`, or write `awaiting_action = 1` rows into `app.sqlite`.
  - **No question-card schema beyond tool-call HITL:** Even if a synthetic LangGraph interrupt were forged into `checkpoints.sqlite`, `apps/web/src/projection/messages.ts` (`parseInterruptActions`, `buildResumeCommand`) normalizes interrupts into LangGraph `actionRequests` with `HitlDecision = "approve" | "edit" | "reject" | "respond"`—it does not render ADE's multi-question keyed choices, non-releasing free-text guidance rules, immutable context blocks, server-computed `action_digest` Bound Action Box, or batch envelopes (`docs/central-questions-plan.md` C3, C4, C9, C13).

**Bottom line for Q1:** Displaying externally owned Paseo questions in Pizza Bot's `Action` queue requires either (a) running a dummy LangGraph model turn that calls a mocked MCP tool with `interruptOn` just to synthesize a checkpoint pause (burning tokens, coupling to LangGraph + a configured model provider, and creating a split-brain state machine), or (b) forking Pizza Bot's `api-server`, `storage`, and `web` packages to build a custom external-inbox protocol—which is strictly more work than building `plugins/ade-questions/` directly inside Paseo.

---

## 3. Question 2: Comparison of the three integration approaches

### 3.1 Options evaluated

1. **Option 1 — Read-only bridge (ADE/Paseo → Pizza Bot inbox as mirror):**
   A local daemon watches ADE/Paseo completions and open questions and mirrors summaries into Pizza Bot threads (`POST /threads`, `POST /threads/:id/state`, `PATCH /threads/:id { unread: true }`) so the operator browses them in Pizza Bot's desktop/web/CLI client, while answering still happens in Paseo.
   - *Fatal gaps:* Cannot populate Pizza Bot's `Action` queue through any supported HTTP route (`PATCH /threads/:id` cannot set `awaitingAction`, and `POST /threads/:id/state` does not update `ThreadStore` or emit `/threads/events`). Reaching `Action` requires either direct out-of-band writes into Pizza Bot's private `app.sqlite` (violating Pizza Bot's single-process SQLite ownership rule in `SECURITY.md`) or triggering live LangGraph runs. It still introduces a second always-on Node 24/Electron/Hono stack, duplicates local storage (`app.sqlite` + `checkpoints.sqlite`), and violates `docs/central-questions-plan.md` A1 (central answering without hopping back to Paseo) and A3 (no second daemon/server/port).

2. **Option 2 — Scoped answer bridge (Pizza Bot `Action` submits decisions back to Paseo/ADE):**
   Extends Option 1 by routing operator decisions from Pizza Bot's UI (`input.respond` or an MCP tool invoked on LangGraph resume) back to Paseo/ADE to settle questions and release dependent actions.
   - *Fatal gaps:* Violates nearly every contract in `docs/central-questions-plan.md` (C4, C5, C6, C9, C10) and `docs/messaging-architecture.md`:
     - **Runtime coupling:** `input.respond` unconditionally launches a LangGraph resume run (`protocol-commands.ts`), requiring `packages/runtime-langgraph`, `checkpoints.sqlite`, and a live model provider.
     - **Trust & provenance failure:** Pizza Bot's `api-server` has no operator-presence attestation (Tier B) and no app-attested typed-field signing IPC (Tier A). On loopback (`127.0.0.1`), any local process can POST `input.respond`; on remote bindings, a single shared `PIZZA_API_TOKEN` grants full API access (and is exposed in `dist/pizza-config.js` if web assets are served). Bridging answers from Pizza Bot would either downgrade ADE to unattested settlement (explicitly forbidden by `docs/central-questions-plan.md` C5: *"No unattested settlement ... are permitted"*) or force an out-of-band `sudo-ask` / `ade-sign-approval` prompt anyway, turning Pizza Bot into a redundant chrome layer.
     - **Split-brain & replay hazard:** `routes-protocol.ts` clears `awaitingAction` immediately on `runs.start()` before ADE commits, and neither `input.respond` nor LangGraph's resume path enforces `decision_revision` CAS, `context_hash` binding, single-use `challenge_id`, or `spent_approvals` fencing.

3. **Option 3 — Borrow the `Unread`/`Action` interaction pattern into ADE's Paseo surface (`plugins/ade-questions/`):**
   Keep Paseo as the sole harness and `plugins/ade-questions/` + ADE's per-host WAL SQLite ledger + `lib/ade-sign` (`bin/ade_sign.py`) as the sole authority, adopting Pizza Bot's cleanest inbox UX mechanics where they strengthen ADE's existing design.
   - *Zero Pizza Bot runtime/storage dependency:* Requires no Node 24 sidecar, no Hono server, no Electron second app, no LangGraph/DeepAgents runtime, no `checkpoints.sqlite`/`app.sqlite`, and no second credential boundary.
   - *Native alignment with ADE:* Fits `docs/central-questions-plan.md` A3, C1–C13 (note that `central-questions-plan.md` §B6 and §C3 already adopted the Action-first primary bucket + independent `Unread` boolean flag while keeping #1422 open for this full API/security/fixture evaluation), preserves `docs/messaging-architecture.md` (queued sends + `PendingPermissions == []` + `bin/ade_permit_guard.py`), keeps `docs/approval-window.md` strictly separate from questions/plans, and keeps `hermes-ping` as the opaque phone/Telegram notification channel (`docs/central-questions-plan.md` C11/F9).

### 3.2 Evidence matrix

| Criterion | Option 1: Read-only bridge | Option 2: Scoped answer bridge | Option 3: Borrow `Unread`/`Action` into ADE (`plugins/ade-questions/`) |
|---|---|---|---|
| **Paseo stays sole execution & decision authority** | Partial (split view; answering forces tab/app switch) | No (Pizza Bot UI/API mediates decision submit & clears `awaitingAction` eagerly) | **Yes** (single Paseo plugin + per-host SQLite WAL writer, C1/C6) |
| **Supported upstream Pizza Bot API/plugin path** | **No** (`PATCH /threads/:id` cannot set `awaitingAction`; `POST /threads/:id/state` skips `ThreadStore`/SSE) | **No** (no external submit webhook, no UI plugin hook, `input.respond` hard-wired to LangGraph) | **N/A** (no upstream Pizza Bot runtime dependency) |
| **Depends on Pizza Bot's LangGraph runtime** | Low for `Unread`-only hacks; **High** if trying to populate `Action` legitimately | **High** (`input.respond` invokes `ProtocolRunManager` → `LangGraphAgent`) | **None** |
| **Depends on Pizza Bot's SQLite storage (`app.sqlite` / `checkpoints.sqlite`)** | **High** (duplicated state; `Action` requires unsafe direct DB writes) | **High** (dual ledgers; split-brain between `checkpoints.sqlite` and ADE ledger) | **None** (single ADE private SQLite WAL store, C2/C6/C12) |
| **Introduces second daemon / server / port** | Yes (`api-server` on `:8080` + optional Electron) — **violates A3** | Yes (`api-server` + bridge daemon) — **violates A3** | **No** (hosted in existing Paseo plugin host, A3) |
| **Supports ADE question schema (multi-key, info, batch, Bound Action Box)** | No (chat-thread transcript only) | No (only LangGraph tool `approve`/`edit`/`reject`/`respond`) | **Yes** (C3, C4, C9, C13) |
| **Meets ADE Tier A / Tier B provenance & anti-impersonation** | N/A (read-only) | **Fails** (loopback unauthenticated; remote single shared bearer token; no JCS/Ed25519 or Touch ID presence) | **Yes** (`lib/ade-sign` RFC 8785 JCS + Ed25519 static operator key / `sudo-ask` + Paseo Tier A IPC, C5) |
| **Replay / duplicate / stale-choice safety** | Mirror drift risk (`since` lost on restart) | **Fails** (no idempotency key, no `decision_revision`/`context_hash` CAS, no `spent_approvals`) | **Yes** (atomic `BEGIN IMMEDIATE` `challenge_id` + `spent_approvals` + `owner_epoch` fencing, C6/C8/C9/C10) |
| **Maintenance & upgrade surface** | High (tracks Pizza Bot internal wire/DB schema + Node 24 sidecar) | Very High (fork or brittle LangGraph shim + dual recovery) | **Low** (ADE-owned plugin; follows existing Paseo SDK roadmap) |

---

## 4. Question 3: Synthetic-event verification (reconnect, duplicate delivery, stale choices, verified receipt)

To test the exact failure modes required by Issue #1422 without touching live agents, permissions, or repo code, a disposable local fixture was executed on **2026-12-18** comparing:

1. **Pizza Bot's source-verified HTTP/SSE & `ProtocolRunManager` semantics** (directly mirroring `apps/api-server/src/protocol-run-manager.ts`, `protocol-commands.ts`, `routes-protocol.ts`, and `index.ts` at commit `0e3b98b87d5237ac5391bfa43ce501d7b07864c4`), and
2. **ADE's real `bin/ade_sign.py` + `lib/ade-sign` (Node 22 Ed25519 / RFC 8785 JCS) and `docs/central-questions-plan.md` SQLite WAL `BEGIN IMMEDIATE` contract** using ephemeral Ed25519 keypairs and temporary SQLite stores (zero production state touched).

### 4.1 Measured fixture outcomes

| Synthetic-event scenario | Pizza Bot contract behavior (source + fixture) | ADE contract behavior (`bin/ade_sign.py` + WAL ledger fixture) | Pass/Fail vs #1422 invariant |
|---|---|---|---|
| **1. Reconnect & gap replay** | `ProtocolRunManager` buffers frames in memory (`DEFAULT_BUFFER_CAP = 4000`, `evictAfterMs = 60_000`). Overflow dropped 3/7 synthetic frames (`since=0` returned only 4); simulated server restart reset `seqCounter` to `0` and returned `0` events for `since=0`. Clients must fall back to full `GET /threads/:id/state` re-hydration (`routes-threads.ts` `/threads/activity/events` is durable in `app.sqlite` only for terminal run outcomes, not fine-grained question/choice deltas). | Owner reads (`read_settled`) are repeatable without consuming evidence: before ACK, two consecutive reads across a simulated disconnect both returned `1` settled item; after contiguous `ack_settled(seq)`, subsequent read returned `0`. State survives daemon restart in WAL SQLite (`synchronous=FULL`). | **Pizza Bot: Partial** (volatile run replay; requires full state re-hydration). **ADE: Pass**. |
| **2. Duplicate delivery / replay** | Posting the exact same `input.respond` payload twice to `POST /threads/:id/commands` returned `HTTP 200` **both** times and launched `2` sequential `runs.start()` resumes (`protocol-commands.ts` has no idempotency key or single-use nonce; `ProtocolRunManager.start()` aborts/supersedes any in-flight run and re-runs the graph node from the top). `routes-protocol.ts` clears `awaitingAction` eagerly on the first `runs.start()`. | Replaying the same submission against settled `q-1` failed closed (`already_settled:answered`). Replaying the exact signed operator approval assertion directly into `ade_sign.check_approval()` failed closed (`operator approval already spent` via atomic `BEGIN IMMEDIATE` `spent_approvals` in `replay.sqlite`). Zero duplicate claim or effect. | **Pizza Bot: Fail** (replays apply/re-run twice). **ADE: Pass**. |
| **3. Stale choices (revision / context drift)** | After thread context advanced (`revision 1 → 2`), `POST /threads/:id/commands` carrying stale `interruptId = int_v1` returned `HTTP 200` and applied the resume (`assertThreadAuthority` validates only `configurable.thread_id === threadId`; no `decision_revision` or `context_hash` check exists at the HTTP boundary). | After `revise_context` bumped `q-2` (`sha-v1 → sha-v2`, `decision_revision 1 → 2`, new `challenge_id`), submitting with `decision_revision = 1` failed closed (`stale_revision:expected=2,got=1`). Even when a caller substituted the new `decision_revision = 2` and `challenge_id` while reusing the v1 operator signature, `ade_sign.check_approval()` failed closed (`action_digest mismatch`) because `action_digest` binds `decision_revision` and `context_hash` in canonical JCS. | **Pizza Bot: Fail** (accepts stale choice at API layer). **ADE: Pass**. |
| **4. Verified answer receipt & anti-impersonation** | On default loopback (`127.0.0.1`, `PIZZA_API_TOKEN` unset), an unauthenticated local agent posting `input.respond` received `HTTP 200` and approved the interrupt as if it were the operator. On remote bindings (`PIZZA_API_TOKEN` set), any process holding the single shared bearer token (also published in `dist/pizza-config.js` when `PIZZA_WEB_DIR` is mounted) has identical full API authority—no principal separation or signed operator receipt exists. | Three impersonation vectors all failed closed against `bin/ade_sign.py`: (a) rogue agent signing with its own session `key_id` (`agent-key-1`) → rejected (`unknown static key_id`); (b) rogue agent spoofing `op-key-1` with its own private key → rejected (`Ed25519 signature verification failed`); (c) attempting to register an `owner_type="operator"` key in dynamic `session-keys.sqlite` → rejected (`SignError: operator keys are forbidden in dynamic session-keys registry`). Only the genuine static operator key signing v2's `action_json` committed, leaving a verified 10-field receipt (`action_digest`, `action_type`, `alg`, `exp`, `iat`, `key_id`, `nonce`, `sig`, `type`, `v`). | **Pizza Bot: Fail** (agent can impersonate operator). **ADE: Pass**. |

---

## 5. Concrete ADE fit, gaps, and security/trust boundary analysis

### 5.1 Alignment with ADE's current stack

| ADE component | Current role & invariant | Fit / conflict with Pizza Bot |
|---|---|---|
| **Paseo (`AGENTS.md`, `docs/central-questions-plan.md`)** | Sole harness (`paseo run`, `paseo send`, `plugins/ade-questions/`). Requirement A3 explicitly bans introducing a replacement controller, second daemon, server, or port. | **Conflict if deployed as software:** Pizza Bot brings its own Hono daemon (`:8080`), Electron shell, LangGraph runtime, and 3 SQLite DBs. **Strong fit as UX reference:** `central-questions-plan.md` §C1/C3 already mirrors Pizza Bot's Action-first + independent `Unread` flag model inside `plugins/ade-questions/`. |
| **Messaging contract (`docs/messaging-architecture.md`)** | Queued peer sends (`--behavior queue`), 4-class `max_queue_wait` soft-steer / `PostToolUse` doorbell, `PendingPermissions == []` guard, and fail-closed `bin/ade_permit_guard.py` blocking peers from answering operator `ask_question`/`elicitation:*` cards. | **Conflict:** Pizza Bot's `input.respond` has no `PendingPermissions` guard, no `ade.lead` lineage check, and no cross-agent permit guard; any local process on `127.0.0.1` can answer any thread's `Action` card. |
| **Approval window (`docs/approval-window.md`)** | Root-owned `/var/db/sudo-ask/grant` Touch ID window clears safe tool-permission prompts (`bin/ade-approval-window`), while explicitly keeping `kind:question`, `kind:plan`, `tendcf`/`fiefd` consent, and `ade-merge-ready-approve-post` (`always-prompt`) pending for explicit human action. | **Conflict:** Pizza Bot collapses human questions and tool approvals into LangGraph `interruptOn` tool gates with no root-owned presence window or `always-prompt` separation. |
| **Hermes / Telegram & S9 cloud (`docs/hermes-setup.md`, `docs/hermes-lead-profiles.md`, `docs/s9-cloud-paseo.md`, `docs/threat-model.md`)** | `hermes-ping` is a one-way phone/Telegram alert path carrying opaque IDs/counts/age only (`central-questions-plan.md` C11/F9); S9 cloud agents enter through air-gapped `ade-nats-cloud` + verify-before-parse `ade-cloud-intake` diode with item-24 signatures and zero autonomous dispatch. | **Conflict:** Pizza Bot's standalone web mode (`SECURITY.md`) explicitly warns it is *"not hardened for exposure to the public internet — there is no rate limiting, account model, or per-user authorization beyond the single shared bearer token."* Exposing Pizza Bot for phone triage would regress ADE's S9/Telegram boundary. |
| **Signed messages & approvals (`docs/signed-agent-message.md`)** | Split static (`sign-keys.toml`) vs dynamic (`session-keys.sqlite`) registries, RFC 8785 integer-only JCS, domain-separated Ed25519 (`ADE-MSG-V1\x00` vs `ADE-APPROVAL-V1\x00`), TTL `<= 900 s`, host-local `spent_approvals` replay DB. | **Gap in Pizza Bot:** Pizza Bot uses `safeStorage` only for encrypting provider keys/remote bearer tokens at rest (with Linux `basic_text` fallback noted in `SECURITY.md`), and performs zero cryptographic signing of operator decisions or receipts. |

### 5.2 Security & trust-boundary red flags in Pizza Bot (`SECURITY.md`, `apps/api-server/src/index.ts`)

If Pizza Bot were ever operated on the same host as ADE's agents:

1. **Same-UID loopback impersonation:** On loopback (`127.0.0.1`), `PIZZA_API_TOKEN` is unset by default. Any prompt-injected local process or MCP subprocess running as the operator can call `POST /threads/:id/commands` (`input.respond`) to approve pending `Action` items, call `POST /triggers` to schedule arbitrary prompts, or read every thread and memory under `~/.pizza-bot-oss`.
2. **Single shared bearer token + web publication:** In remote mode, `PIZZA_API_TOKEN` is a single shared secret with full API authority (`SECURITY.md`: *"Anyone holding it has full API access"*). Worse, when `PIZZA_WEB_DIR` is enabled, `apps/api-server/src/index.ts` itself logs a warning (`api.web.token_published`: *"Browser app publishes the API token to anyone who can reach this listener"* via `dist/pizza-config.js`), and Electron's packaged renderer sends `Origin: null` (requiring `null` in `PIZZA_ALLOWED_ORIGINS` for direct remote connections).
3. **Arbitrary local code execution in extensions:** Pizza Bot's stdio MCP servers and `dev.pizzabot.materializer` hooks execute with full user-account permissions (`SECURITY.md`), and local folder grants under `PIZZA_ALLOW_LOCAL_FOLDER_CONFIGURATION=1` allow any bearer-token holder to grant read/write access to backend directories.
4. **No inert-data rendering guarantee against ADE's threat model:** ADE requires all agent-, GitHub-, and producer-controlled strings to render as inert data with bidi/control-character stripping and a store-rendered Bound Action Box above untrusted producer text (`docs/central-questions-plan.md` C3). Pizza Bot's chat feed renders Markdown/AI Elements tool parts for its own LangGraph runtime, not an adversarial untrusted-GitHub-artifact boundary (`AGENTS.md` Trust).

---

## 6. Minimum viable integration (pattern-only — Option 3)

No code bridge to Pizza Bot fits ADE. The **minimum viable integration** is strictly a **pattern adoption checklist** for ADE's already-planned `plugins/ade-questions/` (`docs/central-questions-plan.md` Track 0 and Phase 1), adding zero new dependencies, daemons, or ports:

1. **Keep the orthogonal `Action` vs `Unread` inbox split (`Sidebar.tsx`, `threads.ts`):**
   - Already reflected in `docs/central-questions-plan.md` §C3 (`Needs Action` > `In Progress / Waiting` > `Idle / Closed` as one primary bucket + an independent `Unread` boolean retained when `Needs Action` clears).
   - **Borrow explicitly:** Clearing `Unread` happens on explicit item view (locally optimistic + persisted), whereas clearing `Needs Action` happens **only** after a verified, atomic ledger settlement—never eagerly on click or transport send (fixing Pizza Bot's eager `clearThreadAwaitingAction` race in `routes-protocol.ts`).
2. **Keep grouping filters visually explicit and non-hiding (`docs/ARCHITECTURE.md` §9):**
   - Pizza Bot treats `All`, `Unread`, and `Action` as global smart views orthogonal to user folders, and resets the active folder filter back to `All` whenever the folder panel is collapsed so a hidden scope never silently masks pending `Action` items.
   - **Borrow for `plugins/ade-questions/`:** Make `Action` and `Unread` global across all workspaces on the host (`central-questions-plan.md` A1/C1); if a repo/workspace filter is applied, show an unmistakable active-filter badge and reset or surface global `Action` count so no blocked decision is hidden behind a collapsed filter.
3. **Silent-baseline cursor + heartbeated stream recovery (`routes-threads.ts` `/threads/activity/events`, `docs/ARCHITECTURE.md` §9):**
   - Pizza Bot's app-scope notification listener attaches with a silent initial baseline cursor (`latestSeq()`), receives durable SQLite-backed terminal activity events with monotonic IDs, emits 15-second SSE heartbeats, and enforces a client-side idle watchdog longer than the heartbeat interval to recover cleanly from sleep or half-open sockets.
   - **Borrow for `plugins/ade-questions/`:** Pair ADE's durable SQLite sequence cursor `H` (`central-questions-plan.md` C8) with a silent-baseline subscription on plugin reconnect so sleep/wake or UI reload neither bursts stale notifications nor misses post-sleep settlements, while keeping `hermes-ping` notifications grouped and body-free (C11/F9).
4. **No Pizza Bot dependency, fork, or follow-up bridge slice:**
   - Track 0 (read-only Fleet roster) and Phase 0/1 (`plugins/ade-questions/` disposable-daemon proofs E1 → Phase 1a/1b) proceed solely under `docs/central-questions-plan.md` without installing or coupling to `pizza-bot-app/pizza-bot`.

---

## 7. Verified sources

### External primary sources (Pizza Bot)
- Repository (`v1.5.0`, commit `0e3b98b87d5237ac5391bfa43ce501d7b07864c4`, Apache-2.0): https://github.com/pizza-bot-app/pizza-bot
- Architecture specification (`docs/ARCHITECTURE.md` §§1–12): https://github.com/pizza-bot-app/pizza-bot/blob/0e3b98b87d5237ac5391bfa43ce501d7b07864c4/docs/ARCHITECTURE.md
- Security model (`SECURITY.md`): https://github.com/pizza-bot-app/pizza-bot/blob/0e3b98b87d5237ac5391bfa43ce501d7b07864c4/SECURITY.md
- Extension guide (`docs/EXTENDING.md`): https://github.com/pizza-bot-app/pizza-bot/blob/0e3b98b87d5237ac5391bfa43ce501d7b07864c4/docs/EXTENDING.md
- Roadmap (`ROADMAP.md`): https://github.com/pizza-bot-app/pizza-bot/blob/0e3b98b87d5237ac5391bfa43ce501d7b07864c4/ROADMAP.md
- Inspected source files at `0e3b98b87d5237ac5391bfa43ce501d7b07864c4`:
  - `apps/api-server/src/index.ts` (loopback default, `PIZZA_API_TOKEN` single bearer middleware, `PIZZA_ALLOWED_ORIGINS`, `api.web.token_published`)
  - `apps/api-server/src/routes-protocol.ts` (`POST /threads/:id/commands`, eager `clearThreadAwaitingAction`, `POST /threads/:id/stream/events`)
  - `apps/api-server/src/protocol-commands.ts` (`dispatchProtocolCommand`, `assertThreadAuthority`, `input.respond` → `runs.start`)
  - `apps/api-server/src/protocol-run-manager.ts` (`DEFAULT_BUFFER_CAP = 4000`, `DEFAULT_EVICT_AFTER_MS = 60_000`, in-memory `seqCounter`, supersession)
  - `apps/api-server/src/routes-langgraph.ts` (`POST /threads`, `POST /threads/:id/state`, history routes)
  - `apps/api-server/src/routes-threads.ts` (`GET /threads/events`, `GET /threads/activity/events`, `PATCH /threads/:id`)
  - `apps/api-server/src/routes-triggers.ts` (`POST /triggers/:id/invoke` webhook secret check)
  - `apps/api-server/src/agent-host.ts` (`onEnd` `unread`/`awaitingAction` transitions and `threadActivity.append`)
  - `packages/core/src/protocol-types.ts` (`PROTOCOL_VERSION`, `ASSISTANT_ID`, `HitlDecision`, `InterruptPayload`, `ResumeCommand`)
  - `packages/storage/src/threads.ts` & `packages/storage/src/run-maintenance.ts` (`ThreadRecord` schema and post-run indexing)
  - `packages/plugin-api/src/manifest.ts` (`PLUGIN_API_VERSION = "pizza-bot/v1"`, declarative `skills` + `mcpServers` + `dev.pizzabot.materializer`)
  - `apps/web/src/projection/messages.ts` & `apps/web/src/components/Sidebar.tsx` (`parseInterruptActions`, `Filter = "all" | "unread" | "action" | ...`, optimistic `markThreadRead`)
- Background / launch context:
  - Igor Fil (co-author), *"Pizza Bot - An Open Source Inbox for AI Agents"* (2026-09-10): https://igorfil.com/blog/pizza-bot-an-open-source-inbox-for-ai-agents/
  - InfoQ, *"Pizza Bot: Open-Source Inbox for Background AI Agents"* (2026-10-04): https://www.infoq.com/news/2026/10/pizza-bot-ai-agents/

### ADE internal primary sources
- [`AGENTS.md`](../AGENTS.md) (Paseo-only harness, Trust, Standing Orders 1–13)
- [`docs/central-questions-plan.md`](central-questions-plan.md) (v3 2026-12-13: A1–A5, B6, C1–C13, E1–E6, F1–F10)
- [`docs/messaging-architecture.md`](messaging-architecture.md) (ratified 2026-12-07, amended 2026-12-10/17: queued sends, 4-class soft-steer, `bin/ade_permit_guard.py`)
- [`docs/signed-agent-message.md`](signed-agent-message.md) & [`bin/ade_sign.py`](../bin/ade_sign.py) (Phase 0 item-24: RFC 8785 JCS, Ed25519, split static/session registries, SQLite WAL `spent_approvals`)
- [`docs/approval-window.md`](approval-window.md) (`/var/db/sudo-ask/grant` window, question/plan exclusion, `always-prompt` gates)
- [`docs/threat-model.md`](threat-model.md) (assets, actors, Hermes/Telegram channel, trust boundaries)
- [`docs/s9-cloud-paseo.md`](s9-cloud-paseo.md) (isolated `ade-nats-cloud`, verify-before-parse diode, 5 deterministic defenses)
- [`docs/hermes-setup.md`](hermes-setup.md) & [`docs/hermes-lead-profiles.md`](hermes-lead-profiles.md) (Hermes integration and lead profiles)
