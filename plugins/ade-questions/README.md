# ade-questions — central, non-blocking agent questions (Phase 1a no-action pilot)

Queue 67 / [docs/central-questions-plan.md](../../docs/central-questions-plan.md) (plan v3, contract level). One ADE-owned Paseo
plugin: agents queue questions and keep working; the operator answers in one central screen; the owner reads settled answers in one
compact call. **Phase 1a is the bounded D3 no-action pilot**: every settlement is informational (`authorizes: []`).

**Not installed, not enrolled.** Nothing here touches `~/.paseo/config.json`, enrolls Standing Order 13, or enables the plugin on any
daemon. Until the operator amends order 13, enrolled-or-not agents run `/steps` as before. Tools attach only to an interactive agent
that carries the label `ade.questions=pilot`; no launcher sets it.

## What Phase 1a does and does not do

| Does | Does not |
|---|---|
| Non-blocking enqueue of one item or a batch (≤ 12 items, ≤ 32 KiB, ≤ 50 open per producer), returning ids, revisions and statuses only | Release or execute any action. An item carrying `actions`, `argv`, `release_rule`, … is rejected whole **at item level** |
| Private SQLite ledger: WAL, `synchronous=FULL`, `fullfsync=ON`, `foreign_keys=ON`, `BEGIN IMMEDIATE`; dir `0700`, files `0600` | Native pending permission cards (omitted until the `#16` peer-isolation gate passes) |
| Single writer per store, fenced by `(authority_generation, writer_epoch, active_instance_token)`; a fenced or foreign-daemon instance is read-only forever | Dashboard controls: steer, pause, resume, bulk archive, approval-window pill, vitals, claim badges, tree graphics, Wait Rail, Discuss |
| Repeatable owner read with piggyback ACK, issued-range-only ACK, one wake per owner, atomic owner-epoch transfer | Bulk accept, 5 s Undo timer, mobile deck, remote signing |
| **Fail-closed Tier A settlement** (below) | Phase 1b effects: `claim_action`, fencing tokens, single-use effect approval (Tier B) |

## Settlement is fail-closed (C5)

Every settlement, including `info` and guidance, needs a **verified Tier A** attestation (`channel='desktop_app'`, app-attested,
presence not proven). On Paseo v0.21.1 a plugin RPC handler gets `{ paseo }` only: no caller identity, and `plugin.rpc.invoke`
needs only `daemon.manage`, which a local CLI or agent also holds (`frdminc/paseo#22`, `#11848`). So the shipped verifier is
`failClosedVerifier`: **every settlement is refused with `ATTESTATION_UNAVAILABLE` and the screen stays read-only ("Needs verified
device")** until the typed-field Tier A IPC exists and is wired in `index.server.ts`. `server/attestation.mjs` holds the contract
that IPC must meet: the server rebuilds the `ADE-QUESTION-SUBMIT-V1\0` envelope (RFC 8785 integer-only JCS, domain-separated
Ed25519) from stored state inside the write transaction, so the signature binds `question_id`, `decision_revision`,
`question_digest`, the single-use `challenge_id`, `producer_lineage`/`producer_key`, `context_hash`, the decision, and every
answer value including `guidance_text`. A payload-supplied actor, tier or request ID is ignored. A refused attempt persists zero
answer, zero tombstone, zero settlement, and leaves the challenge unconsumed. The tests use a registry Ed25519 verifier to prove the
accept path and every reject path.

## Contracts (see plan C4, C6, C8–C13)

- **Tools** (snake_case, ≤ 64 chars): `ade_questions_enqueue`, `ade_questions_read_settled`, `ade_questions_ack_settled`,
  `ade_questions_revise_context`, `ade_questions_withdraw`. Producer identity comes from the per-agent tool context and the open
  that attached the tool (its `incarnation`), never from an argument.
- **Idempotency**: `(host_server_id, producer_lineage, producer_key)` is unique. Same key + same payload (any revision's payload
  hash) returns the existing question; a different payload is rejected `PAYLOAD_MISMATCH`; a reordered batch matches by key.
- **Shared context**: stored once under `(host_server_id, producer_lineage, context_hash)`; the store computes the SHA-256 over
  canonical JCS bytes; blocks are immutable; a revise creates a new block and bumps every affected same-producer item atomically,
  keeps every prior `question_revisions` row, and turns an answer on the old revision `stale`.
- **Holds**: `dependent_action_ids` are opaque labels, bound once store-wide, tombstoned on settlement, reused-ID rejection survives
  cancel/withdraw. They carry no action record and release nothing (the card says "This answer releases no action").
- **Owner read**: `status ∈ answered | cancelled | withdrawn | stale | quarantined`; `read` never consumes; ACK only over a range a
  read issued, only by the same owner and epoch; `record_version` moves on delivery/status changes while `decision_revision` (consent)
  moves only on revise. One live wake per owner (partial unique index); an `uncertain` wake never suppresses the next.
- **Epoch transfer** (`Ledger.transferOwner`, backend only; no tool in 1a): one transaction bumps the epoch by CAS, supersedes old
  wakes, creates successor delivery references (history is never mutated, `authorizes: []`), arms one successor wake, and makes late
  epoch-N reads and ACKs fail.
- **Wakes** (`server/wake.mjs`): content-free text; claim in transaction → send outside the lock → record `accepted`/`uncertain`;
  `activeTurnBehavior: "queue"` and `unarchive: false`, never steer or interrupt; a busy owner is deferred to `agent.turn.after`;
  an archived owner is never woken; a crash mid-send becomes `uncertain` at the next writer epoch and the zero-token watchdog
  re-arms one wake.

## A2UI format evaluation (Queue 67, C13 Format) — closed

Chosen: **fixed inert Paseo React Native components fed by a plain versioned JSON batch envelope** (the smallest adequate choice).
Candidates: A2UI / AG-UI / Adaptive Cards give arbitrary component trees, layout, data-model mutation, initial values and abstract
action triggers that a prompt-injected agent could use to draw a fake "already approved" banner or a preselected default; all of that
must be stripped, and the extra surface costs output tokens per question. MCP Elicitation and ACP form elicitation block the turn
and Codex/Claude decline required schemas, so they are not the producer path (their state machine is borrowed: open → settled →
cursor pull). If a richer form is ever needed, build a one-way lossy reducer to the store's inert records. Whatever the wire format,
the store drops agent-supplied `default`/`selected`/handler/`html`/layout fields (counted in the receipt as `dropped_fields`, never
echoed) and rejects unknown fields. The store's per-item records are the contract, not the wire format.

## Supported versions

- Paseo `>=0.21.0` (SDK read at `v0.21.1`: `defineAgentTool`, `agent.open.before`, `agent.turn.after`, `defineRpc`,
  `defineSubscription`, `addScreen`, `addSidebarHeaderItem`). `agent.prompt.before` is Fork 13 only and is **not** used in 1a.
- Node `>=22.5` for built-in `node:sqlite` (`DatabaseSync`). Whether Paseo's plugin subprocess runtime ships it is **unproven**: Phase 0
  must check before any install. Tests ran on Node 26.
- SDK shapes used by `server/adapters.mjs`, checked against `packages/plugin/src` at `origin/main` (package version `0.21.1`; a
  stale local `paseo` checkout is NOT a valid reference): `paseo.agents.ref(id).refresh()` -> `{agent, project} | null` (there is no
  `.get()`; archived = `agent.archivedAt`, busy = `agent.status === "running"`), `.send(text, { activeTurnBehavior: "queue", unarchive:
  false })`, and `paseo.agents.list({ page: { limit, cursor } })` -> `{ entries: [{ agent, project }], pageInfo }`, paged and capped.
  `PASEO_SERVER_ID` is the daemon identity (falls back to `PASEO_HOME`). `Pressable/Text/View` come from `react-native`; the plugin's
  `client/react-native` re-export is deprecated.
- Typecheck evidence: `tsc --noEmit` over `index.server.ts`, `index.client.tsx`, `client/`, `server/*.mjs` and `shared/` is clean with
  the SDK source path-mapped from `origin/main` (`allowJs`, `checkJs: false`). It is not a repo CI job yet: there is no installed SDK
  in this repo.
- Keyboard shortcuts (J/K, 1-9, R, L) exist as a tested model (`FocusModel`) only. DOM key events are not wired in 1a; the screen
  focuses a card on press.
- Multi-lineage owners: after an epoch transfer a successor can own several lineages. `read`/`ack` cover all of them in one `seq`
  ordered response (`lineages` lists them); `enqueue` and `revise` use the successor's primary lineage (its own, then oldest).
  `revise` refuses while a dependent action attempt is claimed or uncertain (none can exist in 1a: defensive, untestable until E1).
- `agent.open.before` never throws and never aborts an agent open: a read-only (foreign daemon) or fenced ledger attaches no tools.

## Central screen

One sidebar entry, two views. **Action** (default): inert cards, numbered options, a "(Recommended)" badge that never preselects,
explicit per-item Submit, no bulk accept, grouping/filtering as a view only, drafts keyed by `(store_id, question_id,
decision_revision)` so churn and revisions never carry a draft over, focus tied to card identity so a withdrawn card never hands
focus (or a held key) to its successor. **Fleet**: read-only; one primary bucket (Needs Action > In Progress/Waiting > Idle/Closed,
operator blockers apart from machine errors) plus an independent Unread flag, each agent once, missing feeds `"unavailable"` never
`0`, native cards omitted, unsourced stalls omitted, stale stalls shown but not counted as Needs Action. Rules live in
`client/view-model.mjs` and are unit-tested; `client/inbox-screen.tsx` only draws them.

## Layout and tests

```text
paseo-plugin.json  package.json  tsconfig.json
index.server.ts    index.client.tsx            # wiring only
shared/  contract.mjs jcs.mjs rpc.ts           # limits, validation, inert text, JCS (pinned to lib/ade-sign), wire contracts
server/  ledger.mjs attestation.mjs wake.mjs tools.mjs adapters.mjs
client/  view-model.mjs inbox-screen.tsx
```

```sh
node --test plugins/ade-questions/shared/jcs.test.mjs plugins/ade-questions/server/ledger.test.mjs \
  plugins/ade-questions/server/tools.test.mjs plugins/ade-questions/server/adapters.test.mjs \
  plugins/ade-questions/client/view-model.test.mjs plugins/ade-questions/client/source-guards.test.mjs
bgrun bin/pytest tests/test_ade_questions_plugin.py
```

## Evidence (2026-12-16)

Token proxy for F6 (JSON bytes of the tool input and structured result for the same 3 questions with one shared 160-byte context;
bytes, not model tokens): one batch call 836 B in + 561 B out; three single calls 1,179 B in + 885 B out (the context is repeated
per call). A real tokenizer count is still owed. Round 2 added 10 more mutants (reserved ids, stale incarnation, signed owner epoch and source incarnation, multi-lineage read, wake growth, non-aborting hook, fleet failure, timer dispose, unarchive), all killed. Round 1 mutation checks on `ledger.mjs` (10 mutants: skipped `NOT_OPEN`, unvalidated
answers, unverified provenance, multiple live wakes, rebindable hold IDs, fencing off, ACK beyond issued, stale incarnation allowed,
challenge not consumed, epoch transfer keeping the old wake) were all killed.

## Open for Phase 1b / E1

Tier A typed-field IPC (`#22`) and its wiring; Tier B and single-use effect approval; `claim_action`, fencing tokens and the
receiver-side outcome probe; backup/restore and the `authority_generation` high-water sidecar (C12); `#16` native projection;
Pi live attachment proof (D2); live Playwright proof of the screen; multi-host.
