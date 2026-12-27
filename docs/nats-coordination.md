# Opt-in NATS coordination adapters (issue 779)

Installation and enrollment are opt-in and require the applicable rollout grant.
The approved dedicated pilot has exercised native Mac installation/reload;
existing workstreams remain unenrolled. See the dated
[rollout evidence and remaining gates](nats-rollout-evidence.md).
Unenrolled paths retain legacy claims, succession, completion and prompt-ack
behavior. Enrolled acquisition and authority decisions fail closed on missing
configuration, unavailable broker, stale owner, resource mismatch or generation
rollback. Previously authorized disconnected work does not obtain a new grant.
The protocol proof does not claim arbitrary filesystem hard fencing.

## Configuration and enrollment

Set `ADE_COORD_CONFIG` to a private JSON configuration. Credentials come only
from the existing sudo-secretspec-injected `ADE_NATS_URL`/`ADE_NATS_TOKEN`
environment. Optional `broker_url` selects a public endpoint after managed
credential injection; the fresh token still comes from sudo-secretspec. With no
override, its managed URL is used. Credentials/userinfo in a URL remain refused.
Config contains no credentials. Example structure (dummy IDs):

```json
{
  "generation": "pilot_generation",
  "generation_manifest": "/private/independent-generation.json",
  "state_dir": "/private/ade-coord",
  "identity": {"host": "host_a", "server": "daemon_a"},
  "roles": {"lead_role": {"controller": true, "controlled_pilot": true,
    "successors": [{"host":"host_a","server":"daemon_a","agent":"new_agent"}],
    "runtime": {"owner":{"host":"host_a","server":"daemon_a","agent":"old_agent"},
      "ownership_epoch":1,"processes":[]}}},
  "claims": {"pilot_claim":{"role_id":"lead_role","resources":["/controlled/worktree"]}},
  "aliases": {"old_agent":"lead_role","new_agent":"lead_role"},
  "assignments": {"worker_agent":{"id":"assignment_one","recipient_role":"lead_role","message_id":"completion_one"}}
}
```

The independent manifest must contain matching `generation` and
`reconciled:true`. It must be reconciled against off-broker high-water evidence,
not copied from a restored broker. The optional `retirement_contract` described
below is independent evidence too. Configuration is trusted operator input;
booleans are attestations, not a substitute for its collection procedure.

Explicitly register opt-in with
`python3 bin/ade_coord_controller.py --enroll`. This writes a private persistent
config-location marker outside the repository. Missing config after registration
is an error, not unenrollment. Tests can override `ADE_COORD_ENROLLMENT_MARKER`;
default is `~/.local/state/ade-coord/enrollment.json`. New enrolled claim projection
requires an already bound broker role/resource, exact local host/server and
owner. Its persistent `coordination` marker prevents disappearing config from
turning it into an ordinary local claim. It does not expire into unclaimed state
and legacy release cannot discard it. Local projection is not another ownership
store. A different legacy claim ID cannot reclaim the same enrolled resource or an overlapping scope. Existing enrolled projections cannot be superseded through legacy same-owner reclaim; use the controlled handoff path. Enrollment does not create arbitrary broker roles or new resource grants.

Keep every historical agent alias and approved successor in the config. Stable
role lookup reads the stream leader. `ade_lead_succession.effective_lead` retains
its legacy string return but resolves enrolled IDs through that role. The send
guard refuses when enrolled ownership cannot be established; archived/replaced
local overrides do not grant broker authority. Native generic sends cannot route
to a foreign daemon merely from an agent ID; they refuse when its live local
owner cannot be inspected. Durable cross-host completion uses NATS instead.

## Voluntary retirement of an empty role

From the current owner's Paseo session, inspect the inbox for pending reports,
finish any outstanding work, then run:

```sh
bin/ade-coord role voluntary-retire <<'JSON'
{"role_id":"site_fiefd"}
JSON
```

The command uses the session's `PASEO_AGENT_ID`, the enrolled host and server,
and the broker's current generation and owner epoch. It verifies the local
daemon and the live agent by ID, and passes explicit `caller_owner` (`host`,
`server`, and `agent`) on voluntary drain and voluntary retire calls. Direct
`coord.sock` and `lib/ade-coord` protocol calls require that matching
`caller_owner` and fail closed (`CURRENT_OWNER_REQUIRED`) if it is omitted or
mismatched. Because local agents share OS user `djbclark` and `PASEO_AGENT_ID`
is environment-supplied, the same-UID Unix socket (`coord.sock`) caller check
enforces cooperative non-accidental self-retire rather than an adversarial
multi-tenant cryptographic boundary between same-UID processes (matching
[docs/peer-trust.md](peer-trust.md)). There is no request field to choose a
different caller, abandon reports or supply evidence.

The broker first moves the role from active to draining only if its inbox is
empty and it has no unresolved recipient assignments. The stream sequence
guards both scans against concurrent report publication or assignment
binding. While voluntarily draining, the role admits no new report
publication. The local admission lock serializes the transition with
coordinated jobs and wakes, and `LocalState.enqueue` checks local
`admission-*.json` markers under the SQLite write transaction (serialized with
`outbox status`) using explicit `voluntary_retirement: true` and
`role_retired: true` booleans (never `attempt_id`) scoped to the current
generation (`value.generation` must match, so stale markers from an older
generation do not block after rollover; corrupt or symlink markers still fail
closed with `UNKNOWN`). New outbox entries targeting a voluntarily draining or
retired role (`voluntary_retirement: true` or `role_retired: true`) fail closed
with `STALE`. Outgoing `payload.sender` entries from a voluntarily retiring
owner are fenced only while `state === "draining"`; once voluntary retirement
commits (`state === "retired"`), incoming reports to the retired role remain
blocked while a still-running owner (such as a sub-lead holding an active
assignment to a parent role) may still enqueue outgoing completion reports to
other active roles, and `bin/ade_request_archive.py` catches any unflushed
outgoing rows before archive. Identical retries of an already-recorded outbox
intent remain allowed.

The command checks for broker bindings, local claim bindings and claim markers,
unresolved tracked jobs, shared operations and wakes, unresolved broker initial
and round assignments (`assignment unresolved`), static `cfg["assignments"]`
entries targeting the role (requiring matching processed receipts and report
senders), pending publications in `pending_assignments.json`, and unflushed
outbox entries (both targeting the role and outgoing from the owner) before
and after the drain. The broker re-checks the inbox and unresolved assignments
before retiring and binds the proof to the draining revision, owner and epoch.
If a check fails after draining, resolve the reported blocker and retry from
the same owner session. An identical retry after a committed retirement returns
the existing record. Recovery transfer (`recoverRole`), checkpoint transfer
(`transferRole`), and non-voluntary recovery retirement (`retireRole` with
dead-owner shutdown evidence) clear `voluntary_retirement`, and `publishReport`
never rejects an active role.

A voluntary proof records an empty resource scope and settled coordination
work. The owner session can still be running. The proof makes no claim that
the provider or unrelated processes have exited. The ordinary archive sweep
still checks native lifecycle and claim safety, local-buffered outbox rows
(both destination role and outgoing `payload.sender == agent_id`), plus any
exact worker completion receipt required by an assignment. A role-only owner
can use the voluntary proof without a worker assignment. This command applies
to non-pilot roles. Use the same protocol build for report producers before
retiring roles that they can send to, so all producers honor the inbox fence.

Kubernetes client-go warns that lease-guarded work must finish before
release-on-cancel. etcd's election resignation conditions deletion on the
leader key's creation revision. The voluntary path applies both patterns by
draining admission before release and using the broker revision as the
retirement precondition. [Kubernetes client-go leader election](https://pkg.go.dev/k8s.io/client-go/tools/leaderelection) · [etcd election implementation](https://github.com/etcd-io/etcd/blob/main/client/v3/concurrency/election.go)

## JSON driver and completion

`bin/ade-coord GROUP COMMAND` reads a JSON request on stdin and emits one JSON
result/error. It invokes the maintained Node package CLI through argv/stdin with
a 30-second bound and sanitized errors. See `lib/ade-coord/DELIVERY.md` for core
commands. Generation always comes from verified config, never a request override.

Every command needs a JSON object on stdin, including `role get`. For example:

```python
import json, os, subprocess
from pathlib import Path
runtime = Path.home() / ".local/share/djbclark-ade/coord/current"
request = {"role_id": "your_enrolled_role"}
response = subprocess.run(
    [str(runtime / "bin/ade-coord"), "role", "get"],
    input=json.dumps(request), text=True, capture_output=True, check=True,
    env={**os.environ, "ADE_COORD_CONFIG": "/private/your-config.json"},
)
snapshot = json.loads(response.stdout)["result"]
```

Empty or malformed stdin fails as `INVALID_JSON_REQUEST` before any network
operation. A flattened inbox snapshot fails as
`SNAPSHOT_RECORD_AND_REVISION_REQUIRED`; preserve its `record` and `revision`.
Outbox status and explicit reconciliation remain available offline. Operation
journals never invoke/retry external effects.

For enrolled `completion-notice --send`, assignment identity is validated
separately from recipient ownership epoch. Use explicit `--msg-id` or a
preassigned stable `assignments.<sender>.message_id`. The complete canonical
intent and report bytes commit before connect/upload/publish. Lost replies
reconcile the original ID/digest. Missing artifacts recover from persisted bytes;
existing corruption is visible. Offline returns `local-buffered` (exit 5) only
after verifying that durable row exists. `broker-accepted` exits 0 and means
broker publication, not model understanding. Conflicting IDs fail.

`ade-coord role enroll` and enrolled `ade-self-session finish` backfill
producer assignments for live Paseo workers labelled `ade.lead` with the
current local role owner or a predecessor verified by completed handoff records
on that daemon home. The backfill checks the active owner and ownership epoch.
It preserves static policy, existing broker assignments and revocations. It
reuses a matching pending dispatch ID when present and otherwise uses a stable
ID that a worker can pick up by omitting `--msg-id`. Enrolled workers with a
dispatch footer continue to use their explicit assigned ID. A notice addressed
to a predecessor that handed off before enrollment follows the completed
lineage to the enrolled role and still requires a matching producer assignment.

Enrollment reports the outcome under `worker_rebind`. Self-handoff records it
under `coord_worker_rebind` after saving the completed handoff. The result lists
`bound` workers, `skipped` workers with reasons, and non-secret `warnings`.
A failed inventory or broker call leaves enrollment or handoff complete.
The current owner can rerun the same command to retry backfill.

Enrolled `--lead-ack` performs durable `ADE-inbox-recorded` under the current
role owner and writes the existing `<done>.ack` projection. It sends no routine
prompt ack and does not infer processed. Paths and legacy footer contracts stay
intact. Explicit `inbox read` / `inbox dispose` with current snapshot/authority
read or process retained reports. `artifact read` verifies and returns bytes as
base64 for caller materialization; a local path alone is never an artifact ref.

### Pull and acknowledge reports as the current lead

Run `bin/ade-coord inbox pull` from the enrolled lead session to use the role
associated with `PASEO_AGENT_ID`. Empty or whitespace-only stdin and interactive
stdin use an empty request. To select a role or set options, pipe a JSON object:

```bash
printf '%s\n' '{"role_id":"lead_ops","limit":10,"dry_run":true}' | bin/ade-coord inbox pull
printf '%s\n' '{"role_id":"lead_ops","message_id":"REPORT_ID","disposition":"processed"}' | bin/ade-coord inbox ack
```

Both commands resolve an omitted `role_id` from `ADE_COORD_ROLE` or the session's
enrolled role, in that order, and verify current local ownership. Pull accepts
an optional positive integer `limit` and boolean `dry_run` (default `false`).
Dry-run skips recording intake receipts. Find each report's
`message_id` and `payload.sender` under `result.messages[].record.report`.
Ack requires a JSON object with `message_id` and accepts `disposition`
(default `"processed"`, or `"rejected"` to reject a report, including one in quarantine).

For enrolled `completion-notice --lead-ack`, including with `--disk-only`, pass
the report's `message_id` as `--msg-id`. You can omit `--msg-id` when exactly one
pending report belongs to `--worker` (or the `--sender` fallback). If there is no
match or more than one, pull the inbox and choose the explicit report ID.
An explicit ID must belong to that worker. Legacy acknowledgements require
the ID from the worker's completion notice.

Use the whole `role get` response's `result` as the snapshot, preserving both
`record` and `revision`. Authority contains `owner`, `ownership_epoch`, and
`generation` from `snapshot.record`, plus `revision` from `snapshot.revision`.
Pass `{snapshot,authority}` to `inbox list`; add `message_id` for read/dispose
and `disposition` for dispose. Never flatten the snapshot. Serialize request
objects with `json.dumps` into subprocess stdin instead of hand-escaped shell JSON.

`python3 bin/ade_coord_controller.py --role ROLE` performs one bounded machine
intake pass; it checks producer assignment and current local authority, verifies
artifacts, records durable intake and never dispositions. The optional plugin
runs this bounded pass at startup and every 30 seconds, coalescing concurrent
passes per role. This is machine work, not recurring model prompts. Opt-in wake:true now enables coalesced notifications under the ownership/archive
fence; it defaults off until pilot approval. Durable inbox remains the truth and
queued notifications never mean intake or processing. Goal completion still
requires approved live pilot/controller evidence, not this source alone.

## Stream-backed dynamic enrollment and worker inbox

For dynamically managed projects, operator static JSON provides the trust anchor
(`generation`, `generation_manifest`, `state_dir`, `identity`), while JetStream
subjects under `ade.v1.{role,alias,assignment,assignment_worker,assignment_round,claim}.>` carry
shared dynamic enrollments atomically via JetStream guard batches and project into
the local read cache `<state_dir>/enrolled_registry.json` serialized by
`<state_dir>/registry.lock` (carrying an optional monotonic `max_revision` watermark so
concurrent `syncRegistryAfterCommand` writes are never overwritten by a stale
`min_safe_revision` projection, while torn exports backfill referenced roles and
`CoordDaemon` coalesces overlapping sync triggers with bounded exponential backoff). Static operator policy keys (`controlled_pilot`,
`resource_free`, `successors`, static aliases/assignments/claims) cannot be widened
or overridden dynamically, and remote-host claim bindings stay host-scoped so they
never block unrelated local legacy claims (`/` and `$HOME` bindings are refused).
Registry synchronization omits aliases and worker assignments that target retired
roles. Existing broker bindings can still be revoked using the current retired
role snapshot and, for a worker assignment, the original enrollment message ID.

New `bin/ade-coord` commands for dynamic enrollment and lead inbox handling:
- `role enroll`: atomically creates an active role and owner alias (`ade.v1.role.<r>`, `ade.v1.alias.<a>`).
- `role update-policy`: updates dynamic role policy fields (`controller`, `wake`, `controlled_pilot`, `resource_free`, `bindings`, `successors`) under current active owner check without mutating static role configuration.
- `role assign-worker` / `assignment bind` and `assignment get`: binds a worker's stable `{msg_id}` (generated automatically by `bin/ade-worker-run` into `Footer values:` as `{msg_id}`, with offline fallback queueing in `<state_dir>/pending_assignments.json` when disconnected and automatic flush on daemon heartbeat); atomically enforces one active role per worker via `ade.v1.assignment_worker.<w>`.
  For an already enrolled worker, run the following from the current lead's Paseo session:

  ```sh
  bin/ade-coord role assign-worker <<'JSON'
  {"role_id":"lead_example","worker_id":"<full-worker-id>","new_round":true}
  JSON
  ```

  Read `record.message_id` from the success response. Move the previous marker to
  `<report>.done.r<N-1>` before `paseo send`, and include the new ID in the
  re-task prompt. After writing the report and a fresh `<report>.done`, the
  worker sends:

  ```sh
  bin/completion-notice --send --requester '<lead-agent-id>' --title '<task title>' \
    --status DONE --report '<report-path>' --msg-id '<new-id>'
  ```

  The worker uses that ID for this round and for identical retries. For an
  assignment request that may need retrying, supply your own fresh
  `"message_id":"<uuid>"` and retry with the same value. New rounds require online
  authority and a current broker-backed worker enrollment. Each additional
  ID has its own `ade.v1.assignment_round.<role>.<worker>.<message_id>` record
  tied to the original enrollment revision. Revoking that enrollment
  disables its additional IDs. The original assignment and its message ID
  remain valid for their original report while the enrollment is active. A changed report
  with a used ID returns `IMMUTABLE`. `assignment get` accepts an optional
  `message_id` for exact lookup. Omitting it preserves the original assignment
  lookup, so later rounds always pass their explicit ID.

  **One-step round-N re-task helper (`2026-12-21`, issue #1836):** prefer
  `bin/ade-revive retask <worker-uuid> --report <report-path> --prompt-file <prompt-file> [--round N] [--role <lead-role>] [--dry-run] [--json]`
  instead of running those steps by hand. It validates ownership/succession
  (reviving the worker first if archived), pre-checks no-clobber destinations,
  runs `bin/ade-coord role assign-worker` with `"new_round": true` and reads
  `record.message_id`, rotates existing `<report>`, `<report>.done` and
  `<report>.done.ack` to `.round<N-1>` with atomic no-clobber moves, writes a
  fresh `STATUS: working` stub at `<report>`, and sends the prompt file via
  queued `paseo send --json --no-wait --behavior queue` with `--msg-id <new-id>`
  appended. If a worker's `bin/completion-notice --send` still hits
  `PRODUCER_ASSIGNMENT_REQUIRED` (for example, after a manual re-task that
  skipped `new_round`), it logs the fallback to stderr and falls back to a
  queued `paseo send` carrying the same two-line `done:` message and message ID
  (reporting `"route": "paseo-fallback"` in JSON; never for `main` or
  `team-lead`; every other broker error keeps exit 4).

- `role bind-resources` / `claim bind` and `claim get`: atomically binds/revokes claim resources on active roles (`ade_claims new --bind-role` creates the claim before binding and rolls back on failure; `ade_claims reconcile-binding` performs the network bind outside `_claims_lock()`).
- `alias get` / `alias bind`: queries or binds an agent-to-role alias on an active role.
- `inbox pull` and `inbox ack`: validates per-message worker assignment before issuing `ADE-inbox-recorded`, skips/quarantines unassigned messages and poison reports with unsafe or non-string `payload.sender` values (redacting unsafe senders to `null` in `quarantined[].sender`; quarantined reports remain disposable with `inbox ack` `disposition: "rejected"`), and records `processed` receipts on ack.

## Read-only configured agent relationships

`bin/ade-coord agent relationships` accepts `{"agent_id":"worker_agent"}`
on stdin and returns the usual JSON result envelope (added 2026-11-19). It reads local enrollment
configuration and its generation manifest only: no broker lookup, native parent
lookup, send, controller execution, enrollment change or persistent write.
The driver disables bytecode writes before its first sibling import for this
command, including invalid requests; neither missing nor stale sibling caches
may be created or refreshed.

An explicit assignment identifies the worker's recipient role. A well-formed
`roles.<role>.runtime.owner` consistent with that owner's alias supplies a
**configured** controller candidate. The result reports that edge in
`controller`, plus `configured_owned_roles`, `alias_role` and reverse `workers`
edges for the queried agent. Historical/successor aliases alone never identify
the current owner or imply control of the role's workers. `controller` and
`controlled_pilot` configuration flags are not controller identities.

`controller.status` is `known`, `unknown` or `ambiguous`. Here `known` means
explicit configured evidence, not a verified current owner. Missing assignments,
missing/malformed owners or inconsistent aliases stay unknown. Self-control and
control cycles are ambiguous. Neither a missing assignment nor an empty worker
list establishes an uncontrolled agent or a root lead. `workers_complete:false`
means this is not a fleet-wide worker census.

Every result declares `evidence:"local_enrollment_config"`,
`current_owner_verified:false`, `contact_authority:false` and
`requires_online_owner_revalidation:true`. Unknown and ambiguous controllers
remain non-contactable; this query grants no contact authority even for a known
configured edge. A consumer must revalidate the role owner through existing
online authority before sending. Stale runtime retirement evidence is never
promoted into current ownership. A live broker-refreshed graph or coordinator
enforcement policy is separate work; this command creates no new controller.

## Shared external-operation intent

The local SQLite operation journal remains available for legacy/local use; it
cannot prove cross-host reconciliation. Enrolled commands are:
`shared-operation intent`, `inspect`, `list`, `reconcile`.
Intent takes `{snapshot,id,intent}` and uses immutable stable IDs/digests. It
records UNKNOWN under active role authority. Reconciliation takes
`{snapshot,id,state,result,evidence}`; state is SUCCEEDED or NOT_APPLIED with
explicit endpoint evidence, under active or draining authority. Same-stream
atomic guard checks role revision while the operation entry checks its own prior
revision. No external invocation engine exists. Quiescence cannot be persisted
while retained shared operations for that role contain UNKNOWN. Intents survive
handoff and remain visible to another client. Generation mismatch fails closed.

## Managed jobs and controlled local handoff gate

`bin/ade-coord job run` accepts `{claim,job_id,argv}`. It verifies fresh authority,
persists claim/authority-bound launch intent, atomically consumes launch permission
before Popen, records the actual process birth/group, waits, and requires exit of
the process and group before terminal state. Output goes to a private job log;
its path is returned without echoing child output into the JSON protocol. Job IDs
never authorize another spawn after uncertainty. Explicit no-child/endpoint
reconciliation or observed identity binding resolves SPAWN_UNKNOWN. Birth identity
excludes mutable scheduling state. Arbitrary commands must follow normal build/
CI policy; this wrapper does not authorize local builds.

Legacy `ade-self-session appoint` still refuses enrolled custody participants.
By contrast, `ade-self-session handoff --quiesced` + `finish` is integrated for
`controlled_pilot:true` enrolled roles (omitting `ade.coord.role` on candidate
creation so `agent.open.before` does not strand the unpromoted successor, capping
checkpoints at `8 MiB`, delegating archive/census/upload/`role transfer` with atomic
`bind_alias:true` to `ade_coord_handoff.transfer`). An **external machine controller**
can also invoke `bin/ade-coord handoff transfer` with
`{role_id,next_owner,attempt_id,checkpoint_path,archive_reconciliation?,allowed_identities?}`.
It requires `controlled_pilot:true`, an explicitly enrolled successor for CLI callers (while `ade-self-session finish` supplies the internal `_authorized_self_handoff=True` keyword),
persistent prior/next aliases (or `bind_successor_alias:true`), a current local
host/server and exact bound claim/resource manifest.

The journal persists original owner/epoch/revision, immutable checkpoint bytes
(`<= 8 MiB` raw) and attempt before mutations. It records draining revision, all
claim-bound tracked-job terminal states, shared operation resolution, initial `lsof +D`
`30 s` census (excluding explicitly verified `same_process` `allowed_identities`),
checkpoint artifact upload and read-back verification **before** archiving the
predecessor, positive native retirement, post-archive `lsof +D` census across **all**
bound directories, and handoff provenance. Unknown host/inspection/census blocks.
The controller must run outside resource paths (or supply verified `allowed_identities`)
so its own cwd is not an unexpected user. Native archive is allowed only after
explicit draining and idle/no permissions; it is never a timeout takeover or an
instruction to interrupt paid work.

For a provider without an audited close contract, `runtime.processes` must contain
independently captured `{pid,birth,boot,pgid,state}` identities; every identity
must be gone after retirement. For verified Paseo `0.18.1+` runtimes across
`antigravity`, `claude`, `codex`, and `pi`, the independent manifest `retirement_contracts`
(or legacy `retirement_contract` / `runtime.codex_close_contract`) carries
`{server,daemon_version,provider,verified:true}`.
The gate calls **`paseo daemon status --json`** and checks top-level
`daemonVersion`/`serverId`, then checks inspected Provider and post-archive
`Status == "closed"`.
A readback without both fields (a busy daemon answers `DAEMON_REQUEST_TIMEOUT`
or a connection timeout with local fields only) is unknown, not a different
version: the gate re-reads it up to 3 times (1 s, then 2 s apart, each read
bounded by a 30 s timeout, so one status check takes about 93 s at most) and
then fails `DAEMON_STATUS_UNAVAILABLE`. The handoff and admission locks are
held meanwhile. Recovery makes one status check. A handoff makes one, plus
a second only when a complete readback names another version and a stale
contract is refreshed, so about 186 s at most. In a handoff the check runs
before draining starts, so a re-run of the same attempt is safe. In recovery it
runs after the role is draining and the predecessor archived; a re-run of the
same attempt resumes there. Only a complete readback naming another version is
`RUNNING_DAEMON_CONTRACT_MISMATCH`.

An acknowledged self-handoff can refresh a stale daemon-version contract on
the same pending attempt before draining starts. The original active broker
snapshot must still match, and the journal must contain no retirement evidence
or result. The supplied checkpoint must match the journaled bytes before
refresh or a pre-drain retry of an interrupted refresh. The controller
verifies the new contract against the independent manifest and the running
daemon, and retains the previous contract in the journal. Once draining
starts, the attempt keeps its original proof and
requires reconciliation if that proof becomes invalid.

## Dead or errored owner recovery (`role recover`)

When an enrolled role owner dies (`Archived == True`) or enters `Status == "error"`
with `PendingPermissions == []`, invoke `bin/ade-coord role recover`
(`ade_coord_handoff.recover`, serialized under `handoff.lock` and `admission.lock`):
- Transitions `active -> draining` and **re-inspects** the owner before and after
  drain (aborting immediately with `OWNER_RESUMED_DURING_DRAIN` if it became
  `running` or `idle`, or `OWNER_ALIVE_USE_HANDOFF` if initially live).
- Archives an `Status == "error"` owner, reconciles prior-epoch `RESERVED`/`UNKNOWN`/
  `ACCEPTED_UNCONFIRMED` wakes via `ade_coord_wake.reconcile_epoch_for_recovery`,
  verifies zero `UNKNOWN` shared operations, checks tracked jobs and `lsof` census.
- Transfers cleanly via `role recover-transfer` (`epoch + 1`, preserving all
  unprocessed inbox items) or retires via `role retire` (`controller: false, wake: false`;
  blocks if inbox non-empty unless `abandon_unprocessed: true`, and `message_owner`
  fails closed with `ROLE_RETIRED`).

Archived is stored before close. Therefore only a positively completed archive
operation plus archived/closed readback establishes this audited contract.
A lost archive result stays UNKNOWN. Reconciliation must provide independent
endpoint evidence bound to the exact agent/draining revision; merely seeing the
archived flag does not permit retry or transfer. Direct-child exit does not prove
detached descendants stopped: jobs and workspace census remain separate.
Saved evidence is checked again on resume before checkpoint/transfer. Transfer
CAS uses persisted quiescence/checkpoint proof. A lost transfer reply reconciles
owner/epoch and checkpoint provenance, never blindly increments epoch again.
Projection repair is idempotent after authoritative transfer.

Nonempty cross-host resource migration remains unsupported and blocks rather
than inventing remote census. Explicitly resource-free roles may transfer to an
approved remote successor after the prior local runtime is retired; that is not
filesystem migration. NATS artifacts/reports remain retrievable independently.
The explicit pilot excludes arbitrary untracked filesystem writes; no hard
filesystem fencing guarantee is made. Further adapters can supply independently
verified remote retirement/census under the same evidence contract.

## Planned automatic project-lead recovery

The current `role recover` command is the controlled recovery primitive. The
automatic controller is planned work. A project-lead lookup or supervisor
alert alone provides no authority to replace an enrolled role.

- Detect a verified archived or errored registered project lead. Read native
  agent state and the authoritative role generation, owner, epoch and revision.
  Require no pending permissions and fresh provider and quota evidence before
  launching a candidate. Use a durable per-project recovery attempt to deduplicate
  overlapping scans and launches, and resume that attempt after restart.
- For an enrolled role, run the existing recovery primitive from the owner's
  host outside the claim roots. Prefer a same-host candidate with a safe,
  unclaimed starting cwd and no role label. Give it only recovery instructions
  until the controller verifies the new owner, alias, claim projections,
  checkpoint or worktree inventory, and repo-lead pointer. Verify current owner
  and epoch through broker `role get` and check the successor's live repo-lead
  lookup. `agent relationships` reports local configured edges and always
  returns `current_owner_verified:false`. Preserve unprocessed inbox items.
  Use the legacy succession path only for verified unenrolled ownership.
- Publish a host-qualified lead result for enrolled repos. Resolve the broker's
  active owner first, then inspect that exact UUID on its reported host and
  server. Include host, server, UUID, generation, epoch and observed agent
  state in the result. A closed local repo-lead record can return
  `verified:true` for its own identity and still be obsolete. If the owner
  host is unreachable, report the authoritative owner with liveness
  unverified and block local replacement. Avoid offline registration of
  remote UUIDs in the local daemon's lead record.
- Pause and surface the exact blocker on unresolved archive or wake outcomes,
  unknown process or job state, claim conflicts, stale routing evidence, or
  unsupported cross-host resources. Reconcile a lost acknowledgement from
  durable attempt state before retrying. Preserve both sessions and recoverable
  work until authority is verified.
- Prove single ownership on a disposable boundary with an errored lead holding a
  claim, including duplicate scans, restart mid-recovery, an owner that resumes,
  and lost archive or transfer receipts. Test lookup from another host with a
  closed legacy lead record and an unreachable owner daemon. Then verify on
  an enrolled same-host recovery pilot before enabling unattended execution.

## Evidence and instrumentation

`ADE_COORD_METRICS` optionally records command, real request/response byte counts,
elapsed milliseconds and prompt-ack suppression count. It stores no content,
credentials, configs, argv or fabricated token/N-squared estimates. No model-token
savings claim is made.

Linux conformance includes real NATS CAS/batches, SQLite process death/reopen,
immutable reports and artifacts, shared operations, Python completion/claim paths,
late acknowledgements, independent client retrieval, managed-job launch races,
failed Popen recovery and external gate using a real OS child/workspace census
with a **synthetic native API**. The synthetic native fixture is not live Paseo
retirement proof. Plugin tests verify documented hook and teardown policy; no
plugin was installed or run on this Mac. Legacy seam regressions run separately.
No deployment, credentials, enrollment or production resources are changed here.

## Provisioning and bundle layout

Explicit `broker provision` with `{generation,confirm:"ADE_COORD_V1"}` creates
missing coordination stream and Object Store only when requested. Existing unsafe
configuration fails validation; runtime publication never provisions or silently
changes retention. Server sync_interval remains a deployment check, not a claim
made by doctor. Provisioning must use managed environment credentials and is not
authorized by merely installing this package.

A distributable source bundle preserves root `bin/`, `lib/ade-coord/` including
Linux-CI-resolved pure JavaScript `node_modules`, and `plugins/ade-coord/`.
Python derives this root from its real path; the plugin uses relative bin paths.
`ADE_COORD_NODE` (or private config `node_binary`) can choose a supported Node binary
(`>=22` with `node:sqlite`). When running under Electron (`process.versions.electron`)
with no override, `resolveNodeInterpreter` prefers the first trusted standalone binary
(`0o022 == 0`, executable, owned by root or current user, supporting `node:sqlite`) and
sets `ELECTRON_RUN_AS_NODE=1`, `MALLOC_ARENA_MAX=2`, and `NODE_OPTIONS` (private config
`node_options`, defaulting to `--max-old-space-size=128 --max-semi-space-size=2`).
`CoordDaemon.listenSocket()` serializes large (`> 64 KiB`) IPC socket payloads via
`conn.pause()`/`resume()` backpressure so concurrent `<= 8 MiB` checkpoint bursts cannot
exhaust V8 heap while small IPC calls remain non-blocking and steady-state private RSS
stays low. `daemon stats` also exposes `active_role_queues` alongside
`deferred_busy_count`. Production Linux `nats-server` units should set `GOMEMLIMIT=44MiB`
and `GOGC=50` to maintain `< 65 MiB` broker private RSS under multi-role bursts.
No local npm build is required; root owns separate bundle/distribution CI.

Bundled shim modules (2026-11-29): the bundle also carries `claude/hooks/archived_send_gate.py`, `claude/hooks/adversary_marker_gate.py` and `libexec/git-hooks/`, which `bin/ade-paseo-guard` and `bin/ade-gh-guard` import or install from beside themselves; without them the paseo guard ran the real paseo unguarded for enrolled agents. CI imports them from the extracted bundle and `tests/test_coord_bundle_guard_modules.py` checks the tar list.

Runtime root (2026-11-29): `ade_coord.runtime_root()` picks the root whose `lib/ade-coord/cli.js` and
`bin/ade_coord_consumer.py` run, in order: `$ADE_COORD_BUNDLE_ROOT` (absolute, must hold `cli.js` and
`node_modules`, else `COORD_BUNDLE_UNUSABLE`); the calling checkout when its `lib/ade-coord/node_modules` exists;
the installed bundle `~/.local/share/djbclark-ade/coord/current` when loadable; else the checkout (the call then
fails closed with `UNKNOWN_COORDINATION_OUTCOME`). This keeps `archived_send_gate` / `ade_send_guard` enrolled-role
lookups working from a checkout with no `node_modules`; any lookup failure still refuses ("enrolled authority
unavailable; no local fallback").

### Installing the runtime bundle and recovering missing daemon dependencies (2026-12-20)

Unlike the Python CLI helper (`ade_coord.runtime_root()`), the Paseo plugin (`plugins/ade-coord/server/runtime-paths.mjs`)
derives its runtime root solely from `~/.paseo/config.json` -> `plugins["ade-coord"].path` (resolving two levels up
from `plugins/ade-coord`) and spawns `<root>/lib/ade-coord/daemon.js` directly with no fallback to another tree.
Node resolves `@nats-io/*` from `<root>/lib/ade-coord/node_modules`.

On an enrolled host, the intended plugin path is `~/.local/share/djbclark-ade/coord/current/plugins/ade-coord`,
populated by `bin/ade-coord-install` from the CI-built `ade-coord-runtime` artifact (`.github/workflows/nats-runtime.yml`).
`bin/ade-paseo-plugins` switches `ade-coord` from `config/paseo-plugins.toml`'s fallback
`~/src/djbclark-ade/plugins/ade-coord` to `~/.local/share/djbclark-ade/coord/current/plugins/ade-coord` only when
that installed directory already exists on disk. If `ade-coord` points at a source checkout without
`lib/ade-coord/node_modules` (or an incomplete runtime directory), `CoordDaemon` exits immediately with
`ERR_MODULE_NOT_FOUND`, `plugins/ade-coord` logs one remediation line (`paseo plugin logs ade-coord`),
`coord.sock` is never created, and `ade-fleet doctor` reports `fleet.coord_deps_missing.<host>`. If `ade-coord`
points at the canonical checkout with `lib/ade-coord/node_modules` installed there (which `.gitignore` hides
from `fleet.checkout_dirty.<host>`), `ade-fleet doctor` reports `fleet.coord_runtime_from_checkout.<host>`.

To recover a host whose coord daemon lacks dependencies (**do not** run `npm install` in `~/src/djbclark-ade`):

1. Download `ade-coord-runtime.tar.gz` and `ade-coord-runtime.sha256` from the latest green
   `NATS runtime distribution` (`nats-runtime.yml`) run on `master`:
   ```sh
   gh run download <run-id> --name ade-coord-runtime --dir /tmp/ade-coord-runtime
   ```
2. Install the verified archive atomically into `~/.local/share/djbclark-ade/coord`:
   ```sh
   sha="$(awk '{print $1}' /tmp/ade-coord-runtime/ade-coord-runtime.sha256)"
   ~/src/djbclark-ade/bin/ade-coord-install /tmp/ade-coord-runtime/ade-coord-runtime.tar.gz --sha256 "$sha"
   ```
   Confirm the JSON output reports `"ok": true` and `~/.local/share/djbclark-ade/coord/current/lib/ade-coord/node_modules` exists.
3. Point Paseo at `~/.local/share/djbclark-ade/coord/current/plugins/ade-coord` (dry-run first, then reconcile with operator approval):
   ```sh
   ~/src/djbclark-ade/bin/ade-paseo-plugins reconcile --manifest ~/src/djbclark-ade/config/paseo-plugins.toml --dry-run --json
   ~/src/djbclark-ade/bin/ade-paseo-plugins reconcile --manifest ~/src/djbclark-ade/config/paseo-plugins.toml --json
   ```
   Reload `ade-coord` (`paseo plugin reload ade-coord`, or restart the Paseo daemon if reconcile reports `restart_required`).
4. If an earlier workaround ran `npm install` inside `~/src/djbclark-ade/lib/ade-coord`, remove
   `~/src/djbclark-ade/lib/ade-coord/node_modules` and `~/src/djbclark-ade/lib/ade-coord/package-lock.json`
   after Paseo is running from `coord/current`, so `~/src/djbclark-ade` and deploy-scope fingerprinting
   (`bin/ade_local_plugins.py`) stay clean.
5. Verify with `ade-fleet doctor` that `fleet.coord_deps_missing.<host>`, `fleet.coord_sock_absent.<host>`,
   and `fleet.nats_unreachable.<host>` are clear.

Managed launch recovery is explicit: `job inspect` takes `{job_id}`; `job reconcile`
adds independent `evidence` proving no launch/child; `job bind` adds observed `pid`
and endpoint `evidence`; `job complete` adds `result` and verifies the recorded
process/group are gone. None of these commands launches another process for an
uncertain job. Mutation requires fresh local role authority; inspection alone
may read retained local evidence offline.

`artifact materialize` accepts `{artifact}` and writes verified bytes into the
private content-addressed local state cache, atomically and at mode0600. It
returns `{path,sha256,size}`. Existing corrupt cache content is a conflict, never
a silent overwrite. It accepts no arbitrary output path or source-resource grant.

## Audited plugin compatibility and enrolled role brief

The actual beta.2 agent.open.before strict schema permits only env/tools/MCP
changes. The plugin contributes role/instruction-path environment only for interactive
opens. Provider history opens are authority-fenced but receive no additions.
It does not append a system prompt.
Supply this explicit role brief through the supported agent creation prompt:

> This role uses the durable ADE inbox. Read docs/nats-coordination.md. Routine
> prompt acknowledgements are suppressed. ADE-inbox-recorded is machine intake,
> not model understanding or processing. Read the inbox and explicitly dispose
> under current active authority. Queued wakes and completed turns prove neither.

This is an explicit enrollment prerequisite, not automatic injection through an
unsupported field. Executor shutdown sends SIGTERM to its owned group, escalates
to SIGKILL after a bounded grace, and rejects by a final deadline. A remaining
unreaped/uninterruptible process is an unknown failure, never successful intake.

## Admission barrier, shipped guards and exact offline policy

Managed job admission holds the common state-directory admission.lock before its
fresh online authority check, through durable launch reservation and observed
process birth binding. It releases before waiting for the job lifetime. Handoff
takes the same barrier before draining, including resumed quiescent/checkpointed
attempts, and keeps it through certification/transfer. An earlier preflight read
is not a grant; the under-barrier check must match exact owner/epoch/revision.
Unknown/running admitted jobs remain transfer blockers.

Only opted-in interactive agent opens prepend the shipped
`<bundle-root>/libexec/agent-bin` to PATH. Managed jobs explicitly prepend the same
path and carry their claim/role context. These checks do not depend on the dirty
shared reference checkout, change global PATH, or switch global plugin enforcement.
Sibling modules load from trusted absolute __file__ paths, including Python -I
callbacks after temporary path restoration; no cwd/PYTHONPATH dependency is added.

Pilot default (operator-selected conservative option1): ordinary edits within
already-authorized scope, already-running jobs and report buffering may continue.
Git mutations and NEW managed job launches wait for NATS. This wave adds no
cached-grant engine or expanded offline authority.

Offline allowed: inspect local outbox/evidence and already materialized artifacts;
persist report intent/artifact bytes and completion reports as local-buffered;
read local transcript/cache files without starting a provider; an already admitted process can finish
its existing computation and record observed process/group exit locally. Local
operation notes remain UNKNOWN and cannot authorize an external retry.

Deferred until online: new claims/jobs or expanded resource scope, guarded Git
mutations, broker publication/acceptance, new artifact retrieval, inbox intake or
disposition, shared operation resolution, wakes, ownership/lifecycle transitions
and projection grants. Existing application computation does not imply an offline
Git-write grant. No cached role/claim or local journal substitutes for a fresh
online authority check. Disconnected work must not expand its previously granted
scope; unknown operations still block later handoff.

## Retained handoff attempt history

Handoff attempts are keyed by role plus immutable attempt ID and record the prior
epoch. At most one unfinished attempt per role exists in a host state directory.
The old role-only journal is retained and migrated without deleting evidence.
Transfer is recorded before projection; an interrupted projection is reconciled
before a new attempt starts. After completion, a new request takes a fresh active
snapshot/runtime proof and may advance the next epoch. Repeating an old completed
request returns the current broker role plus its historical result; it never
re-runs retirement, rolls a claim projection back or increments ownership again.

## Resource-free cross-host succession

A role explicitly marked resource_free:true may move to an approved different
host/server only when the broker bindings, configured local claims, and inspected
active local role claims are all empty. The controller still executes on the
verified prior host and retires its runtime; native close/birth evidence, shared
UNKNOWN resolution, durable checkpoint retrieval, generation and alias fences
remain mandatory. The receiving host enrolls independently with its own state
and server identity. No local resource claim is projected to a foreign owner.
This is not permission to migrate a nonempty workspace or unknown remote writer.
Unreadable local claim census is unknown and blocks. CI uses separate host/server
IDs and directories with a real broker; live two-host provider evidence is still
a pilot gate.

## Current managed credentials without daemon restart

Each network consumer executes `sudo-secretspec run --reason ... --` followed by
a narrow consumer hop. That hop passes only ADE_NATS_TOKEN and plain broker URL
plus safe runtime/path/locale fields to Node; unrelated injected secrets and
NODE_OPTIONS are dropped. It does not read/export/store a token, place it in argv,
or rely on the old daemon having inherited today's credential. An operator may
select the installed absolute client via credential_boundary in private config;
CI uses an explicit fake boundary, never real credentials. Broker URL may be plain
broker_url config or ADE_NATS_URL environment. Plugin opens supply role, config
path and shipped guard PATH; the driver itself obtains current credentials.

Report buffer commits canonical intent/artifact bytes offline before boundary
execution, then report flush reconciles/publishes that stable row through the
current managed consumer. If the boundary is unavailable, completion can still
return verified local-buffered; it does not silently use a stale inherited token.
Offline inspection/local journaling executes a sanitized child without credentials.
No daemon or unrelated agent is restarted by this mechanism.

## Opt-in machine wakes and recovery

Set wake:true on an enrolled local role to enable notifications; default is off.
Each pass re-resolves the active role, local host/server and daemon serverId,
inspects the exact current native owner, refuses archived/replaced/wrong-daemon
targets and defers busy or permission-blocked owners. The common admission barrier
serializes this native-send seam with controlled drain/retirement.

The journal coalesces by generation/owner/epoch and pending-report sequence
high-water, so removals/unchanged reports do not repeatedly prompt. A new owner
epoch can receive one wake for retained unfinished reports. Local intent commits
before a same-stream shared operation intent, then before native send. Queued,
sent and completed native statuses mean acceptance of a notification only: they
never create an intake/processed receipt or imply understanding. Model processing
still requires explicit inbox disposition under current authority.

Unknown responses are never automatically resent. Local RESERVED/UNKNOWN and
accepted-but-ledger-unreconciled wakes block handoff; shared UNKNOWN also survives
host changes and blocks core quiescence. `wake status` takes `{role_id}` and reads
safe retained evidence. `wake reconcile` takes `{wake_id,state,result,evidence}`
with endpoint-confirmed SUCCEEDED or NOT_APPLIED. Only an explicit rearm:true
alongside verified NOT_APPLIED permits another attempt; all old evidence remains.
This is an operator/endpoint decision, not an arbitrary retry engine. Already
resolved authoritative operation results cannot be overwritten. Standalone
controller timers perform machine work only; when there are no new reports there
is no model prompt. Remote host controllers handle their own local owner, never
send an agent ID blindly to another daemon.

Plugin tests use the audited beta.2 strict shape, real signal-resistant local
children in Linux CI, synthetic native wake transports and real broker shared
operation/receipt fences. Those tests do not message real agents. Separately,
the approved live pilot exercised native Mac wake/retirement and physical
two-host protocol delivery; [the evidence record](nats-rollout-evidence.md)
distinguishes them from the remaining native cross-host pilot.

## Queued-old-wake provider-open fence

The waiting open hook checks authoritative active owner/host/server for both
interactive and provider-history opens, and checks a durable deny-only admission
marker before/after the lookup. The gate atomically writes that marker before
drain and retains it for the retired epoch. A stale alias, nonactive role or
matching draining marker throws before the provider opens. A newer owner epoch
still needs its own fresh broker grant; the old marker never grants authority.
Direct local transcript/cache reads remain offline-readable, but enrolled provider
history reopen is deferred offline just like other provider starts.

Root audited exact beta.2 commit23bae61535542a45ade7196a7b3c152705f16de3:
AgentManager.runLifecycleMutation2956 serializes create1484, import1498,
resume1630, reload1838, close2126, archive2203 and history-upgrade3165.
Thus a pre-marker in-flight native opening is completed before archive closes
that runtime; an opening queued afterward must pass the new waiting hook.
Source: [agent-manager.ts](https://github.com/getpaseo/paseo/blob/23bae61535542a45ade7196a7b3c152705f16de3/packages/server/src/server/agent/agent-manager.ts#L2956).
This does not prove detached descendants dead; all job/census/operation checks
remain separate. No live-agent test or provider opening was performed here.

The plugin minimum is >=0.16.0-beta.2, the audited compatible prerelease, rather
than a stable-only minimum that might reject the running beta. This is a lower
compatibility bound, not a software version pin or permission to upgrade/restart.

## Disjoint fleet streams and daemon-only runtime IPC (`ade.fleet.v1.*`)

Fleet health beacons, interactive-host state, frontier reservations, and confirmed
quota latches use dedicated streams in the `ade.fleet.v1.*` namespace. The core
coordination stream `ADE_COORD_V1` covers `ade.v1.>`.

- `ADE_FLEET_HEALTH_V1`: subjects `ade.fleet.v1.health.>`, `retention: "limits"`, `discard: "old"`,
  `max_msgs_per_subject: 1`, `max_age: 5m`, `max_bytes: 4 MiB` (beacons capped at `32 KiB`).
- `ADE_FLEET_STATE_V1`: subjects `ade.fleet.v1.interactive` and `ade.fleet.v1.frontier.ledger`,
  `retention: "limits"`, `discard: "old"`, `max_msgs_per_subject: 64`, `max_age: 0`,
  `max_bytes: 4 MiB` (each state payload capped at `24 KiB`, so `2 * 64 * 24 KiB = 3 MiB < 4 MiB`
  and one key's history can never evict another key's latest record).

- `ADE_FLEET_QUOTA_V1` stores `ade.fleet.v1.quota.latches` with limits
  retention, eight revisions, a 4 MiB limit, and no stream TTL. Each revision
  holds schema version 1 and a `blocked` map keyed by Pi pool or account
  namespace. The map contains the failure class, observation time, and
  optional UTC expiry. It carries no transcripts or error text. The existing
  `fleet state get` and `fleet state cas` commands read and merge the map using
  the key `quota.latches`. Provision the new stream with the existing explicit
  `broker provision-fleet` command during rollout. It leaves the subjects of
  existing streams as configured.

Commands (`bin/ade-coord` accepts two-word admin commands and three-word fleet runtime commands):

| Command | Transport | Request JSON | Result / Failure Contract |
| --- | --- | --- | --- |
| `broker provision-fleet` | Direct audited CLI only (refused on `coord.sock`) | `{"confirm": "ADE_FLEET_V1"}` | Creates missing fleet streams or validates existing specs (`{"streams": [...], "implicit": false}`). Rejects any other `confirm` with `INVALID`. |
| `fleet doctor` | `coord.sock` or audited CLI (read-only) | `{}` | Validates the fleet streams and rejects unsafe routing/mirrors (`{"streams": [...]}` or `FLEET_NOT_PROVISIONED` / `UNSUPPORTED`). |
| `fleet health publish` | Persistent `coord.sock` only (never spawns `sudo-secretspec`) | `{"host": "<host>", "beacon": {...}, "generation": N}` | Publishes to `ade.fleet.v1.health.<host>` and updates `fleet_beacons.json` (`0600`); returns `{"ok": true, "host", "seq"}`. |
| `fleet health list` | Persistent `coord.sock` only | `{"generation": N}` | Reads latest per-host beacons, updates `fleet_beacons.json` (`0600`), and returns `{"beacons": {...}, "updated_at"}`. |
| `fleet state get` | Persistent `coord.sock` only | `{"key": "interactive"\|"frontier.ledger"\|"quota.latches", "generation": N}` | Reads authoritative latest record via `last_by_subj`, updates `fleet_interactive_cache.json` (`0600`) for `interactive`, and returns `{"key", "seq", "record"}` (`seq: 0, record: null` if absent). |
| `fleet state cas` | Persistent `coord.sock` only | `{"key": "interactive"\|"frontier.ledger"\|"quota.latches", "expected_seq": N, "record": {...}, "generation": N}` | Publishes with JetStream `expect.lastSubjectSequence`; returns `{"key", "seq", "record"}` on success or rejects with `CAS_CONFLICT` carrying `current: {"seq", "record"}`. |

All fleet runtime commands validate `generation` without loading the role registry, reject
credential-shaped keys/values, and fail closed with `DAEMON_UNAVAILABLE` / `BROKER_UNAVAILABLE`
(never falling back to spawning `sudo-secretspec`). The daemon heartbeat asynchronously
refreshes `fleet_beacons.json` and `fleet_interactive_cache.json` (`0600`) in `state_dir`.

## Linux-to-Mac clipboard relay (`ade-clip-send` / `ade-clip-recv`, 2026-12-18)

Operator ruling 2026-12-18 (`/steps 2/2`, option 1): Linux hosts such as `vps-hub`
deliberately have no SSH path to the Mac (`docs/fleet-load-distribution.md` §IX.12), so
`clip` on non-macOS hosts forwards UTF-8 text to the Mac pasteboard over local
`CoordDaemon` `coord.sock` using a dedicated, bounded, deletable JetStream carrier
(`ADE_CLIP_V1`) and domain-separated Ed25519 signatures (`ADE-CLIP-V1\x00`).

### Carrier (`ADE_CLIP_V1`) and limits

Clipboard traffic **never** enters `ADE_COORD_V1` (`ade.v1.>`), which is retained
indefinitely (`deny_delete: true`), and **never** writes clipboard text to the sender's
local `coord.sqlite` outbox. Instead, `lib/ade-coord/clip.js` defines the disjoint stream
`ADE_CLIP_V1`:

- **Subjects:** `ade.clip.v1.>` (`ade.clip.v1.msg.<role_id>.<message_id>` for signed
  envelopes, `ade.clip.v1.ack.<role_id>.<message_id>` for tiny text-free acks).
- **Retention & bounds:** `storage: "file"`, `retention: "limits"`, `discard: "old"`,
  `max_age: 5m` (`300s`), `max_bytes: 4 MiB`, `max_msgs: 256`, `max_msg_size: 512 KiB`,
  `max_msgs_per_subject: 1`, `deny_delete: false`, `deny_purge: false`, `sealed: false`.
  `ClipCarrier` enforces `checkClipStream` (all bounds above, `sealed: false`, and no
  `mirror`, `sources`, `republish`, or `subject_transform`) on **every** runtime
  `clip publish`, `clip pull`, `clip ack`, and `clip status` call — not only `clip doctor` —
  so post-provision stream tampering fails closed with `UNSUPPORTED`.
- **Immediate post-ack erasure:** `clip ack` records the small text-free ack receipt and
  immediately erases (`streams.deleteMessage("ADE_CLIP_V1", seq, true)`) the clipboard
  payload message from `ADE_CLIP_V1` using **only** the broker-resolved sequence for
  `ade.clip.v1.msg.<role_id>.<message_id>` (caller-supplied `seq` is ignored).
- **Commands (`lib/ade-coord/clip.js`, `bin/ade-coord`):**
  - `broker provision-clip`: direct audited CLI only (refused on `coord.sock`), requires
    `{"confirm": "ADE_CLIP_V1"}`; creates missing `ADE_CLIP_V1` or validates existing config
    (rejecting unsafe flags, `sealed: true`, or mirrors/republish). Never auto-provisioned by
    runtime.
  - `clip doctor`: `coord.sock` or direct CLI (read-only); validates `ADE_CLIP_V1` or fails
    with `CLIP_NOT_PROVISIONED` / `UNSUPPORTED`.
  - `clip publish`, `clip pull`, `clip ack`, `clip status`: persistent `coord.sock` only
    (never spawns `sudo-secretspec`, never writes to `coord.sqlite` outbox). `CoordDaemon`
    enforces daemon-side static-pinned ownership on every `clip pull` and `clip ack`:
    1. The daemon's operator-written static `coord.json` (never the NATS-synced
       `enrolled_registry.json`) must pin `clip.receive_roles.<role_id>` to
       `{"host": "<host>", "server": "<server>"}`.
    2. Local `config.identity` must equal that pinned owner.
    3. The authoritative broker role record in `ADE_COORD_V1` must exist on the current
       generation with `state == "active"` and `owner.host`/`owner.server` matching the
       pinned owner.
    Any mismatch or missing pin fails closed (`CURRENT_OWNER_REQUIRED`, `ROLE_NOT_ACTIVE`,
    `ROLE_NOT_ENROLLED`, `GENERATION`, or `INVALID`), so a non-Mac host cannot pull
    pending clipboard text even if it walks `mac_clip` to itself via `role transition` /
    `role transfer`.

### Cryptographic authentication (`ADE-CLIP-V1\x00`), role binding, and replay protection

Because `ADE_NATS_TOKEN` is currently shared across fleet hosts, NATS coord role/assignment
metadata alone does **not** authenticate a clipboard sender. Sender authenticity is enforced
cryptographically via `lib/ade-sign` / `bin/ade_sign.py` ([signed-agent-message.md](signed-agent-message.md)):

- **Signed envelope (`type: "ade-clip"`, `v: 1`, `alg: "ed25519"`):** signed over
  `ADE-CLIP-V1\x00 || canonicalize_jcs(envelope - sig)` with `key_id`, `sender_role`,
  `sender_host`, `target_role`, `message_id`, `issued_at_ms`, `ttl_ms`, `payload_hash`,
  and `payload` (`{kind: "clip.v1", text, byte_len, sha256}`).
- **Static key-registry host binding (Step 3b style):** the receiver resolves `key_id`
  strictly from the **static** registry (`~/.config/djbclark-ade/signing/sign-keys.toml`,
  `static_only=True`; dynamic session keys and `operator` keys are refused), verifies it is
  not revoked or expired, and requires `owner_type == "agent"`, `provenance != "operator"`,
  and `owner_id == "clip-host:<sender_host>"`.
- **Expiry & future-skew bounds:** sender defaults to `ttl_ms = 120_000` (120 s; hard cap
  `120 s`); receiver rejects `ttl_ms > 120_000`, expired envelopes
  (`now_ms > issued_at_ms + ttl_ms`), and future-skewed envelopes
  (`issued_at_ms > now_ms + 10_000`).
- **Replay store:** receiver reuses the host-local SQLite WAL replay store
  (`~/.local/state/djbclark-ade/sign-replay/replay.sqlite`, scope `clip:<role_id>`),
  pre-checking before verification and committing atomically only after Ed25519 signature
  verification succeeds. A per-role non-blocking `flock` (`clip-recv-<role_id>.lock`
  derived from the `replay.sqlite` directory, independent of `ADE_CLIP_ATTEMPTS_DB`)
  prevents overlapping `ade-clip-recv` runs — including a manual run with a custom
  attempts DB — from racing on the replay store and mis-acking a valid message as
  `rejected`.
- **Role authorization (defense in depth):** `CoordDaemon` enforces daemon-side that
  `mac_clip` is pinned in static `coord.json` (`clip.receive_roles.mac_clip`), matches local
  `config.identity`, and matches the active broker role record on every `clip pull` and
  `clip ack` (enrolling `mac_clip` with `controller: false`, `wake: false` is recommended
  operational practice; the runtime check verifies the static pin, `state == "active"`, and
  `owner`). `ade-clip-recv` also verifies via `role get` that `sender_role` is an active
  enrolled role on the current generation whose `owner.host == sender_host`. Transient
  transport/IPC errors on `role get` retry on the next tick and never permanently reject a
  valid message.

### Sender (`bin/ade-clip-send`)

Reads UTF-8 text from stdin, signs with the host's static Ed25519 key (`ADE-CLIP-V1\x00`),
and sends strictly over local `coord.sock` to `ADE_CLIP_V1`:

- **Caps & validation:** 256 KiB (`262,144` bytes) raw UTF-8 cap (`--max-bytes`, max 256 KiB)
  and 512 KiB UTF-8 JSON envelope cap (checked with `ensure_ascii=False`, so non-ASCII
  CJK/emoji text gets the full 256 KiB cap while staying below NATS's 1 MiB `max_payload`).
  Refuses (never strips) invalid UTF-8, NUL (`\x00`), ESC (`0x1b`), all other C0 controls
  except TAB (`0x09`), LF (`0x0a`), and CR (`0x0d`), DEL (`0x7f`), and C1 controls
  (`U+0080`–`U+009F`) before signing or publishing, with a fixed error message that never
  echoes payload bytes. Since 2026-12-18 (operator ruling, #1573 Part 2; extended in #1603)
  it also refuses Unicode bidi controls (`U+061C`, `U+200E`, `U+200F`, `U+202A`–`U+202E`,
  `U+2066`–`U+2069`), zero-width characters (`U+200B`, `U+200C`, `U+200D`, `U+2060`,
  `U+FEFF`), and invisible Unicode tag characters (`U+E0000`–`U+E007F`, including language
  tag `U+E0001`, the ASCII tag block `U+E0020`–`U+E007E`, and cancel tag `U+E007F`).
  `ClipCarrier.publish` (`lib/ade-coord/clip.js`, text policy in `lib/ade-coord/clip-text-policy.js`)
  enforces the same refusal as defense in depth.
- **Pre-flight route checks:** before publishing, checks enrollment (with strict ownership
  and mode checks on marker, config, and `generation_manifest`), trusted same-UID
  non-symlink `coord.sock`, per-host signing key + static registry entry, active `mac_clip`
  role, and `ADE_CLIP_V1` availability (`clip status`).
- **Exit codes:**
  - `0`: delivered (receiver acked `processed` or `applied_verify_warned` with `applied: true`
    within `--timeout`, default 15 s).
  - `3`: no route (not enrolled, `coord.sock` absent/refused, per-host signing key or
    `sign-keys.toml` not provisioned yet, `mac_clip` absent/inactive, `ADE_CLIP_V1` not
    provisioned, broker unavailable, or pre-upgrade `CoordDaemon` lacking clip commands).
  - `1`: error (size cap exceeded, NUL or forbidden terminal control bytes, invalid UTF-8,
    untrusted file/socket, signing error, receiver `rejected` or `failed`, or timeout
    waiting for ack).
  - `2`: usage error (including non-finite `--timeout` / bad `ADE_CLIP_TIMEOUT`).
- **Privacy:** never prints or logs clipboard text; diagnostics record only byte count,
  12-hex `sha256` prefix, role ID, and `message_id`.
- **Integration with `clip`:** on non-macOS hosts, `~/ops/site-public-djbclark/tools/book-to-kb/bin/clip`
  runs `ade-clip-send` (when on `PATH`, or overridden via `ADE_CLIP_SEND_BIN` for tests,
  piping `--unwrap` output directly in memory with zero temp files) and reports delivery.
  On exit `3` or absent/unexecutable sender, it prints one line:
  `clip: no pbcopy here; Mac clipboard route unavailable (ADE NATS clip relay not live: <reason>)`
  and exits `3`. macOS `clip` behavior is unchanged.

### Receiver (`bin/ade-clip-recv`) and Mac LaunchAgent

Runs on macOS only (`--allow-non-darwin` exists for unit tests on Linux CI):

- Pulls `ADE_CLIP_V1` via `coord.sock` (default, zero subprocesses and zero
  `sudo-secretspec` fallback when idle) or `--coord-bin` (`bin/ade-coord`, JSON on stdin).
- **At-most-once apply guarantee:** before invoking `clip`, commits both the cryptographic
  replay nonce (`replay.sqlite`) and a local attempt record (`~/.local/state/djbclark-ade/clip-recv/attempts.sqlite`,
  `0600` WAL, override `ADE_CLIP_ATTEMPTS_DB`). Any `clip` outcome is terminal:
  - Exit `0`: acked `processed` (`applied: true`).
  - Exit `1` with `clip: WARNING mojibake on the pasteboard:` (and without `clip: pbcopy failed`):
    `pbcopy` already succeeded and only `clip`'s heuristic mojibake check warned (e.g. on
    `€`, `™`, `â`, `¢`, `√`); acked `applied_verify_warned` (`applied: true`), never retried.
  - `pbcopy` failure, timeout, exec error, or other non-zero exit: acked `failed`
    (`applied: false`), never retried.
  - If `clip ack` itself fails transiently after `clip` ran, the batch continues and the
    next tick retries **only** `clip ack` using the recorded disposition — `clip` is never
    invoked a second time for the same `message_id`.
  - If `ade-clip-recv` is killed (`SIGKILL`/power loss) in the brief window between `clip`
    writing to `pbcopy` and `record_outcome` updating `attempts.sqlite`, the pre-committed
    attempt row stays `failed` (`applied: false`) and the next tick acks `failed` without
    re-invoking `clip` — an intentional at-most-once bias so pastes never replay.
- **Paste is consent plus notice (operator ruling 2026-12-18, #1573 Part 2):** there is no
  per-delivery Mac-side approval. A valid delivery goes straight to the clipboard through `clip`
  as above. After a successful delivery (`processed` or `applied_verify_warned`, ack attempted)
  the receiver posts one local macOS notification, titled `ADE clipboard`, reading
  `Clipboard from <sender host> (<sender role>) — <N> chars`. The text is built only from the
  validated sender host and role (printable ASCII, capped at 64 characters each) and the
  character count, never clipboard content. Values reach `/usr/bin/osascript` as the last two
  argv items read by an `on run argv` handler, so nothing is interpolated into a shell or an
  AppleScript string. **Notifier override policy (#1603):** on production macOS
  (`sys.platform == "darwin"` without `--allow-non-darwin`), the ambient `ADE_CLIP_NOTIFY_BIN`
  environment variable is ignored so the receiver always invokes `/usr/bin/osascript`;
  `ADE_CLIP_NOTIFY_BIN` is honored only off macOS (e.g. Linux CI) or when `--allow-non-darwin`
  is set, and explicit `--notify-bin` / `notify_bin_override` remains available for tests
  (outside macOS, with no override, no notice is attempted). A notification failure (non-zero
  exit, 5 s timeout, missing/invalid executable) logs `notify_failed msg=<id>` and sets
  `"notified": false` in the JSON summary; it never undoes, retries or blocks the delivery,
  and rejected or failed messages post no notice.
- **Rate limits & log hygiene:** caps applies at `--max-per-tick` (default `3`) and
  `--max-per-minute` (default `15`), deferring excess valid messages cleanly without
  rejecting them. All untrusted identifiers and reasons in logs pass through
  `safe_log_token` (token-checked or `repr()`-escaped with a length cap); clipboard text
  and `clip` stderr are never logged.
- **Scheduled job (`chosen = false`):** `config/launchd/com.djbclark.ade-clip-recv.plist`
  runs `bin/ade-clip-recv --watch --interval 1 --duration 55` every 60 s through
  `bin/ade-job-run` (`StartInterval=60`, `platforms = ["mac"]`, `chosen = false` in
  `config/ade.toml`). It is **not** installed until the Fork 14 r7 window enables the
  `ade-coord` plugin on the Mac (`fae60843`, issue `#1412` step 4). **Enabling is still
  pending (2026-12-18):** the paste-is-consent ruling above and the bidi/zero-width refusal
  below were decided without flipping `chosen`; turning `ade-clip-recv` on needs its own
  explicit operator yes (issue `#1573` stays open for it).

### Security: paste-injection threat and byte policy

- **Paste-injection risk:** writing to the Mac pasteboard is a **paste-injection vector**
  because the operator routinely pastes into terminal emulators and shells. Embedded
  newlines or terminal escape sequences can execute commands or spoof terminal output when
  Bracketed Paste Mode is off. Keep Bracketed Paste Mode enabled in the Mac terminal
  emulator and disable unguarded OSC 52 clipboard writes.
- **Refuse NUL and terminal control bytes, strip nothing silently:** sender (`ade-clip-send`),
  carrier (`lib/ade-coord/clip.js` `publish`), and receiver (`ade-clip-recv`, acked
  `rejected` with fixed reason `control_bytes` or `payload_contains_nul`, never copied)
  **refuse** payloads containing `\x00` (NUL), ESC (`0x1b`), any other C0 control except
  TAB (`0x09`), LF (`0x0a`), and CR (`0x0d`), DEL (`0x7f`), C1 controls (`U+0080`–`U+009F`),
  or invalid UTF-8 rather than silently stripping them. Silent stripping mutates user data
  without notice and can mask truncation or escape-sequence tricks, while legitimate copies
  keep TAB, LF, CR, printable ASCII, and ordinary Unicode verbatim. Error and log messages
  are fixed and never echo payload bytes.
- **Refuse bidi controls, zero-width characters, and Unicode tag characters (operator ruling
  2026-12-18, #1573 Part 2; extended in #1603):** sender, carrier and receiver also refuse
  (never strip) Unicode bidi controls (`U+061C`, `U+200E`, `U+200F`, `U+202A`–`U+202E`,
  `U+2066`–`U+2069`), zero-width characters (`U+200B`, `U+200C`, `U+200D`, `U+2060`,
  `U+FEFF`), and invisible Unicode tag characters (`U+E0000`–`U+E007F`, including language
  tag `U+E0001`, ASCII tag block `U+E0020`–`U+E007E`, and cancel tag `U+E007F`); the receiver
  acks `rejected` with the fixed reason `bidi_or_zero_width`, never copying or echoing.
  These can reorder or hide text/instructions so a pasted command or prompt reads differently
  from what runs (Trojan Source and Unicode-tag smuggling). The set includes ZWJ (`U+200D`)
  and ZWNJ (`U+200C`), so emoji ZWJ sequences (family and skin-tone emoji) and some
  Persian/Indic text cannot be relayed; send those another way. `bin/ade_clip.py`
  (`FORBIDDEN_CONTROL_RE`, `FORBIDDEN_FORMAT_RE`) and `lib/ade-coord/clip-text-policy.js` keep
  the identical refused set across all Unicode scalar values `U+0000`–`U+10FFFF`, pinned by
  `tests/test_ade_clip.py` (`AdeClipRefusedSetParityTests`, which loads the JS module with
  plain `node`) and `lib/ade-coord/test/unit-clip-text-policy.test.js`.
- **Consent model (operator ruling 2026-12-18, "paste is consent plus notice"):** a sender
  holding an enrolled host key can write the Mac clipboard without a per-delivery approval;
  the compensating controls are the refusals above, the rate caps, the Ed25519 host binding,
  and the after-delivery notification described under the receiver. The receiver stays
  `chosen = false` until the operator separately approves enabling it.
- **Short-lived carrier, shared-token caveats, and avoiding secrets:** although `ADE_CLIP_V1`
  erases messages immediately after ack and expires them after 5 minutes (and nothing is
  written to `ADE_COORD_V1` or `coord.sqlite`), clipboard payloads still traverse the NATS
  broker in transit and briefly in `ADE_CLIP_V1` while waiting for the Mac receiver. Two
  residual limits apply until per-host NATS credentials/ACLs land:
  1. Unpulled messages that expire via `max_age` are dropped by JetStream without secure
     erasure of underlying broker file blocks until storage compaction.
  2. While `CoordDaemon` blocks non-pinned `coord.sock` clients from `clip pull` / `clip ack`
     (even if the broker role record is transferred), a holder of the shared
     `ADE_NATS_TOKEN` bypassing `CoordDaemon` can still read or suppress clips in transit
     (including via a core-NATS subscriber on `ade.clip.v1.>` or another stream sourcing
     `ADE_CLIP_V1`), or cause DoS (evicting queued clips via `discard: "old"`, overwriting
     an unacked subject, or publishing invalid-signature envelopes up to the pull limit) —
     DoS/confidentiality only, never a forged paste without a host's static Ed25519 private
     key.
  In addition, sender/receiver diagnostics log an unkeyed 12-hex `sha256` prefix of the
  payload bytes (never the text itself) to correlate deliveries; avoid piping long-lived
  secrets or short, low-entropy secrets such as OTPs or PINs into remote `clip`.

### Post-Fork 14 r7 enable steps (Mac + Linux)

After Fork 14 r7 (`fae60843`) enables the `ade-coord` plugin on the Mac (`#1412` step 4)
and both hosts run an `ade-coord` runtime bundle containing `lib/ade-coord/clip.js` and
`lib/ade-sign` with `ADE-CLIP-V1\x00`:

1. **Provision `ADE_CLIP_V1` (operator-approved, direct audited CLI on an enrolled host):**
   ```sh
   printf '%s\n' '{"confirm":"ADE_CLIP_V1"}' | bin/ade-coord broker provision-clip
   printf '%s\n' '{}' | bin/ade-coord clip doctor
   ```
2. **Provision per-host Ed25519 signing keys (e.g. on `vps-hub`):**
   ```sh
   # On vps-hub (generates 0600 private key; never ship the private key off-host):
   bin/ade-sign-keys keygen \
     --private-out "$HOME/.config/djbclark-ade/signing/clip-vps-hub.key" \
     --public-out  "$HOME/.config/djbclark-ade/signing/clip-vps-hub.pub"

   # Register the public key in static sign-keys.toml on BOTH vps-hub AND the Mac
   # (replace EXPIRY with a future UTC timestamp such as 2027-12-31T00:00:00Z):
   bin/ade-sign-keys add --store static \
     --key-id clip-vps-hub-v1 \
     --from-id clip-host:vps-hub \
     --provenance relay \
     --pubkey-file /path/to/clip-vps-hub.pub \
     --expires 2027-12-31T00:00:00Z \
     --confirm
   ```
3. **Enroll roles and pin `mac_clip` on the Mac:** enroll the Mac-only `mac_clip` role on
   the Mac (`controller: false`, `wake: false`) and `clip_vps_hub` on `vps-hub`
   (`controller: false`, `wake: false`). In the Mac's operator-written static `coord.json`
   (never on Linux hosts), pin `mac_clip` to the Mac's own `identity`:
   ```json
   "clip": {
     "receive_roles": {
       "mac_clip": { "host": "<mac-host>", "server": "<mac-server>" }
     }
   }
   ```
4. **Install the Mac LaunchAgent from the canonical checkout:**
   ```sh
   bin/ade-sched install config/launchd/com.djbclark.ade-clip-recv.plist \
     --set "__STATE__=$HOME/.local/state/djbclark-ade/clip-recv"
   bin/ade-sched status com.djbclark.ade-clip-recv
   ```
   (or flip `chosen = true` on `ade-clip-recv` in `config/ade.toml` via PR and run
   `bin/ade-sched reconcile --yes --name ade-clip-recv`).
5. **Verify live end-to-end from `vps-hub`:**
   ```sh
   printf 'em-dash — euro € check\n' | clip
   ```
   Expect exit `0`, safe byte-count/sha256 delivery line on stderr, clean UTF-8 on the Mac
   pasteboard, and the message immediately erased from `ADE_CLIP_V1`.
