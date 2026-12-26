# Archived-send guard (ls-02, 2026-11-14)

Use `bin/ade-send-registered` to send to a full UUID on a registered Paseo host. The
guard resolves and verifies the server-qualified recipient before dispatch.
The legacy CLI guard points callers to this command when the recipient is
remote. [Registered-host messaging](cross-harness-messaging.md#paseo-agents-on-registered-hosts)

Paseo un-archives and runs an archived agent that is sent a message. On 2026-11-14 the ex-lead 994234ba came back running
(`Archived=false`) after a message reached it, and could act as a stale lead. #669 made the ADE tools follow a
self-handoff's successor chain for the lead ids they pin; this guard covers the other path, a bare send to an id that a
self-handoff replaced. Operator/lead ruling: messages to an archived lead are redirected to the current lead (the handoff
record's successor chain) or refused, and never resurrect it.

## What decides: `bin/ade_send_guard.py`

`decide(target, inspect)` (and `guard(target)`, which calls `paseo agent inspect TARGET --json`) returns one of:

1. `pass`: the target is live, or unknown to Paseo, or Paseo cannot be read (a guard that blocks every message while the
   daemon restarts is worse than the bug; the send itself then fails on its own).
2. `redirect`: a completed self-handoff replaced the target (`ade_lead_succession.effective_lead`, the records
   `handoff-<id>.json`, `status: archived`). The decision names the chain's end. This applies even when the old agent is
   already running again: the ledger says it was replaced.
   **From `acknowledged` on (rq-38, 2026-11-15)** the same redirect applies while the handoff is still unfinished (the
   successor attested; `ade-self-session finish` has not archived the predecessor): peers kept sending done notices to the
   predecessor and each one stretched `finish`'s idle wait (five notices, about 15 minutes, in the 6621fe2b -> 54b15a51
   handoff). Not before: an `awaiting-ack` record is no link. The acknowledged hop is followed only (1) to a successor, and the
   holder of its role, that `paseo agent inspect` reports as known and `Archived: false` (an archived or unknown one, or one
   Paseo cannot be asked about, leaves the predecessor reachable: a crashed successor must not strand its messages), and (2)
   while the record is fresh: `accept` stamps `acknowledged_at`, the hop ends `ade_lead_succession.ACK_WINDOW_SECONDS` (1 hour;
   `finish` waits at most 25 minutes) later, and ends at once when `finish` recorded a failure other than waiting for the
   predecessor (`native_error` other than `PREDECESSOR_NOT_IDLE` / `AGENT_RUNNING`, so an `AGENT_RUNNING` naming another agent, recorded as `ARCHIVE_RESOLVED_OTHER_AGENT`, ends it at once; a later `finish` re-run whose first check passes moves an older non-waiting reason to `resolved_native_error`; a stale `AGENT_RUNNING` left by a crash stays a wait until the hour ends, which fails toward the live successor (Carried 43 b); the very first `finish` check is recorded too, so
   checkpoint, HEAD or mode drift ends the redirect immediately). The statuses that count are `acknowledged` and, because `finish`
   saves `archive-unknown` before every archive call and keeps it after Paseo's `AGENT_RUNNING` refusal (the case a peer's message
   causes), `archive-unknown` **only with** one of those two waiting errors: an `archive-unknown` with no recorded reason (a crashed
   archive, unknown outcome) or any other error is no link. No command ends an `acknowledged` record, so
   a handoff that stays stuck (checkpoint or HEAD changed, mode drift) hands the predecessor its mail back after the hour; a
   record without the stamp (written before rq-38) is no link. Hops chain with completed ones, and a cycle among them is
   `refuse`. Only the send guard reads `acknowledged` records
   (`ade_lead_succession.successor_of(..., statuses=ACKNOWLEDGED)`): `ade-worker-run`, `ade-net-resume`, `ade-auto-permit` and
   `ade-tidy` still follow completed links only. Every sender that goes through `ade_send_guard.guard` follows the hop too:
   the `paseo` shim, the `archived_send_gate` hook, `bin/fable-wait`, `bin/deadline` and `bin/completion-notice`. The caller
   being the successor itself (it messaging its predecessor) is refused by the shim and by the hook as a message to oneself;
   only the operator sends to the live predecessor, with `ADE_ALLOW_REPLACED_SEND=<predecessor's full id>`.
3. `refuse`: the target is archived, nothing replaced it, and the sender neither owns it nor named the override; or its replacement
   is archived too; or the ledger is cyclic. The reason says the sender's own worker would have passed and this one is not provably
   its own. For an archived unreplaced target or an archived successor (Carried #107, 2026-11-26), `guard()` consults
   `bin/ade_lead_of.py` (`candidates_hint_for_refusal`) to append any recorded live lead for the target's repo (together with the
   `ade-self-session link --predecessor ... --successor ... --operator-attested` command) or unverified live candidate leads
   for the repo (formatted as `<7-char> (<full-UUID>)` plus workspace/window/tab) to the refusal text — **purely as
   informational guidance, never as an automatic redirect**. When Paseo or a registered remote host is unreachable while confirming
   a recorded lead, `ade_lead_of.resolve_repo_lead` returns `source: "record-unconfirmed"` (`verified: false`, `candidates: []`,
   and `unavailable_servers`) rather than falling through to a rival heuristic candidate, so `candidates_hint_for_refusal` emits
   neither a rival candidate nor an `ensure` prompt. A lookup failure is swallowed so the refusal still stands cleanly.
   A plain archived target (nothing replaced it) is let through in two cases only: the sender's own worker (logged, below)
   and the operator's `ADE_ALLOW_ARCHIVED_SEND=<its full id>`.

### A dead repo lead opens a fresh one by default (operator ruling, 2026-12-05)

Operator djbclark, 2026-12-05: "You can always open a new lead if it doesnt exist. tell djbclark-ade lead to make this default
behavior." The trigger was a send to a repo's recorded lead (secretspec-all) that was closed in Paseo: `bin/ade-lead-of list`
still named it, and the hook refused with `enrolled authority unavailable; no local fallback`, a dead end that named neither
the state nor a way out. Now every refusal that concerns a dead lead says what state the target is in and runs into one command:

- **`bin/ade-lead-of ensure REPO`** (`ade_lead_of.ensure_repo_lead`; `--cwd DIR`, `--dry-run`, `--json`). Under the per-repo lock
  that `finish`, `link` and `set` share it re-reads the record and Paseo live. The lead is **dead** when Paseo reports it
  `archived`, `closed` (or `error`), or does not know it (`gone`); the record is never trusted alone. Only then, and only when
  no live unrecorded candidate lead of the repo exists either, it builds the launch flags from the `[lead_launch]` table of
  `config/ade.toml` (operator 2026-12-13: every repo lead is a Hermes agent: Paseo provider `hermes`, today
  `--provider hermes/anthropic:claude-opus-5-5 --thinking high --mode full-access`, plus `--label ade.kind=judgment`; no router
  plan, and a missing or malformed table fails closed with exit `1`; workers and slices still route normally and
  `[routing].never_route` keeps `hermes` out of them; operator ruling 2026-12-13: Hermes runs on ONE host only (`[lead_launch].hosts`: `vps-hub` since the 2026-12-19 migration, `bigmac` before), since a
  `hermes/*` Paseo agent on any other host spawns an unmanaged Hermes gateway that breaks the Hermes host's Telegram, so a Hermes lead is refused
  with exit `1`, before any `paseo run` and before the fleet standby/CAS steps, and in a `--dry-run` too, unless its target
  host is listed in `[lead_launch].hosts` (`["vps-hub"]`): the remote daemon's host for a remote fleet launch, else this
  machine's short lowercased hostname (`ADE_LOCAL_HOST` first); an undeterminable host or a missing `hosts` list is
  refused too), launches a **top-level** lead from those `paseo run` flags
  (`--new-workspace local --cwd <primary checkout>`, `PASEO_AGENT_ID`, `PASEO_AGENT_CWD` and
  `PASEO_WORKSPACE_ID` removed, labels `ade.repo`, `ade.box=LEAD`, `ade.predecessor`), writes the new id as the repo lead
  (`source: auto-open`, still under the lock), then queues the lead one message with its own agent id (Hermes does not put
  `PASEO_AGENT_ID` in a Hermes agent's shell, and the claim, send-guard and `ade-worker-run` tools need it; on a fleet-authority launch only after the
  commit and activation; a failed send is a stderr warning and `identity_message: false` in `--json`, the lead stays recorded) and prints it in full. The new lead's brief tells it to read the repo's
  `AGENTS.md`, the Tier 1 pointer and queue, and to name its window with `ade-worker-run rename-lead`.
- **Idempotent and race-safe**: the whole check-launch-record sequence holds the lock (waiters give up after 300 s), so of two
  concurrent callers the second finds the first's fresh lead live and exits `4` (`live`) naming it. A live lead (exit `4`), a
  live unrecorded candidate (exit `4`, prints `ade-lead-of set REPO <id>`), and pre-launch failures — Paseo or a registered remote
  host unreachable (`source: "record-unconfirmed"` with `unavailable_servers`, never falling through to a rival heuristic
  candidate), a stale or ambiguous router answer, or an unreadable succession ledger (exit `1`) — open nothing and leave the
  record as it was. A launch failure after `paseo run` starts (timeout, missing `agentId`, or a record-write error; also exit `1`) may have
  created a lead: inspect `paseo ls -g --json` and record any created lead with `ade-lead-of set REPO <id>` before retrying.
- **Same death test as `finish`** (round 4): before opening, `ensure` walks every handoff hop from the dead lead (any status,
  any age: `archive-unknown`, `started`, an old `acknowledged`; the shared `walk_handoff_successors`, which `assess_repo_lead`
  also uses) and counts every live top-level agent of the repo with no lead label (`live_rivals_in_repo`). A live successor
  or rival opens nothing (exit `4`, naming it: `set REPO <id>` records it); a hop Paseo cannot show or read fails closed
  (exit `1`). A truly dead lead with no live successor or rival still gets a fresh lead.
- **Exit `4` means opposite things per subcommand**: `ensure` exits `4` when it opened nothing because the repo is already
  covered (healthy); `check` exits `4` when a recorded lead is stale (unhealthy). Read the code together with the subcommand
  that ran (`ade-lead-of --help`); the numbers are shared for compatibility, not renumbered.
- **It never sends**: the dead lead is not messaged, resumed or un-archived (that stays the operator's
  `ADE_ALLOW_ARCHIVED_SEND`, and a closed lead that holds work worth resuming is still resumed with a plain `paseo send`, item 9 of
  `~/CLAUDE.md`, before this command is chosen). The PreToolUse hook stays fast and side-effect free: it only reads and prints.
- **Where the command is printed**: the `refuse` reason for an archived repo lead (via `candidates_hint_for_refusal`, which
  still names a recorded live lead or live candidates first and prints the command only when none exists), the
  `enrolled authority unavailable; no local fallback` refusal (`guard()` best-effort inspects the target and appends its state
  and the command; a live target keeps the plain reason), `ade-lead-of REPO` (stale record, or a verified lead that is
  `closed`) and `ade-lead-of list --check` (state per recorded lead plus the command for a dead one). The text, one line:
  `The <repo> lead (<7> (<full id>)) is <archived|closed|gone|in error>. A fresh <repo> lead opens by default ... run
  `~/src/djbclark-ade/bin/ade-lead-of ensure <repo>``.
- A `closed` or `error` lead no longer counts as a live candidate in `discover_live_candidates`.
- **The coordination authority outranks this host's Paseo (adversary review of PR 1331, 2026-12-05, rounds 1 and 2).** Before
  `ensure` opens a fresh lead it asks `ade_coord.message_owner` twice: about the dead recorded lead's id (an alias of an enrolled
  role) and about the repo's own role `lead_<repo>`, because a recorded lead that was never aliased reads "not enrolled" while the
  role is active and owned elsewhere (ShizukuPlus: role `lead_ShizukuPlus` owned by an agent on another host). It asks about the
  role even when no lead is recorded. **Held** (`ensure` opens nothing, exits `4`, `status: enrolled`, the owner named) when the
  role has an owner other than an agent this Paseo knows is archived: an owner on another host (`gone` here), an owner that is
  live, and an owner that is **closed here without being archived**, because a closed agent is a normal resting state that the
  send guard still reaches and resumes (operator ruling 2026-12-05), so a second lead would sit beside it. Only an owner archived
  on this Paseo releases the hold (the guard refuses an archived owner). A coordination read, or the inspect of the role's
  owner, that fails stops `ensure` with exit `1` (fail closed) and names the code (for example `ROLE_RETIRED`); `ade-lead-of set
  REPO <full id>` records a lead without opening one. The same check keeps `ade-lead-of list --check` (`held:` instead of the
  command, `held` in `--json`), `get` and the send-guard hints from advertising `ensure` for such a repo. **Open (issue filed):**
  after `ensure` replaces a closed lead that is not enrolled, a message to that old lead still resumes it (no succession link is
  written).
- **The broker's owner id is validated before it is used.** `guard()` redirects to or passes an enrolled owner only when it is a
  full canonical lowercase UUID; any other string (an option such as `--host=...`, a prefix, trailing text) is refused as
  `enrolled owner id is malformed` without being echoed or handed to `paseo`, and `bin/ade-paseo-guard` refuses any redirect
  target that is not a full id before it edits `paseo send`'s argv.
  The CLI shim follows redirects for ordinary sends. For explicit `steer` or `interrupt`, it refuses the
  redirect and prints the successor ID so the caller can inspect it and reassess the control request.
  Revival, if needed, is an explicit `bin/ade-revive` action. The shim performs no reload.

### Own archived workers (operator ruling, 2026-11-21)

Operator ruling (djbclark, relayed by the stayturgid lead): "agents may un-archive their own archived workers WITHOUT asking the
operator whenever they judge that resuming the archived worker (with its context) is cheaper in the long run than routing a fresh
one." Until then every send to an archived agent needed the operator's explicit instruction. Now an archived agent the sender itself
launched is let through; every other archived agent stays refused (the override below is still the operator's). When resuming is
cheaper than a fresh route: the worker's context (its workspace, claim, files read, rulings) is what the next round needs and a
fresh worker would pay to rebuild it (a repair round, a re-review of the same diff, a follow-up on the same PR); a fresh route
is cheaper when the task is unrelated, the worker's context is stale or large, or it needs another model or effort. A resume is
a new round: new `.done.rN`, re-read its workspace and claim.

a. **The sender's own worker passes** (`ade_send_guard.owner_proof`). The sender is `PASEO_AGENT_ID` (the shim and the in-repo
   senders read their own environment; the hook reads its own, never a value written in the command). Ownership is proven from what
   Paseo records, never from a name, a title or message text, by the first that holds:
   1. `label:ade.lead=<x>`: the target is in the server-side listing `paseo ls -a -g --json --label ade.lead=<x>` for `x` in the
      sender's lineage (the sender plus up to 8 leads it replaced through completed self-handoffs, `ade_lead_succession.recent_lineage`:
      a worker the previous incarnation launched is the successor's). This is the proof for every ADE worker: `bin/ade-worker-run`
      strips `PASEO_AGENT_ID`, so the worker is top-level with `ParentAgentId` null and the label is the only record of whose it is.
      The installed `inspect` and `ls` rows carry no labels, which is why the server-side filter is the reader (as in `ade-auto-permit`).
   2. `parent:<x>`: the target's `ParentAgentId` chain (at most 8 hops, cycle-safe, each hop read from `paseo agent inspect`) reaches
      a lineage member: a worker started natively (`paseo run`, `create_agent`) from the sender's session.
   **The sender must itself hold its role** (PR 907 review MED-1): a worker the previous incarnation launched is the successor's, so
   a sender that a completed handoff or an enrolled role holder replaced, one that has an `acknowledged` handoff in flight, or one
   that is archived or unknown to `paseo agent inspect`, resumes nothing; once the handoff completes, the live successor does
   (its lineage then holds the predecessor). While a handoff is only acknowledged, nobody but the operator resumes them (the
   successor's lineage follows completed links only), and a crashed acknowledged successor leaves the predecessor refused until
   the one-hour acknowledgement window runs out, although peers are routed to it again; both fail closed (PR 907 r2 LOW-3). The ledger and the sender's record are read first, and an unreadable one is a refusal.
   **Label trust** (LOW-1): before reading a lineage member's listing, `owner_proof` asks once for `ade.lead=<random uuid>` and
   trusts no listing unless that returns `[]` (a Paseo that stops honouring `--label` lists everything); a lineage member that is
   not a full lowercase id is never sent to Paseo.
   **Fails closed** (no pass, the refusal applies): no `PASEO_AGENT_ID` (the operator's shell, a script); a sender that is not a
   full lowercase agent id; a sender that was replaced, is handing off, or is archived or unknown; the canary listing not empty or
   unreadable; the sender is the target; a cyclic or unreadable succession ledger for the sender; `ls` failing, timing
   out or not returning a list; an `inspect` that fails on the way up the chain (the label proof still stands on its own); a worker of
   another lead (its label names someone outside the lineage), of a lead the sender's lineage does not hold (a successor's worker is
   not a predecessor's), or of a sibling; a chain longer than 8 hops. A label can be set by whoever launches an agent, so this is an
   accident guard under the 2026-11-07 internal-trust ruling, not a sandbox. It never opens a **replaced** agent: the redirect and
   the archived-successor refusal come first, so a worker that handed itself off is messaged through its successor, never resumed.
b. **Log** (`log_resume`): every owner resume appends one JSON line (UTC `ts`, `sender`, `target`, `override` = `owner`, `proof`,
   `source`, `pid`, `ppid`, `argv0`; no message text) to the same file as the replaced override, `$ADE_SEND_GUARD_LOG`, else
   `~/.local/state/djbclark-ade/send-guard-overrides.jsonl` (one `O_APPEND` write, 0700/0600, never follows a symlink, never blocks
   the send: an unwritable log is skipped). The hook logs with `source: hook-precheck` before the command runs and cannot know it was
   sent, so a send seen by both the hook and the shim logs twice.
c. **Unchanged, operator-only**: `ADE_ALLOW_REPLACED_SEND` (below), the redirect for a handed-off agent, the refusal for a cyclic
   ledger, and the refusal for every archived agent the sender does not own: an agent a self-handoff replaced, a replaced lead above
   all, is never un-archived by a send, ownership or no ownership.

`ADE_ALLOW_ARCHIVED_SEND=<the agent's full id>` in the command's environment (`ADE_ALLOW_ARCHIVED_SEND=<id> paseo send ...<id>`)
is the operator's deliberate override that resumes one archived agent that is not the sender's own: it names the agent, so a blanket
`=1` (or one exported earlier) never covers another send. It never overrides a redirect or a
cycle, so an agent a handoff replaced cannot be messaged through a guarded path at all (message its successor). Only an agent that was
**handed off** has a successor; a finished worker that `ade-tidy` archived is plain archived, so a send to it is refused
unless the sender launched it or the operator gives the override (otherwise it is a resurrection of someone else's agent).

`ADE_ALLOW_REPLACED_SEND=<the agent's full id>` (ls-06, 2026-11-14) is the second, narrower override: for an agent a self-handoff
replaced that is **still live**, it turns the `redirect` into a `pass`, so the operator can message the replaced agent itself.
It applies only when the value equals the target's full id (`1`, a prefix, another id or the successor's id change nothing),
the target's inspect record reads `Archived: false` (a send cannot un-archive it) and the ledger chain is sound: an archived
target is still redirected (only `ADE_ALLOW_ARCHIVED_SEND` resumes one, and not one a handoff replaced), a cyclic ledger and an
archived successor are still refused. Every use appends one JSON line (UTC timestamp, target, successor, pid, ppid, `source`,
argv[0] basename; no message text) to `$ADE_SEND_GUARD_LOG`, else `~/.local/state/djbclark-ade/send-guard-overrides.jsonl`
(directory created 0700, file created 0600; an existing directory keeps its mode). `source` is `send` where the send happens (the
shim, an in-repo sender) and `hook-precheck` for the Claude hook, which runs before the command and cannot know it was sent or
declined. The writer never blocks the send and never follows a planted symlink or waits on a FIFO (`O_NOFOLLOW`, `O_NONBLOCK`,
regular files only); a log that cannot be written is skipped. Both variables are read from the environment of the command that
sends: the shim and the in-repo senders read their own process environment; the hook reads only an assignment written before the
command (`ADE_ALLOW_REPLACED_SEND=<id> paseo send ...`), never its own environment and never text in a form it could not parse
(the backstop takes no `ADE_ALLOW_REPLACED_SEND`). The override is per id, not per send: exported in a long-lived shell or set in
`os.environ`, it covers every later send to that id from that process tree, so set it for the one command.

**Enrolled coordination roles come first (2026-11-29).** `guard` asks `ade_coord.message_owner(TARGET)` before any of the
above: a target that names an enrolled role (or its alias) is passed or redirected to the role's recorded owner when that owner
reads `Archived: false`, and refused when it is archived. The role must be `active` or `draining`: a drained role keeps its
recorded owner, epoch and bindings until the owner's native archive (docs/nats-coordination.md), and the lead's "archive now"
must reach it (the 2026-11-29 QA soak drained the bigmac owner and the guard then refused every send to it). Any other state, a
record without a usable owner id, a read error or a generation mismatch refuses with `enrolled authority unavailable; no local
fallback`, never a legacy pass. `current_role` stays active-only for lead succession and `ade-revive`.

**Closed is a resting state; an owner on another host is not a failure (2026-12-05).** The enrolled branch used to refuse with
`enrolled authority unavailable; no local fallback` whenever it could not `paseo agent inspect` the role's owner, which includes
the common case where the owner lives on another host (`lead_paseo` and `lead_djbclark-ade` are owned by vps-hub agents; every
old local lead of those roles is an alias, so a send to it read the role, redirected to the remote owner and then failed the local
inspect with not-found). Now: (1) an owner Paseo does not know here (`LookupError`) is **redirected to** (or passed, when it is the
target) as the authoritative owner, state unchecked; the send itself reports a wrong host. (2) A `closed` but not archived owner
reads `Archived: false` and passes or redirects as always: a send resumes it, no override needed. (3) An **archived** enrolled owner
is refused unless the command carries `ADE_ALLOW_ARCHIVED_SEND=<the owner's full id>` and the send is addressed to that owner
itself (an alias is replaced, so the override still never beats a redirect: send to the owner instead, the refusal says so),
and never when a completed or acknowledged handoff replaced that owner or its succession ledger cannot be read (the same rule as
`decide()`: a handed-off agent is never resumed). The refusal prints `ADE_ALLOW_ARCHIVED_SEND=<its full id>` as a placeholder with the
operator-instruction wording of `decide()`, never the real id.
(4) A role the broker cannot read, a generation mismatch, a retired or non-active role, a missing owner id or any inspect error
other than not-found still refuses with `enrolled authority unavailable; no local fallback`, now followed by the coordination
error code when there is one (`(ROLE_RETIRED)`), and no override bypasses it.

**Claude messaging checks.** For a recognized Bash `paseo send`, give an explicit `--behavior`.
Use `queue` for ordinary messages. The preflight rejects a control send when it cannot tie the
recipient to the local daemon, when succession would redirect the send, or when a fresh inspect
finds a pending card. It also checks the sender, running state and no-steer lease for `steer`.
Claude asks for operator approval before a recognized `interrupt`, `paseo agent stop`, or Paseo MCP `cancel_agent`.
The approval window keeps those requests pending for the operator. Apply
[the local control policy](messaging-architecture.md#eligible-local-control) when deciding whether
to request a steer, including the authority class and current provider capability.

**Where to set the override.** The Claude hook is a PreToolUse hook: it sees the tool call (the command text), not the
environment the command will run in, so it deliberately reads `ADE_ALLOW_ARCHIVED_SEND=<id>` (and `ADE_ALLOW_REPLACED_SEND=<id>`)
**only as an assignment written before `paseo` in the same simple command**: `ADE_ALLOW_ARCHIVED_SEND=<id> paseo send <id> ...`
or `env ADE_ALLOW_ARCHIVED_SEND=<id> paseo send <id> ...`. A prior `export ADE_ALLOW_ARCHIVED_SEND=<id>;` in a separate command, the
shell's own environment and the MCP `send_agent_prompt` tool are never seen by the hook. The PATH shim (`libexec/agent-bin/paseo`,
`bin/ade-paseo-guard`) and in-repo senders read their own process environment, so the same prefix works there too. Before this
fix the prefix reached the hook intact and `guard()` dropped it on the enrolled path, which is why it appeared to do nothing.

Trade-offs of reaching a draining owner (adversary review, 2026-11-29; all fail closed or best-effort, none reaches a stale
or replaced agent): (a) any sender's message (completion notices, deadline wakes, peer sends) can now start a turn on a
draining owner, so a controlled `ade-coord handoff transfer` can find the predecessor busy and refuse with
`PREDECESSOR_NOT_READY_FOR_EXPLICIT_RETIREMENT` until it is idle again (liveness, not safety); a send that lands between that
idle check and the native archive interrupts the turn it starts. (b) The guard's `Archived: false` read and the send are not
atomic, so a message right after the drain's native archive can un-archive the predecessor; the ade-coord provider-open fence
(`plugins/ade-coord/server/hook.mjs`, admission marker) keeps it from opening a provider and the handoff re-checks `Archived`
and blocks, so this relies on that plugin being installed. (c) Delivery to a draining owner is best-effort: if its provider is
not open the fence refuses the open and the message is never processed; the role inbox or report path is the durable one, and
the named ack of AGENTS.md order 10 tells the sender to re-send.

### Cross-host transfers

The guard accepts a transferred address only when the original has been archived
and marked retired, its `ade.transferred_to` agrees with `ade.retired_to`, and the
successor's `ade.transferred_from` points back to the original server and agent.
Every send ends at an exact unarchived, non-retired successor in a live or resting
state (`idle`, `running`, `initializing`, or `closed`; never archived, retired, or
in `error`). An unavailable or ambiguous route, partial retirement, or mismatched
backlink blocks a verified transfer; no operator override (`ADE_ALLOW_ARCHIVED_SEND`
or `ADE_ALLOW_REPLACED_SEND`) applies to a transferred agent. A destination backlink
by itself cannot prove the source was retired. If an enrolled coordination role
owner carries `ade.transferred_to` evidence, the guard refuses the send so authority
can be reconciled (bare `ade.retired` without `ade.transferred_to` does not trigger
that refusal during a normal local self-handoff).

A full UUID missing on the local daemon can be found by checking the online
registered servers (excluding the local server, queried concurrently) for the
original record; a UUID present on multiple registered daemons is refused. The guard
prefers read-only `paseo agent inspect --server SERVER UUID --json` over the paired
connection. It checks both `ServerId` and `Id` in the response and uses the same
`--server` address for the queued send. If the CLI does not recognize `--server`,
the guard uses the unique authenticated-transport endpoint (`wss://` or `ssh://`,
never clear-text `ws://` or `tcp://`) from `paseo host ls --json` after checking
its authenticated `serverId`. An authentication or identity failure on the paired
route blocks the redirect, and the guard never retries a send over a different
transport. The decision reports `target_server_id` and either `target_via_registry`
or the verified legacy `target_endpoint` (and clears prior `--host`/`--server`/
`PASEO_HOST` selectors when a fleet or transfer redirect resolves to the local
daemon).
The PATH shim uses queue behavior when the host-scoped redirect omits a send
behavior. Explicit steer or interrupt requests still require a fresh target
decision. The Claude Bash and MCP backstop continues to block redirects into
old addresses. Its reason identifies the verified successor and route for an
explicit retry.

### Verified host and `serverId` reporting (#1496)

Whenever `bin/ade_send_guard.py` resolves a target (or verified redirect successor) on a daemon—local, explicit `--server`, verified `--host`, cross-host fleet/transfer redirect, or registered-host lookup—`Decision` populates additive `host` (validated short lowercase host label, rejecting control characters, whitespace, and unresolved placeholders such as `local`/`localhost`) and `server_id` fields from verified daemon, fleet-directory, or fleet-config sources. Unknown or unverified targets omit both fields (fail-safe; never inferred from untrusted text). `send_registered()` (`bin/ade-send-registered`) likewise includes `host` alongside `server_id` in its JSON receipt whenever a host label is resolved, and remote-host refusals name the resolved host and `server_id` in their reason.

CLI: `python3 bin/ade_send_guard.py TARGET` prints the decision as JSON (including `host` and `server_id` when verified) and exits 4 for `refuse`, 3 for `redirect` (send to the printed `target`, never to the one you asked for: `guard X && paseo send X` stops), 0 for `pass`.

## Who calls it

1. `claude/hooks/archived_send_gate.py`, a Claude Code PreToolUse hook (matcher `Bash|mcp__.*send_agent_prompt|mcp__paseo__cancel_agent`, in
   `agents/claude/settings.json.tmpl`, timeout 30 s). It finds a `paseo [agent] send` word pair anywhere in a simple command
   (so `timeout 30`, `env -u X`, `nohup`, `sudo`, `xargs`, `{ }`, `if` need no special case), re-parses `bash|sh|zsh -c STRING`,
   skips heredoc bodies and `echo`/`printf` text, reads the target after `--` or after the value options (`--prompt`,
   `--prompt-file`, `--image`, `--behavior`, `-o`, `--format`; a short cluster ending in `o`, `-qo json`, takes a value), accepts the
   global options before `agent`, between `agent` and `send` and after `send`, and judges the MCP tool's `agentId`. An explicit
   `--home` daemon selector is not judged; an explicit `--host` selector IS judged fail-closed against the remote daemon (`_guard_remote`
   in `bin/ade_send_guard.py`, inspecting `Archived` on the target daemon and refusing with exit 4 when archived or unreachable unless
   explicitly allowed for an own worker or `ADE_ALLOW_ARCHIVED_SEND`). An MCP `send_agent_prompt` is always judged (a remote agent's id is unknown here, so it passes). The hook is inert until `~/.claude/hooks/archived_send_gate.py` is linked
   (`[ -f ... ] || exit 0`) and `~/.claude/settings.json` is re-rendered from the template.
   Link `bash_habits_gate.py` and `archived_send_gate.py` from the same ADE checkout for explicit behavior checks.
   The Bash hook reports a missing parser when it recognizes a Paseo send, while unrelated commands still run.
   A `redirect` or `refuse` is **denied** with the successor named; the hook never rewrites the target. A target built by the shell
   (`$VAR`, a substitution, a glob) is not judged, nor a send inside a heredoc fed to a shell (`bash <<EOF`). Any error or missing module allows the call.
2. **The `paseo` PATH shim** (ls-06, 2026-11-14): `libexec/agent-bin/paseo` (POSIX `sh`) and its helper `bin/ade-paseo-guard` (python3, no
   third-party modules). The hook sees only Claude's Bash and MCP tool calls and skips heredoc bodies, so a send made from Python
   `subprocess.run(["paseo", "send", ...])`, a script or a heredoc'd program was not guarded (an operator-lead report of 2026-11-14:
   a send to a replaced ex-lead went through that way). The shim enforces the same decision in the send path, like
   `ade-git-guard` does for git (docs/git-guard.md): it finds the real `paseo`: `ADE_REAL_PASEO`, else the first
   `paseo` on PATH that is an executable regular file and **not a copy of the shim** (every copy carries a marker line, so two
   checkouts' `libexec/agent-bin` on one PATH, or a symlink to the shim, are skipped; a re-entry counter, `ADE_PASEO_SHIM_DEPTH`, cap 8,
   exits 127 for a wrapper that runs a shim again; it counts only an exec chain, valid when `ADE_PASEO_SHIM_PID` is the shim's own pid or its
   parent's, so a value a daemon started through the shim hands to its agents counts from zero; a second counter, `ADE_PASEO_SHIM_HOPS`, cap 32,
   ends a wrapper that forks between two shims (`( paseo "$@" )`, `sh -c`, `timeout`) and is trusted only while `ADE_PASEO_SHIM_HOPS_PID`, the pid of the
   shim that set it, is alive: in a wrapper loop that forks, every earlier shim is a live ancestor, while a daemon started through the shim outlives it, so its agents see a dead
   pid and count from zero, and no daemon restart can grow the count to the cap (pid reuse can only make a stale count live for a moment); a third counter, `ADE_PASEO_SHIM_TOTAL`, cap 256, ends the one loop the others cannot: a wrapper that starts the next shim in the background and exits (`paseo "$@" &`) leaves no live ancestor. It is anchored to a 10-minute window (`ADE_PASEO_SHIM_TOTAL_T`, the epoch second at which the window opened, from `date +%s`): a count older than the window, or one with a missing, junk or future (clock skew) start time, counts from zero in a new window. A daemon that a shim starts hands its count to every agent it spawns hours later, so no run of daemon restarts can grow it to the cap, while a fast loop still ends inside one window; a slow one (under about 256 shims in 10 minutes) is not a runaway. With no working `date` the count is trusted as it is. Recovery from a stuck 127 (exit 127, "times in total"): `env -u ADE_PASEO_SHIM_TOTAL paseo ...`; the real paseo's path is named
   to the helper alone and removed before the helper execs the real paseo), runs the helper only when a `send` word is on the command line (every other call is one `exec`),
   and the helper parses `paseo [global opts] [agent [global opts]] send [opts] TARGET` with the hook's own parser
   (`archived_send_gate.locate_send`, imported, not copied; global options `--json`, `-o/--format X`, `-qo X`, `-q`, `--no-headers`,
   `--no-color` may stand before `agent`, after it and after `send`; `--home` is not judged, while `--host` is judged fail-closed
   against the target daemon). Then: `pass` prints `ade-paseo-guard: target X found on <host> (<server_id>)` (or `<host>` / `<server_id>` alone when only one is verified, and nothing when the target is unknown/unverified) on stderr—leaving stdout untouched so `paseo send --json` `queued` receipts stay valid JSON and never ambiguous—and execs the real paseo with the argv as
   given; `redirect` rewrites only the target word to the successor (the shim owns the argv, so unlike the hook it can), prints
   `ade-paseo-guard: X was replaced by Y; sending to Y on <host> (<server_id>)` (including the resolved destination host/serverId when verified) and execs; `refuse` prints the reason and what only the operator can do (`ADE_ALLOW_ARCHIVED_SEND`, `ADE_ALLOW_REPLACED_SEND`; an own archived worker needs neither) and exits 4
   without sending (also a redirect that would be a send to the caller itself, `PASEO_AGENT_ID`: a successor's goodbye to its predecessor
   would queue a turn to itself). A pass-through is `os.execv`, so exit codes, signals and stdio are the real paseo's. The probe
   `paseo agent inspect` is made with the real paseo's absolute path, so it never re-enters the shim. **Fails open**: no python3,
   no helper beside the shim, or any error inside the helper runs the real paseo unguarded with one stderr line; only a refusal
   stops a command. The message text is never judged: an id inside `--prompt "ack X"` is no target.
   **Installation is not done by this repo.** The shim guards a send only where `paseo` resolves to `libexec/agent-bin`:
   a. Put the directory first on PATH. The `ade-claim` plugin's W4 `agent.open.before` hook prepends it to an agent's PATH
      (`ADE_AGENT_BIN`, docs/git-guard.md) only when the plugin is installed, enabled **and in `enforce` mode**
      (`~/.local/state/djbclark-ade/ade-claim.mode` reads `enforce`); its default, observe mode, changes no PATH. By hand:
      `PATH="$HOME/src/djbclark-ade/libexec/agent-bin:$PATH" python3 sender.py`. Nothing is linked into `~/.local/bin`.
   b. **What PATH reaches**: a Python `subprocess.run(["paseo", "send", ...])` (execvp uses the inherited PATH) and any program that
      keeps its PATH. **A bash child does not keep it on the operator's Mac** (verified 2026-11-14): agents inherit
      `BASH_ENV=~/.bashrc`, which puts `~/.local/bin` and `/opt/homebrew/bin` in front of the PATH of every non-interactive bash, so
      `bash -c 'paseo send ...'`, a `#!/usr/bin/env bash` script and `bash <<EOF` reach the real paseo unguarded (a send typed
      in a Claude Bash tool call is still the hook's). Ways around it: call the shim by its path
      (`<checkout>/libexec/agent-bin/paseo send ...`, which needs no PATH), run the child with `env -u BASH_ENV`, or, with the
      operator's yes (order 11, a file outside this repo), keep `libexec/agent-bin` ahead of `~/.local/bin` in `~/.bashrc`. This change
      does none of them. A Python sender that runs bash is as exposed as the bash script.
   c. Not seen at all: an absolute path to the real paseo, and any process that does not inherit the PATH.
3. `bin/completion-notice --send` and `--lead-ack` (exit 4 `BLOCKED` on a refusal, redirect to the successor otherwise; `--lead-ack`
   explicitly disables `owner_proof` self-unarchive, refuses with exit `4` when the worker is already archived — **ack, then archive** — and offers `--disk-only` to write `<done>.ack` without touching Paseo), `bin/fable-wait fire` (a refused lead, including one with a cyclic ledger, is reported
   `refused` and its items stay open; a lead the guard finds replaced, e.g. one filed by an id prefix, is sent to its successor; the chain redirect of #669 is unchanged) and `bin/deadline` (redirects the owner; a
   refused owner gets exit 2 `not sent`).
4. Not guarded by their own code: other TUIs' own tools (no hook there: this page and AGENTS.md are the rule), `bin/load-watch`, `bin/ade-tidy`
   and `bin/ade-net-resume` (they message live agents they just listed; with the shim first on their PATH a bare `paseo send`
   is judged like any other, and a live replaced target is redirected to its successor), and `ade_self_session` (it messages its own live
   predecessor before the archive).

## Supported revive: `bin/ade-revive` (queue #97, 2026-11-24)

Idle-archiving sweeps can archive sleeping agents freely only when reviving a legitimate sleeping agent has a clean,
audited route that does not weaken `bin/ade_send_guard.py`'s refusals for careless `paseo send` calls. `bin/ade-revive`
is that route:

```
bin/ade-revive ID [--reason TEXT] [--message TEXT] [--allow-any] [--dry-run] [--json] [--timeout S] [--paseo PATH]
bin/ade-revive retask ID --report PATH --prompt-file PATH [--round N] [--role ROLE] [--msg-id ID] [--reason TEXT] [--allow-any] [--dry-run] [--json] [--timeout S] [--paseo PATH] [--coord PATH]
```

**Round-N re-task subcommand (`2026-12-21`, issue #1836):** `bin/ade-revive retask` applies the same succession and
ownership checks (reviving an archived worker first when authorized) and then executes `bind` (`role assign-worker`
with `new_round: true`), `rotate` (no-clobber moves of `<report>`, `<report>.done`, `<report>.done.ack` to
`.round<N-1>`), `stub` (exclusive `STATUS: working`), and `send` (queued `paseo send` of `--prompt-file` with the
bound message ID appended) in that order; `--dry-run` validates and prints the plan without mutating anything.

**Verified Paseo un-archive mechanism (2026-11-24):** Paseo exposes no standalone `paseo agent unarchive` CLI command or
HTTP endpoint, but `paseo agent reload --json -- ID` (`packages/cli/src/commands/agent/reload.ts`, confirmed present in
installed `/Applications/Paseo.app/Contents/Resources/app.asar`) sends the daemon RPC `refresh_agent_request`. In
`packages/server/src/server/session.ts` (`handleRefreshAgentRequest`), the daemon calls `unarchiveAgentState` (clearing
`archivedAt` via `agentManager.unarchiveSnapshot`) and reloads/resumes the persisted session from disk without sending a
prompt or starting a paid model turn (the same RPC used by the installed `reopen-archived` plugin). `bin/ade-revive` uses `paseo agent reload --json -- ID` to un-archive (verifying a valid JSON object with
`status: "reloaded"` and matching `agentId` if present), polls a fresh `paseo agent inspect ID --json` until
`Archived: false` (up to `--timeout`, default `15` s) to prove the agent is live, and delivers `--message TEXT` via
`paseo send --json --no-wait -- ID TEXT` only after live proof succeeds (verifying JSON stdout and accepting only
exit `0` with `status` in `sent`/`completed`/`queued` or exit `5` with `status: "queued"`, surfacing `message_status`
in JSON output and noting queued receipts that still await peer ack).

**Safety invariants:**

1. **Strict UUID validation:** `ID` must be a full lowercase UUID (`ade_lead_succession.UUID_RE`). Prefixes, names,
   empty strings, and flag-like inputs (`--host`, `--home`) are rejected with exit `2`.
2. **Fail-closed inspect:** unlike `ade_send_guard.decide()` (which fails open on a Paseo outage so ordinary sends are
   not blocked), `ade-revive` requires a valid `paseo agent inspect ID --json` response with matching `Id` and boolean
   `Archived`; an unknown agent or unreadable Paseo fails closed with exit `1`.
3. **Never revives a replaced or handed-off agent:** checks `ade_coord.current_role(ID)` and runs
   `ade_send_guard.decide(...)` with `allow_replaced=None`. Any completed or fresh `acknowledged` handoff redirect,
   archived successor, enrolled role replacement, or cyclic succession ledger is refused with exit `4` naming the
   successor — even when the agent is currently live (`Archived: false`) and even if `--allow-any`,
   `ADE_ALLOW_ARCHIVED_SEND=<id>`, or `ADE_ALLOW_REPLACED_SEND=<id>` is set.
4. **Idempotent when already live:** if `Archived: false` and not replaced, exits `0` immediately (`status:
   "already_live"`), reloads nothing, sends nothing (even when `--message` is passed), and writes no log line.
5. **Authorization for archived agents:** allowed when the caller (`PASEO_AGENT_ID`) provably owns the agent via
   `ade_send_guard.owner_proof(...)` (2026-11-21 ruling: `label:ade.lead=<x>` or `parent:<x>` for `x` in the caller's
   live lineage), or when the operator explicitly authorizes via `ADE_ALLOW_ARCHIVED_SEND=<full id>` or `--allow-any`.
   Every other archived target is refused with exit `4`.
6. **Audit log:** every non-dry-run revive appends one JSON line via `ade_send_guard.log_revive` (`event: "revive"`,
   `target`, `sender`, `proof`, `reason`, `source: "ade-revive"`, UTC `ts`, `pid`, `ppid`, `argv0`; no message text) to
   `$ADE_SEND_GUARD_LOG`, else `~/.local/state/djbclark-ade/send-guard-overrides.jsonl` (atomic `O_APPEND`, `0700`/`0600`,
   `O_NOFOLLOW | O_NONBLOCK`).
7. **`--dry-run`:** runs all validation, inspect, succession, and authorization checks and reports the outcome without
   reloading, sending, or logging (exits `0` if already live or authorized, `4` if refused, `1` if inspect failed).
8. **Environment / test injection:** `--paseo PATH` (or `ADE_REVIVE_PASEO`) selects the `paseo` binary explicitly
   without `PATH` reordering; `ADE_REVIVE_POLL_INTERVAL` overrides the default `0.25` s inspect poll interval.

**Exit codes:** `0` revived and proven live, already live, or `--dry-run` authorized; `1` runtime failure (`not_found`,
`error`, `timeout` waiting for `Archived: false`, or `message_failed` after revive); `2` usage / argument validation
error; `4` refused / blocked (replaced/handed-off, cyclic ledger, archived successor, or unauthorized).

`bin/ade_send_guard.py`'s existing refusals for careless `paseo send` calls remain completely unchanged.

## Limits

1. The hook sees only the target text. A name or id prefix is resolved by `paseo agent inspect`; a target Paseo cannot resolve
   is allowed (the send then reports its own error).
2. A send from a script or a TUI without the hook is stopped only when `paseo` resolves through the shim directory on PATH
   (above): an absolute path to the real `paseo`, a PATH without `libexec/agent-bin`, an operator's own shell, any process that
   does not inherit the agent's PATH and, on the operator's Mac, every bash child of an agent (`BASH_ENV`, item 2b above) are not seen.
   The shim is installed nowhere by default, and the plugin wiring is off unless in `enforce` mode. The shim is an accident guard, not a sandbox. The in-repo senders call the guard
   directly. A refusal in the shim and a denial in the hook are the same decision; the hook stays as the early warning.
3. A send racing a `finish` can still reach the predecessor; the next send is redirected.
4. Only a **send** is guarded. Paseo also un-archives on `paseo agent reload`, a resume request and an import
   (`agent-prompt.ts`, `session.ts` resume/refresh handlers); `bin/ade-revive` is the supported guarded wrapper around
   `paseo agent reload`, while bare `paseo agent reload`, resume, and import are not blocked by the send guard.
   `paseo agent inspect` itself does not un-archive, so the guard's probe is safe.
5. The hook strips shell comments (a `#` that starts a word, outside quotes: not after an escaped blank, a continuation or a
   closing quote) before it looks for a send, so a leading comment line never hides a later send. A `$(...)` or backtick is a
   command outside quotes and inside double quotes (`"x $(paseo send A)"` is a send) but text inside single quotes (a markdown
   `code span` in a message is no send). A heredoc fed to a shell (`bash <<EOF`) is still not parsed, nor are the shell's rarer
   quoting forms (`$'it\'s'`, a ` #` inside `${x:- #y}`): such a line may hide a later send on it.
   **Backstop:** when the command text, quoted message text aside, names more `paseo ... send` than the parser found judgeable
   targets for (a lone trailing backslash, an ANSI-C quote, a target the shell builds, `"$LEAD"`, `{}`, `$id`, or a string run
   by `eval`, `watch`, `su -c`, `-c`/`-e`/`--run=`/`--command=`, or a shell left outside quotes: `| sh`, `<<< ` to `bash`, `$SHELL`,
   `source <(...)`, so `echo '...' | sh` is seen), every full agent id written in the command (not one right after a `/`, a path component such as `agent-reports/<id>/`) is judged too (at most 5). Quoted
   text is blanked, so a `paseo send` or an id inside a message is text, unless it is a quoted id or list of ids, a
   `"${VAR:-id}"` expansion, a `$(...)` or backtick body, the argument of such a runner (not after `echo`, `printf`, `grep`,
   `rg`; `awk` and `sed -e` do run their strings), or the command has a shell word outside quotes (then nothing is blanked; a shell word inside message text does not count).
   A false denial needs an archived agent's id in a command that mentions `paseo send` outside quotes, or one shell word
   (`bash x.sh`) anywhere outside quotes, which un-blanks every string in the command (accepted: the denial says how to get out). The denial then says the hook could not parse the form (and names the successor when there is one), not `Re-send to`.
   Known limits of the backstop (adversary r5, ls-04 r1, accepted): an id right after a `/` is skipped, so a target derived from a path (`p=agent-reports/<id>; paseo send "${p##*/}" hi`, `$(basename .../<id>)`) is not judged (bookkeeping, accepted: the report-path false denial is the commoner case); only **full** ids are judged, so a prefix or a name inside
   such a form is not (write the full id); the cap of 5 follows text order, so five other ids written before a hidden send can
   push it out; `ADE_ALLOW_ARCHIVED_SEND=<id>` anywhere in the text is honoured for that id; a command that merely *talks
   about* `paseo send` unquoted (`rg paseo send`) with an archived agent's id in it is denied; a runner not on the list
   (`eval watch su fish script parallel ssh at tmux osascript`, `-c`/`-e`/`--command`/`--run`) that takes a quoted command string is not seen;
   a `case ... in a) ...` pattern inside a `$(...)` (zsh only) desynchronises the parser and can hide a send in it or glue a following `#`; a quoted runner word (`'eval' '...'`) is not recognised; a command text built for `eval` by `printf` (`eval "$(printf 'paseo send %s' A)"`, the format string is
   text after `printf`) and `source FILE` / `. FILE` of a file that holds a send are not seen (`sh FILE` is); an fd-numbered redirect before the agent (`2>x`) is skipped, but an agent prefix of one or two digits directly followed by a redirect word is taken for the fd (`paseo send 2 >x A` judges `A`, the shell sends to `2`), as is a quoted `'>'` for a redirect (the lexer drops the quotes; `paseo send '>' A hi` judges `hi`): both read the wrong word in the false-deny direction. A redirect after `--` is skipped like one before it (in the hook only: the shim reads a real argv, where `>` is a word). In an ANSI-C `$'...'` list of ids, `\n \t \r \v \f`, `\xHH`, `\uHHHH`, `\UHHHHHHHH`, `\cX` (`\cJ`) and octal escapes that make a blank (`\x0a`, `\012`) split the ids; any other escape leaves the string masked.
6. Upstream: Paseo itself should not un-archive on a message (getpaseo/paseo/issues/9684,
   getpaseo/paseo/discussions/11631).
7. **Server-side daemon guard (`plugins/ade-retired-guard`, 2026-12-01, `#1160`):** shell shims and Claude hooks cannot
   intercept direct MCP tool calls (`mcp__paseo__send_agent_prompt` via Pi `codemode`, verified root cause of the
   `73b8930b` resurrection). `plugins/ade-retired-guard` hooks `agent.open.before` and throws when
   `request.purpose === "interactive"` (`reason !== "create"`) and `ade.retired` is positive (`1`/`true`/`yes`),
   causing Paseo's `sendPreparedPromptToAgent` to roll back `archivedAt` before rethrowing. Read-only `purpose === "history"`
   opens stay allowed; operator escape hatches are clearing `ade.retired=0` or setting `ADE_ALLOW_RETIRED_OPEN=<exact-uuid>`.
   `bin/ade-archive-retired` (scheduled via `bin/ade-pin-sweep`) remains as the belt-and-suspenders re-archiver.

Tests: `tests/test_archived_send_guard.py` (decision table, parser, hook end to end against a fake `paseo`),
`tests/test_ade_paseo_guard.py` (the shim and helper end to end, including a Python `subprocess.run(["paseo", "send", ...])`
with the shim directory first on PATH, the `BASH_ENV` case (kept on purpose, with the documented result), two shim copies on one PATH,
the re-entry cap, option placement, the recursion probe, fail-open and both overrides), `tests/test_ade_send_guard_host_report.py`
(verified host/`server_id` reporting across local, `--server`, `--host`, fleet/transfer redirects, `guard_registered`/`send_registered`,
and `ade-paseo-guard` `queued` sends), and `tests/test_ade_revive.py`
(`bin/ade-revive` end to end with explicit `--paseo` / `ADE_REVIVE_PASEO` injection: UUID validation, idempotent `already_live`,
replaced/handed-off/acknowledged/archived-successor/cyclic/enrolled refusals even with `--allow-any` and env overrides,
owner-proven and operator-authorized revives, audit logging without message text, `--dry-run`, live-proof polling, timeout,
and reload/send failure handling). The 2026-11-21 own-worker tests
(each fails with its branch reverted): the label proof, a predecessor's label, a parent chain and its hop cap, every fail-closed
case above, the log lines, the hook's reading of the sender (`test_the_hook_reads_the_sender_from_its_environment_never_from_the_command_text`:
a `PASEO_AGENT_ID=<owner>` written in the command is denied for a stranger's or an absent sender), that ownership never opens a
replaced agent, and the sender-role cases (a handed-off, handing-off or archived sender is refused, the live successor resumes, an
unreadable ledger refuses) and the canary.

One decision reads each agent's `paseo agent inspect` once (memoised inside `decide`, sr-43 e).
