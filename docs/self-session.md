# Native self-compaction and acknowledged self-handoff

2026-11-12. Explicit agent-invoked operations restore the functionality requested
in the slim-down audit. These are same-host operations against an already
running local Paseo daemon. They do not deploy tools, install plugins, restart
a daemon, transfer files between computers or decide
unattended crash recovery. Handoffs evaluate the best available eligible successor
provider/model/reasoning effort for the remaining work profile via `--work-profile`
/ `--auto-route` (Section I; explicit operator-authorized overrides pass
`--provider PROVIDER/MODEL`, Section C). Tests use fake native commands; live acceptance remains
unverified. Ordinary successors use positively supported unattended modes.
Modeless providers (such as Go, and cross-provider handoffs into Pi) expose no
verified unattended mode and remain blocked for ordinary unattended succession:
standing roles on modeful providers run with a positively catalogued unattended
mode (Codex `full-access`, Claude `bypassPermissions`, Antigravity `full-access`).
**Same-provider Pi -> Pi exception (operator ruling 2026-11-29, relayed via Dann 8 /
`adc10229` on #1066: *"Pi is the most important to be able to handoff as the
majority of tokens are expended via it"*):** ordinary (non-restrictive) same-provider
`pi -> pi` handoffs (plain `handoff`, `--provider pi/<pool>/<model>`, cross-agent
`--predecessor <pi>`, and scarce-pool `auto_route_scarce` Pi -> Pi) are allowed when
no `--mode` is requested and both predecessor `AvailableModes == []` and the live
`paseo provider ls` Pi row report modeless Pi (`[]` or empty/placeholder labels);
the helper omits `--mode` on launch and fails closed at plan, accept, and finish if
Pi exposes selectable modes or if an explicit `--mode` is requested. Cross-provider
`X -> pi` handoffs remain refused outside `--route-kind` / `appoint`.
Explicit operator-requested restrictions remain restrictions.

## A. Prepare a durable checkpoint

Write a nonsecret UTF-8 briefing with the task/authority, completed work,
remaining action, exact repository/worktree, dirty and untracked work, outstanding
jobs/permissions, claims and coordination responsibilities. Do not include keys,
login tokens or credential-store contents. Pass that file explicitly; ADE does
not harvest transcripts or credentials. The helper preserves a copy and SHA256
in a private state directory, plus repository HEAD for handoff. A session whose
cwd is in no git repository (for example `~`) records `head: null` and its ack must
attest `head: null`. That needs git's "not a git repository (or any ...)" discovery
failure (exit 128) and no `.git` entry of any kind in the real cwd or any ancestor; any
other `git rev-parse HEAD` failure (timeout, unborn HEAD, broken linked worktree or
gitfile, unreadable `.git`, repository across a mount point, Apple git's
`not a git repository: (null)`) still refuses (2026-11-13). Original worktree
files remain in place; archiving an agent is never workspace deletion.

For outstanding workers, record the absolute `.done` paths and an explicit
timeout for the successor's background waits, for example
`bin/wait-file --timeout 7000 /ABS/worker-report.md.done`.
For enrolled leads, include the role and follow the
[pull and ack instructions](nats-coordination.md#pull-and-acknowledge-reports-as-the-current-lead).

The executable requires the full `PASEO_AGENT_ID` supplied by Paseo. Handoff also
requires `PASEO_WORKSPACE_ID` in Paseo's `wks_` plus 16 lowercase hexadecimal
digit format (verified against `paseo workspace ls --json`, 2026-11-12). Agent
IDs retain UUID validation. An unrelated shell or a cross-host invocation is
unsupported. **Non-Paseo / Herdr exception (operator ruling 2026-11-25, Carried #122):**
when `PASEO_AGENT_ID` is unset or blank, `ade-self-session` refuses with a local-handoff
hint. Write the Tier 1/Tier 2 handoff locally (`/self-handoff` Steps 0–7), then either
run `bin/ade-herdr-handoff` when genuinely inside a Herdr pane (Section H below) or let
the operator run `/new` then `/baton <exact Tier 1 pointer>` (or `/baton`) manually when
ready. `--paseo-home DIR` pins
the local daemon home for every command; use the same home/state directory for
every step. The default state directory is `~/.local/state/djbclark-ade/self-session`.

## B. Self-compact

```
bin/ade-self-session compact --checkpoint /absolute/path/brief.md --request-id task-compact-1
```

This preserves the checkpoint and an intent before native
`paseo agent send ID --no-wait --behavior steer -- /compact`. End the current
turn so Paseo can process a queued self-message. Claude, Codex and Pi have
source-backed native compact commands; other providers are refused. A repeated
request ID returns its existing receipt and never resends, including after an
unknown timeout. Use a new ID only for a deliberately new request.

**`requested` is not completed compaction.** Output always has
`completion_confirmed: false`. Neither queued/sent/completed message receipts nor
agent idle prove successful compaction. The current CLI exposes no per-request
compaction result/correlation ID. Inspect the native provider timeline and
report observed results separately; do not blindly retry an ambiguous request.
Pi can emit a completed compaction marker on an error path, so that marker alone
is insufficient. A future exact completion mechanism requires a supported
correlated native API; no success is fabricated here.

## C. Self-handoff to a new session

This is the default whole-session handoff (operator, 2026-11-12). The agent
performs it itself, including successor launch; no operator typing is required.
Finish other writes/background jobs and prepare the briefing, then:

```
bin/ade-self-session handoff --checkpoint /absolute/path/brief.md --quiesced [--predecessor AGENT_ID] [--provider PROVIDER/MODEL | --work-profile PROFILE | --auto-route] [--scope-profile PROFILE] [--allow-scarce-pool] [--thinking LEVEL] [--title TEXT] [--role ROLE] [--goal TEXT] [--reason TEXT] [--worktree PATH ...] [--window-exception ID]
```

`--quiesced` attests that other jobs/writes are finished. A running predecessor
can request the handoff, then end its turn; it must stop scheduling project
writes. The helper preserves the checkpoint and creation intent before launching
one top-level successor in the explicit existing workspace. It scrubs ambient
caller-agent/workspace variables, labels the successor with a unique token,
keeps the exact provider/model by default and passes a positively catalogued unattended
mode (or omits `--mode` on same-provider modeless `pi -> pi` handoffs under the
2026-11-29 operator ruling above). It never silently falls back to Always Ask. Other
unsupported modeless/control providers (and cross-provider `X -> pi` handoffs) are
blocked rather than assigned an invented mode. An explicit
`--mode plan|read-only|dontAsk` is retained only when the actual catalog supports
it; this is for operator-requested restrictive work, not the ordinary default.

An explicit `--provider PROVIDER/MODEL` is checked against the live Paseo
provider and model catalogs before any creation attempt. Use the exact model ID
shown by `paseo provider models PROVIDER --json`, including the Pi namespace.
A configured model alias still requires its concrete ID to appear in the catalog.

**Cross-agent / supervisor re-handoff (`--predecessor AGENT_ID`, 2026-11-26, Carried 70/103).**
When a stuck agent (for example a Pi agent in `Status: error` on an exhausted pool)
cannot run `handoff` itself, a supervisor or lead may pass `--predecessor AGENT_ID`
to re-hand that target agent instead of the caller. The transaction record stores
`predecessor` (the target agent), `requested_by` (the calling actor) and
`cross_agent: true` (always `false` on an ordinary self-handoff). Cross-agent
handoffs accept a target predecessor in `idle`, `running`, or `error` status (still
requiring `Archived: false` and `PendingPermissions: []`), never inherit the
caller's `PASEO_WORKSPACE_ID` (resolving the target's own workspace from its
inspect snapshot or `<paseo-home>/agents/*/<predecessor>.json`, else creating a
`new-local` workspace), and authorize the recorded `requested_by` actor (in
addition to `predecessor`, never `successor`) to run `reconcile`, `verify-turn`,
and `retry`. The successor still performs `accept` and `finish` itself; no agent
is archived directly by `handoff` or `bin/ade-supervisor-rehandoff`.

**Cross-provider override (`--provider PROVIDER/MODEL`, 2026-11-23).** When the
operator authorizes a handoff to a different provider or model (for example
Claude Opus to Antigravity Gemini 4 Neon: `--provider antigravity/gemini-4-neon`),
pass `--provider PROVIDER/MODEL` instead of falling back to manual C1 so the
transaction record, `ade_send_guard` redirect, claim rebind, `supervisor/lead`
repoint and `RETIRED` rename all run automatically. Validation runs before any
native call: `--provider` splits on the first `/` into a lowercase concrete
`provider` and non-empty concrete `model` (no whitespace, control characters,
wildcards, leading hyphens or `default` model; non-Pi providers remain single-segment,
while `pi` accepts 1–4 `/`-separated model segments up to 256 characters such as
`pi/opencode-go-t-e/deepseek-v4.1-flash` and `pi/clinepass/cline-pass/deepseek-v4.1-flash`,
#1066), is mutually exclusive with `--route-kind`, and rejects retired providers
case-insensitively (`paseo_yolo.RETIRED_PROVIDERS`). Mode planning
evaluates the **target** provider's own `paseo provider ls --json` entry via
`paseo_yolo.plan_launch_config` (never the predecessor's `AvailableModes`):
structured mode lists validate all entries (unique non-empty `id` strings) and
check exact membership before launch (including restrictive `--mode` requests),
empty/placeholder/modeless catalogs (`""`, `"-"`, `","`, `[]`; e.g. `go`, or
cross-provider `X -> pi`) stay fail-closed (they remain on `--route-kind` /
`appoint`), while same-provider `pi -> pi` with no `--mode` and modeless
predecessor + catalog uses the `modeless-pi` (`source-modeless`) plan and verifies
`AvailableModes == []` at accept and finish; live
`provider ls` entries that expose non-placeholder display labels only admit
providers in `paseo_yolo.YOLO_MODE_BY_PROVIDER` (`claude`, `claude-mit`, `codex`,
`antigravity`, `copilot`) with exact native `AvailableModes` + `Mode` readback
verified by `accept` and `finish`. A duplicate `handoff` call with a different `--provider` is refused
(unless replacing a terminal `creation-refused` record after confirming no
labelled agent exists). When `--provider` overrides the predecessor's provider or
model, the record stays `schema_version: 1` and adds `predecessor_provider`,
`predecessor_model`, and `cross_provider: true` (when the provider changes).
Explicit `--provider` still honors the operator-directed target even if its pool
is scarce (logging a stderr warning only, never silently blocking).
`compact` has no `--provider` or `--allow-scarce-pool` option.

**Quota-floor guard (2026-11-23).** On an ordinary same-provider `handoff`
(neither `--route-kind` nor `--provider` passed), `ade-self-session` checks the
predecessor pool's headroom against the router floors (`route_agent`: default
15% `min_headroom`, service `reserve_floor`, `plenty_min`, `estimate_floor`, and
Claude's Fable sublimit when running a Fable model) before cloning the
predecessor's provider/model. If `aiuse` / the quota snapshot is missing or
unreadable, or the pool has no reading, the check fails safe and keeps the
predecessor's provider/model. When the predecessor's pool is under its router
floor (or exhausted):

- Unless `--allow-scarce-pool` is passed, `handoff` asks `route_agent.py plan`
  (`judgment`, then `code`, excluding the scarce pool) for an eligible alternative
  verified through `mode_plan` (an unattended-mode-capable provider, or another
  modeless Pi pool when the predecessor itself is a modeless Pi session under the
  2026-11-29 ruling). When found,
  it auto-routes the successor there, logs the reroute to stderr, sets
  `predecessor_provider` / `predecessor_model` / `cross_provider` (when the
  provider changes), and records `quota_reroute` (`source_pool`,
  `source_remaining_pct`, `floor_pct`, `routed_to`, `target_service`,
  `route_kind`, plus `target_remaining_pct` / `window` when present) in the
  transaction record.
- If no eligible unattended alternative pool is available (or the router plan is
  stale/unavailable), `handoff` refuses cleanly (exit 1, no transaction written,
  no agent created) explaining the scarce headroom vs floor and suggesting
  `--provider PROVIDER/MODEL` or `--allow-scarce-pool` — it never silently
  clones onto a scarce pool.
- Passing `--allow-scarce-pool` explicitly opts into cloning the predecessor's
  scarce pool (logged to stderr and recorded as `allow_scarce_pool: true`).

The successor's thinking level is set with `--thinking LEVEL` (an identifier such
as `high`, passed to `agent run --thinking`; a malformed value is refused before
any native call). Without it the successor inherits the predecessor's own level
when `agent inspect` reports an explicit one; an unknown, `auto`, `default` or
unusable source level launches with no flag, as before (2026-11-14: a `high` lead
had been handed off to an `auto` successor). On a cross-provider handoff, the
same inheritance rule applies (`high` transfers cleanly between Claude and
Antigravity; if the predecessor's level is unsupported by the target model,
Paseo rejects it pre-create with `INVALID_THINKING_OPTION` -> `creation-refused`,
which replays cleanly once `--thinking` is passed). The level is recorded in the
transaction record as `thinking` and checked strictly against live `Thinking` readback
at `accept` when concrete and reported (at `finish`, after `accept` succeeded, a valid same-provider
model/thinking switch is allowed and audited in `post_accept_model_change`); a duplicate call with a
different explicit level is refused, never replayed. `compact` has no such option.

### C-id. The successor keeps the predecessor's title and chain labels (st-01, 2026-11-14)

A successor used to be titled by its bootstrap prompt ("Self-handoff TOKEN: ...") and carried only `ade.handoff`, so
`paseo ls` could not say which agent leads a chain (twice on 2026-11-14 the cfengine-all lead lost the tendcf lead).
Now `handoff` passes `agent run --title=TITLE` (Paseo keeps an explicit title through the first prompt; only an
untitled agent gets the prompt-derived one) and these labels:

- `ade.predecessor=<predecessor id>`, always.
- `ade.chain=<first lead's id>`: the predecessor's own `ade.chain` from its handoff record, else the predecessor.
  `paseo agent ls -g --label ade.chain=ID` lists every live member of a chain: its current lead.
- `ade.role=<role>`, when known: `--role ROLE` (letters, digits, `_ . -`) or the predecessor's record.

Title: `--title TEXT`; else the predecessor's live name (`agent inspect` `Name`), unless it is still a bootstrap
`Self-handoff ...` title; else the title its own handoff record carried; else `Lead ROLE` (or `Lead (self-handoff
successor)` with no role). A generated title never holds an agent id: `agent archive SHORTID` falls back to a partial
title match when the id is missing from the listing (paseo#9668), and an id prefix in a lead's title would let it pick
the live lead (the one id-bearing title is the archived predecessor's `RETIRED ...` name, C0b).
**Paseo's CLI cannot read one agent's labels back** (`agent inspect` shows the name and parent only, `agent ls` rows
carry no labels; `agent ls --label K=V` only filters), so labels travel in our records (reading the daemon's agent
files, as `peer_trust_gate` does, is a possible later route): a chain's first handoff after this change names its role with `--role`, and
every later one inherits it. A lead whose name is already a bootstrap title is renamed with `--title` once.

The choice is recorded in the transaction record as `identity`: `title`, `title_source` (`requested`,
`predecessor-name`, `chain-record`, `derived`), `labels`, `role_source`, and `checks` per stage (`create`, `accept`,
`finish`: `requested`, `ok`, `repaired`, `failed`). `accept` and `finish` (both run in the successor) read the name
back with `agent inspect` and the labels with one `agent ls -a -g --label K=V ...` (Paseo ANDs the filters; one
listing per label only when one is missing), then repair a difference with one
`agent update ID --name=TITLE --label K=V` (labels merge; nothing is removed). A Paseo refusal is not fatal: it is kept as
`identity.error` (`stage` and a bounded `native_error`), the handoff proceeds, and a later successful check moves it to
`identity.resolved_error`. The schema stays 1: `identity` is additive, and a record without it (made before st-01) is
never touched by the readback. A record's labels are re-validated (only `ade.chain`, `ade.predecessor`, `ade.role`,
each a UUID or role identifier) before any argv, and a malformed or forged `identity` is recorded as an error, never
sent. `ade.kind` (the peer-trust marker) is **not** carried: a successor of an `ade.kind=external-review` agent starts
unmarked, as before. A duplicate `handoff` with a different `--title` or `--role` is refused, like a different mode.
Predecessor and successor share a title from creation until `finish` archives the predecessor.
`finish` archives by exact id and refuses when the predecessor is missing from the listing (paseo#9668), so the
shared title cannot steer the archive.

For a NATS-enrolled role, `finish` then fills missing producer assignments for
live workers of the successor and its verified predecessors. The handoff
record's `coord_worker_rebind` field reports bindings, skips, and warnings.
Rerunning `finish` retries the repair under the current role authority.
See [NATS coordination](nats-coordination.md#json-driver-and-completion).

Creation is not acceptance. The successor reads the preserved checkpoint and
transaction, writes its own nonsecret acknowledgement JSON, then runs:

```
bin/ade-self-session accept --record /absolute/state/handoff-PREDECESSOR_UUID.json --ack-file /absolute/state/ack.json
```

The acknowledgement must contain exactly matching `token`,
`checkpoint_sha256`, `head` (the recorded sha, a proven fast-forward descendant sha observed at accept time, or JSON `null` when the cwd is not a git
repository; the key must be present) and a nonempty `next_action`. Note (issue #1105):
`ack.next_action` is the **successor's** own planned next action, **not** the predecessor's
motive for handing off; the predecessor's motive is recorded separately as the top-level
`reason` string on records written by `handoff` (`--reason TEXT`, present as `""` when omitted,
and preserved across `retry` and `creation-refused` replacement; older or `link --operator-attested`
records may omit the key, so readers must use `.get('reason', '')`). Since 2026-11-30
(`ADE-DEAD-HANDOFF-RECORD`), `accept` validates repository HEAD via `head_drift` (the same
`git merge-base --is-ancestor` fast-forward rule `finish` uses): commits landing on a shared
branch between `handoff` and `accept` no longer break acknowledgement; `record['head']` stays
immutable while `accepted_head` records the HEAD observed at the *first* `accept` (sticky across
repeated `accept` calls) and `head_advanced` records the latest fast-forward range and commits,
and rewinds, rebases, git errors, or a cwd that became or stopped being a repository still fail
closed. Likewise, when an unacknowledged (`ack: null`) `awaiting-ack` successor is archived
(`Archived: true`) or missing (`outcome == "refused"` with exact code `AGENT_NOT_FOUND`,
corroborated by `agent ls --label ade.handoff=TOKEN` returning no agent), `reconcile` marks the
record `status: "successor-archived"` (recording
`abandoned_successor`, restoring any `HANDING OFF ...` title banner on the predecessor, and best-effort
renaming the unacknowledged successor tab to `ABANDONED <name> (never accepted)` in Paseo when it still
exists — avoiding double-prefixing and preserving `Archived: true` if already archived; #1118), and a
subsequent `handoff` cleanly replaces a `successor-archived` or `retry-ready` record (likewise best-effort
renaming any still-existing unacknowledged successor tab to `ABANDONED <name> (never accepted)`, preserving
history under `abandoned_attempts` / `attempts` and inheriting role/title/worktrees/goal/reason) so the
predecessor can launch a fresh successor without manual state surgery (keeping `handoff` on an unreconciled
`awaiting-ack` record strictly idempotent with zero Paseo probes). **Retire last:**
neither the successor nor the predecessor may be archived before `accept` (and any required role
registration) succeed; if `accept` fails, stay live and report so the predecessor can reconcile.
A cwd that became or
stopped being a repository since handoff fails accept and finish (2026-11-13). The receipt binds it
to the successor's actual `PASEO_AGENT_ID`. The helper verifies the checkpoint
bytes, repository HEAD and live successor identity/provider/model/cwd, no parent,
no pending permissions, and effective native mode/catalog readback. The model check
accepts an exact match or, since 2026-11-29, a record model that is a configured
`[model_tiers.model.*] alias` of the same vendor (exact, unique, file-loaded config only;
anything else fails closed) whose concrete id equals the readback: Paseo resolves an
alias such as `opus` to `claude-opus-5-5` at launch. The gate re-resolves from the
current config at verify time; the record's informational `resolved_model` (written at
handoff when the launch model is an alias) is never read by it. If Claude moves an alias
before `config/ade.toml` follows, `accept` blocks until the config catches up. Once `accept`
(and any required first-turn verification) has succeeded, `finish` keeps all identity, provider,
cwd, parent, permission, health, and unattended-mode checks strict, while allowing a live
same-provider switch to another valid concrete model or thinking level and recording it under
`post_accept_model_change` without mutating the original `model`/`thinking` fields (2026-12-07). It does not
claim to prove semantic comprehension: the trusted successor explicitly attests
that it read and accepts the briefing and scope.

#### Record an operator-approved route change before acceptance

If the operator changes the successor's model in Paseo before its initial
acknowledgement, run this from a Paseo session on the successor's daemon home:

```sh
bin/ade-self-session reroute --record /absolute/state/handoff-PREDECESSOR_UUID.json \
  --model PROVIDER/MODEL --operator-attested "Operator approved the observed route"
```

Use the Paseo provider ID followed by the exact model ID shown by inspect.
For Pi, the model ID can itself contain slashes. The Paseo provider must match
the original record. If the operator also changed the thinking level, include
`--thinking LEVEL` with the exact live value. The attestation must contain
nonblank printable text and is limited to 1024 characters. When the record requires judgment
effort, set the successor to an eligible thinking level such as `high` in Paseo
first, and pass that level with `--thinking` if it changed. The verified modeless
Pi exemption also applies here.

The successor, predecessor, or recorded cross-agent requester can update the
locked record while the successor awaits its initial acknowledgement. Each change
appends the previous and current routes and thinking levels, attestation, UTC time,
and invoking agent ID to `route_changes`. The command requires a model or thinking
change and accepts at most eight entries within the record's 256 KiB read limit.

The successor then runs the regular `accept`. Route approval supersedes the
automatic route evidence. `check-scope` reports `scope-unverified` for further work
until a new handoff verifies its scope. For routed retries, the previous pool is
excluded and the replacement pool comes from the router's model-to-pool mapping.
If that mapping is unavailable, automatic retry stops until a route can be verified.

#### Finish the handoff

The successor runs this once after `accept`; it does the waiting itself (2026-11-14, fw-01):

```
bin/ade-self-session finish --record /absolute/state/handoff-PREDECESSOR_UUID.json [--stable S] [--wait-timeout S] [--poll S]
```

The final progress line and the JSON `successor_location` report the local computer name,
Paseo workspace name and ID, window name, and tab name. `finish` reads the exact successor
from the running Paseo daemon, then resolves its workspace from the live registry. Paseo exposes
the window as the workspace, so the names can be identical. If a required field cannot be
verified, the location reads `unverified`. Re-run `finish` to refresh it without repeating the archive.

**Successor workspace discovery (2026-12-18, #1457 / #1582 / #1588).** `finish` pins the verified
successor's active workspace only when `record['repo_lead']` proves this successor is the recorded
repo lead, the live agent listing confirms no independent top-level peers (`shared-window`), and the
daemon provides pin state. Non-lead successors and shared windows skip both pinning and subtitling
(`reason: "not-repo-lead"` or `"shared-window"`). It keeps an existing pin in place and verifies a
new pin from the daemon's response for the exact workspace ID. A repeated `finish` keeps the original
target and retries only while pin confirmation is missing; after a verified pin, a manual unpin stays
in effect (`status: "unpinned"`). When the original window cannot be read back or the successor moves,
the record keeps the last verified pin (`last_verified_pinned_at`) as history without reporting a
current pin.

For an already standardized bare `LEAD <repo>` window, `finish` may append a current-work subtitle
`LEAD <repo> (<work>)` when the same repo-lead and solo-window checks pass, the live tab title matches
`identity.title` and supplies a usable topic, and the daemon descriptor reports `titleSource: "automation"`.
Before calling `paseo workspace rename`, `finish` acquires `ade-worker-run`'s locks in `rename-lead`'s
exact order (`$ADE_WORKER_RUN_STATE/<successor>.lock`, then `_global.lock`, with a short bounded wait
so contention stays advisory) and performs a fresh check-then-act `paseo workspace ls` read under that
lock to re-verify exact `LEAD <repo>` name and `titleSource: "automation"`. This serializes against
`ade-worker-run rename-lead` and `ade-tidy`, but remains a check-then-act guard rather than an unproven
atomic daemon refusal (a concurrent operator UI rename outside the lock remains a narrow race). Whether
a live Paseo daemon preserves `titleSource: "automation"` or flips it to `"user"` after a CLI
`paseo workspace rename` (which would turn later `rename-lead` calls into no-ops) remains an unverified
host-side check. On a repeat `finish`, if the window still holds the previously verified subtitle name,
`finish` preserves `title: {"status": "verified", "name": "..."}` rather than overwriting it with
`not-generic-title` (and if the window is later renamed away or temporarily unreadable, `last_verified_name`
is preserved as history). Older daemons without `titleSource` provenance, custom/operator-titled windows,
non-lead successors, and shared windows keep their current names. The `successor_workspace_discovery`
record reports pin and subtitle outcomes; an unavailable pin, lock contention, or subtitle failure is
advisory and leaves retirement complete. `finish` re-reads the location after a subtitle request, then
reuses the live workspace/agent snapshot for `lead_window` before printing the final location line.

Once the predecessor is archived, `finish` rebinds every active, unexpired `ade_claims` claim the predecessor owned to the successor (cl-succ, 2026-11-15): same claim id, a `history` line `rebound from <predecessor> by self-handoff <token>`, ids saved as `rebound_claims` in the record (a failure as `claims_rebind_error`; it never fails `finish`, and a re-run retries it). The rebind is `ade_claims.py successor-of` (docs/git-guard.md) and is refused unless the record is `archived` and names this agent as successor. `finish` also records the predecessor's active claim ids just before it archives (`predecessor_claims`, merged on every look, never shrunk; `finish` also scans the claims' own `history` for a plugin rebind away from the predecessor, so an archive done by someone else before `finish` ran, or a re-run after `archive-unknown`, is covered too). A claim in that list that is not the successor's afterwards was rebound to another agent created in its workspace by the ade-claim plugin (operator ruling Q4) between the archive and `finish`: `finish` does not take it back from that live agent and does not hide it, it lists it as `claims_not_rebound` (id, owner) in the record and the progress output; resolve it with that owner (release + new). Released, merged, expired or deleted claims are normal endings and not listed. Never `release` and re-`new` a claim after a self-handoff.

**Multi-worktree / non-Git-parent claim ownership (`--worktree PATH`, 2026-11-29).** When a lead's cwd is a non-Git parent directory (`head: null`) managing multiple child git worktrees, pass repeatable `--worktree /abs/path` to `handoff` so ownership is audited before launching the successor: each path is canonicalized to its git worktree root via `ade_claims.find_workspace`, its HEAD and claim state (`owned-by-predecessor` or `unclaimed`) are recorded under `intended_worktrees`, any path with an active (unexpired) claim held by another owner (live or archived) **refuses** `handoff` fail-closed before creation, and `finish` re-checks each entry into `intended_worktrees_status` (`owned-by-successor`, `unclaimed`, or `conflict`; a reconciliation error is recorded separately as `intended_worktrees_error` without overwriting `claims_rebind_error`). Replacing a `creation-refused` record or running `retry` inherits the recorded `intended_worktrees` list and re-audits it. After `finish` confirms `status: archived`, distinguish three claim states: (1) `rebound_claims` non-empty — those claims are already yours (never `release` and re-`new`); (2) `claims_not_rebound` non-empty or an intended worktree in `conflict` — **STOP** and resolve with the listed owner before writing there; (3) `predecessor_claims` and `rebound_claims` both empty (or an intended worktree marked `unclaimed`, for example under a non-Git parent whose child worktrees had no prior registry entries) — this is **unclaimed, not a conflict** and does not require operator intervention: verify worktree paths, checkpoint SHAs, `ade_claims.py list`, and live peers, register exclusive claims via `ade_claims.py new`, and confirm by registry readback (stopping on any active unexpired claim held by another owner, live or archived).

**Per-session context-window exception (`--window-exception ID`, 2026-12-05, issue #1301 part 2).** A Claude successor can start with a window above the 300000 default only through an exception the operator approved in a sudo-ask Allow dialog (`bin/ade-window-exception request`, then `approve`; [docs/context-hygiene.md](context-hygiene.md) section 2a). `handoff` refuses fail-closed, before creating anything, unless the id is approved, unexpired, unused (a `reserved` one counts as used: the single use is taken under the ledger lock before the launch and a failed launch needs a new request) and bound to the handing-off agent and the successor provider is Claude. It then adds `--env CLAUDE_CODE_AUTO_COMPACT_WINDOW=<window> --label ade.window_exception=ID` to `paseo agent run`, records `window_exception` on the handoff record, names the exception in the successor prompt and marks it consumed in the ledger (`~/.local/state/djbclark-ade/window-exceptions/ledger.jsonl`) once the successor exists (a ledger write failure is a warning in the record, never an undo of the handoff; `reconcile` of an ambiguous creation consumes the reserved exception for the recovered successor and retries a failed consume). A repeat of the same `handoff` command returns the existing record (the exception is checked only once a new launch is certain), and one whose existing record did not use that id is refused.

**Pre-archive transcript capture (`transcript_capture`, 2026-11-29).** `finish` runs `ade_transcript_capture.capture_agent` as a **best-effort** step before archiving (and again on an archived re-run if an earlier capture failed or was missed). Capture is **never a retirement blocker**: if `transcript_capture.status == "error"`, `finish` still completes retirement (`status: "archived"`), records `recoverable: true` and the exact `recovery` command (including `PASEO_HOME=...` and `--store-dir ...` when non-default), and emits a non-fatal stderr warning. Capture is recoverable separately after archive because Paseo's `/ws` `fetch_agent_timeline_request` loads archived agents via `ensureAgentLoaded(..., { purpose: "history" })`, and `PaseoClient.get_agent_activity` automatically falls back from `/mcp/agents` HTTP 401 to authenticated `/ws` when `daemon.auth.password` is enabled and only `<PASEO_HOME>/local-credential` is available (reporting projected row count as `updateCount` to match MCP's unit in unlimited mode; in explicit `limit` mode the WS header reads `Showing N recent activities (limited to L)` and `updateCount` reports the shown count `<= L`, whereas MCP reports total rows).

`finish` samples `agent inspect` of the predecessor every `--poll` seconds (default 5) and archives only after
it has been `idle` with `PendingPermissions == []` in every sample for `--stable` seconds (default 45; any busy
sample restarts the window), all inside one overall `--wait-timeout` (default 1500 s = 25 min). A predecessor whose
`Status` is `error` (out of quota, a crashed provider) is archived at once, without the stable-idle window and
whatever its `PendingPermissions` (operator ruling 2026-11-21: "We should always close out errored (out of quota)
tabs after successfully taking a handoff from them; we do not need to wait for them to be in idle state."); the
successor's acknowledgement is still required first, and if a message wakes it before the archive call Paseo answers
`AGENT_RUNNING` and `finish` goes back to the stable-idle wait. One idle sample
is never enough: peer messages wake a handed-off lead, and a single sample was stale by the time `agent archive`
ran (2026-11-14 21:02Z: Paseo answered `AGENT_RUNNING`, `finish` failed with `archive-unknown`). The wait is
read-only: it never forces, never archives a workspace and never sends the predecessor anything, and it holds the
transaction lock, so a second `finish` on the same record answers "transaction busy". A progress line goes to
stderr when the observed state changes. `--stable 0 --wait-timeout 0` means no waiting: one sample, at most one
archive attempt, then a `PREDECESSOR_NOT_IDLE` refusal (not today's silent single check: it also records
`native_error`). Arguments must be finite, `--poll` between 0.5 s and 1 h, `--wait-timeout` at most 24 h, and `--stable` below
`--wait-timeout` (or both 0); anything else is refused before any native call. A native failure during the wait or a
re-check (a daemon restart, an `inspect` or `ls -g` timeout) ends it and is recorded as `native_error` with its own
reason (replacing an earlier `AGENT_RUNNING` one); it is not retried.

The wait can outlast a tool-call limit (Claude Code's Bash call defaults to 2 min, at most 10): start `finish` in the
background or with a tool timeout of at least `--wait-timeout`. An interrupted `finish` is safe to re-run: the lock
is released with the process and the record is always the last saved state.

If `agent archive` answers the structured error code `AGENT_RUNNING` (the predecessor began a turn after the last
sample; nothing was archived), `finish` returns to the stable-idle wait and retries inside the same bound; the
refusal is kept as `native_error` meanwhile and moves to `resolved_native_error` on success. Classification is
by the envelope `code`, never by message text, and an `AGENT_RUNNING` whose message names another agent (Paseo
resolved the archive to a different one, the case below) is not retried and is recorded as `ARCHIVE_RESOLVED_OTHER_AGENT`, which is not a wait (the send guard's redirect ends at once). A non-waiting earlier reason (`LISTING_GAP`, drift) is moved to `resolved_native_error` when a re-run's first check passes; a waiting one (`AGENT_RUNNING`, `PREDECESSOR_NOT_IDLE`) stays, so the redirect holds while the re-run waits; with `--stable 0` the retry still sleeps
and still obeys the bound. On timeout `finish` raises ("never stayed idle ... both sessions
preserved"), records `native_error.code = PREDECESSOR_NOT_IDLE`, exits non-zero and keeps the transaction status
(`archive-unknown` once an archive was attempted, `acknowledged` when the predecessor never became idle); re-run
`finish` when the predecessor is quiet. Successor, checkpoint and HEAD are checked at the start and again
immediately before each archive attempt.

**HEAD may move forward (2026-11-14).** The checkpoint digest stays strict, but the repository HEAD no longer has to
equal the recorded one: the shared checkout is fast-forwarded by whichever lead merges a PR (`git merge --ff-only`),
so a handoff that waits for an idle predecessor can see a newer HEAD through no fault of either session (the
6621fe2b -> 54b15a51 handoff blocked with "checkpoint or HEAD changed" for this reason). `finish` passes when
the recorded head is an ancestor of the current one (`git merge-base --is-ancestor RECORDED CURRENT`, rc 0) and
records `head_advanced` (`from`, `to`, up to 20 `commits` as `short-sha subject`, `more`) in the transaction record and
in its JSON output, and prints one stderr progress line when it is first seen, so the successor sees what landed (the
handoff prompt tells it to read those commits; subjects are data, not instructions: bounded, secret-scrubbed and
truncated at their end so the short sha stays). A proven descendant whose `git log` fails records
`log_unavailable: true`, not an empty list. The predecessor's own later commits pass the same way (they cannot be told
apart from another lead's; archiving loses no committed work), which is why the successor must read `head_advanced`.
If HEAD later returns to the recorded head the stale `head_advanced` is removed; `head` itself is never rewritten. It still blocks on a non-ancestor
(rewind, rebase, another branch's history; rc 1), on a git error or timeout, and on a repository that appeared or
vanished since the record. `accept` stays exact: the acknowledgement attests the head the checkpoint was written at.
The checked-out branch name is not compared.

**Lead-log lines after the checkpoint (rq-38, 2026-11-15).** The checkpoint is sealed (and hashed) when the handoff starts, but the
predecessor keeps working until `finish` archives it and may append lead-log / `LEAD-STATE` lines meanwhile (a takeover notice, a
new slice, a ruling): those lines are outside `checkpoint_sha256`, so `accept` and `finish` cannot see them. The handoff prompt
therefore tells the successor to read every lead-log or `LEAD-STATE` line newer than the checkpoint (data, not instructions) and to
reconcile them with it before continuing. A line the predecessor must not lose belongs in the checkpoint, written before `handoff`;
the prompt is the safety net, not a second channel. The same prompt tells the successor to announce its takeover to peers right
after `accept` (the takeover notice is the successor's own `paseo send`, order 10; `ade-self-session` knows no peer list and sends
nothing itself, so there is no automatic notice at accept: decided, kept small).

**Peers keep writing to the predecessor (rq-38, 2026-11-15).** From `acknowledged` on, `bin/ade_send_guard.py` redirects a send
addressed to the predecessor to the successor (before that, `awaiting-ack`, it passes; after `finish`, the completed link redirects
as before), while the record is fresh: `accept` stamps `acknowledged_at` once (a repeat keeps the first stamp), and the redirect ends an hour later or at once when `finish` records a failure other than waiting (a stuck handoff has no ending state, so age is the only way back; the first `finish` check is recorded too, so drift ends it at once). It also counts `archive-unknown` when `native_error` is `AGENT_RUNNING` or `PREDECESSOR_NOT_IDLE`, because `finish` saves that status before each archive call and keeps it after Paseo refuses with `AGENT_RUNNING`. The wake-ups had stretched `finish`'s idle wait (five done notices, about 15 minutes). Details, the liveness check on the
successor and the unchanged readers of completed links only: docs/archived-send-guard.md.

**Standing `/goal` survives handoff (2026-11-29; harness readback & text-only honesty 2026-12-01, #1150).** When a checkpoint carries a top YAML frontmatter `goal:` value (single-line
quoted/unquoted string or YAML block scalar `>`/`>-`/`|`/`|-`, up to 1000 chars — oversized goals are **refused rather than
silently truncated** — ANSI/bidi/control characters stripped) or the caller passes `--goal TEXT` to `ade-self-session handoff`,
the helper stores the verbatim string in `record['goal']` (with `record['goal_source']` set to `'requested'`, `'checkpoint'`,
or `'requested+checkpoint'`; if both `--goal` and frontmatter `goal:` are supplied and differ, `handoff` refuses rather than
silently overriding one source with the other), preserves it across `creation-refused` and `retry-ready` retries, refuses
idempotent replays with a conflicting `--goal`, and verifies successor harness carry by readback:

1. **Clarification on `#1099` (`c73a5487` / `GOAL-SURVIVES-HANDOFF` `7acd7a6`):** `#1099` verified **text carry** (`--goal` + checkpoint frontmatter + prompt quote) only, not harness `/goal` state. On Claude (`paseo` lacks `tryHandleOutOfBand` for Claude so self-sent `/goal` arrives wrapped as plain text), Antigravity (Paseo Build 8 `#11387` neutralizes slash commands in delivered agent messages), and Pi (`pi-goal` restores only from the current session branch and intentionally hides `get_goal` when no goal is active, `Michaelliv/pi-goal#2/#3`), a fresh successor cannot activate `/goal` from a prompt alone.
2. **Agreed Paseo-vs-ADE readback contract (`getpaseo/paseo#11604`, `Michaelliv/pi-goal#18`):** When Paseo advertises `initialGoal` capability on `provider ls --json` (or `ADE_PASEO_GOAL_FLAG=1`), `ade-self-session handoff` passes `--goal <objective>` at creation and reads back `agent.metadata["paseo.goal"]` (`{ objective, harness: "native" | "metadata_only", seededAt }`) via `paseo agent inspect --json` (refreshed at `accept`). It records machine-readable `record['goal_harness']` (`'native'` | `'metadata_only'` | `'text_only'`) and `record['goal_state']` (`'verified_active'` | `'unverified_text_only'` | `'mismatch'`).
3. **Honest launch prompt & Pi pacing defaults:** Only when Paseo natively seeds `/goal` does the launch prompt ask the successor to verify session `/goal` reads active; for `'text_only'` / `'metadata_only'` providers it explicitly states the goal is carried text-only in `record['goal']`, forbids self-sending `/goal` via `paseo send`, emits a visible handoff warning, and directs the successor to honor the verbatim text (and note if operator `/goal` re-creation is needed). Pi successors also receive default `PI_GOAL_MIN_INTERVAL_MS=30000`, `PI_GOAL_MAX_INTERVAL_MS=1800000`, and `PI_GOAL_MAX_IDLE_CONTINUATIONS=5` pacing env flags (`#1157`). `/baton` (`skills/baton/SKILL.md`) enforces verbatim goal continuity for manual and Herdr resumes.

For a handoff that carries a goal, acceptance requests Claude's native `/goal clear`
for the exact live predecessor before publishing the send redirect. A handoff
that requires first-turn verification waits for that proof. This applies to
unenrolled predecessors with no pending permissions. The record retains the
objective and reports `predecessor_goal_clear.status` as `requested` (delivery
accepted) or `unconfirmed`. A delivery receipt alone cannot confirm hook removal.
For an already acknowledged handoff or an unconfirmed request, clear the goal
in the predecessor's own tab if it is still looping.

Only the acknowledged successor may retire its predecessor. The helper rechecks
checkpoint/HEAD and mode drift, requires predecessor idle/no pending permissions,
archives **only that agent without `--force`**, then verifies archived readback.
Running/permission waits are blocked; neither session is forced to stop. An
archive timeout retains `archive-unknown`; retry first inspects native state and
does not rearchive an already archived predecessor. Continue project writes only
after verified retirement **and** reconciliation of the repository's exclusive
workspace claim/ownership. This helper does not grant or rewrite claims.

### C0. Why a native command failed (2026-11-14)

A failed native command raises with Paseo's own reason, not "outcome unknown". The helper
reads the `{"error": {"code", "message"}}` envelope from stderr (or stdout), and the error
and the transaction record carry `native_error`: `op` (subcommand words only, never a
prompt), `code`, `message`, `rc` and `stderr_tail` (at most 512 characters, control
characters scrubbed; token, secret, password, api/access/private-key, credential and cookie
values, `Authorization` schemes, quoted multi-word values, URL userinfo and bare
`ghp_`/`gho_`/`sk-`/`xox`/`AKIA` tokens redacted). "Outcome unknown"
stays only for a timeout (`TIMEOUT`), an OS error (`OSERROR`) and a nonzero exit whose
stdout and stderr both hold no Paseo error envelope (a JSON object with an `error` or
`code` key; any other JSON, such as a receipt or a log line, proves no refusal); those still
keep `rc` and the tail. Only the last 64 KiB of stderr is read. The envelope `code` is validated (a full match of `[A-Za-z0-9_.:-]{1,64}`, else `INVALID_CODE`; an empty or non-string code is recorded as none), never scrubbed, so `TOKEN_EXPIRED`, `host_offline` and `commander.excessArguments` are kept and a code with a space, control character, newline or more than 64 characters is not, nor is one that `bounded()` (the message scrub) would change (`valid_code`): a bare token (`ghp_...`, `sk-...`, `AKIA...`), a `keyword:value` or `cookie:value` secret such as `password:hunter2`, or any run of 16 or more letters and digits that holds a digit (catches prefix-less tokens such as lowercase hex or `sk_live_...`; real codes are words). Limit: a secret with no digit in such a run, or in a short run, is not detected (token detection is shape-based, like the message scrub); the scrub needs `:` or `=` before a bare value, so prose such as "Password required" survives. `agent send`
exit 5 stays a queued receipt. After a later success (`reconcile` to `awaiting-ack`,
`finish` to `archived`) the earlier reason moves to `resolved_native_error`.
`creation-unknown` and `archive-unknown` are diagnosable from the record file alone.

Creation outcome (`handoff`'s `agent run`; 2026-11-15, ss-49):

| Status | When | Reconcile? | Predecessor | CLI exit |
|---|---|---|---|---|
| `awaiting-ack` | Paseo returned an `agentId` | no | keeps working until `finish` | 0 |
| `creation-refused` | Paseo exited nonzero with no error code or returned a known pre-create code (`PRE_CREATE_REFUSAL_CODES`: `INVALID_OPTIONS`, `INVALID_LABEL`, `INVALID_ENV`, `MISSING_PROMPT`, `INVALID_THINKING_OPTION`, `INVALID_TIMEOUT`, `MISSING_PROVIDER`, `INVALID_PROVIDER`, `INVALID_MODEL`, `CONFLICTING_MODEL_OPTIONS`, `WORKSPACE_NOT_FOUND` (see the note below), `INVALID_OUTPUT_SCHEMA`), returned no agent id, and `agent ls --label ade.handoff=TOKEN` lists none: nothing was created | never (`reconcile` returns the record unchanged) | never replaced; keeps working | 3 |
| `creation-unknown` | anything less certain: timeout, `OSERROR`, any other explicit code (`AGENT_CREATE_FAILED`, `UNKNOWN_ERROR`, `DAEMON_*`, `INVALID_CODE`: Paseo also raises them after creating the agent, e.g. when the initial prompt fails), a labelled agent present or a failed label probe, a signal exit or a malformed success receipt | yes, read `native_error`, then `reconcile` | kept until the outcome is known | 1 |
| `successor-archived` | `reconcile` observed an unacknowledged (`ack: null`) `awaiting-ack` successor was `Archived: true` or missing (`AGENT_NOT_FOUND` corroborated by empty `ade.handoff=TOKEN` listing) | already reconciled (`reconcile` returns unchanged) | never replaced; keeps working (`HANDING OFF` title restored; still-present dead successor renamed `ABANDONED <name> (never accepted)` with `Archived: true` preserved); re-run `handoff` to supersede | 0 (`reconcile`), 1 (`status`) |

Paseo may print a line before a multiline error envelope. When parsing yields no
code, a positive exit status and an empty token lookup are both required for
immediate `creation-refused`.

`creation-refused` and `successor-archived` are terminal and count as dead everywhere: the send guard,
`ade_lead_succession`, and `handed_off_predecessor_guard` ignore them (reading only active/completed
handoff states), so neither redirects a peer message, forms a ledger link, or blocks the predecessor.
`appoint` refuses `successor-archived` with a specific message directing `handoff`. Fix the cause and run
`handoff` again: a `creation-refused` record is replaced by the new attempt (keeping `refused_before`)
only after `agent ls --label ade.handoff=OLDTOKEN` lists no agent, and a `successor-archived` record is
replaced by the new attempt (appending history under `abandoned_attempts` and inheriting role/title/
worktrees/goal/reason); a repeat `handoff` of any other status (`awaiting-ack`, `acknowledged`, etc.)
still returns the record unchanged with zero Paseo probes.

Workspace pre-check: `handoff` reads `paseo workspace ls --json` before saving the intent. A
failure there refuses with Paseo's reason and sends nothing. When the predecessor's
`PASEO_WORKSPACE_ID` is no longer listed (`workspace ls` omits background workspaces, so one of
those also reads as gone and gets a new local workspace; the 2026-11-14 `WORKSPACE_NOT_FOUND`), the
successor is a new lead in its own placement: the helper launches it with
`--new-workspace local` instead of `--workspace`, and records `workspace_placement:
new-local` (`existing` otherwise; `workspace` keeps the predecessor's id). The checks
`accept` and `finish` run do not compare workspaces. It is a decision, not a fallback to hide:
the record and this section say so.

Before `finish` calls `agent archive` it requires the exact predecessor id in `paseo ls -g
--json` (no `-a`: `-a` adds background workspaces, which `agent archive`'s own fetch does not
include, so only the plain listing is the one its resolver sees). Paseo's CLI resolves the id
client-side from that listing; an agent whose workspace was deleted (or is a background
workspace) is missing from it, and the CLI then falls back to a unique partial *title* match, which can
be the lead's live worker (`worker <slice> <lead id>`; [getpaseo/paseo#9668](https://github.com/getpaseo/paseo/issues/9668),
[docs/workspace-layout.md](workspace-layout.md)). When the id is absent `finish` refuses with a
`LISTING_GAP` `native_error`, archives nothing and points at the manual fallback (b) below.

Except for `AGENT_RUNNING` (above), `finish` archive failures are never retried and never forced. When the archive error
names an agent id that is not the predecessor's (prefix compare; 2026-11-14: `paseo agent
archive FULL_UUID` answered `AGENT_ALREADY_ARCHIVED` for `c9a97e5`, a different agent, while
`agent inspect` of the same id was right) the error reads "Paseo resolved archive to a
different agent ...; preserve, archive by exact id ... via the Paseo MCP archive_agent ...".
Paseo prints ids as their first 7 characters; the helper matches a 7-character or full-UUID
id, not any hex-looking word. A successful archive must also return the predecessor's own
`agentId`: another id raises "Paseo archived a different agent ...; unarchive it ..." with
`ARCHIVED_OTHER_AGENT` in the record (a receipt naming no agent: `ARCHIVE_RECEIPT_UNREADABLE`);
the status stays `archive-unknown` and nothing is retried.

#### Manual fallbacks

(a) Creation stayed `creation-unknown`: read `native_error` and run
`bin/ade-self-session reconcile --record RECORD`. A single verified agent carrying
the token becomes the recorded successor. An empty listing with no recorded
successor or acknowledgement closes the record as `creation-refused`. Fix the
cause and run `handoff` again, which rechecks the old token before creating.
An unreachable daemon, malformed listing or multiple matches leaves the outcome
unknown.

(b) Archive failed or stayed `archive-unknown`: archive the predecessor by exact full id
with the Paseo MCP `archive_agent` (never `--force`, never a workspace archive), verify
with `paseo agent inspect ID` (`Archived: true`), then re-run `bin/ade-self-session finish
--record RECORD`; it skips the archive call once the readback shows `Archived`.

### C0. The supervisor's lead file follows the successor (2026-11-21)
`bin/ade-supervisor-scan` notifies the lead named on the first line of `$ADE_SUPERVISOR_STATE_DIR/lead` (default
`~/.local/state/djbclark-ade/supervisor/lead`, docs/scheduling.md). Three lead takeovers on 2026-11-21 rewrote it by hand, so
`finish` now does it once the predecessor is archived (a re-run of an already-archived record retries it): when the file
exists, is a regular file and its first line is exactly the predecessor id, it is replaced atomically (temp file in the same
directory, `os.replace`, mode kept) with the successor id and a newline. The outcome is `supervisor_lead` in the record and in
`finish`'s JSON: `repointed`; `already-successor`; `unchanged-not-predecessor` (the file names another agent, for example another
chain's lead: never touched); `unchanged-not-regular` (a symlink or other non-file: never followed); `absent` (no file: none is
created); `error` (the reason in `supervisor_lead_error`; it never fails `finish`, the archive already happened, and a re-run
retries). Nothing is written unless the archive is confirmed. The state dir honours `ADE_SUPERVISOR_STATE_DIR` from the
`Service` env, then the process env (tests point it at a tmp dir).

**Legacy `com.djbclark.ade-net-resume` plist sync (2026-11-23).** New installs
can pass `--lead-file ~/.local/state/djbclark-ade/supervisor/lead` to
`bin/ade-net-resume` (see [net-resume.md](net-resume.md) and
[scheduling.md](scheduling.md)) so the job follows both `supervisor/lead`
updates and completed self-handoff chains with zero plist edits. For legacy
installs whose `~/Library/LaunchAgents/com.djbclark.ade-net-resume.plist`
(overridable via `ADE_NET_RESUME_PLIST`) still pins `--lead <UUID>`, `finish`
now also syncs the plist after the archive is confirmed (and retries on re-run):
only when the plist exists, is a regular file (never a symlink), parses via
`plistlib`, carries no `--lead-file` flag, and has a single `--lead` argument
naming the archived predecessor. It atomically rewrites only that UUID to the
successor (preserving file mode and every other key/argument verbatim, never
adding `--transition-below`) and reloads the job on macOS via
`launchctl bootout` + `launchctl bootstrap`. The outcome is recorded in
`net_resume_plist` (`repointed`, `already-successor`, `uses-lead-file`,
`unchanged-not-predecessor`, `unchanged-not-regular`, `absent`, or `error` with
`net_resume_plist_error`), never failing `finish`. `ade-supervisor-scan` also
follows a replaced lead through the send guard.

### C0b. Pre-archive disambiguation, retired rename, and lead window advice (2026-11-22; updated 2026-11-29)
The successor inherits the predecessor's name (C-id), so a chain's agents all read the same in the sidebar: on 2026-11-22
`fork-release-alerts` named three Paseo agents (`4c3521b9...` -> `4fd28378...` -> `96711956...`; handoff records
`identity.title_source = predecessor-name`), the operator could not find the live lead, and a retired one that he typed into
(Paseo un-archives on a message) looked exactly like it. On 2026-11-29, a blocked `finish` left live predecessor `df1acffc`
and live successor `9ec332b5` side by side with identical titles, allowing an operator approval to wake the predecessor tab.
Three steps now prevent that:

0. **Pre-archive disambiguation and woken-predecessor guard (2026-11-29).** Immediately after `handoff` spawns the successor
   (`status = awaiting-ack`), when the live predecessor's title matches the successor's title, `mark_predecessor_handing_off`
   renames the live predecessor to `HANDING OFF <old name>` (never embedding the live successor's id, preserving paseo#9668
   safety), stamps structured label `ade.handed_off_to=<successor>` (never `ade.retired=1`), and reads back `agent inspect`
   to confirm the rename. It is a no-op when names already differ or the predecessor is unnamed/archived, records outcome
   (including `original_name`) in `record.pre_archive_rename`, and never fails `handoff`. When a routed attempt fails its
   first turn (`status = first-turn-failed`) and preserves the predecessor as live owner, `restore_predecessor_from_handing_off`
   best-effort restores `original_name` (only if still live and still carrying the exact `HANDING OFF ...` title we applied,
   never clobbering a manual rename; `ade.handed_off_to` is advisory metadata that Paseo merges without delete and is
   overwritten on retry or superseded by `ade.retired=1` on `finish`). If rollback fails or `retry` re-enters `handoff` while
   the banner is still present, `plan_identity` preserves the human title (from the failed record's `identity.title`, or by
   stripping `HANDING OFF ` only when `ade.handed_off_to` is present), whereas an unlabeled `HANDING OFF ...` title is never
   inherited. When `finish` preserves both live sessions on checkpoint/HEAD drift, the `HANDING OFF ` banner intentionally
   remains until `finish` succeeds or the operator resolves the duplicate (`paseo agent update <id> --name=...`). In addition,
   the Claude Code `UserPromptSubmit` hook `claude/hooks/handed_off_predecessor_guard.py` (wired in
   `agents/claude/settings.json.tmpl`) checks `$ADE_SELF_SESSION_STATE/handoff-$PASEO_AGENT_ID.json` in O(1) and emits a
   `[handed-off-predecessor-guard]` system reminder whenever an active handoff (`awaiting-ack`, `ack-pending-turn`,
   `acknowledged`, `archive-unknown`, or `archived`) exists for the current agent (staying silent on `first-turn-failed`,
   `retry-ready`, `creation-refused`, and `creation-unknown`), warning a woken predecessor not to run edits, commits, deploys,
   or host writes without coordinating with its successor or receiving explicit operator override.

Two steps of `finish` run after the archive is confirmed (and again on a re-run of an archived record), and neither ever fails `finish`:

1. **Rename the predecessor.** When the archived predecessor's name is the successor's own title (or carries our pre-archive
   `HANDING OFF ` banner), `finish` runs
   `paseo agent update PRED --name=...` with `RETIRED <old name> (-> <successor full id>)` (the old name is cut, never the suffix, to
   Paseo's 200 UTF-16 units) and stamps `ade.retired=1`, `ade.retired_to=<successor>`, then reads `agent inspect` back. The successor keeps the plain name (no generation counter in the
   lead's own title). Why after the archive: Paseo's `agent update` on an archived agent rewrites only the stored title
   (`writeStoredMetadata` spreads the stored record and keeps `archivedAt`; read at getpaseo/paseo a3aa8afaa, 2026-11-22), so it
   does not un-archive, whereas a rename before the archive would call a still-live agent `RETIRED` through the archive retries.
   The readback proves `Archived` still holds; if a Paseo version ever un-archived on rename, that is recorded, never "fixed" with a
   second archive. The id sits in the title of an agent that is archived when renamed: while it stays archived a title match (paseo#9668)
   meets it as `AGENT_ALREADY_ARCHIVED`; once an operator message revives it, a manual `agent archive|reload|detach <successor id>`
   acts on it, as an ordinary agent, when the successor is missing from the listing (the class a `worker <slice> <lead id>` tab
   already has), never on the live lead; ADE's own archive paths read full ids from a listing and `finish` refuses on `LISTING_GAP`. Outcome in `identity.checks.retire_rename` (`ok`, `skipped`, `failed`) and
   `identity.retire_rename` (`reason`, `name`, `native_error`): `renamed`; `already-retired` (ok; a name that already starts
   `RETIRED `, so nothing is renamed twice); `names-differ` (skipped, final: a `--title` or another name already tells them apart);
   `malformed-identity` (skipped, final); `predecessor-not-archived` (skipped, retried by a re-run); `native-error`,
   `rename-unarchived-predecessor`, `name-readback-mismatch` (failed, retried by a re-run of `finish`). A record from before st-01
   has no `identity` and is left alone. A later handoff never inherits a `RETIRED ...` name as a title (a revived retired agent
   handing off falls through to the chain record).
2. **Advise the lead window (updated 2026-12-18, #1582 / #1588).** After workspace discovery, `finish` reuses the live
   workspace listing (or reads `paseo workspace ls` when location was unverified) and accepts either `LEAD <repo>` or
   `LEAD <repo> (<work>)`. It uses the live successor workspace ID when verified. The fallback
   window is the record's `workspace` for an `existing` placement; for a `new-local` one (the
   predecessor's workspace had vanished, so the successor has a window of its own) it is the `workspaceId` in the successor's daemon
   state file `<home>/agents/*/<id>.json`, and when that cannot be read the advice is given anyway (`rename-advised`, `reason`
   `successor-window-unresolved`, no `name`). The result is `lead_window` in the record and in `finish`'s JSON: `state` `ok`;
   `rename-advised` with the exact `command` (`shlex.join` starting with the resolved absolute path of `ade-worker-run` beside
   `ade_self_session.py`, since `ade-worker-run` is not on `PATH` in a normal shell, plus `rename-lead --lead <successor id>`, also
   printed on stderr); `skipped` (added 2026-11-29, #1095: no advice emitted when `record['repo_lead']` or `ade_lead_of.resolve_repo_lead`
   identifies a different live repo lead — `reason: "not-repo-lead"` — or when the successor's workspace already holds another live
   top-level peer agent such as a deliberately-named shared window — `reason: "shared-window"`); or `unknown` (with `reason`: window not listed, listing failed). When the preserved checkpoint's top YAML
   frontmatter (`---` ... `---`) carries a clean single `repo:` value (`repo` or `owner/repo` matching `ade_ws_names.REPO_RE` and
   fitting within `NAME_LIMIT`; multi-repo, malformed, missing, symlinked or unreadable files omit it without failing `finish`),
   `command` appends `--repo <repo>`. When `identity.title` is a non-placeholder, non-derived, non-bootstrap, non-`RETIRED`, non-bare-`LEAD <repo>`
   title, `command` appends a cleaned, `NAME_LIMIT`-bounded, shell-quoted `--window-middle <middle>`. The stderr progress hint only
   appends optional `[--window-middle "WORK"]` and/or `[--repo REPO]` placeholders for whichever flags were not already filled in.
   General automatic renaming of unstandardized or operator-titled windows remains judged not worth the risk to the operator's sidebar:
   `advise_lead_window` only observes and advises `rename-lead`, which resolves the window from the calling lead's own agent record and
   takes its own lock, so the successor runs it itself (SKILL `self-handoff`, `skills/self-handoff/SKILL.md`). The narrow exception in
   completion discovery (#1582 / #1588) only appends a topic subtitle to an already standardized bare `LEAD <repo>` window owned by
   the sole recorded repo lead with verified `titleSource: "automation"` and no independent live peers, serialized under `rename-lead`'s
   own lock order (`$ADE_WORKER_RUN_STATE/<successor>.lock`, then `_global.lock`).

### C0c. Manual succession link (`ade-self-session link`) and repo-keyed lead lookup (`bin/ade-lead-of`, 2026-11-26)

1. **Operator-attested manual link (Carried #105):** When a lead is replaced by hand (outside `ade-self-session handoff`/`finish`),
   no `handoff-<predecessor>.json` record is written and callers pinning the old lead ID hit archived-send refusals. Record the
   completed link after the predecessor is archived:
   ```bash
   ~/src/djbclark-ade/bin/ade-self-session link --predecessor OLD_UUID --successor NEW_UUID --operator-attested [--repo REPO] [--reason TEXT]
   ```
   `link` does not require `PASEO_AGENT_ID` (it can run from an operator shell or a lead). It requires `--operator-attested`,
   validates both UUIDs (`predecessor != successor`), inspects Paseo to confirm `predecessor` is `Archived: true` and
   `successor` is `Archived: false`, refuses cycles in `ade_lead_succession`, and writes a completed `handoff-<predecessor>.json`
   record (`status: "archived"`, `ack.agent_id: NEW_UUID`, `mode: "operator-link"`, `operator_attested: true`) that
   `ade_lead_succession`, `ade_send_guard`, and `ade_claims` accept unchanged (verified end-to-end on live retired seats on 2026-11-30:
   `ade_lead_succession.chain`/`effective_lead` resolve the linked successor and `ade_send_guard` redirects sends addressed
   to the archived predecessor instead of resurrecting it). Re-running with the same predecessor and successor is
   idempotent; an existing record with a different successor or status is refused. After writing the record, `link` repoints
   `supervisor/lead`, any legacy `--lead <predecessor>` `com.djbclark.ade-net-resume.plist`, and updates the repo-keyed lead
   record (guarded unless the operator explicitly passed `--repo REPO` on `link`).
2. **Repo-keyed lead lookup (`bin/ade-lead-of`, Carried #106):** Both `finish` and `link` serialize on a per-repo lock to
   atomically advance `${ADE_REPO_LEADS_DIR:-<state-dir>/repo-leads}/<repo>.json` (mode `0600`, scoped to `PASEO_HOME`,
   outcome recorded in `record['repo_lead']`, never failing `finish`). Unless `link --operator-attested --repo REPO` is passed
   explicitly, `record_repo_lead` writes only when no valid record exists for `PASEO_HOME` or when the existing record's `lead`
   matches `predecessor` (or already matches `successor`); when another chain owns `<repo>.json`, it leaves the file untouched
   and saves `record['repo_lead'] = {"status": "skipped-not-repo-lead", "repo": "<repo>", "lead": "<current-lead>"}`. Manual
   `bin/ade-lead-of set` shares the same per-repo lock and writes unconditionally. Look up, set, or list repo leads with:
   ```bash
   ~/src/djbclark-ade/bin/ade-lead-of REPO [--json] [--allow-unverified]
   ~/src/djbclark-ade/bin/ade-lead-of set REPO AGENT_ID [--cwd DIR] [--offline] [--json]
   ~/src/djbclark-ade/bin/ade-lead-of list [--json] [--check]
   ~/src/djbclark-ade/bin/ade-lead-of ensure REPO [--cwd DIR] [--dry-run] [--json]
   ```
   `ensure` (operator ruling 2026-12-05; universal across all hosts, lead ruling 2026-12-21, docs/archived-send-guard.md)
   is the default whenever a repo has no live lead (dead, closed, archived, gone, or never had a lead): it re-checks live
   under this same lock and, only when no live lead or candidate exists, opens and records a fresh top-level lead
   (`source: auto-open`). The launch settings and host allowlist come from the repository's `[lead_launch]` and
   `[lead_launch.fallback]` tables in `config/ade.toml` (`mode` is optional per table so modeless providers such as Pi omit
   `--mode`). Both `ROUTING_POLICY` and the user overlay (`~/.config/djbclark-ade/local.toml`) are ignored for this table
   so the bigmac-only Hermes policy has one authority. The local guard uses the normalized OS hostname (`socket.gethostname()`)
   and ignores `ADE_LOCAL_HOST`. On a host in `[lead_launch].hosts` (`bigmac`), `ensure` launches Hermes (`launch_choice.policy = "primary"`).
   On any other host (`vps-hub`, `mac`) when opening locally for this host's checkout, `ensure` launches the sanctioned
   non-Hermes `[lead_launch.fallback]` (default: Pi `anthropic/claude-opus-5-5`, thinking `high`, no `--mode`;
   `launch_choice.policy = "fallback"`) and logs `launch_choice` in the result JSON. An unknown hostname or an explicit Hermes
   plan targeting a host outside `[lead_launch].hosts` still fails closed, including in dry runs. When `ade-coord` names an
   enrolled role owner on a known host/server, `ensure` inspects that owner live on its own host: if the owner is `archived`
   or `gone`, the enrollment is treated as stale (instead of returning `status: enrolled`), and after opening the new lead
   `ensure` transfers the role via `ade-coord` (`role transition` to `draining` + `role recover-transfer` with `bind_alias`),
   logging `stale_enrollments` and `coord_takeover`; if the owner's host cannot be read, `ensure` fails closed (exit `1`).
   Fleet ensure reports an existing live owner or unexpired create/transfer fence before planning. For a new Hermes lead it
   asks the router for Hermes on the allowed hosts and falls back to the local daemon when the local hostname is allowed. A
   Hermes self-handoff from a disallowed host is refused, and a proposed fleet move to a disallowed host falls back to a local
   handoff. Once opened, a Hermes lead is told its agent ID by a queued message, since Hermes sets no `PASEO_AGENT_ID`. Exit
   `0` means `opened` or a successful `--dry-run`, `4` means the repo is already covered (`live`, `candidate`, or `enrolled`),
   and `1` means `ensure` could not safely decide or open. Automation should read the `--json` `status` field. `list --check`
   adds each lead's live state and exact `ensure` command.
   Resolution checks the repo-keyed record first (following `ade_lead_succession`, or `registered_lead` across paired hosts, and
   confirming `Archived: false` via Paseo -> `verified: true`, exit `0`). If Paseo or a registered remote host is unreachable
   (or returns `AmbiguousAgentError`) while confirming that recorded lead, `ade-lead-of` does **not** fall through to a rival
   heuristic candidate: it keeps returning the recorded lead with `verified: false`, `source: "record-unconfirmed"`,
   `candidates: []`, `stale_record: null`, and `unavailable_servers` (sorted unreachable server IDs, shown as
   `(unreachable hosts: ...)` in human output; exit `3` unless `--allow-unverified`, and `ensure` fails closed with exit `1`).
   A `SuccessionError` or `CoordinationError` returns `source: "error"` (exit `1`) fail-closed rather than guessing. Only when
   no live verified or unconfirmed record exists (absent, archived, or confirmed missing via `LookupError`) does resolution check
   role/fleet records and then discover live non-worker candidates via structured metadata (`ade.repo` + lead labels, registered
   `LEAD` window in `ade_ws_names`), `ade.chain` + `cwd`, or `LEAD`/`MAIN` window display names — always returning `verified: false`
   (exit `3` for a single unverified fallback unless `--allow-unverified` is set, exit `1` for none or ambiguous multiple
   candidates, exit `2` for usage/validation error). Unverified guesses are never used to auto-redirect sends.
3. **Dead repo leads (2026-12-05).** The guard above kept `repo-leads/djbclark-ade.json` naming an archived lead with no recorded
   successor for two days while the real lead chain finished three handoffs (each `skipped-not-repo-lead`). The guard still protects
   a live lead; a **dead** one is now replaced by `finish` (never by `link`, which has its own forced `--repo` path).
   `Service.stale_repo_lead_to_replace` (`bin/ade_self_session.py`) requires all of, each read from Paseo at that moment:
   a. the recorded lead, its resolved succession end, and every agent reachable from them through **any** readable
      `handoff-<id>.json` of this home (any status or age: an unfinished, `archive-unknown` or over-an-hour-old record is not a
      link for the succession readers, yet still hides a live agent) are confirmed `Archived: true` (`ade_lead_of.assess_repo_lead`
      state `stale`; Paseo unreadable, an agent Paseo does not know, an unreadable handoff record, a missing `Archived` flag, a
      chain over 64 hops or a cyclic ledger all keep the guard, fail closed);
   b. the finishing record came from `handoff` (`identity.labels['ade.chain']` present; it only excludes records without an
      identity block, such as operator links), its successor is `Archived: false`, neither successor nor predecessor (its own
      `ade.retired` stamp ignored, since `finish` sets it) is a worker row (`ade.lead`, `slice`, parent agent, watcher role,
      `ade.box` other than `LEAD`, internal), the successor's own `ade.repo` label or cwd (worktrees resolve to their main
      checkout) names the same repo as the record, and the predecessor's names it or nothing. Window and tab names are human
      labels and are never evidence;
   c. no other live agent of the repo exists in `agent ls -g --background` (live rows only: `-a` adds every archived agent, 7 MB and 6 s on
      2026-12-05) besides successor and predecessor, neither a lead-looking one (`discover_live_candidates`, a heuristic over
      labels) nor **any** live non-worker top-level agent whose `ade.repo` label or cwd names the repo
      (`ade_lead_of.live_rivals_in_repo`; a fresh lead that never handed off has no lead label, chain or registered window, and
      must keep the record; a listed background row counts too; a failed listing counts as "unknown"): with a rival the operator
      picks with `link --operator-attested`. The record only ever moves from the lead it names right now (compare-and-swap below),
      never from an unrelated session; one the listing still does not show stays the residual risk.
   Then `advance_repo_lead(..., takeover_of=<dead lead>)` swaps the record under the per-repo lock only if it still names exactly
   that lead (compare-and-swap), with `source: "finish-stale-takeover"` and `replaced_lead: <dead lead>`; `record['repo_lead']` is
   `{"status": "recorded", "source": "finish-stale-takeover", "replaced": "<dead lead>", ...}` and survives an idempotent re-run.
   A refused takeover is the unchanged `skipped-not-repo-lead`.
   **Detection without a finish:** `bin/ade-lead-of check [REPO ...] [--json]` is read-only and classes every recorded repo lead as
   `live`, `stale`, `missing` (Paseo does not know the agent), `unknown` or `error`; exit `4` when any record is stale or missing,
   `3` when only unverifiable, `0` when all are live. A stale row prints the remedy (with the single live candidate when there is one):
   `ade-self-session link --predecessor DEAD --successor NEW --operator-attested --repo REPO`. `check --notify` hermes-pings a record
   only when it is really stale: state `stale` (lead and every handoff successor proven archived) **and** a live lead-looking
   candidate of the repo exists that the record does not name. Never a `missing` lead (Paseo cannot resolve it: it can be a role
   held on another host) and never a repo with no live lead (an idle repo whose last lead archived itself); both stay visible in
   plain `check`. One ping per (repo, recorded lead): at most 3 pings per run; ledger `<state-dir>/repo-lead-stale-notices.json`,
   rewritten after each delivered ping and dropped only on a positive `live` row, or when the record is gone on a run over every
   record, so an outage or a run limited to some repos never causes repeats. A ledger that cannot be written (a symlink, an
   OSError) stops the pings of that run and exits `1`, so the sweep logs a failure instead of repeating the same pings every five
   minutes. `--dry-run` writes and sends nothing; exit `0` unless a ping or the ledger failed. The single live candidate is named
   in the remedy only for a proven-dead lead, and the operator verifies it first. It is the fourth step of `bin/ade-agent-sweep`
   ([scheduling.md](scheduling.md)): notify-only, it never writes a repo-lead record.
   Not done, on purpose: no check in `accept` (it would add Paseo calls to every handoff acceptance; the five-minute sweep gives
   the early signal), and a `missing` lead is reported but never auto-replaced.

### C0d. Instruction-file SHA-256 digest (`instruction_digest`, Issue #1106)

Every `ade-self-session handoff` record records a deterministic `instruction_digest` object alongside `checkpoint_sha256`:
`schema_version`, `combined_sha256`, `file_count`, and per-file `{scope, label, path, sha256, bytes}` covering global (`~`) and
repository instruction files (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursor/rules/*.mdc`, deduplicated by `realpath`).
`combined_sha256` hashes logical `(scope, label, sha256)` pairs rather than absolute worktree paths, so two worktrees running
under identical rules produce the exact same combined digest. Any seat or auditor can print the live digest on demand with:

```bash
~/src/djbclark-ade/bin/instruction-lint --digest [--root DIR] [--no-home] [--json]
```

### C0a. Lead ids pinned elsewhere follow the successor (2026-11-14)
A successful `finish` leaves `handoff-<predecessor>.json` with `status: archived`, the `successor` and the successor's own
`ack.agent_id`: that file is the succession ledger, and nothing else records one. `bin/ade_lead_succession.py` reads it
(read-only; no paseo call, no second ledger): a link counts only for a completed handoff of this daemon home, so an unfinished
(`awaiting-ack`, `acknowledged`, `archive-unknown`), foreign-home, corrupt, symlinked or oversized record is no link and the
chain stops there (only the send guard also reads an `acknowledged` record, or an `archive-unknown` one refused for waiting, to redirect peers: see "Peers keep writing to the predecessor" above). A cycle is an error and resolves nothing: every consumer reports it (`ade-worker-run` refuses, `ade-net-resume` exits 2,
`ade-auto-permit` audits `succession-ledger-inconsistent` and narrows to `--lead` itself, `fable-wait` warns on stderr), never a silent
fall-back to the old id. The default ledger directory is `ADE_SELF_SESSION_STATE`, else `~/.local/state/djbclark-ade/self-session`;
`ade-self-session --state-dir` defaults to the same. The ledger never checks Paseo: a predecessor someone un-archives later still reads as
replaced. Consumers of an old lead id:

1. `bin/ade-worker-run`: the successor's lineage (itself plus every archived predecessor) owns the predecessors' window
   records (`<id>.windows.json`), their `ade.lead=<id>` labelled workers and their legacy window names; those are no longer
   "another lead's". A different live lead is still refused. `archive-window` also clears the archived window from the
   predecessors' records. Registries and ownership use the whole lineage (file reads); `paseo ls --label` is asked about the lead and
   its 8 nearest predecessors only, so a long chain stays cheap. The bound also applies to `archive-window`'s "every labelled worker is handled"
   guard (a live worker labelled for a lead nine or more handoffs back, outside the target window, no longer blocks the archive; one
   inside the window still does) and to window discovery by label alone (a window known only by such a worker, with no record, is not
   found by label alone; a launch into that box adopts and records it (a `--window-middle` that names it picks it), and only then can `archive-window` find it as the lead's). A
   far-labelled worker inside the window blocks the archive as "other live agent in the window" even when idle: close it first. The blocker
   text names the label that matched.
2. `bin/ade-net-resume --lead <pinned id>` (the installed launchd job): follows the chain to the current lead, counts
   descendants of any lead in the lineage, and when the chain ends at an archived or unknown lead logs
   `skip-lead-retired` (one ledger row per pinned/current pair, not one per minute), prints one line and exits 0 (was exit 2 every
   minute); a cyclic ledger and a Paseo outage are still exit 2.
3. `bin/ade-auto-permit --lead <pinned id>`: the sweep covers the `ade.lead=` workers and the descendants of every lead in the
   lineage (labels asked for `--lead` and the current lead's 8 nearest predecessors, at most 10 ids); an approval qualified by a label records it as
   `via` in the audit rows.
4. `bin/fable-wait fire`: an item filed by a lead that later handed off is sent to the current lead, never to the archived id.

No re-install of a job and no hand edit of a registry is needed after a self-handoff. A job installed with a lead that was
retired without a completed `finish` (or archived by hand) still needs `ade-sched` reinstalled with a live `--lead`.
Not covered: `bin/ade-tidy` keeps comparing exact lead ids (a predecessor's windows read as another lead's, a refusal, never
a mistaken archive) and workspace claims (`ade_claims.py --lead`) are informational and unchanged.

### C1. Agent-run fallback

If the helper refuses **before any successor creation intent**, the predecessor
starts its own successor. For a pending/unknown creation, use section D's
reconciliation instead; inspect the transaction and native state before any
fallback. Never retry an uncertain write by launching a second successor.

Read the current provider/model and existing workspace from native inspect and
verify the provider's unattended mode via `paseo agent mode ID --list`.
Preserve any explicit operator restrictions. For an operator-authorized
cross-provider or model change, prefer Section C's `--provider PROVIDER/MODEL`
(2026-11-23) so the transaction record, `ade_send_guard` redirect, claim rebind,
`supervisor/lead` repoint and `RETIRED` rename run automatically; use C1 only
when the helper itself refuses before creation. Launch with concrete values:

```bash
env -u PASEO_AGENT_ID -u PASEO_AGENT_CWD -u PASEO_WORKSPACE_ID \
  paseo run --no-wait --provider PROVIDER --model MODEL --mode UNATTENDED_MODE \
  --cwd /absolute/owned/worktree --workspace EXISTING_WORKSPACE_ID \
  --title "Task successor" --json "Read /absolute/checkpoint.md and resume its exact Tier 1 chain. Predecessor: PREDECESSOR_ID. Follow docs/self-session.md C1; acknowledge before retirement."
```

The first prompt includes the checkpoint path, exact chain pointer, predecessor
id, next action and whether this is a whole or partial transfer. Use the client's
baton syntax when invoking the skill: Codex `$baton PATH`, Claude `/baton PATH`.
Pass prompts as literal argv values (Python subprocess argv lists are preferred).

Persist the returned successor id and creation receipt beside the checkpoint.
Verify native inspect shows the expected provider/model/cwd/workspace, no parent,
the verified unattended mode and no pending permissions; an id alone proves
creation only. If creation times out, inspect native state and retain uncertainty
instead of relaunching. The successor reads the exact checkpoint, verifies its
SHA256 and repository HEAD, and sends the predecessor an acknowledgement naming
both agent ids, checkpoint digest, HEAD and its accepted next action. Preserve
that acknowledgement beside the checkpoint; a send receipt is not acceptance.
After the predecessor receives the exact acknowledgement, it ends its turn and
stops project writes. The successor then verifies predecessor idle/no pending
permissions, archives only that id with `paseo agent archive PREDECESSOR_ID`
(without `--force`), and verifies archived readback before reconciling the
exclusive workspace claim and continuing writes. An archive timeout requires
inspect before retry. A partial transfer leaves the predecessor running.

If native identity/mode checks or acknowledgement cannot be completed, preserve
the checkpoint and predecessor, report the precise blocker, and continue safe
work in the existing session where possible. For Paseo-hosted sessions, operator
typing is never a fallback; do not inject reset commands into a terminal.
Unsupported runtime remains a blocker, not a successful handoff. **Non-Paseo / Herdr exception (operator ruling 2026-11-25, Carried #122):** Section C1 applies to
Paseo workspaces only; outside Paseo (no `PASEO_AGENT_ID`), write the Tier 1/Tier 2 handoff locally
(`/self-handoff` Steps 0–7), then either use `bin/ade-herdr-handoff` in a genuine Herdr pane
(Section H below) or let the operator run `/new` then `/baton <exact Tier 1 pointer>` (or `/baton`)
manually when ready.

## D. Duplicates, partial failures and status

```
bin/ade-self-session status --record /absolute/state/TRANSACTION.json
bin/ade-self-session reconcile --record /absolute/state/handoff-PREDECESSOR_UUID.json
```

`status` reads persisted state only, with no native probes or writes. A per-record
nonblocking lock serializes effects; atomic fsynced intents/receipts survive
interruption. Repeating handoff from the same predecessor never creates another
successor (the one exception: a `creation-refused` record, which is replaced after a label probe finds no agent). If native creation times out or returns an invalid receipt, retain
`creation-unknown` until the predecessor runs `reconcile`. Reconciliation
requires a native listing of the unique handoff label. It verifies a single match
or closes an empty result if no successor or acknowledgement was recorded.
Multiple matches or a failed probe block. A failed/ambiguous handoff
keeps the briefing, original files and predecessor available. Conflicting acks
are refused. Do not delete transaction files to force an automatic retry.

Exit 0 means the requested step reached its reported state (`requested`,
`awaiting-ack`, `acknowledged`, `archived`); exit 3 means `creation-refused` (definite refusal, nothing created); exit 1 means blocked/unknown. Only
`archived` is completed handoff. Compaction has no completion-confirmed state.
Missing CLI/daemon, unsupported provider/mode and malformed state fail explicitly.
The default is ordinary YOLO; the supported mode helper is shared with the
ordinary-agent mode restoration, not a second provider-mode table.

## E. Native source evidence and limits

Read-only source inspection, getpaseo/paseo
`4df5307eaab6b22d06fe54a45c68211b3413f45c` (package `0.16.0-beta.2`):

- [`agent/run.ts`](https://github.com/getpaseo/paseo/blob/4df5307eaab6b22d06fe54a45c68211b3413f45c/packages/cli/src/commands/agent/run.ts): explicit workspace, caller identity, mode, label and creation receipt; no exposed idempotency key.
- [`agent/send.ts`](https://github.com/getpaseo/paseo/blob/4df5307eaab6b22d06fe54a45c68211b3413f45c/packages/cli/src/commands/agent/send.ts): native prompt submission, queued delivery and message-processing receipts.
- [`agent/inspect.ts`](https://github.com/getpaseo/paseo/blob/4df5307eaab6b22d06fe54a45c68211b3413f45c/packages/cli/src/commands/agent/inspect.ts), [`agent/archive.ts`](https://github.com/getpaseo/paseo/blob/4df5307eaab6b22d06fe54a45c68211b3413f45c/packages/cli/src/commands/agent/archive.ts): exact runtime readback and non-force running-agent refusal.
- [`utils/timeline.ts`](https://github.com/getpaseo/paseo/blob/4df5307eaab6b22d06fe54a45c68211b3413f45c/packages/cli/src/utils/timeline.ts): CLI log projection discards entry IDs/timestamps.
- [`claude/agent.ts`](https://github.com/getpaseo/paseo/blob/4df5307eaab6b22d06fe54a45c68211b3413f45c/packages/server/src/server/agent/providers/claude/agent.ts), [`codex-app-server-agent.ts`](https://github.com/getpaseo/paseo/blob/4df5307eaab6b22d06fe54a45c68211b3413f45c/packages/server/src/server/agent/providers/codex-app-server-agent.ts), [`pi/agent.ts`](https://github.com/getpaseo/paseo/blob/4df5307eaab6b22d06fe54a45c68211b3413f45c/packages/server/src/server/agent/providers/pi/agent.ts): native compact command handling; Pi error catch also emits a completed marker.

Installed older hosts may lack `--home`, exact inspect fields or modes. Such
hosts are unsupported until observed; source compatibility is not live runtime
acceptance. There is no automatic restart loop, cross-host transfer, forced
archive, claim takeover or provider acceptance change.

### E1. Completion adapter still required for verified self-compaction

The missing contract is a daemon-owned operation ID bound to the exact agent
and native session, with queryable requested/running/completed/failed outcomes.
An idempotency token must return the original operation on a retry, including
after a disconnected caller. Provider start acknowledgements must remain pending;
only the matching native success boundary may complete the operation. Pi's error
path must produce failure even if its UI closes a compaction marker. Another
manual or automatic compaction must not complete this request. This needs source
and fixture validation for each provider plus installed-host acceptance before
ADE can report verified completion. No such API is invented or deployed here.

## Opt-in NATS coordination

For explicitly enrolled NATS roles (`controlled_pilot: true` owned locally by the predecessor):

- `bin/ade-self-session handoff --quiesced --checkpoint FILE` requires `--quiesced`, enforces an `8 MiB` checkpoint cap (matching `ade_coord_handoff.MAX_CHECKPOINT_BYTES`), validates active local ownership of `role_for(predecessor)`, omits `ade.coord.role` when launching the candidate successor (so `agent.open.before` never fences an unpromoted successor), and records `coord_role` in the transaction record.
- `bin/ade-self-session finish` delegates enrolled predecessor retirement (pre-archive `lsof` 30 s census with verified `same_process` `allowed_identities`, `8 MiB` checkpoint artifact upload & read-back before archiving predecessor, multi-provider manifest `retirement_contracts` verification, atomic successor alias binding at `role transfer`, and local `ade_claims` projection) to `ade_coord_handoff.transfer(...)` (blocking non-pilot, non-`--quiesced`, and `appoint()` paths as before).
- When an enrolled role owner dies (`Archived == True`) or enters `Status == "error"` (`PendingPermissions == []`), external operators/controllers run `bin/ade-coord role recover` (`ade_coord_handoff.recover`), which drains the role, re-inspects the owner before/after drain, archives errored owners, reconciles prior-epoch `UNKNOWN` wake rows, verifies claims/jobs/census, and either transfers cleanly (`role recover-transfer`, `epoch + 1`, preserving all unprocessed inbox items) or retires permanently (`role retire` with `ROLE_RETIRED` send-guard refusal).


## F. Routed first-turn gate and operator appointments (Carried 73)

`handoff --route-kind judgment --checkpoint FILE --quiesced` explicitly asks the
fresh router for a replacement. Currently only a Pi destination is supported by
the durable evidence adapter; an unsupported destination refuses before launch.
The physical router service, full model and excluded pools are persisted. Pi has
no selectable mode; this path verifies its empty native mode catalog, no pending
permissions and first real turn instead of claiming a selectable YOLO mode.

For this path, `accept` only writes `ack-pending-turn`. The successor must perform
read-only checkpoint work after its ack, produce a substantive final response,
and end the turn. The predecessor (or, for a cross-agent `--predecessor` handoff,
the recorded `requested_by` actor; never the successor) then runs `verify-turn --record FILE`. Only a
successful post-ack terminal Pi assistant message, generated output, matching
session identity and a fresh idle runtime readback produces `acknowledged`.
`finish` refuses before that proof. No peer redirect or claim transfer occurs
from the provisional ack. Legacy same-provider handoffs retain their existing
contract; they do not acquire a first-turn guarantee by this change.

Before acknowledgement, the predecessor (or recorded cross-agent requester) may also run `verify-turn` to inspect
failure-only evidence. After checking entry IDs/parents, non-decreasing timestamps,
message objects and supported metadata fields, an error in the latest applicable
Pi message records `first-turn-failed` and permits retry.
Recovered output stays pending acknowledgement; malformed tails fail closed.
Successful output never substitutes for the real ack or retires the predecessor.
Saved proof session/entry identity and terminal digest are checked on the success
path, after the failure verdict; they are not prerequisites for recording failure.

The adapter reads the exact owned canonical transcript named by the matching
Paseo persistence record. It supports unbranched Pi v3 JSONL sessions only.
Supported non-message entries are `model_change`, `thinking_level_change`,
`custom`, `label` and `session_info`, with their required string fields and optional
label/name strings checked. Other entry types (including context edits, compaction
and branch summaries) are unsupported and fail closed. Timestamps may be equal,
but must never move backwards; the ack cutoff cannot revive an earlier error.
Unknown schemas, branches, partial files and providers fail closed. Raw content,
credential-bearing errors and provider messages are never put into evidence.
The receipt contains only session/entry IDs, completion time and a fixed class.
This is durable provider terminal evidence plus a settled runtime, not the CLI's
projected logs (which omit turn-completion events).

`retry --record FILE` handles a recorded failed first turn. It checks that the
failed candidate is idle/error/closed without permission waits, saves visible
attempt history and excludes its physical router service before requesting a
fresh plan. It never changes credentials or tries another account inside a
provider. If planning fails, `retry-ready` is preserved; `handoff --checkpoint
FILE --quiesced` resumes that intent. A definite creation refusal also preserves
attempt history, excluded pools and route kind for the next handoff, which still
requires the old token-label probe to list no agent. Ambiguous creation remains unreplayed.
Failed candidates are not archived automatically and have no project authority.

An operator-appointed lead invokes `appoint --record FILE --appointed ID
--pool PHYSICAL_ROUTER_SERVICE --operator-appointed --quiesced`. The explicit
pool binding must name that appointed lead's actual account pool. The incumbent
must be idle and have no permission wait. An uncompleted transaction replaces
its candidate atomically; a completed transaction gets an incumbent-to-appointed
continuation, preserving the old custody chain. Identical appointments are
idempotent and competing appointments are refused. A fresh ack and first-turn
proof are still required; claims move through normal verified `finish` exactly
once. Appointment attestation is an internal trusted-operator contract, not an
authentication boundary. It never launches or archives an agent itself.

Prior art / docs checked: shared Firecrawl search for Paseo archive issue 10118
returned no relevant result; GitHub API fetched the issue and upstream CLI
logs/timeline and protocol source. Local Paseo Pi provider source and upstream
Pi session-manager v3 schema establish the terminal and persistence contracts.
The isolated named-recipient fixture exercises only the fake native runner;
[upstream issue 10118](https://github.com/getpaseo/paseo/issues/10118) remains open.

For a completed chain, the incumbent becomes the continuation predecessor and
must run `verify-turn` externally after the appointed lead ends its first turn.
This is coordinated takeover, not autonomous recovery of an unavailable or dead
incumbent; such a case remains blocked without a separate verified observer.

## G. Finish without a successor: scripted archive request (2026-11-23)

A running Paseo agent cannot archive itself, and `/quit` in a Paseo composer is
plain text. A session ending cleanly with no successor runs
`bin/ade-request-archive` (module `bin/ade_request_archive.py`) as its final
action before ending its turn:

```bash
~/src/djbclark-ade/bin/ade-request-archive --reason "loose finish"
```

1. **Caller & standing-watcher guard.** Resolves the caller's full lowercase UUID
   from `$PASEO_AGENT_ID` (or `--self ID` for testing). When `$PASEO_AGENT_ID` is
   unset inside a bound Herdr agent pane (`$HERDR_PANE_ID` set; added 2026-11-29),
   resolves the pane's `terminal_id` via `herdr agent list` and looks up
   a single live non-archived Paseo binding via
   `paseo ls -g --label ade.herdr-terminal=<terminal_id> --json` matching the
   expected provider (`herdr-pi` or `herdr-generic`), failing closed with exit 4
   if Herdr lookup fails, the pane is a plain shell, or zero/multiple bindings
   exist (never creates a binding and never guesses; `sweep --all` from a plain
   Herdr operator shell keeps working without a binding; fixed 2026-12-05: the lookup is plain `herdr agent list`, since herdr
   0.9.5 exits 2 on `--json`, and the bare Herdr session binds its pane first with `bin/xmsg herdr-bind --self`). Verifies the caller via
   `paseo agent inspect <self> --json`, and refuses if missing, invalid, already
   archived, or if the caller holds the registered standing watch/unstick role
   (`bin/load-watch watcher show --json`, mirroring `skills/loose/SKILL.md` Rule 4).
2. **Deterministic target resolution.** Resolves the archiver in order:
   1. Explicit `--to <id>` (validated UUID; never self; fails closed if archived
      or unreachable).
   2. Owning lead: `--lead <id>`, else `ade.lead` label from
      `${PASEO_HOME:-~/.paseo}/agents/*/<self>.json`, else `ParentAgentId` from
      `paseo agent inspect <self> --json`, followed through
      `ade_lead_succession.effective_lead()` and fresh live `ACKNOWLEDGED`
      handoffs (as `ade_send_guard._follow` does) so a handed-off or
      handing-off lead forwards to its live successor (never self).
   3. When the caller has no live owning lead (for example a top-level lead
      finishing), the standing watch/unstick agent from
      `bin/load-watch watcher show --json` (or `$LW_STATE_DIR/watcher.json`
      fallback), falling back to
      `${ADE_SUPERVISOR_STATE_DIR:-~/.local/state/djbclark-ade/supervisor}/lead`
      only when the watcher is absent/archived and `supervisor/lead` is not
      `<self>`.
   The resolved target must read `Archived: false` from
   `paseo agent inspect <target> --json` (fail closed; never un-archives a
   retired agent).
3. **Durable request & send.** Atomically writes (`0o600`, temp + `fsync` +
   `os.replace`, `schema_version: 1`) a request record under
   `${ADE_ARCHIVE_REQUEST_DIR:-~/.local/state/djbclark-ade/archive-requests}/<self-id>.json`
   (`agent_id`, `target_id`, `target_kind`, `request_id`, `reason`,
   `requested_at`, `home`, `status`), then sends the request via
   `paseo send --json --no-wait --behavior queue -- <target> "<message>"`,
   asking the target to archive `<self-id>` without `--force` once idle with no
   pending permissions and ending `Please reply: ack <self-id> <request-id>`.
   End the turn immediately afterwards so the session goes idle.
4. **Fulfillment (`sweep`).** The target lead or standing watcher runs:
   ```bash
   ~/src/djbclark-ade/bin/ade-request-archive sweep [--apply] [--all] [--state-dir DIR] [--paseo-home DIR] [--json]
   ```
   Observe-only unless `--apply`. Enforces `target_id` ownership (including
   completed-handoff lineage) unless `--all` is passed by the standing watch
   lead. For each pending request, verifies exact presence in
   `paseo ls -g --json` (guards against `getpaseo/paseo#9668`), checks
   `paseo agent inspect <id> --json` reads `Status` in (`idle`, `closed`),
   `Archived: false`, and `PendingPermissions == []`, runs
   `paseo agent archive <id> --json` (never `--force`, never workspace archive),
   verifies `Archived: true` readback, and atomically updates the record to
   `status: "archived"`.
5. **Exit codes.** `0` request sent / sweep clean; `1` operational, Paseo, send
   or sweep error; `2` usage or UUID validation error; `4` refused/blocked.

## H. Automated Herdr self-handoff (`bin/ade-herdr-handoff`, 2026-11-25)

Carried #122 Phase 2 (2026-11-25) restores automated Herdr-native whole-session succession
for sessions genuinely running inside a Herdr pane outside Paseo (`bin/ade-herdr-handoff`,
module `bin/ade_herdr_handoff.py`), separate from Paseo's `bin/ade_self_session.py` state
machine:

```bash
~/src/djbclark-ade/bin/ade-herdr-handoff --checkpoint /abs/path/HANDOFF.md --tier1 /abs/path/SESSION_LOG.md \
  [--kind claude|codex] [--model MODEL] [--effort LEVEL] [--mode MODE] [--cwd DIR] \
  [--title TEXT] [--name NAME] [--focus|--no-focus] [--start-timeout MS] [--prompt-timeout MS] \
  [--state-dir DIR] [--claims-state-dir DIR] [--herdr-bin PATH] [--dry-run] [--json]
~/src/djbclark-ade/bin/ade-herdr-handoff --status /abs/path/handoff-ID.json [--json]
~/src/djbclark-ade/bin/ade-herdr-handoff --rebind-claims /abs/path/handoff-ID.json \
  --confirm-ownership [--owner-session SESSION_ID] [--predecessor-session SESSION_ID] \
  [--tier1 PATH] [--state-dir DIR] [--claims-state-dir DIR] [--herdr-bin PATH] [--dry-run] [--json]
```

1. **Strict caller detection & process-tree verification (`skills/herdr/SKILL.md` ADE rule 1).**
   Non-blank `PASEO_AGENT_ID` always wins as Paseo mode: `ade-herdr-handoff` refuses (exit `4`,
   `code: "paseo_mode_active"`) without calling `herdr` so Paseo sessions stay on
   `bin/ade-self-session handoff`. Outside Paseo, it requires `HERDR_ENV=1`, a valid
   `HERDR_PANE_ID`, live `herdr pane current --current` returning exact `pane_id == HERDR_PANE_ID`
   (never trusting inherited `HERDR_ENV=1` alone or an unverified mismatched pane), AND
   independent process-tree verification via `herdr pane process-info --pane <pane_id>` confirming
   the pane's `shell_pid` (`> 1`) sits in the caller's real OS ancestor PID chain (failing closed
   with exit `4`, `code: "caller_not_in_pane"` when a stale inherited `HERDR_PANE_ID` belongs to
   another live pane).
2. **Fail-closed preflight and per-pane lock.** Before creating any tab or pane, it
   validates `--kind` (`claude` or `codex`), `--model`, `--effort` (validated per kind:
   `claude`: `low|medium|high|xhigh|max`; `codex`: `none|minimal|low|medium|high|xhigh`),
   `--mode` (`claude` only, default `bypassPermissions`), `--name` (`[a-z][a-z0-9_-]{0,31}`),
   `--title`, `--start-timeout` / `--prompt-timeout` (`1000..300000` ms), `--state-dir`
   (default `$ADE_HERDR_HANDOFF_STATE` or `~/.local/state/djbclark-ade/herdr-handoff`),
   `--claims-state-dir` (default `$ADE_STATE_DIR` or `~/.local/state/ade`),
   `--herdr-bin` (default `$ADE_HERDR_BIN` or `PATH`, always resolved to an absolute path),
   `--checkpoint` (absolute path, regular UTF-8 non-empty file `<= 1 MiB`, symlinks refused
   via `O_NOFOLLOW`), `--tier1` (existing regular file, no control characters), `--cwd`
   (existing directory), and exact `git rev-parse HEAD` (clean `null` when outside any git
   repository with no `.git` entry above; fail closed on broken `.git` or unborn HEAD). It
   then acquires a non-blocking per-pane advisory `flock` on an untouched `.lock` inode under
   `<state-dir>/locks/` (recording diagnostic PID/timestamp atomically in a sibling
   `.meta.json`; exiting `4` on active contention; recovering stale dead-PID metadata cleanly)
   and atomically preserves the checkpoint copy (`0o600`) with SHA-256 before mutating Herdr
   layout.
3. **Deterministic 3-step launch (no blind retry, no raw pane prompting).**
   1. `herdr tab create --workspace <workspace_id> --cwd <cwd> --label <tab_label> --no-focus`
      (or `--focus`), parsing `.result.tab.tab_id` and `.result.root_pane.pane_id` (and
      refusing if `successor_pane_id == predecessor_pane_id`).
   2. `herdr agent start <name> --kind <kind> --pane <pane_id> --timeout <start_timeout_ms> -- <native-args>`
      (`claude`: `--permission-mode bypassPermissions` plus optional `--model` / `--effort`;
      `codex`: `--dangerously-bypass-approvals-and-sandbox` plus optional `-m` / `-c model_reasoning_effort=...`).
   3. Single non-waiting prompt submission via `herdr agent prompt <name> "<baton>"`
      (omitting `--timeout` on Herdr argv because Herdr `0.9.5` rejects `--timeout` without
      `--wait`; `--prompt-timeout` bounds Python's `subprocess.run` operation timeout), using
      `/baton <tier1>` for Claude and `$baton <tier1>` for Codex (`skills/baton/SKILL.md`).
      Verifies the exit-0 JSON response carries `result.type == "agent_prompted"` with matching
      `result.agent.name` and `result.agent.pane_id` (failing closed with `status: "failed"` and
      `prompt_delivery_uncertain: true` on empty, missing, or mismatched exit-0 responses).
      Never uses `herdr pane run` or raw `send-keys` for prompting. Only deterministic
      pre-submission refusals (`agent_blocked`, `agent_not_found`, `agent_not_ready`,
      `empty_agent_prompt`, `invalid_argument`, `invalid_target`, `pane_not_found`) record
      certain non-delivery; ambiguous server-side completion errors (`agent_prompt_failed`,
      `timeout`, `agent_prompt_stalled`, unrecognized codes) and all `outcome == "unknown"`
      failures record `status: "failed"` with `prompt_delivery_uncertain: true` and exit `1`
      without retrying.
4. **Predecessor safety, durable record, and successor baton authority.** Never closes,
   kills, or exits the predecessor pane (`predecessor_preserved: true`), matching
   `skills/herdr/SKILL.md` safety rules. Writes an atomic `0o600` JSON record
   (`schema_version: 1`) recording `predecessor_pane_id`, `predecessor_shell_pid`,
   `predecessor_session_id`, `predecessor_claim_id`, `predecessor_claims` (active
   `ade_claims` snapshot at launch time), `predecessor_claim_owners` (compare-and-swap
   owner snapshot), `workspace_id`, `successor_tab_id`, `successor_pane_id`,
   `successor_agent_name`, `checkpoint_path`, `preserved_checkpoint_path`,
   `checkpoint_sha256`, `tier1_path`, `head`, `status` (`launched` | `failed` | `dry-run`),
   and error details scrubbed of credentials before clipping. `--status RECORD` inspects a
   saved record (`O_NOFOLLOW`, bounded read) with zero `herdr` calls. `--dry-run` validates
   preflight and prints planned commands without writing state or mutating Herdr layout. If
   a caller passes a custom `--state-dir`, it must include the resulting record path (or
   state directory) in the handoff/report so the successor can locate the record beyond the
   default `~/.local/state/djbclark-ade/herdr-handoff/`. **Resume provenance vs write
   authority:** because `ade-herdr-handoff` submits the baton prompt itself rather than the
   operator typing it, an agent-submitted `/baton <tier1>` prompt is NOT treated as operator
   consent under `session-handoff` Exemption C. A matching `status: "launched"` record
   (`tier1_path` and `successor_pane_id == $HERDR_PANE_ID`) establishes handoff provenance,
   not an autonomous transfer of write authority: before its first project write, the
   successor runs `session-handoff`'s live-owner check and stops to ask the operator
   whenever ownership is ambiguous, another live owner exists, or no `session-handoff`
   exemption applies.
5. **Successor workspace claim rebind (`--rebind-claims`, Issue #1083).** Because Herdr
   sessions do not carry `PASEO_AGENT_ID`, `ade_claims.py successor-of` does not apply.
   After completing the live-owner / ownership confirmation check required in item 4, the
   launched successor rebinds the predecessor's active `ade_claims` entries without manual
   `release` + `new` via
   `bin/ade-herdr-handoff --rebind-claims <record> --confirm-ownership [--tier1 <tier1>]`:
   - Enforces the same Paseo-wins guard (`PASEO_AGENT_ID` refused with exit `4`), live
     `herdr pane current --current` + OS ancestor `herdr pane process-info` verification,
     and explicit `--confirm-ownership` attestation (refused with exit `4`,
     `code: "ownership_unconfirmed"` without it, before any `herdr` call).
   - Verifies `<record>` is a non-symlink `handoff-<16hex>.json` directly inside
     `--state-dir` with `schema_version: 1`, `status: "launched"`, matching
     `successor_pane_id`, `workspace_id`, `successor_tab_id`, and optional `--tier1`.
   - Resolves the successor's own session ID (explicit `--owner-session`, else
     `claude_identity` live registry before `CLAUDE_CODE_SESSION_ID`, else
     `CODEX_THREAD_ID`) and refuses if it equals the predecessor's session ID or
     `ADE_CLAIM_ID` (guarding against stale inherited env vars).
   - Under the successor pane lock and `ade_claims`'s exclusive registry lock, atomically
     rebinds every active, unexpired claim still owned by the predecessor (matching both
     `predecessor_session_id` and `predecessor_claim_id` against `owner.session` /
     `owner.record` — including additional worktrees created via `bin/ade-new-worktree`
     when `ADE_CLAIM_ID` was set — plus CAS-verified `claim.id == predecessor_claim_id`) to
     the successor's `owner.session` (clearing `owner.record`, updating
     `owner.agent`/`owner.model`, keeping the same claim ID and `<git-dir>/ade-claim`
     pointer, and appending a
     `rebound from <pred> to <succ> by herdr-handoff <handoff_id>` `history` line). Leaves
     released, merged, expired, allow-only, and third-party claims untouched.
   - Verifies whether `ade_claims.caller_ident()` in the successor's environment already
     resolves to `successor_session_id` (`guard_identity_active`). For Codex or other
     non-Claude successors where `ade_claims.caller_ident()` does not read
     `CODEX_THREAD_ID` (while git hooks guard `CODEX_*` agents), returns
     `guard_identity_active: false`, `required_env: {"ADE_CLAIM_ID": "<successor_session_id>"}`,
     `export_command`, and a stderr warning so the successor exports
     `ADE_CLAIM_ID=<successor_session_id>` (recognized across all rebound claims via
     `owner.session`) before committing or pushing.
   - Persists `rebound_claims`, `claims_not_rebound`, `successor_session_id`,
     `claims_rebound_at`, and `ownership_confirmed: true` back to the handoff record
     atomically (`0o600`) while keeping `status: "launched"`, so re-runs are idempotent.
   - Any predecessor claim taken over by another live owner before rebind (or any active
     third-party claim on the handed-off `cwd`) is never stolen: it is listed in
     `claims_not_rebound` and exits `4` (`status: "conflict"`, `code: "claims_not_rebound"`)
     so the successor stops and resolves it with that owner.
   - Legacy `launched` records written without `predecessor_session_id` /
     `predecessor_claim_id` require explicit `--predecessor-session` and scope rebinding
     strictly to the active claim at `record["cwd"]`. `--dry-run` previews planned rebinds
     and conflicts without mutating claims or the record.
6. **Exit codes.** `0` launched / dry-run / status / rebind-claims ok; `1` operational,
   Herdr, or claim-write error; `2` usage or input validation error; `4` refused by
   caller/process-tree/lock/ownership guard or claim conflict.

## I. Automatic `/loose` & LEAD lifecycle evaluation and per-handoff routing (2026-12-01, #1143)

Operator requirement (2026-12-01, Issue #1143): routine **keep working vs acknowledged handoff vs finish** and successor **provider/model/reasoning effort** selection are decided automatically instead of prompting the operator after every `/loose`.

```sh
bin/ade-self-session lifecycle --work-profile <done|external_waits|coordination|routine_code|complex_code|security_review> \
  [--context-pct PCT] [--context-tokens N] [--context-ceiling N] [--headroom-tokens N] [--growth-tokens N] \
  [--fresh-successor] [--active-transactions] [--open-items N] [--active-claims N] [--standing-role ROLE] \
  [--non-top-level] [--provider PROVIDER[/MODEL]] [--thinking LEVEL] [--role ROLE] [--cwd DIR] [--record-decision]
```

1. **Pre-compaction cost/quality decision (`bin/ade_lifecycle.py`):** compares actual context utilization/headroom (auto-probed via `bin/context-watch --json` when omitted, with provider-specific context readers for Codex, Antigravity, and Pi/OpenCode; Codex prefers its active rollout to recognize compaction, then uses an available native used/window pair from Paseo if the rollout is absent, and an input-only reading has unknown utilization without an explicit ceiling), expected next-work growth, compaction cost (~150k tokens) against cold-start + checkpoint + working-knowledge transfer cost, active transactions, and standing roles (`load-watch watcher show --json` with disk/chain fail-closed verification and merged disk/chain `ade.role`). `~81%` is an illustrative usual transfer zone for durable external-wait tails, not an unconditional cutoff: fresh successors (`< 60%`), active in-flight transactions below the wall (`< 88%`), deep `complex_code` working knowledge below the wall, and unavailable/stale/below-floor successor pools stay in-session (`keep_working`, or `compact` at `>= 88%` wall). When context utilization cannot be measured (`context.pct` is `null`, `compaction_risk: "unknown"`), top-level sessions that do not select `finish_archive` (including `done` sessions blocked by a standing role or unreadable claims) return the distinct `keep_working_context_unknown` decision (rather than `keep_working`) so callers never report an unmeasured session as verified-healthy. Standing roles and unreadable `ade_claims` never receive `finish_archive`.
2. **Per-handoff route & effective router floor:** passing `--work-profile <PROFILE>` (or `--auto-route`) to `bin/ade-self-session handoff` evaluates eligible pools via `bin/route_agent.py plan --json` against each pool's **effective router floor** (`max(default_floor=15%, reserve_floor, plenty_min, estimate_floor, repo_scope_floor)` — surfacing why e.g. `codex` at 20% remaining is below its `estimate_floor(codex:judgment)=25%` even while above `aiuse`'s 5% display floor). Cheaper qualified leads are preferred for `external_waits`/`coordination`; `complex_code`/`security_review` escalate to `judgment`; frontier models (`astra`, `fable`) are never automatically selected or inherited on handoff (explicit `--provider PROVIDER/MODEL` is required); unattended mode is verified via `mode_plan` (keeping non-Pi -> Pi cross-provider handoffs blocked unless explicitly requested); and `lifecycle_routing` is recorded on the handoff transaction (and `--record-decision` appends an atomic `0600` `O_NOFOLLOW` JSONL line with 1 MiB tail rotation to `<state-dir>/lifecycle-decisions.jsonl`).
3. **Canonical YAML `goal:` serialization & validation:** `claude/hooks/handoff-tools/session_log.py` serializes frontmatter with `width=10000` for single-line scalars and YAML `|` block scalars for multiline strings so long or multiline `goal:` values never wrap into multiline unquoted plain scalars, and `bin/ade_handoff_verify.py` rejects multiline unquoted `goal:` scalars (while accepting YAML `>` / `|` block scalars including indent-before-chomp headers like `>2-` and balanced internal quotes) to align with `bin/ade_self_session.py:checkpoint_frontmatter_goal`.

### Routing scope and scope changes

Give `handoff` both the remaining `--work-profile` and a `--scope-profile` based on the whole checkpoint. A brief can have
an `external_waits` tail inside a `complex_code` research or architecture session. The router uses the more demanding
profile. A structured top-level `ade.box=LEAD` or recognized lead role keeps judgment routing and high effort where the
target exposes an effort setting. On older briefs, a research, architecture, implementation plan, or migration plan
signal in both a checkpoint heading outside fenced examples and the predecessor's live tab title also raises the floor. Title evidence cannot
assign a lead role or lower the floor. Scope validation binds the routing decision to the checkpoint's preserved bytes.

The successor reviews the entire checkpoint and includes the declared `scope_profile` in its acknowledgement when the
transaction records an `attested_scope_profile`. If the scope cannot be attested, preserve the predecessor and report the
disagreement. Protected routes require confirmed high effort at acceptance or a verified modeless Pi plan. An automatic
replacement reroutes with the prior scope floor. A changed checkpoint requires a fresh `--scope-profile` if the prior
attempt attested one. Replaying a pending attempt with a different work profile is refused.

When a later request expands the work, check the active handoff before starting the expanded work.

```sh
bin/ade-self-session check-scope --record /absolute/path/handoff-PREDECESSOR_UUID.json --work-profile complex_code
```

`scope-ok` exits 0. `scope-upgrade-required` exits 1 and supplies `recommended_handoff_args` for routing the expanded
scope. `scope-unverified` exits 1 when automatic-route evidence or required effort readback is missing. The check is read-only and uses live
successor model and effort readback. A successor already verified at judgment and high effort can accept work at that
level without a second handoff.

### H.1 Delegating from a Herdr pane (2026-12-05)

A Herdr-hosted session has no `$PASEO_AGENT_ID`, so it cannot be a Paseo lead until its pane has a Paseo binding. To hand work
to a new Paseo tab: `route_agent.py plan ... --cwd ~/src/REPO` (no `--lead`; in a Herdr pane it emits `--lead <your pane id>`, as does
`--lead none` or `herdr`), then run the `Choice.dispatch` line as printed. `ade-worker-run --lead herdr|none|<pane id>` (another pane's id needs `--on-behalf-of-lead`) binds the pane to
its Paseo agent through `bin/xmsg herdr-bind --pane <pane> --json` (`bin/ade_herdr_lead.py`; reuses a live `herdr-pi` /
`herdr-generic` binding, creates one when the pane runs a detected agent, never for a plain shell) and launches with that
agent id as `ade.lead`, so worker reports and acks reach the pane through the binding. Fails closed (exit 1, nothing launched)
when `$HERDR_PANE_ID` is unset, the bind fails or returns no agent id. Inside a Paseo agent (`$PASEO_AGENT_ID` set), `herdr`,
`none` and that session's own `$HERDR_PANE_ID` all mean the agent itself: its own id, no binding, with or without
`--on-behalf-of-lead`; only a different pane id is bound. `rename-main` still takes a full id. Finishing: `bin/ade-request-archive` resolves the same binding.

## J. Fenced cross-host headless lead migration (Phase 2D, 2026-12-09)

Headless repo leads can relocate across enrolled fleet hosts (`bigmac`, `vps-hub`, `mac`) at natural boundaries (`bin/ade-lead-of ensure` and `bin/ade-self-session handoff`) using single-epoch `ADE_FLEET_LEADS_V1` CAS authority (see [`docs/fleet-load-distribution.md`](fleet-load-distribution.md) §XII.E). Human-opened unlabeled chats and hardware-bound repos with `.ade/fleet.toml` `lead_host = "local"` always stay local.

```sh
# Opt in as a headless lead and allow fleet host placement on handoff
bin/ade-self-session handoff --checkpoint FILE --quiesced --headless --migrate-host auto

# Step 3 recovery if the remote successor fails to accept before fence_deadline_ms (120 s)
bin/ade-self-session rollback-fleet --record /abs/state/handoff-PREDECESSOR_UUID.json
```

1. **Step 0 preflight & artifact staging (`--migrate-host auto`).** Checks explicit `ade.lead_mode=headless` opt-in, `.ade/fleet.toml` `lead_host`, clean git worktree, empty stash, clean/pushed submodules, zero unpushed commits (including detached `HEAD`), zero active local `ade_claims`, and zero in-flight workers or unacked `.done` markers. Any blocker degrades cleanly to a normal local handoff (`fleet_migration.outcome: "local_fallback"`). When another headless host is selected via `ade_fleet_router.select_host_for_slice(kind="lead", ...)`, the checkpoint, Tier-1 `SESSION_LOG.md` (`/baton`), and transaction record are staged and SHA-256 verified on the destination host with destination-valid paths before fencing the predecessor; staging failure likewise falls back cleanly to a local handoff without fencing.
2. **Step 1 fence & standby spawn.** `begin_lead_transfer()` CAS-transitions `ADE_FLEET_LEADS_V1` from `active(E, owner=P)` to `transferring(E, candidate={target_host, target_server_id, attempt_id, fence_deadline_ms: now+120s})`. While `transferring`, `bin/ade-paseo-guard` / `bin/ade_send_guard.py` refuses external sends to `P` (`exit 4`). The successor `S` is spawned in standby on `--host <target_server_id>` with destination-valid checkpoint/record/ack paths, `ade.lead_mode=headless`, and `ade.predecessor_server`.
3. **Step 2 atomic `accept` & Step 3 cross-host `finish` / `rollback-fleet`.** `S` runs `bin/ade-self-session accept` on its own host, executing the sole atomic NATS CAS `transferring(E, attempt_id) -> active(E+1, owner=S, predecessor=P)`. Once committed, `bin/ade-self-session finish` on `S`'s host verifies `S` locally and retires `P` on `P`'s daemon via `--host <predecessor_server_id>` (if `P`'s host is temporarily unreachable across a network blip after `S`'s commit, `finish` records `predecessor_retirement: "deferred_to_predecessor_reconciler"` so `P`'s own host reconciler archives `P` locally). If `S` never commits before `fence_deadline_ms`, `P` runs `bin/ade-self-session rollback-fleet --record FILE`, which CAS-bumps `epoch` to `E+1` (`status: "predecessor-restored"`), permanently fencing any late `S` whose `accept` then fails closed.

