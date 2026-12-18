# ade-git-guard — git hooks guard the refs, a small shim guards the rest

**Built 2026-10-24 (isolation slice W1); redesigned 2026-10-25 ("O2", PR 59).** A seatbelt, not a sandbox: it stops an
agent's accidental or careless git, not one that works at it. Code: [`libexec/git-hooks/`](../libexec/git-hooks/)
(`reference-transaction`, `pre-push`: bash 3.2 stubs), [`bin/ade-git-guard`](../bin/ade-git-guard) (bash front door,
installed as the PATH shim `libexec/agent-bin/git`) and [`bin/ade_claims.py`](../bin/ade_claims.py) (claim library, hook
rules, shim rules). The module docstring of `ade_claims.py` is the rule-by-rule reference; this page is the operator's
summary. Tests: `tests/test_ade_git_hooks.py` (the real git, the hooks), `tests/test_ade_git_guard.py` (the shim, the
claim library).

## Why two enforcement points (2026-10-25)

Nine adversary rounds (r1-r9) each found another argv spelling of the same final event: git writes `refs/heads/<claimed>`
(`fetch . main:heads/cb`, `pull --set-upstream`, `--multiple --no-multiple`, `remote -v update`, `-c fetch.parallel=4`,
`--namespace`, `--attr-source`, `--shallow-file`, the default remote ...). A parser of git's grammar is always one release
behind it. Git's `reference-transaction` hook is called for every ref update of every command, in `prepared` with the
fully resolved ref name, and a non-zero exit aborts the transaction. So:

1. **Refs are guarded where git has already done the resolving: the hooks.** The same event is refused whatever argv wrote
   it. Nothing in the hook parses an option.
2. **The shim guards only what a hook cannot see** (a foreign workspace, the shared checkout's destructive forms, worktree
   verbs, rename/copy destinations), and **fails closed** on what it cannot read: under the old design a parser miss was a
   bypass, now it is a false refusal with a readable message.

## Integration status (2026-10-25; re-based 2026-11-07; plugin scaffold 2026-11-09; W2 follow-up + W3+W4 draft 2026-11-09; doctor probe + W2 `--ttl`/dry-run 2026-11-10)

The guard, the hooks and the claim library exist; claims carry an owner and expire (`ade_claims.py new --ttl`, default
72 h; `ade-git-guard claim ls`, slim-down E8). **A thin Paseo plugin lives at
[`plugins/ade-claim/`](../plugins/ade-claim/)** (W2 / E8 F4 + W2 follow-up + W3 + W4 draft):

| Wave | Hook | What |
|---|---|---|
| W2 | `worktree.create.after` (waiting) | `ade_claims.py new --ttl` from `{ worktree.path, worktree.branch }` plus `git rev-parse HEAD` and optional `remote.origin.url` (TTL defaults to 72 h; override with `ADE_CLAIM_TTL`); then trusted `ade-git-guard install <path>` (soft-fails on exit 73/78 or a missing binary so create is not rolled back). Observe mode (below) logs the planned argv and skips both `new` and install. |
| W2 follow-up | `workspace.archive.after` (notification) | If an active claim exists for `workspace.cwd`, run `ade_claims.py release --id` (worktree teardown can still be pending). |
| W3 | `agent.open.before` (waiting) | If an active claim exists for `request.cwd` **and** is unbound or owned by `request.agentId`, merge `ADE_CLAIM_ID=<claim id>` into the launch env (covers create's first open and resumes; never exports a foreign claim id). |
| W3 | `agent.create.after` (notification) | If a claim for `agent.cwd` is unbound or already this agent, run `ade_claims.py bind-owner` (refuses overwriting another `owner.agent`). Cannot set env: Paseo's after-hook is fire-and-forget. |
| W4 | `agent.open.before` (waiting) | Prepend trusted `libexec/agent-bin` to `PATH` so `git` resolves to the `ade-git-guard` shim (`ADE_AGENT_BIN` or `libexec/agent-bin` beside the plugin install). |

### W2 hook path (design, 2026-11-10)

Paseo fires `worktree.create.after` after a worktree exists on disk. The plugin's pure planner
(`planWorktreeClaimCreate` in `plugins/ade-claim/server/claim-lib.mjs`) builds
`python3 <trusted ade_claims.py> new --id … --path … --branch … --base-sha … --created-by paseo-ade-claim-plugin [--repo-origin …] --ttl <hours>`
without spawning. The live hook then either:

1. **Observe** (default; see *Observe mode* below): log that argv (including `--ttl`) and return — no registry write, no `ade-git-guard install`. Safe for Mac dry-runs before `paseo plugin install` enables the plugin for real.
2. **Create**: `spawnSync` the planned argv; on success soft-run trusted `ade-git-guard install <path>`.

Helpers are never taken from the agent's worktree (untrusted): only `ADE_CLAIMS_PY` /
`ADE_GIT_GUARD` / `ADE_AGENT_BIN` or `bin/ade_claims.py` / `bin/ade-git-guard` / `libexec/agent-bin` beside the
plugin install. Claim lookup prefers `<git-dir>/ade-claim`, then `ade_claims.py list --json --state active`
filtered by path. It is **not installed or enabled on the operator Mac yet**; nothing creates, installs or
releases claims in a live session until `paseo plugin install` wires it (and it stays observe-only even then until the mode file says `enforce`). The operator may still run
`ade-git-guard install <repo>` once over `~/src/*` (the dangerous case is agent B in primary P moving Z's
branch: the hook must be in P; the shim also installs it the first time an agent runs a non-read command there).
The operator's shell and IDEs never go through the shim.

**Observe mode (2026-11-13, [#638](https://github.com/djbclark/djbclark-ade/issues/638) D1).** One predicate
(`resolveClaimMode`, `plugins/ade-claim/server/claim-lib.mjs`) gates **all four hooks**, not only W2: in `observe` the W2 create,
W2 follow-up archive release, W3 `agent.create.after` owner bind and W3/W4 `agent.open.before` (`ADE_CLAIM_ID` export + `libexec/agent-bin`
`PATH` prepend) log their planned argv or env delta and return with no registry write, no `ade-git-guard install`, no env/`PATH`
change, and no throw. It is read **per hook call**, so no daemon restart: env `ADE_CLAIM_DRY_RUN` (truthy, i.e. anything but
`0|false|no|off|empty`) forces `observe`; otherwise `~/.local/state/djbclark-ade/ade-claim.mode` containing `enforce` enables
the hooks; `observe`, any other text, a missing file, a symlink, a file not owned by the user or group/world-writable, a
non-plain state dir, or more than 64 bytes all mean `observe` (fail safe: a fresh install observes). The state dir is
`<passwd home>/.local/state/djbclark-ade`, never `$HOME`. Every call appends one JSON line (`ts` UTC, `hook`, `mode`, `planned`,
`ids`) to `ade-claim-observe.jsonl` there (0600, rotates to `.1` at 1 MiB, lines capped at 4 KiB) for the D3 soak. This is the
claim-plugin switch only; the hard-refusal pilot below is separate.

**Doctor / catalog (2026-11-10, observe-only):** `config/install.toml` carries an `ade-claim` component with
`paseo_plugin = "ade-claim"`. `ade-install doctor` runs `paseo plugin ls --json` and reports `missing` when the
plugin is absent, `disabled` when it is installed but not enabled, and `ok` when enabled/running. It never runs
`paseo plugin install` or `enable`; apply skips/blocks the row (no `install_argv`). Unchosen (`chosen = false`)
so a missing Mac install is visible without failing the doctor exit code. See [`docs/install-catalog.md`](install-catalog.md).

**Hard refusal stays off** until the S4 six-case pilot below passes (queue item 5; staged enforcement of standing
order 9, adopted 2026-10-25). This page only scaffolds the pilot's cases and pass/fail criteria; it does not enable
PATH refusal, `~/.local/bin/git`, or any new refuse path.

## Commands

### Commit and publish (2026-11-12)

`git-commit-own [--no-push] [--allow-foreign-push] [--staged] "MSG" [PATHS...]` commits the selected paths
or staged index, then publishes automatically. Do not follow a successful normal invocation with a redundant
`git push`; inspect its publish receipt instead (`--no-push` deliberately opts out). Target precedence is an explicit
publish ref (a branch name, `refs/heads/NAME`, or `HEAD:NAME`), then the
configured upstream only when its branch name matches the current branch, then
`origin` with the current branch name. Use branch-scoped config, for example
`git config branch.task-name.commitOwnPushRef HEAD:master`, to opt only `task-name`
into publishing to master. `branch.task-name.commitOwnPushRemote` can replace
`origin` for that explicit target. Alternatively enable `extensions.worktreeConfig`
and set both `git config --worktree commit-own.pushBranch task-name` and
`git config --worktree commit-own.pushRef HEAD:master` (and optionally
`commit-own.pushRemote` with `--worktree`). Shared local/global `commit-own.pushRef`
or `commit-own.pushRemote` settings are refused; they would leak into sibling
worktrees. Git can copy worktree config when creating a sibling, so the alias
requires that branch binding and is skipped when the current branch differs.
Branch-scoped keys take precedence over the worktree-scoped aliases.
A mismatched upstream inherited
from `git worktree add -b NAME PATH refs/remotes/origin/HEAD` (the hand route; `bin/ade-new-worktree` starts from a sha, so its branches have no upstream) is skipped with a stderr
notice naming it and explaining the opt-in; it is never an implicit push target.

Publishing fetches an existing target and rebases onto it when needed. A dirty
index or worktree (including untracked files) prevents that rebase. Unrelated
histories and replaying commits reachable from remote-tracking refs are refused.
Rebasing runs in a disposable linked worktree; conflicts and cleanup never reset
the working checkout. Before adopting the rebased commit, the tool checks that
the original checkout stayed unchanged and uses `reset --keep` to preserve edits
that overlap that final step. `rebase.updateRefs=false` prevents moving other
local branches. Cleanup failures retain the temporary worktree and name its path
without hiding the rebase error. No autostash or force-push is used.

The ADE guard refuses `reset --keep` in an unclaimed shared checkout. Automatic
publishing therefore stops safely there when rebasing is needed, retaining the
local commit and reporting the guard error; rebase and publish from a claimed
task workspace. This helper does not relax that guard. The normal exclusive-writer
workspace contract also applies to the final checkout update.

Before contacting a target, the helper resolves every push URL and applies the
existing [upstream review gate](upstream-review-gate.md)'s shared `gated_url` policy.
For a single resolved push URL, it checks the exact host and case-insensitive owner
against [the push allowlist](../config/push-allowlist.toml). HTTPS, HTTP and SSH
(including scp-style SSH and listed SSH aliases) use the host from the URL text.
Authorities accept a hostname, an optional numeric port in scheme URLs, and an
optional plain username. Repository paths must be an unescaped `OWNER/REPO`.
Malformed authorities or repository paths cause exit 3, including with the override.
SSH configuration, transport helpers, proxies, and hooks can affect routing after
this URL-text check. The helper does not inspect those settings.
A foreign destination causes exit 3 and leaves the commit local. For a deliberate
foreign push, pass `--allow-foreign-push`; the helper logs the override to stderr.
Local paths and local `file://` URLs can publish directly. A sentinel such as
`DISABLED` skips publishing with exit 0.
Publishing also requires exactly one resolved push URL matching the resolved fetch URL.
Different fetch/push endpoints or multiple push URLs cause exit 3 before any
remote contact, naming the remote and advising `--no-push` and explicit publishing.
It refuses GitHub targets owned by CFEngine or NorthernTechHQ even though the push
runs as a subprocess. The upstream review gate still applies with `--allow-foreign-push`: the operator can use
`--no-push` and publish explicitly through the normal shell review gate and its
operator-only override. Install this helper through the normal source-linked ADE path
so its policy module and allowlist are available. The allowlist is read relative
to the installed script and requires Python 3.11 or later for TOML parsing.
Missing policy files or a TOML parser failure prevent automatic network publishing.

Publish failures exit **3** with `PUBLISH FAILED`, the remote, target ref and Git
error on stderr; the successful local commit is retained (possibly rebased).
Commit failures retain Git's status. Fix the problem and publish the existing
commit explicitly rather than retrying the commit command. `--no-push` commits
locally without contacting a remote. A detached HEAD requires explicit publishing
or `--no-push`. As with any branch push, publishing includes all unpushed commits
on the branch, including commits by other authors.

| Command | What |
|---|---|
| `git ARGS...` (the shim) | Run the real git, or refuse: exit 77, the reason on stderr, one line in `guard.log`. |
| `ade-git-guard git-ARGS...` | The same, called by name. |
| `ade-git-guard install [DIR]` | Write the chain-preserving hook stubs into `$(git rev-parse --git-common-dir)/hooks` of DIR's repository (one install covers every linked worktree). Idempotent. An existing hook of the same name is renamed `NAME.pre-ade` and runs after ours. Exit 0 ok, 2 not a repository, 78 `core.hooksPath` is set (git would never run the stubs; unset it or call the stubs from the directory it names), 73 `NAME.pre-ade` is already in the way. |
| `ade-git-guard --real-git` | Print the git the guard would run. |
| `ade-git-guard claim ls [--state active\|released\|merged\|expired] [--json]` | List what the claim registry holds: id, state, branch, owner, path, `expires_at` (2026-11-06; until then the listing was only `ade_claims.py list`, PLAN C5). Exit 2 for any other `claim` verb. |
| `ade_claims.py new --path DIR [--id ID] [--branch B] [--base-sha S] [--owner-agent A] [--ttl HOURS] [...]` | Create a claim and its pointer; it expires after `--ttl` hours (default 72, 0 = never); exit 3 id exists, 4 path held by another owner's active claim. Defaults (2026-11-21, queue 87): `--id` is generated (`<dir name>-<UTC time>-<4 hex>`; a released claim keeps its id, so an explicit existing `--id` exits 3 with a hint to omit it); with no owner flag at all (`--owner-agent`, `--owner-record`, `--owner-session`) `--owner-agent` is `$PASEO_AGENT_ID` when that is a Paseo agent id (a note on stderr says so), else exit 2 naming `--owner-agent`: `new` never runs with no owner flag at all unless `--ownerless` says so (the ade-claim plugin's `worktree.create.after` passes it, since `bind-owner` completes that claim; `--ownerless` with an owner flag is exit 2; a non-UUID `--owner-agent` such as `codex` still counts as an owner flag). An in-process sub-agent inherits its parent's `PASEO_AGENT_ID`, so its ownerless `new` is the parent's claim, and the same-owner rule below lets it supersede the parent's own active claim on that path: a sub-agent that must not touch the parent's claim passes `--owner-agent`/`--owner-session` of its own. `--owner-record` is `--owner-agent` when that is a Paseo agent id (a lowercase UUID; a harness label like `codex` is not), which gives the bind-owner shape (`owner.agent == owner.record`) only when no `--owner-session` is passed (`_bind_owner_shape` needs no session; with one, neither the M1 rule nor the `owner.agent` rule of `is_mine` applies, and `rebind-owner` refuses: the claim is bound to that session); `--branch` is the branch `git -C DIR symbolic-ref -q HEAD` names (`refs/heads/` stripped, so a same-named tag cannot turn it into `heads/NAME`) and `--base-sha` is `git -C DIR rev-parse HEAD`, both read with `GIT_DIR`, `GIT_WORK_TREE`, `GIT_INDEX_FILE`, `GIT_COMMON_DIR` and the like removed (git exports them to hooks), and exit 2 names the flag to pass when DIR is not a git worktree, HEAD is detached, or the branch is unborn (`--base-sha`). `new` prints the claim file, and a generated id is that file's name without `.json` (what `release --id`, `bind-owner --id` and `ADE_CLAIM_ID` take); an explicit empty `--id ''` is exit 2, not a generated id. A same-owner re-claim (the same `owner.record` or `owner.session`, so the same `--owner-agent` UUID) of a path supersedes the owner's own active claim: the older one is released in the same lock and `new` exits 0. Worker form: `new --path WT --owner-agent W` (or `new --path WT` inside the worker's own session). |
| `ade_claims.py list [--state S] [--json]` | What `claim ls` runs. |
| `ade_claims.py bind-owner --id ID --owner-agent A [--owner-record R] [--owner-session S]` | W3: initialize/complete `owner.*` on an active claim (what `plugins/ade-claim` runs from `agent.create.after`); refuses replacing a different existing owner, exit 2 missing/inactive/usage/conflicting owner. For an ordinary writer transfer, first prove the previous writer's processes exited, explicitly release its claim, then create a new claim for the next writer. Announce readiness only after a successful result and registry readback; calling `bind-owner` is not proof of transfer. |
| `ade_claims.py rebind-owner --id ID --from-agent OLD --owner-agent NEW --owner-state archived\|gone` | Q4 (2026-11-20), **plugin use only** (a manual transfer is release + new): `plugins/ade-claim` runs it from `agent.create.after` after one `paseo agent inspect` proved OLD archived (`Archived: true`) or gone (`AGENT_NOT_FOUND`). Compare-and-swap under the registry lock on an active claim whose owner is exactly the `bind-owner` shape for OLD (`owner.agent == owner.record == OLD`, no `owner.session`); `owner.agent`/`owner.record` become NEW, `owner.session` is cleared, `history` gets a line with the proven state. Exit 2 and nothing changed when the claim is missing, released/merged/expired, owned by anyone else, or not that shape (a harness label like `codex` is never taken). It reads no handoff record (queue Carried 58 a). Same re-open caveat as `successor-of`. |
| `ade_claims.py delegate --id ID --owner-agent NEW [--from-agent OLD] [--reason TEXT]` | Live-lead handover (2026-12-01, `#1182`): compare-and-swap an active `bind-owner`-shaped claim from a live lead UUID (`--from-agent`, defaulting to `$PASEO_AGENT_ID`) to a spawned worker UUID (`--owner-agent`) under the registry lock, appending a `delegated from OLD to NEW (...)` history line. Used by `ade-worker-run --rebind-claim` (while an `--ownerless` pre-created claim on `--worktree` or linked-worktree `--cwd` is auto-bound via `bind-owner` at launch without needing `--rebind-claim`). Exit 2 and nothing changed on non-UUID ids, missing/inactive claim, wrong owner, or session-bound claim. |
| `ade_claims.py successor-of PRED --record handoff-UUID.json [--self-session-state DIR]` | cl-succ: self-handoff takeover, caller = `PASEO_AGENT_ID`. Every active, unexpired claim owned by PRED gets the caller as `owner.agent` (same claim id), under the registry lock, with a `history` line `rebound from PRED by self-handoff TOKEN`; prints `{"rebound": [ids]}`. Exit 2 and nothing changed unless the record sits directly in the self-session state dir as a regular `handoff-<uuid>.json`, is `archived` (an `acknowledged` record is what `finish` leaves when it refuses to retire a live predecessor), and names PRED as predecessor and the caller as successor. A released or expired claim is never revived; a caller the record does not name is refused. This guards against accidents, not forgery: `PASEO_AGENT_ID`, the record and `--self-session-state` (tests only; it moves the state-dir anchor) are all self-stamped (AGENTS.md Trust). The rebound claim's `owner.record` becomes the caller and `owner.session` is cleared; a Claude Code agent opened before a rebind (this one, or `rebind-owner`) has no `ADE_CLAIM_ID`, but no re-open is needed (M1, 2026-11-21): `caller_ident` carries its `PASEO_AGENT_ID` and `is_mine` accepts that id only when it equals `owner.record` of a claim in this shape (`owner.agent == owner.record`, no `owner.session`), and never when `ADE_CLAIM_ID` is set (so a process that inherits a Paseo agent's `PASEO_AGENT_ID`, such as a nested `claude -p`, is that agent for these claims). `ade-self-session finish` also lists any claim the predecessor owned just before its archive that another agent took meanwhile (the ade-claim plugin's rebind) as `claims_not_rebound` instead of dropping it silently (M2; docs/self-session.md). Claims that only list PRED in `allow` or `lead` are not moved. `ade-self-session finish` runs this once the predecessor is archived (also on a re-run of an already archived record) and saves `rebound_claims` (or `claims_rebind_error`) in the record; a rebind failure never fails `finish`. `workspace.archive.after` still releases nothing for `workspace_placement=existing`: the claim stays active and moves to the successor. |
| `ade_claims.py release --id ID` | W2 follow-up: mark a claim `released` (what `plugins/ade-claim` runs from `workspace.archive.after`); idempotent when already released/merged; exit 2 missing/usage. |
| `ade_claims.py guard -- GIT_ARGS...` | What the shim runs. |
| `ade_claims.py hook-ref STATE`, `hook-push REMOTE URL` | What the two hooks run (stdin is git's). |

Exit codes: 77 = refused (`EX_NOPERM`); any other code of a shimmed call is the real git's (a call a hook refused ends
with git's own 128 and `fatal: ... aborted by the reference-transaction hook`). Every `ade_claims.py` subcommand exits 0
ok, 2 usage, 3 id exists, 4 path owned by another owner's active claim, 77 refused; `install` also 73 and 78
(78 also when git does not say whether `core.hooksPath` is set; an empty `core.hooksPath` is "set").

## Claims: owner and expiry (trimmed 2026-11-06, slim-down E8, D9)

A claim names its owner (`owner.record`, `owner.session`, `allow`) and, since 2026-11-06, when it stops guarding
(`expires_at`, set by `new --ttl`, default 72 h). An active claim past its `expires_at` is **expired**: the shim and the hooks
treat its workspace as unclaimed, `claim ls` shows it as `expired`, and another owner may claim the path. Expiry is read, not
written, so an agent that died never leaves a workspace guarded for good; a record with no `expires_at` (all records before
2026-11-06) never expires, and one that does not parse keeps the protection on. The CLI verbs `show`, `find` and
generic `set-state` had no caller and were removed the same day (the library functions stay for the guard, the hooks and the
tests); `release` returned 2026-11-09 for the ade-claim archive hook. A claim is ended by `ade_claims.py release --id`
(or `ade_claims.set_state(id, "released")`), or simply expires.

**Legacy records (2026-12-18, #1641).** Older claim files may carry `owner` as a plain agent-id string and the workspace path
under `worktree` instead of `path`. The reader maps them to the current schema: a string owner becomes `owner.agent` (no
`owner.record`, `owner.session` or model), and `worktree` is the path when `path` is empty or missing. Such a claim
therefore guards its path, shows its owner in `claim ls`, and `successor-of` rebinds it, writing it back in the current
schema (dict `owner`, `path`). A non-string `owner` or `worktree` still reads as ownerless or pathless, never as an error.

## Who is guarded

When Codex shell environment filtering leaves `PASEO_AGENT_ID` absent, an exported `CODEX_*` marker routes
non-read Git calls through the Python guard. The ref hooks already recognize the same prefix. Codex CLI 0.172.0
app-server `command/exec` retained `CODEX_APPLY_PATCH_PRESERVE_LINE_ENDINGS` under both `inherit = "core"` and
`inherit = "none"` (verified 2026-11-25). Marker-free shells keep the shim's zero-Python path. The marker triggers
a lookup, and a bounded walk recovers identity only from same-user Codex app-server ancestors. Conflicting
ancestors leave the caller unidentified and guarded. An explicitly blank ID opts out of recovery. A standalone
call reaching Python returns without installing hooks.

The shim and the ref hooks (`reference-transaction`, `pre-push`): agents only (`ACP_RUN_AGENT=1`, a nonempty
`PASEO_AGENT_ID` from native `paseo run` (Wave 6, 2026-11-10), or `ADE_CLAIM_ID` set). A human shell, git's own hooks
(`GIT_INDEX_FILE`) and pre-commit (`PRE_COMMIT`) are never refused. The hooks also treat a caller with `CLAUDECODE`,
`OMPCODE` or `CODEX_*` set and no claim identity as an agent that may write nothing claimed. A shim crash, a missing
`python3` or an unexpected exit **fails open** (a warning on stderr, the real git runs).

**Who the guard thinks you are, and whether a claim is yours** (`caller_ident`, `is_mine`; claim-guard, 2026-11-21). The identity is
the first of `ADE_CLAIM_ID`, the Claude Code session id, `PASEO_AGENT_ID`. A claim is yours when that identity is its id, an
`owner.record`, an `owner.session` or in `allow`; and, for a caller that has a `PASEO_AGENT_ID` and no `ADE_CLAIM_ID`, when that id is
the claim's `owner.agent` while the claim has no `owner.session` (a session binding is deliberate: a nested `claude -p` or a successor with its own session that inherits the id is still refused) and a Paseo agent id (a lowercase UUID; `codex` or any label never matches) or `owner.record` of an
`owner.agent == owner.record` claim with no session (M1). So a lead that pre-creates a claim for a worker does `new --path WT --ownerless`
(automatically bound at launch by `ade-worker-run --worktree WT` or linked-worktree `--cwd WT`), or creates its own claim and passes
`ade-worker-run --rebind-claim` (which delegates the claim via `ade_claims.py delegate` once the worker's agent id is returned):
the worker passes the guard in any TUI, also after a resume (an `--env` of `paseo run` is lost on resume, so `ade-worker-run`
exports no `ADE_CLAIM_ID`; a stale one also outranks the other ids). An `ADE_CLAIM_ID` names one claim: after `new` supersedes it
(a same-owner re-claim), `new` prints a note on stderr, and the caller must export the printed id or unset the variable, else
every write is refused as `foreign-claim`. Trust level: `PASEO_AGENT_ID`, `ADE_CLAIM_ID` and the owner fields are all self-set text; anything
that inherits `PASEO_AGENT_ID` (a nested `claude -p`, an in-process sub-agent) is that agent. This stops accidents between
cooperating agents, not forgery (the accepted weakness of [peer-trust.md](peer-trust.md), AGENTS.md Trust). A refusal that
names the caller itself as an owner says so and never tells it to message itself; it offers `bind-owner` only when that can succeed
(`owner.agent` empty or the caller's own Paseo agent id, and the claim has no `owner.session`: `bind-owner --owner-agent` alone leaves a session in place, so a session-bound claim still refuses the caller after a bind that exits 0; any `--owner-session` value replaces or clears it (an empty one clears it, another session's id moves the binding to that session), and the refusal never advises that) and otherwise advises `release` plus a new claim; for a session-bound claim that advice says to release only once the owning session has finished (while it is live the refusal is the guard working).

## The hooks (refs)

`reference-transaction` refuses in the `prepared` state only (`preparing` still has unresolved symrefs). Rules:

1. **Claimed branch.** An update of `refs/heads/<b>` (creation, update, deletion, a `0 0` line) while another owner's
   active claim, of a repository whose `remote.origin.url` matches the claim's `repo_origin`, names `<b>` or has `<b>`
   checked out in its workspace.
2. **Foreign workspace.** A `HEAD` or `refs/heads/*` update while the hook runs in a workspace another agent claims (git runs
   hooks with the work tree as cwd and `GIT_DIR` exported, so `-C`, `--git-dir`, `checkout`, `switch`, `commit` there are all
   seen).
3. **Stash.** A `refs/stash` update in a linked worktree (refs/stash is shared by every worktree).
4. **`committed`** appends one line to `guard.log` per change to a claimed branch (actor, ref, old, new) and never fails; this
   records the actor even for a bypass.

`pre-push` refuses a push to `refs/heads/<b>` (deletion included) claimed by another owner of the repository the URL names.
`git push --no-verify` skips it, so the shim refuses that.

**Fail open (2026-10-25, round 10).** A hook that fails aborts git for everyone, the operator included, so the installed stub
runs the checkout's hook as a CHILD (never `exec`) and passes on only its documented refusal code, **77**; every other
outcome (the hook exits 1, 3 or 126, dies by a signal, is missing, python is missing or crashes, the 10 s alarm, git not
answering the origin question: see below) exits 0 and lets git proceed, for agents and humans alike. (Before round 10 the stub `exec`'d
the hook, so a Bash-level crash aborted git; tests now cover that layer.) **Fast path:** a caller with no agent
marker exits before anything else runs; an agent's call whose stdin names no `HEAD`, `refs/stash` or `refs/heads/` line
(a fetch of remote-tracking refs and tags) exits after one `grep`, without Python. Measured 2026-10-25, git 2.56: a fetch
of 500 updated branches opens ~500 reference transactions (one per ref); the test shows Python starts zero times for it.
A hook never runs a ref-writing git (the transaction's locks are held); the one thing it asks git is `git --git-dir <common>
config --local --includes --get remote.origin.url` (no ref lock), so the URL that matches a claim is git's answer: a trailing
`# comment`, quotes and `[include]`d config are handled by git. **Which scopes the question reads (round 11, 2026-10-25):** the
repository's own config file and the files it includes, and nothing else. The caller's command-line config (`-c`,
`GIT_CONFIG_COUNT/KEY_n/VALUE_n`, `GIT_CONFIG_PARAMETERS`), the global and system files, `HOME`, `XDG_CONFIG_HOME`,
`GIT_CONFIG_*`, `GIT_DIR` and `GIT_COMMON_DIR` are removed from the question's environment as well as ignored by `--local`, so a
caller cannot change the URL the claim is matched against (before round 11, `git -c remote.origin.url=/x branch -f cb main` did).
Asked of the common dir (a linked worktree's own git dir has no `remote.*`). **An unanswered question (timeout, cannot start, a
repository config or include that fails for this question only, e.g. `includeIf "gitdir:<common dir>"` is true for the hook's
`--git-dir` and false for the caller's own git dir in a linked worktree) does not switch the claim rule off for an agent:** the
origin then reads as "" and matches a claim of ANY origin for that branch name, so the rule can refuse a same-named branch of an
unrelated repository, never miss the claimed one. Conversely, for an existing claim whose stored `repo_origin` is empty (2026-11-30,
Issue #1114), `claims_for_branch` resolves the claim's on-disk origin strictly when `claim["path"]` is itself the workspace root
(`_same_path(ws.root, path)` — never walking up into an enclosing parent repo) via the same isolated `_config_origin` lookup before
falling back to fail-closed wildcard matching (so a claim on `master` in `site-dann` with `repo_origin: ""` never blocks
`refs/heads/master` in `djbclark-ade`, while a missing, unreadable, or nested non-root path still fails closed). For a claim with a
stored `repo_origin`, `claims_for_branch` matches when either the stored origin or the same-root on-disk origin matches (preserving
protection across `git remote set-url` / org moves), and `ade_claims.py new` auto-populates `repo_origin` from `remote.origin.url`
when `--repo-origin` is omitted and `--path` is the workspace root. **Remote-less local repositories (2026-12-01):** when a repository cleanly reports both `remote.origin.url` and `remote.*.url` unset (`exit 1`) across its isolated `--local --includes` config, `claims_for_workspace_branch` (used by `hook_ref` and `guard` `branch -m/-c`) scopes branch matching by verified common git dir (`_claim_common_dir`, matching claims in the same repository or its linked worktrees and failing closed only for orphan missing-path claims with empty `repo_origin`), while config/include errors, blank URLs, or unresolved linked `commondir` still fail closed to wildcard matching so a remote repo's active `main` claim cannot block commits in a greenfield remote-less repo. A human never reaches this (the fast path exits before Python). **Not
guarded (same uid):** a caller that sets `ADE_REAL_GIT` to a program of its own (the question is then answered by that program)
or `ADE_PYTHON` to one that exits 0 defeats the hook the same way it defeats the stub's own interpreter lookup.

**`pack-refs`/`gc`.** `git pack-refs --all` reports every ref it packs as `0 <sha> <ref>` and every loose ref it prunes as
`<sha> 0 <ref>` without changing a value, so beside any claim it would be refused. The stub exports its parent pid
(`ADE_HOOK_GIT_PID`); when that process is an executable named `git` (its real path: `/proc/PID/exe` on Linux, `sysctl
KERN_PROCARGS2` on macOS) whose exact argv, parsed word by word, names `pack-refs` (which `gc` and `maintenance` spawn), the
hook lets it through; its `argv[0]` must also be non-empty and named `git` (round 11: macOS pads the executable path with NULs
and the parse used to read an EMPTY `argv[0]` as padding, shifting argv by one word; it now counts the NULs beyond the padding
(`-(len(path)+1) mod 8`, measured arm64 2026-10-25) as empty leading arguments, and an empty `argv[0]` exempts nothing; tested with
`subprocess.run(["", "-C", "pack-refs", "branch", "-f", "cb", "main"], executable=REAL_GIT)`). A forged `argv[0]` such as `"git pack-refs"` does not count (the parse skips `argv[0]`; tested with
`subprocess.run(["git pack-refs", "branch", "-f", "cb", "main"], executable=REAL_GIT)`). **Residual (same uid):** a program
named `git` that sets a `pack-refs` argv and then runs the hook, or one that sets `ADE_HOOK_GIT_PID` to another process's
`pack-refs`, is believed. If neither /proc nor sysctl answers, nothing is exempted (a maintenance run beside a claim is then
refused; the operator reruns it). A real `branch -D` of the same packed ref is still refused (tested).

**Chain.** The installed stub runs the ade checkout's hook by absolute path (one copy of the logic; a checkout cloned with its `.git` from a claimed one, such as the retired cow pastures still on the Mac, whose `.git/hooks`
keeps working), then, if present, `NAME.pre-ade`. A refusal stops before the old hook runs. Install is atomic (temp file +
`os.replace`) and the stubs are bash 3.2 (tested with `/bin/bash -n`).

**Lazy install.** The shim's slow path installs the stubs the first time it meets a repository without them, after it has
allowed the call and before the real git runs, so the very first `git branch -f cb` an agent runs in an unprepared repository
is already guarded. Never in a directory that is not a repository, never while `git config --get-all core.hooksPath` says it is set (an empty
value counts: git then looks nowhere) or does not answer, never fails the user's command.

## The shim (what a hook cannot see)

Evaluated in order; the module docstring has every form.

1. **Fail closed.** A leading option git does not define, or one with no value (`unknown-option`); a subcommand that is not a
   git builtin, not an alias and not in `KNOWN_SUBS` (`unknown-subcommand`: external `git-foo` programs are refused; the
   operator can allow one call with the override). **`git commit-own MSG` goes through git's external-command lookup:**
   git would run the program `git-commit-own`, which the guard cannot read, so the shim refuses it as `unknown-subcommand`
   (confirmed 2026-10-25) while `git-commit-own MSG <paths>` called directly works (it is not a git call; the hooks still guard
   the refs it writes). Same for `git lfs` (run `git-lfs`) and any `git-foo`. The refusal text says so. Config on the command line or in the environment (`-c`,
   `--config-env`, `GIT_CONFIG_COUNT/KEY_n` read in full, `GIT_CONFIG_PARAMETERS`) whose key, after normalisation, is
   `core.hookspath` or starts with `hook.`, `include.` or `includeif.`; a `git config` write of such a key or `--edit`;
   and **`core.hooksPath` set, to any value, an empty one included, in the command, global or system scope as git itself says**
   (`git config --null --show-scope --get-all core.hooksPath`, run through the real git with the call's own options and the
   caller's environment, 5 s timeout: `HOME`, `XDG_CONFIG_HOME`, `GIT_CONFIG_GLOBAL/SYSTEM`, `[include]`d files; exit 0 = set,
   1 = unset) (`hook-config`). A repository's own (local or worktree) `hooksPath` is not refused for ordinary calls: the
   repository chose it (husky, pre-commit), the hooks do not run there, and `install` reports it (78). **When that local /
   worktree `hooksPath` is set and is not the ade-git-guard stubs directory** (the directory holds the canonical
   installed stubs that invoke `HOOKS_SRC`, each executable — a forged script that only embeds the stub marker is
   non-ade; a relative value is resolved from the process cwd after every `-C`, with `~/` expanded, when unambiguous;
   a `%(prefix)/…` (Git interpolates it; the shim does not) and a relative value while `--work-tree` /
   `GIT_WORK_TREE` is set (Git joins to cwd for `update-ref`, to the work tree for `commit`/`checkout`/`merge`)
   count as non-ade rather than inventing a path engine;
   `/dev/null`, empty, husky, non-executable copies, and any other path count as non-ade), **`push`, `fetch` /
   `fetch-pack` / `remote update`, `filter-branch`, and ref-writing subcommands are refused** (`hooks-path`, exit 77; §10 residual,
   2026-11-10): without the stubs the claim hooks never run. Plain `git branch <new>` is not among them (it cannot
   overwrite an existing tip without `-f`); force/delete/move/copy `branch` forms still are. An ade-stub `hooksPath`
   stays allowed. If git answers neither 0 nor 1 (timeout, a
   config file it cannot parse) the call is refused with that reason (`hook-config-unknown`): **the shim fails closed, the
   hooks fail open**. **acp-run's own config pairs (2026-10-30; `tools/acp-run` was deleted 2026-11-14, so this allowance is dead code kept until a follow-up removes it, `docs/queue.md` Carried 1):** while
   `acp-run` launched agents it put two `GIT_CONFIG_PARAMETERS` entries in every agent's environment,
   `hook.acp-run-identity.event=reference-transaction` and `hook.acp-run-identity.command=~/.cache/acp-run/git-identity-guard.sh`
   (a config hook that checks the git identity; a config hook only adds a hook, it cannot switch the hooks directory's off). The
   per-key rule exempts exactly those two pairs from environment configuration (PARAMETERS or legacy COUNT pairs; command value
   shell-decoded as exactly one argument and matched exactly to the expected guard path (or its realpath),
   with canonical shell quoting and no lexical path normalization), spending each environment occurrence once. Another value, a command-line copy via `-c` or
   `--config-env`, and every other `hook.*`,
   `include*` and `core.hooksPath` key stay refused. Native `paseo run` agents do not inherit those pairs. **`clone` and `init` copy a template directory (its `config` and `hooks` included) into the new repository
   (round 11, 2026-10-25; djbclark's ruling): the shim refuses every non-default template source** as `hook-config`: `--template`
   (any abbreviation, `=` or next word), `GIT_TEMPLATE_DIR` in the environment, `init.templateDir` set on the command line, in the
   environment or in any config scope but the repository's own (asked of git like `core.hooksPath`; unanswered is
   `hook-config-unknown`), and, for `clone`, a `-c`/`--config` whose key is a hook key (`core.hooksPath`, `hook.*`, `include*`)
   or `init.templateDir` (tested for `-c KEY=V`, `-cKEY=V`, a cluster `-qc KEY=V`, `--config KEY=V`, `--config=KEY=V`, `--conf=`).
   `[hook]` sections and `[include]` of files that set no `hooksPath` are no longer refused: measured
   2026-10-25, git 2.56, `hook.<name>.enabled=false` does not stop a hook in the hooks directory. `push --no-verify` (any `--no-v`
   prefix; `push-no-verify`) and `send-pack`/`http-push`, which never run `pre-push` (`push-plumbing`).
2. **Foreign workspace, coarse and read-only.** When the cwd, or any `-C`, `--git-dir`, `--work-tree`, `GIT_DIR` or
   `GIT_WORK_TREE` value the call types (even one a later option moves git away from), resolves under another agent's active
   claim, only an allowlist runs: `status`, `log`, `show`, `diff`, `rev-parse`, `ls-files`, `ls-tree`, `cat-file`, `blame`,
   `describe`, `rev-list`, `for-each-ref`, `grep`, `shortlog`, `name-rev`, `merge-base`, `version`, `help`, and the read forms
   of `branch` (a listing), `remote` (`-v`, `get-url`), `config` (`--get*`, `--list`), `worktree list`, `symbolic-ref`. `fetch`,
   `stash list`, `tag -l`, `ls-remote`, `show-ref` and everything else is refused there. `--output` of diff/log/show/shortlog and
   `grep -O` are refused where the guard is asked (the bash fast path for the allowlisted subcommands scans no argument: a
   stray file in another agent's tree is a nuisance, not lost work).
3. **Shared checkout (no claim):** `stash` (except `list`/`show` without `--output`), `reset --hard|--merge|--keep`,
   `checkout -f|-p|<path>`, `restore` of the work tree, `switch -f`, `clean`, `rm -f`, `commit -a`, `add -A|-u|.`,
   autostash, `rebase -x`, `!` aliases; also `stash show --output*` and `format-patch` file writes (rule `output-file`:
   no claim covers the target; plain `format-patch` uses `format.outputDirectory` when set). An abbreviated long option
   counts as the dangerous option it may stand for.
   Staging and work-tree discard commands can run in a standalone, remoteless repository strictly inside an
   OS temp directory (`/tmp`, `/var/tmp`, or the OS-assigned Darwin user temp directory). The guard resolves
   the paths, verifies the repo has its own `.git` directory and no linked worktrees, and checks for active claims
   on overlapping checkout paths or its common Git directory. Redirected Git metadata and submodule recursion
   disqualify a repo from the exception. The caller's `TMPDIR` cannot extend it.
4. **Linked worktree, even its owner's:** `stash`, `rebase -x`, `!` aliases.
5. **Targets no hook sees:** `worktree remove|move|prune` of a claimed worktree; the destination of `branch -m|-M|-c|-C` (the
   files backend reports a rename's source deletion to the hook, never its destination, and a copy not at all: measured
   2026-10-25; queued upstream, below); `stash show --output*` / `format-patch` `-o` / `--output*` / `--output-directory`
   (and plain `format-patch`, whose default is `format.outputDirectory` when set via `-c` / `GIT_CONFIG_*` / repo config,
   else cwd) when the output target is not inside the caller's active claimed workspace (`output-file`, 2026-11-09;
   `format-patch --stdout` allowed; unresolved `format.outputDirectory` fails closed).
6. **`worktree remove` of a directory another live process uses (`worktree remove: live process`, 2026-11-14, gg-01):**
   claimed or not, yours or not. git removes a worktree whose cwd an orphaned agent, editor or dev server still holds and
   leaves that process in a deleted directory (site-public-djbclark-orchard-wt, orphan claude PID 10129). The guard asks
   `lsof` (one all-process cwd listing, then `lsof +D <target>` for open files, 6 s each, `$ADE_LSOF_TIMEOUT`; inf, nan and junk read as 6 s, anything above 120 s is cut to it) and refuses
   with every pid, command and cwd or file (first 8, then a count). The caller's own process chain (the shim, the agent that
   ran it) is not "another user". **Fails open** when `lsof` is missing, fails or times out, or when `ps` cannot list processes for the caller-chain
   exclusion (a guard that cannot look must not stop `git worktree remove`; so a same-uid agent that sets `ADE_LSOF` or a tiny
   `ADE_LSOF_TIMEOUT` skips the check silently: it is a seatbelt, like item 13); a timed-out open-file walk leaves the cwd answer standing. `--force` does not bypass it
   (that flag is about a dirty tree); `ADE_ALLOW_LIVE_WORKTREE_REMOVE=1` for that one call, or the operator's
   `ACP_OPERATOR_APPROVED=git-guard` (logged as an override), does. The env var allows the live-process rule only: `--force` on an
   unclaimed worktree is still refused, and a pending `hook-config-unknown` refusal still wins over it; the operator override
   allows the whole call, as everywhere (below). A path lsof spells differently from the resolved one (control or non-ASCII bytes in the worktree's path, under some
   locales) is not matched in the cwd listing, so such a worktree is protected only by the `+D` open-file walk; on a very large
   tree that walk can hit its 6 s bound, and the check then fails open (lw-01, #693 review L3: documented, not bounded
   further). The module docstring files this rule as an "Also" under its item 4. `worktree move` and `prune` are not checked (a move keeps
   the directory's inode; prune only touches a directory that is already gone). Order: inside rule 5's target loop, after the
   foreign-claim refusal and before the `--force`-without-claim one. `ADE_ALLOW_LIVE_WORKTREE_REMOVE=1` is logged to guard.log as an
   `override` (the stderr line names it). The match is case-insensitive on macOS (lsof prints the on-disk case). Tests: `tests/test_git_guard_live_use.py`
   (fake lsof via `$ADE_LSOF`, plus one real-lsof test with a real child process).

**Removed in O2 (replaced by the hooks):** the fetch/pull/remote-update dry-run preflight, the push dry-run preflight, the
`update-ref`, `branch -d|-D|-f`, `checkout -B`, `switch -C` and `worktree add -B` target rules, the broader output-file
rules (`bundle create FILE`, `config --file`, `bugreport -o`, `--export-marks`; `stash show --output` / `format-patch -o`
into a non-claim tree were the O2 residual and are refused again since 2026-11-09, rule `output-file` below), the
shell-string `--check` analyser (and the Claude PreToolUse hook it was for, W5).

## What is NOT covered (2026-10-25)

1. **Writers that never run git's hooks:** libgit2, gitoxide, `jj`, an IDE's embedded git. Nobody here uses them for agents;
   if one appears, it needs its own rule.
2. **A harness that turns repository hooks off** (Hermes does in its trees: design report line 133): the shim is then the only
   guard, and it no longer judges refs.
3. **Repositories without the hooks.** The shim installs them lazily and the operator's one-time `install` pass covers the
   primaries, but a repository no agent has touched through the shim, a plain `git clone` in /tmp by an agent that then runs
   only fast-path reads, or one with `core.hooksPath` set, has none.
4. **`env -i`, `nix-shell --pure`, unsetting the markers:** the hook sees no agent marker and treats the caller as the operator.
   Same boundary as the shim. (A `HOME`/`XDG_CONFIG_HOME` redirected to a config that sets `hooksPath` IS refused by the shim
   since round 10; run through the real git by absolute path it is not.)
5. **`git branch -m|-c` destinations** only through the shim (above); **`--output` into a foreign tree** on the fast path.
6. **Writes that never open a ref transaction (listed 2026-10-25, round 10):** editing `.git/packed-refs` or a loose ref file
   directly (no hook runs; the shim cannot see a file edit), `git replace` and `git notes` (they write `refs/replace/*` and
   `refs/notes/*`, which no claim names; `replace` changes what a commit LOOKS like without moving the branch; **left out on
   purpose**, a claim protects a branch's tip, not the view of it). A repository's own non-ade `core.hooksPath` no longer
   lets agents `push` or write refs through the shim (§10, closed 2026-11-10); other calls there stay allowed.
7. Plumbing and maintenance stay the operator's call: `checkout-index`, `update-index`, `read-tree`, `fast-import`,
   `prune`/`repack`, `tag -f|-d` (claims name branches, not tags), `notes`, `replace`, `mv -f`, `add '*'`, and everything git
   itself spawns for the shim's rules (`bisect run`, `submodule foreach`, pagers, `!` aliases' children).
8. **Config-based hooks (git 2.54+, `hook.<event>.command`)** may let the W2 Paseo `worktree.create.after` hook inject the guard for
   repositories nobody installed; whether they run alongside the hooks directory is unverified (carried here). The shim refuses `hook.*` keys
   set on the command line or in the environment regardless; in a config FILE they are not judged (measured inert for the
   hooks directory, 2026-10-25).
9. **A same-uid program impersonating the `pack-refs` parent** (see above).
10. **A template directory or `core.hooksPath` that arrives by a route the shim does not see (round 11, 2026-10-25;
    local-hooksPath half closed 2026-11-10):** a human sets `init.templateDir` in the repository's own config (or points a
    template at a repository the agent did not create); an agent edits `.git/config` of its own repository by hand, or runs
    the real git by absolute path. The shim refuses the agent's own `clone`/`init` template sources and
    `clone -c core.hooksPath=...` (above). Reproduced before round 11 (d9b0583, 3fb69ba): shim
    `clone -q --config core.hooksPath=/dev/null <up> c2`, then `push -f origin main:cb` in c2 moved the upstream branch.
    The durable rule now runs in the shim (`ade_claims.py` rule `hooks-path`, exit 77): when local/worktree
    `core.hooksPath` is set and is not the ade-git-guard stubs directory (`/dev/null`, empty, husky, non-executable
    stub copies, marker-only forgeries, any other path), refuse `push`, `fetch`/`fetch-pack`/`remote update`, and
    ref-writing subcommands (`update-ref`, force/delete/move/copy `branch`, non-read `checkout`/`switch`/`commit`/
    `merge`/`rebase`/`reset`/`stash`/`pull`/`symbolic-ref`/`worktree`, …). Plain `git branch <new>` is not refused
    (without `-f`/`-d`/`-D`/`-m`/`-M`/`-c`/`-C` it cannot overwrite a claimed tip; lazy-install probes use it while
    hooksPath is set). An ade-stub `hooksPath` (the directory holds the canonical stubs that invoke `HOOKS_SRC`,
    each executable) stays allowed; a relative value is resolved from the process cwd after every `-C` (with `~/`
    expanded), matching Git's hook-lookup semantics, not `--work-tree` / `show-toplevel`. Ordinary non-ref-writing
    calls with a non-ade local `hooksPath` stay allowed.
    Still out of reach by design: an absolute path to the real git (the hooks still would not run, and this shim never
    sees the call), and a human shell.
11. **Template sources the shim only reads for `clone`, `init`:** `submodule add|update` and `fetch|pull --recurse-submodules` also
    clone (and copy `GIT_TEMPLATE_DIR` / `init.templateDir` into) new repositories; not refused (round 11, open question).
12. **The claim's repository identity is the repository's own `remote.origin.url`:** an agent that runs `git remote set-url origin
    /x` (allowed; reproduced 2026-10-25 through the shim) and then `git branch -f cb main` is no longer matched to the claim of
    `cb` in the hook, whatever the origin question reads. Matching the claim by something an agent cannot rewrite (its Paseo worktree's
    git dir or the common dir recorded in the claim) is a design call for the operator.
13. **Same-uid forgery of the hook's own inputs:** `ADE_REAL_GIT`, `ADE_PYTHON`, `ADE_HOOK_GIT_PID` (see the fail-open and
    `pack-refs` paragraphs).
14. **Output files written into an unclaimed checkout (replayed 2026-10-25 at ac2fc56 for Codex threads on f6fd689 and
    fdaad51; closed 2026-11-09):** the output-file rules went with O2 because no hook sees a worktree file write, so an
    agent's `git stash show -p --output=f` (also `--output=f` without `-p`, with `stash@{0}`), `git format-patch -1 -o .`
    (also `--output-directory=.`, `-o ./`, and a plain `format-patch -1`, which writes into the current directory) used to
    succeed through the shim and replace a file of that name in an unclaimed checkout that holds a peer's uncommitted work
    (observed: rc 0, the file now holds the stash diff or the patch). In a CLAIMED foreign workspace the same calls were
    already refused (`[foreign-claim]`, rc 77). A HIGH residual (2026-11-09): without `-o`, git also honors
    `format.outputDirectory` from `-c` / `GIT_CONFIG_*` / repo config, so `git -c format.outputDirectory=<peer>
    format-patch -1` from a claimed workspace wrote into another claim while the shim still treated the destination as
    cwd. The durable rule now runs in the shim (`ade_claims.py` rule `output-file`, exit 77): refuse `--output*` /
    `--out*` on `stash show`, and `-o` / `--output*` / `--output-directory` on `format-patch` (plain `format-patch` too:
    default target is `format.outputDirectory` when set, else cwd; unresolved config fails closed), when the output
    target is not inside the caller's active claimed workspace. `format-patch --stdout` stays allowed (no worktree file
    write), including when `format.outputDirectory` is set. Targets under another agent's claim name that owner;
    otherwise the refusal says the target is outside your claim.     Follow-ups measured 2026-11-10: (a) value-taking
    shorts in a format-patch cluster (`-v`/`-S`/`-I`/`-G`/`-O`) consume the rest of the cluster, so `-vo.` is
    reroll-count `o.` and still triggers the `format.outputDirectory` check; (b) the default-outdir probe clears
    legacy `GIT_CONFIG` (format-patch ignores it; `git config` does not), so `GIT_CONFIG=/dev/null` cannot hide a
    repo value; (c) relative `stash show --output` paths resolve against the effective work tree (`--work-tree` /
    `GIT_WORK_TREE` / `core.worktree`), not only the call cwd; (d) value-taking format-patch longs
    (`--reroll-count`, `--suffix`, …, and git 2.56 `--commit-list-format` / `--range-diff-notes`) consume the
    next argv token when not `--opt=value`, so `--commit-list-format -o .` cannot fake an in-claim `-o` while
    git writes into `format.outputDirectory`. Still out of reach by design: a shell redirect
    (`git stash show -p > f`), `bundle create`, `config --file`, `bugreport -o`, `--export-marks`, and the bash fast
    path for allowlisted reads (a stray `--output` file there remains a nuisance, not lost work).
15. **Worktree removal that does not go through the shim (2026-11-14):** `rm -rf` and `git worktree prune`, Paseo's own worktree
    archive (the daemon's git), and a human shell. The in-repo callers `bin/review-pr` and `bin/ade-merge-ready` used to
    `shutil.rmtree` a worktree after any failed `git worktree remove --force`; since lw-01 a refusal that names a live process
    (`[worktree remove: live process]`) or another agent's claim (`[worktree remove of a claimed workspace]`) leaves the
    directory in place, reports it on stderr and records `worktree_left` in their result. Any other failure still cleans up,
    including the guard's routine `--force`-on-an-unclaimed-tree refusal (`[worktree remove --force]`, also exit 77): these
    tools never claim their own temporary worktree, so under the shim that refusal is their normal case. The live-process
    check (shim rule 6) covers only `git worktree remove`.

## Refusal, log and override (Wave 6 native-Paseo wording 2026-11-09)

A refusal prints the owner, the claim id and a safe alternative, appends one JSON line to `<state>/guard.log` (option names
from an allowlist only; values never), and exits 77 (a hook refusal makes git exit 128 after the same text). Exit 77 is an
answer, not an obstacle to route around. Ask the claim's owner (a Paseo agent) with native

```sh
paseo send --json --no-wait OWNER --prompt '…'
```

(positional id + `--prompt`; ask for `ack <your id>` and prove delivery per AGENTS.md order 10). To edit elsewhere, make
your own workspace (`paseo run --new-workspace worktree …`), never borrow a claimed one. The one-cycle shim
`skills/session-finder/relay.py` (over `paseo send`) was deleted 2026-11-14 ([docs/slim/PLAN.md](slim/PLAN.md) F). Code refusal strings are the twin of this
teaching ([#338](https://github.com/djbclark/djbclark-ade/pull/338)).

The operator allows and logs one call with `ACP_OPERATOR_APPROVED=git-guard` (the same env name the deleted
`bin/acp-dispatch` shim used), in the shim and the hooks
alike. Other environment: `ADE_REAL_GIT` (skip the PATH search), `ADE_PYTHON` (default `python3`), `ADE_STATE_DIR`.

The shim and the hooks are plain bash 3.2 (macOS `/bin/bash`): no `case` inside `$( )`, no associative arrays; a test runs
`/bin/bash -n` on them. Since 2026-10-29 macOS CI runs only on a manual `Tests` dispatch with `macos: true`, and Ubuntu's
`/bin/bash` is bash 5, so that test passes vacuously against bash 3.2 syntax there: a bash 3.2 regression is caught only by a
`macos: true` dispatch or a local run on the Mac.

On 2026-10-30 `acp-run` began shell-quoting the identity hook command and checking inherited hook pairs before treating
a nested launch as guarded (history: `tools/acp-run` was deleted 2026-11-14 with the dispatch shim). A
marker whose PARAMETERS transport was stripped is repaired.

## S4 six-case enforcement pilot (scaffold 2026-11-09; pilot before hard refuse)

Standing order 9's staged enforcement (adopted 2026-10-25; queue item 5) ends with **S4**: run six representative
workflows under claim-aware workspaces **before any hard refusal** (before agents are forced through the PATH shim /
`~/.local/bin/git`, and before `~/ops` leaves its transitional plain-master practice). S3 (changelog fragments) is done
(PR 190). S1/S2 are separate open work; W2–W4 claim wiring lands via the ade-claim promote PR (plugin + doctor probe). This section does **not**
flip refusal on.

**Gate (explicit):** hard refusal stays off until every case below is run once, recorded with the metrics, and the
operator accepts the result. A failing case or an unrun case blocks enabling hard refusal; it does not change today's
rule-only posture. Optional narrowing of the guard (E8 F3) remains an operator security decision outside this pilot.

### Cases and pass/fail

Measure each case for: setup delay, disk use, path-binding failures, and false refusals (a refuse that blocks a
legitimate owner or named exception). Pass = the workflow completes under a claimed task workspace (or a named
exception) with no false refusal and no path-binding failure; record the delay and disk figures even on pass. Fail =
a false refusal, a path-binding failure that stops the workflow, or an unclaimed shared-checkout write that the pilot
was meant to keep out of.

| # | Case | What to run | Pass | Fail |
|---|---|---|---|---|
| 1 | ADE code task | One code change in a linked worktree of `djbclark-ade` with an active claim; stage, commit, push the branch. | Owner git through the claim succeeds; foreign write to the same path would be refused if the shim were on PATH (observe only; do not enable). | Owner refused; or the work lands in the shared primary checkout. |
| 2 | One-line queue task | One queue fragment (`bin/ade-queue new`, which also regenerates the generated `docs/queue.md`) or a stand-in docs line in its own claimed worktree, PR-only to master. | Edit and PR from the claimed workspace; no collision with another writer's uncommitted queue edit. | Edit made in a shared checkout; or a false refusal of the owner. |
| 3 | Ops promotion | Designated promoter: clean `git merge --ff-only` of a primary / `~/ops` master to a published revision (order 9 exception b); no commit made there. | Fast-forward succeeds under the named exception; no claim required on the integration checkout for that single step. | Promoter blocked as if it were an agent writer; or a non-promoter write is treated as allowed. |
| 4 | Submodule task | One task that updates or builds through a submodule / nested checkout from a claimed parent worktree. | Paths resolve inside the claim; submodule git does not write a foreign claimed branch. | Path-binding failure; or a submodule ref write escapes the claim unnoticed when hooks are installed. |
| 5 | Fixed-cwd agent | An agent whose tool cwd is fixed (cannot `cd` to a worktree) but whose git writes must still target a claimed workspace (`-C` / explicit worktree path). | Writes land only in the claimed path; reads of foreign trees stay on the read allowlist. | Agent writes the shared primary because cwd was fixed; or a legitimate `-C` owner write is refused. |
| 6 | Long-lived server | A long-running process (dev server, watcher) started from a claimed workspace and left up across other agents' turns. | Process keeps its claim's cwd/paths; no second writer mutates the same workspace until it exits (order 9 one-writer rule). | Second writer edits the same workspace while the server is still a writer; or stopping the server leaves a permanent claim (TTL/expiry should free it). |

### Fixture harness (CI-safe; not hard refuse)

`bin/ade-claim-pilot --fixture` runs cases **1–2** in throwaway worktrees under a private
`ADE_STATE_DIR` (no PATH shim). Cases **3–6** are reported `skipped_fixture` with reasons until a
live Mac / ops run. Example:

```bash
bin/ade-claim-pilot --fixture --json
bin/ade-claim-pilot --list
```

### Test-plan scaffold (live; optional; not enabled)

Checklist for a later live run (copy into the pilot PR or a run log; do not flip refusal while working the list):

1. [ ] Preconditions: hooks installed on the repos under test (`ade-git-guard install`); claims created with `ade_claims.py new --ttl` (manual or W2 plugin once available); **PATH shim not forced** for the fleet.
2. [ ] Run `bin/ade-claim-pilot --fixture` (cases 1–2) in CI or locally; then run cases 3–6 once each live; for each, record setup delay, disk delta, path-binding failures (count), false refusals (count + stderr reason).
3. [ ] Confirm exit 77 only where a foreign/destructive rule should fire in observe mode; owner and human shells stay exit 0.
4. [ ] Confirm expired claims free the path (`claim ls` shows `expired`; another owner may claim).
5. [ ] Operator sign-off that S4 passed → only then schedule hard-refusal enablement (separate change; not this scaffold).
6. [ ] Until that sign-off: keep teaching agents the rule (order 9) without PATH hard refuse.

## Opt-in NATS coordination

Enrolled NATS claims are broker-checked projections. Missing config, stale authority and unavailable broker fail closed, including private-index writes. See [NATS coordination](nats-coordination.md). Legacy unenrolled checks are unchanged.

## Checkout health & worktree isolation (`git-commit-own`, 2026-12-01, `#1176`)

At entry, `bin/git-commit-own` scrubs inherited git-hook overrides (`GIT_DIR`, `GIT_WORK_TREE`, `GIT_INDEX_FILE`, `GIT_OBJECT_DIRECTORY`, `GIT_COMMON_DIR`, `GIT_ALTERNATE_OBJECT_DIRECTORIES`, `GIT_NAMESPACE`) so pre-flight checks, `pre-commit`, commit, and publish all operate strictly on `cwd`'s own repository. Before running `pre-commit` or mutating the repository, it runs a pre-flight check (also available read-only as `git-commit-own --doctor`) that aborts with exit 1 on any of:

1. **`[bare-repository]` / `[not-a-worktree]`:** `git rev-parse --is-bare-repository` is not `false` (catches `core.bare=true` corruption in a working checkout).
2. **`[toplevel-mismatch]`:** the resolved `cwd` is outside `git rev-parse --show-toplevel` (catches a stray `core.worktree` pointing at a sibling worktree).
3. **`[shared-primary-checkout]`:** an agent commits in a primary non-worktree checkout (`--git-dir == --git-common-dir`) while non-prunable linked worktrees exist (`--doctor` reports this check both inside and outside an agent environment). Use a dedicated claimed worktree per seat (`git worktree add` + `ade_claims.py new`), prune deleted worktrees (`git worktree prune`), or pass `--allow-shared-primary` (or `GIT_COMMIT_OWN_ALLOW_SHARED_PRIMARY=1` / `git config commit-own.allowSharedPrimary true`) only when there is an explicit reason. Transitional `~/ops/*` primary checkouts remain exempt from `[shared-primary-checkout]` under `AGENTS.md` order 9 until the ops-promotion pilot (bare/toplevel health checks still run there).

**Linked-worktree hook env hygiene:** `ade-git-guard install`'s generated `pre-push` stub unsets `GIT_DIR`, `GIT_WORK_TREE`, `GIT_INDEX_FILE`, and `GIT_OBJECT_DIRECTORY` before chaining to `pre-push.pre-ade` so test suites invoked from a linked-worktree push cannot be hijacked by the parent worktree's git environment (`_stubs_in_dir` continues to accept pre-`#1176` `pre-push` stubs during transition so repos using `core.hooksPath` are not refused before re-running `ade-git-guard install`).
