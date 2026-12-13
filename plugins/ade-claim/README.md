# ade-claim (Paseo plugin)

Thin daemon plugin for [wave4-E8 F4](https://github.com/djbclark/djbclark-ade/blob/master/docs/slim/reports/wave4-E8.md):

| Wave | Hook | Behaviour |
|---|---|---|
| W2 | `worktree.create.after` | Run `python3 …/bin/ade_claims.py new --ttl <hours>` (with `--ownerless` when no owner is known yet: `new` otherwise refuses an ownerless claim, and W3 `bind-owner` completes this one) (default 72; `ADE_CLAIM_TTL` overrides) so every Paseo-created worktree gets a registry claim; then run trusted `ade-git-guard install <path>` (soft-fails on 73/78). Observe mode logs the planned argv and skips both steps. |
| W2 follow-up | `workspace.archive.after` | Mark the active claim for `workspace.cwd` `released` via `ade_claims.py release` (notification; worktree teardown can still be pending). |
| W3 | `agent.open.before` | If a claim exists for the agent's cwd, merge `ADE_CLAIM_ID=<claim id>` into the launch env. |
| W3 | `agent.create.after` | Bind `owner.agent` / `owner.record` to the new agent id via `ade_claims.py bind-owner`. |
| W3 (Q4) | `agent.create.after` | If the active claim for the agent's cwd is owned by **another** agent, look up the owner through the Paseo plugin SDK. Owner **archived** (exact ID with an `archivedAt` timestamp) or **gone** (SDK returns `null`) → `ade_claims.py rebind-owner --id ID --from-agent OLD --owner-agent NEW --owner-state archived|gone` (compare-and-swap on OLD, active claims only, and only for the shape `bind-owner` writes: `owner.agent == owner.record`, no `owner.session`; a harness-label owner such as `codex` is never taken) and log one line (`planned` has `from`, `to`, `claim`, `workspace`, `owner_state`). A **live** owner, a released/expired claim, or any lookup failure (including timeout, cancellation, a different ID or malformed snapshot) rebinds nothing (fail closed). Observe mode logs the planned argv and does not write. No handoff record is read, so no stale archived record can be replayed (queue Carried 58 a). The first launch of a rebound Claude-provider agent is the owner without a re-open: `ade_claims.caller_ident` carries its `PASEO_AGENT_ID`, and `is_mine` accepts it only when it is exactly `owner.record` of a claim in the `bind-owner` shape (`owner.agent == owner.record`, no `owner.session`; never when `ADE_CLAIM_ID` is set). A self-handoff `finish` records the predecessor's active claim ids just before the archive (`predecessor_claims`); a claim the plugin gave to another agent created in the workspace before `finish` ran is neither taken back nor dropped silently: `claims_not_rebound` (id, owner) names it in the record and the progress output. |
| W4 | `agent.open.before` | Prepend trusted `libexec/agent-bin` to `PATH` so `git` is the `ade-git-guard` shim. |

Enforcement stays in `ade-git-guard` and the git hooks; this plugin only creates/releases claims, installs hooks, and binds identity.

**Install status** (2026-11-13): operator approved an observe-mode install; the first `paseo plugin install /Users/djbclark/src/djbclark-ade/plugins/ade-claim` registered but failed to load (`import.meta.url` undefined in Paseo's CJS bundle, fixed in this change; #638 D2). Install with `paseo plugin install /absolute/path/to/plugins/ade-claim`.

## Observe mode (#638 D1, 2026-11-13)

**Every hook** (W2 create, W2 follow-up archive release, W3 owner bind, W3/W4 `agent.open.before`) asks one predicate,
`resolveClaimMode` in `server/claim-lib.mjs`, on **each call**. In `observe` a hook logs what it *would* do and does nothing
else: no `ade_claims.py new` / `release` / `bind-owner`, no `ade-git-guard install`, no `ADE_CLAIM_ID`, no `PATH` change
(`agent.open.before` returns `undefined`). It also never throws, so observing cannot abort a worktree creation. Lookups stay
(read-only: `git rev-parse`, `git config`, `ade_claims.py list --json`) so the log shows the real planned argv / env delta.

| Input | Effect |
|---|---|
| env `ADE_CLAIM_DRY_RUN` set to anything but `0` / `false` / `no` / `off` / empty | forces `observe` (wins over the file) |
| `~/.local/state/djbclark-ade/ade-claim.mode` containing `enforce` | `enforce` |
| the file containing `observe`, anything else, or **missing** | `observe` (fail safe) |

Switch with no daemon restart: `printf 'enforce\n' > ~/.local/state/djbclark-ade/ade-claim.mode` (and back with `observe`;
`rm` also means observe). The file is read per hook call and only trusted when it is a plain file (not a symlink) owned by
the user, not group/world-writable, in an own-user plain directory, at most 64 bytes; anything odd = `observe`. The state
dir comes from the password database home, never `$HOME` / `XDG_STATE_HOME`.

Logs: one stderr line per call (`paseo plugin logs ade-claim`) and an append-only JSONL
`~/.local/state/djbclark-ade/ade-claim-observe.jsonl` (mode 0600, one line per call in **both** modes: `ts` UTC, `hook`,
`mode`, `reason`, `planned` argv or env delta, `ids` worktree/agent/workspace/claim, `error`; rotates to `.jsonl.1` at 1 MiB,
a line over 4 KiB is replaced by a stub). Launch env values are never logged, only the key names and the two values this
plugin itself sets (`ADE_CLAIM_ID`, the agent-bin dir). Credentials in a remote URL (`scheme://user:token@host`) are redacted from every logged string. Observe also leaves a pre-set (forged) `ADE_CLAIM_ID` in the launch env alone (the scrub is an env change); the log shows what enforce would do (`{ set: <id> }` for a matching claim, `"clear"` otherwise). The D3 soak reads this file.

Manifest: `id` is `ade-claim` (lowercase/hyphen only); `requirements.paseo` is `>=0.14.0` (not a top-level `paseoVersion`).

## Why open.before for ADE_CLAIM_ID

Paseo's `agent.create.after` is a **notification** (does not wait, cannot change the request). Env injection belongs on a waiting request-changing hook:

- `agent.create.before.env` applies only to the initial launch and is **not saved**.
- `agent.open.before.env` is re-derived on every open (create's first launch and resumes).

So W3 exports `ADE_CLAIM_ID` from `agent.open.before`, and uses `agent.create.after` only to stamp the claim's owner once the agent id exists. See [paseo.sh/docs/plugins/hooks](https://paseo.sh/docs/plugins/hooks).

## Hook time budget (2026-12-13)

Paseo 0.19 rejects a plugin hook RPC after 10 s (`REQUEST_TIMEOUT_MS`, `Plugin RPC timed out: ade-claim.hook`). A timed-out
`agent.open.before` fails the agent open even in observe mode. One plugin process serves every hook, so the old
`spawnSync` calls serialized a burst of opens (daemon restart, broadcast sweep, loaded host) past that limit. Now:

- every subprocess is async (`spawnAsync`, killed after 4 s, whole process group, output capped at 16 MiB), so concurrent
  hooks overlap instead of queueing;
- `agent.open.before` gives the claim lookup at most 5 s; past that it records `claim lookup timed out after 5000ms`
  and goes on as "no claim" (enforce still prepends the agent-bin PATH);
- concurrent `ade_claims.py list --json --state active` reads share one in-flight call, and the result is reused
  for 2 s; failures are not cached. Only the no-claim outcome comes from that shared read: when it would export
  `ADE_CLAIM_ID`, `agent.open.before` confirms it with its own fresh read (same 5 s deadline) and exports only if
  that read still shows the same claim open to this agent. The mutating hooks (`agent.create.after`,
  `workspace.archive.after`) always read fresh.

A `ade_claims.py new` killed after it wrote the claim may leave an active claim with no guard installed; it expires
on its TTL.

## Hook payloads (Paseo ≥0.14)

- **worktree.create.after**: `{ worktree: { path, branch, sourceCheckout } }`. No workspace or agent id yet; `base_sha` and `remote.origin.url` are read with `git -C <path>`. Claim ids append an 8-hex suffix per creation so a recreate/released claim cannot exit 3 and abort the worktree. Always passes `--ttl` (see Environment). After `new`, runs trusted `ade-git-guard install` (never throws on install failure). Observe mode skips both.
- **workspace.archive.after**: `{ workspace: { id, cwd, … } }` — side effect only (`release`); no claim is a no-op; failures are logged, never thrown (archive already finished; worktree cleanup can still be pending).
- **agent.open.before**: `{ request: { agentId, cwd, env, … } }` — return `{ …request, env: { …env, ADE_CLAIM_ID } }` or `undefined`. Only when the claim is unbound or already owned by `agentId` (never export a foreign claim id: `caller_ident` trusts `ADE_CLAIM_ID`).
- **agent.create.after**: `{ agent: { id, cwd, … } }` — side effect only (`bind-owner`, or `rebind-owner` when the owner is proven archived or gone, Q4 2026-11-20); skips when a live agent already owns the claim; failures are logged, never thrown (creation already finished). The lookup uses `context.paseo.agents.ref(ownerId).refresh()`.

Claim lookup: read `ade_claims.py list --json --state active`, prefer `<git-dir>/ade-claim` only when that id is **active on this cwd**, else path match.

## Environment

| Variable | Purpose |
|---|---|
| `ADE_CLAIMS_PY` | Absolute path to a **trusted** `ade_claims.py` (required when the plugin is not installed from a checkout that also contains `bin/ade_claims.py`) |
| `ADE_GIT_GUARD` | Absolute path to a **trusted** `ade-git-guard` (required when the plugin is not installed beside a checkout that contains `bin/ade-git-guard`) |
| `ADE_AGENT_BIN` | Absolute path to a **trusted** `libexec/agent-bin` (required when the plugin is not installed beside a checkout that contains that directory) |
| `ADE_CLAIM_TTL` | Hours for `ade_claims.py new --ttl` on W2 (default `72`; `0` = never). Invalid values abort the waiting hook. |
| `ADE_CLAIM_DRY_RUN` | Truthy (see Observe mode): forces observe for **all** hooks, over the state file. |

The hooks never run a checkout-local helper: an untrusted worktree must not supply what the daemon execs. Resolution order: env override, then walk parents of the plugin install directory for `bin/ade_claims.py` / `bin/ade-git-guard` / `libexec/agent-bin`. Paseo bundles the entry to CommonJS and does not tell a plugin its directory (`import.meta.url` is undefined in the daemon; filed upstream as [getpaseo/paseo#9610](https://github.com/getpaseo/paseo/issues/9610); drop this workaround once Paseo exposes the directory), so the plugin install directory is read from Paseo's install record (`~/.paseo/config.json` `plugins["ade-claim"].path`, in the account's home, never `$HOME`), else taken as `~/src/djbclark-ade/plugins/ade-claim`; the chosen root and its source are logged once at load (`[ade-claim] plugin root … (paseo-install-record|home-fallback)`). Note: the helpers (`bin/ade_claims.py`, even for the read-only lookups in observe mode) run from that checkout's **working tree** on every hook call, so a branch or uncommitted edit left in the shared checkout is what runs; keep it on promoted master, or set the three env overrides to a promoted path.

## Tests

```sh
cd plugins/ade-claim && npm test
# or from repo root:
bin/pytest -q tests/test_ade_claim_plugin.py tests/test_ade_claims_release.py
```

CI also runs `tests/test_ade_claim_plugin.py` (node `--test` wrapper). No live Paseo daemon or Mac plugin install is required.


## Immutable snapshot source binding

Native `PluginServerContext.sourceDirectory` binds helpers to that exact source
before hooks register, including ordinary writable checkout installations. Only
literal `context.managedSource === true` enables sealed snapshot checks; the
native manager derives this informational field from its protected enrollment
and activation state. It grants no execution permission. The managed snapshot
root, directories and helper files must be canonical, symlink-free and read-only. No managed
ancestor search, config lookup, mutable checkout fallback or caller helper/tool
overrides are accepted. External Python/Git/Node/shell identities still require
protected evaluator evidence; this path check alone is not qualification.

Legacy hosts without sourceDirectory retain lazy registration/ESM/home resolution
for unmanaged compatibility. Hosts without managedSource also remain unmanaged;
that compatibility path never qualifies a managed snapshot. Malformed classification
or a managed classification without its source directory is refused.
