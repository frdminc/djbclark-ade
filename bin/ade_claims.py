#!/usr/bin/env python3
"""ade_claims: the workspace claim library, the git-guard rules and the ref hooks (isolation slice W1, 2026-10-24; O2 redesign
2026-10-25).

One claim per workspace (a Paseo or linked worktree): who owns it, which branch, which base.
Design: design-isolation-report.md 3.4 (schema), 3.5.4 (guard); frontier-pr59-design-report.md (O2). TWO ENFORCEMENT POINTS:
  1. git's own hooks guard REFS: `libexec/git-hooks/reference-transaction` and `pre-push` (installed per repository by
     `install`, run through `hook-ref` / `hook-push` below). git resolves every option, refspec, mapping and alias to the
     final ref name before it calls the hook, so no argv spelling gets round it.
  2. `bin/ade-git-guard`, the PATH shim, runs `ade_claims.py guard -- GIT_ARGS...` for what hooks cannot see (a foreign
     workspace, the shared checkout's destructive forms, worktree verbs, rename/copy destinations) and FAILS CLOSED on what it
     cannot read.
Integration stage as of 2026-10-25 (re-based 2026-11-09): W1 (this file, the shim and the hooks) exists; W2 is the
`plugins/ade-claim` `worktree.create.after` hook (`new` + trusted `ade-git-guard install`) and W2 follow-up
`workspace.archive.after` → `release` (not Mac-installed yet); W3 binds owner via `bind-owner` / exports
`ADE_CLAIM_ID` from that plugin's `agent.open.before` + `agent.create.after`; W4 prepends trusted
`libexec/agent-bin` on `agent.open.before`. Nothing calls the guard in a live session until the plugin is
installed. Repositories get the hooks from `ade-git-guard install` (also from the create hook) or lazily from the shim.

THIS IS A SEATBELT, NOT A SANDBOX (design 5.7). It stops an agent's accidental or careless git; it does not
stop one that works at it. Out of reach by design: an absolute path to the real git (the hooks still run), unsetting
ACP_RUN_AGENT/ADE_CLAIM_ID (`env -i`), another agent's ADE_CLAIM_ID, editing the claim registry (same uid), repositories
without the hooks, writers that never run git's hooks (libgit2, gitoxide), a harness that turns repository hooks off, and
EVERYTHING GIT ITSELF SPAWNS for the shim's rules (`bisect run`, `submodule foreach`, pagers, core.fsmonitor, diff.external,
core.sshCommand, `fetch --upload-pack`, any `git` a `!` alias runs), because git puts its own exec-path first on its
children's PATH, so those children reach the real git, not the shim.

Claim file, `<state>/claims/<id>.json` (state = $ADE_STATE_DIR, default ~/.local/state/ade), JSON,
written atomically (temp file beside, then os.replace), every field read with .get:

    {"v": 1, "id": str, "path": str (realpath of the workspace root), "repo_origin": str,
     "branch": str, "base_sha": str,
     "owner": {"record": str|None, "session": str|None, "agent": str, "model": str},
     "lead": str|None, "allow": [ids], "role": "lead"|"worker"|"builder", "purpose": str,
     "created_at": ISO-8601 UTC, "created_by": str, "state": "active"|"released"|"merged",
     "released_at": ISO-8601 UTC|None, "inherited_dirt_patch": str|None,
     "expires_at": ISO-8601 UTC|None (2026-11-06),
     "files": [glob...] (optional, 2026-12-18), "shared": [glob...] (optional),
     "manifest": str (optional), "slice": str (optional)}

EXPIRY (slim-down E8, D9, 2026-11-06). `new` stamps `expires_at` = now + --ttl (default 72 h; --ttl 0 = never). An ACTIVE
claim past its `expires_at` is EXPIRED: it guards nothing (`claim_state_active` is false, `list_claims("active")` leaves it
out, a new claim of its path is not refused) and `list` shows it as `expired`. Nothing is rewritten: expiry is read, not
stored, so an orphaned claim (an agent that died, a worktree nobody released) stops guarding by itself. A record with no
`expires_at` (every record written before 2026-11-06) never expires; an `expires_at` that does not parse keeps the claim
active (an unreadable field keeps the protection on).

`create_claim` (CLI `new`) is exclusive: it refuses an existing id (ClaimExists, exit 3), a path that
already has another owner's active claim (PathClaimed, exit 4), and declared `files`/`shared` patterns that
overlap another active claim of the same repository (FilesClaimed, exit 5). A re-claim of the path by the SAME owner
(shared owner.record/session) releases that owner's older active record inside the same registry lock, so a path
never carries two active records, and publishes the pointer under that lock. `set_state(id, "active")` applies
the same path and files rules (PathClaimed / FilesClaimed). `write_claim` overwrites (update paths only).
Every record is forced to its schema types on read (`id` = the file name; `owner.agent=7`, `allow=3`, `files=3` and the like
are repaired, never raised), so a hostile record can neither crash nor blind the guard.

Pointer: `<git-dir>/ade-claim` holds the claim id (git-dir is per-worktree, so a linked worktree has
its own; the file is never tracked). cow clones `.git`, so a pasture copied from a claimed checkout
inherits its source's pointer: `find_claim` therefore trusts a pointer only when the claim's `path`
is this workspace (compared with os.path.samefile, so a differently cased path on APFS still matches),
and uses it only while that claim is ACTIVE; otherwise the registry is scanned by path for active claims (a
stale pointer never hides a newer active record). `write_pointer` overwrites.

Who is "mine" (`is_mine`): the caller identity (ADE_CLAIM_ID, else a harness session id) equals the
claim id, owner.record, owner.session, or is in `allow`. `lead` is NOT implied: a lead that should
write in a worker's workspace or push its branch goes into `allow`.

Who is guarded. The shim and its rules: agents only (ACP_RUN_AGENT=1, a nonempty PASEO_AGENT_ID from native paseo run,
or ADE_CLAIM_ID set; a human shell is never touched).
The hooks: those two, plus a caller with CLAUDECODE, OMPCODE or CODEX_* set and no claim identity (an agent that may write
nothing claimed). git's own hooks (GIT_INDEX_FILE set) and pre-commit (PRE_COMMIT set) are never refused.

HOOKS (the ref enforcement). `hook-ref STATE` (stdin: `<old> <new> <ref>` lines) refuses in `prepared` only, which aborts git's
transaction ("aborted by the reference-transaction hook"): (a) an update (deletion and a `0 0` line included) of
`refs/heads/<b>` while another owner's active claim, of a repository whose origin matches (`git config --get
remote.origin.url`, as git answers it: comments, quotes, includes), names `<b>` or has `<b>` checked out; (b) a `HEAD` or `refs/heads/*` update while the hook runs in a workspace another agent claims (`checkout`, `switch`,
`commit` there, however it was reached: -C, --git-dir, GIT_DIR); (c) a `refs/stash` update in a linked worktree (refs/stash is
shared). `pack-refs` (and so `gc`, `maintenance`), whose transactions report packing and pruning as `0 new` and `old 0`
without changing a value, is exempt (the stub exports the git pid; the parent's real executable name and exact argv decide, never its argv[0]). In `committed` it appends
one line to guard.log per change to a claimed branch (actor, ref, old, new) and never fails. `hook-push REMOTE URL` (stdin:
`<local ref> <local oid> <remote ref> <remote oid>`) refuses a push to `refs/heads/<b>` claimed by another owner of the
repository the URL names. FAIL OPEN:
the installed stub runs the checkout's hook as a child and passes on only its exit 77; any other outcome (exit 1, 3, 126, a
signal, a missing file, no python, a traceback, the 10 s alarm, git not answering the origin question) lets git proceed,
for agents and humans alike. A hook never runs a ref-writing git. `install [DIR]` writes chain-preserving stubs into
`$(git rev-parse --git-common-dir)/hooks` (an existing hook of the same name is kept as NAME.pre-ade and runs after ours;
exit 78 while `git config --get-all core.hooksPath` says it is set, an empty value included, or when git does not say; 73 when
NAME.pre-ade is in the way; 2 outside a repository). The shim installs them lazily, in the same cases.

SHIM RULES (`guard`), evaluated in order. Git is read the way git reads it: option state in order (`restore --staged
--no-staged` is not staged), long options match by any unique prefix, config is the call's own ordered -c / --config-env /
GIT_CONFIG_* plus the repository's, relative --git-dir/--work-tree/GIT_DIR/GIT_WORK_TREE are relative to the cwd after every -C.
  0. FAIL CLOSED (config is asked of git, not parsed, 2026-10-25): a leading option git does not define (or one missing its
     value) -> `unknown-option`; a subcommand that is not a git builtin, not an alias and not in KNOWN_SUBS ->
     `unknown-subcommand` (an external program too: `git commit-own` is refused, run `git-commit-own` directly);
     command-line or environment config whose key, after normalisation, is `core.hookspath` or starts with `hook.`,
     `include.` or `includeif.` (or any unparsable/invalid key or malformed `-c`/`--config-env`/`GIT_CONFIG_COUNT`/
     `GIT_CONFIG_PARAMETERS` transport, which fails closed rather than clearing config so Git <= 2.51's whitespace
     trimming cannot bypass refusals; the environment's GIT_CONFIG_COUNT is read in full: the pairs are bounded by the
     environment's own size, never by a cap), a `git config` that writes such a key (or `--edit`), and `core.hooksPath`
     set (any value, an empty one too) in the command, global or system scope, as `git config --null --show-scope
     --get-all core.hooksPath` says under the call's own options and the CALLER's environment (HOME, XDG_CONFIG_HOME,
     GIT_CONFIG_*, includes) -> `hook-config`; a
     repository's own (local/worktree) hooksPath is not refused for ordinary calls (husky and the like; the hooks do not
     run there, see docs/git-guard.md), but when it is set and is not the ade-git-guard stubs directory, `push` and
     ref-writing subcommands are refused (`hooks-path`, §10 residual, 2026-11-10). When git answers neither 0 (set) nor 1
     (unset): timeout, cannot start, a config it cannot read -> `hook-config-unknown`, refused with that reason.
     `push --no-verify` (any `--no-v` prefix) and `send-pack`/`http-push`, which skip the pre-push hook ->
     `push-no-verify`/`push-plumbing`.
  1. A workspace with an ACTIVE claim that is not mine (the cwd, or ANY -C, --git-dir, --work-tree, GIT_DIR or GIT_WORK_TREE
     value the call types, even one a later option moves git away from): only the read allowlist runs (FOREIGN_READ: status,
     log, show, diff, rev-parse, ls-files, ls-tree, cat-file, blame, describe, rev-list, for-each-ref, grep, shortlog,
     name-rev, merge-base, version, help; plus `branch` listings, `remote -v|get-url`, `config --get*|--list`, `worktree
     list`, `symbolic-ref` reads). `--output` of diff/log/show/shortlog and `grep -O` are refused there; everything else is.
  2. A workspace with no active claim (shared or primary checkout): refuse stash (except list/show),
     reset --hard|--merge|--keep, checkout -f|-p|--pathspec-from-file|--|<path>|<2+ args>, restore unless
     --staged is in force and --worktree is not, switch -f|--discard-changes, clean unless -n (also -i), rm -f
     unless --cached or -n is in force, commit -a, add -A/-u/--all/--update with no pathspec or add ., pull|
     rebase|merge with autostash in force (--autostash/--no-autostash, else rebase.autoStash for a rebase or a
     pull that rebases, merge.autoStash for a merge or a pull that merges), rebase -x, `!` aliases and an
     alias chain deeper than MAX_ALIAS_DEPTH. Abbreviated options are read as the dangerous option they may stand for.
     Not covered (plumbing and object-store maintenance stay the operator's call): checkout-index, update-index, read-tree,
     fast-import, gc/prune/repack, tag -f|-d, notes, replace, mv -f, `add '*'`.
  3. A linked worktree, even its own claimed owner's: stash, rebase -x and `!` aliases are refused (refs/stash
     is shared with the other worktrees); everything else the owner does there is allowed.
  4. The TARGET counts for what no hook sees: `worktree remove|move|prune` (selectors resolved against git's registered
     worktree list, unique-suffix form included; `remove --force` needs ownership of the target) and `branch -m|-M` (every
     name) and `-c|-C|--copy` (the destination): the files backend reports a rename's source deletion to the hook but not its
     destination, and a copy not at all (measured on git 2.56, 2026-10-25). The git dir and work tree the call lands on are
     asked of git itself (`rev-parse --absolute-git-dir --show-toplevel` under the call's own -C, -c, --git-dir, --work-tree and
     environment); when git cannot answer at all (timeout), the typed values are used and a call that is not read-only is
     refused while another agent holds a claim (rule workspace-unresolved). Also (O2 residual, 2026-11-09; follow-ups
     2026-11-10): `stash show --output*` / `--out*` (relative paths against the effective work tree) and `format-patch`
     `-o` / `--output*` / `--output-directory` (short clusters honor value-taking `-v`/`-S`/`-I`/`-G`/`-O`; value-taking
     longs like `--reroll-count` consume the next argv token when not `--opt=value`) and plain `format-patch` (default
     directory is `format.outputDirectory` when set via `-c` / `GIT_CONFIG_*` / repo config — probed without legacy
     `GIT_CONFIG`, which format-patch ignores — else cwd; unresolved config fails closed) when the output target is not
     inside the caller's active claimed workspace (`output-file`); `format-patch --stdout` stays allowed (no worktree
     file write).
     Also (gg-01, 2026-11-14): `worktree remove` of a directory another live process uses (lsof: cwd, then open files;
     fails open; `ADE_ALLOW_LIVE_WORKTREE_REMOVE=1` overrides, `--force` does not) is refused whoever owns it
     (`worktree remove: live process`; docs/git-guard.md calls it shim rule 6).
  5. In my own claimed workspace everything else is allowed.
Removed in O2 (the hooks replace them): the fetch/pull/remote-update and push dry-run preflights, the `update-ref`, `branch -d|-D|-f`,
`checkout -B`, `switch -C` and `worktree add -B` target rules, the broader output-file rules (`bundle create`, `config --file`,
`bugreport -o`, `--export-marks`; `stash show --output` / `format-patch -o` into a non-claim tree returned as the O2 residual
and are refused again under rule 4), and the shell-string `check` analyser with its Claude hook.
Refusal = exit 77 (EX_NOPERM), a message naming the owner and the safe alternative (control characters escaped),
one JSON line in `<state>/guard.log` (flag NAMES from an allowlist only; an option's value is never logged). A refused
hook shows git's `fatal: ... aborted by the reference-transaction hook` (exit 128) after the same message.
Operator override: ACP_OPERATOR_APPROVED containing `git-guard` allows the call and logs it (design 5.6's
ADE_GIT_GUARD_BYPASS was not built; this is the convention the deleted Wave 6 dispatch shim used), in the shim and in the hooks.
A shim crash fails OPEN (design 5.7, bin/ade-git-guard).

CLI (also the bash-facing API; every subcommand exits 0 ok, 2 usage/unreadable registry, 3 id exists, 4 path owned by another owner's
active claim, 5 files overlap another active claim, 77 refused; `install` also 73 and 78, above). Trimmed 2026-11-06 (slim-down E8, D9): `show`, `find` and
generic `set-state` had no caller and are gone (the library functions `read_claim`, `find_claim` and `set_state` stay);
`release` returned 2026-11-09 for the ade-claim archive hook (E8 F4):
    ade_claims.py new --path DIR [--id ID] [--branch B] [--base-sha S] [--repo-origin U] [--ttl HOURS]
        [--owner-record R] [--owner-session S] [--owner-agent A | --ownerless] [--owner-model M] [--lead L]
        [--allow ID]... [--role lead|worker|builder] [--purpose T] [--created-by X]
        [--inherited-dirt-patch P] [--files GLOB ...] [--shared GLOB ...] [--manifest ID] [--slice NAME]
        [--no-pointer]     writes the claim and the pointer; prints the claim file
    ade_claims.py check [--files GLOB ...] [--shared GLOB ...] [--path DIR] [--repo-origin U]
        [--slice NAME] [--ignore-id ID]... [--json]
                                            read-only overlap check against active claims (exit 0 ok, 5 overlap, 2 error)
    ade_claims.py list [--state S] [--json] one line per claim (id, state, branch, owner, path, expires_at), or a
                                            JSON array; what `ade-git-guard claim ls` runs
    ade_claims.py bind-owner --id ID --owner-agent A [--owner-record R] [--owner-session S]
                                            merge owner fields on an active claim (W3 / ade-claim plugin);
                                            exit 2 when missing, inactive or usage error
    ade_claims.py rebind-owner --id ID --from-agent OLD --owner-agent NEW --owner-state archived|gone
                                            compare-and-swap owner.agent OLD -> NEW on an active claim (ade-claim
                                            plugin, after it proved OLD archived or gone); exit 2 and nothing
                                            changed when the claim is missing, inactive, no longer names OLD, or its owner is not
                                            the bind-owner shape (record == agent, no session); plugin use only
    ade_claims.py delegate --id ID --owner-agent NEW [--from-agent OLD] [--reason TEXT]
                                            compare-and-swap owner.agent OLD -> NEW on an active claim owned by
                                            a live lead handing a pre-created worktree to its worker (used by
                                            ade-worker-run --rebind-claim); --from-agent defaults to $PASEO_AGENT_ID;
                                            requires bind-owner shape (record == agent == OLD, no session); exit 2 on mismatch
    ade_claims.py successor-of PRED --record handoff-<uuid>.json [--self-session-state DIR]
                                            self-handoff takeover: rebind PRED's active claims to the caller
                                            (PASEO_AGENT_ID); exit 2 and nothing changed unless the record is
                                            an archived handoff naming PRED and the caller
    ade_claims.py release --id ID           mark a claim released (W2 follow-up / workspace.archive.after);
                                            idempotent when already released/merged; exit 2 when missing
    ade_claims.py guard -- GIT_ARGS...      decide one git call (what ade-git-guard runs)
    ade_claims.py install [DIR]             install the ref hooks into DIR's repository
    ade_claims.py hook-ref STATE | hook-push REMOTE URL    what libexec/git-hooks/* run (stdin is git's)
"""
from __future__ import annotations

# argparse, subprocess and tempfile are imported where used: the `guard` path of a plain `git add`/`commit`
# runs once per git call of an agent and must start fast.
import contextlib
import contextvars
import dataclasses
import fcntl
import json
import math
import os
import re
import shlex
import stat
import sys
import time
from pathlib import Path
from typing import Any, Iterable, Iterator, Optional, Sequence

SCHEMA_VERSION = 1
EXIT_REFUSED = 77
EXIT_EXISTS = 3
EXIT_PATH_OWNED = 4
EXIT_FILES_CLAIMED = 5
STATES = ("active", "released", "merged")
LIST_STATES = STATES + ("expired",)   # `expired` is read from expires_at, never stored
DEFAULT_TTL_H = 72.0
ROLES = ("lead", "worker", "builder")
ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
OVERRIDE = "git-guard"  # ACP_OPERATOR_APPROVED value, the convention of the deleted Wave 6 dispatch shim


# --------------------------------------------------------------------------------------------
# paths and atomic IO
# --------------------------------------------------------------------------------------------


def _coord():
    return _load_sibling("ade_coord")


def _load_sibling(name):
    """Load only our trusted absolute sibling; valid after temporary -I paths restore."""
    import importlib.util
    import sys
    path = Path(__file__).resolve().with_name(name + ".py")
    found = sys.modules.get(name)
    if found is not None and Path(found.__file__).resolve() == path:
        return found
    key = name if found is None else "_ade_sibling_" + str(path)
    if key in sys.modules:
        return sys.modules[key]
    spec = importlib.util.spec_from_file_location(key, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[key] = module
    try:
        spec.loader.exec_module(module)
    except Exception:
        sys.modules.pop(key, None)
        raise
    return module


def state_dir() -> Path:
    return Path(os.environ.get("ADE_STATE_DIR") or (Path.home() / ".local/state/ade"))


def claims_dir() -> Path:
    return state_dir() / "claims"


def guard_log_path() -> Path:
    return state_dir() / "guard.log"


def valid_id(claim_id: Any) -> bool:
    return isinstance(claim_id, str) and bool(ID_RE.match(claim_id))


def claim_file(claim_id: str) -> Path:
    if not valid_id(claim_id):
        raise ValueError(f"invalid claim id {claim_id!r}: use letters, digits, . _ - (max 128)")
    return claims_dir() / f"{claim_id}.json"


def utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _write_temp(path: Path, text: str) -> str:
    import tempfile
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o644)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise
    return tmp


def atomic_write(path: Path, text: str) -> None:
    """Temp file beside the target, fsync, os.replace: a reader sees the old or the new file."""
    tmp = _write_temp(path, text)
    try:
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


@contextlib.contextmanager
def _claims_lock() -> Iterator[None]:
    """Serialises create_claim and update_claim; readers need no lock."""
    claims_dir().mkdir(parents=True, exist_ok=True)
    with open(claims_dir() / ".lock", "a+") as fh:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


# --------------------------------------------------------------------------------------------
# claim records
# --------------------------------------------------------------------------------------------

class ClaimExists(Exception):
    """create_claim: a claim with this id already exists (CLI exit 3)."""


class PathClaimed(Exception):
    """create_claim: the path already has another owner's active claim (CLI exit 4)."""


class FilesClaimed(Exception):
    """create_claim / set_state / check: declared files/shared overlap another active claim (CLI exit 5)."""


def make_claim(*, id: str, path: str | os.PathLike[str], branch: str, base_sha: str, repo_origin: str = "",
               owner_record: Optional[str] = None, owner_session: Optional[str] = None,
               owner_agent: str = "", owner_model: str = "", lead: Optional[str] = None,
               allow: Iterable[str] = (), role: str = "worker", purpose: str = "", created_by: str = "",
               inherited_dirt_patch: Optional[str] = None, ttl_hours: Optional[float] = DEFAULT_TTL_H,
               files: Iterable[str] = (), shared: Iterable[str] = (),
               manifest: str = "", slice: str = "") -> dict[str, Any]:
    """A complete, schema-v1 claim dict (state active). Does not write it. `ttl_hours` (None or 0: never) sets expires_at."""
    if not valid_id(id):
        raise ValueError(f"invalid claim id {id!r}")
    if role not in ROLES:
        raise ValueError(f"invalid role {role!r}; one of {', '.join(ROLES)}")
    if ttl_hours is not None and (ttl_hours != ttl_hours or ttl_hours < 0 or ttl_hours > 24 * 366):
        raise ValueError(f"invalid ttl {ttl_hours!r} hours (0 = never, at most a year)")
    allow_ids = [a for a in allow]
    for a in allow_ids:
        if not valid_id(a):
            raise ValueError(f"invalid id {a!r} in allow")
    if manifest and not valid_id(manifest):
        raise ValueError(f"invalid manifest id {manifest!r}: use letters, digits, . _ - (max 128)")
    if slice and not valid_id(slice):
        raise ValueError(f"invalid slice name {slice!r}: use letters, digits, . _ - (max 128)")
    norm_files = [normalize_file_pattern(p) for p in files]
    norm_shared = [normalize_file_pattern(p) for p in shared]
    rec: dict[str, Any] = {
        "v": SCHEMA_VERSION, "id": id, "path": str(Path(path).resolve()), "repo_origin": repo_origin,
        "branch": branch, "base_sha": base_sha,
        "owner": {"record": owner_record, "session": owner_session, "agent": owner_agent, "model": owner_model},
        "lead": lead, "allow": allow_ids, "role": role, "purpose": purpose,
        "created_at": utc_now(), "created_by": created_by, "state": "active", "released_at": None,
        "inherited_dirt_patch": inherited_dirt_patch,
        "expires_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + ttl_hours * 3600)) if ttl_hours else None,
    }
    if norm_files:
        rec["files"] = norm_files
    if norm_shared:
        rec["shared"] = norm_shared
    if manifest:
        rec["manifest"] = manifest
    if slice:
        rec["slice"] = slice
    return rec


def write_claim(claim: dict[str, Any]) -> Path:
    """Atomically OVERWRITE `claim`'s registry file (no exclusivity: use create_claim to make a new claim)."""
    authorize_claim = _coord().authorize_claim
    CoordinationError = _coord().CoordinationError
    authorize_claim(claim)
    if "coordination" in claim and claim.get("state") != "active":
        raise CoordinationError("ENROLLED_PROJECTION_CANNOT_BE_LEGACY_RELEASED")
    target = claim_file(str(claim.get("id") or ""))
    atomic_write(target, json.dumps(claim, indent=2, sort_keys=True) + "\n")
    return target


def _owner_keys(claim: dict[str, Any]) -> set[str]:
    owner = claim.get("owner") if isinstance(claim.get("owner"), dict) else {}
    return {k for k in (owner.get("record"), owner.get("session")) if isinstance(k, str) and k}


def create_claim(claim: dict[str, Any], pointer_for: Optional[str | os.PathLike[str]] = None) -> Path:
    """Create a NEW claim exclusively, under the registry lock. Raises ClaimExists when the id is taken,
    PathClaimed when `claim["path"]` already has another owner's active claim, and FilesClaimed when
    declared `files`/`shared` overlap another active claim of the same repository. The file appears atomically
    and never replaces another. A re-claim by the SAME owner (shared owner.record/session) releases the owner's
    older active record(s) of that path inside the same lock, so one path never carries two active records (and
    those to-be-released records do not block the re-claim's own `files`). `pointer_for` (a directory of the
    workspace) also publishes `<git-dir>/ade-claim` under the lock, so the pointer and the registry change together."""
    authorize_claim = _coord().authorize_claim
    marker = authorize_claim(claim)
    if marker is not None:
        claim = {**claim, "coordination": marker, "expires_at": None}
    target = claim_file(str(claim.get("id") or ""))
    raw_files = claim.get("files") if isinstance(claim.get("files"), list) else []
    raw_shared = claim.get("shared") if isinstance(claim.get("shared"), list) else []
    has_files = bool(raw_files or raw_shared)
    with _claims_lock():
        if target.exists():
            raise ClaimExists(f"claim {claim.get('id')!r} already exists ({target})")
        active = list_claims("active", strict=True)
        mine = _owner_keys(claim)
        older: list[str] = []
        for c in active:
            if _same_path(c.get("path"), Path(str(claim.get("path") or ""))):
                if "coordination" in c:
                    raise _coord().CoordinationError("ENROLLED_PROJECTION_CANNOT_BE_RECLAIMED")
                if mine and mine & _owner_keys(c):
                    older.append(str(c.get("id")))
                else:
                    raise PathClaimed(f"{claim.get('path')} is already claimed by {c.get('id')!r} ({owner_label(c)})")
        if has_files and claim.get("state", "active") == "active":
            conflicts = check_file_overlaps(
                raw_files,
                raw_shared,
                path=claim.get("path"),
                repo_origin=str(claim.get("repo_origin") or ""),
                slice_name=str(claim.get("slice") or ""),
                ignore_ids=older,
                active_claims=active,
            )
            if conflicts:
                raise FilesClaimed(_format_files_claimed_error(conflicts, slice_name=str(claim.get("slice") or "")))
        tmp = _write_temp(target, json.dumps(claim, indent=2, sort_keys=True) + "\n")
        try:
            os.link(tmp, target)  # fails with EEXIST rather than replacing
        except FileExistsError:
            raise ClaimExists(f"claim {claim.get('id')!r} already exists ({target})") from None
        finally:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
        if claim.get("state", "active") == "active":
            for oid in older:
                _update_unlocked(oid, state="released", released_at=utc_now())
        if pointer_for is not None:
            write_pointer(pointer_for, str(claim.get("id")))
    return target


def _sanitize(data: dict[str, Any], claim_id: str) -> dict[str, Any]:
    """Force every field the guard reads to its schema type: a hostile or corrupt record (`id=[]`,
    `owner.agent=7`, `allow=3`, `files=3`) must neither crash the guard nor blind it. The file name IS the id."""
    def text(v: Any, default: str = "") -> str:
        return v if isinstance(v, str) else default

    c = dict(data)
    c["id"] = claim_id
    raw_owner = data.get("owner")
    # Legacy records (#1641) carry `owner` as a plain agent-id string; read it as {"agent": <string>}.
    owner = raw_owner if isinstance(raw_owner, dict) else ({"agent": raw_owner} if isinstance(raw_owner, str) else {})
    c["owner"] = {"record": owner.get("record") if isinstance(owner.get("record"), str) else None,
                  "session": owner.get("session") if isinstance(owner.get("session"), str) else None,
                  "agent": text(owner.get("agent")), "model": text(owner.get("model"))}
    c["allow"] = [a for a in data.get("allow", []) if isinstance(a, str)] if isinstance(data.get("allow"), list) else []
    for k in ("path", "branch", "repo_origin", "created_at", "manifest", "slice"):
        c[k] = text(data.get(k))
    if not c["path"]:
        c["path"] = text(data.get("worktree"))   # legacy records keep the workspace path under `worktree` (#1641)
    c["state"] = text(data.get("state"), "active")   # an unreadable state keeps the protection on
    c["expires_at"] = data.get("expires_at") if isinstance(data.get("expires_at"), str) else None
    c["files"] = [x for x in data.get("files", []) if isinstance(x, str)] if isinstance(data.get("files"), list) else []
    c["shared"] = [x for x in data.get("shared", []) if isinstance(x, str)] if isinstance(data.get("shared"), list) else []
    return c


def is_expired(claim: Optional[dict[str, Any]], now: Optional[float] = None) -> bool:
    """True when the claim's `expires_at` parses and has passed. A missing or unparseable value is never expired."""
    if claim and "coordination" in claim:
        return False

    raw = (claim or {}).get("expires_at")
    if not isinstance(raw, str) or not raw:
        return False
    import calendar
    try:
        at = calendar.timegm(time.strptime(raw, "%Y-%m-%dT%H:%M:%SZ"))
    except (ValueError, OverflowError):
        return False
    return (time.time() if now is None else now) >= at


def shown_state(claim: dict[str, Any]) -> str:
    """The state `list` reports: `expired` for an active claim past its expires_at, else the stored state."""
    st = str(claim.get("state") or "active")
    return "expired" if st == "active" and is_expired(claim) else st


class ClaimsUnreadableError(RuntimeError):
    """Raised in strict mode when the claims directory cannot be read or any claim JSON file is unreadable/corrupt."""


def read_claim(claim_id: str) -> Optional[dict[str, Any]]:
    """The claim dict (fields forced to their schema types), or None when the id is invalid, the file is
    missing, unreadable, hostile (deeply nested JSON raises RecursionError, bad UTF-8 raises ValueError) or not
    a JSON object."""
    if not valid_id(claim_id):
        return None
    try:
        data = json.loads((claims_dir() / f"{claim_id}.json").read_text(encoding="utf-8"))
        return _sanitize(data, claim_id) if isinstance(data, dict) else None
    except Exception:  # noqa: BLE001 - one bad file must not blind the guard to every other claim
        return None


def list_claims(state: Optional[str] = None, *, strict: bool = False) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    cdir = claims_dir()
    try:
        names = sorted(p for p in cdir.iterdir() if p.suffix == ".json" and not p.name.startswith("."))
    except FileNotFoundError:
        return out
    except OSError as exc:
        if strict:
            raise ClaimsUnreadableError(f"cannot list claims directory {cdir}: {exc}") from exc
        return out
    for p in names:
        if strict:
            if not valid_id(p.stem):
                raise ClaimsUnreadableError(f"invalid claim filename {p.name!r}")
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
            except (OSError, ValueError, RecursionError) as exc:
                raise ClaimsUnreadableError(f"unreadable or corrupt claim file {p.name}: {exc}") from exc
            if not isinstance(data, dict):
                raise ClaimsUnreadableError(f"claim file {p.name} does not contain a JSON object")
            c: Optional[dict[str, Any]] = _sanitize(data, p.stem)
        else:
            c = read_claim(p.stem)
        if c is not None and (state is None or shown_state(c) == state):
            out.append(c)
    return out


def _update_unlocked(claim_id: str, **fields: Any) -> Optional[dict[str, Any]]:
    c = read_claim(claim_id)
    if c is None:
        return None
    c.update(fields)
    write_claim(c)
    return c


def update_claim(claim_id: str, **fields: Any) -> Optional[dict[str, Any]]:
    """Read-modify-write under the registry lock. None when the claim does not exist."""
    with _claims_lock():
        return _update_unlocked(claim_id, **fields)


def bind_owner(claim_id: str, *, owner_agent: Optional[str] = None,
               owner_record: Optional[str] = None,
               owner_session: Optional[str] = None) -> dict[str, Any]:
    """Merge owner.* fields on an active claim (W3). Raises ValueError when missing or inactive.

    Refuses to overwrite a different non-empty ``owner.agent`` (second agent must not
    steal the claim; handover is explicit, not silent).
    """
    with _claims_lock():
        c = read_claim(claim_id)
        if c is None:
            raise ValueError(f"no claim {claim_id!r}")
        if not claim_state_active(c):
            raise ValueError(f"claim {claim_id!r} is not active ({shown_state(c)})")
        owner = dict(c.get("owner") if isinstance(c.get("owner"), dict) else {})
        existing_agent = owner.get("agent") if isinstance(owner.get("agent"), str) else ""
        if owner_agent is not None and existing_agent and existing_agent != owner_agent:
            raise ValueError(
                f"claim {claim_id!r} already owned by {existing_agent!r}; "
                f"refusing bind to {owner_agent!r}"
            )
        if owner_agent is not None:
            owner["agent"] = owner_agent
        if owner_record is None and is_paseo_agent_id(owner_agent) and not owner.get("record") and not owner.get("session"):
            owner_record = owner_agent    # the bind-owner shape, as `new` does (claim-guard 2026-11-21)
        if owner_record is not None:
            owner["record"] = owner_record
        if owner_session is not None:
            owner["session"] = _owner_session_arg(owner_session)
        updated = _update_unlocked(claim_id, owner=owner)
        assert updated is not None
        return updated


def rebind_owner(claim_id: str, *, from_agent: str, to_agent: str, owner_state: str) -> dict[str, Any]:
    """Compare-and-swap rebind of an ACTIVE claim's owner.agent from `from_agent` to `to_agent` (ade-claim plugin,
    operator ruling Q4, 2026-11-20: a claim whose owner agent is archived passes to the next agent created in its
    workspace). PLUGIN USE ONLY: this function does not check that `from_agent` is archived; the caller proved it and
    says how in `owner_state` (`archived` or `gone`), which goes into the claim's `history`. For an ordinary writer
    transfer use release + new (docs/git-guard.md). It swaps only when the claim still has exactly the shape
    `bind-owner` writes for a Paseo agent: owner.agent == owner.record == `from_agent` and no owner.session. A claim
    whose owner.agent is only a harness label (`codex`, `pi`, ... with the real identity in owner.session) is refused,
    since such a name is never a Paseo agent id and its owner may be live. Raises ValueError (nothing written) when the
    claim is missing, released/merged/expired, or not in that shape. No handoff record is read, so no stale record can
    be replayed (queue Carried 58 a). owner.record becomes `to_agent` and owner.session stays empty; a `history` line
    records the old owner, the new one and the proven state."""
    if not from_agent or not to_agent:
        raise ValueError("rebind needs a non-empty --from-agent and --owner-agent")
    if from_agent == to_agent:
        raise ValueError("rebind: from-agent and owner-agent are the same")
    if owner_state not in REBIND_OWNER_STATES:
        raise ValueError(f"rebind: --owner-state must be one of {', '.join(REBIND_OWNER_STATES)}")
    with _claims_lock():
        c = read_claim(claim_id)
        if c is None:
            raise ValueError(f"no claim {claim_id!r}")
        if not claim_state_active(c):
            raise ValueError(f"claim {claim_id!r} is not active ({shown_state(c)})")
        owner = dict(c.get("owner") if isinstance(c.get("owner"), dict) else {})
        if owner.get("agent") != from_agent:
            raise ValueError(f"claim {claim_id!r} owner is {owner.get('agent')!r}, not {from_agent!r}; refusing rebind")
        if owner.get("record") != from_agent or owner.get("session"):
            raise ValueError(f"claim {claim_id!r} owner {from_agent!r} is not a bind-owner-shaped Paseo agent "
                             "(record must equal agent, no session); refusing rebind")
        owner["agent"] = to_agent
        owner["record"] = to_agent
        owner["session"] = None
        hist = c.get("history") if isinstance(c.get("history"), list) else []
        hist = [h for h in hist if isinstance(h, str)][-49:]
        hist.append(f"{utc_now()} rebound from {from_agent} ({owner_state}) to {to_agent} by agent.create.after")
        updated = _update_unlocked(claim_id, owner=owner, history=hist)
        assert updated is not None
        return updated


REBIND_OWNER_STATES = ("archived", "gone")


def delegate_claim(claim_id: str, *, from_agent: str, to_agent: str,
                   reason: str = "delegated by lead") -> dict[str, Any]:
    """Compare-and-swap handover of an ACTIVE bind-owner-shaped claim from a live lead (`from_agent`)
    to a spawned worker (`to_agent`). Unlike `rebind_owner`, `from_agent` is live (not archived/gone);
    both ids must be Paseo agent UUIDs, and the claim must still have `owner.agent == owner.record == from_agent`
    with no `owner.session`. Records an audit line in `history` under `_claims_lock()`."""
    if not is_paseo_agent_id(from_agent) or not is_paseo_agent_id(to_agent):
        raise ValueError("delegate needs Paseo agent UUIDs for --from-agent and --owner-agent")
    if from_agent == to_agent:
        raise ValueError("delegate: from-agent and owner-agent are the same")
    note = (reason or "delegated by lead").strip().replace("\n", " ")[:120]
    with _claims_lock():
        c = read_claim(claim_id)
        if c is None:
            raise ValueError(f"no claim {claim_id!r}")
        if not claim_state_active(c):
            raise ValueError(f"claim {claim_id!r} is not active ({shown_state(c)})")
        owner = dict(c.get("owner") if isinstance(c.get("owner"), dict) else {})
        if owner.get("agent") != from_agent:
            raise ValueError(f"claim {claim_id!r} owner is {owner.get('agent')!r}, not {from_agent!r}; refusing delegate")
        if owner.get("record") != from_agent or owner.get("session"):
            raise ValueError(f"claim {claim_id!r} owner {from_agent!r} is not a bind-owner-shaped Paseo agent "
                             "(record must equal agent, no session); refusing delegate")
        owner["agent"] = to_agent
        owner["record"] = to_agent
        owner["session"] = None
        hist = c.get("history") if isinstance(c.get("history"), list) else []
        hist = [h for h in hist if isinstance(h, str)][-49:]
        hist.append(f"{utc_now()} delegated from {from_agent} to {to_agent} ({note})")
        updated = _update_unlocked(claim_id, owner=owner, history=hist)
        assert updated is not None
        return updated


HANDOFF_RECORD_RE = re.compile(r"handoff-[0-9a-f-]{36}\.json")


def default_self_session_state() -> Path:
    """The ade-self-session state dir (same default as bin/ade-self-session)."""
    return Path(os.environ.get("ADE_SELF_SESSION_STATE") or (Path.home() / ".local/state/djbclark-ade/self-session"))


def _verified_handoff(record_path: str | os.PathLike[str], predecessor: str, caller: str,
                      self_session_state: Optional[Path]) -> dict[str, Any]:
    """The self-handoff record, or ValueError: it must sit directly in the self-session state dir, be a regular
    JSON handoff record, be archived, and name `predecessor` and `caller` (the successor)."""
    state = (self_session_state or default_self_session_state()).resolve()
    p = Path(record_path)
    if p.parent.resolve() != state or not HANDOFF_RECORD_RE.fullmatch(p.name):
        raise ValueError("handoff record must be a handoff-<uuid>.json inside the self-session state dir")
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as fh:
            if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
                raise ValueError("not a regular file")
            raw = fh.read(262145)
        if len(raw) > 262144:
            raise ValueError("too large")
        rec = json.loads(raw.decode("utf-8"))
    except (OSError, ValueError, RecursionError) as e:
        raise ValueError(f"handoff record unreadable: {type(e).__name__}") from None
    if not isinstance(rec, dict) or rec.get("kind") != "handoff":
        raise ValueError("not a handoff record")
    if rec.get("status") != "archived":
        # `acknowledged` is also what finish leaves when it refuses to retire a still-live predecessor
        raise ValueError(f"handoff record status {rec.get('status')!r}: need archived (the predecessor retired)")
    if not caller or rec.get("successor") != caller:
        raise ValueError("handoff record does not name the caller as its successor")
    if not predecessor or rec.get("predecessor") != predecessor:
        raise ValueError("handoff record does not name the given predecessor")
    return rec


def _owned_by_agent(claim: dict[str, Any], agent: str) -> bool:
    """The claim's owner is `agent`: owner.agent says so, or (no owner.agent) one of its owner keys does."""
    owner = claim.get("owner") if isinstance(claim.get("owner"), dict) else {}
    return bool(agent) and (owner.get("agent") == agent or (not owner.get("agent") and agent in _owner_keys(claim)))


def active_claim_ids_of(agent: str, *, strict: bool = False) -> list[str]:
    """Ids of the ACTIVE (unexpired) claims `agent` owns, exactly the set rebind_successor would take for it. ade-self-session
    finish records this just before it archives the predecessor (M2) and compares it with what it rebound afterwards.
    With `strict=True`, raises `ClaimsUnreadableError` if the claims dir cannot be read or any claim JSON is corrupt."""
    return sorted(str(c["id"]) for c in list_claims("active", strict=strict) if _owned_by_agent(c, agent))


def claim_ids_rebound_from(agent: str) -> list[str]:
    """Ids of ACTIVE claims whose `history` records a plugin rebind away from `agent` (`rebind_owner` writes
    `rebound from AGENT (archived|gone) to NEW by agent.create.after`). Needs no snapshot, so ade-self-session finish still sees a
    claim the plugin gave away before finish ran (M2: an archive done by someone else, or a finish re-run after `archive-unknown`)."""
    prefix = f" rebound from {agent} ("
    out = []
    for c in list_claims("active"):
        hist = c.get("history") if isinstance(c.get("history"), list) else []
        if any(isinstance(h, str) and prefix in h and h.endswith(" by agent.create.after") for h in hist):
            out.append(str(c["id"]))
    return sorted(out)


def claim_fate(claim_id: str, ident: str) -> dict[str, str]:
    """Where a claim stands now, for a caller that expected to own it: `mine` (is_mine for `ident`), `other` (an active claim
    someone else owns; `owner` names it), `inactive` (released, merged or expired) or `missing`. Read-only."""
    c = read_claim(claim_id)
    if c is None:
        return {"id": claim_id, "fate": "missing"}
    if not claim_state_active(c):
        return {"id": claim_id, "fate": "inactive", "state": shown_state(c)}
    if is_mine(c, ident):
        return {"id": claim_id, "fate": "mine"}
    owner = c.get("owner") if isinstance(c.get("owner"), dict) else {}
    return {"id": claim_id, "fate": "other", "owner": str(owner.get("record") or owner.get("agent") or owner.get("session") or "?")}


def rebind_successor(predecessor: str, *, caller: str, record_path: str | os.PathLike[str],
                     self_session_state: Optional[Path] = None) -> list[str]:
    """Self-handoff takeover: every ACTIVE (unexpired) claim owned by `predecessor` becomes `caller`'s, same
    claim id, atomically under the registry lock, with a `history` line. Returns the rebound claim ids (may be
    empty). Raises ValueError when the record does not verify (see _verified_handoff); a claim owned by anyone
    else, released or expired is left alone."""
    rec = _verified_handoff(record_path, predecessor, caller, self_session_state)
    token = str(rec.get("token") or "")
    done: list[str] = []
    with _claims_lock():
        for c in list_claims("active"):
            owner = c["owner"]
            if not _owned_by_agent(c, predecessor):
                continue
            new_owner = dict(owner)
            new_owner["agent"] = caller
            new_owner["record"] = caller
            new_owner["session"] = None  # a revived predecessor's old keys must not stay owner keys
            hist = c.get("history") if isinstance(c.get("history"), list) else []
            hist = [h for h in hist if isinstance(h, str)][-49:]
            hist.append(f"{utc_now()} rebound from {predecessor} by self-handoff {token}")
            _update_unlocked(str(c["id"]), owner=new_owner, history=hist)
            done.append(str(c["id"]))
    return done


def set_state(claim_id: str, state: str) -> Optional[dict[str, Any]]:
    """active|released|merged; released and merged stamp released_at, active clears it. Re-activating a claim
    applies the create_claim path and files rules under the lock: another owner's active claim on the path raises
    PathClaimed; overlapping files/shared with another active claim raises FilesClaimed; the same owner's older
    active record of that path is released."""
    if state not in STATES:
        raise ValueError(f"invalid state {state!r}; one of {', '.join(STATES)}")
    with _claims_lock():
        c = read_claim(claim_id)
        if c is None:
            return None
        if state == "active":
            active = list_claims("active", strict=True)
            mine = _owner_keys(c)
            older: list[str] = []
            for o in active:
                if o.get("id") != c.get("id") and _same_path(o.get("path"), c.get("path")):
                    if mine and mine & _owner_keys(o):
                        older.append(str(o.get("id")))
                    else:
                        raise PathClaimed(f"{c.get('path')} is already claimed by {o.get('id')!r} ({owner_label(o)})")
            c_files = c.get("files") if isinstance(c.get("files"), list) else []
            c_shared = c.get("shared") if isinstance(c.get("shared"), list) else []
            if c_files or c_shared:
                conflicts = check_file_overlaps(
                    c_files,
                    c_shared,
                    path=c.get("path"),
                    repo_origin=str(c.get("repo_origin") or ""),
                    slice_name=str(c.get("slice") or ""),
                    ignore_ids=[str(c.get("id")), *older],
                    active_claims=active,
                )
                if conflicts:
                    raise FilesClaimed(_format_files_claimed_error(conflicts, slice_name=str(c.get("slice") or "")))
            for oid in older:
                _update_unlocked(oid, state="released", released_at=utc_now())
        return _update_unlocked(claim_id, state=state, released_at=None if state == "active" else utc_now())


def claim_state_active(claim: Optional[dict[str, Any]]) -> bool:
    return bool(claim) and (claim or {}).get("state", "active") == "active" and not is_expired(claim)


def owner_ids(claim: dict[str, Any]) -> set[str]:
    """Every id that is the claim's owner: its id, owner.record, owner.session."""
    ids = {claim.get("id")} | _owner_keys(claim)
    return {i for i in ids if isinstance(i, str) and i}


def is_mine(claim: dict[str, Any], ident: Optional[str]) -> bool:
    if not ident:
        return False
    allow = claim.get("allow") if isinstance(claim.get("allow"), list) else []
    if ident in owner_ids(claim) or ident in allow:
        return True
    # M1 (2026-11-21): a Claude agent's first launch after the ade-claim plugin rebound a claim to it has no ADE_CLAIM_ID and its
    # CLAUDE_CODE_SESSION_ID is not an owner key; caller_ident then carries the PASEO_AGENT_ID as `.paseo_agent`. That id counts as
    # the owner ONLY when it is exactly owner.record of a bind-owner-shaped claim (owner.agent == owner.record, no owner.session).
    paseo = getattr(ident, "paseo_agent", None)
    if not paseo:
        return False
    if _bind_owner_shape(claim) == paseo:
        return True
    # claim-guard (2026-11-21): a lead that pre-creates a claim for a Paseo worker can only name the worker by its agent id
    # (`bind-owner --owner-agent ID`). A caller whose own PASEO_AGENT_ID is a Paseo UUID equal to owner.agent is that owner,
    # but only while the claim has no owner.session (2026-11-21, #886 LOW 1: a session binding is deliberate, and a nested
    # `claude -p` or a successor with its own session that inherits the id must still be refused); a harness label ("codex")
    # or any non-UUID owner.agent never matches. Trust
    # level: PASEO_AGENT_ID is self-set environment (a process that inherits it, such as an in-process sub-agent, is that
    # agent), the same as every other owner key here: it stops accidents between cooperating agents, not forgery (docs/peer-trust.md).
    owner = claim.get("owner") if isinstance(claim.get("owner"), dict) else {}
    return is_paseo_agent_id(paseo) and owner.get("agent") == paseo and not owner.get("session")


def _bind_owner_shape(claim: dict[str, Any]) -> Optional[str]:
    """The Paseo agent id a claim's owner has when it is in the shape `bind-owner`, `successor-of` and `rebind-owner` write
    (owner.agent == owner.record, no owner.session), else None. A harness label (`codex`, `pi`, ...) with the real identity in
    owner.session is never in this shape."""
    owner = claim.get("owner") if isinstance(claim.get("owner"), dict) else {}
    agent, record = owner.get("agent"), owner.get("record")
    if isinstance(agent, str) and agent and agent == record and not owner.get("session"):
        return agent
    return None


def owner_label(claim: dict[str, Any]) -> str:
    owner = claim.get("owner") if isinstance(claim.get("owner"), dict) else {}
    who = " ".join(x for x in (owner.get("agent"), owner.get("model")) if x)
    ref = owner.get("record") or owner.get("session") or claim.get("id") or "?"
    return f"{who} ({ref})" if who else str(ref)


def _own_claude_session_id() -> Optional[str]:
    """This process's Claude Code session id from the shared resolver (bin/claude_identity.py): the registry first, the env var only
    as the fallback. A /baton successor inherits its predecessor's CLAUDE_CODE_SESSION_ID, so the bare env var would name the wrong owner. A checkout
    without the helper (it is imported by path, not installed) keeps the env var."""
    try:
        helper = str(Path(__file__).resolve().parent)    # bin/claude_identity.py (moved from skills/session-finder/, 2026-11-06)
        if helper not in sys.path:
            sys.path.insert(0, helper)
        import claude_identity  # type: ignore[import-not-found]
        return claude_identity.owner_session_id() or None
    except ImportError:
        return os.environ.get("CLAUDE_CODE_SESSION_ID") or None


def _owner_session_arg(given: Optional[str]) -> Optional[str]:
    """--owner-session as the creator passed it, except that the raw $CLAUDE_CODE_SESSION_ID (what the skills pass) becomes the registry's id when they
    differ: a /baton successor inherits its predecessor's, and a claim recorded under it would be refused to its own creator by caller_ident (PR 248 r1b
    A2). Any other value is kept as given."""
    raw = os.environ.get("CLAUDE_CODE_SESSION_ID")
    if given and raw and given == raw:
        return _own_claude_session_id() or given
    return given


class _AmbiguousPaseoIdentity(ValueError):
    """An ambiguous ancestor identity must never authorize a claim write."""


# Scope this cache to a single shim guard call, including alias recursion and
# refusal formatting. Direct calls and later guard evaluations get fresh reads.
_guard_paseo_cache = contextvars.ContextVar("guard_paseo_cache", default=None)


def _own_paseo_agent_id(env) -> Optional[str]:
    if "PASEO_AGENT_ID" in env:
        return (env.get("PASEO_AGENT_ID") or "").strip() or None
    if env is not os.environ:
        return None
    cache = _guard_paseo_cache.get()
    if cache is None:
        return _recover_paseo_agent_id(env)
    if not cache:
        try:
            cache.append(_recover_paseo_agent_id(env))
        except _AmbiguousPaseoIdentity as err:
            cache.append(_AmbiguousPaseoIdentity(str(err)))
    cached = cache[0]
    if isinstance(cached, _AmbiguousPaseoIdentity):
        raise _AmbiguousPaseoIdentity(str(cached))
    return cached


def _recover_paseo_agent_id(env) -> Optional[str]:
    identity = _load_sibling("paseo_identity")
    try:
        return identity.recover_paseo_env(env, own_env=True).get("PASEO_AGENT_ID")
    except identity.PaseoIdentityAmbiguousError as err:
        raise _AmbiguousPaseoIdentity(f"ambiguous Paseo identity: {err}") from None


def caller_ident(env: Optional[dict[str, str]] = None) -> Optional[str]:
    """ADE_CLAIM_ID first (acp-dispatch exports it); harness ids leak from a lead into its slices, so they
    are only the fallback for an interactive session (design 3.4.3). For this process's own environment (ENV None, or os.environ itself) the Claude session id is the
    registry's, not the possibly stale CLAUDE_CODE_SESSION_ID; any other mapping is read as given."""
    env = os.environ if env is None else env
    if env.get("ADE_CLAIM_ID"):
        return env["ADE_CLAIM_ID"]
    try:
        paseo = _own_paseo_agent_id(env)
    except _AmbiguousPaseoIdentity:
        return None  # is_agent_env still enforces the guard
    claude = _own_claude_session_id() if env is os.environ else env.get("CLAUDE_CODE_SESSION_ID")
    if claude:
        return CallerIdent(claude, paseo) if paseo else claude
    if paseo:
        return CallerIdent(env.get("PASEO_AGENT_ID", paseo), paseo)
    return None


class CallerIdent(str):
    """caller_ident's answer when a Claude session id wins and the process also has a PASEO_AGENT_ID: still equal to (and hashing as)
    the session id, with the Paseo id riding along as `.paseo_agent` for is_mine's one narrow M1 rule. An explicit ADE_CLAIM_ID never
    carries it: that identity is the claim's own, set on open, and no other id is added to it. Anything that rebuilds the string
    (str(), strip(), an f-string, a slice) drops it and falls back to the plain session id, so compare idents as they come from
    caller_ident. A process that inherits a Paseo agent's PASEO_AGENT_ID (a nested `claude -p`) is that agent for bind-owner-shaped claims."""
    paseo_agent: str

    def __new__(cls, value: str, paseo_agent: str):
        obj = super().__new__(cls, value)
        obj.paseo_agent = paseo_agent
        return obj

    def __getnewargs__(self):    # copy, deepcopy and pickle rebuild through __new__(value, paseo_agent)
        return (str(self), self.paseo_agent)


def is_agent_env(env: Optional[dict[str, str]] = None) -> bool:
    env = os.environ if env is None else env
    if env.get("ACP_RUN_AGENT", "") not in ("", "0") or env.get("ADE_CLAIM_ID"):
        return True
    try:
        return bool(_own_paseo_agent_id(env))
    except _AmbiguousPaseoIdentity:
        return True


_DEFAULT_PORTS = {"https": "443", "http": "80", "ssh": "22", "git": "9418", "ftp": "21"}
_ORIGIN_ALIASES = {"ssh.github.com:443": "github.com"}   # verified aliases; no other host or port is treated as equal


def normalize_origin(url: str) -> str:
    """https://h/a/b.git, ssh://git@h/a/b and git@h:a/b.git all become h/a/b (lower case). A scheme's default
    port is dropped (https://h:443/x is https://h/x); ssh.github.com:443 is github.com; any other host or port
    spelling stays distinct."""
    u = (url or "").strip()
    scheme = ""
    m = re.match(r"^([A-Za-z][A-Za-z0-9+.-]*)://", u)
    if m:
        scheme, u = m.group(1).lower(), u[m.end():]
    u = re.sub(r"^[^@/]*@", "", u)
    if scheme:
        hostport, sep, rest = u.partition("/")
        port = _DEFAULT_PORTS.get(scheme)
        if port and hostport.endswith(":" + port):
            hostport = hostport[: -len(port) - 1]
        u = _ORIGIN_ALIASES.get(hostport.lower(), hostport) + sep + rest
    else:
        u = re.sub(r"^([^/:]+):(?!\d+/)", r"\1/", u)
    return re.sub(r"(\.git)?/*$", "", u).lower()


# --------------------------------------------------------------------------------------------
# workspace <-> claim
# --------------------------------------------------------------------------------------------

@dataclasses.dataclass
class Workspace:
    root: Path          # working tree root
    gitdir: Path        # per-worktree git dir (holds ade-claim, HEAD, index)
    linked: bool        # a linked worktree (has `commondir`): refs/stash is shared with its siblings

    @property
    def pointer(self) -> Path:
        return self.gitdir / "ade-claim"


def same_path(a: Any, b: Any) -> bool:
    """True when two paths are one file: samefile (st_dev, st_ino) first, so a differently cased path on a
    case-insensitive volume matches; a path that does not exist falls back to normalised real paths. A path that
    cannot be a file name (an embedded NUL, a lone surrogate: ValueError) never matches (wr-50)."""
    if not isinstance(a, (str, os.PathLike)) or not isinstance(b, (str, os.PathLike)) or not str(a) or not str(b):
        return False
    try:
        return os.path.samefile(a, b)
    except OSError:
        pass
    except ValueError:
        return False
    try:
        return os.path.normcase(os.path.realpath(a)) == os.path.normcase(os.path.realpath(b))
    except (OSError, ValueError):
        return False


_same_path = same_path  # the name the module's own callers use


def _path_inside(root: Any, path: Any) -> bool:
    """True when `path` is `root` or a file under it (realpath, case-normalised). A missing path still compares by
    realpath of its parent chain so a not-yet-created `--output` file under a claim counts as inside it."""
    if not isinstance(root, (str, os.PathLike)) or not isinstance(path, (str, os.PathLike)) or not str(root) or not str(path):
        return False
    try:
        r = os.path.normcase(os.path.realpath(root))
        p = os.path.normcase(os.path.realpath(path))
    except OSError:
        return False
    if r == p:
        return True
    sep = os.sep
    prefix = r if r.endswith(sep) else r + sep
    return p.startswith(prefix)


def _slurp(path: str | os.PathLike[str]) -> str:
    """Text of a small file; undecodable bytes become U+FFFD instead of raising (a poisoned HEAD or pointer must
    never crash the guard into its fail-open path)."""
    return Path(path).read_text(encoding="utf-8", errors="replace")


def workspace_for_gitdir(gitdir: str | os.PathLike[str], fallback_root: Optional[str | os.PathLike[str]] = None) -> Optional[Workspace]:
    """The workspace a git dir belongs to: `<root>/.git`, a linked worktree's `<common>/worktrees/<n>` (root from
    its `gitdir` file), a gitfile (GIT_DIR may name one), else `fallback_root` (a bare repository's cwd)."""
    try:
        g = Path(gitdir).resolve()
        if g.is_file():
            line = _slurp(g).strip()
            if not line.startswith("gitdir:"):
                return None
            t = Path(line[len("gitdir:"):].strip())
            g = (t if t.is_absolute() else g.parent / t).resolve()
    except OSError:
        return None
    linked = (g / "commondir").exists()
    root: Optional[Path] = None
    if g.name == ".git":
        root = g.parent
    elif linked:
        with contextlib.suppress(OSError):
            root = Path(_slurp(g / "gitdir").strip()).parent
    if root is None:
        root = Path(fallback_root).resolve() if fallback_root else g
    return Workspace(root, g, linked)


def find_workspace(start: str | os.PathLike[str], gitdir_override: Optional[str] = None) -> Optional[Workspace]:
    """Walk up from `start` to the first `.git` (directory, or a `gitdir:` file of a linked worktree)."""
    try:
        p = Path(start).resolve()
    except OSError:
        return None
    if gitdir_override:
        g = Path(gitdir_override)
        return workspace_for_gitdir(g if g.is_absolute() else p / g, p)
    for d in (p, *p.parents):
        g = d / ".git"
        try:
            if g.is_dir():
                return Workspace(d, g, (g / "commondir").exists())
            if g.is_file():
                line = _slurp(g).strip()
                if line.startswith("gitdir:"):
                    gd = Path(line[len("gitdir:"):].strip())
                    gd = (gd if gd.is_absolute() else d / gd).resolve()
                    return Workspace(d, gd, (gd / "commondir").exists())
        except OSError:
            continue
    return None


def read_pointer(ws: Workspace) -> Optional[str]:
    try:
        v = _slurp(ws.pointer).strip()
    except OSError:
        return None
    return v if valid_id(v) else None


def write_pointer(workdir: str | os.PathLike[str], claim_id: str) -> Path:
    """Write `<git-dir>/ade-claim` for the workspace holding `workdir` (overwrites an inherited one)."""
    ws = find_workspace(workdir)
    if ws is None:
        raise ValueError(f"{workdir} is not inside a git workspace")
    if not valid_id(claim_id):
        raise ValueError(f"invalid claim id {claim_id!r}")
    atomic_write(ws.pointer, claim_id + "\n")
    return ws.pointer


def find_claim(ws: Workspace, active_only: bool = True) -> Optional[dict[str, Any]]:
    """The claim of workspace `ws`. The pointer is trusted only when the claim's path IS this workspace
    (cow copies `.git`, pointer included, into a new pasture). With `active_only` the pointer's claim wins when it
    is active; otherwise (released, merged, missing, copied) the registry is scanned by path for ACTIVE claims, so
    a stale pointer never hides a newer active record of the same path. The newest active record wins."""
    pid = read_pointer(ws)
    pc: Optional[dict[str, Any]] = None
    if pid:
        c = read_claim(pid)
        if c is not None and _same_path(c.get("path"), ws.root):
            pc = c
    if pc is not None and (not active_only or claim_state_active(pc)):
        return pc
    cands = [c for c in list_claims() if _same_path(c.get("path"), ws.root)]
    if active_only:
        cands = [c for c in cands if claim_state_active(c)]
    if not cands:
        return None
    cands.sort(key=lambda c: str(c.get("created_at") or ""))
    return cands[-1]


def claim_at(path: str | os.PathLike[str]) -> Optional[dict[str, Any]]:
    """The active claim of the workspace whose ROOT is `path` (even when the directory is already gone)."""
    p = Path(path)
    if p.exists():
        ws = find_workspace(p)
        if ws is not None and _same_path(ws.root, p):
            return find_claim(ws)
    for c in list_claims("active"):
        if _same_path(c.get("path"), p):
            return c
    return None


def _origin_matches(claim_origin: str, urls: Iterable[str]) -> bool:
    """True when a claim of `claim_origin` can be in the repository the push `urls` reach: either side unknown, or
    the normalised origins are equal. Empty `urls` (nothing known) matches everything."""
    want = [w for w in (normalize_origin(u) for u in urls) if w]
    co = normalize_origin(claim_origin)
    return not want or not co or co in want


def _claim_disk_origin(claim: dict[str, Any]) -> str:
    """On-disk `remote.origin.url` of the workspace whose ROOT is `claim['path']` (Issue #1114).
    Requires `_same_path(cws.root, p)` so a deleted/corrupted worktree nested inside an enclosing
    git repository never adopts the parent repo's origin. Returns '' when unknown or unreadable."""
    raw_path = str(claim.get("path") or "").strip()
    if not raw_path:
        return ""
    try:
        p = Path(raw_path)
        if not p.exists():
            return ""
        cws = find_workspace(p)
        if cws is None or not _same_path(cws.root, p):
            return ""
        return _config_origin(_common_dir(cws.gitdir))
    except OSError:
        return ""


def _verified_common_dir(ws: Workspace) -> Optional[Path]:
    """Resolved common git dir for `ws`, verified to exist and contain minimal git metadata.
    Returns None when gitdir or resolved commondir is missing/incomplete or a linked worktree's
    commondir resolution collapses back onto its own per-worktree gitdir (Issue #1114)."""
    try:
        if not ws.gitdir.is_dir():
            return None
        if ws.linked and not (ws.gitdir / "HEAD").is_file():
            return None
        common = _common_dir(ws.gitdir).resolve()
        if ws.linked and common == ws.gitdir.resolve():
            return None
        if not (common.is_dir() and (common / "HEAD").is_file() and (common / "objects").is_dir()):
            return None
        return common
    except OSError:
        return None


def _claim_common_dir(claim: dict[str, Any]) -> Optional[Path]:
    """Resolved common git dir of the workspace whose ROOT is `claim['path']` (Issue #1114 / remoteless guard).
    Requires `_same_path(cws.root, p)` and a verified common dir so a deleted/corrupted nested path or
    dangling `.git` pointer never adopts an enclosing repo's common dir or compares a nonexistent path."""
    raw_path = str(claim.get("path") or "").strip()
    if not raw_path:
        return None
    try:
        p = Path(raw_path)
        if not p.exists():
            return None
        cws = find_workspace(p)
        if cws is None or not _same_path(cws.root, p):
            return None
        return _verified_common_dir(cws)
    except OSError:
        return None


def _claim_matches_origin(claim: dict[str, Any], urls: Sequence[str]) -> bool:
    """True when `claim` matches any push/hook URL in `urls` (non-empty normalised set).
    - Stored `repo_origin` non-empty: matches if stored matches OR the same-root on-disk origin
      matches (handles `git remote set-url` / org moves without failing open, while a missing
      worktree still respects its stored `repo_origin`).
    - Stored `repo_origin` empty: resolves same-root on-disk origin and fails closed (`''` wildcard)
      when missing, unreadable, non-root, or originless."""
    stored = str(claim.get("repo_origin") or "").strip()
    if stored:
        if _origin_matches(stored, urls):
            return True
        disk = _claim_disk_origin(claim)
        return bool(disk) and _origin_matches(disk, urls)
    return _origin_matches(_claim_disk_origin(claim), urls)


def claims_for_branch(branch: str, origin: str | Iterable[str] = "") -> list[dict[str, Any]]:
    """Active claims on `branch`; with `origin` (one URL or several), only claims of that repository (or of
    unknown origin)."""
    urls = [origin] if isinstance(origin, str) else list(origin)
    want = [w for w in (normalize_origin(u) for u in urls) if w]
    if not want:
        return [c for c in list_claims("active") if c.get("branch") == branch]
    return [c for c in list_claims("active")
            if c.get("branch") == branch and _claim_matches_origin(c, urls)]


def claims_for_workspace_branch(branch: str, ws: Optional[Workspace]) -> list[dict[str, Any]]:
    """Active claims on `branch` scoped to `ws`:
    - When `ws` has configured remote URLs, matches by repository origin (`claims_for_branch`) AND
      verified common git dir (so repos with only non-`origin` remotes still catch same-repo worktree claims).
    - When `ws` cleanly reports no remotes (`remoteless`), scopes by verified common git dir (catching
      claims in any worktree of the same repository, and failing closed for orphan empty-origin missing-path
      or dangling `.git` claims) without letting unrelated remote repositories block local branches like `main`.
    - When `ws` is None or config/commondir verification fails, fails closed (`claims_for_branch(branch, "")`)."""
    if ws is None:
        return claims_for_branch(branch, "")
    ws_common = _verified_common_dir(ws)
    if ws_common is None:
        return claims_for_branch(branch, "")
    state, urls = _workspace_remote_urls(ws)
    if state == "set":
        matched = list(claims_for_branch(branch, urls))
        seen = {(c.get("id"), c.get("path"), c.get("branch")) for c in matched}
        for c in list_claims("active"):
            if c.get("branch") != branch:
                continue
            key = (c.get("id"), c.get("path"), c.get("branch"))
            if key not in seen and _claim_common_dir(c) == ws_common:
                matched.append(c)
                seen.add(key)
        return matched
    if state != "remoteless":
        return claims_for_branch(branch, "")
    matched = []
    for c in list_claims("active"):
        if c.get("branch") != branch:
            continue
        c_common = _claim_common_dir(c)
        if c_common is not None:
            if c_common == ws_common:
                matched.append(c)
        elif not normalize_origin(str(c.get("repo_origin") or "")):
            matched.append(c)
    return matched


def repo_worktrees(ws: Workspace) -> list[tuple[Path, Path]]:
    """(root, git-dir) of the main worktree and every registered linked worktree of ws's repository."""
    common = ws.gitdir
    try:
        common = (ws.gitdir / _slurp(ws.gitdir / "commondir").strip()).resolve()
    except OSError:
        pass
    out: list[tuple[Path, Path]] = []
    if common.name == ".git":
        out.append((common.parent, common))
    try:
        entries = sorted((common / "worktrees").iterdir())
    except OSError:
        entries = []
    for e in entries:
        try:
            out.append((Path(_slurp(e / "gitdir").strip()).parent, e))
        except OSError:
            continue
    return out


def _head_branch(gitdir: Path) -> str:
    try:
        head = _slurp(gitdir / "HEAD").strip()
    except OSError:
        return ""
    return head[len("ref: refs/heads/"):] if head.startswith("ref: refs/heads/") else ""


# --------------------------------------------------------------------------------------------
# files / shared glob normalization, tracked symlinks and overlap check (docs/parallel-dev.md IV)
# --------------------------------------------------------------------------------------------

_GIT_READ_SAFE = ("-c", "core.fsmonitor=", "-c", "core.fsmonitorHook=")
_MAX_SYMLINK_HOPS = 16


def normalize_file_pattern(raw: Any) -> str:
    """Normalize a repo-relative POSIX path or glob (docs/parallel-dev.md IV.2.b):
    drop leading `./` and repeated `/`, preserve a trailing `/` (subtree), refuse empty strings,
    control characters, absolute paths, and `..` segments."""
    if not isinstance(raw, str):
        raise ValueError(f"invalid file pattern {raw!r}: expected string")
    if not raw or "\0" in raw or "\n" in raw or "\r" in raw:
        raise ValueError(f"invalid file pattern {raw!r}: empty or contains control characters")
    if raw.startswith("/"):
        raise ValueError(f"invalid file pattern {raw!r}: absolute paths are not allowed")
    trailing_slash = raw.endswith("/")
    raw_parts = raw.split("/")
    for seg in raw_parts:
        if seg == "..":
            raise ValueError(f"invalid file pattern {raw!r}: '..' segments are not allowed")
    cleaned = [seg for seg in raw_parts if seg and seg != "."]
    if not cleaned:
        raise ValueError(f"invalid file pattern {raw!r}: pattern resolves to empty path")
    joined = "/".join(cleaned)
    if trailing_slash and cleaned[-1] != "**":
        return joined + "/"
    return joined


def _pattern_segments(norm_pat: str) -> list[str]:
    if norm_pat.endswith("/"):
        return norm_pat[:-1].split("/") + ["**"]
    return norm_pat.split("/")


def _is_wildcard_segment(seg: str) -> bool:
    return "*" in seg or "?" in seg or "[" in seg


def _pattern_matches_path(pat_segs: Sequence[str], path_segs: Sequence[str]) -> bool:
    """Exact glob match of `pat_segs` against a concrete path `path_segs` (case-folded, `**` = 0+ segments)."""
    import fnmatch

    p_fold = [s.casefold() for s in pat_segs]
    s_fold = [s.casefold() for s in path_segs]
    lp, ls = len(p_fold), len(s_fold)
    memo: dict[tuple[int, int], bool] = {}

    def match(pi: int, si: int) -> bool:
        key = (pi, si)
        if key in memo:
            return memo[key]
        if pi == lp and si == ls:
            res = True
        elif pi == lp:
            res = False
        elif p_fold[pi] == "**":
            res = match(pi + 1, si) or (si < ls and match(pi, si + 1))
        elif si == ls:
            res = False
        else:
            res = fnmatch.fnmatchcase(s_fold[si], p_fold[pi]) and match(pi + 1, si + 1)
        memo[key] = res
        return res

    return match(0, 0)


def _segments_overlap(segs_a: Sequence[str], segs_b: Sequence[str]) -> bool:
    """Conservative segment-by-segment overlap predicate (docs/parallel-dev.md IV.4.a)."""
    import fnmatch

    la, lb = len(segs_a), len(segs_b)
    i = 0
    while True:
        if i < la and segs_a[i] == "**":
            return True
        if i < lb and segs_b[i] == "**":
            return True
        if i >= la or i >= lb:
            return la == lb
        sa = segs_a[i].casefold()
        sb = segs_b[i].casefold()
        wa = _is_wildcard_segment(sa)
        wb = _is_wildcard_segment(sb)
        if not wa and not wb:
            if sa != sb:
                return False
        elif wa and not wb:
            if not fnmatch.fnmatchcase(sb, sa):
                return False
        elif wb and not wa:
            if not fnmatch.fnmatchcase(sa, sb):
                return False
        # Two wildcard segments are assumed to overlap (conservative); continue.
        i += 1


def _resolve_repo_symlink_target(link_path: str, raw_target: str) -> Optional[str]:
    """Resolve a symlink target relative to `link_path`'s parent inside the repo; None if it escapes the repo."""
    import posixpath

    t = raw_target.strip("\n\r")
    if not t or t.startswith("/"):
        return None
    parent = posixpath.dirname(link_path)
    joined = posixpath.join(parent, t) if parent else t
    norm = posixpath.normpath(joined)
    if norm in ("", ".") or norm == ".." or norm.startswith("../") or norm.startswith("/"):
        return None
    return norm


def _git_tracked_symlinks(repo_root: Optional[Path]) -> tuple[dict[str, tuple[str, bool]], set[str]]:
    """Read tracked mode-120000 symlinks and tracked regular file paths from `git ls-files -s -z`.
    Returns `(symlinks_map, regular_folded)` where `symlinks_map[link] = (resolved_target, is_dir)`."""
    if repo_root is None or not repo_root.is_dir():
        return {}, set()
    env_drop = {k: None for k in _GIT_LOCATION_ENV}
    rc, out = _run_git([*_GIT_READ_SAFE, "-C", str(repo_root), "ls-files", "-s", "-z"], env_extra=env_drop)
    if rc != 0:
        return {}, set()

    raw_links: dict[str, tuple[str, str]] = {}  # link -> (oid, raw_target)
    all_folded: set[str] = set()
    regular_folded: set[str] = set()
    for rec in out.split("\0"):
        if not rec or "\t" not in rec:
            continue
        meta, path = rec.split("\t", 1)
        fields = meta.split()
        if len(fields) < 2:
            continue
        mode, oid = fields[0], fields[1]
        norm_p = path.strip("/")
        if not norm_p:
            continue
        pf = norm_p.casefold()
        all_folded.add(pf)
        if mode == "120000":
            raw_links[norm_p] = (oid, "")
        else:
            regular_folded.add(pf)

    # Read blob contents for tracked symlinks (works even without working-tree checkout).
    direct_targets: dict[str, tuple[Optional[str], bool]] = {}
    folded_to_link = {k.casefold(): k for k in raw_links}
    for link, (oid, _) in raw_links.items():
        brc, target = _run_git([*_GIT_READ_SAFE, "-C", str(repo_root), "cat-file", "blob", oid], env_extra=env_drop)
        if brc != 0:
            try:
                target = os.readlink(repo_root / link)
            except OSError:
                target = ""
        resolved = _resolve_repo_symlink_target(link, target)
        dir_hint = target.rstrip("\n\r").endswith("/")
        if not dir_hint:
            with contextlib.suppress(OSError):
                if (repo_root / link).is_dir():
                    dir_hint = True
        if not dir_hint and resolved:
            prefix = resolved.casefold() + "/"
            if any(p.startswith(prefix) for p in all_folded):
                dir_hint = True
            else:
                with contextlib.suppress(OSError):
                    if (repo_root / resolved).is_dir():
                        dir_hint = True
        direct_targets[link] = (resolved, dir_hint)

    # Follow chains of tracked symlinks (bounded with cycle guard).
    symlinks_map: dict[str, tuple[str, bool]] = {}
    for link in raw_links:
        cur = link
        visited = {cur.casefold()}
        is_dir = False
        final_target = ""
        for _ in range(_MAX_SYMLINK_HOPS):
            resolved, dir_hint = direct_targets[cur]
            if dir_hint:
                is_dir = True
            if not resolved:
                final_target = ""
                break
            final_target = resolved
            nxt = folded_to_link.get(resolved.casefold())
            if nxt is None:
                break
            if nxt.casefold() in visited:
                # Cycle: treat as unresolvable symlinked dir so crossing it is refused.
                is_dir = True
                break
            visited.add(nxt.casefold())
            cur = nxt
        symlinks_map[link] = (final_target, is_dir)

    return symlinks_map, regular_folded


def expand_file_pattern(
    raw: str,
    *,
    repo_root: Optional[Path] = None,
    symlinks: Optional[dict[str, str]] = None,
    strict_fs: bool = True,
    _tracked_cache: Optional[tuple[dict[str, tuple[str, bool]], set[str]]] = None,
) -> tuple[str, list[str]]:
    """Normalize `raw` and expand tracked symlinks (docs/parallel-dev.md IV.2.b).
    Returns `(normalized_display_pattern, expanded_comparison_patterns)`.
    When `strict_fs=True` and `repo_root` is available, refuses patterns that name an existing
    directory without a trailing `/` or cross a symlinked directory."""
    norm = normalize_file_pattern(raw)
    pat_segs = _pattern_segments(norm)
    is_literal = not norm.endswith("/") and not any(_is_wildcard_segment(s) for s in pat_segs)

    if symlinks is not None:
        sym_map: dict[str, tuple[str, bool]] = {}
        for k, v in symlinks.items():
            nk = normalize_file_pattern(k).rstrip("/")
            is_d = isinstance(v, str) and v.endswith("/")
            nv = normalize_file_pattern(v).rstrip("/")
            sym_map[nk] = (nv, is_d)
        reg_folded: set[str] = set()
    elif _tracked_cache is not None:
        sym_map, reg_folded = _tracked_cache
    elif repo_root is not None:
        sym_map, reg_folded = _git_tracked_symlinks(repo_root)
    else:
        sym_map, reg_folded = {}, set()

    if strict_fs and repo_root is not None and repo_root.is_dir() and is_literal:
        cand = repo_root / norm
        with contextlib.suppress(OSError):
            if cand.is_dir() and not cand.is_symlink():
                raise ValueError(f"file pattern {raw!r} names an existing directory; add a trailing '/' or '/**'")

    # Check symlinked directory crossings (and descending through file symlinks).
    for link, (_target, is_dir) in sym_map.items():
        link_segs = link.split("/")
        if is_dir:
            if strict_fs and _segments_overlap(pat_segs, [*link_segs, "**"]):
                raise ValueError(f"file pattern {raw!r} crosses symlinked directory {link!r}")
        else:
            if (
                strict_fs
                and len(pat_segs) > len(link_segs)
                and not any(s == "**" for s in pat_segs[: len(link_segs)])
                and _pattern_matches_path(pat_segs[: len(link_segs)], link_segs)
            ):
                raise ValueError(f"file pattern {raw!r} crosses symlink {link!r}")

    if is_literal:
        nf = norm.casefold()
        for link, (target, is_dir) in sym_map.items():
            if link.casefold() == nf and not is_dir and target:
                return norm, [target]
        # Treat CLAUDE.md as AGENTS.md unless the repo explicitly tracks CLAUDE.md as a regular file.
        if nf == "claude.md" and "claude.md" not in reg_folded and symlinks is None:
            return norm, ["AGENTS.md"]
        return norm, [norm]

    expanded = [norm]
    for link, (target, is_dir) in sym_map.items():
        if not is_dir and target and _pattern_matches_path(pat_segs, link.split("/")):
            if target not in expanded:
                expanded.append(target)
    return norm, expanded


def patterns_overlap(
    pat_a: str,
    pat_b: str,
    *,
    repo_root: Optional[Path] = None,
    symlinks: Optional[dict[str, str]] = None,
) -> bool:
    """True when two file/glob patterns could match a common path (docs/parallel-dev.md IV.4.a)."""
    tracked_cache = _git_tracked_symlinks(repo_root) if (symlinks is None and repo_root is not None) else None
    _, exp_a = expand_file_pattern(pat_a, repo_root=repo_root, symlinks=symlinks, _tracked_cache=tracked_cache)
    _, exp_b = expand_file_pattern(pat_b, repo_root=repo_root, symlinks=symlinks, _tracked_cache=tracked_cache)
    for ea in exp_a:
        sa = _pattern_segments(ea)
        for eb in exp_b:
            if _segments_overlap(sa, _pattern_segments(eb)):
                return True
    return False


def _safe_expand_existing(
    patterns: Sequence[str],
    *,
    repo_root: Optional[Path],
    symlinks: Optional[dict[str, str]],
    tracked_cache: Optional[tuple[dict[str, tuple[str, bool]], set[str]]],
) -> list[tuple[str, list[list[str]]]]:
    out: list[tuple[str, list[list[str]]]] = []
    for raw in patterns:
        if not isinstance(raw, str):
            continue
        try:
            disp, exp = expand_file_pattern(
                raw, repo_root=repo_root, symlinks=symlinks, strict_fs=False, _tracked_cache=tracked_cache
            )
        except ValueError:
            continue
        out.append((disp, [_pattern_segments(e) for e in exp]))
    return out


def find_file_overlap(
    files_a: Sequence[str],
    shared_a: Sequence[str],
    files_b: Sequence[str],
    shared_b: Sequence[str],
    *,
    repo_root: Optional[Path] = None,
    symlinks: Optional[dict[str, str]] = None,
    _tracked_cache: Optional[tuple[dict[str, tuple[str, bool]], set[str]]] = None,
) -> Optional[tuple[str, str, str, str]]:
    """Return `(pat_a, pat_b, kind_a, kind_b)` for the first overlapping pair, else None.
    `files` vs `files`, `files` vs `shared`, and `shared` vs `files` overlap; `shared` vs `shared` never does."""
    cache = _tracked_cache
    if cache is None and symlinks is None and repo_root is not None:
        cache = _git_tracked_symlinks(repo_root)

    exp_fa = [
        (disp, [_pattern_segments(e) for e in exp])
        for disp, exp in (
            expand_file_pattern(p, repo_root=repo_root, symlinks=symlinks, strict_fs=True, _tracked_cache=cache)
            for p in files_a
        )
    ]
    exp_sa = [
        (disp, [_pattern_segments(e) for e in exp])
        for disp, exp in (
            expand_file_pattern(p, repo_root=repo_root, symlinks=symlinks, strict_fs=True, _tracked_cache=cache)
            for p in shared_a
        )
    ]
    exp_fb = _safe_expand_existing(files_b, repo_root=repo_root, symlinks=symlinks, tracked_cache=cache)
    exp_sb = _safe_expand_existing(shared_b, repo_root=repo_root, symlinks=symlinks, tracked_cache=cache)

    def _pair_hit(
        left: Sequence[tuple[str, list[list[str]]]],
        right: Sequence[tuple[str, list[list[str]]]],
        kind_l: str,
        kind_r: str,
    ) -> Optional[tuple[str, str, str, str]]:
        for disp_l, segs_list_l in left:
            for disp_r, segs_list_r in right:
                for sl in segs_list_l:
                    for sr in segs_list_r:
                        if _segments_overlap(sl, sr):
                            return (disp_l, disp_r, kind_l, kind_r)
        return None

    return (
        _pair_hit(exp_fa, exp_fb, "files", "files")
        or _pair_hit(exp_fa, exp_sb, "files", "shared")
        or _pair_hit(exp_sa, exp_fb, "shared", "files")
    )


def _origin_proven_different(stored_norm: str, ws_urls: set[str]) -> bool:
    """True when `stored_norm` is proven to name a different repository than every URL in `ws_urls`.
    For host-based origins (`host/owner/repo`), an owner change alone (`djbclark` -> `frdminc`) is NOT proof;
    a different repository name is (docs/parallel-dev.md IV.5.b)."""
    if not stored_norm or not ws_urls:
        return False
    stored_local = stored_norm.startswith("/")
    s_parts = [p for p in stored_norm.split("/") if p]
    s_repo = s_parts[-1] if s_parts else ""
    for w in ws_urls:
        w_local = w.startswith("/")
        if stored_local or w_local:
            if stored_norm == w:
                return False
            continue
        w_parts = [p for p in w.split("/") if p]
        w_repo = w_parts[-1] if w_parts else ""
        if not s_repo or not w_repo or s_repo == w_repo:
            return False
    return True


def _claim_same_repo_for_files(
    claim: dict[str, Any],
    ws_urls: set[str],
    ws_common: Optional[Path],
    *,
    ws_remoteless: bool = False,
) -> bool:
    """Same-repository predicate for the files overlap check (docs/parallel-dev.md IV.5.b, IX #4).
    Order: (1) a common-dir, stored-origin, or on-disk-origin match means same repo;
    (2) only when neither matches, proof of difference (readable differing on-disk origin,
    or stored origin with a different repository name, or differing verified common dir for
    remoteless repos) excludes the claim; (3) unreadable/unproven fails toward refusal."""
    c_common = _claim_common_dir(claim)
    if ws_common is not None and c_common is not None and c_common == ws_common:
        return True
    stored = normalize_origin(str(claim.get("repo_origin") or ""))
    disk = normalize_origin(_claim_disk_origin(claim))
    if ws_urls:
        if (stored and stored in ws_urls) or (disk and disk in ws_urls):
            return True
        if disk:
            return False
        if stored and _origin_proven_different(stored, ws_urls):
            return False
        return True
    if ws_remoteless and ws_common is not None:
        if c_common is not None and c_common != ws_common:
            return False
        if disk or stored:
            return False
    return True


def _format_files_claimed_error(conflicts: Sequence[dict[str, Any]], *, slice_name: str = "") -> str:
    first = conflicts[0]
    cid = first["claim_id"]
    owner = first["owner"]
    other_slice = first.get("slice") or cid
    my_label = slice_name or "new claim"
    pat_new, pat_other = first["pair"]
    extra = f" (+{len(conflicts) - 1} more)" if len(conflicts) > 1 else ""
    return (
        f"files overlap active claim {cid!r} ({owner}): "
        f"{my_label}: {pat_new} against {other_slice}: {pat_other}{extra} "
        f"(if stale, release with: ade_claims.py release --id {cid})"
    )


def check_file_overlaps(
    files: Sequence[str],
    shared: Sequence[str],
    *,
    path: Optional[str | os.PathLike[str]] = None,
    repo_origin: str = "",
    slice_name: str = "",
    ignore_ids: Iterable[str] = (),
    active_claims: Optional[Sequence[dict[str, Any]]] = None,
) -> list[dict[str, Any]]:
    """Read-only check whether `files`/`shared` overlap any active claim of the same repository.
    Reads the registry with `list_claims('active', strict=True)` unless `active_claims` is passed.
    Validates `files`/`shared` patterns (including existing directories without `/` and symlinked
    directories when `path` resolves to a directory/repo)."""
    ws_root: Optional[Path] = None
    ws_common: Optional[Path] = None
    ws_urls: set[str] = set()
    ws_remoteless = False

    if repo_origin:
        norm_o = normalize_origin(repo_origin)
        if norm_o:
            ws_urls.add(norm_o)

    if path is not None and str(path):
        p = Path(path)
        if p.exists():
            ws = find_workspace(p)
            if ws is not None:
                ws_root = ws.root
                ws_common = _verified_common_dir(ws)
                rstate, rurls = _workspace_remote_urls(ws)
                if rstate == "set":
                    for u in rurls:
                        nu = normalize_origin(u)
                        if nu:
                            ws_urls.add(nu)
                elif rstate == "remoteless" and not ws_urls:
                    ws_remoteless = True
            elif p.is_dir():
                ws_root = p.resolve()

    tracked_cache = _git_tracked_symlinks(ws_root) if ws_root is not None else None

    # Validate caller's patterns upfront even if there are no active claims yet.
    for pat in files:
        expand_file_pattern(pat, repo_root=ws_root, strict_fs=True, _tracked_cache=tracked_cache)
    for pat in shared:
        expand_file_pattern(pat, repo_root=ws_root, strict_fs=True, _tracked_cache=tracked_cache)

    claims = list(active_claims) if active_claims is not None else list_claims("active", strict=True)
    if not files and not shared:
        return []

    ignore_set = {str(i) for i in ignore_ids if i}
    conflicts: list[dict[str, Any]] = []
    for c in claims:
        cid = str(c.get("id") or "")
        if cid in ignore_set:
            continue
        c_files = c.get("files") if isinstance(c.get("files"), list) else []
        c_shared = c.get("shared") if isinstance(c.get("shared"), list) else []
        if not c_files and not c_shared:
            continue
        if not _claim_same_repo_for_files(c, ws_urls, ws_common, ws_remoteless=ws_remoteless):
            continue
        hit = find_file_overlap(
            files, shared, c_files, c_shared, repo_root=ws_root, _tracked_cache=tracked_cache
        )
        if hit is not None:
            conflicts.append(
                {
                    "claim_id": cid,
                    "owner": owner_label(c),
                    "slice": str(c.get("slice") or ""),
                    "manifest": str(c.get("manifest") or ""),
                    "pair": [hit[0], hit[1]],
                    "kinds": [hit[2], hit[3]],
                }
            )
    return conflicts


# --------------------------------------------------------------------------------------------
# guard: argv parsing
# --------------------------------------------------------------------------------------------

# Every subcommand git 2.56 lists (`git --list-cmds=builtins,main,nohelpers,list-complete`, 2026-10-25). One that is not
# here is an alias (looked up), else an external `git-foo` program, which the guard cannot read: refused.
KNOWN_SUBS = frozenset("""add am annotate apply archimport archive backfill bisect blame branch bugreport bundle cat-file
check-attr check-ignore check-mailmap check-ref-format checkout checkout-index cherry cherry-pick clean clone column commit
commit-graph commit-tree config count-objects credential credential-cache credential-netrc credential-osxkeychain
credential-store cvsexportcommit cvsimport cvsserver daemon describe diagnose diff diff-files diff-index diff-pairs
diff-tree difftool fast-export fast-import fetch fetch-pack filter-branch fmt-merge-msg for-each-ref for-each-repo
format-patch format-rev fsck fsck-objects gc get-tar-commit-id grep hash-object help history hook http-backend http-fetch
http-push imap-send index-pack init init-db instaweb interpret-trailers jump last-modified log ls-files ls-remote ls-tree
mailinfo mailsplit maintenance merge merge-base merge-file merge-index merge-octopus merge-one-file merge-ours
merge-recursive merge-recursive-ours merge-recursive-theirs merge-resolve merge-subtree merge-tree mergetool mktag mktree
multi-pack-index mv name-rev notes p4 pack-objects pack-redundant pack-refs patch-id pickaxe prune prune-packed pull push
quiltimport range-diff read-tree rebase receive-pack reflog refs remote remote-ext remote-fd remote-ftp remote-ftps
remote-http remote-https repack replace replay repo request-pull rerere reset restore rev-list rev-parse revert rm
send-email send-pack shell shortlog show show-branch show-index show-ref sparse-checkout stage stash status stripspace
submodule subtree switch symbolic-ref tag unpack-file unpack-objects update-index update-ref update-server-info
upload-archive upload-pack url-parse var verify-commit verify-pack verify-tag version whatchanged worktree
write-tree""".split())
# The subcommands that are read-only in a workspace another agent's active claim covers (the rest of the call decides
# for `branch`, `remote`, `config`, `worktree` and `symbolic-ref`: only their read forms).
FOREIGN_READ = frozenset("""status log show diff rev-parse ls-files ls-tree cat-file blame describe rev-list for-each-ref
grep shortlog name-rev merge-base version help""".split())
FOREIGN_READ_FORMS = frozenset("branch remote config worktree symbolic-ref".split())
# git's global options (git.c, 2.56). A leading option that is not here is refused: `-c`-style tricks the guard cannot
# read must not be mistaken for the subcommand.
GLOBAL_VALUE = {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env", "--attr-source",
                "--shallow-file"}
GLOBAL_FLAG = {"--no-pager", "-P", "-p", "--paginate", "--no-optional-locks", "--no-replace-objects",
               "--literal-pathspecs", "--glob-pathspecs", "--noglob-pathspecs", "--icase-pathspecs", "--bare",
               "--no-lazy-fetch", "--no-advice"}
GLOBAL_INFO = {"--version", "-v", "--help", "-h", "--html-path", "--man-path", "--info-path", "--exec-path"}
# The global options a helper git run (dry run, rev-parse, config) must carry because they change what git sees:
# the namespace and super-prefix, the exec path (which upload-pack, remote helpers and hooks run), --bare, object
# replacement and the like. Everything in GLOBAL_FLAG but the pager choice (git runs with its output piped).
GLOBAL_CARRIED_VALUE = frozenset({"--namespace", "--super-prefix"})
GLOBAL_CARRIED_FLAG = frozenset(GLOBAL_FLAG - {"--no-pager", "-P", "-p", "--paginate"})


_KEY_ALPHA = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")
_KEY_CHAR = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-")
_C_SPACE = " \t\n\r\v\f"
_INT_MAX = (1 << 31) - 1


def _parse_config_key(key: str) -> Optional[str]:
    """Git 2.52+'s git_config_parse_key_1 (config.c, verified against Git 2.56.1): validate and canonicalise a config
    key, or return None. Models Git 2.52+'s strict key grammar with no leading/trailing whitespace trimming; Git 2.51
    and older trimmed whitespace around keys in `-c` / `GIT_CONFIG_PARAMETERS`, so callers (`parse_git_argv`,
    `_redirect_decision`) fail closed (`hook-config`, exit 77) whenever this returns None rather than clearing config,
    preventing Git <= 2.51 from bypassing hook/include refusals via space-padded keys.

    Git splits at the LAST `.` (section[.subsection] vs variable), rejects keys with no section (`dot <= 0`,
    covering empty keys, `a b`, `.`, `.x`), requires the variable to start with an ASCII letter followed by
    ASCII alphanumeric or `-`, requires every section character before any first `.` to be ASCII alphanumeric
    or `-`, and rejects newlines (and NUL) in subsections. Section and variable are ASCII-lowercased;
    subsections keep their exact bytes (no backslash unescaping on CLI/env keys)."""
    dot = key.rfind(".")
    if dot <= 0:
        return None
    var = key[dot + 1:]
    if not var or var[0] not in _KEY_ALPHA or any(c not in _KEY_CHAR for c in var[1:]):
        return None
    base = key[:dot]
    sec, sub_dot, sub = base.partition(".")
    if any(c not in _KEY_CHAR for c in sec):
        return None
    if sub_dot:
        if "\n" in sub or "\x00" in sub:
            return None
        return f"{sec.lower()}.{sub}.{var.lower()}"
    return f"{sec.lower()}.{var.lower()}"


def _ckey(key: str) -> str:
    """git lower-cases a config key's section and variable name, never its subsection."""
    first, dot, rest = key.partition(".")
    if not dot:
        return key.lower()
    mid, dot2, last = rest.rpartition(".")
    return f"{first.lower()}.{mid}.{last.lower()}" if dot2 else f"{first.lower()}.{rest.lower()}"


@dataclasses.dataclass
class GitCall:
    """One parsed git call. Everything git reads late is kept as typed and resolved late, as git does:
    `gitdir` and `worktree` (--git-dir/--work-tree, else GIT_DIR/GIT_WORK_TREE) are relative to `cwd`, the directory
    once EVERY `-C` has been applied, whatever their position on the command line."""
    cwd: str
    gitdir: Optional[str]
    sub: str
    args: list[str]
    config: list[tuple[str, str]]       # every -c / --config-env / GIT_CONFIG_* entry IN ORDER, repeats kept
    worktree: Optional[str] = None
    nglobal: int = 0                    # index of the subcommand in the original argv
    env: dict[str, str] = dataclasses.field(default_factory=dict)   # GIT_CONFIG_GLOBAL/SYSTEM/NOSYSTEM/GIT_CONFIG in force
    gopts: list[str] = dataclasses.field(default_factory=list)      # the other global options git sees (GLOBAL_CARRIED_*)
    problem: str = ""                   # a leading option git does not know, or one with no value: the call is refused
    config_problem: str = ""            # unparsable/invalid config key or transport in argv/env: refused fail-closed
    touched: list[str] = dataclasses.field(default_factory=list)   # the cwd after each -C, in order (every -C counts)
    ws: Optional["Workspace"] = None    # the workspace the guard decided on (set by evaluate; the lazy hook install uses it)

    def display(self) -> str:
        return f"git {self.sub}".rstrip()

    def cfg_all(self, key: str) -> list[str]:
        k = _ckey(key)
        return [v for kk, v in self.config if kk == k]

    def cfg(self, key: str) -> Optional[str]:
        vals = self.cfg_all(key)
        return vals[-1] if vals else None

    def cfg_argv(self) -> list[str]:
        return [x for k, v in self.config for x in ("-c", f"{k}={v}")]

    def gitdir_path(self) -> Optional[str]:
        return os.path.join(self.cwd, self.gitdir) if self.gitdir else None

    def worktree_path(self) -> Optional[str]:
        return os.path.join(self.cwd, self.worktree) if self.worktree else None


_CONFIG_FILE_ENV = ("GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM", "GIT_CONFIG_NOSYSTEM", "GIT_CONFIG")


def _parse_config_count(raw: str) -> Optional[int]:
    """Git's GIT_CONFIG_COUNT parsing (strtoul base 10, <= INT_MAX): empty string is 0 (N1);
    leading C whitespace and optional '+' (or '-' on zero) are accepted; trailing junk,
    underscores, hex, negative non-zero values and overflow are refused (None)."""
    if raw == "":
        return 0
    s = raw.lstrip(_C_SPACE)
    if not s:
        return None
    neg = False
    if s[0] in "+-":
        neg = s[0] == "-"
        s = s[1:]
    if not s or not s.isascii() or not s.isdigit():
        return None
    digits = s.lstrip("0") or "0"
    if neg:
        return 0 if digits == "0" else None
    if len(digits) > 10:
        return None
    n = int(digits)
    return n if n <= _INT_MAX else None


def _env_count_config(env: dict[str, str]) -> Optional[list[tuple[str, str]]]:
    """Config git reads from GIT_CONFIG_COUNT/KEY_n/VALUE_n, or None when git aborts on a bad count/pair/key."""
    raw = env.get("GIT_CONFIG_COUNT")
    if raw is None:
        return []
    count = _parse_config_count(raw)
    if count is None or count > len(env):      # every KEY_n is a variable of `env`: len(env) bounds the pairs exactly
        return None
    out: list[tuple[str, str]] = []
    for n in range(count):
        k = env.get(f"GIT_CONFIG_KEY_{n}")
        v = env.get(f"GIT_CONFIG_VALUE_{n}")
        if k is None or v is None:
            return None
        canon = _parse_config_key(k)
        if canon is None:
            return None
        out.append((canon, v))
    return out


# Git does NOT use libc isspace(): git-compat-util.h redefines it as sane_istest(x, GIT_SPACE) over ctype.c's
# sane_ctype table, which marks only space, \t, \n and \r. `\v` and `\f` are plain control characters to git, so
# a transport separated by them is "bogus format" and git runs nothing — measured 2026-10-30 (adversary round 3).
_GIT_SPACE = frozenset(" \t\n\r")


def _need_bs_quote(c: str) -> bool:
    """Git's need_bs_quote: the two characters sq_quote escapes outside the single quotes for csh safety."""
    return c in "'!"


def _sq_dequote(src: str, i: int) -> Optional[tuple[str, int]]:
    """Git's sq_dequote_step (quote.c): the single-quoted string starting at `src[i]`, and the index just past it.
    A closing quote followed by `\\` + a character that NEEDS backslash quoting, then a reopening quote, continues the
    SAME string — that is how git's own sq_quote writes `it's` as `'it'\\''s'` and an exclamation as `'x'\\!'` (csh).
    Any other character after a closing quote is a bogus format (None), as is a string that ends inside the quotes;
    measured against git 2.56, `''`, `\\\\` and a trailing escape are all bogus."""
    if i >= len(src) or src[i] != "'":
        return None
    out: list[str] = []
    i += 1
    while True:
        if i >= len(src):
            return None
        c = src[i]
        if c != "'":
            out.append(c)
            i += 1
            continue
        i += 1
        if i >= len(src):
            return "".join(out), i
        # Only `\` + an escapable character + a reopening quote continues the same string; `''`, `\\` and a bare
        # trailing escape are all git's bogus format (measured: `'x''y'`, `'x'\\''y'`, `'x'\'`).
        if (src[i] == "\\" and i + 2 < len(src) and _need_bs_quote(src[i + 1]) and src[i + 2] == "'"):
            out.append(src[i + 1])
            i += 3
            continue
        return "".join(out), i


def _parse_config_parameters(params: str) -> Optional[list[tuple[str, str]]]:
    """Git's parse_config_env_list (config.c), the grammar GIT_CONFIG_PARAMETERS actually carries: entries separated
    by whitespace, each a single-quoted string with an optional `=` and a single-quoted value. In the new-style
    `'key'='value'` form the quoted key is literal; in the old-style `'key=value'` form (no quoted value follows) git
    splits the dequoted string at the FIRST `=` and keeps later ones in the value. `key`, `key=`, and `key=` followed
    by whitespace are the same implicit boolean, and what follows the whitespace is a NEW entry — never the previous
    entry's value (`'ade.flag'= 'ade.x'='foo'` is two entries, measured against git 2.56). Unquoted keys or values,
    adjacent quoted strings, trailing junk and invalid config keys (validated by `_parse_config_key`, djbclark-ade#158
    M2) return None so `parse_git_argv` / `_redirect_decision` refuse fail-closed (preventing Git <= 2.51's
    whitespace trimming on keys from bypassing hook/include refusals)."""
    out: list[tuple[str, str]] = []
    i, n = 0, len(params)
    # git's loop is `while (cur && *cur)` and it skips NO whitespace before the first entry: an empty transport is
    # fine, a whitespace-only one is bogus (measured: `" "`, `"\t"` and `" 'a.b'='v'"` are all rc 128).
    while i < n:
        step = _sq_dequote(params, i)
        if step is None:
            return None
        key, i = step
        if i >= n or params[i] in _GIT_SPACE:
            # old-style `'key=value'`: git hands the dequoted string to git_config_parse_parameter, which splits it
            # at the FIRST `=` and keeps every later one in the value (`'ade.old=value=with=equals'`)
            key, sep, value = key.partition("=")
            if not sep:
                value = "true"
            if not key:
                return None                          # git: "bogus config parameter" for an empty key
        elif params[i] == "=":
            # new-style `'key'='value'`: the quoted key is literal (a `=` in it belongs to the name/subsection)
            i += 1
            if i < n and params[i] == "'":
                step = _sq_dequote(params, i)
                if step is None:
                    return None
                value, i = step
            elif i >= n or params[i] in _GIT_SPACE:
                value = "true"                       # implicit bool: `'key'=`
            else:
                return None
        else:
            return None
        if i < n and params[i] not in _GIT_SPACE:      # a quoted value must be followed by whitespace or the end
            return None
        canon = _parse_config_key(key)
        if canon is None:
            return None
        out.append((canon, value))
        while i < n and params[i] in _GIT_SPACE:
            i += 1
    return out


def _env_config(env: dict[str, str]) -> Optional[list[tuple[str, str]]]:
    """Config git reads from the environment: GIT_CONFIG_COUNT/KEY_n/VALUE_n, then GIT_CONFIG_PARAMETERS.
    Returns None when either transport is malformed or carries an invalid key so callers fail closed."""
    out = _env_count_config(env)
    if out is None:
        return None
    params = env.get("GIT_CONFIG_PARAMETERS", "")
    if params:
        parsed = _parse_config_parameters(params)
        if parsed is None:
            return None
        out.extend(parsed)
    return out


def parse_git_argv(argv: Sequence[str], cwd: str, env: Optional[dict[str, str]] = None) -> GitCall:
    """Split git's global options from `<subcommand> <args>`, in order: `-C` is cumulative, `-c` and --config-env
    append to an ordered multi-valued list (after GIT_CONFIG_* from `env`), --git-dir/--work-tree override
    GIT_DIR/GIT_WORK_TREE from `env` (last wins). A leading option git does not know (or one missing its value) sets
    `problem`: the call is refused, never read as something else (2026-10-25, O2: a parser miss is a false refusal).
    An unparsable/invalid config key or transport in `env`, `-c`, or `--config-env` clears `config` and sets
    `config_problem` so `_redirect_decision` refuses fail-closed rather than dropping config silently."""
    env = os.environ if env is None else env
    cur = cwd
    gitdir: Optional[str] = env.get("GIT_DIR") or None
    worktree: Optional[str] = env.get("GIT_WORK_TREE") or None
    env_cfg = _env_config(env)
    config_problem = ""
    if env_cfg is None:
        config_problem = "unparsable or invalid git config in environment (GIT_CONFIG_COUNT / GIT_CONFIG_PARAMETERS)"
        config: list[tuple[str, str]] = []
    else:
        config = env_cfg
    gopts: list[str] = []
    touched: list[str] = []
    problem = ""
    i, n = 0, len(argv)
    while i < n:
        a = argv[i]
        name, eq, val = a.partition("=") if a.startswith("--") else (a, "", "")
        if a in ("-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env", "--attr-source",
                 "--shallow-file") and i + 1 >= n:
            problem = f"global option `{a}` has no value"
            i += 1
            break
        if a == "-C":
            cur = os.path.join(cur, argv[i + 1])
            touched.append(cur)
            i += 2
        elif a == "-c":
            k, e, v = argv[i + 1].partition("=")
            canon = _parse_config_key(k)
            if canon is None:
                if not config_problem:
                    config_problem = f"unparsable or invalid config key `{_esc(k)}` in `-c`"
            elif not config_problem:
                config.append((canon, v if e else "true"))
            i += 2
        elif a in ("--git-dir", "--work-tree") or name in ("--git-dir", "--work-tree") and eq:
            v = val if eq else argv[i + 1]
            if name == "--git-dir":
                gitdir = v
            else:
                worktree = v
            i += 1 if eq else 2
        elif a == "--config-env" or name == "--config-env" and eq:
            spec = val if eq else argv[i + 1]
            k, eq2, var = spec.rpartition("=")
            canon = _parse_config_key(k) if eq2 else None
            if canon is None or not var or var not in env:
                if not config_problem:
                    if not eq2 or not var:
                        config_problem = "malformed `--config-env` option (expected `KEY=ENVVAR`)"
                    elif canon is None:
                        config_problem = f"unparsable or invalid config key `{_esc(k)}` in `--config-env`"
                    else:
                        config_problem = f"unset environment variable `{_esc(var)}` in `--config-env`"
            elif not config_problem:
                config.append((canon, env[var]))
            i += 1 if eq else 2
        elif a in GLOBAL_CARRIED_VALUE and i + 1 < n:
            gopts += [a, argv[i + 1]]
            i += 2
        elif name in GLOBAL_CARRIED_VALUE and eq:
            gopts.append(a)
            i += 1
        elif a in GLOBAL_VALUE:
            i += 2                                      # --attr-source X, --shallow-file X
        elif name == "--attr-source" and eq:
            i += 1
        elif a in GLOBAL_CARRIED_FLAG or a.startswith("--exec-path="):
            gopts.append(a)
            i += 1
        elif a in GLOBAL_FLAG or a in GLOBAL_INFO or a.startswith("--list-cmds="):
            i += 1
        elif a.startswith("-"):
            problem = f"unknown global option `{a}`"
            i += 1
            break
        else:
            break
    if config_problem:
        config = []
    sub = argv[i] if i < n and not problem else ""
    rest = list(argv[i + 1:]) if sub else []
    call = GitCall(cur, gitdir, sub, rest, config, worktree, i,
                   {k: v for k, v in env.items() if k in _CONFIG_FILE_ENV}, gopts)
    call.problem = problem
    call.config_problem = config_problem
    call.touched = touched
    return call


@dataclasses.dataclass
class Scan:
    shorts: set[str]
    longs: set[str]     # expanded: an abbreviated option contributes the option(s) it may stand for
    pos: list[str]
    after: list[str]    # everything after a bare `--`
    seq: list[set[str]]  # every option in command-line order: expanded long names, and "-x" for a short x


def expand_long(name: str, danger: Iterable[str] = (), table: Iterable[str] = ()) -> set[str]:
    """git accepts any unique prefix of a long option. The names a command-line `--name` may stand for:
    itself; every DANGER name it prefixes (fail closed: an ambiguous prefix counts as the dangerous option);
    and the one `table` option it prefixes when that is unique (so `--stag` is `--staged`, `--dry` is
    `--dry-run`, but `--s` stays ambiguous and never counts as a safe option)."""
    names = {name}
    table = tuple(table)
    if name in table or name in tuple(danger):
        return names
    names.update(d for d in danger if d.startswith(name))
    cands = [t for t in table if t.startswith(name)]
    if len(cands) == 1:
        names.add(cands[0])
    return names


def scan(args: Sequence[str], value_short: str = "", value_long: Iterable[str] = (), attached_short: str = "",
         danger: Iterable[str] = (), table: Iterable[str] = ()) -> Scan:
    """Classify option tokens. A short in `value_short` takes the rest of its cluster or the next token
    (so `-m "text -a"` never reads as -a); one in `attached_short` takes only an attached value. Long names
    are expanded with expand_long (`danger`, `table`)."""
    vl = set(value_long)
    danger = tuple(danger)
    table = tuple(table)
    shorts: set[str] = set()
    longs: set[str] = set()
    seq: list[set[str]] = []
    pos: list[str] = []
    after: list[str] = []
    i, n = 0, len(args)
    while i < n:
        a = args[i]
        if a == "--":
            after = list(args[i + 1:])
            break
        if a.startswith("--"):
            name, eq, _ = a[2:].partition("=")
            names = expand_long(name, danger, table)
            longs |= names
            seq.append(names)
            if not eq and names & vl:
                i += 1
        elif a.startswith("-") and len(a) > 1:
            cl = a[1:]
            for j, ch in enumerate(cl):
                if ch in value_short:
                    seq.append({"-" + ch})
                    if j == len(cl) - 1:
                        i += 1
                    break
                if ch in attached_short:
                    seq.append({"-" + ch})
                    break
                shorts.add(ch)
                seq.append({"-" + ch})
        else:
            pos.append(a)
        i += 1
    return Scan(shorts, longs, pos, after, seq)


def _state(s: Scan, on: Iterable[str], off: Iterable[str], off_wins: bool = True) -> bool:
    """Whether an option is in effect after ALL of the command line, in order: any name in `on` switches it on,
    any in `off` (`--no-x`) switches it off. An abbreviation that may stand for either goes the way `off_wins`
    says (True for a safe flag: unproven means not in effect; False for a dangerous one)."""
    on, off = set(on), set(off)
    state = False
    for names in s.seq:
        hit_on, hit_off = bool(names & on), bool(names & off)
        if hit_on and hit_off:
            state = not off_wins
        elif hit_on:
            state = True
        elif hit_off:
            state = False
    return state


def _with_negations(names: Iterable[str]) -> set[str]:
    """Every `--x` of a table also has `--no-x` in git (a negation must be a known name, or an abbreviation of
    it reads as unknown and the rule treats it as unrelated)."""
    s = set(names)
    return s | {"no-" + n for n in s if not n.startswith("no-")}


# option tables for the "safe" names a rule lets through (a unique prefix of one counts as it)
T_CLEAN = _with_negations({"dry-run", "exclude", "force", "interactive", "quiet"})
T_RESTORE = _with_negations({"conflict", "ignore-skip-worktree-bits", "ignore-unmerged", "inter-hunk-context", "merge",
                             "ours", "overlay", "patch", "pathspec-file-nul", "pathspec-from-file", "progress", "quiet",
                             "recurse-submodules", "source", "staged", "theirs", "unified", "worktree"})
T_RM = _with_negations({"cached", "dry-run", "force", "ignore-unmatch", "pathspec-file-nul", "pathspec-from-file",
                        "quiet", "sparse"})
T_STASHING = {"abort", "all", "allow-unrelated-histories", "append", "apply", "autosquash", "autostash", "cleanup",
              "commit", "continue", "dry-run", "edit", "edit-todo", "empty", "exec", "ff", "ff-only", "file", "force",
              "force-rebase", "fork-point", "gpg-sign", "interactive", "keep-base", "log", "merge", "message",
              "no-autostash", "no-ff", "no-stat", "no-verify", "onto", "quiet", "quit", "rebase", "rebase-merges",
              "recurse-submodules", "reschedule-failed-exec", "root", "signoff", "skip", "squash", "stat",
              "strategy", "strategy-option", "summary", "tags", "update-refs", "verbose", "verify"}
D_WRITE_BRANCH = {"delete", "move", "copy", "set-upstream-to", "unset-upstream", "edit-description", "force",
                  "track", "no-track", "create-reflog", "set-upstream"}


# --------------------------------------------------------------------------------------------
# guard: classification
# --------------------------------------------------------------------------------------------

def _writes_a_file(call: GitCall) -> bool:
    """An allowlisted read that can still write a file of the caller's choosing: `--output` of the diff/log family
    (any prefix of the name, as git parses it: inclusive), `grep -O|--open-files-in-pager` (runs a program on the
    files). A stray file in another agent's tree is a nuisance, not lost work, so this is the whole of the rule."""
    sub, args = call.sub, call.args
    for a in args:
        if a == "--":
            break
        if a.startswith("--"):
            name = a[2:].partition("=")[0]
            if name and (("output".startswith(name) and sub in ("diff", "log", "show", "shortlog")) or
                         ("open-files-in-pager".startswith(name) and sub == "grep")):
                return True
        elif sub == "grep" and a.startswith("-") and "O" in a[1:]:
            return True
    return False


def is_readonly(call: GitCall) -> bool:
    """True when this call may run in a workspace another agent's active claim covers (O2, 2026-10-25): the small
    allowlist FOREIGN_READ, plus the read forms of `branch` (a listing), `remote` (`-v`, `get-url`), `config`
    (`--get*`, `--list`), `worktree list` and `symbolic-ref` (no value, no -d). Everything else, a subcommand the
    allowlist does not name included, is not read-only there. `--output`-style flags make an allowlisted call a write."""
    sub, args = call.sub, call.args
    if sub == "":
        return True
    if sub in FOREIGN_READ:
        return not _writes_a_file(call)
    if sub == "branch":
        s = scan(args, value_long={"contains", "no-contains", "merged", "no-merged", "points-at", "format", "sort",
                                   "abbrev"}, danger=D_WRITE_BRANCH)
        if s.shorts & set("dDmMcCuft") or s.longs & D_WRITE_BRANCH:
            return False
        listing = s.shorts & set("lavr") or s.longs & {"list", "contains", "no-contains", "merged", "no-merged",
                                                       "points-at", "show-current", "all", "remotes", "verbose"}
        return not s.pos or bool(listing)
    if sub == "config":
        wr = {"add", "unset", "unset-all", "replace-all", "rename-section", "remove-section", "edit", "set"}
        rd = {"get", "get-all", "get-regexp", "list", "get-urlmatch", "get-color", "get-colorbool"}
        s = scan(args, value_short="f", value_long={"file", "blob", "type", "default"}, danger=wr)
        if s.shorts & {"e"} or s.longs & wr:
            return False
        if s.pos and s.pos[0] in ("set", "unset", "edit", "rename-section", "remove-section", "add"):
            return False
        if (s.pos and s.pos[0] in ("get", "list")) or s.shorts & {"l"} or s.longs & rd:
            return True
        return len(s.pos) < 2
    if sub == "worktree":
        return bool(args) and args[0] == "list"
    if sub == "remote":
        s = scan(args)
        return not s.pos or s.pos[0] == "get-url"
    if sub == "symbolic-ref":
        s = scan(args, value_short="m", danger={"delete"})
        return len(s.pos) < 2 and "d" not in s.shorts and "delete" not in s.longs and "m" not in s.shorts
    return False


@dataclasses.dataclass
class Rule:
    name: str
    alt: str


def stash_rule(call: GitCall) -> Optional[Rule]:
    """`stash` (push, save, pop, apply, drop, clear...) except the read forms list and show."""
    if call.sub != "stash" or (call.args and call.args[0] in ("list", "show")):
        return None
    return Rule("stash", "commit to a WIP branch in your own workspace, or save `git diff > file`; "
                         "refs/stash is shared by every workspace of this repository")


def _rebase_exec_rule(call: GitCall) -> Optional[Rule]:
    if call.sub == "rebase":
        s = scan(call.args, value_short="sXC", value_long={"strategy", "strategy-option", "onto", "exec"},
                 danger={"exec"}, table=T_STASHING)
        if s.shorts & {"x"} or "exec" in s.longs:
            return Rule("rebase -x", "`git rebase <base>` without --exec; `rebase -x` runs a command that reaches "
                                     "the real git past this guard")
    return None


def _git_cfg_bool(call: GitCall, key: str) -> bool:
    """The call's EFFECTIVE boolean config (its own -c/--config-env/GIT_CONFIG_* and include flags, then the
    repository's and the user's files), as git itself reads it."""
    return _call_git(call, "config", "--type=bool", "--get", key)[1].strip() == "true"


def _pull_rebases(call: GitCall) -> bool:
    """Whether `git pull` rebases instead of merging: the last --rebase/--no-rebase on the command line, else
    pull.rebase, else any branch.<n>.rebase (fail closed: any truthy one counts)."""
    state: Optional[bool] = None
    for a in call.args:
        if a == "--":
            break
        if a == "-r":
            state = True
        elif a.startswith("--"):
            name, eq, val = a[2:].partition("=")
            if len(name) >= 3 and "rebase".startswith(name):
                state = (val.lower() not in ("false", "no", "off", "0")) if eq else True
            elif len(name) >= 4 and "no-rebase".startswith(name):
                state = False
    if state is not None:
        return state
    rc, out = _call_git(call, "config", "--get", "pull.rebase")
    if out.strip():
        return out.strip().lower() not in ("false", "no", "off", "0")
    rc, out = _call_git(call, "config", "--type=bool", "--get-regexp", r"^branch\..*\.rebase$")
    return any(line.split()[-1:] == ["true"] for line in out.splitlines())


def _autostash(call: GitCall) -> bool:
    """Autostash is on for this pull/rebase/merge: the last --autostash/--no-autostash on the command line wins;
    without either, the config key of what the command actually does (rebase.autoStash for a rebase or a
    pull that rebases, merge.autoStash for a merge or a pull that merges)."""
    s = scan(call.args, value_short="sXmFxC", value_long={"strategy", "strategy-option", "onto", "exec", "message", "file"},
             danger={"autostash"}, table=T_STASHING)
    if any(names & {"autostash", "no-autostash"} for names in s.seq):
        return _state(s, {"autostash"}, {"no-autostash"}, off_wins=False)
    if call.sub == "rebase":
        key = "rebase.autostash"
    elif call.sub == "merge":
        key = "merge.autostash"
    else:
        key = "rebase.autostash" if _pull_rebases(call) else "merge.autostash"
    return _git_cfg_bool(call, key)


def _is_pathspec(arg: str, cwd: str) -> bool:
    return arg in (".", "./", ":/") or arg.startswith(":") or any(c in arg for c in "*?[") or \
        os.path.exists(os.path.join(cwd, arg))


def shared_destructive(call: GitCall) -> Optional[Rule]:
    """The destructive forms refused in a shared (no active claim) checkout."""
    sub, args = call.sub, call.args
    rule = stash_rule(call) or _rebase_exec_rule(call)
    if rule is not None:
        return rule
    if sub == "reset":
        s = scan(args, value_long={"source"}, danger={"hard", "merge", "keep"})
        if s.longs & {"hard", "merge", "keep"}:
            return Rule("reset --hard", "`git reset --soft`, or `git restore --staged <path>`; to discard work, "
                                        "do it in your own workspace")
    elif sub == "checkout":
        s = scan(args, value_short="bB", value_long={"orphan", "conflict", "pathspec-from-file"},
                 danger={"force", "patch", "pathspec-from-file"})
        if s.shorts & set("fp") or s.longs & {"force", "patch", "pathspec-from-file"} or s.after or len(s.pos) >= 2 or \
                any(_is_pathspec(p, call.cwd) for p in s.pos):
            return Rule("checkout <path>", "`git switch <branch>` to change branch; `git diff` to inspect; never "
                                           "overwrite paths in a shared checkout (`git checkout <file>` discards a "
                                           "peer's edit of it)")
    elif sub == "restore":
        s = scan(args, value_short="s", value_long={"source", "pathspec-from-file"}, danger={"worktree", "no-staged"},
                 table=T_RESTORE)
        staged = _state(s, {"staged", "-S"}, {"no-staged"}, off_wins=True)
        worktree = _state(s, {"worktree", "-W"}, {"no-worktree"}, off_wins=False)
        if not staged or worktree:
            return Rule("restore", "`git restore --staged <path>` only unstages; to discard work, do it in your "
                                   "own workspace")
    elif sub == "switch":
        s = scan(args, value_short="cCt", value_long={"create", "force-create", "track", "orphan"},
                 danger={"force", "discard-changes"})
        if s.shorts & {"f"} or s.longs & {"force", "discard-changes"}:
            return Rule("switch -f", "`git switch <branch>` without -f, or commit first, in your own workspace")
    elif sub == "clean":
        s = scan(args, value_short="e", value_long={"exclude"}, danger={"no-dry-run"}, table=T_CLEAN)
        if not _state(s, {"dry-run", "-n"}, {"no-dry-run"}, off_wins=True):
            return Rule("clean", "`git clean -n` (dry run) and delete the named files yourself, in your own workspace "
                                 "(`clean -i` is refused too: it deletes what a peer left untracked)")
    elif sub == "rm":
        s = scan(args, value_long={"pathspec-from-file"}, danger={"force", "no-cached", "no-dry-run"}, table=T_RM)
        force = _state(s, {"force", "-f"}, {"no-force"}, off_wins=False)
        harmless = _state(s, {"cached"}, {"no-cached"}, off_wins=True) or \
            _state(s, {"dry-run", "-n"}, {"no-dry-run"}, off_wins=True)
        if force and not harmless:
            return Rule("rm -f", "`git rm <path>` without -f (git then refuses a modified file), or `git rm --cached`")
    elif sub == "commit":
        s = scan(args, value_short="mFCct", attached_short="Su",
                 value_long={"message", "file", "author", "date", "reuse-message", "reedit-message", "fixup",
                             "squash", "template", "cleanup"}, danger={"all"})
        if s.shorts & {"a"} or s.longs & {"all"}:
            return Rule("commit -a", "`git add <explicit paths>` then `git commit`; -a would commit a peer's "
                                     "uncommitted hunks")
    elif sub == "add":
        s = scan(args, value_long={"pathspec-from-file", "chmod"}, danger={"all", "update"}, table={"no-all", "dry-run"})
        paths = s.pos + s.after
        sweep = (s.shorts & {"A", "u"} or s.longs & {"all", "update"}) and not paths
        if sweep or any(p in (".", "./", ":/", ":/.", ":(top)") for p in paths):
            return Rule("add -A/-u/.", "`git add <explicit paths>`; a sweep stages a peer's uncommitted hunks")
    elif sub in ("pull", "rebase", "merge"):
        if _autostash(call):
            return Rule("autostash", "`git pull --ff-only` (or `git fetch` then merge) from a clean tree in your own "
                                     "workspace; autostash hides a peer's edits")
    return None


FOREIGN_ALT = ("only read-only git runs here (status, log, show, diff, rev-parse, ls-files, grep, `branch --list`, ...); to edit, "
               "make your own workspace (a Paseo worktree: `paseo run --new-workspace worktree …`)")


@dataclasses.dataclass
class Decision:
    allowed: bool
    rule: str = ""
    message: str = ""
    claim_id: str = ""
    owner: str = ""
    override: bool = False
    override_via: str = ""          # what allowed it, for the stderr line (default: the operator override)
    detail: dict[str, Any] = dataclasses.field(default_factory=dict)


ALLOW = Decision(True)


def _is_guard_shim(cand: Path) -> bool:
    try:
        if cand.resolve().name == "ade-git-guard":
            return True
        if not cand.is_file():
            return False
        with cand.open("rb", buffering=0) as f:
            header = f.read(512)
    except (OSError, RuntimeError):
        return False
    # Older sealed bundles used the em-dash header.
    markers = (b"# ade-git-guard:", "# ade-git-guard — ".encode())
    return header.startswith(b"#!") and any(line.startswith(markers) for line in header.split(b"\n", 5)[1:5])


def real_git(env: Optional[dict[str, str]] = None) -> str:
    """Use $ADE_REAL_GIT or the first executable git on PATH, skipping guard shims."""
    env = os.environ if env is None else env
    override = env.get("ADE_REAL_GIT")
    if override and not _is_guard_shim(Path(override)):
        return override
    for d in (env.get("PATH") or "").split(os.pathsep):
        cand = Path(d or ".") / "git"
        try:
            if cand.is_file() and os.access(cand, os.X_OK) and not _is_guard_shim(cand):
                return str(cand)
        except OSError:
            continue
    return "/usr/bin/git"


def _run_git(args: Sequence[str], timeout: float = 10, env_extra: Optional[dict[str, Optional[str]]] = None,
             err_out: Optional[list[str]] = None) -> tuple[int, str]:
    """Run the real git with stdout captured (decoded with replacement, so a hostile byte never raises), its own
    stdin closed and its own process group: on timeout the WHOLE group (hooks, credential helpers, ssh) is killed.
    stderr is discarded, or with `err_out` appended to it (decoded the same way). An `env_extra` value of None removes
    the variable.
    (127, "") when it cannot start, (124, partial output) on timeout."""
    import signal
    import subprocess
    env = {**os.environ, **(env_extra or {}), "GIT_TERMINAL_PROMPT": "0"}
    env = {k: v for k, v in env.items() if v is not None and not k.startswith("GIT_TRACE")}   # a helper run never writes a trace file
    try:
        p = subprocess.Popen([real_git(), *args], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL if err_out is None else subprocess.PIPE, env=env,
                             start_new_session=True)
    except (OSError, ValueError):
        return 127, ""
    rc = 124
    try:
        out, err = p.communicate(timeout=timeout)
        rc = p.returncode
    except subprocess.TimeoutExpired:
        with contextlib.suppress(OSError):
            os.killpg(p.pid, signal.SIGKILL)
        try:
            out, err = p.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            out = err = b""
    if err_out is not None:
        err_out.append((err or b"").decode("utf-8", "replace"))
    return rc, (out or b"").decode("utf-8", "replace")


def _git_out(root: Path, *args: str) -> str:
    rc, out = _run_git(["-C", str(root), *args])
    return out.strip() if rc == 0 else ""


def _call_git(call: GitCall, *args: str, timeout: int = 10) -> tuple[int, str]:
    """A helper git run under the call's own global options, config and config-file environment."""
    return _run_git([*_globals(call), *args], timeout, call.env)


def _globals(call: GitCall) -> list[str]:
    """The call's own global options in git's order, for a helper git run: `-C` the final cwd, every -c in order
    (repeats kept), the other global options that change what git sees (`call.gopts`: --namespace, --exec-path=,
    --bare, --no-replace-objects, ...), --git-dir and --work-tree as typed (relative to that cwd, as git reads them)."""
    g = ["-C", call.cwd, *call.cfg_argv(), *call.gopts]
    if call.gitdir:
        g += ["--git-dir", call.gitdir]
    if call.worktree:
        g += ["--work-tree", call.worktree]
    return g


# --------------------------------------------------------------------------------------------
# guard: decisions
# --------------------------------------------------------------------------------------------

def _git_says(call: GitCall) -> tuple[str, Optional[str], Optional[str]]:
    """Where git itself says the call lands, under the call's own ordered `-C`/`-c`/--git-dir/--work-tree and
    config-file environment (`rev-parse --absolute-git-dir --show-toplevel`: core.worktree with comments, escapes,
    includes and relative paths, GIT_WORK_TREE after any chain of -C are all git's to read, never ours):
    ("ok", gitdir, toplevel); ("bare", gitdir, None) a repository with no work tree; ("none", None, None) git finds
    no repository; ("unknown", None, None) git could not answer (timeout, cannot start, output not understood)."""
    rc, out = _call_git(call, "rev-parse", "--absolute-git-dir", "--show-toplevel")
    lines = out.splitlines()
    if rc == 0 and len(lines) == 2 and all(os.path.isabs(x) for x in lines):
        return "ok", lines[0], lines[1]
    if rc == 128 and len(lines) == 1 and os.path.isabs(lines[0]):
        return "bare", lines[0], None
    if rc == 128 and not lines:
        return "none", None, None
    return "unknown", None, None


def call_workspaces(call: GitCall) -> tuple[list[Optional[Workspace]], bool]:
    """(every workspace the call can change, unresolved). git is asked (`_git_says`): the work tree it names with
    its git dir first, then the workspace of the directory the files live in and of the repository that owns the
    refs (they differ under GIT_WORK_TREE / core.worktree / --git-dir). Only when git cannot answer or finds no
    repository are the TYPED values used (--git-dir/GIT_DIR, --work-tree/GIT_WORK_TREE, `-c core.worktree`, the cwd
    when a git dir was named, else the one discovered from the cwd), relative to the cwd after every -C; `unresolved`
    is then true only when git could not answer at all, and the caller refuses what changes anything while another
    agent holds a claim. [None] when no repository exists."""
    status, gd, top = _git_says(call)
    cands: list[Optional[Workspace]] = []
    if status == "ok" and gd and top:
        cands = [Workspace(Path(top), Path(gd), (Path(gd) / "commondir").exists()), find_workspace(top),
                 workspace_for_gitdir(gd, top)]
    elif status == "bare" and gd:
        cands = [workspace_for_gitdir(gd, call.cwd)]
    else:
        gd_path = call.gitdir_path()
        gd_ws = workspace_for_gitdir(gd_path, call.cwd) if gd_path else find_workspace(call.cwd)
        wt_path = call.worktree_path()
        if wt_path is None:
            core = call.cfg("core.worktree")
            if core:
                wt_path = os.path.join(str(gd_ws.gitdir) if gd_ws is not None else call.cwd, core)
            elif gd_path:
                wt_path = call.cwd
        cands = [find_workspace(wt_path) if wt_path else None, gd_ws]
    # every path the call TYPES counts as well (O2 coarse rule): each cumulative -C, --git-dir and --work-tree, even when
    # a later option moves git elsewhere (`-C /their/tree -C /mine` still named their tree)
    for p in call.touched:
        cands.append(find_workspace(p))
    for p, is_gitdir in ((call.gitdir_path(), True), (call.worktree_path(), False)):
        if p:
            cands.append(workspace_for_gitdir(p, call.cwd) if is_gitdir else find_workspace(p))
    out: list[Workspace] = []
    for w in cands:
        if w is not None and not any(_same_path(w.root, x.root) and _same_path(w.gitdir, x.gitdir) for x in out):
            out.append(w)
    return (list(out) if out else [None]), status == "unknown"


def _foreign(claim: dict[str, Any], rule: str, alt: str) -> Decision:
    owner = claim.get("owner") if isinstance(claim.get("owner"), dict) else {}
    ids = sorted({v for v in (owner.get("agent"), owner.get("record"), owner.get("session")) if isinstance(v, str) and v})
    agent = owner.get("agent") if isinstance(owner.get("agent"), str) else ""
    return Decision(False, rule, alt, str(claim.get("id") or ""), owner_label(claim),
                    detail={"owner_ids": ids, "owner_agent": agent, "owner_session": bool(owner.get("session"))})


BANG_ALT = {"shell alias": "a `!` alias runs a shell that reaches the real git past this guard; spell the git "
                           "commands out",
            "alias chain": "the alias chain is too deep (or loops) for the guard to resolve; spell the git command out"}


def _under_os_temp_root(root: Path) -> bool:
    # tempfile.gettempdir() accepts caller-controlled TMPDIR, TEMP and TMP.
    for tmp in (Path("/tmp"), Path("/var/tmp")):
        if tmp.resolve() in root.parents:
            return True
    if sys.platform != "darwin":
        return False

    import subprocess

    try:
        user_tmp = os.confstr("CS_DARWIN_USER_TEMP_DIR")
    except ValueError:
        # Some Python builds omit this selector even though Darwin provides it.
        result = subprocess.run(
            ["/usr/bin/getconf", "DARWIN_USER_TEMP_DIR"],
            capture_output=True, text=True, timeout=3, check=True,
        )
        user_tmp = result.stdout.strip()
    if not user_tmp:
        return False
    darwin_tmp = Path(user_tmp).resolve(strict=True)
    return (darwin_tmp.name == "T" and Path("/private/var/folders") in darwin_tmp.parents
            and darwin_tmp in root.parents)


def _has_symlinked_git_metadata(common: Path) -> bool:
    """Check writable metadata without following links or ignoring read errors."""
    pending = [common]
    while pending:
        with os.scandir(pending.pop()) as entries:
            for entry in entries:
                if entry.is_symlink():
                    return True
                if entry.is_dir(follow_symlinks=False):
                    pending.append(Path(entry.path))
    return False


def _claim_path_overlaps(root: Path, path: str) -> bool:
    if not path:
        return False
    other = Path(path).resolve()
    if len(other.parts) < len(root.parts):
        root, other = other, root
    # Compare the ancestor at root's depth by filesystem identity. On macOS
    # realpath alone can preserve different casing for the same directory.
    return _same_path(root, Path(*other.parts[:len(root.parts)]))


def _is_disposable_temp_repo(ws: Workspace, call: GitCall) -> bool:
    """Prove a sweep affects a standalone, unclaimed OS-temp checkout."""
    import subprocess

    if ws.linked or any(os.environ.get(key) for key in ("GIT_COMMON_DIR", "GIT_OBJECT_DIRECTORY")):
        return False
    if call.sub in {"checkout", "reset", "restore", "switch"} and any(
        len(arg) > 2 and arg.startswith("--") and "--recurse-submodules".startswith(arg.partition("=")[0])
        for arg in call.args
    ):
        return False
    try:
        root = ws.root.resolve(strict=True)
        if not _under_os_temp_root(root):
            return False
        common = _verified_common_dir(ws)
        # A gitfile, symlink or redirected gitdir can share metadata with another checkout.
        if common != root / ".git" or len(repo_worktrees(ws)) != 1:
            return False
        worktrees = root / ".git" / "worktrees"
        try:
            mode = worktrees.lstat().st_mode
        except FileNotFoundError:
            pass
        else:
            if not stat.S_ISDIR(mode) or next(worktrees.iterdir(), None) is not None:
                return False
        if _workspace_remote_urls(ws) != ("remoteless", []):
            return False
        # The URL helper only sees local fetch URLs. Also exclude push-only
        # remotes and effective remote config from other scopes or includes.
        # Recursion could follow submodules' gitfiles into separate repositories.
        rc, out = _run_git(
            [*_globals(call), "config", "--includes", "--name-only", "--get-regexp",
             r"^(remote\.|submodule\.recurse$)"],
            3, {**call.env, "GIT_CONFIG": None},
        )
        if (rc, out) != (1, "") or _has_symlinked_git_metadata(common):
            return False
        return not any(
            _claim_path_overlaps(root, str(c.get("path") or ""))
            or _same_path(_claim_common_dir(c), common)
            for c in list_claims("active", strict=True)
        )
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        return False


def _ws_decision(call: GitCall, ws: Optional[Workspace], ident: Optional[str], bang: str, *,
                 allow_temp_sweep: bool) -> Optional[Decision]:
    claim = find_claim(ws) if ws else None
    if claim is not None and not is_readonly(call):
        authorize_claim = _coord().authorize_claim
        CoordinationError = _coord().CoordinationError
        try:
            authorize_claim(claim, os.environ.get("PASEO_AGENT_ID") or getattr(ident, "paseo_agent", None) or ident)
        except CoordinationError:
            return _foreign(claim, "coordination-authority-unavailable", "enrolled claims require current broker authority; no local fallback")
    if claim is not None and not is_mine(claim, ident):
        if not is_readonly(call):
            return _foreign(claim, "foreign-claim", FOREIGN_ALT)
        return None
    linked = bool(ws and ws.linked)
    rule: Optional[Rule] = None
    if claim is None:
        rule = shared_destructive(call)
        if (rule is not None and ws is not None and allow_temp_sweep
                and call.sub in {"add", "checkout", "clean", "commit", "reset", "restore", "rm", "switch"}
                and _is_disposable_temp_repo(ws, call)):
            rule = None
    elif linked:
        rule = stash_rule(call) or _rebase_exec_rule(call)
    if rule is None and bang and (claim is None or linked):
        rule = Rule(bang, BANG_ALT[bang])
    if rule is None:
        return None
    where = "a shared checkout (no active claim)" if claim is None else "a linked worktree (shared refs/stash)"
    return Decision(False, rule.name, rule.alt, str((claim or {}).get("id") or ""),
                    owner_label(claim) if claim else f"nobody; {where}")


def _worktree_targets(call: GitCall, ws0: Optional[Workspace], token: str) -> list[Path]:
    """The registered worktree(s) a `worktree remove|move <token>` selector can mean. git first takes a trailing run
    of whole path components that is unique in its worktree list (`W` for /x/W, even when ./W does not exist), then
    a path. Every candidate is returned (an ambiguous selector fails closed); an unregistered path stands for
    itself."""
    roots = [r for r, _ in repo_worktrees(ws0)] if ws0 is not None else []
    tok = token.strip("/")
    hits = [r for r in roots if tok and not os.path.isabs(token) and str(r).endswith("/" + tok)]
    p = os.path.join(call.cwd, token)
    hits += [r for r in roots if _same_path(r, p) and r not in hits]
    return hits or [Path(p)]


OUTPUT_FILE_ALT = ("write the patch with a shell redirect in your own claimed workspace "
                   "(`ade_claims.py new` / a Paseo worktree), or `git format-patch --stdout`; "
                   "never redirect git's `--output` / `-o` into a tree you do not claim")


def _resolve_out_path(base: str, value: str) -> str:
    """Absolute path for an `--output` / `-o` value relative to `base` (empty means `base` itself)."""
    raw = value if value else "."
    return raw if os.path.isabs(raw) else os.path.join(base, raw)


# format-patch shorts that take a value and consume the rest of their cluster (or the next argv token when
# last). Measured 2026-11-10: `-vo.` is `-v`/`--reroll-count` with value `o.`, NOT `-v -o .`; the inherited
# diff options `-S`/`-I`/`-G`/`-O` do the same. Treating a clustered `o` after one of these as `-o` would
# skip the `format.outputDirectory` check and allow a write into a foreign claim.
_FORMAT_PATCH_VALUE_SHORT = frozenset("vSIGO")

# format-patch longs that always take a value (separate token or `--opt=value`). Measured 2026-11-10:
# `format-patch --reroll-count -o .` binds `-o` as reroll-count's value and still writes into
# `format.outputDirectory`; the same for the other required-value longs below (optional-value forms
# like `--from`/`--thread`/`--unified` do NOT consume a following `-o`). Skipping only `--output` /
# `--output-directory` left those attacks treating `-o .` as a real in-claim output directory.
# `no-*` negations are omitted: they do not take a value. Abbreviations that uniquely (or, via
# expand_long's danger set, ambiguously) match a name here also consume the next token.
_FORMAT_PATCH_VALUE_LONG = frozenset({
    "output", "output-directory",
    "reroll-count", "suffix", "start-number", "filename-max-length",
    "cover-from-description", "description-file", "subject-prefix",
    "add-header", "to", "cc", "in-reply-to", "signature", "base",
    "signature-file", "interdiff", "range-diff", "creation-factor",
    # git 2.56 / current builtin/log.c (measured 2026-11-10 residual): OPT_STRING /
    # required-value callback; omitting them lets `--commit-list-format -o .` (and
    # `--range-diff-notes -o .`) fake an in-claim `-o` while git still writes into
    # format.outputDirectory.
    "commit-list-format", "range-diff-notes",
    # inherited diff options whose long form always takes a value (kin of -I/-O and kin)
    "ignore-matching-lines", "order-file", "src-prefix", "dst-prefix",
    "inter-hunk-context", "find-object", "diff-filter",
})


def _stash_show_output_base(call: GitCall) -> Optional[str]:
    """Base directory for relative `stash show --output` / `--out` paths.

    Measured 2026-11-10: when git's effective work tree lies outside the process cwd (`--work-tree` /
    `GIT_WORK_TREE` / `core.worktree`), git chdirs there before opening `--output`, so a relative path
    lands under that work tree; when cwd is already inside the work tree, relative paths stay relative to
    cwd. Absolute `--output` paths are unchanged. None when the work tree cannot be resolved (fail closed
    for relative targets).
    """
    kind, _, toplevel = _git_says(call)
    if kind == "unknown":
        return None
    if kind == "ok" and toplevel:
        if _path_inside(toplevel, call.cwd):
            return call.cwd
        return toplevel
    # bare / none: no work tree to chdir into; relative paths stay at cwd (git may still fail the show)
    return call.cwd


def _format_patch_default_outdir(call: GitCall) -> Optional[str]:
    """Absolute directory plain `format-patch` writes into: `format.outputDirectory` as git would read it for this
    argv (`-c` / `--config-env` / `GIT_CONFIG_*`, then repository / global / system / includes), else cwd.
    None when the effective value cannot be resolved safely (fail closed). Measured 2026-11-09: without `-o`,
    `git -c format.outputDirectory=<dir> format-patch -1` writes into `<dir>`, not cwd. Measured 2026-11-10:
    legacy `GIT_CONFIG` is honored by `git config` but ignored by `format-patch`, which still reads repository
    / global / system `format.outputDirectory` — probe with `GIT_CONFIG` cleared so the helper matches
    format-patch (a `GIT_CONFIG=/dev/null` that hid the repo value used to treat the target as cwd)."""
    # Strip legacy GIT_CONFIG from both call.env and the inherited environment (`None` removes it in _run_git).
    env = {**call.env, "GIT_CONFIG": None}
    rc, out = _run_git([*_globals(call), "config", "--get", "format.outputDirectory"], 10, env)
    if rc == 0:
        val = out[:-1] if out.endswith("\n") else out
        return _resolve_out_path(call.cwd, val if val else ".")
    if rc == 1:
        # Unset in every scope format-patch would search. Prefer a value already on this argv / GIT_CONFIG_*
        # if our parser saw one (belt: `_globals` should have passed those `-c` flags to the helper above).
        cfg = call.cfg("format.outputDirectory")
        return _resolve_out_path(call.cwd, cfg if cfg is not None else ".")
    # git unknown (timeout, cannot start, broken config): still honor a parsed `-c` / GIT_CONFIG_* value;
    # otherwise refuse rather than assume cwd (that assumption is the bypass).
    cfg = call.cfg("format.outputDirectory")
    if cfg is not None:
        return _resolve_out_path(call.cwd, cfg)
    return None


def _output_file_targets(call: GitCall) -> Optional[list[str]]:
    """Absolute paths `stash show --output*` / `format-patch -o|--output*` would write; None when the call is not
    those forms (or `format-patch --stdout`, which writes no worktree file). Plain `format-patch` defaults to
    `format.outputDirectory` when set, else cwd. An empty list means the default directory could not be resolved
    safely (fail closed in `_output_file_decision`).

    Collect *every* destination (Codex P1 on #400): git may open/truncate each `--output` / `-o` even when
    later options replace the effective destination or the combination fails, so validating only the last
    (or first) path would miss a foreign write.
    """
    sub, args, cwd = call.sub, call.args, call.cwd
    if sub == "stash":
        if not args or args[0] != "show":
            return None
        base = _stash_show_output_base(call)
        targets: list[str] = []
        i, n = 1, len(args)
        while i < n:
            a = args[i]
            if a == "--":
                break
            if a.startswith("--"):
                name, eq, val = a[2:].partition("=")
                # any unique prefix of `output` (git's inclusive parse; matches foreign-workspace `_writes_a_file`)
                if name and "output".startswith(name):
                    if eq:
                        raw = val
                    elif i + 1 < n:
                        raw = args[i + 1]
                        i += 1
                    else:
                        raw = ""
                    abs_raw = raw if raw else "."
                    if not os.path.isabs(abs_raw):
                        if base is None:
                            return []  # relative target, work tree unknown: fail closed
                        targets.append(_resolve_out_path(base, raw))
                    else:
                        targets.append(abs_raw)
            i += 1
        return targets or None
    if sub == "format-patch":
        targets = []
        saw_file_or_dir = False
        stdout = False
        i, n = 0, len(args)
        while i < n:
            a = args[i]
            if a == "--":
                break
            if a.startswith("--"):
                name, eq, val = a[2:].partition("=")
                names = expand_long(name, danger=("output-directory", "output"),
                                    table=_with_negations({"stdout"}))
                # Fail closed on any unique/ambiguous prefix of a value-taking long (same expand_long
                # danger rule as elsewhere): the next token is that option's value, not `-o`.
                value_hit = expand_long(name, danger=_FORMAT_PATCH_VALUE_LONG) & _FORMAT_PATCH_VALUE_LONG
                if names & {"stdout"} and "no-stdout" not in names:
                    stdout = True
                if names & {"no-stdout"}:
                    stdout = False
                # Track --output (file) and --output-directory (dir) independently: git opens both
                # before complaining they cannot combine (Codex P1 on #400).
                if names & {"output-directory", "output"}:
                    saw_file_or_dir = True
                    if eq:
                        targets.append(_resolve_out_path(cwd, val))
                    elif i + 1 < n:
                        targets.append(_resolve_out_path(cwd, args[i + 1]))
                        i += 1
                    else:
                        targets.append(_resolve_out_path(cwd, ""))
                elif value_hit and not eq and i + 1 < n:
                    # Required-value long without `=`: consume the next token so a following
                    # `-o .` is not misread as an output directory while git still writes into
                    # format.outputDirectory (Security HIGH on #400).
                    i += 1
            elif a.startswith("-") and len(a) > 1:
                cl = a[1:]
                j = 0
                while j < len(cl):
                    ch = cl[j]
                    if ch in _FORMAT_PATCH_VALUE_SHORT:
                        # Value-taking short: rest of cluster (or next argv token) is its value, not `-o`.
                        if j + 1 >= len(cl) and i + 1 < n:
                            i += 1
                        break
                    if ch == "o":
                        saw_file_or_dir = True
                        if j + 1 < len(cl):
                            targets.append(_resolve_out_path(cwd, cl[j + 1:]))
                        elif i + 1 < n:
                            targets.append(_resolve_out_path(cwd, args[i + 1]))
                            i += 1
                        else:
                            targets.append(_resolve_out_path(cwd, ""))
                        break
                    j += 1
            i += 1
        if stdout and not saw_file_or_dir:
            return None
        if not targets:
            # Prefer explicit -o flags (above); else format.outputDirectory as git would, else cwd.
            outdir = _format_patch_default_outdir(call)
            return [outdir] if outdir is not None else []
        return targets
    return None


def _output_file_decision(call: GitCall, ident: Optional[str]) -> Optional[Decision]:
    """O2 residual (2026-11-09): refuse stash show / format-patch output files whose target is not inside the
    caller's active claimed workspace. A foreign claim covering the target is named; otherwise the refusal says
    the target is outside your claim (unclaimed checkout or a path under no claim of yours)."""
    targets = _output_file_targets(call)
    if targets is None:
        return None
    if not targets:
        return _closed("output-file",
                       "git did not say what format.outputDirectory is (it timed out, could not run, or a config it "
                       f"could not read); {OUTPUT_FILE_ALT}")
    active = list_claims("active")
    mine = [c for c in active if is_mine(c, ident)]
    for t in targets:
        if any(_path_inside(c.get("path"), t) for c in mine):
            continue
        foreign = next((c for c in active if not is_mine(c, ident) and _path_inside(c.get("path"), t)), None)
        if foreign is not None:
            return _foreign(foreign, "output-file", OUTPUT_FILE_ALT)
        return Decision(False, "output-file", OUTPUT_FILE_ALT, "",
                        "nobody; the output target is outside your claimed workspace")
    return None


LIVE_USE_ALLOW_ENV = "ADE_ALLOW_LIVE_WORKTREE_REMOVE"   # =1: remove a worktree a live process still uses (the guard's own override)
LSOF_TIMEOUT = 6.0                                       # seconds per lsof call ($ADE_LSOF_TIMEOUT); a timeout never refuses
LSOF_TIMEOUT_MAX = 120.0      # an `ADE_LSOF_TIMEOUT` above this is cut to it (a guard is not an unbounded wait)
LIVE_USE_LIST_MAX = 8


def _lsof_path() -> Optional[str]:
    """$ADE_LSOF (tests), else the first lsof on PATH or /usr/sbin/lsof; None when there is none (fail open)."""
    import shutil
    cand = os.environ.get("ADE_LSOF") or shutil.which("lsof") or "/usr/sbin/lsof"
    return cand if os.path.isfile(cand) and os.access(cand, os.X_OK) else None


def _lsof_records(argv: Sequence[str], timeout: float) -> Optional[list[tuple[int, str, str, str]]]:
    """Run `lsof ARGV -F pcfn` from `/` (its own cwd never lands in a target) and parse (pid, command, fd, name) rows.
    None when lsof cannot start, times out (the whole group is killed) or fails; rc 1 is lsof's "nothing found"."""
    import signal
    import subprocess
    exe = _lsof_path()
    if exe is None:
        return None
    try:
        p = subprocess.Popen([exe, "-nP", "-w", *argv, "-F", "pcfn"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, cwd="/", start_new_session=True)
    except (OSError, ValueError):
        return None
    try:
        out, _ = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        with contextlib.suppress(OSError):
            os.killpg(p.pid, signal.SIGKILL)
        with contextlib.suppress(subprocess.TimeoutExpired):
            p.communicate(timeout=5)
        return None
    if p.returncode not in (0, 1):
        return None
    rows: list[tuple[int, str, str, str]] = []
    pid, cmd, fd = 0, "", ""
    for line in (out or b"").decode("utf-8", "replace").splitlines():
        tag, val = line[:1], line[1:]
        if tag == "p":
            pid, cmd, fd = (int(val) if val.isdigit() else 0), "", ""
        elif tag == "c":
            cmd = val
        elif tag == "f":
            fd = val
        elif tag == "n" and pid:
            rows.append((pid, cmd, fd, val))
    return rows


def _own_pids() -> Optional[set[int]]:
    """This process and its ancestors (the shim, the agent that ran it): the caller is not "another user" of its own
    worktree. One `ps -A -o pid=,ppid=` under one timeout, walked in memory. None when ps cannot answer: the caller
    cannot be told from an orphan then, so the check fails open."""
    import subprocess
    out = None
    for exe in ("/bin/ps", "ps"):
        try:
            r = subprocess.run([exe, "-A", "-o", "pid=,ppid="], capture_output=True, text=True, timeout=10,
                               stdin=subprocess.DEVNULL, cwd="/", check=False)
        except (OSError, subprocess.SubprocessError):
            continue
        if r.returncode == 0 and r.stdout.strip():
            out = r.stdout
            break
    if out is None:
        return None
    parent: dict[int, int] = {}
    for line in out.splitlines():
        bits = line.split()
        if len(bits) == 2 and bits[0].isdigit() and bits[1].isdigit():
            parent[int(bits[0])] = int(bits[1])
    pids, pid = set(), os.getpid()
    while pid > 1 and pid not in pids and len(pids) < 256:
        pids.add(pid)
        pid = parent.get(pid, 0)
    return pids


def _lsof_timeout() -> float:
    try:
        v = float(os.environ.get("ADE_LSOF_TIMEOUT") or LSOF_TIMEOUT)
    except ValueError:
        return LSOF_TIMEOUT
    # inf and nan would make `communicate(timeout=...)` raise OverflowError (lw-01, #693 review L2): the default instead
    return min(LSOF_TIMEOUT_MAX, max(0.1, v)) if math.isfinite(v) else LSOF_TIMEOUT


def live_users_of(target: Path, timeout: Optional[float] = None) -> list[tuple[int, str, str]]:
    """(pid, command, `cwd` or the open file's path) of every OTHER live process whose cwd is inside `target` or that
    holds a file open there. cwd comes from one all-process lsof (fast); open files from `lsof +D target`, which walks the
    tree and may time out: then only the cwd answer stands. An lsof that is missing, fails or times out on the cwd call
    gives [] (fail open: a guard that cannot look must not stop `git worktree remove`)."""
    timeout = _lsof_timeout() if timeout is None else timeout
    try:
        root = str(target.resolve())
    except OSError:
        return []
    cwd_rows = _lsof_records(["-d", "cwd"], timeout)
    if cwd_rows is None:
        return []
    # lsof prints the on-disk case; a worktree registered under another case (APFS is case-insensitive) must still match,
    # and over-matching is the safe direction. The +D rows are already scoped to `root` by lsof itself (its escaped
    # spellings of odd bytes would not match a re-filter).
    fold = (lambda x: x.casefold()) if sys.platform == "darwin" else (lambda x: x)
    rows = [r for r in cwd_rows if r[2] == "cwd" and _path_inside(fold(root), fold(r[3]))]
    rows += _lsof_records(["+D", root], timeout) or []
    own = _own_pids()
    if own is None:
        return []
    seen: dict[int, tuple[str, str]] = {}
    for pid, cmd, fd, name in rows:
        if pid not in own and (pid not in seen or fd == "cwd"):
            seen[pid] = (cmd, "cwd" if fd == "cwd" else name)
    return [(pid, cmd, what) for pid, (cmd, what) in sorted(seen.items())]


def _live_use_decision(verb: str, target: Path, claim: Optional[dict[str, Any]], env: dict[str, str]) -> Optional[Decision]:
    """`git worktree remove` of a directory another live process still uses (an orphaned agent's cwd, an editor, a dev
    server): git itself removes it and the process is left in a deleted directory (2026-11-14, site-public-djbclark-
    orchard-wt, orphan claude PID 10129). Claimed or not, mine or not. `--force` does not bypass it (that flag is
    about a dirty tree); $ADE_ALLOW_LIVE_WORKTREE_REMOVE=1 or the operator override does."""
    if verb != "remove" or not target.is_dir():
        return None
    users = live_users_of(target)
    if not users:
        return None
    allowed = env.get(LIVE_USE_ALLOW_ENV) == "1"
    shown = "; ".join(f"pid {pid} {_esc(cmd)} ({_esc(what)})" for pid, cmd, what in users[:LIVE_USE_LIST_MAX])
    more = f"; and {len(users) - LIVE_USE_LIST_MAX} more" if len(users) > LIVE_USE_LIST_MAX else ""
    return Decision(allowed, "worktree remove: live process",
                    f"stop these processes first ({shown}{more}): a Paseo agent is ended with `paseo agent archive <id>`; "
                    f"then retry. For an orphan the operator has confirmed, {LIVE_USE_ALLOW_ENV}=1 on that one call allows it "
                    "and is logged (--force does not bypass this; it is about a dirty tree)",
                    str((claim or {}).get("id") or ""),
                    owner_label(claim) if claim else "nobody; the target has no active claim of yours",
                    override=allowed, override_via=f"{LIVE_USE_ALLOW_ENV}=1" if allowed else "")


def _target_decision(call: GitCall, wss: list[Optional[Workspace]], ident: Optional[str],
                     env: Optional[dict[str, str]] = None) -> Optional[Decision]:
    """Rule 5: the claim of what the call HITS, not of where it runs."""
    sub, args = call.sub, call.args
    deny = _output_file_decision(call, ident)
    if deny is not None:
        return deny
    ws0 = next((w for w in wss if w is not None), None)
    if sub == "worktree" and args and args[0] in ("remove", "move", "prune"):
        verb = args[0]
        s = scan(args[1:], value_long={"expire", "reason"}, danger={"force"})
        force = bool(s.shorts & {"f"} or s.longs & {"force"})
        pending: Optional[Decision] = None
        targets: list[Path] = []
        if verb in ("remove", "move") and s.pos:
            targets = _worktree_targets(call, ws0, s.pos[0])
        elif verb == "prune" and ws0 is not None:
            targets = [r for r, _ in repo_worktrees(ws0) if not r.exists()]
        for t in targets:
            c = claim_at(t)
            if c is not None and not is_mine(c, ident):
                return _foreign(c, f"worktree {verb} of a claimed workspace",
                                "ask the owner (a Paseo agent: `paseo send --json --no-wait OWNER --prompt '…'`) to remove it; read-only `git worktree list` is fine")
            live = _live_use_decision(verb, t, c, os.environ if env is None else env)
            if live is not None and not live.allowed:
                return live
            if live is not None and pending is None:
                pending = live      # the override allows the live-process rule only: the rules below still apply (r2)
            if verb == "remove" and force and c is None:
                return Decision(False, "worktree remove --force",
                                "`git worktree remove <path>` without --force (git then refuses a dirty tree), or claim it first",
                                "", "nobody; the target has no active claim of yours")
        if pending is not None:
            return pending
    names: list[str] = []
    if sub == "branch":
        # Only a rename's or copy's DESTINATION: the files backend never tells the reference-transaction hook about it (a
        # rename reports its source's deletion, a copy nothing: measured on git 2.56, 2026-10-25). Deleting, forcing and
        # every other ref write reach the hook, which does not care how the call was spelled.
        s = scan(args, value_long={"contains", "no-contains", "merged", "no-merged", "points-at", "format", "sort",
                                   "abbrev"}, danger=D_WRITE_BRANCH)
        if s.shorts & set("mM") or s.longs & {"move"}:
            names = [p for p in s.pos]                    # the old name goes away and the new one is overwritten
        elif s.shorts & set("cC") or s.longs & {"copy"}:
            names = s.pos[-1:]                            # a copy only writes its destination (`-c SRC DST`, `-c DST`)
    if names and ws0 is not None:
        for nm in names:
            for c in claims_for_workspace_branch(nm, ws0):
                if not is_mine(c, ident):
                    return _foreign(c, f"{sub} of a claimed branch", "message the owner; never move or delete another agent's branch")
            for root, gd in repo_worktrees(ws0):
                if _head_branch(gd) == nm:
                    c = claim_at(root)
                    if c is not None and not is_mine(c, ident):
                        return _foreign(c, f"{sub} of a branch checked out in a claimed workspace",
                                        "message the owner; the branch is checked out in their workspace")
    return None


MAX_ALIAS_DEPTH = 10

# Config that turns the hooks off, moves them or pulls in more config (O2, 2026-10-25): `core.hooksPath`, anything under
# `hook.` (git 2.54+ config hooks, `hook.<event>.enabled=false`), `include.*` and `includeIf.*`. No agent has a reason to
# set one, so a match is refused whatever the call is.
def _hook_key(key: str) -> bool:
    k = _ckey(key.strip())
    return k == "core.hookspath" or k.startswith(("hook.", "include.", "includeif."))


def _config_scopes(call: GitCall, env: dict[str, str], key: str = "core.hooksPath") -> tuple[str, list[tuple[str, str]]]:
    """Ask git whether `key` (`core.hooksPath`, or `init.templateDir`) is set, under the call's own -c / --git-dir / -C and the CALLER's environment
    (HOME, XDG_CONFIG_HOME, GIT_CONFIG_GLOBAL/SYSTEM/COUNT/KEY_n/PARAMETERS, includes: git reads them, never us):
    `git config --null --show-scope --get-all KEY` exits 0 when it is set, even to an empty value, 1 when it is
    not (measured 2026-10-25, git 2.56). ("set", [(scope, value)...]), ("unset", []), or ("unknown", []) when git did not
    answer 0/1 (timeout, cannot start, a broken config file)."""
    extra = {k: v for k, v in env.items() if k in ("HOME", "XDG_CONFIG_HOME") or k.startswith("GIT_CONFIG")}
    rc, out = _run_git([*_globals(call), "config", "--null", "--show-scope", "--get-all", key], 5,
                       {**call.env, **extra})
    if rc == 1:
        return "unset", []
    if rc != 0:
        return "unknown", []
    f = out.split("\0")
    return "set", [(f[i], f[i + 1]) for i in range(0, len(f) - 1, 2)]


def _closed(rule: str, alt: str) -> Decision:
    return Decision(False, rule, alt, "", "nobody; the call cannot be classified safely")


def _clone_config_keys(args: Sequence[str]) -> list[str]:
    """The keys of every `clone -c KEY[=VALUE]` / `--config KEY[=VALUE]` (git takes any unique prefix of `--config`, a
    value attached or in the next word, a short `-c` at the end of a cluster like `-qcKEY=V`)."""
    keys: list[str] = []
    i, n = 0, len(args)
    while i < n:
        a = args[i]
        if a == "--":
            break
        if a.startswith("--"):
            name, eq, val = a[2:].partition("=")
            if "config" in expand_long(name, danger={"config"}):
                if not eq:
                    i += 1
                    val = args[i] if i < n else ""
                keys.append(val.partition("=")[0])
            elif not eq and name in ("branch", "origin", "upload-pack", "reference", "reference-if-able", "depth", "jobs",
                                    "separate-git-dir", "shallow-since", "shallow-exclude", "filter", "server-option",
                                    "bundle-uri", "ref-format", "revision", "template"):
                i += 1                                 # a value in the next word: it is not a key
        elif a.startswith("-") and len(a) > 1:
            cl = a[1:]
            for j, ch in enumerate(cl):
                if ch == "c":
                    val = cl[j + 1:]
                    if not val:
                        i += 1
                        val = args[i] if i < n else ""
                    keys.append(val.partition("=")[0])
                    break
                if ch in "bouj":                       # these take the rest of the cluster or the next word
                    if j == len(cl) - 1:
                        i += 1
                    break
        i += 1
    return keys


def _template_decision(call: GitCall, env: dict[str, str], alt: str) -> Optional[Decision]:
    """`clone` and `init` copy a template directory into the new repository, hooks and `config` included: a template
    that holds `core.hooksPath = /dev/null` makes the NEW repository's hooks vanish (round 11, 2026-10-25). Refuse every
    non-default template source (djbclark, 2026-10-25): `--template` (any abbreviation), `GIT_TEMPLATE_DIR`,
    `init.templateDir` (asked of git: command line, environment, or any config scope but the repository's own), and, for
    `clone`, a `-c`/`--config` that writes a hook key or `init.templateDir` into the clone."""
    if scan(call.args, value_short="b" if call.sub == "clone" else "", danger={"template"}).longs & {"template"}:
        return _closed("hook-config", f"`{call.sub} --template` copies a template (hooks, config) into the new repository: {alt}")
    if env.get("GIT_TEMPLATE_DIR") is not None:
        return _closed("hook-config", f"`GIT_TEMPLATE_DIR` is set, so `{call.sub}` would copy that template into the new "
                                      f"repository: {alt}")
    if call.sub == "clone":
        for k in _clone_config_keys(call.args):
            if _hook_key(k) or _ckey(k.strip()) == "init.templatedir":
                return _closed("hook-config", f"`clone --config {_esc(k)}` writes a key that moves, disables or extends the "
                                              f"new repository's hooks: {alt}")
            if _parse_config_key(k) is None:
                return _closed("hook-config", f"`clone --config {_esc(k)}` has an unparsable or invalid config key: {alt}")
    state, scoped = _config_scopes(call, env, "init.templateDir")
    if state == "unknown":
        return _closed("hook-config-unknown", f"git did not say whether init.templateDir is set; `{call.sub}` is refused "
                                              f"rather than guessed: {alt}")
    for scope, value in scoped:
        if scope not in ("local", "worktree"):
            return _closed("hook-config", f"init.templateDir is set ({scope} config, value `{_esc(value)}`), so `{call.sub}` "
                                          f"would copy that template into the new repository: {alt}")
    return None


# The two config pairs acp-run adds to every agent's environment (GIT_CONFIG_PARAMETERS; legacy COUNT pairs also accepted;
# tools/acp-run/acp-run,
# git_identity_guard): a `reference-transaction` config hook that refuses an agent's branch update with the wrong git identity.
# A config hook only ADDS a hook (measured 2026-10-25, git 2.56: `hook.<name>.enabled=false` does not stop the hooks
# directory's hook), so these two cannot switch the ref guard off. Exempt exactly this (key, value) shape, from the
# environment's config only: never `-c` or `--config-env`, and no other `hook.*` key.
ACP_RUN_IDENTITY_EVENT = ("hook.acp-run-identity.event", "reference-transaction")
ACP_RUN_IDENTITY_COMMAND_KEY = "hook.acp-run-identity.command"


def _acp_run_guard_path() -> str:
    return str(Path.home() / ".cache/acp-run/git-identity-guard.sh")


def _acp_run_pair(k: str, v: str) -> bool:
    if (k, v) == ACP_RUN_IDENTITY_EVENT:
        return True
    if k != ACP_RUN_IDENTITY_COMMAND_KEY:
        return False
    try:
        argv = shlex.split(v)
    except ValueError:
        return False
    # The shell executes the command before path resolution: lexical ../ cleanup
    # must not turn a command substitution or shell operator into an exempt path.
    # Compare against the literal guard path (no realpath), so a symlink pointing
    # at the guard script is never exempt (L2, djbclark-ade#158).
    expected = _acp_run_guard_path()
    return (len(argv) == 1 and argv[0] == expected
            and os.path.normpath(argv[0]) == argv[0] and v == shlex.quote(argv[0]))


def _unexempted_config(call: GitCall, env: dict[str, str],
                       env_cfg: Optional[list[tuple[str, str]]] = None) -> list[tuple[str, str]]:
    """Spend exact ACP pairs from environment config once; command-line copies stay judged."""
    budget: dict[tuple[str, str], int] = {}
    pairs = _env_config(env) if env_cfg is None else env_cfg
    for k, v in (pairs or ()):
        if _acp_run_pair(k, v):
            budget[(k, v)] = budget.get((k, v), 0) + 1
    out: list[tuple[str, str]] = []
    for k, v in call.config:
        if budget.get((k, v), 0) > 0:
            budget[(k, v)] -= 1
        else:
            out.append((k, v))
    return out


def _redirect_decision(call: GitCall, env: dict[str, str]) -> Optional[Decision]:
    """Rule (ii): the call, its environment or a `git config` write would disable, move or extend the hooks. git answers
    for `core.hooksPath` (any value, empty included) in the scopes a call or its environment controls: command (-c,
    GIT_CONFIG_COUNT/PARAMETERS), global, system (HOME, XDG_CONFIG_HOME, GIT_CONFIG_GLOBAL/SYSTEM, includes). A
    repository's own (local/worktree) hooksPath is a choice of the repository, not of the call: not refused here (the hooks
    do not run there; `install` says so, exit 78). Push and ref-writes against a non-ade local hooksPath are refused by
    `_local_hooks_path_decision` instead (§10). When git cannot answer, or when CLI/env config has an unparsable key or
    malformed transport, the call is refused (fail closed)."""
    alt = "the ref guard lives in git hooks; nothing may redirect or switch them off. Ask the operator"
    if call.config_problem:
        return _closed("hook-config", f"{call.config_problem}: {alt}")
    env_cfg = _env_config(env)
    if env_cfg is None:
        return _closed("hook-config",
                       "unparsable or invalid git config in environment (GIT_CONFIG_COUNT / GIT_CONFIG_PARAMETERS): "
                       f"{alt}")
    for k, _ in _unexempted_config(call, env, env_cfg):
        if _hook_key(k):
            return _closed("hook-config", f"`{_esc(k)}` set on the command line or in the environment: {alt}")
    state, scoped = _config_scopes(call, env)
    if state == "unknown":
        return _closed("hook-config-unknown", "git did not say whether core.hooksPath is set (it timed out, could not run, or "
                                              f"a config file is broken); the call is refused rather than guessed: {alt}")
    for scope, value in scoped:
        if scope not in ("local", "worktree"):
            return _closed("hook-config", f"core.hooksPath is set ({scope} config, value `{_esc(value)}`): {alt}")
    if call.sub in ("clone", "init"):
        d = _template_decision(call, env, alt)
        if d is not None:
            return d
    if call.sub == "config":
        s = scan(call.args, value_short="f", value_long={"file", "blob", "type", "default"}, danger={"edit"})
        if s.shorts & {"e"} or "edit" in s.longs:
            return _closed("hook-config", f"`git config --edit` can write any key: {alt}")
        if not is_readonly(call):
            for t in s.pos + s.after:
                low = t.lower()
                if _hook_key(t) or low.partition(".")[0] in ("hook", "include", "includeif"):
                    return _closed("hook-config", f"`git config` writes `{_esc(t)}`: {alt}")
    return None


def _push_decision(call: GitCall) -> Optional[Decision]:
    """`push --no-verify` (or any `--no-v` prefix) skips the pre-push hook; so does `send-pack`/`http-push`."""
    if call.sub in ("send-pack", "http-push"):
        return _closed("push-plumbing", f"`git {call.sub}` pushes without running the pre-push hook; use `git push`")
    if call.sub == "push":
        for a in call.args:
            if a == "--":
                break
            if a.startswith("--no-v"):
                return _closed("push-no-verify", "`git push --no-verify` skips the pre-push hook that protects other "
                                                 "agents' branches; push without it")
    return None


# Builtins that update refs/heads/*, HEAD or refs/stash (reference-transaction), that push (pre-push), that
# fetch into local refs (`fetch` / `fetch-pack` / `remote update` — measured 2026-11-10: with a non-ade hooksPath,
# `git fetch . src:refs/heads/claimed` moves claimed branches without the claim hooks), or that rewrite history
# onto branch tips (`filter-branch`). Read-only forms are filtered in `_is_ref_write_or_push`. §10 residual
# (2026-11-10; filter-branch 2026-11-10 follow-up).
_HOOK_GUARDED_SUBS = frozenset("""push send-pack http-push update-ref commit merge rebase cherry-pick revert am reset
pull stash branch checkout switch symbolic-ref worktree fetch fetch-pack remote filter-branch""".split())


def _is_ref_write_or_push(call: GitCall) -> bool:
    """Push family, fetch family, or a non-read form of a builtin that updates the refs the claim hooks guard.

    Plain `git branch <new>` is not included: without `-f`/`-d`/`-D`/`-m`/`-M`/`-c`/`-C` (and the related write
    longs) it cannot overwrite or delete an existing tip, so a non-ade local hooksPath does not let it bypass
    claim protection. Lazy-install probes use that form while hooksPath is set and expect git's own exit, not
    `hooks-path` (exit 77)."""
    sub = call.sub
    if sub not in _HOOK_GUARDED_SUBS:
        return False
    if sub in ("push", "send-pack", "http-push", "update-ref", "fetch", "fetch-pack"):
        return True
    if sub == "stash":
        return not (call.args and call.args[0] in ("list", "show"))
    if sub == "worktree":
        return bool(call.args) and call.args[0] != "list"
    if sub == "remote":
        # `remote update` (and `remote -v update`) fetches into local refs; other remote verbs do not.
        s = scan(call.args)
        return bool(s.pos) and s.pos[0] == "update"
    if sub == "branch":
        s = scan(call.args, value_long={"contains", "no-contains", "merged", "no-merged", "points-at", "format", "sort",
                                       "abbrev"}, danger=D_WRITE_BRANCH)
        return bool(s.shorts & set("dDmMcCuft") or s.longs & D_WRITE_BRANCH)
    return not is_readonly(call)


def _resolve_hooks_path(call: GitCall, value: str) -> Optional[Path]:
    """Resolve `core.hooksPath` for the stubs-directory check (measured git 2.43, 2026-11-10).

    Expand a leading `~/`, take an absolute path as-is, else join to the process cwd after every `-C`
    (`call.cwd`) when that is unambiguous. Return None (caller treats as non-ade / refuse) when the value
    cannot be matched safely to the directory Git will run:

    - a `%(prefix)/…` (or any `%(…)`) interpolations: Git expands them (e.g. `%(prefix)/decoy` → `/usr/decoy`);
      we do not invent a prefix engine, so planting stubs under `<cwd>/%(prefix)/…` must not allow;
    - a relative value while `--work-tree` / `GIT_WORK_TREE` is set: for `update-ref` Git joins to cwd-after-`-C`,
      but for `commit` / `checkout` / `merge` it joins to the work tree — refuse rather than guess.

    An empty value is Path('')."""
    if value == "":
        return Path("")
    if "%(" in value:
        return None
    expanded = os.path.expanduser(value)
    p = Path(expanded)
    if p.is_absolute():
        return p
    if call.worktree:
        return None
    return Path(call.cwd) / p


def _stubs_in_dir(hooks_dir: Path, *, accept_legacy_pre_push: bool = False) -> bool:
    """True when `hooks_dir` holds every ade-git-guard stub as the canonical installed content (`_stub_text`, which
    invokes `HOOKS_SRC` by absolute path) and each stub is executable (git ignores hooks without the executable bit).
    A forged script that only embeds `STUB_MARK` (or exits 0) is not the ade identity.
    `accept_legacy_pre_push=True` (used only by `_local_hooks_path_decision`, never by `_stubs_present` / `_lazy_install`)
    accepts the old shebang where its interpreter exists, and the immediate pre-#1176 `pre-push` stub,
    so repos with `core.hooksPath` are not refused before re-installing,
    while `_lazy_install` still upgrades existing non-hooksPath repos to the `unset GIT_*` stub."""
    accept_old_shebang = accept_legacy_pre_push and os.access("/bin/bash", os.X_OK)
    for name in HOOK_NAMES:
        path = hooks_dir / name
        try:
            if not os.access(path, os.X_OK):
                return False
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                have = f.read()
            want = _stub_text(name)
            if accept_old_shebang and have.startswith("#!/bin/bash\n"):
                have = "#!/usr/bin/env bash\n" + have.removeprefix("#!/bin/bash\n")
            if have != want and not (
                accept_legacy_pre_push and name == "pre-push" and have == _stub_text(name, scrub_pre_push_env=False)
            ):
                return False
        except OSError:
            return False
    return True


def _local_hooks_path_decision(call: GitCall, env: dict[str, str]) -> Optional[Decision]:
    """§10 residual (2026-11-10): a repository whose local/worktree `core.hooksPath` is set and is not the ade stubs
    directory never runs the claim hooks. Refuse `push`, fetch and ref-writing subcommands (`hooks-path`, exit 77). An
    ade-stub hooksPath (directory holds the canonical executable stubs; relative values from the cwd after `-C`, when
    unambiguous) stays allowed; an unresolvable `%(prefix)/…` or relative value with `--work-tree`/`GIT_WORK_TREE` is
    refused as non-ade; unset local hooksPath is unchanged."""
    if not _is_ref_write_or_push(call):
        return None
    state, scoped = _config_scopes(call, env)
    if state != "set":
        return None
    local = [(s, v) for s, v in scoped if s in ("local", "worktree")]
    if not local:
        return None
    scope, value = local[-1]          # worktree overrides local when both appear
    resolved = _resolve_hooks_path(call, value)
    if resolved is not None and value != "" and _stubs_in_dir(resolved, accept_legacy_pre_push=True):
        return None
    shown = _esc(value) if value != "" else "(empty)"
    alt = ("unset core.hooksPath, point it at the ade-git-guard stubs directory, or ask the operator; without the "
           "stubs, push, fetch and ref writes skip the claim guard")
    return _closed("hooks-path",
                   f"core.hooksPath is set ({scope} config, value `{shown}`) and is not the ade-git-guard stubs: {alt}")


def evaluate(call: GitCall, env: Optional[dict[str, str]] = None, *, _depth: int = 0) -> Decision:
    """Decide one git call. Reads claims; asks real git (with the call's own config) for an alias or a branch's origin.
    Order: the fail-closed rules first (an option or subcommand the guard cannot read, hook-redirecting config, a push that
    skips its hook, a local/worktree hooksPath that is not the ade stubs on push/fetch/ref-write), then the workspace rules,
    then the targets the hooks cannot see."""
    env = os.environ if env is None else env
    if not is_agent_env(env):
        return ALLOW
    ident = caller_ident(env)
    approved = {x.strip() for x in env.get("ACP_OPERATOR_APPROVED", "").split(",") if x.strip()}
    sub = call.sub
    wss: list[Optional[Workspace]] = [None]
    deny: Optional[Decision] = None
    bang = ""
    unresolved = False
    if call.problem:
        deny = _closed("unknown-option", f"{call.problem}: the guard reads only options git itself defines; spell the "
                                          "call with the plain global options (-C, -c, --git-dir, --work-tree ...)")
    unknown: Optional[Decision] = None
    if deny is None:
        deny = (_redirect_decision(call, env) or _push_decision(call)
                or _local_hooks_path_decision(call, env))
        if deny is not None and deny.rule == "hook-config-unknown":
            # git could not answer a config question (a `-C` into a place that does not exist, a broken file): the call is
            # still refused, but a foreign claim its path names comes first, so the refusal names the owner (round 11)
            unknown, deny = deny, None
    if deny is None and sub and sub not in KNOWN_SUBS:
        rc, alias = _call_git(call, "config", "--get", f"alias.{sub}") if _depth < MAX_ALIAS_DEPTH else (1, "")
        alias = alias.strip() if rc == 0 else ""
        if _depth >= MAX_ALIAS_DEPTH:
            bang = "alias chain"          # fail closed: an unresolved name is treated as the worst alias
        elif alias.startswith("!"):
            bang = "shell alias"
        elif alias:
            try:
                words = shlex.split(alias)
            except ValueError:
                words = []
            if not words:
                bang = "alias chain"
            else:
                x = parse_git_argv([*words, *call.args], call.cwd, {})
                nc = GitCall(x.cwd, x.gitdir or call.gitdir, x.sub, x.args, [*call.config, *x.config],
                             x.worktree or call.worktree, call.nglobal, call.env, [*call.gopts, *x.gopts])
                nc.problem = x.problem
                nc.config_problem = call.config_problem or x.config_problem
                nc.touched = [*call.touched, *x.touched]
                d = evaluate(nc, env, _depth=_depth + 1)
                call.ws = nc.ws
                return d
        else:
            deny = _closed("unknown-subcommand", f"`git {_esc(sub)}` is not a git subcommand the guard knows (an external "
                           "`git-foo` program, or a typo); run the program directly "
                           "(`git-commit-own MSG <paths>`, not `git commit-own`; `git-lfs`, not `git lfs`); or ask the operator")
    if deny is None:
        wss, unresolved = call_workspaces(call)
        for ws in wss:
            deny = _ws_decision(call, ws, ident, bang, allow_temp_sweep=not unresolved)
            if deny is not None:
                break
    if deny is None and unresolved and not is_readonly(call):
        other = next((c for c in list_claims("active") if not is_mine(c, ident)), None)
        if other is not None:      # git could not say where this lands: the target cannot be ruled out
            deny = _foreign(other, "workspace-unresolved",
                            "git could not say which repository and work tree this call changes (it timed out or "
                            "gave no answer) while another agent holds a claim; retry, or run it read-only")
    if deny is None:
        deny = _target_decision(call, wss, ident, env)
    if unknown is not None and (deny is None or deny.allowed):
        deny = unknown      # an allowed (overridden) decision never hides a fail-closed config refusal
    ws_any = next((w for w in wss if w is not None), None)
    call.ws = ws_any
    if deny is None:
        return ALLOW
    deny.detail = {**deny.detail, "sub": sub, "cwd": str(ws_any.root if ws_any else call.cwd), "ident": ident or ""}
    if OVERRIDE in approved and deny.rule != "coordination-authority-unavailable":
        deny.override = True
        deny.allowed = True
    return deny


# Option names that may appear in guard.log. Anything else is logged as `--?`: an option's VALUE (a message that
# starts with `--`, a token after `-m`) must never reach the log, so names are taken from this list only, and the
# token after an option that takes a value is skipped as that value.
_LOG_LONG = frozenset("""abort all allow-empty amend annotate author autosquash autostash branches cached cleanup
continue copy create date delete delete-branch detach discard-changes dry-run edit exec ff ff-only file follow-tags
force force-with-lease fixup hard interactive keep list merge message mirror mixed move no-autostash no-edit no-ff
no-track no-verify onto orphan ours output output-directory patch pathspec-from-file porcelain prune push-option quiet
rebase recurse-submodules reedit-message reset-author reuse-message set-upstream set-upstream-to signoff soft source
squash staged stdin strategy strategy-option tags template theirs track unset-upstream update verbose verify
worktree""".split())
_LOG_VALUE_OPTS = frozenset({"-m", "-F", "-C", "-c", "-t", "-o", "-u", "--message", "--file", "--author", "--date",
                             "--reuse-message", "--reedit-message", "--fixup", "--squash", "--template", "--cleanup",
                             "--exec", "--output", "--output-directory", "--onto", "--strategy", "--strategy-option",
                             "--source", "--pathspec-from-file", "--receive-pack", "--push-option", "--repo",
                             "--format", "--sort", "--upload-pack"})


def _log_flags(args: Sequence[str]) -> list[str]:
    out: list[str] = []
    i, n = 0, len(args)
    while i < n:
        a = args[i]
        if a == "--":
            break
        if a.startswith("--"):
            name = a.split("=", 1)[0]
            out.append(name if name[2:] in _LOG_LONG else "--?")
            if "=" not in a and name in _LOG_VALUE_OPTS:
                i += 1
        elif a.startswith("-") and len(a) > 1:
            out.append(a[:2])
            if a in _LOG_VALUE_OPTS:
                i += 1
        i += 1
    return out[:12]


def _esc(value: Any) -> str:
    """Text safe to print on a terminal: control characters (newline, ESC, C1) become \\xNN."""
    return "".join(c if c.isprintable() else (f"\\x{ord(c):02x}" if ord(c) < 256 else f"\\u{ord(c):04x}")
                   for c in str(value))


def append_guard_log(rec: dict[str, Any]) -> None:
    """One JSON line appended to guard.log (O_APPEND: concurrent writers do not interleave a line)."""
    try:
        path = guard_log_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
        try:
            os.write(fd, (json.dumps(rec, sort_keys=True) + "\n").encode("utf-8"))
        finally:
            os.close(fd)
    except OSError:
        pass  # a full disk never turns a refusal into a crash; the refusal still exits 77


def log_event(decision: Decision, call: GitCall, extra: Optional[dict[str, Any]] = None) -> None:
    """One JSON line per refusal or override in guard.log: the subcommand and option NAMES only, never an
    option's value or a positional (URLs, messages, paths): a credential in argv must not reach a log."""
    rec = {"ts": utc_now(), "outcome": "override" if decision.override else "refused", "rule": decision.rule,
           "cmd": call.display(), "flags": _log_flags(call.args), "claim": decision.claim_id,
           "owner": decision.owner, "ident": decision.detail.get("ident", ""),
           "cwd": decision.detail.get("cwd", ""), "pid": os.getpid()}
    if extra:
        rec.update(extra)
    append_guard_log(rec)


def _refusal_lines(d: Decision, me: str, env: Optional[dict[str, str]] = None) -> tuple[str, str]:
    """The `who` line and the `what next` line of a refusal. When the caller's own PASEO_AGENT_ID is one of the claim's owner ids
    (the guard still refused: a stale ADE_CLAIM_ID, or a claim that names the caller by an id the guard does not read), the text
    must not tell that owner it is somebody else or to message itself: it says the claim names the caller and how the guard
    identified it."""
    env = os.environ if env is None else env
    try:
        paseo = _own_paseo_agent_id(env)
    except _AmbiguousPaseoIdentity:
        paseo = None
    log = f"Logged in {_esc(guard_log_path())}.\n"
    if paseo and paseo in (d.detail.get("owner_ids") or []):
        who = (f"  claim {_esc(d.claim_id)} names you (Paseo agent {_esc(paseo)}) as an owner, but the guard identified you as {me}, "
               "which is not one of its owner keys.\n")
        agent = d.detail.get("owner_agent") or ""
        session = bool(d.detail.get("owner_session"))
        # bind-owner refuses to replace a different owner.agent and leaves owner.session alone unless an --owner-session value is
        # passed (any value replaces or clears it, so the refusal never advises one). A session-bound claim keeps both the M1 shape
        # and the owner.agent rule of is_mine from accepting the caller: offer the bind only when it ends the refusal
        if is_paseo_agent_id(paseo) and agent in ("", paseo) and not session:
            fix = f"re-bind it with `ade_claims.py bind-owner --id {_esc(d.claim_id)} --owner-agent {_esc(paseo)}`"
        elif session:
            fix = (f"release this claim (`ade_claims.py release --id {_esc(d.claim_id)}`) and make a new one for you "
                   "(`ade_claims.py new --path DIR --owner-agent <your Paseo agent id>`): the claim is bound to a session, "
                   "so a different session that inherits the Paseo agent id is refused on purpose, and re-binding is not the fix here; "
                   "release only if the owning session (owner.session) has finished: while it is live, this refusal is the guard "
                   "working and the other session should not write here (the owning session itself passes)")
        else:
            fix = (f"release this claim (`ade_claims.py release --id {_esc(d.claim_id)}`) and make a new one for you "
                   "(`ade_claims.py new --path DIR --owner-agent <your Paseo agent id>`): bind-owner cannot replace its owner.agent")
        nxt = ("  Do not message yourself. The guard reads ADE_CLAIM_ID first (it must be this claim's id: unset it when stale), then "
               f"your Claude session id, then PASEO_AGENT_ID; ask the lead that made the claim to {fix}. {log}")
        return who, nxt
    who = (f"  claim {_esc(d.claim_id)}: {_esc(d.owner)}; you are {me}.\n" if d.claim_id
           else f"  {_esc(d.owner)}; you are {me}.\n")
    nxt = ("  Ask the owner (a Paseo agent) with `paseo send --json --no-wait OWNER --prompt '…'`; exit 77 is an answer, "
           f"not an obstacle to route around. {log}")
    return who, nxt


def refusal_text(decision: Decision, call: GitCall, env=None) -> str:
    who, nxt = _refusal_lines(decision, _esc(decision.detail.get("ident") or "no claim id"), env)
    return (f"ade-git-guard: REFUSED `{_esc(call.display())}` [{_esc(decision.rule)}] in "
            f"{_esc(decision.detail.get('cwd', call.cwd))}\n"
            + who +
            f"  Safe alternative: {_esc(decision.message)}.\n" + nxt)


def _report(d: Decision, call: GitCall, extra: Optional[dict[str, Any]] = None, *, env=None) -> int:
    """Log and print a non-plain decision; returns 0 (override) or EXIT_REFUSED."""
    log_event(d, call, extra)
    if d.override:
        via = d.override_via or f"ACP_OPERATOR_APPROVED={OVERRIDE}"
        sys.stderr.write(f"ade-git-guard: {_esc(via)}: allowed `{_esc(call.display())}` "
                         f"[{_esc(d.rule)}] (logged)\n")
        return 0
    sys.stderr.write(refusal_text(d, call, env))
    return EXIT_REFUSED


def guard_argv(argv: Sequence[str], env: Optional[dict[str, str]] = None, cwd: Optional[str] = None) -> int:
    """What ade-git-guard runs for a git call that was not plainly read-only. 0 = run real git, 77 = refused. An allowed
    call also installs the ref hooks into its repository when they are missing (lazy install; never fails the call)."""
    token = _guard_paseo_cache.set([])
    try:
        return _guard_argv(argv, os.environ if env is None else env, cwd)
    finally:
        _guard_paseo_cache.reset(token)


def _guard_argv(argv, env, cwd):
    if env.get("GIT_INDEX_FILE") or env.get("PRE_COMMIT"):
        authorize_claim = _coord().authorize_claim
        CoordinationError = _coord().CoordinationError
        try:
            check = parse_git_argv(argv, cwd or os.getcwd(), env)
            if not is_readonly(check):
                spaces, unresolved = call_workspaces(check)
                if unresolved and any("coordination" in claim for claim in list_claims("active")):
                    return EXIT_REFUSED
                for workspace in spaces:
                    claim = find_claim(workspace) if workspace else None
                    if claim:
                        authorize_claim(claim, env.get("PASEO_AGENT_ID") or None)
        except CoordinationError:
            return EXIT_REFUSED
        return 0
    if not is_agent_env(env):
        return 0  # Standalone calls reaching Python must not install hooks.
    try:
        base = cwd or os.getcwd()
    except OSError:
        base = os.sep     # a deleted cwd: an absolute -C still names the repository, a relative path cannot be judged
    call = parse_git_argv(argv, base, env)
    d = evaluate(call, env)
    if d.allowed and not d.override:
        _lazy_install(call, env)
        return 0
    rc = _report(d, call, env=env)
    if rc == 0:
        _lazy_install(call, env)
    return rc


# --------------------------------------------------------------------------------------------
# hooks: reference-transaction and pre-push (O2, 2026-10-25), and their install
# --------------------------------------------------------------------------------------------

HOOK_NAMES = ("reference-transaction", "pre-push")
STUB_MARK = "# ade-git-guard hook stub"
HOOKS_SRC = Path(__file__).resolve().parent.parent / "libexec" / "git-hooks"
EXIT_HOOKSPATH = 78     # install: core.hooksPath is set, git would never run the stubs (EX_CONFIG)
EXIT_PRE_ADE = 73       # install: NAME.pre-ade already exists, so the existing hook cannot be kept (EX_CANTCREAT)


def hook_is_agent(env: dict[str, str]) -> bool:
    """The caller of a hook is an agent: the shim's markers (ACP_RUN_AGENT, PASEO_AGENT_ID, ADE_CLAIM_ID), or a harness marker
    (CLAUDECODE, OMPCODE, CODEX_*) that names no claim: such an agent may write nothing that is claimed. A human, git's
    own hooks (GIT_INDEX_FILE) and pre-commit (PRE_COMMIT) are never refused."""
    if env.get("GIT_INDEX_FILE") or env.get("PRE_COMMIT"):
        return False
    return is_agent_env(env) or bool(env.get("CLAUDECODE") or env.get("OMPCODE")) or any(k.startswith("CODEX_") for k in env)


def _common_dir(gitdir: Path) -> Path:
    try:
        return (gitdir / _slurp(gitdir / "commondir").strip()).resolve()
    except OSError:
        return gitdir


# What the origin question must not inherit: every config scope but the repository's own file (round 11, 2026-10-25: the
# caller's -c / GIT_CONFIG_COUNT / GIT_CONFIG_PARAMETERS rewrote `remote.origin.url` for the question while the claim kept
# the real one), plus the variables that point git at another git dir or common dir. `--local` already ignores the
# global, system and command scopes; this is the belt to those braces.
_ORIGIN_QUESTION_DROP = ("HOME", "XDG_CONFIG_HOME", "GIT_DIR", "GIT_COMMON_DIR", "GIT_WORK_TREE", "GIT_CONFIG")


def _config_origin(common: Path) -> str:
    """`remote.origin.url` as git answers for the REPOSITORY'S OWN config file and the files it includes (`git config
    --local --includes --get`: comments, quotes and escapes are git's to read; the caller's command-line, environment,
    global, system, HOME and XDG scopes are not read at all, so no caller can change the answer): the URL, or "" when it
    is unset (exit 1) or git did not answer (timeout, cannot start, a repository config or include that fails only for this
    question, e.g. an `includeIf "gitdir:<common dir>"` that is false for the caller's own git dir in a linked worktree).
    "" matches a claim of any origin (`claims_for_branch`): an unanswered question never switches the claim rule off, it
    widens it to every claim of the branch's name (round 11, 2026-10-25: a failure that was read as "no claim rule can be
    judged" let a hostile include turn the rule off). `git config` takes no ref lock, so a hook may run it. Asked of the
    COMMON dir: a linked worktree's own git dir has no `remote.*` (measured 2026-10-25)."""
    drop = {k: None for k in os.environ if k in _ORIGIN_QUESTION_DROP or k.startswith("GIT_CONFIG")}
    rc, out = _run_git(["--git-dir", str(common), "config", "--local", "--includes", "--get", "remote.origin.url"], 3, drop)
    return out.rstrip("\n") if rc == 0 else ""


def _workspace_remote_urls(ws: Workspace) -> tuple[str, list[str]]:
    """Inspect repository-local remote URLs cleanly without caller config overrides:
    returns `("set", urls)`, `("remoteless", [])`, or `("error", [])` (fail closed on git config error,
    broken include, blank URL, or linked worktree whose commondir cannot be resolved)."""
    try:
        common = _common_dir(ws.gitdir).resolve()
        ws_gd = ws.gitdir.resolve()
    except OSError:
        return "error", []
    if ws.linked and common == ws_gd:
        return "error", []
    gitdirs = [common] if common == ws_gd else [common, ws_gd]
    drop = {k: None for k in os.environ if k in _ORIGIN_QUESTION_DROP or k.startswith("GIT_CONFIG")}
    origins: list[str] = []
    for gd in gitdirs:
        rc, out = _run_git(
            ["--git-dir", str(gd), "config", "--local", "--includes", "--null", "--get-all", "remote.origin.url"],
            3, drop,
        )
        if rc not in (0, 1):
            return "error", []
        if rc == 0:
            raw_vals = out[:-1].split("\0") if out.endswith("\0") else ([out] if out else [])
            vals = [entry.strip() for entry in raw_vals]
            if not vals or any(not normalize_origin(v) for v in vals):
                return "error", []
            origins.extend(vals)
    if origins:
        return "set", origins
    others: list[str] = []
    for gd in gitdirs:
        rc, out = _run_git(
            ["--git-dir", str(gd), "config", "--local", "--includes", "--null", "--get-regexp", r"^remote\..*\.url$"],
            3, drop,
        )
        if rc not in (0, 1):
            return "error", []
        if rc == 0:
            entries = out[:-1].split("\0") if out.endswith("\0") else ([out] if out else [])
            if not entries:
                return "error", []
            for entry in entries:
                if "\n" not in entry:
                    return "error", []
                val = entry.split("\n", 1)[1].strip()
                if not normalize_origin(val):
                    return "error", []
                others.append(val)
    if others:
        return "set", others
    return "remoteless", []


def _hook_workspace(env: dict[str, str], cwd: str) -> Optional[Workspace]:
    """The workspace the hook runs in: git runs a hook with GIT_DIR exported in a linked worktree and with the cwd at the
    work tree's root (the git dir in a bare repository)."""
    gd = env.get("GIT_DIR")
    if gd:
        return workspace_for_gitdir(os.path.join(cwd, gd), cwd)
    ws = find_workspace(cwd)
    if ws is None and os.path.isfile(os.path.join(cwd, "HEAD")) and os.path.isdir(os.path.join(cwd, "objects")):
        ws = workspace_for_gitdir(cwd, cwd)
    return ws


def _proc_args(pid: int) -> Optional[tuple[str, list[str]]]:
    """(executable path, argv) of process `pid`, exact: /proc/PID/{exe,cmdline} on Linux, sysctl KERN_PROCARGS2 on macOS
    (NUL-separated, so an argv[0] holding spaces stays one word; `ps` joins argv with spaces and cannot tell)."""
    try:
        raw = Path(f"/proc/{pid}/cmdline").read_bytes()
        exe = os.readlink(f"/proc/{pid}/exe")
        parts = raw[:-1].split(b"\0") if raw.endswith(b"\0") else raw.split(b"\0")
        return exe, [x.decode("utf-8", "replace") for x in parts]
    except OSError:
        pass
    if sys.platform != "darwin":
        return None
    try:
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        mib = (ctypes.c_int * 3)(1, 49, pid)            # CTL_KERN, KERN_PROCARGS2, pid
        size = ctypes.c_size_t(0)
        if libc.sysctl(mib, 3, None, ctypes.byref(size), None, 0) != 0:
            return None
        buf = ctypes.create_string_buffer(size.value)
        if libc.sysctl(mib, 3, buf, ctypes.byref(size), None, 0) != 0:
            return None
        data = buf.raw[:size.value]
        argc = int.from_bytes(data[:4], sys.byteorder)
        exe_b, _, rest = data[4:].partition(b"\0")
        # the kernel pads the exec path to a multiple of 8 bytes (measured on arm64, 2026-10-25: pad = -(len+1) mod 8 NULs
        # beyond its terminator); every NUL beyond that is the terminator of an EMPTY leading argument, which an `lstrip`
        # alone would eat (the argv would shift by one word and its first environment string would join it)
        padded = len(rest) - len(rest.lstrip(b"\0"))
        empty = padded - (-(len(exe_b) + 1)) % 8
        if empty < 0:
            return None                                # a layout this parse does not know: no answer, no exemption
        parts = ([b""] * empty + rest.lstrip(b"\0").split(b"\0"))[:argc]
        return exe_b.decode("utf-8", "replace"), [x.decode("utf-8", "replace") for x in parts]
    except (OSError, ValueError, AttributeError):
        return None


def _parent_is_pack_refs(env: dict[str, str]) -> bool:
    """Whether the git process that runs this hook is `git pack-refs` (which `gc` and `maintenance` spawn). pack-refs
    reports every ref it packs as `0 new` and every loose ref it prunes as `old 0`, but changes no value: measured
    2026-10-25, git 2.56. The stub exports the git process's pid in ADE_HOOK_GIT_PID. The process must be an executable
    named `git` (its real path, not its argv[0]) whose argv, parsed word by word, names `pack-refs`, and whose argv[0] is
    non-empty and also named `git` (round 11: an EMPTY argv[0] used to shift the macOS parse by one word, see `_proc_args`; a
    shifted argv would otherwise name `git` itself); a forged argv[0] ("git pack-refs") is skipped by the parse and exempts
    nothing. Same-uid residual: a program named `git` that sets a
    pack-refs argv, then runs the hook, or one that sets ADE_HOOK_GIT_PID itself, is believed (docs/git-guard.md)."""
    pid = env.get("ADE_HOOK_GIT_PID", "")
    if not pid.isdigit():
        return False
    got = _proc_args(int(pid))
    if got is None:
        return False
    exe, argv = got
    return (os.path.basename(exe) == "git" and len(argv) > 1 and bool(argv[0]) and os.path.basename(argv[0]) == "git"
            and parse_git_argv(argv[1:], os.sep, {}).sub == "pack-refs")


def _hook_refusal(rule: str, d: Decision, via: str, what: str, env: dict[str, str], cwd: str, extra: dict[str, Any]) -> int:
    """Log and print a hook refusal (or, under ACP_OPERATOR_APPROVED=git-guard, the override); the exit code is the guard's
    (77 refused, 0 override). The text names the owner, the claim id and the safe alternative, like the shim's."""
    ident = caller_ident(env) or ""
    approved = {x.strip() for x in env.get("ACP_OPERATOR_APPROVED", "").split(",") if x.strip()}
    override = OVERRIDE in approved
    append_guard_log({"ts": utc_now(), "outcome": "override" if override else "refused", "rule": rule, "via": via,
                      "claim": d.claim_id, "owner": d.owner, "ident": ident, "cwd": cwd, "pid": os.getpid(), **extra})
    if override:
        sys.stderr.write(f"ade-git-guard: ACP_OPERATOR_APPROVED={OVERRIDE}: allowed {_esc(what)} [{_esc(rule)}] (logged)\n")
        return 0
    who, nxt = _refusal_lines(d, _esc(ident or "no claim id"), env)
    sys.stderr.write(f"ade-git-guard: REFUSED {_esc(what)} [{_esc(rule)}] by the {via} hook in {_esc(cwd)}\n"
                     + who + f"  Safe alternative: {_esc(d.message)}.\n" + nxt)
    return EXIT_REFUSED


def hook_ref(state: str, text: str, env: Optional[dict[str, str]] = None, cwd: Optional[str] = None) -> int:
    """`reference-transaction` (STATE, then lines `<old> <new> <ref>` on stdin). Refuses (77) only in `prepared`, which
    aborts git's transaction for every caller: a ref update that reaches `refs/heads/<b>` while another owner's active claim
    names `<b>` (or has it checked out), a `HEAD` or branch update while the hook runs in a workspace another agent
    claims, a `refs/stash` update in a linked worktree. Whatever argv wrote it (the grammar is git's, already resolved).
    In `committed` it logs every change to a claimed branch and never fails."""
    env = os.environ if env is None else env
    if state not in ("prepared", "committed") or not hook_is_agent(env):
        return 0
    cwd = cwd or os.getcwd()
    updates = [p for p in (ln.split(" ", 2) for ln in text.splitlines()) if len(p) == 3]
    if not updates:
        return 0
    ident = caller_ident(env)
    ws = _hook_workspace(env, cwd)
    if state == "committed":
        for old, new, ref in updates:
            if ref.startswith("refs/heads/"):
                cs = claims_for_workspace_branch(ref[len("refs/heads/"):], ws)
                if cs:
                    append_guard_log({"ts": utc_now(), "outcome": "ref-change", "via": "reference-transaction",
                                      "ref": ref, "old": old, "new": new, "ident": ident or "", "pid": os.getpid(),
                                      "claim": ",".join(str(c.get("id")) for c in cs), "cwd": str(ws.root if ws else cwd)})
        return 0
    wclaim = find_claim(ws) if ws else None
    foreign_ws = wclaim is not None and not is_mine(wclaim, ident)
    for old, new, ref in updates:
        d: Optional[Decision] = None
        rule = ""
        if ref.startswith("refs/heads/"):
            b = ref[len("refs/heads/"):]
            for c in claims_for_workspace_branch(b, ws):
                if not is_mine(c, ident):
                    rule = "ref-claimed-branch"
                    d = _foreign(c, rule, "message the owner; never move, delete or write another agent's branch "
                                          "(write your own branch instead)")
                    break
            if d is None and ws is not None:
                for root, gd in repo_worktrees(ws):
                    if _head_branch(gd) == b:
                        c = claim_at(root)
                        if c is not None and not is_mine(c, ident):
                            rule = "ref-checked-out-branch"
                            d = _foreign(c, rule, "message the owner; the branch is checked out in their workspace")
                            break
        if d is None and foreign_ws and wclaim is not None and (ref == "HEAD" or ref.startswith("refs/heads/")):
            rule = "ref-in-foreign-workspace"
            d = _foreign(wclaim, rule, FOREIGN_ALT)
        if d is None and ref == "refs/stash" and ws is not None and ws.linked:
            rule = "ref-stash-in-linked-worktree"
            d = Decision(False, rule, "commit to a WIP branch in your own workspace, or save `git diff > file`; refs/stash is "
                         "shared by every workspace of this repository", str((wclaim or {}).get("id") or ""),
                         owner_label(wclaim) if wclaim else "nobody; a linked worktree (shared refs/stash)")
        if d is not None:
            if _parent_is_pack_refs(env):
                return 0
            return _hook_refusal(rule, d, "reference-transaction", f"the update of `{ref}`", env, str(ws.root if ws else cwd),
                                 {"ref": ref, "old": old, "new": new})
    return 0


def hook_push(remote: str, url: str, text: str, env: Optional[dict[str, str]] = None, cwd: Optional[str] = None) -> int:
    """`pre-push` (REMOTE URL, then lines `<local ref> <local oid> <remote ref> <remote oid>` on stdin): refuses (77) a
    push whose remote ref is `refs/heads/<b>` while another owner's active claim, of the repository the URL names, claims
    `<b>` (deletion included). `push --no-verify` skips it; the shim refuses that."""
    env = os.environ if env is None else env
    if not hook_is_agent(env):
        return 0
    ident = caller_ident(env)
    cwd = cwd or os.getcwd()
    for ln in text.splitlines():
        parts = ln.split(" ")
        if len(parts) >= 3 and parts[2].startswith("refs/heads/"):
            b = parts[2][len("refs/heads/"):]
            for c in claims_for_branch(b, url):
                if not is_mine(c, ident):
                    d = _foreign(c, "push-foreign-branch", "push only your own branch; ask the owner to push (or to add you "
                                 f"to the claim's allow list); branch {b!r} is claimed")
                    ws = _hook_workspace(env, cwd)
                    return _hook_refusal("push-foreign-branch", d, "pre-push", f"the push of `{parts[2]}`", env,
                                         str(ws.root if ws else cwd), {"ref": parts[2]})
    return 0


def _stub_text(name: str, *, scrub_pre_push_env: bool = True) -> str:
    lines = [
        "#!/usr/bin/env bash",
        f"{STUB_MARK} (installed by `ade-git-guard install`, 2026-10-25). The logic is the ade checkout's own hook, run by",
        f"# absolute path: one copy. An older hook of this name was kept as {name}.pre-ade and runs after ours.",
        "# A missing checkout fails open (exit 0).",
        f"hook={shlex.quote(str(HOOKS_SRC / name))}",
        'case "$0" in */*) d="${0%/*}" ;; *) d=. ;; esac',
        f'pre="$d/{name}.pre-ade"',
        "export ADE_HOOK_GIT_PID=$PPID",
        "# The checkout's hook runs as a child, never exec'd: only its documented refusal code (77) refuses; any other",
        "# outcome (exit 1, 3, 126, a signal, no such file) lets git proceed, for agents and humans alike.",
        'if [ ! -x "$pre" ]; then',
        '  [ -x "$hook" ] || exit 0',
        '  "$hook" "$@"',
        '  [ $? -eq 77 ] && exit 77',
        "  exit 0",
        "fi",
        "input=$(cat)",
        'if [ -x "$hook" ]; then',
        "  printf '%s\\n' \"$input\" | \"$hook\" \"$@\"",
        '  [ $? -eq 77 ] && exit 77',
        "fi",
        *(
            [
                "# Linked-worktree pushes export these GIT_* vars, hijacking git subprocesses inside repo test suites (#1176).",
                "# Cwd is already the pushed worktree (contains .git); detached --git-dir/--work-tree pushes with no .git link are an explicit edge case.",
                "unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY",
            ]
            if name == "pre-push" and scrub_pre_push_env
            else []
        ),
        "printf '%s\\n' \"$input\" | \"$pre\" \"$@\"",
        "exit $?",
    ]
    return "\n".join(lines) + "\n"


def _stubs_present(common: Path) -> bool:
    return _stubs_in_dir(common / "hooks")


def _install_common(common: Path) -> tuple[int, list[str]]:
    """Write the chain-preserving stubs into `<common>/hooks` (atomic; idempotent; an existing hook of the same name that
    is not ours becomes NAME.pre-ade). Returns (exit code, one line per action)."""
    hooks = common / "hooks"
    hooks.mkdir(parents=True, exist_ok=True)
    notes: list[str] = []
    for name in HOOK_NAMES:
        dest = hooks / name
        pre = hooks / f"{name}.pre-ade"
        want = _stub_text(name)
        have: Optional[str] = None
        if dest.is_file() and not dest.is_symlink():
            have = _slurp(dest)
        if have == want:
            notes.append(f"{name}: already installed")
            continue
        if (dest.exists() or dest.is_symlink()) and not (have is not None and STUB_MARK in have[:400]):
            if pre.exists() or pre.is_symlink():
                return EXIT_PRE_ADE, notes + [f"{name}: {dest} exists and is not ours, and {pre} exists too; not installed"]
            os.rename(dest, pre)
            notes.append(f"{name}: existing hook kept as {pre.name}")
        tmp = _write_temp(dest, want)
        os.chmod(tmp, 0o755)
        os.replace(tmp, dest)
        notes.append(f"{name}: installed")
    return 0, notes


def install_hooks(start: str = ".") -> tuple[int, list[str]]:
    """`ade-git-guard install [DIR]`: stubs into `$(git rev-parse --git-common-dir)/hooks` (one install covers every linked
    worktree). Refused (78) while core.hooksPath is set, because git would never run them; 2 when DIR is no repository."""
    rc, out = _run_git(["-C", start, "rev-parse", "--path-format=absolute", "--git-common-dir"])
    if rc != 0 or not out.strip():
        return 2, [f"{start} is not inside a git repository"]
    rc, hp = _run_git(["-C", start, "config", "--null", "--get-all", "core.hooksPath"])
    if rc == 0:                    # set, even to an empty value: git then looks there (or nowhere), never in <common>/hooks
        shown = hp.split("\0")[-2] if hp.count("\0") else hp
        return EXIT_HOOKSPATH, [f"core.hooksPath is set (`{shown}`): git would never run the stubs in {out.strip()}/hooks; "
                                "not installed. Unset it, or call the stubs from the hooks directory it names"]
    if rc != 1:
        return EXIT_HOOKSPATH, [f"git did not say whether core.hooksPath is set (exit {rc}); not installed"]
    return _install_common(Path(out.strip()))


def _lazy_install(call: GitCall, env: dict[str, str]) -> None:
    """The shim's slow path installs the hooks the first time it meets a repository without them. Never raises, never in
    a directory that is not a git repository, never while core.hooksPath is set (git would not run them)."""
    try:
        ws = call.ws
        if ws is None or not (ws.gitdir / "HEAD").exists():
            return
        common = _common_dir(ws.gitdir)
        if _stubs_present(common):
            return
        rc, _ = _call_git(call, "config", "--null", "--get-all", "core.hooksPath")
        if rc != 1:        # 0: set (even to an empty value), git would not run the stubs; anything else: git did not answer
            return
        _install_common(common)
    except Exception:   # noqa: BLE001 - a failed install must never fail the user's git command
        pass


# --------------------------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------------------------

def _hook_cli(argv: Sequence[str]) -> int:
    """`hook-ref STATE` and `hook-push REMOTE URL` (run by libexec/git-hooks/*; stdin is git's). The stub maps exit 77 to a
    refusal and everything else to success, so a crash or the 10 s alarm lets git proceed."""
    import signal
    signal.signal(signal.SIGALRM, lambda *_: os._exit(3))
    signal.alarm(10)
    text = sys.stdin.read()
    if argv[0] == "hook-ref" and len(argv) == 2:
        return hook_ref(argv[1], text)
    if argv[0] == "hook-push" and len(argv) == 3:
        return hook_push(argv[1], argv[2], text)
    print("usage: ade_claims.py hook-ref STATE | hook-push REMOTE URL", file=sys.stderr)
    return 2


PASEO_ID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def is_paseo_agent_id(value: Any) -> bool:
    """A Paseo agent id (a lowercase UUID), as opposed to a harness label such as `codex` or `pi`."""
    return isinstance(value, str) and bool(PASEO_ID_RE.match(value))


def generate_claim_id(path: str | os.PathLike[str]) -> str:
    """A fresh claim id for `new` without --id: `<workspace dir name>-<UTC time>-<4 hex>`. A released claim keeps its id
    (the file stays in the registry), so a re-claim of the same workspace needs a new one; this makes it."""
    import secrets
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", Path(path).resolve().name).strip("-._")[:80] or "ws"
    return f"{slug}-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}-{secrets.token_hex(2)}"


# Variables that make git look at another repository than `-C PATH` names (git exports GIT_DIR and friends to hooks).
_GIT_LOCATION_ENV = ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR", "GIT_OBJECT_DIRECTORY",
                     "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_NAMESPACE", "GIT_PREFIX", "GIT_CEILING_DIRECTORIES")


def _path_git(path: str | os.PathLike[str], *args: str) -> tuple[int, str]:
    """The real git in PATH's own repository, whatever GIT_DIR and the like the caller inherited."""
    return _run_git(["-C", str(path), *args], env_extra={k: None for k in _GIT_LOCATION_ENV})


def worktree_defaults(path: str | os.PathLike[str], branch: Optional[str], base_sha: Optional[str]) -> tuple[str, str]:
    """`new`'s --branch and --base-sha when omitted: the branch (`symbolic-ref HEAD` without `refs/heads/`, so a tag of the same
    name never turns it into `heads/<name>`) and commit (`rev-parse HEAD`) checked out in the git worktree at PATH, read with
    the GIT_DIR family of variables removed. ValueError (exit 2) when PATH is not a git worktree, HEAD is detached
    or has no commit, naming the flag to pass instead."""
    if branch is not None and base_sha is not None:
        return branch, base_sha
    if not Path(path).is_dir():
        raise ValueError(f"{path} is not a directory: cannot default --branch/--base-sha from it (pass both)")
    rc, inside = _path_git(path, "rev-parse", "--is-inside-work-tree")
    if rc != 0 or inside.strip() != "true":
        raise ValueError(f"{path} is not a git worktree: cannot default --branch/--base-sha from it (pass both)")
    if branch is None:
        rc, ref = _path_git(path, "symbolic-ref", "-q", "HEAD")
        ref = ref.strip()
        if rc != 0 or not ref.startswith("refs/heads/") or len(ref) == len("refs/heads/"):
            raise ValueError(f"{path} has a detached HEAD: pass --branch")
        branch = ref[len("refs/heads/"):]
    if base_sha is None:
        rc, out = _path_git(path, "rev-parse", "HEAD")
        base_sha = out.strip() if rc == 0 else ""
        if not base_sha:
            raise ValueError(f"{path} has no commit at HEAD (unborn branch): pass --base-sha")
    return branch, base_sha


def _cli(argv: Sequence[str]) -> int:
    if argv and argv[0] == "guard":
        rest = list(argv[1:])
        if rest and rest[0] == "--":
            rest = rest[1:]
        return guard_argv(rest)
    if argv and argv[0] in ("hook-ref", "hook-push"):
        return _hook_cli(argv)
    import argparse
    p = argparse.ArgumentParser(prog="ade_claims.py", description=__doc__.split("\n\n")[0])
    sp = p.add_subparsers(dest="cmd", required=True)
    n = sp.add_parser("new", help="create a claim and its pointer; exit 3 id exists, 4 path owned, 5 files overlap")
    n.add_argument("--id", help="claim id (default: generated from the workspace name and time, so a re-claim after `release` "
                   "needs no new id from you; an id stays taken after release)")
    n.add_argument("--path", required=True)
    n.add_argument("--branch", help="default: the branch checked out in --path (git symbolic-ref HEAD, without refs/heads/)")
    n.add_argument("--base-sha", help="default: the commit checked out in --path (git rev-parse HEAD)")
    n.add_argument("--repo-origin", default="",
                   help="default: remote.origin.url of --path's git repository when available")
    n.add_argument("--owner-record", help="default: --owner-agent when that is a Paseo agent id")
    n.add_argument("--owner-session")
    n.add_argument("--owner-agent", default="", help="default when no owner flag is given: PASEO_AGENT_ID if it is a Paseo agent id, "
                   "else exit 2 (no owner flag at all is never accepted without --ownerless)")
    n.add_argument("--ownerless", action="store_true", help="allow a claim with no owner, which `bind-owner` completes "
                   "(the ade-claim plugin's worktree.create.after hook; every other caller names an owner)")
    n.add_argument("--owner-model", default="")
    n.add_argument("--lead")
    n.add_argument("--allow", action="append", default=[])
    n.add_argument("--role", default="worker", choices=ROLES)
    n.add_argument("--purpose", default="")
    n.add_argument("--created-by", default="")
    n.add_argument("--inherited-dirt-patch")
    n.add_argument("--files", action="extend", nargs="+", default=[], metavar="GLOB",
                   help="exclusive write paths/globs claimed by this workspace (repeatable or space-separated)")
    n.add_argument("--shared", action="extend", nargs="+", default=[], metavar="GLOB",
                   help="additive/shared paths/globs appended to without exclusive ownership")
    n.add_argument("--manifest", default="", help="optional slice manifest id")
    n.add_argument("--slice", default="", help="optional slice name within --manifest")
    n.add_argument("--no-pointer", action="store_true", help="write the registry file only")
    n.add_argument("--bind-role", help="bind the claim resource onto an enrolled NATS role before writing coordination metadata")
    n.add_argument("--ttl", type=float, default=DEFAULT_TTL_H, metavar="HOURS",
                   help=f"hours until the claim expires and stops guarding (default {DEFAULT_TTL_H:g}; 0 = never)")
    ck = sp.add_parser("check", help="read-only check whether --files/--shared overlap any active claim (exit 0 ok, 5 overlap, 2 error)")
    ck.add_argument("--files", action="extend", nargs="+", default=[], metavar="GLOB",
                    help="exclusive write paths/globs to check")
    ck.add_argument("--shared", action="extend", nargs="+", default=[], metavar="GLOB",
                    help="shared/additive paths/globs to check against active exclusive files")
    ck.add_argument("--path", help="repository or workspace directory (resolves origin, tracked symlinks and directory checks)")
    ck.add_argument("--repo-origin", default="", help="explicit repository origin URL")
    ck.add_argument("--slice", default="", help="optional slice label to name in overlap messages")
    ck.add_argument("--ignore-id", action="append", default=[], help="claim id to exclude from overlap check (repeatable)")
    ck.add_argument("--json", action="store_true", help="print JSON overlap report")
    rb = sp.add_parser("reconcile-binding", help="bind an existing active claim on an enrolled NATS role and persist coordination metadata")
    rb.add_argument("--id", required=True)
    rb.add_argument("--role", required=True)
    ls = sp.add_parser("list", help="every claim the registry holds (what `ade-git-guard claim ls` runs)")
    ls.add_argument("--state", choices=LIST_STATES)
    ls.add_argument("--json", action="store_true")
    bo = sp.add_parser("bind-owner", help="merge owner fields on an active claim (W3 / ade-claim plugin)")
    bo.add_argument("--id", required=True)
    bo.add_argument("--owner-agent", required=True)
    bo.add_argument("--owner-record")
    bo.add_argument("--owner-session")
    ro = sp.add_parser("rebind-owner", help="PLUGIN USE ONLY (a manual transfer is release + new): swap an active claim's owner "
                       "FROM-AGENT -> OWNER-AGENT while it still has the bind-owner shape for FROM-AGENT")
    ro.add_argument("--id", required=True)
    ro.add_argument("--from-agent", required=True)
    ro.add_argument("--owner-agent", required=True)
    ro.add_argument("--owner-state", required=True, choices=REBIND_OWNER_STATES,
                    help="what the caller proved about --from-agent (recorded in history)")
    dg = sp.add_parser("delegate", help="hand an active lead-owned claim (bind-owner shape) to a spawned worker UUID")
    dg.add_argument("--id", required=True)
    dg.add_argument("--from-agent", help="current owning lead UUID (defaults to $PASEO_AGENT_ID)")
    dg.add_argument("--owner-agent", required=True, help="worker Paseo agent UUID")
    dg.add_argument("--reason", default="delegated by lead")
    so = sp.add_parser("successor-of", help="self-handoff takeover: rebind every active claim of PREDECESSOR to the "
                       "caller (PASEO_AGENT_ID), verified against its archived handoff record")
    so.add_argument("predecessor")
    so.add_argument("--record", required=True)
    so.add_argument("--self-session-state")
    rel = sp.add_parser("release", help="mark a claim released (W2 follow-up / ade-claim workspace.archive.after)")
    rel.add_argument("--id", required=True)
    ins = sp.add_parser("install", help="install the ref hooks into the repository of DIR (exit 2 not a repository, "
                                         "78 core.hooksPath is set, 73 a .pre-ade file is in the way)")
    ins.add_argument("dir", nargs="?", default=".")
    a = p.parse_args(list(argv))
    try:
        if a.cmd == "new":
            branch, base_sha = worktree_defaults(a.path, a.branch, a.base_sha)
            owner_agent, owner_record = a.owner_agent, a.owner_record
            owner_session = _owner_session_arg(a.owner_session)
            if a.ownerless and (owner_agent or owner_record is not None or owner_session):
                raise ValueError("--ownerless excludes --owner-agent, --owner-record and --owner-session: drop one side")
            if not (owner_agent or owner_record or owner_session) and not a.ownerless:
                env_agent = _own_paseo_agent_id(os.environ)
                if not is_paseo_agent_id(env_agent):
                    raise ValueError("no owner: pass --owner-agent (a Paseo agent id; PASEO_AGENT_ID is not set to one here), "
                                     "--owner-record or --owner-session; --ownerless is for a claim bind-owner completes later")
                owner_agent = env_agent
                print(f"ade_claims: no owner given: owner.agent is PASEO_AGENT_ID {env_agent}", file=sys.stderr)
            if owner_record is None and is_paseo_agent_id(owner_agent):
                owner_record = owner_agent    # the bind-owner shape (owner.agent == owner.record)
            ws_new = find_workspace(a.path)
            if not a.no_pointer and ws_new is None:
                raise ValueError(f"{a.path} is not inside a git workspace")
            repo_origin = a.repo_origin.strip()
            if not repo_origin and ws_new is not None and _same_path(ws_new.root, a.path):
                repo_origin = _config_origin(_common_dir(ws_new.gitdir))
            coord_cfg = None
            coord_mod = None
            res_path = None
            if a.bind_role:
                coord_mod = _coord()
                coord_cfg = coord_mod.config()
                if not coord_cfg:
                    raise ValueError("NATS coordination enrollment config required for --bind-role")
                res_path = str(Path(a.path).resolve())
            for attempt in range(4):
                claim_id = a.id if a.id is not None else generate_claim_id(a.path)
                c = make_claim(id=claim_id, path=a.path, branch=branch, base_sha=base_sha, repo_origin=repo_origin,
                               owner_record=owner_record, owner_session=owner_session, owner_agent=owner_agent,
                               owner_model=a.owner_model, lead=a.lead, allow=a.allow, role=a.role, purpose=a.purpose,
                               created_by=a.created_by, inherited_dirt_patch=a.inherited_dirt_patch, ttl_hours=a.ttl,
                               files=a.files, shared=a.shared, manifest=a.manifest, slice=a.slice)
                try:
                    target = create_claim(c, pointer_for=None if a.no_pointer else a.path)
                except ClaimExists as e:
                    if a.id is not None:
                        raise ClaimExists(f"{e}; a released claim keeps its id: omit --id to generate a fresh one") from None
                    if attempt == 3:
                        raise
                    continue
                if a.bind_role:
                    def _remote_binding_cleared(claim_id=claim_id):
                        try:
                            remote = coord_mod.call("claim get", {"claim_id": claim_id}, cfg=coord_cfg)
                        except Exception:  # noqa: BLE001 - remote cleanup probe is best effort: any failure reads as unknown (the claim is kept)
                            remote = None
                        else:
                            if remote is None:
                                return True
                            rec = remote.get("record") if isinstance(remote, dict) else None
                            if isinstance(rec, dict) and rec.get("revoked") is True:
                                return True
                        try:
                            rev_res = coord_mod.bind_resources(
                                a.bind_role, claim_id, [res_path], cfg=coord_cfg, revoked=True
                            )
                            rec = ((rev_res.get("claim") or rev_res) if isinstance(rev_res, dict) else {}).get("record")
                            if isinstance(rec, dict) and rec.get("revoked") is True:
                                return True
                        except Exception:  # noqa: BLE001 - best-effort revoke: any failure falls through to the confirming lookup
                            pass
                        try:
                            after = coord_mod.call("claim get", {"claim_id": claim_id}, cfg=coord_cfg)
                        except Exception:  # noqa: BLE001 - an unreachable remote reads as not cleared (the local claim is kept)
                            return False
                        if after is None:
                            return True
                        rec = after.get("record") if isinstance(after, dict) else None
                        return isinstance(rec, dict) and rec.get("revoked") is True

                    try:
                        coord_mod.bind_resources(a.bind_role, claim_id, [res_path], cfg=coord_cfg)
                        with _claims_lock():
                            latest = read_claim(claim_id)
                            if latest is None:
                                raise ValueError(f"claim {claim_id!r} vanished during binding")
                            latest["coordination"] = {"role_id": a.bind_role, "generation": coord_cfg["generation"]}
                            write_claim(latest)
                    except Exception:
                        if _remote_binding_cleared():
                            with contextlib.suppress(Exception):
                                with _claims_lock():
                                    cf = claim_file(claim_id)
                                    if cf.exists():
                                        cf.unlink()
                                    if not a.no_pointer and ws_new is not None:
                                        pf = ws_new.pointer
                                        if pf.is_file():
                                            pf.unlink()
                        else:
                            print(
                                f"ade_claims: preserving local claim {claim_id!r} for role {a.bind_role!r} because "
                                f"remote binding outcome is uncertain or still active; "
                                f"reconcile with 'ade_claims.py reconcile-binding --id {claim_id} --role {a.bind_role}'",
                                file=sys.stderr,
                            )
                        raise
                break
            held = (os.environ.get("ADE_CLAIM_ID") or "").strip()
            if held and held != c["id"]:
                old = read_claim(held)
                if old is not None and not claim_state_active(old):
                    print(f"ade_claims: your ADE_CLAIM_ID {held} names a claim that is no longer active; export ADE_CLAIM_ID={c['id']} "
                          "(or unset it)", file=sys.stderr)
            print(target)
        elif a.cmd == "check":
            conflicts = check_file_overlaps(
                a.files,
                a.shared,
                path=a.path,
                repo_origin=a.repo_origin.strip(),
                slice_name=a.slice,
                ignore_ids=a.ignore_id,
            )
            if a.json:
                print(json.dumps({"ok": not conflicts, "conflicts": conflicts}, indent=2, sort_keys=True))
                return EXIT_FILES_CLAIMED if conflicts else 0
            if conflicts:
                raise FilesClaimed(_format_files_claimed_error(conflicts, slice_name=a.slice))
        elif a.cmd == "list":
            cs = list_claims(a.state)
            if a.json:
                print(json.dumps([{**c, "shown_state": shown_state(c)} for c in cs], indent=2, sort_keys=True))
            else:
                for c in cs:
                    print(f"{c.get('id')}\t{shown_state(c)}\t{c.get('branch')}\t{owner_label(c)}\t{c.get('path')}\t"
                          f"{c.get('expires_at') or 'never'}")
        elif a.cmd == "bind-owner":
            c = bind_owner(a.id, owner_agent=a.owner_agent, owner_record=a.owner_record,
                           owner_session=a.owner_session)
            print(c.get("id"))
        elif a.cmd == "rebind-owner":
            c = rebind_owner(a.id, from_agent=a.from_agent, to_agent=a.owner_agent, owner_state=a.owner_state)
            print(c.get("id"))
        elif a.cmd == "delegate":
            from_agent = a.from_agent or _own_paseo_agent_id(os.environ) or ""
            c = delegate_claim(a.id, from_agent=from_agent, to_agent=a.owner_agent, reason=a.reason)
            print(c.get("id"))
        elif a.cmd == "successor-of":
            ids = rebind_successor(a.predecessor, caller=_own_paseo_agent_id(os.environ) or "", record_path=a.record,
                                   self_session_state=Path(a.self_session_state) if a.self_session_state else None)
            print(json.dumps({"rebound": ids}))
        elif a.cmd == "release":
            c = set_state(a.id, "released")
            if c is None:
                raise ValueError(f"no claim {a.id!r}")
            print(c.get("id"))
        elif a.cmd == "reconcile-binding":
            coord_mod = _coord()
            cfg_coord = coord_mod.config()
            if not cfg_coord:
                raise ValueError("NATS coordination enrollment config required for reconcile-binding")
            with _claims_lock():
                c_init = read_claim(a.id)
                if c_init is None or shown_state(c_init) != "active":
                    raise ValueError(f"no active claim {a.id!r}")
                res_path = str(Path(c_init["path"]).resolve())
            coord_mod.bind_resources(a.role, a.id, [res_path], cfg=cfg_coord)
            with _claims_lock():
                c = read_claim(a.id)
                if c is None or shown_state(c) != "active" or str(Path(c["path"]).resolve()) != res_path:
                    with contextlib.suppress(Exception):
                        coord_mod.bind_resources(a.role, a.id, [res_path], cfg=cfg_coord, revoked=True)
                    raise ValueError(f"claim {a.id!r} changed or became inactive during binding")
                c["coordination"] = {"role_id": a.role, "generation": cfg_coord["generation"]}
                write_claim(c)
            print(json.dumps({"id": c["id"], "coordination": c["coordination"]}))
        elif a.cmd == "install":
            rc, notes = install_hooks(a.dir)
            for line in notes:
                print(f"ade_claims: {line}", file=sys.stderr if rc else sys.stdout)
            return rc
    except ClaimExists as e:
        print(f"ade_claims: {e}", file=sys.stderr)
        return EXIT_EXISTS
    except PathClaimed as e:
        print(f"ade_claims: {e}", file=sys.stderr)
        return EXIT_PATH_OWNED
    except FilesClaimed as e:
        print(f"ade_claims: {e}", file=sys.stderr)
        return EXIT_FILES_CLAIMED
    except (ValueError, ClaimsUnreadableError) as e:
        print(f"ade_claims: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(_cli(sys.argv[1:]))
