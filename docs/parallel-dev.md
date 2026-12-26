# Parallel development: hot files, claimed slices, a rebase worker and a ready queue (design, 2026-12-06)

**Status: decided by the operator on 2026-12-06 (via `/steps`, section II). Items 1, 2a and 4 are built; items 2b and 3 are paper.**
Item 1 (the docs/queue.md split: `bin/ade-queue`, `docs/queue.d/`, `build --check` in CI) shipped in the change that added
`bin/ade_queue.py`; item 2a (`bin/ade-hotfiles`, `bin/ade_claims.py` `files`/`shared`/`manifest`/`slice` fields and `check`, and
`bin/ade-new-worktree` pre-check and race cleanup) shipped in #1653; item 4 (read-only `bin/ade-ready` and `bin/ade_ready.py`)
shipped for #1556. Items 2b (manifests, `deps:` checks, `ade-pr-open` and fan-out integration) and 3 (rebase worker) are
designed here and not built yet. This document is the contract those remaining builds start from. Carried queue item 148
tracks the work.

## I. The problem and the evidence

***1.*** Many agents work in this repository at once, each in its own claimed worktree (AGENTS.md order 9). That removed
dirty-tree collisions. It did not remove merge conflicts: two worktrees can still edit the same lines of the same file, and
the second PR to merge goes red with `CONFLICTING`. A conflicted PR stops being mergeable by `bin/ade-merge-ready`
(class `conflicting`) until somebody rebases it by hand.

***2.*** The numbers, taken on 2026-12-06 (the operator's research pass; re-read at base `6c877841` the same day):

***a.*** Volume: 180 commits in the 7 days to 2026-12-06 (172 when re-counted later that day with `git log --since='7 days ago'
origin/master`; the window moves).

***b.*** Open pull requests: 13, of which 5 `DIRTY` (#1335, #1308, #1294, #1281, #290) and 3 `BLOCKED`. Re-read with
`gh pr view` later the same day: 14 open, 7 `CONFLICTING`/`DIRTY` (the five plus #1361 and #1357), 5 `MERGEABLE`/`CLEAN`, 2
`UNKNOWN` (GitHub had not computed them yet). Only one open PR (#1267) edits `docs/queue.md`; #1281 and #1363 edit `AGENTS.md`.

***c.*** Changes per file over the last 200 commits, `changelog.d/` left out (the per-PR fragments already removed that hot
spot, `docs/code-review.md` rule 10):

| File | Commits touching it |
|---|---|
| `bin/ade_self_session.py` | 31 |
| `AGENTS.md` | 26 (every commit, not only ones that touch its tables) |
| `docs/self-session.md` | 25 |
| `docs/queue.md` | 18 (19 when re-counted at `6c877841`) |
| `tests/test_self_session.py` | 17 (16 re-counted) |

***d.*** Two kinds of hot file sit in that table. A **topic file** (`ade_self_session.py`, its doc and its tests) is hot because
one subject is under heavy change: that is a scheduling problem, and the answer is exclusive ownership (section IV). A
**list file** (`AGENTS.md`'s tables, `docs/queue.md`) is hot because every unrelated change adds one line to the same place:
that is a layout problem, and the answer is one file per entry (section III), the same move `changelog.d/` made.

***3.*** Outside evidence, read on 2026-12-06 (a blog summary of the papers, not the papers; its claims are quoted as claims):

***a.*** [The Multi-Agent Coordination Problem](https://codex.danielvaughan.com/2026/06/06/multi-agent-coordination-problem-concurrent-agents-semantic-conflicts-codex-cli/)
cites the AgenticFlict dataset (arXiv:2604.03551): a 27.67% conflict rate across 142,000+ AI-written pull requests. Its remedies:
exclusive file ownership plus stable contracts ("the 27.67% conflict rate drops to near zero ... in files they exclusively
own": the article's statement, not a measurement it reports), additive-only rules (new code in new files, never appended to
shared barrel files), and a merge-first cadence (merge the first finished branch at once, then rebase the rest; never let
branches age past one working session). It also lists what fails: optimistic concurrency, peer negotiation between equal
agents and long-held locks.

***b.*** [GitHub's merge queue](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/configuring-pull-request-merges/managing-a-merge-queue)
tests each PR on the latest base plus the PRs ahead of it, and removes a PR whose checks fail or that "conflicts with the base
branch". It does not resolve conflicts. [AgentVera's write-up](https://agentvera.dev/en/blog/merge-queue-for-ai-agents/) makes the
same point for agent branches: test what the base will look like after the branch lands, and hand a conflict to a resolver
agent that keeps the intent of both sides.

***c.*** Issue trackers for agents: [beads](https://github.com/gastownhall/beads) (`bd`, Dolt; embedded mode is a single writer,
server mode a shared `dolt sql-server`; installs git hooks unless told not to) and
[beads_rust](https://github.com/Dicklesworthstone/beads_rust) (`br` 0.7.6, SQLite plus JSONL, no daemon, no hooks, no
auto-commit, claims inside a `BEGIN IMMEDIATE` transaction). Both offer a "ready" list (open, not blocked, not deferred).
The sibling project `aiuse` has used `bd` 1.3.4 since October: 76 issues, 13 open, last updated 2026-12-01, `.beads` last
committed 2026-10-17, its `.beads/hooks` took over `core.hooksPath`, an `AGENTS.md` override was needed, and the
ralph-orchestrator pilot (`aiuse-juk`) has 5 open sub-items.

## II. The four decisions (operator, 2026-12-06)

| # | Decision | Order |
|---|---|---|
| 1 | **Hot-file split.** Design first, then build; start with `docs/queue.md`. | Built first. Design: section III. Built: `bin/ade-queue`, `docs/queue.d/` (2026-12-06). |
| 2 | **Slice `files:` / `deps:` fields with overlap refusal** in fan-out, through `ade_claims`. | Design now (section IV); build after item 1. |
| 3 | **A rebase-and-merge worker for `DIRTY` PRs.** | Design now (section V); build later, after the conflicts are measured again once item 1 has landed. |
| 4 | **A ready queue: our own `bin/ade-ready`** over queue fragments and `ade_claims`, not beads. | Design: section VI. Built: `bin/ade-ready`, `bin/ade_ready.py` (#1556). |

***1.*** The order is dependency order. Item 4 reads the fragments item 1 creates and the `files:`/`deps:` item 2 adds. Item 3
is last on purpose: item 1 removes one class of conflict at the source and item 2 removes another, so the rebase worker should
be sized by what is left. Measure first (section VIII).

***2.*** The verdict on beads, recorded so it is not re-opened by accident: upstream `bd` is ruled out. It would be a fifth
state store next to the claim registry, the queue, the report files and Paseo's own records; its Dolt server mode is a daemon
other agents depend on, which is AGENTS.md order 12 territory (shared runtime, proven on a disposable copy, swapped only with
approval); and its hook takeover of `core.hooksPath` collides with `ade-git-guard`'s ref hooks (`docs/git-guard.md`), which
refuse that very setting. What we keep from it is the idea: a **ready list computed from dependencies and ownership**.

## III. Item 1: the hot-file split (design; built in the docs/queue.md split)

***1.*** Rule: a file that every change appends to becomes a directory with one file per entry, plus a generator that renders
the old file so readers and links keep working. `changelog.d/` is the model (one fragment per PR, one writer folds).

***2.*** `docs/queue.md` first because it is both a list file and the input of item 4. Layout:

***a.*** `docs/queue.d/_header.md`: the title and the intro, verbatim. `docs/queue.d/<section>/_section.md`: the `## ` heading
(and any text under it) of one section. Sections, in render order: `stale`, `carried`, `closed`, `done`.

***b.*** `docs/queue.d/<section>/<ID>-<slug>.md`: one item. Item numbers repeat across sections (Carried 1 and Done 1 are
different items), so the directory is part of the identity and numbers stay exactly as they were. The file starts with a small
front matter block:

```
---
id: 147
status: open
files: []
deps: []
---
```

and then the item's text, starting with `**title**`, as it stood after `147. `. `status` must agree with the directory
(`carried`: `open`, `stale`: `stale`, `closed`: `closed`, `done`: `done`). `files` and `deps` are reserved for item 2:
`validate` checks only their form (a `deps` entry is `<section>:<id>` or `slice:<manifest>/<name>`; a `files` entry is a relative
path or glob without `..`), nothing yet enforces or reads them. A fourth optional key, `order` (an integer, default 0), exists
because the old file's order carried meaning (below).

***c.*** Migrating the file as it stood needs three exceptions, found by adversary rounds on this document: the Carried list
is **not** newest-first throughout (it mostly runs 147 downward, but has items out of place such as 100 before 102 and 82
before 95, then the legacy 1 to 64, then items queued "at the END of the queue": 104, the Gemini trial, 120 to 122), Carried
had two items numbered 65, and Done starts with `0a` before `0`. So: the migration keeps the order exactly. The longest run
that is already in natural order keeps `order` 0; **every** item outside that run gets its own `order` (negative before the
run, positive after it, numbered by its old position, so a group never collapses into one value and renders reversed); the
migration PR must show `bin/ade-queue build` reproducing the old `docs/queue.md` with the same sections, items, bodies and
order (the build's test uses a synthetic old file; the real reproduction is repeatable with `bin/ade-queue split --from <old docs/queue.md>`); the only differences are the generated-file note, two header sentences, the blank line
that now separates every pair of items, and the renumbered second 65 (below). The second Carried 65 (the Gemini 4 trial, the newer one)
becomes `65a`, an id form Done already had (`0a`), and the first keeps `65` because live documents cite it
(`docs/central-questions-plan.md`); `ade-queue split --suffix-duplicates` does this and says so.

***d.*** `bin/ade-queue build` writes `docs/queue.md` from the fragments, deterministically (by `order`, then number: Carried
newest first, the other sections oldest first); `bin/ade-queue build --check` exits 1 when `docs/queue.md` differs from what the
fragments render (CI runs it); `bin/ade-queue validate` checks the fragments alone. `docs/queue.md` stays a committed generated
file so readers and links keep working. Residual, stated plainly: two PRs that each add or close an item both regenerate the
same part of it, so they can still conflict on `docs/queue.md` itself; the fragments never conflict, and the resolution is one
command (`bin/ade-queue build`), which is one of the rebase worker's mechanical resolvers (section V.3.c). If that still costs
too much, the alternative is the `changelog.d` model (PRs add fragments only and a lead regenerates the file), with the check
moved to master.

***3.*** Not decided here, to be re-measured after the queue split lands: the next list files in line are the AGENTS.md
"Read before acting" table (26 changes) and `docs/skills.md` (16). The topic files (`ade_self_session.py`, its doc, its tests)
are item 2's job, not a split's.

## IV. Item 2: slice `files:` / `deps:` and overlap refusal (design)

***1.*** Today a lead cuts slices "that touch disjoint files" (`skills/fan-out/SKILL.md` section 1) by judgment, and nothing
checks it. The design makes the claim explicit and machine-checked, in the place that already owns "who may write where":
`bin/ade_claims.py`.

***2.*** **Slice manifest.** A lead that fans out writes one JSON file (stdlib only; `ade-worker-run` and `ade_claims` must not
need a TOML reader on Apple's Python 3.9) next to its report directory, `~/.local/state/agent-reports/<lead id>/slices.json`,
carrying a stable `manifest` id that the lead chooses once (`[A-Za-z0-9][A-Za-z0-9._-]*`, for example `parallel-dev-2026-12`).
The path follows the lead's agent id and so changes at every self-handoff; the manifest id does not, and a successor lead
adopts its predecessor's file by copying it under its own id with `manifest` unchanged:

```
{"v": 1, "repo": "djbclark-ade", "manifest": "parallel-dev-2026-12",
 "slices": [
   {"name": "queue-split", "kind": "code",
    "files":  ["bin/ade-queue", "bin/ade_queue.py", "tests/test_ade_queue.py", "docs/queue.d/**"],
    "shared": ["changelog.d/*"],
    "deps":   [],
    "check":  "bin/pytest tests/test_ade_queue.py"}
 ]}
```

***a.*** `name`: the `--slice` name (`[A-Za-z0-9][A-Za-z0-9._-]*`, as `ade-worker-run` already requires). Unique in the file.

***b.*** `files` (required for a slice that writes): the exclusive write set. Repo-relative POSIX paths or globs: `*` inside one
path segment, `**` any number of segments, a trailing `/` a whole subtree. A pattern is normalized before any comparison: a
leading `./` and repeated `/` are dropped, an absolute path or a `..` segment is refused, and segments are compared
case-folded (APFS and the default macOS volume are case-insensitive, so `Docs/a.md` and `docs/a.md` are one file). A tracked
symlink is resolved to its target before comparison (`CLAUDE.md` is mode 120000 to `AGENTS.md` in this repository, so a slice
owning `AGENTS.md` and one owning `CLAUDE.md` write the same file and overlap). For a glob, every pattern is matched against
the tracked mode-120000 entries (`git ls-files -s`) and each matched link's target joins the pattern set, so `C*.md` also
covers `AGENTS.md`; a pattern that crosses a symlinked directory is refused. A pattern
that names an existing directory without a trailing `/` is refused, so "the directory" and "a file of that name" are never
confused. A read-only slice writes `"files": []` and never conflicts.

***c.*** `shared` (optional): paths the slice will append to without owning them, limited to the repository's additive
allowlist, `config/ade.toml` `[parallel].additive` (seed: `changelog.d/*`, `docs/queue.d/**`; a file joins it only when
editing it never collides, that is, when each change is a new file). Only the manifest checker reads that TOML (through
`bin/ade_config.py`, which needs Python 3.11); it writes the resolved lists into the claim, so `ade_claims.py`, which runs on
every git call and must stay stdlib-and-3.9-clean, never reads TOML. Anything else a slice touches that is not in `files` is a
violation (see 5.d).

***d.*** `deps` (optional): slice names, within the same manifest, that must be **merged** before this one starts. The
dependency is on landing, not on finishing: a slice that needs another's API reads it from master. A slice name is unique only
inside one manifest, so a dependency is resolved by the pair (manifest, slice) and is written `slice:<manifest>/<name>`
wherever it leaves the manifest (a queue fragment's `deps`, section VI). Whether a slice is **done** is read from its PR (section
5.c), never from the state of a claim.

***3.*** **Claim record.** The registry's claim (schema `v` 1, section "Claim file" of `ade_claims.py`) gains two optional
lists, `files` and `shared`, plus two optional strings, `manifest` (the stable manifest id) and `slice` (the slice name), written by
`ade_claims.py new --files GLOB ... --shared GLOB ... --manifest ID --slice NAME` (and `ade-new-worktree`, which takes them
from the slice manifest). The claim's owner still follows the lead through `successor-of` and `delegate`; `manifest` does not
change. They let a refusal name the slice it collided with; no dependency is satisfied or blocked by reading a claim. Optional means additive: a record without them, which is every record written before the
build, constrains nothing and is constrained by nothing. `_sanitize` forces `files` and `shared` to lists of strings and `manifest` and `slice` to strings on read, like the other
fields, so a hostile record cannot crash the guard.

***4.*** **The overlap check.** Two glob sets overlap when some path could match both. A full intersection of two globs is
not needed; a conservative test is, and a false "overlap" is acceptable (the lead narrows a glob) where a false "disjoint" is
not:

***a.*** Normalize both patterns (section 2.b), split them into segments and walk them together. A trailing `/` is `/**`.
Per segment pair: two literals that differ (case-folded) mean **disjoint**; a literal against a wildcard segment is a match
only when `fnmatch.fnmatchcase` says so on the case-folded strings (`fnmatch` itself folds case only on some platforms;
`bin/ade_x.py` against `bin/*.py` continues, against `bin/*.md` is disjoint); two wildcard
segments are assumed to overlap (no attempt to intersect `ade_*.py` with `*_self.py`, which do share `ade_self.py`: the walk
continues as if they matched); a `**` in either pattern means overlap as soon as the segments before it matched. When one
pattern ends and the other continues, it overlaps only if the shorter ends in `/` (a subtree) or is a `**`; a file path does
not contain anything.

***b.*** Two `files` sets overlap when any pattern of one overlaps any pattern of the other. `shared` against `files`
overlaps (an owner is touching what another appends to); `shared` against `shared` does not.

***c.*** The result names the pair, `slice-a: bin/ade_self_session.py` against `slice-b: bin/ade_*.py`, so the lead sees what
to change.

***5.*** **Where it runs, in three places, strictest last, and how a claim lets go.**

***a.*** At plan time: `route_agent.py plan` (or a small `bin/ade-slices check slices.json`) checks every pair in the manifest
and refuses with exit 2 when two slices overlap and neither lists the other in `deps` (directly or through a chain). A pair
ordered by `deps` is not an overlap: the later slice starts after the earlier one merged.

***b.*** At worktree creation: `ade_claims.py new --files ...` runs the same test against every **other active, unexpired**
claim of the same repository, inside the registry lock that already serializes `create_claim`, so two slices cannot both pass
and then both claim. Claims of the same owner are checked too: a lead pre-creates its slices under its own id, and two of them
overlapping is the case this exists for. The one exception is the record `create_claim` (same owner, same path) or
`set_state` is about to release under the same lock: it is left out, so an owner re-claiming its own worktree is not refused
by its own old record. "Same repository" is decided the way the existing branch guard decides it
(`_claim_matches_origin`, `bin/ade_claims.py`): a stored `repo_origin` matches if it equals the workspace's, or if the claim's
on-disk origin does (an org move such as `frdminc` is followed); a stored origin that differs and whose worktree cannot be read
is **not** the same repository, and a claim with an empty origin is matched by its on-disk origin or common dir. For the
overlap check the build decides the unreadable case explicitly toward refusal: an active claim with a `files` list counts as
the same repository unless it is proven different. Proof is a readable on-disk origin that differs, or a stored origin whose
repository name (not only its owner) differs from the workspace's; an owner change alone (`djbclark` to `frdminc`) is not
proof. The claim list is read with `list_claims(strict=True)`: an unreadable claim file or directory makes `new` exit 2 and
create nothing, because the non-strict reader silently skips what it cannot read. A hit raises `FilesClaimed` and exits 5 (3 is
"id exists", 4 is "path owned"; 5 is new), naming the claim id, its owner label and the overlapping pair. Expired and released
claims constrain nothing (the existing rule: expiry is read, not stored). `ade-new-worktree` creates the worktree before its
claim and keeps it when the claim fails (`bin/ade-new-worktree`, exit 5), so a refusal there would leave an unclaimed, usable
worktree; the build therefore adds a read-only `ade_claims.py check --files ...` that `ade-new-worktree` runs **before**
`git worktree add`, and a refusal creates nothing. The pre-check is not the lock: a conflicting claim can land between it
and `new`, in which case `new` exits with `FilesClaimed` and `ade-new-worktree` removes the empty worktree and branch it has
just made itself (and only those), so even that refusal leaves nothing behind. `set_state(..., "active")` (re-activating a released claim) runs the same
files check under the lock, like its existing path rule.

***c.*** Two separate questions, answered from two sources.

**Is a slice done (for `deps`)?** From its pull request, identified by number and never by branch name (branch names are
reused: three head names were used by two to five merged PRs each among this repository's last 1000, so a name match fails
open). The manifest entry of a slice records `pr: N` once that PR is opened (`bin/ade-pr-open` finds the entry through the
`manifest` and `slice` recorded on the current worktree's claim, not through the branch name; it writes nothing and says so when
the entry already holds a different `pr` or when it cannot find exactly one entry; the lead may write it by hand). The slice is done only when `gh pr view N` reads state
`MERGED`, `baseRefName` equal to the repository's default branch (read from the remote's own HEAD, not typed), and
`headRepository` this repository (not a fork); one call per unresolved dependency, under the API budget of rule 26.
**No `pr` recorded means not done** (fail closed): a slice whose worktree claim carries no `manifest` and `slice` (for example a Paseo `--new-workspace worktree`) or whose PR was never
recorded stays blocked, and `bin/ade-ready` reports it as `unrecorded` so the gap is visible and the lead can record the number. An entry
may instead carry `status: done`, a manual override the lead writes when it has verified the landing another way.
There is **no cache**: nothing stores "merged" in the manifest, because a stored value would be trusted past the checks above
(`merge-now` merges a stacked PR into its open parent as readily as into the default branch), so every dependency check reads
the PR. A claim that expired, was released or was made by a rebase worker changes nothing: the PR is the fact. A queue item
has no override beyond deleting its Carried fragment (section VI.2.c).

**Does a claim still hold its files?** Nothing sets a claim to `merged` today: `release` comes from the `ade-claim` plugin
(not installed on the Mac) and `ade-merge-ready` releases only the claims of its own stack-rebase worktrees, so a merged
slice's claim would hold its files for the rest of its 72 hour life and refuse the slice that `deps` ordered after it. Freeing
files is a convenience on top of the PR fact, so it fails toward keeping the claim. The build owns two steps:
(1) `ade-merge-ready merge-now --yes` marks `merged` an active claim only when the repository is proven the same (an unknown
origin is not marked) **and** the PR's `baseRefName` is the default branch **and** the claim's branch equals the merged PR's head branch **and** the claim's worktree HEAD or branch
tip equals the PR's merged `headRefOid` or is an ancestor of it (the `mergedAt` time is accepted instead only when the
worktree and branch tip cannot be read at all, because the worktree was removed after the merge; commits pushed after a
squash merge therefore keep the claim); a fork head
(`headRepository` not this repository) never matches; it does this after reading the merge back. (2) As a fallback, when a
creation-time check finds an overlap with a claim whose branch has a merged PR (one `gh pr list --state merged --head BRANCH`
call, made only on a hit, under the API budget of rule 26), it applies the same proof (repository, `headRepository`, default-branch base, head sha
or, for a removed worktree, `mergedAt`) before treating the claim as merged; a branch name reused by an old merged PR proves nothing and the overlap
stands. An expired or released claim already constrains nothing (section 5.b), so neither step is needed for correctness of
`deps`; and a `deps` entry is never satisfied by `released` (a released claim says the work stopped, not that it landed).

***d.*** At review and merge time, advisory first: a PR whose `git diff --name-only` (against its claim's `base_sha`) leaves
`files` plus `shared` is flagged `slice_out_of_bounds`, a warning in `bin/ade-merge-ready --json` and in `bin/ade-ready`
(section VI; the claim's `base_sha` is the comparison base). It becomes a refusal only after a month of measured false-positive rate, the same ladder the claim guard used
("not yet a guard", the wording of AGENTS.md order 9 for the claim hook).

***6.*** **What a lead does on a refusal**, in this order: narrow the globs; order the two slices with `deps`; merge them into one
slice; or, for a topic file hot because one subject is under change (`bin/ade_self_session.py`), accept that one slice owns it
for now. There is no automatic wait and no stealing a claim: a wait is a wait kind (`docs/wait-kinds.md`) and a design of its
own, and `ade_claims` stays a registry, not a scheduler.

***7.*** **Tests the build owes.** Overlap predicate table tests (literal/literal, glob/literal, `**`, trailing `/`, `shared`
rules); `new --files` against an active, an expired and a released claim; two concurrent `new` calls, exactly one wins; a legacy
record without `files` constrains nothing; a hostile record (`files: 3`) is repaired on read; manifest `deps` cycle refused.
For the done rule (5.c): a slice whose claim expired before its PR merged is done; an entry with no `pr` is not done and is
listed `unrecorded`; a branch name reused by an older merged PR does not make a new slice done; a PR merged into a non-default
base is not done; a `pr` from a fork head is not done; `status: done` overrides; `ade-pr-open` refuses to overwrite a different `pr` or to write when two entries match.
Before building, `tool-find` for an existing glob-overlap helper (`docs/tool-discovery.md`).

***8.*** **A measurement script.** The ranking in section I becomes `bin/ade-hotfiles --since 7d --commits 200` (read-only,
prints the table), so "measure again" is one command. It is a build task of this item.

## V. Item 3: a rebase-and-merge worker for DIRTY PRs (design)

***1.*** A PR that goes `CONFLICTING` waits for its author; the author may be archived, out of quota or busy. A scripted worker
makes the rebase cheap, and merge-first cadence (section I.3.a) says to do it at once: after every merge, the next PR in line
is rebased on the new master, not on a base that has already moved twice.

***2.*** **What it is.** One command, `bin/ade-rebase-worker`, in two halves split at the line the rules draw: a **mechanical
half** that is a script (select, claim, rebase, mechanical resolvers, verify, push) and a **judgment half** that is a routed
Paseo worker (a conflict no resolver knows). The merge itself is never the worker's: workers do not wait on CI (rule 20 of
[dispatch-footer.md](dispatch-footer.md)) and the lead merges when ready (AGENTS.md "Master is PR-only").

***3.*** **Flow**, per PR, one at a time per base branch (a lock under `~/.local/state/djbclark-ade/rebase-worker/`; two rebases
in flight would each be stale when the other merged):

***a.*** *Select.* From `ade-merge-ready --json`, class `conflicting`, and only a PR that is: same repository (not a fork head),
authored by `djbclark` and pushed by that account, not a draft, **whose base branch is the repository's default branch** (a PR
into any other base is reported, never rebased: replaying its commits onto the default branch would put history in its head
that its base does not contain), not the child of an open parent (a stacked child is the job of
`ade-merge-ready stack-rebase`, which this reuses), and not carrying a `rebase=skip` label. Everything else is reported, never
touched. Dry run by default; `--yes` acts.

***b.*** *Claim.* If the PR's branch has an **active** claim of another owner, skip: its author is still working and the
claim guard would refuse the push anyway. A branch with **no** claim at all is the usual case until the `ade-claim` plugin is
installed, so absence is not permission: the worker also skips a PR whose head commit is younger than 60 minutes, or whose
head branch is checked out in a worktree of a live Paseo agent (`paseo ls`, cwd or workspace). If the claim is expired or
released, or the author is provably gone, create a fresh claimed worktree at the PR head (AGENTS.md order 9; never the shared
checkout). `bin/ade-new-worktree` cannot do that today: it makes a new branch from the default branch and refuses an existing
one. The build adds `--at origin/<head-branch>` (fetch, then `git worktree add -b rebase-<head-branch> PATH origin/<head-branch>`,
claim as before; the push in step f then names the PR's branch explicitly).

***c.*** *Rebase.* `git fetch`, `git rebase origin/<base>` (the PR's base, which step a required to be the default branch, read from the remote's own HEAD and
not typed). On conflicts, apply
the **mechanical resolvers**, a short allowlist whose result is a pure function of the two sides: a generated file is rebuilt
(`bin/ade-queue build` for `docs/queue.md`, `bin/changelog-fold` never needed because fragments do not conflict); both sides'
added rows in an additive table are kept (AGENTS.md "Read before acting"); a conflict in `changelog.d/` fragments of other
PRs is taken from the base. Any other conflict hunk makes the half stop with a list of files and hunks.

***d.*** *Judgment half, only for what is left.* A routed Paseo worker (`route_agent.py plan --kinds code`, `Choice.dispatch`
verbatim, a fresh plan per launch) gets the hunks, both PRs' descriptions and one instruction: keep both sides' intent, change
nothing outside conflict hunks, leave no markers. A cap sends it back: more than N hunks or M changed lines, or a conflict in a
file of another active claim's `files`, and it stops with a report for the PR's lead instead of guessing. The caps are
numbers to tune from data; first values 10 hunks and 200 lines.

***e.*** *Verify.* On the rebased tree: the PR's focused changed-file tests through `bin/bgrun` (rule 16 of the footer; never a
bare pytest), `bin/ade-lint --repo .`, `python3 bin/changelog-fold --repo . --check`, and, once item 1 is built, `bin/ade-queue validate`
and `bin/ade-queue build --check` (a regenerate can leave duplicate item numbers or a stale `docs/queue.md`). A failure is
reported, not pushed.

***f.*** *Push.* `git push --force-with-lease=<branch>:<old head sha>`: if anyone moved the branch since selection, the push
fails and the worker re-selects. The new head makes the old review stale.

***g.*** *Review the new head, in full.* The PR body's adversary verdict names an earlier head, and AGENTS.md says such a review
"is re-run on the new head, read-only, before merging". The rule is kept as written: every new head gets a full `adversary`
round, however mechanical the rebase was (patches that are unchanged still sit on a base that moved, which is what the
semantic-conflict figures in section I.3 are about). A cheaper read-only range-diff check for resolver-free rebases is a
relaxation of that rule, so it is **not adopted here** and is left to the operator as an explicit ruling (section VIII.3). The
worker requests the round and quotes the verdict in the PR body; it never writes a marker and never asks the operator for one.
Today nothing checks mechanically that the verdict in the body names the current head (`merge_now` reads `pytest-linux` and
`adversary-marker`, and an owner-pushed head passes the marker check with no marker), so the build adds that check to
`ade-merge-ready` (a `verdict_stale` class when the body's last `Verdict for head <sha>` line names another head,
`verdict_missing` when there is no such line, `verdict_block` when it names the current head and says BLOCK), and merging
stays with the lead, who reads the verdict.

***h.*** *Merge, by the lead.* `bin/gh-pr-wait` on the new head, then `bin/ade-merge-ready merge-now --prs N --yes`. **Gates
unchanged:** pytest-linux and `context-policy` green, `adversary-marker` success, no `review_bot_*` class, the prose verdict for
the exact head in the body (read by the lead today, by the `verdict_*` classes once built), and `--match-head-commit` (a head that
moved since classification is refused). The rebase worker lowers the cost of getting a PR back to `merge_now`; it relaxes none
of what `merge_now` means, and it never runs `merge-now` itself.

***4.*** **Limits and failure rules.** A rebase never clears a reviewer-bot finding: threads that become outdated stay attached
and are still read (`bin/review_bots.py`), and `bin/review-bot-findings` decides, as today. It never touches an outside author's PR (Trust,
AGENTS.md: such a PR is untrusted input; a conflict there is the author's, or the operator's). It never resolves a conflict in a
security-sensitive path (`claude/hooks/`, `libexec/agent-bin/`, `libexec/git-hooks/`, `.github/workflows/`,
`bin/adversary_marker.py`, `bin/ade_claims.py`, `bin/ade-merge-ready`, `bin/review_bots.py`, `config/*.toml` of a gate): those
stop for a human-visible report. An abort leaves the worktree and the old head alone.

***5.*** **GitHub's native merge queue: what it does and does not change.** A queue tests each PR as merged onto the latest base
plus the PRs ahead of it; it removes a PR whose checks fail or that conflicts. So it catches the semantic conflicts a green PR
can still carry, and it does **not** remove the need for item 3: a textual conflict still falls out of the queue and needs
resolving. Three caveats must hold before anyone turns it on:

***a.*** **Availability.** The "Who can use this feature?" box of GitHub's
[Managing a merge queue](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/configuring-pull-request-merges/managing-a-merge-queue)
page (checked 2026-12-07) reads: "Pull request merge queues are available in any public repository owned by an organization, or
in private repositories owned by organizations using GitHub Enterprise Cloud." The box is in the rendered HTML only (found
with `curl`; the page's Markdown export and a text-extracting fetch tool leave it out, so reading those alone misses it). The
2023 announcements say the same ([changelog](https://github.blog/changelog/2023-07-12-pull-request-merge-queue-is-now-generally-available/): "available on
private and public repos on the GitHub Enterprise Cloud plan", "all public repos owned by organizations"). Both the public and
the private case need an organization as the owner. `djbclark/djbclark-ade` is user-owned today; the queue becomes possible only
after the repository moves to `frdminc` (`~/CLAUDE.md` item 41, `project_frdminc_org_move`) and, on a non-Enterprise plan, only
while it is public.

***b.*** **The `merge_group` event.** Checks that branch protection requires must also run on `merge_group`; the docs say the
queue "will wait for required checks to be reported" and that the event "is separate from the `pull_request` and `push`
events". `.github/workflows/test.yml` triggers on `push` (master), `pull_request` and `workflow_dispatch` only, so
`pytest-linux` and `context-policy` would never report on the queue's `gh-readonly-queue/...` branch and, in GitHub's words, the merge will fail.
Every workflow that supplies a required check needs `merge_group:` added.

***c.*** **The marker gate and the merge command.** `adversary-marker` runs as a `workflow_run` of Tests and reads a PR's body,
comments and head; a queue branch has no PR. Under a queue the check would have to pass on `merge_group` without a PR (the PR
already passed it when it was queued) and `bin/ade-merge-ready merge-now` would have to enqueue instead of squash-merging
directly. `gh pr merge` is documented to need no merge strategy on a queue branch and to enable auto-merge when required checks
have not passed; whether `--match-head-commit` is honoured on that path is **not verified here** and is part of the pilot.
Pilot in a scratch repository in the `frdminc` organization first (AGENTS.md order 12 spirit: prove it on a disposable copy);
until then merging stays as it is.

## VI. Item 4: `bin/ade-ready` (design; built in #1556)

***1.*** The question it answers: "which queue item can an agent start now, with nothing it would collide with?". It is the
useful half of beads' `ready`, computed from stores we already have and run by us.

***2.*** **Inputs** (read-only, no daemon, no new store):

***a.*** the queue fragments, `docs/queue.d/carried/*.md`, parsed by the same code as `bin/ade-queue` (item 1): `id`, `status`,
`files`, `deps` from the front matter, the title from the first bold span;

***b.*** the claim registry, `ade_claims.list_claims("active", strict=True)`: which files are being written now, and by
whom (claims are read for the `files` check only; a dependency is never read from a claim);

***c.*** optionally the state of an item's dependencies: a `deps` entry names a queue item (`carried:121`) or a slice
(`slice:<manifest>/<name>`, for example `slice:parallel-dev-2026-12/queue-split`). An item leaves the queue by deleting its
fragment (the history keeps it), not by moving it: numbers are per section (Done has its own 0 to 52, Carried runs to 148), so a
moved fragment would need a new number and a ref to the old one would stop resolving. An item ref is therefore **blocked while
a fragment `<section>/<id>-*` exists in the named section and satisfied when it does not**; the reader never looks in
`done/` or `closed/` for it (a Done 1 never satisfies a dependency on Carried 1). `bin/ade-queue validate` checks only the form
of a ref, so a prerequisite's deletion does not invalidate its dependents, and a mistyped id reads as already satisfied (a
known weakness, listed in section VIII). A slice ref is satisfied when the slice's PR is merged (section IV.5.c): the reader
finds the manifest by its `manifest` id among `~/.local/state/agent-reports/*/slices.json` and reads the entry's `pr` (or
its `status: done` override); no `pr`, not done;

***d.*** optionally open PRs (one `gh` GraphQL call, budgeted under rule 26 of [dispatch-footer.md](dispatch-footer.md)) to show which item a PR already
carries.

***3.*** **Ready**: `status: open`, every `deps` entry done, and the item's `files` overlap no active claim's `files` (the
section IV predicate). An item with no `files` is ready only if it also has no `deps` and is marked `kind: docs`
(a field item 4 adds with the first build); otherwise it is `unscoped` and listed apart, because "ready" without a write set
is a promise nobody checked.

***4.*** **Outputs.** `bin/ade-ready` prints the table; `--json` prints one object per item:

```
{"id": 121, "section": "carried", "title": "...", "state": "ready" | "blocked" | "claimed" | "unscoped",
 "blocked_by": [{"kind": "dep", "ref": "carried:119"}, {"kind": "files", "claim": "<claim id>", "owner": "<label>", "pair": ["a/*", "a/b.py"]}],
 "files": [...], "pr": 1267 | null}
```

Exit 0 whether or not anything is ready (it is a report), 2 on an unreadable fragment or registry (fail closed: it reads the
registry with `list_claims(strict=True)`, so an unreadable claim file stops the report instead of being read as "nothing
claimed"). A `--claim ID --worktree DIR` step is deliberately absent from the first build: an
agent starts the item through `ade-new-worktree --files ...`, which runs the same check under the lock, so there is one
authority and `ade-ready` cannot race it.

***5.*** **Why not beads**, concretely (section II.2 has the verdict): the queue fragments are already the issue store and are
reviewed like code; `ade_claims` is already the claim registry with expiry and owner rebinding that survives self-handoff;
a `bd` database would duplicate both, and its hook and daemon models are the two things this repository forbids. The one
thing we do not have today is the `ready` query, and that is one read-only script.

## VII. Order of work and what each step changes

| Step | Slice | Depends on | Changes |
|---|---|---|---|
| 1 | docs/queue.md split (`bin/ade-queue`, `docs/queue.d/`, CI check) | this document | `docs/queue.md` becomes generated; `changelog.d`-style add-a-file for new items |
| 2 | `bin/ade-hotfiles`; `files:`/`deps:` manifest, `ade_claims new --files`, `ade_claims check`, `set_state` files check, plan-time check; `ade-merge-ready merge-now` marks claims `merged` (files only); `ade-new-worktree` writes `branch` and `bin/ade-pr-open` writes `pr` into the manifest entry | step 1's front matter | claim schema (additive: `files`, `shared`, `manifest`, `slice`), the manifest file (`branch`, `pr`, `status`), `ade-new-worktree` (pre-check, cleanup on refusal), `bin/ade-pr-open`, `ade-merge-ready` (claim marking), `route_agent.py plan`, fan-out skill |
| 3 | measure again: conflicts per merged PR and `CONFLICTING` PRs, before and after steps 1-2 | steps 1-2 for a week | decides whether step 5 is worth building, and its caps |
| 4 | `bin/ade-ready` | steps 1-2 | a read-only command; nothing else |
| 5 | `bin/ade-rebase-worker` | step 3's numbers | a scheduled or lead-run script; the `verdict_stale`, `verdict_missing` and `verdict_block` classes (V.3.g) are added to `ade-merge-ready` in this step and do change what reaches `merge_now`, by design |
| 6 | merge queue pilot | repository on `frdminc`, public | `merge_group` triggers, marker gate under a queue |

***1.*** Each step is its own PR with its own adversary round and CI. Steps 2 and 4 touch live coordination (the claim
registry), so their builds follow AGENTS.md order 12: tests on a temporary `ADE_STATE_DIR`, never the live registry.

## VIII. Success measures, risks, open points

***1.*** **Measures, re-run weekly with one command** (`bin/ade-hotfiles` plus `gh pr list --json mergeStateStatus`): commits
per file for the top five (target: `docs/queue.md` and the AGENTS.md table out of the top five); open PRs in `CONFLICTING` at
any time (target: at most one for more than a day); PRs that needed a manual rebase per week.

***2.*** **Risks.**

***a.*** *Number collisions in the queue split.* Two PRs that each add "the next number" no longer collide in git (the
fragments have different names), so the duplicate surfaces as a failed `bin/ade-queue validate` on the second PR to be updated,
not as a conflict. `ade-queue new` picks the next number over the working tree and the fetched default branch, which narrows
the window and does not close it. This is stated in the build's PR.

***b.*** *Declared files are a promise, not a sandbox.* An agent can touch what it did not declare; the advisory
`slice_out_of_bounds` flag and the claim guard's existing seatbelt framing apply (`ade_claims.py` header: "a seatbelt, not a
sandbox").

***c.*** *Over-claiming.* A lead that declares `docs/**` blocks every other docs slice. The overlap report names the pair so the
glob is narrowed. The 72 h expiry bounds a forgotten claim only for claims that have one: a claim made with `--ttl 0`, one
written before 2026-11-06 and an enrolled coordination claim (`create_claim` clears `expires_at` for it) never expire. Their
recovery is the owner's or lead's `ade_claims.py release --id ID` (`ade-git-guard claim ls` lists them), which the `files` check
names in its refusal message.

***d.*** *Queue dependency typos.* `bin/ade-queue validate` checks the form of a `deps` ref, not that the item exists, because
an item leaves by deletion and its dependents must keep validating. A mistyped `carried:12` therefore reads as satisfied and
the dependent looks ready early. `bin/ade-ready` should warn on a ref to a Carried id that is absent from the current tree and
also absent from every earlier revision of `docs/queue.d/carried/` (a `git log` probe), which separates a typo from a
closed item.

***e.*** *The rebase worker's blind spot.* A rebase that merges cleanly can still be semantically wrong (the CodeCRDT 5-10%
figure in the coordination article). The re-review on the new head and the tests are the net; a queue would add a third.

***3.*** **For the operator, not decided here:** whether a rebase that needed no hand resolution may get a cheaper read-only
range-diff re-review instead of a full `adversary` round on the new head (section V.3.g keeps the full round, because the
cheaper one relaxes the AGENTS.md rule that a review of an earlier head is re-run on the new head).

***4.*** **Open points left for the builds** (each with a reversible default named in its PR): the exact `[parallel].additive`
seed list; the rebase caps (10 hunks, 200 lines are a first guess); whether `ade-ready` reads PRs by default or only on
`--prs`; whether `slice_out_of_bounds` should ever block.

## IX. Open questions for the build PRs

Found by adversary rounds on this document (rows 1 to 12: the fourth to seventh rounds, all Low; rows 13 to 16: the full-diff pass on head `5f2f97a4`; rows 17 to 21: CodeRabbit threads on that head, deferred with a reason) and deliberately deferred: this is a contract
for the builds, not their code, and each question is cheaper to settle where the code is. The PR named in the last column must
answer it in its own description.

| # | Question | Settled by |
|---|---|---|
| 1 | **Manifest id uniqueness.** (manifest, slice) is unique by convention only; an id reused later, or in another repository, or a re-run slice leaves several entries. The manifest checker should refuse an id already present in a manifest it did not create, and the lookup should name the repository. | item 2 PR |
| 2 | **Queue numbers reused after a deletion.** `ade-queue new` takes the maximum over the tree and the fetched default branch, so deleting the top Carried item lets its number come back and re-blocks a dependent that was satisfied. Number above the highest id ever used in the section (tree plus `git log` of `docs/queue.d/<section>/`). | item 1 PR (queue split) |
| 3 | **A dropped item reads as landed.** A fragment deleted with a "dropped" note, or moved to `stale/` or `closed/`, satisfies its dependents although the work did not land. Either accept it as a known weakness (it is listed with VIII.2.d) or have the reader check the last `status` in history. Also reconcile "an item leaves by deletion" with the live queue, where Done 0a is Carried 82 moved and renumbered. | settled by item 4 (#1556: `git log` probe warns on never-existed typos; dropped-vs-landed stays a documented limitation because section numbers repeat across `done/`/`closed/`) |
| 4 | **Origin proof order.** A claim whose stored origin equals the workspace's but whose readable on-disk origin differs is "same repository" by the branch guard and "proven different" by the proof rule. Order the tests: a stored or on-disk match is the same repository; proof of difference is needed only when neither matches. | settled by item 2a (#1653) |
| 5 | **Cleanup reverses a documented rule.** `ade-new-worktree` keeps a worktree whose claim fails (its docstring); section IV.5.b makes it remove one after a `FilesClaimed` refusal. Name the reversal, limit it to that case (a claim timeout keeps the worktree, since `new` may have written), and give the cleaned-up refusal its own exit code (exit 2 meaning "refused, nothing left"). | settled by item 2a (#1653) |
| 6 | **Item 148 wording.** Carried 148 placed `bin/ade-ready` after the re-measurement and the rebase worker; this document builds it after items 1 and 2. | settled here: 148 reworded in this PR |
| 7 | **Release command syntax.** The CLI form is `release --id ID`. | settled here: section VIII.2.c |
| 8 | **Which copy of a manifest.** A successor lead copies the manifest under its own agent id with `manifest` unchanged, so several copies share one id and a writer (`ade-new-worktree`, `ade-pr-open`) can update one and the reader find another. The reader should merge every copy with that id and repository; writers take a lock beside the file and replace it atomically (temp file plus rename). | item 2 PR |
| 9 | **A slice started outside `ade-new-worktree`.** A Paseo `--new-workspace worktree` records no claim with `manifest` and `slice`, so `bin/ade-pr-open` cannot find the entry to write `pr` into. Either require `ade-new-worktree` (or `ade_claims.py new --manifest --slice`) for every slice of a manifest, or accept the lead writing `pr` by hand; until then `bin/ade-ready` lists the entry as `unrecorded`. The manifest's `branch` field has no reader in this design: drop it or name one (display in `bin/ade-ready`). | item 2b PR (report settled by item 4 #1556: `bin/ade-ready` reports `unrecorded` and displays `branch` when present) |
| 10 | **Test list and step 2 list.** Added in IV.7 and the VII table by the fifth round's fix; the build PR confirms each test exists. | settled for item 2a (#1653); manifest/deps tests in item 2b PR |
| 11 | **Duplicate manifest copies and `ade-pr-open`.** After a self-handoff a lookup by (`manifest`, `slice`) finds the predecessor's copy and the successor's, so "exactly one entry" refuses every later PR. Count matches per file; write the entry in every copy with the same `manifest` id and repository when no copy holds a different `pr`; refuse only when two entries in one file match or the copies disagree. | item 2 PR |
| 12 | **Which claim `ade-pr-open` reads.** Claims expire after 72 h and a worktree can hold a later claim without `manifest`/`slice` (a re-claim, a rebase worker's). Read the newest claim on the worktree path that carries both fields, whatever its state or expiry; none found means write nothing and say so. | item 2 PR |
| 13 | **Generated and shared files fit neither `files` nor `shared`.** The generated `docs/queue.md` and the `AGENTS.md` doc table are not additive: two slices that both add a row or an item still conflict. Add a `generated` category, or use the changelog.d model (a lead regenerates); limit the additive seed to new files. | item 1 and 2 PRs |
| 14 | **`verdict_*` classes are too broad.** They require an exact `Verdict for head <sha>` line and would apply to every PR. Scope them to owner-pushed heads, amend `docs/code-review.md`, and reword "gates unchanged" to "no gate relaxed". | item 5 PR (rebase worker) |
| 15 | **`bgrun` path in V.3.e and the slice-worker text.** Use the full `~/.local/bin/bgrun`, with `bin/pytest ...` as the test command. | item 5 PR |
| 16 | **Measure the `AGENTS.md` table share.** Its share of the 26 commits is not measured: `bin/ade-hotfiles` needs a section mode, or the target is per file. | settled by item 2a (#1653: `bin/ade-hotfiles --section-file`) |
| 17 | **Dependencies checked before a slice starts.** If A's claim expires or is released before A's PR merges, a dependent B whose files do not overlap A's can be created from a base without A's API. Slice creation and launch refuse until each `deps` entry is done (IV.5.c), not only on overlap. | item 2 PR |
| 18 | **A `merged` claim with uncommitted work.** A worktree whose HEAD equals the merged PR head can still hold uncommitted edits. Keep the claim while the tree is dirty and say how the check is coordinated with the owner. | item 2 PR |
| 19 | **An old merged PR on a reused branch.** A branch reused after its PR merged can make a new claim at the old head read as merged. Require that the PR merged after the claim was created. | item 2 PR |
| 20 | **Ready predicate and `shared` paths.** Compare an item's `files` with both `files` and `shared` of every active claim, as IV.4.b does at creation. | settled by item 4 (#1556: `bin/ade-ready` checks `files` against active claims' `files` and `shared` via `ade_claims`) |
| 21 | **An unrelated historical claim.** A reused worktree path can pick up an earlier manifest claim. `ade-pr-open` records a slice only when a claim carrying both `manifest` and `slice` is live for the current worktree; otherwise it leaves the slice unrecorded. | item 2 PR |

## X. Sources

***1.*** Papers and posts, read 2026-12-06: the coordination article and its AgenticFlict (arXiv:2604.03551), CooperBench
(arXiv:2601.13295) and CodeCRDT (arXiv:2510.18893) citations (section I.3.a); GitHub's merge-queue page and `gh pr merge`
manual (section V.5); AgentVera on merge queues for agents; the beads and beads_rust READMEs (section I.3.c).

***2.*** In-repo: `bin/ade_claims.py` (claim schema, `create_claim`, expiry), `bin/ade-merge-ready` (classes, `merge-now`,
`stack-rebase`), `.github/workflows/test.yml` (triggers), `changelog.d/README.md` and `docs/code-review.md` rule 10 (the
fragment precedent), `docs/git-guard.md`, `docs/wait-kinds.md`, `skills/fan-out/SKILL.md`.
