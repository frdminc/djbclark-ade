---
name: session-handoff
description: "Read/write the out-of-tree Tier 1 session pointer file (SESSION_LOG.md) for any git-repo session, not just the ops-djbclark suite. Use at session start in any workspace, before handing off to another agent/session, and at session end. Triggers on: resume session, session log, tier 1, read the session log, update session log."
---

# Session Handoff — Tier 1 pointer file + chain-canonical log

Spec: `~/ops/site-private/docs/session-handoff-compaction-spec.md` (v0.4).
State root: `~/.local/state/handoffs/`. This root and everything under it is
project-agnostic — `<repo>`/`<task>` are just directory names, chosen per
the Project scope section below, not a fixed enum the tooling checks
against.

## Project scope

Two regimes, same mechanics either way — only how `<repo>`/`<task>` are
derived differs:

- **ops-djbclark suite** (cwd under `~/src/ops-worktrees/` or `~/ops/`):
  the existing convention, unchanged. `<task>` is the task-workspace dir
  name under `~/src/ops-worktrees/` (`main` for reference checkouts, `ops`
  for `~/ops` sessions); `<repo>` is the repo name (`stayturgid`,
  `site-djbclark`, `site-private`, `Shizuku`, `ops-djbclark`).
- **Any other git repository**: `<repo>` = the repo's toplevel directory
  basename (`git rev-parse --show-toplevel`, or `git remote get-url origin`
  parsed to the repo name if that's more stable across clones/forks);
  `<task>` = the current checkout's directory basename if it's one of
  several parallel worktrees/clones for that repo, else `main`. Derive
  once at session start and reuse — don't re-derive mid-session and risk
  a different `<task>` landing a second, orphaned pointer.

Two kinds of file live there:

- **Pointer**, one per touched location:
  `<repo>/<task>/SESSION_LOG.md`. Frontmatter-only:
  `redirect: chains/<chain-key>/SESSION_LOG.md`.
- **Canonical log**, one per chain: `chains/<chain-key>/SESSION_LOG.md`
  (`<chain-key>` = the first `chain` tag, slugified). Holds Current
  State, Recent History, and a `workspaces` list — one entry per location
  the session touched, each with its own `repo`/`task`/`dir`/`branch`/
  `head_sha`/`dirty`. This is what a session that works both a worktree
  task and `~/ops` at once uses instead of two independent files.

A pointer with **no** `redirect` key is a pre-v0.4 legacy full log — read
it as already-canonical; it migrates itself the next time that workspace
is included in a real write.

## Ownership

One writer per chain — the session that owns it, even when the chain
spans multiple workspace directories. Sub-agents NEVER write Tier 1 or
Tier 2 — they return completion reports; the owner writes. Any agent may
read.

## Reader protocol (session start, or when handed a Tier 1 path)

0. If cwd doesn't resolve to a `<repo>/<task>` pointer path (e.g. running
   in the bare home directory) and no explicit path was given: **don't
   just refuse.** Run the chain discovery fallback below, then continue
   at step 2 using whichever chain you land on.
1. Read the pointer at `<repo>/<task>/SESSION_LOG.md` if present.
2. Resolve the freshest canonical log via `session_log.py read` (step 3 below),
   following `redirect` and any authenticated fresher maintained in-repo mirror
   (`<repo>/agents/state/handoffs/<chain-key>/SESSION_LOG.md`). That selected
   canonical file's `workspaces` list is the full picture, not just the
   workspace you started from. Also glob `precompact-*.md` in the *pointer's*
   directory (sidecars land next to the pointer, not the canonical file) —
   sidecars newer than the canonical `updated_at` are unplanned-compaction
   checkpoints that supersede the log's recency.
   **Then run the Owner check (below)** on the **selected** `canonical_path`
   (if a fresher `repo_mirror` superseded `state_root`, the Owner check MUST
   run against the mirror's `session_id`, never the stale `state_root` copy).
   It gates the first write or resume, not reading.
3. Staleness & repo-mirror freshness check (#1183): for every workspace
   listed, compare `head_sha` to actual `git rev-parse HEAD` in its `dir`,
   AND check `updated_at` age (`age_stale`, exact float comparison against
   `--max-age-days`, default `7` days; timestamps >1h in the future are
   rejected as invalid/stale) and whether an authenticated maintained in-repo
   mirror (`<repo>/agents/state/handoffs/<chain-key>/SESSION_LOG.md`) is newer
   than the out-of-tree `~/.local/state/handoffs/` copy (nothing
   auto-refreshes `~/.local/state/handoffs/` from remote hosts). Only regular,
   non-symlink, git-tracked, clean mirror files in owned workspaces whose
   `origin` remote is host-anchored to an explicit trusted `(host, owner)`
   pair (`github.com/{djbclark,frdminc}`, `forgejo.mit.edu/djbclark`,
   `https`/`ssh`/SCP only; extensible via `--trusted-mirror-owner` or
   `ADE_TRUSTED_MIRROR_OWNERS` as `host/owner` or bare GitHub `owner`) on a
   non-detached branch whose `branch.<b>.merge` starts with `refs/heads/`,
   whose `remote.origin.fetch` refspecs all source from `refs/heads/`, whose
   `branch.<b>.{remote,pushRemote}` and `remote.pushDefault` resolve to a
   trusted remote, and whose on-disk file hash, `HEAD:<rel>`, and verified
   `refs/remotes/origin/*` upstream (`@{upstream}:<rel>`) all match identically
   are preferred; unverified or fork-PR checkouts fall back to `state_root`
   with a warning.
   Any git-head drift or `age_stale: true` demotes the file from briefing
   to lead — verify its claims against the repo before trusting them.
   The helper does all of this mechanically and prefers a fresher
   authenticated repo mirror automatically — it is
   `claude/hooks/handoff-tools/session_log.py` in this skill's own repo.
   Run it from the source checkout through `uv` so clean seats can use it
   without a hook installation or local PyYAML environment. Substitute the
   absolute checkout path if it lives outside `~/src/djbclark-ade`.
   `--no-config` keeps a checkout-local `uv.toml` from choosing the PyYAML source
   (`--no-project` alone does not stop configuration discovery).
   The `read` command needs both `--state-root` and `--dir`.

       uv run --no-config --no-project --with pyyaml python \
         ~/src/djbclark-ade/claude/hooks/handoff-tools/session_log.py read \
         --state-root ~/.local/state/handoffs \
         --dir ~/.local/state/handoffs/<repo>/<task> \
         [--repo-dir <repo-checkout>]

   A chain found through the discovery fallback (or on a fresh client seat with
   no local `<repo>/<task>` pointer yet) has no pointer directory: use
   `discover --repo-dir <repo>` or give
   `--dir ~/.local/state/handoffs/chains/<chain-key> [--repo-dir <repo>]`
   instead. It prints `stale: true` per workspace alongside `actual_head`, plus
   `chain_key`, `source` (`state_root` or `repo_mirror`), `canonical_path`,
   `age_days`, `age_stale`, `mirror_newer`, and `warnings` so every verdict is
   a field to read, not a sentence to interpret. Cite `source` and
   `canonical_path` in your resume plan (treat any `repo_mirror` copy as
   **read-only** for client seats — never hand-edit it). Pass `--strict-fresh`
   if a caller must fail closed (exit `3`) on an `age_stale` log, or
   `--no-repo-mirror` to inspect `state_root` alone.
4. **Check the memory layers the log cannot see** (added 2026-08-23). A
   `SESSION_LOG.md` only knows what *its own* session wrote. Decisions
   made in other sessions, or after that log was last touched, live
   elsewhere — so before stating a plan, spend one call on each that
   applies:

   - **This repo's curated docs.** `docs/queue.md` in `djbclark-ade`
     carries accepted-but-unstarted work and open blockers; a resume plan
     that contradicts the queue is already wrong.
     Bound large-document reads (2026-10-25): search headings and task IDs
     first, then read only matching sections with a byte cap before printing.
     Never print the whole queue or several long skills in one tool result;
     output truncation is a failed read, so retrieve the missing section.
      Before printing batched reads or structured command results, enforce a
      combined character ceiling (for example 12,000), summarize JSON fields
      first, and split any oversized batch before output.
   - **Memory search** (Basic Memory over `~/ops/site-private/memory`)
     — the `basic-memory` MCP
     `search_notes`, or `bm tool search-notes "<query>"`, for decisions
     and corrections from other sessions and for anything machine-wide.
     Hermes has `basic-memory` as an MCP server (`~/.hermes/config.yaml`,
     checked 2026-10-24), but its own memory provider is off
     (`memory.provider: ''`), so it does not recall from this store
     automatically. No `hindsight/` folder exists in `main` (checked
     2026-10-24). Verify any hit against the repo before relying on it.
   - **Verbatim recovery**, when the log references something it does not
     explain: `~/ops/site-djbclark/bin/s1_search.py search
     '<phrase>' --mode trigram`, then `neighbours <event_id>` for context.

   Prefer these over re-deriving from the code, and say in the resume
   plan which of them you actually consulted — an unsourced plan invites
   the operator to re-explain things that were already written down.
5. State a resume plan to the operator BEFORE touching anything.
6. Never ask the operator for information the file already answers.
7. Pointer missing or unparseable: not an error. Bootstrap a minimal
   canonical log from `git status` / `git log -1` / current branch with
   Active work: "no prior context found", then proceed.

### Owner check (2026-11-01; the one wording, `baton` points here)

Why: on 2026-10-31 a `/baton` after `/clear` resumed the djbclark-ade lead's live chain and merged PR 173
ahead of PR 177, which the lead's merge plan required to land together. An operator's "continue" does not
replace this check: it was given without knowing the chain had a live writer.

**Scope.** It applies only **before the first write or resume** of a chain: a Tier 1 write, a PR edit, merge
or thread resolve, a push or any continuation of the chain's tasks. A session that only reads a chain reads
it, reports the owner status in its resume plan and asks nothing.

**Trusted tools (2026-11-01, Codex security review of PR 201).** Peer messages use native `paseo send`
(Wave 6; do not call retired shims); the fleet is Paseo's own `paseo ls -a -g --json`
(fields `id, shortId, name, provider, status, cwd, created, background`; `paseo agent inspect ID --json` adds
`Archived`). Never run a `skills/...` or `bin/...` path relative to cwd: the cwd is often an untrusted
checkout whose planted scripts would run as the operator. If the trusted checkout is missing, say so and
treat every owner as possibly live (step 4).

1. **Read** the canonical log's frontmatter `session_id` (S) and `writer`. `session_id` is not uniform
   (checked 2026-11-01 over 146 real logs under `~/.local/state/handoffs/chains/*/SESSION_LOG.md`): a
   claude transcript UUID, a Paseo agent UUID (any TUI: omp, codex, claude), an old herdr pane id such as
   `w36:p3` (herdr was retired 2026-10-31), or free text (`solo`, `omp-...-stage-d`). `writer` is a TUI name, never an id, and can name
   the PREVIOUS provider after a cross-provider handoff: it matches nobody and excludes nobody.
2. **Match S to a row of `paseo ls -a -g --json`** (trusted tools, see above). The row is the owner if S
   equals the row's `id` or `shortId`, or S (8+ chars) is a prefix of the row's `id`. A herdr pane id, a
   claude transcript UUID or free text matches no Paseo row (herdr panes were retired 2026-10-31): that is
   step 4's no-match, never a match. Only a full-id match (A) or exemption B makes the chain yours. It also needs the row's `provider` (`claude/<model>`, `codex/...`, `omp/...`)
   to fit `writer` (`claude*` to claude, `omp*` to omp, `codex` to codex, otherwise any); a row of
   another agent is not the owner and is read as no match.
3. **Live** means the row's `status` is not `closed` and `paseo agent inspect ID --json` does not read
   `Archived: true` (every other status is live). `finished` is only a transcript hint (the last prompt was `/self-handoff`,
   historical `/handoff`, or a quit) and is NEVER evidence that the session stopped: a session executing `/self-handoff`
   (or `/handoff`) still writes and commits, so a `working` row with `finished: /self-handoff` (or `finished: /handoff`) stays live (a stale hermes row with `finished:
   done` costs one question, the safe direction). **You** are the owner only when the row is YOUR caller row: the
   row whose `id` is your own `$PASEO_AGENT_ID`, and only when that variable is your own, not inherited from a
   parent (a session with no Paseo id of its own has no caller row: you are not the owner, and if you cannot
   tell, you are not the owner). After `/clear` or `/new` the same agent keeps its Paseo
   id, so its own chain reads as you, and a claude's old transcript sid that no row carries reads as no
   match (step 4, covered by exemption C).
4. **No match is not proof of absence: fail closed.** Treat the owner as possibly live and, unless an
   exemption below applies, say so in the resume plan and **ask the operator before the first write**.
   To make that question concrete, list live rows other than you whose `cwd` (compare by `realpath`: a
   symlinked cwd such as `~/s/...` names the same directory) equals, is under or contains a
   `workspaces[].dir` of the log, of ANY agent kind. Do not filter by `writer`: after a cross-provider
   successor (claude to omp, real in `standalone-03ad`, `net-watch-ops`, `go-followups-20261025`)
   the log still names the archived predecessor's provider until the successor's next checkpoint, so the
   live successor would be excluded. `writer` only orders the list (same provider first). Name them in the
   question. Never proceed on a silent "no owner found".
5. **A live owner other than you:** send ONE question to it (what may you resume, what overlaps) with
   `paseo send --json --no-wait <row id> --prompt '… Please reply: ack <your id>'` (from a Paseo agent exit 5,
   accepted, is the normal result and is proven only by the owner's `ack <your id>`; exit 2 is not sent) and ask the operator too; take no write action until the owner answers or
   the operator, told the owner is live, decides. Unanswered is not consent.

**Exemptions (resume without asking; state which one in the resume plan):**

- **A. S identifies you** (step 3: S matches YOUR caller row, resolved as step 3 says, or equals your own, non-inherited `$PASEO_AGENT_ID`): the chain is yours.
- **B. You are the named successor** (re-based 2026-11-07: the `self-slash` log that recorded each handover was
  removed with `self-slash` on 2026-11-06, so nothing machine-written names a successor any more). B holds only when ALL
  of these are true:
  1. **The handoff names the handover.** The log's `latest_handoff` is not `none`, names an existing file under any
     `workspaces[].dir` of the log (real handoffs go to the workspace repo's `docs/handoffs/`) or under
     `~/ops/site-private-djbclark/` (compare directories by `realpath`), and that document says its Step 9 started a
     successor and names the predecessor's id, which is S (or the `id`/`shortId` of the step 2 row).
  2. **You were started for it.** Your agent is top-level (`paseo agent inspect "$PASEO_AGENT_ID" --json` reads
     `ParentAgentId` null), was created after the handoff file was written, and your own first prompt (`paseo logs
     "$PASEO_AGENT_ID"`) is `/baton` naming THIS chain's `SESSION_LOG.md`.
  3. **The owner has stopped.** The owner's row reads `idle` (it ended its turn after starting you) or archived; a
     `running` owner may still be writing and goes through the ask.
  4. **No third party.** Step 4's candidate list (live rows other than you and the owner, by realpath `cwd` within a
     `workspaces[].dir`, of any agent kind) is empty; a live candidate still goes through the ask.

  The title is NOT evidence, and a first prompt alone is not either: an operator-typed or relayed `/baton PATH` naming
  the chain proves only that the operator named it (exemption C). Once you have answered, archive the predecessor
  (`paseo agent archive <S>`, never `--force`) and tell its siblings your id (`self-handoff` Step 9).
- **C. Your own chain after `/clear`, no live other owner:** the operator named the chain (`/baton PATH`, `--dir
  .../chains/<key>`) and its `workspaces[].dir` includes your cwd, which is only naming; or the same agent cleared its
  own context (`/clear` keeps the Paseo id, so S matches your caller row and A applies). C waives the no-match question
  of step 4 (a claude's old transcript sid matches no row after `/clear`); it never overrides a step 2 match to a live
  row that is not you, and never applies while step 4 lists a live candidate other than you (a stale or free-text S can
  hide a live owner working in the same workspace): that case asks.

**Reconciling with `baton`'s "Which chain".** A pointer resolved only by directory whose owner is another
live session is not yours: say so and look further, no question. A chain that is otherwise yours (your own after
`/clear`, operator-named) but whose log a live other session also owns is asked about, per
steps 4 and 5 above, before the first write or resume.

### Chain discovery fallback (cwd doesn't resolve to a workspace)

The chain-canonical layout (v0.4) makes this cheap, **but do not run raw
`ls ~/.local/state/handoffs/chains/`**: historical chains accumulate there
(most are weeks or months stale and never auto-pruned). Use the helper's
freshness-filtered `discover` subcommand instead (#1183):

1. Run:

       uv run --no-config --no-project --with pyyaml python \
         ~/src/djbclark-ade/claude/hooks/handoff-tools/session_log.py discover \
         --state-root ~/.local/state/handoffs [--max-age-days 7] [--repo-dir <repo>]

   By default this returns only fresh chains (`<= 7` days old, newest first),
   auto-resolving any fresher maintained in-repo mirror
   (`<repo>/agents/state/handoffs/<chain-key>/SESSION_LOG.md`), alongside
   `stale_count` and age `buckets`. Pass `--include-stale` only when
   explicitly searching archived/historical chains.
2. Inspect each returned chain's `chain_key`, `source`, `updated_at`,
   `age_days`, `workspaces`, and `active_work`.
3. **Exactly one fresh chain exists:** don't make the operator name a path —
   state the resume plan from that chain directly (reader protocol steps
   2–5), citing its `source` and `canonical_path`, same as if its pointer
   had been handed to you explicitly.
4. **Multiple fresh chains:** list them briefly (`chain_key`, `updated_at`,
   `source`, `active_work`) and ask the operator which one — this is
   information the state directory doesn't answer, so asking here doesn't
   violate rule 5.
5. **No fresh chains exist:** say so (noting `stale_count` if older chains
   exist) and don't fabricate a workspace to resume.

## Writer protocol (before handoff, at session end, after major state changes)

Use the helper — it owns caps, sidecar folding, atomicity, git anchoring,
and pointer bookkeeping so you don't have to get them right by hand:

    uv run --no-config --no-project --with pyyaml python \
      ~/src/djbclark-ade/claude/hooks/handoff-tools/session_log.py write \
      --state-root ~/.local/state/handoffs

with the JSON payload on stdin (`session_id`, `writer`, `chain`,
`latest_handoff`, `active_work`, `blockers`, `next_steps`,
`history_bullets` — max 3; `active_work` is one string; `blockers`, `next_steps` and `history_bullets` are JSON lists of strings, never a bare string; and `workspaces`: a list of
`{"repo": ..., "task": ..., "dir": <absolute path>}`, one entry per
location this session is touching — list every location still active,
since `workspaces` is replaced wholesale each write same as Current
State). List **both** locations in the same write when a session is
working a worktree task and `~/ops` concurrently — that's the whole point
of v0.4, one call updates the canonical log and every pointer at once.
**List a repo as owned only if this chain owns it.** Each owned workspace's
pointer is rewritten to redirect to *your* chain, so listing a repo you merely
touched (a harness fix in `djbclark-ade`, a one-line config commit in `~/ops`)
steals that repo's pointer from the chain that owns it, and the next `/baton`
there resumes the wrong work (2026-10-12: a Plektra session hijacked
`djbclark-ade/main`). Before listing a repo, read its pointer: if it redirects
to another live chain, list it as a **side workspace** instead, by adding
`"side": true` to its entry (since 2026-10-13). A side workspace keeps its git
anchor in your log but gets no pointer, keeps the owner's sidecars, and its
head moving does not make your log stale. A chain whose repos are all owned by
other chains lists them all as side; its log is then found through
`ls ~/.local/state/handoffs/chains/` (the discovery fallback) and read with
`read --state-root ~/.local/state/handoffs --dir ~/.local/state/handoffs/chains/<chain-key>`.

`read`/`fold` take `--state-root` and `--dir <pointer-directory>`; `read`
returns the staleness verdict pre-computed per workspace. Only edit files
by hand if the helper is broken, and then follow the same rules it
enforces (replace Current State and `workspaces` wholesale; 10-entry/
30-day/3-bullet caps; temp-file + rename; sidecars fold into the
canonical file, never the pointer).

Composition rule regardless of path: every Next-steps item must be a
path, a runnable command, or an ID resolvable from cold start. Never
"as discussed above"; never a bare reference to tool-backed state (task
lists, memory) without the exact tool call that retrieves it.

## File format

Canonical log (`chains/<chain-key>/SESSION_LOG.md`):

    ---
    schema_version: 2
    updated_at: 2026-08-04T14:22:17-0400
    session_id: <Paseo agent id, or session uuid, or "solo">
    writer: claude-code
    chain: [<bead/epic ids or standalone-hex>]
    latest_handoff: <site-private-relative path, or "none">
    workspaces:
      - repo: <repo name>
        task: <task dir name>
        dir: <absolute path>
        branch: <branch>
        head_sha: <full sha>
        dirty: true|false
      - repo: <repo name>
        task: ops
        dir: <absolute path>
        branch: master
        head_sha: <full sha>
        dirty: false
    ---

    ## Current State
    - Active work: <bead ID + description, or free text>
    - Blockers: <list or "None"; include each sub-agent `BLOCKED: <question>` line
      and each dispatched slice with no report, from `paseo ls` + report / `.done` artifacts>
    - Next steps: <bullets per the Writer protocol's Composition rule>

    ## Recent History
    ### 2026-08-04T14:22:17-0400 — claude-code
    - <max 3 bullets>

Pointer (`<repo>/<task>/SESSION_LOG.md`):

    ---
    schema_version: 2
    updated_at: 2026-08-04T14:22:17-0400
    chain: [<bead/epic ids or standalone-hex>]
    redirect: chains/<chain-key>/SESSION_LOG.md
    ---

    This is a pointer file — the durable log lives at the path in
    `redirect` above.

## Guards

- **Writing** requires a real git repo to anchor to — `session_log.py
  write` needs actual `head_sha`/`branch`/`dirty` state per workspace, not
  a bare directory. The ops-djbclark suite (`~/src/ops-worktrees/`,
  `~/ops/`) is the well-worn case; any other git repo works the same way
  per the Project scope section above. A directory that isn't a git repo
  at all: the writer protocol does not apply there.
- **Reading/resuming** does NOT require being inside a workspace — cwd
  outside any resolvable repo (e.g. the bare home directory) triggers the
  chain discovery fallback above, not a refusal.
- Deep recovery (12-item mining, chain docs) is the separate `self-handoff`
  skill (Tier 2). This skill is the cheap pointer only.
