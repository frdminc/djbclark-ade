# Workspace and tab naming (Paseo)

Trimmed 2026-11-06 (slim-down E4, ruling 12) from `skills/autorename/workspace-layout.md`. The herdr workspace/tab/pane layout pass
(`-t`/`-p` labels, `/autorename all`, `herdr_place.py`, configured workspaces, sleeper cycling) is gone; `git log -- skills/autorename/workspace-layout.md`
has it. Paseo is the only harness.

Operator hierarchy (2026-11-07, three levels spelled out 2026-11-13): a **project** groups one repo or a deliberately
named repo set (`djbclark-ade`); a **window** is a Paseo "workspace" (`wks_…` in `paseo workspace ls --json`:
`workspaceId`, `project`, `cwd`, …), e.g. "LEAD djbclark-ade (Wave 7)"; a **tab** is one Paseo agent in a window, e.g.
"LEAD djbclark-ade Wave 7". Git worktree isolation and one writer per claimed checkout stay mandatory (AGENTS.md order 9);
a window is a sidebar grouping, not a git worktree, so a worker's claimed worktree is named in its brief, and its tab name may
carry it as a hint (`[wt: …]`, below), not by its window.

## Naming

1. **One window per genuine new isolated writing task, and at most three windows ("boxes") per lead and repo: LEAD, WORKER,
   OTHER** (next section) — create one with `paseo workspace create` or `paseo run --new-workspace …`, not per advisor, review
   round, report folder, slice or worker launch.
2. **Reuse the window** for implementer, reviewer, and advisor tabs
   (`paseo run --workspace wks_…`, with `PASEO_WORKSPACE_ID` validated against `paseo workspace ls` when needed).
3. **Agent titles** stay short and identifiable; `paseo agent update ID --name "…"` (after launch; `paseo run --title T` also works, with the caps below).
4. **Closing a tab** you mean to end: archive that agent (`paseo agent archive ID`). Archiving an agent keeps its
   window, so end a WORKER or OTHER window with `paseo workspace archive` (below).

The worker launcher applies the tab topic limit below when it generates a title.

## Shared title policy (operator ruling, 2026-12-08; lead tab & pin ruling, 2026-12-21)

This same policy governs automatic renamers (`ade-window-name`, `ade_ws_autoname.py`, `ade-tidy`, `ade-self-session`,
and `ade-lead-of`), worker-launch titles, and an agent choosing its own tab or window title. Keep the required
LEAD/WORKER/OTHER structure; put the task's most distinctive subject or entity first in the available task-title text
(for example, `Hermes move`, not `Move to Hermes`). Aim for the first ~18 tab characters and ~21 window characters to
identify the work. Rank common dictionary words below specific names and nouns. Omit articles and fillers (`the`, `a`,
`an`, `to`, `for`, `of`) unless the whole title already fits within the visible prefix budget. Use familiar
abbreviations, clear symbols, and immediately unambiguous emoji (`PR`, `CI`, `Auth`, `WS`, `→`, `&`, `🔒`, `🐛`, `📦`,
`🚀`) when they add more useful signal. These are human UI labels only; structured ADE labels and records remain
authoritative.

- **Lead tabs always start with `LEAD`:** A lead's Paseo agent name (its tab title) MUST always start with the
  standalone uppercase word `LEAD`, for example `LEAD djbclark-ade (<short current work>)` or `LEAD djbclark-ade`
  (`bin/ade_ws_names.py` `lead_tab_name` / `has_lead_prefix`, enforced by `bin/ade-self-session`, `bin/ade-lead-of`,
  and reported/fixed with `--apply` by `bin/ade-tidy`). **Workers must never get the `LEAD` prefix** — worker tabs stay
  `worker <topic> [wt: <worktree>]` (and `other <topic>` in OTHER boxes), even for interactive workers placed in a
  `LEAD` window. Standing watchers keep `WATCH all (<function>)`.
- **Pin `LEAD` windows to the top:** Every active Paseo window whose display name contains the standalone word `LEAD`
  (`has_lead_word`) is pinned to the top of the Paseo sidebar (`paseo workspace pin`, `pinnedAt` set) via
  `plugins/ade-window-name` (`bin/ade_ws_autoname.py`), `bin/ade-worker-run rename-lead`, `bin/ade-tidy`, and
  `bin/ade-pin-workspaces sync-lead` (run on the 15-minute `bin/ade-pin-sweep` schedule). When `LEAD` leaves a
  tracked window's name, `sync-lead` / `ade-tidy --apply` unpins it (recorded in
  `~/.local/state/djbclark-ade/lead-pins.json` so `WATCH all` and manually pinned non-LEAD windows are never unpinned,
  and `ade-pin-workspaces pin` does not re-pin a window after `LEAD` leaves its name).

## Display names are UI labels only, never metadata (operator ruling, 2026-11-25)

Operator, 2026-11-25 (verbatim): "In general, we need to do a better job keeping workspace, window and tab names up to date with beginnings ("LEAD djbclark-ade") that are understandable by humans. We should never use the names as a resource for metadata exchange between agents as a human may rename them."

1. **Human-facing UI labels only:** Workspace, window, and tab titles exist so a human scanning the Paseo sidebar can immediately tell what each item is (`LEAD <repo>`, `WORKERS <repo>`, `OTHER <repo>`, concise worker tabs such as `worker <topic> [wt: <worktree>]`, and `RETIRED <old> (-> <successor>)` as a visual cue). Keep their beginnings clear, accurate, and up to date.
2. **Never authoritative machine metadata:** Agents and ADE tools MUST NEVER parse a workspace, window, or tab display name as authoritative metadata or as an inter-agent exchange channel, because a human may rename any workspace, window, or tab at any time (e.g. `"Daniel debugging Venice"`, `"My custom tab"`). Structured metadata (`ade.*` labels, `<lead>.windows.json` `entries`, `handoff-*.json`) governs ownership, box classification, and retirement; renaming a LEAD, WORKER, or OTHER window or tab does not break tools operating on structurally recorded windows/tabs (`ade-worker-run`, `ade-tidy`, `ade_self_session.py`, `ade_ws_autoname.py`, `ade-archive-retired`, `ade-pin-interactive`, `ade-pin-workspaces`). Destructive actions (`ade-archive-retired`, `ade-worker-run archive-window`) fail closed when structured proof is absent or ambiguous (for example, an ordinary idle tab titled `RETIRED …` without positive `ade.retired=1` or a completed handoff record is never archived, and an unproven legacy window without structured box evidence returns `unknown`).
3. **Sole authoritative metadata sources:**
   - **Structured Paseo agent labels & fields:** `ade.lead`, `ade.role`, `ade.chain`, `ade.placement`, `ade.box`, `ade.repo`, `ade.retired`, `ade.retired_to`, `ade.internal`, `slice`, `baton-writer`, `paseo.parent-agent-id`, `workspaceId`, `parentAgentId`, `archived`, `archivedAt`, `background`, `internal`. (Note: worker ownership markers — `ade.lead`, `slice`, `parentAgentId` — take precedence over placement hints like `ade.box=LEAD` / `ade.placement=main` so interactive workers placed in a LEAD window are never mistaken for lead identity.)
   - **Durable state records:** `$ADE_WORKER_RUN_STATE/<lead>.windows.json` (which stores both the backward-compatible `"windows"` list and strictly validated per-window `"entries"` with `windowId`, `box`, `repo`, `lead`, `cwd`, `work`; mutators fail closed on malformed or symlinked/non-regular registry files), `self-session/handoff-<predecessor>.json` (`status: "archived"` + `retired`), and `$LW_STATE_DIR/watcher.json`.
   - **Git / `cwd` inspection:** `ade_ws_names.repo_of(cwd)`, `primary_checkout_of(cwd)`, `linked_worktree(cwd)`.
   - Legacy window parsers read historical display formats during migration.

## Window and tab names

| Window title | Contents | Structured box |
|---|---|---|
| `LEAD <repo>` | The lead and human-interactive children | `LEAD` |
| `WORKERS <repo>` | Non-interactive workers, reviewers and advisors | `WORKER` |
| `OTHER <repo>` | Probes, side tasks and operator-started agents connected to a lead | `OTHER` |
| `WATCH all` | One watcher or controller session in a fresh, pinned home workspace | Watcher role |

Use `ade-worker-run --lead <id> --slice <name> --placement lead -- …` (or
`--interactive`) to place an interactive child in its lead's workspace.
The launcher finds that workspace from the lead's agent record and sets
`ade.placement=main` and `ade.box=LEAD`. To standardize your own lead
workspace's title, use `ade-worker-run rename-lead --lead <id> [--repo <repo>]`.
Use `--placement other` (or `--other`) for the OTHER box. A worker tab uses
`worker <topic>` and an OTHER tab uses `other <topic>`. A worker writing in
a worktree can add `[wt: <worktree basename>]`. Use 2–4 words and at most
20 characters for the topic, with the noun and target first. The launcher
adds the role prefix, trims common request openers such as “Fix the” and
“Help me”, and skips trivial topics such as “hi”, “hello” and “/steps”.

`<repo>` comes from an explicit repo label or option, or the primary
checkout's name. A linked worktree still uses its primary repo name.
Historical `LEAD <repo> (<work>)`, `WORKER <repo> (<work>)`, `OTHER <repo> (<work>)`,
`MAIN`, `WORKERS` and `USER` formats remain readable for display migration.
A launch may use `--window-middle` to store work metadata and disambiguate
older boxes. Repo titles contain only the box name and repo.

Launch a watcher with a short function name in its tab title. The following
command uses Paseo's native fresh-workspace path.

```sh
paseo run --new-workspace local --cwd "$HOME" --label ade.role=watch-all \
  --title "WATCH all (load)" "<watcher brief>"
```

With the naming plugin enabled, the launch guard checks the watcher starts
in an empty home workspace. The first-agent hook applies `WATCH all` and
pins the workspace. A home workspace with an ordinary repo agent receives
no LEAD name. Keep repo leads in their repo directories and keep global
watcher and controller processes at home so they do not hold a binding
under a repo during `lsof +D` checks.

The naming hook preserves a user-locked title and any nonblank custom
title, including one that happens to match the tab. Workspace and tab
titles can be read for display. Repo lead lookup uses structured labels,
registry records, cwd and authoritative lead records. Pinning uses
structured WORKER registry entries and daemon background and archive
state. A live window titled `WORKER notes` without a WORKER registry entry
is eligible for pinning, as is `WATCH all`.

## Worker placement: three boxes per lead and repo

A lead and repo have **at most three windows**, LEAD, WORKERS and OTHER, and every agent goes in the box that fits it; tabs, not
windows, carry the slice, and a tab may mention its worktree. Never one window per launch, slice or `--window-middle`:

1. **Finding the box:** by **ownership evidence, never by name**: with the lead id out of the name, **a name never confers
   ownership**. Evidence: the lead's window record (`$ADE_WORKER_RUN_STATE/<lead id>.windows.json`, written when the helper mints,
   migrates or adopts a window; all finds and archives run under one global lock), a live agent labelled `ade.lead=<lead id>` in it, or
   the lead id in a legacy name. A launch uses the lead's one WORKER box of the repo **whatever the slice and whatever
   `--window-middle` says**. A matched window registered to **another** lead, or holding any agent (closed included) labelled for another
   lead, is refused, as are several owned boxes of the repo when `--window-middle` (a picker, below) does not name one. A name match
   with no evidence either way may be adopted by a launch only when no agent in it (any status) is unlabelled for this lead, and is
   recorded only after that launch succeeded; it is **never archived** before that. A window made by hand is unrecorded, so a lead
   that wants it archivable by the helper launches into it first while it is empty. A legacy or 2026-11-13-kind window is renamed
   to the current form after its ownership is recorded. Separate leads can have the same window title. A box of **another repo** is not this launch's
   (the repo is the name's, else a legacy window's cwd's; one whose repo cannot be read still counts, and with no repo known every
   owned box counts): a launch for a repo the lead has no box for opens that repo's box, named and placed from that repo.
   `--window-middle` stores a work description with a new box and picks among
   multiple owned boxes for the repo. It never opens a second box. With
   several owned boxes, `--repo` (or the repository of `--cwd`) can narrow
   the choice. `archive-window` only narrows by an explicitly supplied repo.
   A launch into an inherited box registers it under the successor.
2. **Successors reuse the chain's box** (2026-11-14): a successor lead of a completed self-handoff
   (`bin/ade_lead_succession.py`, [self-session.md](self-session.md) C0a) finds the box its predecessors made by the same
   evidence (their window records, their `ade.lead=<predecessor>` workers, their legacy-named windows) and launches into it; it
   does not open its own box beside it. A window registered to a genuinely different live lead is still refused.
   **Acknowledged, not yet archived (hf-38c, 2026-11-15):** a predecessor whose fresh `acknowledged` (or wait-only `archive-unknown`)
   handoff record names THIS lead as successor (`ade_lead_succession.acknowledged_predecessors`, which applies `_ack_is_fresh`: under
   an hour, no failure but a wait) is adopted the same way (its window records, `ade.lead=<predecessor>` labels and completed chain),
   but only when it is no longer acting: `paseo agent inspect <predecessor> --json` reads `Archived: true`, or `Archived: false`
   with `Status` `idle` or `closed` and `PendingPermissions` `[]` (as `finish`'s own idle test). One reading per launch; the single `idle` sample is not the stable idle `finish` waits for (accepted gap). A `running` (or any other) status, a failed or unparsable inspect, an answer for another id,
   a stale record or one naming another agent keeps the refusal, and the message names the predecessor and the reason. `archive-window --lead <successor>` follows the same adoption: it finds, owns and archives that box (an idle
   predecessor's workers go with it under `--idle-handled`; running ones block) and removes it from the predecessor's record. The send
   redirect ([archived-send-guard.md](archived-send-guard.md)) is unchanged. If the record then goes stale before `finish` ends, the
   adopted box sits in both registries and both leads are refused it: fix by hand: remove the box from the `<id>.windows.json` (worker-run state dir) of the lead that is NOT current,
   the predecessor's if the handoff will still finish, the successor's if it was abandoned.
3. **Why boxes:** a top-level `paseo run` with the agent environment stripped (`skills/fan-out` section 3) creates a new
   "master" window per launch, because its cwd is the repo's `master` checkout; 11 piled up on 2026-11-13, and archiving an
   agent does not remove its window. The per-work-text window of 2026-11-13 made it worse (tendcf 9, djbclark-ade about 15 by
   2026-11-14), hence the ruling above.
4. **Length:** keep a window or tab name under about 100 characters (`NAME_LIMIT` in `bin/ade_ws_names.py`; the build refuses
   a longer window name, the tab name `worker <slice>` is checked too, and the ` [wt: …]` hint is shortened to fit,
   never refused). Measured limits, Paseo 0.16.0-beta.2,
   2026-11-13: `paseo workspace rename`
   and `paseo agent update --name` read back unchanged at 60, 100, 200 and 400 characters (no server cap seen); the
   source (read at v0.13.0+29) caps an explicit `paseo run --title` at 200 (`packages/protocol/src/agent-title-limits.ts`)
   and an agent-tool (MCP) `create_agent` title at 60 (`packages/server/src/server/agent/tools/paseo-tools.ts:1177`); the
   sidebar shows only the first words. Name tabs after launch with `paseo agent update`, not `--title`, so the 60/200
   launch caps never bite.
5. **Mechanics: `bin/ade-worker-run`** (2026-11-13, boxes 2026-11-14; recipe in `skills/fan-out` section 3). `ade-worker-run --lead <lead id>
   --slice <name> [--window-middle <work>] [--repo <repo>] [--cwd <dir>] [--worktree <dir>] [--placement worker|lead|other]
   [--no-footer] -- <paseo run args>` does the steps below and prints `{agentId, workspaceId, windowName, tabName}`. The first
   launch has no box yet, so it creates one (`paseo run --new-workspace local …`; `--window-middle` is optional, default `workers`).
   **The new window's id is read from that launch, never guessed:** `paseo run --json`
   returns no `workspaceId` (Paseo 0.16.0-beta.2, 2026-11-13), and `paseo workspace ls` cannot tell the new window from other
   leads' windows that share its cwd and branch name. The helper takes it from the JSON when present, else from the single
   `Created workspace wks_… - <name>` line `paseo run` prints on stderr (read from a file, not a pipe), cross-checked against
   the new agent's state file, `$PASEO_HOME/agents/*/<agent id>.json` `workspaceId` (verified 2026-11-13); none or two
   different ids fail closed. It then runs `paseo workspace rename <wks> "WORKERS <repo>"`; every later launch
   finds the box as in item 1 and passes `--workspace <wks>`.
   It adds `--label ade.lead=<lead id>` and `--label slice=<name>` and renames each tab with `paseo agent update <full agent
   id> --name "worker <name> <lead id>"` (tabs share a name, so by hand always pass a full agent id, never a tab name). **The tab
   may mention its worktree** (operator ruling above): `--worktree <dir>`, or a `--cwd` that is itself a linked worktree, appends
   ` [wt: <worktree dir basename>]`; it is a hint (shortened to fit 100 characters), the brief still carries the absolute path. It
   appends one line to the brief (the last argument), `Also follow every item of <repo root>/docs/dispatch-footer.md.`
   (`--no-footer` skips it; added 2026-11-13 after lead-written briefs omitted the footer). It requires
   `--no-wait` and holds a per-lead lock until `paseo run` returns, so launches and `archive-window` of one lead never
   interleave. `--lead` is checked against the
   caller's `PASEO_AGENT_ID` (refused when they differ, unless `--on-behalf-of-lead`). **Archive a box with `ade-worker-run
   archive-window --lead <lead id> [--placement worker|other] [--window-middle <work>]` (it runs `paseo workspace archive <wks>`) only when all hold:** every live agent labelled
   `ade.lead=<own id>` **in that window** is closed, or idle with its DONE/BLOCKED handled (`--idle-handled`); no other live agent sits in the
   window (the archive stops every live agent and terminal in it, labelled or not; the helper reads each live agent's
   `workspaceId` from its state file and treats one with no usable `workspaceId` there as a blocker); and the window is this lead's
   WORKER (or OTHER) box (current or legacy name; a LEAD or MAIN window is never archived). A live `ade.placement=main` or `other` agent in
   another window (a LEAD tab, an OTHER tab) is not a blocker for the WORKER box, and neither is any live agent of the lead (labelled or not) in another window, a second WORKER window included (2026-11-21: only the matched window's own agents block it). Otherwise it archives nothing and lists the blockers. It does not look at the window's terminals.
6. **cwd:** a window's `cwd` is the repo's primary checkout: a launch that opens a box passes `--new-workspace local --cwd <primary checkout of --cwd's repo>` (`ade_ws_names.primary_checkout_of`), never the claimed worktree `--cwd` names (2026-11-14, wr-01: a worktree there became the default cwd of every later worker of the window, another writer's claimed worktree), and the post-launch check compares the agent's `Cwd` with that directory. The primary checkout of a submodule is its path under its superproject's primary checkout; of a repo whose git dir is not a `.git` the main entry of `git worktree list` when git records one (not for a bare repo or a `--separate-git-dir` repo); with none found the window opens in `--cwd` and a stderr warning says so. Because the worker then starts in the shared checkout, **a launch whose `--cwd` differs from that directory is refused unless the brief names `--cwd` (the worktree) as an absolute path**, the JSON line carries `cwd` and `requestedCwd`, and a stderr note says it, and the brief the worker receives gets one line (2026-11-21), shell-quoted paths, before the footer pointer `ade-worker-run` adds (after the brief's own footer text when the brief already names `docs/dispatch-footer.md`, since no pointer is added then): with `--cwd`, `Your session starts in <primary checkout>; run every command from <--cwd> (cd there or git -C); never edit or commit in <primary checkout>.`; with no `--cwd` (the lead stands in its own claimed worktree) it names no work directory: `Your session starts in <primary checkout>, the shared primary checkout: never edit or commit there; work only in the worktree your brief names.` (a launch that is not moved, a case-variant spelling of `--cwd` included, gets none; a directory name with a control character is refused; when the last argument is not the brief, under `--no-footer`, the moved launch is refused and the arguments are never rewritten). The same applies to a later launch with the same `--cwd` into an existing box whose cwd is that primary checkout: it is placed there, no refusal (any other `--cwd` that differs from the window's is still refused). A `--cwd` in a subdirectory opens the window at the repo root. **No `--cwd` from inside a linked worktree is the same case** (the worker would start in the primary checkout): it gets the same brief check, stderr note and `cwd`/`requestedCwd` fields, but its refusal asks for `--cwd <the worker's own worktree>` named in the brief (or a run from the primary checkout) and never tells the lead to hand over the worktree it stands in. A brief that names the worktree's top directory satisfies the check when `--cwd` is a subdirectory of it. A box also counts as a repo's box by checkout: a box of the lead's whose cwd has the same primary checkout counts as that repo's even when it was named with a different `--repo`, unless the launch passes an explicit `--repo`; a legacy window whose directory is gone names no repo, so it still counts. A directory that is no git checkout (a scratch directory, `~`) never aliases two `--repo` names. A submodule of a linked worktree whose primary copy is uninitialised opens in the submodule path, with the warning. Later tabs
   launch with `--workspace <wks> --cwd <that same directory>` (with `--workspace`, Paseo takes the agent's cwd from the
   window and ignores `--cwd`, getpaseo/paseo#9699: `ade-worker-run` refuses a different `--cwd` and checks the agent's `Cwd` after launch, stopping a worker that landed elsewhere). Because that directory is the shared primary checkout, where nothing may be edited (AGENTS.md order 9), each
   brief gives the claimed worktree as an absolute path (in the prompt argument itself: `bin/ade-worker-run` refuses a launch whose prompt does not name it, and a brief file the prompt only points to does not count) and every writer runs every repository operation there (`git -C
   <worktree>`, absolute file paths); `-C`/`--dir` keeps its session-directory meaning. Tools that infer a target from cwd
   must receive an explicit supported target or not be used. Reports and scratch folders are artifact locations, never
   reasons to create a project or window.
7. **Not a worker:** a handoff **successor** is a new lead, not a worker. It keeps its own placement (a top-level
   `paseo run` of its own, `skills/self-handoff`) and, once it answers, archives its predecessor; it names its own window
   `LEAD <repo>` and **reuses the chain's WORKER and OTHER boxes** when it dispatches (item 2). Workers still carry `--label ade.lead=<lead id>` (#623), and an
   env-stripped launch still drops `PASEO_AGENT_ID`, `PASEO_AGENT_CWD` and `PASEO_WORKSPACE_ID`.
   **Windows and workers survive the handoff (2026-11-14):** `ade-worker-run` treats an archived predecessor whose completed
   `ade-self-session` chain ends at `--lead` as that lead: its window record, its `ade.lead=<predecessor>` workers and
   its legacy-named windows are adoptable by the successor, with no hand step; a window registered to a
   genuinely different live lead is still refused. The ledger is `handoff-<predecessor>.json`
   ([self-session.md](self-session.md) C0a).
8. **How tidy enforces the boxes:** `ade-tidy` ([skills/tidy](../skills/tidy/SKILL.md)) names windows `LEAD|WORKER|OTHER`
   (renaming the 2026-11-13 kinds, never archiving a LEAD window), accepts a lead's own worker in any of its boxes, and its
   section H lists **windows beyond the three boxes**: a second window of a box for the same lead chain and repo, or an owned
   window named outside the scheme. `--apply` archives the empty or finished ones of the lead's chain (lineage by completed
   self-handoffs); never another lead's window, a running agent's window or a tab holding an active claim (`bin/ade_claims.py`).

This supersedes the 2026-11-07 "temporary shared-tab arrangement" (workers as tabs in the lead's own window) for own-initiative
workers only; operator-requested ones are tabs in the lead's LEAD window again (item 1 of "Window names").

## Automatic naming of new windows (2026-11-14)

Operator, 2026-11-14: "Some projects are still starting new workspaces without our MAIN/WORKERS/etc repo-name scheme." The
scheme was applied only by `bin/ade-worker-run` (our own launches) and `bin/ade-tidy` (one repo, manual), so a lead in another
repo, the operator's own new chat and a plain `paseo run` kept Paseo's default names. The **`ade-window-name` Paseo plugin**
([plugins/ade-window-name](../plugins/ade-window-name/README.md)) names every default-named window on this host when its first agent is
created (or next ends a turn, so an install also backfills existing ones) (`agent.create.after`, retried on `agent.turn.after` while the agent has no title); `bin/ade_ws_autoname.py` decides, on
`bin/ade_ws_names.py` (the builder `ade-worker-run` and `ade-tidy` share). Rules: a window is **default-named when its Paseo
`title` is null** (or equals the first agent's own title: Paseo's prompt pre-title for a window the app created with a prompt) and is then named `WORKER` for an agent with a parent or an `ade.lead` label, else `LEAD` (`ade.placement`
overrides: `lead`|`main`, `worker`|`workers`, `other`|`user`; `OTHER` is never guessed); `<repo>` as in item 4 of "Window names" (`bin/ade_ws_autoname.py` and `bin/ade_ws_names.py` currently emit `<KIND> <repo>` with no `<work>` suffix); **a window with any other title (a human's, `ade-worker-run`'s, one already in the scheme, in the current or the 2026-11-13 spelling) is
never touched**, only the window's first agent names it, and `ade-worker-run` launches (labels `slice` + `ade.lead`) are left to it. `paseo run --new-workspace` creates the window before the agent and
sends no prompt or label with it, which is why the hook is on the agent, not on `workspace.create.before`. A plugin-made window is
one more box of its lead: `ade-worker-run` and `ade-tidy` find and count it by ownership evidence like any other.
When a tab title, manual window rename, or future renamer includes a task-title phrase, that phrase follows the shared title policy above.

## Renaming

- Workspace title: `paseo workspace rename "$PASEO_WORKSPACE_ID" "<task worktree>"`.
- Agent title: `paseo agent update "$PASEO_AGENT_ID" --name "<name>"` (read in the Paseo 0.15.3 source,
  `packages/cli/src/commands/agent/index.ts`, 2026-11-06; run against 0.16.0-beta.2 on 2026-11-13), or set it at launch with `paseo run --title T`.
- **Name collision (2026-11-14, [getpaseo/paseo#9668](https://github.com/getpaseo/paseo/issues/9668)):** `paseo agent archive ID` resolves client-side from the listing, and an agent whose workspace was deleted is missing from it; the CLI then falls back to a unique partial *title* match, and a worker tab is named `worker <slice> <lead id>`, so a lead's full id can resolve to (and archive) its live worker. `ade-self-session finish` therefore checks the predecessor is in `paseo ls -g --json` (the plain listing archive resolves from; not `-a`, which adds background workspaces) before archiving (`docs/self-session.md` C0).

## Tidying (2026-11-13, boxes 2026-11-14)

`bin/ade-tidy` and [skills/tidy](../skills/tidy/SKILL.md) inventory one repo's agents and windows, reconnect agents with
no proven contact, report who waits on the lead or the operator, rename windows to the convention (LEAD, WORKER, OTHER), report
windows beyond the three boxes (section H) and archive finished workers and empty or extra windows of the lead's chain.
Paseo has **no command to move an agent to another window** (`paseo agent update` takes
`--name`, `--label`, `--thinking`; the MCP `update_agent` and the protocol's `update_agent_request` carry no workspace;
checked 2026-11-13), so a misplaced tab is reported, never relaunched; place agents correctly at launch. A third-party "rehome" (archive an idle agent, re-import it with a `workspaceId` through the daemon client; same agent id and provider session) is described in [paseo-move-chat internals](https://github.com/bigforcegun/dotfiles/blob/e0915023f13e8a393280f147e9baf559a68d52fd/.rulesync-global/.rulesync/skills/paseo-move-chat/references/internals.md) for Paseo 0.7-0.9.2; unverified on 0.16, not adopted.

## Find tabs and pin windows

Use `bin/ade-find-tab <query> [--exact] [--json] [--archived] [--server SERVER_ID] [--host HOST]`
to recover a tab's full agent, workspace and server IDs. It searches current tab and
window titles case-insensitively, then checks Fork Build 9's `nameHistory` on both
records. `--archived` includes archived tabs. Window history is available where
Paseo still lists the associated workspace. `--host` selects a daemon and
`--server` filters by its structured ID. The tool exits 1 when there are no matches.

Paseo 0.18.1 supplies current titles. On either version, an optional JSON Lines
mirror at `~/.local/state/djbclark-ade/name-history.jsonl` (or
`ADE_NAME_HISTORY_FILE`) can supply older names for known tabs by exact
`{serverId, agentId}`. Each row carries `serverId`, `agentId`, and `name`
(or `title`). The lookup limits the file to 2 MiB and reads the local
`ade-coord` enrollment projection for role IDs and `ade.v1.alias.<UUID>` subjects.
Lookup works without a mirror or NATS configuration and writes no history.

`bin/ade-pin-workspaces pin [--dry-run] [--unpin]` uses `paseo workspace pin`
on Fork Build 9. An unknown subcommand or daemon capability refusal selects
the existing Electron fallback. `ADE_PASEO_PIN_BACKEND=cli|shim` selects a
backend explicitly. `--check` also previews eligible changes.

`bin/ade-pin-workspaces sync-lead [--check | --dry-run] [--all-hosts]` pins
every active window whose name contains the word `LEAD`, tracks those pins in
`~/.local/state/djbclark-ade/lead-pins.json` (`ADE_LEAD_PINS_STATE`), and
unpins any tracked window once `LEAD` leaves its name (skipping `WATCH all`
and home watcher workspaces). `--all-hosts` covers every reachable registered
Paseo host and reports unreachable hosts without failing.

`bin/ade-tidy sweep-empty [--dry-run | --apply] [--json] [--local-only] [--workspace WKS]`
opportunistically archives empty workspaces (no unarchived agents, no open
terminals, no pending permission or question cards) across every reachable
Paseo host (reporting unreachable hosts without failing) and writes one JSON
audit line per archive attempt to
`~/.local/state/djbclark-ade/empty-workspace-archives.jsonl`
(`ADE_EMPTY_ARCHIVE_LOG`). `local_checkout`/`directory` workspaces preserve
their files on disk; local managed `worktree` workspaces are archived only when
the branch/HEAD is merged or pushed, the tree has no staged/unstaged/untracked
changes and no non-regenerable ignored files, and no active claim holds the
path (remote managed worktrees are left alone fail-closed). LEAD workspaces,
pinned workspaces, standing watchers, and workspaces in the middle of a
self-handoff are never archived. `bin/ade-pin-sweep` runs both `sync-lead` and
`ade-tidy sweep-empty --apply` on its existing 15-minute schedule. In addition,
when the last agent in a workspace is archived via `bin/ade-request-archive sweep --apply`
or `bin/ade-tidy --apply` (`archive-agent` / `idle-hibernate`), the archive path
immediately runs the same live-rechecked guard helper (`bin/ade_empty_workspace.py`)
and archives the now-empty workspace on the spot with the same audit log.

Fork Build 9 protects user titles. ADE's window naming hook also treats a
`title_locked` reply as settled. Self-handoff uses `--force-user-title` for the final `RETIRED `
title only after confirming the predecessor is archived. An older CLI that
rejects the flag gets one retry without it.
