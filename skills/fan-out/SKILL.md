---
name: fan-out
description: >-
  Slice parallel work, assign owners and verify reports. Prefer native Paseo agent/workspace
  operations (the Wave 6 dispatch shims were deleted 2026-11-14). Use for "fan this out",
  "parallelize this", or an explicit delegation request. Select the destination host for remote work.
---

# fan-out: slice the work, hand it out, collect the reports

Canonical copy: `~/src/djbclark-ade/skills/fan-out/` (edit it there, never through a TUI path).

## Preferred transport

Launch each new slice with the `ade-worker-run` line that `route_agent.py plan` prints (section 3): it wraps
native `paseo run` and places the worker, which a bare `paseo run` or `create_agent` does not. Keep the routing,
claimed workspaces, report and review requirements below. For native command syntax, read the
matching Paseo checkout's CLI declarations (for `paseo run`, `packages/cli/src/commands/agent/run.ts`)
or the installed MCP tool schema. Do not probe live-service CLI subcommands with `--help`.
For another computer, select its host explicitly and
transfer any needed files before launch; a local brief/report path is not shared storage.
See [old way versus new way](../../docs/old-way-new-way.md), including plugin advice and the
cross-host acceptance checks. Keep `{serverId, agentId}` together and prove receipt with an ack.
Use `~/src/djbclark-ade/bin/ade-send-registered FULL-UUID --prompt TEXT` when the peer is on
another host or its host is unknown. Use `ade-send-registered SENDER-UUID --ack MESSAGE-ID`
to reply, and verify via `ade-send-registered EFFECTIVE-PEER-UUID --check-ack MESSAGE-ID --peer-server SERVER-ID`
using the original receipt. Exit 5 means accepted. [Registered-host messaging](../../docs/cross-harness-messaging.md#paseo-agents-on-registered-hosts)
For native MCP directory results, prefer `structuredContent` and filter to the relevant IDs/fields before emitting output;
`content` often duplicates the same roster. Do not print an entire workspace/agent directory to select one entry.
CLI schemas differ: `paseo ls --json` uses lowercase `id/provider/status`; `agent inspect --json` uses `Id/Provider/Status`.
Do not reuse inspect-field casing to conclude that a list contains no running model/agent.

For Codex tool orchestration, preserve the **whole command result**:
`const r = await tools.exec_command(args); text(r);`. Printing only `r.output`
and `r.exit_code` drops a yielded `session_id`. A yielded command is still
running; resume that exact session with `write_stdin`, forwarding its full
result too. Undefined `exit_code` is not completion or failure. Put this rule
in mechanical/probe briefs even when a deliberate READY-only task uses
`--no-footer`. If a caller already lost the handle, inspect the named owned
PID or durable result/exit artifact; never restart a possibly live operation
or replace its stable ID merely to recover visible output.
For CI, copy workflow IDs/paths from `gh api repos/OWNER/REPO/actions/workflows`
or the workflow/run listing. Do not guess a filename such as `tests.yaml` from
the display name; use a discovered run ID for status and logs.
Recipe detail: [docs/orchestration-practices.md](../../docs/orchestration-practices.md).

## 1. Slice first

Cut the work into slices that touch disjoint files, each with one owner and a check you can run on its result
(a test, a diff, a report section). Shared files (a changelog, an index) stay with the lead. Pick each slice's
agent and model with `~/src/djbclark-ade/bin/route_agent.py plan --kinds KIND` (kinds and pools:
`skills/model-routing/SKILL.md`). Every brief ends with the shared delivery contract,
`docs/dispatch-footer.md`: a report file whose last line is `DONE`, a `.done` marker touched last, and
`BLOCKED: <question>` as the first line instead of a question at the end of a turn. Paste the filled
footer into every Agent-tool or `paseo run` brief (`{report}`, `{lead}`, `{done}`, `{inbox}`, `{replies}`);
`agent_footer_gate` appends it when an Agent-tool prompt lacks it.
Name the report in an Agent-tool brief on its own line, `Report path: /abs/<name>-report.md`: a brief that also names
another `*-report.md` (an earlier report to read) without that label is ambiguous, and the appended footer then assigns a
second path the lead will not find filled. A read-only type (Explore, Plan, web-fetch) cannot write the
report: the hook appends `docs/dispatch-footer-readonly.md` instead and the caller saves its final message (no `.done` appears).

**Search first and last (operator, 2026-11-13; footer rule 24).** Every brief carries a required line:

```
Prior art / docs checked: <what was searched, with which tool, and what was found, or "none">   (exempt: "exempt: mechanical", or "exempt: <reason>" when no search could change the answer)
```

The lead fills it by searching before it writes the brief (built-in Google Search first where directly available such as Antigravity `search_web`, else shared `mcp__firecrawl__*`, Context7 for library docs, `WebFetch`
as the fallback; `~/CLAUDE.md` item 7; 2026-12-10) and the worker repeats it in its PR body. Every non-exempt report then has a **`Closing search:`**
field above its final `DONE` line: the search run last against what was built (current docs, changed APIs, new upstream fixes, prices and model ids). Exempt, stated in the line and the field: mechanical edits, and slices no search could change (read-only status probes, reviews of a given diff). The
lead treats a non-exempt report without it as unfinished, and a reviewer flags a non-exempt PR without the line (`docs/code-review.md` rule 12).

## 2. In process: the Agent tool or a Workflow

For lookups, reviews and edits that fit this session's worktree, use the Agent tool (one sub-agent per slice,
launched together) or a Claude Code Workflow (`/graph-audit` is a worked example). Paste the footer into
each prompt (see `docs/dispatch-footer.md`). Read the report file, never the
sub-agent's final message: the harness cuts that at 4,000 characters.

## 3. Out of process: a slice in its own worktree

A slice that edits code gets its own linked worktree (AGENTS.md order 9). Create and claim it with
`~/src/djbclark-ade/bin/ade-new-worktree --repo <repo> --name NAME [--issue N [--allow-duplicate]] [--files GLOB ...] [--shared GLOB ...] [--manifest ID] [--slice NAME]` (fetches `origin`, resolves the base from
the remote's own HEAD (`ls-remote`), else `refs/remotes/origin/HEAD`, else `origin/main`, then `origin/master`, refuses when none exists; when `--issue N` is passed for issue-tracked work, serializes with a repo-wide lock, checks local branches, recorded `branch.<name>.ade-issue` associations, live `origin` heads, and open GitHub PRs, refusing with exit 2 on any match or incomplete GitHub PR scan unless `--allow-duplicate` is passed to warn and proceed; when `--files` or `--shared` is passed, runs a read-only `ade_claims.py check` pre-check before `git worktree add` (refusing with exit 2 without creating anything on file overlap, invalid pattern, or unreadable registry) and forwards `--files`/`--shared`/`--manifest`/`--slice` to `ade_claims.py new` — if an in-lock `FilesClaimed` (exit 5) race happens during `new`, `ade-new-worktree` removes the newly created empty worktree and branch and exits 2 so exit 2 means refused with nothing left, either before creation or after race cleanup, whereas exit 5 means the worktree remains because another claim error occurred or cleanup was incomplete; makes
`~/src/<repo>-NAME-wt` on branch `NAME`, records `branch.<branch>.ade-issue = N` when `--issue` is set, claims it for you, the caller (owner = your guard identity; pass `--ownerless` when a worker will own it, and `ade-worker-run --worktree` binds it at launch; a Paseo lead may instead keep the claim and pass `--rebind-claim`; a claim owned by a bare session, as in a REPL or Agent-tool sub-agent, cannot be delegated), and prints one JSON line with
`path`, `branch`, `base`, `base_sha`, `claim_id`, `node_deps` and, when `--issue` is given, `issue`; 2026-12-18: it never installs node dependencies by default, `node_deps` says `missing` (a lockfile and no `node_modules`) and its `next` field names the checked install, `ade-new-worktree --node-deps-only --path <wt>` (run it on an existing linked worktree, never the primary checkout; `--node-deps` does the same at creation). The checked install runs `npm ci --ignore-scripts` in that worktree only, with a scrubbed environment and a process-group kill after 600 s, and refuses, exit 6 with a JSON `reason`, for a `.npmrc` in the worktree root; an `npm-shrinkwrap.json` (npm ci prefers it to the lockfile); an unreadable lockfile or `package.json`; a `lockfileVersion` other than the integer 1, 2 or 3; a `workspaces` field or any `bundleDependencies`/`bundledDependencies` in `package.json` or in the lock's root entry; any spec that is not a strict ASCII semver range or a dot-free lower-case dist-tag (`[a-z][a-z0-9-]{0,63}`), or that contains `.tgz` or `.tar` anywhere (npm treats `x.tar-gz` as a tarball file), so git, GitHub-shorthand, `file:`, `link:`, URL, path, bare tarball name and `npm:` alias specs all fail in `dependencies`, `devDependencies`, `optionalDependencies`, `peerDependencies` or `overrides` (recursively) of `package.json` and of the lock's root entry, in the four dependency maps of every other lock entry, and in the v1 `requires` of every legacy entry (so a lockfile whose packages depend on `npm:` aliases is refused too); a lock key that is not a plain `node_modules/<name>` chain, or a v1 dependency name that is not a plain package name; or a lock entry that is `link` or bundled or lacks a `resolved` under `https://registry.npmjs.org/`, a non-empty `integrity` or an ASCII semver `version` (the JSON names the offending `key`). Do not hand-run a raw `npm ci`: it skips these checks. A success means only this: with npm 10.x (checked on 10.9.9), `--ignore-scripts`, the allowlisted environment and none of the refusals above, npm fetched registry tarballs for the dependencies it was given and ran no install-time script of its own. It does not cover the operator's own `~/.npmrc` or global npmrc, npm versions other than the one checked, or anything the checked files do not describe; and the registry packages it installed still execute later (a pre-commit hook loads them), so the dependencies were not reviewed). Never type a literal `origin/master` or `origin/main`: repos differ,
and a hand-typed `git worktree add -b NAME PATH origin/<guess>` fails on the wrong guess; by hand, after
`git -C <repo> fetch origin`, pass `refs/remotes/origin/HEAD` as the base and let git resolve it (the helper also checks
it against the remote's own HEAD, since a stale `origin/HEAD` survives a renamed default branch). The slice works in that worktree (its absolute path is in
the brief) while its Paseo session sits in the lead's WORKER box (below).
Before **each** `paseo run`, and again before each wave, the launcher runs `~/src/djbclark-ade/bin/load-watch admit --wait N --max-agents --json`
(N in 300-600; machine capacity, not service quota; full path: `load-watch` is not on PATH, and a bare call fails with 127 so the check silently never runs;
a wait that may exceed 10–15 seconds runs in the background with durable stdout, stderr, PID and terminal status; its outer/subprocess timeout must exceed `--wait` by at least 60 seconds. Never wrap a 420-second admission wait in an 8-second timeout. A timeout is UNKNOWN, not refusal or admission: inspect any reservation before retrying and never launch from a partial result. Detached router preflights also need a terminal exit artifact before reading their output; write live progress to a separate `.progress.json` and atomically publish `.result.json` only at termination, not as an in-flight status file. Never assume the default `plan` output is JSON merely because its filename ends in `.json` (use the documented `--json` flag). Then **exit 0 = go, any other exit** (75 = refused, 2 usage, 127 missing) = launch nothing and report; exit 2 is also what a `load-watch` from before 2026-11-14 answers to a flag it does not know, such as `--refused-since EPOCH` ("unrecognized arguments"): a launcher that hands its hold start over with that flag must drop it and retry without it, or report, never treat the exit as a refusal to wait out). `--max-agents` is the live-agent cap, 20 by default (`LW_MAX_AGENTS`),
and it records a reservation: once the agent has spawned, or the launch failed, run `~/src/djbclark-ade/bin/load-watch release <reservation>` (the `reservation` field of the JSON; exit 66 for an unknown id (released over 30 s ago, or expired) is harmless, exit 1 is a lock or write failure (the slot is held until `LW_RESERVE_S`); a launcher that is the only dispatcher on the machine
may pass `--no-reserve`), or the slot is counted twice for 20 minutes (after a failed launch, held as a phantom). The cap is a soft gate: after 300 s of refusal the starvation valve lets one launch through
(one per 120 s machine-wide; docs/orchestration-practices.md rule 4); `--wait 0` gives a strict check. On macOS, `power-starved` is a hard gate that never yields to the valve (battery `< LOAD_WATCH_MIN_BATT_PCT` [default 20], battery discharging or falling `>= 2%` over 60 min on AC, or `kern.sched_recommended_cores < full_mask`; AC watts `< LOAD_WATCH_MIN_AC_WATTS` [default 90] is advisory when battery and cores are healthy and is added to `power-starved` only when corroborated; load is normalized by `recommended_cores`; override only intentionally via `LOAD_WATCH_POWER_GATE=0` or `--ignore-power`). Then take a fresh `route_agent.py plan --kinds KIND` per slice (model-routing D5)
and launch with `Choice.dispatch` unchanged for non-frontier kinds (no extra `--model`, provider or credential flag). For `frontier` slices, `Choice.dispatch` includes `--reservation '<reservation>'` before `--` (and warns in `dispatch_warnings` until bound): run `route_agent.py reserve --kinds frontier --pool POOL ...` to obtain `<ID>`, then bind `--reservation <ID>` **before** `--` (or pass `--reservation <ID>` to `plan`/`adjust`) while keeping the planned `--provider`, `--thinking`, `--mode`, and `--label ade.kind=frontier` arguments after `--` unchanged. Pass the placement to the plan
(`plan --kinds KIND --lead <your id> --slice <name> --cwd <the window's directory, ~/src/<repo>> [--window-middle <work>]` (`--window-middle` is optional: only the `(<work>)` text of a box the launch opens), `--slice` once per
kind; `--lead` defaults to `$PASEO_AGENT_ID`), and its `dispatch` is already an `ade-worker-run` line (section 3): a bare `paseo run`
puts the worker in the caller's own workspace, since Paseo ignores `--cwd` (getpaseo/paseo#9699, #4125). A plan that lacks a
lead or slice keeps a quoted `'<lead>'` / `'<slice>'` placeholder in the line and names it in `dispatch_warnings` (JSON) and on stderr: fix it, never launch it; a missing `--cwd` is advisory (only a lead's first launch takes the current directory). The line is a complete shell command with an absolute launcher path: paste it into the command as it is, then add the labels and the brief (not `$VAR` expansion: a quoted window name would split). Since the dispatch shim left (2026-11-14) no code enforces the load gate, the cap,
the model pin or the per-wave re-check, and no code reserves quota (`docs/slim/log.md`, "Wave 6 follow-up"); they are this instruction.

```bash
# Before EACH launch: ~/src/djbclark-ade/bin/load-watch admit --wait 420 --max-agents --json   (exit 0 only; keep .reservation)
# Re-plan immediately before EACH launch when several slices share one quota pool
# (plan/pool_fits do not yet reserve sibling in-flight usage; see model-routing D5).
ade-worker-run --lead LEAD --slice NAME --cwd ~/src/<repo> -- \
  --provider PROVIDER/MODEL --no-wait \
  --label ade.kind=KIND --label ade.name=NAME --label ade.task=TASK \
  "$(cat brief-with-footer.md)"
# Then (also if the launch failed): ~/src/djbclark-ade/bin/load-watch release <reservation>
# ade-worker-run adds the placement (the WORKER box), --label ade.lead=LEAD and --label slice=NAME (below); by hand that is
# `paseo run … --workspace wks_… --cwd ~/src/<repo> --label ade.lead=LEAD`, or --new-workspace local on the first launch
```

A worker that judges untrusted GitHub artifacts for prompt injection (injection triage, reading an outside PR, issue or comment) takes
`--label ade.kind=external-review` as its `ade.kind` (set it, replacing the dispatch's own value when it has one; never a second label): the peer-trust hook then frames its messages and notifications as evidence, not instruction
(docs/orchestration-practices.md section 3).

`--label ade.lead=LEAD` (LEAD = the lead's own full agent id) is mandatory for every worker, and above all for a
top-level worker the lead starts with `env -u PASEO_AGENT_ID -u PASEO_AGENT_CWD -u PASEO_WORKSPACE_ID paseo run …`:
such a worker has no parent link to the lead, so `bin/ade-auto-permit` can only recognise it by this label
(2026-11-13: worker 2c54cedf, launched env-stripped without the label, stalled 1h40m on a Bash permission prompt
that the watcher skipped as `outside-scope`).

**Placement: at most three windows ("boxes") per lead and repo, LEAD, WORKER and OTHER; tabs go in the fitting box (operator ruling, 2026-11-14, to the tendcf lead ae1f6d65, verbatim: "Close any unneeded tabs and any unneeded workspaces you or your predecessors have made. In the future, have at most LEAD, WORKER, and OTHER workspaces and put tabs in the appropriate box. The tabs can mention the worktree they are in."; supersedes the 2026-11-13 one-WORKERS-window-per-lead, MAIN, USER names; naming and limits in `docs/workspace-layout.md`).** Window names are `<KIND> <repo> (<work>)`, KIND `LEAD` (the lead's own, was MAIN), `WORKER` (every worker and reviewer you start yourself, was WORKERS) or `OTHER` (probes, side tasks, operator-started agents you were connected to, was USER); the lead id is not in a window name.
The generated window and tab phrases and any title an agent chooses itself must follow the shared title policy in `docs/workspace-layout.md`: distinctive subject first, common filler words last or omitted, and clear short forms when they improve the visible prefix.
The env-stripped launch has no caller workspace, so each `--new-workspace` launch makes its own window, and archiving an agent keeps its window. `bin/ade-worker-run` does the whole recipe, so use it for every worker:

```bash
ade-worker-run --lead LEAD --slice NAME [--window-middle "Wave 7"] [--repo NAME] [--cwd ~/src/<repo>] [--worktree <slice worktree>] [--progress-ticket ID] [--no-footer] -- \
  <the paseo run arguments of the launch above: --provider … --mode … --no-wait "$(cat brief-with-footer.md)">
# a worker the OPERATOR asked you for interactively ("open a new sonnet tab to …"): a tab in your own LEAD window
ade-worker-run --lead LEAD --slice NAME --placement lead -- <the same paseo run arguments>      # alias --interactive
# a probe or side task: the OTHER box
ade-worker-run --lead LEAD --slice NAME --placement other -- <the same paseo run arguments>     # alias --other
ade-worker-run rename-lead --lead LEAD [--window-middle "Wave 7"] [--repo NAME]   # once: name your own window LEAD <repo> (<work>); alias rename-main
```

1. It strips `PASEO_AGENT_ID`, `PASEO_AGENT_CWD` and `PASEO_WORKSPACE_ID` and finds the lead's **one WORKER box of the repo by
   ownership evidence** (window record, a live agent labelled `ade.lead=<LEAD>`, or a legacy name carrying the lead id), **whatever the
   slice and whatever `--window-middle` says** (`<repo>`: `--repo`, else the repo of `--cwd`, also from a linked worktree). A successor
   of a completed self-handoff reuses the box its predecessors made. Two matches, or a match holding a live agent labelled for another
   lead, are refused. A 2026-11-13 or legacy window of this lead (`WORKERS <repo> (<work>)`, `workers <middle> <LEAD>`) is renamed to the
   current form first (same window id). It passes `--workspace` of the window plus `--cwd` (the window's own: a different `--cwd` is refused, because Paseo ignores it with `--workspace`, getpaseo/paseo#9699; the launched agent's `Cwd` is checked afterwards and a worker that landed elsewhere is stopped). With no box yet, the first launch mints one
   (`--new-workspace local --cwd ~/src/<repo>`), reads its id from the launch (JSON `workspaceId` if paseo prints one, else the
   single `Created workspace wks_… - <name>` stderr line, cross-checked with the agent's state file; absent or ambiguous
   fails closed and names the launched agent) and renames it `WORKER <repo> (<work>)`. **`--window-middle` is optional** (default `workers`):
   it is only the `(<work>)` text of a box this launch opens, and a picker when the lead owns several boxes of the repo; it never opens a
   second box, and an old invocation that passes it keeps working. Pass `--cwd ~/src/<repo>` (default: the current directory). A box of
   another repo is not this launch's: a launch for a repo the lead has no box for opens that repo's box.
2. It adds `--label ade.lead=<LEAD>` and `--label slice=<NAME>` itself (so do not pass them, nor `--workspace`,
   `--new-workspace`, `--cwd`, `--dir`, `-C`, `--host`, `--home`, `-o`/`--format`, `-q`/`--quiet`), renames the tab
   `worker <NAME> <LEAD>` with `paseo agent update` (**the tab may mention its worktree**: `--worktree <dir>`, or a `--cwd` that is itself a
   linked worktree, appends ` [wt: <worktree dir basename>]`, shortened to fit 100 characters; a hint, the brief still names the absolute path;
   the OTHER box's tabs start `other `), and prints one JSON line `{agentId, workspaceId, windowName, tabName}` (plus `reportPath` and `donePath`, the report the footer values name, a labelled path of the brief or a generated one: wait on `donePath`; a worker whose first turn ends with the stub untouched gets a `NO-REPORT:` done marker and one notice from `bin/ade-no-report-watch` when that job is installed, docs/no-report-detector.md; two different labelled report paths are refused, a `>` quoted line labels nothing, and a brief that names a `-report.md` path with no label gets a stderr warning, so label yours `Report: <path>`).
   The arguments after `--` are `paseo run`'s own: flags first, then the brief; no leading `paseo run` (the bare
   `paseo run` template that `route --kind K` prints starts with it; `plan`'s `dispatch` is already the whole `ade-worker-run` line
   (rd-01, 2026-11-14), so run it as it stands and append only the brief); no bundled short options
   (`-qd`); and `--no-wait` is required. It holds a per-lead lock while `paseo run --no-wait` returns, so launches and
   `archive-window` of one lead never interleave. `--lead` must be the caller's own agent id: when `PASEO_AGENT_ID` is set
   and differs, both forms refuse unless `--on-behalf-of-lead` is passed (a stale id in a brief would otherwise place, label
   or archive another lead's workers). The brief still names the writer's claimed worktree as an absolute path, and `bin/ade-worker-run` checks the PROMPT ARGUMENT itself for it, only when the worker would start outside `--cwd` (a launch into a box whose cwd is the primary checkout, not `--placement lead`): a brief file that the prompt only points to does not count (a path to a brief inside the worktree does), and that launch is refused (2026-11-21, a lead hit this); put the absolute worktree path in the prompt text. The helper
   appends one line to the brief (the last argument): `Also follow every item of <repo root>/docs/dispatch-footer.md.`
   (skipped by `--no-footer`; refused when the last argument is not recognisably the brief). It does not replace writing
   the footer into the brief (2026-11-13: lead-written briefs omitted it and a worker pushed a changelog fragment with no
   `###` heading).
   `--placement lead` (aliases `main`, `--interactive`) is for a worker the operator asked you for in the chat: it launches a tab into your
   own window (resolved from your own agent record, not `PASEO_WORKSPACE_ID`; you must be the caller), never refuses because a human renamed
   the window away from `LEAD …` (2026-11-25 ruling; `rename-lead` refreshes the display name, and a 2026-11-13 `MAIN …` name is still migrated),
   labels it `ade.placement=main` and `ade.box=LEAD`, and never archives it. `--placement other` puts the worker in the OTHER box (labels `ade.placement=other`, `ade.box=OTHER`).
3. When the run ends, archive the finished agents and box yourself from the top-level lead without asking the operator
   to close them by hand (operator ruling 2026-11-28: *"You can always archive things yourself when appropriate."*,
   `site-private-djbclark/memory/feedback_archive_finished_yourself.md`): verify completion and safety preconditions per
   `skills/tidy` §G (do not rely on `paseo ls` / `paseo agent inspect` alone — confirm each worker's current-round report
   ends `DONE`, `.done` exists, and its completion is handled via `.done.ack` or `--handled`, then live-recheck no
   running agent, pending card, open terminal, or active worktree claim remains; `local_checkout` and `directory`
   workspaces keep their files, `ade-tidy` restricts window archive to `isolation=local`, and before archiving any
   managed `worktree` workspace verify both that its branch is merged or pushed **and** that no local-only staged/unstaged
   changes, untracked deliverables, or relevant ignored artifacts would be deleted), archive the finished agents, then run `ade-worker-run archive-window --lead LEAD [--placement worker|other] [--window-middle …]
   [--idle-handled]`: it runs `paseo workspace archive` only if every live agent labelled `ade.lead=<LEAD>` in that window is closed (or
   idle, with `--idle-handled` once its report is handled), no other live agent sits in the window, and structured ownership metadata shows the window is this
   lead's WORKER (or OTHER) box (even if a human renamed it); otherwise it lists the blockers and archives nothing (`--dry-run` to only
   check). It archives only a window it can show is this lead's (window record, labelled agent, or legacy name with the lead id), never one found by name alone; no agent in another window (a LEAD- or OTHER-placed tab, a worker of the lead in a second WORKER window) blocks it. A LEAD window is never archived (nor a running agent/paid work, a predecessor/shared workspace mid-self-handoff, or a standing watcher). Extra windows a chain left behind
   (a second WORKER window, a window with neither structured box nor scheme name) are listed by `bin/ade-tidy` (section H) and archived by `--apply` when empty or finished.

By hand (what the helper does; a hand-made window has no ownership record, so `archive-window` will not archive it until a helper launch adopted it while empty): the same strip, `--new-workspace` on the first launch only, the window id taken from the
launch and never guessed by cwd or name, `paseo workspace rename`, `--workspace wks_…` on later launches, `paseo agent update
<full agent id> --name "worker <NAME>"` (lead ownership lives in `--label ade.lead=<LEAD>`, not the tab title).

A handoff **successor** is a new lead, not a worker: it starts as `skills/self-handoff` says (its own top-level `paseo run`), keeps
its own placement (its own LEAD window), and reuses the chain's WORKER and OTHER boxes when it dispatches (it opens none beside them).

Always pass the provider-native unattended mode at launch (Codex `--mode full-access`): switching with `set_agent_mode full-access` mid-run did not stop repeated approval cards for graft MCP, commits, pushes, gh or bg tests on 2026-11-12; Pi exposes no selectable modes and omits the flag.

Take `Choice.dispatch` from a **fresh** `route_agent.py plan --lead … --slice … --cwd …` **as-is** (an `ade-worker-run --lead … --slice … -- --provider …` line,
rd-01, 2026-11-14; for `frontier`, `Choice.dispatch` carries `--reservation '<reservation>'` before `--`: reserve a slot via `route_agent.py reserve --kinds frontier --pool POOL ...` and replace `--reservation '<reservation>'` with `--reservation <ID>` before `--`, retaining the selected `--provider`/`--model` after `--`; `route --kind K` still prints the bare `paseo run` template, which places nothing), then pass the brief either via `--brief-file PATH` (or `--brief-file -` for stdin) **before** `--`, via Python `subprocess.run([...])`, or as a single-quoted final positional argument after `--` (`paseo run` itself has no `--prompt-file`, and **never** put backticks or `$(...)` inside a double-quoted shell brief — zsh/bash runs them before `ade-worker-run` starts, and `claude/hooks/bash_habits_gate.py` Rule 9 denies it). Write the footer into
the brief yourself. For parallel same-pool waves, re-plan (or stagger) so combined floor estimates stay under remaining. Create a workspace only with native `paseo workspace create` or
`paseo run --new-workspace …` when deliberate — ordinary dispatch never mints workspaces; the one routine mint is the
lead's first launch of a run, which opens its WORKER box (above).
Operator, 2026-12-18: “3. No count cap” for Astra and “We should also remove any other agent parallel limits.” Size waves by quota headroom and machine-load admission. For an operator-authorized frontier floor bypass, reserve with `--operator-override "<reason quoting the operator>"`. The worker gets `ade.frontier_override=1` from the reservation. The same flag on `ade-worker-run` audits the launch. See [the reservation contract](../../docs/gates.md).

When tracking a fan-out in Progress, start the run from the lead's worktree.
Use `paseo-progress ticket add "Slice title" --estimate <minutes>` there once
per slice and capture each printed ticket ID. Insert `--progress-ticket T01`
before the dispatch command's `--` separator, using the ID for that slice.
Local workers use the footer's lead worktree and workspace ID to update that
ticket. For a remote worker, update the ticket from the lead's worktree as its
reports arrive. Reports, `.done` and acknowledgements still govern delivery.

For a by-hand launch only (`ade-worker-run` sets the workspace itself; pass none of these flags after `--`; its own `--cwd` from the plan line stays): agent-origin runs, or runs with `PASEO_WORKSPACE_ID` set, must explicitly select a workspace:
`--cwd` alone inherits the parent agent's workspace and directory. Pass `--workspace` (validated against
`paseo workspace ls --json` and `-C` / `--cwd`) and never emit `--new-workspace` on an ordinary launch.
With a caller, unreadable or missing workspace metadata refuses instead of using the ambient workspace.
Paseo 0.15.3 native inspect omitted workspace ids when checked on 2026-11-08; pass `--workspace` explicitly.
Only a launch without `PASEO_AGENT_ID` may use `PASEO_WORKSPACE_ID` as its fallback.
Verify returned `cwd` and `workspaceId` against the assignment before treating a launch as correctly placed.

For a review slice: Claude runs through `bin/review-launch` (the enforced review boundary; `--mode trusted`, YOLO, only for work the
operator (`djbclark`, not the repository owner) authored and pushed the head of, which `bin/review-pr --runtime auto` decides, 2026-11-12). A direct trusted launch needs all of
`--trusted-author <owner's GitHub login> --head <40-hex sha> --schema config/review-schema.json -C <clean worktree>`, else it
refuses with exit 2; give each attempt a fresh `--evidence-dir`. Never use it for input the operator's login did not author: the
launcher does not check the login, it only records it. Every other agent
runs best effort, in its provider-native unattended mode with a brief note to change nothing (launch-mode correction 2026-11-12; review brief ruling 2026-11-07).

Naming, limits and `cwd` are in `docs/workspace-layout.md`. Session cwd is the WORKER box's `cwd`, while every writer's
brief names a separate claimed execution worktree and every repository tool call targets it explicitly. Never turn a
report folder into a workspace.

Claiming a worktree for a worker (2026-11-21, queue 87): from inside its worktree, one line is enough,
`~/src/djbclark-ade/bin/ade_claims.py new --path <worktree> --owner-agent <worker Paseo id>` (with no owner flag it takes `$PASEO_AGENT_ID` when that is a Paseo id, else exits 2; an ownerless claim needs `--ownerless`. An in-process sub-agent inherits its parent's id, so it passes its own `--owner-agent`). A Paseo agent id as
`--owner-agent` also becomes `--owner-record`; `--branch` and `--base-sha` come from the worktree's `HEAD`; `--id` is
generated (the printed claim file's name without `.json`; pass that to `release --id`), so a re-claim after `release` needs nothing new from you (a released claim keeps its id, and an explicit
`--id` that exists exits 3 telling you to omit it). Running it again for the same worker and path supersedes that worker's own active claim (the older is released). Exit 2 means the path is not a git worktree: pass `--branch` and `--base-sha`.
A lead that makes the claim before the worker exists runs `new --path <worktree> --ownerless` (when the worktree came from `bin/ade-new-worktree --ownerless` this is already done: its `claim_id` is in the JSON, so skip `new`; without `--ownerless` that tool claims it for you, the caller; a Paseo lead's claim is handed to the worker by `ade-worker-run --rebind-claim`, a session-only lead's cannot be, so it must pass `--ownerless`), launches the worker, then
`bind-owner --id <claim id> --owner-agent <worker id>`: the guard accepts a caller whose `PASEO_AGENT_ID` is the claim's
`owner.agent` (no `ADE_CLAIM_ID` export needed, and it survives a resume). If the worker has `ADE_CLAIM_ID` set, it must name its current claim.

## 4. Collect

- **Waiting on GitHub CI (leads only):** never block on `gh run watch`, `gh pr checks --watch`, or sub-60 s
  `gh run list`/`gh run view` sleep loops (every agent shares one 5000/h GitHub API quota). For `github.com` PRs,
  load [skills/gh-event-streams/SKILL.md](../gh-event-streams/SKILL.md) and run
  `~/.local/bin/gh-pr-wait OWNER/REPO#N --for checks --json` in the background (`run_in_background: true`).
  For a pushed branch with no PR yet, open a draft PR first and use `gh-pr-wait`, or poll one-shot
  `gh run list`/`gh run view` with `sleep 60` or more. Workers still report `"CI running"` with the run URL and end
  their turn (`docs/dispatch-footer.md` item 20).
- **Re-tasking a worker whose round is finished:** use the one-step helper (2026-12-21, issue #1836):
  `bin/ade-revive retask <full-worker-id> --report <report-path> --prompt-file <prompt-file> [--round N] [--role <lead-role>] [--dry-run] [--json]`.
  It revives the worker first if archived, runs `bin/ade-coord role assign-worker` with `"new_round": true`
  and reads `record.message_id`, rotates `<report>`, `<report>.done` and `<report>.done.ack` to `.round<N-1>`
  with no-clobber moves (`skills/tidy` archives a worker only on a current `.done`; a re-task it cannot see
  could be archived mid-round), writes a fresh `STATUS: working` stub, and sends the prompt file with
  `--msg-id <new-id>` appended. If doing it by hand for an enrolled worker, first register a fresh completion
  ID with `bin/ade-coord role assign-worker` using JSON input
  `{"role_id":"<lead-role>","worker_id":"<full-worker-id>","new_round":true}`, read `record.message_id`,
  rotate the previous files before `paseo send`, and include `bin/completion-notice --send … --msg-id <new-id>`
  in the re-task prompt. The worker writes a fresh `<report>.done` after finishing and uses that explicit ID
  for every retry of the round's completion (if a manual re-task omits `new_round` and the broker refuses with
  `PRODUCER_ASSIGNMENT_REQUIRED`, `bin/completion-notice --send` falls back to a queued `paseo send` carrying
  the same message ID and logs the fallback).
  See [NATS coordination](../../docs/nats-coordination.md) for retries and assignment lookup.
- **Re-tasking an ARCHIVED worker of yours (operator ruling 2026-11-21, no operator yes needed):** when resuming it with its
  context is cheaper than routing a fresh worker, use
  `bin/ade-revive <WORKER_UUID> --message TEXT` or direct
  `paseo send --json --no-wait --behavior queue` to its full UUID. The send guard
  verifies the owning lead or successor ([archived-send guard](../../docs/archived-send-guard.md)).
  Treat resumed work as a new round (new `.done.rN`, re-read its workspace and claim). Any
  other archived agent stays refused (only the operator's `ADE_ALLOW_ARCHIVED_SEND=<its full id>` resumes it). Resume when the worker's
  context (workspace, claim, files read, rulings) is what the next round needs; route fresh when the task is unrelated, its context
  is stale or large, or it needs another model or effort.
  A handed-off (replaced) agent is never resumed: send to its successor.
- `paseo wait <id> --json` blocks until the agent is idle; classify by the report / `.done` artifacts
  (same meanings as orchestration-practices §5): 0 DONE, 1 unfinished / still running, 3 no report,
  4 BLOCKED (or a pending permission), 124 timed out. Poll with short `paseo wait` / `paseo ls` looks when
  you must not block.
- A lead's background waiter on a worker's done marker passes an explicit timeout:
  `~/src/djbclark-ade/bin/wait-file --timeout 7000 /ABS/<report>.done` with the Bash tool's `run_in_background: true`
  and `timeout: 7200000`. The 1200 s default ends before most code slices finish (2026-11-20: a Move 2 waiter exited 124
  while the worker was still testing); a 124 is not a failure, so check the report's `STATUS:` line and re-arm.
- `paseo ls -a -g --json` (filter on your `ade.*` labels) classifies every slice of the task at once
  against its report paths.
- `paseo ls -g --label ade.task=TASK` shows what runs; `paseo permit ls` the permission cards.
- `paseo send --json --no-wait --behavior queue <id> --prompt "…"` queues a message
  for a running slice. Ask for a named acknowledgment to prove delivery. For a registered-host slice
  (another daemon), use `ade-send-registered` and check its correlated ack.
- **Push on completion (2026-11-09, updated 2026-11-12):** after a slice writes `DONE` and touches `{done}`, it must
  `paseo send --json --no-wait --behavior queue` its requester `done: <title>, <PR URL>` (or
  `done: <title>, <status>[, <report>]`) plus `Please reply: ack <your agent id> <msg-id>`
  (footer rule 22). Prefer `bin/completion-notice --send --requester <lead-id>
  --title TITLE --pr URL` (or `--status` / `--report`) so the shape stays exact.
  For reports across registered hosts, pass `--registered-hosts --msg-id ID`
  and the lead's full UUID. The lead uses `--lead-ack --registered-hosts --worker UUID --msg-id ID`.
  Pass `--done PATH` if both hosts can access the done file. The report sender
  can verify the prompt ack against the effective lead UUID and server from the receipt.
  This is for `paseo run` slices. An Agent-tool sub-agent (its `{lead}` is `main`) skips it: the Agent tool returns its final
  message, and `completion-notice --send --requester main` is a no-op (2026-11-13).
  The worker ends its turn immediately after sending. Requesters prove delivery via dual routes (operator ruling 2026-11-12):
  (a) prompt `ack <worker id> <msg-id>` sent via `paseo send` only once `paseo agent inspect <id> --json` confirms status is `idle`;
  (b) atomic write of `{done}.ack` on disk next to the worker's done file (`bin/completion-notice --lead-ack --worker <id> --msg-id <msg-id> --done <done-path>`). Always **ack, wait for post-ack idle, then archive**: `--lead-ack` waits by default for the worker to ingest the prompt ack and return to `idle` (reporting `post_ack_settled: true|false`; opt out with `--no-wait-post-ack` / `--post-ack-timeout 0`) so an immediate `paseo agent archive` or `ade-worker-run archive-window` does not hit an active-turn refusal. If the worker is already archived, `--lead-ack` refuses with exit `4` (without writing `{done}.ack` or messaging Paseo) so it cannot un-archive the worker; pass `--disk-only` to write only `{done}.ack` for an already-archived worker.
- **Self-archiving finished sessions (operator ruling 2026-11-22; recorded 2026-11-23):** *"sessions that are no longer needed
  should always archive themselves"*. Empirical Paseo behavior: plain `paseo agent archive <own id>` from inside a running
  session fails (`rc=1`, currently running), and `paseo agent archive --force <own id>` immediately interrupts/terminates the
  running turn (dropping anything after it). Once the final report and `done:` notice are delivered and acknowledged (or when
  finishing cleanly), archive via the non-destructive archive-request path (`bin/ade-request-archive`, PR #954) or let the lead
  archive the worker once idle; never run `--force` before final output is delivered and flushed.
- Verify each result against the artifact (the diff, the tests), then record outcomes for
  `route_agent.py calibrate` (ci / review / merged fields in the measured history).

## 5. Worked example

Three independent fixes in one repository, one review:

1. Lead writes `a.md`, `b.md`, `c.md` (one owner per file set, the check each slice runs) and three
   worktrees `~/src/r-a-wt`, `~/src/r-b-wt`, `~/src/r-c-wt`.
2. For each slice, take `route_agent.py plan --kinds code --lead <lead id> --slice <name> --cwd ~/src/r`'s `Choice.dispatch`
   (`ade-worker-run --lead <lead id> --slice <name> --cwd … -- --provider … --no-wait`) and run it with
   `--label ade.name=<name> --label ade.task=fixes` appended
   plus the positional brief (agent and model from the plan; the brief names the slice's worktree `~/src/r-<name>-wt`
   as an absolute path).
3. While they run, the lead does its own part (standing order 3), then `paseo wait` on each agent id.
4. A BLOCKED report: answer with `paseo send --json --no-wait --behavior queue` (same daemon) or the registered-host
   `ade-send-registered` route, or re-brief under a new `--label ade.name=…`.
5. Each DONE slice: confirm it validated its focused changed-file tests on the working machine before pushing (never open or update a PR with unrun tests or "validation deferred to CI"; if `bgrun` exits 3 on a focused changed-file suite, the build slice records `~/src/djbclark-ade/bin/load-watch ci decide DIR local WHY`, installs deps, and runs the focused suite through `bgrun` — CI-first applies only to inordinate installs or full platform builds, `docs/dispatch-footer.md` rule 16; read-only reviews stay under rule 29). Review its diff, push its branch, open the PR; one read-only review per PR through
   `bin/review-launch` (Claude) or a judgment `paseo run` brief that says change nothing, in the same
   WORKER box, its brief naming the slice's worktree.

## 6. Avoid operator permission cards (2026-11-12)

Always launch our own Codex agents with `--mode full-access`, Claude with
`--mode bypassPermissions`, and Antigravity with `--mode full-access`.
`CATALOG_MODE_ID` is an exact ID from the target provider catalog, never a display label.
For Pi, ClinePass, or any provider with no modes: **omit --mode**, including
`--mode default`. Add `--mode CATALOG_MODE_ID` to the example only when the provider exposes that exact ID.
`ade-worker-run` drops explicit modes for a ready modeless catalog with a stderr note;
unknown, unavailable, or malformed catalogs fail before launch when a mode is requested.
If the CLI supplies only nonempty display labels, existing explicit modes pass through
with a validation-limitation note; Paseo validates the ID, and failed-create cleanup applies. Set it at
creation; changing a running agent's mode did not reliably remove old cards.
The locally inspected `ProviderOverrideSchema` has no provider default-mode field.
Omitted modes inherit same-provider parents, or fall through to the provider
for a top-level interactive run (`create-agent-mode.ts`). Do not invent keys
in `~/.paseo/config.json`; no config change or restart is required by this helper.
The Claude enforced review boundary remains separate (`bin/review-launch`).

`bin/ade-auto-permit --lead FULL_LEAD_UUID --log /absolute/path/permits.jsonl`
runs one sweep. The lead itself is excluded even if it matches an ADE label.
Add `--watch --duration 3600 --interval 2` for a bounded watcher.
It allows only descendants of the named lead (not the lead itself), agents whose
Paseo labels include `ade.lead=<that lead's id>` (audit reason `lead-label`; checked by default, no flag
needed, so a lead's env-stripped top-level workers qualify), or agents
matching a repeated `--ade-label ade.KEY=VALUE` selector. Any matching selector
qualifies. The installed Paseo inspect/ls JSON omits arbitrary labels; exact server-side
`ls -a -g --label` filters prove selected labels. A wildcard `ade.*` scan is
not available through this CLI. Supply the labels used by the wave, for example
`--ade-label ade.task=wave7`. Titles, cwd and provider names confer no authority.
Labels are trusted local-agent scope markers, not an external security boundary.

`--all-local` (the checked-in launchd template passes it; operator, 2026-11-13) also admits every agent the local
daemon lists, the lead included (audit reason `all-local`; no `--host`, so no remote agent). In every mode a question
or plan approval for the operator (`AskUserQuestion`, `ExitPlanMode`, Pi/OMP `select|input|editor|confirm`, similar
names; a best-effort name denylist, missing names fail closed) is logged `skip` / `operator-question` and left pending,
and agents of providers outside claude/codex/opencode/pi/omp (ACP-backed) keep their prompts (`unclassified-provider`). An agent labelled `ade.kind=external-review` (it reads outside GitHub text, so a steered one could ask for anything) is never approved, in any mode, and neither is its descendant: logged `skip` / `sensitive-sender`, its requests stay for the lead or the operator. Only that label counts: config/peer-trust.toml ids and title patterns are not read here, and no launcher sets the label yet, so today an unlabelled triage agent is still approved; a child that merely carries `ade.lead` is too, so a worker such an agent launches the normal ADE way (top-level through `bin/ade-worker-run`) is still approved; a child whose Paseo parent chain passes through it is held only if it also lacks `ade.lead=<a lead in the lineage>` and a matching `--ade-label` (those are checked before ancestry).

Only explicit pending `(agentId, requestId)` pairs are allowed; no `--all`.
Failed/malformed discovery fails closed. JSONL records skips, attempts, confirmations
and errors, without tool descriptions, arguments or CLI error bodies. Failed or
unconfirmed writes are never retried through another surface; a later watch sweep
can retry only if the request is still listed pending. Watch checks its deadline
before each sweep; a sweep already running may finish after the deadline. Watch
cycles recheck ancestry and labels; a per-log lock prevents overlapping instances
sharing a log.
Use one log per daemon/wave; do not run competing watchers with different logs.
No daemon restart, installed configuration change or scheduler activation occurs.

Codex full-access maps to `approval_policy = "never"` and
`sandbox_mode = "danger-full-access"`. MCP approval settings are separate:
`mcp_servers.<server>.default_tools_approval_mode` and
`mcp_servers.<server>.tools.<tool>.approval_mode` (`"approve"` preapproves a tool).
Paseo's `applyCodexToolPolicy` explicitly writes per-tool approval values for its
preapproved tools. Inspect those when a graft card persists; this helper does not
edit `site-private`'s `codex/config.toml` or broaden MCP tool policies.

Before committing or pushing a changelog fragment whose bullets carry real PR numbers, run `python3 bin/changelog-fold --repo . --check` and inspect its exit status. A failed check stops the dependent commit/push; fix the fragment first. Fragments require a valid section heading as well as a trailing PR reference on every bullet. The PR number is unknown until the PR exists (2026-11-21: ten agent PRs in three days went CI-red on it), so write `(#PR)` at the end of each bullet, push the branch, and open the PR with `bin/ade-pr-open <gh pr create arguments>`: it runs `gh` through the adversary-marker shim, verifies the number with `gh pr view` (head branch and origin repo), fills `(#PR)` with the real number in the branch's own fragment, runs the check, and commits and pushes that file (`--existing N` repairs a failed fill). `changelog-fold --check` still rejects `(#PR)`, so a skipped fill fails CI.

## Opt-in NATS coordination

For an enrolled lead, get the report `message_id` from
[`ade-coord inbox pull`](../../docs/nats-coordination.md#pull-and-acknowledge-reports-as-the-current-lead)
before passing it to `--lead-ack --msg-id`. Omit `--msg-id` only when the worker
has exactly one pending report.

For explicitly enrolled NATS roles, completion-notice persists stable-ID reports and artifacts; --lead-ack records durable ADE intake plus disk projection and suppresses routine model prompt ack. Processed requires explicit inbox disposition under current authority. See [coordination contract](../../docs/nats-coordination.md); unenrolled paths retain the existing receipt policy.

## 7. Automatic cross-host fleet distribution (2026-12-06)

Fleet distribution is default-on (`config/fleet.toml` + per-host `~/.config/djbclark-ade/fleet.toml` overlay; design in [docs/fleet-load-distribution.md](../../docs/fleet-load-distribution.md)). `route_agent.py plan` automatically prefers healthy non-interactive hosts (`vps-hub`, headless Mac) over whichever Mac is currently marked interactive (`ade-fleet interactive show`), spilling onto the interactive Mac only when non-interactive hosts are full, offline, or lack a required OS, capability, or quality tier (`max_host_rank_tradeoff = 2`; `frontier` pools stay lexicographically primary and use the shared NATS CAS frontier ledger).

Use `route_agent.py plan --mem heavy` for memory-intensive slices, or declare `memory_class = "heavy"` in the repo fleet config.

- **Plan flags:** `--host auto|local|<host>` (default `auto`), `--os any|macos|linux`, `--require-cap CAP`, and `--local-only` (pin to caller host). Use `Choice.dispatch` verbatim — when remote, it already carries `--target-host <host>`.
- **Remote reports & completion:** `ade-worker-run --target-host <host>` creates a `.remote.json` sidecar beside `{done}` and starts `bin/ade-remote-sync` to materialize `{report}` and `{done}` locally before waking the lead. Run `bin/completion-notice --lead-ack --worker <id> --msg-id <msg-id> --done <local-done>` as usual: it mirrors `{done}.ack` to the remote host and verifies remote `Archived` state via `ade-paseo-guard` before sending.
- **Remote archiving:** Pass `--target-host <host>` to `ade-worker-run archive-window`.
- **Interactive host switch:** Switch which Mac stays quiet manually via `skills/fleet-host/SKILL.md` (`bin/ade-fleet interactive set bigmac|mac|none`); never flip it without direct operator request.
- **`bgrun` build/test offload:** `~/ops/site-public-djbclark/bin/bgrun` automatically offloads eligible local builds/tests away from the interactive Mac via `bin/bg-fleet-offload` + `bin/ade-fleet-exec` (default `build_os = "same"`; set `BG_LOCAL_ONLY=1` or `BG_FLEET_OFFLOAD=0` to pin local).
