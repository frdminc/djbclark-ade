# Context hygiene — 2026-10-25

Trimmed 2026-11-07 (slim-down E11); Pi-only third-party TUI 2026-11-08. The live tools are `bin/context-watch`
(how full each running Claude agent is, section 6), `bin/context-budget-check` (what a fresh session costs,
section 7), the cache and compaction cost what-if simulator `bin/claude-cost-whatif` (section 8), and the
Claude nudge hook (`claude/hooks/context_size_nudge.py`, section 2). Compaction for current
clients includes auto-compaction and the explicit agent-invoked
[`ade-self-session`](self-session.md) native request/handoff path (restored
2026-11-12). Self-compaction preserves a checkpoint and requests native `/compact`;
it never claims completion from a send receipt. Self-handoff requires a durable
successor acknowledgement and idle-only predecessor retirement. Pi has no separate
ADE compaction plugin. Section 3 keeps archived OpenCode notes only. The old
pane-typing `self-slash` implementation remains removed; no terminal injection is
restored. Unsupported hosts/providers report their limitation.

Context capacity is a correctness ceiling, not a cost budget. Cached input is
billed again on every request, and Go models debit the same monthly allowance
at different rates. Choose a suitable economical model before trying to save
money by repeatedly compacting an expensive one.

## 1. Natural task boundaries

Terminology clarified 2026-11-04: this section describes controlled **handoffs**.
Continuous protection against unplanned interruption is the separate, planned
[checkpoint contract](checkpoint.md); a boundary handoff alone cannot provide it.

1. At a completed task, write a handoff before beginning unrelated work, **when context is under
   pressure near this session's real compaction wall** (the boundary tier of section 2: wall less 80k,
   187k on the usual 267k wall). Below that tier a finished task alone is no reason to hand off or
   compact (2026-11-21: a lead handed itself off at ~150k with 117k of room left). Write the
   owned Tier 1 log and handoff with absolute paths, branch/head, dirty files,
   unresolved decisions, active job records, unread results and exact next steps.
2. A top-level Paseo-hosted session (`PASEO_AGENT_ID` set) runs the `self-handoff`
   skill; Step 9 defaults to `ade-self-session handoff` with a durable checkpoint.
   The agent launches and verifies its own successor via [self-session](self-session.md),
   including the agent-run fallback when supported; for Paseo-hosted sessions,
   operator typing is never the fallback. Outside Paseo (`PASEO_AGENT_ID` unset/blank,
   operator ruling 2026-11-25, Carried #122), there are two modes: in a genuine Herdr pane
   (`HERDR_ENV=1` + `HERDR_PANE_ID`), complete `/self-handoff` Steps 0–7 locally and either
   launch an automated Herdr successor tab via `bin/ade-herdr-handoff` ([self-session Section H](self-session.md#h-automated-herdr-self-handoff-binade-herdr-handoff-2026-11-25))
   or let the operator run `/new` then `/baton <exact Tier 1 pointer>` (or `/baton`) manually;
   in a standalone non-Paseo / non-Herdr terminal, complete `/self-handoff` Steps 0–7 locally,
   skip Steps 8 and 9, and let the operator run `/new` then `/baton <exact Tier 1 pointer>`
   (or bare `/baton` when workspace resolution is unambiguous), keeping all `session-handoff`
   live-owner checks intact.
   A dispatched slice may hand off its own task with a durable checkpoint and
   scope/ownership coordination, but must never clear or archive its parent. The native
   self-session helper takes its predecessor only from its own Paseo identity.
3. Never throw away an unsent draft, interrupt a running worker, or reset before
   the handoff is durable. Re-arm existing jobs instead of launching their
   work again. A failed lifecycle operation is reported, not retried in a loop.
4. A larger fixed instruction/tool baseline is not removable conversation.
   Repeated compactions of that baseline waste tokens. Preserve the handoff,
   reduce the attached instructions/tools, or continue on a suitable model.

## 2. Earlier Claude nudges

The Claude hook warns after 32,000 tokens of growth (the early tier: delegate; do not manually
trigger `/compact` solely for this early warning, letting normal harness auto-compaction handle
routine pressure, updated 2026-11-30 per Issue #1105) and suppresses repeated warnings within a
tier. These warnings do not interrupt a turn or clear context.

**Tiers scale with the session's real wall (2026-11-21).** The hook computes the wall at run time
(`compaction_wall`): min(configured window, the model's own window) less the 33k buffer. Configured:
`CLAUDE_CODE_AUTO_COMPACT_WINDOW` (the hook is a child of the session, so it sees the session's own),
else `modelSettings[<model>].autoCompactWindow`, else `autoCompactWindow` of `~/.claude/settings.json`
(read once per run); the model comes from the transcript's newest assistant record. Model window: 1M
for a `[1m]` id, 200k for Haiku. Settings with no window and an unknown model: 1M when settings
`model` carries `[1m]`, else the 300k fallback, so an unreadable or unknown setup behaves as before
(wall 267k). `bin/context-watch` imports the same function, so there is one copy. Every handoff and
compact tier derives from that wall:

| Tier | Where | On a 267k wall | On a 967k wall (`[1m]`, no window) |
|---|---|---|---|
| early (delegate; no manual `/compact`) | +32k growth from the floor | unchanged | unchanged |
| boundary (once per session id: "at the next task completion, if work remains, run self-handoff Step 9 yourself"; long-lived roles prefer compaction + ledger) | wall - 80k (`BOUNDARY_HEADROOM`), never below 120k, never above the hard tier | 187k (was a fixed 120k) | 887k |
| hard / ask | wall - 50k (`ASK_HEADROOM`), by total only; repeats while at/above hard tier (`ask_repeat`, every 60 s on `PostToolUse` and every `UserPromptSubmit`), plus full level-climb ask every 100k | 217k | 917k |
| Hermes page | once per climb at the hard tier (`level >= 2`, 2026-11-24; `PAGE_TOTAL_MIN` 400k / `PAGE_GROWTH_MIN` +300k kept as fallback for huge windows), plus one ping if auto-compaction occurs after a missed hard handoff (skipped for long-lived roles) | 217k (once) + post-compact (once) | 917k (once) + post-compact (once) |

**Long-lived roles (2026-11-30, Issue #1105).** Roles listed in `ADE_LONG_LIVED_ROLES` (comma-separated,
case-insensitive, default `keeper`; an empty or whitespace value disables long-lived treatment so all
seats receive standard handoff guidance; `*` is not a wildcard) prefer normal harness auto-compaction
plus durable external ledger state over re-rolling into a fresh seat. The hook resolves the session's
role with zero subprocesses: `ADE_ROLE` env first (launchers of initial long-lived seats that were not
born from a handoff should export it), else a local scan of regular `handoff-*.json` files (`<= 256 KiB`,
symlinks skipped) under `ADE_SELF_SESSION_STATE` (default `~/.local/state/djbclark-ade/self-session`)
sorted newest-first for the first record whose `successor` matches the UUID-gated `PASEO_AGENT_ID`
and carries `identity.labels["ade.role"]`; a positive match is cached per Claude session id in
`~/.claude/state/context-nudges.json` (an empty result is not cached permanently). Long-lived seats
receive compaction-first guidance at the boundary/hard/repeat tiers (without the mid-task handoff
footer), send a role-aware Hermes notice instead of a Step 9 transfer page, and skip `handoff_due`
recording and post-compaction overdue handoff reminders.

A small configured window cannot loop handoffs (adversary L1, PR 862; queue #98, 2026-11-24): the hard
tier never sits below `ASK_FLOOR` (80k, above a fresh session's own 46-71k), and a wall at or under it
(a window of 113k or less) has no handoff tiers at all; Claude Code compacts first. For windows of
~114k-163k (wall 81k-130k, where `ask_total` clamps to `ASK_FLOOR`), handoff tiers also require at
least `ASK_MIN_GROWTH` (16k, ~2 tool rounds) since the session baseline so a successor starting above
80k does not immediately re-hand-off on turn 1.

The old growth trigger for the hard tier (`ASK_GROWTH`, +140k from the floor, about 175k for a low
floor) is gone: it told a lead to "hand off" with ~90k of room left. The 80k boundary headroom is
about ten tool rounds ahead of the hard tier's own 50k; there a handoff (a fresh session re-writes
~46k) beats the compaction that is certain to follow (~72k re-written plus a summariser call, ~104k
left behind), and earlier than that a handoff only throws away a cache that still has room to pay
back. The 120k floor stays because compacting at 200k or less simulated a net loss. The boundary and hard texts print the computed wall and the tokens left, keep the 2026-11-14
ruling in Paseo mode (`PASEO_AGENT_ID` set: when handing off, do it yourself; never hand the
operator a `/new`), switch to Herdr mode when `PASEO_AGENT_ID` is unset/blank and both
`HERDR_ENV=1` and `HERDR_PANE_ID` are set (Carried #122 Phase 2, 2026-11-25: run `/self-handoff`
Steps 0–7 locally, then either `bin/ade-herdr-handoff` for an automated Herdr successor tab or
manual `/new` + `/baton <exact Tier 1 pointer>`), and switch to standalone local-handoff guidance
otherwise (`PASEO_AGENT_ID` unset/blank and not in Herdr: run `/self-handoff` Steps 0–7 locally,
skip Step 9, let the operator run `/new` then `/baton <exact Tier 1 pointer>` or `/baton`),
and say that a finished task alone
is no reason to hand off or compact below the boundary tier. The total-based hard tier also covers
regrowth after a compaction (floor ~104k). The hook runs under `UserPromptSubmit` and, where the settings
register it (2026-10-29), `PostToolUse`; its text tells the agent how many tool rounds fit
before the wall and says it runs on prompt submit and between tool rounds (at most every
`POST_TOOL_CHECK_SECONDS` seconds).
A compaction written mid-turn (followed by more tool rounds, so no boundary is the newest record) is
found by searching every byte appended to the transcript since the previous prompt, as raw bytes in
1 MB chunks (cap 64 MB, then the last 2 MB); only a `system` `compact_boundary` record counts.

As of 2026-10-29, `claude/hooks/context_size_nudge.py` supports both
`UserPromptSubmit` (plain-text stdout) and `PostToolUse` (JSON
`hookSpecificOutput.additionalContext`). `agents/claude/settings.json.tmpl` registers both
(`PostToolUse`: matcher `*`, `hook-deadline 2`, timeout 20; `UserPromptSubmit`:
`hook-deadline 4`). Nothing applies the template (`agents/README.md`), so the live
`~/.claude/settings.json` gets the same entries by hand (order 11), after this code is
on the shared checkout the hook symlink points at (the sub-agent guard below must be
live first); until then the live file may run the hook on prompt submit only.
`ade-install doctor` / `just install-doctor` (2026-11-09) detects a missing registration
versus the template and prints that hand-apply hint; it never writes the live file
(queue Carried #10). Owner of the live edit: the operator (or a lead with an explicit
yes). As of 2026-11-01 one machine's live file had the `PostToolUse` entry; re-check with
doctor after any settings rewrite.
PostToolUse checks read the transcript at most once every `POST_TOOL_CHECK_SECONDS`
seconds per session; a wall-clock rollback permits a fresh check. A PostToolUse call
that carries an `agent_id` (a sub-agent's or an in-process agent-team teammate's tool
call; for a sub-agent Claude Code fires the same hooks with the parent's `session_id` and
transcript) is ignored before the throttle stamp, so it cannot spend the top-level
session's one-shot notes; a long-lived teammate therefore gets no PostToolUse nudge. Unrelated or non-string event
names are ignored; an omitted event name keeps the UserPromptSubmit default.
Each emitted early, ask, embedded mid-task, hard-repeat (`ask_repeat`), post-compaction
handoff-due (`post_compact_handoff_due`) or boundary note appends a JSON line to
`~/.claude/state/context-nudge-log.jsonl`, including UTC timestamp, session ID,
event, level, total tokens, growth and kind. An absolute `CONTEXT_NUDGE_LOG_PATH`
overrides the log path; relative overrides are ignored. A new log has mode 0600,
and opens reject symlinks where O_NOFOLLOW is available. Compaction resets the
floor and climb level, preserves this history, and — when the session had already
reached the hard tier (`level >= 2`) before compacting (2026-11-24, `e0d271f5` fix) —
persists a `handoff_due` record (`peak`, `wall`, `level`, `compacted_at`, `paged`) in
`context-nudges.json` across the reset so subsequent post-compaction `UserPromptSubmit`
and `PostToolUse` turns (rate-limited by `HARD_REPEAT_SECONDS` = 60 s on `PostToolUse`)
keep directing `/self-handoff` (`kind="post_compact_handoff_due"`) and send one
operator `hermes-ping` for that compaction until a fresh `session_id` starts.
While still at or above the hard tier (`level >= 2` and `fired >= 2`), the hook also
re-emits an escalating reminder (`kind="ask_repeat"`) on `UserPromptSubmit` and every
`HARD_REPEAT_SECONDS` (60 s) on `PostToolUse` instead of going silent until `+100k`,
and triggers a once-per-climb detached `hermes-ping` as soon as `level >= 2` fires.
`claude/hooks/precompact_handoff.py` best-effort reads `~/.claude/state/context-nudges.json`
(`O_NOFOLLOW`, 1 MiB cap, fail-silent, strictly exit 0) and stamps `pending_hard_handoff: true`
and `pending_hard_peak: <int>` into the sidecar checkpoint YAML frontmatter plus a one-line
body note whenever the compacting session already had `level >= 2` or `handoff_due`.
at about 2 MiB the log rotates to a single `.1` backup. This records emission,
not whether the model acted on the note. Logging errors are ignored, and the
hook retains its two-second deadline. As of 2026-10-29, the usage tail reader
skips lines without usage/boundary needles and rejects at most 64 candidate
records across its 128 KiB and 2 MiB windows, without re-counting the first
window's complete lines. Exhausting that budget returns no
measurement (no nudge) rather than an older usage block; a later check retries.
An absent measurement does not advance the saved transcript size. Shared state
saves use unique temporary files in the same directory and atomic replacement.
On POSIX, a sibling lock serializes the full read/modify/write; acquisition uses
non-blocking flock attempts for at most 200 ms. If the lock is busy, unavailable
or unsupported, the hook proceeds without it: saves remain atomic, but a concurrent
update may be lost. Lock opens also reject symlinks where O_NOFOLLOW is available.
While holding the lock, each check inspects at most 128 directory entries and
removes matching `context-nudges.json.*.tmp` files older than a day; fresh files,
symlinks and directories are preserved. The two-second alarm still covers the entire hook.

Claude's existing `autoCompactWindow` stays at 300,000. Measurements that motivated
its growth and cooldown guards showed substantial summary/cache-write overhead;
lowering that window indiscriminately can cost more. Those Claude measurements
must not be presented as (archived) OpenCode Go prices or compaction thresholds.
A 2026-11-30 review (the Claude lead, Fable, and the djbclark-ADE lead) was
unanimous to keep 300,000. Raise it only per model or launch, on evidence (for
example Fable at about 400k after 20+ compactions in one session), never
globally. See `~/ops/site-private-djbclark/memory/feedback_self_compact.md`.

**Per-model windows (2026-12-05, issue #1301; the "400k limit" some sessions showed).** The 300,000
above is the top-level `autoCompactWindow`, and Claude Code ranks a per-model value above it: a
window saved for the current model in `modelSettings[<model>].autoCompactWindow` beats the top-level
key in the same file ([model-config docs](https://code.claude.com/docs/en/model-config)).
The value `"auto"` there means "the window Anthropic tuned for this model". For a model with a native
1M window, `auto` is **400K**, so the session compacts near 367K and its context readout shows a
400k limit ([Compaction near 400K on a 1M model](https://code.claude.com/docs/en/model-config#compaction-near-400k-on-a-1m-model)).
Claude Code itself wrote those `"auto"` entries into `~/.claude/settings.json` (its one-time
"Autocompact now defaults to 400k tokens" prompt, or `/autocompact auto`), not our template, so on
2026-12-05 about a dozen entries (`claude-sonnet-5-5`, `claude-opus-5-5`, `claude-fable-5*`, haiku,
mythos, older opus) silently overrode the 300k. Precedence, highest first (same docs): the
`CLAUDE_CODE_AUTO_COMPACT_WINDOW` env var, the `--autocompact` flag for one launch (it beats every
settings scope), settings scopes by their usual order (managed first), and within one file the
per-model `modelSettings` entry (`/autocompact N`) over the top-level `autoCompactWindow`; with none
set, the model default (`auto`).

The fix is in `bin/ade-settings-apply` (`docs/claude-settings-apply.md`, rule R2c): the template
gives every `modelSettings` entry `"autoCompactWindow": 300000`, and the apply rewrites a live
per-model value that is exactly `"auto"` to the template's window for that model, else the
template's top-level 300000, also for models the template does not list. A live number (a window
chosen with `/autocompact 500k`) is a deliberate choice and is never touched. `ade update` re-applies
this, so an `auto` that Claude Code writes again (a fresh model id, the 400k prompt) is corrected at
the next update, not at once; answer that prompt with **Keep** or close it.
`context_size_nudge.py` and `context-watch` still read `"auto"` as unset (section 6 item 2), so they
scored such a session against 267k while Claude Code compacted near 367k; with no `"auto"` left in
live settings the two agree.

### 2a. Per-session window exception (built 2026-12-05, issue #1301 part 2)

Operator decision 2026-12-05: build the launch-time exception. The default stays 300000 everywhere; one
session can run larger only through a request, a fresh operator approval, and a handoff. No approval, no
exception (fail closed). Nothing in the live `~/.claude` changes and no setting persists.

1. **Request** (the agent that wants the room): `bin/ade-window-exception request --window 600000 --reason "<why>"`
   (`--agent` defaults to `PASEO_AGENT_ID`; window `300001..1000000`; reason one line, 200 characters; a request
   is valid 24 h by default, `--ttl-hours`). It prints an id `wx-<12 hex>`.
2. **Approve** (the operator, one click on Allow): `bin/ade-window-exception approve ID` shows agent, window, expiry
   and the reason in a `sudo-ask --no-window -k` Allow dialog (same design as `ade-merge-ready approve-post`: scrubbed
   env, never skipped by a flag, env var or open approval window, never a pasted GO line) and records the approval only
   when it succeeds. The real gate here is the mouse click on Allow: sudo-ask ends with `sudo -k /usr/bin/printf`,
   which is NOPASSWD on this machine, so no Touch ID is asked (2026-12-05, PR 1325 review F2). sudo-ask and the
   ledger directory are found through the password database, never `$HOME` (an agent can repoint it), and a missing
   sudo-ask REFUSES: there is no `sudo -k /usr/bin/true` fallback, which is NOPASSWD here, shows no text and would
   record an approval nobody gave (F1). The reason is limited so the dialog is never cut at sudo-ask's 700
   characters (an apostrophe costs 4 there, F3). The agent runs the command itself (`~/CLAUDE.md` item 10); the
   operator clicks.
3. **Launch**: `bin/ade-self-session handoff --window-exception ID ...` checks, before anything is created, that
   the exception is approved, unexpired, unused and bound to the handing-off agent, and that the successor is
   Claude. Then `paseo agent run --env CLAUDE_CODE_AUTO_COMPACT_WINDOW=<window> --label ade.window_exception=ID`.
   The env var beats every settings scope, `--autocompact`, `/autocompact` and `modelSettings`
   ([model-config](https://code.claude.com/docs/en/model-config)); `--autocompact` is not used because Paseo
   cannot pass a Claude CLI flag. The handoff record carries `window_exception`, the successor prompt says so, and
   the ledger line `consumed` (single use) names the successor. Single use is taken BEFORE the launch: under the
   ledger lock the handoff appends `reserved` (bound to the handoff token), and `reserved` is not usable. A launch
   that times out, returns a bad receipt or fails to write `consumed` leaves the exception spent (it is never released
   to `approved`): the agent files a new request and the operator approves it again (F4). A later handoff of that successor starts at 300000
   again unless it gets its own exception.
4. **Ledger**: `~/.local/state/djbclark-ade/window-exceptions/ledger.jsonl` (`ADE_WINDOW_EXCEPTION_STATE`
   overrides), append-only, mode 0600, flock-guarded: `requested` (agent, window, reason, expiry, digest),
   `approved` (digest must match; `approved_by`), `reserved` (digest, handoff token), `consumed` (successor; only after a `reserved` line carrying the same handoff token). The first valid `requested` line for an id wins;
   an approval with another digest, torn or absurdly nested lines and unreadable files grant nothing. It is a record, not a lock
   against a same-user agent that edits the file; the dialog is what the operator actually approves.
5. **Readers**: the hook already reads the session's own `CLAUDE_CODE_AUTO_COMPACT_WINDOW` (it is a child of the
   session). 2026-12-05 fix: it now parses what Claude Code parses (`600000`, `500k`, `1M`, below 100000 counts as
   100000, junk and `0` ignored) where it used to take only a plain whole number, so a numeric exception sets the
   wall, boundary and hard tiers exactly (600000 gives wall 567k, 1M gives 967k). `bin/context-watch` cannot see
   another agent's env, so for a Paseo agent that is the `consumed` successor of an exception it scores against the
   ledger's window (`compaction_wall(..., launched_window)`) and the line gains `window exception wx-...` (JSON
   `window_exception`). Anything unknown stays on the default.

Limits, stated: (a) the ledger window is the LAUNCH value; Paseo may drop `--env` on a resume or daemon restart
(inferred, memory note `reference_paseo_claude_context_window_controls`, untested), after which Claude compacts at the default
again while `context-watch` still shows the exception; only the session's own hook is exact then. (b) `--env` on
`paseo agent run` for a Claude agent is not yet proven live end to end; the tests prove the argv, the ledger and the
readers, not Claude Code's behaviour. (c) The exception cannot exceed the model's own window (a 200k model stays
200k: the hook caps it). (d) Option 1 of the earlier proposal, the operator typing `/autocompact N`, stays his own
manual path.

## 3. Archived: native OpenCode compaction (not a live TUI)

> **Archive (2026-11-09).** OpenCode is not a current TUI under the Pi-only
> ruling (2026-11-08; `docs/queue.md` item 36). Keep this section for the
> `opencode-plugins/go-context` tree and Wave 6 cleanup. Do not launch OpenCode
> or teach `ade_compact` as a live path; use Claude/Pi auto-compaction and
> handoff instead.

When OpenCode was still a live client, its V2 compaction API ran at a safe
point (including ACP sessions). Do not type Claude slash commands into a
presumed parent terminal. The [native Go context plugin](../opencode-plugins/go-context/README.md)
warned at 64k and compacted at 96k plus 32k growth (hard trigger 128k) for
routine models; costly models warned at 32k, compacted at 64k plus growth and
hard-triggered at 96k. Those were local initial policy values, not vendor
recommendations. Use current input plus cached reads/writes; lifetime token
totals and output totals do not measure current context.

The plugin added the `ade_compact` tool, scoped by the native tool context, for
manual native compaction. It never rewrote shell or JavaScript source before
permission matching. (A host controller, `self-slash`, could call the same
guarded RPC until 2026-11-06.) `ade_compact` used the **same** provider/session
verification, durable pending state, cooldown and ineffective-baseline block as
automatic compaction. No separate shell cooldown or direct compact endpoint was
used. ACP launches scrubbed both inherited session ID and native directory.
Model/provider switches preserved session-level pending, cooldown and retry
blocks; changing models could not admit another summary charge. Acceptance was
not completion; native compaction events confirmed completion. An uncertain
write was persisted and never blindly retried; a failed lookup was only a read
failure, eligible for retry after the cooldown. (The `self-slash` helper's
`--dry-run` and its refusal when the plugin was unavailable went with
`bin/self-slash`, slim-down E4, 2026-11-06.)

Native compaction did not accept the Claude `/compact <focus>` syntax here.
Save the focus in the checkpoint first. `/new`, `/clear` and `/reset` through
the scoped native path failed closed: a native reset needed both a durable
owned handoff and a supported, acknowledged successor/baton path. A successful
compaction request alone was not that evidence. The successor path remains a
top-level `env -u PASEO_AGENT_ID -u PASEO_AGENT_CWD -u PASEO_WORKSPACE_ID paseo run …` (a new lead with its own
placement, not a worker in a `WORKER …` box, `docs/workspace-layout.md`) that archives its
predecessor once it answers (`skills/self-handoff` Step 9; `self-slash --finish --successor`
went 2026-11-06).

OpenCode V2 settings were `compaction.auto`, `compaction.keep.tokens` and
`compaction.buffer`; `agents.compaction.model` chose its summarizer. The
buffer is relative to model capacity, not an absolute cost cap. Do not copy V1
`reserved` or pruning settings into V2. Background compaction was not enabled as
a cost optimization: an unused speculative summary still costs tokens.

## 4. Verification (archived OpenCode probes)

On 2026-10-25 the actual guard loaded on an isolated OpenCode 2.1.4 server and
answered its read-only status RPC (`ready: true`, no probe session known).
The native `self-slash` path (removed 2026-11-06) also reached the guard and refused a nonexistent
session through the real RPC transport. Both probes used a temporary HOME and
private server, with zero inference or compaction calls. This verified setup
and transport, not a paid production compaction or real event sequence.
A cold plugin listing did not initialize plugins; checking that proxy alone
would have produced a false negative. Native RPC schemas also reject regex
patterns by default, so the guard validates session IDs in code. Isolate shell
startup too (`BASH_ENV=/dev/null`, no `ENV`) in native test wrappers; a user
startup file can replace the test PATH.

Offline tests of the archived plugin use fake native APIs and separate temporary
session state. Cover provider/session identity, concurrent and duplicate
requests, uncertain writes, compaction completion, out-of-order usage,
fixed-baseline loops and parent lifecycle protection. Do not make paid inference
requests just to test a guard. Live Claude nudge tests remain the current path.

Local focused tests use the full `bg` path. Record the explicit decision first. Recording `local` or `pending` needs djbclark's
approval (operator ruling 2026-11-15; `bg` runs both here, so `pending` is gated exactly like `local`): `load-watch ci decide DIR local "why"` opens the `sudo-ask --no-window -k` Allow dialog and Touch ID (since 2026-11-23 `--no-window` refuses silent bypass via `--gate sudo-ask` and fails closed if an older `sudo-ask` rejects it), the same
fresh authentication as `bg approve-local`, and records nothing when it is denied, cancelled or cannot be shown (no GUI session,
`~/.local/bin/sudo-ask` missing). Each answer is logged in `~/.local/state/bg/approvals.log`. A live any-command `bgrun approve-local` ticket
(`bgrun approve-local --for 7h`, one Touch ID; operator ruling 2026-11-21: one fingerprint good for N hours) covering the directory stands in for the dialog
for `local` only: `load-watch ci decide` asks `bgrun approve-local check DIR` first, and on exit 0 records the row as `[ticket ID] why`, logs `lw-local-ticket` with `ticket=ID` and prints the ticket id and expiry. Such a row lasts only while a live ticket covers the directory: `ci check` treats it as undecided as soon as `bgrun approve-local check DIR` fails for the directory being run (and for the row's own directory), whether the ticket expired or was revoked; any later covering ticket keeps it alive, since the row names only the ticket that recorded it. Changing its note needs the dialog. A ticket never overwrites a `ci` decision and never records a `DIR/*` glob row.
Otherwise, for that exact same non-glob, non-`ci`-override `local` scope, an open sudo-ask approval window (`approval-gate check --gate load-watch-ci-local`, 2026-11-23; binary from `ADE_APPROVAL_GATE_BIN` or `~/.local/bin/approval-gate`, fail closed unless exit 0 with valid `ttl >= 1` and `expires_epoch > now` on stdout) also stands in for the dialog: `load-watch ci decide` records the row as `[window <expires_epoch>] why` and logs `lw-local-approval-window` with `gate=load-watch-ci-local`. `ci check` treats a `[window <expires_epoch>]` row as undecided once `now >= expires_epoch` or `approval-gate check` no longer succeeds (natural expiry or `sudo-ask --revoke`), and editing a window-tagged or expired ticket-tagged row's note cannot silently promote it to permanent.
A ticket narrowed to one command, no ticket (exit 1), a missing directory (exit 2), a timeout, a missing bgrun, or a closed/invalid approval window fall back to the `sudo-ask --no-window -k` dialog; `pending`, `DIR/*` globs, and overriding an existing `ci` row always ask via `sudo-ask --no-window -k`. `ci` decisions, reads and
an existing permanent row of the same mode (a new reason or note) stay ungated; `ci` over `local` or `pending` is ungated too.
**Optional decision expiry (2026-12-18, #1073).** Prefer bounded temporary decisions when local runs are only needed for a short review or task: pass `--ttl DURATION` (bare seconds `>= 1`, or suffixed/compound units `s`/`m`/`h`/`d`/`w` such as `30m`, `2h`, `7d`, `1h30m`) or `--expires-at TIMESTAMP` (ISO-8601 UTC with `Z` or explicit offset, or integer epoch seconds, strictly in the future; mutually exclusive with `--ttl`; invalid, past, conflicting, or non-`decide` uses exit 2 before prompting or writing). `ci decide` shows `(expires <UTC>)` in the `sudo-ask` dialog and writes an optional 5th `expires_at` (ISO-8601 UTC) column to `~/.config/load-watch/ci-only.tsv`; existing 3- and 4-column rows without `expires_at` stay permanent. Once `now >= expires_at` (or if a non-empty `expires_at` is unparseable, fail closed), `ci check` and `ci status [--json]` treat the row as undecided (falling back to implicit `ci` on Linux hosts without `sudo-ask`), `ci list` marks it `expired`, `ci-only check`/`list` and incident briefs treat it as inactive, and `ci rm` still removes it; active rows report `expires_at` in `ci status [--json]`. Editing any time-limited `local` or `pending` row (active or expired) always requires fresh approval so a same-mode edit can never extend, revive, or promote it to permanent; `--ttl`/`--expires-at` never extends a `[ticket]` or `[window]` row past its own expiry or revocation; and an expired `local` row cannot shadow a covering active `ci` decision in ticket/window checks. Try `ci` first; ask djbclark for `local` (with `--ttl` when temporary):

```bash
~/src/djbclark-ade/bin/load-watch ci decide /absolute/worktree local "Small offline focused checks; full matrix on GitHub" --ttl 2h
~/.local/bin/bgrun bin/pytest -q tests/test_go_context_plugin.py
# Hook suites share a module basename: run separately to avoid import collisions.
~/.local/bin/bgrun bin/pytest -q tests/test_context_size_nudge.py
~/.local/bin/bgrun bin/pytest -q claude/hooks/handoff-tools/tests/test_context_size_nudge.py
```

### Linux hosts without `sudo-ask` default to `ci` (operator ruling, 2026-12-17)

`sudo-ask` (Allow dialog + Touch ID) is Mac-only, so a host that is not macOS and has no `sudo-ask` (not on `PATH`, not at
`~/.local/bin/sudo-ask`; for example `vps-hub`) can never record `local` or `pending`. There an undecided directory counts as
decided `ci` (implicit, reason "linux host without sudo-ask: CI-first by default (operator 2026-12-17)"): `load-watch ci check DIR`
prints `ci`, the reason and the key `implicit:DIR`, and `load-watch ci status DIR [--json]` labels it `source: implicit`
(`explicit` for a recorded row, `none` for undecided). `bgrun` then takes its normal `ci` path (a full build goes to CI, a targeted
run stays here) and no longer prints the `local` / `approve-local` Touch ID hints, so agents need not hand-record `ci` per worktree.
An explicit recorded row (`ci` with a real CI command, or a hand-written `local`) still wins; `ci decide DIR local|pending` there exits 1
and says CI is the default; macOS and any host with `sudo-ask` are unchanged. `LW_LINUX_CI_DEFAULT=1|0` forces the default on or off (tests).

### macOS CI fallback (operator ruling, 2026-11-12)

CI remains first. A macOS job that is especially slow on CI, or failed/was cancelled,
may run locally through `~/.local/bin/bgrun` only at 1-minute
machine load <=16 **and** without host memory pressure. Linux/other heavy jobs stay on CI;
a macOS PR leg still requires an explicit request. Slots and parallelism caps remain in force.

**Host pressure, trust, and two-failure threshold (2026-12-01, issues #1144 & #1179; replaces the 2026-11-12 "one failure / two failures bypass"
steps).** `ci route` never answers `bypass`: `bgrun` turned that into no load wait at all, so a runner-capacity
outage (two failed or cancelled runs) started local builds on a starving host. `capacity`-classified attempts
intentionally stay out of legacy `load-watch ci route` and route strictly through `ci-capacity-fallback decide`
(`load-watch ci fallback`, `docs/ci-runners.md` sections F–G). Legacy `ci route` requires at least `2`
recorded hosted failures/cancellations (a single failure stays `ci`) or `slow`, always checks detached HEAD even when
`--branch` is passed (enforcing the stricter of observed and claimed branches), denies `local_allowed = false` jobs,
hosted-only branches/tags, `refs/pull/` tracking refs (`gh pr checkout`), and opted-in branches without a trusted
host-anchored `github.com` `refs/heads/` upstream tracking remote (`wait denied`),
and reads `admit`'s memory gates (compressor churn, available memory, swap-ins, page-ins) itself, because `bgrun`'s
`16` gate looks at the load alone; a reading that cannot be taken counts as pressure. A withheld fallback prints
`wait denied`, `wait load`, or `wait pressure`, which `bgrun` does not accept: it carries on CI-first (a targeted test
run stays here behind the full `admit` gate; a build goes to CI or exits 3) and does not queue for the fallback. Run it
again when the host is calm. `bgrun` reads the route once, so memory pressure that starts after that answer is not seen
by its `16` gate.

`ci decide` still records the repo-wide `ci|local|pending` policy. Job retry state
is separate: `ci record DIR --job NAME --platform macos|linux|other --attempt ID
--result failure|cancelled|success|slow`. Use a distinct CI run/job id per attempt;
re-recording the same id updates it without counting twice. Linked worktrees
share their main repository's job history; separate jobs and platforms never do.
Re-reporting an attempt preserves its original order. Success resets the failure count and persisted slow flag. An unknown or timed-out verdict
must not be recorded as a failure. History is serialized and atomically saved in
`LW_STATE_DIR/ci-attempts.json` (the normal load-watch state directory by default).

`ci route DIR --job NAME --platform macos|linux|other [--slow]` prints three TSV
fields: route (`ci|local|wait`), gate (`-` with `ci`, `16` with `local`, `load` or `pressure` with `wait`), failure
count; exit 0. A macOS answer takes about 2 s (two memory samples).
`--slow` says this invocation is especially slow on CI without recording an
attempt. Missing job/platform (or attempt/result for record) exits 2.
`bg` callers set `BG_CI_JOB` to that same stable job name and `BG_CI_PLATFORM=macos`;
Swift/Xcode commands default to macos. Set `BG_CI_SLOW=1` for the slow case.
Set `BG_CI_ATTEMPT` to a known CI run/job id to record a definitive offload
success/failure automatically; without it, use `ci record` with verified evidence.
Cancelled runs require an explicit `ci record --result cancelled`, since the offload
exit code also covers unknown verdicts. The default job name is the original command
and arguments when `BG_CI_JOB` is unset. The fallback is evaluated per invocation; it never changes the repo's policy.

```bash
~/src/djbclark-ade/bin/load-watch ci record /absolute/worktree --job xcode-tests --platform macos --attempt RUN-JOB-ID --result cancelled
BG_CI_PLATFORM=macos BG_CI_JOB=xcode-tests ~/.local/bin/bgrun swift test
```

## 5. Primary sources (archived OpenCode docs)

1. [OpenCode V2 compaction](https://opencode.ai/v2/docs/compaction): safe-point
   scheduling, recent-tail retention, completion events, fixed-baseline limits
   and speculative summary cost (historical reference only).
2. [OpenCode Go usage limits](https://opencode.ai/v2/docs/console/go/#usage-limits)
   and [allowance accounting](https://opencode.ai/v2/docs/console/api/inference/#cost)
   (historical; Go/Zen pools migrate through Pi acceptance, not the OpenCode TUI).
3. [OpenCode V2 plugins](https://opencode.ai/v2/docs/plugins): native server
   hooks and plugin discovery. Check the installed SDK against these docs only
   when touching the archived `opencode-plugins/` tree; similar V1 names do not
   establish a V2 hook contract.

## 6. Live readout: `bin/context-watch` (2026-10-28; nudge bands 2026-11-09)

`bin/context-watch` lists Paseo agents with measured context, fullest first, and includes an
unknown row when it cannot read an agent's size. Claude's ceiling is its auto-compaction wall.
For Claude, Paseo Desktop's own meter divides by the model-manifest window (often 1M) and ignores
`autoCompactWindow` (upstream [getpaseo/paseo#4949](https://github.com/getpaseo/paseo/issues/4949),
open 2026-10-28). The meter fix belongs upstream; this tool is the in-repo live readout that
scores against the real autoCompact wall and labels the nudge tier the Claude hook would use.

```
d3df4a46 sudo-secretspec secrets-collect low findings 241k/267k (90%) hard · wall in 26k · paseo~24%
c7fbc11d ade-ops-pt 153k/267k (57%) boundary · wall in 114k · paseo~15%
```

The band is `ok` / `early` / `boundary` / `hard` / `wall` (same ladder as
`claude/hooks/context_size_nudge.py`): `wall` at or past the autoCompact ceiling; `hard` within
`ASK_HEADROOM` (50k) of that ceiling (growth no longer makes it hard, 2026-11-21); `boundary` from
the ceiling less `BOUNDARY_HEADROOM` (80k), at least 120k (187k on a 267k ceiling), both from the
hook's `_tiers`; `early` only when
`~/.claude/state/context-nudges.json` has a baseline and growth past `EARLY_GROWTH` (32k).
`paseo~N%` is what the wrong Desktop meter would show (tokens / manifest window: 200k for Haiku,
1M otherwise), so a line that reads 90% real / `paseo~24%` is #4949 in one glance. Flags:
`--json` (list of records for scripts; adds `nudge_band`, `nudge_level`, `nudge_growth`,
`paseo_window`, `paseo_pct`), `--min-pct N` (hide emptier agents and unknown sizes; compared
unrounded), `--min-band BAND` (hide agents below `ok|early|boundary|hard|wall` and every
unknown size), `--source auto|paseo|pi|recent`, `--recent-minutes M` (both numbers finite and not
negative, else exit 2). Read-only, writes not even bytecode, exit 0 always (2 for bad usage).
Titles and cwd go through `context-watch`'s `clean_text` (copied from the removed `fleet.py`,
2026-11-06) onto one line; ids must be uuids. It is not wired into `fleet-watch` or
`settings.json`.

1. **Tokens.** The newest non-sidechain assistant usage block of the session transcript,
   `input + cache_read + cache_creation`: `_last_context_tokens` of
   `claude/hooks/context_size_nudge.py`, imported from the same checkout, so the nudge hook and this
   readout read one number. A transcript whose newest record is a `compact_boundary` prints
   `compacted` (no request since); an unreadable one prints `?`. Only the last 2 MB of the transcript is
   read (the hook's limit): an agent whose newest usage block is further back (one turn of huge tool
   output) prints `?` although the transcript is fine.
2. **Ceiling, per agent.** The hook's `compaction_wall` (one copy since 2026-11-21): the agent's window
   minus `AUTO_COMPACT_BUFFER` (33,000). Window = min(configured, model window). Configured: `CLAUDE_CODE_AUTO_COMPACT_WINDOW`
   of the `context-watch` process (assumed to beat settings), else `modelSettings[<model>].autoCompactWindow`,
   else `autoCompactWindow` of `~/.claude/settings.json` (300,000 today, so 267,000); `"auto"` counts as
   unset (Claude Code itself uses 400K for `auto` on a native 1M model, so a live `"auto"` makes this
   readout understate the real ceiling; `ade-settings-apply` rewrites it, section 2). Model window: 1M for a `[1m]` id, 200k for Haiku (Claude Code caps the window at the model's),
   unknown for any other id; the model comes from the provider string (`claude/<model>`), else the
   transcript's newest assistant record. With neither: 1M when settings `model` carries `[1m]`, else
   the hook's 300k fallback (267k; this readout guessed 200k before 2026-11-21 and so disagreed with the
   hook). Not read, because unknowable from outside: the agent's own env (the hook, a child of the
   session, does see it), project settings, `--autocompact`.
3. **Which agents.** `paseo ls -g --background --json` supplies the agent IDs and titles, including background
   agents. For Claude, the session is `persistence.sessionId` in
   `~/.paseo/agents/*/<agent id>.json` and the transcript is `~/.claude/projects/*/<sessionId>.jsonl`.
   An agent with no state file prints `?`: the newest transcript of its cwd is not guessed because
   several agents share a cwd. If `paseo` is missing, fails or prints no JSON, the fallback lists
   top-level transcripts modified in the last 30 minutes (id = session id, title = cwd basename),
   which also covers Claude Code outside Paseo (a bare terminal). `--source recent` forces it.
4. **Pi (2026-12-13, issue #1475).** `--source pi` filters the Paseo listing to Pi seats.
   The reader verifies the native handle and session ID in Paseo's local state when available.
   Without a handle, it checks `~/.pi/agent/sessions/--<cwd-slug>--/` for the closest session header
   timestamp within 120 seconds of the agent's creation time. The header cwd must match. The newer
   file wins a timestamp tie. JSON records the lookup as `transcript_match: "native-handle"` or
   `"cwd-start"`. The lifecycle evaluator uses its verified native Pi reader, which also estimates
   tokens from messages added after the last persisted usage.
   The reader walks backward along the active transcript branch to the latest usable assistant
   `usage.totalTokens`, skipping a partial final line. A compaction or context edit after the last
   usage invalidates the older measurement. Paseo's `LastUsage` is cumulative and is excluded.
   The ceiling is the route's model window from reported metadata, Pi's `models.json`, or a known
   exact route catalog such as ClinePass. A missing ceiling leaves the token count visible with
   `pct: null` and `reason: "unknown-ceiling:pi"`. Rows with no size carry `size: "unknown"` and
   a provider-qualified reason such as `no-transcript:pi` or `unsupported-provider:codex`. Pi has
   no Claude nudge band, so `--min-band` filters those rows out.
5. **Tests.** `tests/test_context_watch.py` runs the script against a scratch HOME, `PASEO_HOME`
   and a fake `paseo` (`CONTEXT_WATCH_PASEO`).

### 6a. Standing-watcher over-context detector: `bin/ade-watch-over-context` (2026-12-21, issue #1842 item 3)

`bin/ade-watch-over-context` (`bin/ade_watch_over_context.py`) runs as step 5 of the standing watcher's existing
`bin/ade-agent-sweep` cycle (no new daemon) or on demand (`--dry-run`, `--json`). It builds on section 6's
`context-watch` and `bin/ade_lifecycle.py` readers (compatible with PR #1848's real ceilings, `cursor-cli`
cumulative-usage rejection, and `over-ceiling:<provider>` detection) to measure every live Paseo agent across
all reachable hosts.

- **Config keys** (`config/ade.toml [watch.over_context]`): `wall_pct` (default `88.0`), `max_valid_pct`
  (default `100.0`), `reset_pct` (default `80.0`), `delivery_class` (default `2`), `max_queue_wait_s`
  (default `240`).
- **Fail-closed measurement guard:** any `unknown`, `cumulative-usage`, or `> max_valid_pct` (`> 100%`) reading
  never triggers a handoff or worker notice; it is reported once per agent as a measurement problem.
- **Role-based action** when a valid reading reaches `>= wall_pct` or a measured overflow:
  - Top-level lead or standing watcher: queues one aged soft-steer message (`docs/messaging-architecture.md`,
    never Class 0 interrupt; downgraded to queue-only on pending cards, `ade.nosteer_until`, or `external-review`)
    asking it to run `/self-handoff` (or compact if mid-transaction).
  - Dispatched worker (`ade.lead` label): notifies its live owning lead (following `ade_lead_succession`) with
    worker ID, context occupancy, and suggested action (split work or re-task a fresh worker with a handoff note;
    workers never hand themselves off per dispatch footer rule 15).
- **Hard boundaries, dedupe, and audit:** never kills, interrupts, cancels, archives, or answers cards. State
  lives in `~/.local/state/djbclark-ade/watch-over-context/state.json` (hysteresis reset below `reset_pct` or
  `compacted`) and one JSONL line per action goes to `audit.jsonl`. Tests: `tests/test_ade_watch_over_context.py`.

## 7. Fresh-session cost: `bin/context-budget-check` (2026-10-18; a Paseo schedule since 2026-11-06)

Runs `claude -p "/context"` (no model request) in each directory of `config/ade.toml [context_budget]` (default this repo
and `~`), compares the totals and the memory, skills and MCP rows with their budgets and with the previous night's
`~/.local/state/context-budget/<date>.json`, and sends one `hermes-ping` line on a breach or a rise. `--instruction-lint`
adds `bin/instruction-lint`'s counts, report-only (over each measured directory, so `~` covers `~/AGENTS.md` and
`~/.cursor/rules/home-agents.mdc`; or run `bin/instruction-lint --root ~` / pass those paths as FILE args — `~` in a
FILE expands). `--skill-dirs` (2026-12-10, issue #1454) adds a read-only cross-TUI skill-directory audit over
`~/.agents/skills`, `~/.codex/skills`, `~/.claude/skills`, `~/.gemini/skills`, and `~/.local/share/skill-everywhere/skills`
(`CONTEXT_BUDGET_HOME` overrides `~` in tests), reporting entry/valid/dir/dangling counts and capped (`<= 16 KiB` non-blocking
read) YAML frontmatter bytes without altering the exit code or sending standalone pings; `--skill-dirs-only` runs only that
audit without calling `claude`, writing state, or pinging (exiting 0 when clean, 1 when dangling symlinks or `> 100` valid skills
are present). Exit 0 ok, 1 breach or rise, 3 a directory it could not measure. It
runs nightly as a Paseo schedule (J3): the `paseo schedule create` line is in the script's module docstring; the launchd job and its
`install`/`uninstall` subcommands were removed 2026-11-06 (E5). Tests: `tests/test_context_budget_check.py`.

Since 2026-11-10, its default reader adopts effective `[context_budget]` from
`config/ade.toml` or the legacy file, with per-machine `local.toml` overrides.
Directory arrays replace whole; numeric budget and directory-map leaves merge.
Missing context metadata keeps the existing code defaults. Explicit `--config`
retains an isolated legacy-file read. Invalid effective config exits 2 before
measurement, notification or state writes. `--from-file ... --dry-run` remains
the offline verification path. See [precedence and validation](config-migration.md).

This is the *baseline* half of context visibility (what a fresh session already costs before any
turn). For *live* fullness of running agents against the real autoCompact wall — and for the
Paseo Desktop meter mismatch tracked in getpaseo/paseo#4949 — use section 6's `context-watch`,
not the Desktop bar and not this nightly check.

## 8. Cost what-if simulator: `bin/claude-cost-whatif` (2026-10-18; restored 2026-11-12)

`bin/claude-cost-whatif` evaluates the cost impact of cache TTL configurations, context compaction
thresholds, and fresh handoffs against historical Claude Code transcripts (`~/.claude/projects/**/*.jsonl`).
It restores the removed what-if capability identified in the 2026-11-12 audit walk decisions (retained
quota capabilities, area 5, unit W11).

### 1. What it evaluates

1. **Cache TTL policies:**
   - **Observed 1-hour TTL:** Cache creation input tokens weighted at 2.0× base (Anthropic 1-hour cache write list price).
   - **5-minute TTL everywhere:** Cache writes weighted at 1.25× base. Requests occurring after an idle gap of 5–60
     minutes from the prior turn bust the ephemeral cache; their cached read tokens are billed as cache writes at 1.25×.
     Our historical measurements showed a 5-minute TTL everywhere increased weekly spend by ~30% due to these idle gaps.
   - **Main 1-hour + Sub-agents 5-minute TTL:** Sub-agents often wait on tool commands for minutes; testing showed
     even sub-agent 5-minute TTL added ~2.9% net cost.
2. **Compaction thresholds ($T$):**
   - Simulates triggering context compaction whenever effective context exceeds $T$ (default ladder: 400k legacy default,
     300k `autoCompactWindow`, 267k real ceiling from `context-watch`, 250k, 217k hard trigger from `context_size_nudge.py`,
     200k, and 150k handoff tier).
   - Each compaction incurs summarisation overhead: reading current effective context at the model's read multiplier,
     producing ~6k summary output tokens at 5.0× base, and rewriting the post-compaction floor $F$ (default 104,000 tokens)
     at write weight (2.0×). Subsequent requests shrink their cached read by the accumulated drop $(C - F)$ until the
     next compaction.
   - Existing compaction events in transcripts (`compact_boundary` records or $>40\%$ context drops) reset the simulation
     drop to reflect actual history.
3. **Fresh handoff vs. compaction:**
   - Evaluates handing off at threshold $T$ to a fresh session starting with preamble $P$ (default 46,500 tokens,
     from `bin/context-budget-check` measurements) instead of running in-session compaction.
   - A fresh session pays initial preamble write tokens without summarisation read or output overhead, and subsequent
     turns read preamble $P$ rather than floor $F$ (saving ~57.5k read tokens per request). At lower thresholds like
     150k–217k, fresh handoffs consistently beat repeated compaction.

### 2. CLI flags and options

```bash
bin/claude-cost-whatif [--days N] [--project SUBSTR] [--root DIR] [--thresholds LIST] \
                       [--floor F] [--preamble P] [--summary-tokens S] \
                       [--write W] [--write-5m W5] [--read R] [--output O] [--json]
```

- `--days N`: Lookback window in days (default 7.0).
- `--project SUBSTR`: Filter transcript paths by substring.
- `--root DIR`: Path to transcripts (default `~/.claude/projects`).
- `--thresholds LIST`: Comma-separated token thresholds (e.g. `400k,300k,267k,250k,217k,200k,150k`).
- `--floor F`: Post-compaction floor (default `104k`).
- `--preamble P`: Fresh session baseline preamble (default `46.5k`).
- `--summary-tokens S`: Summary output tokens per compaction (default `6000`).
- `--write W`: 1-hour cache write multiplier (default `2.0`).
- `--write-5m W5`: 5-minute cache write multiplier (default `1.25`).
- `--output O`: Output token multiplier (default `5.0`).
- `--read R`: Override model cache-read multiplier (defaults to model list price: 0.05 Opus/Sonnet 5.5, 0.025 Fable 5.2).
- `--json`: Output structured JSON for automation.

Exit codes: `0` success, `2` bad arguments/usage, `3` no transcripts in range. Tests: `tests/test_claude_cost_whatif.py`.

## 9. Instruction file hygiene: `bin/instruction-lint` (2026-11-04; ref scanner #1086, 2026-11-29; digest #1106 & toolchain retirements #1111, 2026-11-30)

`bin/instruction-lint` is the read-only linter for always-loaded instruction files (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, and `.cursor/rules/*.mdc` under `--root`, or explicit `FILE` / `--scan-dir DIR` arguments). It strips the machine-generated `<!-- graft:start -->`..`<!-- graft:end -->` block while keeping line numbers true, deduplicates symlinked paths (e.g. `CLAUDE.md -> AGENTS.md`) by realpath, and never writes any file or `.git/index`.

```bash
bin/instruction-lint [--root DIR] [--skills-dir DIR]... [--check-refs] [--refs-only] [--scan-dir DIR]... \
                     [--retirements-file FILE] [--sibling-root DIR]... [--since GIT_REF] \
                     [--digest] [--no-home] [--list-retirements] [--json] [--strict] [FILE...]
```

- Core checks: `tree` (error: 2+ directory-tree lines), `duplicate` (error: 80+ char paragraph/fence repeated across distinct real files), `retired-term` (warn: D7 retired tool names), and `heading-skill` (warn: heading slug duplicating a skill in `--skills-dir`, default `<root>/skills`).
- `--check-refs` (#1086, #1111, opt-in): scans every backticked path/script token and retired toolchain tool name outside fenced code blocks against `--root` (and, for nested documents inside `--root`, relative to the document directory and any ancestor directory strictly within `--root`) and classifies each into `resolved`, `retired` (`<!-- retired: ... -->`, `<!-- historical: ... -->`, `<!-- migration: ... -->`, explicit historical/migration wording such as `retired`/`migrated`/`migration`/`migrating ... from|off`/`formerly`/`historical`, or when every valid ISO date on a non-ruling line is strictly earlier than the tool's `retired_on`), `retired-toolchain` (unannotated reference to a retired ADE/Paseo binary/script/TUI from `config/toolchain-retirements.toml` alongside `bin/instruction-lint`, emitted as `warn [retired-toolchain-ref]` across any consumer repo even when the literal `~/src/djbclark-ade/...` path cited in consumer docs is absent on CI), `placeholder` (`<...>`, `{...}`, `*`, `$VAR`, `proposed`/`planned`, or `<!-- optional: ... -->`), `sibling-repo` (parent-relative, known sibling prefix, possessive sibling context, or resolved in an explicit `--sibling-root`), `external` (OS/tool dotfile paths and normalized XDG data/config/state/cache paths `~/.local/share/`, `~/.local/state/`, `~/.config/`, `~/.cache/` without a `bin/`/`hooks/`/`libexec/` parent, URLs, slash commands, or live Paseo provider `opencode` in non-TUI provider context), or `unresolved` (emitted as `warn [unresolved-ref]`). Exact basename/token matching prevents false positives on active lookalikes (`opencode-go`, `docs/opencode-plugin-v2.md`, `herdr4paseo`, `paseo4herdr`) and existing local files under `--root` (relative or absolute). Without `--refs-only`, lines naming a D7 sweep term that is also in the catalog emit both `retired-term` (always-loaded D7 rule) and `retired-toolchain-ref` (unless annotated historical); pass `--refs-only` for reference-only audits. Covers explicit backticked code spans only; prose imperatives naming no tool or path (e.g. "run that check") are out of scope.
- `--scan-dir DIR` / `--refs-only` (#1111): `--scan-dir DIR` (repeatable, relative to `--root` or absolute) recursively collects `*.md` files for scanning design/spec trees (skipping hidden directories, preferring real files over symlink aliases, and skipping symlinks that escape `DIR` fail-closed). `--refs-only` (requires `--check-refs`) skips `tree`, `duplicate`, `heading-skill`, and D7 `retired-term` so spec directories can be audited purely for broken paths and retired toolchain references.
- `--list-retirements` / `--retirements-file FILE` (#1111): exports the canonical `config/toolchain-retirements.toml` catalog (plain text or `--json` with `mode: "retirements"`) for external consumer scripts, or overrides the catalog path for `--check-refs` / `--list-retirements`.
- `--sibling-root DIR` (repeatable): explicit opt-in sibling checkout root for classifying cross-repo references as `sibling-repo`; off by default so missing paths under `--root` fail closed rather than masking regressions via ambient host checkouts.
- `--since GIT_REF`: filters findings (and `--json` `refs.items`) to lines/blocks added or modified since `GIT_REF` in `--root`. Validates `GIT_REF` up front even when no target files exist and uses read-only `git cat-file` plus Python `difflib` (`--no-optional-locks`, `GIT_OPTIONAL_LOCKS=0`) so `.git/index` is never modified and `diff.external`/`textconv` are never run.
- `--digest` / `--no-home` (#1106, 2026-11-30): computes deterministic per-file SHA-256 digests and one `combined_sha256` over the active global (`~`, omitted with `--no-home`) and `--root` instruction files via `bin/instruction_digest.py` (zero subprocesses, per-scope realpath dedup so primary checkouts and worktrees match, `O_NONBLOCK` regular-file open with 2 MiB cap; out-of-root symlinks are allowed only when targeting an instruction-file name `AGENTS.md`/`CLAUDE.md`/`GEMINI.md`/`*.mdc`, and arbitrary out-of-root targets are skipped fail-closed). Explicit `FILE` arguments replace both home and root defaults. `--json` emits `{"tool","mode":"digest","schema_version","root","combined_sha256","file_count","files","skipped"}`. `bin/ade-self-session handoff` records the same digest (including `skipped`) best-effort as top-level `instruction_digest`.
- `--json`: emits one deterministic JSON object (`tool`, `root`, `files`, `skipped`, `findings`, `summary`, plus `refs` when `--check-refs` is enabled; or the digest / retirements object with `--digest` / `--list-retirements`).
- `--strict`: exits `1` on any warning (including `unresolved-ref` and `retired-toolchain-ref`) as well as errors.

Exit codes: `0` no errors (warnings still printed), `1` errors (or any warning with `--strict`), `2` bad usage, unreadable root/file, invalid `--since` git ref or out-of-repo target, or internal error (class name only). Tests: `tests/test_instruction_lint.py`, `tests/test_instruction_digest.py`.
