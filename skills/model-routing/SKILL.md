---
name: model-routing
description: >-
  Route AI work by vendor × model × effort × context window on this machine: the Claude tier for a role, the effort
  level, which pool takes a slice (`route_agent.py plan`), how to read quota (aiuse, `paseo usage ls`), the frontier
  allowance, and what runs when a chosen model fails (fallback chains). Use when choosing which agent/model/effort
  should run a task, before a multi-agent run, when a quota window is tight, when a high-effort session does rote work,
  or on "which AI should do X", "what models do we have", "should we drop the thinking level", aiuse output, or a
  fallback-chain question.
---

# Model routing on this machine

Canonical source: `skills/model-routing/` in djbclark-ade (`~/src/djbclark-ade`); every TUI's copy is a
skill-everywhere link to it. Rewritten 2026-11-07 (slim-down E7); the effort skill and the model-chain half of the
fallback-chain skill are folded in below (sections B and F; git history has both). The dated matrix and the
reasons behind the rules are in `docs/model-routing.md`; this skill is the method.

**The policy numbers live in one place: `config/ade.toml`, printed by
`bin/route_agent.py policy --md`** (services × kinds with each rank and suggested `--model [--effort]`, the pools
with their Paseo provider and billing, the gates and caps, the lead's model). Run it; copy no rank, model id or
threshold from this file or any other. Need an MCP capability across clients? Run `bin/mcp-find <capability>` (`skills/mcp-find/SKILL.md`, `config/mcp-registry.toml`) instead of reading client configs.

Native `paseo run` accepts brief text as one final positional argv item. Read a saved brief into that item with a subprocess argv list; never pass `--prompt-file`, which native Paseo does not support. `ade-worker-run --no-footer` uses the same native argument shape.

## A. Claude tiers by role (PLAN section G, 2026-11-06)

| Tier | Roles | Effort |
|---|---|---|
| A1. **Fable 5.2** | the lead of a planned multi-slice project, architects, adversaries | `high` (its default); `xhigh` only for a synthesis the operator asked for; never `max` |
| A2. **Opus 5.5** | rewrites, reviewers, judgment slices, the next rung after a failed Sonnet check | `high` |
| A3. **Sonnet 5.5** | audits, deletions, inventories, everyday code from a clear brief, a pipeline-only lead | `medium` (`high` where verification matters) |
| A4. **Haiku 5.5** | mechanical work: lookups, classification, extraction, reformatting | `low` |

A5. Fable is a frontier model: a dispatched Fable slice is a `frontier` kind (judged use, section D), an advisor
(never an exec role without the operator's yes), and Fable at `xhigh`/`max` needs the operator's approval. These are
instructions, **not enforced by code since 2026-11-14**: the `--kind frontier` / `--frontier-reason` / `--role exec` flags and the
`ACP_OPERATOR_APPROVED=fable-xhigh|frontier-exec` checks lived in the dispatch shim's `gate_policy` (deleted 2026-11-14); native `paseo run` never checked them. Fable is a **sublimit** (at most 50%) of the shared Claude
weekly window, not a separate allowance: every Fable run bills the 5-hour and weekly windows too.
A6. **Fable leads are allowed for now (operator 2026-11-07).** The one switch is `fable_lead = true` in the `[lead]` table
of `config/ade.toml`; set it to `false` (or delete the line) to restore the 2026-10-23 rule, never a Fable lead (Fable
only through the `fable-deep` sub-agent or a `frontier` slice). `policy --md` prints it, and `context_size_nudge.py` stops
telling a Fable session to relaunch on Opus while it is true. `[lead]`'s `model`/`pipeline_model` (Opus 5.5 high, Sonnet 5.5
medium for a pipeline-only lead) stay the defaults.
A6a. **Mythos 5.2 is the frontier model on the default (gmail) Claude login (operator 2026-12-06)**, in place of Fable: read A1/A5/
A6/D3/D3a with "Fable" meaning Mythos there (same model, same sublimit assumption), except the `fable-deep` sub-agent,
whose definition stays `model: fable` (Fable 5.2). For explicit account selection and the verified MIT models, see
[Claude account profile routing](../../docs/claude-account-profiles.md#routing). Security
work other agents refuse (exploit analysis, vulnerability triage, red-team) goes to the `claude` service: that login has Cyber
Verification on Opus and Sonnet under their normal names. Details: `docs/model-routing.md`.
A7. Agent-tool sub-agents: the model alias only (`haiku`, `sonnet`, `opus`, `fable`); `CLAUDE_CODE_SUBAGENT_MODEL=sonnet`
makes an unpinned one Sonnet (`bin/claude-settings-env`); pass `model: "opus"` for a judgment sub-agent.

## B. Effort

B1. Levels `low`, `medium`, `high`, `xhigh`, `max`. Precedence: `CLAUDE_CODE_EFFORT_LEVEL` > `/effort` > `--effort` >
settings `effortLevel` > the model default (`high` on Fable 5.2, `medium` on Opus, Sonnet and Haiku 5.5). **Set a
sub-agent's effort explicitly**; `CLAUDE_CODE_SUBAGENT_EFFORT` pins it for every sub-agent, and a sub-agent on another
model uses that model's effort.
B2. Classify the next several actions, not the last one: applying a decision already made (edits, commits, docs, known
commands) is `low`/Haiku; normal implementation with a clear shape is `medium`/Sonnet; an unclear shape (architecture,
adjudication, a bug that defeated one attempt) is `high`/Opus, Fable only when that really needs it.
B3. A running session cannot re-tier itself mid-turn. The levers: dispatch the stretch (a sub-agent or a fresh
`paseo run` with its own provider/model/thinking), or say in one line that the next stretch is mechanical and `/effort low` or
`/model sonnet` would cost less, and keep working. Name every switch and why. One hard call inside ordinary work is a
dispatched judgment question, not a raised session.
B4. What dominates cost is the conversation re-sent on every request (prompt caching makes the re-read cheap, not
free; the cache lives an hour on a subscription, five minutes on credits or API keys). The cheapest move is usually a
shorter conversation: clear between unrelated tasks; let auto-compaction and the `self-handoff` skill handle a long one;
send verbose work (test runs, logs, fetches) to a sub-agent that returns a summary. An effort change keeps the cache.
B5. The context window is a choice next to model and effort: the agent's default unless the slice reads a whole corpus
or a long log. Bigger windows bill more per token on some services (Cursor 2× above 256k) and can be slower.

## C. Pools (J2 audit 2026-11-06; Pi migration update 2026-11-08)

Pools and clients are distinct. `route_agent.py policy --md` names the eligible
automatic subset. Pi is the sole general-purpose third-party TUI; required
monthly-plan vendor clients and Hermes remain. A basic Pi service check does
not add every pool to automatic routing. The explicit Z.ai and retained Cursor
profiles now feed the dynamic `ade/auto` task default; other Pi pools remain
held until separately accepted. Legacy omp/OpenCode service IDs stay retired.
Omit a Pi mode flag; its native provider exposes no selectable modes.
See [dynamic Pi defaults](../../docs/pi-defaults.md): `/ade-task [kind]`
establishes a boundary; physical selections are pinned. The same router ranks
startup and dispatched tasks; known quota/billing latches require explicit recovery.

| Pool | Paseo provider | Use it for | Never |
|---|---|---|---|
| C1. `claude` | claude | judgment (Opus), code (Sonnet), frontier (Fable, section D); the lead's own pool | Fable for everyday work |
| C2. `anthropic` (replaces retired `omp`, 2026-12-19) | `pi` (`pi/anthropic/claude-*`) | Claude Max monthly API credit grant (`aiuse` `omp`/`claude`, globally accepted 2026-12-19); `api-only` first, plus value-based plan-to-API failover (D8) for `judgment` (Opus 5.5 high), `ui-automation` (Sonnet 5.5 high), `code` (Sonnet 5.5 high), and `bulk` (Haiku 5.5 low) within `[routing.api_failover]` spend limits | archived omp fallback; `frontier` (Mythos/Fable stays on gated frontier paths); inferring API entitlement from subscription quota |
| C3. `codex` | codex | frontier (the newest `gpt-*-astra`); the newest `gpt-*-sol` (a family, resolved to the newest id the codex provider lists, `docs/model-routing.md` A5) for judgment, code (rank 13), research and `ui-automation`, and `gpt-*-luna` for bulk and mechanical, all on the ChatGPT/Codex monthly subscription (`openai:codex`, pool family `default`, isolated from OpenAI API prepaid credits) while the subscription window is fresh and at least `plenty_min` (the 2026-11-17 `codex-subscription` split row was merged back on 2026-11-28) | astra for an everyday kind |
| C4. `cursor-auto`, `cursor` | native `cursor` ACP (`pi/cursor/*` fallback with warning when native `cursor` is unavailable) | Cursor's Auto pool (`cursor/default`, burn-first, monthly) and third-party Composer 2.5 (`cursor/composer-2.5`), separately metered; prefer native `cursor` when `paseo provider ls` shows it available (2026-12-21) | the GrokBot pool (`grok-bot`, Cursor-billed): never a slice target; `pi/xai-oauth/*` (pi Grok): excluded — xAI subscription work goes to Paseo's native `grok` ACP provider |
| C5. `cursor-cloud` | none: `cursor-cloud launch` | a slice that leaves the Mac and pushes a branch the lead reviews | `autoCreatePR` |
| C6. Go and Zen free (historical OpenCode service IDs) | Pi for separately accepted routes; old services retired | Go basic route passed (not automatic-routing acceptance); retain `config/go-model-policy.json` cost/task constraints; Zen free hit its quota and is not accepted | archived OpenCode fallback; Go "Use balance"; treating Go and Zen balances as interchangeable |
| C7. `antigravity-neon` (Google AI Ultra 20x since 2026-11-21) | antigravity | Gemini 4 Neon at high (`gemini-*-neon --effort high`, separated `--thinking high` via `thinkingOptionIds`, 2026-11-23; never `xhigh`), **promoted 2026-11-21** (operator): a normal pool for frontier r3, judgment r2, `ui-automation` r2, research r11, code r13, with no `fallback_after` and no last-resort research rule; draws the shared `google:gemini` 5-hour + weekly pool on Ultra; `docs/model-routing.md` B7, B9a | unrouted Gemini models (`antigravity-argon` retired 2026-11-30, Hydrogen, Flash, Orchestrator); an API key path (bills separately); its `claude-*`/`gpt-*` models: a separate, unrouted Claude/GPT weekly pool (`claude_gpt`, untouched) that ran out within minutes on 2026-11-12 (reset 141 h) while `aiuse` still showed 36% left; its context is up to 512K in Antigravity (the 1M is the API) |
| C7a. `antigravity-carbon` (Google AI Ultra 20x since 2026-11-21; added 2026-11-30) | antigravity | Gemini 4 Carbon at high (`gemini-*-carbon --effort high`, separated `--thinking high` via `thinkingOptionIds`), `shares_pool = "antigravity-neon"` on the shared `google:gemini` pool: frontier r4, judgment r5, research r15 (ranked behind Neon for everyday efficiency; selectable for deep architecture, security and research slices); only Neon and Carbon remain in Antigravity Gemini pool routing (`2026-11-30`); `docs/model-routing.md` B7a, B9a | the same as C7; Hydrogen, Flash, Orchestrator and retired Argon stay unrouted; `claude_gpt` remains separate and unaffected |
| C8. `hermes`, `clinepass` | hermes; none | Hermes is the operator's assistant; ClinePass is the Hermes/Dann lifeline (`route_agent.py substrate`, `hermes-chain`) | a delegation target, ever (`never_route` binds the curated `clinepass` row too, since 2026-11-22). Sole exception: a slice whose `--cwd` is the techno-euphora repository, at 40% headroom or more and with `accepted = true` for `clinepass` in `config/pi-pool-acceptance.toml` (`[routing.repo_scoped.clinepass]`, operator 2026-11-02; `docs/model-routing.md` B8a, B8b). Any other pi pool that is not accepted there is not routed either |

C8b. **`ui-automation` kind (operator 2026-11-21; API failover 2026-12-21 #1865).** Three kinds of "drive an interface" work, three routes: **deterministic test code** (a Playwright or UI test suite you write and run) is `code`; **a local GUI or a headless Playwright browser** (clicking through an app, a dev-server page, a screenshot check) is `ui-automation`, routed `claude` r1 (Sonnet 5.5 at `high`; re-plan onto Opus when an attempt fails), `anthropic` r2 (Pi API failover on `pi/anthropic/claude-sonnet-5-5 --thinking high` when `claude` is below its keeper reserve, D8), `antigravity-neon` r2, then `codex` r4 while its plenty gate holds (`plan --kinds ui-automation`); **a real, logged-in browser** is the Grok Bot "Coding" case of C8a, which has no working route today. `[routing].quality_max_rank_gap` for the kind is 6.

C8a. **Grok Bot "Coding" (`coding-bot` / `@Coding` / `tell-coding-bot`) is not an ordinary delegation target** (operator, 2026-11-21): take the work yourself (in sub-agents where appropriate). Its one role is tasks that need real UI/browser interaction — and only then it is the try-first destination. The route is not working today: nothing exists at `~/.local/bin/coding-bot` (no file, not even a dangling link; checked 2026-11-21; `bin/coding-bot` left in slim-down E6), so do not claim a task was sent to it; a working route is a precondition for even the UI-interaction case.

C9. Prepaid opencode-zen stays retired until an operator top-up; credits-backed models (Claude usage credits, Codex
credits, Go "Use balance") are never reached for by re-enabling a toggle; there is no all-vendor fan-out.
C9c. **Venice.ai (`pi/venice*/*`, `venice*`) requires specific operator approval for Venice (operator 2026-12-07; `342df0b0` incident).** Never treat a generic `"override gates"` reply as permission to spend Venice credits. **Exception:** Dann agents (real host/OS-uid `dann`, a real git checkout of `techno-euphora`, or a persisted/enrolled Dann role) may call Venice without operator approval. Enforced by `bin/ade_venice_guard.py` in `ade-worker-run`, `ade-paseo-guard` (`libexec/agent-bin/paseo`), `ade-self-session`, and `paseo-set-model` (`ADE_ALLOW_VENICE=1` for one explicitly approved local launch; stripped before real `paseo` and blocked in `--env`; `docs/model-routing.md` B8c).
C9a. OpenAI API credits through Pi and the Codex monthly subscription through Codex are separate pools. A fresh subscription reading does not clear an API organization spend limit.
C9b. Z.ai's explicit Pi profile uses GLM 5.3 Flash: high for code/research/bulk,
low for mechanical work. Cursor Composer 2.5 prefers Paseo's native `cursor` ACP
provider (`cursor/composer-2.5`) when available and falls back to `pi/cursor/composer-2.5`
with a dispatch warning when native `cursor` is unavailable (inside Pi `ade/auto`,
`--native-tools` excludes the retained Pi Cursor bridge because Cursor owns its inner
tools). Both require fresh named-pool quota. They are not newly qualified
judgment/frontier routes; keep the vendor gates. Never route `pi/xai-oauth/*` (pi Grok);
xAI subscription work uses Paseo's native `grok` ACP provider.

C10. `github` and `realtime-web` are kinds with no pool since copilot (2026-11-06) and the grok CLI (2026-11-07)
retired: `plan` leaves them queued.
C11. **Named-model consults (operator, 2026-12-24: "It should just work via Pi").** Never hand-roll a vendor API call
for an opinion, second opinion or advisor request. Run it as an in-harness sub-agent, or as a one-shot through
`ade-worker-run` (never a bare `paseo run`, section D). A Claude model goes through Pi (`pi/anthropic/*`, which spends
API credits, not the `claude` subscription). Any other family uses Pi only where Pi has an accepted route for it, else
its native provider (C4, C7: no `pi/xai-oauth/*`, no Gemini on Pi). `never_route`, the ClinePass ban (C8), Venice
operator approval (C9c) and the frontier reservation (D3, D5) all still apply.

## D. Routing, the frontier allowance and quota

D1. Pass all `plan --kinds` values as one comma-separated argument, for example `--kinds code,judgment`. `route` takes one `--kind`; neither command takes `--task`.

Use `route_agent.py plan --mem heavy` for memory-intensive slices, or declare `memory_class = "heavy"` in the repo fleet config.

**Plan a wave with the router, re-plan at every slice boundary:** `bin/route_agent.py plan --kinds code,code,bulk
[--repo NAME] [--lead ID --slice A --slice B … --cwd DIR [--window-middle WORK] [--reservation ID]]` (`--window-middle` is optional since 2026-11-14: only the `(<work>)` text of the lead's WORKER box when the launch opens it) prints, for every pool, an `ade-worker-run --lead … --slice … --cwd … [--reservation …] -- --provider …`
line (rd-01, 2026-11-14: a bare `paseo run` has no workspace and Paseo ignores `--cwd`, getpaseo/paseo#9699), or `cursor-cloud launch …` for
the Cursor Cloud row. `--lead` defaults to `$PASEO_AGENT_ID`, `--slice` is once per kind, `--cwd` is the WORKER box's directory (the repo checkout); an input left out keeps `<lead>` / `<slice>` (and `<reservation>` before `--` for `frontier` slices until bound)
in the line (quoted, so a shell passes it on and `ade-worker-run` refuses it) and is named in each slice's `dispatch_warnings` (JSON) and on stderr; fix a missing lead, slice, or frontier reservation before launching (a missing `--cwd` is advisory: only a lead's first launch takes the current directory). `route --kind K` prints the bare `paseo run` template
(PR Radar's adapter reads it). It spreads
frontier estimates from headroom, and keeps a slice queued rather than buy a much weaker pool into code or judgment
(`quality_max_rank_gap`). `route` and `plan` pass over a pool with no model profile for the kind (no `models[kind]`: its line would carry a `--provider` placeholder that `dispatch_warnings` blocks) and name it under `skipped`; the placeholder and its warning are emitted only when no pool that can take the kind has a profile, and a profiled pool with no headroom queues the slice instead. `route --kind K [--json]` picks one; `show` prints each pool's headroom, pace, expected waste
and source; `services [--check-models]` lists the roster with each provider's `paseo provider ls` status and checks
every suggested model against `paseo provider models <provider>`.
D2. **Start cheap, climb on a verified failure** (operator 2026-10-18): mechanical → bulk → code → judgment → frontier,
one rung at a time, never straight to frontier; `research` climbs to judgment. Re-dispatch the failed slice on the
next rung with its report and diff.
D3. **Frontier allowance** (`docs/gates.md`; standing since 2026-10-27): you MAY use Fable or the newest `gpt-*-astra` (resolved by the router, `docs/model-routing.md` A5) where you
judge it significantly better than Opus 5.5, with a one-line reason (`paseo run … --label ade.kind=frontier`; Agent tool: a `frontier-reason: …` line in the prompt, which the hook checks), subject to quota headroom and the Agent-tool daily approval threshold. For claude it needs a fresh, known Claude reading (aiuse or `paseo usage ls`) with the tightest window and
the Fable cap above their floors; stale, unknown or short means the Agent-tool Fable call asks. Reservations require readable quota and apply the frontier floors.
D3a. **Fable short means WAIT, never Opus (operator 2026-11-13):** "If we are out of Fable use for a time period we should
wait, not automatically degrade." While claude's Fable sublimit reads under `frontier1_min_left`, `plan`/`route` do not
offer claude for `frontier` at all (`suggest_model` no longer swaps in Opus). Another frontier family (the newest `gpt-*-astra`,
or Neon/Carbon under their frontier-tail slice rules) is not a degrade and still takes the slice; with none free the slice prints
`WAIT for Fable 5.2 ...` naming the Fable window's reset time when the quota reading carries one. Record the waiting work
with `bin/fable-wait add --title T --lead AGENT_ID [--brief-file F] [--note N]`; work that already ran degraded goes in the
same list (`--kind degraded`) for Fable to re-check. `bin/fable-wait arm` installs ONE one-shot wake (via `bin/ade-sched`) at
the window's reset + 60 s; `fire` messages each lead its open items and sends one `hermes-ping`, and starts nothing itself.
`bin/fable-wait close ID` when an item is started. Judgment slices stay on Opus: that is the judgment role, not a degraded
frontier slice. Agent-tool sub-agents (`model: "fable"`) are the caller's choice and are not routed.
D4. **Quota limits are the session-guard and usage-auto-resume plugins' job** (D4, 2026-11-07): they pause a session at
a quota limit and continue it after the reset. The fleet governor and the quota guard were deleted. When the Claude
windows are short (`route_agent.py show`), select a fresh eligible pool through the router. Do not fall back to
an archived TUI or infer that a manual Pi smoke test authorizes automatic routing. When those windows are short,
Agent-tool sub-agents run with `model: "sonnet"`; Claude code slices use Sonnet.
D5. **Quota fit uses `[dispatch.estimate_floor]` (and repo overrides for tendcf / nix2cf).** `route_agent.py plan` /
`pool_fits` refuse a slice that does not fit the **current** remaining reading. A plan alone does not know what a sibling lead
launched a minute ago, so a **frontier** slot is taken from the machine-wide reservation ledger (2026-12-05, updated 2026-12-06
for Issue #1348; `docs/gates.md` section D):
`plan` and `adjust` subtract other holders' `held` reservations (plus any pending-launch-claim rows), all unreconciled
`settling` rows, and any unreserved live Paseo frontier consumers from pool headroom (failing closed if the ledger or Paseo census is unreadable, or
if an unreconciled `settling` row aged past 30 minutes without a post-release pool reading — refresh via `aiuse --available --live`);
`reserve` takes the slot atomically under the same checks; `release` frees the slot into `settling` until a post-release reading
arrives. Before EVERY frontier launch (cross-family review included):
`route_agent.py plan --kinds frontier --holder "$PASEO_AGENT_ID" --repo REPO` (choose from it), then
`route_agent.py reserve --kinds frontier --pool POOL --holder "$PASEO_AGENT_ID" --repo REPO --slice NAME --ttl 10800`
(exit 0 prints the reservation id; **75 = refused — cap, headroom, timed-out unreconciled settling row, stale reconciliation watermark, or unreadable Paseo census: hold the launch**; **1 = ledger unreadable, fail closed, hold it**),
take the planned `Choice.dispatch` and replace `--reservation '<reservation>'` with `--reservation ID` **before** `--` (keeping the planned `--provider`/`--thinking`/`--mode`/`--label ade.kind=frontier` after `--`; or pass `--reservation ID` to single-frontier `plan`/`adjust`). `bin/ade-worker-run` atomically claims the slot for one owner-authorized launch under the ledger lock (stamping `--label ade.launch_claim=<token>`, rejecting foreign holders, concurrent/sequential reuse, non-canonical post-positional flags, malformed `--env`/`-e` without `KEY=VALUE`, billing/backend/account `--env`/`-e` overrides and non-allowlisted frontier `--env`/`-e` keys, and unresolved frontier-capable providers/profiles) and automatically attaches the spawned agent id to the held reservation after `paseo run` returns (emitting `reservationAttached: false` + `reservationAttachError` if the held claim could not be attached while preserving `agentId`; in that case the pending `launch_claim` stays charged until resolved with `route_agent.py recover ID --holder <RECORDED_HOLDER> --consumer AGENT_ID`, after which normal `release ID` works once the worker finishes). Definite pre-exec failures (before `paseo` starts) release the claim so the launch can be retried after fixing the cause. Because Paseo CLI lacks a server-side create receipt, an ambiguous post-exec failure (nonzero `paseo run` exit, timeout, or missing `agentId`) keeps both slot and headroom charged fail-closed on the pending `launch_claim` until either the created agent appears and is bound via `route_agent.py recover ID --holder <RECORDED_HOLDER> --consumer AGENT_ID` (verified `ade.launch_claim` label) or the operator confirms neither the launcher process nor a daemon creation request is still in flight and runs `route_agent.py recover ID --holder <RECORDED_HOLDER> --settle --operator-confirmed` (verifies no live agent carries `ade.launch_claim` and transitions the row to `settling` so its estimate stays charged until reconciled — never dropping without settling). Archive/close the finished frontier worker when
running `route_agent.py release ID` (a held row whose every bound consumer is `closed` or archived is settled for you the next time `ls`, `plan`/`adjust` or `reserve` runs, #1631; it stays held, with a stderr reason, if any consumer is live, unknown or cannot be inspected, so still release promptly; `release ID --unused` only when neither claimed nor bound to a consumer; `renew ID --ttl SECONDS` **before** `until`
when a run will outlast its TTL, and treat a failed renewal — exit 66 — as a lost hold). `route_agent.py ls --pool POOL --json`
surfaces both active reservations and any unreserved live Paseo frontier consumers (`state: "unreserved"`). Non-frontier kinds still rely on
re-running `plan` just before each `paseo run` and on not launching more same-pool slices from one snapshot than the floor
estimate fits in remaining.
D5b. **A quota window that already reset reads fresh, not as its old reading (2026-11-20).** Never dispatch from memory of a pool's
state: before any quota-sensitive dispatch, re-probe `aiuse --available --json` (or `route_agent.py plan` fresh), and if a
window's `resets_at` has passed, treat the old 0%/tight reading as refilled — `route_agent.py` now reads such a window as
unknown (re-probe) rather than exhausted, and `bin/quota_nudge.py --reset` names the pools whose window already refilled.
D5a. **A repo's frontier reviewer order (rt-01, 2026-11-14):** `[dispatch.repo_overrides.REPO] frontier_order` in `config/ade.toml`
(tendcf: `codex`, `claude`, `antigravity-neon`, `antigravity-carbon`, updated 2026-11-30 from retired Argon) makes `route_agent.py plan --kinds frontier --repo REPO`
sort the pools that already passed every gate by that order (unlisted ones after), the score only inside a position; `REPO` is
the explicit `--repo`, else the repository of `--cwd` (2026-11-22), so `plan --cwd ~/src/tendcf-wt ...` needs no `--repo`. It never
admits a closed pool. A name that is no service fails the policy load, in the
router and in `ade-config check` alike. **The order does not apply model-family independence**: for a Codex-authored slice, pass
`--exclude codex` to `plan` (tendcf rule 3 counts only Fable or Neon/Carbon then), or the plan puts same-family Astra first.
D6. **Calibrate and monthly re-rank (2026-11-10):** `bin/route_agent.py calibrate [--json] [--since 30]` proposes
`good_at` rank deltas from recent outcomes. The optional Paseo schedule `routing-recalibrate` (Day 1 09:00,
`--mode auto`; create line in `docs/scheduling.md`, inventory in `config/ade.toml [install.jobs]`) applies them; leave
`chosen = false` until the operator creates the schedule. Do not revive the deleted launchd script.

D7. **Hold and restore for new launches (W8, 2026-11-12):** `bin/route_agent.py adjust --kinds …` is `plan` with memory: a kind's
last pool that fell below its floor is held off, launches go to the next eligible pool, and the pool returns after it recovers a
margin above its floor (hysteresis, one log line per change). It never touches a running agent, never downgrades a `frontier`
slice (exit 3, `REFUSED`: report it, do not re-route by hand), and never targets omp. Use it where D1 says `plan`; detail in
`docs/model-routing.md`, knobs in `[routing.adjust]`.

D8. **Value-based route choice per model and plan-to-API failover (operator 2026-12-21, #1865):** for each kind, the router
compares all routes serving the same canonical model by marginal cost: a healthy monthly plan route (`claude`, `$0/MTok`)
always wins while above its effective floor (including the 60% keeper reserve). When the plan pool is below reserve or
keeper-blocked (such as Opus `judgment` or `ui-automation` below 60%), an accepted, fresh, unlatched Pi `anthropic` API
route (`pi/anthropic/claude-opus-5-5` at `~$4/MTok`, `pi/anthropic/claude-sonnet-5-5` at `~$2/MTok`) takes the slice
instead of returning `(none)`, carrying the right `paseo run` provider/model/thinking flags, a `dispatch_warnings` entry
(`plan pool below reserve; using pi/anthropic API at ~$X/MTok`), and a stderr log line. A stale or unknown reading fails
closed for that route only; `(none)` is returned only when every route is ineligible, naming each route's reason.
Failover is bounded by `[routing.api_failover]` in `config/ade.toml` (defaults: `$50` / `25%` window spend cap, `$20`
min balance; override in `~/.config/djbclark-ade/local.toml`) and respects Pi acceptance, the Pi spend-cap latch,
`never_route`, keeper reserve, and frontier/Mythos rules (`route_agent.py policy --md` prints the active failover table).

## E. Reading quota (a misreading here already cost a dispatch round)

E0. At batch start run `python3 bin/quota_nudge.py` for per-pool advisory levels and active
operator spending profiles, then use E1 and plan normally. `route_agent.py show` includes
the same reminder. Profiles expire on read and never change eligibility, gates, or Pi acceptance.
See [quota advisories](../../docs/quota-advisory.md) for thresholds and profile commands. With two Claude accounts
(Max 20x and Pro) only the live login's account funds `claude`, and the wrap-up lines are per account (price-scaled
`floor_percent`: Max 5/15, Pro 20/60 percent left; the 10/30 globals are the fallback).

E1. Probes, in this order, per batch: `aiuse --available --json 2>/dev/null` (exit 3 = nothing usable; read
`.available[]`: `provider`, `pool_family`, `usable_now`, `headroom_percent`, `binding_window`; top-level `fresh` and
`age_seconds`; add `--live` when stale), `paseo usage ls --json` (a report whose `report.status` is not `available` is
unknown, never a pass), then `route_agent.py plan`. The contract is `aiuse schema`; never the human table.
E1a. Top-level `fresh` is not enough: read each pool's `.available[].collected_at`. Before every dispatch wave, that
pool's `collected_at` must be newer than the previous wave's start; if not, re-read with `aiuse --available --live --json`
and size the wave to it (2026-11-12: one 11:53 AM EST agy reading, served as `fresh` for 25 minutes, fed ~16 agents; the
agy Claude/GPT and Argon pools both ran out mid-wave).
E1b. A request-rate limit is not quota: `aiuse` cannot see it. Pi z.ai answers `429` code `1302` ("Rate limit
reached for requests") once about 7 z.ai agents run at once, with 70% of its 5-hour window left (2026-11-12). Keep at
most 5 z.ai agents running; on a 1302, switch that agent in place to another subscription pool Pi still reaches
(`update_agent settings.model`, e.g. `cursor/composer-2.5`; never an `antigravity/*` model: Antigravity is off Pi, operator
2026-11-21, `docs/model-routing.md` A4a, and its work is a NEW `paseo run --provider antigravity/<newest gemini family id>` agent
on Paseo's native provider, never an in-place Pi switch) or send a "continue" after the others finish, never mark the pool exhausted. **Pi's `openai/*` models are the metered OpenAI
API, not the Codex subscription**: never a switch target (2026-11-12: one switch hit the org's enforced spend limit at
once, while Codex showed 65% left). A Codex-pool agent is `paseo run --provider codex/...`, a new agent.
E1c. Match the route’s declared `pool_family` or explicit canonical vendor/pool identity. Schema 1.6 `vendor=openai` plus `pool_id=openai:codex` identifies the Codex subscription even when its residual family is null; it cannot fund `openai_api` models. Missing or unmatched identity remains unknown. Cursor `grok_bot` cannot fund Composer/Auto; Gemini and Claude/GPT stay separate (and any legacy Argon family is ignored); Fable only caps Claude’s shared default (2026-11-12).
E1d. Operator, 2026-12-18: “3. No count cap” for Astra and “We should also remove any other agent parallel limits.” Plans debit frontier estimates and configured everyday estimates for metered subscription pools. Metered pools use their floors and live readings. Blind meters such as Antigravity, OpenAI API and Z.ai rely on applicable floors when a reading is unavailable. Frontier reservations require readable quota. For an explicit operator-authorized floor bypass, pass `--operator-override "<reason quoting the operator>"` to `reserve`. The override reservation supplies `ade.frontier_override=1` at launch. Pass the same flag to `ade-worker-run` to audit explicit launch authorization. See [the override contract](../../docs/gates.md).
E1e. Generated dispatches carry `[dispatch].unattended_modes`: Claude `bypassPermissions`, Codex/Antigravity `full-access`; Pi reports no selectable modes and omits `--mode` (2026-11-12). Keep provider-native mode IDs explicit so a worker never inherits Default permissions. Always pass the unattended mode at launch: Codex sessions started without `--mode full-access` kept showing approval cards even after `set_agent_mode full-access` mid-run (observed 2026-11-12 for graft MCP, commits, pushes, gh and bg tests).
E2. `used_percent` is the share consumed: 100 means empty. Quote "X% used / Y% left".
E3. An account is usable only if every window has headroom: the fullest binds.
E4. One provider can hold several pools (Cursor Auto vs third-party): a 429 describes the pool the model draws on.
Claude's Fable is not such a pool: it is a sublimit that also bills the shared windows.
E5. State moves within a session: re-probe before each batch. After a 429 you saw, `aiuse note-exhausted <provider>
--resets-in 4h53m` so the next agent skips that pool until its reset. If re-planning before the reading refreshes, pass `--exclude-pool <service>` to skip a shared quota pool and its `shares_pool` peers (e.g. `antigravity-neon` and `antigravity-carbon`), whereas `--exclude <service>` skips only that service.

## F. Fallback chains: what runs when a chosen model fails

F1. A dispatched slice has no automatic model chain: `paseo run` runs one provider/model, and the lead re-dispatches a
failed slice (D2). `route_agent.py` scores which agent runs; it is not a failure chain.
F2. The live chains are Hermes's and LiteLLM's. Hermes (`~/.hermes/...`) and its `launchd` agents run **on the Hermes host
only** (`bigmac`, named in `config/ade.toml [lead_launch].hosts`; see `docs/mcp-servers.md`), not on every host. Re-read their
live sources on the Hermes host (or from a non-Hermes host via `chains-check.py --hermes-host HOST` / `HERMES_HOST`, or a copied
tree via `--hermes-home` / `HERMES_HOME` and `--litellm-config` / `LITELLM_CONFIG`) before answering, never a snapshot alone:
`~/.hermes/config.yaml` (`model`, `fallback_providers`, `agent.reasoning_effort`, `auxiliary`, `cron`, `moa`),
`~/.hermes/cron/jobs.json` (a pinned job does not walk `fallback_providers`), `~/.litellm/config.yaml`
(`router_settings.fallbacks`), and on the Hermes host whether `ai-model-switch` is loaded (`launchctl list | rg 'ai-model-switch|litellm'`).
Extract provider, model, effort and thinking only; never a key or a URL that embeds one.
F3. `python3 ~/src/djbclark-ade/skills/model-routing/scripts/chains-check.py [--hermes-host HOST | --hermes-home DIR --litellm-config FILE]`
prints the live layers and exits 1 on a cycle, a same-vendor pair, MoA on with a missing preset, or a second writer. On
non-Hermes hosts (where local `~/.hermes` is absent), pass `--hermes-host HOST` / `HERMES_HOST` (SSH, including remote
`launchctl list`) or local path overrides `--hermes-home` / `HERMES_HOME` and `--litellm-config` / `LITELLM_CONFIG` (local
overrides skip host-local `launchctl` and report launchd status as `unknown`). The dated snapshot is
`references/fallback-chains-inventory.md`, the not-started single-system backlog `references/fallback-chains-integration.md`:
update the snapshot in the same turn when a live source differs.

## G. Multiple-choice decisions are not reasoning (2026-10-11)

Which pool, which kind, retry or stop: answer from code first (`route_agent.py`, exit codes, `aiuse --available`), then
a cheap text model at low effort with a closed option list and a parser that rejects anything off it, and only then the
judgment tier. Retry caps are counters in code, not sentences in a prompt (`docs/orchestration-practices.md`).
