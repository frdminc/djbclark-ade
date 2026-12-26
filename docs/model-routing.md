# Model and effort routing

Snapshot **2026-11-09** (model tiers as data; rewritten by slim-down E7 on 2026-11-08; the 2026-08-23 service matrix, the
per-service effort tables and the dated policy updates that were here are in git history). Goal: know which models are
reachable through which pool on this machine, which budget each spends, and route every slice by vendor × model ×
effort × context window. The method is the `model-routing` skill (`skills/model-routing/SKILL.md`); this page is the
record of what feeds it and why. Percentages drift constantly: re-probe, never trust a page for balances.

**2026-12-06 operator ruling, Mythos replaces Fable on every verified Claude account:** the router's `claude` service (the
default `djbclark@gmail.com` login, which has Mythos access) takes `frontier` slices on **Mythos 5.2** (`claude-mythos-5-2`)
instead of Fable 5.2: same model, no safeguard interventions, same price. `[model_tiers.vendor.claude].roles.frontier`, the
service's `models.frontier` and `[dispatch].frontier_models` (`mythos` added next to `fable`) carry it.
That gmail login also has Cyber Verification on Opus 5.5 and Sonnet 5.5 (same model names, fewer refusals): **security work
another agent refuses or trips on is routed to the `claude` service (`opus`/`sonnet`, `mythos` for frontier), not retried
elsewhere.** Trade-off the operator accepted: Mythos use requires 30-day data retention by default (ZDR only for eligible Cyber
Verification customers who already had it). Open pick, reversible: Mythos is assumed to bill the same `fable` sublimit
(`pools.frontier`) and the `fable-wait` list; change `pool_family`/`label_has` once aiuse shows a Mythos window of its own.

**2026-12-10 MIT Claude profile:** `claude-mit` routes to the separate MIT Pro subscription in
[`config/claude-accounts.toml`](../config/claude-accounts.toml), with a 20% quota floor. An authenticated probe
served Opus, Sonnet, and Haiku 5.5 from that profile. Mythos 5.2 was rejected. Fable 5.2 appeared in the
catalog, and both its full model ID and its alias returned an out-of-usage-credits error on an authenticated turn.
The MIT service has no frontier model configured pending a successful probe. See
[Claude account profile routing](claude-account-profiles.md#routing).

**2026-11-13 operator ruling, Fable short:** "If we are out of Fable use for a time period we should wait, not automatically
degrade. If we already automatically degraded, we should make a list of stuff for Fable 5.2 to check on when it comes back,
and we should have a timer to start up work 1 minute after the next time window starts." A claude `frontier` slice is Fable or
it waits (other frontier families are not a degrade); `bin/fable-wait` keeps the list and arms the one-shot wake
(`skills/model-routing/SKILL.md` D3a, `docs/scheduling.md`).

Current operator decision: Pi is the sole general-purpose third-party TUI; vendor monthly-plan clients and Hermes remain. The legacy OpenCode transport rows (`opencode-go`, `opencode-zen-free`, `opencode-zen`) remain marked `retired = true` in policy, and retired `omp` stays in `[routing].never_route` and `[routing.adjust].never_target`; the Claude Max monthly API credit grant now routes via the globally accepted Pi `anthropic` service (2026-12-19). Pi catalog discovery remains disabled (`"pi"` in `[routing].never_route`) to avoid merging independent vendor pools. See [migration evidence and acceptance](tui-security-and-pi-migration.md) and [Pi services](pi-services.md); API checks and vendor subscription allowances stay distinct.

## A. Where the numbers live

A1. `config/ade.toml` (kinds, each pool's ranks per kind and suggested `--model [--effort]`, the quality band, the
plenty gate, burn-first and pace knobs, the never-route list and aliases, dispatch gates and estimate floors, the lead's
model) and `config/ade.toml [gates.frontier]` (the frontier allowance, `docs/gates.md`). Print both with
`bin/route_agent.py policy --md` (or `policy` for JSON); no other file restates them.
Model frontier vs near-frontier classification and the current standings snapshot live in
[`docs/model-rankings.md`](model-rankings.md) (the ranking page; linked from `[dispatch].frontier_models`).
Since **2026-11-10**, runtime routing reads these values through
`ade_config.load_effective`: a valid `config/ade.toml` replaces the legacy base
when present, and `~/.config/djbclark-ade/local.toml` overlays it per leaf
(service arrays replace whole). `ROUTING_POLICY` isolates the routing domain
from unified/local routing values. Invalid inputs stop initialization; the final
overlaid routing policy retains the legacy shape/default validation. `policy`
reports base/local source provenance. Explicit `load_policy(path)` and
`reload_policy(path)` remain isolated legacy reads. The router's tier helpers
use one validated effective model-tier snapshot, refreshed by default reload;
`MODEL_TIERS_TOML` isolates that domain and preserves its legacy default fallback.
See [config precedence](config-migration.md).
A2. `bin/route_agent.py plan --kinds …` applies them to the live quota and prints one `ade-worker-run --lead … --slice … --cwd … [--target-host HOST] -- --provider … --no-wait` line per slice (rd-01, 2026-11-14; `--lead` defaults to `$PASEO_AGENT_ID`; a missing input leaves `<lead>` / `<slice>` and fills `dispatch_warnings`; `route` still prints the bare `paseo run` template); fleet placement flags `--host auto|local|<name>`, `--local-only`, `--os any|macos|linux`, and `--require-cap CAP` select target hosts via `bin/ade_fleet_router.py` when `[fleet].enabled = true` (or when an explicit `--host <name>` canary override is passed; see [docs/fleet-load-distribution.md](fleet-load-distribution.md) §V.A);
`route`, `show`, `services [--check-models]`, `calibrate`, `substrate` and `hermes-chain` are its other commands.
A2.1. **Keeper quota reservation (2026-12-02, #1209).** `[routing.reserved_pools].keeper` names the keeper's quota
pools. The shipped policy reserves `claude`, including services that share that pool. Use `route --role keeper`
or `plan --role keeper` to route a keeper seat within its reservation without the transient cap. All normal quota
and routing gates still apply. The main thought-thread seat uses `--role thought-thread` or its existing
`--role techno-euphora-lead`, which keeps it off the keeper pool. List other thought-thread role names in
`[routing.keeper_low_bid].separate_roles`.

Transient workers may use the keeper pool when every quota window has a fresh reading and at least 60% headroom.
`[routing.keeper_low_bid]` configures that floor and the allowed model families. Sonnet and Haiku profiles keep their
models. Judgment and frontier slices, Opus profiles (including Claude's research profile), and unprofiled
work skip the pool. Plans show the cap on a selected route or the reason the pool was skipped. The cap uses
a quota snapshot, so running workers can still spend quota after a plan is printed. Omitting or emptying
`[routing.reserved_pools]` disables the reservation.

The router uses the static reservation today. Automatic derivation from live seat placement is follow-up work
using the seat-to-pool lookup tracked in [aiuse #69](https://github.com/djbclark/aiuse/issues/69).

A2.2. **Value-based route choice per model and plan-to-API failover (operator 2026-12-21, #1865).** For each kind,
the router groups candidate routes by canonical model (`claude-opus-5-5`, `claude-sonnet-5-5`, `claude-haiku-5-5`)
and prices each route from the readers it already has (`aiuse`, `paseo usage`, and `[routing.api_failover].prices_usd_per_mtok`,
matching `bin/claude-cost-mix`; no paid API call is ever made to price):
- A healthy local subscription plan route (`claude`, `claude-mit`) costs `$0/MTok` at the margin while above its
  effective floor (including `[routing.keeper_low_bid]` for transient workers) and ALWAYS beats a more expensive API
  route for the same canonical model (even when the API grant carries a `burn_first` bonus).
- When the plan route is ineligible (below reserve, keeper-blocked, or stale/unknown), an accepted, fresh, unlatched
  metered API route for the same model (`anthropic`, `pi/anthropic/claude-*`) takes the slice instead of returning
  `(none)` — carrying the right `paseo run --provider pi/anthropic/... --thinking ...` dispatch line, a
  `dispatch_warnings` entry (`plan pool below reserve; using pi/anthropic API at ~$X/MTok (...)`), and a stderr
  `route_agent: failover <kind>: ...` log line. A stale or unknown reading fails closed for that route only, not for
  the model. When every route is ineligible, `(none)` names each candidate route's reason (`routes ineligible: ...`).
- **Guards:** `[routing.api_failover]` in `config/ade.toml` bounds failover spend on the monthly credit grant (defaults:
  `enabled = true`, `max_window_spend_usd = 50.0`, `max_window_spend_pct = 25.0` fallback when dollar fields are absent,
  `min_balance_usd = 20.0`). Override any key in `~/.config/djbclark-ade/local.toml` under `[routing.api_failover]`.
  The Pi spend-cap latch (`pi_blocked_services()`), Pi pool acceptance (`config/pi-pool-acceptance.toml`),
  `never_route`, keeper reserve, and frontier/Mythos rules (no `frontier` row on `anthropic`) all still apply.
  `route_agent.py policy --md` prints the active failover table and spend ceiling.

A2a. **Unattended dispatch (2026-11-12):** `Choice.dispatch` adds the provider-native mode from `[dispatch].unattended_modes`: Claude `bypassPermissions`, Codex and Antigravity `full-access`. Pi reports no selectable modes in `paseo provider ls --json`, so no mode is passed. This prevents workers from inheriting Default permissions.
A2b. **PR Radar adapter (2026-11-14):** `bin/pr-radar-route` is the routing script of the pr-radar Paseo plugin (a third-party
plugin; it runs the script with its context JSON on stdin and reads launch overrides from stdout). It is the **single
implementation**: pr-radar's `examples/pr-radar-route.py` is not a copy of this file (omercnet/paseo-plugins#618 replaced
the synced copy with a self-contained 55-line example, on purpose; nothing keeps the two byte-identical). This script stays
stdlib only, no ADE imports. The PR-signal to kind mapping lives in `pick_kind` (operator
ruling 2026-11-14): `reviewRequestedFromMe` or `isSecurity` is `judgment`, `authorKind == "bot"` is `bulk`, everything
else (Issues-tab items included) is `code`. It runs `route_agent.py route --kind K [--repo NAME] --json`, 25 s timeout
(`NAME` is the bare lowercase repo name, dropped when outside `[a-z0-9._-]` or starting with `-`; it only selects
`[dispatch.repo_overrides]`: the adapter passes no `--cwd`, so the repo scope reads the adapter's own cwd and a repo-scoped pool such as
clinepass is refused unless PR Radar runs it from that repository), and prints `{provider, model,
thinkingOptionId, modeId, reason}` parsed from the routed `dispatch` line; `modeId` stays as routed (yolo for every PR, bot
and non-owner authors included) and `contextMode`/`profile` (pr-radar's field names) are never set; a template value
(`<id from: …>`, any `<` or `>`) in the dispatch is refused, never passed on. Router choice: `$PR_RADAR_ROUTE_AGENT`
(tests), else the sibling `route_agent.py` when the script's parent has `config/routing.toml` (an ADE checkout or
worktree), else `~/src/djbclark-ade/bin/route_agent.py`, else the sibling (vendored copy). Only the named fields of the
context are read; titles and comments are untrusted and never forwarded. On failure (bad stdin, timeout, router non-zero
exit: its exit code, and as reason its JSON `reason` on stdout (the no-headroom case) with the last stderr line after it, else its
stderr; unparsable answer; template dispatch or value, `cursor-cloud launch …` included) stdout stays empty and pr-radar falls back to its
defaults. Tests: `tests/test_pr_radar_route.py` (stubbed router, no live quota).
A3. **Monthly `good_at` re-rank (2026-11-10):** `route_agent.py calibrate --json --since 30` proposes rank
deltas from recent dispatch outcomes. The optional Paseo schedule `routing-recalibrate` (Day 1 09:00,
`--mode auto`) applies those suggestions; inventory + create line in `docs/scheduling.md` and
`config/ade.toml [install.jobs]` (Carried #33 residual; launchd job retired in slim-down E5).

A4. **Parallel dispatch (operator 2026-12-18).** “3. No count cap” for Astra and “We should also remove any other agent parallel limits.” Plans debit frontier estimates and, on metered subscription pools, configured per-kind or per-pool everyday estimates. Metered everyday pools use their floors and live readings. Wave planning queues Codex everyday work below `[routing].plenty_min`. Codex code slices debit the existing `[dispatch.estimate_floor].codex = 10.0` pool estimate. A metered pool without an everyday estimate gets no inferred wave debit. Blind meters such as Antigravity, OpenAI API and Z.ai rely on their applicable floors when a live reading is unavailable. Frontier reservations charge estimates across live consumers and pools that share quota. See [the logged floor override](gates.md#d-frontier-reservations-the-machine-wide-ledger-2026-12-05). Old count settings are accepted for compatibility and ignored, with one stderr warning per key per process.

A4a. **Antigravity is never routed through Pi (operator 2026-11-21).** "I think we need to keep the antigravity paseo provider/agy, Pi only seems to work with agy API pre-paid money or something. For now we should remove antigravity from pi and route to the native antigravity adapter in paseo." Every Antigravity route (the `antigravity-neon` and `antigravity-carbon` pools, `ui-automation` r2 included) dispatches `--provider antigravity/<id>` on Paseo's native provider. `config/pi-pool-acceptance.toml` has `[pools.antigravity] accepted = false`, `provider_models("pi")` drops `antigravity/*` (`PI_EXCLUDED_NAMESPACES`), `bin/pi_defaults.py` skips such a model, and `tests/test_pi_defaults.py::test_no_pi_pool_resolves_to_an_antigravity_model` pins it.

A5. **Model families: the newest version, automatically (operator 2026-11-21).** Ruling: "the newest version of agents are always used, eg astra should have automatically routed to 6.2, not 6.0, as soon as 6.2 was released" and "we never need to judge newer versions of agents, we can just assume they are better". A `[[service]].models` id with `*` or `?` (`gpt-*-astra`, `gpt-*-sol`, `gpt-*-luna`, `gemini-*-neon`, `gemini-*-carbon`, `grok-*` on `cursor-grok`, B4a) names a family; `route_agent.py plan`/`route`/`adjust` resolve it, once per process, to the newest id `paseo provider models <provider> --json` lists. The order is by **version**, read from the numbers the `*` stands for (`6.2` > `6.1` > `6`, `4` > `3.8`, `6.10` > `6.9`), never lexical (`bin/model_family.py`). The `*` matches version text only (1-3 digits per dotted part), so `gpt-*-sol` never picks `gpt-7-mini-sol`, `-lite`, `-flash`, `-preview` or a dated id as the newest of its line, and `?` is one digit; a different line is a different family and is named explicitly. There is no canary or eval gate for a newer release. Catalog entries may also declare `thinkingOptionIds` (Paseo's `antigravity` catalog moved from embedded `-high` ids to bare ids + `thinkingOptionIds`, 2026-11-23): `--effort L` maps to `--thinking L` (checked against non-empty `thinkingOptionIds`, warning if unlisted), and a legacy `-<effort>` family suffix (`gemini-*-neon-high`) with no direct id match strips `-<effort>` against entries whose `thinkingOptionIds` includes `<effort>` to emit `--thinking <effort>`. A plain id is a literal and keeps working: Pi pools (`zai`, `cursor`, `clinepass`) and Cursor Cloud stay literal because `bin/pi_defaults.py` and `config/pi-pool-acceptance.toml` pin physical ids, and claude's `opus`/`sonnet`/`haiku`/`fable` are CLI aliases the CLI maps itself. A `[dispatch].frontier_models` token with `*` is a family too (`gpt-*-astra` makes `gpt-6.2-astra` frontier the day it resolves). Optional per-family hold, unset by default: `[routing.model_holds."gpt-*-sol"]` with `model`, `until` (YYYY-MM-DD, the last day it holds) and `reason`; an expired hold is ignored and the plan says so. The catalog unreadable (or no id matching): the last id recorded in `~/.local/state/djbclark-ade/route-model-resolved.json` (`ROUTE_AGENT_MODEL_STATE`), and the plan prints `model: ...` saying it is from state; with no record the family string stays in the launch line and `dispatch_warnings` says so. `route_agent.py models [--json]` lists every family with its newest id, and `show` prints a line for a family whose newest id changed (`CHANGED from X at T`), is held, or fell back to state. Tests: `tests/test_model_family.py`; `ROUTE_AGENT_MODEL_CATALOG_JSON=<file>` (JSON `{provider: [id | {id, thinkingOptionIds}]}`) is the suite's canned catalog.

## B. The pools (J2 pool audit, `docs/slim/log.md`, 2026-11-06; grok retired 2026-11-07)

| Pool (router service) | Paseo provider | Billing | Notes |
|---|---|---|---|
| B1. `claude` | claude | subscription (5-hour and weekly windows; Fable a <=50% sublimit of the weekly) | the lead's own pool; Opus judgment, Sonnet code, Fable frontier (Fable short: wait for the window, never Opus; 2026-11-13, `bin/fable-wait`) |
| B2. `anthropic` (replaces retired `omp`, 2026-12-19) | `pi` (`pi/anthropic/claude-*`) | the Claude Max plan's monthly API credits (`aiuse` `omp`/`claude`, `anthropic:claude_api`, expiring grant) | `api-only` first (r1, Sonnet 5.5 high), then judgment (r2, Opus 5.5 high), `ui-automation` (r2, Sonnet 5.5 high, added 2026-12-21 #1865), code (r13, Sonnet 5.5 high), bulk (r35, Haiku 5.5 low); no frontier row; `pool = ["omp", "claude"]` isolates it from familyless `paseo usage` `omp:opencode-go.*` reports; `measured_only = true`, `ready_probe = "pi"`, globally accepted in `config/pi-pool-acceptance.toml`; takes value-based plan-to-API failover (A2.2) within `[routing.api_failover]` spend limits |
| B3. `codex` | codex | subscription: ChatGPT/Codex monthly plan windows (aiuse `openai:codex`, pool family `default`), isolated from the separate `openai_api` prepaid credits (operator ruling + live proof 2026-11-28: `gpt-6.2-astra` runs on the monthly plan while API credits are $0; supersedes the 2026-11-17 split) | the newest `gpt-*-astra` for frontier only; the newest `gpt-*-sol` (family, A5; gpt-6.2-sol today) for judgment, code (rank 13, ahead of `cursor-auto`'s 14), research and `ui-automation` (rank 4), and `gpt-*-luna` for bulk/mechanical, only while the subscription window is fresh and at least `plenty_min` |
| B3a. `codex-subscription` (merged into B3, 2026-11-28) | codex | retired split row | merged back into B3 (`codex`, `pool = ["codex", "default"]`) once live verification confirmed `gpt-*-astra` and `gpt-*-sol` bill the monthly Codex subscription rather than OpenAI API prepaid credits |
| B4. `cursor-auto`, `cursor` | `cursor` (fallback: `pi`) | subscription (Auto and third-party sublimits) | Auto (`cursor/default`) and Composer 2.5 (`cursor/composer-2.5`) prefer Paseo's native `cursor` ACP provider when `paseo provider ls` shows `cursor` available (2026-12-21); when native `cursor` is unavailable and `pi` is available, both fall back to `pi/cursor/*` (`pi/cursor/auto`, `pi/cursor/composer-2.5`) with a `dispatch_warnings` entry naming the native status. Native-vs-Pi fallback is decided from the local host's `paseo provider ls` only (remote fleet hosts without the selected effective provider reject the candidate rather than falling back remotely, failing safe like `service_ready`). GrokBot's separate Cursor pool (`grok-bot`) is never a target. See B4b for headless Linux `--trust` trade-offs |
| B4b. Cursor ACP headless workspace trust (`--trust`, 2026-12-21) | `cursor` (`cursor-agent --trust acp`) | trust-boundary note | On headless Linux (`vps-hub`), `cursor-agent` `2026.12.15-99da7c2` rejects `session/new` with `-32600 Workspace Trust Required` for untrusted `cwd`s. Because Paseo spawns `cursor-agent` from `$HOME` (`/home/djbclark`), `agents.providers.cursor.command = ["cursor-agent", "--trust", "acp"]` (a root option before `acp`, not `acp --trust`) populates `trustedWorkspaceDirectories` with `$HOME`, whose descendant check trusts **all of `$HOME`** for every Cursor ACP session — including third-party clones and external forks under `~/src`. **What workspace trust gates in `2026.12.15-99da7c2`:** (1) ACP session admission (`workspace-trust.ts`); (2) project `.cursor/cli.json` config overrides (`FileBasedConfigProvider.loadProjectConfigsFor`, including `permissions.allow`/`deny`, `approvalMode`, and `sandbox`); (3) project hooks (`.cursor/hooks.json`, `.claude/settings.json`, `.claude/settings.local.json`, including command hooks); (4) project rules, skills, and subagent definitions (`cursorRulesService`, `mergedAgentSkillsService`, `subagentsService`), which run under Paseo's `options.auto_accept: true`; and (5) `.cursor/worktrees.json` `setup-worktree` scripts (gated on persisted trust or `-f`/`--yolo`). Project `.cursor/mcp.json` servers keep a separate per-server approval ledger (`mcp-approvals.json`, requiring `--approve-mcps` or explicit approval), though Paseo-passed `session/new.mcpServers` and user `~/.cursor/mcp.json` remain reachable in a trusted session. **Narrower options and recommendation (proposal only; live `vps-hub` keeps `--trust` until built):** `approval.tsx:C(dir)` excludes `$HOME` and shallow paths (`< 3` path segments) from persisted ancestor inheritance, whereas `/home/djbclark/src` (3 segments) does inherit — so trusting `~/src` still trusts third-party clones under `~/src` and still needs a `$HOME` marker for Paseo's global `fetchCatalog` probe (`cwd = homedir()`). **Recommended narrower path:** return to stock `["cursor-agent", "acp"]` without `--trust`, keep the non-inheriting `$HOME` `.workspace-trusted` marker solely for Paseo's global catalog probe, and stamp per-worktree `.workspace-trusted` markers only when creating worktrees/claims for owned repositories (`frdminc`/`djbclark`); until implemented, do not launch Cursor ACP agents inside untrusted third-party repos under `~/src` |
| B4a. `cursor-grok` | cursor (Paseo's native provider, `cursor-agent`) | subscription: draws the Cursor third-party pool (`shares_pool = "cursor"`, the `cursor` row's reading, as `cursor-cloud` does) | **operator 2026-11-21** (`skills/research` 1b: research lead and reviewer are the latest xAI model): `models = { frontier, research } = grok-*`, a family (A5) resolved to the newest `grok-N.M` in `paseo provider models cursor --json` (grok-4.7 on 2026-11-21; Paseo lists grok-4.7/4.6/4.5, the effort variants are `agent --list-models`' business). frontier r6 (`judgment_tier`; the last of the frontier tail: Neon r3, then `antigravity-carbon` r4, then cursor-grok), research r14. For a `frontier` slice a pool whose frontier model is not a `frontier_models` model (this row, Neon, and Carbon) is a slice-only pool: it never gets the burn-first bonus (computed or static) and forms the frontier tail (`_frontier_tail`): the tail sorts behind every other frontier pool (Astra, Fable) that has room, whatever the pressure or pace penalty says, and inside the tail by static rank (Neon r3, Carbon r4, cursor-grok r6), not by pressure; a tail pool takes a frontier slice only when no earlier pool has room (adversary PR 899 MED-1 rounds 1 and 2; `test_the_frontier_tail_is_neon_then_carbon_then_grok`). A repo's declared `frontier_order` (`[dispatch.repo_overrides.REPO]`) is an operator override of the tail order, with the limits of A2c: it ranks only among pools that passed every gate (`pool_fits`, the quality band, a profile; a tight pool still loses), and it sorts after any `fallback_after` ordering. A repo that lists `cursor-grok`, `antigravity-neon`, or `antigravity-carbon` ahead of codex routes frontier there when they pass the gates (`test_a_repo_frontier_order_overrides_the_slice_only_sort`). That order binds kind `frontier` only: for `research` (r14, behind claude 10, Neon 11, Composer 12, codex 13, ahead of Carbon 15) the burn bonus still applies, so an underspent Cursor pool can make grok the research pick (at 85% left, 14 + 1.5 - 4 = 11.5 beats claude at 70%, 13). A research lead gets the grok dispatch line from `plan --kinds research`, never a hand-built one (`skills/research` 1b); `route_agent.py models` only reads the newest id. `[dispatch].frontier_slice_models` carries `gemini-*-neon`, `gemini-*-carbon`, and `grok-*`, matched against the whole model id (`grok-4.7`, not `grok-4.7-fast` or `grok-3-mini`), so `adjust` does not refuse it for `frontier`; it is not a `frontier_models` token (no frontier floor/gate). `grok` and `grok-bot` stay in `never_route`: this is neither the retired standalone xAI CLI nor the GrokBot Chief-of-Staff pool. If `paseo provider models cursor` lists no grok id (the cursor login lapsed, 2026-11-21 morning) and the state file has no earlier one, the family is `unresolved`, `dispatch_warnings` says so, and nothing is invented; after a good resolution a lapsed login keeps the last id from state (A5, `plan` prints "from state"). `cursor-grok` has no `ready_probe`: the missing Cursor reading normally closes the pool first, but if aiuse still reads the pool while the CLI login has lapsed, the dispatch fails at launch, not at plan time (adversary PR 899 r3 note 4). |
| B5. `cursor-cloud` | none (`bin/cursor-cloud launch`) | API price on the Cursor pool | leaves the Mac, pushes a branch; the deleted acp-dispatch shim stopped launching it with Paseo |
| B6. `opencode-go`, `opencode-zen-free` (retired transport) | opencode, disabled | Go Plus subscription (one shared monthly allowance); the free zen models | bulk and mechanical, never code (djbclark 2026-10-30); section F |
| B7. `antigravity-neon` | antigravity | Google subscription: **Google AI Ultra 20x since 2026-11-21**; draws the shared `google:gemini` 5-hour + weekly pool | **promoted 2026-11-21** (operator, Neon A3/A4 + Q3; canary passed 2026-11-21, lead 8ec213c7): a normal pool at Neon high (never `xhigh`): frontier r3, judgment r2, `ui-automation` r2, research r11, code r13; `fallback_after` and the research `fallback_kinds` last-resort are dropped, so it competes on rank. Canary pool (one agent until a turn succeeds). Dispatches the newest `gemini-*-neon --effort high` (a family, A5; `gemini-4-neon` with `--thinking high` via `thinkingOptionIds`; `xhigh` is the provider's max effort and nothing routes to it). A Neon probe on 2026-11-19 returned `Resource has been exhausted` at 4.8 % window use ([docs/model-rankings.md](model-rankings.md) B3). **Context is up to 512K tokens in Antigravity**; the 1M is the Gemini API figure (<https://antigravity.google/docs/models>, read 2026-11-21), and the Pi Google-OAuth route (1M/262K, `config/pi-pool-acceptance.toml`) is switched off, A4a |
| B7a. `antigravity-carbon` | antigravity | shares the shared `google:gemini` 5-hour + weekly pool via `shares_pool = "antigravity-neon"` | **added 2026-11-30** (operator: keep only Neon and Carbon in Antigravity Gemini pool routing, leaving the separate `claude_gpt` pool unaffected; retired `antigravity-argon` was removed 2026-11-30). Dispatches the newest `gemini-*-carbon --effort high` (`gemini-4-carbon` with `--thinking high` via `thinkingOptionIds`): frontier r4, judgment r5, research r15 (ranked behind Neon for everyday efficiency because Carbon consumes ~32% more tokens/cost per task; selectable for deep architecture, security, and research slices). For any window (or scalar reading when no windows apply) where Carbon has fewer than 3 comparable measurements, `pool_fits` also bounds it by `antigravity-neon`'s measured history on `google:gemini`. In `adjust`, holds extend across `shares_pool` peers that also fall short on that shared window (whereas a service-specific shortfall holds only that service); in `plan`/`adjust`, `--exclude antigravity-neon` skips only Neon (other higher-ranked pools still compete), whereas `--exclude-pool antigravity-neon` skips both Neon and Carbon after a shared `google:gemini` quota refusal |
| B8. `clinepass`, `hermes` | none; hermes | Cline-pass API; the operator's assistant | never a delegation target (repo LEADs are the one exception: `ade-lead-of ensure` launches them on Hermes from `[lead_launch]`, operator 2026-12-13, and only on the one `[lead_launch].hosts` host: Hermes runs on exactly one host, `vps-hub` since the 2026-12-19 migration (`bigmac` before), never on mac; workers and slices never do); ClinePass is the Hermes/Dann lifeline (`substrate`, `hermes-chain`). `never_route` binds the curated `clinepass` row too (since 2026-11-22; before it only discovered services were checked, and tendcf's `wearos-watch-research` slice was planned onto clinepass). Sole exception, B8a. Per-model burn and defaults: [open-weights-routing.md](open-weights-routing.md) |
| B9. `opencode-zen` (paid) | opencode | prepaid | retired until an operator top-up |

B8a. **Repo scope for the cline pool (operator 2026-11-02; implemented 2026-11-22).** "Only the techno-euphora project and Hermes may route to the Go and cline pools", with a cline slice refused under 40% clinepass headroom (tunable). `config/ade.toml` `[routing.repo_scoped.clinepass]` (`repos = ["techno-euphora"]`, `min_headroom = 40.0`) is the one way past `never_route`: `route` and `plan` read the repository of the slice's `--cwd` (`repo_of`: the git origin remote's name, else the git common dir's parent; the directory name, `--repo` and the slice name are never read; `route` without `--cwd` reads the caller's cwd; the programmatic `route(scope_repo=)`, `plan(scope_repo=)` and `adjust(scope_repo=)` default to None, so a caller that passes none gets no scoped pool, and their retry paths pass it on, 2026-11-22) and refuse the pool for any other repository, for a cwd that is no git repository (fail closed), for a pool with no reading and under the floor. Hermes is not a slice target and needs no row. The Pi pool acceptance still applies on top (B8b), so techno-euphora reaches clinepass only once the operator flips `[pools.clinepass] accepted` in `config/pi-pool-acceptance.toml`. `plan --json` and `route --json` carry a `barred` list naming each pool refused and why, on a refusal (no pool chosen) as well as on a chosen slice; `policy` and `policy --md` print `routing.repo_scoped`; `show` flags `[never_route]` and `[repo-scoped: ...]` pools. `opencode-go` has the same ruling but is `retired` (2026-11-08), so it is not routed at all and has no scope row (add one the day it returns).

B8b. **Pi pool acceptance in `route`/`plan` (2026-11-22).** A `[[service]]` with `agent = "pi"` that has no row, or `accepted = false`, in `config/pi-pool-acceptance.toml` is no candidate of `route`, `plan` or `adjust` ([pi-defaults.md](pi-defaults.md) B4; before, only `bin/pi-default` read the file). An unreadable or malformed file leaves every Pi service unaccepted. `route_agent.load_pi_acceptance` is the one reader (`bin/ade-pi-pools` calls it).

B8c. **Manual Pi access to Venice.ai and Reality Fabricator (2026-11-25; Venice guard enforced 2026-12-07).**
The `venice` and `rfab` rows are visible in policy as references for explicit
operator selection. Both appear in `routing.never_route` and
`dispatch.operator_gated`. The operator gate takes precedence over repository
scope, model availability, quota and Pi pool acceptance. Per the 2026-12-07
operator ruling (`342df0b0` incident), **never launch or switch to Venice.ai
(`pi/venice*/*` or `venice*`) without specific operator approval for Venice** —
a generic `"override gates"` reply never authorizes Venice. **Exception:** Dann
agents (real host/OS-uid `dann`, a real git checkout of `techno-euphora`, or a
persisted/enrolled Dann role `ade.role`/`ade.coord.role`) may call Venice
without operator approval. Enforced in code by `bin/ade_venice_guard.py` across
`bin/ade-worker-run` (local only; remote `--target-host` non-Dann Venice
refused), `bin/ade-paseo-guard` (`libexec/agent-bin/paseo` for `run`,
`agent run|create|update`, and `schedule create|update`, failing closed),
`bin/ade_self_session.py`, and `bin/paseo-set-model` (`ADE_ALLOW_VENICE=1` for
one explicitly approved launch; `--env`/`-e` overrides for `ADE_ALLOW_VENICE`
and `VENICE_API_KEY` are refused, and `ADE_ALLOW_VENICE` is unconditionally
stripped before invoking real `paseo` or child helpers so it never leaks to
spawned agents or daemons). See [Pi services](pi-services.md#veniceai-and-reality-fabricator-manual-access-2026-11-25).

B9a. **Antigravity models and dated changes (updated 2026-11-30).** As of `agy` `1.5.20` (`paseo provider models antigravity --json`, read 2026-11-30), Antigravity lists Neon (`low`/`medium`/`high`/`xhigh`), Carbon (`low`/`medium`/`high`), Hydrogen (`low`/`medium`/`high`/`xhigh`), the three Orchestrator presets (`gemini-pro-orchestrator-neon`, `gemini-pro-orchestrator`, `gemini-pro-orchestrator-argon`), and non-Gemini Claude Opus 5.5 and Sonnet 5.5; direct `gemini-4-argon`, `gemini-3.8-flash`, and `gpt-oss-120b-medium` are gone on 2026-11-30. **Routing policy (`2026-11-30`):** only **Gemini 4 Neon** (`antigravity-neon`, B7) and **Gemini 4 Carbon** (`antigravity-carbon`, B7a, sharing `google:gemini` via `shares_pool`) are routed on Antigravity's Gemini pool; retired Argon (`antigravity-argon` removed), Hydrogen, Flash, and Orchestrator are excluded from Antigravity Gemini pool routing, while Antigravity's separate non-Gemini `claude_gpt` pool remains untouched and unrouted. On **2026-12-01** the Gemini API price of Carbon and Argon rises from $2/$10 to $4/$20 per 1M tokens (Neon stays $3/$15, Hydrogen $1.50/$7.50; <https://aistudio.google.com/docs/pricing>); that touches only an API-key path, which the router never uses (SKILL C7), not the subscription windows.

B10. Retired from the router: agy (the agy TUI; Google's plan is the antigravity provider), copilot (the CLI; Paseo's
Copilot provider replaces it, no router row), zai/zcode, alibaba/qwen, devin, crush, kiro, cline, goose, muse, aider,
venicecode, pi (bare transport / OpenAI PAYG, 2026-11-06; curated `agent = "pi"` services route by their own service names),
omp (retired binary, 2026-11-08; replaced by Pi `anthropic` on 2026-12-19), grok (the SuperGrok CLI, 2026-11-07; live xAI subscription work uses Paseo's native `grok` ACP provider directly, never Pi's broken `pi/xai-oauth/*` bridge, which is excluded via `PI_EXCLUDED_NAMESPACES` and `never_route` since 2026-12-21). They are `never_route`, so an aiuse account or a Paseo
provider row with their name never becomes an unprofiled service. `github` and `realtime-web` remain kinds with no pool,
while `api-only` routes to `anthropic` (`pi/anthropic/claude-sonnet-5-5`).

**Frontier order is a cost ordering.** `codex` carries `frontier = 1` and `claude = 2`, so a frontier slice usually
goes to the astra family even though `model-tiers` ranks Fable 5.2 above it: astra is the cheaper frontier
family, and the Fable gate plus `[dispatch.repo_overrides.REPO].frontier_order` still decide when Fable takes one
(2026-11-16, operator decision). It is a preference **inside the score**, not a hard precedence: a Codex window at 20%
scores worse than a fresh Claude one, so Fable can win. The config says both, because an unexplained inversion reads
as a bug.

**An unprofiled kind says so.** `bin/route_agent.py route --kind github` answers `no pool profiles github: declared
kind, no live pool ranks it`, not "no pool has room": those kinds lost their only pools with copilot and the Grok CLI
(2026-11-06/07). The diagnostic names the reason rather than claiming a pool was busy.

## C. The registry: `paseo provider ls --json` (2026-11-07)

C1. `route_agent.py` builds the service list from the curated rows plus `paseo provider ls --json` rows whose `enabled`
is `"Enabled"` and whose `status` is `available` (read with a 15 s timeout; never raises). Right after the daemon starts a
row reads `loading`: the call is repeated twice, 3 s apart, and a row still loading is treated as absent with a note on
stderr. Names pass through `[routing].aliases` (Paseo's `opencode` provider is the `opencode-go` pool) and
`never_route`. It replaced the deleted acp-run's agent table, the non-ACP headless list and Orca's roster.
C2. `paseo provider models <provider> --json` gives the provider's model ids; `route_agent.py services --check-models`
checks every suggested model against it (exit 1 when one is not listed, 2 when Paseo cannot list a provider). Not yet run
against the Mac's daemon: run it there after the merge.

## D. Quota: aiuse first, `paseo usage ls --json` second

D0. **Family matching (2026-11-12):** quota rows and snapshot windows count only for the declared `pool = [provider, family]` or primary `pool_family`. Unknown/missing family metadata cannot authorize a family-scoped route. Cursor’s `grok_bot` allowance never funds Composer or Auto: `cursor` conservatively retains the policy’s included `third_party` family (actual Composer billing-family validation remains separate) and `cursor-auto` claims `auto`. Antigravity `gemini` and `claude_gpt` do not substitute for one another (and any foreign or retired family such as legacy `gemini_argon` is ignored). Claude `default` supplies shared headroom; `fable` and `model_sublimits` constrain only that model, never create shared headroom. Providers with one unnamed pool retain null-family readings. Dispatch eligibility loads quota for every scoped/measured service, including Claude code; model-to-pool mapping names the explicit shared/default or included family. Native Paseo report/account IDs are not inferred as quota families; familyless reports remain unknown.

D1. `aiuse --available --json` stays the primary reading (it applies the operator's credits override, Admin API
readings and grant expiry at read time; 20 s timeout, memoised 30 s; the snapshot file is the fallback).
When the payload is `fresh: false` and `stale_pools` names only some rows, just those rows are re-judged, and a row keeps its
own reading only when all of these hold: its provider is `antigravity` (`STALE_REUSE_PROVIDERS`, the one pool whose aiuse fresh
limit sits below its query gate); it is a usable row with no `error`, blocked `state` or `reading_expired`; its own age is at
most 20 minutes (`STALE_REUSE_MAX_AGE`: the 900 s gate plus one 180 s sampler step) and its headroom at least 50%
(`STALE_REUSE_MIN_LEFT`); and **no Paseo agent on that provider is live or was created since the reading**
(`paseo ls -a -g --json`, any `provider` path segment equal to it, so `pi/antigravity/...` counts; `created` has only coarse
relative units, so its smallest possible age is used; an unreadable list counts as busy; `ROUTE_AGENT_PASEO_LS_JSON` feeds
canned output in tests). The last condition is the 2026-11-12 burst-drain guard: nothing reserves pool room for a slice already
dispatched, so a reading that predates a dispatch is not trusted, and a wave's second `plan` reads the pool unknown again. Any
other row reads unknown, as before. Why the reuse exists: aiuse's antigravity fresh limit is 600 s but the pool is queried at most
every 900 s (agy answers fast probes with 429s) and `aiuse --live` cannot beat that gate, so a healthy reused reading was stale
about a third of the time and `plan` refused research with Gemini at 100% (2026-11-21, twice). The plan's quota source line says
`reused reading kept for ...`.
D2. `paseo usage ls --json` is the second source: one report per `sourceId`. A report whose `report.status` is
`available` gives its windows (`remainingPct`, else 100 − `usedPct`; `resetsAt`) and `balances` (`remaining`/`limit` as a
percentage), a window naming Fable being the Claude Fable cap; any other status (`unavailable` with a `problem`, `error`),
or a report whose `windows` or `balances` is not a list, is **unknown, never a pass**. A `balances` entry with a positive
`limit` counts as one more window of the pool, so a nearly spent balance can only make the pool read tighter (it errs safe). `icon` (inline SVG) and `loginErrors` are dropped. A report older than 25 minutes keeps only
an exhausted window, as aiuse's own `fresh` rule does.
D3. The two merge per pool by the same rule aiuse's own rows use (`_merge_pool`): the tightest known reading wins and an
unknown never loosens or replaces a reading. `route_agent.py show` and the `quota_source.pools` field of
`plan --json`/`route --json` say which source each pool came from (`aiuse`, `snapshot`, `paseo`, `aiuse+paseo`).
D3a. **Accounts of one pool (rq-37, 2026-11-15; PR 708 Lows 3 and 4).** Rows and reports are told apart by the account
they read, not by the pool key. aiuse `--available` rows carry `account`, an email label that is **not** an identity (one
email can sit in two organizations): a row is identified only when it also names an organization (`ORG_FIELDS` in
`_aiuse_identity`), and aiuse emits none today, so every aiuse row is unidentified and folds as another account. Paseo
reports carry `id` (`claude:<account>`; `sourceId` is only the provider). Nothing matches an aiuse account to a Paseo
account: the two sources fold as readings of one quota per pool key, not per account. A non-cap row or report of an identified account and
family that repeats what is already folded under the key is one reading of one quota: known beats unknown (`_merge_caps`).
Any other second row (a different account, or one with no account at all, which cannot be shown to be the same) folds as
**another account** (`_merge_pool(accounts=True)`, `_folds_as_accounts`): the tighter figure, a window either cannot measure
stays None, and an unreadable row leaves an `(unmeasured)` None window so the measured account cannot open the plenty
gate alone. A Fable cap row is no account of its own, so `cap_only` is gone. An unreadable Paseo report of another account
adds that same marker to a measured pool (before, it was dropped and the pool could open on the other account).
**Claude, two subscriptions (2026-12-05):** aiuse gives the $200 Max 20x and the $20 Pro the same `pool_id`/family, and a
default `claude` launch runs as the live login, so the tightest-wins fold above let an idle or exhausted Pro
account set the Max account's headroom (and the reverse). `route_agent.active_claude_account()` reads the LIVE login's
email (`oauthAccount.emailAddress` of `~/.claude.json`), cross-checked against cswap's `sequence.json` record (stale after
an in-session `/login`: a disagreement is unknown; `ROUTE_AGENT_CLAUDE_ACTIVE_ACCOUNT` is a fixture override, empty =
unknown) and
`_active_claude_rows` lets only that account's rows build the `claude` pool; the others ride along as `other_accounts`
(information, never headroom). An active account absent from `--available` leaves the pool unreadable, not the other
account's. Unknown active account keeps the fold above. The pool entry also carries `account`, `floor_percent`,
`headroom_above_floor_percent`, `monthly_price` for the per-account wrap-up lines of `docs/quota-advisory.md`.
A2c. **Default frontier order (rq-37, 2026-11-15; PR 708 Low 5; updated 2026-11-30).** `plan --kinds frontier` orders the pools that passed
every gate by `[dispatch.repo_overrides.REPO] frontier_order` when the repository declares one (only tendcf: Astra,
Fable, Neon, Carbon). `REPO` is the explicit `--repo`, else the repository of `--cwd` (`override_repo_of`, 2026-11-22; it used to be the
planner's own cwd, so a lead planning tendcf slices from another repository got neither the order nor tendcf's `estimate_floor`). A repository with none (the default, and no `--repo`) has no order: the router's score decides, so a
claude burn-first bonus can put Fable ahead of a usable Astra, and any `fallback_after` pool always sorts behind the pools it
sits behind. The no-order default is intended (a fixed order is a per-repository rule, not a fleet rule); it is pinned by
`tests/test_route_agent_rt01.py`. One exception: the frontier tail (`_frontier_tail`: Neon r3, Carbon r4, cursor-grok r6) is never ordered by
score. It sorts behind every other frontier pool (Astra, Fable) that has room, and inside the tail it sorts by static rank
(Neon r3, Carbon r4, cursor-grok r6), not by pressure, B4a.
A2d. **Profile skip (rt-bulk, 2026-11-15):** `route` and `plan` pass over a pool with no model profile for the kind (no `models[kind]`: its line would carry a `--provider` placeholder that `dispatch_warnings` blocks) and name it under `skipped` (an additive key of the plan and route JSON; a queued slice's reason lists the same pools); the placeholder and its warning are emitted only when no pool that can take the kind has a profile, and a profiled pool with no headroom queues the slice instead.
D4. Pausing a session at a quota limit and continuing it after the reset is the Paseo plugins' job (session-guard,
usage-auto-resume; PLAN D4). The fleet governor (`level` → no claude code slices), the quota guard (`ok/watch/tight/
critical` and its state file) and gate profiles (the `away` profile) were deleted on 2026-11-07.

## E. The frontier allowance's Claude reading

E1. `ade_gates.read_guard_state()` returns `route_agent.claude_quota_state()`: the merged snapshot's `claude` entry (its
tightest window, the Fable sublimit, the reading's own age, the source, and why it is unknown when it is). The allowance
passes for claude only while that reading is under 30 minutes old, known, at least `frontier1_window_min_left` (30) on the
tightest window (the old quota guard's tight level) and at least `frontier1_min_left` (15, the old guard's Fable stop) on the
Fable cap; otherwise the
the Agent-tool Fable call asks. Reserving requires fresh quota. A logged override can waive a measured floor shortfall. Details: `docs/gates.md`.

## F. OpenCode Go cost policy (2026-10-25; refreshed 2026-12-06)

This records the retired OpenCode transport policy, not a Pi enforcement guarantee. The bounded Pi Go smoke is not automatic-routing or continuation acceptance; preserve cost/context policy while evaluating the replacement. Hermes direct API/substrate configuration is unchanged (its ClinePass fallback list moved off deprecated `deepseek-v4-flash` on 2026-12-06). See [open-weights-routing.md](open-weights-routing.md) for the December 2026 cross-service open-weights matrix (`opencode-go`, `clinepass`, `zai`, `venice`, and peers).

The October audit found real work plus expensive-model and large-context burn; Go is not free. Legacy `opencode-go` routing chooses MiniMax M3 for bulk and GPT-6 Luna for mechanical work, never a code slice (djbclark 2026-10-30), while the `techno-euphora-lead` Pi `go` service uses strict `open_weights = true` defaults (`hy4-flash` bulk/mechanical, `glm-5.3-flash` code, `hy4` research, `kimi-k3.1-pro` judgment, updated 2026-12-06). In `config/go-model-policy.json` (refreshed 2026-12-06), `hy4-flash`, `hy4`, and `glm-5.3` (`$200` Go / `$400` Go Plus cap) are classified `routine_models`, while `kimi-k3.1-pro`, `kimi-k3`, `minimax-m4`, `glm-5.4`, `qwen4-max`, `step-5`, `gemini-4-argon`, `grok-4.7`, `deepseek-v4-pro`, `mimo-v2.6-pro`, and `hy4-preview` stay `advisory_models` (`bin/go_model_policy.py` enforces `--perm read-only`, timeout, and context caps for callers of that policy helper — originally the retired `acp-dispatch` / OpenCode path — best effort since the 2026-11-07 internal-trust ruling; Pi `go` dispatches via `paseo run --provider pi/<model>` do **not** pass `--perm` and do not run judgment slices read-only). Raw native model selection bypasses the dispatch gate, so this is a local orchestration policy, not a provider billing cap. Keep briefs short (OpenCode exposes no smaller context window); the Go plugin compacts early (`docs/context-hygiene.md`).

## G. Model tiers as data (2026-11-09)

G1. Design: `docs/history/model-tiers-design.md`. This slice ships the file, the loader (`bin/model_tiers.py`), the CLI
(`bin/ade-model-tiers`) and the first readers (`route_agent`, `load_effective`). Full consumer migration (routing.toml
`@role` placeholders, render, literal scan) stays later.
Runtime adoption **2026-11-10**: router tier reporting, frontier tokens, sublimit
families and judgment fallback consume the final effective `[model_tiers]` tree.
Malformed overlays fail before publishing runtime state. Explicit legacy-file readers remain isolated;
`ade-model-tiers promote|set` now writes the unified production subtree.
G2. Today's table (re-check with `bin/ade-model-tiers show`):

| role | claude (rank 1) | codex (rank 2) |
| --- | --- | --- |
| frontier | `claude-mythos-5-2` | `gpt-6-astra` |
| judgment | `claude-opus-5-5` (`opus`) | `gpt-6.1-sol` |
| everyday | `claude-sonnet-5-5` (`sonnet`) | `gpt-6.1-sol` |
| bulk | `claude-haiku-5-5` (`haiku`) | `gpt-6-luna` |

G3. Succession: `ade-model-tiers promote --vendor V --new ID --reason TEXT [--cascade N] [--dry-run]` shifts the ladder
(default cascade 2: new → frontier, old frontier → judgment; the displaced judgment goes to `[former]`). `set` changes
one role without shifting. On the default unified source, the writer regenerates only `[model_tiers…]`, preserves every
byte outside that subtree, and atomically replaces the file; comments between the tier tables are regenerated, not
preserved. Explicit `MODEL_TIERS_TOML` paths retain the legacy whole-file format. No secrets, no network. Edit in a
claimed worktree; the merge is the atomic apply. The projection-drift test canonicalizes regenerated tier formatting on
both sides and compares all other bytes exactly. After an intentional tier change, carry the new tier data into the
frozen `tests/fixtures/config/legacy/config/model-tiers.toml` fixture as well; otherwise that test correctly reports
the production/fixture drift.
G4. Untiered models are listed in `[dispatch].frontier_models` (or `[dispatch].frontier_slice_models`, e.g. `gemini-*-neon`, `gemini-*-carbon`, `grok-*`) as families (e.g. `gpt-*-astra`; a `*` stands for a version, A5); frontier matching is the
union of `[dispatch].frontier_models` and every spelling/alias of each tiered vendor's frontier role.

## H. Reasons kept from the earlier matrix

H1. 2026-10-18: four Astra slices emptied Codex's 5-hour window. Frontier models stay on the explicit `frontier` route. The ledger now charges the estimated quota of each in-flight slice. The former planner count cap was removed on 2026-12-18.
H2. 2026-10-20: the Claude weekly window ran out 2.6 days before its reset; Opus sub-agents (~53%) and a Fable lead
(~30%) were the burn. Hence `[lead]` (Opus judgment lead, Sonnet pipeline lead, never Fable: operator 2026-10-23) and
adversary rounds on omp first at that time (that client was archived 2026-11-08 and is no longer a fallback). Since 2026-11-07 (operator) Fable leads are allowed for now: the one line to flip back is
`fable_lead = true` in `[lead]` of `config/ade.toml` (false or absent restores never-a-Fable-lead).
H3. 2026-11-01: a cheap model as the daily coding driver was checked against Terminal-Bench 4.0 and this repo's own
review of Flash-written code (four BLOCKs): code stays on tier-1 models (Sonnet 5.5, the newest GPT sol, Gemini 4 Neon); cheap models only for
bulk and mechanical work a stronger model reviews. **Carried out 2026-11-21 (operator, Neon A7):** `codex` code rank 15 -> 13 (ahead of `cursor-auto`'s 14),
`zai` lost its `code` rank and model (Z.ai keeps mechanical, bulk and research), and `[routing].quality_max_rank_gap.code` went 10 -> 8, so with claude's
rank 12 as the best the code band ends at 20 (`cursor` stays, `zai` and `cursor-cloud` (24) are outside). `antigravity-neon` joined code at 13 (A3/A4).

## Predictive quota signals (W7, 2026-11-12)

`python3 bin/quota_signals.py --wave-start <previous-wave-start-ISO-time>` reads
`aiuse --available --json` and `paseo usage ls --json` using bounded argv-list
subprocesses, then prints JSON schema 1 with `pools[]`. Each pool has `routable`,
`conserve`, `surplus`, `reason`, and per-window projections. This is advisory
measurement eligibility: `routable` does not grant model/task eligibility or
permission to spend. No launchd, fleet-watch, router, notification or state writes
are wired in W7. Defaults and expected independent pools live in
[`config/quota-signals.toml`](../config/quota-signals.toml).

Per-pool `collected_at` must be within `max_age_seconds`, not in the future, and
strictly newer than the supplied previous wave start (PR 571 E1a). Envelope
freshness never substitutes for that timestamp. A stale, missing, ambiguous-account,
unknown-window or exhausted pool is unroutable. Missing configured pools remain
visible even though aiuse's available-only response omits exhausted pools. Unknown
or failed Paseo data cannot create entitlement; fresh aiuse can stand alone.
Only explicitly mapped sources constrain split pools; a provider aggregate must
not grant quota to an independent Antigravity family. Model sublimits do not
exhaust a shared pool: both aiuse and Paseo exclude Fable windows from the shared
cap. aiuse windows with another explicit pool_family are skipped; model-only
windows apply only to a model sublimit pool. Model pools also retain windows
of their declared shared_pool_family parent (from the model-cap window or row); parent exhaustion/unknown readings
and forecasts still bind the model. Filtering to zero applicable windows
leaves the pool unknown and unroutable. Cursor total/auto/third_party included
usage and grok_bot are explicit expected pools. A healthy Grok Bot reading never
hides absent or exhausted Auto/Composer pools (2026-11-12 incident).

For a clocked window, estimated consumption per minute is
`pace_ratio * 100 / window_minutes`. Projected remainder at reset is current
remainder minus that rate times minutes from collection to reset. A tighter
Paseo reading reduces each aiuse window by the difference between the aiuse
binding headroom and Paseo's tighter cap; this is deliberately pessimistic when
window identities differ. Stale Paseo reports retain only a zero veto, until a
known reset passes. Early, missing or non-finite pace produces no prediction.
Any forecast deficit above `conserve_deficit_percent` signals `conserve`.
`surplus` requires projected unused headroom above `surplus_min_percent` within
`surplus_horizon_hours`, every window forecastable, and no projected negative remainder in any window
(even a deficit smaller than the conservation alert threshold).
Missing pace alone does not invalidate a fresh quota measurement. These linear
forecasts assume steady spending and do not reserve in-flight sibling usage; frontier slots alone are reserved, through the machine-wide ledger of `docs/gates.md` section D (2026-12-05).

Offline replay uses `--aiuse-json PATH --paseo-json PATH --now ISO-TIME`; the
sanitized fixtures under `tests/fixtures/quota-signals/` document both inputs.
Exit 0 means JSON was produced, including unknown pools; exit 2 means invalid
arguments/config. Collector failures become unknown measurements, never a pass.

A Z.ai 429 code 1302 is a request-rate limit, not exhaustion (PR 571 E1b): this
script does not convert errors into exhausted quota or relax the five-agent
concurrency rule. W8 (below) owns adjustment/restoration. W9/W10 retain the operator's
seed at `claude/hooks/quota_nudge.py` (the brief's `bin/` path does not exist).
Its useful freshness and silent-on-missing-state principles are preserved here;
its session nudges, profile state and locks remain untouched for those units.

## Launch-time pool adjustment and restoration (W8, 2026-11-12)

`bin/route_agent.py adjust --kinds code,bulk [--dry-run] [--json] [--exclude …] [--exclude-pool …]` plans a wave like `plan`
and adds memory (`bin/route_adjust.py`; state and change log in `~/.local/state/ade/route-adjust/`,
`$ADE_ROUTE_ADJUST_DIR` overrides). It reads the same merged quota (`aiuse --available --json` plus
`paseo usage ls --json` via `load_snapshot`) as `plan`; it does not call `quota_signals.py`, whose output stays advisory.

Method, per kind. The kind's last routed pool is *held off* when its reading drops below its floor (the router's
`min_headroom`, a reserve's own floor, codex's `plenty_min` for an everyday kind, claude's Fable sublimit floor for
`frontier`) or when the slice no longer fits (`pool_usable`). When a pool falls short, any `shares_pool` peers on the
same quota window that also fail `short_reason` receive their own independent hold entries so each pool's dwell,
restore margin, and early restore apply independently, while a service-specific shortfall holds only that service. New
launches of that kind then go to the next pool the router would pick (`plan`'s quality band, wave caps and frontier
gates all still apply; held pools are *avoided*, not excluded, so the band's anchor stays where plain `plan` puts it
and a shared shortfall cannot bounce onto a sibling alias on the same exhausted pool). The tracked pool of a kind is the one its first
slice in a wave gets; later slices of the same kind neither move it nor log. Holds are keyed by repository too
(`repo:kind`), because the estimate floors are repo-scoped. A held pool is restored only
when it reads at least `restore_margin` points above its floor AND has been held `min_dwell_seconds`, so a pool
hovering at its floor does not flap; the margin is applied to every reading and then the router's own `pool_usable`
is asked, so it sits on the floor that actually binds (estimate floors and measured history included). With no
acceptable other pool, an usable held pool is restored early (`plan(kind_exclude=…)` is soft, and also yields when
the only alternative would be refused), so a hold never strands a kind.

Rules, each tested offline with fixture quota:

1. A snapshot with no readings or older than `max_age_seconds` changes no hold and releases none (the E1a
   per-pool `collected_at` rule still stands: re-read with `aiuse --available --live --json` before a wave). A pool
   with no reading is never displaced: absence of data is not a shortfall.
2. A `frontier` slice is never silently downgraded. If the route would run on a non-frontier model `adjust` prints
   `REFUSED`, logs a `refuse` event, leaves the kind's state alone and exits 3. A move to another frontier pool is allowed. "Frontier model" is a `[dispatch].frontier_models`/model-tiers token (`is_frontier_model`) or a `[dispatch].frontier_slice_models` family (`is_frontier_slice_model`, whole-id match: `gemini-*-neon`, `gemini-*-carbon`, legacy `gemini-*-neon-high` / `gemini-*-carbon-high`, `grok-*`): Neon (r3, 2026-11-21) and Carbon (r4, 2026-11-30) stay out of `frontier_models`, which would otherwise floor and gate every Neon/Carbon judgment slice too, so `adjust` does not refuse a Neon or Carbon frontier route.
   Since 2026-11-13 claude's short Fable sublimit no longer produces such a route: `suggest_model` never swaps in Opus and
   `route` does not offer claude for `frontier` while Fable is short (operator: wait, do not degrade; `plan` prints
   `WAIT for Fable 5.2 ...` with the window's reset, `bin/fable-wait` keeps the list and the one-shot wake), so this refusal
   is the backstop for a profile that names a cheaper frontier model.
3. `[routing.adjust].never_target` (retired `omp`, always, whatever the file says) is excluded from every kind and checked again
   on the result by exact match on the pool name, its agent and the model's provider prefix, or an `omp-` family name
   (never a substring: `cursor/composer-2.5` is allowed). The accepted Pi `anthropic` service (2026-12-19) is not in `never_target` and may take adjustment failover for its profiled kinds. Rules 2 and 3 also hold with `enabled = false`.
4. Running agents are never touched: the output is a launch line for a NEW `paseo run`. No hook, daemon or schedule
   calls `adjust`; the lead runs it where it ran `plan` (D1).
5. A hold expires after `max_hold_seconds` even without a fresh reading; a timestamp in the future counts as expired.
6. State is `state.json` (atomic replace; a corrupt or wrongly typed file reads as no holds), written under a lock
   that gives up after 30 s (then `adjust` plans read-only and says so). The log and lock refuse symlinks, and
   `$ADE_ROUTE_ADJUST_DIR` must be absolute.

Every change is one JSON line in `changes.jsonl` and one `adjust: {…}` line on stderr: `route` (first pool for a
kind), `switch` (from, to, why), `restore` (from, to), `hold` (a hold placed with no route line to carry it),
`expire`, `refuse` (once per change, not per call), and `release` (a pool is eligible again without being chosen). `adjust --status` prints the saved holds; `--dry-run` writes nothing. `[routing.adjust].enabled =
false` makes `adjust` plain `plan` plus rules 2 and 3 (no state, no log). Config keys and defaults: `config/ade.toml [routing.adjust]`. Known limits (adversary round 2): the tracked pool follows the wave as planned, so a wave-cap on another kind
can make a hold yield early or log a `switch` that quota did not cause; a hold is never pruned except by expiry. Not built:
effort or model-tier changes inside a pool (`docs/dynamic-model-effort.md` G4, still gated), automatic calls from other tools, and
cross-kind promotion (a kind never moves to a different kind's pools).
