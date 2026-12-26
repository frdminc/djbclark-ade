# Dynamic Pi defaults

2026-11-08. Pi's `ade/auto` virtual model selects a **physical model and effort
for a task**, using the existing ADE routing policy and fresh named-pool quota.
It does not rewrite the global default on every request or interrupt a running
response. The virtual selection remains `ADE Auto`; the task's physical route
is stored in Pi's branch state, including across compaction and resume. An ADE-owned
custom entry supplies direct summaries without depending on Pi's internal state-entry tag.

## A. Operator interface

A1. Select `ade/auto` in Pi or the Paseo model selector. A new automatic session
starts with kind `code`. `/ade-task research` establishes an explicit next task;
other kinds are `code`, `bulk`, `mechanical`, and `judgment`. `frontier` is not
supported on Pi pools (`ade/auto` never routes `frontier`), and `api-only` is
SDK-only. A kind without a qualified Pi route stops visibly instead of borrowing
a weaker tier.

A2. `/ade-task code --native-tools` excludes vendor-CLI bridges. Cursor runs its
own inner tool loop, so it is unsuitable for work requiring Pi's direct tool
hooks. The command requires an idle session with no queued messages and sends
no model request. Ordinary follow-ups, steering messages, tool continuations
and retries are not task boundaries.

A3. Selecting a physical model pins it: automatic defaults do not change it.
Select `ade/auto` again to opt back in. In Paseo, use its native model selector
so its persisted settings agree with Pi. An internal model change that Paseo
does not observe can be superseded by old Paseo resume metadata; this extension
does not modify the native daemon to conceal that limitation.

A4. `bin/pi-default --kind code` prints a JSON decision without inference.
`--native-tools` requires direct Pi tools, `--exclude-service NAME` excludes a
pool, and `--models-json FILE` supplies available physical IDs (`-` reads stdin).
Without that list the command requests the normal native Pi catalog; catalog
inclusion is not entitlement proof and startup discovery can resolve configured
credential commands. Exit 0 means a choice, 1 no qualified route, 2 invalid or
unavailable input. JSON includes the pool, provider, physical model, thinking
level, reason and quota age; no credentials or provider error text. Pools the
operator has not accepted in `config/pi-pool-acceptance.toml` never win (B4);
`bin/ade-pi-pools check` reports that gate without inference.

A5. Ordinary router plans print native `paseo run --provider pi/PROVIDER/MODEL`
commands for Pi choices, translating explicit effort to `--thinking` and using
`--no-wait`. Append the task text, `--title`, an existing `--workspace` and the
matching session `--cwd`; put each assigned execution worktree in its brief.
The `acp-dispatch` shim (deleted 2026-11-14) never launched Pi.

## B. Model policy and reassessment

B1. Concrete profiles and fitness ranks remain in `config/ade.toml`. The
router already combines fitness, headroom, pace, expected unused capacity and
quality bands. Pi uses that same decision code. The startup choice is a policy,
not a fixed preference for Z.ai or whichever provider has the largest percentage.

| Qualified Pi path | Uses | Effort |
| --- | --- | --- |
| Retained Cursor CLI, Composer 2.5 (Pi fallback; top-level routing prefers native `cursor` ACP) | Code, research, bulk, mechanical when its inner tools are suitable (and fallback when native `cursor` is unavailable) | Provider-managed |
| Z.ai Coding Plan, GLM 5.3 Flash | Direct Pi research, bulk, mechanical | High for substantive work; low for mechanical |
| Anthropic API (Claude Max monthly credits, `anthropic`) | Direct Pi `api-only` (first), judgment (Opus 5.5), code (Sonnet 5.5), bulk (Haiku 5.5); no frontier | High for api-only/judgment/code; low for bulk |

B2. These are conservative fitness priors plus the recorded basic service
checks, not a comparative runtime benchmark. Cursor describes Composer 2.5's
improvements to sustained work and instruction following in its
[release report](https://cursor.com/blog/composer-2-5). Z.ai documents that Flash
receives three times GLM 5.3's Coding Plan quota and supports higher reasoning
effort in its [model documentation](https://docs.z.ai/guides/vlm/glm-5.3-flash).
[Artificial Analysis's measured comparison](https://artificialanalysis.ai/models/comparisons/glm-5-3-flash-vs-minimax-m3)
supports keeping Flash in the shortlist rather than replacing it with Minimax
merely because the latter also passed a smoke. None of these sources tests this
exact Pi/Paseo integration, and public token prices are not subscription costs.

B3. Frontier keeps the stronger, separately metered vendor routes
and existing gates (no `frontier` row on Pi pools). No judgment qualification is inferred for Cursor or Z.ai;
`anthropic` (`agent = "pi"`, accepted 2026-12-19) carries `judgment_tier = true` (Opus 5.5 at high, rank 2,
drawing the Claude Max monthly API credit grant reported by `aiuse` as `omp`/`claude`).
Go awaits account scoping. Antigravity is off Pi (operator 2026-11-21): it routes only through Paseo's native `antigravity` provider, `accepted = false`, no `antigravity/*` model in any Pi pool ([pi-services.md](pi-services.md)). Pi Grok (`xai-oauth/*`) is likewise excluded from routing (`PI_EXCLUDED_NAMESPACES`, 2026-12-21): xAI subscription work goes to Paseo's native `grok` ACP provider, and `pi-grok` is queued for retirement. Cursor (`cursor`, `cursor-auto`) prefers Paseo's native `cursor` ACP provider in `route_agent.py` and falls back to `pi/cursor/*` with a dispatch warning only when native `cursor` is unavailable (the retained Pi bridge stays accepted for fallback and existing `ade/auto` sessions until retired). OpenAI API (`openai/*`, pay-as-you-go with exhausted monthly credits as of 2026-12-19, unaccepted) and Anthropic API
billing blocks remain separate from
Codex and Claude subscriptions. SIPB is parked. Disabled/reserved pools and
archived TUIs are never automatic fallbacks. Hermes's chain is unchanged.

B4. **Per-pool and per-role operator acceptance (2026-11-09; per-role grants 2026-11-30, #1102).** Automatic routing (`ade/auto`,
`bin/pi-default`, `bin/route_agent.py route`/`plan`) refuses any Pi `[[service]]` whose row in
`config/pi-pool-acceptance.toml` is missing or has `accepted = false`, **unless** the caller passes `--role ROLE` (or `ade-self-session` reads `ade.role`) and `ROLE` is listed in that pool's `accepted_for_roles` array. Note: `pi-extensions/dynamic-defaults/index.mjs` (`ade/auto`) currently invokes `bin/pi-default` without `--role`, so `ade/auto` stays fail-closed (no per-role grants) until `--role` wiring is added; `bin/route_agent.py --role`, `bin/pi-default --role`, and `bin/ade-self-session` (`--role` / `ade.role`) honor per-role grants and constraints today. Manual
model pins are unchanged. The operator flips `accepted = true` (or grants a specific role in `accepted_for_roles`) per pool only
after continuation, quota freshness, identity and failure-handling acceptance
for that pool. `config/pi-pool-acceptance.toml` also supports `[roles.<role>]` with `allowed_pools = [...]` and `open_weights_only = true` (enforced against `route_agent.OPEN_WEIGHTS_POOLS`; a role named in `accepted_for_roles` without a `[roles.<role>]` row fails closed): when `--role <role>` is supplied (or `ade.role` matches during `ade-self-session` quota-scarce rerouting), automatic routing is restricted strictly to `allowed_pools` (for example, `techno-euphora-lead` is scoped to `["go", "clinepass"]` and never auto-reroutes to closed weights without an explicit operator `--provider` / `--allow-scarce-pool` override). Under the 2026-11-30 operator ruling (`/steps 2/4`), pools listed in an active role's `allowed_pools` that carry a `judgment` profile in `config/ade.toml` (`go` r38, `clinepass` r40) may also serve `kind == "judgment"` for that role without granting global `judgment_tier` or opening `frontier`. `bin/ade-pi-pools check` exits 0 when every routing Pi service is globally
accepted, and exits 2 with the blocking names otherwise; `ls` lists checklist
rows and any per-role grants (`(roles: ...)`). Cursor and Z.ai are globally accepted as of the
2026-11-08 live path (D3–D5), and Anthropic API (`anthropic`, Claude Max monthly API credits) is globally
accepted as of 2026-12-19 (operator ruling, [pi-services.md](pi-services.md)); `go` and `clinepass` stay `accepted = false` globally (`accepted_for_roles = ["techno-euphora-lead"]` only). **`bin/route_agent.py route`, `plan` and `adjust` apply the same gate since 2026-11-22**: an unaccepted Pi service is no candidate there either, and an unreadable acceptance file leaves every Pi service unaccepted (fail closed; [model-routing.md](model-routing.md) B8b).

B4a. **Doctor advisory (2026-11-10).** `ade-install doctor` / `just install-doctor`
observes the same acceptance file: it `warn`s naming every still-UNACCEPTED
pool and exits 0 for that check (advisory, not a hard fail). Accepted Cursor
and Z.ai stay quiet in the warn detail. Doctor never writes `accepted=true`;
only the operator edits the file. See `docs/install-catalog.md`.

## C. Failure and recovery

C1. Unknown, stale, incomplete or approval-required quota cannot qualify a
measured-only Pi profile. A missing physical model also excludes its route.
An explicit model pin remains explicit; this is automatic routing policy,
not a restriction on the operator's manual model selection.

C2. A confirmed quota or billing failure for the task's actual physical route
is observed from the persisted physical assistant error at the next request
boundary, even when Pi does not retry it. That request first latches the pool
off, then may select another qualified pool. A branch receipt prevents an old
error from re-latching a pool after explicit operator recovery. Generic transport failures, a bare 429, or quota
words in prompts/tool output do not justify spending a different pool.

For dispatched workers pinned to a physical Pi model, ADE joins launch receipts
to terminal `error` snapshots and checks the daemon's `lastError` field for a
provider HTTP status, error type, and explicit cap wording. The model maps to
the existing routing service. The no-report watcher and the scheduled Progress
scan share this check. A receipt records successful handling once per launch
so a processed failure stays consumed after an operator clears its latch.

C3. `bin/pi-default --block-service zai --reason quota` records a manual latch
without inference and attempts to publish it to the fleet. Its JSON
`fleet_published` field reports the outcome. `--list-local-blocks` returns the
host's latch map as JSON without probing quota or contacting the fleet. `bin/pi-default --latch-from-agent <agent-id> [--dry-run]`
uses the daemon's raw inspect snapshot and prints one JSON result. It exits 0
for a classified result or no cap, 2 for invalid usage, and 3 when the agent,
its error, or its routing service cannot be read or identified. Dry runs report
a confirmed cap without touching the latch. The state is locked and replaced atomically with mode 0600
at `~/.local/state/ade/pi-defaults/blocks.json`. Records contain the pool key,
failure class, timestamp and an expiry for daemon-error evidence. The reset
time stated by the provider wins, clamped to 31 days after the observation.
Without a stated reset, the expiry is the
snapshot's `updatedAt` plus `[routing.pi_last_error].latch_ttl_seconds`
(default one hour). A current error inspected by the dispatch detector or
`--latch-from-agent` uses inspection time if the daemon omitted `updatedAt`.
Idle snapshots and sweep replays need a timestamp. An expired observation
returns `expired_cap` without renewing the latch. Manual
blocks and legacy records without an expiry remain active until cleared.
Both ordinary routing and ADE Auto honor active latches.
An unreadable state file holds Pi routes. Within a readable map, a malformed
row for a recognized key holds only that key. Unknown keys are counted
separately. Reblocking an active latch keeps its original record. A new cap replaces an expired record.

An account-bound session latches its exact namespace, such as
`opencode-go-t-e` or `clinepass-dclark-us`. The unqualified
`opencode-go/*` namespace lacks an account binding and produces an unknown
result. `clinepass/*` is the configured primary namespace.

C4. `bin/pi-default --clear-block zai` removes only that latch after the operator
has established recovery. It writes that pool's `cleared` cutoff as a
timezone-aware timestamp. A snapshot with `updatedAt` can relatch the pool
only when that timestamp is later than the cutoff, however old the cutoff is.
A timestamp-less inspection cannot relatch the pool while the cutoff is not
older than `[routing.pi_last_error].latch_ttl_seconds` (default one hour).
Once the cutoff is older than that TTL, a timestamp-less inspection may
relatch. The cutoff record stays until a latch write finds it older than the
longer of that TTL and 31 days, the maximum horizon of a stated reset. When
`latch_ttl_seconds` is not an integer from 1 to 86400, age does not remove
cutoffs and does not release a timestamp-less inspection. A missing cutoff
does not block. A non-string, unparseable, or timezone-naive cutoff makes
latch state invalid: `read_block_state` raises, the file is not rewritten,
and the observation is not latched. A fleet clear also needs the
[coordination state CAS](quota-recovery.md). Other pools and unrelated state
are retained.

## D. Rollout and rollback

D1. Load `pi-extensions/dynamic-defaults/index.mjs` by Pi's normal extension
settings, then make `ade/auto` the new-session default through the public
settings API. Existing sessions and physical selections stay in place; do not
restart paid work. Validate native catalog discovery, two-request choice
retention, an explicit new task and persisted resume before claiming live use.

D2. To roll back, restore the previous new-session default and remove only this
extension path from the current extension list. Keep later settings, physical
credentials, session history, failure latches and other extensions. The
recorded previous default for this rollout is Z.ai GLM 5.3 Flash, low.

D3. 2026-11-08 pre-install validation: a real installed-SDK canary retained
Cursor Composer 2.5 across two requests, selected Z.ai Flash low at an explicit
mechanical task with `--native-tools`, and retained that choice after reopening
the persisted session. This validates the extension through Pi's public SDK;
it does not claim the global default is installed or a Paseo resume is tested.

D4. 2026-11-08 activation: the reference checkout was fast-forwarded to merged
[PR 315](https://github.com/djbclark/djbclark-ade/pull/315), preserving its unrelated
Graft edits byte-for-byte under the operator's explicit approval. The public
settings API registered the extension and made `ade/auto` the new-session
default while preserving unrelated settings. Fresh normal Pi RPC startup
reported `ade/auto`; one ordinary CLI request without an explicit model selected
Cursor Composer 2.5 and completed successfully. This establishes the normal
startup path in addition to D3's SDK checks. Existing sessions were not restarted;
no native Paseo resume validation or additional pool qualification is claimed.

D5. 2026-11-08 native Paseo validation: a new Pi agent selected `ade/auto`,
completed a bounded file task through Cursor Composer 2.5, and ended idle.
Reloading its underlying Pi process retained the same agent, native session
file and virtual selection. A follow-up returned the test nonce from the
conversation; the saved task epoch, physical Cursor route and recorded effort
remained unchanged, with no Pi-native tool calls recorded in that continuation.
This establishes one native reload/resume path. Cursor owns its inner tool loop,
so this observation is not an independent audit of those tools or an acceptance
result for other providers. No additional pool or automatic route was enabled.

## E. Former TUIs reached through Pi (provider mapping, 2026-11-30)

Under the 2026-11-08 Pi-only third-party TUI ruling, everything except `claude`, `codex`, `antigravity` (Paseo's native `antigravity` provider), and `hermes` is reached through `pi`. Run `pi --list-models` for the live catalog.

> **Read-only invocation trap (`--no-extensions`):** Several providers (`clinepass`, `clinepass-t-e`, `ade/auto`, `xai-oauth`, `cursor`, `opencode-go-*`) are registered by **Pi extensions**. Passing `--no-extensions` removes those providers and makes Pi answer `Unknown provider "clinepass"`, which looks like a missing credential. For read-only/headless one-shot calls use `--print --no-tools --no-session --no-mcp --no-skills` — **never** `--no-extensions` when targeting an extension-registered provider.

| Former TUI / vendor | Under Pi as (`provider/model`) | Extensions required? | Billing | Notes |
| --- | --- | --- | --- | --- |
| `grok` (xAI) | Native Paseo `grok` ACP provider (NOT Pi `xai-oauth/*`, e.g. legacy `xai-oauth/grok-4.7`) | N/A (native ACP; `xai-oauth` excluded) | Subscription (SuperGrok / X Premium+) | `pi/xai-oauth/*` (`pi-grok`) is excluded from routing (`PI_EXCLUDED_NAMESPACES`, 2026-12-21) and queued for retirement; xAI subscription work uses Paseo's native `grok` ACP provider (`grok agent stdio`). |
| OpenCode Go | `opencode-go/deepseek-v4.1-flash`, `opencode-go-djbclark/...`, `opencode-go-dclark/...`, `opencode-go-t-e/...` | Yes (account-scoped extensions) | Subscription (Go Plus monthly pool per account) | `-djbclark` / `-dclark` / `-t-e` target the respective OpenCode Go accounts; auto-routable only for `ade.role=techno-euphora-lead` (`[pools.go] accepted_for_roles`), off for all other roles unless explicitly requested. |
| Cursor | Native Paseo `cursor` ACP (`cursor/composer-2.5`, `cursor/default`); Pi fallback `cursor/composer-2.5` / `cursor/auto` | Fallback only (`cursor` CLI bridge extension) | Subscription (Cursor `third_party` / `auto` pools) | Top-level routing prefers native `cursor` ACP when available (2026-12-21) and falls back to `pi/cursor/*` with a dispatch warning when unavailable; retained in Pi (`accepted = true`) for fallback and `ade/auto` until retired (`--native-tools` excludes it). |
| Cline / ClinePass | `clinepass/cline-pass/deepseek-v4.1-flash`, `clinepass-t-e/cline-pass/deepseek-v4.1-flash-1017`, `.../glm-5.3` | **Yes** (`--no-extensions` removes `clinepass`!) | Subscription (ClinePass bundle) | `clinepass` vs `clinepass-t-e` target the primary vs `techno-euphora` accounts; auto-routable only for `ade.role=techno-euphora-lead` (`[pools.clinepass] accepted_for_roles`), off for all other roles unless explicitly requested. |
| Z.ai | `zai/glm-5.3-flash` (also `glm-5.2`, `glm-5-turbo`) | Built-in / standard Pi | Subscription (Z.ai Coding Plan) | Globally accepted for `ade/auto` (`mechanical`, `bulk`, `research`; no `code` since 2026-11-21). |
| Anthropic API | `anthropic/claude-opus-5-5`, `anthropic/claude-sonnet-5-5`, `anthropic/claude-haiku-5-5` | Built-in / standard Pi | Expiring grant (Claude Max monthly API credits, `aiuse` `omp`/`claude`) | Globally accepted 2026-12-19 (`api-only`, `judgment`, `code`, `bulk`; no `frontier`); replaces retired `omp` row. |
| OpenAI API | `openai/gpt-6-luna`, `openai/gpt-6.3-astra`, etc. | Built-in / standard Pi | **Metered PAYG API** (`openai:openai_api` credits exhausted as of 2026-12-19) | Not accepted for automatic routing; manual only pending operator billing decision ([pi-services.md](pi-services.md)). |
| Gemini / Antigravity | Native Paseo `antigravity` provider (NOT Pi `antigravity/*`); `google/gemini-*` under Pi | Built-in | Native `antigravity`: Google AI Pro/Ultra subscription; Pi `google/*`: **metered API** | Operator ruling 2026-11-21: keep `antigravity` on Paseo's native `antigravity` provider (off Pi; `PI_EXCLUDED_NAMESPACES`). Standalone `agy` CLI retired 2026-11-06. |
| DeepSeek | `deepseek/deepseek-flash`, `deepseek/deepseek-v4-pro` | Built-in | **Metered API** | Prefer `opencode-go-*` or `clinepass-*` subscriptions for DeepSeek Flash rather than direct metered `deepseek/*`. |
| Venice / rfab | `venice/*`, `rfab` (`bin/ade-mcp-rfab` / Pi) | Extension / MCP | **Metered / operator-gated** | Operator-gated (`[dispatch].operator_gated`, `accepted = false`): manual only when explicitly asked. |
| `omp` / `opencode` / `crush` | Retired 2026-11-08 (no live TUI) | N/A | N/A | Never a fallback; route through Pi or native vendor clients (`claude`, `codex`, `antigravity`, `hermes`). |
