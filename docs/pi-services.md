# Pi service compatibility

Snapshot: 2026-11-08. Pi is the general-purpose third-party TUI; vendor
clients remain where their monthly plans require them. Hermes is unchanged.
Codex subscription access and OpenAI API credits are separate pools.

## Cursor through its vendor CLI

Install our tracked fork `git:github.com/frdminc/pi-cursor-provider` using `pi install`
(enrolled in `config/forks.toml` and `config/fork-picks.toml`, deployed on `mac`, `bigmac`,
and `vps-hub` at `ec0888c`). Compared to upstream `npm:@netandreus/pi-cursor-provider@0.1.4`,
the fork carries:

- Pi 1.x transcript system prompt replay ([PR #11](https://github.com/netandreus/pi-cursor-provider/pull/11)),
- stdin prompt transport to avoid Linux `spawn E2BIG` ([issue #8](https://github.com/netandreus/pi-cursor-provider/issues/8)), and
- hardened native thinking/tool cards with a hidden `cursor_tool` passthrough so Cursor tool
  calls do not leak inline `⏳ [Shell]` markers into assistant text (based on
  [PR #10](https://github.com/netandreus/pi-cursor-provider/pull/10) /
  [issue #9](https://github.com/netandreus/pi-cursor-provider/issues/9)).

Fork `master` intentionally leaves upstream `package-lock.json` (pinned to Pi `0.54.0`)
and `biome.json` (Biome `2.0.0` schema) untouched for conflict-free upstream rebases for now
(so `npm test` passes on macOS and Linux while stock `npm run typecheck`/`lint` fail locally
against pinned configs); updating both configs cleanly is tracked as a future fork cleanup at
the appropriate point.

The extension uses Cursor's own CLI login and executes its tool loop inside
that child CLI. Pi tool hooks do not observe that inner tool loop. This is
functional integration, not an additional security boundary.

Set `CURSOR_AGENT_PATH` in the Pi runtime environment to the absolute path of
`bin/pi-cursor-agent`. The launcher adds Cursor's documented `--force` only
for print-mode requests, retaining explicit denials, model selection,
workspace, and cached CLI authentication. Catalog/login commands are unchanged.
Do not inject `CURSOR_API_KEY` into this bridge or put `CURSOR_API_KEY` in
Paseo's `agents.providers.pi.env`: upstream `pi-cursor-provider` forwards it
via `--api-key` in command arguments (exposing the key in process listings) and
`cursor-agent` persists an `apiKey` record into `~/.config/cursor/auth.json`
that causes `cursor-agent acp` to wipe `auth.json` to `{"signedOut": true}`.
As a defense-in-depth guard (2026-12-20, scanned against `cursor-agent`
`2026.12.15-99da7c2`), `bin/pi-cursor-agent` strips the root/agent credential
value flags (`--api-key`, `--api-key-file`, `--auth-token`,
`--auth-token-file`, `--token-command`, `--local-agent-api-key`,
`--identity-token-file`, `--session-token-file`, in both `--flag <val>` and
`--flag=<val>` forms, before `--`) from forwarded argv and removes
Cursor/Grok-Build credential environment variables case-insensitively by
explicit floor and suffix class (`CURSOR_*` and `GROK_BUILD_*` ending in
`_API_KEY*`, `_SERVICE_ACCOUNT_KEY*`, `_TOKEN*`, `_TOKEN_COMMAND`, `_SECRET*`,
`_PASSWORD*`, `_CREDENTIAL*` — covering `credential-env.js`,
`CURSOR_TOKEN_COMMAND`, `CURSOR_REFRESH_TOKEN`, and local/worker credential
inputs while preserving non-credential settings like `CURSOR_CONFIG_DIR`,
`CURSOR_API_ENDPOINT`, and `CURSOR_CLI_DPOP_KEY`) from the child environment
before exec, printing one stderr warning naming only the stripped flag/variable
names (never values). Setting `tokenCommand` inside `cli-config.json` in the
Cursor config dir (`$CURSOR_CONFIG_DIR`, else `$XDG_CONFIG_HOME/cursor`, else
`~/.cursor/cli-config.json` — distinct from `auth.json` at
`$XDG_CONFIG_HOME/cursor/auth.json` / `~/.config/cursor/auth.json`) causes the
same `apiKey` overwrite hazard and is outside the wrapper's reach;
`bin/pi-cursor-agent` checks that exact path and emits a value-free stderr
warning if `tokenCommand` is present. When a resolved versioned `cursor-agent`
bundle moves past `SCANNED_CURSOR_AGENT_VERSION`, the wrapper prints a one-line
stderr notice, and `tests/test_pi_cursor_agent.py` runs `scan_bundle_credentials`
against the locally installed bundle (skipping cleanly when none is installed
on CI) to catch newly added credential inputs mechanically. Out-of-scope inputs
that do not write `auth.json` or belong to unrelated subcommands (`bedrock` AWS
keys, `automations --key`, `ANTHROPIC_AUTH_TOKEN`, `GROK_BOT_*`, `-H`/`--header`,
and `--endpoint`/`CURSOR_API_ENDPOINT`) pass through unchanged. This guard
stops the stripped credentials from reaching `cursor-agent` or overwriting
`~/.config/cursor/auth.json` and narrows argv exposure to the wrapper's startup
window; the real fix is to keep `CURSOR_API_KEY` out of
`agents.providers.pi.env` and remove `--api-key` forwarding in
`frdminc/pi-cursor-provider`. Use the retained OAuth CLI login
(`NO_OPEN_BROWSER=1 agent login` on headless Linux). Normal `cursor-agent` must
be on PATH; no binary or version path is pinned (`PI_CURSOR_AGENT_BIN` is a
test-only override that fails closed with exit 127 when invalid, not an
operator interface).

## Grok subscription through Pi and the vendor ACP client

2026-11-08: both paths completed a bounded request with actual file read/write
operations. Pi used `xai-oauth/grok-4.7-build-fast`; the official Grok Build ACP
client used `grok-4.7-build-fast`. Pi's `pi-grok` OAuth extension explicitly
uses Grok's subscription gateway, `cli-chat-proxy.grok.com`, rather than the
xAI API-key endpoint. The operator restored Grok Build as a manual vendor-plan
path on 2026-11-08 to use the remaining allowance of the cancelled SuperGrok
subscription. Its [official announcement](https://x.ai/news/grok-build-cli)
documents subscription access and ACP support. The `grok` entry remains in
`never_route` ([routing policy](model-routing.md), B10); restoring access does
not renew the cancelled plan or authorize automatic dispatch. The two clients
consume the same subscription pool;
they are not two allowances. An API key or separate API credits are a different
pool. Successful requests do not measure the exact debit or qualify every model.

The Pi SDK streamer-discovery repair was
[upstream PR 13](https://github.com/stnly/pi-grok/pull/13), merged 2026-11-08 and
released in pi-grok 0.13.1 (`dd01214`). On 2026-11-10 the Mac returned to the
normal source `git:github.com/stnly/pi-grok` through Pi's package manager
(`pi remove` of the temporary fork branch, then `pi update`), keeping the existing
`xai-oauth` OAuth credential and session history. Only one copy of the extension
is installed; the temporary fork has been archived and is no longer referenced.
After the switch, `pi --list-models grok` lists the `xai-oauth` Grok models, and a
non-interactive `pi -p --model xai-oauth/grok-4.7` request authenticated and
reached xAI, which answered 402 "Grok Build usage balance exhausted"; that is a
subscription balance state, not a login or extension failure.

## Antigravity through Pi

2026-11-08 (historical — Pi Antigravity was turned off on 2026-11-21, below):
`pi-antigravity` was installed normally, Google OAuth completed, and
`antigravity/gemini-3.8-flash` completed a bounded native Pi read/write task.
The provider used its own normal Google sign-in rather than converting the
Google subscription into Gemini API-key credits, so the Pi client could not be
counted as a second Google AI Pro allowance. At the time, its use shared
subscription capacity with Paseo's then-active `antigravity-argon` frontier
fallback (retired 2026-11-30; current native Antigravity routing uses only
`antigravity-neon` and `antigravity-carbon`), meaning manual Pi work could
consume shared Gemini headroom, and that 2026-11-08 check did not verify
whether Flash and Argon had separate windows, continuation/resume reliability,
comparative coding quality, every model's entitlement, or a measured
subscription debit.

The installed package reports a TypeBox dependency warning under Pi 1.5.
The issue is tracked upstream in
[issue 116](https://github.com/Rahularya01/pi-antigravity/issues/116) and
[issue 119](https://github.com/Rahularya01/pi-antigravity/issues/119).
The provider loaded and the task succeeded despite the warning; it was neither
suppressed nor fixed by editing the installed package. Keep optional search and
image resources disabled unless separately chosen.

2026-11-21 (operator): Antigravity is off Pi. "I think we need to keep the antigravity paseo provider/agy, Pi only seems to work with agy API pre-paid money or something. For now we should remove antigravity from pi and route to the native antigravity adapter in paseo." `[pools.antigravity] accepted = false` in `config/pi-pool-acceptance.toml`, `route_agent.provider_models("pi")` drops every `antigravity/*` id (`PI_EXCLUDED_NAMESPACES`), `bin/pi_defaults.py` skips one, and no Pi `[[service]]` names one; as of 2026-11-30, all Antigravity routing is the `antigravity-neon` and `antigravity-carbon` services on Paseo's native `antigravity` provider (`docs/model-routing.md` B7, B7a; `antigravity-argon` retired 2026-11-30). The paragraph below is the 2026-11-19 evidence, kept as history.

Grok remains a manual service path. Antigravity was accepted for automatic routing
since 2026-11-19 (`config/pi-pool-acceptance.toml`), on this evidence: a fresh
`aiuse sample --force` antigravity reading (Gemini 5-hour 4.8 %, weekly 3.4 %), model
identity confirmed in both `pi --list-models` and `paseo provider models pi`
(`antigravity/gemini-4-neon`, 1M context / 262K output, tools and reasoning enabled),
and clean failure handling — a Neon turn that the backend refused ended with one
specific `Antigravity API error … Resource has been exhausted`, not a hang or a
silent success. Continuation on Neon specifically is **not** re-verified: Neon was
out of quota at review time, so the older 2026-11-08 bounded native task remains the
continuation evidence. Re-check continuation after a Neon quota reset. Grok keeps
the stricter gate: named-pool freshness, identity, failure handling and continuation
acceptance must precede any routing-policy change there. `bin/ade-pi-pools check`
and `bin/pi-default` refuse automatic routing to an unaccepted pool
([dynamic defaults](pi-defaults.md) B4).

## Question cards

Pi has no question tool of its own. Every Pi host carries
`npm:@juicesharp/rpiv-ask-user-question` (tool `ask_user_question`, which Paseo
shows as a question card). The required package list lives in
[`config/pi-packages.toml`](../config/pi-packages.toml). The daily
`20-pi-extensions` updater installs packages missing from `~/.pi/agent/settings.json`. To turn it off on one host, keep
the entry and filter its extensions to `[]`. A running Pi session picks it up
only after a restart or `/reload`. Dispatched workers still send questions to
their lead.

## SIPB's 32k context

Install `pi-extensions/service-context/index.mjs` as a Pi extension through
Pi's configured extension paths. For provider ID `sipb` only, its
`before_agent_start` handler omits the optional skill catalog from the
structured prompt. AGENTS/context files, custom and appended instructions,
MCP sections, and the active tool selection remain intact. Skill files remain
available through file tools; only their large automatic catalog is omitted.
This changes prompt size, not filesystem, process, or network authority.

Declare the actual model context as 32768 and a bounded output allowance.
Use the existing authenticated SIPB proxy if its protocol adaptations are
needed. Never inflate the advertised window to bypass a context error.
Pi's compaction check precedes this hook; the hook is not a replacement for
compaction or a guarantee that an arbitrary task will fit. Launch a fresh
session when first selecting this profile and validate actual request usage.
Serialize SIPB inference on its shared GPU; a model catalog is not inference
acceptance. No proxy service or credential is installed by this module.

## Evidence and remaining limits

The migration investigation established native Pi tool/report completion for
Go, Z.ai, and DeepSeek, and Google tool calls followed by a later completed
response. Google free-tier multi-step runs need pacing. OpenAI API spending
and Anthropic API balance were independently blocked in 2026-11-08; their vendor monthly
pools are separate. Zen free rejected its free quota. OpenRouter's tested
shared free models did not establish a reliable task loop. ClinePass automatic
spending remains reserved for Hermes/Hindsight (manual Pi exception below).
These observations are dated acceptance results, not universal entitlement
or billing guarantees. Runtime profiles require their own smoke checks.

## Anthropic API and OpenAI API acceptance check (2026-12-19)

**Anthropic API (`anthropic`, globally accepted 2026-12-19):** Operator ruling
(2026-12-19) accepted Pi's built-in `anthropic` provider for automatic routing
(`config/pi-pool-acceptance.toml` `[pools.anthropic] accepted = true`) and
replaced the retired `omp` `[[service]]` row with `[[service]] name = "anthropic"`
(`agent = "pi"`, `ready_probe = "pi"`, `measured_only = true`,
`pool = ["omp", "claude"]`, `grant_days = 30`). Live acceptance evidence:

- **Identity / billing:** Pi's `anthropic` provider resolves `ANTHROPIC_API_KEY`
  through `sudo-secretspec`. Two turns on
  `pi/anthropic/claude-sonnet-5-5` debited the Claude Max monthly API credit
  grant reported by `aiuse` as `omp` (`pool_id = "anthropic:claude_api"`,
  `pool_family = "claude"`, `window_id = "claude-cloud-credits"`): `spent_usd`
  moved `$1.22 -> $1.37` and `balance_usd` moved `$198.78 -> $198.63`
  (`headroom_percent` `99.39 -> 99.315`).
- **Continuation:** A 2-turn Paseo session launched via
  `paseo run --provider pi/anthropic/claude-sonnet-5-5 --thinking low` recalled
  a turn-1 nonce verbatim on a `paseo send` follow-up and archived cleanly.
- **Quota freshness & isolation:** `aiuse --available --live --json` refreshed
  the grant in 7.5 s (`fresh: true`). Declaring `pool = ["omp", "claude"]` maps
  `aiuse`'s `omp/claude` row to `anthropic` while keeping familyless
  `paseo usage ls` `omp:opencode-go.*` reports isolated so they cannot poison
  the Anthropic credit balance.
- **Failure handling:** An invalid model ID (`claude-nonexistent-acceptance-probe`)
  exited 1 with Anthropic's HTTP 404 `not_found_error` and no silent fallback;
  `pi-extensions/dynamic-defaults/index.mjs` latches confirmed billing/quota
  failures (`credit balance is too low`, `insufficient_quota`) via
  `bin/pi-default --block-service`, and `route_agent.py` fails closed on missing
  or stale quota or acceptance state.
- **Scope:** Ranked for `api-only` (1), `judgment` (2, Opus 5.5 high), `code`
  (13, Sonnet 5.5 high), and `bulk` (35, Haiku 5.5 low); no `frontier` row
  (Fable/Mythos stays on the gated frontier routes in `docs/gates.md`).

**OpenAI API (`openai/*`, NOT accepted 2026-12-19):** Pi's `openai` provider
bills pay-as-you-go/prepaid OpenAI API credit; `aiuse` lists `openai:openai_api`
monthly credits as exhausted (`0.0%`, renewing `2027-01-16`) and the `pi` row
(`billing_kind: payg_api`) as unavailable with no verified balance meter
(`usable_now: false`, `balance_usd: null`), so `openai/*` stays unaccepted
until `aiuse` records a verified balance. A minimal
`pi --provider openai --model gpt-6-luna --thinking off` call returned `OK`
(exit 0), confirming live pay-as-you-go billing, while deprecated
`openai/gpt-5-nano` failed cleanly with HTTP 404 `model_not_found` (exit 1).
OpenAI therefore remains out of automatic routing and `[pools.openai]` is not
accepted; Codex subscription work stays on Paseo's native `codex` provider
(`openai:codex`).

## Venice.ai and Reality Fabricator manual access (2026-11-25)

Both providers require an explicit operator request for the task. Per the
2026-12-07 operator ruling (`342df0b0` incident), **never use Venice.ai
(`pi/venice*/*` or `venice*`) without specific operator approval for Venice**
(a generic `"override gates"` reply never authorizes Venice). **Exception:**
Dann agents (real host/OS-uid `dann`, a real git checkout of `techno-euphora`,
or a persisted/enrolled Dann role `ade.role`/`ade.coord.role`) may call Venice
without operator approval. `bin/ade_venice_guard.py` enforces this gate in
`bin/ade-worker-run`, `bin/ade-paseo-guard` (`libexec/agent-bin/paseo`),
`bin/ade_self_session.py`, and `bin/paseo-set-model`; set `ADE_ALLOW_VENICE=1`
only after the operator explicitly approves Venice for that single launch
(unconditionally stripped before real `paseo` / child helpers and blocked in
`--env`/`-e`).

Per the 2026-11-25 operator ruling, `/Users/djbclark/src/djbclark-ade/pi-extensions/venice/index.mjs`
is registered in `~/.pi/agent/settings.json` (matching `clinepass`) so Paseo
exposes `pi/venice/...` for explicit manual selection while `venice` stays
`operator_gated`, `never_route`, and `accepted = false` in
`config/pi-pool-acceptance.toml`. Reality Fabricator (`rfab`) stays CLI-only
via `-e` and is left out of `~/.pi/agent/settings.json`:

```sh
# Venice (registered in ~/.pi/agent/settings.json for Pi and Paseo; -e optional)
pi --provider venice --model openai-gpt-62-sol

# Reality Fabricator (CLI-only via -e; not registered in ~/.pi/agent/settings.json)
pi -e ~/src/djbclark-ade/pi-extensions/rfab/index.mjs --provider rfab --model openai:gpt-6.2-sol
```

A new Pi session without `-e` unloads `rfab`. Pi resolves
`VENICE_API_KEY` or `RFAB_API_KEY` through `sudo-secretspec` for the request.
Any quota or payment refusal comes from the provider. Venice reported
`canConsume: false` in the operator's 2026-11-25 balance check.

On extension load or `/reload`, `pi-extensions/venice/index.mjs` dynamically
loads Venice's online text catalog from `https://api.venice.ai/api/v1/models`
(public, unauthenticated; no `sudo-secretspec` call during discovery) with a
15-minute fresh cache at `~/.pi/agent/cache/venice-models.json` (or
`$PI_CODING_AGENT_DIR/cache/venice-models.json` with `~` expansion; assumes a
user-owned cache directory) and a 3-second fetch timeout (2026-11-25). Fallback
order is fresh cache, live fetch, stale cache up to 7 days old, then the
bundled `pi-extensions/venice/models.json` shortlist. `PI_OFFLINE=1`
(`pi --offline`) and `PI_VENICE_DISABLE_DISCOVERY=1` skip network discovery on
startup. Picker `refreshModels` is intentionally omitted so opening `/model`
never triggers `apiKey` broker resolution. Pricing reflects base USD per
million tokens; Venice can charge a higher rate for extended context. RFab
publishes relative billing multipliers and tool capabilities.
Its Pi rows use a conservative 65,536-token window, 16,384-token output ceiling,
text input, and zero cost fields as placeholders. The API also caps input at
400,000 characters. Actual charges follow provider usage and the RFab rate
multiplier. RFab returns buffered chat completions, so Pi receives text and
tool calls together when the response completes.

ADE lists both pools in its policy and always excludes them from automatic
routing, including `ade/auto`. See the [media API reference](rfab-api.md)
for RFab art and MCP usage.

## ClinePass emergency manual access (2026-11-15)

The operator authorized manual Pi selection of the primary ClinePass account.
`pi-extensions/clinepass/index.mjs` registers provider `clinepass`, using Pi's
built-in OpenAI Chat Completions streamer against `https://api.cline.bot/api/v1`.
It resolves `CLINE_API_KEY` through `sudo-secretspec` at request time. No key is
stored in settings or source. The operator subsequently authorized the second
account: provider `clinepass-t-e` resolves only `CLINE_PASS_KEY_2_TE`, and the
third account (`2026-12-01`, `#1159`) adds provider `clinepass-dclark-us`
resolving only `CLINE_API_KEY_DCLARKUS` (all mapped to the `clinepass` pool by
`route_agent.py`'s `clinepass-*` prefix check). Select
`clinepass-t-e/cline-pass/deepseek-v4.1-flash` or
`clinepass-dclark-us/cline-pass/deepseek-v4.1-flash` for those accounts. All three provider
identities persist in session history. For automatic ADE routing, the router
chooses the measured account with the most headroom that clears the applicable
floors. It uses the explicit provider mapping in
`[routing.account_providers.clinepass]` and bars the pool when it cannot bind
an account. The generic `clinepass` provider requires a measured `primary`
row. Pi Auto also requires the bound model in its available catalog.
The t-e account also passed native read/write tools and a saved-session
continuation using DeepSeek V4.1 Flash.
Missing credentials, authentication failures and exhausted balance are visible
Pi errors, without switching to another provider.

The 15 text/tool model definitions in `pi-extensions/clinepass/models.json` are
from [Cline's generated subscription catalog](https://github.com/cline/cline/blob/main/sdk/packages/llms/src/catalog/catalog.generated.ts),
checked 2026-11-15 against its [ClinePass guide](https://docs.cline.bot/getting-started/clinepass).
They retain the literal `cline-pass/` wire namespace and published context/output
limits. Input is conservatively text-only; image support is not qualified here.
Zero cost metadata denotes subscription billing, not unlimited quota or measured
debit. General `/models` discovery includes pay-as-you-go models and is not used
as subscription entitlement evidence. Catalog membership does not establish
account-level availability of every model; the live check used DeepSeek only.

Add this extension's absolute `index.mjs` path to Pi's user extension list using
its public `SettingsManager` (`getExtensionPaths`, `setExtensionPaths`, `flush`),
preserving all other settings. Explicit CLI selection is
`pi --provider clinepass --model cline-pass/deepseek-v4.1-flash`;
Paseo's provider/model identifier is `pi/clinepass/cline-pass/deepseek-v4.1-flash`.
Existing interactive Pi sessions need `/reload` to discover the new extension.
No running agents are restarted. This does not change the new-session default.

ClinePass stays in `never_route` and out of ADE Auto (`route`/`plan` enforce both: `never_route` for the curated row since 2026-11-22, with the techno-euphora repo scope of [model-routing.md](model-routing.md) B8a as the one exception, and the `accepted = false` row of the Pi pool acceptance). The previous reservation
for Hermes/Hindsight continues to apply to automatic spending; this manual
exception spends the same subscription allowance. Rollback removes only this
extension path from the current extension list, retaining all later settings,
credentials and session history.

Live evidence: the primary key completed a streamed DeepSeek V4.1 Flash request;
a native Pi session executed `read` and `write` tools. The first response omitted
the source's trailing newline; a follow-up after reopening the saved session
corrected it byte-for-byte and recalled the earlier nonce. No other model is live-qualified.

## Optional SIPB request-shape diagnostics

Set `ADE_PI_REQUEST_METADATA_DIR` in the Pi process environment to an owned
private directory to record one atomic, mode 0600 JSON file per SIPB request.
The hook observes the final provider payload and does not change it. It saves
only model ID, stream flag, serialized byte count, per-role serialized content lengths,
tool names, max-token fields, backend context and reasoning effort. It saves
no prompt text, tool arguments, headers or credentials. Other providers and
sessions with the variable unset write nothing. A diagnostic write failure
prints a fixed warning and leaves the request intact. These measurements do
not prove how the remote server applies a requested context window.

Snapshot: 2026-11-08. SIPB responses and primitive tool execution worked, but
bounded task completion under the full ADE instructions did not pass on the
tested Qwen and Gemma profiles. Requesting a 32k backend context did not
establish a task-level repair. Keep this route out of automatic work routing.
An experimental post-tool task reminder was rejected after it repeated
completed work and review found stale-request behavior; it is not shipped.

## Three named OpenCode Go accounts (2026-11-15)

`pi-extensions/go-accounts/index.mjs` exposes three account-specific provider identities:

| Pi provider | Managed credential name |
| --- | --- |
| `opencode-go-djbclark` | `OPENCODE_GO_API_KEY_DJBCLARK` |
| `opencode-go-dclark` | `OPENCODE_GO_API_KEY_DCLARKUS` |
| `opencode-go-t-e` | `OPENCODE_GO_API_KEY_TECHNOEUPHORA` |

Select an account with Pi's model selector, for example
`pi --provider opencode-go-djbclark --model deepseek-v4.1-flash`.
Paseo uses `pi/opencode-go-djbclark/deepseek-v4.1-flash` (substitute the
other named account). Account identity is part of the saved model selection;
concurrent sessions can use different accounts without changing global auth.
For automatic ADE routing, `[routing.account_providers.go]` binds the
`opencode-go` aiuse account rows to these providers using the same headroom
and catalog rules as ClinePass. Existing
unqualified `opencode-go` credentials/defaults and the retired OpenCode service
remain unchanged.

The extension reuses the installed Pi native Go provider: model metadata,
Go-specific session headers and all native streaming APIs are retained.
It resolves the host's public provider export through its package manifest
because Pi's source-extension loader aliases SDK roots but not subpath imports.
No second SDK copy, hard-coded version path or copied model catalog is used.
Each account resolves only its named key through `sudo-secretspec` at request
time; catalog enumeration does not read keys. Broker failures produce a fixed
account-labelled error rather than forwarding stderr or choosing ambient auth.

Add the extension's absolute path using Pi's public SettingsManager, preserving
the rest of the extension list and defaults. Existing sessions can `/reload`;
refresh Paseo's native provider snapshot for its selector. Rollback removes only
this extension path; retain credentials and session history.

`~/.local/bin/oc-go-key` resolves to the one-offs tool that changes the retired
OpenCode service's active Console credential. It is not a Pi account switcher.
[PR 481](https://github.com/djbclark/djbclark-ade/pull/481) archived that teaching.

Alternatives checked: [pi-account-switcher](https://pi.dev/packages/pi-account-switcher)
changes active runtime/global credential state;
[pi-multiprovider](https://github.com/monotykamary/pi-multiprovider) offers
session pinning and automatic cross-account failover. Neither is installed here:
this operator request enables explicit account access, preserving account boundaries
and existing managed-key ownership. Pi's own provider supports Go already, so
[pi-opencode-go-provider](https://github.com/monotykamary/pi-opencode-go-provider)
is not needed for transport. The [official Go guide](https://opencode.ai/docs/console/go/)
documents the current inference endpoints and subscription/Extra Usage distinction.

Live DeepSeek V4.1 Flash checks: djbclark and t-e authenticated and executed native
read/write tools, then retained their named identity after reopening saved
sessions and recalled the earlier nonce. dclark authenticated but returned a five-hour Go usage limit;
no Extra Usage setting was changed. The old and current usage GET paths returned
HTTP 403 from this machine, so no fresh numeric balance is claimed. Model
listing is not proof every listed model is entitled or currently usable.

## Durable extension installation paths (2026-11-16)

Install ADE extensions from the durable `~/src/djbclark-ade/pi-extensions/`
checkout, never from a task worktree. Pi settings retain absolute paths after
worktree removal, and Pi can silently omit those extensions. This removes their
providers from fresh Pi processes even while Paseo still shows cached models.
Use the public SettingsManager to replace only the stale entries; preserve
other settings, account identities and saved conversations. Reload existing Pi
sessions and refresh Paseo's provider snapshot after repairing paths.

Full `bin/ade-install doctor` checks explicit absolute and `~/` extension paths
in `~/.pi/agent/settings.json`. Missing targets or invalid settings fail doctor;
it never edits settings, loads extensions or reads credentials. Relative paths,
package sources, globs and enable/disable patterns remain Pi's responsibility.
This check detects missing targets, not provider health or quota exhaustion.

Settings, Paseo's model catalog and an already-running Pi registry are separate.
A catalog refresh does not reload extensions inside an existing Pi process.
For a stuck Paseo tab, first verify that it has no active turn or pending
permissions, then use the SDK's `refreshAgent(agentId)` to reopen that saved
session. This retains its agent/native-session identity and transcript; do not
send a probe prompt into the unfinished task or create a replacement tab.
Reapply the intended model and effort and verify the resulting snapshot.
`/reload` applies to interactive Pi; built-in TUI commands are not executed by
Pi's RPC `prompt` command.

`paseo provider diagnostic pi --json` refreshes the global model catalog.
Workspace catalogs are separate: refresh only the affected workspace with
`refreshProvidersSnapshot({cwd, providers: ['pi']})`, then compare its entries
with a fresh Pi catalog. Recurring catalog staleness is tracked upstream in
[getpaseo/paseo PR 7733](https://github.com/getpaseo/paseo/pull/7733).

## `pi-goal` continuation pacing defaults & upgrade guard (2026-12-01, #1157)

Upstream `pi-goal` originally scheduled active-goal continuations on a microtask
with no delay or idle ceiling, causing idle Pi seats to re-read full session
context every few seconds. The fleet cost-driver fix
([Michaelliv/pi-goal#19](https://github.com/Michaelliv/pi-goal/pull/19), fork
`djbclark/pi-goal` branch `pace-continuations`, enrolled in `config/forks.toml`
and `config/fork-picks.toml` as `pi-goal-pace-continuations`) adds pacing and
idle backoff:

- **`PI_GOAL_MIN_INTERVAL_MS=30000`** — 30 s floor between continuations (`0` disables pacing).
- **`PI_GOAL_MAX_INTERVAL_MS=1800000`** — 30 min cap on exponential idle backoff (doubles per no-tool turn; resets on tool use).
- **`PI_GOAL_MAX_IDLE_CONTINUATIONS=5`** — self-pause after 5 consecutive idle continuations instead of spinning forever.

`bin/ade-worker-run` injects these three defaults via `--env` on every `pi`
launch unless the caller passes an explicit `--env`/`-e` override, and
`libexec/ade-updates.d/20-pi-extensions` skips `npm:pi-goal` (protected via
`config/forks.toml`) while verifying that `continuation-pacing.ts` remains
present and imported by `index.ts` so upgrades never silently remove pacing.
