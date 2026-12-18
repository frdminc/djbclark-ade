# Fallback-chain snapshot

Verified 2026-12-09 across all live sources in SKILL.md section F2 (`~/.hermes/config.yaml`, `~/.hermes/cron/jobs.json`, `~/.litellm/config.yaml`, launchd `ai-model-switch`/`litellm`, and `skills/model-routing/scripts/chains-check.py`; prior full sweep 2026-10-17; section b retains its 2026-10-10 session-pin count snapshot). Re-read the live sources before using this file. If they differ, update this file in the same turn.

No hop has a separate version field. The model id is the version. Effort and thinking are listed only where a config or source field sets them. The only global effort knob is `agent.reasoning_effort: medium`.

## a. Hermes interactive failure chain

Source: `~/.hermes/config.yaml`. An unpinned session walks this when the primary fails. No per-hop effort or thinking field on the fallback entry itself; per-model effort is pinned in `agent.reasoning_overrides`.

| Hop | Vendor | Model | Effort | Thinking |
|---|---|---|---|---|
| a1. Primary | xai-oauth | `grok-4.7` | medium (global) | not set |
| a2. Fallback 1 | cline2 | `cline-pass/glm-5.3-flash` | medium (`reasoning_overrides`) | not set |
| a3. Fallback 2 | claude-api | `claude-sonnet-5-5` | medium (`reasoning_overrides`) | adaptive (`output_config.effort`) |

a4. Re-checked 2026-12-08 against `~/.hermes/config.yaml`: fallback 1 moved from `litellm-local` / `gemini-free-lite` to `cline2` `deepseek-v4-flash` on 2026-10-23, then to live-verified `cline2` / `cline-pass/glm-5.3-flash` on 2026-12-07 (operator `/steps`, replacing officially deprecated `deepseek-v4-flash`; note `api.cline.bot` returns HTTP 500/404 for `cline2-pass/glm-5.3-flash` and HTTP 200 OK for `cline-pass/glm-5.3-flash` on the `cline2` key). On 2026-12-08, fallback 2 replaced the redundant `xai-oauth` / `grok-4.7` cycle with `claude-api` / `claude-sonnet-5-5` (direct `https://api.anthropic.com` via `sudo-secretspec get ANTHROPIC_API_KEY`, billed to metered Anthropic Console API credits — distinct from Claude subscription windows — clearing the Hermes cycle violation in `chains-check.py`), alongside `prompt_caching.cache_ttl: auto` and session-scoped `/dev-opus`, `/dev-sonnet`, `/dev-frontier`, `/dev-off` `quick_commands` aliases.

## b. This class of session pins

A `/model` pin changes the primary. It is not the cron/`delegate_task` rule that drops `fallback_providers`. Counts are from `~/.hermes/state.db` `sessions.model_override` on 2026-10-10 and will drift.

| Case | Count | Vendor | Model | Effort | Thinking |
|---|---|---|---|---|---|
| b1. Desktop chat that produced this snapshot | 1 | xai-oauth | `grok-4.7` | medium (global) | not set |
| b2. Gateway sessions | 82 | xai-oauth | `grok-4.6` | not set | not set |
| b3. Gateway sessions | 1 | xai-oauth | `grok-4.7` | not set | not set |
| b4. Gateway sessions | 1 | cline2 | `cline2-pass/deepseek-v4-flash` | not set | not set |
| b5. Gateway sessions with no override | 11 | follow a1–a3 | | | |

b6. No Hermes profiles exist (`~/.hermes/profiles` absent), so there is no second profile chain.

## c. Cron

Fleet default, used only by unpinned agent jobs: vendor `xai-oauth`, model `grok-4.7`. No per-job effort is stored. A job with its own provider or model is pinned and does not walk `fallback_providers`. Same-provider credential-pool rotation still applies. Source: `cron/scheduler.py` in the Hermes checkout.

| Job | State | Chain |
|---|---|---|
| c1. Shizuku forks utilities add-ons Newsletter (`05b37741cbb9`) | enabled, unpinned | `xai-oauth` / `grok-4.7`, then a2–a3 |
| c2. memory-curator-decision-reminder (`403aa97a79e3`) | enabled, unpinned | same as c1 (unpinned 2026-12-08 from stale `sipb-llms` / `qwen3.6:35b-a3b-q4_K_M` after HTTP 400 `Model not found` failures) |
| c3. Memory architecture research status watchdog (`99ad3d7baac7`) | disabled (`completed`), unpinned | would have walked c1's chain |
| c4. Memory architecture v2 and Link spike status (`17af0eeb3949`) | disabled (`completed`), unpinned | would have walked c1's chain |

The other 31 cron jobs are `no_agent` scripts (they do not call a model; 0 store a model id per `chains-check.py`), plus 2 empty stub entries (`a8a064848597`, `011cbe513d21`) with null fields (37 entries total; the earlier Gmail summary and daily Memory curator agent jobs are no longer present in `jobs.json`). On 2026-10-10 the 18 `no_agent` jobs that stored an unused `xai-oauth` / `grok-4.6` pin were cleared with `hermes cron edit --unpin`. The keys remain and the values are null. A null is not a pin.

## d. Side routes that are not the main chain

d1. Compression is pinned to `cline2` / `cline-pass/glm-5.3-flash`, timeout 300, `reasoning_effort: medium` (updated 2026-12-08 from deprecated `cline2-pass/deepseek-v4-flash`; `providers.cline2.default_model` was updated to `cline-pass/glm-5.3-flash` in the same commit). There is no `auxiliary.compression.fallback_chain`. A stall skips the model and uses the deterministic summary. `auxiliary.background_review` is also configured (`enabled: true`, `max_input_tokens: 250000`).

d2. MoA is enabled in `~/.hermes/config.yaml` (`moa.enabled: true`, `moa.default_preset: default`, `moa.presets.default.enabled: true`), while interactive `model.provider` stays `xai-oauth` (not `moa`). Preset `default` uses `cline2` / `cline-pass/glm-5.3-flash` with `reasoning_effort: medium` for both `reference_models` and `aggregator` (updated 2026-12-08 from deprecated `cline2-pass/deepseek-v4-flash`; earlier dead `opencode-go` / `kimi-k3` and entitlement-rejected `openai-codex` / `gpt-5.5` presets were removed). Do not point this aggregator at `grok` or `copilot`; those are reserve pools.

d3. There is no `delegation` block. An unpinned `delegate_task` child inherits the parent's chain. A child given its own provider or model does not. Source: `scoped_fallback_chain`.

## e. LiteLLM proxy

Live under launchd `com.djbclark.litellm`. Re-verified 2026-12-09 against `~/.litellm/config.yaml`. The earlier rows in this section listed gemini self-loops and `grok-4.6` hops. Those hops are not in the live file. Do not put them back without reading the file again.

Alias to model. Vendor is the model prefix or the API host. No secrets. No live alias sets `reasoning_effort` (`go-glm-flash` was removed on 2026-10-17). `grok-4.20-0309-non-reasoning` is non-thinking by the model id.

| Alias | Vendor | Model |
|---|---|---|
| clinepass-deepseek | clinepass | `deepseek-v4-flash` |
| clinepass-minimax-m3 | clinepass | `minimax-m3` |
| clinepass-kimi-k3 | clinepass | `kimi-k3` |
| grok-sub | xai-oauth, via the local proxy | `grok-4.20-0309-non-reasoning` |
| gemini-free | gemini | `gemini-3.7-flash` |
| gemini-free-lite | gemini | `gemini-3.1-flash-lite` |

`watchdogd-mock` is defined and is not in any chain. `gemini-free` and `gemini-free-lite` have no fallback entry.

Each listed alias except those two falls back to the other real aliases, never to itself. The graph is still cyclic, because those lists point at each other. Consecutive hops often share a vendor. `scripts/chains-check.py` exits non-zero on that. Those chains were not changed in the safe pass.

## f. Other agents

f1. (Retired from djbclark-ade 2026-10-31: `bin/herdr-ai` is removed and `scripts/chains-check.py` no longer reads it. As of 2026-10-10 it fell back only for its default model, `gemini-free-lite` → `gemini-free` → `gemini-free-lite`, a cycle.)

f2. `acp-run` has one transport fallback, not a model chain (gone: `tools/acp-run` was deleted 2026-11-14). A Claude ACP handshake failure retries as `claude -p`, keeping the requested model, or `sonnet` if none was requested. `--no-fallback` disables it. Every other agent has no CLI fallback. After the shim delete, Pi/`paseo run` transports do not inherit this ACP handshake retry.

## g. Looked at, not a live chain

g1. `ai-model-switch.py` is not a live chain. Its plist is `com.djbclark.ai-model-switch.plist.disabled` and launchd does not have it loaded. As of 2026-10-10 the script refuses to write `model` or `fallback_providers` even if the plist is loaded again. It can still print the pick it would have made.

g2. `route_agent.py` scores which agent to dispatch. It is not a failure chain, and it is not currently rewriting `fallback_providers`.

## h. Checker

`python3 ~/src/djbclark-ade/skills/model-routing/scripts/chains-check.py` prints the live layers and exits non-zero on a cycle, a same-vendor pair, a missing MoA preset while MoA is on, a `no_agent` job that still stores a model id, or `ai-model-switch` being able to write the chain.

On 2026-12-09, it exits 1 solely on the 5 pre-existing LiteLLM proxy violations (4 same-vendor pairs and 1 cycle; the earlier Hermes cycle was cleared on 2026-12-08 and the `herdr-ai` cycle was retired with `bin/herdr-ai` on 2026-10-31). Hermes interactive (`a1`–`a3`), cron pins (`0` `no_agent` jobs with a model id), MoA (`default_preset: default`, `exists=True`), and the second writer (`ai-model-switch` unloaded, `write_config` refuses) are all clean.
