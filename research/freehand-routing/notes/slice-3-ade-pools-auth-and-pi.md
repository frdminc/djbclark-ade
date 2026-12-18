# Slice 3 Notes: ADE Pools, Freehand Auth/Transport, and Pi Replacement Fit

## Takeaway

`freehand-ai` `0.1.5` natively preserves subscription parity ONLY for `OpenAI / ChatGPT` (`openai:codex` via Sign in with ChatGPT + `session_id` cache affinity + WebSocket steering), while requiring API keys or Vertex ADC for Anthropic/Google and lacking both `x-opencode-session` (`go`) and rolling chat cache breakpoints (`clinepass`) [E0017][E0025][E0026][E0028][E0029][E0031][E0033]. Meanwhile, Paseo's `freehand-provider` plugin is implemented on a feature branch but not yet live in `paseo provider ls --json` [E0034][E0047].

## Cited findings

- Relevance scores: `S007` (`freehand-ai` source): 10/10; `S010` (`djbclark-ade` policy/docs): 10/10; `S008` (`pi-ai`): 9/10; `S009` (`paseo` plugin): 9/10; `S003`/`S004`/`S011`: 9/10.
- **ChatGPT / Codex (`openai:codex`):** `freehand/runtime/auth.py` implements Sign in with ChatGPT (`chatgpt.tokens.use.direct`) hitting `api.openai.com/v1/responses` on the ChatGPT plan, matching `config/ade.toml` (`pool = ["codex", "default"]`, `gpt-6.2-astra` verified on subscription while OpenAI API credits = $0) [E0025][E0036]. `Responses.send()` passes `prompt_cache_key` + `session_id` (98% prefix caching vs 0/4 without) and WebSocket `response.steer` for `gpt-6+` [E0026].
- **Claude (`claude` vs `omp`/API):** `docs/usage.md` and `connections.py` explicitly state Claude subscriptions cannot be used and Anthropic Messages requires an API key (or Vertex AI ADC) [E0017][E0029][E0048]. Freehand's `Anthropic` class uses up to 4 rolling `cache_control` breakpoints and supports `claude-opus-5-5`, `claude-fable-5-2`, and `claude-mythos` [E0028], fitting API-credit (`omp` successor) or gateway routes [E0019][E0037].
- **Antigravity (`google:gemini`):** `antigravity-neon` and `antigravity-carbon` run on Google AI Ultra 20x through Paseo's native `antigravity` provider (512K context; Pi Antigravity disabled) [E0038][E0046]. Freehand Google auth is restricted to Vertex AI (`gcloud`) or `GEMINI_API_KEY` (`googledeveloper` prepaid), not Google AI Ultra OAuth [E0029][E0048].
- **Open-weights & Pi pools (`go`, `clinepass`, `venice`, `zai`, `cursor`):**
  - Freehand's `Chat` provider supports `kimi-k3*` and `minimax-m4` `reasoning_effort` and `reasoning_content` [E0030] and has zero MCP/edit schema overhead [E0032][E0044].
  - However, `@earendil-works/pi-ai` injects `x-opencode-session` across all 4 OpenCode Go wire protocols [E0033], whereas Freehand `Chat.send()` sends `x-session-id` ONLY for `openrouter.ai` [E0031].
  - On `clinepass`, `kimi-k3.1-pro` incurs `$2.00` (5m) / `$4.00` (1h) cache-write surcharges (`13.43x–17.6x` Flash burn) [E0039][E0040], while Freehand `Chat` lacks `Anthropic`-style rolling `cache_control` breakpoints (`_chat_mark_anthropic_cache` targets `anthropic/` on `openrouter.ai` only).
  - `go` and `clinepass` stay repo-scoped to `techno-euphora` (`>=40%` headroom, `techno-euphora-lead` open-weights only), `venice` is operator-gated (`ADE_ALLOW_VENICE=1`, Dann exempt), and `cursor`/`cursor-auto`/`cursor-grok` (`grok-*`) rely on Cursor's subscription CLI [E0041][E0045].
- **Security & Paseo integration:** Freehand runs `bash` unsandboxed (`full-access` mode only) with user permissions (`pre_bash` hooks supported, containers advised for untrusted code) [E0016][E0018][E0034], and the Paseo `freehand-provider` plugin is still on branch `feat/freehand-provider-plugin` rather than live in `paseo provider ls --json` [E0034][E0047].

## Inferences

- Switching `codex` (`gpt-6.2-astra` and canary `gpt-6.2-sol`) to Freehand is the only subscription-pool-preserving cutover from a first-party vendor harness that keeps full billing isolation (`openai:codex`).
- Replacing `Pi` with Freehand is immediately transport-compatible for `venice` (`minimax-m4`, `kimi-k3.1-pro`) and future Anthropic API-credit (`omp`) or Vertex/Googledeveloper API routes, whereas `go` needs `x-opencode-session` header support and `clinepass` needs cache-write validation.

## Gaps

- Live runtime check of `freehand login` / ChatGPT quota accounting (`freehand check`) on `gpt-6.2-astra` and `gpt-6.2-sol` in this Paseo environment was not executed (read-only research; `feat/freehand-provider-plugin` not merged into running Paseo daemon).

## Search Log

- `https://raw.githubusercontent.com/microsoft/FreeHand/main/docs/usage.md` (`ade-web`, `jina`, 2026-12-10, 4,591 words)
- `https://raw.githubusercontent.com/microsoft/FreeHand/main/docs/security.md` (`ade-web`, `jina`, 2026-12-10, 671 words)
- `https://raw.githubusercontent.com/microsoft/FreeHand/main/docs/gateway.md` (`ade-web`, `jina`, 2026-12-10, 208 words)
- Local source snapshots `S007` (`freehand-ai` `0.1.5`), `S008` (`pi-ai`), `S009` (`paseo-freehand-acp-wt`), `S010` (`djbclark-ade`)
