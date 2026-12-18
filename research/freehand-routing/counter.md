# Counter-Evidence Pass

### [E0001] Freehand is better, cheaper, and faster across frontier models than first-party harnesses and Pi

Verdict: limited

Both sides:

- Supporting [E0001]: "Across five domains and three frontier model families, Freehand is better, cheaper, and faster at the same time. It outscores the first-party harness of every model (Codex, Claude Code, and Gemini CLI) in all 11 settings, by 5.1 points on average at 49% lower cost, and runs fastest on average: in a controlled side-by-side rerun, each of the other harnesses takes 17–62% longer."
- Limiting [E0009]: "Across all three lower-tier models from distinct families, first-party harnesses clearly help: Codex leads Freehand by 5.7 pp on GPT-6 Sol (34.9% vs. 29.2%), Claude Code leads by 6.7 pp on Claude Sonnet 5.5 (41.6% vs. 34.9%), and DeepSeek Harness leads by 5.1 pp on DeepSeek V4.1 Flash (28.9% vs. 23.8%)."
- Contradicting on runtime [E0014]: "GPT-6-astra Codex† +5.7 [−2.9, +14.3] ... 0.59 [0.35, 1.08] 0.083 / <0.001 +23.5 (<0.001)" (Freehand took 58.9 min vs Codex 35.3 min on Terminal-Bench Science despite lower cost).

Scope: The aggregate `+5.1` pp score and `-49%` (`49.2%` preprint; `45%` README) mean cost advantage holds across the `11` tested frontier first-party settings (`GPT-6-astra`, `Claude Opus 5.5`, `Gemini 4 Carbon` on `Gemini CLI`), whereas overall normalized first-party runtime is non-significant (`-1.2` min, `p = 0.380`) and the `17–62%` speed headline reflects equal-weight per-setting macro averages on a `44`-task non-long-tail lockstep subset (excluding setup/grading; slower than a comparator in `6/10` cells) [E0001][E0015][E0049][E0051][E0062]. Below the frontier capability threshold (`Sonnet 5.5`, `GPT-6 Sol`, `DeepSeek V4.1 Flash`), Freehand reverses (`-5.1` to `-6.7` pp) [E0009], and `GPT-6-astra` runs `+23.5` min slower wall-clock turns on TB-Science (`p < 0.001`) [E0014].

### [E0007] Gemini 4 Carbon beats Gemini CLI in Freehand (+7.6 pp, -36% cost), suggesting Gemini frontier routing should move to Freehand

Verdict: contested

Both sides:

- Supporting [E0007]: "Gemini 4 Carbon Gemini CLI 49.5 13.72 108.1 Freehand (Ours) 57.1 8.76 107.9"
- Contradicting/Limiting [E0023]: "| 4 | [Gemini 4 Carbon](...)(high) | [Antigravity CLI](...) | **64.5%** ± 3.2% | Oct 28, 2026 | ... | 8 | [Gemini 4 Neon](...)(xhigh) | [Antigravity CLI](...) | **61.2%** ± 2.8% |"
- Limiting [E0038]: "A4a. **Antigravity is never routed through Pi (operator 2026-11-21).** ... Every Antigravity route (the `antigravity-neon` and `antigravity-carbon` pools, `ui-automation` r2 included) dispatches `--provider antigravity/<id>` on Paseo's native provider."

Scope: `arXiv:2612.02442` compared Freehand (`57.1%`) against `Gemini CLI` (`49.5%`), NOT against `Antigravity CLI`, which achieves `64.5%` on `Gemini 4 Carbon` (`high`) and `61.2%` on `Gemini 4 Neon` (`xhigh`) on Terminal-Bench. Furthermore, Freehand's Google authentication (`gcloud` Vertex ADC / API keys) cannot draw from Google AI Ultra 20x (`google:gemini`) [E0048].

### [E0017] Freehand can replace Claude Code on Claude Opus 5.5 and Mythos 5.2 / Fable 5.2 for higher accuracy and 30%-72% lower cost

Verdict: limited

Both sides:

- Supporting [E0002]: "beat[s] GUI-equipped first-party and open-source stacks on OSWorld 2.1 on both Astra (76.2%, $3.96, 12.0 min) and Opus (80.1%, $2.09, 15.5 min) at roughly one-quarter the first-party cost"
- Limiting [E0017]: "Claude subscriptions cannot be used; Claude models need an API key."
- Limiting [E0029]: "require(config.get(\"auth\") != \"none\" or config[\"provider\"] != providers.ANTHROPIC, \"Anthropic Messages currently requires an API key; use an API-key connection.\")"
- Limiting [E0037]: "takes `frontier` slices on **Mythos 5.2** (`claude-mythos-5-2`) instead of Fable 5.2 ... That gmail login also has Cyber Verification on Opus 5.5 and Sonnet 5.5"

Scope: Freehand improves on observed `Claude Opus 5.5` benchmark configurations under post-run list-price accounting (`61.9%` vs `54.9%` TB4, `66.5%` vs `62.2%` ALE, `80.1%` vs `74.9%` OSWorld 2.1) [E0002][E0007][E0060], and configures auth eligibility only for Anthropic API keys or Vertex AI Claude [E0017][E0029]. Those configured auth paths establish API eligibility rather than an active ADE credit balance or provider-specific Anthropic/Vertex advantage, and Freehand's rejection of Claude consumer subscriptions rules out replacing ADE's `claude` service [E0017][E0037][E0043].

### [E0023] [E0030] Newer near-frontier and open-weights models (`GPT-6.2 Sol`, `Kimi K3.1 Pro`) can safely replace `Codex` and `Pi` via Freehand

Verdict: contested

Both sides:

- Supporting [E0023]: "| 7 | [GPT-6.2 Sol](...)(max) | [Codex](...) | **61.5%** ± 2.8% | ... | 11 | [Kimi K3.1 Pro](...)(max) | [Claude Code](...) | **59.7%** ± 4.2% |"
- Contradicting/Limiting [E0011]: "Freehand − Codex (GPT-6 Sol) −5.7 [−13.0, +1.3] ... 0.057 ... 0.40 [0.29, 0.57] <0.001"
- Contradicting/Limiting [E0022]: "Terminal-Bench 4 ... Kimi K3 ... PI 0.1111 openJiuwen 0.2857"
- Limiting [E0033]: "const OPENCODE_SESSION_HEADER = \"x-opencode-session\"; ... Adds OpenCode's required per-conversation routing header before API dispatch."
- Limiting [E0040]: "1. **Cache-write surcharges apply only to Kimi and Qwen:** `kimi-k3.1-pro` (`$2.00` 5m / `$4.00` 1h CW) ... pay cache writes"

Scope: Neither `GPT-6.2 Sol` (`61.5%`) nor `Kimi K3.1 Pro` (`59.7%`, below `GPT-6 Astra`'s `60.3%`) has published Freehand benchmark runs. Extrapolating from `tbench.ai` is an inference requiring a local canary, and Pi-pool comparisons separate cleanly by backend: OpenCode Go faces a verified Freehand `x-opencode-session` wire mismatch (`withOpenCodeSessionHeader` wraps Go's four APIs when `sessionId` exists and no header is present vs Freehand's `openrouter.ai`-only header) [E0031][E0033], whereas ClinePass carries modeled cache-write sensitivity on `kimi-k3.1-pro` (`$2.00` 5m / `$4.00` 1h CW per 1M fresh tokens in [E0040], though Go Plus availability and modeled pricing argue against claiming general unavailability).

### [E0016] Freehand can serve as an unconditional drop-in replacement across all ADE task kinds

Verdict: refuted

Both sides:

- Supporting [E0034]: "// Freehand runs bash directly without per-command approval prompts."
- Refuting [E0016]: "Alpha. **Freehand has no sandbox:** the model's commands run with your permissions and nothing asks first. Use a container or VM for code you do not trust"
- Refuting [E0018]: "Freehand is a local tool that acts with your permissions. It has no sandbox and no approval prompt ... without a sandbox, a steered model can do anything a command can."

Scope: Freehand cannot safely replace sandboxed/restricted harnesses for untrusted external-PR prompt-injection review (`ade.kind=external-review`) without container/VM isolation.

## Post-Review Counter-Evidence Additions

Added after the adversarial review (`review.md`) cross-checked the draft against `sources/S001.txt`–`S012.txt`:

- **Paseo `POST /api/trust` folder-trust bypass [E0034][E0047][E0052][E0053][E0073]:** Paseo's local `freehand-provider` plugin worktree responds to HTTP `409` `needs_trust` by posting `POST /api/trust` (`trusted: true`), disabling Freehand's folder-trust boundary that otherwise prevents hostile repo `AGENTS.md`/`CLAUDE.md` and project skills from prompt-injecting an unsandboxed `bash` agent.
- **Non-transitivity of `tbench.ai` (Terminal-Bench 2.0) to Freehand `TB4` [E0009][E0023]:** `Claude Sonnet 5.5` ranks `#5` on `tbench.ai` (`63.9% ± 3.0%`), higher than `GPT-6.2 Astra` (`62.1%`), `GPT-6.2 Sol` (`61.5%`), and `GPT-6 Astra` (`60.3%`), yet lost `-6.7` pp under Freehand on `TB4` (`34.9%` vs `41.6%`, `p = 0.023`) [E0011]. Therefore, high `tbench.ai` scores do not predict Freehand readiness without live Freehand trials.
- **Preprint vs README cost divergence & Holm underpowering [E0002][E0049][E0050][E0051]:** Microsoft's `README.md` reports `45%` mean cost reduction across the 11 settings (vs `49%` in `arXiv:2612.02442`) with higher Freehand cell costs (e.g., `$3.34` TB4 Astra, `$8.54` TB-Science Astra, `$4.51` OSWorld Astra). In `arXiv:2612.02442`, small binary benchmarks (`TB4` `N = 63`, `TB-Science` `N = 70`) leave individual coding score gains underpowered after Holm correction, aggregate normalized runtime vs first-party harnesses (`-1.2` min, `p = 0.380`) is non-significant, and the `GPT-6` DiD reversal (`+8.3` pp, `pperm = 0.053`, `pt = 0.044`) sits on the `5%` boundary.
- **`S005` `Pi` vs `S001` `Pi` divergence on `TB4` [E0007][E0022]:** Independent evaluation by Li et al. (`arXiv:2610.00917`) measured `GPT-6 Astra` under `Pi` at `0.6032` vs `Codex` `0.5556` on `TB4` (`63` tasks), whereas `arXiv:2612.02442` reported `Pi` at `51.1%` vs Freehand `57.1%`. On weaker models (`Kimi K3`), `Pi` failures traced specifically to unbounded shell hangs, non-resumption on output caps, and provider stream errors rather than prompt minimalism alone.
- **ChatGPT SIWC quota & `MiniMax M4` factual constraints [E0030][E0039][E0054][E0055][E0056][E0057][E0058]:** ChatGPT SIWC (`chatgpt.tokens.use.direct`) can surface app-scoped limits (`"Freehand's share of it"`) and omits `max_output_tokens`. Meanwhile, `MiniMax M4` is marked `Open weights: No (false)`, excluded from ClinePass (`15-model catalog`), absent from `config/ade.toml` and Freehand `PRICING`, and stripped of `_chat_effort` parameters outside `api.minimax.io`/`cn`/`minimaxi.com` and OpenRouter.

## Not searched

- `https://artificialanalysis.ai/evaluations/coding-agent-index`: failed fetch on all `bin/ade-web` rungs (`exit_code=5`), so post-2026-11-19 Artificial Analysis Intelligence/Coding Agent Index deltas (including `GPT-6.2 Sol`'s AA score) could not be re-verified directly from AA HTML and stay marked as unconfirmed external leads / excluded from evidence.
- Non-English sources and private/paywalled internal Microsoft benchmarks beyond `arXiv:2612.02442` and `microsoft/FreeHand`.
- Direct live A/B canary runs of `freehand` inside Paseo (`freehand` is absent from the saved `paseo provider ls --json` daemon inventory [E0047], while plugin implementation sits on the local `feat/freehand-provider-plugin` worktree branch [E0034][E0073]).
