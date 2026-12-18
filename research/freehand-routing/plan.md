# Research Plan: Routing Frontier and Near-Frontier Models via Microsoft Freehand

## Intake & Disambiguation

- **Question:** Which frontier and near-frontier models on this machine should be routed through Microsoft Freehand (`microsoft/FreeHand`, `freehand-ai`, disambiguated from the voice-to-text/typo "microsoft freelance" using local install `~/.local/bin/freehand` and Paseo branch `feat/freehand-provider-plugin`) instead of their vendor harness (`Codex`, `Claude Code`, `Antigravity`, `Cursor`) or `Pi`, preserving equal or higher intelligence while improving token/cost efficiency?
- **Deliverable:** Evidence-grounded decision report (`freehand-routing-research-report.md` -> `report.md`) with verified `evidence.jsonl`, `counter.md`, slice notes, and independent cross-family refute-mode review (`review.md`), without mutating live `config/ade.toml`.
- **Audience & Stakes:** Operator (`djbclark`) and `djbclark-ade` routing maintainers; medium-high operational stakes (controls subscription burn, prompt caching, and benchmark accuracy across paid plans and `techno-euphora` substrates).
- **Freshness need:** Current as of **2026-12-10** (`freehand-ai` `0.1.5`, `arXiv:2612.02442`, live `tbench.ai`, `djbclark-ade` `HEAD` `29c5ecfca`, live `aiuse`/`paseo` telemetry).
- **Tier:** `standard` (3 research slices + counter-evidence pass + independent cross-family draft review).

## High-Quality Source Criteria

1. **Primary empirical harness benchmarks:** `arXiv:2612.02442` (Microsoft Research Freehand paper, 5 domains, 191 evaluation rounds + 30 lower-tier rounds + 440 controlled lockstep trials), `arXiv:2610.00917` (NTU cross-harness 66-configuration study, 6,204 trajectories), and live `https://www.tbench.ai/leaderboard`.
2. **Primary runtime & protocol code:** Installed `freehand-ai` `0.1.5` source + `microsoft/FreeHand` docs (`README.md`, `usage.md`, `security.md`, `gateway.md`, `benchmarks.md`), `@earendil-works/pi-ai` OpenCode Go transport, and Paseo `feat/freehand-provider-plugin`.
3. **Authoritative local policy & billing state:** `djbclark-ade` `config/ade.toml`, `docs/model-routing.md`, `docs/model-rankings.md`, `docs/open-weights-routing.md`, `config/pi-pool-acceptance.toml`, and `route_agent.py policy --md` / `paseo provider ls --json`.

## Falsifiable Hypotheses

- **H1 (Capability-Crossover Hypothesis):** Freehand matches or improves task intelligence only for frontier and strong upper near-frontier models (roughly >= ~55–60% Terminal-Bench 4 capability, such as `GPT-6.2 Astra`, `Claude Opus 5.5`, `Gemini 4 Carbon/Neon`, and potentially `GPT-6.2 Sol` / `Kimi K3.1 Pro`), while reducing token/cost overhead by cutting static prefix (`~0.35K` vs `~1.2K–15.1K`), eliminating polling/reminder turns, and enabling self-managed context.
  - *What refutes H1:* Controlled comparisons showing a frontier model loses accuracy in Freehand, fails to save tokens/cost, or a mid/lower-tier model (`Sonnet 5.5`, `GPT-6.0 Sol`, `DeepSeek V4.1 Flash`) gains accuracy or matches vendor accuracy in Freehand.
- **H2 (Subscription-Pool & Harness-Parity Hypothesis):** On this machine, switching a model to Freehand captures real subscription savings ONLY when Freehand natively authenticates against that vendor's subscription pool (`Sign in with ChatGPT` for `openai:codex`) AND outperforms the machine's actual configured harness (not merely a weaker proxy harness like `Gemini CLI` when the machine uses `Antigravity`).
  - *What refutes H2:* Evidence that Freehand supports Claude Pro/Max or Google AI Ultra OAuth directly, or that `Gemini CLI` numbers reflect `Antigravity CLI` performance on Terminal-Bench.
- **H3 (Pi-Replacement Hypothesis):** For open-weights and third-party API/gateway models (`Kimi K3.1 Pro`, `MiniMax M4`, `GLM-5.4`/`5.3`, `Claude/OpenAI` API credits), Freehand can replace `Pi` on clean OpenAI/Anthropic-compatible endpoints ONLY where model capability exceeds the crutch-to-cage floor AND Freehand sends required provider session headers and preserves prompt-cache economics.
  - *What refutes H3:* Evidence that Freehand lacks required subscription headers (`x-opencode-session`) or cache breakpoints on OpenAI-Chat endpoints, or that `Pi` retains an accuracy advantage for target open-weights models.

## Search Preflight (Step P) & Role-to-Model Map

- **Lead preflight:** `PROBE-OK https://www.rfc-editor.org/rfc/rfc9110.txt | Request for Comments: 9110 — HTTP Semantics` (via `bin/ade-web fetch`, provider `jina`, `exit_code: 0`; Firecrawl returned `HTTP 502` so Jina fallback active per user instruction).
- **Role-to-model map:**
  - **Lead, Slice Execution, Counter-Evidence & Writer:** Current orchestrator session (`antigravity/gemini-pro-orchestrator`, Carbon/Orchestrator) running slices sequentially into distinct `notes/*.md` files. (Note: `cursor-grok` is at `0.0% remaining` resetting in `598.4h`, and `claude` at `40.0%` is excluded for transient slices by the `60%` keeper-reserve cap.)
  - **Independent Cross-Family Reviewer (`review.md`):** Dispatched via `route_agent.py plan --kinds judgment --local-only` onto `codex/gpt-6.2-sol --thinking high` (`98%` Codex quota remaining, distinct OpenAI family vs lead).

## Slices

1. **Slice 1 (`notes/slice-1-freehand-benchmarks.md`):** Freehand empirical accuracy, cost, token volume, runtime, ablations, and lower-tier reversal (`S001`, `S002`, `S012`).
2. **Slice 2 (`notes/slice-2-cross-harness-and-leaderboards.md`):** Independent cross-harness evidence (`arXiv:2610.00917`, `S005`) and live Terminal-Bench 4 leaderboard (`tbench.ai`, `S006`) to calibrate newer models (`GPT-6.2 Sol`, `Kimi K3.1 Pro`, `MiniMax M4`, `GLM-5.4`, `Grok 4.7`, `Antigravity CLI`).
3. **Slice 3 (`notes/slice-3-ade-pools-auth-and-pi.md`):** Auth, transport, headers, caching, security, and ADE pool mapping (`freehand-ai` `0.1.5` source `S007`, `docs/` `S003`/`S004`/`S011`, `pi-ai` `S008`, Paseo `freehand-provider` `S009`, ADE configs/docs `S010`).

## Search & Fetch Log (Verbatim)

| Date | Tool / Source | Verbatim Query or URL | Result / Status |
|---|---|---|---|
| 2026-12-10 | `search_web` | `"Microsoft Freelance" AI coding agent harness models` | Disambiguated to Microsoft Research Freehand (`microsoft/FreeHand`, `arXiv:2612.02442`); 10 hits |
| 2026-12-10 | `search_web` | `"Microsoft" "Freehand" agent harness github paper benchmarks models token cost` | Returned `arXiv:2612.02442` and `microsoft/FreeHand`; 10 hits |
| 2026-12-10 | `search_web` | `"GPT-6.2 Sol" OR "gpt-6.2-sol" "Terminal-Bench" OR "Coding Agent Index" OR "Artificial Analysis"` | Returned AA/tbench leads; 10 hits |
| 2026-12-10 | `search_web` | `"Terminal-Bench" leaderboard "GPT-6.2" "Claude Mythos" OR "Claude Fable" "Gemini 4" "Kimi K3.1" "MiniMax M4" "Grok 4.7"` | Returned tbench.ai & vals.ai leads; 3 hits |
| 2026-12-10 | `bin/ade-web fetch` | `https://www.rfc-editor.org/rfc/rfc9110.txt` | `provider=jina`, `exit_code=0`, 502,989 bytes (Firecrawl `HTTP 502`) |
| 2026-12-10 | `bin/ade-web fetch` | `https://arxiv.org/html/2612.02442` | `provider=firecrawl`, `exit_code=0`, 116,941 bytes (`S001`) |
| 2026-12-10 | `bin/ade-web fetch` | `https://raw.githubusercontent.com/microsoft/FreeHand/main/README.md` | `provider=jina`, `exit_code=0`, 17,762 bytes (`S002`) |
| 2026-12-10 | `bin/ade-web fetch` | `https://raw.githubusercontent.com/microsoft/FreeHand/main/docs/usage.md` | `provider=jina`, `exit_code=0`, 27,715 bytes (`S003`) |
| 2026-12-10 | `bin/ade-web fetch` | `https://raw.githubusercontent.com/microsoft/FreeHand/main/docs/security.md` | `provider=jina`, `exit_code=0`, 4,480 bytes (`S004`) |
| 2026-12-10 | `bin/ade-web fetch` | `https://raw.githubusercontent.com/microsoft/FreeHand/main/docs/gateway.md` | `provider=jina`, `exit_code=0`, 1,511 bytes (`S011`) |
| 2026-12-10 | `bin/ade-web fetch` | `https://raw.githubusercontent.com/microsoft/FreeHand/main/docs/benchmarks.md` | `provider=jina`, `exit_code=0`, 1,258 bytes (`S012`) |
| 2026-12-10 | `bin/ade-web fetch` | `https://arxiv.org/abs/2610.00917` | `provider=firecrawl`, `exit_code=0`, 57,785 bytes (`S005`) |
| 2026-12-10 | `bin/ade-web fetch` | `https://www.tbench.ai/leaderboard` | `provider=jina`, `exit_code=0`, 10,923 bytes (`S006`) |
| 2026-12-10 | `bin/ade-web fetch` | `https://artificialanalysis.ai/evaluations/coding-agent-index` | `provider=None`, `exit_code=5` (failed all rungs; logged as unfetchable external page, local `S010` 2026-11-19 AA snapshot used instead) |
| 2026-12-10 | Local sources | `freehand-ai 0.1.5` (`S007`), `pi-ai` (`S008`), `paseo-freehand-acp-wt` (`S009`), `djbclark-ade` (`S010`) | Read and archived directly into `sources/` |
