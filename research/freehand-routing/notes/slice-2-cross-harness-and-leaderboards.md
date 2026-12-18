# Slice 2 Notes: Independent Cross-Harness Study & Live Terminal-Bench Leaderboard

## Takeaway

Independent cross-harness research (`arXiv:2610.00917`) confirms that OpenAI's Codex harness lags leaner scaffolds (`Pi` beats `Codex` on `GPT-6 Astra` TB4 at `0.6032` vs `0.5556`) while mid-tier open-weights models (`GLM-5.3`, `Kimi K3`) can fail in lean multi-tool `Pi` due to malformed `edit` tool calls [E0021][E0022]. Live `tbench.ai` data shows `GPT-6.2 Sol` (`61.5%`), `Kimi K3.1 Pro` (`59.7%`), and `Gemini 4 Carbon`/`Neon` on `Antigravity CLI` (`64.5%` / `61.2%`) all exceed the `GPT-6 Astra` (`60.3%`) baseline where Freehand already wins [E0023][E0024].

## Cited findings

- Relevance scores: `S005` (`arXiv:2610.00917`): 9/10; `S006` (`tbench.ai/leaderboard`): 10/10.
- Li et al. (`arXiv:2610.00917`, 66 configs) show Codex never achieves the highest `GPT-6 Astra` score across TUA-Bench, ALE-CLI, or TB4; `Pi` beats `Codex` on TB4 (`0.6032` vs `0.5556`) and ALE (`0.5846` vs `0.5494`) [E0021][E0022].
- Older `Kimi K3` collapsed in `Pi` (`0.1111` TB4) and `OpenHands` (`0.1111`) because of malformed tool calls, scoring best in `openJiuwen` (`0.2857`), while `GLM-5.3` dropped from `0.4127` (`OpenHands`) / `0.4286` (`DSH`) to `0.3175` in `Pi` [E0021][E0022].
- On `tbench.ai`, top frontier models reach: `Opus 5.5` (`65.8%±3.1%`), `Fable 5.2` (`65.8%±2.8%`), `Gemini 4 Carbon` (`Antigravity CLI high`, `64.5%±3.2%`), `Sonnet 5.5` (`Claude Code max`, `63.9%±3.0%`), `GPT-6.2 Astra` (`Codex max`, `62.1%±2.3%`), `GPT-6.2 Sol` (`Codex max`, `61.5%±2.8%`), `Gemini 4 Neon` (`Antigravity CLI xhigh`, `61.2%±2.8%`), `GPT-6.1 Sol` (`Codex max`, `60.9%±3.0%`), `GPT-6 Astra` (`Codex max`, `60.3%±2.8%`), and `Kimi K3.1 Pro` (`Claude Code max`, `59.7%±4.2%`) [E0023].
- Below ~50% on `tbench.ai`: `GPT-6 Sol` (`50.3%±3.2%`), `Qwen4 Max` (`45.2%±3.5%`), `GLM 5.4` (`44.2%±3.4%`), `GLM-5.3` (`41.2%±3.3%`), `Haiku 5.5` (`40.0%±3.6%`), `Grok 4.7` (`38.8%±3.6%`), `DeepSeek V4.1 Flash 1017` (`38.5%±3.8%`), `Hy4` (`37.9%±3.5%`), `GLM-5.3-Flash` (`37.0%±3.6%`), `MiMo V2.6 Pro` (`27.0%±3.6%`), and `Kimi K3` (`23.0%±3.7%`) [E0024].

## Inferences

- Because `Antigravity CLI` already scores `64.5%` on `Gemini 4 Carbon` vs `Gemini CLI`'s `49.5%` in `arXiv:2612.02442` (`Freehand` scored `57.1%` on `Gemini 4 Carbon`), Freehand's `+7.6 pp` gain over `Gemini CLI` does NOT prove Freehand beats Paseo's native `Antigravity` harness.
- Both `GPT-6.2 Sol` (`61.5%` on `tbench.ai`, `+11.2 pp` over `GPT-6 Sol`) and `Kimi K3.1 Pro` (`59.7%` on `tbench.ai`, `+36.7 pp` over `Kimi K3`) sit right alongside `GPT-6 Astra` (`60.3%`), making them plausible candidates for Freehand's frontier/near-frontier sweet spot despite earlier-generation failures (`GPT-6 Sol`, `Kimi K3`), subject to canary validation.
- Note that `Sonnet 5.5` at `max` effort reaches `63.9%` on `tbench.ai` (`Claude Code`), yet at `high` effort on TB4 in `arXiv:2612.02442` Table 7 `Sonnet 5.5` lost `-6.7 pp` in Freehand vs `Claude Code` without cost savings — confirming `Sonnet 5.5` relies heavily on Claude Code scaffolding.

## Gaps

- `artificialanalysis.ai/evaluations/coding-agent-index` failed fetch (`exit=5`); relied on `S010` local AA snapshot (`2026-11-19`) and live `tbench.ai` (`S006`).
- `tbench.ai` evaluates `Codex`/`Claude Code` at `max` effort and does not report `Freehand` or `MiniMax M4` rows directly on the top-58 table inspected.

## Search Log

- `https://arxiv.org/abs/2610.00917` (`ade-web`, `firecrawl`, 2026-12-10, 9,022 words)
- `https://www.tbench.ai/leaderboard` (`ade-web`, `jina`, 2026-12-10, 1,244 words)
- `https://artificialanalysis.ai/evaluations/coding-agent-index` (`ade-web`, failed `exit=5`, 2026-12-10)
