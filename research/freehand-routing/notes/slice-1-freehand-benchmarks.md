# Slice 1 Notes: Freehand Benchmarks, Ablations, and Lower-Tier Crossover

## Takeaway

Across 11 frontier settings (`GPT-6-astra`, `Claude Opus 5.5`, `Gemini 4 Carbon`), Freehand beats first-party harnesses in every setting (+5.1 pp average, 49% lower cost) and beats Pi in all 10 tested settings (+6.0 pp Astra, +4.8 pp Opus, 28% lower cost) [E0001][E0002][E0003]. On lower-tier models (`GPT-6 Sol`, `Claude Sonnet 5.5`, `DeepSeek V4.1 Flash`), accuracy reverses in favor of first-party harnesses by 5.1–6.7 pp [E0009][E0011][E0012].

## Cited findings

- Relevance scores: `S001` (`arXiv:2612.02442`): 10/10; `S002` (`README.md`): 9/10; `S012` (`docs/benchmarks.md`): 8/10.
- Across all 11 frontier settings (TB4, TB-Science, ALE, OSWorld 2.1, AutomationBench), Freehand raises accuracy by +5.1 pp on average and lowers mean per-task cost by 49% ($3.73 vs $7.34) [E0001][E0002].
- Across the 10 `GPT-6-astra` and `Claude Opus 5.5` settings, Freehand averages 63.2% ($3.23, 31.7 min) vs Pi 59.3% ($4.49, 36.5 min), first-party 58.4% ($6.70, 33.0 min), DeepSeek Harness 57.4% ($12.76, 35.1 min), and OpenCode 56.8% ($5.16, 32.0 min) [E0002].
- Freehand cuts the static prefix from ~15.1K (Codex CLI) / ~9.5K (Gemini CLI) / ~8.5K (Claude Code) / ~1.2K (Pi) to ~0.35K (-93% to -98%) and cuts cumulative input tokens by 44%-91% (TB4 Astra 3.32M -> 0.99M; TB4 Opus 8.89M -> 4.59M; ALE Astra 2.70M -> 0.59M; OSWorld Astra 12.66M -> 1.11M) [E0004][E0006].
- Eliminates Codex PTY polling (11.6 `write_stdin` polls/task on ALE vs 0) and Claude Code's 38–199 runtime reminders/task, while models actively edit `transcript.json` as horizon grows (0.2% AutomationBench -> 58.6–64.3% TB-Science -> 77.8–91.7% OSWorld 2.1) [E0005].
- On `GPT-6-astra` and `Claude Opus 5.5`, Freehand wins 5/5 benchmarks over Codex and Claude Code respectively, and 5/5 over Pi [E0007][E0008]. On `Gemini 4 Carbon` TB4, Freehand scores 57.1% at $8.76 vs `Gemini CLI` 49.5% at $13.72 [E0007].
- Lower-tier reversal on TB4 (5 rounds): `Claude Sonnet 5.5` drops -6.7 pp (34.9% vs 41.6%, p = 0.023) at zero cost savings ($1.75 vs $1.70, Cost R = 1.03, p = 0.804); `GPT-6 Sol` drops -5.7 pp (29.2% vs 34.9%, p = 0.057) though 60% cheaper ($0.97 vs $2.42, Cost R = 0.40, p < 0.001); `DeepSeek V4.1 Flash` drops -5.1 pp (23.8% vs 28.9%) with 25% fewer input tokens (18.46M vs 24.72M) [E0009][E0010][E0011].
- Difference-in-differences tests prove the capability-by-harness reversal: +13.7 pp in Claude (Sonnet 5.5 -> Opus 5.5, p < 0.001), +8.3 pp in GPT-6 (6 Sol -> 6-astra, p = 0.053), and +11.0 pp pooled (p < 0.001) [E0012].
- Controlled 44-task lockstep rerun confirms speed hierarchy: Freehand 6.25 min (1.00x) and 69.1% vs Pi 7.24 min (1.17x, 59.3%), Codex/CC 7.18 min (1.22x, 59.3%), DSH 6.89 min (1.28x, 61.2%), OpenCode 8.70 min (1.62x, 68.6%) [E0015].

## Inferences

- The crutch-to-cage threshold lies above `GPT-6 Sol` (34.9% Codex in Table 7 / 50.3% Codex max on `tbench.ai`) and `Sonnet 5.5` at `high` effort (41.6% Claude Code in Table 7), and below `GPT-6-astra` (54.6% Codex in Table 2 / 60.3% max on `tbench.ai`) and `Opus 5.5` (54.9% Claude Code in Table 2 / 65.8% max on `tbench.ai`).
- Notice Harbor benchmark runs turn off `prompt_cache_key` and streaming (`S012`) [E0020], whereas interactive/ChatGPT production runs enable `prompt_cache_key` + `session_id` cache affinity (`98%` hit rate) [E0026].

## Gaps

- `arXiv:2612.02442` does not test `GPT-6.2 Sol`, `GPT-6.2 Astra`, `Claude Mythos 5.2 / Fable 5.2`, `Gemini 4 Neon`, `Antigravity CLI`, `Kimi K3.1 Pro`, `MiniMax M4`, `GLM-5.4`, or `Grok 4.7`.
- On `TB-Science` (`GPT-6-astra`), Freehand's normalized runtime is slower than Codex (`58.9` min vs `35.3` min, `+23.5` min, `p < 0.001`) even though cost is 41% lower (`$7.71` vs `$12.99`) [E0008][E0014].

## Search Log

- `https://arxiv.org/html/2612.02442` (`ade-web`, `firecrawl`, 2026-12-10, 17,538 words)
- `https://raw.githubusercontent.com/microsoft/FreeHand/main/README.md` (`ade-web`, `jina`, 2026-12-10, 2,237 words)
- `https://raw.githubusercontent.com/microsoft/FreeHand/main/docs/benchmarks.md` (`ade-web`, `jina`, 2026-12-10, 172 words)
