# Open-weights model service routing guide

**Snapshot: 2026-12-06.** Comparative routing matrix and quota-burn mechanics for the open-weights and open-ecosystem model services reachable from this machine (`opencode-go`, `clinepass`, `zai`, `venice`) plus major external peers (`synthetic.new`, MiniMax M-Plan, Alibaba Bailian, Kimi Membership, Chutes / NanoGPT).

Policy numbers and defaults live in [`config/ade.toml`](../config/ade.toml), [`config/go-model-policy.json`](../config/go-model-policy.json), and [`config/pi-pool-acceptance.toml`](../config/pi-pool-acceptance.toml). This document explains *why* the same model can be a workhorse on one subscription and a quota trap on another.

## Methodology

Coding agents re-send repository context on every turn, so headline 3:1 blended token prices misstate real burn. All loop-burn figures below model a typical **80% cached read / 15% fresh input / 5% output** coding-agent mix per 1M total tokens, sourced directly on 2026-12-06 from:

- OpenCode Go live catalog API (`https://opencode.ai/zen/go/v1/models`) and docs (`https://opencode.ai/docs/go`)
- ClinePass official docs & Reference Pricing (`https://docs.cline.bot/getting-started/clinepass.md`)
- Venice.ai live catalog API (`https://api.venice.ai/api/v1/models`)
- Synthetic.new live catalog API (`https://api.synthetic.new/openai/v1/models`)
- Z.ai GLM Coding Plan documentation (official token credit multipliers and off-peak rules)

---

## 1. OpenCode Go (`opencode-go` / Pi `go`)

**Plans & metering:** Go (`$10/mo`), Go Plus (`$40/mo`), Go Teams (`$20/member/mo`, `+$5` over Go per model). All paid models draw from **one shared percentage pool** (20% rolling 5-hour cap, 50% weekly cap resetting Mon 00:00 UTC, 100% monthly cap), but OpenCode assigns **different monthly dollar caps per model** (`$15` to `$200` on Go; `$60` to `$400` on Go Plus). Spending `$1` on a `$15`-cap model drains your shared percentage **4× faster** than on a `$60`-cap model and **13.3× faster** than on a `$200`-cap model.

### Live burn highlights (2026-12-06)

| Model | Open weights | In / Out / Cache Read ($/1M) | Go / Plus Cap ($) | Loop burn (% of Go / Plus per 1M tok) | Notes |
| --- | --- | --- | --- | --- | --- |
| `hy4-flash` | Yes | 0.07 / 0.281 / 0.003 | 100 / 200 | **0.027% / 0.013%** | Best explore/bulk; no peak surcharge |
| `deepseek-v4.1-flash` | Yes | 0.15 / 0.60 / 0.003 | 100 / 200 | 0.055% / 0.027% | 2× weekday UTC peak (`01–04`, `06–10`); 9.1% T-Bench 4.0 |
| `mimo-v2.6-flash` | Yes | 0.14 / 0.28 / 0.0028 | 60 / 120 | 0.062% / 0.031% | High volume, slower (~35 tok/s) |
| `glm-5.3-flash` | Yes | 0.15 / 0.50 / 0.03 | 60 / 180 | **0.119% / 0.040%** | Best daily coding workhorse (32.8% T-Bench 4.0) |
| `glm-5.3` | Yes | 1.40 / 4.40 / 0.26 | **200 / 400** | **0.319% / 0.160%** | Promoted to `routine_models` (cheaper % than `hy4` on Go) |
| `hy4` | Yes | 0.834 / 2.501 / 0.042 | 60 / **240** | 0.473% / **0.118%** | Best step-up open coding/research (31.2% FrontierCode 2.0, 98 tok/s); beats `glm-5.3` on Go Plus |
| `mimo-v2.6-pro` | Yes | 0.435 / 0.87 / 0.0036 | **15 / 60** | 0.744% / 0.186% | Penalized by `$15` Go cap (much better on ClinePass) |
| `kimi-k3.1-pro` | Yes | 2.00 / 10.00 / 0.20 | **60 / 120** | **1.600% / 0.800%** | Upgraded from `$15` to `$60` Go cap; top open-weights escalation (67.2% T-Bench 4.0, 60.8% SciCode) |
| `minimax-m4` | No (`false`) | 0.80 / 3.10 / 0.05 | 15 / 60 | 2.100% / **0.525%** | Flips cheaper than `kimi-k3.1-pro` on Go Plus (~146 tok/s, 47 AA Index, 33% FrontierCode 2.0) |
| `step-5` | No (`false`) | 1.00 / 2.70 / 0.10 | 15 / 60 | 2.433% / 0.608% | Mid-cost closed reasoning (40.4 AA Index, 110 tok/s) |
| `qwen4-max` | No (`false`) | 1.50 / 4.50 / 0.075 | 15 / 60 | 3.400% / 0.850% | Fast closed runner-up (48.5% T-Bench 4.0, 88 tok/s) |
| `glm-5.4` | No (`false`) | 1.40 / 4.40 / 0.26 | **15 / 60** | **4.253% / 1.063%** | Quota trap on Go (13.3× faster burn than `glm-5.3`); use on Z.ai instead |
| `gemini-4-argon` | No (`false`) | 4.00 / 20.00 / 0.20 | 15 / 60 | **11.733% / 2.933%** | Highest general reasoning on Go (47.7 AA Index), extreme burn; closed-weights |

### Routing matrix (OpenCode Go)

| Category | Best Overall (Full Go Catalog) | Best Overall (Strict `open_weights = true`) | Best Value | Strong Alternative (Value / Volume) |
| --- | --- | --- | --- | --- |
| **(a) Coding** | `kimi-k3.1-pro` (or `minimax-m4` on Go Plus) | **`kimi-k3.1-pro`** | **`glm-5.3-flash`** | **`hy4`** (step-up; best on Go Plus) / **`hy4-flash`** (bulk) / `glm-5.3` (`$200` cap) |
| **(b) Code Research** | `gemini-4-argon` (one-shot) / `kimi-k3.1-pro` (repo traversal) | **`kimi-k3.1-pro`** | **`hy4`** (depth) / **`glm-5.3-flash`** (daily) | `step-5` (closed) / `hy4-flash` (bulk scan) |

**Strict open-weights roles (`techno-euphora-lead`):** `config/ade.toml` pins the Pi `go` service exclusively to `open_weights = true` models: `hy4-flash` (`bulk`, `mechanical`), `glm-5.3-flash` (`code`), `hy4` (`research`), and `kimi-k3.1-pro` (`judgment`).

---

## 2. ClinePass (`clinepass`)

**Plan & metering:** `$9.99/mo` flat subscription with **three shared rolling windows** (5-hour, weekly, monthly; ~2–5× standard API rate). Unlike OpenCode Go, ClinePass has **no per-model dollar-cap distortion** — usage meters directly against its published Reference Pricing table.

### Two hidden drivers on ClinePass

1. **Cache-write surcharges apply only to Kimi and Qwen:** `kimi-k3.1-pro` (`$2.00` 5m / `$4.00` 1h CW), `kimi-k3` (`$3/$6`), `qwen3.8-max` (`$2.50`), and `qwen3.7-max` (`$3.125`) pay cache writes, while `glm-5.3*`, `mimo-v2.6*`, `minimax-m3*`, and `deepseek-v4*` carry **zero cache-write surcharge**.
2. **Low cached-read prices dominate agent-loop value** (relative loop burn vs `glm-5.3-flash = 1.00×`):
   - `mimo-v2.6-flash`: **0.52×** (`$0.14/$0.28`, `$0.0028` CR, zero peak penalty)
   - `deepseek-v4.1-flash` / `-1017`: **0.77× off-peak / 1.54× peak** (2× weekday UTC peak)
   - `minimax-m3.1-flash`: **0.90×** (`$0.15/$0.60`, `$0.015` CR, 29–32 AA Index, 82–200 tok/s)
   - `glm-5.3-flash`: **1.00×** (`$0.15/$0.50`, `$0.030` CR, 32.8% T-Bench 4.0, 91.2% GPQA)
   - **`mimo-v2.6-pro`**: **1.56×** (`$0.435/$0.87`, `$0.0036` CR, 60.9% SciCode — 8.6× cheaper than Kimi K3.1 Pro!)
   - `deepseek-v4-pro`: **3.02× off-peak / 6.03× peak** (`$0.66/$1.98`, `$0.022` CR, 90.1% GPQA)
   - **`glm-5.3`**: **8.92×** (major trap on ClinePass — barely ahead of Flash on T-Bench 4.0 at nearly 9× the burn)
   - `qwen3.8-max`: **11.34×** (closed-weights, cache-write taxed; `$2.50` CW applied to 15% fresh input)
   - `kimi-k3.1-pro`: **13.43×** assuming the `$2.00` 5-minute cache-write rate on the 15% fresh tokens (~**17.6×** with `$4.00` 1-hour cache writes; escalation only, still strictly beats `kimi-k3` at **20.14×** at 5m CW / ~**26.4×** at 1h CW)

### Routing matrix (ClinePass — 15-model catalog; no `Hy4`, `MiniMax-M4`, `GLM-5.4`, `Step 5`, or `Qwen4-Max`)

| Category | Best Overall | Best Value | Strong Alternative (Value / Volume) |
| --- | --- | --- | --- |
| **(a) Coding** | **`cline-pass/kimi-k3.1-pro`** | **`cline-pass/glm-5.3-flash`** (accuracy) / **`cline-pass/minimax-m3.1-flash`** (speed, 0.90×) | **`cline-pass/mimo-v2.6-pro`** (step-up, 1.56×) / **`cline-pass/mimo-v2.6-flash`** (bulk, 0.52×) |
| **(b) Code Research** | **`cline-pass/kimi-k3.1-pro`** | **`cline-pass/mimo-v2.6-pro`** (depth, 60.9% SciCode, 1.56×) / **`cline-pass/glm-5.3-flash`** (daily) | **`cline-pass/deepseek-v4-pro`** (off-peak only, 3.0×) / **`cline-pass/mimo-v2.6-flash`** (bulk scan) |

**Avoid on ClinePass:** `cline-pass/glm-5.3` (8.9× Flash), `cline-pass/kimi-k3` (strictly dominated by `kimi-k3.1-pro`), `qwen3.7-max` (17.4×), `minimax-m3` past 512K (2× context cliff), `muse-spark-1.3-contributor` (trains on data, closed-weights), and deprecated `deepseek-v4-flash` / `glm-5.2` / `kimi-k2.6` / `kimi-k2.7-code`.

---

## 3. Z.ai GLM Coding Plan (`zai`)

**Plans & metering:** Lite (`$18/mo`, `2k/10k` credits 5h/week), Pro (`$80/mo`, `12k/60k`), Max (`$168/mo`, `28k/140k`); currently disabled in `aiuse` since 2026-11-21 until a plan is active. Official credit formula uses explicit token multipliers plus a **50% off-peak & all-weekend credit discount** (peak is Mon–Fri `06:00–10:00 UTC` / `14:00–18:00 UTC+8`):

- **`GLM-5.4`:** `4.6` input / `1.1` cached / `16` output (closed-weights Loop Transformer; 44.2% T-Bench 4.1, 42 AA Index)
- `GLM-5.3`: `6.9` input / `1.7` cached / `24` output (open-weights; 41.2% T-Bench 4.1)
- **`GLM-5.3-Flash`:** `2.3` input / `0.56` cached / `8` output (open-weights; 2× cheaper than 5.4, 3× cheaper than 5.3)

**Routing:** Exact inverse of OpenCode Go — **`zai/glm-5.4`** is **33% cheaper per credit than `glm-5.3`** and smarter, so `glm-5.4` is Best Overall for both Coding and Code Research on Z.ai (avoid `max` reasoning in tight loops due to long thinking traces). Keep **`zai/glm-5.3-flash`** as Best Value for daily loops and bulk (respect ~5 concurrent agents to avoid HTTP 429 code `1302`).

---

## 4. Venice.ai (`venice`, operator-gated prepaid)

**Billing:** Pure per-token USD/credits (`100 credits = $1`, Pro Plus `$68`, Max `$200`) — zero cap-cliff distortion, zero 5h/weekly lockouts, ZDR default, plus hardware-attested **`e2ee-*` TEE** endpoints.

| Category | Best Overall (Open Ecosystem) | Best Value | Confidential (`e2ee-*` TEE) |
| --- | --- | --- | --- |
| **(a) Coding** | **`venice/minimax-m4`** (`$1.00/$3.875`, 146 tok/s) / **`venice/kimi-k3-1-pro`** (`$2/$10`) | **`venice/z-ai-glm-5-3-flash`** (`$0.15/$0.50`) / **`venice/hy4`** (`$1.04/$3.13`) | `venice/e2ee-glm-5-3-flash` (`$0.16/$0.54`, +7%) |
| **(b) Code Research** | **`venice/minimax-m4`** / **`venice/kimi-k3-1-pro`** | **`venice/hy4`** / **`venice/z-ai-glm-5-3-flash`** | `venice/e2ee-kimi-k3-1-pro-p` (`$2.50/$12.50`) |
| **Bulk / Explore** | `venice/qwen-4-35b-a3b` (`$0.04/$0.30`, 500K) | `venice/xiaomi-mimo-v2-6-flash` (`$0.14/$0.28`, 1M) | `venice/e2ee-deepseek-v4-1-flash-1017` (`$0.30/$1.20`) |

---

## 5. External Open-Weights Subscription Peers

| Service | Pricing & Quota Shape | Best Overall | Best Value / Unique Edge | Trade-off |
| --- | --- | --- | --- | --- |
| **Synthetic.new** | Go `$9` / Std `$30` / Big `$90` / Bigger `$300`; weekly rolling regen (~2% / 3.4h, no 5h lockout) | `Kimi-K3.1-Pro` (~47M tok on Go) | `GLM-5.3-Flash` (~305M tok, 6.5× Kimi); **Infinite Mode** unmetered `DeepSeek-V4.1-Flash` on Big+ | 13-model catalog; 512K ctx cap |
| **MiniMax M-Plan** | Go `$22` / Explore `$55` / Build `$132` / Scale `$200`; 5h + weekly (`0.5×` off-peak; Scale drops 5h) | `MiniMax-M4` | `MiniMax-M3.1-Flash` | Best route for sustained `MiniMax-M4` without Go's `$15` cap; single-lab |
| **Alibaba Bailian** | ¥60–¥600/mo (~`$8–$80+`); 5h + weekly + monthly; strong cache discounts | `Qwen4-Max` / cross-hosted `GLM`/`Kimi` | Qwen ecosystem + cache economics | Disabled in local `aiuse`; `Qwen4-Max` weights closed |
| **Kimi Membership** | Plus `$19` / Pro `$39` / Max `$99` / Ultra `$199`; 5h + shared pool | `Kimi K3.1 Pro` | High-volume Kimi loops | Single-lab; Kimi Code client lacks OpenCode session headers |
| **Chutes / NanoGPT** | `$3–$8/mo` or PAYG (600+ models on NanoGPT incl. TEE) | `Kimi K3.1 Pro` / `MiniMax-M4` / `Hy4` | Lowest raw token prices | Quantization/context compression risks on long coding loops |

---

## 6. ADE Configuration Mapping (2026-12-06)

- **`config/ade.toml` (`[[service]] name = "go"`):** strict `open_weights = true` defaults for `techno-euphora-lead` (`hy4-flash` bulk/mechanical, `glm-5.3-flash` code, `hy4` research, `kimi-k3.1-pro` judgment).
- **`config/ade.toml` (`[[service]] name = "clinepass"`):** `mimo-v2.6-flash` bulk/mechanical, `glm-5.3-flash` code, `mimo-v2.6-pro` research, `kimi-k3.1-pro` judgment.
- **`config/ade.toml` (`[hermes.models].clinepass`):** `["cline-pass/mimo-v2.6-flash", "cline-pass/glm-5.3-flash", "cline-pass/minimax-m3.1-flash"]` (replaces deprecated `cline-pass/deepseek-v4-flash`).
- **`config/go-model-policy.json`:** refreshed to `2026-12-06`, promoting `glm-5.3` (`$200/$400` cap) alongside `hy4` and `hy4-flash` into `routine_models`, while keeping `kimi-k3.1-pro`, `minimax-m4`, `glm-5.4`, `qwen4-max`, `step-5`, `gemini-4-argon`, `mimo-v2.6-pro`, and `hy4-preview` in `advisory_models`.
