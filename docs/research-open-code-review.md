# Research Evaluation: `alibaba/open-code-review` and Hybrid Deterministic+Agent Code Review Tools

**Snapshot date:** 2026-12-18  
**Issue:** `#984` (*Research: evaluate alibaba/open-code-review and similar hybrid deterministic+agent code review tools*)  
**Scope:** Research-only evaluation of `alibaba/open-code-review` (`ocr`) and comparable hybrid deterministic+LLM code-review tools against `djbclark-ade`'s review pipeline ([docs/code-review.md](code-review.md), [docs/review-boundary.md](review-boundary.md), [docs/lint-gate.md](lint-gate.md), [bin/review-pr](../bin/review-pr), [bin/review-launch](../bin/review-launch), [bin/ade-lint](../bin/ade-lint), [config/review-bots.toml](../config/review-bots.toml), [config/review-schema.json](../config/review-schema.json), and [claude/agents/adversary.md](../claude/agents/adversary.md)). Zero code or configuration changes are made in this slice.

**Primary upstream sources verified on 2026-12-18:**
- `alibaba/open-code-review` (`main`, commit `9cb5ae1`, latest release `v1.14.15`, 59.6k stars, 4.7k forks, 264 contributors, Apache-2.0): <https://github.com/alibaba/open-code-review>
- `alibaba/open-code-review` security assurance case (`ASSURANCE_CASE.md`, commit `24fe634`): <https://github.com/alibaba/open-code-review/blob/main/ASSURANCE_CASE.md>
- `alibaba/open-code-review` delegation skill (`skills/open-code-review-delegate/SKILL.md`, commit `398f434`): <https://github.com/alibaba/open-code-review/blob/main/skills/open-code-review-delegate/SKILL.md>
- `alibaba/open-code-review` composite GitHub Action (`action.yml`): <https://github.com/alibaba/open-code-review/blob/main/action.yml>
- *OpenCodeReview: Determinism over Non-Determinism for Cost-Effective Agent-Based Code Review* (Li et al., Alibaba Group / Nanjing University / Peking University, `arXiv:2608.09290v1`, 2026-08-10): <https://arxiv.org/html/2608.09290v1>
- `Alibaba-Aone/aacr-bench` dataset (`arXiv:2601.19494`, Apache-2.0): <https://huggingface.co/datasets/Alibaba-Aone/aacr-bench> and <https://github.com/alibaba/aacr-bench>
- Independent safety audit of `ocr v1.12.9` (`bccbc15`, Greenlit Books, 2026-09-24): <https://greenlitbooks.com/field-notes/is-open-code-review-safe>
- Independent benchmark/harness analysis (Mneme HQ, 2026-12-17): <https://mnemehq.com/insights/opencodereview-ai-code-review-harness/>
- Peer tools: `The-PR-Agent/pr-agent` (<https://github.com/The-PR-Agent/pr-agent>), CodeRabbit CLI docs (<https://docs.coderabbit.ai/cli>, <https://docs.coderabbit.ai/cli/network-requirements>), Semgrep 2026 OSS security-harness survey (<https://semgrep.dev/blog/2026/comparing-open-source-ai-code-security-harnesses/>), `ast-grep` (<https://github.com/ast-grep/ast-grep>), Claude Code local `/code-review` docs (<https://code.claude.com/docs/en/code-review-local>), and `openai/codex-plugin-cc` (<https://github.com/openai/codex-plugin-cc>).

---

## 1. Executive Summary & Decision

**Recommendation: Do NOT install `alibaba/open-code-review` (`ocr`) into `djbclark-ade`'s mandatory review pipeline, and do NOT install its npm wrapper (`@alibaba-group/open-code-review`). Instead, adopt four specific deterministic pipeline patterns clean-room inside [bin/review-pr](../bin/review-pr) and [bin/ade-lint](../bin/ade-lint).**

Why this split is the right engineering decision for `djbclark-ade`:

1. **`djbclark-ade` already has a substantially stronger security review boundary than `ocr`.** [bin/review-launch](../bin/review-launch) (`--mode review`) proves the exact tool set (`Glob`, `Grep`, `Read`, `StructuredOutput`), `mcp_servers == []`, `permissionMode == "default"`, worktree cwd confinement, zero hooks, canary-verified `CLAUDE.md`/`AGENTS.md` non-loading (`#1297` Step A), `config/secret-deny.toml` enforcement, scrubbed environment, and an exit-77 read tripwire directly from the live CLI event stream ([docs/review-boundary.md](review-boundary.md)). `ocr` does not replace those guarantees, and its default npm wrapper spawns an unprompted background `npm install -g` auto-updater unless `OCR_NO_UPDATE=1` is set.
2. **`ocr`'s headline win is precision and token efficiency—not security recall.** On `AACR-Bench` (`arXiv:2608.09290v1`, Table 3), `ocr` on Claude-4.6-Opus achieves 2.17x higher SEM-F1 (`25.10%` vs `11.57%`) and ~14.7x fewer tokens (`385K` vs `5,664K`) than Claude Code, but drops recall from `28.90%` (`435/1,505`) to `20.00%` (`301/1,505`). That precision-first trade fits pre-PR builder hygiene and quality review, whereas `djbclark-ade`'s `adversary` gate explicitly prioritizes catching HIGH/CRITICAL security, fail-open, and prompt-injection defects ([docs/code-review.md](code-review.md), 2026-12-01 ruling: quality review runs *beside*, never *instead of*, the security adversary).
3. **`ocr` delegation mode (`ocr delegate`) omits the parts of `ocr` that actually drive its benchmark gains.** Direct inspection of `skills/open-code-review-delegate/SKILL.md` (`398f434`) confirms that delegation mode runs only file selection and rule lookup; OCR's isolated per-file ReAct sub-agents, bounded 6-tool runtime, external line positioning, and Independent Reflection module **do not run** in delegation mode.
4. **The underlying deterministic harness ideas are high-value and inexpensive to build natively.** Adding (a) deterministic file-manifest triage, exclusion, bundling, and mandatory coverage accounting in [bin/review-pr](../bin/review-pr), (b) base-branch path-targeted rule dispatch mapped to [docs/code-review.md](code-review.md) rules 1–14, (c) deterministic post-pass line/file anchor verification, and (d) an internal ADE PR-replay evaluation corpus delivers most of `ocr`'s token-efficiency and coverage benefits with zero new runtime dependencies and zero weakening of `bin/review-launch`'s trust boundary.

| Question (Issue `#984`) | Short Answer |
|---|---|
| Install `ocr` as a required ADE tool? | **No.** Keep [bin/review-pr](../bin/review-pr) + [bin/review-launch](../bin/review-launch) as the sole local adversary runner. |
| Allow `ocr delegate` for optional builder self-check? | **Optional only**, and **only** via a pinned Go release binary / source build (`CGO_ENABLED=0`) or with `OCR_NO_UPDATE=1`, on **trusted local branches**—never on untrusted PRs. Prefer Claude Code's built-in `/code-review` + default-branch `REVIEW.md` first (zero extra binary). |
| Replace or add a peer tool (`PR-Agent`, CodeRabbit CLI, Semgrep/ast-grep, Codex plugin)? | **No new SaaS/bot CLI** (CodeRabbit, Codex, Greptile, Cursor Bugbot, Copilot, Macroscope are already wired in [config/review-bots.toml](../config/review-bots.toml)). Consider `ast-grep` (MIT, local Rust binary) only as a future deterministic structural checker under `lib/ade_lint/` for invariants that must never rely on LLM judgment. |
| Use `AACR-Bench` for ADE prompts? | **Secondary calibration only** (especially its 640-invalid-comment reflection subset). Build our primary eval from ADE's own historical adversary-blocked PRs. |

---

## 2. Deep Dive: `alibaba/open-code-review` (`ocr`)

### 2.1 Project Maturity, License, and Maintenance (Verified 2026-12-18)

- **Origin & adoption:** Incubated from Alibaba Group's internal AI code-review system (first-party claim: ~2 years internal production use across tens of thousands of developers), open-sourced in May 2026. As of 2026-12-18: **59.6k stars**, **4.7k forks**, **264 contributors**, **985 commits**, **167 releases** (latest `v1.14.15`, released ~2026-12-17, `main` commit `9cb5ae1`).
- **License & implementation:** **Apache-2.0** (`LICENSE` updated to project contributors in PR `#560`). Codebase is **69.2% Go** (`go.mod` on Go `1.26.12`), plus TypeScript/JavaScript (`22.5%` combined for npm packaging, browser session viewer, and extensions), Kotlin (`4.8%`, JetBrains plugin), and minor Python/CSS.
- **Prerequisites & distribution:** Requires **Git >= 2.41** (noteworthy for macOS stock Apple Git vs. Homebrew Git under [docs/code-review.md](code-review.md) rule 5). Distributed via npm (`@alibaba-group/open-code-review`, platform-specific sub-packages), `install.sh` / `install.ps1`, GitHub Release static binaries (`CGO_ENABLED=0`, SHA-256 checksums, SSH-signed tags per `ASSURANCE_CASE.md`), source builds, and a composite GitHub Action (`action.yml`).
- **CI hygiene:** `ASSURANCE_CASE.md` (`24fe634`) documents `go vet`, `govulncheck`, `go test -race`, `go.sum` lock verification, and Dependabot on pushes/PRs.

### 2.2 Architecture: "Deterministic Engineering x Agent" (`arXiv:2608.09290v1`)

The companion paper (*OpenCodeReview: Determinism over Non-Determinism for Cost-Effective Agent-Based Code Review*, Li et al., 2026-08-10) diagnoses three failure modes of general-purpose coding agents on code review: (1) non-deterministic file triage and skipped files on large diffs, (2) "token snowball" from unbounded shell exploration, and (3) hallucinated or line-drifted comments amplified by same-model self-critique. `ocr` injects determinism at three pipeline boundaries:

1. **Rule-Guided Dispatch (Deterministic):**
   - Filters out binary files, unsupported types, lockfiles, test fixtures, generated code, and oversized diffs before invoking any LLM.
   - Resolves path-targeted review rules across a **4-tier precedence hierarchy**: (i) CLI-supplied rule (`--rule`), (ii) project rules in-repo (`.opencodereview/`), (iii) user-wide rules, and (iv) built-in multi-language defaults (covering NPE, thread-safety, XSS, SQL injection, Go error/mutex/goroutine checks, etc.). Rules are rendered via a Go template engine rather than ad-hoc prose prompts.
   - **Smart file bundling** groups related changed files (e.g., paired locale or coupled files) into isolated review units executed concurrently as parallel sub-agents.
2. **Grounded File Review (Bounded ReAct Agent):**
   - Replaces free-form shell execution with a fixed, curated **6-tool read-only set** with bounded outputs (`file_read` capped at 500 lines/call, `file_find`, `code_search`, `file_read_diff`, `code_comment`, and `task_done`, `arXiv:2608.09290v1` Table 2).
   - Applies a **three-region context compression** policy (`frozen`–`compress`–`active`): async compression triggers at 60% context window utilization and synchronous forced summarization of the middle region at 80%.
   - Supports diff mode (`ocr review`), whole-file audit (`ocr scan`), resumable JSONL sessions (`ocr session list` / `--resume`), `--max-tokens-budget`, and `--effort low|medium|high`.
3. **External Line Positioning & Independent Reflection (Deterministic + Falsification-First Filter):**
   - Validates JSON response structure and resolves/checks line anchors against diff hunks and file contents (`arXiv:2608.09290v1` §3.3.3; `ASSURANCE_CASE.md` T6).
   - **Independent Reflection** runs a second pass with the same model under an **asymmetric information boundary** (`arXiv:2608.09290v1` §3.4.1–§3.4.3): the reflector sees *only the diff and candidate comment*—never the reviewer's tool-call exploration trace or chain of thought. Its role is strictly **falsification / filter-only**: it cannot invent new comments, explicitly **retains** findings referencing context outside the diff (e.g., other files or runtime behavior) that it cannot disprove (§3.4.2), removes only comments directly contradicted by diff evidence, and retains all comments if its own output fails to parse (§3.4.3).

### 2.3 Benchmark Evidence & Methodological Limits (`AACR-Bench`)

From `arXiv:2608.09290v1` Table 3 (200 real OSS PRs across 50 repos and 10 languages; 1,505 expert-verified ground-truth comments; evaluated via an LLM judge over 5 runs):

| Model Backend | System | SEM-F1 | Precision (`Match/Gen`) | Recall (`Match/GT`) | Avg Tokens / PR | Avg Time / PR |
|---|---|---:|---:|---:|---:|---:|
| Claude-4.6-Opus | **OpenCodeReview** | **25.10%** | **33.90%** (`301/889`) | 20.00% (`301/1,505`) | **385K** | **1m23s** |
| Claude-4.6-Opus | Claude Code | 11.57% | 7.23% (`435/5,980`) | **28.90%** (`435/1,505`) | 5,664K | 13m06s |
| Claude-4.8-Opus | **OpenCodeReview** | **17.90%** | **37.80%** (`176/465`) | 11.70% (`176/1,505`) | **352K** | **1m06s** |
| Claude-4.8-Opus | Claude Code | 14.13% | 15.93% (`191/1,200`) | **12.70%** (`191/1,505`) | 2,062K | 5m38s |
| Qwen3.7-Max | **OpenCodeReview** | **21.20%** | **25.20%** (`276/1,096`) | 18.30% (`276/1,505`) | **625K** | **4m41s** |
| Qwen3.7-Max | Claude Code | 12.17% | 8.23% (`351/4,260`) | **23.37%** (`351/1,505`) | 5,153K | 8m06s |
| GPT-5.5 | **OpenCodeReview** | **21.00%** | **32.10%** (`234/728`) | **15.50%** (`234/1,505`) | **422K** | **2m51s** |
| GPT-5.5 | Codex | 8.36% | 27.82% (`74/266`) | 4.92% (`74/1,505`) | 525K | 2m58s |
| DeepSeek-V4-Pro | **OpenCodeReview** | **17.90%** | **30.60%** (`191/624`) | 12.70% (`191/1,505`) | **394K** | **6m28s** |
| DeepSeek-V4-Pro | Claude Code | 10.93% | 8.27% (`243/2,945`) | **16.13%** (`243/1,505`) | 5,450K | 14m24s |
| GLM-5.1 | **OpenCodeReview** | **20.40%** | **28.90%** (`237/820`) | 15.70% (`237/1,505`) | **743K** | **4m11s** |
| GLM-5.1 | Claude Code | 11.93% | 8.37% (`313/3,742`) | **20.80%** (`313/1,505`) | 4,038K | 14m10s |

**Four critical caveats before projecting these numbers onto `djbclark-ade`:**
1. **Shared authorship (not independent replication):** Five of the `OpenCodeReview` paper authors are also authors of `AACR-Bench` (`arXiv:2601.19494`), as noted in the 2026-12-17 Mneme HQ analysis.
2. **Recall dropped on every Claude/Qwen/DeepSeek/GLM backend:** On Claude-4.6-Opus, Claude Code found 134 more annotated defects (`435` vs `301`), at the cost of ~30 comments/PR (`5,980` total) vs ~4 comments/PR (`889` total) for `ocr`.
3. **Absolute recall remains low for a merge gate:** Even the top configuration caught only 1 in 5 annotated issues (`20.00%`), and the highest-recall baseline caught under 3 in 10 (`28.90%`).
4. **General-review ground truth, not security-weighted:** Inspection of `Alibaba-Aone/aacr-bench` rows shows a mix of code defects, performance tweaks, C++ readability/idiom suggestions (e.g., `std::ranges::find_if`), and refactoring advice—and valid findings outside the annotated set are penalized as false positives without severity weighting.

### 2.4 Delegation Mode Reality Check (`ocr delegate`)

Issue `#984` specifically asks whether `ocr delegate` can run locally as a pre-adversary or builder self-check using existing coding-agent subscriptions without separate API keys.

Inspection of `skills/open-code-review-delegate/SKILL.md` (`398f434`) reveals a sharp boundary between what delegation mode **does** and **does not** do:

- **What `ocr delegate` runs deterministically (LLM-free on the OCR side):**
  - `ocr delegate preview --format json [--from <ref> [--to <ref>]] [--commit <hash>]` — returns reviewable files (with status and insertion/deletion counts), excluded files (with reasons like lockfile/generated), and exact git ref metadata (`merge_base`, `from`, `to`).
  - `ocr delegate rule --format json [--from <ref> ...] <path1> <path2> ...` — returns resolved review rules grouped by shared rule content so the host agent avoids repeated rule prompts.
- **What `ocr delegate` explicitly does NOT run (quoted from `SKILL.md` Gotchas):**
  - *"Host-driven analysis — OCR's native review agent, positioning, and reflection modules do not run in delegation mode."*
  - The host agent itself runs `git --no-pager diff --no-ext-diff --no-textconv --no-color ...`, inspects files, enforces coverage manually via a checklist, positions lines, and filters false positives in prose.
- **Net assessment for ADE:** Delegation mode **does** reuse existing Claude Code / Codex / Cursor subscriptions with zero separate LLM API keys, and is genuinely useful as a lightweight file-list + rule-lookup helper. However, because it skips OCR's isolated per-file sub-agents, bounded 6-tool runtime, deterministic line-range check, and Independent Reflection pass, it delivers **less** engineering enforcement than installing a small, native Python helper directly in `djbclark-ade`—while still carrying third-party CLI maintenance and supply-chain overhead (Section 4).

---

## 3. Peer Landscape: Comparable Hybrid & Local-First Review Tools

To evaluate `ocr` against *"things like it"* (Issue `#984`), we surveyed the four peer categories requested alongside `djbclark-ade`'s existing stack:

| Tool / Category | License & Hosting | Deterministic Layer | LLM / Agent Layer | Local Subscription / Zero-Cloud Fit | Key Fit or Gap for `djbclark-ade` |
|---|---|---|---|---|---|
| **`alibaba/open-code-review` (`ocr`)** | Apache-2.0; Go CLI (`v1.14.15`, 59.6k stars) | File filter, bundling, template rule dispatch, diff line bounds, OTel off by default | 6-tool read-only ReAct sub-agents + diff-only Independent Reflection (native); host agent only (delegation) | Native needs LLM API key (or `api_key_cmd`); delegation uses host subscription; **npm wrapper auto-updates** unless `OCR_NO_UPDATE=1` | Strongest deterministic harness design; recall too low for security adversary; npm auto-updater + repo-rule trust gap require care |
| **`The-PR-Agent/pr-agent`** (ex-`qodo-ai/pr-agent`) | MIT (donated by Qodo to community org 2026-04-23; `v0.51.0`, 17.1k stars; Python) | PR diff compression, file sorting, YAML/TOML config, `--output review.md` local CLI | Multi-command (`/describe`, `/review` with folded `/improve`, `/ask`) via LiteLLM/Ollama; mostly diff-centric | Needs API key or local Ollama; no coding-agent subscription reuse | Mature OSS PR bot, but lacks deep read-only repo-exploration boundary and stream-proven sandboxing; `/help_docs` was disabled after credential-exposure issue `#2445`; commercial Qodo 2.0/3.x diverged to hosted SaaS (`$30/mo` Pro Team) |
| **CodeRabbit CLI** (`coderabbit review`) | Proprietary closed-source CLI (Open Beta) | Local git diff staging (`--committed`, `--uncommitted`), AST rules & path instructions | Hosted CodeRabbit v2 harness over `wss://cli.coderabbit.ai/ws` (`app.coderabbit.ai`, `ide.coderabbit.ai`) | **Not zero-outbound:** always sends diffs to CodeRabbit cloud unless enterprise self-hosted; free CLI rate-limited; paid `$24–$72/dev/mo` | Already integrated on GitHub as `coderabbitai[bot]` in [config/review-bots.toml](../config/review-bots.toml) (with `quota_skipped` handling per `#1152`). Redundant locally and reintroduces vendor rate-limit & private-code egress exposure |
| **Static/Structural + LLM Hybrids** (`ast-grep`, Semgrep CE/Multimodal, `ai-deep-sast`, `deepsec`, `VVAH`, `raptor`, Cloudflare/ToB skills) | Mixed: `ast-grep` MIT (`v0.51.4`, 17.1k stars); Semgrep CE LGPL-2.1; `ai-deep-sast` / `VVAH` Apache-2.0; `cloudflare/security-audit-skill` MIT; `trailofbits/skills` CC-BY-SA | Exact AST (`ast-grep`), SAST/dataflow (`Semgrep`), 198-matcher regex (`deepsec`), or Python worker planner (`trailofbits/skills`) | Targeted LLM triage / evidence gate (`ai-deep-sast` local 8B; `deepsec` bubblewrap/Seatbelt/microVM + revalidation; `VVAH` 11-stage STRIDE + adversarial falsifier) | `ast-grep` & Semgrep CE are 100% local/offline; agent skills reuse Claude/Codex subscriptions | **Best match for deterministic invariants:** structural rules (e.g., banning `shell=True`, `PATH` prepending in tests) belong in [bin/ade-lint](../bin/ade-lint) (optionally via `ast-grep`), not probabilistic LLM prompts. Adversarial falsifiers in security harnesses (Cloudflare Phase 3, VVAH S6, ToB `fp-check`) pair validation with repository context rather than diff-only prompts |
| **Native Coding-Agent Review Plugins** (Claude `/code-review`, `openai/codex-plugin-cc`, OpenCode review plugins) | Claude bundled; `codex-plugin-cc` Apache-2.0 (36.0k stars, `v1.0.6`); community OpenCode plugins (`rhuss/cc-review`, `tasict/opencode-plugin-cc`) | Claude `/code-review` loads `REVIEW.md` strictly from **origin's default branch** (v2.1.333+); effort presets & `/eval-builder` | Host agent sub-agent (`/code-review`) or local Codex app-server (`/codex:review`, `/codex:adversarial-review`) | Directly reuses existing Claude / ChatGPT subscriptions; zero new API keys | Great for **pre-PR builder self-checks on trusted local worktrees**; `codex-plugin-cc` gives cross-model adversarial diversity locally; **not** isolated for untrusted PRs (Claude `/code-review` loads `CLAUDE.md` and shares host session permissions) |
| **Repo-Graph Hosted Bots** (Greptile, Macroscope) | Proprietary SaaS | Semantic/AST repo-wide call-graph indexing | Multi-hop graph-walking review agents | Cloud-hosted; Macroscope scarce (`$100` non-renewable balance, `$0.05/KB`, manual-only in ADE) | Already listed in [config/review-bots.toml](../config/review-bots.toml) with strict spend/triage controls ([docs/review-boundary.md](review-boundary.md)); not a local replacement |

---

## 4. Trust, Privacy, Supply-Chain, and Prompt-Injection Analysis

Evaluating `alibaba/open-code-review` against `djbclark-ade`'s trust model ([docs/review-boundary.md](review-boundary.md), [docs/code-review.md](code-review.md) rules 1–14, [docs/lint-gate.md](lint-gate.md)):

### 4.1 What `ocr` Gets Right

- **Static, auditable Go core:** `CGO_ENABLED=0` static binaries, `go.sum` lockfile, `govulncheck`, `go test -race`, SHA-256 release checksums, and SSH-signed tags (`ASSURANCE_CASE.md`).
- **No default telemetry or hardcoded vendor endpoint:** Verified in the Greenlit Books source audit of `v1.12.9` (`internal/telemetry/config.go`: `Enabled: false`, `defaultOTLPEndpoint = ""`) and `ASSURANCE_CASE.md`. No LLM provider is configured out of the box.
- **Read-only native review tools with symlink confinement:** The default native review loop exposes read/search/diff/comment tools with no shell or file-write tool, invokes `git` with hardcoded subcommands and `--end-of-options`, and enforces `filepath.EvalSymlinks` + `pathutil.WithinBase(repoRoot, resolvedPath)` (`internal/tool/filereader.go`).
- **Compatible credential hook (`api_key_cmd`):** Supports fetching secrets from a command's stdout rather than storing plaintext keys, which aligns with [docs/code-review.md](code-review.md) rule 3 (`sudo-secretspec get`).
- **Local viewer hardening:** The optional browser session viewer binds to localhost by default with Host-header DNS-rebinding checks (`internal/viewer/hostguard.go`) and strict CSP (`default-src 'self'`).

### 4.2 Supply-Chain, Privacy, and Security Gaps vs. `djbclark-ade`

1. **Silent npm auto-updater breaks supply-chain pinning and zero-outbound claims:**
   - The npm distribution (`@alibaba-group/open-code-review`, `bin/ocr.js` + `scripts/update.js`, audited at `v1.12.9` `bccbc15`) spawns a detached background process running a global `npm install` of the newest version without prompting (up to once every 18 minutes by default) unless `OCR_NO_UPDATE` is set.
   - Even `alibaba/open-code-review`'s own `action.yml` explicitly sets `OCR_NO_UPDATE: "1"` with a comment noting that auto-updating silently mutates the runtime mid-run.
   - **Implication for Issue `#984` Q4:** Delegation mode is **LLM-free**, NOT guaranteed **zero-outbound**, if installed through npm without `OCR_NO_UPDATE=1`. For private repos and supply-chain hygiene, any local installation would have to be a **source build (`CGO_ENABLED=0`) or SHA-256-verified Go release binary** (never the npm wrapper).
2. **Plaintext API-key storage default in interactive setup:**
   - `ocr config provider` / `ocr config set` persists `api_key` / `auth_token` in plaintext inside `~/.opencodereview/config.json` (mode `0600`, documented in `ASSURANCE_CASE.md` `#1449`). Under [docs/code-review.md](code-review.md) rule 3, ADE keeps secrets in `sudo-secretspec` and avoids scattering plaintext API keys in extra config files.
3. **In-repo `.opencodereview/` rules are a prompt-injection vector on untrusted PRs:**
   - `ocr` resolves project review rules from `.opencodereview/` inside the target repository. On an untrusted or external PR checkout, a malicious PR can edit `.opencodereview/` to instruct the reviewing LLM to ignore vulnerabilities or emit false approvals.
   - Contrast with `djbclark-ade` (and Claude Code's `REVIEW.md` design): [docs/review-boundary.md](review-boundary.md) reads `.github/ade-review-bots.toml` strictly from the **default branch**, and `#1297` Step A canary-tests that neither `CLAUDE.md` nor `AGENTS.md` from the reviewed PR worktree is loaded into model memory.
4. **No secret-file exclusion inside a live working tree:**
   - `pathutil.WithinBase` keeps reads inside `repoRoot`, but any untracked `.env`, key file, or scratch credential inside a developer's working directory is readable by the model in workspace mode. [bin/review-pr](../bin/review-pr) avoids this structurally by reviewing a clean detached worktree at exact HEAD (`git worktree add --detach`) while [bin/review-launch](../bin/review-launch) enforces `config/secret-deny.toml` and scrubs `GH_*`/`GITHUB_*`/secret env vars.
5. **No stream-proven execution boundary, tripwire, or tamper-resistant verdict ledger:**
   - `ASSURANCE_CASE.md` acknowledges optional `cmd/opencodereview/shell_unix.go` and `internal/mcp/client.go` call sites (user-configured). Unlike [bin/review-launch](../bin/review-launch) (`--mode review`), `ocr` does not cryptographically/stream-verify the active tool allowlist, zero MCP servers, and zero hooks at runtime, nor does it track `tainted` resumed runs, persistent `unresolved_findings` (`--resolve-finding ID`), or the `adversary-verdict:v1` merge-gate contract.

---

## 5. Concrete ADE Fit & Gap Mapping

Mapping each deterministic stage of `ocr` (and key peer patterns) onto `djbclark-ade`'s actual codebase reveals exactly where we have gaps today—and where we already outperform `ocr`.

### 5.1 Current Gaps in `bin/review-pr` & `bin/review-launch`

Reading [bin/review-pr](../bin/review-pr) (lines 87–119, 496–557) and [config/review-schema.json](../config/review-schema.json) shows how local adversary reviews work today:

- `bin/review-pr` runs `git diff --no-color --no-ext-diff BASE...HEAD` and `git diff --name-only ...`, writes the raw monolithic `.review-launch/diff.patch` and `.review-launch/files.txt`, and invokes **one** `review-launch` session with a single fixed `PROMPT` asking the model to read the full diff and return `{verdict, head, findings[{file, line, severity, summary}], note}`.
- **Gap 1 — No deterministic file-triage or coverage enforcement:** On large PRs, there is no automated separation of reviewable code vs. lockfiles/generated artifacts, no diff-size bundling, and no schema requirement proving every changed file was reviewed or explicitly skipped with a reason. A model can silently skim or skip late files in `diff.patch` and still emit a valid `StructuredOutput` `APPROVE`.
- **Gap 2 — No path-targeted rule dispatch from [docs/code-review.md](code-review.md):** `PROMPT` in `bin/review-pr` carries a generic 2-line summary ("correctness bugs, security problems... missing tests... docs") rather than deterministically matching changed paths against [docs/code-review.md](code-review.md) rules 1–14 (for example: `.github/workflows/*.yml` -> rule 9 `zizmor`, preflight, hash-pinned Python, unpinned apt; `bin/*` -> rules 2/3/4/5/6/12 `subprocess` argv-only, `sudo-secretspec`, macOS/Linux, atomic `os.replace`, `tool-find`; `claude/hooks/*` -> rule 14; `CHANGELOG.md` -> rule 10 forbidden hand-edit).
- **Gap 3 — No deterministic line/file anchor verification:** `bin/review-pr` validates `verdict`, 40-hex `head`, and substantive `note`, and hashes findings into `unresolved_findings`, but does not check whether `finding.file` exists in the worktree/diff or whether `finding.line` falls within the file's actual line count / diff hunks.
- **Gap 4 — Precision vs. Recall placement:** `djbclark-ade` already distinguishes quality review from security adversary ([docs/code-review.md](code-review.md), 2026-12-01), and runs deterministic correctness linters in [bin/ade-lint](../bin/ade-lint) (`ruff`, `shellcheck`, `actionlint`+`zizmor`, `oxlint`+`node --check`, `swiftc`+`swiftlint`, JSON/TOML/YAML parser). However, we currently lack a lightweight, precision-tuned pre-PR hygiene check between `ade-lint` and the expensive frontier `adversary` round.

### 5.2 Where `ocr`'s Design Conflicts with ADE's Security Gate

- **Defer silent diff-only reflection filtering on `adversary` / `bin/review-pr` security findings pending security-recall evaluation.** By specification (`arXiv:2608.09290v1` §3.4.2, *Falsification, Not Verification*), `ocr`'s reflector is explicitly instructed to **retain** comments referencing context outside the diff (such as cross-file callers or runtime behavior) and to remove **only** comments directly contradicted by diff evidence, retaining all comments on parse errors (§3.4.3). Seeing only the diff therefore does not *by design* discard cross-file findings. However, because the reflector is a probabilistic LLM step operating without repository evidence, there remains an **unmeasured risk of erroneous filtering** (for instance, misclassifying a subtle cross-file security defect whose local diff hunk looks benign as "flagging clearly normal code" under §3.4.2's issue-classification step), and `arXiv:2608.09290v1` reports overall `AACR-Bench` precision/recall without a security-finding recall ablation for reflection. For ADE's fail-closed security gate, do **not** allow silent LLM deletion of `high`/`medium` security findings until empirically evaluated for zero security-recall regression on ADE's historical PR-replay corpus (Phase 3); in the meantime, restrict diff-only reflection to pre-PR *quality* passes, or run it in non-deleting annotation/advisory mode (or with read-only repo tools, as in Cloudflare Phase 3 / VVAH S6 / ToB `fp-check`).
- **Do NOT load review rules from the PR head.** Any path-targeted ruleset added to `bin/review-pr` must be loaded strictly from the **trusted ADE checkout or the target repo's default/base branch**, never from the PR worktree under review.

### 5.3 Feature-by-Feature Comparison Against `djbclark-ade`

| Capability | `alibaba/open-code-review` | `djbclark-ade` Today | Verdict for `djbclark-ade` |
|---|---|---|---|
| **Untrusted-PR process & read boundary** | Read-only 6 tools + `pathutil.WithinBase`; no stream proof, no secret-deny list, optional shell/MCP | [bin/review-launch](../bin/review-launch) `--mode review`: stream-proven toolset, zero MCP/hooks, `secret-deny.toml`, env scrub, `CLAUDE.md` canary (`#1297`), exit-77 tripwire | **Keep ADE's boundary unconditionally.** |
| **Deterministic file selection & coverage proof** | `Rule-Guided Dispatch` + exclusion reasons + mandatory coverage checklist | Raw `git diff` + `files.txt`; no coverage proof in `StructuredOutput` | **Adopt clean-room** in [bin/review-pr](../bin/review-pr) + [config/review-schema.json](../config/review-schema.json). |
| **Related-file bundling / parallel sub-agents** | Groups coupled files into concurrent isolated sub-agents | Single monolithic `review-launch` invocation per PR | **Adopt conditionally** for large PRs (e.g., >N changed files or >M KB diff) using bounded file bundles under the same `review-launch` boundary. |
| **Path-targeted review rules** | 4-tier template rule matcher (`.opencodereview/` + built-ins) | Rules 1–14 live in prose in [docs/code-review.md](code-review.md); generic prompt in `bin/review-pr` | **Adopt clean-room** via a small declarative rule map loaded from the **trusted ADE/base branch only**. |
| **Line-anchor validation** | External diff-range line bounds checking | Unchecked `file`/`line` integers in `StructuredOutput` | **Adopt clean-room** as a deterministic post-check (tag `anchor_unverified`, never silently drop security findings). |
| **Independent Reflection (falsification filter)** | Same model, asymmetric diff-only input (`arXiv:2608.09290v1` §3.4.2–§3.4.3); retains out-of-diff claims and removes only comments directly contradicted by diff evidence (parse error keeps all) | None (`review-pr` keeps all `high`/`medium` findings in `unresolved_findings`) | **Defer silent suppression on adversary pending security-recall eval.** Optional for pre-PR *quality* passes; for security findings, evaluate non-deleting tagging or repo-grounded verification on ADE's replay corpus before allowing deletion. |
| **Deterministic structural invariants** | Prose checklists in rulesets (model still decides whether to flag) | [bin/ade-lint](../bin/ade-lint) correctness linters + `bin/instruction-lint` | **Keep & extend `ade-lint`** (optionally add an `ast-grep` language/structural module for hard invariants like `shell=True` / `PATH` reordering). |
| **Pre-PR builder self-check (no extra API key)** | `ocr delegate` (file list + rules only; no native pipeline) | Manual `adversary` sub-agent or Claude Code `/code-review` | **Use Claude Code `/code-review` + default-branch `REVIEW.md`** (or `codex-plugin-cc` `/codex:adversarial-review` for cross-model checks) ahead of `ocr delegate`. |

---

## 6. Recommended Action Plan (Phased, Research-to-Implementation Roadmap)

All recommendations below are framed as follow-up implementation slices; **no code or config is modified by this research report**.

### Phase 1 — High-ROI Clean-Room Guardrails in `bin/review-pr` (Zero New Dependencies)

1. **Deterministic manifest, exclusion classification, and coverage schema:**
   - Before invoking `review-launch`, have [bin/review-pr](../bin/review-pr) generate `.review-launch/manifest.json` classifying every changed file from `BASE...HEAD` into `reviewable` vs `excluded` (with explicit deterministic reasons such as binary, lockfile, or generated snapshot, while **never** auto-excluding `.github/workflows/`, `bin/`, `claude/hooks/`, `config/`, or `lib/`).
   - Extend [config/review-schema.json](../config/review-schema.json) with `files_reviewed` and `files_skipped` (`[{file, reason}]`), and fail closed (`EXIT_FAILED` or explicit warning/retry) if any `reviewable` file in `manifest.json` is unaccounted for.
2. **Trusted base-branch path-targeted rule dispatch (Rules 1–14):**
   - Encode a concise TOML/JSON rule-routing table inside `djbclark-ade` (loaded strictly from the trusted tool checkout or target repo's default branch, never the PR worktree) mapping path globs to the relevant clauses of [docs/code-review.md](code-review.md) rules 1–14 (workflows, `bin/` scripts, hooks, docs, tests, `CHANGELOG.md`).
   - Emit `.review-launch/rules.json` (grouped by rule text, borrowing `ocr delegate rule`'s deduplicated grouping) so the reviewing model gets exact, path-relevant checklists without bloating the prompt on unrelated files.
3. **Deterministic finding-anchor verification:**
   - Post-process `StructuredOutput.findings` in [bin/review-pr](../bin/review-pr) against the detached worktree and `diff.patch`: confirm `file` exists (or was deleted in diff) and `line` is within file bounds. Mark drifted locations (`anchor_unverified: true`) for operator/lead visibility without dropping blocking security findings.

### Phase 2 — Scaling Large PRs & Hardening Deterministic Invariants

4. **Threshold-triggered file bundling in `bin/review-pr`:**
   - Keep a single `review-launch` session for normal PRs (preserving holistic cross-file visibility for small/medium diffs). When a PR exceeds a deterministic threshold (e.g., >15 reviewable files or >100 KB diff), deterministically partition files into cohesive bundles (source + paired test + paired doc) with a cross-bundle diff summary, running each bundle inside the same `review-launch` boundary and merging findings into the single `unresolved_findings` ledger.
5. **Move repeatable "must never happen" review rules into `bin/ade-lint` (optionally via `ast-grep`):**
   - As the 2026-12-17 Mneme HQ analysis highlights, even rule-guided LLMs are probabilistic. Any ADE rule expressible as a structural AST check (e.g., `subprocess.*(..., shell=True)`, `os.environ["PATH"]` prepending in tests, hand-edits to `CHANGELOG.md`, raw live markers) should live in deterministic CI checks ([bin/ade-lint](../bin/ade-lint) or `tests/`) rather than relying on an LLM reviewer to catch it. `ast-grep` (MIT, Rust binary, zero network) is the cleanest candidate if multi-language structural rules expand beyond `ruff`/`oxlint`/`shellcheck`.

### Phase 3 — Empirical Calibration & Pre-PR Hygiene

6. **Build a private ADE PR-replay eval suite (and use `AACR-Bench` only secondarily):**
   - Replay ~15–20 historical ADE PRs with known adversary `BLOCK` findings documented in [docs/code-review.md](code-review.md) and [docs/review-boundary.md](review-boundary.md) (e.g., prompt-injection PRs, `adversary-marker` parser edge cases, `head_pusher_check`, `ade-gh-guard` bypasses, `review-launch` symlink/spool boundaries) to benchmark any prompt, bundling, or reflection change on **recall of HIGH/CRITICAL security defects** first, and token cost / false-positive rate second.
   - Optionally use `Alibaba-Aone/aacr-bench`'s 640-invalid-comment reflection subset only to calibrate a separate, non-security pre-PR quality check.
7. **Pre-PR builder hygiene posture:**
   - Encourage builders to run `bin/ade-lint` + Claude Code's native `/code-review` (with an optional default-branch `REVIEW.md` distilled from [docs/code-review.md](code-review.md))—or cross-model `/codex:adversarial-review`—before requesting an `adversary` round.
   - Do **not** standardize on `ocr` via npm. If an operator ever trials `ocr` locally on a trusted repo, require a pinned Go release binary or `CGO_ENABLED=0` source build, `OCR_NO_UPDATE=1`, `api_key_cmd` backed by `sudo-secretspec get` (if using native mode), and strictly never point it at an untrusted external PR checkout.

---

## 7. Sources & Verification Log (2026-12-18)

1. `alibaba/open-code-review` repository (`main`, commit `9cb5ae1`, release `v1.14.15`, Apache-2.0): <https://github.com/alibaba/open-code-review>
2. `alibaba/open-code-review` `ASSURANCE_CASE.md` (commit `24fe634`): <https://github.com/alibaba/open-code-review/blob/main/ASSURANCE_CASE.md>
3. `alibaba/open-code-review` `skills/open-code-review-delegate/SKILL.md` (commit `398f434`): <https://github.com/alibaba/open-code-review/blob/main/skills/open-code-review-delegate/SKILL.md>
4. `alibaba/open-code-review` `action.yml`: <https://github.com/alibaba/open-code-review/blob/main/action.yml>
5. Zhengfeng Li, Lei Zhang, Xianwei Wu, Zhengqi Zhuang, Yingjie Xu, Boge Wang, Shaofei Zhu, Chuan Wang, and Guoping Rong, *OpenCodeReview: Determinism over Non-Determinism for Cost-Effective Agent-Based Code Review*, `arXiv:2608.09290v1` (2026-08-10): <https://arxiv.org/html/2608.09290v1>
6. `Alibaba-Aone/aacr-bench` Hugging Face dataset & GitHub repository (`arXiv:2601.19494`, Apache-2.0): <https://huggingface.co/datasets/Alibaba-Aone/aacr-bench> and <https://github.com/alibaba/aacr-bench>
7. Ravi Vale, *Is Alibaba's Open Code Review safe to use?* (source audit of `v1.12.9` / `bccbc15`, Greenlit Books, 2026-09-24): <https://greenlitbooks.com/field-notes/is-open-code-review-safe>
8. Theo Valmis, *OpenCodeReview: Why the AI Code Review Harness Matters* (Mneme HQ, 2026-12-17): <https://mnemehq.com/insights/opencodereview-ai-code-review-harness/>
9. `The-PR-Agent/pr-agent` repository (`v0.51.0`, MIT): <https://github.com/The-PR-Agent/pr-agent>
10. CodeRabbit CLI documentation & network requirements (updated 2026-12-10): <https://docs.coderabbit.ai/cli> and <https://docs.coderabbit.ai/cli/network-requirements>
11. Isaac Evans, *Comparing Open-Source AI Code Security Harnesses* (Semgrep Blog, 2026-07-20): <https://semgrep.dev/blog/2026/comparing-open-source-ai-code-security-harnesses/>
12. Claude Code documentation, *Review locally with `/code-review`* (updated 2026-12-16): <https://code.claude.com/docs/en/code-review-local>
13. `openai/codex-plugin-cc` repository (`v1.0.6`, Apache-2.0): <https://github.com/openai/codex-plugin-cc>
14. `djbclark-ade` repository references inspected in worktree on 2026-12-18: [docs/code-review.md](code-review.md), [docs/review-boundary.md](review-boundary.md), [docs/lint-gate.md](lint-gate.md), [config/review-bots.toml](../config/review-bots.toml), [config/review-schema.json](../config/review-schema.json), [bin/review-pr](../bin/review-pr), [bin/review-launch](../bin/review-launch), [bin/ade-lint](../bin/ade-lint), and [claude/agents/adversary.md](../claude/agents/adversary.md).
