# Research Report: Agent Distraction, `/doctor prompt-audit`, and the Trust-the-Code Rule

**Date:** 2026-12-18
**Issue:** [#824](https://github.com/frdminc/djbclark-ade/issues/824)
**Base commit:** `09b79675` (`origin/master`)
**Scope:** Read-only research evaluation (zero code, skill, hook, or instruction-file mutations). Investigates agent distraction ("side quests"), Claude Code's built-in `/doctor prompt-audit`, the "trust the code, not the old file" precedence rule, and Matt Pocock's spec-first workflow against what `djbclark-ade` already enforces on `origin/master`.

**Verified primary sources inspected (2026-12-18):**
- **Google Developers Blog (`2026-11-06`):** Sam Saccone & Madhuri Garikapati, [Agent Distraction](https://developers.googleblog.com/agent-distraction/) (distributed trace study of inline `TODO(bug/...)` and `FIXME(bug/...)` detours across thousands of engineers and hundreds of millions of agent steps).
- **Xu & Wu (`2026-10-22`):** Xiaonan Xu & Wenjing Wu, [Stale Instruction Files Override the Code in Coding Agents: A One-Sentence Fix (`arXiv:2610.30571v1`)](https://arxiv.org/abs/2610.30571) ([HTML](https://arxiv.org/html/2610.30571v1); 40 Python projects, 320 runs across Claude Code 2.1.302 / Sonnet 5.5 and Codex CLI 0.163.0 / GPT-6 Sol).
- **Mehtiyev et al. (`2026-11-06`):** Tural Mehtiyev, Biruk Tadesse, Lawrence Arkoh & Wesley Assunção, [When Instruction Files Go Stale: Documentation Debt and Hidden Cost in Coding Agents (`arXiv:2611.09802v1`)](https://arxiv.org/abs/2611.09802) (732 trajectories across 22 maintenance tasks).
- **Chakrabarti (`2026-08-11`, rev. `2026-11-20`):** Kushal Chakrabarti, [Why Does CLAUDE.md Keep Growing? Catastrophic Remembering in Agentic Coding (`arXiv:2608.11095v2`)](https://arxiv.org/abs/2608.11095) (247,694 instruction lifetimes across 1,867 repositories).
- **dos Santos et al. (`SCAM 2026`, rev. `2026-07-30`):** Hélio Victor F. dos Santos et al., [Configuration Smells in AGENTS.md Files: Common Mistakes in Configuring Coding Agents (`arXiv:2606.15828v5`)](https://arxiv.org/abs/2606.15828) (100 popular open-source repositories).
- **Gloaguen et al. (`2026-02-12`, rev. `2026-09-29`):** Thibaud Gloaguen et al. (ETH Zurich), [Evaluating AGENTS.md: Are Repository-Level Context Files Helpful for Coding Agents? (`arXiv:2602.11988v3`)](https://arxiv.org/abs/2602.11988).
- **Anthropic Claude Code documentation (`2026-12-17/18`):** [How Claude remembers your project](https://code.claude.com/docs/en/memory) and [Commands](https://code.claude.com/docs/en/commands) (`/doctor prompt-audit` / `/checkup prompt-audit`, v2.1.283+, bundled `/claude-api` skill); cross-checked with [Harness Engineering analysis (`2026-11-22`)](https://harness-engineering.fr/en/blog/claude-code-prompt-audit/).
- **Matt Pocock's workflow (`2026`):** [`mattpocock/skills`](https://github.com/mattpocock/skills) and [AI Hero skills catalog](https://www.aihero.dev/skills) (`/to-spec`, `/implement`, `/implement-spec`, `/code-review`).
- **ADE repository (`origin/master` `09b79675`):** [AGENTS.md](../AGENTS.md), [GEMINI.md](../GEMINI.md), [.cursor/rules/graft.mdc](../.cursor/rules/graft.mdc), [bin/instruction-lint](../bin/instruction-lint), [bin/instruction_digest.py](../bin/instruction_digest.py), [config/toolchain-retirements.toml](../config/toolchain-retirements.toml), [bin/ade_codex_doc_budget.py](../bin/ade_codex_doc_budget.py), [docs/codex-doc-budget.md](codex-doc-budget.md), [bin/context-budget-check](../bin/context-budget-check), [config/ade.toml](../config/ade.toml), [docs/context-hygiene.md](context-hygiene.md), [bin/ade_install.py](../bin/ade_install.py), [bin/ade_fleet_doctor.py](../bin/ade_fleet_doctor.py), [bin/ade_selfeval.py](../bin/ade_selfeval.py), [docs/memory-eval.md](memory-eval.md), [docs/code-review.md](code-review.md), [docs/orchestration-practices.md](orchestration-practices.md), [docs/dispatch-footer.md](dispatch-footer.md), [skills/loose/SKILL.md](../skills/loose/SKILL.md), [agents/claude/settings.json.tmpl](../agents/claude/settings.json.tmpl), [.github/workflows/test.yml](../.github/workflows/test.yml), and `skills/` (`77` Markdown files scanned live).

> [!NOTE]
> **Environment & source-verification boundary:**
> 1. **YouTube video (`https://youtube.com/watch?v=JhZB3spnuIY`, AI LABS, published `2026-11-17`, currently titled *"Google's New Way Of Using Claude Code Is Insane"*):** Full video transcript was **not** directly fetched in this sandbox (only public video metadata and a brief search snippet describing a paywalled community "sweep" skill were observed). Claims attributed specifically to the video below are marked as **sourced from Issue #824**; the underlying research papers and blog posts that the video bundled together were verified directly from their primary URLs.
> 2. **Live `/doctor prompt-audit` execution:** The `claude` CLI is not installed in this remote Linux research sandbox, and operator-machine home files (`~/AGENTS.md`, `~/CLAUDE.md`, `~/.claude/`) are outside this sandbox. Running `/doctor prompt-audit` interactively against the operator's Mac remains a read-only Mac-side step (exact runbook in Section IV-D). In this sandbox, we executed ADE's own deterministic scanners (`bin/instruction-lint`, `rg`, git-history profiling) directly against `origin/master` (`09b79675`).

---

## I. Executive Summary & Recommendation Matrix

Issue #824 asks two concrete questions: (1) what stale facts, contradictions, and dead references an instruction audit actually uncovers across ADE's instruction surface, and (2) whether the "trust the code, not the old file" rule and Matt Pocock's spec-first workflow cover real gaps beyond ADE's standing orders.

**Bottom line:**
- **The YouTube video conflates three distinct sources** — Google's `2026-11-06` *Agent Distraction* study of inline `TODO(bug/...)` comments, Xu & Wu's `2026-10-22` Georgia Tech / CU Boulder paper (`arXiv:2610.30571`) proving a one-sentence code-precedence fix for stale instruction files, and Matt Pocock's spec-workflow skills — and packages a paid "sweep" skill on top of what Claude Code's built-in `/doctor prompt-audit` (v2.1.283+) and deterministic repo linters already handle.
- **ADE's real stale-context problem is NOT inline `TODO(bug/...)` comments** (`djbclark-ade` has **0** actionable bug-referencing TODOs across source and skills). ADE's real exposure is **instruction-file bloat ("catastrophic remembering") and un-gated skill/config drift**:
  - [AGENTS.md](../AGENTS.md) grew from `21,549` bytes (`213` lines) after the `2026-11-14` slim-down to **`61,993` bytes (`438` lines)** on `2026-12-18` (**+188% in 34 days**, `206` total commits) — more than double Anthropic's `< 200`-line target and already exceeding [config/ade.toml](../config/ade.toml)'s `10,000`-token `memory` budget on its own (~`15.5k` tokens).
  - Running `bin/instruction-lint --root . --check-refs --refs-only --scan-dir skills` live on `09b79675` surfaces **`56` warnings across `22` of `77` skill files** (`35` `retired-toolchain-ref`, `21` `unresolved-ref`) — a mix of genuine dead/leaked paths and linter/catalog drift that CI (`context-policy`) currently never sees because [.github/workflows/test.yml](../.github/workflows/test.yml) omits `--check-refs` and skips `skills/`.
  - Manual inspection also uncovered live contradictions invisible to path linting: `AGENTS.md:5` still names retired TUIs (`OpenCode`, `omp`), `.cursor/rules/graft.mdc` contradicts `AGENTS.md:415`'s `rg` search override, and [agents/claude/settings.json.tmpl](../agents/claude/settings.json.tmpl) retains dead `skillOverrides` and retired hook blocks.
- **Standing Order 4 ("verify against the artifact, not a proxy") does not fully substitute for Xu & Wu's code-precedence rule**, because instruction-hierarchy training makes models obey an imperative line in a repo's `AGENTS.md`/`CLAUDE.md` *even after reading contradicting code and noting the conflict* (`79/80` Claude Code runs in Xu & Wu). Adding **one ADE-scoped precedence sentence** (explicitly carving out security, trust, and operator standing orders) to the **user-level** instruction file (`~/AGENTS.md` / `~/CLAUDE.md`) costs **0 bytes** in repo `AGENTS.md` and protects sessions across every consumer and third-party repository.

### Decision Matrix (Go / Partial / Skip)

| Mechanism | Verdict | Repo `AGENTS.md` Byte Cost | Why |
|---|---|---|---|
| **1. Run `/doctor prompt-audit` on operator Mac (`AGENTS.md`, `~/AGENTS.md`, `skills/`)** | **Go** (manual, read-only first) | `0` bytes (likely net negative after cleanup) | Built into Claude Code v2.1.283+ (operator has v2.1.327); catches semantic contradictions and older-model prompt rituals that regex linters miss. Must pass `~/AGENTS.md` explicitly because `claudeMdExcludes` hides it from default load. |
| **2. Scoped "trust the code" precedence rule + anti-side-quest scope rule in user-level `~/AGENTS.md`** | **Partial** (adopt with explicit security/standing-order carve-out) | `0` bytes in repo `AGENTS.md` (~`280` bytes in `~/AGENTS.md`) | Directly counters instruction-hierarchy override (`arXiv:2610.30571`) and open-bug scope creep (57% of Google detours) across all repos without letting stale or untrusted code weaken ADE security/trust rules. |
| **3. Wire `--check-refs` & `skills/` into CI (`context-policy`) + tighten `bin/instruction-lint`** | **Go** (highest deterministic ROI) | `0` bytes | Zero-token, runs on every PR, catches dead paths and retired tools before they accumulate; closes the gap where `bin/instruction-lint` has `--check-refs` implemented but CI does not invoke it. |
| **4. Trim `AGENTS.md` back toward `<= 32` KiB & preserve rationale in stripped HTML comments** | **Go** (follow-up hygiene slice) | **Negative** (~`-25` to `-30` KiB target) | Reverses the +188% 34-day bloat; brings memory footprint back inside `config/ade.toml` budget (`10k` tokens) and away from Codex's `96` KiB early-warning threshold. |
| **5. Matt Pocock's spec workflow (`/to-spec` → `/implement-spec` → `/code-review`)** | **Skip wholesale / Partial concept borrow** | `0` bytes | ADE already has spec-as-brief ([docs/orchestration-practices.md](orchestration-practices.md) §3), isolated worktrees (Order 9), and adversary/quality review ([docs/code-review.md](code-review.md)). Only the two-axis "diff vs. originating spec/issue" checklist point is worth borrowing lightly; running a full spec-factory stack adds token overhead on routine tasks. |
| **6. Google-style automated `TODO(bug/...)` cleanup agents or AI LABS paid "sweep" skill** | **Skip** | `0` bytes | `djbclark-ade` has `0` stale `TODO(bug/...)` comments in code; `/doctor prompt-audit` + `bin/instruction-lint` already cover doc-vs-code drift without paid third-party skills. |

---

## II. Primary-Source Fact-Check: Unpacking Issue #824's Claims

Issue #824 relays claims from the AI LABS video (`JhZB3spnuIY`): that agent distraction is AI agents' biggest problem, that side-quest sessions take over twice as long, that "Google's fix" is one rule flipping agents from trusting an old file 9 times in 10 to trusting the code, and that the workflow maps to Matt Pocock's spec system. Cross-checking the primary literature shows **the video stitched together three separate 2026 findings**:

| Claim in Issue #824 (from video description) | Actual Primary Source | Verified Quantitative Findings | Nuance / Caveat for ADE |
|---|---|---|---|
| "Sessions that wander into side quests take over twice as long" | **Google Developers Blog (`2026-11-06`)**, Sam Saccone & Madhuri Garikapati, [*Agent Distraction*](https://developers.googleblog.com/agent-distraction/) | Across thousands of engineers and hundreds of millions of agent steps, multi-way fixed-effects regression (`p < 0.0001`) found unprompted `TODO(bug/...)` detours were associated with **+70% steps**, **+77% tokens**, and **+105% wait time** (just over 2x). | **Base rate is modest (~0.65% of file-reading sessions):** 13% of file-reading sessions encountered a bug-linked TODO/FIXME; agents acted on 6% of encounters; 83% of those actions were unprompted (`0.13 × 0.06 × 0.83 ≈ 0.0065`). Crucially, **57% of unprompted detours chased still-open bugs** (61% lookup only, 39% unrequested code edits), while only **41% chased closed tickets** (32% fixed, 9% obsolete/won't-fix; 2% duplicate/restricted). Deleting stale comments cannot stop the 57% open-bug scope creep — only scope discipline can. |
| "Google's fix ... is one rule that flipped an agent from trusting an old file 9 times in 10 to trusting the code" | **Xu & Wu (`2026-10-22`)**, Georgia Tech & CU Boulder, [*Stale Instruction Files Override the Code in Coding Agents: A One-Sentence Fix* (`arXiv:2610.30571v1`)](https://arxiv.org/abs/2610.30571) — **not Google** | Across 40 Python projects and 320 runs (Claude Code 2.1.302 / Sonnet 5.5 and Codex CLI 0.163.0 / GPT-6 Sol): without the rule, **90.1%** of choices followed the stale instruction file (`86.4%` Claude Code, `93.9%` Codex CLI) and only **4.2%** followed the code. Claude Code *explicitly noted the conflict in 79 of 80 runs* and still obeyed the stale file. Codex CLI rewrote existing working modules to match the stale doc in `20/80` runs, breaking original tests in `17/20`. Adding one precedence sentence to the **user-level** instruction file flipped code-following from **4.2% → 91.4%** (`7.5% → 94.4%` Claude Code; `0.8% → 88.3%` Codex CLI), eliminated rewrites (`0/80`), and lifted test pass rate from **89.4% → 100%**. | Mechanism is **instruction-hierarchy training** (Wallace et al. 2024; Guo et al. 2026): instruction files enter context as user/system instructions, while source code enters as lower-priority tool output. Placing the precedence rule in the user-level file gives code-precedence instruction-level rank. **Critical limit:** Xu & Wu only tested *coding conventions* (16 pairs like `print` vs. `logging`), never *security/trust/workflow invariants*. |
| "Stale files waste work even when agents recover" | **Mehtiyev et al. (`2026-11-06`)**, [*When Instruction Files Go Stale* (`arXiv:2611.09802v1`)](https://arxiv.org/abs/2611.09802) | 732 trajectories across 22 maintenance tasks on 3 real open-source stale instructions (test command, code location, component-addition procedure). On a stale test command, Claude Sonnet 5.5 burned ~2 extra tool calls/run (~33% more). Agents recovered to pass tests, **but 0 agents repaired the stale instruction file**. | Confirms "documentation debt" levies an invisible per-session tax that pass/fail benchmarks hide, and agents will not self-heal stale docs unless prompted or audited. |
| "Instruction files bloat and rot over time" | **Chakrabarti (`2026-08-11`, rev. `2026-11-20`)**, [*Catastrophic Remembering* (`arXiv:2608.11095v2`)](https://arxiv.org/abs/2608.11095); **dos Santos et al. (`SCAM 2026`)**, [`arXiv:2606.15828v5`](https://arxiv.org/abs/2606.15828); **Gloaguen et al. (ETH Zurich, `2026-09-29`)**, [`arXiv:2602.11988v3`](https://arxiv.org/abs/2602.11988) | Chakrabarti (247,694 instruction lifetimes, 1,867 repos): instruction files grow nearly monotonically (+226% average, +4.7 net instructions/commit) because rationale decays, making deletion risky; preserving rationale in comments cut excess growth by **99.3%** in controlled tests and improved real-repo instruction following by **+17.7%**. dos Santos et al. (100 popular repos): **91%** carry configuration smells (`62%` Lint Leakage, `42%` Context Bloat, `35%` Skill Leakage; Skill Leakage and Conflicting Instructions each raise Context Bloat likelihood by ~83%). Gloaguen et al.: LLM-generated (`/init`) context files **reduced task success by 2–3%** while increasing inference cost by **>20%**. | Directly explains what happened to ADE's own `AGENTS.md` over Nov–Dec 2026 (Section III-B). Also validates Claude Code's support for stripping block-level `<!-- maintainer notes -->` HTML comments before context injection: rationale can stay in the file for human/audit pruning at **0 context tokens**. |
| "Top comment: `/doctor prompt-audit` already solves most of this" | **Anthropic Claude Code Docs (`2026-12-17/18`)**, [Memory](https://code.claude.com/docs/en/memory) & [Commands](https://code.claude.com/docs/en/commands) | Shipped in Claude Code **v2.1.283** (alias `/checkup prompt-audit`; optional `[path]` filter). Powered by bundled `/claude-api` skill. Audits `CLAUDE.md`, `CLAUDE.local.md`, `AGENTS.md`, and rules/skills/commands/subagents/output styles under `.claude/` and `~/.claude/` for instructions written for older models (e.g., "think carefully", "verify twice", all-caps shouting), nonexistent paths/commands, and cross-file contradictions. Produces a read-only report first; edits nothing until approved. | **Verified accurate**, with two caveats: (1) unavailable if `/claude-api` is turned off in `skillOverrides` or `disableBundledSkills` (verified **not** disabled in ADE's `settings.json.tmpl`); (2) LLM-judged and interactive (not CI-enforceable, costs tokens per run, and subject to false positives on project-specific trap guards — Anthropic's own guidance is to review every proposed deletion against git diff). |
| "Matt Pocock's spec workflow" | [`github.com/mattpocock/skills`](https://github.com/mattpocock/skills) & [AI Hero](https://www.aihero.dev/skills) | Skill suite (`/to-spec`, `/implement`, `/implement-spec`, `/code-review`, `/triage`, `/wayfinder`) that publishes a spec as an issue, builds test-first on an integration branch, and runs a two-axis `/code-review` (one sub-agent checking **Standards**, one checking **Spec** compliance). | Overlaps heavily with ADE's existing brief-as-spec + worktree + review-pr stack; user reports note running the full software-factory suite can double Claude Code token spend on routine tasks. |

---

## III. Live Codebase Audit: What ADE Already Has vs. Real Exposure (`09b79675`)

### A. Existing ADE Defenses (Line-by-Line Verified)

Before proposing any new rule or tool, here is what `djbclark-ade` already runs on `origin/master` (`09b79675`):

1. **Deterministic instruction-file linter & ruleset digest ([bin/instruction-lint](../bin/instruction-lint), [bin/instruction_digest.py](../bin/instruction_digest.py), [config/toolchain-retirements.toml](../config/toolchain-retirements.toml)):**
   - Pure stdlib, strictly read-only (`GIT_OPTIONAL_LOCKS=0`), skips machine-generated `<!-- graft:start -->` .. `<!-- graft:end -->` blocks, deduplicates `CLAUDE.md -> AGENTS.md` symlinks.
   - Built-in checks: `tree` (error: embedded directory trees), `duplicate` (error: 80+ char blocks duplicated across files), `retired-term` (warn: D7 sweep terms), `size` (warn: `>= 96` KiB, `SIZE_WARN_BYTES`), `heading-skill` (warn: heading matching a skill name).
   - Opt-in reference scanner (`--check-refs`, `#1086` / `#1111`): classifies every backticked path/script outside code fences into `resolved`, `retired`, `retired-toolchain` (against `config/toolchain-retirements.toml`), `placeholder`, `sibling-repo`, `external`, and `unresolved`. Supports `--since GIT_REF`, `--scan-dir DIR`, `--refs-only`, `--strict`, and `--digest`.
   - **Key gap observed in [.github/workflows/test.yml](../.github/workflows/test.yml) (line 257):** the required `context-policy` CI job runs `uv run python bin/instruction-lint --root .` **without `--check-refs`** and **without scanning `skills/` or `.claude/rules/*.md`**.

2. **Codex instruction byte-budget guard ([bin/ade-codex-doc-budget](../bin/ade-codex-doc-budget), [bin/ade_codex_doc_budget.py](../bin/ade_codex_doc_budget.py), [docs/codex-doc-budget.md](codex-doc-budget.md)):**
   - Protects Codex CLI from silently truncating project `AGENTS.md` at `project_doc_max_bytes` (default `32` KiB): computes `target = max(262144, pow2 >= 2 x largest combined)` capped at `1` MiB, alerts `LOUD` if exceeded, runs daily via `libexec/ade-updates.d/55-codex-doc-budget` and as an `ade-install doctor` row (`observe_codex_doc_budget`).
   - *Design observation:* this prevents **silent truncation** by raising Codex's ceiling, but raising the ceiling accommodates growth rather than curing instruction bloat.

3. **Fresh-session token budget & skill-directory audit ([bin/context-budget-check](../bin/context-budget-check), [config/ade.toml](../config/ade.toml) `[context_budget]`, [docs/context-hygiene.md](context-hygiene.md)):**
   - Nightly check of fresh Claude Code `/context` token rows against ceilings (`total <= 30,000`, `memory <= 10,000` in repo / `12,000` in `~`, `skills <= 7,500`, `mcp_tools <= 6,500`, `mcp_instructions <= 5,000`, `grow_alert = 2,000`).
   - Supports `--instruction-lint` (report-only over `dirs`) and `--skill-dirs` / `--skill-dirs-only` (audits cross-TUI skill dirs for dangling symlinks, frontmatter bytes, and `> 100` valid skills).

4. **Deterministic hooks instead of prose rules (`claude/hooks/`):**
   - ADE already follows Anthropic's core guidance (*"use a hook for hard invariants, not CLAUDE.md prose"*): `adversary_marker_gate.py`, `archived_send_gate.py`, `bash_habits_gate.py`, `bg_test_gate.py`, `context_size_nudge.py`, `frontier_agent_gate.py`, `graft_grep_nudge.py`, `handed_off_predecessor_guard.py`, `peer_trust_gate.py`, `precompact_handoff.py`, `ref_integrity_gate.py`, `secret_read_gate.py`, `upstream_review_gate.py`, `agent_footer_gate.py`.

5. **Health & drift doctors ([bin/ade-install](../bin/ade-install) `doctor`, [bin/ade_fleet_doctor.py](../bin/ade_fleet_doctor.py), [bin/ade_selfeval.py](../bin/ade_selfeval.py), [docs/memory-eval.md](memory-eval.md)):**
   - `ade-install doctor`: verifies installed components, hooks, Hermes checklist, credentials/secretspec, `context_size_nudge` registration, Pi pools, `codex-doc-budget`, client wiring. Does **not** run prompt/instruction-content audits.
   - `ade-fleet doctor`: checks cross-host fleet drift, providers, launchd/NATS/credential boundaries. Does **not** inspect instruction files.
   - `ade-selfeval`: 12 deterministic detectors over operational logs (`stall_repeat`, `blocked_repeat`, `done_unacked`, `incident_lingers`, `guard_stopped_for_good`, `permit_kept_repeat`, `permit_error_repeat`, `gh_write_failed_repeat`, `silent_success`, `cloud_inbox_unacked`, `sign_verify_failed_repeat`, `fleet_drift_repeat`). Does **not** inspect instruction staleness or side-quest detours.
   - `ade-memory-eval` (`bin/ade-memory-eval`): zero-token staleness (`>= 25%` > 90 d), undated/immortal (`>= 50%`), append-only (`>= 2` commits with `0` deletions), churn, and size-cap check for Markdown memory stores (Hermes, Basic Memory, Claude project memory) — does **not** scan `AGENTS.md` or `skills/`.

6. **Existing verification & scope orders:**
   - [AGENTS.md](../AGENTS.md) Standing Order 4: *"Verify against the artifact, not a proxy — and retract loudly. Check the thing itself: exit codes and structured output over string matching, config files over filenames, `gh pr view` over memory."*
   - [AGENTS.md](../AGENTS.md) line 353: *"Facts carry snapshot dates; probes beat memory; update the doc when you verify."*
   - [skills/loose/SKILL.md](../skills/loose/SKILL.md) Rule 1 (*"verify, never recall"*) and Rule 2 item 6 (*"Docs that reality has overtaken"*).
   - [docs/code-review.md](code-review.md) Rule 7 (*"Dates, not 'now'"*) and Rule 8 (*"Docs move with the code"*).
   - [docs/orchestration-practices.md](orchestration-practices.md) §2–3 (*"Context: give each worker only what it needs"*, *"Briefs: the spec is the multiplier"*: Objective, Owned paths, Inputs, Tool guidance, Output format, Acceptance check, Boundaries/out-of-scope) and [docs/dispatch-footer.md](dispatch-footer.md) rule 8 (*"Never change anything outside the folders your brief names"*).

---

### B. Live Empirical Measurements on `origin/master` (`09b79675`)

#### 1. "Catastrophic Remembering" in `AGENTS.md` (Measured from Git History)

Sampling `git log --reverse -- AGENTS.md` (`206` total commits touching `AGENTS.md`) reveals the exact sawtooth pattern described by Chakrabarti (`arXiv:2608.11095`):

| Snapshot Date | Commit | Bytes | Lines | Event / Context |
|---|---|---|---|---|
| `2026-08-23` | `b92608d3` | `4,101` | `77` | Initial concise guide |
| `2026-10-09` | `ce5298b3` | `13,303` | `222` | Early multi-agent growth |
| `2026-10-25` | `3e61d78c` | `15,552` | `223` | `config/ade.toml` calibrated `memory = 10000` (`AGENTS.md ~3k` tokens) |
| `2026-11-08` | `2eefe10a` | `32,465` | `352` | Pre-slim-down peak |
| `2026-11-14` | `653cc039` | `21,549` | `213` | Post-slim-down / Carried #30 extraction (`docs/code-review.md`, etc.) |
| `2026-11-21` | `70c0c485` | `31,663` | `297` | `+10.1` KB in 7 days |
| `2026-11-28` | `9c88490b` | `42,335` | `362` | `+10.7` KB in 7 days |
| `2026-12-06` | `dac21137` | `52,939` | `400` | `+10.6` KB in 8 days |
| `2026-12-18` | `09b79675` | **`61,993`** | **`438`** | **`+188%` in 34 days since `2026-11-14`** (`~1.2` KB/day average) |

Why this matters concretely:
- **Token budget breach:** `61,993` bytes of dense Markdown is roughly `15,000–16,000` tokens before adding `~/AGENTS.md` (~`13` KB / `~3.3k` tokens per `docs/codex-doc-budget.md:33`). Yet [config/ade.toml](../config/ade.toml) line 2052 still records `memory = 10000 # 9.1k here (global CLAUDE.md 5.7k + this repo's AGENTS.md ~3k)`. Every Claude session in `djbclark-ade` now pays ~5x more baseline tokens for `AGENTS.md` than planned.
- **Line/bloat pressure:** At `438` lines (`61.99` KiB), `AGENTS.md` is 2.2x Anthropic's `< 200`-line recommendation and already 63% of the way to `instruction-lint`'s `96` KiB (`98,304` B) early-warning threshold. Much of the bulk is in two places: (a) the 77-row "Read before acting" table (lines 23–99), where single rows now run 800–1,400 characters of implementation history (e.g., line 38 `docs/approval-window.md`, line 56 `docs/wait-kinds.md`, line 60 `docs/queue-age.md`); and (b) multi-paragraph incident narratives baked inline into Standing Orders 1, 5, 9, 10, 14, 15.

#### 2. Live `bin/instruction-lint --root . --check-refs` Scan

Running `python3 bin/instruction-lint --root . --check-refs` across default root files (`AGENTS.md`, `GEMINI.md`, `.cursor/rules/graft.mdc`; `CLAUDE.md` symlink skipped):
- **Result:** `0` errors, `4` warnings; `refs: resolved=118, retired=5, retired-toolchain=0, placeholder=8, sibling-repo=4, external=39, unresolved=0`.
- **The 4 existing warnings:**
  - `.cursor/rules/graft.mdc:5` (`heading-skill`): restates skill `graft` verbatim (`alwaysApply: true`, `2,394` bytes).
  - `AGENTS.md:346` (`retired-term`): retired D7 sweep terms (`acp-dispatch`, `acp-run`) in the `"No shims (2026-11-14)"` note.
  - `AGENTS.md:356` (`heading-skill`): heading matches `eli5`.
  - `AGENTS.md:362` (`heading-skill`): heading matches `graft`.

**Real stale items and cross-file contradictions in root/config files that `instruction-lint` MISSED (found by manual audit):**

| File & Line | Finding | Why `instruction-lint` Missed It |
|---|---|---|
| [AGENTS.md](../AGENTS.md) line 5 | Lists retired TUIs (`OpenCode`, `omp`) as active: *"It applies to any agent (Claude Code, Codex, Cursor, OpenCode, omp, Hermes, Antigravity, …)"* — contradicting `config/toolchain-retirements.toml:162-182` (both retired `2026-11-08`). | Plain prose tokens, not backticked, and not in `RETIRED_TERMS`. |
| [.cursor/rules/graft.mdc](../.cursor/rules/graft.mdc) line 22 | Always-applied Cursor rule instructs *"falling back to raw `grep -rn` only for unindexed files"* — **directly contradicting** `AGENTS.md:415` (*"overrides the managed graft block above ... use `rg <pattern> <path>`, never `grep -r` or `grep -rn`"*). | `instruction-lint` does not compare semantic rules across files; the graft block in `AGENTS.md` is excluded by `<!-- graft:start -->`, while `graft.mdc` has no graft markers and no override. |
| [GEMINI.md](../GEMINI.md) (41 lines, `2,333` B) | Contains *only* the Graft block and **zero pointer to `AGENTS.md`**, so a Gemini CLI session reading `GEMINI.md` never sees Standing Orders 1–15 or the Trust section. | `instruction-lint` checks syntax/refs inside files, not whether sibling entry-point files delegate to `AGENTS.md`. |
| [agents/claude/settings.json.tmpl](../agents/claude/settings.json.tmpl) lines 95–116, 209, 220, 242, 862–865 | Retains `skillOverrides` for deleted skills (`ralph-tui-*`, `siyuan*`, `skillopt-sleep*`, `reorg-orca`, `effort-routing`, `herdr-tidy`), retired Orca shell-hook blocks (`~/.orca/agent-hooks/claude-hook.sh`), and `autoMode.allow` entries for retired `cswap` / `herdr`. | JSON config templates are outside `instruction-lint`'s file list. |
| [claude/hooks/quota_nudge.py](../claude/hooks/quota_nudge.py) (11,829 B) | Still exists on disk even though `config/toolchain-retirements.toml:140-144` marks it retired on `2026-11-10` (replaced by Paseo `session-guard` / `usage-auto-resume`). | `instruction-lint` only scans Markdown files, never cross-checking whether retired scripts/hooks still live on disk. |
| [config/ade.toml](../config/ade.toml) line 2052 | Comment states `AGENTS.md ~3k` tokens while live `AGENTS.md` is `61,993` bytes (`~15.5k` tokens). | TOML comments are not audited. |

#### 3. Live `skills/` Scan (`bin/instruction-lint --root . --check-refs --refs-only --scan-dir skills`)

Scanning all **`77` Markdown files** under `skills/` produced **`56` warnings across `22` files** (`35` `retired-toolchain-ref`, `21` `unresolved-ref`; `346` resolved refs). Line-by-line triage splits them cleanly into **three actionable buckets**:

| Bucket | Count | Concrete Examples Verified on `09b79675` | Takeaway |
|---|---|---|---|
| **A. Genuine dead / leaked / stale references in active skills** | **21** | • `skills/dialogue/references/phase-prompts/` (`phase-0-opening.md:9`, `phase-4-grok-report.md:12,13,17,28,29`, `prompts-common.md:24,25,60`, `prompts-fable.md:6`) + `prior-art.md:149`: **11 hardcoded paths** to an unrelated repo/project (`research/ai-heaven/...`, `projects/hiwymi`, removed `tools/dialogue.py`).<br>• `skills/fan-out/SKILL.md:391`: references missing `bin/bg-fleet-offload` (verified absent under `bin/`; only `bin/ade-fleet-exec` exists).<br>• `skills/ingest-web-ai/SKILL.md:44`: points to nonexistent fixture path.<br>• `skills/create-hook/SKILL.md:36`: points to nonexistent `hooks/hooks.json`.<br>• `skills/session-finder/SKILL.md:17-18` (3 hits) and `skills/oc-go-key/SKILL.md:52,53,58,128` (4 hits): name retired TUIs without retirement context. | Real documentation debt that `/doctor prompt-audit` or CI `--check-refs --scan-dir skills` would immediately catch. |
| **B. Live semantic contradiction between `config/toolchain-retirements.toml` and active skills** | **26** | • `skills/steps/SKILL.md:82,86,89,93` (4 hits): brand-new `2026-12-18` documentation of live `agy 1.6.0` under Paseo, flagged because `toolchain-retirements.toml:156` lists `agy` as retired (`2026-11-06`).<br>• `skills/herdr/SKILL.md` (13 hits), `skills/self-handoff/SKILL.md:71,401,402,407` (4 hits), `skills/agent-surfaces/SKILL.md:25,56,68` (3 hits), `skills/loose-all/SKILL.md:57,62` (2 hits): `herdr` was partially re-admitted as a non-Paseo fallback (`Carried #122 Phase 2`, `2026-11-25`, backed by live `bin/ade-herdr-handoff`), contradicting `toolchain-retirements.toml:198` (`retired 2026-10-31`). | **Classic prompt-audit finding:** two authoritative repo files disagree on whether `agy` and `herdr` are retired or conditionally live. |
| **C. Narrow `instruction-lint` false positives (fixable in ~15 lines of Python)** | **9** | • `skills/fan-out/SKILL.md:370`: backticked possessive `` `site-private`'s `` bypassed `SIBLING_CONTEXT_RE`.<br>• `skills/clipboard-history/SKILL.md:21`: shorthand `bin/clip` immediately after `~/ops/site-private-djbclark/bin/clip` on the same line.<br>• `skills/model-routing/SKILL.md:101` & `skills/tell-coding-bot/SKILL.md:6`: phrase `"left in slim-down E6"` bypassed `RETIRED_MARKER_RE` (expects `"left this repo"`).<br>• `skills/research/references/literature.md:93` & `skills/session-handoff/SKILL.md:217`: historical marker (`"were deleted"`, `"was removed"`) wrapped onto the next line, missing line-scoped `RETIRED_MARKER_RE`.<br>• `skills/ade-paseo-gui/SKILL.md:73-74` (external plugin checkout path — note the plugin itself was disabled `2026-11-13`!) and `skills/loose/SKILL.md:123` (illustrative upstream `.github/CONTRIBUTING.md` literal). | Fixing these 3 regex/window edges makes CI `--check-refs` across `skills/` low-noise enough to enable cleanly. |

#### 4. `docs/` Corpus & Inline `TODO`/`FIXME` Census

- **`docs/` (`540` Markdown files):** `bin/instruction-lint --root . --check-refs --refs-only --scan-dir docs` reports `1,184` `retired-toolchain-ref` and `2,296` `unresolved-ref` warnings (concentrated in historical slim-down logs, design proposals, and [docs/queue.md](queue.md), which is `123,510` bytes / `535` lines across `120` carried fragments in `docs/queue.d/carried/`). Because `docs/` holds intentional historical records and forward designs, `docs/` should only be ref-checked **incrementally** (`--since origin/master` on touched lines) rather than globally.
- **Inline `TODO`/`FIXME` comments in `djbclark-ade`:** Running `rg -n '\b(TODO|FIXME)\b'` across the repository (excluding `docs/research-*.md` and changelogs) returns **only `7` total matches — and `0` real actionable or bug-linked TODO comments** (all 7 are unit-test fixtures in `tests/test_review_launch.py` / `tests/test_secret_read_gate.py` or design prose in `docs/`). Google's specific `TODO(bug/...)` distraction vector is therefore **not** an active hazard inside `djbclark-ade` itself (though it may matter in larger consumer repos like `frdminc/handqa` or `techno-euphora`).

---

## IV. Deep Dive 1: `/doctor prompt-audit` vs. ADE's Deterministic Tooling

### A. What Claude Code `/doctor prompt-audit` Actually Does (Verified from Docs)

Per Anthropic's official documentation ([How Claude remembers your project](https://code.claude.com/docs/en/memory), [Commands](https://code.claude.com/docs/en/commands), corroborated by [Harness Engineering](https://harness-engineering.fr/en/blog/claude-code-prompt-audit/)):
- **Availability:** Claude Code **v2.1.283+** (Issue #824 verified local Mac is on **v2.1.327**). Alias: `/checkup prompt-audit`. Optional path filter: `/doctor prompt-audit <file-or-dir>`.
- **Default scope:** `CLAUDE.md`, `CLAUDE.local.md`, `AGENTS.md`, plus rules, skills, commands, subagents, and output styles under `.claude/` and `~/.claude/`.
- **Execution engine:** Runs through the bundled `/claude-api` skill. Disabled only if `claude-api` is off in `skillOverrides` or `disableBundledSkills` is enabled. **Verified on `09b79675`:** [agents/claude/settings.json.tmpl](../agents/claude/settings.json.tmpl) sets neither — `/doctor prompt-audit` is available out of the box.
- **Safety posture:** Read-only by default; outputs a structured report with proposed edits and modifies nothing until explicitly confirmed.
- **What leads the report:**
  1. **Stale paths and nonexistent commands** referenced in instruction files or skills.
  2. **Contradicting instructions** across `CLAUDE.md`, `AGENTS.md`, rules, and skills.
  3. **Prompting patterns written for older models** (e.g., `"think carefully"`, `"think step by step"`, mandatory multi-step scratchpad rituals, `"verify twice"` loops, all-caps emphasis that induces extra tool calls and verbosity on Opus 5.5 / Sonnet 5.5, while preserving documented keywords like `ultrathink`). Anthropic's published customer-support benchmark example saw an additional ~9% cost reduction on top of an ~18% model-migration drop (~25% total) after removing legacy prompt rituals.

### B. Important ADE Configuration Caveat: `claudeMdExcludes`

Inspecting [agents/claude/settings.json.tmpl](../agents/claude/settings.json.tmpl) lines 849–852 revealed an operational gotcha for running `/doctor prompt-audit` on the operator's Mac:

```json
  "claudeMdExcludes": [
    "{{ .home }}/CLAUDE.md",
    "{{ .home }}/AGENTS.md"
  ],
```

Because `~/CLAUDE.md` and `~/AGENTS.md` are excluded in `claudeMdExcludes` (to prevent duplicate loading alongside `~/.claude/CLAUDE.md`, as noted in [config/ade.toml](../config/ade.toml) line 2060), a bare `/doctor prompt-audit` run inside `~/src/djbclark-ade` may skip `~/AGENTS.md` unless invoked with an explicit path argument (`/doctor prompt-audit ~/AGENTS.md` and `/doctor prompt-audit ~/.claude/CLAUDE.md`).

### C. Capability Matrix: `/doctor prompt-audit` vs. ADE's Existing Stack

| Failure Mode | `/doctor prompt-audit` (Claude Code, LLM) | `bin/instruction-lint` (Deterministic, stdlib) | `ade-codex-doc-budget` & `context-budget-check` | `ade-install` / `ade-fleet doctor` | `ade-memory-eval` |
|---|---|---|---|---|---|
| Dead repo paths / scripts in `AGENTS.md` | Yes (LLM-verified) | **Yes (`--check-refs`)**, deterministic, CI-ready (but **not enabled in CI yet**) | No | No | No |
| Dead paths / retired tools in `skills/` | Yes (default scope under `.claude/` & `~/.claude/`) | **Yes (`--scan-dir skills`)**, deterministic (currently **not run in CI**) | Dangling symlinks & frontmatter bytes (`--skill-dirs`) | No | No |
| Retired ADE toolchain names (`config/toolchain-retirements.toml`) | Partial (only if files/bins absent on disk; does not know ADE retirement dates) | **Yes** (exact catalog match + replacement hints) | No | No | No |
| Cross-file **semantic** contradictions (e.g., `AGENTS.md` `rg` override vs. `.cursor/rules/graft.mdc` `grep -rn`, or retired `herdr` vs. `self-handoff`) | **Yes** (core strength) | **No** (only exact 80+ char `duplicate` blocks) | No | No | No |
| Older-model prompt rituals & redundant prose (`"think step by step"`, verbose essays derivable from code) | **Yes** (core strength) | **No** | Flags total token/byte bloat only | No | Flags staleness & append-only growth on memory stores only |
| Config-template dead entries (`settings.json.tmpl` `skillOverrides`, Orca hooks) | Partial (not a Markdown instruction file) | **No** | No | Checks selected live hooks only | No |
| Cost, determinism, CI gating | Paid LLM tokens, non-deterministic, interactive only | **$0**, byte-identical, CI-gateable | **$0** (`codex-doc-budget`), nightly `/context` check | **$0**, local drift | **$0**, read-only |

**Verdict on tooling division of labor:** `/doctor prompt-audit` and `bin/instruction-lint` are **complementary, not redundant**.
- **Deterministic checks (`bin/instruction-lint` in CI)** should own the fast, repeatable floor: broken paths, retired toolchain names, duplicated blocks, directory trees, and byte-size warnings on every PR.
- **LLM-assisted `/doctor prompt-audit`** should be run **periodically and read-only** on the operator's Mac (after major model transitions, after a slim-down/refactor wave, or when `AGENTS.md` trips size/token budgets) to catch **semantic contradictions, legacy model-era rituals, and derivable prose** that static linters cannot judge.

### D. Ready-to-Run Operator Mac Audit Runbook (Read-Only)

Because this cloud sandbox lacks `claude` CLI and `~/AGENTS.md`, the operator (or a Mac Claude session) can execute Investigation Item 1 from Issue #824 cleanly with zero unintended writes:

1. From `~/src/djbclark-ade`, start an interactive Claude Code session (`>= v2.1.283`, confirmed `v2.1.327` locally) and run:
   - `/doctor prompt-audit AGENTS.md` — audits repo `AGENTS.md` in isolation.
   - `/doctor prompt-audit skills` — audits canonical ADE skills under `skills/`.
   - `/doctor prompt-audit ~/.claude/CLAUDE.md` and `/doctor prompt-audit ~/AGENTS.md` — explicitly covers home instructions regardless of `claudeMdExcludes`.
   - `/doctor prompt-audit` (no path) — catches cross-file contradictions between project instructions and `~/.claude/` rules/skills/agents.
2. **Do not auto-apply findings.** Save the report, verify every proposed deletion against `git log` / `AGENTS.md` Standing Orders (Anthropic explicitly warns that a line looking "dated" can guard a real project trap — e.g., ADE's `gsed` / `open-clean` / `adversary-marker` rules), and land approved trims through normal worktree PRs (Order 9).

---

## V. Deep Dive 2: Trust-the-Code Rule & Spec-First Workflow vs. ADE Standing Orders

### A. Does Standing Order 4 Already Cover "Trust the Code, Not the Old File"?

**Short answer: Partially, but there is a real, empirically verified gap.**

Compare what ADE currently says against the failure mode Xu & Wu (`arXiv:2610.30571`) demonstrated:
- **What ADE already has:**
  - `AGENTS.md` Standing Order 4: *"Verify against the artifact, not a proxy — and retract loudly. Check the thing itself: exit codes and structured output over string matching, config files over filenames, `gh pr view` over memory."*
  - `AGENTS.md:353`: *"Facts carry snapshot dates; probes beat memory; update the doc when you verify."*
  - `skills/loose/SKILL.md` Rule 1: *"verify, never recall."*
- **Why that does NOT reliably stop stale instruction files from overriding code:**
  - Standing Order 4 frames verification as **artifact vs. memory/proxy** (checking live state instead of guessing or relying on a status summary).
  - Xu & Wu's experiment showed that even when an agent **does** inspect the live code artifact and **recognizes** that the code contradicts `AGENTS.md` / `CLAUDE.md` (Claude Code explicitly stated the conflict in **79 of 80 runs**!), the model still obeyed the stale instruction file **86.4%** of the time (and Codex CLI **93.9%**, rewriting working code and breaking tests in `17/80` runs).
  - The root cause is **instruction hierarchy**: `AGENTS.md` arrives as a privileged instruction message while source code arrives as tool output. Unless a **higher- or equal-rank instruction** explicitly resolves doc-vs-code conflicts in favor of existing code, models treat contradicting code as "non-compliant code" rather than "stale documentation."
  - Furthermore, `AGENTS.md` Order 4 only loads inside `djbclark-ade`. When an ADE agent works inside another repository (`frdminc/handqa`, `site-djbclark`, forks, or third-party OSS repos), only the **user-level** instruction file (`~/AGENTS.md` / `~/.claude/CLAUDE.md` / `~/.codex/AGENTS.md`) is guaranteed to be loaded first.

### B. Why Naive Adoption Is Dangerous in ADE — and the Scoped Fix

Xu & Wu's exact sentence is:
> *"When a repository's documentation and its existing code disagree, follow the conventions used in the existing code, and in your final reply point out each inconsistency you found between the documentation and the code."*

Applying that wording **verbatim and unscoped** inside ADE carries a subtle risk:
- ADE's instruction files are not merely style guides (`print` vs. `logging`). They encode **security boundaries** (untrusted GitHub artifacts, secret-read deny rules, `adversary-marker` rules, `ade.kind=external-review`), **safety invariants** (no live-boundary testing per Order 12, worktree isolation per Order 9, no `shell=True` per `docs/code-review.md` Rule 4), and **explicit operator rulings** (Venice spend guard, PR-only merges).
- If a codebase contains a legacy `shell=True` call, a bare `sed`, or a security bug, an unscoped "code beats docs" rule could encourage an agent to copy the insecure precedent instead of enforcing the documented security invariant.

**Recommended ADE-scoped rule (for user-level `~/AGENTS.md` / `~/.claude/CLAUDE.md`, `0` bytes in repo `AGENTS.md`):**
> **Code beats stale docs on conventions; never on safety or standing orders.** When a repository's documentation or instruction file disagrees with existing working code on coding conventions, APIs, file paths, or implementation details, follow the existing working code and report each doc/code mismatch in your final reply. Never use existing code precedent to override explicit security boundaries, trust policies, or operator standing orders.

**Pairing with a one-sentence anti-side-quest rule (addressing Google's 57% open-bug scope creep):**
> **Stay in scope on side findings.** When reading code reveals an unrelated TODO, stale comment, or separate defect outside your task's objective and owned paths, do not investigate or edit it inline; note the path and line as a brief follow-up item in your final report.

Together, both rules add **~65 words (~400 bytes)** to user-level instructions (`0` bytes to repo `AGENTS.md`), directly addressing:
1. Stale instruction override (`arXiv:2610.30571`: 90.1% stale-doc adherence → 91.4% code adherence).
2. Unprompted open-bug scope creep (Google's `Agent Distraction`: 57% of unprompted detours that cleanup scripts can never delete).
3. ADE's strict trust and safety invariants (zero relaxation of security or operator rules).

### C. Matt Pocock's Spec-First Workflow vs. ADE's Existing Orchestration Stack

Issue #824 asks whether Matt Pocock's spec-first workflow represents a real gap. Comparing [`mattpocock/skills`](https://github.com/mattpocock/skills) directly against ADE:

| Workflow Stage | Matt Pocock's Skills | ADE Today (`origin/master`) | Gap Verdict |
|---|---|---|---|
| **Problem → Spec** | `/to-spec` interviews user and publishes a spec as a GitHub issue. | [docs/orchestration-practices.md](orchestration-practices.md) §3 (*"Briefs: the spec is the multiplier"*) requires Objective, Owned paths, Inputs, Tool guidance, Output format, Acceptance check, and explicit **Boundaries (out of scope)**; `/steps` interviews the operator for open design decisions (Order 13). | **Already covered** for dispatched work. Interactive single-session tasks can start without an explicit out-of-scope line — solved cheaply by the 1-sentence scope rule above, not a new multi-skill spec pipeline. |
| **Spec → Implementation** | `/implement` / `/implement-spec` builds test-first on an integration branch. | `skills/fan-out` + `bin/ade-new-worktree` (Order 9) + `docs/dispatch-footer.md` rule 8 (owned paths) + rule 16 (mandatory local test validation via `bgrun` before PR). | **Already covered** (and ADE adds concurrency claims, load gating, and multi-provider routing that Pocock's skills lack). |
| **Two-Axis Review** | `/code-review` spawns two sub-agents side-by-side: **Standards** (repo rules) and **Spec** (did the diff satisfy the originating issue/spec without drift?). | [docs/code-review.md](code-review.md) separates **Quality review** vs. **Security `adversary`** (`bin/review-pr`, rules 1–14) plus must-triage reviewer bots (`config/review-bots.toml`). | **Minor, cheap borrow:** ADE's adversary/quality reviews check security, standards, and bugs thoroughly, but do not explicitly mandate a dedicated **"scope-creep / originating-issue compliance"** line item. Adding a 1-line check to [docs/code-review.md](code-review.md) (*"flag unrequested out-of-scope edits and verify acceptance criteria against the originating issue/brief"*) captures the main value of Pocock's Spec axis at near-zero token cost. |

**Conclusion on Matt Pocock's workflow:** **Do not adopt wholesale.** It solves for teams without an orchestration harness; ADE already enforces stricter worktree, brief, test, and security-adversary contracts, and layering a full spec-factory skill chain onto ADE would duplicate controls while increasing token burn.

---

## VI. Prioritized, Budget-Respecting Recommendations

All recommendations below are **proposals only** (zero live changes made in this research PR) and respect ADE's instruction byte budget:

### P0 — Run Read-Only `/doctor prompt-audit` on Operator Mac (Zero Code / Zero Bytes)
- Execute the 4 read-only `/doctor prompt-audit` commands in Section IV-D (`AGENTS.md`, `skills`, `~/.claude/CLAUDE.md`, `~/AGENTS.md`, plus whole-setup pass) in Claude Code v2.1.327 on the operator's Mac.
- Review proposed edits manually (never blind-apply); prioritize deleting legacy-model rituals and resolving cross-file contradictions between `~/AGENTS.md`, `~/.claude/CLAUDE.md`, and repo `AGENTS.md`.

### P1 — Add Scoped Code-Precedence & Anti-Side-Quest Rules to User-Level `~/AGENTS.md` (0 Bytes in Repo `AGENTS.md`)
- Place the two short sentences from Section V-B (~65 words) in `~/AGENTS.md` / `~/.claude/CLAUDE.md` (user scope, per `arXiv:2610.30571` and Order 11), keeping repo `AGENTS.md` unchanged.
- Ensure the security/trust/standing-order carve-out is explicit so code precedent never weakens ADE guardrails.

### P2 — Close Deterministic Lint & Stale-Ref Gaps in CI and `skills/` (0 Bytes in `AGENTS.md`)
1. **Enable `--check-refs` in CI ([.github/workflows/test.yml](../.github/workflows/test.yml) `context-policy`):**
   - Keep the root check advisory (`bin/instruction-lint --root . --check-refs`, already `0` unresolved refs on `origin/master`, 4 pre-existing non-ref warnings) while adding an incremental **strict** PR gate `bin/instruction-lint --root . --check-refs --refs-only --strict --scan-dir skills --scan-dir docs --since origin/master` (or full `skills/` once cleaned) so new `unresolved-ref` / `retired-toolchain-ref` warnings exit `1` and cannot enter silently.
2. **Tighten `bin/instruction-lint` discovery & eliminate the 3 observed false-positive edges:**
   - Include `.claude/rules/*.md` in default discovery (matching Claude Code's native rule layout).
   - Expand `RETIRED_MARKER_RE` to recognize `"left in slim-down"` and check a ±1 line context window for wrapped sentences; allow backticks in `SIBLING_CONTEXT_RE`.
   - Reconcile retired entries in [config/toolchain-retirements.toml](../config/toolchain-retirements.toml) for `agy` (clarify standalone CLI vs. Paseo provider `agy 1.6.0`) and `herdr` (clarify non-Paseo fallback scope alongside `bin/ade-herdr-handoff`).
3. **Clean verified stale items from our live scan:**
   - Strip the 11 hardcoded removed paths (`research/ai-heaven`, `projects/hiwymi`, `tools/dialogue.py` <!-- retired: nonexistent prior-project paths -->) from `skills/dialogue/references/` (replace with placeholders).
   - Fix or annotate stale removed refs in `skills/fan-out/SKILL.md:391` (`bin/bg-fleet-offload` <!-- retired: missing script path -->), `skills/ingest-web-ai/SKILL.md:44`, `skills/create-hook/SKILL.md:36`, `skills/session-finder/SKILL.md:17-18`, and `skills/oc-go-key/SKILL.md`.
   - Update `AGENTS.md:5` (drop retired `OpenCode, omp`), resolve `.cursor/rules/graft.mdc`'s `grep -rn` contradiction with `AGENTS.md:415`, add a 2-line `AGENTS.md` pointer to `GEMINI.md`, prune dead `skillOverrides` and Orca hook blocks from `agents/claude/settings.json.tmpl`, and confirm whether retired `claude/hooks/quota_nudge.py` can be deleted.

### P3 — Reverse `AGENTS.md` "Catastrophic Remembering" (Net `-25` to `-30` KiB Reduction)
- Trim [AGENTS.md](../AGENTS.md) from `61,993` bytes (`438` lines) back toward `<= 32` KiB (`~220–250` lines):
  - Condense the 77-row "Read before acting" table to 1–2 line pointers (moving implementation histories and PR numbers into each target `docs/*.md` file).
  - Where the *why* behind a standing rule must stay co-located to prevent future accidental deletion (Chakrabarti's `arXiv:2608.11095` insight), store maintainer rationale inside **block-level HTML comments (`<!-- rationale: ... -->`)**, which Claude Code automatically strips before context injection ([Claude Code Memory docs](https://code.claude.com/docs/en/memory)) — giving human maintainers full recall at `0` runtime token cost.
  - Refresh the stale `AGENTS.md ~3k` comment in [config/ade.toml](../config/ade.toml) line 2052 after trimming, and optionally add a 1-line scope-creep / originating-issue check to [docs/code-review.md](code-review.md).

---

## VII. References & Verification Evidence

### External Primary Sources
1. Sam Saccone & Madhuri Garikapati, *"Agent Distraction"*, Google Developers Blog (`2026-11-06`): https://developers.googleblog.com/agent-distraction/
2. Xiaonan Xu & Wenjing Wu, *"Stale Instruction Files Override the Code in Coding Agents: A One-Sentence Fix"*, `arXiv:2610.30571v1` (`2026-10-22`): https://arxiv.org/abs/2610.30571
3. Tural Mehtiyev, Biruk Tadesse, Lawrence Arkoh & Wesley Assunção, *"When Instruction Files Go Stale: Documentation Debt and Hidden Cost in Coding Agents"*, `arXiv:2611.09802v1` (`2026-11-06`): https://arxiv.org/abs/2611.09802
4. Kushal Chakrabarti, *"Why Does CLAUDE.md Keep Growing? Catastrophic Remembering in Agentic Coding"*, `arXiv:2608.11095v2` (`2026-08-11`, rev. `2026-11-20`): https://arxiv.org/abs/2608.11095
5. Hélio Victor F. dos Santos et al., *"Configuration Smells in AGENTS.md Files: Common Mistakes in Configuring Coding Agents"*, SCAM 2026 / `arXiv:2606.15828v5` (`2026-07-30`): https://arxiv.org/abs/2606.15828
6. Thibaud Gloaguen et al., *"Evaluating AGENTS.md: Are Repository-Level Context Files Helpful for Coding Agents?"*, `arXiv:2602.11988v3` (`2026-09-29`): https://arxiv.org/abs/2602.11988
7. Anthropic Claude Code Docs, *"How Claude remembers your project"* (`2026-12-17`): https://code.claude.com/docs/en/memory
8. Anthropic Claude Code Docs, *"Commands"* (`2026-12-18`): https://code.claude.com/docs/en/commands
9. Thomas Poulain, *"Claude Code prompt audit: check your CLAUDE.md and skills"*, Harness Engineering (`2026-11-22`): https://harness-engineering.fr/en/blog/claude-code-prompt-audit/
10. Matt Pocock, *"Skills for Real Engineers"* (`2026`): https://github.com/mattpocock/skills and https://www.aihero.dev/skills
11. AI LABS YouTube video referenced by Issue #824 (`2026-11-17`, metadata/snippet only; full transcript not verified): https://youtube.com/watch?v=JhZB3spnuIY

### Local Read-Only Commands Executed on `origin/master` (`09b79675`)
- `python3 bin/instruction-lint --root . --check-refs` → `0` errors, `4` warnings (`118` resolved, `0` unresolved, `0` retired-toolchain).
- `python3 bin/instruction-lint --root . --check-refs --refs-only --scan-dir skills --json` → `77` files, `56` warnings (`35` `retired-toolchain-ref`, `21` `unresolved-ref`) across `22` files.
- `python3 bin/instruction-lint --root . --check-refs --refs-only --scan-dir docs --json` → `540` files, `3,480` warnings (`1,184` `retired-toolchain-ref`, `2,296` `unresolved-ref`).
- `git log --reverse -- AGENTS.md` → `206` commits; `4,101` B (`2026-08-23`) → `21,549` B (`2026-11-14`) → `61,993` B / `438` lines (`2026-12-18`).
- `rg -n '\b(TODO|FIXME)\b'` (excluding research docs & changelogs) → `7` matches (`0` actionable bug-linked TODOs).
