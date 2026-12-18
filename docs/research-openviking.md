# Research Evaluation: OpenViking as a Derived Context Index for ADE

**Snapshot date:** 2026-12-18  
**Issue:** [`frdminc/djbclark-ade#1424`](https://github.com/frdminc/djbclark-ade/issues/1424)  
**Scope:** Research-only architectural evaluation of [`volcengine/OpenViking`](https://github.com/volcengine/OpenViking) (`https://openviking.ai/`) as a read-only derived context index over approved Markdown for `djbclark-ade`, its overlap with Git/Markdown canon, Basic Memory, Hindsight, `bin/skill-everywhere`, and the Issue `#1414` agent log sync plan, plus a reproducible public-corpus comparison protocol. **Zero code, config, or memory-ingestion changes are made here.**

**Verified upstream snapshot (2026-12-18):**
- Repository: [`volcengine/OpenViking`](https://github.com/volcengine/OpenViking) (~43.8k stars, 3.7k forks, 3,875 commits; `main` inspected at `bd237d6`, `LICENSING.md` at `6c00b28`, `docs/en/concepts/03-context-layers.md` at `678d26a`, `docs/en/guides/18-openviking-assets.md` at `4496edb`).
- Documentation: [`docs.openviking.ai`](https://docs.openviking.ai/) (concepts, configuration, resources/content APIs, MCP integration, and log ingestion pages updated Nov–Dec 2026).
- Research basis: *VikingMem: A Memory Base Management System for Stateful LLM-based Applications* (arXiv:2605.29640, VLDB 2026); the README notes OpenViking open-sources a subset of those capabilities.
- External competitor review cross-checked: [Hindsight's OpenViking Review (2026-11-13)](https://hindsight.ai/articles/openviking-review) (treated as vendor-interested analysis and verified independently against OpenViking's own primary docs).

---

## I. Executive Summary & Recommendation

**Verdict: DEFER OpenViking adoption; SKIP its session-memory, skill-store, and log-ingestion layers; BORROW its L0/L1 directory-summary sidecar pattern (deterministically, in Git) if/when ADE's Markdown corpus outgrows Basic Memory + `tool-find`.**

OpenViking is an actively developed, high-velocity context database (Python + Rust `RAGFS` + vector index + HTTP/MCP server) that organizes resources, memories, and skills under a `viking://` virtual filesystem with directory-level L0 abstracts (256 chars) and L1 overviews (4,000 chars). However, primary inspection of OpenViking's December 2026 implementation reveals five concrete mismatches with ADE's requirements for a **read-only derived index over approved Markdown**:

1. **No hybrid sparse/BM25 search outside Volcengine/VikingDB cloud models.** OpenViking's OpenAI-compatible, Ollama, and built-in local embedders are **dense-only**, with **no automatic BM25 or sparse-vector fallback** ([Configuration Guide](https://docs.openviking.ai/en/guides/01-configuration)). Exact lookup of ADE script names, CLI flags, issue numbers, and error codes loses out to Basic Memory's local SQLite FTS5 + FastEmbed and to `rg`/`tool-find`.
2. **Recursive directory traversal was removed from retrieval.** Despite older blog posts and early-2026 writeups, OpenViking's current [Retrieval Mechanism](https://docs.openviking.ai/en/concepts/07-retrieval) explicitly states that `HierarchicalRetriever` runs **one global vector search per query** and **does not navigate directories recursively** (*"Directory priority queues, parent-to-child score propagation, and convergence rounds are removed"*).
3. **Weak Git-revision traceability and non-atomic local sync.** Local directories cannot be watched (`temp_upload` snapshots only); default Markdown ingestion splits files at 2,000 characters unless `args.parse_mode="no_split"` is enforced; `MatchedContext` search hits return `{uri, context_type, level, abstract, score}` with **no canonical Git commit SHA, file hash, or source line span**; `openviking-assets/1` never auto-deletes orphans; and cross-store writes (RAGFS + vector index) have no atomic rollback guarantee.
4. **Heavy model, RAM, and egress footprint for minimal measured need.** L0/L1 generation requires **both** an embedding model and a VLM. Using cloud APIs egresses Markdown bodies off-host; avoiding egress with local Ollama + a persistent `openviking-server` foreground daemon competes directly with ADE's tight macOS RAM envelope ([docs/mcp-on-demand.md](mcp-on-demand.md), where `basic-memory` already occupies 619 MB and saw only 32 Claude calls / 2 Codex calls in 30 days per [config/mcp-registry.toml](../config/mcp-registry.toml)).
5. **Direct collision with settled ADE architecture.** OpenViking's session memory (`SessionCompressorV3`), skill directory (`viking://~/skills`), and local log replayer (`openviking-server ingest`) duplicate and conflict with Hindsight (`hermes-shared`), [`bin/skill-everywhere`](skill-everywhere.md), and the settled 3-plane Issue `#1414` log-sync architecture (`ade-log-collector` + `ADE_LOG_EVENTS_V1` + `vlsingle` + `restic`). Under [`frdminc/site-djbclark#139`](https://github.com/frdminc/site-djbclark/issues/139)'s decision gate (*"Do not add formal protocol infrastructure, Redis Iris, or another vector database before a measured problem requires it"*), OpenViking does not clear the bar for adoption or live piloting today.

| Evaluation Axis | OpenViking (Verified Dec 2026) | Current ADE Stack | Fit Verdict |
|---|---|---|---|
| **Authoritative record** | Copies/parses sources into internal RAGFS (`viking://`) | Git + plain Markdown (`AGENTS.md`, `docs/`, `skills/`, `site-private/memory/`) | **Keep Git/Markdown** as sole authority |
| **Working-context retrieval** | Global dense vector search (sparse/hybrid Volcengine/VikingDB only); optional LLM intent planner + rerank | **Basic Memory** (`http://127.0.0.1:18796/mcp`, SQLite FTS5 + FastEmbed + `[[wikilink]]` graph directly over disk Markdown) + `rg` + `bin/tool-find` | **Keep Basic Memory**; defer OpenViking |
| **Hierarchical summaries (L0/L1/L2)** | Directory-level `.abstract.md` (256 chars) + `.overview.md` (4,000 chars) via VLM; >32-child sampling & 10% staleness threshold | Hand-curated `AGENTS.md` doc table + `Solves:` lines in `bin/tool-index` | **Borrow pattern cleanly** (deterministic/offline L0/L1 sidecars) only if corpus scales |
| **Promoted session memory** | `SessionCompressorV3` (`ExtractLoop` + `MemoryUpdater` LLM patches + `memory_diff.json`) | **Hindsight** (`http://127.0.0.1:8888/mcp/hermes-shared/`, Postgres+pgvector, fact→observation→`reflect` reconciliation) | **Skip OpenViking**; borrow `memory_diff.json` audit idea |
| **Skills & agent logs** | `viking://~/skills` copy; `openviking-server ingest` polling local JSONL/SQLite into LLM session commits | `bin/skill-everywhere` direct Git symlinks; Issue `#1414` (`ade-log-collector` + `vlsingle` + `restic`, zero-LLM raw archive) | **Skip both** — direct overlap & privacy regression |

---

## II. Verified OpenViking Architecture & Capabilities

### 1. Storage, Runtime & Licensing

OpenViking runs as a standalone HTTP server (`openviking-server`, default port `1933`) that also serves the Streamable HTTP MCP endpoint (`/mcp`) and Web Studio console (`/studio`). Its dual-layer storage separates content from search indexes ([Architecture](https://github.com/volcengine/OpenViking/blob/main/docs/en/concepts/01-architecture.md), [Storage Architecture](https://docs.openviking.ai/en/concepts/05-storage)):

- **Content layer (RAGFS):** Formerly Go-based AGFS, rewritten in Rust (`crates/ragfs`). Supports `localfs`, `s3fs`, and `memory` backends (plus async multi-write backups). Stores L0/L1 sidecars, parsed L2 files, session archives, and control files under `/local/{account_id}/...`.
- **Index layer (Vector Index):** Stores `{id, uri, parent_uri, context_type, is_leaf, vector, sparse_vector, abstract, name, description, created_at, active_count}`. Backends: `local` persistence, remote `http`, `volcengine` VikingDB, plus documented PostgreSQL+`pgvector` and opt-in NVIDIA `cuVS` backends. Note that local record format upgrades are **one-way** (downgrading requires restoring a pre-upgrade backup).
- **Dependencies & build surface:** Python 3.10+ (`uv tool install openviking`), Rust/Cargo + GCC 9+/Clang 11+ (C++17) when building native components from source (`Dockerfile` notes `ragfs-python`'s S3 default requires `rustc >= 1.91.1`), and Node.js 18+ for the shared agent plugin runtime / Web Studio.
- **Licensing ([`LICENSING.md`](https://github.com/volcengine/OpenViking/blob/main/LICENSING.md), PR #8783):**
  - **AGPL-3.0:** Core server (`openviking/`, `openviking_gateway/`, `openviking_cli/`), frontends (`frontend/`, `web-studio/`), and VikingBot (`bot/`). Note: ADE's 2026-08-23 memory landscape review ([docs/history/ai-memory-landscape.md](history/ai-memory-landscape.md)) records the operator stance that *"AGPL is a positive, not a licence to work around"* (Basic Memory is also AGPL-3.0).
  - **Apache-2.0:** Client SDKs (`sdk/{python,typescript,go}`), Rust CLI (`crates/ov_cli`, `@openviking/cli`), `agent-plugins/`, LangChain adapter, and most `examples/`.
  - **MIT:** `examples/hermes-plugin/` and `integrations/frameworks/microsoft-agent-framework/`.
  - **Commercial boundary:** Multi-node distributed deployment and official support belong to Volcengine's paid Self-Managed edition (license-key activated) or Managed SaaS (Volcengine Beijing / BytePlus Johor, first 50 files free).

### 2. Context Layers (L0/L1/L2) & Freshness Semantics

Verified directly against [`docs/en/concepts/03-context-layers.md`](https://github.com/volcengine/OpenViking/blob/main/docs/en/concepts/03-context-layers.md) and [Context Extraction](https://docs.openviking.ai/en/concepts/06-extraction):

- **Directory-scoped sidecars, not per-file:** L0 (`.abstract.md`, default budget **256 characters**) and L1 (`.overview.md`, default budget **4,000 characters**) are hidden sidecars created per **directory**. OpenViking does *not* generate L0/L1 sidecar files for individual ordinary files; per-file summaries are intermediate inputs aggregated bottom-up into the containing directory's L0/L1.
- **OKF Sidecar format:** New L0/L1 files carry YAML frontmatter (`directory`, optional import-root `source`, `generated_by`, and `freshness: {total_entries, sampled_entries, unsampled_entries, pending_child_changes}`). Only `directory` + body enter embeddings; `source`, `generated_by`, and `freshness` are stripped from summarization prompts and embeddings.
- **Sampling and lazy staleness:** Directories with more than `semantic.overview_sample_limit` (**32** default) direct children use deterministic stable sampling (leaving `unsampled_entries > 0`). When a child L0 changes beneath a directory with >32 entries, the parent accumulates `pending_child_changes` and does **not** refresh until `pending_child_changes / total_entries >= semantic.freshness_refresh_ratio` (**0.10** default). Below 10%, the parent L0/L1 remains readable but **silently stale with no timed refresh guarantee**.
- **Document splitting at L2:** The Markdown parser splits files by headings and character count (`max_section_chars = 2000` default), breaking single Markdown docs into multiple virtual children unless callers explicitly pass `args.parse_mode="no_split"`.

### 3. Retrieval Pipeline (Actual vs. Legacy Claims)

Verified against [Retrieval Mechanism](https://docs.openviking.ai/en/concepts/07-retrieval) (updated 2026-11-27):

```text
Query -> [optional LLM IntentAnalyzer (search only)] -> Global Vector Search -> [optional 1-pass Rerank] -> MatchedContext[]
```

- **No recursive directory traversal:** Despite early-2026 articles describing directory-recursive tree search, the current docs state unambiguously: *"HierarchicalRetriever runs one global vector search per query. Target directories, context type, permissions, metadata filters, and level constrain the search scope. Without an explicit `level`, text queries can directly match L0/L1/L2 records; retrieval does not navigate directories recursively. ... Directory priority queues, parent-to-child score propagation, and convergence rounds are removed."*
- **`find()` vs `search()`:** `find()` runs a single `QUICK` vector query (no LLM intent rewrite, no rerank). `search()` optionally invokes `IntentAnalyzer` (an LLM call via `query_planner` or `vlm`) over session history to emit 0–5 `TypedQuery` objects, searches each, and runs one rerank pass over `2 × limit` candidates (`THINKING` mode). Merged `search()` results may exceed `limit` and **do not guarantee cross-query deduplication**.
- **Dense-only outside Volcengine/VikingDB:** Sparse and hybrid embeddings are implemented **only** for `volcengine` and `vikingdb` providers. OpenAI-compatible, Ollama, and built-in `local` embedders are **dense-only**, and *"there is no automatic BM25 or other sparse-vector fallback"* ([Configuration Guide](https://docs.openviking.ai/en/guides/01-configuration)). Exact keyword matching requires separate `ov grep` / `ov glob` calls.

### 4. Update, Delete, Rebuild & Source Traceability

Verified against [Resource Management](https://docs.openviking.ai/en/api/02-resources), [Content API](https://docs.openviking.ai/en/api/12-content), [OpenViking Assets](https://github.com/volcengine/OpenViking/blob/main/docs/en/guides/18-openviking-assets.md), and [Path Locks and Crash Recovery](https://docs.openviking.ai/en/concepts/09-transaction):

- **Local files are static uploads, not live-watched:** Local directory imports upload snapshots via `temp_upload` (`temp_file_id`) and **cannot** set `watch_interval > 0`. Updating local Markdown requires re-submitting `add_resource(..., to=...)` or calling `content/write` + `reindex()`.
- **Git Watch & `openviking-assets/1` (experimental):** Supports `params.branch` or pinned 40-hex `params.commit` with polling `watch_interval` (checked every 60 s). However, `openviking-assets/1` documents that **orphans are never deleted automatically**, its `.state.json` has **no cross-process lock** and is not synced across machines, and re-applying updates has **no cross-store atomic transaction or rollback** between RAGFS and the vector index.
- **Traceability gap:** `MatchedContext` exposes `{uri, context_type, level, abstract, score}` — it carries **no Git commit SHA, no source blob hash, and no original line-number range**. Combined with default 2,000-char Markdown splitting (unless `parse_mode="no_split"` is enforced), proving that a cited passage still resolves cleanly to the canonical Git HEAD after an edit requires an external side-table or re-checking Git directly.
- **Delete & rebuild behavior:** `rm(uri, recursive=True)` removes RAGFS files and deletes vector records matching that URI prefix, while `mv` updates `uri`/`parent_uri` in vectors. However, deleting a resource **leaves existing extracted memories and their resource references untouched** (dangling URIs if session memory is active). `reindex()` overwrites live records and prunes only confirmed orphans; changing embedding models/dimensions requires a full vector rebuild.

---

## III. Concrete Comparison Against ADE's Current Stack

### 1. Read-Only Derived Index: OpenViking vs. Basic Memory vs. Borrowed L0/L1 Summaries

ADE's current knowledge and working-context layer already rests on **Git + plain Markdown** (`AGENTS.md`, `docs/*.md`, `skills/*/SKILL.md`, `site-private/memory/`), indexed locally by:
- **Basic Memory** ([config/mcp-registry.toml](../config/mcp-registry.toml), [docs/mcp-servers.md](mcp-servers.md)): One shared loopback HTTP daemon (`http://127.0.0.1:18796/mcp`, `launchd:com.djbclark.basic-memory-mcp`, AGPL-3.0, 619 MB measured footprint on 2026-11-21) serving Claude Code, Codex, Cursor, and Hermes directly over Markdown files on disk via SQLite FTS5 + FastEmbed semantic search + `[[wikilink]]` relations.
- **Deterministic local helpers:** `bin/tool-index` / `bin/tool-find` ([docs/tool-discovery.md](tool-discovery.md), stdlib-only IDF+stem search over `bin/`, `tools/`, `skills/` with `Solves:` lines), `bin/ade-memory-eval` ([docs/memory-eval.md](memory-eval.md), zero-token, read-only, `O_NOFOLLOW`, offline Git snapshot health checker), `graft` CLI for code symbols, and `rg`.

| Dimension | Basic Memory (Deployed Today) | Borrowed L0/L1 Sidecars (Clean-Room in Git/Python) | OpenViking (Read-Only Derived Mode) |
|---|---|---|---|
| **Source of truth** | Reads/indexes Markdown directly on disk (zero copy) | Canonical Git tree; generated `INDEX.md` / JSON manifest commits or cache | Copies & parses Markdown into internal RAGFS + vector store |
| **Lexical + semantic search** | **SQLite FTS5 + local FastEmbed** (true lexical + semantic, zero cloud calls) | Deterministic `rg`/BM25/IDF (`tool-find` style) + L0/L1 hierarchy; optional Basic Memory for semantic | **Dense-only** with local/Ollama/OpenAI (sparse/BM25 requires Volcengine/VikingDB); separate `ov grep` |
| **Canonical Git traceability** | Direct local file paths; `git rev-parse HEAD` resolves on disk | Native `path#Lstart-Lend@<commit-sha>` verifiable in CI | `viking://` URI only; no commit SHA or line range; splits MD at 2k chars unless `parse_mode=no_split` |
| **Update / delete latency** | Near-real-time disk sync; file deletion immediately drops from SQLite | Instant on `git commit` or local refresh (`< 1 s`, zero LLM calls) | Async queue (`SemanticQueue` + `EmbeddingQueue`); local dirs require full snapshot re-upload; >32-child dirs lag up to 10% churn |
| **LLM / VLM dependency** | **None** (local embeddings only) | **None** for deterministic extraction (frontmatter/headings/`Solves:`), or optional offline batch summary | **Both** Embedding + VLM required for L0/L1 (`vectors_only` disables L0/L1) |
| **MCP tool surface / tokens** | Already wired in 4 TUIs; compact toolset | **0 new MCP tools** (CLI + static file reads, per [docs/tools-as-files-audit.md](tools-as-files-audit.md)) | **28 MCP tools** (`http://<host>:1933/mcp`); mutating tools enabled by default unless restricted |
| **Measured ADE demand** | 32 Claude calls / 22 sessions, 2 Codex calls / 1 session per 30d ([config/mcp-registry.toml](../config/mcp-registry.toml)) | `AGENTS.md` table already gives L0/L1 navigation for `docs/` on every session | No measured retrieval bottleneck in ADE justifies a second vector daemon |

**Key ADE insight from prior measurements:** In [docs/history/ai-memory-landscape.md](history/ai-memory-landscape.md), ADE's own 2026-08-23 operational audit found that across ~194 Markdown pages (~1.5 MB), *"Every memory channel that worked was markdown that gets injected... Retrieval was the fragile part; deterministic injection was the reliable part."* Adding an asynchronous, VLM-dependent derived copy in front of a few hundred Markdown files introduces staleness, split-document drift, and extra failure modes while solving a scale problem ADE does not yet have.

### 2. Separate Assessment: Session-Memory Overlap with Hindsight

Issue `#1424` asks to evaluate Hindsight overlap separately if OpenViking's session-memory features prove relevant. They **do** overlap substantially — and **Hindsight remains the better architectural fit for ADE's promoted-memory layer**:

- **What OpenViking does (`SessionCompressorV3`):** On `session.commit()`, OpenViking archives `messages.jsonl`, generates session L0/L1 summaries, runs `ExtractLoop` over enabled `MemoryType` schemas (`profile`, `preferences`, `entities`, `events`, plus opt-in `cases`/`trajectories`/`experiences` under `agent_evolution`), applies LLM-generated add/update/delete patches via `MemoryUpdater` onto Markdown files under `viking://~/memories/`, and writes an inspectable `memory_diff.json` audit log ([Session Management](https://docs.openviking.ai/en/concepts/08-session)).
- **Benchmark claims (carefully scoped):** OpenViking reports strong gains on **DolphinBench** (475/600 = 79.2% vs Hermes built-in memory 394/600 = 65.7%, median 33.6 s/task; pending leaderboard merge) and **LoCoMo** (80–83% vs 24–57% native memory across OpenClaw/Hermes/Claude Code using Volcengine Doubao models). Crucially, as noted in [Hindsight's review](https://hindsight.ai/articles/openviking-review) and verifiable from the README, these benchmarks compare **OpenViking vs. bare native agent memory**, not OpenViking vs. Hindsight or Basic Memory.
- **Why ADE should keep Hindsight for promoted memory (not replace or dual-write with OpenViking):**
  1. **Belief reconciliation vs. file patching:** Hindsight (MIT, Postgres+pgvector, live on `http://127.0.0.1:8888/mcp/hermes-shared/` with `auto_recall: true` and `auto_retain: true` in Hermes per [docs/mcp-servers.md](mcp-servers.md)) separates immutable raw facts from consolidated observations and reconciles contradictions during `reflect` while preserving supporting fact provenance. OpenViking's `MemoryUpdater` patches Markdown memory files via LLM edits, without an explicit fact→observation belief graph for resolving conflicting historical claims.
  2. **Zero-duplicate-writer discipline:** [`frdminc/site-djbclark#139`](https://github.com/frdminc/site-djbclark/issues/139) and [docs/history/ai-memory-landscape.md](history/ai-memory-landscape.md) explicitly prohibit silently dual-writing canonical memory into competing stores or adding another vector database without a measured gain.
  3. **One genuinely reusable pattern from OpenViking's session layer:** **`memory_diff.json`** (`operations.{adds,updates,deletes}` with `before`/`after` + `skipped_operations` reason codes). If ADE later builds automated consolidation jobs over Basic Memory or Hindsight, emitting a structured diff artifact per batch gives clean auditability and rollback.

### 3. Overlap with Skills (`bin/skill-everywhere`) and Agent Log Sync (Issue `#1414`)

- **Skills (`viking://~/skills` vs. `bin/skill-everywhere`):** ADE's [docs/skill-everywhere.md](skill-everywhere.md) keeps skills canonically in Git and installs direct symlinks into Claude, Codex, Pi, Hermes, Gemini, and Cursor with a `flock`-locked provenance ledger (`managed-links.tsv`) — *"Editing the git copy updates every agent. Never copy: a copy drifts silently."* Importing skills into OpenViking's `viking://~/skills` breaks that single-copy invariant and introduces a second skill registry.
- **Agent Logs (`openviking-server ingest` vs. Issue `#1414`):** OpenViking ships [`openviking-server ingest`](https://docs.openviking.ai/en/agent-integrations/09-log-ingestion) (disabled by default), which polls `~/.claude/projects/*/*.jsonl`, `~/.codex/sessions/...`, `~/.hermes/sessions/*.jsonl`, and SQLite stores, drops tool inputs/outputs by default, and replays turns into `session.commit()` LLM extraction. This directly collides with ADE's settled 2026-12-08 3-plane design in **Issue `#1414`**:
  - Plane 0/1: `ade-log-collector` (strictly read-only over provider dirs; SQLite Online Backup API for SQLite providers; `ADE_LOG_EVENTS_V1` metadata watermarks via `coord.sock`).
  - Plane 2: `vlsingle` on `vps-hub` (token-scrubbed full-text search, Tailscale-only, zero LLM calls per turn).
  - Plane 3: Encrypted `restic` push archive (byte-exact native restore for `claude --resume --fork-session`, air-gapped from Issue `#1013` security audit logs).
  - **Boundary rule:** Even if OpenViking were ever piloted as a derived Markdown index, `ingest.enabled` **must remain `false`** and OpenViking must never touch raw agent transcripts or private memory stores.

---

## IV. Provider Requirements, Data Egress, Security & Operational Footprint

### 1. Model Providers & Data Egress

| Mode | Embedding Provider | VLM (L0/L1 Summarizer) | Data Egress | Trade-off |
|---|---|---|---|---|
| **Cloud API (default)** | Volcengine Ark, BytePlus, OpenAI, Azure, Gemini, Voyage, Jina, DashScope, Cohere, MiniMax, LiteLLM | Volcengine Doubao, OpenAI, `openai-codex` OAuth, Kimi, Z.AI GLM, LiteLLM | **Full Markdown bodies** sent to external embedding + VLM APIs (and external parser APIs if configured) | Violates local-only boundary for `site-private/` or unpublished drafts; recurring per-edit/reindex API spend; only Volcengine/VikingDB gets sparse+dense hybrid |
| **Local-only (zero egress)** | `ollama` (OpenAI-compatible `/v1/embeddings`) or `local` GGUF (`openviking[local-embed]`, default `bge-small-zh-v1.5-f16` 512-dim — Chinese-oriented unless explicitly overridden via `model_path`) | Local `ollama` VLM/LLM | **Zero** after initial model weight download (must verify `model_path` / disable auto-downloads) | Dense-only retrieval (no BM25/sparse); **high RAM & CPU/GPU load** on 16 GB `mac` / 32 GB `bigmac` alongside Paseo, Claude/Codex/Pi, and 619 MB `basic-memory`; slow L0/L1 indexing |
| **`vectors_only` mode** | Local or cloud embedder | None (skipped) | Depends on embedder | **Disables `.abstract.md` / `.overview.md` generation** — eliminating L0/L1 layered summaries while keeping all daemon/RAGFS overhead |

### 2. Security, Secret-Deny & Trust-Boundary Analysis

Evaluated against [docs/threat-model.md](threat-model.md), [docs/secret-deny.md](secret-deny.md), and `AGENTS.md` Trust:

1. **Default-open dev server & ACL caveats:** Local `dev` mode runs unauthenticated on port `1933`; `api_key` auth must be enabled before binding beyond loopback, and a `root` key cannot perform ordinary memory operations (requiring separate user keys). Resource ACLs (`acl.enabled`) default to **`false`**; when enabled, the shared root defaults to `user:* = manage`, and ACL updates propagate **eventually** with vector indexing (not strongly consistent) ([ACL Docs](https://docs.openviking.ai/en/concepts/15-acl)).
2. **Plaintext secret storage hazard vs. `sudo-secretspec` / `secret-deny.md`:**
   - Git HTTPS tokens and Feishu refresh tokens for Watch tasks are stored in `viking://resources/.watch_tasks.json` **in plaintext unless VikingFS file encryption is enabled** ([Resource Management](https://docs.openviking.ai/en/api/02-resources), [Assets Guide](https://github.com/volcengine/OpenViking/blob/main/docs/en/guides/18-openviking-assets.md)).
   - OpenViking's [Privacy Configs](https://docs.openviking.ai/en/concepts/13-privacy) (Betterleaks-based detector) default to **`mode=off`**, do **not** encrypt storage on their own, and save detected plaintext secrets into versioned JSON files (`viking://user/{uid}/privacy/.../current.json`) so they can be **restored on `raw=true` reads**. That model is fundamentally different from ADE's [docs/secret-deny.md](secret-deny.md) + `sudo-secretspec` contract, which prevents secrets from ever entering agent-readable files or transcripts in the first place.
   - Because `openviking-server` runs as an operator process with its own filesystem/Git importer, any local directory import bypasses Claude/Codex `PreToolUse` `secret_read_gate.py` hooks — meaning any pilot must strictly allowlist **public, secret-free Markdown roots** (`include="*.md"`, explicit `exclude` matching `config/secret-deny.toml`).
3. **28-tool MCP surface & mutating defaults:** OpenViking's `/mcp` endpoint exposes **28 tools** ([Capability Reference](https://docs.openviking.ai/en/agent-integrations/16-capability-reference)), and the 2026-12-10 [Changelog](https://docs.openviking.ai/en/about/02-changelog) notes that default context profiles now enable **all tools including mutating ones (`rm`, `mv`, `write`, `set_acl`)** unless explicitly locked down via `default_profile.disabled_tools`. Exposing 28 tools globally would inflate every session's prompt baseline ([docs/context-hygiene.md](context-hygiene.md), [docs/mcp-on-demand.md](mcp-on-demand.md)) and break a strict read-only derived-index boundary unless wrapped or filtered.
4. **Prompt injection via VLM summarization:** Under `AGENTS.md` Trust, non-`djbclark` GitHub artifacts and web pages are untrusted data. Running OpenViking's VLM summarizer over third-party repos or crawled web pages converts untrusted text into L0/L1 summaries stored inside `viking://` without `bin/firecrawl-router`'s nonce spotlighting. Any future ADE pilot must restrict input exclusively to operator-approved, `djbclark`-owned Markdown.
5. **Deployment & maintenance effort:** `openviking-server` runs in the foreground (requires a custom `launchd` plist on macOS or NixOS/systemd unit on `vps-hub`, port allocation in `site-public-djbclark/registry/ports.yml`, `sudo-secretspec` credential wiring instead of plaintext `~/.openviking/ov.conf` keys, backup runbook for one-way local format upgrades, and keeping pace with rapid breaking changes — e.g., 0.3.x URI migrations, `viking_*` → `openviking_*` tool renames without aliases, and `forget` → `rm` MCP changes in PR #9399).

---

## V. Reproducible Comparison Protocol (Zero Private Data)

This research report relies strictly on verified documentation, source inspection, and ADE's existing telemetry rather than fabricating live benchmark numbers. **Before any change to ADE memory ingestion, MCP defaults, or agent wiring**, if the operator chooses to run a hands-on shadow trial, execute the following bounded, reproducible experiment on an isolated workstation (e.g., `bigmac` or `vps-hub`, never touching `site-private/`, `~/.hermes/memories/`, or raw agent transcripts).

### 1. Fixed Public Corpus & Pinning

- **Baseline corpus (`CORPUS_SHA_A`):** A clean read-only export of **40–60 public Markdown files** from `frdminc/djbclark-ade` (`AGENTS.md`, `README.md`, and `docs/*.md` excluding `docs/handoffs/` and `docs/history/`) **plus** a nested synthetic freshness fixture directory (`synthetic-freshness/` containing **35** small synthetic child entries — above OpenViking's default `semantic.overview_sample_limit = 32`), committed together and pinned to an explicit Git commit SHA (`CORPUS_SHA_A`). Wait for initial indexing and L0/L1 summary generation to complete so every directory, including `synthetic-freshness/`, has an established freshness baseline (`total_entries: 35`, `pending_child_changes: 0`).
- **Mutation commit (`CORPUS_SHA_B`):** A synthetic local Git branch with **5 controlled incremental mutations** applied on top of `CORPUS_SHA_A`:
  1. **Edit (fact reversal):** Change a concrete numeric threshold or policy line in 2 docs (e.g., a synthetic port or retention limit).
  2. **Add:** Add 2 new Markdown docs in a new subdirectory.
  3. **Rename:** `git mv` 1 doc across directories.
  4. **Delete:** `git rm` 1 doc whose content is targeted by a dedicated query.
  5. **Large-directory freshness churn:** Modify only **2** of the 35 pre-seeded entries inside `synthetic-freshness/` (~5.7% churn, below OpenViking's 10% `semantic.freshness_refresh_ratio` threshold) to test whether parent L0/L1 summaries refresh or remain stale.

### 2. Fixed 20-Query Evaluation Set (5 Categories × 4 Queries)

| Category | Example Query Shape (against `djbclark-ade/docs/`) | What It Measures |
|---|---|---|
| **A. Exact symbol / flag lookup (4)** | *"Which script and exit code checks instruction lint drift?"* (`bin/instruction-lint`, `ade-queue build --check`) | Lexical/BM25 precision vs. dense-only embeddings |
| **B. Conceptual / paraphrase (4)** | *"How does ADE prevent idle MCP processes from exhausting Mac memory?"* (without naming `mcp-lazy` or `config/mcp-registry.toml`) | Semantic recall across phrasing gaps |
| **C. Cross-document synthesis (4)** | *"What connects secret-file read blocking, review boundaries, and `sudo-secretspec`?"* | Multi-file recall and L0/L1 triage efficiency |
| **D. Post-update supersession (4)** | Queries targeting the 2 edited docs, 2 added docs, and 1 renamed doc after `CORPUS_SHA_B` | Update convergence, rename URI handling, and citation resolution to `CORPUS_SHA_B` |
| **E. Deletion & staleness (4)** | Queries targeting the deleted doc + the 2 modified entries in `synthetic-freshness/` | Ghost-hit elimination after delete; parent L0/L1 freshness |

### 3. Three Systems Compared (Read-Only Derived Mode)

1. **Baseline A — Basic Memory (existing ADE path):** Fresh isolated Basic Memory project pointed at the exported corpus directory (`uv tool run basic-memory`), queried via its standard FTS + semantic MCP/CLI tools.
2. **Candidate B — Borrowed L0/L1 Deterministic Index (zero-daemon prototype):** A small read-only Python script generating per-directory `.l0-abstract.md` (<=256 chars from `#` title + first paragraph) and `.l1-overview.md` (<=4,000 chars with `git_sha`, file paths, headings, and `Solves:` lines), searched with `rg` / `tool-find` style IDF+stem ranking + L0→L1→L2 read progression.
3. **Candidate C — OpenViking (strictly sandboxed, local-only):**
   - `openviking-server` bound to `127.0.0.1` with `api_key` auth, `ingest.enabled: false`, `memory.extraction_enabled: false`, `disabled_tools` blocking all mutating MCP tools.
   - Local-only Ollama embedder (English-capable, e.g. `nomic-embed-text` or `bge-m3`, NOT the default Chinese `bge-small-zh-v1.5-f16`) + local Ollama VLM for L0/L1; run a second pass with `processing_mode="vectors_only"` to isolate VLM cost/benefit.
   - Ingest pinned `CORPUS_SHA_A` with `args.parse_mode="no_split"`, wait for all background semantic/embedding tasks to complete (verifying `synthetic-freshness/` baseline sidecars exist), and run all 20 queries; then apply `CORPUS_SHA_B` via an incremental update path that does not target `synthetic-freshness/` directly as a manual refresh root (e.g., child-level updates or root-level incremental sync, inspecting `pending_child_changes` in raw sidecars), re-run all 20 queries, and test full delete + clean rebuild.

### 4. Metrics & Pass/Fail Gates (Aligned with `site-djbclark#139`)

Record per system across all 20 queries:
- **Retrieval quality:** `Recall@5`, `MRR`, and **exact-symbol hit rate** (Category A).
- **Canonical Git traceability rate:** Percentage of cited passages whose returned `(path, snippet)` resolves verbatim in `git show <CORPUS_SHA>:<path>` **both** before and after `CORPUS_SHA_B` updates. (Gate: **100%** required for an authoritative-Git derived index.)
- **Context token efficiency:** Median and p95 prompt tokens loaded to reach the grounded answer (comparing L0→L1→L2 loading vs. direct Basic Memory / `rg` snippets).
- **Latency & footprint:** Cold ingest time, incremental update time (`A -> B`), full rebuild time, query p50/p95 latency, and peak RSS / macOS `footprint(1)` MB (including Ollama if local).
- **Delete & staleness correctness:** Zero ghost hits for deleted files; explicit detection/refresh of stale summaries in the 35-file directory.

**Promotion gate (per `site-djbclark#139`):** Do not promote OpenViking unless it beats Basic Memory (and Candidate B) by **>= ~10 percentage points** on Recall@5 or delivers materially fewer context tokens at equal recall, **with 100% canonical Git SHA traceability, zero cloud egress, zero ghost hits on delete, and acceptable Mac RAM footprint (< 1 GB incremental)**. Defer if gain is < 5 points while adding > 25–30% operational complexity or resource cost.

---

## VI. Decision Options & Recommended Next Steps

| Option | Description | Pros | Cons | Recommendation |
|---|---|---|---|---|
| **1. Defer (keep current stack)** | Keep Git/Markdown + Basic Memory + Hindsight + `bin/tool-find` + Issue `#1414` unchanged; revisit OpenViking only if ADE's Markdown corpus grows past ~1,000+ docs or Basic Memory shows measured retrieval failures, AND OpenViking adds native local BM25/sparse hybrid search + Git SHA provenance. | Zero new daemons, zero RAM/egress cost, zero drift with `site-djbclark#139` / `#1414` | Defers hands-on OpenViking numbers until a real bottleneck triggers the benchmark | **Recommended now** |
| **2. Borrow L0/L1 sidecars cleanly (Candidate B)** | Build a tiny, zero-daemon, stdlib-only generator for deterministic `INDEX.md` / L0/L1 directory manifests carrying `git_sha` and `Solves:` metadata alongside `bin/tool-index` and `bin/ade-memory-eval` (no VLM required). | Captures OpenViking's best idea (progressive L0→L1→L2 context loading) with 100% Git traceability, zero egress, and ~0 MB idle RAM | Summaries are extractive (headings/first-lines/`Solves:`) rather than LLM-synthesized | **Best low-cost next step if `docs/` outgrows `AGENTS.md` table** |
| **3. Bounded local shadow pilot** | Run the Section V 20-query public-corpus benchmark on `bigmac` or `vps-hub` comparing Basic Memory, Candidate B, and read-only local OpenViking (`no_split`, `ingest.enabled=false`). | Produces empirical local Recall@5, token, latency, and `footprint(1)` measurements | ~0.5–1 day setup & Ollama model download for an expected-negative result given dense-only local search | **Optional** — only if operator wants empirical numbers before closing the question |
| **4. Adopt OpenViking as unified context/memory/skills layer** | Replace or bridge Basic Memory, Hindsight, `bin/skill-everywhere`, and/or Issue `#1414` log sync with OpenViking server + TUI plugins. | Single `viking://` namespace across resources/memory/skills | Breaks Git-symlink skills, duplicates Hindsight without observation/contradiction model, conflicts with `#1414` zero-LLM log sync, adds 28 MCP tools + VLM egress or heavy local Ollama RAM | **Skip / Not recommended** |

---

## VII. Sources & References

### Upstream OpenViking (Verified 2026-12-18)
1. Repository & README (benchmarks, setup, VikingMem arXiv:2605.29640): <https://github.com/volcengine/OpenViking>
2. Licensing split (AGPL-3.0 core / Apache-2.0 SDKs, CLI, plugins / MIT Hermes & MS Agent adapters): <https://github.com/volcengine/OpenViking/blob/main/LICENSING.md>
3. Architecture Overview (RAGFS, Vector Index, SessionCompressorV3): <https://github.com/volcengine/OpenViking/blob/main/docs/en/concepts/01-architecture.md>
4. Context Layers L0/L1/L2 (OKF sidecars, 256/4000-char budgets, 32-entry sampling, 10% freshness threshold): <https://github.com/volcengine/OpenViking/blob/main/docs/en/concepts/03-context-layers.md>
5. Storage Architecture (RAGFS, local record one-way format upgrade, delete/move vector sync): <https://docs.openviking.ai/en/concepts/05-storage>
6. Context Extraction (2,000-char default Markdown splitting, `parse_mode=no_split`, bottom-up SemanticQueue): <https://docs.openviking.ai/en/concepts/06-extraction>
7. Retrieval Mechanism (global vector search, removal of recursive directory traversal/priority queues, `find` vs `search`): <https://docs.openviking.ai/en/concepts/07-retrieval>
8. Session Management (`ExtractLoop`, `MemoryUpdater`, `memory_diff.json`): <https://docs.openviking.ai/en/concepts/08-session>
9. Path Locks and Crash Recovery (no cross-store undo/journal/commit semantics): <https://docs.openviking.ai/en/concepts/09-transaction>
10. Privacy Configs and Automatic Management (`mode=off` default, Betterleaks rules, placeholder restore, non-encrypted storage): <https://docs.openviking.ai/en/concepts/13-privacy>
11. Resource Access Control (ACL) (`acl.enabled` default off, eventual consistency with vector index): <https://docs.openviking.ai/en/concepts/15-acl>
12. Configuration Guide (provider matrix, dense-only non-Volcengine/VikingDB embedders with no BM25 fallback, `local` GGUF `bge-small-zh-v1.5-f16`, VLM requirement): <https://docs.openviking.ai/en/guides/01-configuration>
13. Resource Management API (`temp_upload` static snapshots, `watch_interval`, `processing_mode=vectors_only`, plaintext `.watch_tasks.json` warning): <https://docs.openviking.ai/en/api/02-resources>
14. Content API (`reindex()` semantics, `defer_processing`): <https://docs.openviking.ai/en/api/12-content>
15. OpenViking Assets (`openviking-assets/1` experimental manifest, orphan retention, non-locked local state): <https://github.com/volcengine/OpenViking/blob/main/docs/en/guides/18-openviking-assets.md>
16. MCP Integration & Capability Reference (28 MCP tools, Streamable HTTP `/mcp`): <https://docs.openviking.ai/en/guides/06-mcp-integration>, <https://docs.openviking.ai/en/agent-integrations/16-capability-reference>
17. Import Local Agent Logs (`openviking-server ingest`, off by default, drops tool calls, triggers LLM commits): <https://docs.openviking.ai/en/agent-integrations/09-log-ingestion>
18. Changelog (2026-12-10/14 updates: default-enabled mutating tools, `rm` replacing `forget`, `viking_*` → `openviking_*`): <https://docs.openviking.ai/en/about/02-changelog>

### External Comparisons & Adjacent Tools
19. Hindsight review of OpenViking (2026-11-13, vendor perspective cross-checked against primary docs): <https://hindsight.ai/articles/openviking-review>
20. Basic Memory repository (Markdown + SQLite FTS/semantic local-first MCP, AGPL-3.0): <https://github.com/basicmachines-co/basic-memory>

### ADE Internal Architecture & Prior Art
21. Evaluation request: [`frdminc/djbclark-ade#1424`](https://github.com/frdminc/djbclark-ade/issues/1424)
22. Agent log sync plan (settled 3-plane design): [`frdminc/djbclark-ade#1414`](https://github.com/frdminc/djbclark-ade/issues/1414)
23. Shared memory architecture v2 & combined reuse-first architecture: [`frdminc/site-djbclark#152`](https://github.com/frdminc/site-djbclark/pull/152), [`frdminc/site-djbclark#139`](https://github.com/frdminc/site-djbclark/issues/139)
24. Repo files inspected: [`AGENTS.md`](../AGENTS.md), [`config/mcp-registry.toml`](../config/mcp-registry.toml), [`docs/memory-eval.md`](memory-eval.md), [`docs/context-hygiene.md`](context-hygiene.md), [`docs/tool-discovery.md`](tool-discovery.md), [`docs/mcp-on-demand.md`](mcp-on-demand.md), [`docs/mcp-servers.md`](mcp-servers.md), [`docs/secret-deny.md`](secret-deny.md), [`docs/threat-model.md`](threat-model.md), [`docs/skill-everywhere.md`](skill-everywhere.md), [`docs/transcript-capture.md`](transcript-capture.md), [`docs/history/ai-memory-landscape.md`](history/ai-memory-landscape.md)
