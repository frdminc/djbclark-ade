# Research: `zzet/gortex` as a local code-intelligence graph engine vs `graft` (2026-12-18)

**Status:** Research only (Issue `#1058`). No binaries installed, no runtime or configuration changes, no edits outside this document. All upstream facts and measurements were verified against primary sources on `2026-12-18`; re-probe version-sensitive items (especially worktree memory fixes in `v0.64.14+`) before acting.

**Verdict:** **Pilot alongside `graft`** — strictly scoped, **CLI-first query engine** (zero MCP tool schemas, zero auto-installed hooks, zero `gortex init` repo mutations, no secret-bearing repos until Gortex reads go through ADE's secret-deny list; edits remain on normal claimed-worktree tools), gated on hard RAM/PSS and matched-task token/cost benchmarks on ADE's own repositories. **Do not replace `graft` yet.**

---

## 1. Executive summary

[`zzet/gortex`](https://github.com/zzet/gortex) (Go + CGO tree-sitter, Apache-2.0, latest release `v0.64.14` as of December 2026) is an actively maintained, local-first, multi-repository code-intelligence daemon and CLI/MCP engine covering 258 languages/grammars across three extraction tiers. Compared to ADE's current `@nanonets/graft` (now upstream [`trailhq/Trail-Code`](https://github.com/trailhq/Trail-Code), MIT, Node.js, 28 languages + Vue/Svelte/Astro), Gortex directly solves several real ADE pain points:

- **Zero working-tree pollution for indexing:** Graph state lives outside repositories in `~/.gortex/store/store.sqlite` (no per-repo `graft/` cache, no `.gitignore`/`.ignore` edits, no `--no-refresh` footgun during read-only adversary reviews).
- **No `SessionEnd` hook:** Eliminates the Claude Code 1.5 s `SessionEnd` cancellation class tracked in Carried `#102`.
- **Native multi-harness adapters:** Ships 21 agent adapters (including Claude Code, Codex, Cursor, Pi, Oh My Pi, Hermes, and Antigravity), removing the need for hand-maintained wrapper shims like Carried `#81`.
- **Cross-repository graph & deeper analysis:** Multi-repo API contract matching (HTTP, gRPC, GraphQL, NATS/Kafka/Redis, WebSocket, env vars, OpenAPI, Temporal), precomputed depth-3 blast radius, AST structural search, dataflow/taint paths, and deep indexing for Markdown, YAML, TOML, JSON, Nix, C/C++, TypeScript, Python, Go, Rust, and Swift.

However, four concrete, evidence-backed blockers prevent replacing `graft` today:

1. **Daemon memory footprint on multi-worktree hosts:** Upstream's own memory diagnosis ([`zzet/gortex#999`](https://github.com/zzet/gortex/issues/999)) measured **5.42 GiB idle / 7.88 GiB peak** macOS physical footprint for 1 primary checkout + 4 linked worktrees (and **~2.80–2.85 GiB** Linux PSS with a **6.38–6.43 GB** first-linked-worktree spike), while an independent December 2026 audit of `v0.64.12` on Django measured **~4.0 GB resident daemon RAM** and a **~1.1 GB SQLite store** for a 77 MB repo. On ADE's 32 GB Mac — where `docs/mcp-on-demand.md` Phase 2a just removed `graft mcp` to reclaim 1.9–3.3 GB during swap pressure — an unconstrained Gortex daemon could erase those savings. Coordinator LRU parking (`#1061`) and full physical-memory attribution (`#1310`) remain open for `v0.64.14+`.
2. **End-to-end token economy is unproven and can regress under MCP + hooks:** Gortex's "up to 50× fewer tokens per response" claim comes from an 8-query identifier microbenchmark against `rg` + whole-file reads (`BENCHMARK.md`), while `BENCHMARK-SWE.md` remains an empty TBD template. An independent controlled Claude Code test on `v0.64.12` ([Elon Zito, 2026-12-03](https://medium.com/@simsketch/gortex-claude-code-i-measured-the-tokens-with-and-without-it-67d7ba49ad9a), 60 graded Django runs) found Gortex used **2.61× more total tokens** (`gortex init`) and **3.51× more total tokens** (full setup) than plain Claude Code, driven by ~4,500-character `SessionStart` injection, 21 mounted MCP tool schemas, hook deny-retry loops, and large `explore`/`impact` responses.
3. **Worktree-ownership, `secret-deny`, & external-input boundary friction:** Gortex makes source editing (`edit_file`, `write_file`, `rename_symbol`, `batch_edit`) a first-class daemon feature across all tracked repos without checking ADE's claimed-worktree ownership (`AGENTS.md` Standing Order 9 / `ade-git-guard`). While `AGENTS.md` Trust covers peer-agent trust between our own internal agents (no inter-agent sandbox or cross-repo read confinement is required between trusted ADE agents), `docs/secret-deny.md` (`config/secret-deny.toml` + `claude/hooks/secret_read_gate.py`) is a separate control that keeps secret files out of agent transcripts; because `gortex call` runs on Gortex's unconfined operator channel and would bypass `secret_read_gate`, **no secret-bearing repos may be tracked in any Gortex pilot until Gortex reads go through ADE's secret-deny list**. Keeping edits on normal worktree tools remains necessary for single-writer ownership, and two 2026 repo-confinement CVEs (`CVE-2026-62964` write escape fixed in `v0.55.0` on `2026-06-28`; `CVE-2026-87003` symlink read escape fixed in `v0.63.0` on `2026-08-05`) remain relevant specifically when reviewing untrusted external repos or PRs (`docs/review-boundary.md`).
4. **Config-wiring collision & CFEngine gap:** Running `gortex install` or `gortex init` overwrites/merges user and repo agent configs (`.mcp.json`, `~/.claude.json`, `~/.codex/config.toml`, `~/.cursor/mcp.json`, `~/.hermes/config.yaml`, `AGENTS.md`, `CLAUDE.md`, skills), directly colliding with `config/mcp-registry.toml`, `bin/skill-everywhere`, `agents/claude/settings.json.tmpl`, and `bin/ade-install doctor`. In addition, **CFEngine `.cf` policy files are not among Gortex's 258 languages** (though CFEngine's C core is in the bespoke tier).

---

## 2. Architecture, footprint, and repository fit

### 2.1 Engine architecture and on-disk layout

Verified from [`zzet/gortex` README](https://github.com/zzet/gortex), [`docs/onboarding.md`](https://github.com/zzet/gortex/blob/main/docs/onboarding.md), [`docs/installation.md`](https://github.com/zzet/gortex/blob/main/docs/installation.md), and [`SECURITY.md`](https://github.com/zzet/gortex/blob/main/SECURITY.md):

- **Implementation:** Go 1.26+ (99.6% Go), compiled with CGO for vendored tree-sitter C grammars (`github.com/alexaandru/go-sitter-forest`). Persistence uses pure-Go `modernc.org/sqlite` (no CGO for SQLite). Unpacked binary size observed on macOS arm64 (`v0.64.12`): ~322 MB (includes 257/258 built-in grammars and an embedded 3.8 MB GloVe-50d model).
- **Daemon & storage:** One long-living per-user daemon (`gortex daemon start --detach`, or OS-supervised via `launchd` `com.zzet.gortex.plist` / `systemd` `com.zzet.gortex.service`) serves all MCP/CLI clients over a `0600` Unix socket inside a `0700` directory, with optional loopback/authenticated HTTP (`/v1/*` REST + Streamable HTTP `POST /mcp`).
  - Graph store: `~/.gortex/store/store.sqlite` (or `$XDG_CONFIG_HOME` / `$XDG_DATA_HOME` layout).
  - Savings sidecar ledger: `~/.gortex/sidecar.sqlite`.
  - Global config (repo roster, workspaces, operator policies): `~/.gortex/config.yaml` and `~/.gortex/.gortex.yaml`.
  - Per-repo files are **not required** for indexing (`gortex track <path>` stores everything under `~/.gortex/`), though `gortex init` writes repo-level configs and optional `.gortex.yaml` / `.gortex/` notebooks.
- **Live updates & worktrees:** Per-repo `fsnotify` (`MultiWatcher`) updates the SQLite store incrementally; daemon restarts reopen SQLite and re-index only mtime-changed files (documented ~200 ms restart on warm store, minutes on very large cold stores). Linked git worktrees are auto-discovered as overlay coordinators (`NewCheckoutCoordinator`) over their primary checkout's base graph (`docs/agents.md`).

### 2.2 Cold-build speed, disk size, and RAM reality

| Source / Workload | Files / Nodes | Cold Index | Incremental / Query | Disk Store | Memory Reported |
|---|---:|---:|---:|---:|---:|
| Upstream README: `zzet/gortex` (Apple Silicon) | 430 files / 5,583 nodes / 53,830 edges | 3.4 s (127 files/s) | ~200 ms daemon restart | — | 52 MB **Go peak heap** |
| Upstream README: `microsoft/vscode` (Apple Silicon) | 10,762 files / 204,501 nodes / 808,902 edges | ~1 min (143 files/s) | — | — | 580 MB **Go peak heap** |
| Upstream README: `torvalds/linux` (Apple Silicon) | 70,333 files / 1,690,174 nodes / 6,239,570 edges | ~3 min (300 files/s) | — | — | 5.07 GB **Go peak heap** |
| Upstream `BENCHMARK.md`: `nestjs` fixture (M3 Max, SQLite) | 32 files / 250 nodes / 582 edges | 137.7 ms | 150.4 ms incr; 2.3 ms search p95; 0.76 ms impact p95 | 3.3 MB (incl. WAL) | 4.7 MB retained Go heap |
| Independent audit (`v0.64.12`, M5 Max): Django (~77 MB checkout) | Django repo | 47.2 s (init-only) / 64.3 s (full, shared load) | — | **~1.1 GB** | **~4.0 GB resident RAM** |
| Upstream [`#999`](https://github.com/zzet/gortex/issues/999): 1 primary + 4 linked worktrees (macOS historical) | Multi-worktree load | — | — | — | **5.42 GiB idle / 7.88 GiB peak** physical footprint (8–16 wt: 7.9–8.6 GiB) |
| Upstream [`#999`](https://github.com/zzet/gortex/issues/999): 0→4 linked worktrees (Linux 16 GiB cgroup, `v0.64.12` diag) | 2,153 files / 189k nodes / 952k edges | — | — | — | **~2.80–2.85 GiB PSS** at 4 wt; **6.38–6.43 GB** spike at 1st linked wt |

**Why OS footprint greatly exceeds Go heap:** As documented in [`zzet/gortex#999`](https://github.com/zzet/gortex/issues/999), `modernc.org/sqlite` allocates its page cache via `modernc.org/libc` outside Go heap accounting (default 32 MiB `cache_size` + 256 MiB `mmap_size` per pooled connection, up to `min(NumCPU, 4)` connections per store), and tree-sitter uses CGO allocations. Both count toward macOS physical footprint / Linux PSS without appearing in Go `HeapAlloc`. Standing Go soft limit defaults to `RAM/4` (1 GiB floor, 8 GiB ceiling), and `#999` also found a Linux cgroup v2 hierarchy bug (`gc_tune.go`) that misread host RAM instead of the container/unit limit. Note also that Gortex's default `semantic.enabled: true` spawns installed language servers (`tsserver`, `pyright`, `gopls`, etc.) on `PATH`; in ADE's `docs/mcp-on-demand.md` §12.1, two full `tsserver` instances on `paseo` alone consumed **4.1–4.2 GB each**, so any Gortex pilot on ADE **must** set `semantic.enabled: false` / `GORTEX_LSP_DISABLE=all`.

### 2.3 Fit against ADE's target repositories

| ADE Repo / Workload | Primary Languages | Gortex Extraction Tier (`docs/languages.md`) | Assessment vs `graft` |
|---|---|---|---|
| `djbclark-ade` (2,154 tracked files: 1,129 `.md`, 525 `.py`, 66 `.json`, 55 `.mjs`, 43 `.toml`, 32 `.js`, 28 `.yml`, 12 `.ts`, 6 `.swift`) | Python, JS/MJS/TS, Bash, Markdown, TOML, YAML, JSON, Swift | **Bespoke tree-sitter** for all core languages + **Markdown / TOML / YAML / JSON** structural extraction | **Strong win over `graft`:** `graft` skips `.md`/`.toml`/`.yaml` structural nodes (causing the empty-repo statusline bug in `docs/upstream-issues.md` §1) and skips extensionless shell scripts; Gortex indexes headings/links, TOML tables, YAML keys, and Python/JS/TS calls deeply. |
| `paseo` (TypeScript/JS monorepo) | TypeScript, JavaScript, JSON | **Bespoke tree-sitter** with `tsconfig.json` `paths`/`baseUrl` alias resolution, CommonJS/ESM interop, barrel re-exports | **Parity or better static resolution** than `graft`, provided Gortex's LSP bridge is disabled (`GORTEX_LSP_DISABLE=all`) so it does not spawn multi-GB `tsserver` copies (`docs/mcp-on-demand.md` §12.1). |
| `cfengine` (`cfengine/core` + policy repos) | C, CFEngine `.cf` policy DSL | **C** is bespoke tree-sitter (with preprocessor macro blanking); **`.cf` CFEngine policy is NOT supported** (absent from all 258 languages in `docs/languages.md`) | **Mixed:** Good for C core (`cfengine/core`); **no structural graph for `.cf` policy files** (falls back to trigram `search_text` / `rg`, same gap as `graft`). |
| NixOS / `site-djbclark` (`vps-hub`) | Nix (`.nix`), Shell, YAML | **Nix** is supported in Niche/domain tier (attribute sets, functions, `import`/`<nixpkgs>`); Bash/YAML bespoke | **Moderate win:** Both `graft` (broad tier) and Gortex index `.nix`, while Gortex also indexes YAML/TOML/Markdown and cross-repo env-var/HTTP/NATS contracts across `djbclark-ade` + `site-djbclark` + `paseo`. |
| Multi-worktree Paseo fleets (`docs/jj-vs-paseo-worktrees.md`) | Parallel linked git worktrees | Auto-discovers linked worktrees as overlays over primary checkout | **Conceptually superior, operationally blocked on RAM** until `#1061` (coordinator LRU parking) and `#1310` ship and are verified on ADE's workload. |

### 2.4 Binary install and update story (macOS & NixOS `vps-hub`)

- **macOS (`bigmac` / `mac`):** First-class Homebrew tap: `brew install zzet/tap/gortex` (updates via `brew upgrade`, avoids Gatekeeper quarantine). The upstream installer (`curl -fsSL https://get.gortex.dev | sh`) auto-delegates to Homebrew when `brew` is on `PATH` and verifies SHA-256 + cosign when available (`docs/installation.md`).
- **Linux / NixOS (`vps-hub`):**
  - No official `nixpkgs` attribute or upstream `flake.nix` was found as of `2026-12-18`.
  - **Crucial recent improvement:** Linux releases **after `v0.61.4`** (`linux/amd64`, `linux/arm64`) are **fully statically linked** (any kernel ≥ 3.7, zero `glibc`/`libstdc++` dependency; earlier versions failed on older distros with `GLIBCXX_3.4.32`). Every release tarball ships keyless Sigstore `cosign` signatures (`.sig`/`.pem`), SLSA-3 provenance (`multiple.intoto.jsonl`), and VirusTotal scan reports.
  - Because `vps-hub` is managed declaratively via Linux CI builds promoted to `deploy-vps-hub` (`docs/nats-jetstream-implementation-plan.md`), a static release binary can be packaged cleanly as a declarative `fetchurl` Nix derivation updated to track the latest release per `AGENTS.md` Standing Order 8 (avoiding CGO compilation against Go 1.26+ and `-fno-strict-aliasing` required by `go-sitter-forest`), or fetched via `ade-user-install` (`docs/install-catalog.md`) on non-NixOS hosts.
  - *Caveat:* Static Linux builds cannot dynamically load custom runtime tree-sitter `.so` grammars (`index.grammars`); the 257/258 built-in grammars are unaffected (`docs/installation.md`).
  - *Service supervision:* On macOS/Linux, ADE already manages user services via `config/launchd/` and `bin/ade-sched` (`docs/scheduling.md`); on NixOS `vps-hub`, supervision belongs in a declarative systemd user unit rather than `gortex daemon install-service` (which captures shell `PATH` imperatively).

---

## 3. Head-to-head comparison: `zzet/gortex` vs `graft` (`@nanonets/graft` / `@trailhq/trail-code`)

Note: `@nanonets/graft` has been renamed upstream to `@trailhq/trail-code` ([`trailhq/Trail-Code`](https://github.com/trailhq/Trail-Code), `v0.31.0+`, 11.8k stars, MIT), keeping `graft` and `@nanonets/graft` as aliases and adding git-committed `.trail/learnings/`.

| Dimension | `graft` / `Trail-Code` (ADE baseline) | `zzet/gortex` (`v0.64.14`) | ADE Impact |
|---|---|---|---|
| **Runtime & install** | Node.js ≥ 20.16/22.3 (`npm install -g @nanonets/graft`, `docs/install-catalog.md`) | Single static Go binary (~322 MB unpacked; Homebrew / signed tarballs; CGO if built from source) | Gortex avoids Node startup & npm global drift; binary is much larger on disk. |
| **Daemon / RAM model** | **Zero daemon** in CLI-only mode (`graft mcp` removed in Phase 2a after 42–74 copies took 1.9–3.3 GB) | **1 shared per-user daemon** (Unix socket / optional HTTP); **2.8–4.0+ GB** real OS RAM observed across multi-repo/worktree loads (`#999`, Zito 2026-12) | **Major regression risk for Gortex** until `#1061`/`#1310` bound daemon memory well below 1 GB. |
| **Index location & git cleanliness** | Inside every repo/worktree (`graft/` gitignored + committed `.ignore`); `graft build` historically mutated `.gitignore` (`GRAFT_NO_GITIGNORE=1`, residual `/.graft/` gap in `docs/upstream-issues.md`); `graft ask` auto-refreshes working tree → read-only adversary reviews require `--no-refresh` (`docs/dispatch-footer-readonly.md`) | **Outside repo** in `~/.gortex/store/store.sqlite`; `gortex track <path>` leaves **0 files** in working tree; queries never mutate the checkout (`gortex init` does write files, so skip it) | **Clear win for Gortex** on git hygiene and read-only adversary reviews — *if* wired via `gortex track` only (no `gortex init`). |
| **Languages & depth** | 28 languages + Vue/Svelte/Astro (9 full-fidelity + 19 broad + optional `--lsp` for 5 servers); skips `.md`/`.yaml`/`.toml` | **258 languages** (31 bespoke tree-sitter incl. MD/YAML/TOML/JSON/Bash/C/C++/Go/Py/TS/Rust/Swift, 60 regex, ~165 forest + Nix); 16–17 LSP bridges; **no CFEngine `.cf`** | **Clear win for Gortex** on `djbclark-ade` (docs/config/Python/JS/Swift) and cross-language repos; neither parses `.cf`. |
| **Multi-repo & contracts** | Folder-of-repos / monorepo `[scope/]` ranking (`skills/graft/SKILL.md`); no API contract matching | **Multi-repo by default** with cross-repo call chains + normalized API contract matching (HTTP, gRPC, GraphQL, **NATS**/Kafka/Redis, WebSocket, env vars, OpenAPI, Temporal) | **Strong complementary win** for cross-repo ADE stacks (`djbclark-ade` ↔ `site-djbclark` ↔ `paseo` ↔ NATS). |
| **Query quality & token savings** | Prose markdown cards + ≤8-line crux (`graft ask --source`), exhaustive `graft grep`, `graft skeleton`, `graft callers --depth N\|all`, `graft map`. Upstream SWE-bench Verified (50 tasks): +12 pts solved, 23% fewer tokens. ADE uses CLI-only (0 schema tokens). | Compact 21-tool facade (`explore`, `search`, `read`, `relations`, `trace`, `analyze`, `change`, `review`, etc.) + `gortex call` CLI + baked GloVe-50d hybrid search + GCX1 (−27% wire tokens) + dataflow/taint/AST search. **Empirical caveat:** independent Claude Code Django test (`v0.64.12`) used **2.61×–3.51× more total tokens** with MCP + hooks than plain Claude Code. | **Unproven net token win end-to-end.** Gortex's structural queries (callers/impact/AST/taint) are richer, but MCP + hooks bloat baseline context. Must test **CLI-only** on ADE tasks. |
| **Claude `SessionEnd` hook (Carried `#102`)** | Runs `graft-hooks.cjs session-end` → cancelled by Claude Code's 1.5 s exit limit (`docs/queue.d/carried/102-*`) | **No `SessionEnd` hook installed** (uses `SessionStart`, `UserPromptSubmit`, `PreToolUse`, `PostToolUse`, `Stop`, `SubagentStart/Stop`; all skippable via `--no-hooks`) | **Clear win for Gortex** — eliminates `#102` hook-cancellation class. |
| **Multi-harness wiring (Carried `#81`)** | Claude-centric `hooks.js` required ADE wrapper reshaping for Cursor (`Trail-Code#866`, Carried `#81`), per-prompt pack opt-out friction (`Trail-Code#497`), Trail `agentGuard` matcher drift (`docs/trail-hook-check.md`), and `SessionStart` reconcile re-adding MCP (`docs/mcp-servers.md`) | **21 native adapters** (Claude Code, Codex, Cursor, Pi via `pi-gortex`, Oh My Pi, Hermes, Antigravity, etc.); explicit `--no-hooks`, `--agents`, `--agents-skip`, and `gortex doctor` | **Better native coverage**, *but* running `gortex install`/`init` directly would overwrite ADE's `mcp-registry.toml` / `skill-everywhere` / settings templates. In ADE, wire manually via skill/CLI, not `gortex install`. |
| **Editing / worktree ownership** | **Read-only retrieval** (only mutates `graft/` cache and `.trail/` learnings) | **Read + Write first-class** (`edit_file`, `write_file`, `edit_symbol`, `rename_symbol`, `safe_delete_symbol`, `batch_edit`) across tracked repos without consulting ADE worktree claims | Keep Gortex scoped to **queries** and route edits through normal claimed-worktree tools (`AGENTS.md` Standing Order 9 / `ade-git-guard`); use confined read-only presets only where external/untrusted-input review boundaries apply (`docs/review-boundary.md`). |
| **License** | MIT | Apache-2.0 (with patent grant, `NOTICE`, `THIRD_PARTY_NOTICES.md`) | Both permissive and ADE-compatible. |

---

## 4. CLI-only vs MCP-on-demand (`docs/mcp-on-demand.md`)

ADE's [`docs/mcp-on-demand.md`](mcp-on-demand.md) establishes two binding architectural rules after the `2026-11-21` memory incident (32 GB Mac, 23.3/24.6 GB swap used, load 130–391):

1. **No per-session stdio MCP servers for CLI-replaceable tools:** Phase 2a removed `graft mcp` from Claude and Codex user scope (`config/mcp-registry.toml`: `expected = { claude = "absent", codex = "absent" }`, `instead = "graft CLI"`) because 42–74 idle Node processes burned **1.9–3.3 GB** for 3 MCP calls in 30 days (versus ~24,000 CLI invocations in 14 days, `docs/mcp-servers.md`).
2. **Precondition for a shared loopback HTTP daemon (`docs/mcp-on-demand.md` §12.2):** A server must be both reachable over loopback HTTP (`127.0.0.1`, port claimed in `site-public-djbclark/registry/ports.yml`) and safe to share across clients without session-state leakage — *and* worth its standing RAM cost.

Evaluating Gortex's three consumption modes against these rules:

| Consumption Mode | Process / RAM Profile | Session Context Cost | Security Channel (`SECURITY.md`) | Fit with `docs/mcp-on-demand.md` |
|---|---|---|---|---|
| **A. CLI-first (`gortex call <tool>` + CLI verbs over daemon Unix socket)** | 1 shared daemon + ephemeral CLI invocation per call (0 per-session child processes) | **0 MCP tool schemas** (only a concise `skills/gortex/SKILL.md` on demand, matching `skills/graft/SKILL.md`) | **Operator channel (unconfined):** bypasses Gortex's agent-channel path confinement, MCP tool ceilings, and ADE's `secret_read_gate` (`docs/secret-deny.md`) | **Best fit for trusted internal ADE agents on non-secret repos** (`AGENTS.md` Trust requires no inter-agent tool restriction or read confinement; avoids the +4k–5.6k first-call token tax measured by Zito). Keep secret-bearing repos out of Gortex until Gortex reads go through the secret-deny list (`docs/secret-deny.md`), and keep edits on claimed-worktree tools per Standing Order 9. |
| **B. Shared loopback HTTP Streamable MCP (`gortex daemon start --http-addr 127.0.0.1:<port> --http-auth-token ...` + `GORTEX_TOOLS=nav` / `readonly` in `hide` mode)** | 1 shared daemon (0 per-session stdio proxies) | Moderate: `nav`/`localization` preset (~10 read-only tools) or compact `facade-v1` (21 tools, ~4k+ first-call tokens; `facade-v1` ignores per-tool deny deltas, so use `readonly` or `nav` preset in `hide` mode when read-only enforcement is desired) | **Agent channel (confined):** enforces repo-root confinement, Git-metadata/agent-config write blocks, secret redaction, and hard `readonly`/`nav` tool ceiling | **Matches §12.2 shared-HTTP pattern structurally** and is the right channel if Gortex is ever exposed to **external-security-sensitive reviewers** inspecting untrusted repos/PRs — *provided* daemon RSS/PSS is bounded and `--http-auth-token` is set via `sudo-secretspec` (since `SECURITY.md` warns a token-less loopback port is reachable by local browsers/DNS rebinding on Docker hostnames). |
| **C. Per-session stdio proxy (`gortex mcp`)** | 1 daemon + N thin Go stdio proxy children (1 per agent session) | Same as B (21 compact tools by default) | Agent channel (confined, PID-verified session resume) | **Avoid in ADE:** Reintroduces per-session child processes (even if thin) and duplicates `graft mcp` user-scope drift across `claude`/`codex`/`cursor`/`pi`. |

**Key takeaway for ADE:** **CLI-first (`gortex call` / CLI verbs) with zero hooks** is the cleanest way to pilot Gortex for ordinary trusted ADE agents without bloating session context or fighting `config/mcp-registry.toml` and `bin/ade-install doctor`. Because `gortex` CLI connects on the operator channel (`SECURITY.md`), it bypasses `claude/hooks/secret_read_gate.py` (`docs/secret-deny.md` is a separate control from `AGENTS.md` Trust), so **no secret-bearing repos may be tracked in any Gortex pilot until Gortex reads go through ADE's secret-deny list**. Agents also keep normal worktree-ownership discipline (`AGENTS.md` Standing Order 9 — using Gortex for queries while editing only inside their claimed worktree), and any future use on **untrusted external repos/PRs** (`docs/review-boundary.md`) should use either a token-authenticated loopback HTTP MCP (`nav`/`readonly` + `hide`) or an upstream `--role=agent` flag on `gortex call`.

---

## 5. Security, privacy, license, and maintenance health

### 5.1 Local execution and network egress

Verified directly in [`SECURITY.md`](https://github.com/zzet/gortex/blob/main/SECURITY.md) and [`docs/installation.md`](https://github.com/zzet/gortex/blob/main/docs/installation.md):

- **100% local by default:** With default settings, Gortex makes **no outbound network requests** and performs **no update checks**. Default semantic search uses an embedded 3.8 MB GloVe-50d matrix compiled into the binary.
- **Telemetry:** Gortex's own anonymous usage rollup is **off by default**, strictly opt-in, has **no built-in endpoint** (requires explicit consent + `GORTEX_TELEMETRY_ENDPOINT`), and honors `DO_NOT_TRACK=1`.
- **Opt-in / edge-case network behaviors to pin off in ADE:**
  1. **ONNX Runtime telemetry:** Official ONNX Runtime ≥ 1.29 builds phoned home to Microsoft by default when the optional `embeddings_onnx` backend was enabled. Upstream fixed this in PR `#2031` (merged ~2026-12-17) to require explicit `GORTEX_ONNX_TELEMETRY=1`, honoring `DO_NOT_TRACK=1` and `ORT_DISABLE_TELEMETRY=1`. Note that `gortex telemetry off` does *not* control it; always export `DO_NOT_TRACK=1` and `ORT_DISABLE_TELEMETRY=1`, and avoid `embeddings_onnx`.
  2. **MiniLM download:** First-time opt-in to `MiniLM-L6-v2` downloads ~90 MB to `~/.gortex/models/`. Keep default baked GloVe-50d.
  3. **`rust-analyzer` cargo egress:** `SECURITY.md` explicitly warns that even in build-free mode, `rust-analyzer` runs `cargo metadata`, which can fetch git/registry dependencies outside an agent sandbox. Setting `GORTEX_LSP_DISABLE=all` (already recommended for RAM) eliminates this completely.
  4. **Optional LLM / forge integrations:** `llm.provider`, `federation:`, and `gortex prs` / `review --post` are all off unless explicitly configured or invoked.

### 5.2 Security posture, CVE history, and ADE threat-model alignment

Gortex's [`SECURITY.md`](https://github.com/zzet/gortex/blob/main/SECURITY.md) (727 lines) is unusually rigorous for an open-source developer tool:

- **Strong defenses:**
  - Treats LLM agents as potentially prompt-injected adversaries; neutralizes repository `.git/config` (`core.hooksPath=/dev/null`, `core.fsmonitor=false`, `protocol.allow=never`, `GIT_NO_LAZY_FETCH=1`, strips repo-local clean/smudge filters and submodule hooks) on every `git` invocation.
  - Blocks agent-channel writes to `.git`, `.claude/*`, `.cursor/*`, `.mcp.json`, `.codex/config.toml`, `.gemini/settings.json`, `.gortex.yaml`, `~/.gortex`, and LSP build configs.
  - Disables build-running LSP servers (`sourcekit-lsp`, `ruby-lsp`, `zls`, `elixir-ls`, `kotlin-language-server`, etc.) by default; runs `rust-analyzer`/`jdtls`/`phpactor` in build-free mode.
  - Built-in config-secret redaction across `read_file`, `search_text`, `search_symbols`, `search_ast`, and review comments.
  - Strong release supply chain: keyless Sigstore `cosign` + SLSA-3 provenance + VirusTotal scans.
- **Documented vulnerabilities (both patched promptly):**
  - **[`GHSA-w42c-h7hr-f67p`](https://github.com/zzet/gortex/security/advisories/GHSA-w42c-h7hr-f67p) / `CVE-2026-62964` (CVSS 7.8 High; fixed `v0.55.0` released `2026-06-28`; repo advisory published `2026-07-09`; NVD/GHSA DB published `2026-11-18`/`2026-11-19`):** `resolveFilePath` / `write_file` / `edit_file` / `move_inline` omitted repo-root and symlink guards → arbitrary file write / host code execution.
  - **[`GHSA-6vhf-4wcm-2r83`](https://github.com/zzet/gortex/security/advisories/GHSA-6vhf-4wcm-2r83) / `CVE-2026-87003` (CVSS 5.5 Medium; fixed `v0.63.0` released `2026-08-05`; repo advisory published `2026-08-05`; NVD/GHSA DB published `2026-12-10`/`2026-12-11`):** `indexer.go` admitted external symlinks and `search_text`'s trigram searcher opened them without confinement → arbitrary local file read across tracked repos or user-readable host files.
- **Alignment with ADE's trust, secret-deny, and worktree model (`AGENTS.md` Trust, Standing Order 9, `docs/secret-deny.md`, `docs/review-boundary.md`, `docs/git-guard.md`):**
  1. **Trusted internal agents vs external-input boundary (`AGENTS.md` Trust):** ADE's Trust policy explicitly states that internal agents on the same machine trust each other — no rule, review, or test demands a sandbox, tool restriction, or cross-repo read confinement between trusted ADE agents ("agent X could read Y" between our own agents is a note, not a blocker). That section is strictly about **peer-agent trust** between our own agents; it does **not** relax `docs/secret-deny.md` (item 2 below). Gortex's shared-daemon visibility across tracked non-secret repos (`SECURITY.md`) is acceptable for ordinary trusted internal ADE agents. Confinement **does** matter at the **external / untrusted-input boundary** (`AGENTS.md` Trust, `docs/review-boundary.md`): external-security-sensitive reviewers inspecting untrusted external repos or outside PRs should not share an unconfined daemon with private/secret-bearing repos, and should rely on patched releases (`≥ v0.63.0` for `CVE-2026-87003`) plus Gortex's confined agent channel.
  2. **Secret-file read-deny is a separate control (`docs/secret-deny.md` / `claude/hooks/secret_read_gate.py`):** `docs/secret-deny.md` (`config/secret-deny.toml`) keeps `.env` files, private keys, and cloud/host credentials out of agent transcripts regardless of peer-agent trust. Running `gortex call` from a shell enters Gortex's operator channel and serves indexed or live file reads from the daemon without passing file paths through `secret_read_gate` — and Gortex's built-in config-secret redaction does not mirror ADE's deny list (and has had its own redaction gaps, e.g. [`GHSA-7r63-3cm7-q2r9`](https://github.com/zzet/gortex/security/advisories/GHSA-7r63-3cm7-q2r9), published `2026-11-30`, fixed `v0.64.12`). Accordingly, **no secret-bearing repos (`site-private`, credential repos, or repos holding live `.env` / private-key files) may be tracked in any Gortex pilot until Gortex reads go through ADE's secret-deny list.**
  3. **Worktree-ownership discipline (`AGENTS.md` Standing Order 9 / `ade-git-guard`):** Gortex's first-class mutating tools (`edit_file`, `write_file`, `rename_symbol`, `batch_edit`) write directly to tracked checkouts without consulting ADE worktree claims. Keeping Gortex scoped to **code-intelligence queries** while routing all source edits through each agent's claimed worktree tools preserves single-writer ownership without introducing a blanket internal-agent confinement regime.
  4. **Operator-channel CLI vs confined agent-channel MCP:** `gortex` CLI connects on the unconfined operator channel; that is fine for trusted internal ADE agents querying non-secret repositories (once secret-bearing repos are excluded per item 2), whereas external-security-sensitive reviewers handling untrusted repositories would need either the confined agent-channel MCP (`readonly`/`nav` + `hide`) or an upstream `--role=agent` CLI flag.

### 5.3 License and maintenance health

- **License:** Apache License 2.0 (`LICENSE.md`, relicensed from earlier terms ~7 months prior to Dec 2026; includes `NOTICE` and `THIRD_PARTY_NOTICES.md`). Fully compatible with ADE's open/internal use.
- **Velocity & responsiveness:** Very high activity as of `2026-12-18` — **2.9k stars**, **345 forks**, **119 contributors**, **11,834 commits**, **133 releases** (latest `v0.64.14`, Dec 2026), commits landing daily, active CI hardening (least-privilege tokens, hash-pinned tooling), and fast security advisory turnaround (48 h acknowledgement target; `CVE-2026-62964` and `CVE-2026-87003` patched rapidly; ONNX telemetry patched in PR `#2031`).
- **Pre-1.0 churn risk & Standing Order 8:** 249 open issues, 77 open PRs, 13 security advisories on the repository's Security tab, an ongoing migration from ~180 legacy tools to the 21-tool `facade-v1` compact surface, and unresolved multi-worktree memory engineering (`#999` → `#1061` / `#1310`). Per `AGENTS.md` Standing Order 8 ("Nothing is version-pinned either: software tracks its latest release"), do **not** freeze `gortex` by default — instead track the latest release (verifying release checksums/`cosign`), record the exact `gortex version` for every benchmark run, and re-run the RAM and token gates after updates. Any temporary hold during an upstream regression requires an explicit operator-approved exception.

---

## 6. Verdict and concrete next steps for `/steps`

### Verdict: **Pilot alongside `graft`** (bounded, CLI-first query engine, non-secret repos only — do **not** replace `graft`)

**Why not "adopt (replace `graft`)" now:** Replacing `graft` today would regress ADE on host RAM (2.8–4.0+ GB daemon footprint vs 0 MB for `graft` CLI-only), risk 2.6×–3.5× higher end-to-end token spend if MCP/hooks are enabled naively, clash with `ade-git-guard` worktree ownership / `mcp-registry.toml` / `skill-everywhere`, and add zero structural coverage for CFEngine `.cf`.

**Why not "skip" outright:** Gortex is Apache-2.0, 100% local, statically linked on Linux with SLSA-3 provenance, and uniquely solves real ADE friction that `graft` does not: external SQLite storage (clean working trees and safe read-only adversary reviews), zero `SessionEnd` hook, native Markdown/YAML/TOML/Nix/C/TS/Python deep indexing, and cross-repo NATS/HTTP/env-var API contract graphs. A small, reversible, CLI-first query pilot will replace third-party Django numbers with hard measurements on ADE's own repositories.

### Proposed `/steps` pilot plan (operator approval required before installing anything)

1. **Install latest release (`v0.64.14+`, ideally once `zzet/gortex#1061` / `#1310` coordinator parking lands) and track latest per `AGENTS.md` Standing Order 8:**
   - Install binary only on one macOS dev host (`brew install zzet/tap/gortex`, updating via `brew upgrade` — **do NOT run `gortex install` and do NOT run `gortex init`** so `~/.claude.json`, `~/.codex/config.toml`, `~/.cursor/mcp.json`, `~/.hermes/config.yaml`, `AGENTS.md`, `CLAUDE.md`, and repo `.mcp.json` remain untouched).
   - Record the exact `gortex version` in every benchmark report and re-run the gates below after upgrades (any temporary version freeze requires an explicit operator-approved exception).
   - Do not touch `vps-hub` (NixOS) until the macOS pilot passes its go/no-go gates.
2. **Configure lean daemon defaults before first start (`~/.gortex/config.yaml` and `~/.gortex/.gortex.yaml`):**
   - Set `semantic.enabled: false` and export `GORTEX_LSP_DISABLE=all`, `DO_NOT_TRACK=1`, `ORT_DISABLE_TELEMETRY=1` (prevents multi-GB `tsserver`/`pyright` children and `rust-analyzer` cargo egress).
   - If testing MCP in addition to CLI, configure `mcp.tools.preset: readonly` (or `nav`) and `mcp.tools.mode: hide` in `~/.gortex/.gortex.yaml` so edits stay on claimed-worktree tools and external-review parity can be tested cleanly.
   - Start daemon manually (`gortex daemon start --detach`) without `--http-addr` (Unix socket only).
3. **Track a bounded 3-repo pilot set (no secret-bearing repos):**
   - **Pilot condition (`docs/secret-deny.md`):** Keep all secret-bearing repos (e.g. `site-private`, credential repos, or any repo holding live `.env` / private-key files) **out of any Gortex pilot until Gortex reads go through ADE's secret-deny list** (`config/secret-deny.toml` / `secret_read_gate`). Peer-agent trust (`AGENTS.md` Trust) is separate from `docs/secret-deny.md`, and `gortex call` on the operator channel would bypass `secret_read_gate`.
   - `gortex track ~/src/djbclark-ade`, `gortex track ~/src/paseo`, and one `cfengine` repo (verify `git status --ignored` is unchanged in all three and none hold denied secret files).
   - Measure cold-index wall time, `~/.gortex/store/store.sqlite` disk size, and idle + 4-worktree physical footprint using ADE's own `bin/ram-census --footprint`.
4. **Run a matched-task A/B evaluation (`graft` CLI vs `gortex call` CLI-only, 10–15 real ADE tasks):**
   - Include: (a) cross-file caller/impact trace in `djbclark-ade` (Python + Markdown/TOML config), (b) TypeScript symbol + blast-radius trace in `paseo`, (c) read-only adversary review pass verifying zero working-tree mutations, and (d) one cross-repo contract query (e.g. NATS/env-var/HTTP wiring).
   - Record the exact `gortex version` alongside correctness, total session tokens (including cache reads/writes), wall time, and API cost equivalent; re-run after upgrades.
5. **Go / No-Go promotion gates:**
   - **Promote to optional ADE tool (alongside `graft`, with a thin `skills/gortex/SKILL.md` and `docs/install-catalog.md` / NixOS `fetchurl` derivation):** ONLY IF (i) daemon physical footprint stays **≤ 1.0 GiB** across the 3 repos + 4 active worktrees, (ii) CLI-only `gortex call` matches or beats `graft` CLI on total tokens/cost or solves cross-repo/config-graph tasks `graft` misses, (iii) normal worktree-ownership discipline (`AGENTS.md` Standing Order 9) is preserved (Gortex is used as a query engine while source edits stay in each agent's claimed worktree), and (iv) **no secret-bearing repos are tracked by Gortex until Gortex reads go through ADE's secret-deny list (`docs/secret-deny.md`)**, because `gortex call` on the operator channel bypasses `secret_read_gate` and `AGENTS.md` Trust covers peer-agent trust separately from secret-deny. For ordinary trusted internal ADE agents on non-secret repos, no inter-agent read confinement or sandbox is required (`AGENTS.md` Trust); if Gortex is later extended to **external-security-sensitive reviewers** inspecting untrusted external repos or outside PRs (`docs/review-boundary.md`), gate that external workflow separately on a confined agent-channel path (token-authenticated loopback HTTP `readonly`/`nav` MCP or an upstream `--role=agent` CLI flag).
   - **Revert to `skip` (uninstall binary, `rm -rf ~/.gortex`):** IF daemon footprint exceeds 1.5 GiB under worktree load, or total tokens/cost regress meaningfully vs `graft` CLI without compensating correctness wins.
6. **Optional upstream issue to file during pilot (for external-review workflows only):** Ask `zzet/gortex` for an explicit `--role=agent` / `--readonly` flag on `gortex call` so external-security-sensitive CLI reviewers can opt into Gortex's agent-channel confinement without mounting MCP tool schemas.

---

## 7. Sources & prior art checked

### Upstream & external sources (verified `2026-12-18`)
- `zzet/gortex` repository & README (`v0.64.14`, Apache-2.0): <https://github.com/zzet/gortex>
- Gortex installation & static Linux / cosign / SLSA-3 docs: <https://github.com/zzet/gortex/blob/main/docs/installation.md>
- Gortex onboarding & `~/.gortex/store/store.sqlite` persistence: <https://github.com/zzet/gortex/blob/main/docs/onboarding.md>
- Gortex agent integrations (21 adapters, hooks, worktrees): <https://github.com/zzet/gortex/blob/main/docs/agents.md>
- Gortex MCP surface, presets, compact `facade-v1`, CLI `gortex call`: <https://github.com/zzet/gortex/blob/main/docs/mcp.md>
- Gortex supported languages (258 languages across 3 tiers): <https://github.com/zzet/gortex/blob/main/docs/languages.md>
- Gortex security model, trust channels, telemetry, LSP build trust: <https://github.com/zzet/gortex/blob/main/SECURITY.md>
- Gortex benchmarks (perf, token efficiency, GCX1, recall): <https://github.com/zzet/gortex/blob/main/BENCHMARK.md>
- Gortex 4-worktree memory footprint diagnosis (`#999`): <https://github.com/zzet/gortex/issues/999>
- Gortex security advisories: `CVE-2026-62964` ([`GHSA-w42c-h7hr-f67p`](https://github.com/zzet/gortex/security/advisories/GHSA-w42c-h7hr-f67p), fixed `v0.55.0` `2026-06-28`, repo advisory `2026-07-09`, NVD/GHSA DB `2026-11-18`/`2026-11-19`), `CVE-2026-87003` ([`GHSA-6vhf-4wcm-2r83`](https://github.com/zzet/gortex/security/advisories/GHSA-6vhf-4wcm-2r83), fixed `v0.63.0` `2026-08-05`, repo advisory `2026-08-05`, NVD/GHSA DB `2026-12-10`/`2026-12-11`), and [`GHSA-7r63-3cm7-q2r9`](https://github.com/zzet/gortex/security/advisories/GHSA-7r63-3cm7-q2r9) (published `2026-11-30`, fixed `v0.64.12`)
- Gortex site & CLI reference: <https://gortex.dev/> and <https://gortex.dev/docs>
- Independent Claude Code token/cost/RAM benchmark (`v0.64.12`, 60 Django runs): [Elon Zito, "Gortex + Claude Code: I Measured the Tokens With and Without It" (2026-12-03)](https://medium.com/@simsketch/gortex-claude-code-i-measured-the-tokens-with-and-without-it-67d7ba49ad9a)
- Upstream `graft` / `Trail-Code` repository (MIT, `v0.31.0+`): <https://github.com/trailhq/Trail-Code>

### ADE docs & configuration checked
- [`AGENTS.md`](../AGENTS.md) (Trust policy, Standing Order 8 latest-release tracking, Standing Order 9 claimed-worktree ownership)
- [`docs/secret-deny.md`](secret-deny.md), [`config/secret-deny.toml`](../config/secret-deny.toml), and [`claude/hooks/secret_read_gate.py`](../claude/hooks/secret_read_gate.py) (secret-file read-deny policy and `PreToolUse` gate, separate from peer-agent Trust)
- [`docs/mcp-on-demand.md`](mcp-on-demand.md) (Phase 2a `graft` removal, §12.1 `ram-census` measurements, §12.2 shared-daemon criteria)
- [`docs/mcp-servers.md`](mcp-servers.md) (`graft` roster row, statusline cosmetic note)
- [`config/mcp-registry.toml`](../config/mcp-registry.toml) (`graft` expected `absent`, 46 MB per-session footprint)
- [`skills/graft/SKILL.md`](../skills/graft/SKILL.md) and [`.cursor/rules/graft.mdc`](../.cursor/rules/graft.mdc)
- [`docs/upstream-issues.md`](upstream-issues.md) (Trail-Code `#185`, `#309`, `#497`, `.gitignore` / `.ignore` papercuts)
- [`docs/trail-hook-check.md`](trail-hook-check.md) (Trail `#827` matcher drift)
- [`docs/dispatch-footer-readonly.md`](dispatch-footer-readonly.md) (`graft ask --no-refresh` constraint)
- [`docs/install-catalog.md`](install-catalog.md) (`graft` npm install, `ade-user-install` pattern)
- [`docs/queue.d/carried/81-upstream-graft-trail-should-accept-cursor-s-sess.md`](queue.d/carried/81-upstream-graft-trail-should-accept-cursor-s-sess.md) and [`docs/queue.d/carried/102-sessionend-graft-hook-cancelled-on-claude-code-e.md`](queue.d/carried/102-sessionend-graft-hook-cancelled-on-claude-code-e.md)
- [`docs/jj-vs-paseo-worktrees.md`](jj-vs-paseo-worktrees.md) and [`docs/nats-jetstream-implementation-plan.md`](nats-jetstream-implementation-plan.md)
- [`claude/hooks/graft_mcp_alwaysload.py`](../claude/hooks/graft_mcp_alwaysload.py) and [`claude/hooks/graft_grep_nudge.py`](../claude/hooks/graft_grep_nudge.py)
