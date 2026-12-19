# Research Evaluation: Would a `djbclark-ade` MCP Server Be Useful? (2026-12-18)

> **Superseded in part (2026-12-19):** this is a dated snapshot. Where it says Hermes or Hermes leads run on `bigmac`, that was the pre-migration architecture. The Hermes host is now the single host in `config/ade.toml [lead_launch].hosts` (`vps-hub` since the 2026-12-19 migration, #1655).

**Snapshot date:** `2026-12-18`  
**Issue:** [`frdminc/djbclark-ade#1131`](https://github.com/frdminc/djbclark-ade/issues/1131) (*"Queue (low priority): Evaluate whether a djbclark-ade MCP server would be useful"*)  
**Scope:** Research-only architectural evaluation grounded in `frdminc/djbclark-ade` (`origin/master` as of `2026-12-18`) and primary Model Context Protocol (MCP) specification / client-runtime developments. **Zero code, configuration, `AGENTS.md`, `docs/queue.md`, or runtime changes are made here.**

---

## I. Executive Summary & Recommendation

**Verdict: Do not build a `djbclark-ade` MCP server today; revisit only if the Go/No-Go trigger criteria in Section VI are met.**

Re-evaluating the `2026-12-01` queue item against ADE's actual `2026-12-18` architecture confirms — and strengthens — the initial negative assessment:

1. **A per-session stdio ADE MCP server is strictly a net negative.** Every local ADE agent harness (Claude Code, Codex, Antigravity, Pi, Cursor, and Hermes) already executes ADE's CLI tools directly (`bin/tool-find`, `bin/mcp-find`, `bin/route_agent.py`, `bin/ade_claims.py`, `bin/ade-self-session`, `bin/ade-fleet`, `bin/ade-coord`, `bin/instruction-lint`, `bin/load-watch`) at **0 MB idle RAM** and **0 baseline context tokens**. A per-session stdio MCP server reintroduces the exact process-multiplication failure mode that burned ~12 GB of macOS physical footprint in `docs/mcp-on-demand.md`, pressures `config/ade.toml [context_budget]` (`mcp_tools <= 6500`, `mcp_instructions <= 5000`), delivers no proven token savings over plain CLI (`docs/claude-codemode-worker.md`, `docs/research-gortex.md`), and creates an avoidable bypass seam around client-side `PreToolUse` guards (`claude/hooks/secret_read_gate.py`, `docs/secret-deny.md`).
2. **Every event cited on `2026-12-01` as a possible future reason to build `ade-mcp` has since resolved without needing MCP:**
   - **NATS Section G (`lib/ade-coord/daemon.js` + `coord.sock`) is now SHIPPED** (`docs/nats-plugin-packaging-and-scale.md`, `docs/nats-coordination.md`). It already provides a single per-host daemon with typed JSON-line local IPC (`bin/ade-coord`) for coordination, fleet beacons/state (`ade.fleet.v1.*`), and clipboard relay (`ADE_CLIP_V1`) — proving ADE does **not** need MCP as its internal control plane.
   - **S9 cloud-agent coordination (Phases 0–3) is now SHIPPED** (`docs/s9-cloud-paseo.md`). Cloud sandboxes coordinate via an air-gapped `ade-nats-cloud` WSS/443 broker + Ed25519 verify-before-parse diode (Rung 3a) or signed GitHub comment relay (`bin/ade-cloud-relay --signed`, Rung 3b) and key-less `bin/ade-cloud-profile` (`just install --profile cloud`), plus the GitHub `ade-cloud-claim:v1` issue/PR protocol — not by calling a Mac loopback MCP server.
   - **Paseo / Hermes / multi-host fleet reality (`2026-12-18`) is shell-first.** With `config/ade.toml [lead_launch]` moving repo LEADs to Hermes on `bigmac`, fleet load distribution Phase 1A–1C live across `bigmac`, `mac`, and `vps-hub` (`bin/ade-fleet`), and read-only Paseo UI plugins (`plugins/ade-fleet-roster` Track 0) serving visual status, **zero active ADE agent workflows lack shell access**.
3. **One narrow future exception remains structurally sound — but has zero current demand:** a **single shared loopback Streamable HTTP (`MCP 2026-07-28`) read-only `ade-mcp` daemon** (`127.0.0.1` only, `Origin`/`Host`-checked, bearer-authenticated, opt-in/`on-demand`, strict closed allowlist of 5–7 structured read-only queries, zero arbitrary file/secret/write access) *could* make sense if a genuinely **shell-less** MCP client (such as a hosted web connector or non-shell chat bot) later needs frequent structured ADE state queries. Today no such client exists in ADE's active workflows.

| Option | Runtime / Footprint | Context Budget Impact | Security / Guard Alignment | Verdict (`2026-12-18`) |
|---|---|---|---|---|
| **1. Keep CLI + `bin/tool-find` + `coord.sock` (status quo)** | **0 idle RAM** for CLI; 1 existing `CoordDaemon` (`coord.sock`) for NATS | **0 MCP schema tokens**; skills/tools discovered on demand | Inherits `secret_read_gate.py`, `ade-git-guard`, `ade-gh-guard`, `review-launch --strict-mcp-config` | **Recommended (keep)** |
| **2. Per-session stdio `ade-mcp`** | `N` child processes × 30–50+ MB across 40–70+ live sessions (~1.5–3.5 GB) | Adds tool names, instructions, and (outside Claude `ToolSearch`) full JSON schemas to every session | **Net regression:** server process runs outside `PreToolUse` `secret_read_gate.py` / `permissions.deny` | **Reject** |
| **3. Single shared loopback Streamable-HTTP read-only `ade-mcp`** | 1 shared daemon (≤ 64 MB target), `127.0.0.1` only, `on-demand` | 0 tokens on coding sessions if strictly `on-demand` / scoped to shell-less clients | Acceptable **only** with closed read-only query allowlist, `Origin`/`Host` checks (`MCP 2026-07-28`), bearer auth, zero file/secret/write tools | **Defer — build only if Section VI triggers fire** |
| **4. Shared mutating / full-control `ade-mcp`** | 1 shared daemon holding operator git/gh/Paseo/NATS authority | High schema + instruction tax; duplicates Paseo & `ade-coord` | **Unacceptable:** collapses worktree-claim identity (`ADE_CLAIM_ID`), bypasses `ade-gh-guard` / `ade-paseo-guard` / `secret_read_gate`, widens blast radius | **Reject permanently** |

---

## II. Current ADE Baseline (`2026-12-18`): Shipped vs. Pilot vs. Planned

To prevent evaluating against stale `2026-12-01` assumptions, the table below classifies every ADE subsystem relevant to an MCP server decision as verified in `origin/master` on `2026-12-18`.

| Subsystem | Status (`2026-12-18`) | Concrete Evidence in Repo | Implication for `ade-mcp` |
|---|---|---|---|
| **MCP registry, lazy wrapper & RAM relief** (`config/mcp-registry.toml`, `bin/mcp-registry`, `bin/mcp-find`, `bin/mcp-usage`, `bin/mcp-lazy`, `bin/lsp-root-guard`, `bin/ram-census`) | **Shipped** (Phases 1, 2a, 2b-part-2, 2c, §12; `extrabar` moved `on-demand` 2026-12-05/12-08) | [docs/mcp-on-demand.md](mcp-on-demand.md), [config/mcp-registry.toml](../config/mcp-registry.toml) (30 registered servers: 9 `local-http`, 11 `stdio`, 9 `remote-http`, 1 `injected`) | ADE actively **removed** CLI-replaceable stdio MCP servers (`graft`) and moved idle helpers (`chrome-devtools`, `extrabar`) to lazy/on-demand. Adding an ambient ADE MCP server reverses that discipline. |
| **Shared MCP aggregator (Phase 4, MCPJungle candidate)** & **Tools-as-Files / Code Mode audit (Carried #71)** | **Planned / Deferred** | [docs/mcp-on-demand.md](mcp-on-demand.md) §5.3 & §6; [docs/tools-as-files-audit.md](tools-as-files-audit.md) | Both explicitly push **away** from injecting raw MCP JSON schemas into every session and toward CLI / on-disk discovery. |
| **Narrow ADE-owned MCP bridges** (`ade-mcp-rfab`, `bin/firecrawl-unlimited-mcp`) | **Shipped** (`ade-mcp-rfab` on-demand; `firecrawl-unlimited-mcp` single-tool local FTS5 wrapper, site wiring separate) | [docs/mcp-on-demand.md](mcp-on-demand.md) §13; [docs/firecrawl-unlimited.md](firecrawl-unlimited.md); [bin/firecrawl-unlimited-mcp](../bin/firecrawl-unlimited-mcp) | Shows ADE builds tiny, single-purpose MCP bridges *only* when an external API or strict router hook genuinely requires MCP — never a kitchen-sink ADE control server. |
| **Deterministic CLI & skill discovery** (`bin/tool-index`, `bin/tool-find`, `bin/skill-everywhere`) | **Shipped** | [docs/tool-discovery.md](tool-discovery.md), [bin/tool-find](../bin/tool-find), [docs/skill-everywhere.md](skill-everywhere.md) | Provides cross-repo capability search + `--json` output across `bin/`, `tools/`, and `skills/` at 0 idle RAM and 0 baseline tokens. |
| **Core ADE CLIs** (`route_agent.py`, `ade_claims.py`, `ade-self-session`, `ade-fleet`, `instruction-lint`, `ade-selfeval`, `ade-queue-age`, `load-watch`) | **Shipped** | [bin/route_agent.py](../bin/route_agent.py), [bin/ade_claims.py](../bin/ade_claims.py), [bin/ade-self-session](../bin/ade-self-session), [bin/ade-fleet](../bin/ade-fleet) | Every core ADE operation is already a composable CLI with structured `--json` output and documented exit codes. |
| **NATS Section G (`lib/ade-coord/daemon.js` + `coord.sock` IPC + `bin/ade-coord` + `ADE_FLEET_*` + `ADE_CLIP_V1`)** | **Shipped** (daemon, CLI, `coord.sock`, fleet streams, clipboard relay); **Pilot** (bounded Mac + two-host rollout complete; broad workstream enrollment & auto lead recovery **Planned**) | [docs/nats-plugin-packaging-and-scale.md](nats-plugin-packaging-and-scale.md), [docs/nats-coordination.md](nats-coordination.md), [docs/nats-rollout-evidence.md](nats-rollout-evidence.md), `lib/ade-coord/` | ADE already has a single per-host low-RAM daemon with JSON-line IPC (`coord.sock`) and `O(K)` NATS queries. It does not need MCP for multi-agent coordination. |
| **S9 Cloud Agents ↔ Paseo** (`ade-nats-cloud` WSS/443, `ade-cloud-client`, `ade-cloud-intake`/`inbox`, `ade-cloud-relay --signed`, `ade-cloud-profile`) | **Shipped** (Phases 0–3 code/infra + live `wss://cloud-nats.fiefd.com:443` + Cursor TLS 1.3 probe); **Pilot** (allowlisted Claude/Codex `--env` WSS, Grok Build 2.0, Cline Cloud probes); **Non-goal** (auto cloud waves, S9.4b in-container Paseo pairing) | [docs/s9-cloud-paseo.md](s9-cloud-paseo.md), [docs/orchestration-practices.md](orchestration-practices.md) §5a.10, [bin/ade-cloud-profile](../bin/ade-cloud-profile) | Cloud agents run in shell-capable Linux sandboxes and communicate via signed NATS WSS or signed GitHub comments/claims — not loopback MCP. |
| **Fleet load distribution & UI roster** (`bin/ade-fleet`, `config/fleet.toml` `enabled = true`, `ade-fleet doctor`, `plugins/ade-fleet-roster` Track 0) | **Shipped** (Phase 1A–1C across `bigmac`, `mac`, `vps-hub`; Track 0 read-only Fleet UI); **Pilot / In-progress** (Phase 2 `vps-hub → Mac` Core NATS RPC in `lib/ade-coord/fleet-rpc.js`, Carried #165); **Planned** (auto lead placement) | [docs/fleet-load-distribution.md](fleet-load-distribution.md), [bin/ade-fleet](../bin/ade-fleet), `plugins/ade-fleet-roster/` | Cross-host telemetry and operator visibility are already handled by NATS beacons, `bin/ade-fleet`, and Paseo's plugin UI. |
| **Security & review boundaries** (`secret_read_gate.py`, `review-launch --strict-mcp-config`, `ade-gh-guard`, `ade-git-guard`, `ade-paseo-guard`) | **Shipped** (hooks, PATH shims, review confinement); **Pilot / Operator-gated** (live `sandbox.filesystem.denyRead` & Codex `ade-secret-deny` profile, `plugins/ade-claim` live install) | [docs/secret-deny.md](secret-deny.md), [docs/review-boundary.md](review-boundary.md), [docs/adversary-gh-shim.md](adversary-gh-shim.md), [docs/git-guard.md](git-guard.md) | Security boundaries assume tool calls pass through client `PreToolUse` hooks or PATH shims, and untrusted reviews explicitly require `mcp_servers == []`. |
| **Hermes LEAD rollout** (`config/ade.toml [lead_launch]`) | **Shipped** (`bigmac`-only Hermes Opus 5.5 leads; workers stay on Claude/Codex/Antigravity/Cursor/Pi) | [config/ade.toml](../config/ade.toml) `[lead_launch]` (2026-12-13) | Hermes leads have full local shell access on `bigmac` and consume `bin/*` and `skills/*` directly. |

---

## III. Why a Per-Session Stdio ADE MCP Server Is a Net Negative

### 1. Memory multiplication across dozens of live sessions

ADE's [`docs/mcp-on-demand.md`](mcp-on-demand.md) (§1 & §12.1) already proved empirically why per-session stdio MCP servers fail on ADE's multi-agent workstations:

- **2026-11-21 incident baseline (`docs/mcp-on-demand.md` §1.2):** Across 73 live sessions (70 `claude`, 2 `codex`, 1 `cursor-agent`) on a 32 GB Mac (23.3/24.6 GB swap used, load 130–391), just two per-session stdio servers consumed **~12 GB of physical footprint**:
  - `chrome-devtools` (`npm exec` wrapper + node server): 66–67 copies × (46 + 73 MB median) = **8.6 GB** for **4 calls in 30 days**.
  - `graft mcp` (`node …/graft mcp`): 74 copies × 46 MB median = **3.3 GB** for **4 calls in 30 days** (against ~24,000 CLI calls in 14 days, [`docs/mcp-servers.md`](mcp-servers.md)).
- **Follow-up sample (`docs/mcp-on-demand.md` §12.1 & §12.2):** Even at 38–42 sessions, those two servers still took **6.3 GB footprint**, and `extrabar-mcp` (removed from user scope on `2026-12-05`/`12-08`) still spawned **26 idle helper processes** on `bigmac` for **0 calls in 30 days**.
- **Direct implication for `ade-mcp`:** A Python or Node.js per-session stdio ADE MCP server would occupy roughly **25–50 MB physical footprint per session** (especially once it imports TOML/JSON/SQLite/routing modules), adding **~1.5–3.5 GB** across 60–70 live sessions on `bigmac` or eating directly into `mac`'s 16 GiB RAM and `vps-hub`'s 18 GiB `agents.slice` cgroup cap (`docs/fleet-load-distribution.md` §II) — to expose tools that every session already reaches via zero-idle-RAM CLI invocations.
- **Note on `bin/mcp-lazy`:** Wrapping a per-session stdio `ade-mcp` inside [`bin/mcp-lazy`](../bin/mcp-lazy) avoids spawning the child until first call, *but* (a) still leaves one wrapper process per session, (b) pays multi-second cold-start latency on first call, (c) still adds MCP metadata to every session's client config and `ade-install doctor` surface, and (d) delivers nothing over invoking `bin/<tool>` directly when needed.

### 2. Context-budget pressure and lack of measured token savings

ADE enforces explicit per-session startup token ceilings in [`config/ade.toml`](../config/ade.toml) `[context_budget]` (checked by `bin/context-budget-check`, [`docs/context-hygiene.md`](context-hygiene.md)):

- `total <= 30,000` tokens (25k–27.3k measured baseline)
- `memory <= 10,000` (`12,000` in `~`)
- `skills <= 7,500`
- **`mcp_tools <= 6,500`**
- **`mcp_instructions <= 5,000`**
- `grow_alert = 2,000` (pages on any row growing by 2k tokens)

Why adding an ADE MCP server hurts this budget even in late 2026:

1. **Tool Search (`ENABLE_TOOL_SEARCH`) does not make MCP free — and is not universal across ADE's fleet.** Verified on `2026-12-18` against Claude Code's primary MCP documentation (<https://code.claude.com/docs/en/mcp>) and [`docs/mcp-on-demand.md`](mcp-on-demand.md) §1.1 & §5.1:
   - In Claude Code, `ENABLE_TOOL_SEARCH` defers full JSON parameter schemas until searched, **but** tool names and server `instructions` still load at session start (contributing to `mcp_instructions`), and stdio processes still spawn at session start regardless of deferral.
   - Across ADE's non-Claude clients — Codex (`startup_readiness = "catalog"`), Cursor (`~/.cursor/mcp.json`), Pi (`~/.pi/agent/mcp.json`), and Hermes (`~/.hermes/config.yaml`) — deferred schema loading is inconsistent or absent, so adding 10–20 ADE MCP tools taxes their baseline prompt on every turn. As [`docs/context-hygiene.md`](context-hygiene.md) §1 item 4 stresses, *"A larger fixed instruction/tool baseline is not removable conversation. Repeated compactions of that baseline waste tokens."*
2. **Prior ADE and independent benchmarks show no token win from MCP/code-mode indirection over plain CLI:**
   - [`docs/claude-codemode-worker.md`](claude-codemode-worker.md) (benchmark `2026-11-28`, 5 paired Sonnet 5.5 runs): routing through Claude's Code Mode REPL showed **no measured saving** — median API cost rose **+10%** (`$0.34` vs `$0.31`) and wall time rose **+50%** (`67 s` vs `43 s`), because plain `Bash` calls already batched work efficiently.
   - [`docs/research-gortex.md`](research-gortex.md) (§1 & §4, citing Elon Zito's `2026-12-03` 60-run Claude Code benchmark): mounting 21 MCP tool schemas + hooks increased total session tokens by **2.61×–3.51×** vs plain CLI/Claude Code, leading ADE's Gortex evaluation to recommend **CLI-first (`gortex call`), zero MCP schemas** for trusted local agents.
   - [`docs/research-openviking.md`](research-openviking.md) (§III.1 & §IV.2): exposing OpenViking's 28 MCP tools globally was flagged directly as context bloat against `docs/context-hygiene.md` and `docs/mcp-on-demand.md`.

### 3. CLI + `bin/tool-find` parity at 0 idle RAM and 0 schema tokens

Every capability proposed in Issue `#1131` already exists as a deterministic, structured, shell-callable CLI with `--json` output and zero standing overhead:

| Proposed ADE MCP Capability | Existing Shipped CLI | Machine-Readable Output | Standing RAM / Schema Tokens |
|---|---|---|---|
| Capability / script discovery | [`bin/tool-find`](../bin/tool-find) (`bin/tool-index`) & [`bin/mcp-find`](../bin/mcp-find) | `--json`, deterministic exit codes `0`/`1`/`2` | `0 MB` / `0 tokens` |
| Quota & model routing plan | [`bin/route_agent.py`](../bin/route_agent.py) (`plan`, `adjust`, `show`, `models`, `services`, `policy`, `calibrate`) | `--json` / `--md` | `0 MB` / `0 tokens` |
| Workspace claim registry | [`bin/ade_claims.py`](../bin/ade_claims.py) (`list`, `new`, `reconcile-binding`, `delegate`, `release`) | JSON files / CLI output | `0 MB` / `0 tokens` |
| Self-handoff / lifecycle | [`bin/ade-self-session`](../bin/ade-self-session) (`status`, `lifecycle`, `check-scope`, `handoff`, `finish`) | JSON records / deterministic exits | `0 MB` / `0 tokens` |
| Cross-host fleet status | [`bin/ade-fleet`](../bin/ade-fleet) (`status`, `interactive`, `doctor`, `probe`, `frontier`) | `--json` + `plugins/ade-fleet-roster` UI | `0 MB` / `0 tokens` |
| Durable NATS coordination | `bin/ade-coord` over `lib/ade-coord/daemon.js` (`coord.sock`) | Stdin/stdout JSON envelopes | Shared `CoordDaemon` / `0 schema tokens` |
| Instruction / queue / health checks | `bin/instruction-lint`, `bin/ade-queue`, `bin/ade-selfeval`, `bin/ade-queue-age`, `bin/load-watch` | `--json` / `--check` | `0 MB` / `0 tokens` |

Moreover, CLI commands compose naturally with pipes, `jq`, shell scripts, git worktrees, and `bin/deadline` — whereas MCP tools force round-trip LLM tool calls for every composition step and require maintaining a second schema/versioning layer on top of `bin/*`.

### 4. Security, secret-deny, and guard-hook bypass risks

Under [`AGENTS.md`](../AGENTS.md) **Trust**, ordinary internal ADE agents on the same host trust each other and do not require an inter-agent sandbox. However, ADE still enforces three concrete, shipped safety boundaries that an ADE MCP server would undermine or have to duplicate:

1. **Secret-read gate bypass (`docs/secret-deny.md`):** [`claude/hooks/secret_read_gate.py`](../claude/hooks/secret_read_gate.py) (`PreToolUse` on Claude Code and Codex) and Claude's static `permissions.deny` / `sandbox.filesystem.denyRead` inspect `Read`, `Edit`, `Grep`, `Bash`, and Codex `cmd` payloads to stop accidental ingestion of `.env*`, private keys, `~/.ssh/**`, `~/.aws/credentials`, `~/.config/gh/hosts.yml`, and `~/.netrc` into transcripts. **An MCP server runs as an operator process outside `PreToolUse` file/shell inspection.** If an ADE MCP server exposed generic file reads, state-directory dumps, config dumps, or arbitrary command execution, any call through it would bypass `secret_read_gate.py` completely (the exact bypass risk identified in [`docs/research-openviking.md`](research-openviking.md) §IV.2).
2. **Untrusted review boundary (`docs/review-boundary.md`):** [`bin/review-launch`](../bin/review-launch) passes `--strict-mcp-config` and **proves from the stream init event that `mcp_servers == []`** (`docs/mcp-on-demand.md` §5.4 item 4) so an untrusted external PR cannot escape the worktree via a user-configured MCP server. Any ADE MCP server is therefore permanently unusable inside restricted review runs — one of the few places where an agent actually runs without `Bash`!
3. **Attribution, worktree-ownership, and write-guard bypass (`docs/git-guard.md`, `docs/adversary-gh-shim.md`, `docs/archived-send-guard.md`):** ADE's seatbelts — `ade-git-guard` (keyed off caller `ADE_CLAIM_ID` and `cwd`), `ade-gh-guard` (blocking live `adversary-verdict:v1` APPROVE markers and auditing writes), `ade-paseo-guard` (keyed off caller `PASEO_AGENT_ID`), and `claude/hooks/upstream_review_gate.py` — depend on running inside the calling agent's process environment. Moving mutating verbs behind a shared MCP daemon strips caller environment provenance (or requires re-implementing signed caller identity) and concentrates operator write authority on a loopback port.
4. **Loopback DNS-rebinding & browser exposure (`docs/mcp-on-demand.md` §5.4 item 1, MCP `2026-07-28` spec):** Any local HTTP MCP server running without strict `Origin` validation (`403 Forbidden`), `Host` allowlisting, and per-client bearer auth is reachable from arbitrary pages open in the operator's browser via DNS rebinding or cross-origin POSTs.

---

## IV. What Changed Since `2026-12-01`

Issue `#1131` (filed `2026-12-01`) recommended revisiting an ADE MCP server *"only after NATS Section G lands or if a shell-less client needs ADE read tools."* Eighteen days of shipped ADE work have materially shifted the landscape:

1. **NATS Section G (`ade-coord`) landed — and settled the control-plane transport without MCP.**
   - [`docs/nats-plugin-packaging-and-scale.md`](nats-plugin-packaging-and-scale.md) and [`docs/nats-coordination.md`](nats-coordination.md) shipped a single `flock`-locked per-host Node daemon (`lib/ade-coord/daemon.js`) listening on `<state_dir>/coord.sock` (`0700` dir) with $O(K_{\text{role}})$ `subjectMap` queries, in-memory `sudo-secretspec get --machine` token loading, `headers_only` `OrderedConsumer`, and zero steady-state subprocess storms across 200 idle roles.
   - Subsequent December 2026 waves built directly on `coord.sock` and disjoint JetStream namespaces — `ADE_FLEET_HEALTH_V1` / `ADE_FLEET_STATE_V1` (`ade.fleet.v1.*`), `lib/ade-coord/fleet-rpc.js` (Phase 2 Core NATS RPC seam), and `ADE_CLIP_V1` (`ade-clip-send`/`recv`, `2026-12-18`) — confirming that **Unix-socket JSON-line IPC + thin CLI (`bin/ade-coord`)** is ADE's real multi-client control plane, not MCP.
2. **S9 cloud-agent coordination shipped using signed NATS WSS + GitHub relay, not remote MCP.**
   - Following the `2026-12-06` operator unpause ruling and `2026-12-10` live `vps-hub` cutover ([`docs/s9-cloud-paseo.md`](s9-cloud-paseo.md)), Phases 0–3 shipped an air-gapped `ade-nats-cloud.service` (`wss://cloud-nats.fiefd.com:443`) + Ed25519 item-24 verify-before-parse diode (`ade-cloud-intake`/`ade-cloud-inbox`) + signed GitHub comment fallback (`bin/ade-cloud-relay --signed`) + key-less `bin/ade-cloud-profile`. Holepunch/Keet P2P was explicitly rejected for cloud sandboxes because managed sandboxes block UDP and restrict egress.
   - In live cloud execution (Cursor Cloud, Claude Code Cloud, Codex Cloud, Antigravity Remote Agents), cloud workers operate inside Linux shells with `git`/`gh`/CLI tools and coordinate via GitHub (`ade-cloud-claim:v1`, PR bodies, signed relay comments) or NATS WSS — none of them lack a shell, and none can or should tunnel directly to a Mac loopback HTTP MCP port.
   - Furthermore, [`docs/omnigent-meta-harness-evaluation.md`](omnigent-meta-harness-evaluation.md) (§II, `2026-12-10`) noted that if remote/cloud workers ever *do* need mediated MCP access to external keyed services, the right pattern is a server-side secret-brokering proxy (`TOOL_CALL`/`TOOL_RESULT` policy mediation + `sudo-secretspec` injection on the trusted host) plus launch-time `mcp: {inherit: false}` exclusions — not exposing ADE's own local CLIs over MCP.
3. **Multi-host Paseo + Hermes fleet reality consolidated around shell + skills + Paseo UI.**
   - Fleet load distribution Phase 1A–1C (`bin/ade-fleet`, `config/fleet.toml` `enabled = true` on `2026-12-07`, `ade-fleet doctor` PR `#1533`) and the read-only Paseo Fleet view (`plugins/ade-fleet-roster` Track 0, PR `#1478`) now handle cross-host status and scheduling across `bigmac`, `mac`, and `vps-hub`.
   - Operator ruling `2026-12-13` (`config/ade.toml [lead_launch]`) moves repo LEADs onto Hermes (`hermes/anthropic:claude-opus-5-5` on `bigmac`), while workers run across Claude, Codex, Antigravity (Neon/Carbon), Cursor, and Pi. All of these harnesses run inside Paseo with full shell access and receive unified skills via `bin/skill-everywhere`.
   - Even Grok Bots (`Chief of Staff`, `Coding`) run on a persistent Debian 13 VM using `frdminc/peer-link` + Cursor Automation webhooks (`docs/s9-cloud-paseo.md` §D row 7) — they are not shell-less clients waiting on a Mac loopback `ade-mcp`.
4. **MCP protocol maturation (`2026-07-28` specification) simplifies *if* we ever build one, without creating a reason to build one now.**
   - Verified `2026-12-18` against the latest MCP specification (`2026-07-28`, <https://modelcontextprotocol.io/specification/2026-07-28/changelog> and <https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http>; next release targeted `2027-03-30`): Streamable HTTP is now **stateless** (`SEP-2567`/`SEP-2575` removed protocol-level `Mcp-Session-Id` sessions, the `GET` SSE endpoint, and the `initialize` handshake), adds `server/discover` and `CacheableResult` (`ttlMs`, `cacheScope`, `SEP-2549`), recommends deterministic `tools/list` ordering for LLM prompt-cache hits, mandates `Origin` header validation (`403 Forbidden`) and header/body parity checks (`-32020 HeaderMismatch`), and deprecates legacy HTTP+SSE (`2024-11-05`), Roots, Sampling, Logging, and OAuth Dynamic Client Registration.
   - **What this means for ADE:** The stateless `2026-07-28` Streamable HTTP transport makes a future shared read-only HTTP `ade-mcp` much cleaner to implement *if* a shell-less client ever materializes — zero session-state tracking, cacheable `tools/list`, simple `POST /mcp` handler. It does **not**, however, fix per-session stdio bloat or create value for shell-capable agents that already call `bin/*` directly.

---

## V. Narrow Future Design Envelope (If Ever Justified)

If a future workload meets all Go triggers in Section VI, an ADE MCP server should be built strictly inside the following constrained envelope — never as a per-session stdio server and never as a mutating control plane:

1. **Single shared loopback Streamable HTTP daemon (`MCP 2026-07-28`):**
   - **1 process per host** (thin Python stdlib or Node.js HTTP server, target **≤ 64 MB** physical footprint measured via `bin/ram-census --footprint`), bound strictly to `127.0.0.1:<port>` with the port claimed first in `site-public-djbclark/registry/ports.yml` (`docs/mcp-on-demand.md` §12.2).
   - Supervised via `config/launchd/` + `bin/ade-sched` on macOS or a declarative systemd user unit on NixOS `vps-hub`, and registered in `config/mcp-registry.toml` as `transport = "local-http"`, `state = "shared-safe"`, `expected = { ... = "on-demand" }` (never user-scope default across coding agents; never exposed to `bin/review-launch`).
   - Implements stateless `POST /mcp` per `MCP 2026-07-28` (`server/discover`, deterministic `tools/list` ordering, `CacheableResult` with `cacheScope: "private"`), rejecting `GET`/`DELETE` with `405 Method Not Allowed`.
2. **Hard transport and auth boundary:**
   - Rejects any request with a present, non-allowlisted `Origin` header (`403 Forbidden`) and any `Host` other than `127.0.0.1:<port>` / `localhost:<port>` (DNS-rebinding defense per `MCP 2026-07-28` and `docs/mcp-on-demand.md` §5.4).
   - Requires a per-service bearer token loaded from `sudo-secretspec` (never raw literals in client configs; never printed in logs or `ade-install doctor`).
   - Validates mirrored `MCP-Protocol-Version`, `Mcp-Method`, and `Mcp-Name` headers against the JSON-RPC body (`400` + `-32020 HeaderMismatch`).
   - Never exposed via Tailscale Funnel or public `:443`.
3. **Closed allowlist of 5–7 read-only structured query tools (zero file reads, zero secrets, zero writes):**
   - `ade_tool_find(query, kind?, limit?)` → structured JSON from `bin/tool-find --json` (read-only cache/index lookup).
   - `ade_mcp_find(capability, client?)` → structured JSON from `bin/mcp-find --json` (reads `config/mcp-registry.toml` capability metadata only — zero secret values).
   - `ade_route_plan(kinds, repo?, exclude?)` / `ade_route_show()` → read-only quota headroom & route plan from `bin/route_agent.py --json` (reads cached `aiuse` / Paseo snapshot only; never triggers a 46 s live probe).
   - `ade_claims_list(state?)` → read-only workspace claim summaries from `bin/ade_claims.py list` (IDs, repos, branches, expiry — no repo file contents).
   - `ade_fleet_status()` → read-only host beacons and interactive-host state from `bin/ade-fleet status --json`.
   - `ade_queue_status(filter?)` → read-only structured summary of open items from `docs/queue.d/` / `docs/queue.md`.
   - `ade_coord_relationships(agent_id)` → offline, read-only `bin/ade-coord agent relationships` (explicitly preserving `current_owner_verified: false`, `contact_authority: false`).
4. **Explicit permanent exclusions (never expose over `ade-mcp`):**
   - Zero arbitrary file read/grep/glob tools (prevents any bypass of `config/secret-deny.toml` / `secret_read_gate.py`).
   - Zero secret/vault/key/transcript/cookie access (`sudo-secretspec`, `~/.claude/projects`, `~/.codex/sessions`, `site-private/`).
   - Zero mutating or side-effecting verbs (`git`, `gh`, `paseo send`/`run`/`archive`, `ade_claims new`/`release`, `ade-self-session handoff`, `ade-coord` writes, `ade-fleet interactive set`, shell execution).
   - Bounded output size + token-shape scrubbing (matching `bin/ade-selfeval` and `bin/ade-cloud-relay` hygiene) on every JSON response.

---

## VI. Explicit Go / No-Go Trigger Criteria

Re-open Issue `#1131` (or file a scoped design PR for a Section V read-only daemon) **only when ALL five Go gates are satisfied simultaneously**:

| Gate | Concrete Trigger Condition (Must Hold for **Go**) | Current State (`2026-12-18`) |
|---|---|---|
| **G1. Verified shell-less client demand** | At least **1 active, recurring operator workflow** runs inside a genuinely **shell-less MCP client** (e.g., hosted web/mobile connector, Claude Desktop chat without shell, or a shell-less cloud reviewer/assistant) making **≥ 20 structured ADE read queries/week** sustained over 4 weeks, where shell CLI execution is unavailable. | **Not met** (0 active shell-less ADE clients; all local Paseo/Hermes/Claude/Codex/Antigravity/Cursor/Pi and S9 cloud workers have shell access). |
| **G2. No simpler existing route suffices** | Verified that none of (a) existing Paseo UI plugins (`plugins/ade-fleet-roster`), (b) `bin/* --json` in a shell, (c) S9 signed inbox / GitHub relay (`docs/s9-cloud-paseo.md`), or (d) `peer-link` already serves that client at lower maintenance cost. | **Not met** (existing CLIs, Paseo UI, S9, and `peer-link` cover 100% of current workflows). |
| **G3. Zero context-budget regression on coding agents** | `ade-mcp` is wired strictly `on-demand` (or scoped only to the shell-less client, or behind launch-time `mcp: {inherit: false}` scoping per [`docs/omnigent-meta-harness-evaluation.md`](omnigent-meta-harness-evaluation.md)), keeping ordinary coding sessions at **0 additional tokens** against `config/ade.toml [context_budget]` (`mcp_tools <= 6500`, `mcp_instructions <= 5000`, `total <= 30000`). | **Conditional** (enforced by design if ever built). |
| **G4. Single-daemon RAM & port budget** | Measured physical footprint via `bin/ram-census --footprint` stays **≤ 64 MB** for 1 shared `127.0.0.1` daemon (**0** per-session child processes), with an approved port claim in `site-public-djbclark/registry/ports.yml` and an entry in `config/mcp-registry.toml`. | **Conditional** (enforced before live activation). |
| **G5. Adversary-reviewed read-only security boundary** | Independent adversary review (`docs/code-review.md`) verifies: `127.0.0.1`-only bind, `Origin`/`Host` DNS-rebinding rejection (`403`), bearer auth via `sudo-secretspec`, closed read-only query allowlist (zero arbitrary path reads, zero `secret-deny.toml` bypass, zero writes), token-shape response scrubbing, and `bin/review-launch --strict-mcp-config` (`mcp_servers == []`) unchanged. | **Conditional** (enforced before merge/activation). |

**No-Go rule (binding today):** If G1 or G2 is false — as both are on `2026-12-18` — **do not build `ade-mcp`**. Keep ADE's tooling CLI-first (`bin/* --json` + `bin/tool-find`), keep inter-agent coordination on NATS `coord.sock` / `ade-nats-cloud` / GitHub relay, and continue reducing ambient MCP schema footprint under `docs/mcp-on-demand.md` and Carried `#71` (`docs/tools-as-files-audit.md`).

---

## VII. Recommended Disposition for Issue `#1131`

1. **Recommendation:** **Do not build today; close `#1131` as evaluated & deferred** (or retain only as a parked reference pointing to this document), reopening only if Gates G1–G5 above are met.
2. **No follow-up code slices required.** Existing shipped infrastructure (`bin/tool-find`, `bin/mcp-find`, `bin/route_agent.py`, `bin/ade_claims.py`, `bin/ade-self-session`, `bin/ade-fleet`, `lib/ade-coord/daemon.js` + `coord.sock`, S9 `ade-nats-cloud` + `ade-cloud-relay`, and `plugins/ade-fleet-roster`) already covers the problem space cleanly with lower RAM, zero schema-token tax, and intact security boundaries.

---

## VIII. Sources & Prior Art Checked (`2026-12-18`)

### ADE Repository Artifacts Inspected (`origin/master` as of `2026-12-18`)
- Issue [`frdminc/djbclark-ade#1131`](https://github.com/frdminc/djbclark-ade/issues/1131) (original `2026-12-01` operator queue item & initial assessment)
- [`AGENTS.md`](../AGENTS.md) (Trust policy, Standing Orders, current doc index)
- [`config/ade.toml`](../config/ade.toml) (`[context_budget]`, `[routing]`, `[lead_launch]`)
- [`config/mcp-registry.toml`](../config/mcp-registry.toml) (30 registered MCP servers across `local-http`, `stdio`, `remote-http`, `injected`)
- [`docs/mcp-on-demand.md`](mcp-on-demand.md) (2026-11-21 RAM measurements, §2 registry & 30d usage, §5 on-demand & security boundary, §12 `ram-census` / `lsp-root-guard`, §13 `ade-mcp-rfab`)
- [`docs/mcp-servers.md`](mcp-servers.md) (`graft` CLI vs MCP usage ratio, `extrabar` on-demand, `ade-install doctor`)
- [`docs/claude-codemode-worker.md`](claude-codemode-worker.md) (2026-11-28 paired benchmark: no measured saving over plain `Bash`)
- [`docs/context-hygiene.md`](context-hygiene.md) (`bin/context-budget-check`, fixed baseline token cost)
- [`docs/tools-as-files-audit.md`](tools-as-files-audit.md) & [`docs/queue.d/carried/71-lead-ai-dev-env-audit-tools-as-files-code-mode.md`](queue.d/carried/71-lead-ai-dev-env-audit-tools-as-files-code-mode.md)
- [`docs/nats-coordination.md`](nats-coordination.md), [`docs/nats-plugin-packaging-and-scale.md`](nats-plugin-packaging-and-scale.md), [`docs/nats-rollout-evidence.md`](nats-rollout-evidence.md), and `lib/ade-coord/` (`daemon.js`, `cli.js`, `fleet.js`, `fleet-rpc.js`, `clip.js`)
- [`docs/s9-cloud-paseo.md`](s9-cloud-paseo.md), [`docs/orchestration-practices.md`](orchestration-practices.md) §5a.10, and [`bin/ade-cloud-profile`](../bin/ade-cloud-profile)
- [`docs/fleet-load-distribution.md`](fleet-load-distribution.md), [`bin/ade-fleet`](../bin/ade-fleet), and `plugins/ade-fleet-roster/`
- [`docs/secret-deny.md`](secret-deny.md) & [`claude/hooks/secret_read_gate.py`](../claude/hooks/secret_read_gate.py)
- [`docs/review-boundary.md`](review-boundary.md) (`bin/review-launch --strict-mcp-config`, `mcp_servers == []` stream proof)
- [`docs/tool-discovery.md`](tool-discovery.md), [`bin/tool-find`](../bin/tool-find), [`bin/route_agent.py`](../bin/route_agent.py), [`bin/ade_claims.py`](../bin/ade_claims.py), [`bin/ade-self-session`](../bin/ade-self-session)
- [`docs/firecrawl-unlimited.md`](firecrawl-unlimited.md) & [`bin/firecrawl-unlimited-mcp`](../bin/firecrawl-unlimited-mcp)
- [`docs/omnigent-meta-harness-evaluation.md`](omnigent-meta-harness-evaluation.md) (§II MCP secret-brokering proxy & launch-time `mcp: {inherit: false}` scoping)
- [`docs/research-gortex.md`](research-gortex.md) & [`docs/research-openviking.md`](research-openviking.md) (CLI-first vs MCP schema-bloat & `secret_read_gate` bypass analysis)

### Primary External MCP & Client References (Verified `2026-12-18`)
- Model Context Protocol Specification `2026-07-28` — Streamable HTTP Transport (stateless `POST /mcp`, mandatory `Origin` validation → `403`, loopback binding, header/body parity `-32020 HeaderMismatch`): <https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http>
- Model Context Protocol Specification `2026-07-28` — Key Changes (`SEP-2567`, `SEP-2575`, `SEP-2549` `CacheableResult`, `SEP-2322` MRTR, `SEP-2577`/`SEP-2596` deprecations): <https://modelcontextprotocol.io/specification/2026-07-28/changelog>
- Model Context Protocol Security Best Practices (`2026-07-28`): <https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices>
- Model Context Protocol Roadmap (next specification release targeted `2027-03-30`): <https://modelcontextprotocol.io/development/roadmap>
- Claude Code MCP Documentation (`ENABLE_TOOL_SEARCH`, deferred tool definitions, remote HTTP/SSE discovery cache, `--strict-mcp-config`): <https://code.claude.com/docs/en/mcp>
