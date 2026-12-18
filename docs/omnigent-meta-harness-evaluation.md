# Architectural Evaluation: Omnigent and Meta-Harness vs. `djbclark-ade`

**Snapshot date:** 2026-12-10
**Scope:** Comparative architectural evaluation of Databricks Omnigent and *Meta-Harness* (`JoelNiklaus/harness-optimization`) against `djbclark-ade`, focused on MCP centralization, multi-host coordination, cross-vendor live agent switching, history-based security policies, the `omni <tui>` prefix workflow, and automated harness optimization.

**Inspected upstream revisions (read-only analysis):**
- `omnigent-ai/omnigent` at commit [`85f01e1c`](https://github.com/omnigent-ai/omnigent/tree/85f01e1c60043d68c0bbf79fa2702a10a0acbf9c)<sup>[1](#C01)</sup>
- `JoelNiklaus/harness-optimization` at commit [`c98a1680`](https://github.com/JoelNiklaus/harness-optimization/tree/c98a168014412c2333fca635cdcc0c6c901c0ade)<sup>[2](#C02)</sup>
- `huggingface.co/spaces/joelniklaus/harness-optimization` at commit [`8a542f4d`](https://huggingface.co/spaces/joelniklaus/harness-optimization/tree/8a542f4dedba22bead14ec83aa1b1e07f46b059b)<sup>[3](#C03)</sup>

---

## I. Executive Summary

Paseo remains the sole live agent harness in `djbclark-ade` (established 2026-10-31 and sealed by the Wave 6 shim deletion on 2026-11-14; historical shims such as `acp-dispatch` and `relay.py` are deleted). We should **not** adopt Databricks Omnigent as a wrapper harness above Paseo, nor replace our durable NATS JetStream coordination bus with Omnigent's FastAPI/WebSocket tunnel.

Instead, five specific clean-room architectural patterns from Omnigent (Apache-2.0 licensed) and one empirical methodology from *Meta-Harness* fill concrete open gaps in `docs/queue.md`. Each closes a live failure mode—credential exposure on remote/sandbox hosts, stranded 402-killed cross-vendor sessions, blanket approval fatigue vs. session taint, unattached non-Paseo terminal sessions, and prompt-only blind spots in local open-weight Pi tuning.

| Capability Area | Omnigent / Meta-Harness Approach | `djbclark-ade` Current State | Verdict & Concrete Action |
|---|---|---|---|
| **Centralizing MCP** | `OMNIGENT_MCP_REGISTRY` server gateway with `TOOL_CALL`/`TOOL_RESULT` policies, encrypted `CredentialStore`, and `mcp: {inherit: false}` scoping<sup>[4](#C04) [5](#C05)</sup> | Proven 4-class local RAM split (`shared-safe`, `per-repo`, `per-session`, `external-app`) via `config/mcp-registry.toml` and `bin/mcp-lazy`<sup>[6](#C06)</sup> | Keep local 4-class RAM split; add server-side secret brokering for remote/S9 hosts and launch-time `inherit: false` exclusions |
| **Event Bus & Coordination** | Outbound runner WebSocket multiplexing + best-effort `SessionEventSender` deque (`QUEUE_MAX = 1_000`, drops on overflow)<sup>[7](#C07) [8](#C08)</sup> | NATS JetStream `ADE_COORD_V1` (`deny_delete`/`deny_purge`), `coord.sock` O(K) daemon, air-gapped S9 WSS + Ed25519 diode<sup>[9](#C09) [10](#C10)</sup> | Keep NATS JetStream; borrow strict JSON-Schema `ElicitationRequest` validation for Carried #67 central questions<sup>[11](#C11)</sup> |
| **Cross-Vendor Switching** | Fork + `session.superseded` redirect with `REBUILD` native JSONL synthesis (`claude`, `codex`, `pi`, `hermes`, `qwen`) or `PREAMBLE`<sup>[12](#C12) [13](#C13)</sup> | `bin/ade-self-session` requires live dying agent (`brief.md`) and blocks arbitrary `X -> pi` handoffs (Carried #59/#70/#82)<sup>[14](#C14)</sup> | Build transcript-normalizing JSONL synthesizer (synergized with Carried #130) for zero-turn 402/crash recovery |
| **History-Based Policies** | Stateful `PolicyEngine` (`session_state`, `risk_score_policy`, `cost_budget` downgrade gate, per-eval nonce, `blast_radius`)<sup>[15](#C15) [16](#C16)</sup> | Stateless per-call hooks (`bin/ade-gh-guard`, `bin/ade_approval_window.py`) + static `ade.kind=external-review`<sup>[17](#C17) [18](#C18)</sup> | Track persistent per-session taint (escalating tainted writes only) + frontier floor downgrade gate (Carried #23/#36/#103/#116) |
| **`omni <tui>` Prefix Command** | `omni <tui>` daemon launcher with tracked session creation, env passthrough, and hooks before attaching TTY<sup>[19](#C19)</sup> | `paseo run` for managed starts; `xmsg herdr-bind` (legacy multiplexer companion); plain shells untracked (Carried #108)<sup>[20](#C20)</sup> | Add lightweight planned `ade-wrap <tui>` prefix helper to enroll ad-hoc terminals into Paseo/NATS and wire `--mcp` flags |
| **Harness Optimization & Multi-Agent** | *Meta-Harness* offline proposer edits harness code from raw traces; 5/6 top fixes are deterministic Python; `Polly`/`Debby`<sup>[21](#C21) [22](#C22)</sup> | Pi open-weight routing (`docs/pi-defaults.md`), `bin/ade-selfeval`, `skills/fan-out`, `skills/dialogue`<sup>[23](#C23) [24](#C24)</sup> | Apply offline code-first proposer loop to Pi pool tuning and `ade-selfeval` follow-ups; keep `fan-out` and `dialogue` |

---

## II. Centralizing MCP: Gateway Mediation and Launch-Time Scoping

### What Omnigent Implements

Omnigent separates **tool discovery/policy mediation** from **credential custody**. Administrators declare an operator allowlist file (`OMNIGENT_MCP_REGISTRY`) where every `McpService` requires a nonempty `tools` allowlist<sup>[4](#C04) [25](#C25)</sup>. On the execution host, `ProxyMcpManager` substitutes transparently for direct local stdio MCP connections, forwarding registry calls to `POST /v1/mcp/{service}` and session-scoped custom calls to `POST /v1/sessions/{session_id}/mcp` over JSON-RPC 2.0<sup>[26](#C26)</sup>.

Inside the Omnigent server, `McpPolicyAdapter` authenticates the session actor, applies `TOOL_CALL` and `TOOL_RESULT` policy hooks, and resolves OAuth or bearer secrets from an encrypted per-user `CredentialStore` backed by AWS KMS or HashiCorp Vault Transit<sup>[4](#C04) [27](#C27)</sup>. Execution hosts receive tool schemas and service references only—never upstream access tokens.

For native local CLIs, Omnigent adds launch-time scoping in user config (`mcp: {inherit: false, allow: [...]}`) without modifying `~/.claude.json` or `~/.codex/config.toml`<sup>[5](#C05)</sup>. Before launching Claude Code, it computes `allowedMcpServers` plus `deniedMcpServers` over all non-allowed entries across user, project, local, and managed settings, failing closed if managed policy disables invocation allowlists. Before launching Codex, it emits `-c mcp_servers.<name>.enabled=false` flags across every discovered TOML layer<sup>[5](#C05)</sup>.

### What `djbclark-ade` Already Has

Our MCP layer ([docs/mcp-on-demand.md](mcp-on-demand.md) and [docs/mcp-servers.md](mcp-servers.md)) solves a host-resource problem that Omnigent ignores: local stdio bloat on macOS. Following the 2026-11-21 measurement showing 12 GB consumed by idle `graft` and `chrome-devtools` processes across 73 client sessions, we shipped `config/mcp-registry.toml`, `bin/mcp-registry`, `bin/mcp-find`, read-only `bin/mcp-usage`, `bin/lsp-root-guard`, and `bin/mcp-lazy` (wrapping `chrome-devtools` and keeping `graft` absent from global TUI configs in favor of CLI invocations)<sup>[6](#C06)</sup>.

On security, [bin/firecrawl-router](../bin/firecrawl-router) already protects web-scrape ingress via Unicode/HTML-comment sanitization, nonce spotlighting, and publisher cloud-LLM blocks, while `sudo-secretspec` isolates raw API keys (such as `RFAB_API_KEY`, `EXA_API_KEY`, and `JINA_API_KEY`) out of client config files<sup>[6](#C06)</sup>. Work on Carried #71 ([docs/tools-as-files-audit.md](tools-as-files-audit.md)) tracks moving high-token MCP schemas onto on-disk Code Mode wrappers<sup>[28](#C28)</sup>.

### Comparison and Adoption Verdict

1. **Preserve the 4-class local RAM taxonomy:** Do **not** collapse local `per-repo` (`graft`) or `per-session` (`chrome-devtools`) tools behind a single persistent stateful proxy—on macOS workstations, our shared-HTTP (`firecrawl`, `greptile`, `basic-memory`) plus `mcp-lazy` plus CLI (`graft`) split avoids cross-session browser/repo state collisions and keeps idle RAM near zero<sup>[6](#C06)</sup>.
2. **Adopt server-side secret brokering for remote/cloud hosts:** As S9 cloud sandboxes and `vps-hub` workers expand ([docs/s9-cloud-paseo.md](s9-cloud-paseo.md)), adapt Omnigent's `McpPolicyAdapter` + `ProxyMcpManager` boundary so untrusted or remote workers call an HTTP/tunnel MCP proxy that enforces `TOOL_CALL` and `TOOL_RESULT` policies and attaches `sudo-secretspec` / OAuth tokens strictly on the trusted host<sup>[4](#C04) [26](#C26)</sup>.
3. **Adopt launch-time computed MCP exclusions:** Borrow `mcp: {inherit: false, allow: [...]}` logic in [bin/ade-worker-run](../bin/ade-worker-run) and our planned ad-hoc wrapper. Computing explicit `deniedMcpServers` / `-c mcp_servers.<name>.enabled=false` flags at spawn time removes the need for combinatorial static Paseo profiles while keeping user dotfiles untouched<sup>[5](#C05)</sup>.

---

## III. Event Bus & Multi-Host Coordination: WebSocket Tunnel vs. NATS JetStream

### What Omnigent Implements

Inspection of the Omnigent source reveals **no NATS broker and no durable distributed log**. Server-to-runner control and HTTP/WebSocket traffic use outbound runner-initiated WebSocket connections into the Python server (`omnigent/host/frames.py` for host control frames; `omnigent/server/_runner_ws_tunnel.py` multiplexing `ws.open`, `ws.frame`, and `ws.close` channels over the tunnel) coupled to FastAPI and SQLAlchemy<sup>[7](#C07) [29](#C29)</sup>.

Meanwhile, `SessionEventSender` (`omnigent/planes/session_events.py`) explicitly documents itself as a bounded best-effort forwarder: an in-memory deque capped at `QUEUE_MAX = 1_000` that evicts and increments `dropped` on overflow, catches send failures with `self.lost += len(batch)`, and **never retries** failed batches<sup>[8](#C08)</sup>.

### What `djbclark-ade` Already Has

`djbclark-ade` is substantially stronger on delivery durability, cryptographic provenance, and resource scaling across multiple hosts:

- **Durable JetStream Log:** [docs/nats-coordination.md](nats-coordination.md) runs real NATS JetStream (`ADE_COORD_V1` on `ade.v1.>`) with `deny_delete` and `deny_purge`, explicit sequence-number `inbox pull`/`ack`, and `enrolled_registry.json` reconciliation with `max_revision` guards.
- **Zero-Poll Scale:** `lib/ade-coord/daemon.js` ([docs/nats-plugin-packaging-and-scale.md](nats-plugin-packaging-and-scale.md)) multiplexes one per-host NATS connection over `coord.sock` with an $O(K)$ `subjectMap` lookup, yielding zero steady-state `sudo-secretspec` invocations across 200 idle roles.
- **Trust Boundary & Fleet Ledger:** S9 cloud coordination ([docs/s9-cloud-paseo.md](s9-cloud-paseo.md)) separates an untrusted `ade-nats-cloud` WSS/443 broker from the local Mac via a fail-closed Ed25519 verify-before-parse diode ([docs/signed-agent-message.md](signed-agent-message.md)), while [docs/fleet-load-distribution.md](fleet-load-distribution.md) designs disjoint `ade.fleet.v1.*` streams and CAS-guarded frontier usage ledgers.

### Comparison and Adoption Verdict

1. **Keep NATS JetStream unconditionally:** Never swap NATS JetStream for an in-memory queue or WebSocket-coupled SQLAlchemy bus; Omnigent's `SessionEventSender` explicitly loses events under backpressure or restart, whereas JetStream + `coord.sock` guarantees ordered, acked multi-host delivery<sup>[8](#C08) [9](#C09)</sup>.
2. **Borrow schema-validated `ElicitationRequest` (Carried #67):** Omnigent's `ElicitationRequest` (`omnigent/policies/types.py`) and `proxy_mcp_manager._input_response` pair every operator prompt with a JSON Schema (`requestedSchema`), validate structured answers strictly against that schema, and **fail closed** (`action: "decline"`) if undeclared keys, wrong types, or out-of-enum values arrive<sup>[11](#C11) [26](#C26)</sup>. Adopting that exact schema-checked contract into our central non-blocking questions design ([docs/central-questions-plan.md](central-questions-plan.md)) prevents malformed agent or browser answers from looping or crossing trust boundaries.

---

## IV. Live Cross-Vendor Agent Switching: Native Session-File Synthesis vs. `ade-self-session`

### What Omnigent Implements

Omnigent **retired** in-place agent mutation: `POST /sessions/{session_id}/switch-agent` returns HTTP `410`<sup>[12](#C12)</sup>. Instead, `_continue_session_in_fork` creates a linked successor session carrying labels/settings and publishes a `session.superseded` viewer redirect<sup>[12](#C12)</sup>. When history must cross harness or provider boundaries, Omnigent uses three `ForkHistory` carry strategies keyed off the target harness (`omnigent/harness_capabilities.py`, `routes_core.py`, `web/src/lib/forkHarness.ts`)<sup>[13](#C13) [30](#C30)</sup>:

- **`REBUILD` (`claude-native`, `codex-native`, `pi-native`, `hermes-native`, `qwen-native`):** Clears `external_session_id`, sets `omnigent.fork.carry_history = "1"`, fetches normalized Omnigent items, and **synthesizes the target CLI's native resumable session file** on disk (for instance, `pi_native/resume.py` builds full Pi JSONL records—zeroed `AssistantMessage` `usage` headers, matched `toolCall`/`toolResult` pairs, and atomic `jsonl.tmp` swap)<sup>[31](#C31) [32](#C32)</sup>. Forwarder cursors are seeded past the synthesized prefix so history is not re-ingested twice.
- **`PREAMBLE` (`cursor-native`, `devin-native`, `opencode-native`):** When no local resumable store can be seeded, writes `<omnigent_fork_history>` tags into `fork_preamble.txt` and injects them once on the successor's first turn (deleting the file only after successful delivery)<sup>[30](#C30) [33](#C33)</sup>.
- **`SDK` (`claude-sdk`, `codex`, `openai-agents`, `antigravity`):** Replays normalized items directly into the LLM context array<sup>[30](#C30)</sup>.

### What `djbclark-ade` Already Has

Our [bin/ade-self-session](../bin/ade-self-session) ([docs/self-session.md](self-session.md)) already excels at **live lead/worker succession semantics** that Omnigent lacks at CLI scale: explicit SHA-256 checkpoint preservation, atomic `ade_claims` worktree transfer, `ade_send_guard` automatic redirect for in-flight messages, sibling notifications, and successor readiness gates.

However, [docs/self-session.md](self-session.md) and `docs/queue.md` expose two chronic operational gaps:
1. Same-provider/model lock-in and cross-provider blocking (`X -> pi` handoffs blocked outside `--route-kind`/`appoint`, Carried #59)<sup>[14](#C14)</sup>.
2. **Mid-turn deaths and HTTP 402 quota walls** (Carried #70 and #82): when a Pi or Codex session enters `Status: error` on a billing/quota wall, the dying session cannot execute `ade-self-session handoff` or write `brief.md`. Today [bin/ade-supervisor-rehandoff](../bin/ade-supervisor-rehandoff) can only pass a generic supervisor stub.

### Comparison and Adoption Verdict

1. **Keep fork/supersede + `ade_send_guard` topology:** Omnigent arrived at the exact same topology (`410` on in-place switch, fork + `session.superseded` redirect) as `ade-self-session`. Keep Paseo's explicit successor agent IDs and `ade_send_guard` redirection.
2. **Build a clean-room cross-vendor transcript synthesizer (Carried #59, #70, #82, #130):** Write a compact adapter sharing schema machinery with `session-finder` (Carried #130) that extracts normalized turns/tool calls from a dead source agent's JSONL (`~/.claude/`, `~/.codex/`, `~/.pi/`) and materializes either a **native JSONL resume file** in the target harness's format (with synthetic metadata and cursor seeding) or a **fenced history preamble** for unsupported vendors<sup>[31](#C31) [33](#C33)</sup>. That lets `ade-supervisor-rehandoff` migrate a 402-killed session (even `Codex -> Pi` or `Pi -> Claude`) with zero cooperation from the dead provider.

---

## V. History-Based Security & Budget Policies: Stateful Taint vs. Stateless Hooks

### What Omnigent Implements

Omnigent's `PolicyEngine` (`omnigent/runtime/policies/engine.py`) executes policies at `request`, `tool_call`, and `tool_result` boundaries with **persistent per-conversation `session_state`** and write-through `labels` synced to SQLAlchemy (`sqlalchemy_store.py`), alongside `trajectory`, `usage`, `subtree_usage`, `user_daily_cost`, and the active `model`<sup>[15](#C15) [34](#C34)</sup>. Key built-ins include:

- **`risk_score_policy` (`omnigent/policies/builtins/risk_score.py`):** Accumulates numerical risk points in `session_state` on `tool_call` (`tool_points`, e.g., `web_search: 10`, `fetch: 5`) and on `tool_result` via depth-bounded inspection of `sensitive_labels` (`"Highly Confidential": 30`). Once accrued risk meets `threshold`, configured `guarded_tools` escalate dynamically from `ALLOW` to `ASK` or `DENY`<sup>[35](#C35)</sup>.
- **`cost_budget` / `user_daily_cost_budget` (`omnigent` [POLICIES.md](https://github.com/omnigent-ai/omnigent/blob/85f01e1c60043d68c0bbf79fa2702a10a0acbf9c/docs/POLICIES.md#L341-L379)):** Fires soft `ASK` warnings at checkpoints, then turns `max_cost_usd` into a **model-downgrade gate**—denying turns or tools *only while the session stays on `expensive_models`* until the user switches down via `/model`<sup>[16](#C16)</sup>.
- **`cel_policy`, `prompt_policy`, and `orchestration.py`:** Side-effect-free CEL policies bounded by step/value-work budgets (`_ValidationBudget`), LLM judge evaluation using per-eval random nonce `<nonce>...</nonce>` spotlighting (`prompt.py`), and flag/refspec-aware `blast_radius` plus per-turn `spawn_bounds` (resetting per request wave via `session_state`)<sup>[36](#C36) [37](#C37) [38](#C38)</sup>.

### What `djbclark-ade` Already Has

`djbclark-ade` enforces strong static boundaries (`bin/ade-gh-guard`, `claude/hooks/upstream_review_gate.py`, [docs/peer-trust.md](peer-trust.md), and [bin/ade_approval_window.py](../bin/ade_approval_window.py)), plus the 2026-11-22 operator ruling granting automatic tool-permission clearance during an open `/var/db/sudo-ask/grant` window while holding critical removals and denylisted operations.

However, **none of our hooks maintain cross-turn session taint history**:
- `ade.kind=external-review` ([docs/peer-trust.md](peer-trust.md)) is static at launch time and, per that doc, no launcher sets it automatically today<sup>[18](#C18)</sup>.
- An ordinary coding session that reads an untrusted third-party GitHub PR comment, an arbitrary webpage scrape, or an `external-review` peer message keeps the exact same outward write and messaging privileges as an unexposed session.
- Conversely, blanket approval friction against every session violates the spirit of Carried #116 ("avoid security theater / excessive operator friction where surgical gates suffice").

### Comparison and Adoption Verdict

1. **Add lightweight persistent session-taint state:** Maintain an append-only, atomic per-agent provenance/taint state file (`~/.local/state/djbclark-ade/taint/<paseo-or-session-id>.json`, clean internal work untouched = zero friction). Flip taint flags **only** when the session reads external non-`djbclark` GitHub artifacts, arbitrary `firecrawl`/`jina` scrapes, or untrusted peer messages (`external-review` senders).
2. **Escalate only outward/high-blast actions when tainted:** While untainted, `ade-gh-guard` and `ade_approval_window` keep low-friction behavior. Once tainted in the current session history, require explicit operator confirmation (or YubiKey / Touch ID per Carried #152) for outward `gh` writes, `git push` to external/protected refs, browser automation, or unframed `paseo send` calls—delivering Omnigent's `risk_score_policy` protection without Omnigent's SQLAlchemy stack and directly addressing Carried #116<sup>[18](#C18) [35](#C35)</sup>.
3. **Adopt model-tier downgrade gates:** Pair Omnigent's `cost_budget` / `user_daily_cost_budget` pattern (deny *only* frontier/expensive models past threshold rather than aborting work) with our quota-floor router (`route_agent.py`, Carried #23, #36, #103) so frontier reviews pause or step down cleanly instead of hard-killing active work<sup>[16](#C16)</sup>.

---

## VI. The `omni <tui>` Prefix Command: Ad-Hoc Terminal Enrollment

### What Omnigent Implements

`pyproject.toml` installs `omni` alongside `omnigent` pointing to `omnigent.cli:main`, and `omnigent/cli_native.py` defines subcommands (`omni claude`, `omni codex`, `omni pi`, `omni cursor`, `omni hermes`, `omni antigravity`, etc.)<sup>[19](#C19) [39](#C39)</sup>. Every invocation ensures the background host/server daemon, creates a tracked session ID, forwards declared shell variables (`OMNIGENT_SESSION_ENV_PASSTHROUGH`), injects managed MCP config + policy hooks, optionally enables OS sandboxing (`bwrap` on Linux / `seatbelt` on macOS, or `--sandbox` on Devin), and attaches the user's interactive TTY while background forwarders stream the vendor's transcript to Omnigent<sup>[19](#C19) [40](#C40)</sup>.

### What `djbclark-ade` Already Has

For automated/dispatched runs, `paseo run` and [bin/ade-worker-run](../bin/ade-worker-run) manage workspaces, labels, delivery footers, and receipts. For ad-hoc interactive terminals, however, only sessions started inside Paseo—or bound afterward via [bin/xmsg](../bin/xmsg) `herdr-bind` (`paseo4herdr`, supporting the legacy terminal multiplexer; [docs/cross-harness-messaging.md](cross-harness-messaging.md))—get a Paseo ID. A developer typing bare `claude` or `pi` in an everyday terminal lands in Carried #108: no Paseo ID, no NATS subject, no reply route, and no worktree claim<sup>[20](#C20)</sup>.

### Comparison and Adoption Verdict

1. **Adopt a thin Paseo-native prefix wrapper (`ade <tui>` / planned `ade-wrap <tui>`):** Never introduce a second daemon or PTY multiplexer alongside Paseo. Instead, build a tiny prefix wrapper that—before `exec`-ing `claude`, `codex`, `pi`, or Antigravity—registers an external/interactive Paseo agent (or binds a NATS endpoint in `lib/ade-coord`), exports `PASEO_AGENT_ID` + `ADE_REF_BOT`, verifies/claims any linked worktree via `ade_claims`, applies computed `--mcp` exclusions (Section II), and prints the short Paseo reference banner on startup. That closes Carried #108 in a single ergonomic verb.

---

## VII. Automated Harness Optimization (*Meta-Harness*) & Multi-Agent Patterns

### Empirical Findings from `JoelNiklaus/harness-optimization`

The `JoelNiklaus/harness-optimization` repository and accompanying Hugging Face Space (`joelniklaus/harness-optimization`) supply direct quantitative evidence on why harness engineering rivals model selection:

1. **SWE-bench Pro 10-Harness Benchmark (`coding/README.md`):** Running 10 unmodified CLI/API harnesses across 250 held-out SWE-bench Pro tasks on two open-weight models (`GLM-5.2` 744B-A40B FP8 and `Gemma 4 26B-A4B` BF16; 5,000 rollouts total), swapping **only the harness** moved pass@1 from **23.2% to 52.4%** on `GLM-5.2` and **15.2% to 36.0%** on `Gemma 4`<sup>[21](#C21)</sup>. Rankings between the two models were uncorrelated (**Spearman -0.05**), and disabling thinking caused Pi (`pi`), OpenCode (`opencode`), and Crush (`crush`) <!-- historical: external benchmark harness names --> to lose roughly two-thirds of their pass@1 score while `claude_code` stayed flat<sup>[21](#C21)</sup>.

2. **Infrastructure vs. Zero-Call Harness Failures (`coding/README.md`):** The harness separates `infra_unresolved` (API requests sent, none returned HTTP 200; excluded from denominator) from `harness_failure` (zero model calls made; counted as 0 in denominator), which uncovered that `hermes` was exiting immediately with zero model requests on 29 of 250 tasks rather than failing on serving capacity<sup>[41](#C41)</sup>. Anti-reward-hacking guards (`coding/antihack.py`) sanitize git history (`sanitize_history_snippet`), restore unmodified grading tests (`restore_tests_snippet`), and scan transcripts for leaks (`scan_unit`)<sup>[42](#C42)</sup>.

3. **Harvey LegalAgentBench *Meta-Harness* Loop (`legal_agent_bench/`):** Using a Claude CLI subscription proposer (`propose()`) inspecting **uncompressed raw execution traces on disk** and applying flat single-file `copy-and-adapt` mutations (one mechanism per candidate) against a blended score:
   $$\text{score} = \text{pooled\_criterion\_rate} + 0.5 \cdot \text{all\_pass\_rate} - 0.005 \cdot \frac{\text{mean\_total\_tokens}}{10^6}$$
   with `min_delta = 0.01`, weight-consistent incumbent rescoring, and `_touched_test()` leakage rejection, *Meta-Harness* lifted `DeepSeek-V4-Pro` from **63.1% to 83.3%** dev pooled and **63.4% to 80.1%** (+16.7 pp; all-pass **0.0% to 5.0%**) on the 100-task held-out test split<sup>[22](#C22) [43](#C43)</sup>.

4. **Deterministic Code Beats Prompt Playbooks for Transfer:** **Five of the top six promoted harnesses** were deterministic Python runtime guards rather than prompt changes—notably `deliverable_landing_gate` (+6.4 pp single jump by moving/renaming outputs to where the grader reads), `deliverable_reassembly_gate` (recovering truncated multi-chunk `write` outputs at zero extra tokens), `toolcall_json_repair` (fixing malformed provider JSON), and `matter_audit_allwork`<sup>[22](#C22) [43](#C43)</sup>. When evaluated untouched cross-family, `deliverable_landing_gate` transferred **+14.4 pp** to `DeepSeek-V4-Flash`, and cut `Nemotron-3 Ultra 550B` crashes from ~10 to ~1 via `toolcall_json_repair`, while DeepSeek-tuned prompt playbooks hurt `Nemotron-3 Ultra` (~-10 pp, net +0.4 pp)<sup>[43](#C43)</sup>.

### Multi-Agent Examples (`Polly` and `Debby`) vs. `djbclark-ade`

Omnigent bundles two reference multi-agent compositions in YAML:
- **`examples/polly/config.yaml`:** A Claude-SDK tech lead (`spawn: true`) coordinating 7 sub-agent harnesses (Claude Code, Codex, OpenCode, Cursor, Hermes, Antigravity, Pi) <!-- historical: external example harness roster --> in dedicated worktrees with `sys_session_get_info` host-readiness preflight, `sys_advise_models`, and cross-vendor review<sup>[44](#C44)</sup>.
- **`examples/debby/config.yaml`:** A parallel Claude-SDK + Codex responder that debates via a `debate` skill without polling<sup>[45](#C45)</sup>.

Both are already matched or exceeded by `djbclark-ade`: [skills/fan-out/SKILL.md](../skills/fan-out/SKILL.md) + `adversary` + [bin/ade-merge-ready](../bin/ade-merge-ready) enforce cryptographic head pinning and must-triage bot gates that `Polly` lacks, while [skills/dialogue/SKILL.md](../skills/dialogue/SKILL.md) already implements multi-model transcript-pinned debates with fold auditing and `bin/route_agent.py` quota-aware routing<sup>[24](#C24)</sup>.

### Comparison and Adoption Verdict

1. **Tune Pi open-weight routing empirically per `(model, harness, thinking)` cell:** Given Spearman `-0.05` across models and Pi's steep sensitivity to thinking toggles, evaluate our Pi open-weight pools ([docs/pi-defaults.md](pi-defaults.md) and [docs/dynamic-model-effort.md](dynamic-model-effort.md)) per model-harness-thinking tuple rather than transferring frontier prompt assumptions onto smaller models<sup>[21](#C21) [23](#C23)</sup>.
2. **Track zero-model-call exits explicitly:** Ensure [bin/ade-subagent-stalls](../bin/ade-subagent-stalls) and [bin/ade-selfeval](../bin/ade-selfeval) always separate `infra-kill` (provider outage) from `zero-model-call` pre-request deaths (mirroring `coding/README.md`'s `harness_failure` split) so broken CLI wrappers never hide inside infrastructure denominators<sup>[41](#C41)</sup>.
3. **Implement `ade-selfeval` "Later" item 1 as an offline, code-first proposer:** Remember why `bin/skillopt-night` (`docs/threat-model.md`, item 13; historical nightly job — never auto-edit live instruction files from unverified transcripts) was unsafe<sup>[46](#C46)</sup>. When building `bin/ade-selfeval`'s follow-up proposer ([docs/selfeval.md](selfeval.md) "Later" items 1–2), keep it **offline and code-first**: inspect failing local traces/evidence on disk, propose deterministic post-solve / JSON-repair / output-landing code patches validated on a held-out fixture split (e.g., `terminus-kira` or repo tests), enforce an anti-leakage check + blended cost-adjusted promotion bar, and submit changes solely as PRs through `adversary` review<sup>[22](#C22) [47](#C47)</sup>.

---

## VIII. Recommended Priority Roadmap Mapped to `docs/queue.md`

| Priority | Action Item | Queue / Design Tie-In | Expected Payoff |
|---|---|---|---|
| **P0** | Add cross-vendor transcript-normalizing JSONL rebuilder (`Claude`/`Codex`/`Pi`) + preamble fallback | Carried #59, #70, #82, #130; [bin/ade-supervisor-rehandoff](../bin/ade-supervisor-rehandoff) | Recovers 402/quota-stranded workers across vendors with zero live turns on dead providers |
| **P1** | Implement persistent per-session taint state + taint-conditional YubiKey/Touch ID escalation and frontier downgrade gates | Carried #116, #152, #23, #36, #103; [bin/ade-gh-guard](../bin/ade-gh-guard) | Eliminates blanket approval friction on clean work while hardening tainted outward actions |
| **P1** | Apply `ElicitationRequest` JSON-Schema fail-closed validation to central non-blocking questions | Carried #67; [docs/central-questions-plan.md](central-questions-plan.md) | Prevents malformed structured UI/CLI answers from crossing trust boundaries or looping |
| **P2** | Add launch-time computed MCP exclusions (`inherit: false`) + planned `ade-wrap <tui>` Paseo prefix wrapper | Carried #108; [docs/mcp-on-demand.md](mcp-on-demand.md) | Eliminates static per-MCP Paseo profiles and gives ad-hoc terminals instant inbox/reply routing |
| **P2** | Build S9/remote MCP credential-brokering HTTP/tunnel proxy (`TOOL_CALL`/`TOOL_RESULT` mediation) | Carried #71; [docs/s9-cloud-paseo.md](s9-cloud-paseo.md) | Removes upstream OAuth/bearer secrets from remote/cloud worker environments |
| **P3** | Add offline code-first trace proposer to `ade-selfeval` follow-ups + zero-call failure separation in Pi pool evals | Issue #1297; [docs/selfeval.md](selfeval.md); [docs/pi-defaults.md](pi-defaults.md) | Captures *Meta-Harness*-style deterministic fixes safely via PRs without `skillopt-night` injection risks |

---

## Citation footnotes

1. <a id="C01"></a>C01 — Databricks Omnigent upstream repository root — `omnigent-ai/omnigent`, commit `85f01e1c60043d68c0bbf79fa2702a10a0acbf9c`, `README.md`. <https://github.com/omnigent-ai/omnigent/tree/85f01e1c60043d68c0bbf79fa2702a10a0acbf9c>
2. <a id="C02"></a>C02 — Meta-Harness benchmark & optimization repository — `JoelNiklaus/harness-optimization`, commit `c98a168014412c2333fca635cdcc0c6c901c0ade`, `README.md`. <https://github.com/JoelNiklaus/harness-optimization/tree/c98a168014412c2333fca635cdcc0c6c901c0ade>
3. <a id="C03"></a>C03 — *Don't Train the Model, Evolve the Harness* Hugging Face Space — `joelniklaus/harness-optimization`, commit `8a542f4dedba22bead14ec83aa1b1e07f46b059b`, `app/src/content/article.mdx`. <https://huggingface.co/spaces/joelniklaus/harness-optimization/tree/8a542f4dedba22bead14ec83aa1b1e07f46b059b>
4. <a id="C04"></a>C04 — Managed MCP Registry and Gateway design & architecture (server holds encrypted `CredentialStore` via Vault Transit / KMS; runners execute zero upstream MCP credentials) — `omnigent-ai/omnigent`, `designs/MCP_REGISTRY_GATEWAY.md:1-120`. <https://github.com/omnigent-ai/omnigent/blob/85f01e1c60043d68c0bbf79fa2702a10a0acbf9c/designs/MCP_REGISTRY_GATEWAY.md#L1-L120>
5. <a id="C05"></a>C05 — Launch-time native MCP inheritance suppression (`mcp.inherit: false`, Claude `allowedMcpServers`/`deniedMcpServers`, Codex `-c mcp_servers.<name>.enabled=false` without editing user config) — `omnigent-ai/omnigent`, `README.md:550-603`. <https://github.com/omnigent-ai/omnigent/blob/85f01e1c60043d68c0bbf79fa2702a10a0acbf9c/README.md#L550-L603>
6. <a id="C06"></a>C06 — ADE 4-class MCP inventory (`shared-safe`, `per-repo`, `per-session`, `external-app`), 12 GB idle stdio footprint measurement, `bin/mcp-lazy`, and `sudo-secretspec` migration — `djbclark-ade`, [docs/mcp-on-demand.md](mcp-on-demand.md#L1-L280). <https://github.com/djbclark/djbclark-ade/blob/master/docs/mcp-on-demand.md>
7. <a id="C07"></a>C07 — Outbound runner WebSocket tunnel channel multiplexing (`ws.open`, `ws.frame`, `ws.close`) and host frame schemas — `omnigent-ai/omnigent`, `omnigent/server/_runner_ws_tunnel.py:1-80` & `omnigent/host/frames.py:1-250`. <https://github.com/omnigent-ai/omnigent/blob/85f01e1c60043d68c0bbf79fa2702a10a0acbf9c/omnigent/server/_runner_ws_tunnel.py#L1-L80>
8. <a id="C08"></a>C08 — Bounded best-effort `SessionEventSender` (`QUEUE_MAX = 1_000`, overflow drops oldest event, failed batches discarded without retry) — `omnigent-ai/omnigent`, `omnigent/planes/session_events.py:21-155`. <https://github.com/omnigent-ai/omnigent/blob/85f01e1c60043d68c0bbf79fa2702a10a0acbf9c/omnigent/planes/session_events.py#L21-L155>
9. <a id="C09"></a>C09 — NATS JetStream coordination (`ADE_COORD_V1` on `ade.v1.>`) and single-daemon O(K) `coord.sock` IPC — `djbclark-ade`, [docs/nats-coordination.md](nats-coordination.md) & [docs/nats-plugin-packaging-and-scale.md](nats-plugin-packaging-and-scale.md). <https://github.com/djbclark/djbclark-ade/blob/master/docs/nats-coordination.md>
10. <a id="C10"></a>C10 — S9 cloud WSS/443 broker decoupling and Ed25519 verify-before-parse diode — `djbclark-ade`, [docs/s9-cloud-paseo.md](s9-cloud-paseo.md) & [docs/signed-agent-message.md](signed-agent-message.md). <https://github.com/djbclark/djbclark-ade/blob/master/docs/s9-cloud-paseo.md>
11. <a id="C11"></a>C11 — Schema-validated `ElicitationRequest` (`requested_schema`) and fail-closed `_input_response` — `omnigent-ai/omnigent`, `omnigent/policies/types.py:363-416` & `omnigent/runner/proxy_mcp_manager.py:70-133`. <https://github.com/omnigent-ai/omnigent/blob/85f01e1c60043d68c0bbf79fa2702a10a0acbf9c/omnigent/runner/proxy_mcp_manager.py#L70-L133>
12. <a id="C12"></a>C12 — Retired `POST /sessions/{session_id}/switch-agent` returning HTTP 410 and `_continue_session_in_fork` publishing `session.superseded` — `omnigent-ai/omnigent`, `omnigent/server/routes/sessions/routes_core.py:6913-6972`. <https://github.com/omnigent-ai/omnigent/blob/85f01e1c60043d68c0bbf79fa2702a10a0acbf9c/omnigent/server/routes/sessions/routes_core.py#L6913-L6972>
13. <a id="C13"></a>C13 — Declarative `ForkHistory` carry modes (`NONE`, `REBUILD`, `PREAMBLE`) and cross-family native rebuild logic — `omnigent-ai/omnigent`, `omnigent/harness_capabilities.py:83-89` & `omnigent/server/routes/sessions/routes_core.py:6272-6312`. <https://github.com/omnigent-ai/omnigent/blob/85f01e1c60043d68c0bbf79fa2702a10a0acbf9c/omnigent/server/routes/sessions/routes_core.py#L6272-L6312>
14. <a id="C14"></a>C14 — ADE self-handoff protocol, same-provider `pi -> pi` exception vs. `X -> pi` restriction, and Carried #59/#70/#82 queue gaps — `djbclark-ade`, [docs/self-session.md](self-session.md#L1-L100) & [docs/queue.md](queue.md). <https://github.com/djbclark/djbclark-ade/blob/master/docs/self-session.md>
15. <a id="C15"></a>C15 — Stateful `PolicyEngine` injecting `session_state`, write-through `labels`, `subtree_usage`, and `user_daily_cost` — `omnigent-ai/omnigent`, `omnigent/runtime/policies/engine.py:45-165, 792-840`. <https://github.com/omnigent-ai/omnigent/blob/85f01e1c60043d68c0bbf79fa2702a10a0acbf9c/omnigent/runtime/policies/engine.py#L45-L165>
16. <a id="C16"></a>C16 — `cost_budget` and `user_daily_cost_budget` downgrade gates blocking only `expensive_models` above `max_cost_usd` — `omnigent-ai/omnigent`, [POLICIES.md:341-379](https://github.com/omnigent-ai/omnigent/blob/85f01e1c60043d68c0bbf79fa2702a10a0acbf9c/docs/POLICIES.md#L341-L379). <https://github.com/omnigent-ai/omnigent/blob/85f01e1c60043d68c0bbf79fa2702a10a0acbf9c/docs/POLICIES.md#L341-L379>
17. <a id="C17"></a>C17 — ADE stateless write/permission guards (`bin/ade-gh-guard` and `bin/ade_approval_window.py`) — `djbclark-ade`, [docs/adversary-gh-shim.md](adversary-gh-shim.md) & [docs/approval-window.md](approval-window.md). <https://github.com/djbclark/djbclark-ade/blob/master/docs/approval-window.md>
18. <a id="C18"></a>C18 — Best-effort `ade.kind=external-review` static label limits (no launcher stamps it today) — `djbclark-ade`, [docs/peer-trust.md](peer-trust.md#L74-L100). <https://github.com/djbclark/djbclark-ade/blob/master/docs/peer-trust.md>
19. <a id="C19"></a>C19 — `omni <tui>` prefix commands (`omnigent/cli_native.py`) and `omni` console entry point — `omnigent-ai/omnigent`, `pyproject.toml:439` & `omnigent/cli_native.py:1-280, 1245-1310`. <https://github.com/omnigent-ai/omnigent/blob/85f01e1c60043d68c0bbf79fa2702a10a0acbf9c/omnigent/cli_native.py#L1-L280>
20. <a id="C20"></a>C20 — Non-Paseo ad-hoc terminal binding (`xmsg herdr-bind` / `paseo4herdr`) and unattached local session gap — `djbclark-ade`, [docs/cross-harness-messaging.md](cross-harness-messaging.md#L1-L60) & [docs/queue.md](queue.md). <https://github.com/djbclark/djbclark-ade/blob/master/docs/cross-harness-messaging.md>
21. <a id="C21"></a>C21 — SWE-bench Pro 10-harness × 2-model sweep (`23.2% -> 52.4%` on `GLM-5.2`, `15.2% -> 36.0%` on `Gemma 4 26B-A4B`, Spearman `-0.05`, and thinking-off drops on Pi, OpenCode, and Crush vs. flat `claude_code`) <!-- historical: external benchmark harness names --> — `JoelNiklaus/harness-optimization`, `README.md:26-48` & `coding/README.md:14-31`. <https://github.com/JoelNiklaus/harness-optimization/blob/c98a168014412c2333fca635cdcc0c6c901c0ade/README.md#L26-L48>
22. <a id="C22"></a>C22 — *Meta-Harness* Harvey LAB outer loop (`adjusted_score`, `update_frontier`, copy-and-adapt mechanisms, +16.7 pp held-out test transfer from `63.4%` to `80.1%`, `0% -> 5.0%` all-pass) — `JoelNiklaus/harness-optimization`, `legal_agent_bench/meta_harness.py:53-174` & `legal_agent_bench/README.md:149-319`. <https://github.com/JoelNiklaus/harness-optimization/blob/c98a168014412c2333fca635cdcc0c6c901c0ade/legal_agent_bench/README.md#L149-L319>
23. <a id="C23"></a>C23 — ADE Pi open-weight routing and confidence-gated model/effort selection — `djbclark-ade`, [docs/pi-defaults.md](pi-defaults.md) & [docs/dynamic-model-effort.md](dynamic-model-effort.md). <https://github.com/djbclark/djbclark-ade/blob/master/docs/pi-defaults.md>
24. <a id="C24"></a>C24 — ADE multi-agent fan-out, merge gate, and transcript-pinned multi-model dialogue — `djbclark-ade`, [skills/fan-out/SKILL.md](../skills/fan-out/SKILL.md), [bin/ade-merge-ready](../bin/ade-merge-ready), & [skills/dialogue/SKILL.md](../skills/dialogue/SKILL.md). <https://github.com/djbclark/djbclark-ade/blob/master/skills/dialogue/SKILL.md>
25. <a id="C25"></a>C25 — `McpService` schema requiring nonempty tool allowlist and `OMNIGENT_MCP_REGISTRY` lookup — `omnigent-ai/omnigent`, `omnigent/server/mcp_registry.py:103-114, 176-195, 349-397`. <https://github.com/omnigent-ai/omnigent/blob/85f01e1c60043d68c0bbf79fa2702a10a0acbf9c/omnigent/server/mcp_registry.py#L103-L114>
26. <a id="C26"></a>C26 — Runner-side `ProxyMcpManager` routing `/v1/mcp/{service}` and fail-closed elicitation schema validation — `omnigent-ai/omnigent`, `omnigent/runner/proxy_mcp_manager.py:1-133`. <https://github.com/omnigent-ai/omnigent/blob/85f01e1c60043d68c0bbf79fa2702a10a0acbf9c/omnigent/runner/proxy_mcp_manager.py#L1-L133>
27. <a id="C27"></a>C27 — Server `McpPolicyAdapter` authorizing session actors and enforcing policies around backend MCP execution — `omnigent-ai/omnigent`, `omnigent/server/mcp_policy_adapter.py:48-120`. <https://github.com/omnigent-ai/omnigent/blob/85f01e1c60043d68c0bbf79fa2702a10a0acbf9c/omnigent/server/mcp_policy_adapter.py#L48-L120>
28. <a id="C28"></a>C28 — ADE Tools-as-Files / Code Mode audit spec (Carried #71) — `djbclark-ade`, [docs/tools-as-files-audit.md](tools-as-files-audit.md#L1-L41). <https://github.com/djbclark/djbclark-ade/blob/master/docs/tools-as-files-audit.md>
29. <a id="C29"></a>C29 — Omnigent host tunnel capabilities & frame schema (`HostHelloFrame`, readiness down-mapping) — `omnigent-ai/omnigent`, `omnigent/host/frames.py:76-250`. <https://github.com/omnigent-ai/omnigent/blob/85f01e1c60043d68c0bbf79fa2702a10a0acbf9c/omnigent/host/frames.py#L76-L250>
30. <a id="C30"></a>C30 — Frontend mirror and server-backed taxonomy of `NATIVE_REBUILD_HARNESSES`, `PREAMBLE_FORK_HARNESSES`, and SDK targets — `omnigent-ai/omnigent`, `web/src/lib/forkHarness.ts:1-140`. <https://github.com/omnigent-ai/omnigent/blob/85f01e1c60043d68c0bbf79fa2702a10a0acbf9c/web/src/lib/forkHarness.ts#L1-L140>
31. <a id="C31"></a>C31 — Atomic Pi session JSONL synthesis from Omnigent items (`_pi_assistant_message`, `write_pi_session_records`) — `omnigent-ai/omnigent`, `omnigent/harnesses/pi_native/resume.py:646-780`. <https://github.com/omnigent-ai/omnigent/blob/85f01e1c60043d68c0bbf79fa2702a10a0acbf9c/omnigent/harnesses/pi_native/resume.py#L646-L780>
32. <a id="C32"></a>C32 — Runner detection of pending native transcript rebuild via `FORK_CARRY_HISTORY_LABEL_KEY` and unset `external_session_id` — `omnigent-ai/omnigent`, `omnigent/runner/native/orchestration.py:11855-11907`. <https://github.com/omnigent-ai/omnigent/blob/85f01e1c60043d68c0bbf79fa2702a10a0acbf9c/omnigent/runner/native/orchestration.py#L11855-L11907>
33. <a id="C33"></a>C33 — Fenced `<omnigent_fork_history>` preamble read-and-clear lifecycle — `omnigent-ai/omnigent`, `omnigent/harnesses/cursor_native/bridge.py:158-196`. <https://github.com/omnigent-ai/omnigent/blob/85f01e1c60043d68c0bbf79fa2702a10a0acbf9c/omnigent/harnesses/cursor_native/bridge.py#L158-L196>
34. <a id="C34"></a>C34 — Persistent conversation `session_state` SQLAlchemy metadata encoding — `omnigent-ai/omnigent`, `omnigent/stores/conversation_store/sqlalchemy_store.py:2313-2342`. <https://github.com/omnigent-ai/omnigent/blob/85f01e1c60043d68c0bbf79fa2702a10a0acbf9c/omnigent/stores/conversation_store/sqlalchemy_store.py#L2313-L2342>
35. <a id="C35"></a>C35 — Cumulative `risk_score_policy` combining `tool_points` and `sensitive_labels` to escalate `guarded_tools` — `omnigent-ai/omnigent`, `omnigent/policies/builtins/risk_score.py:1-128`. <https://github.com/omnigent-ai/omnigent/blob/85f01e1c60043d68c0bbf79fa2702a10a0acbf9c/omnigent/policies/builtins/risk_score.py#L1-L128>
36. <a id="C36"></a>C36 — Bounded CEL step and value-work evaluation (`_ValidationBudget`, `_ValidationEvaluator`) — `omnigent-ai/omnigent`, `omnigent/policies/builtins/cel.py:123-232`. <https://github.com/omnigent-ai/omnigent/blob/85f01e1c60043d68c0bbf79fa2702a10a0acbf9c/omnigent/policies/builtins/cel.py#L123-L232>
37. <a id="C37"></a>C37 — Per-evaluation random nonce `<nonce>...</nonce>` spotlighting in prompt-judge policies — `omnigent-ai/omnigent`, `omnigent/policies/builtins/prompt.py:48-224`. <https://github.com/omnigent-ai/omnigent/blob/85f01e1c60043d68c0bbf79fa2702a10a0acbf9c/omnigent/policies/builtins/prompt.py#L48-L224>
38. <a id="C38"></a>C38 — Refspec-aware `blast_radius` gating and `session_state`-persisted per-turn `spawn_bounds` — `omnigent-ai/omnigent`, `omnigent/policies/builtins/orchestration.py:352-470`. <https://github.com/omnigent-ai/omnigent/blob/85f01e1c60043d68c0bbf79fa2702a10a0acbf9c/omnigent/policies/builtins/orchestration.py#L352-L470>
39. <a id="C39"></a>C39 — `OMNIGENT_SESSION_ENV_PASSTHROUGH` CLI environment forwarding contract — `omnigent-ai/omnigent`, `feature-map/native-harnesses.md:73-77`. <https://github.com/omnigent-ai/omnigent/blob/85f01e1c60043d68c0bbf79fa2702a10a0acbf9c/feature-map/native-harnesses.md#L73-L77>
40. <a id="C40"></a>C40 — `bwrap` (Linux) and `seatbelt` (macOS) native process sandboxing — `omnigent-ai/omnigent`, `README.md:167-205` & `CONTRIBUTING.md:117-120`. <https://github.com/omnigent-ai/omnigent/blob/85f01e1c60043d68c0bbf79fa2702a10a0acbf9c/README.md#L167-L205>
41. <a id="C41"></a>C41 — Separating `infra_unresolved` (excluded) from `harness_failure` (zero model calls, counted as 0; exposed 29/250 silent `hermes` exits) — `JoelNiklaus/harness-optimization`, `coding/README.md:177-208`. <https://github.com/JoelNiklaus/harness-optimization/blob/c98a168014412c2333fca635cdcc0c6c901c0ade/coding/README.md#L177-L208>
42. <a id="C42"></a>C42 — Anti-reward-hacking git-log stripping, test restoration, and leak scanning — `JoelNiklaus/harness-optimization`, `coding/antihack.py:40-160`. <https://github.com/JoelNiklaus/harness-optimization/blob/c98a168014412c2333fca635cdcc0c6c901c0ade/coding/antihack.py#L40-L160>
43. <a id="C43"></a>C43 — HF Space results analysis (5/6 top harnesses deterministic Python; code fixes transfer `+14.4 pp` Flash and fix `Nemotron-3 Ultra` crashes while DeepSeek prompts hurt cross-family `~-10 pp`) — `joelniklaus/harness-optimization`, `app/src/content/chapters/results.mdx:1-66` & `app/src/content/chapters/how-it-works.mdx:1-99`. <https://huggingface.co/spaces/joelniklaus/harness-optimization/blob/8a542f4dedba22bead14ec83aa1b1e07f46b059b/app/src/content/chapters/results.mdx>
44. <a id="C44"></a>C44 — `Polly` multi-harness orchestrator YAML composition — `omnigent-ai/omnigent`, `examples/polly/config.yaml:1-120`. <https://github.com/omnigent-ai/omnigent/blob/85f01e1c60043d68c0bbf79fa2702a10a0acbf9c/examples/polly/config.yaml#L1-L120>
45. <a id="C45"></a>C45 — `Debby` two-headed Claude + GPT brainstorming & debate composition — `omnigent-ai/omnigent`, `examples/debby/config.yaml:1-120`. <https://github.com/omnigent-ai/omnigent/blob/85f01e1c60043d68c0bbf79fa2702a10a0acbf9c/examples/debby/config.yaml#L1-L120>
46. <a id="C46"></a>C46 — Prompt-injection risk of unreviewed nightly transcript-to-instruction-file edits (`bin/skillopt-night`, historical reference) — `djbclark-ade`, [docs/threat-model.md](threat-model.md#L158-L160). <https://github.com/djbclark/djbclark-ade/blob/master/docs/threat-model.md>
47. <a id="C47"></a>C47 — Offline operational self-evaluation (`bin/ade-selfeval`) and "Later" bounded read-only model investigation roadmap — `djbclark-ade`, [docs/selfeval.md](selfeval.md#L84-L95). <https://github.com/djbclark/djbclark-ade/blob/master/docs/selfeval.md>
