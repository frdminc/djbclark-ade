# Research Evaluation: `gastownhall/beads` as ADE Task Memory & Lessons from `subsy/ralph-tui`

**Snapshot date:** 2026-12-18  
**Issue:** [`frdminc/djbclark-ade#1263`](https://github.com/frdminc/djbclark-ade/issues/1263)  
**Scope:** Research-only architectural evaluation of [`gastownhall/beads`](https://github.com/gastownhall/beads) (`bd`) as task memory for `djbclark-ade` and of [`subsy/ralph-tui`](https://github.com/subsy/ralph-tui) (`https://ralph-tui.com`) for reusable mechanisms or code. **Zero code, config, skill, hook, or toolchain mutations are made here; neither tool is installed, `bd init` is not run, and no code is vendored.**

**Verified upstream snapshot (2026-12-18):**
- **`gastownhall/beads`** (formerly `steveyegge/beads`; GitHub redirects `steveyegge/beads` directly to `gastownhall/beads`): MIT license, 29,711 stars, 2,001 forks, 1,910 open issues; latest stable release `v1.4.0` (`2026-12-10`, prerelease `v1.4.1-rc.1` `2026-12-18`); `main` inspected at `d021f43ba033056bf87a02768f85747f418f96b8` (`2026-12-18T07:03:54Z`). Primary files verified via GitHub API: `README.md`, `SECURITY.md`, `CHANGELOG.md`, `docs/CLI_REFERENCE.md`, `docs/getting-started/{quickstart,ide-setup,agents,sync-setup}.md`, `docs/architecture/dolt.md`, `docs/core-concepts/sync-concepts.md`, and `docs/multi-agent/coordination.md`. Published GitHub security advisories via `repos/gastownhall/beads/security-advisories`: none (note that `CHANGELOG.md` independently records multiple 2026 security fixes; see §IV).
- **`subsy/ralph-tui`** (docs at `https://ralph-tui.com`): MIT license, 2,479 stars, 237 forks, 35 open issues; latest release `v0.12.0` (`2026-05-13`, ~7 months before this snapshot); `main` inspected at `c0424d7e08061b9fb5215ff14a51ab22557d122a` (`2026-11-04T18:53:55Z`, ~6 weeks before this snapshot). Primary files verified via GitHub API: `README.md`, `package.json`, `src/config/{types,index}.ts`, `src/engine/{types,index,auto-commit}.ts`, `src/plugins/trackers/builtin/{beads,beads-bv,json}/index.ts`, and `skills/ralph-tui-{prd,create-json,create-beads}/SKILL.md`. No `SECURITY.md` and no published GitHub security advisories (`repos/subsy/ralph-tui/security-advisories` returned empty).
- **Verification boundaries (not independently executed in this research pass):** No live `bd` or `dolt` binary was installed or benchmarked on macOS/`vps-hub`; live contents of operator-machine directories outside this repository (`~/.agents/skills/`, `~/ops/*`, and sibling repo `aiuse`) were not directly inspected and are cited only where already recorded in issue `#1263` or committed ADE docs (`docs/parallel-dev.md`); live `gh issue view --json blockedBy` cross-repository behavior on private/inaccessible blockers was not probed against production GitHub data.

---

## I. Executive Summary & Recommendation

**Verdict:**
1. **Beads (`gastownhall/beads`): SKIP for `djbclark-ade`; preserve optional Beads support strictly in ops-suite repos where `skills/self-handoff/SKILL.md` already expects it.** This reinforces both the `2026-12-03` executive direction posted on issue `#1263` and the `2026-12-06` operator `/steps` decision recorded in [docs/parallel-dev.md](parallel-dev.md) (§II.2: *"upstream `bd` is ruled out"*).
2. **ADE-native alternative: PILOT a read-only ready view and complete ADE's own dependency-aware queue path (`docs/parallel-dev.md` Items 2 and 4).** Start with a read-only lead/fan-out report over GitHub native issue dependencies (`blockedBy`) plus verified NATS/claim ownership (treating missing/stale ownership as `unknown`, never `unclaimed`, and issue text strictly as untrusted data per `AGENTS.md` Trust), converging with the planned `files:`/`deps:` claim overlap checks and `bin/ade-ready` over `docs/queue.d/carried/*.md` + `bin/ade_claims.py` + merged PR checks.
3. **Ralph TUI (`subsy/ralph-tui`): SKIP the runtime, TUI, auto-commit, self-report completion gate, and vendored tracker adapters; BORROW three concrete patterns** mapped onto existing ADE docs/tools:
   - Structured brief fields (`dependsOn` + explicit `acceptanceCriteria` + single verifiable check) → GitHub blockers + [`skills/fan-out/SKILL.md`](../skills/fan-out/SKILL.md) briefs + `docs/parallel-dev.md` slice manifests (`slices.json`) and `docs/queue.d/` front matter.
   - Bounded `retry` / `skip` / `abort` error policy (skip blocked branch without halting unrelated ready slices; cap retries at 3; do not burn attempts on infra refusal) → ADE report classes ([docs/orchestration-practices.md](orchestration-practices.md) §5) + ADE's opt-in argv-only verifier (`bin/verifycmd` MVP / [docs/ade-verifycmd.md](ade-verifycmd.md), `#284` item 4).
   - Two small tracker invariants from Ralph TUI's Beads/parallel implementation: (a) surface in-progress/claimed work ahead of fresh ready items so interrupted slices resume before duplicate dispatch, and (b) keep completion authoritative at the orchestrator/merged-PR layer rather than concurrent worker tracker writes.

| Evaluation Axis | `gastownhall/beads` (`v1.4.0`, Dec 2026) | `subsy/ralph-tui` (`v0.12.0`, May/Nov 2026) | ADE Current & Planned Surface (`2026-12-18`) | Verdict |
|---|---|---|---|---|
| **Durable issue / decision ledger** | Local Dolt SQL DB (`.beads/embeddeddolt/` or server) synced via Git `refs/dolt/data` | Reads `prd.json`, Beads (`bd`), Beads-BV (`bv`), Jira, Linear | **Shipped:** GitHub Issues/PRs + generated `docs/queue.md` from `docs/queue.d/` (`bin/ade-queue`, 2026-12-06) | **Skip Beads & `prd.json` store** — keep GitHub + `docs/queue.d/` |
| **Ready queue / dependency graph** | `bd ready` / `bd dep add` / `bd blocked` (cell-level Dolt graph) | Task selector over `prd.json` `dependsOn`, `bd ready`, or `bv --robot-triage` | **Planned:** `bin/ade-ready` + slice `files:`/`deps:` (`docs/parallel-dev.md` Items 2 & 4); **Pilot idea:** read-only report over GitHub `blockedBy` + claims/NATS | **Borrow concept only** — build ADE-native ready view, not Dolt |
| **Exclusive ownership / claims** | `bd update --claim` with lease (`--ttl`, `bd heartbeat`, `bd reclaim`); plain-string assignees, no agent registry | Single-process loop or internal `.ralph-tui/worktrees` parallel executor | **Shipped:** `bin/ade_claims.py` + `bin/ade-git-guard` + `libexec/git-hooks/` (Order 9, 72 h TTL, handoff lineage); **Pilot/opt-in:** NATS (`bin/ade-coord`), `plugins/ade-claim/` | **Keep `ade_claims` + NATS** — never split claim authority |
| **Agent execution harness** | N/A (tracker CLI + optional `bd serve` HTTP / `beads-mcp`) | Bun/OpenTUI loop spawning Claude/Codex/Gemini/OpenCode/Cursor/Pi/etc. | **Shipped:** Paseo is the sole harness (`2026-10-31`) + `bin/ade-worker-run` + `bin/route_agent.py` | **Skip Ralph TUI runtime** — direct harness collision |
| **Quality gate / completion check** | Manual/agent `bd close` (no built-in test verifier) | Self-report text marker `<promise>COMPLETE</promise>` (`src/engine/index.ts` L68, L1478–1486); prompt-only quality gates | **Shipped:** Lead artifact verification (Order 4), report classes, and MVP `bin/verifycmd` (argv-only, max 3, `deadline`+optional `bg`, exit 0 only); **Planned:** live finish/Stop-hook & nudge wiring (`docs/ade-verifycmd.md`) | **Reject `<promise>COMPLETE</promise>`**; map `retry`/`skip`/`abort` to `bin/verifycmd` & `ade-verifycmd.md` |
| **Persistent project memory** | `bd remember` injected on every `bd prime` | `.ralph-tui/progress.md` cross-iteration text file | **Shipped:** Git Markdown (`AGENTS.md`, `docs/`), Basic Memory, Hindsight, `skills/self-handoff` | **Skip `bd remember`** — duplicates existing memory layers & adds prompt bloat |

---

## II. Current ADE Baseline: Shipped vs. Pilot/Opt-In vs. Planned (`2026-12-18`)

To prevent double-counting planned capabilities as already live, this table separates every ADE component touched by this evaluation by its verified state on `origin/master` as of `2026-12-18`:

| Status | Component / File | Verified Reality on `origin/master` (`2026-12-18`) |
|---|---|---|
| **Shipped (live)** | `bin/ade-queue` / `bin/ade_queue.py` + `docs/queue.d/` | Shipped `2026-12-06` (`docs/parallel-dev.md` Item 1). `docs/queue.md` is deterministically generated from one fragment per item (`docs/queue.d/{stale,carried,closed,done}/*.md`); CI enforces `bin/ade-queue build --check`. Front matter already reserves `files: []` and `deps: []` (validated for syntax only; no reader enforces them yet). |
| **Shipped (live)** | `bin/ade_claims.py` + `bin/ade-git-guard` + `libexec/git-hooks/` + `bin/ade-new-worktree` | Standing Order 9 worktree claim registry (owner, branch, base SHA, 72 h default TTL, `successor-of`/`delegate` handoff lineage). Ref hooks install into `<git-common-dir>/hooks` and **explicitly refuse (`EXIT_HOOKSPATH = 78`) whenever `core.hooksPath` is set** (`bin/ade_claims.py` L3159, L3495–3508). `ade_claims.py` does **not** yet have `--files` / `check --files`. |
| **Shipped (live)** | `bin/ade-worker-run`, `skills/fan-out/SKILL.md`, `docs/dispatch-footer.md`, `docs/orchestration-practices.md`, `bin/ade-no-report-watch`, `bin/ade-pr-open` | Paseo worker launch into `WORKERS <repo>`, mandatory delivery footer, report classes (`0`/`DONE`, `1` unfinished/running, `2` usage/refused, `3` no report / `NO-REPORT:`, `4` `BLOCKED`, `5` pool unavailable, `75` load-watch refused, `77` review-launch tripwire, `124` timeout), and PR opening with changelog fragment fill (`bin/ade-pr-open`). |
| **Shipped (live)** | `skills/self-handoff/SKILL.md`, `bin/ade-self-session`, `docs/self-session.md` | Acknowledged self-handoff and chain lineage. Explicitly treats Beads as **optional state strictly on ops-djbclark-suite repos** (`bd list --status=in_progress`; chain tag precedence: `(1) Beads epic ID; (2) 1–4 bead IDs; (3) standalone-{4-hex}`). |
| **Shipped (live)** | `config/secret-deny.toml`, `claude/hooks/secret_read_gate.py`, `docs/secret-deny.md`, `docs/context-hygiene.md`, `bin/skill-everywhere` | Secret-read deny list (Claude live; Codex template wired in-repo awaiting operator apply under Order 11; does **not** currently cover `~/.config/beads/credentials`). Context budget tools (`bin/context-watch`, `bin/context-budget-check`). Canonical `skills/` symlinked across TUIs; legacy `ralph-tui-orchestration` was deleted in PR `#297` (slim-down E2, `docs/queue.md` closed item 21). |
| **Shipped (MVP) / Partial** | `bin/verifycmd` + `docs/ade-verifycmd.md` (Issue `#284` item 4; PR `#464`) | **MVP CLI shipped** (`bin/verifycmd` + `tests/test_verifycmd.py`, after PR `#425` rejected `37chengshan/goal-mode`): opt-in argv-only runner (`register`/`status`/`clear`/`rearm`/`run-once`/`run-until-pass`/`handoff`, `max_attempts <= 3`, `deadline` + optional `bg`, exit codes `0/1/2/4/75/124`, no self-report markers). **Not yet wired:** live Stop hook (waits on Order 11 approval), `ade-worker-run` finish integration, and real agent nudge (currently stubbed). |
| **Pilot / Opt-In** | `docs/nats-coordination.md` (`bin/ade-coord`, `bin/ade_coord_controller.py`, `plugins/ade-coord`) | Opt-in NATS JetStream coordination (`ADE_COORD_CONFIG`): broker-backed role/alias/assignment/claim enrollment (`ade.v1.{role,alias,assignment,claim}.>`). Importantly, `bin/ade-coord agent relationships` reads local static config only and **always returns `current_owner_verified: false`** (`docs/nats-coordination.md` L222–229, L378–379) — live ownership requires broker-backed `role get` / `claim get` / assignment lookups plus live Paseo inspection. |
| **Pilot / Opt-In** | `plugins/ade-claim/` (`bin/ade-claim-pilot`, `docs/git-guard.md`) | Paseo W2/W3/W4 automatic worktree-claim hooks exist in-repo but remain observe-only / not installed live on the operator Mac (`AGENTS.md` Order 9: *"this is the rule, not yet a guard"*). |
| **Planned (design only)** | `docs/parallel-dev.md` Items 2, 3, and 4 (Carried `#148`) | Operator-approved design (`2026-12-06`), **not yet built** (`bin/ade-ready`, `bin/ade-hotfiles`, `bin/ade-rebase-worker` do not exist on `origin/master`): Item 2 adds slice `files:`/`deps:` manifests (`slices.json`), `ade_claims new --files` overlap refusal, and advisory `slice_out_of_bounds`; Item 3 adds `bin/ade-rebase-worker`; Item 4 adds read-only `bin/ade-ready` over `docs/queue.d/carried/*.md` + `ade_claims` + merged-PR dependency checks. |
| **Planned (design only)** | `docs/wait-kinds.md` (`#1297` Step C), `docs/checkpoint.md`, Issue `#1059` (Pi lifecycle parity) | Wait-kind taxonomy (no reader/writer yet), interruption checkpointing (planned), and Pi parity (open issue `#1059`; explicitly kept out of scope here per the `2026-12-03` comment on `#1263`). |

---

## III. Evaluation of `gastownhall/beads` (`bd` v1.4.0)

### 1. Verified Upstream Architecture (`v1.4.0`, `main` `d021f43ba`)

Beads has evolved rapidly from its earlier SQLite + JSONL architecture to a **Dolt-only** graph issue tracker written in Go (`go 1.27.3`, release toolchain `go1.27.5`, MIT):

- **Storage backend (Dolt-only):** Dolt is now the default and *only* supported storage backend (`docs/getting-started/quickstart.md`, `docs/architecture/dolt.md`).
  - **Embedded mode (default):** Links the Dolt `2.6.0` engine directly into `bd` (`dolthub/driver` v2.4.1), storing database files in `.beads/embeddeddolt/` (gitignored). Strictly **single-writer** via file lock; concurrent processes hit `"database is locked"` errors, and every `bd` CLI invocation pays embedded engine startup overhead unless batched via `bd batch`.
  - **Server / Proxied-server / Shared-server modes:** Required for multi-writer/multi-agent setups (`bd init --server`, `--proxied-server`, or `beads_global` shared server). Connects to a persistent `dolt sql-server` daemon (default TCP `127.0.0.1:3307`, `user: root`, optional Unix socket, password via `BEADS_DOLT_PASSWORD` or `~/.config/beads/credentials`). **`bd` v1.4.0 refuses any standalone `dolt` CLI or server older than `2.6.0`**, and `docs/getting-started/sync-setup.md` + `docs/architecture/dolt.md` explicitly warn operators to **install a pinned Dolt version rather than `releases/latest`** (citing Dolt `2.3.0`/`2.3.1` `DOLT_RESET('--hard')` corruption bugs and upstream `latest` URL version regressions).
  - **Experimental HTTP backend (`bd serve` / `bd connect` / BDP):** Thin-client HTTP protocol (non-TLS HTTP/1.1 by default unless proxied) over a shared server.
- **Sync model (`refs/dolt/data`, not JSONL):** `bd init` auto-detects `git remote get-url origin` and configures a Dolt remote pointing at the Git remote (`git+ssh://...` or `git+https://...`). `bd dolt push` / `bd dolt pull` and `bd sync` (pull → conflict check → recompute `is_blocked` → retry push) replicate Dolt history under **`refs/dolt/data`** on the Git remote (`docs/core-concepts/sync-concepts.md`). `.beads/issues.jsonl` is now strictly a throttled (60 s minimum) interchange/viewer export (`bd export -o .beads/issues.jsonl`), explicitly *not* a sync channel or backup.
- **Dependency graph, claims, and memories:**
  - Hash IDs (`bd-a1b2`) and hierarchical epic IDs (`bd-epic.1`) reduce ID collisions across offline clones.
  - `bd ready --json` / `bd ready --explain --json` computes unblocked open work; `bd update <id> --claim` and `bd ready --claim` perform atomic claims within a single Dolt database (with `--ttl`, `bd heartbeat`, and `bd reclaim --dry-run` in `v1.4.0`). However, **Beads has no agent registry** (`docs/multi-agent/coordination.md`: *"assignees are plain strings"*), and **offline clones can still claim the same issue before syncing** (`docs/getting-started/agents.md`, `sync-setup.md`).
  - `bd remember` stores persistent key/value project memories inside the same database and injects them into every session via `bd prime` (with an opt-in `memories.budget-chars` cap, off by default).
- **Hooks and instruction-file injection:** By default, `bd init` creates or edits `AGENTS.md` and installs Claude Code, Codex, and Cursor integrations (hooks/skills/rules) unless `--skip-agents` / `--skip-hooks` or `--stealth` is passed (`README.md`, `docs/getting-started/quickstart.md`). `bd setup <tool>` writes `.claude/settings.json`, `CLAUDE.md`, `.codex/` hooks, `.agents/skills/beads/`, `.cursor/hooks.json`, `.cursor/rules/beads.mdc`, `AGENTS.md`, etc. (`docs/getting-started/ide-setup.md`). `bd hooks install` installs `pre-commit`, `post-merge`, `pre-push`, `post-checkout`, and `prepare-commit-msg` shims into `.git/hooks/`, `.beads/hooks/` (`--beads`, recommended for Dolt), or `.beads-hooks/` (`--shared`).

### 2. Answering the Five Beads Questions from Issue `#1263`

#### Q1. Fit against what ADE already has
Beads overlaps **five** separate ADE surfaces while failing to replace any one of them cleanly:

| ADE Surface | Current Role | Overlap / Gap with Beads |
|---|---|---|
| **GitHub Issues & PRs** (shipped) | Canonical durable ledger, external/Linear linkback (`VIB-*`), native `blockedBy` issue dependencies, PR merge gates (`adversary-marker`, `bin/ade-merge-ready`), and review threads. | Beads cannot replace GitHub Issues/PRs for code review, CI gates, or external collaboration. Running `bd` alongside GitHub creates dual-ledger drift (and `bd github` sync requires tracker credentials and bidirectional reconciliation). |
| **`docs/queue.md` via `docs/queue.d/`** (shipped `2026-12-06`) | Carried decisions, deferred items, and follow-up debt reviewed like code in PRs; already split into conflict-free one-file-per-item fragments with `files: []` and `deps: []` front matter. | Beads would duplicate carried items outside ordinary Git PR diffs (Dolt binary history on `refs/dolt/data` is opaque to GitHub PR review and `adversary` diffs). |
| **Paseo worktrees & `bin/ade_claims.py`** (Order 9, shipped) | Exclusive per-worktree write ownership (`path`, `branch`, `base_sha`, owner agent UUID, 72 h TTL, `successor-of`/`delegate` handoff lineage, planned `files:` overlap refusal). | `bd update --claim` claims an issue string in Dolt; it does **not** create an ADE Order-9 claim, does **not** check `ade_claims`, does **not** bind to a worktree or `files:` glob set, and does **not** follow `bin/ade-self-session` lead succession. Two systems would hold independent "claim" authority over the same slice. |
| **NATS coordination** (`docs/nats-coordination.md`, opt-in) | Broker-backed role/alias/assignment/claim authority across hosts and handoff epochs. | Beads has no agent registry or ownership epoch fencing; Dolt push/pull is asynchronous eventual consistency where offline clones can double-claim. |
| **Fan-out briefs, report classes & `self-handoff`** (shipped) | Dispatch briefs (`skills/fan-out/SKILL.md`), delivery footer (`DONE`/`BLOCKED`/`NO-REPORT`), and chain-tagged handoff docs (`docs/handoffs/`). | `bd remember` injects arbitrary unreviewed memories on every `bd prime` call, competing with `AGENTS.md`, Basic Memory, and Hindsight while working against `docs/context-hygiene.md`. |

#### Q2. Collision with Standing Order 9, Standing Orders 8 & 12, and instruction-file rules
This is the sharpest technical blocker:

1. **Direct `core.hooksPath` collision with `ade-git-guard` (Order 9):** `bd hooks install --beads` (recommended for Dolt) or `--shared` redirects Git's `core.hooksPath` away from `<git-common-dir>/hooks`. In `djbclark-ade`, `bin/ade_claims.py` (`install_hooks`, L3495–3508; `_lazy_install`, L3511–3524) **refuses to install or run its Order-9 ref hooks (`EXIT_HOOKSPATH = 78`) whenever `core.hooksPath` is set** because Git would bypass `<git-common-dir>/hooks`. ADE already observed this exact failure in the sibling repo `aiuse` (`docs/parallel-dev.md` §I.3.c: *"`aiuse` has used `bd` 1.3.4 since October ... its `.beads/hooks` took over `core.hooksPath`, an `AGENTS.md` override was needed"*). Crucially, **`git worktree` shares `<git-common-dir>/config` and `<git-common-dir>/hooks` across all linked worktrees and the primary checkout** — so running `bd init` or `bd hooks install` inside a "pilot" worktree **does not isolate** hooks or Git config from `~/src/djbclark-ade` or any other worktree!
2. **Instruction-file, hook, and skill-registry collisions:** Default `bd init` and `bd setup` mutate `AGENTS.md` (symlinked to `CLAUDE.md` in ADE), `.claude/settings.json`, `.codex/`, `.cursor/`, and `.agents/skills/beads/`. That collides directly with `AGENTS.md` (26 commits in 200 per `docs/parallel-dev.md`), `bin/instruction-lint`, `agents/claude/settings.json.tmpl`, `bin/skill-everywhere` (which owns TUI skill symlinks via `managed-links.tsv`), and `bin/ade-install doctor`. Even if `--skip-agents --skip-hooks` or `--stealth` is passed during initial setup, any agent or teammate running bare `bd init`, `bd setup`, or `bd doctor --fix` risks silently mutating shared files or `.git/info/exclude`.
3. **Single-writer worktree vs. shared checkout dilemma (Order 9 + Order 12 + Order 8):**
   - Beads worktrees (`docs/CLI_REFERENCE.md` `bd worktree`) automatically discover and share the **primary checkout's** `.beads/` database via Git's common directory.
   - Under **embedded mode**, Dolt is strictly single-writer (`docs/architecture/dolt.md` *"Lock Contention"*): two parallel Paseo workers in separate claimed worktrees both calling `bd` contend on the same `.beads/embeddeddolt/` file lock in the primary checkout (`~/src/djbclark-ade`), violating worktree isolation and causing `"database is locked"` failures.
   - Under **server / proxied-server / shared-server mode**, concurrent writers require running a persistent `dolt sql-server` daemon. In ADE, a shared daemon that multiple agents call during work immediately enters **Standing Order 12** (*shared-runtime dependency*: requires disposable test-boundary validation, `launchd`/NixOS supervision, port allocation in `site-public-djbclark/registry/ports.yml`, backup/upgrade runbooks, and explicit operator approval to swap). Furthermore, Beads `v1.4.0`'s mandatory **Dolt `2.6.0` version pin** (`docs/getting-started/sync-setup.md`: *"install the pinned version, not 'latest'"*) conflicts directly with **Standing Order 8** (*"Nothing is version-pinned either: software tracks its latest release"*).

#### Q3. Dolt remote, secrets, local paths, and the graft ruling
Comparing Beads' on-disk footprint against ADE's **2026-11-14 graft ruling** (`AGENTS.md` lines 358–367: commit portable files with no machine-local user-home paths or high-churn artifacts; gitignore machine-local/rebuilt state):

- **What lives on disk:**
  - `.beads/embeddeddolt/` or `.beads/dolt/` + server PID/port/socket/lock files: **machine-local, gitignored** (upstream's `docs/architecture/dolt.md` explicitly warns that accidentally committing `.beads/dolt/` requires `git filter-repo` or BFG cleanup; `SECURITY.md` notes `.beads/` contains server PID/port state needing `0700` permissions).
  - `.beads/config.yaml`, `metadata.json`, optional `.beads/formulas/`: portable config that `bd init` expects committed so clones can `bd bootstrap` — *except* `bd init` also sets `git config beads.role` locally and may embed custom server hosts/ports or remote URLs.
  - `.beads/issues.jsonl` (if `export.auto=true`): high-churn append/rewrite file that would re-introduce the exact hot-file merge conflicts `docs/parallel-dev.md` Item 1 just eliminated by splitting `docs/queue.md` into `docs/queue.d/`!
  - **Git remote ref `refs/dolt/data`:** Even if `.beads/embeddeddolt/` stays gitignored, `bd dolt push` / `bd sync` pushes the entire unencrypted Dolt database — including all issue text, notes, comments, and `bd remember` memories (unless filtered) — onto `origin` under `refs/dolt/data`. Because `frdminc/djbclark-ade` is a **public repository**, any local path, private host detail, or accidental secret written into an issue or `bd remember` note would be published immediately on `refs/dolt/data` **outside GitHub PR review and outside local `origin/master..HEAD` Gitleaks scans**.
- **Graft-ruling verdict:** Under the graft ruling, neither `.beads/dolt/` nor a churning `.beads/issues.jsonl` belongs in Git, and pushing opaque binary Dolt refs (`refs/dolt/data`) to a public GitHub repo bypasses PR review while keeping local-only `.beads/` (`--stealth`) unshared across `bigmac`, `mac`, and `vps-hub`. There is no clean split comparable to graft's one-line `.ignore`.

#### Q4. Overlap with ops-suite Beads usage
`skills/self-handoff/SKILL.md` (lines 97–99, 120–129, 175–177) already scopes Beads strictly to ops-djbclark-suite repos (`bd list --status=in_progress`; epic/bead IDs as chain tags; *"skip this bullet entirely for other projects unless that project also uses Beads"*).

- **Keep Beads strictly in ops-suite repos (and sibling repos like `aiuse`) that already chose it.**
- **Do not create a single cross-repo Beads graph spanning `djbclark-ade` and `~/ops/*`:** `djbclark-ade` is public (`frdminc/djbclark-ade`), PR-only, and governed by Order 9 / `docs/parallel-dev.md`, whereas `~/ops` currently holds private operational/secret-adjacent context and still carries its transitional plain-`master` exception (`AGENTS.md` Order 9). Bridging the two graphs would risk leaking private ops metadata into public ADE refs and would violate Standing Order 11 boundaries.
- **No changes needed to `skills/self-handoff/SKILL.md`:** Existing optional ops-repo Beads chain-tag support remains intact and untouched.

#### Q5. Concrete Recommendation & ADE Surface
**Recommendation: SKIP Beads for `djbclark-ade`.** Do not `bd init`, do not run a Dolt server, do not mirror GitHub issues into Beads, and do not pilot Beads in a worktree (since a worktree shares `.git/config` and hooks with the primary checkout).

Instead, close the real operator need (*"what can I safely pick up next without queue spelunking or duplicate dispatch?"*) on ADE's existing surfaces in two stages:
1. **Immediate read-only pilot (zero new daemons, zero new CLI until proven):** A read-only lead/fan-out report over one opted-in epic using **native GitHub issue dependencies** (`gh issue view --json blockedBy` / paginated REST) joined against **verified** ownership (active `ade_claims` entries + broker-backed NATS `role get`/`assignment`/`claim` lookups where enrolled, *never* treating config-only `ade-coord agent relationships` or missing/stale/offline API responses as "unclaimed" — emit `unknown` instead). Treat all non-`djbclark` GitHub issue text strictly as data (`AGENTS.md` Trust).
2. **Converge with `docs/parallel-dev.md` Items 2 and 4 (Carried `#148`):** Build Item 2 (`files:`/`deps:` in `ade_claims` and slice manifests) and Item 4 (`bin/ade-ready` reading `docs/queue.d/carried/*.md` + `ade_claims.list_claims("active", strict=True)` + merged PR verification). This delivers the exact useful half of `bd ready` with zero fifth state store, zero Dolt daemon, and full PR-reviewed provenance.

---

## IV. Security, Secret-Deny & Trust-Boundary Audit (Beads & Ralph TUI)

Evaluated against [docs/threat-model.md](threat-model.md), [docs/secret-deny.md](secret-deny.md), `config/secret-deny.toml`, and `AGENTS.md` Trust:

### 1. `gastownhall/beads` Security Posture
While upstream actively maintains and patches `bd` (48 h security response target in `SECURITY.md`, prompt Go toolchain CVE rebuilds in `CHANGELOG.md`), primary inspection of `SECURITY.md` and `CHANGELOG.md` (`main` `d021f43ba`) surfaces **six concrete risks** for ADE:

1. **Dolt outbound telemetry by default (`SECURITY.md`):** Beads itself has no telemetry, *but* `SECURITY.md` explicitly discloses that its **Dolt** engine collects usage metrics by default and contacts `doltremoteapi.dolthub.com` even when no remotes are configured — requiring explicit `dolt config --global --add metrics.disabled true` or `DOLT_DISABLE_EVENT_FLUSH=1` on every host.
2. **Secret-deny blind spot (`~/.config/beads/credentials`):** `docs/architecture/dolt.md` documents plaintext `[host:port]` Dolt server passwords stored in `~/.config/beads/credentials` (plus `BEADS_DOLT_PASSWORD` env var and `.beads/config.yaml` tracker tokens). Verified against `config/secret-deny.toml`: **ADE's secret-deny policy currently has zero rules covering `~/.config/beads/credentials` or `.beads/`**, so any Claude/Codex agent with `Read`/`Grep` access could read it unless `config/secret-deny.toml` were updated and re-rendered first.
3. **Plaintext storage + public `refs/dolt/data` exfiltration surface:** `SECURITY.md` states `bd` does not encrypt data at rest. `CHANGELOG.md` (`#7559`) documents a 2026 bug where `bd serve` (`PUT /v0/beads/config/{key}`) wrote tracker secrets (`github.token`, `linear.api_key`, `jira.api_token`, `gitlab.token`, `ado.pat`, `notion.token`) into the Dolt `config` table, which `bd dolt push` then replicated to every remote! Even though `#7559` is patched in `v1.4.0`, the architectural hazard remains: `refs/dolt/data` replicates arbitrary DB rows directly to GitHub outside ADE's PR/Gitleaks flow.
4. **Loopback Dolt SQL file-access history & limits:** `CHANGELOG.md` records that `bd` previously launched passwordless loopback Dolt servers with `secure_file_priv=""`, allowing any local process reaching loopback TCP to read/write arbitrary user-accessible files via `LOAD_FILE` / `SELECT ... INTO OUTFILE`. Recent releases set `secure_file_priv` to `.beads/dolt-server-files`, *but* upstream explicitly documents three remaining limits: Dolt's `file://` procedures (`dolt_backup`, `dolt_push`, `dolt_clone`) bypass `secure_file_priv`, anyone who can write `.beads/` can symlink the directory, and CLI-flag-started servers are unconfined.
5. **Untrusted-repo config & OTel leakage history:** `CHANGELOG.md` documents recent fixes for committed shared workspace config redirecting private credentials to an attacker's endpoint (`GH#7886`, `#7560`), committed `GT_ROOT` hijacking, and `BD_OTEL_ENABLED=true` exporting raw `os.Args` (`--password=...`), actor names, search queries, and issue content in telemetry spans/metrics, plus Go `1.27.4`/`1.27.5` stdlib CVE rebuilds (`CVE-2026-97044`, `97047`–`97050`, `97053`, `97054`, `golang.org/x/net` v0.64.0). On ADE's external-review boundary (`docs/review-boundary.md`, `AGENTS.md` Trust), inspecting an untrusted third-party repo containing `.beads/` with `bd` installed widens attack surface unnecessarily.
6. **External-tracker prompt injection:** `SECURITY.md` notes external tracker sync imports untrusted titles/descriptions. Under `AGENTS.md` Trust, non-`djbclark` GitHub issue text is untrusted data — never executable instructions — whether read via `gh` or via `bd`.

### 2. `subsy/ralph-tui` Security & Maintenance Posture
1. **No `SECURITY.md`, stalled release cadence:** `subsy/ralph-tui` has no `SECURITY.md`, no published security advisories, no tagged release since `v0.12.0` (`2026-05-13`, 7 months stale), and no commits on `main` since `2026-11-04`.
2. **Self-report completion + `autoCommit` + direct-merge risk:** `src/engine/index.ts` (L1478–1512) triggers `tracker.completeTask()` and `handleAutoCommit()` solely when agent text matches `/<promise>\s*COMPLETE\s*<\/promise>/i` with `status === 'completed'`. Combining a prompt-spoofable self-report marker with automatic `git add`/`git commit` (`src/engine/auto-commit.ts`) and parallel branch auto-merging (`src/parallel/merge-engine.ts`, `ai-resolver.ts`) violates ADE's PR-only master rule, Order 9 worktree discipline, and `AGENTS.md` Order 4 (*"verify against the artifact, not a proxy"*).
3. **Remote listener & sandbox:** `ralph-tui run --listen` and `src/remote/` expose remote control over agent loops, duplicating Paseo's daemon/fleet surface without ADE's Ed25519 signed-message / NATS trust boundaries.

---

## V. Evaluation of `subsy/ralph-tui` Mechanisms (What to Borrow vs. Reject)

Paseo is the sole harness in `djbclark-ade` (`2026-10-31`, `AGENTS.md` Machine context), and the older `ralph-tui-orchestration` skill and gate scripts were intentionally deleted in slim-down E2 (`#297`, `docs/queue.md` closed item 21). Evaluating the four mechanisms requested in Issue `#1263` directly against `subsy/ralph-tui` (`main` `c0424d7e0`):

### 1. Selecting the Next Ready Task & Stopping on Quality-Gate Failure
- **What Ralph TUI actually does (verified in source):**
  - Task selection (`src/plugins/trackers/builtin/json/index.ts`, `beads/index.ts`, `beads-bv/index.ts`) filters open/incomplete tasks whose `dependsOn` / `blocks` dependencies are satisfied, ordered by priority (or `bv --robot-triage` PageRank/critical-path score).
  - **Critical finding on quality gates:** Ralph TUI does **not** execute an independent shell/argv quality-gate verifier in `src/engine/index.ts`. Instead, `skills/ralph-tui-prd` and `skills/ralph-tui-create-json` embed quality-gate commands as bullet items inside `acceptanceCriteria` prose, and `src/engine/index.ts` (L68, L1472–1486) checks only whether extracted agent text contains `<promise>COMPLETE</promise>` (explicitly noting: *"Only use the explicit `<promise>COMPLETE</promise>` signal. Exit code 0 alone does NOT indicate task completion — see subsy/ralph-tui#259"*).
- **ADE fit:**
  - **Reject `<promise>COMPLETE</promise>` completely.** This is the exact self-report failure mode ADE already evaluated and rejected in PR `#425` (`docs/goal-mode-eval.md` / `docs/ade-verifycmd.md` §A.2–A.3: *"Prose is not acceptance... A model saying DONE, or emitting `<goal-complete />`, can still leave failing tests"*).
  - **Borrow the task-spec discipline, enforce via ADE's own verifier:** Require every code/config slice brief to declare explicit prerequisites and one concrete verification command (`check` / `argv`), and enforce pass/fail mechanically via ADE's shipped MVP `bin/verifycmd` runner (`docs/ade-verifycmd.md`, exit 0 only, no `shell=True`, under `deadline` + optional `bg`) rather than trusting agent output markers.

### 2. PRD-to-Tracker Conversion (`ralph-tui-prd`, `ralph-tui-create-json`, `ralph-tui-create-beads`, `ralph-tui-create-beads-rust`)
- **What Ralph TUI does:**
  - `ralph-tui-prd` asks 3–5 clarifying questions (always asking for quality gates) and emits a Markdown PRD wrapped in `[PRD]...[/PRD]`.
  - `ralph-tui-create-json` converts that PRD into a flat `prd.json` (`{name, branchName, userStories: [{id, title, description, acceptanceCriteria, priority, passes, labels, dependsOn, notes}]}`), with a strict schema validator (`validatePrdJsonSchema` in `src/plugins/trackers/builtin/json/index.ts`) that catches common LLM schema hallucinations (`"prd"` or `"tasks"` wrapper keys).
  - `ralph-tui-create-beads` / `ralph-tui-create-beads-rust` convert PRDs into Beads epics + child tasks (`bd` / `br`). Note that `skills/ralph-tui-create-beads/SKILL.md` still references legacy `.beads/beads.jsonl`.
- **ADE fit:**
  - **Borrow the structured brief & schema-validation pattern:** Map Ralph's `dependsOn` and `acceptanceCriteria` fields into ADE's existing surfaces:
    1. GitHub native issue blockers (`blockedBy`) for cross-slice issue dependencies;
    2. [`skills/fan-out/SKILL.md`](../skills/fan-out/SKILL.md) per-slice briefs (one brief per claimed slice carrying: issue URL, prerequisites, owned `files:`/`shared:` paths, exact verification argv, and artifact/report links);
    3. `docs/parallel-dev.md` slice manifests (`slices.json`: `name`, `kind`, `files`, `shared`, `deps`, `check`) and `docs/queue.d/` fragment front matter (`files:`, `deps:`), adopting Ralph's helpful fail-closed schema-error style in `bin/ade-slices check` / `bin/ade-queue validate`.
  - **Reject importing the four Ralph TUI skills or `prd.json` as a live tracker:** Their `[PRD]...[/PRD]` markers, mutable `passes: true` JSON file, and `.beads/beads.jsonl` assumptions are coupled to Ralph TUI's loop.
  - **Cleanup note (Standing Order 11):** Issue `#1263` notes leftover copies of `ralph-tui-prd`, `ralph-tui-create-json`, `ralph-tui-create-beads`, `ralph-tui-create-beads-rust`, and the deleted `ralph-tui-orchestration` still sitting under `~/.agents/skills/` on the operator's machine. Because `~/.agents/skills/` is outside this repository, removing or archiving those stale copies requires explicit operator approval under Standing Order 11 (and verification via `bin/skill-everywhere`).

### 3. Per-Iteration Error Handling & Visible Loop vs. Fan-Out Report Classes & `docs/ade-verifycmd.md`
- **What Ralph TUI does (`src/config/types.ts`, `src/engine/index.ts` L859–935):**
  - Configures `errorHandling`: `strategy: 'retry' | 'skip' | 'abort'` (default `'skip'`), `maxRetries: 3`, `retryDelayMs: 5000`, `continueOnNonZeroExit: false`.
  - Under `'retry'`, retries the same task up to `maxRetries` times, then degrades to `'skip'` (marking the task skipped so unrelated ready tasks still run); `'abort'` halts the entire loop immediately.
  - Separately tracks `rateLimitConfig` retries and `fallbackAgents` (switching to another provider/model automatically when rate-limited).
  - Streams live iteration progress and subagent tree tracing inside a Bun/OpenTUI terminal view.
- **ADE fit — clean mapping table:**

| Ralph TUI Mechanism | ADE Mapping (`docs/orchestration-practices.md` §5 & `docs/ade-verifycmd.md`) | Action |
|---|---|---|
| `strategy: 'retry'` (`maxRetries: 3`) | `docs/ade-verifycmd.md` §B2/§C: opt-in single verifier per slice, exact authorized `argv` (no `shell=True`), `max_attempts: 3`, under `deadline` + `bg`, one bounded idle-gated nudge per failed attempt; exit `75` (`load-watch` / `bg` refusal) **never consumes an attempt**. Record actual verifier rc, log path, and retry reason in the lead report. | **Borrow policy mapping** (already aligned with `#284` item 4; do not install global Stop hook without Order 11 yes, do not expand `#1059` scope). |
| `strategy: 'skip'` (isolate blocked branch) | Fan-out report class `4` (`BLOCKED: <question>`) / `verifyCmd` exit `4` (exhausted after 3): park that slice and continue dispatching independent ready slices whose `files:`/`deps:` do not overlap. | **Borrow explicitly** in lead fan-out & ready-view workflow. |
| `strategy: 'abort'` (systemic stop) | Fan-out classes `2` (refused launch/bad config), `5` (pool unavailable → re-plan), `75` (machine hot), `77` (review-launch tripwire), or Order 1 stop conditions (destructive/security/broken plan). | **Already covered** by ADE report classes + Order 1. |
| `fallbackAgents` auto-switching | Collides with Standing Order 7 (`bin/route_agent.py policy --md` + Paseo-owned model chains; no hand-rolled fallback loops). | **Reject.** |
| Visible TUI loop / `subagentTracing` / `autoCommit` | Collides with Paseo (`2026-10-31` sole harness; `WATCH all`, `bin/ade-tidy`, `bin/ade-queue-age`, `bin/ade-subagent-stalls`) and PR-only / Order 9 review gates. | **Reject.** |

### 4. Ralph TUI's `beads` & `beads-bv` Tracker Plugins as Prior Art
Inspecting `src/plugins/trackers/builtin/beads/index.ts` and `beads-bv/index.ts` yields **one major warning against vendoring** and **two small reusable invariants**:

- **Why NOT to vendor its code (verified version skew):**
  - `beads/index.ts` `sync()` executes `bd sync --flush-only` to flush JSONL (referencing `subsy/ralph-tui#314`). In `gastownhall/beads` `v1.4.0` (`docs/CLI_REFERENCE.md`), **`--flush-only` does not exist** — `bd sync` is now a full Dolt remote pull/conflict-check/recompute/push cycle with exit codes `0–4`.
  - `beads/index.ts` `completeTask()` runs `bd close <id> --force` unconditionally after the `<promise>COMPLETE</promise>` marker, and `beads-bv/index.ts` shells out to an additional third-party binary (`bv --robot-triage` / `bv --robot-next`) for PageRank/critical-path prioritization — overkill for ADE's ~150 carried queue items.
  - Combined with `subsy/ralph-tui`'s 7-month release gap (`v0.12.0`, May 2026), vendoring its TypeScript/Bun adapter into Python/stdlib ADE would inherit stale CLI contracts and unnecessary maintenance burden (and under Standing Order 8, any vendored fork would obligate upstreaming patches).
- **Two small invariants worth keeping in ADE's own ready view / `bin/ade-ready`:**
  1. **Resume-before-new ordering (`getNextTask()` in `beads/index.ts`):** Because `bd ready` only lists `open` items, Ralph checks `in_progress` tasks first so interrupted work is resumed before new work is picked up. ADE's ready report / `bin/ade-ready` should similarly list active claimed / open-PR / in-progress slices prominently alongside ready work so leads avoid duplicate dispatch.
  2. **Orchestrator-only completion after merge (`src/engine/index.ts` L1489–1496, `ralph-tui#275`):** In parallel worker mode, Ralph skips `tracker.completeTask()` inside workers and lets the coordinator record completion only after the merge succeeds. That matches ADE's rule in `docs/parallel-dev.md` §IV.5.c: **merged PR state on the default branch — never worker self-report or claim expiry — satisfies a dependency**.

---

## VI. Decision Matrix, Go/No-Go Gates & Recommended Next Steps

### 1. Explicit Borrow vs. Reject Checklist (Tied to ADE Docs & Tools)

| Item | Decision | Tied ADE Doc / Tool |
|---|---|---|
| `gastownhall/beads` (`bd init`, Dolt DB, `refs/dolt/data`, `bd hooks`, `bd remember`) in `djbclark-ade` | **SKIP** | Conflicts with `AGENTS.md` Orders 8, 9, 12; `bin/ade_claims.py` (`EXIT_HOOKSPATH = 78`); `docs/parallel-dev.md` §II.2; `docs/secret-deny.md`; `docs/context-hygiene.md`. |
| Optional Beads chain tags / `bd list --status=in_progress` in ops-suite repos | **KEEP UNCHANGED** | `skills/self-handoff/SKILL.md` (already scoped to ops-djbclark-suite repos). |
| Read-only lead/fan-out ready view over GitHub `blockedBy` + verified claims/NATS | **PILOT** (one opted-in epic; report only before any CLI) | `skills/fan-out/SKILL.md`, `docs/nats-coordination.md` (broker lookups, not config-only `agent relationships`), `AGENTS.md` Trust (`unknown` ≠ `unclaimed`). |
| ADE-native `files:`/`deps:` overlap refusal + `bin/ade-ready` | **BUILD ON EXISTING PLAN** | `docs/parallel-dev.md` Items 2 & 4 (Carried `#148`), `bin/ade_claims.py`, `docs/queue.d/`. |
| Ralph TUI structured story fields (`dependsOn`, `acceptanceCriteria`, single check) | **BORROW PATTERN** | `skills/fan-out/SKILL.md` briefs, `docs/parallel-dev.md` `slices.json` & `docs/queue.d/` front matter. |
| Ralph TUI `retry` / `skip` / `abort` error handling (≤3 retries; blocked branch doesn't halt ready work) | **BORROW POLICY** | `docs/orchestration-practices.md` §5 report classes + `docs/ade-verifycmd.md` (`#284` item 4; exit `75` doesn't burn attempts). |
| Ralph TUI resume-before-new & orchestrator-only post-merge completion invariants | **BORROW INVARIANTS** | Read-only ready report + `docs/parallel-dev.md` §IV.5.c / §VI (`bin/ade-ready`). |
| Ralph TUI Bun/OpenTUI runtime, `<promise>COMPLETE</promise>` marker, `autoCommit`, `fallbackAgents`, parallel auto-merge, vendored `beads`/`beads-bv` adapters, global Stop hook, `#1059` scope expansion | **EXPLICITLY NOT TAKING** | Paseo sole harness (`2026-10-31`); Order 4 (`docs/ade-verifycmd.md` / PR `#425`); Order 7 (`route_agent.py`); Order 9/11; Issue `#1059`. |

### 2. Revisit / Go-No-Go Gates (When to Re-Open Beads)

Do **not** re-open adopting `gastownhall/beads` in `djbclark-ade` unless **all** of the following hold:

1. **Measured ADE gap:** The read-only GitHub `blockedBy` ready report + `docs/parallel-dev.md` Items 2 & 4 (`bin/ade-ready` over `docs/queue.d/` + `ade_claims`) are tried first and expose a concrete, measured need that GitHub + Git-backed fragments cannot supply (for example, sustained multi-machine **offline** dependency-graph editing or graph complexity beyond several hundred active interdependent items).
2. **Hook & claim non-interference:** Beads operates cleanly with zero `core.hooksPath` override (`ade-git-guard` hooks remain active without `EXIT_HOOKSPATH = 78`), zero `AGENTS.md`/TUI-hook mutations, and a single authoritative claim bridge (no split-brain between `bd update --claim` and `ade_claims`).
3. **Daemon, version-pin & telemetry gates:** Either multi-worktree concurrency works without a shared daemon, or the operator explicitly approves a Standing Order 12 shared Dolt server on a disposable test boundary first, reconciles Dolt's version-pin requirement with Standing Order 8, and enforces `DOLT_DISABLE_EVENT_FLUSH=1` / `metrics.disabled=true`.
4. **Secret-deny & public-repo boundary:** `config/secret-deny.toml` is updated and rendered to cover `~/.config/beads/credentials` (and any `.beads/` credential paths), and issue/memory replication never pushes unreviewed data to public `refs/dolt/data`.

### 3. Concrete Next Actions (for Lead / `/steps`)

1. **Pilot the read-only ready report on one opted-in epic** (no new daemon or CLI yet): query explicit issue URLs + GitHub native `blockedBy`, join with active `ade_claims` and (where enrolled) broker-backed NATS ownership (`unknown` whenever unmapped, stale, or API-incomplete), and measure (a) time to select the next safe slice, (b) time spent reconciling work state, and (c) duplicate dispatches.
2. **Proceed with Carried `#148` (`docs/parallel-dev.md` Items 2 and 4):** Implement `files:`/`deps:` claim overlap checks in `bin/ade_claims.py` and then read-only `bin/ade-ready` over `docs/queue.d/carried/*.md` + `ade_claims` + merged-PR checks.
3. **Wire shipped `bin/verifycmd` (`docs/ade-verifycmd.md`, `#284` item 4, PR `#464`) into the finish/lead-report path as a focused PR** when prioritized: keep single verifier per slice, exact authorized argv, max 3 attempts, `deadline` + optional `bg`, exit `75` non-consuming, zero self-report markers, verifier outcomes captured in the lead report, and no global Stop hook without Order 11 approval.
4. **Optional operator-approved housekeeping (Standing Order 11):** Ask the operator via `/steps` whether to prune the leftover machine-local `~/.agents/skills/ralph-tui-*` copies (especially the retired `ralph-tui-orchestration`) outside this repository.

---

## VII. Sources & Prior Art Checked

### Upstream Primary Sources (Verified `2026-12-18`)
- `gastownhall/beads` (`main` `d021f43ba033056bf87a02768f85747f418f96b8`, `v1.4.0` `2026-12-10`, `v1.4.1-rc.1` `2026-12-18`, MIT):
  - Repo & README: https://github.com/gastownhall/beads (confirmed `steveyegge/beads` redirects here)
  - Quickstart & IDE/agent setup: `docs/getting-started/quickstart.md`, `docs/getting-started/ide-setup.md`, `docs/getting-started/agents.md`, `docs/getting-started/sync-setup.md`
  - Storage, sync & coordination: `docs/architecture/dolt.md`, `docs/core-concepts/sync-concepts.md`, `docs/multi-agent/coordination.md`, `docs/CLI_REFERENCE.md`
  - Security & release history: `SECURITY.md`, `CHANGELOG.md`, GitHub `security-advisories` API
- `subsy/ralph-tui` (`main` `c0424d7e08061b9fb5215ff14a51ab22557d122a`, `v0.12.0` `2026-05-13`, MIT):
  - Repo & docs: https://github.com/subsy/ralph-tui and https://ralph-tui.com (`docs/plugins/trackers/{json,beads-bv}`, `docs/configuration/options`)
  - Engine & config source: `package.json`, `src/config/{types,index}.ts`, `src/engine/{types,index,auto-commit}.ts`
  - Trackers & skills source: `src/plugins/trackers/builtin/{beads,beads-bv,json}/index.ts`, `skills/ralph-tui-{prd,create-json,create-beads}/SKILL.md`

### ADE Docs & Code Inspected (`origin/master`, `2026-12-18`)
- Issue `#1263` (body + `2026-12-03` comment) and Issue `#1059`
- `AGENTS.md` (Trust, Standing Orders 1–15, graft ruling, Machine context)
- `docs/parallel-dev.md`, `docs/queue.md`, `docs/queue.d/carried/{1,148}-*.md`, `bin/ade_queue.py`
- `docs/git-guard.md`, `bin/ade_claims.py`, `bin/ade-claim-pilot`, `bin/ade-pr-open`
- `bin/verifycmd`, `docs/ade-verifycmd.md`, `docs/orchestration-practices.md`, `bin/ade-worker-run`, `skills/fan-out/SKILL.md`
- `docs/self-session.md`, `skills/self-handoff/SKILL.md`, `docs/nats-coordination.md`
- `docs/secret-deny.md`, `config/secret-deny.toml`, `docs/context-hygiene.md`
- House-style references: `docs/research-openviking.md`, `docs/research-gortex.md`
