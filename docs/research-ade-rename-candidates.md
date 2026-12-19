# Naming Research & Candidate Evaluation: Renaming `djbclark-ade` (Issue #1624, Slice 1)

- **Date:** 2026-12-18
- **Status:** Research slice (read-only; zero code, config, or workflow mutations)
- **Baseline:** `frdminc/djbclark-ade` `master` at `25aa9763363d`; `frdminc/fiefd` (`fiefd/README.md` & `fiefd/docs/01-vision-and-git-topology.md`, including the 2026-12-18 `fiefd` expansion update); `frdminc/tendcf` (`tendcf/README.md`); `docs/tendcf-module-readiness.md`; `frdminc/djbclark-ade#1618`.
- **Verification scope:** All 20 shortlisted candidates (plus 7 bonus screened variants) were live-verified on 2026-12-18 via Google Search (SEO, commercial/OSS/trademark collisions, PyPI & npm indexed presence) and GitHub API (`search/repositories`, `users/<name>`, `repos/frdminc/<name>`). **Registrar / WHOIS / RDAP domain availability and formal USPTO/EUIPO trademark filings were not queried and remain required operator checks before Slice 2.**

---

## 1. Executive Summary

`djbclark-ade` embeds a personal handle (`djbclark`) in the repository slug, local checkout defaults, and XDG config/state paths. While the project already moved into the `frdminc` (*Freedom Included*) GitHub organization alongside `frdminc/fiefd` and `frdminc/tendcf`, the personal prefix hurts search discoverability, external contributor confidence, and spoken/advertising clarity.

Meanwhile, the broader 2026 developer ecosystem has rapidly converged on **"ADE" (Agentic Development Environment)** as a category term (alongside entrenched collisions with Apple Automated Device Enrollment, Azure Deployment Environments, Azure Disk Encryption, Adobe Digital Editions, Amsterdam Dance Event, and Adelaide). Live verification on 2026-12-18 revealed **severe, immediate AI-agent collisions** on almost every obvious real-word `-ade` and generic `ade-*` name—including `brigade` (`spinabot/brigade` at 11,389★ plus `escoffier-labs/brigade` / `brigade-cli`), `open-ade`/`openade` (`bearlyai/OpenADE` at 379★, `openade.ai`), `forgeade` (`Haslab-dev/forge-ade`), `palisade` (`palisade-ai.com`, YC 2026), `promenade` (`promenade.run`), `stockade` (`Dragooon/stockade`), `ade-ops` (`ade-family.com/ops`), `ade-bench` (`dbt-labs/ade-bench` at 129★), and `adecore` (`adecore.dev`).

**Key conclusion:** Coined single-word `ade*` and `*ade` brands that pair cleanly with `fiefd` (*"Freedom Included: Effortless, Flexible Devices — AI that tends all your software on all your devices"*) and `tendcf` deliver **zero-collision SEO white space** while allowing the existing **109 `bin/ade-*` CLI commands** to remain completely unchanged.

### Ranked Top 5 Summary

| Rank | Candidate | Style | Score (/100) | Pronunciation & Radio Test | Primary Strength |
|---:|---|---|---:|---|---|
| **1** | **`adefleet`** | Single-word `ade*` brand | **94** | "ADE-fleet" (2 syllables; 18/20) | Best all-around: zero web/GitHub/PyPI/npm collisions, instant product meaning, matches existing `bin/ade-fleet` and 1-word `fiefd`/`tendcf` rhythm. |
| **2** | **`tendade`** | Coined `*ade` family blend | **93** | "tend-ADE" (2 syllables; 17/20) | Best Freedom Included family sibling: mirrors `tendcf` and `fiefd`'s *"tends all your software"* tagline; zero Google/PyPI/npm results. |
| **3** | **`adepilot`** | Single-word `ade*` brand | **91** | "ADE-pilot" (3 syllables; 19/20) | Strongest ad/podcast punch: human-in-command metaphor with zero GitHub/PyPI/npm/software collisions. |
| **4** | **`adedeck`** | Single-word `ade*` brand | **89** | "ADE-deck" (2 syllables; 18/20) | Crisp 7-letter "flight deck / control deck" brand; zero software/AI collisions. |
| **5** | **`adekeep`** | Single-word `ade*` brand | **88** | "ADE-keep" (2 syllables; 15/20) | Strongest thematic bond with `fiefd` (*fief* + *keep*) and ADE's safety-guard / review-boundary posture; zero collisions. |

---

## 2. Product Identity & Naming Criteria

### 2.1 What the Product Actually Is

`frdminc/djbclark-ade` is not a single-model chat wrapper or a generic IDE fork. Its real identity is:

- **Core function:** An **Agentic Development Environment (ADE)** where one operator runs a fleet of coding agents across multiple harnesses and paid pools (`claude`, `codex`, `cursor`, `antigravity`, `pi`, `hermes`, `grok-bot`, with **Paseo** as the sole harness) as one coherent system.
- **Concrete pillars:** Canonical skills distribution (`bin/skill-everywhere`), model/pool routing (`bin/route_agent.py`), peer messaging & handoffs (`bin/ade-send`, `/self-handoff`, `/baton`), safety & git guards (`libexec/git-hooks/`, `bin/ade-git-guard`, `config/secret-deny.toml`), and an adversarial PR review boundary (`bin/review-pr`, `bin/adversary_marker.py`).
- **Brand family under Freedom Included (`frdminc`):**
  - **`frdminc/fiefd`** — *Freedom Included: Effortless, Flexible Devices* (said "Fief Dee"); tagline: *"AI that tends all your software on all your devices."* Registry hub, profiles, and fleet distribution.
  - **`frdminc/tendcf`** — Declarative, signed, see-and-refuse configuration management for mixed Mac/Linux/Android fleets over CFEngine.
  - **`frdminc/<new-ade-name>`** — The standalone, registry-pinned agentic development environment (kept standalone and version-pinned from `fiefd`'s `manifests/topology.toml` per the 2026-12-10 MODIFY ruling).

### 2.2 Evaluation Rubric (100 Points)

| Criterion | Weight | What Earns Top Marks |
|---|---:|---|
| **1. SEO & Collision Uniqueness** | **30** | Zero or near-zero search interference from competing AI/dev tools, major trademarks, or overloaded acronyms; clean GitHub (`frdminc/<name>`, top repo search, org handle) and PyPI/npm namespace. Direct AI-coding collisions score `0–5` and are disqualified from the Top 5. |
| **2. Advertising & Radio Test** | **20** | Unmistakable pronunciation on first hearing, high spelling accuracy from spoken audio (podcasts, talks, ads), crisp 2–3 syllables, memorable headline cadence. |
| **3. Product Identity & `ade` Retention** | **20** | Preserves `ade` prominently while accurately signaling multi-agent orchestration, skills, routing, and guardrails (not misleadingly suggesting a pure GUI app, benchmark suite, or data-pipeline tool). |
| **4. `frdminc` Family Fit** | **15** | Reads naturally beside `fiefd` and `tendcf` (short, lowercase, developer-credible, zero corporate fluff) and coexists smoothly with the retained `ade-*` CLI prefix. |
| **5. Ergonomics & Developer UX** | **15** | Short slug (6–10 chars), clean single-word or low-friction typing in `git clone`, shell paths (`~/.config/<name>`, `~/.local/state/<name>`), and package/domain adaptability. |

---

## 3. Ranked Top 5 Recommendations

### #1 — `adefleet` (Score: 94 / 100)

- **Breakdown:** SEO/Collisions `29/30` | Radio/Ad `18/20` | Product Fit `19/20` | Family Fit `14/15` | Ergonomics `14/15`
- **Pronunciation:** **"ADE-fleet"** (`/eɪd fliːt/` or spelled out *"A-D-E Fleet"* in initial brand intros; 2 syllables).
- **Live Verification (2026-12-18):**
  - Google Search (`"adefleet"`): **0 indexed results.** *(Spaced `"ade fleet"` surfaces a UK medical-devices speaker named Ade Fleet—small personal footprint, zero software/AI presence.)*
  - GitHub: **0 matching repositories**; `frdminc/adefleet` **free**; GitHub user/org `adefleet` **free**.
  - PyPI & npm (indexed search): **0 matches**.
  - Domains (`adefleet.com`, `adefleet.dev`): **0 indexed sites** *(live registrar/WHOIS check still required)*.
- **Sample 1-line ad / hero taglines:**
  - *"adefleet: One operator, many coding agents, one set of guardrails."*
  - *"Run Claude, Codex, Cursor, and Hermes as a single reviewed fleet—with adefleet."*
- **Pairing with `fiefd` & `tendcf`:**
  - Three crisp, lowercase, single-word technical names: **`fiefd`** (5 chars, device fleet distribution) · **`tendcf`** (6 chars, config convergence) · **`adefleet`** (8 chars, coding-agent fleet).
  - Mirrors `bin/ade-fleet` (already in the repo) and makes every `ade-*` CLI command feel native (`ade-update`, `ade-send`, `ade-roster`, `ade-fleet`).
- **Pros:** Immediately self-explanatory to any developer; owns exact-match SEO out of the box; zero hyphen friction in URLs, shell paths (`~/.config/adefleet`), or package names.
- **Cons:** Spoken cold without visual context, listeners may initially hear *"aid-fleet"* until anchored once as *"A-D-E Fleet — Agentic Development Environment"*.

---

### #2 — `tendade` (Score: 93 / 100)

- **Breakdown:** SEO/Collisions `30/30` | Radio/Ad `17/20` | Product Fit `17/20` | Family Fit `15/15` | Ergonomics `14/15`
- **Pronunciation:** **"tend-ADE"** (`/tɛnd eɪd/`; 2 syllables, echoes `tendcf` and classic English `-ade` cadence).
- **Live Verification (2026-12-18):**
  - Google Search (`"tendade"`): **0 indexed results.**
  - GitHub: **1 unrelated 0★ match** (`terreirotendadezecigano-hub/Tendadezecigano`, Portuguese substring); `frdminc/tendade` **free**; GitHub user/org `tendade` **free**.
  - PyPI & npm (indexed search): **0 matches**.
  - Domains (`tendade.com`, `tendade.dev`): **0 indexed sites** *(live registrar/WHOIS check still required)*.
- **Sample 1-line ad / hero taglines:**
  - *"tendade: Tend your coding agents the way tendcf tends your machines."*
  - *"Skills, routing, and review boundaries for the AI agents that build your software."*
- **Pairing with `fiefd` & `tendcf`:**
  - **Strongest brand-system cohesion of any candidate.** Directly echoes `fiefd`'s 2026-12-18 tagline (*"AI that tends all your software on all your devices"*) and creates a matched pair: **`tendcf`** (tends configuration) + **`tendade`** (tends the agentic development environment) under **`fiefd`**.
- **Pros:** Purest 100% SEO white space across the entire shortlist; short 7-character slug; unmistakably Freedom Included; reinforces the stewardship/human-oversight ethos rather than hypey "autonomous swarm" framing.
- **Cons:** Slightly higher cold-audience decode cost than `adefleet` or `adepilot`—a first-time podcast listener who has not yet heard of `tendcf` may hear *"ten-dade"* or *"tend-aid"* and need a 3-second explanation.

---

### #3 — `adepilot` (Score: 91 / 100)

- **Breakdown:** SEO/Collisions `28/30` | Radio/Ad `19/20` | Product Fit `18/20` | Family Fit `12/15` | Ergonomics `14/15`
- **Pronunciation:** **"ADE-pilot"** (`/eɪd ˈpaɪlət/`; 3 syllables, effortless radio rhythm).
- **Live Verification (2026-12-18):**
  - Google Search (`"adepilot"` OR `"ade-pilot"`): **0 software/AI collisions.** *(Spaced `"ADE pilot"` matches unrelated Arizona Department of Education school-pilot news and aviation tail numbers.)*
  - GitHub: **0 matching repositories**; `frdminc/adepilot` **free**; GitHub user/org `adepilot` **free**.
  - PyPI & npm (indexed search): **0 matches**.
  - Domains (`adepilot.com`, `adepilot.dev`): **0 indexed sites** *(live registrar/WHOIS check still required)*.
- **Sample 1-line ad / hero taglines:**
  - *"adepilot: Stay in the pilot seat while your coding agents fly in formation."*
  - *"Don't hand over the controls—steer every coding agent through one open ADE."*
- **Pairing with `fiefd` & `tendcf`:**
  - Clean 8-character single word alongside `fiefd` and `tendcf`, though slightly more consumer/SaaS-flavored than `fiefd`'s understated systems-engineering register.
- **Pros:** Highest advertising and word-of-mouth clarity; communicates human sovereignty (*you* are the pilot) rather than unchecked autopilot; zero code/registry collisions.
- **Cons:** Proximity to crowded `*-pilot` AI branding (GitHub Copilot, Autopilot, etc.) can feel slightly familiar/mainstream, and some trademark examiners scrutinize `pilot`-suffixed software marks closely during clearance.

---

### #4 — `adedeck` (Score: 89 / 100)

- **Breakdown:** SEO/Collisions `27/30` | Radio/Ad `18/20` | Product Fit `17/20` | Family Fit `13/15` | Ergonomics `14/15`
- **Pronunciation:** **"ADE-deck"** (`/eɪd dɛk/`; 2 punchy syllables).
- **Live Verification (2026-12-18):**
  - Google Search (`"adedeck"` OR `"ade-deck"`): **0 software/AI collisions** (only unrelated fuzzy matches on ship decks / Beyblade wiki pages).
  - GitHub: **0 matching repositories**; `frdminc/adedeck` **free**; GitHub user `AdeDecK` is taken by a dormant 0-repo account (no impact on `frdminc/adedeck`, minor deduction if a standalone org were ever wanted).
  - PyPI & npm (indexed search): **0 matches**.
  - Domains (`adedeck.com`, `adedeck.dev`): **0 indexed sites** *(live registrar/WHOIS check still required)*.
- **Sample 1-line ad / hero taglines:**
  - *"adedeck: The flight deck for your multi-agent coding workflow."*
  - *"Route, guard, hand off, and review every coding agent from one deck."*
- **Pairing with `fiefd` & `tendcf`:**
  - Tight 7-character single-word cadence (`fiefd`, `tendcf`, `adedeck`) with strong operator-console imagery.
- **Pros:** Very snappy, easy to spell after one mention, strong "mission control / flight deck" visual identity for future site/docs art, zero software collisions.
- **Cons:** "Deck" subtly implies a graphical dashboard/UI product, whereas ADE is fundamentally CLI/skills/hooks/routing tooling sitting beside Paseo's UI; also slightly shares mental space with Steam Deck / Stream Deck.

---

### #5 — `adekeep` (Score: 88 / 100)

- **Breakdown:** SEO/Collisions `28/30` | Radio/Ad `15/20` | Product Fit `17/20` | Family Fit `14/15` | Ergonomics `14/15`
- **Pronunciation:** **"ADE-keep"** (`/eɪd kiːp/`; 2 crisp syllables).
- **Live Verification (2026-12-18):**
  - Google Search (`"adekeep"` OR `"ade-keep"`): **0 software/AI collisions** (Google falls back to unrelated pages mentioning "ADE" + "keep" separately, such as Azure Disk Encryption or Amsterdam Dance Event).
  - GitHub: **0 matching repositories**; `frdminc/adekeep` **free**; GitHub user/org `adekeep` **free**.
  - PyPI & npm (indexed search): **0 matches**.
  - Domains (`adekeep.com`, `adekeep.dev`): **0 indexed sites** *(live registrar/WHOIS check still required)*.
- **Sample 1-line ad / hero taglines:**
  - *"adekeep: Guardrails, skills, and adversarial review for your agent fleet."*
  - *"Keep your coding agents fast, honest, and inside your boundaries."*
- **Pairing with `fiefd` & `tendcf`:**
  - Clever, cohesive thematic pairing with **`fiefd`** (*fief* = self-governed domain; *keep* = the fortified inner stronghold)—directly echoing ADE's git guards, secret-deny policies, and review boundary.
- **Pros:** Distinct, memorable, zero collisions, 7 characters, double meaning ("fortified keep" + "keep agents in check" / "keep receipts").
- **Cons:** Less instantly descriptive in a 10-second cold ad than `adefleet` or `adepilot`; "keep" can sound slightly like a note-taking or password-vault app (Google Keep / KeePass) without a tagline.

---

## 4. Full Candidate Evaluation Matrix (20 Verified Candidates)

Candidates are grouped into four naming categories (5 per category) and scored using the §2.2 rubric (`SEO 30 + Radio 20 + Product 20 + Family 15 + Ergonomics 15 = 100`). All GitHub star counts and web results were verified live on **2026-12-18**.

### Category A — Real English `-ade` Words (Stress-Tested for 2026 Collisions)

*Finding: Every evocative real English `-ade` word tested is already heavily occupied in the 2026 AI-agent, security, or DevOps ecosystem. This empirically eliminates dictionary `-ade` words for SEO and trademark hygiene.*

| # | Candidate | Live Web / SEO & Registry Findings (2026-12-18) | Live GitHub Findings (`in:name`, user/org, `frdminc/`) | SEO | Radio | Prod | Fam | Ergo | Total | Verdict |
|---:|---|---|---|---:|---:|---:|---:|---:|---:|---|
| 1 | **`brigade`** | **FATAL collision:** `spinabot/brigade` (`brigade.spinabot.com`, npm `spinabot/brigade` — self-hosted AI agent crew with `SKILL.md`!), `escoffier-labs/brigade` + PyPI **`brigade-cli`** (multi-agent coding control plane for Claude Code/Codex/Grok/Hermes!), `brigadecore/brigade` (K8s). | **2,643 repos**; `spinabot/brigade` (**11,389★**), `brigadecore/brigade` (2,411★), `gmpetrov/brigade`, `rajvardhan19/brigade`; org `brigade` TAKEN; `frdminc/brigade` free. | 0 | 20 | 18 | 9 | 12 | **59 → DQ** *(12 adj.)* | **Eliminate** (maximum direct AI-coding collision) |
| 2 | **`palisade`** | **FATAL collision:** `palisade-ai.com` (YC 2026: *"AI that detects and fixes OS vulnerabilities across device fleets"*), `PalisadeResearch` (AI agent safety org), PALISADE Lattice Crypto, GitHub Action Palisade Security Scan, npm `palisadeinc/identity-sdk`. | **407 repos**; `compound-finance/palisade` (111★), `gchq/Palisade` (96★); user `palisade` TAKEN; `frdminc/palisade` free. | 2 | 18 | 16 | 12 | 12 | **60 → DQ** *(21 adj.)* | **Eliminate** (direct AI-fleet + AI-safety collisions) |
| 3 | **`stockade`** | **Direct collision:** `Dragooon/stockade` (*"Multi-agent orchestrator for Claude"*); heavy non-tech SERP noise from Austin Gold Corp's Stockade Mountain news & World of Warcraft Stockade. | **34 repos**; `Dragooon/stockade` (9★, TS); user `stockade` TAKEN; `frdminc/stockade` free. | 8 | 16 | 13 | 11 | 11 | **59 → DQ** *(36 adj.)* | **Eliminate** (direct Claude multi-agent collision + prison connotation) |
| 4 | **`promenade`** | **Direct collision:** `promenade.run` (Dec 2026 open-source AI agent platform: *"Promenade from your own AI agent"*), `api-evangelist/the-promenade`, heavy political/architecture news noise. *(Clever nod to Spanish "paseo", but taken.)* | **315 repos**; `kumarshantanu/promenade` (108★), `airshipit/promenade` (28★); user `promenade` TAKEN; `frdminc/promenade` free. | 5 | 15 | 11 | 10 | 10 | **51 → DQ** *(33 adj.)* | **Eliminate** (direct 2026 AI agent collision + weak product cue) |
| 5 | **`cavalcade`** | **Established OSS collision:** `humanmade/Cavalcade` (well-known WordPress scalable job runner); dictionary word with archaic/parade tone; TechTarget news noise. | **48 repos**; `humanmade/Cavalcade` (542★), `worron/cavalcade` (31★); user `cavalcade` TAKEN; `frdminc/cavalcade` free. | 10 | 13 | 10 | 9 | 10 | **52** | **Reject** (established job-runner brand + 3-syllable archaic feel) |

*(Note: Disqualified rows show raw rubric totals alongside collision-penalized adjusted scores in parentheses; direct AI-coding collisions cannot place in the Top 5 regardless of radio appeal.)*

---

### Category B — Coined `*ade` Portmanteaus & Family Blends

| # | Candidate | Live Web / SEO & Registry Findings (2026-12-18) | Live GitHub Findings (`in:name`, user/org, `frdminc/`) | SEO | Radio | Prod | Fam | Ergo | Total | Verdict |
|---:|---|---|---|---:|---:|---:|---:|---:|---:|---|
| 6 | **`tendade`** | **0 Google results**; 0 PyPI/npm hits. Direct semantic bridge to `tendcf` & `fiefd`'s *"tends all your software"* tagline. | **1 unrelated 0★ repo** (`Tendadezecigano`); user/org `tendade` **free**; `frdminc/tendade` **free**. | 30 | 17 | 17 | 15 | 14 | **93** | **Top 5 (#2)** — Best family sibling |
| 7 | **`fleetade`** | **0 software/AI hits** (only a Pokemon fan-mod list & 1994 newspaper OCR); 0 PyPI/npm hits. Slight beverage-suffix cadence (`-ade`) in cold audio. | **0 repos**; user/org `fleetade` **free**; `frdminc/fleetade` **free**. | 29 | 15 | 18 | 11 | 13 | **86** | **Runner-up (#6)** — Clean, but `adefleet` beats it on ad tone |
| 8 | **`craftade`** | **0 software/AI hits**, 0 PyPI/npm hits; however Google strongly associates `"craftade"` with **Craftmade** (major ceiling-fan/lighting brand) + one 2015 jewelry blog (`craftade.wordpress.com`). | **0 repos**; user/org `craftade` **free**; `frdminc/craftade` **free**. | 20 | 15 | 15 | 13 | 13 | **76** | **Runner-up (#10)** — Fuzzy brand drift toward *Craftmade* |
| 9 | **`forgeade`** | **FATAL collision:** `Haslab-dev/forge-ade` (**ForgeADE**: *"Native AI Development Environment (ADE) — Built for autonomous coding agents, multi-agent orchestration"*), featured on `awesomemygo.dev/apps/forgeade` (Nov 2026). | **3 repos** including `Haslab-dev/ForgeADE-Native` (Go) and `Haslab-dev/forge-ade` (17★, active weekly commits); `frdminc/forgeade` free. | 1 | 15 | 17 | 11 | 13 | **57 → DQ** *(24 adj.)* | **Eliminate** (exact same category & acronym expansion) |
| 10 | **`runade`** | **Commercial beverage collision:** Active electrolyte sports drink **Runade** (`gruporiental.com`, Uber Eats, `run-ade.com`), `runade.com` parked for sale at Atom, plus unfavorable slang wiki entry. | **10 repos** (minor); user `runade` **TAKEN**; `frdminc/runade` free. | 6 | 14 | 11 | 10 | 13 | **54 → DQ** *(41 adj.)* | **Eliminate** (sports drink brand + parked `.com`) |

---

### Category C — Descriptive & Family-Branded `ade-*` / `*-ade` Compounds

| # | Candidate | Live Web / SEO & Registry Findings (2026-12-18) | Live GitHub Findings (`in:name`, user/org, `frdminc/`) | SEO | Radio | Prod | Fam | Ergo | Total | Verdict |
|---:|---|---|---|---:|---:|---:|---:|---:|---:|---|
| 11 | **`fiefd-ade`** | **0 software/AI collisions** (only 1914 Australian newspaper OCR noise); 0 PyPI/npm hits. | **0 repos**; user/org `fiefd-ade` **free**; `frdminc/fiefd-ade` **free**. | 30 | 12 | 16 | 15 | 10 | **83** | **Runner-up (#8)** — Best if scoped strictly as a `fiefd` sub-module |
| 12 | **`ade-fleet`** | **0 software/AI collisions**, 0 PyPI/npm hits; spaced `"Ade Fleet"` returns a UK medical-sales speaker; hyphen adds verbal friction ("A-D-E dash fleet"). | **6 repos** (all 0★: `thoerwink8/fleet-ade`, `sidalifetoumi/ade-fleet-ui`, etc.); user/org `ade-fleet` **free**; `frdminc/ade-fleet` **free**. | 24 | 15 | 19 | 12 | 11 | **81** | **Runner-up (#9)** — Strictly dominated by single-word `adefleet` |
| 13 | **`open-ade`** *(incl. `openade`)* | **FATAL collision:** `bearlyai/OpenADE` (`openade.ai`) — *"Open Source AI Coding Agent for Claude Code & Codex: Agentic Development Environment for Devs Who Don't Ship Slop"* (launched 2026, active releases & LibHunt reviews). | **66 repos** (`open-ade`) / **7 repos** (`openade`); `bearlyai/OpenADE` (**379★**), `GreenButtonAlliance/openADE-Task-Force`; org `openade` **TAKEN**. | 0 | 17 | 18 | 12 | 11 | **58 → DQ** *(15 adj.)* | **Eliminate** (exact competing open-source ADE) |
| 14 | **`ade-ops`** | **FATAL collision:** `ade-family.com/ops` (`ade-ops.vercel.app`) — *"ade-ops — Agentic Data Engineering: operate a data platform in plain language... used from an AI coding assistant"* (live public preview, Oct 2026). | **60 repos** (incl. `rbutinar/ade-ops`, 1★); user `ade-ops` **TAKEN**; `frdminc/ade-ops` free. | 3 | 15 | 15 | 13 | 12 | **58 → DQ** *(28 adj.)* | **Eliminate** (live 2026 AI-agent product using exact slug) |
| 15 | **`ade-kit`** | **Major trademark collision:** Sika's **`Adekit®`** structural adhesives (aerospace/automotive epoxy & polyurethane) saturate every search page. | **67 repos** (dominated by `adeept` hardware starter kits, 26★); user/org `ade-kit` free; `frdminc/ade-kit` free. | 7 | 16 | 15 | 11 | 12 | **61 → DQ** *(45 adj.)* | **Eliminate** (global Sika registered trademark owns SERPs) |

---

### Category D — Short Single-Word `ade*` Coined Brands

| # | Candidate | Live Web / SEO & Registry Findings (2026-12-18) | Live GitHub Findings (`in:name`, user/org, `frdminc/`) | SEO | Radio | Prod | Fam | Ergo | Total | Verdict |
|---:|---|---|---|---:|---:|---:|---:|---:|---:|---|
| 16 | **`adefleet`** | **0 exact Google results**; 0 PyPI/npm hits. *(Minor non-tech noise only for spaced `"ade fleet"`.)* | **0 repos**; user/org `adefleet` **free**; `frdminc/adefleet` **free**. | 29 | 18 | 19 | 14 | 14 | **94** | **Top 5 (#1)** — Overall recommendation |
| 17 | **`adepilot`** | **0 software/AI hits**; 0 PyPI/npm hits. *(Unrelated spaced `"ADE pilot"` school-news hits only.)* | **0 repos**; user/org `adepilot` **free**; `frdminc/adepilot` **free**. | 28 | 19 | 18 | 12 | 14 | **91** | **Top 5 (#3)** — Best ad/podcast copy |
| 18 | **`adedeck`** | **0 software/AI hits**; 0 PyPI/npm hits. | **0 repos**; `frdminc/adedeck` **free**; user `AdeDecK` taken (0 repos, dormant). | 27 | 18 | 17 | 13 | 14 | **89** | **Top 5 (#4)** — Crisp control-plane brand |
| 19 | **`adekeep`** | **0 software/AI hits**; 0 PyPI/npm hits. | **0 repos**; user/org `adekeep` **free**; `frdminc/adekeep` **free**. | 28 | 15 | 17 | 14 | 14 | **88** | **Top 5 (#5)** — Best `fiefd` thematic match |
| 20 | **`adecrew`** | **0 software/AI hits**; 0 PyPI/npm hits (only an obscure Boomplay music playlist `"d ade crew"` and unrelated music tracklists). Slightly echoes CrewAI conceptually. | **1 unrelated 0★ repo** (`CyberTCA/adecrew.github.io`); user/org `adecrew` **free**; `frdminc/adecrew` **free**. | 28 | 16 | 16 | 11 | 14 | **85** | **Runner-up (#7)** — Solid clean alternative |

---

### 4.1 Bonus Screened Variants (Verified & Ruled Out Live)

Seven additional plausible `ade` variants were spot-checked live during research and eliminated with evidence (kept out of the primary 20-row table for clarity):

- **`ade-bench` / `adebench` — Eliminated (direct AI collision):** `dbt-labs/ade-bench` (**129★**, Oct 2026) is dbt Labs' prominent AI analytics-engineering benchmark (`typedef-ai/ade-bench-plugin`, `altimate.ai/benchmarks/ade-bench`).
- **`adecore` / `ade-core` — Eliminated (direct AI collision):** `adecore.dev` (*"ADE CORE holds the packages that desktop apps for working with agents share"*) plus `adecore.tech` (enterprise infrastructure) and GitHub user `adecore` taken.
- **`adeforge` / `ade-forge` — Eliminated (direct AI + phonetic collision):** PyPI `okf-loremaster` (Dec 2026) references an active clinical EHR agentic system named **ADE Forge**, plus high confusion risk with `Haslab-dev/forge-ade` (**ForgeADE**).
- **`adeworks` / `ade-works` — Eliminated (commercial collision):** Active UK company `adeworks.co.uk` (*A.D.E. Works*, England & Wales company 16517587).
- **`adebox` / `ade-box` — Eliminated (tech collision):** Active Polish IP-PBX telecom hardware/software product `ADEBOX` (`adebox.pl`, ADESCOM).
- **`adehelm` / `ade-helm` — Eliminated (phonetic hazard):** High phonetic/search proximity to Biogen's controversial Alzheimer's drug **Aduhelm** and the **Jade Helm** conspiracy-theory meme.
- **`frdm-ade` — Viable fallback (similar to `fiefd-ade`):** 0 Google results, 0 GitHub repos, `frdminc/frdm-ade` free. Clear organizational tie-in, but harder to pronounce aloud ("F-R-D-M dash A-D-E") than `adefleet`, `tendade`, or `fiefd-ade`.

---

## 5. Rename Blast Radius & Timing Assessment

All counts below were measured directly on `frdminc/djbclark-ade` `master` (`25aa9763363d`, 2026-12-18) over tracked files (`git ls-files`), separating active repo surfaces from generated/historical files (`graft/`, `CHANGELOG.md`, `changelog.d/`).

### 5.1 Measured Surface Inventory

| Surface / Pattern | Active Tracked Occurrences / Files *(excl. `graft/`, `CHANGELOG.md`, `changelog.d/`)* | Code | Config | CI | Tests | Skills | Docs | Migration Impact & Strategy |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| `djbclark-ade` (all mentions) | **3,490 / 604** *(ALL: 3,542 / 626)* | 314 / 126 | 102 / 25 | 7 / 5 | 611 / 97 | 180 / 38 | 2,058 / 302 | Majority (59%) is historical/living docs. Live code blast radius is contained to 126 files. |
| `~/src/djbclark-ade` (`src/djbclark-ade`) | **968 / 236** | 77 / 35 | 7 / 4 | – | 64 / 21 | 132 / 31 | 681 / 142 | **`bin/ade_ops_paths.py`** already centralizes `ade_root()` / `ade_dev_checkout()` (`LEGACY_ADE_CHECKOUT_PARTS = ("src", "djbclark-ade")`). Add the new slug as primary while retaining `~/src/djbclark-ade` fallback for one cycle. |
| `~/.local/state/djbclark-ade` | **255 / 116** | 89 / 54 | 13 / 3 | – | 38 / 11 | 11 / 7 | 103 / 40 | Overlaps today with **`~/.local/state/ade`** (163 occ / 78 files; 53 occ / 25 code files). Unify behind one state-root helper with dual-read/fallback (`docs/tendcf-module-readiness.md` §6 P5). |
| `~/.config/djbclark-ade` | **34 / 25** | 10 / 8 | 1 / 1 | – | 5 / 5 | 1 / 1 | 16 / 9 | Very small footprint—centered on `bin/ade_config.py` (`local.toml`). Trivial to add `~/.config/<new-name>/local.toml` with read-only fallback to `~/.config/djbclark-ade/local.toml`. |
| `frdminc/djbclark-ade` & `djbclark/djbclark-ade` | **59 / 17** & **697 / 187** | 15 / 13 | 12 / 9 | 6 / 5 | 122 / 28 | 1 / 1 | 537 / 144 | GitHub repo rename preserves automatic HTTP/git redirects from `frdminc/djbclark-ade`, **but** `.github/workflows/ade-lint.yml` and `.github/workflows/ci-shadow-pilot-smoke.yml` still contain legacy `djbclark/djbclark-ade` references that must be updated explicitly. |
| `bin/ade-*` CLI scripts & `bin/ade_*.py` modules | **109 scripts + 96 modules** *(out of 289 `bin/` entries)* | 205 files | – | – | – | – | – | **ZERO CHURN REQUIRED.** Because every recommended name keeps `ade`, the `ade-*` CLI prefix (`ade-update`, `ade-send`, `ade-fleet`, `ade-roster`, etc.) and `ade_*.py` module names stay 100% unchanged. |
| `com.djbclark.*` launchd/systemd labels | **916 / 139** | 27 / 13 | 95 / 22 | – | 239 / 24 | 8 / 7 | 538 / 68 | **Decouple from Slice 2.** `bin/ade_sched.py` OS backends are frozen (`docs/tendcf-module-readiness.md` P7) ahead of `tendcf` State 2 service schemas—do not churn launchd labels during the repo rename. |

### 5.2 Specific Code Traps to Handle in Slice 2

1. **Stale-symlink ownership check in `bin/ade-update`:** Line 1003 currently recognizes dead symlinks belonging to ADE via `any(part.startswith("djbclark-ade") for part in root.parts)`. Before renaming local checkouts, update this recognizer to accept **both** `djbclark-ade` and `<new-name>` so `ade-update --fix-links` continues repairing broken worktree links safely.
2. **Schema titles in `bin/ade_config.py`:** Lines 537, 561, and 981 assert exact JSON-schema titles (`"djbclark-ade install catalog"`, `"djbclark-ade effective config"`). Update schema files and validators atomically in one PR.
3. **CI workflow repo literals:** `.github/workflows/ade-lint.yml` (`repository: djbclark/djbclark-ade`) and `.github/workflows/ci-shadow-pilot-smoke.yml` (`github.repository == 'djbclark/djbclark-ade'`) will silently break or mis-target if left unedited during a repo rename.
4. **GitHub redirect caveat:** GitHub automatically redirects `frdminc/djbclark-ade` → `frdminc/<new-name>` only as long as nobody creates a new repo named `frdminc/djbclark-ade` under the org. Do not reuse the old slug after renaming.

### 5.3 Recommended Timing (Coordinating with `fiefd` Wave 3 & `#1618`)

- **Do NOT wait until after `frdminc/fiefd` Wave 3 pins `manifests/topology.toml`.** As of 2026-12-18, `frdminc/fiefd` does not yet have a `manifests/` directory (`404` on `repos/frdminc/fiefd/contents/manifests`). Renaming `frdminc/djbclark-ade` **before** Wave 3 lands `manifests/topology.toml` and `fiefd-pin/<date>` tags avoids pinning the old URL and immediately churning registry allowlists.
- **Pair cleanly with `#1618` (`tendcf` Gate G1–G2 relocatability prep):** `#1618` already completes the `ade_root()` / `ade_dev_checkout()` centralization and read-only `ADE_ROOT` CI regression test. Landing `#1618` first (or immediately before Slice 2) guarantees that tools resolve their root dynamically rather than from hardcoded `~/src/djbclark-ade` strings.
- **Staged Slice 2 sequence once the operator picks a name:**
  1. **Prep PR (before GitHub rename):** Add `<new-name>` support to `bin/ade_ops_paths.py`, `bin/ade-update` symlink recognizer, `bin/ade_config.py` dual-read (`~/.config/<new-name>` → `~/.config/djbclark-ade`), and unified state-root dual-read (`~/.local/state/<new-name>` or `~/.local/state/ade` → `~/.local/state/djbclark-ade`).
  2. **GitHub repo rename (`frdminc/djbclark-ade` → `frdminc/<new-name>`):** Update `.github/workflows/`, `README.md`, `AGENTS.md`, and active skills/scripts in one focused PR; update `frdminc/fiefd` docs/Wave 3 manifest target to `frdminc/<new-name>`.
  3. **Leave historical docs & `com.djbclark.*` alone:** Do not rewrite `docs/history/`, `docs/handoffs/`, `CHANGELOG.md`, or frozen `ade_sched.py` launchd labels.

---

## 6. Operator Decision & Pre-Slice-2 Verification Checklist

Before executing the rename in Slice 2, the operator should complete the following external checks (not verifiable from this sandbox):

- [ ] **Pick the winning candidate** from the Top 5 (`adefleet` for best overall clarity + zero collisions; `tendade` for tightest `tendcf`/`fiefd` family unity; `adepilot` for maximum marketing/ad punch; `adedeck` or `adekeep` for crisp 7-letter alternatives).
- [ ] **Live registrar / WHOIS / RDAP domain check:** Query preferred TLDs (`.dev`, `.com`, `.sh`, `.io`, `.org`) at a registrar—absence from Google search results does **not** guarantee a domain is unregistered or unparked.
- [ ] **Trademark screen:** Run a USPTO Trademark Search (and EUIPO/WIPO if commercializing globally) in Nice Classes **9** (downloadable developer software) and **42** (software/SaaS/AI development services) for exact and phonetically similar marks (especially important if considering `adepilot` or `adekeep`).
- [ ] **Namespace reservation (optional):** Reserve the exact package name on PyPI (if `ade` ever publishes a wheel, matching `fiefd`'s PyPI check) and optionally register the matching GitHub org handle if desired beyond `frdminc/<name>`.
- [ ] **Confirm state-dir unification target:** Decide whether Slice 2 converges `~/.local/state/djbclark-ade` and `~/.local/state/ade` onto `~/.local/state/<new-name>` or `~/.local/state/ade` (keeping dual-read for one release).
- [ ] **Confirm Slice 2 sequencing:** Confirm landing `#1618` (Gate G1 relocatability) first, then executing the rename before `frdminc/fiefd` Wave 3 creates `manifests/topology.toml`.
