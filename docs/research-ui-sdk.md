# Research: `ui-sdk.dev` and Agent-First UI Behavior / Screenshot-Free Verification Tools

**Snapshot date:** 2026-12-18  
**Issue:** `#976`  
**Status:** Research-only evaluation (no code, skill, or config changes made).

---

## 1. Executive Summary

Vercel Labs' **UI SDK** ([`ui-sdk.dev`](https://ui-sdk.dev/), [`vercel-labs/ui`](https://github.com/vercel-labs/ui), Apache-2.0, launched 2026-11-12) combines two distinct ideas in one beta TypeScript package family (`@ui-sdk/core@0.1.0-beta.25`):

1. **Composable headless interaction behaviors (`definePrimitive`):** 50+ framework-agnostic building blocks (roving focus, popups, selection, typeahead, drag-and-drop reorder, resize, viewport, virtualization, ARIA wiring) with thin adapters for React (19+), Vue (3.5+), Svelte (5.33+), Solid (2 RC), Web Components, and Angular, plus a version-matched agent skill and a built-in accessibility/SSR/RTL test kit (`@ui-sdk/core/testing`).
2. **In-app screenshot-free agent bridge (`createAgent`):** A client-side JS bridge exposing `snapshot()`, `act({ steps })`, and `query()` directly against mounted `ui-sdk` primitives, optionally exported to browser-native agents via WebMCP (`document.modelContext.registerTool`) with app-side `allow` callbacks and DOM permission markers (`data-agent-confirm`, `data-agent-hidden`, `data-agent-secret`).

**Bottom-line verdict for `djbclark-ade` and operator web projects:**

| Target / Track | Verdict | Rationale |
|---|---|---|
| **Global ADE skill (`skills/` / `bin/skill-everywhere`) for `ui-sdk`** | **Skip** | `djbclark-ade` has no web frontend; global skills consume listing context across every TUI session ([`docs/skill-everywhere.md`](skill-everywhere.md)), and `@ui-sdk/core` already bundles a version-matched skill at `node_modules/@ui-sdk/core/skills/ui-sdk/SKILL.md`. |
| **Paseo GUI checks ([`skills/ade-paseo-gui/SKILL.md`](../skills/ade-paseo-gui/SKILL.md)) & device QA ([`docs/qa-harness.md`](qa-harness.md), [`docs/handqa.md`](handqa.md))** | **Skip `ui-sdk` bridge** | `createAgent()` only sees and drives `@ui-sdk/*` components inside apps we build. Paseo's daemon web UI (`http://127.0.0.1:7263/`) is upstream and already verified screenshot-first-free via Playwright `aria_snapshot()` (with a visual sanity screenshot). Android HITL QA lives on ADB/FIRERPA via `handqa-mcp`. |
| **Browser verification & driving stack ([`docs/mcp-on-demand.md`](mcp-on-demand.md), [`docs/mcp-servers.md`](mcp-servers.md))** | **Keep Playwright `aria_snapshot()` + `chrome-use`; Watch `agent-browser`; Skip eager `@playwright/mcp`** | Keep zero-idle-RAM CLI/script routes (`chrome-use` CLI + headless Playwright scripts) and lazy `chrome-devtools` (`bin/mcp-lazy`). Do **not** add `@playwright/mcp` as an always-on stdio server (it repeats the 8.6 GB per-session stdio bloat lesson). Track upstream `vercel-labs/agent-browser` (which `chrome-use` forked from) for its native `webmcp` + `@e1` ARIA-ref CLI. |
| **Operator production web projects (React / multi-framework)** | **Adopt Base UI / React Aria / Zag.js; Scoped Trial for `ui-sdk.dev`** | Default to stable **Base UI** (MIT, v1, `shadcn/ui` default since July 2026), **React Aria** (Apache-2.0, deepest a11y/i18n), or **Zag.js / Ark UI** (MIT, cross-framework state machines). Run a **scoped trial** of `ui-sdk.dev` on one non-critical React 19 / Svelte 5 / Web Components internal tool that specifically wants agent-composed custom widgets or an embedded in-app AI operator; re-evaluate at `v1.0` GA. |
| **WebMCP (`document.modelContext`)** | **Watch / Skip for now** | Still a W3C WebML Community Group Draft / Chrome Origin Trial with breaking API churn across Chrome 147–160 (`navigator.modelContext` removed in Chrome 152; `RegisteredTool` replaced by `Tool` in Chrome 160) and unresolved WebKit consent objections. |
| **MCP Apps (SEP-1865), AG-UI + A2UI, `json-render`, OpenUI** | **Skip for core ADE CLI ops; Trial `json-render` or A2UI+AG-UI only in end-user GenUI web apps** | ADE's operators live in TUIs (`claude`, `codex`, `pi`, `hermes`) where MCP Apps fall back to text. For operator-built web products that need LLM-rendered UI, prefer catalog-constrained renderers (`vercel-labs/json-render` or Google A2UI v0.9 over AG-UI). **Skip Tambo Cloud** (hosted backend shut down 2026-10-31). |

---

## 2. Deep Dive: `ui-sdk.dev` (`vercel-labs/ui`)

### 2.1 Maturity, Maintainers, Licensing, and Package Footprint

- **Repository & Maintainers:** [`github.com/vercel-labs/ui`](https://github.com/vercel-labs/ui), maintained under Vercel Labs. Observed repository contributors include `shadcn`, `benjamincanac`, `shuding`, `onmax`, and `ctate` (7 total contributors including automation bots).
- **Adoption & Activity (verified 2026-12-18):** Announced 2026-11-12 ([`Introducing UI SDK`](https://ui-sdk.dev/docs/core/changelog/introducing-ui-sdk)). At snapshot: **9.1k stars**, **339 forks**, **1,362 commits**, **129 tags**, and **207–239 open issues** (latest commit `21c2516`, two days prior).
- **License & Beta Status:** **Apache-2.0** (`LICENSE`). Early launch coverage noted Vercel's public beta terms, and PR `#2257` ("docs: remove the beta terms link") removed that link from `README.md` / docs two days before this snapshot; however, both `README.md` and `ui-sdk.dev` still carry an explicit **Beta** warning ("APIs, documentation, and behavior may change before general availability").
- **Published Versions & Peer Requirements:** `@ui-sdk/core` progressed rapidly from `0.1.0-beta.1` (2026-11-12) to **`0.1.0-beta.25`** (verified via [jsDelivr package index](https://www.jsdelivr.com/package/npm/@ui-sdk/core)). Framework packages list `@ui-sdk/core` as a peer dependency and target modern framework baselines:
  - `@ui-sdk/react`: requires **React 19+**
  - `@ui-sdk/vue`: **Vue 3.5+**
  - `@ui-sdk/svelte`: **Svelte 5.33+**
  - `@ui-sdk/solid`: **Solid 2** (`2.0.0-rc.14+`)
  - `@ui-sdk/web`: **Web Components** (custom elements)
  - `@ui-sdk/angular`: **Angular** directives (added ~2026-12-04 in PR `#1357`)
- **Bundle & Dependency Footprint:** Components ship unstyled by default (state exposed via `data-*` attributes and CSS variables, with an optional default stylesheet `@ui-sdk/core/web.css`). The repository tracks bundle regressions via a root `size-budget.json`. *(Measurement limit: `github.com/vercel-labs/ui/blob/main/size-budget.json` returned an access error during remote browsing, so exact per-behavior byte budgets were not inspected and should be checked locally before production adoption.)*

### 2.2 Architecture: Composable Behaviors vs. Fixed Components

Conventional headless libraries (Radix, Base UI, Ark UI, React Aria Components) ship finished component primitives (`Dialog`, `Select`, `Tabs`). When a coding agent needs a non-standard widget (e.g., an icon picker with spatial grid arrow navigation, a transfer list, a scrubbable timeline, or a kanban board), it either stretches an ill-fitting component or hand-rolls keyboard, focus, dismissal, and ARIA code—frequently breaking focus return, `Escape` handling, roving `tabindex`, or screen-reader announcements.

`ui-sdk` puts a lower **behavior layer** underneath its 50+ ready-made components:

1. **Behaviors (`@ui-sdk/core`):** 50+ single-purpose interaction units across Focus & Keys (`createRovingFocus`, `spatialMove`, `createGridFocus`, `createTypeahead`, `createFocusRecovery`, `keepFocus`), Selection (`createSelection`, `createLasso`, `createCellRange`), Drag & Drop (`bindDrag`, `createReorder`, `createTreeReorder`, `createTransfer`, `createAutoScroll`), Moving & Resizing (`createMove`, `createResize`, `createSpans`, `createSwipeActions`), Lists (`createListbox`, `createVirtualizer`, `createStickToBottom`, `createInlineEdit`), Trees (`createTreeCollection`), Popups & Layers (`createPopup`, `position`, `bindLayer`), and Canvas (`createViewport`, `createConnect`).
2. **Primitives (`definePrimitive`):** Pure TypeScript definitions bundling `options`, `state`, `sync`, `api` (composed behaviors), `slots` (DOM attributes, events, presence, bindings), and an optional `agent` key declaring agent-callable actions.
3. **Framework Adapters (`createParts` / Angular directives):** Thin framework bindings that map a single primitive definition to native React, Vue, Svelte, Solid, Web Components, or Angular parts with identical slot names.

### 2.3 Accessibility and Built-In Verification (`@ui-sdk/core/testing`)

According to [`ACCESSIBILITY.md`](https://github.com/vercel-labs/ui/blob/main/ACCESSIBILITY.md) and [`ui-sdk.dev/docs/core/testing`](https://ui-sdk.dev/docs/core/testing), `ui-sdk` pairs its WAI-ARIA Authoring Practices (APG) behaviors with a dedicated screenshot-free unit/component verification harness (`@ui-sdk/core/testing`):

- **`checkPattern(root, pattern)`:** Actively exercises a rendered widget's roles, accessible names, ARIA states/references, focus restoration, and keyboard contracts across **15 patterns** (`listbox`, `menu`, `menubar`, `tabs`, `radio-group`, `toolbar`, `tree`, `dialog`, `alertdialog`, `disclosure`, `accordion`, `combobox`, `slider`, `switch`, `checkbox`). Notably, it enforces stricter defaults than APG optional clauses (requiring `Home`/`End` on listboxes/tabs/toolbars, a name on every tab list, and `aria-modal="true"` on modal dialogs).
- **`mount()` + `announced`:** Mounts a primitive directly with minimal slot markup, drives clicks/keys/typing/hover/drag, inspects state transitions with `reason` and `source` (`mouse`, `keyboard`, `agent`), and captures screen-reader live-region strings via `announced`.
- **`checkServer()` (no DOM required):** Verifies SSR hydration determinism by throwing if primitive creation or slot `attrs`/presence reads browser globals, clocks (`Date.now()`), or randomness.
- **`checkDirection()`:** Compares LTR vs. RTL horizontal arrow behavior and fails if arrows do not mirror or produce no movement.

**Important caveat documented by `ui-sdk` itself:** jsdom tests require stubs for `showPopover`/`hidePopover`/`getAnimations` and **do not exercise native popover top-layer behavior, CSS animations, layout visibility, or real assistive technologies**. Real-browser checks (e.g., Playwright + keyboard/screen-reader testing) remain necessary for finished screens, and composing valid behaviors does not guarantee accessible page-level labeling or tab order unless the author/agent wires them cleanly.

### 2.4 Shipped Agent Skill & Package-Local Docs

The distribution design of `ui-sdk`'s agent guidance is notably well aligned with ADE hygiene principles:

- Installable via `npx skills@latest add vercel-labs/ui --skill ui-sdk`, **and** bundled directly inside the npm package at `node_modules/@ui-sdk/core/skills/ui-sdk/SKILL.md` ([`ui-sdk.dev/docs/agents/skills`](https://ui-sdk.dev/docs/agents/skills)).
- Each framework package ships version-matched Markdown documentation (`docs/llms.txt`, `docs/core.md`, `docs/rendering.md`) alongside the installed code, eliminating the common failure mode where a global skill teaches stale beta APIs.
- The skill encodes an end-to-end build-and-verify workflow (choose behaviors -> `definePrimitive` -> `createParts` -> test keyboard/focus/ARIA/SSR/RTL with `@ui-sdk/core/testing`) plus an opt-in upstream bug-reporting flow that writes a minimal reproduction stripped of app code before asking to open a GitHub issue.

---

## 3. How the Screenshot-Free Agent Driving Layer Works

### 3.1 Architecture: In-App JS Runtime Bridge + Optional WebMCP Export

`ui-sdk`'s "drive controls without screenshots" layer is **not** a generic browser scraper, **not** an accessibility-tree CDP wrapper, and **not** a paid cloud service. It is an **in-app client-side JavaScript runtime bridge** ([`ui-sdk.dev/docs/agents/connect-an-agent`](https://ui-sdk.dev/docs/agents/connect-an-agent)):

1. **Local bridge (`createAgent()`):** Imported from `@ui-sdk/<framework>/agent`, it discovers all mounted `ui-sdk` primitive instances on the page (and tracks newly mounted ones) and exposes three structured methods:
   - `agent.snapshot()` — Returns JSON entries (`ref`, `component`, `label`, `value`, `actions`, plus `offPage: true` for closed tabs and `confirm` strings when marked), capped at the first 100 components with overflow guidance to use `query()`.
   - `agent.act({ steps })` — Executes an ordered batch of semantic component actions by `ref` or accent/case-insensitive `label` (e.g., `{ ref: "Region", action: "setValue", args: ["north-america"] }`), invoking each primitive's API directly rather than synthesizing mouse clicks or keystrokes. Stops on the first refused/failed step (earlier steps remain applied) and returns `result.steps` and current `result.values`.
   - `agent.query({ within, text, kind, from, closed })` — Searches components and paginated choices (up to 50 items per call) without opening popups unless `closed: true` is passed (which itself runs through `allow`).
2. **Server-hosted LLM wiring (`agentTools`):** `@ui-sdk/core/agent` exports JSON-Schema tool definitions for `snapshot`, `act`, and `query` so a server-side model (e.g., via Vercel AI SDK `streamText` without server `execute`) streams tool calls to the browser client where `agent[tool]()` executes locally ([`run-on-your-server`](https://ui-sdk.dev/docs/agents/connect-an-agent/run-on-your-server)).
3. **Browser-agent export (`registerTools` / WebMCP):** `registerTools(agent, { allow })` exposes the exact same `snapshot`, `act`, and `query` tools to browser-embedded agents via `document.modelContext.registerTool` ([`webmcp`](https://ui-sdk.dev/docs/agents/connect-an-agent/webmcp)). In browsers lacking `document.modelContext`, `registerTools` is a no-op.

**Hard architectural boundary:** The bridge **only sees `ui-sdk` primitives**. Even plain HTML `<a href>` links or framework router links are invisible to `snapshot()` unless wrapped in a `ui-sdk` `Button`. Consequently, `ui-sdk` cannot drive arbitrary third-party websites, legacy web apps, Paseo's own web UI, or native desktop/mobile apps unless the target application adopts `@ui-sdk/*`.

### 3.2 Audit of the Vendor Benchmark ("Twice as Fast, Half the Cost")

[`ui-sdk.dev/docs/agents`](https://ui-sdk.dev/docs/agents) publishes a reproducible benchmark (`benchmarks/agent` in `vercel-labs/ui`) where Claude Code (Sonnet) completes a multi-control project-settings task (rename project, change visibility, update two members and notification settings, save), reporting medians of 3 runs:

| Framework & Stack | Tool Calls | Tokens | Time | Reported Cost |
|---|---:|---:|---:|---:|
| React — Base UI + browser tools (ARIA tree + click/type) | 17 | 291.1k | 56 s | `$0.138` |
| React — Ark UI + browser tools | 19 | 330.3k | 58 s | `$0.143` |
| **React — `ui-sdk` + agent bridge** | **2** (-88%) | **21.8k** (-92%) | **13 s** (-77%) | **`$0.021`** (-85%) |
| Vue — Reka UI + browser tools vs. **`ui-sdk` + bridge** | 17 vs. **2** | 247.7k vs. **21.8k** | 54 s vs. **13 s** | `$0.117` vs. **`$0.021`** |
| Svelte — Bits UI + browser tools vs. **`ui-sdk` + bridge** | 17 vs. **2** | 258.5k vs. **22.0k** | 53 s vs. **13 s** | `$0.122` vs. **`$0.022`** |

**Critical assessment of this evidence:**

- **What it genuinely shows:** The authors tested `ui-sdk` with browser tools too and state it performed about the same as Base UI / Ark UI—proving the 75–85% time/cost win comes from **batched semantic state RPC** (`snapshot` once + multi-step `act` once) versus turn-by-turn accessibility-tree click/re-snapshot loops.
- **What it does *not* prove:** It is a vendor-authored single-screen microbenchmark (`n = 3`) on a clean form workflow where all controls are `ui-sdk` primitives, with no visual/CSS regression checks, no third-party widgets, and no adversarial validation failures. Furthermore, calling component APIs directly (`setValue`) tests **state transitions**, not whether a real human can click an unobscured button or read non-overlapping text.

### 3.3 Security & Prompt-Injection Boundary

When an agent reads live UI state and invokes controls, **page content is an indirect prompt-injection vector** (e.g., malicious text inside a user-submitted table row, issue title, or field label). `ui-sdk` documents a layered client-side model ([`permissions`](https://ui-sdk.dev/docs/agents/connect-an-agent/permissions), [`webmcp`](https://ui-sdk.dev/docs/agents/connect-an-agent/webmcp)):

1. **Advisory hints (NOT a security boundary):** All three WebMCP tools carry `untrustedContentHint: true`; `act` carries `consequentialHint: true`; `snapshot` carries `readOnlyHint: true`. Tool descriptions instruct the LLM to treat outputs as data. As Chrome's own [`WebMCP tool security`](https://developer.chrome.com/docs/ai/webmcp/secure-tools) guide explicitly states, probabilistic LLM defenses cannot guarantee immunity to indirect prompt injection.
2. **Application-side enforcement (the real boundary):**
   - `allow(step, { signal })`: Runs before every step (including intermediate tab/accordion opens and WebMCP calls), supporting async human-confirmation prompts (`Promise<boolean>`, 5-minute default timeout, abortable via `AbortController`). **Footgun:** if an `allow` callback returns `true` without inspecting `step.confirm`, it silently overrides `data-agent-confirm`!
   - `data-agent-confirm="..."`: Marks sensitive controls/sections/dialogs so the bridge refuses execution without explicit human confirmation (`Needs a person: ...` when no `allow` is wired). Note: on virtualized/filtered lists, marking an individual option only works while rendered—authors must mark the trigger/wrapper instead.
   - `data-agent-hidden`: Omits components, headings, and labels from `snapshot()`, `query()`, and `agent.subscribe` (while internal app `Observe` logs still see them). CSS-hidden, `aria-hidden="true"`, and closed `<details>` elements are also omitted automatically; inert regions appear disabled.
   - `data-agent-secret`: Exposes the control while redacting its value and error text to `"[redacted]"` and refusing value-comparison checks (preventing guess-oracle attacks); auto-applied to password, card, and OTP inputs.
   - `details.source === "agent"` & `details.cancel()`: Change callbacks distinguish agent actions from human actions and can reject disallowed values. **Crucial caveat:** `act()` calls the primitive's API directly and **bypasses DOM pointer/keyboard event handlers**, so validation rules placed in `onClick`/`onKeyDown` will not fire.
3. **ADE Threat-Model Alignment ([`docs/threat-model.md`](threat-model.md)):** In ADE, local agents hold operator rights and are explicitly modeled as prompt-injectable when reading third-party web or GitHub content. Client-side `ui-sdk` guards are strong defense-in-depth for an *owned* web app's embedded copilot, but they never replace server-side authorization or ADE's host/MCP approval boundaries.

---

## 4. Comparative Landscape

### 4.1 Composable Headless Behavior & UI Primitive Libraries

| Library | Maintainer / License | Maturity (Dec 2026) | Frameworks | Core Abstraction | Built-In Agent Layer? | Notes / Best Fit |
|---|---|---|---|---|---|---|
| **[UI SDK](https://ui-sdk.dev/)** (`vercel-labs/ui`) | Vercel Labs / Apache-2.0 | **Beta** (`0.1.0-beta.25`, 9.1k stars) | React 19+, Vue 3.5+, Svelte 5.33+, Solid 2 RC, Web Components, Angular | 50+ composable behaviors (`definePrimitive`) + 50+ components | **Yes** (`createAgent`, WebMCP `registerTools`, bundled skill + `@ui-sdk/core/testing`) | Best when building bespoke interactive widgets with agents or embedding an in-app agent bridge. |
| **[Zag.js](https://github.com/chakra-ui/zag)** | Chakra UI / MIT | **Stable** (5.3k+ stars) | React, Vue, Solid, Svelte, Preact, Vanilla | Finite state machines per component pattern | No | Proven cross-framework state-machine core; Playwright-tested across frameworks. |
| **[Ark UI](https://ark-ui.com/)** | Chakra UI / MIT | **Stable** (45+ components) | React, Vue, Solid, Svelte | Headless components powered by Zag.js | No | Best mature multi-framework headless library (date/color pickers, tree; no table). |
| **[Base UI](https://github.com/mui/base-ui)** | MUI + ex-Radix/Floating UI team / MIT | **Stable v1** (reached v1.0 in 2026) | React | 37 headless part-based components + 4 utilities | No | **`shadcn/ui`'s default primitive layer since July 2026**; safest default for new React design systems. |
| **[Radix Primitives](https://github.com/radix-ui/primitives)** | WorkOS / MIT | **Mature** (`radix-ui` 1.8.1, Oct 2026) | React (16.8–19) | ~28+ headless components | No | Largest incumbent ecosystem; slower active evolution as `shadcn/ui` shifts default to Base UI. |
| **[React Aria](https://github.com/adobe/react-spectrum)** | Adobe / Apache-2.0 | **Mature** (`1.22.1`, ~8M–15.3M weekly npm downloads) | React | 50+ headless components + low-level behavior hooks (`react-aria` / `react-stately`) | No | Gold standard for WCAG/ARIA, i18n, date/color, Table, Tree, and accessible drag-and-drop. |
| **[Floating UI](https://github.com/floating-ui/floating-ui)** | Floating UI / MIT | **Mature** (`1.8.0`, ~109M–159M weekly downloads) | Framework-agnostic (+ React/Vue/DOM/RN) | Positioning & collision engine for popovers/tooltips | No | Focused positioning primitive (already underlies Base UI and many component kits). |
| **[TanStack Table](https://tanstack.com/table/latest) & [Virtual](https://github.com/tanstack/virtual)** | TanStack / MIT | **Mature** | JS/TS, React, Vue, Solid, Svelte, Angular | Headless data-grid state engine & list/grid virtualizer | No | Unmatched headless engines for complex tables and virtualization; pair with any UI library. |

### 4.2 Agent-Drivable & Generative UI Protocols

| Protocol / Tool | Maintainer / License | Status (Dec 2026) | Mechanism | Security / Isolation Model | Fit for ADE vs. Operator Web Apps |
|---|---|---|---|---|---|
| **[WebMCP](https://developer.chrome.com/docs/ai/webmcp/updates)** | W3C WebML CG (Google Chrome + Microsoft Edge) / Draft CG Report | **Early Preview / Origin Trial** (Chrome 146–160 rapid breaking churn) | Browser API `document.modelContext.registerTool()` + declarative HTML form attributes (`toolname`, `tooldescription`) | Origin-scoped (`exposedTo` allowlist); advisory `untrustedContentHint` / `consequentialHint`; WebKit objected (June 2026) to lack of protocol-level consent/reversibility | **Watch / Skip now.** API changed almost every Chrome release (147–160); not yet W3C Standards Track or cross-browser. |
| **[MCP Apps](https://modelcontextprotocol.io/extensions/apps/overview)** (SEP-1865 / MCP-UI) | Anthropic, OpenAI & MCP-UI maintainers / Open spec | **Official MCP Extension** (`2026-01-26` spec; supported in Claude, Claude Desktop, VS Code Copilot, Goose) | MCP tools attach `_meta.ui.resourceUri` (`ui://` HTML bundle); host renders interactive UI in a sandboxed iframe over `postMessage` JSON-RPC 2.0 | Strong host-controlled iframe sandbox + explicit `_meta.ui.csp` and permissions; progressive enhancement falls back to text | **Skip for ADE CLI/TUI ops** (TUIs fall back to text). Useful only if shipping interactive tools for Claude Desktop / VS Code Copilot. |
| **[AG-UI](https://github.com/ag-ui-protocol/ag-ui)** | CopilotKit / MIT | **v1.0** | Event-streaming transport (typed JSON events: text, tool calls, shared state, progress) connecting agent backends to web frontends | Treats agent events as untrusted input; transport layer only (no built-in UI sandbox) | **Skip for ADE ops.** Good transport layer if building customer-facing agentic web apps. |
| **[A2UI](https://developers.googleblog.com/a2ui-v0-9-generative-ui/)** | Google / Open project | **v0.9** (April 2026; Oct 2026 CopilotKit/AG-UI guide) | Declarative JSON UI payload bound to an app's pre-approved cross-platform component catalog (pairs with AG-UI transport) | Model outputs data against a fixed component catalog—never raw HTML/JS | **Skip for ADE ops; Trial for cross-platform GenUI web/mobile apps.** |
| **[`json-render`](https://github.com/vercel-labs/json-render)** | Vercel Labs / Apache-2.0 | **Active** (20.1k stars) | Typed component catalog (`@json-render/core`) + streaming JSON specs rendered natively in React, Vue, Svelte, Solid, React Native | Strong XSS/markup boundary: model cannot emit arbitrary DOM or unapproved components | **Skip for ADE ops; Trial candidate** for operator web products needing constrained generative UI. |
| **[`assistant-ui`](https://github.com/assistant-ui/assistant-ui)** | assistant-ui / MIT (optional paid cloud) | **Active** | Composable React primitives for AI chat threads, tool-call UIs, and streaming responses | Standard React app boundary | Useful React chat shell for product UIs; unrelated to ADE CLI/Paseo verification. |
| **[Tambo](https://github.com/tambo-ai/tambo)** | Tambo AI / MIT | **Hosted cloud shut down 2026-10-31** (user data deleted 2026-11-30) | React component registry where models pick registered UI components as tools | App-level component registry | **Skip** due to hosted-platform shutdown and ecosystem contraction. |
| **[Thesys C1 / OpenUI](https://github.com/thesysdev/openui)** | Thesys / MIT (`thesysdev/openui`, OpenUI Lang 1.0; distinct from `wandb/openui`) | **Active** | Compact streaming UI language (`OpenUI Lang`) + component runtimes compatible with AG-UI, Vercel AI SDK, `assistant-ui` | Catalog-bound renderer | **Monitor** as an alternative format to `json-render` / A2UI if building GenUI products. |

### 4.3 Screenshot-Free Browser & Accessibility-Tree Verification Tools

Unlike `ui-sdk`'s in-app bridge, these tools work on **any** web application (including Paseo, GitHub, and legacy apps) without requiring the target site to adopt a specific component library:

| Tool | Maintainer / License | Mechanism | WebMCP Support? | Resource / Token Profile | Current ADE Relationship |
|---|---|---|---|---|---|
| **Playwright `aria_snapshot()` / `toMatchAriaSnapshot`** ([`playwright.dev`](https://playwright.dev/)) | Microsoft / Apache-2.0 | Headless Chromium/Firefox/WebKit accessibility-tree YAML snapshots + deterministic locators + optional screenshots | Via Playwright MCP / scripts | Ephemeral per-run script (zero idle RAM); deterministic CI tests | **Adopted today** in [`skills/ade-paseo-gui/SKILL.md`](../skills/ade-paseo-gui/SKILL.md) against `http://127.0.0.1:7263/`. |
| **[Playwright MCP](https://github.com/microsoft/playwright-mcp)** (`@playwright/mcp`) | Microsoft / Apache-2.0 | Stdio/HTTP MCP server exposing structured accessibility snapshots + element refs (`v0.0.87`, 41.2k stars) | **Yes, on by default** (`--no-webmcp` disables) | Heavy if configured as eager per-session stdio MCP; README itself recommends **CLI + SKILL** over MCP for high-throughput coding agents | **Not registered**; avoid eager stdio registration per [`docs/mcp-on-demand.md`](mcp-on-demand.md). |
| **[`agent-browser`](https://github.com/vercel-labs/agent-browser)** | Vercel Labs / Apache-2.0 | Native Rust CLI + 1-hour idle-reaping CDP daemon; compact ARIA snapshot with `@e1` refs; version-matched CLI skills (`v0.45.1`, 56.5k stars) | **Yes** (`webmcp` CLI group + page tool announcements) | Very low token overhead (shell CLI, no global MCP schema load) + automatic 1 h daemon idle close | **Direct upstream of ADE's installed `chrome-use`** (`leeguooooo/chrome-use`, [`docs/mcp-servers.md`](mcp-servers.md)). |
| **[`chrome-use`](https://github.com/leeguooooo/chrome-use)** | Single maintainer / Apache-2.0 (fork of `agent-browser`) | Chrome extension + local native-messaging CLI for unattended control of operator's logged-in Chrome profiles without Chrome's remote-debugging dialog | Not verified on fork | CLI-only (zero per-session MCP RAM) | **Installed today** ([`docs/mcp-servers.md`](mcp-servers.md)); guarded by operator approval & Firecrawl-first rules. |
| **[`chrome-devtools-mcp`](https://github.com/ChromeDevTools/chrome-devtools-mcp)** | Chrome DevTools / Apache-2.0 | Per-session stdio MCP server over CDP (`--autoConnect`) | Browser-dependent | **119 MB/session** when eager (cost 8.6 GB across 66 sessions on 2026-11-21); now wrapped in `bin/mcp-lazy` | **Installed lazy** as attended backup ([`docs/mcp-on-demand.md`](mcp-on-demand.md)). |
| **[Stagehand](https://github.com/browserbase/stagehand)** | Browserbase / MIT | Hybrid Playwright/CDP + LLM SDK (`act`, `extract`, `observe`); v4 uses in-browser extension command batching, pruned accessibility trees, and action caching | No | Requires external LLM API keys inside the test/automation script | **Skip for ADE ops** (adds a nested LLM-inside-tool layer & API key dependency when our coding agent *is* the LLM). |

---

## 5. Fit, Gaps, and Concrete Mapping to `djbclark-ade`

Evaluating `ui-sdk.dev` and its peer ecosystems against ADE's real architecture highlights four specific boundaries:

1. **Paseo GUI Verification ([`skills/ade-paseo-gui/SKILL.md`](../skills/ade-paseo-gui/SKILL.md)):**
   - Since the `paseo-screen` plugin was disabled on 2026-11-13 ("super-buggy"), ADE's working route for verifying Paseo plugin screens, settings, and switches is headless Playwright Chromium against `http://127.0.0.1:7263/` reading **`page.locator("body").aria_snapshot()`** alongside a visual screenshot.
   - **Gap / mismatch for `ui-sdk`:** Paseo is an upstream application whose frontend is not built on `@ui-sdk/*`. Installing `ui-sdk` or WebMCP adds zero leverage for Paseo GUI verification unless Paseo itself adopts WebMCP upstream. Conversely, Playwright's `aria_snapshot()` already solves the exact problem `ade-paseo-gui` calls out ("switch state (on/off), which a screenshot can hide") with zero app changes and zero persistent daemon RAM.
   - **Actionable takeaway:** Keep `aria_snapshot()` as the primary state oracle in `ade-paseo-gui` (and reserve screenshots for layout/visual confirmation), preserving the existing read-before-act safety rules on the live daemon.

2. **Repo-Local QA Harnesses & Android HITL ([`docs/qa-harness.md`](qa-harness.md), [`docs/handqa.md`](handqa.md)):**
   - `docs/qa-harness.md` defines the repo-root `qa/` discovery pair (`qa/README.md`, `qa/SETUP.md`, optional `qa/Justfile` and `qa/AGENTS.md`) and enforces a strict **upstream PR boundary**: keep host harness/transport glue out of upstream PRs and propose only lightweight, app-native testability hooks (such as stable UI/accessibility tags).
   - `docs/handqa.md` routes all real-Android-device HITL work through `handqa-mcp` (`just qa-mcp` stdio) with its single-source-of-truth rules in `handqa` README §8.
   - **Fit / gap:** Neither `ui-sdk.dev` nor WebMCP applies to Android/ADB/FIRERPA device QA. However, for **web repositories** that adopt the `qa/` convention, `ui-sdk`'s `@ui-sdk/core/testing` (`checkPattern`, `checkServer`, `checkDirection`) fits cleanly as an **app-native unit verification layer** in CI, while Playwright `aria_snapshot()` or `agent-browser` fits the repo-local `qa/` E2E layer without leaking harness glue into production bundles.

3. **MCP Footprint & CLI-First Hygiene ([`docs/mcp-on-demand.md`](mcp-on-demand.md), [`docs/mcp-servers.md`](mcp-servers.md)):**
   - ADE's 2026-11-21 memory census proved that eager per-session stdio MCP servers (`chrome-devtools` at 119 MB/session + `graft` at 46 MB/session across ~70 sessions = **12 GB** for 4 active sessions/month) cripple a 16–32 GB workstation. That drove `config/mcp-registry.toml`, `bin/mcp-find`, `bin/mcp-lazy`, and the preference for CLI tools over per-session stdio servers.
   - Remarkably, Microsoft's own [`playwright-mcp` README](https://github.com/microsoft/playwright-mcp) now explicitly echoes this exact ADE lesson: modern coding agents should prefer **CLI + SKILL** workflows over MCP to avoid loading verbose tool schemas and accessibility trees into context.
   - **Fit / gap:** If ADE ever needs general-purpose headless browser verification with WebMCP awareness (beyond `chrome-use` for logged-in Chrome and Playwright scripts for Paseo), a **CLI + lazy/idle-reaping daemon** like `vercel-labs/agent-browser` (1 h idle auto-exit, native `webmcp` + `@e1` ARIA snapshots) fits ADE's RAM and context budget far better than registering `@playwright/mcp` globally.

4. **Skill Distribution & Context Budgets ([`docs/skill-everywhere.md`](skill-everywhere.md), [`docs/context-hygiene.md`](context-hygiene.md)):**
   - Every skill added to `djbclark-ade/skills/` is symlinked into every local TUI (`claude`, `codex`, `pi`, `hermes`, `gemini`, `cursor`) and consumes skill-listing tokens in every session—even sessions working on Python CLIs, NATS, or Android repos.
   - Because `ui-sdk` ships its skill version-matched inside `node_modules/@ui-sdk/core/skills/ui-sdk/SKILL.md` (and `docs/llms.txt` inside each framework package), keeping it **repo-local** (referenced from a web repo's own `AGENTS.md` only when `@ui-sdk/*` is in `package.json`) costs zero global tokens and prevents beta API drift.

---

## 6. Concrete Recommendation

| Category | Decision | Concrete Guidance |
|---|---|---|
| **`ui-sdk.dev` in `djbclark-ade` (`skills/`, `config/`)** | **Skip** | Do not add a global `ui-sdk` skill to `skills/` or `bin/skill-everywhere`. Do not add any MCP server or config entry. |
| **`ui-sdk.dev` in operator web projects** | **Scoped Trial (not default adopt)** | Default production React apps to **Base UI** (MIT, stable v1) or **React Aria** (Apache-2.0), and multi-framework apps to **Zag.js / Ark UI** (MIT). Run a bounded trial of `ui-sdk.dev` only on one non-critical React 19 / Svelte 5 / Web Components internal tool where custom behaviors (`definePrimitive` + `@ui-sdk/core/testing`) or an in-app agent bridge (`createAgent` + explicit `allow` + `data-agent-confirm`/`data-agent-secret`) directly pays off. Point agents at the installed `node_modules/@ui-sdk/core/skills/ui-sdk/SKILL.md` rather than a global copy. |
| **Screenshot-free verification for Paseo & web apps** | **Adopt / Keep Playwright `aria_snapshot()`** | Continue using headless Playwright `aria_snapshot()` (plus visual sanity screenshot) in [`skills/ade-paseo-gui/SKILL.md`](../skills/ade-paseo-gui/SKILL.md) and `qa/` web harnesses. Do not replace it with `ui-sdk` or Stagehand. |
| **Browser automation CLI/MCP (`chrome-use` / `agent-browser` / `@playwright/mcp`)** | **Keep `chrome-use` + lazy `chrome-devtools`; Watch `agent-browser`; Skip eager `@playwright/mcp`** | Preserve `bin/mcp-lazy` for `chrome-devtools` and `chrome-use` for operator-approved logged-in tabs. If future operator web projects adopt WebMCP or need headless CLI verification across arbitrary dev servers, evaluate `vercel-labs/agent-browser` (CLI-first, Apache-2.0, native `webmcp`, 1 h idle reap) rather than an eager stdio MCP server. |
| **WebMCP (`document.modelContext`)** | **Watch / Skip for now** | Too much breaking spec churn (Chrome 147–160) and no cross-browser consensus (WebKit consent objection). Re-evaluate after Chrome Stable stabilizes the `Tool` interface and W3C/WebKit consent semantics mature. |
| **MCP Apps (SEP-1865) & Generative UI (`json-render`, A2UI + AG-UI, OpenUI, Tambo)** | **Skip for ADE ops; Trial `json-render` / A2UI+AG-UI only for end-user GenUI web apps** | Skip MCP Apps for CLI/TUI ADE tooling. For standalone web apps that need LLM-generated interactive UI, trial catalog-constrained `vercel-labs/json-render` (Apache-2.0) or Google A2UI v0.9 + CopilotKit AG-UI (MIT). Skip Tambo Cloud (shut down 2026-10-31). |

**Re-evaluation triggers (when to reopen this decision):**
1. `@ui-sdk/core` reaches **`v1.0` GA** with stable APIs and published bundle-size/accessibility audit numbers.
2. `shadcn/ui` officially adopts `@ui-sdk/*` as a first-class supported base alongside Base UI and Radix.
3. WebMCP exits Origin Trial into cross-browser Stable support with a settled consent model (making `registerTools` and `agent-browser webmcp` broadly useful across operator dashboards and third-party SaaS apps).

---

## 7. Verified Sources

All external pages below were fetched or verified via search/browse on `2026-12-18` and treated strictly as data (no prompt-injection instructions observed).

### Primary `ui-sdk.dev` / `vercel-labs/ui` Sources
1. UI SDK homepage: https://ui-sdk.dev/
2. Introducing UI SDK (2026-11-12): https://ui-sdk.dev/docs/core/changelog/introducing-ui-sdk
3. Core introduction & icon-picker primitive example: https://ui-sdk.dev/docs/core
4. Built for Agents & reproducible benchmark: https://ui-sdk.dev/docs/agents
5. Build with an Agent: https://ui-sdk.dev/docs/agents/build-with-an-agent
6. Skills (`node_modules/@ui-sdk/core/skills/ui-sdk/SKILL.md`): https://ui-sdk.dev/docs/agents/skills
7. Connect an Agent (`createAgent`, `snapshot`, `act`, `query`, `agentTools`): https://ui-sdk.dev/docs/agents/connect-an-agent
8. Permissions (`allow`, `data-agent-confirm`, `data-agent-hidden`, `data-agent-secret`, `details.cancel`): https://ui-sdk.dev/docs/agents/connect-an-agent/permissions
9. Run the Model on Your Server: https://ui-sdk.dev/docs/agents/connect-an-agent/run-on-your-server
10. WebMCP (`registerTools`, `document.modelContext`, tool annotations): https://ui-sdk.dev/docs/agents/connect-an-agent/webmcp
11. Testing (`checkPattern`, `mount`, `checkServer`, `checkDirection`, jsdom caveats): https://ui-sdk.dev/docs/core/testing
12. GitHub repository (`vercel-labs/ui`, Apache-2.0, commit `21c2516`): https://github.com/vercel-labs/ui
13. Accessibility policy: https://github.com/vercel-labs/ui/blob/main/ACCESSIBILITY.md
14. Security policy: https://github.com/vercel-labs/ui/blob/main/SECURITY.md
15. `@ui-sdk/core` package versions (`0.1.0-beta.25`): https://www.jsdelivr.com/package/npm/@ui-sdk/core

### Comparable Libraries, Protocols, and Browser Tools
16. Zag.js (`chakra-ui/zag`, MIT): https://github.com/chakra-ui/zag
17. Base UI (`mui/base-ui`, MIT): https://github.com/mui/base-ui
18. Radix Primitives (`radix-ui/primitives`, MIT): https://github.com/radix-ui/primitives
19. React Aria (`adobe/react-spectrum`, Apache-2.0): https://github.com/adobe/react-spectrum
20. Floating UI (`floating-ui/floating-ui`, MIT): https://github.com/floating-ui/floating-ui
21. TanStack Table & Virtual (MIT): https://tanstack.com/table/latest and https://github.com/tanstack/virtual
22. Chrome WebMCP API updates (Chrome 147–160, updated 2026-12-14): https://developer.chrome.com/docs/ai/webmcp/updates
23. Chrome WebMCP tool security (updated 2026-09-01): https://developer.chrome.com/docs/ai/webmcp/secure-tools
24. W3C WebML CG WebMCP Technical Notes: https://w3c-cg.github.io/aikr/webMCP/webmcp-technical-notes.html
25. MCP Apps overview (SEP-1865): https://modelcontextprotocol.io/extensions/apps/overview
26. AG-UI (`ag-ui-protocol/ag-ui`, MIT): https://github.com/ag-ui-protocol/ag-ui
27. Google A2UI v0.9 & CopilotKit integration (2026-04-17 / 2026-10-29): https://developers.googleblog.com/a2ui-v0-9-generative-ui/ and https://developers.googleblog.com/build-generative-ui-apps-with-a2ui-copilotkit-agents/
28. Vercel `json-render` (`vercel-labs/json-render`, Apache-2.0): https://github.com/vercel-labs/json-render
29. `assistant-ui` (`assistant-ui/assistant-ui`, MIT): https://github.com/assistant-ui/assistant-ui
30. Tambo (`tambo-ai/tambo`, MIT; Tambo Cloud shutdown notice): https://github.com/tambo-ai/tambo
31. Thesys OpenUI (`thesysdev/openui`, MIT): https://github.com/thesysdev/openui
32. Playwright & Playwright MCP (`microsoft/playwright-mcp`, Apache-2.0, v0.0.87): https://playwright.dev/ and https://github.com/microsoft/playwright-mcp
33. Vercel `agent-browser` (`vercel-labs/agent-browser`, Apache-2.0, v0.45.1): https://github.com/vercel-labs/agent-browser
34. Stagehand (`browserbase/stagehand`, MIT): https://github.com/browserbase/stagehand

### Local `djbclark-ade` Context Inspected
- [`docs/qa-harness.md`](qa-harness.md)
- [`docs/handqa.md`](handqa.md)
- [`skills/ade-paseo-gui/SKILL.md`](../skills/ade-paseo-gui/SKILL.md)
- [`docs/mcp-on-demand.md`](mcp-on-demand.md)
- [`docs/mcp-servers.md`](mcp-servers.md)
- [`docs/skill-everywhere.md`](skill-everywhere.md)
- [`docs/threat-model.md`](threat-model.md)
- [`AGENTS.md`](../AGENTS.md)
