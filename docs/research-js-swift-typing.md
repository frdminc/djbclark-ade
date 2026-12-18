# Research: Static Typing for JavaScript/TypeScript and Swift in ADE

- **Date:** 2026-12-18
- **Issue:** `#1175` (sibling of `#1148` for Python)
- **Scope:** Research and architecture evaluation only — no code, config, or workflow mutations.
- **Status:** Complete (updates and extends the 2026-12-01 empirical measurements in `#1175` against the 2026-12-18 codebase and December 2026 toolchain landscape).

---

## Executive Summary & Recommendation

This report evaluates whether `djbclark-ade` should add static type-checking gates for its JavaScript/TypeScript codebase (`tsc --allowJs --checkJs --noEmit`, JSDoc typing, Oxlint type-aware/`tsrs`/`tsgolint`, Biome v2) or migrate its macOS Swift helper (`macos/gui-hog/*.swift`) to Swift 6 language mode (`-swift-version 6` / strict concurrency).

### Key Findings (2026-12-18)

1. **The codebase changed materially between 2026-12-01 (`#1175`) and 2026-12-18.**
   - **Correctness lint gates already shipped.** When `#1175` was filed, the Oxlint gate was still planned. Today, `bin/ade-lint` enforces `oxlint` + `node --check` (`lib/ade_lint/lang_js.py`, `.oxlintrc.json`) on 111 tracked JS/TS files and `swiftc -parse` + `swiftlint` (`lib/ade_lint/lang_swift.py`) on 6 Swift files, wired into CI via `.github/actions/ade-lint/action.yml` and `.github/workflows/test.yml`.
   - **JS/TS surface nearly doubled in 17 days:** from 57 tracked files (~15.9k lines) and zero `tsconfig.json`/`package.json` files to **111 tracked JS/TS/TSX/`.d.mts` files** (31,284 lines) plus **2 extensionless Node scripts** (`bin/ade-cloud-client`, `bin/ade-trail-check`, 87 lines), **10 sub-package `package.json` manifests**, **6 plugin `tsconfig.json` files** (4 with local `typecheck` scripts), and **3 hand-authored `.d.mts` declaration files** under `plugins/ade-fleet-roster/`. Still, there is **no root `package.json`, no root lockfile, and no root `tsconfig.json`**.
   - **Swift surface grew 59% and gained real concurrency-boundary code:** `macos/gui-hog/*.swift` expanded from 1,355 lines to **2,157 lines** (via `#1355`), `bin/ade-gui-build` moved `TARGET_OS` to `macosx15` (still `-swift-version 5`), and `Actions.swift` now contains stateful locking (`demoLock`/`demoUserExceptions`) plus an unsynchronized mutable-capture pattern (`var outData` mutated inside `DispatchQueue.global().async` at `Actions.swift:43-53`) that Swift 6 will reject as a hard error.
2. **Neither a JS/TS type gate nor a Swift 6 type check belongs inside `bin/ade-lint`.**
   - `bin/ade-lint` is explicitly a **correctness-only, untrusted-repo-safe gate** that never installs repo dependencies, never runs repo code, and never requires platform SDKs (`docs/lint-gate.md`). `lib/ade_lint/lang_js.py` already explicitly refuses Oxlint's `options.typeAware` and `options.typeCheck` because type-aware backends resolve programs and packages from the target repo.
   - Full JS/TS type-checking requires `@types/node` plus host-provided external types (`@getpaseo/plugin`, `@nats-io/*`, `react`, `react-native`, `zod`, `@temporalio/*`, `@earendil-works/pi-ai`, `@opencode-ai/plugin`). Several plugin `tsconfig.json` files (`plugins/ade-fleet-roster/tsconfig.json`) currently map paths to an external sibling checkout (`../../../paseo/...`) that does not exist on standalone CI runners.
   - Full Swift type-checking (`swiftc -typecheck`) requires the proprietary macOS AppKit/CoreGraphics SDK and cannot run on Ubuntu CI runners.
3. **Signal-to-noise remains low for broad `checkJs`, but targeted typing has high leverage in two narrow places.**
   - In `#1175`'s empirical audit of 32 `tsc --checkJs` findings, **0 were real defects** and **1 was a latent hazard** (`.map(JSON.parse)` at 3 test sites, still present today); 74% of non-noise findings came from two plain-JS inference gaps (destructured option objects with `= {}` defaults, and static-factory instance properties).
   - Conversely, the repo's **pure-Node zero-dependency libraries** (`lib/ade-cloud/`, `lib/ade-sign/`, and `plugins/*/server/*-lib.mjs`) are growing rapidly and contain security-critical crypto, wire-protocol, and state-machine logic where JSDoc contracts and narrow opt-in `tsc --noEmit` checking have the best signal-to-cost ratio.
   - For Swift, `macos/gui-hog/` is small (6 files) and self-contained behind `bin/ade-gui-build --check` (local macOS only). Migrating it to `-swift-version 6` is a single bounded slice that now has concrete value beyond hygiene because `#1355` introduced genuine multi-threaded state handling in `Actions.swift` and additional sheets/queues in `UI.swift`.

### Concrete Recommendation

| Track | Immediate Decision (2026-12-18) | Next Incremental Step | Never Do |
|---|---|---|---|
| **`bin/ade-lint`** | **Keep type checking out of `ade-lint`.** Keep `oxlint` correctness + `node --check` + `swiftc -parse` + `swiftlint` correctness-only. | None for static typing. Preserve the `typeAware`/`typeCheck` refusal in `lib/ade_lint/lang_js.py`. | Do not add `tsc`, `oxlint --type-aware`, `biome`, or `swiftc -typecheck` to the untrusted-repo `ade-lint` dispatcher. |
| **JavaScript / TypeScript** | **No repo-wide type gate yet (Option A).** Fix the 3 remaining `.map(JSON.parse)` latent-hazard sites opportunistically (`s => JSON.parse(s)`). | **Option C (opportunistic) → Option B-lite (targeted):** Add JSDoc `@param`/`@typedef` (or `.d.mts` twins, matching `plugins/ade-fleet-roster/`) on option-object entry points in `lib/ade-cloud/`, `lib/ade-sign/`, `lib/ade-coord/`, and `plugins/*/server/*-lib.mjs` when touched. If a gate is later wanted, pilot a **standalone** (non-`ade-lint`) report-only `tsc --noEmit` job scoped strictly to zero-external-dep Node modules (`lib/ade-cloud/`, `lib/ade-sign/`) first, before deciding whether to introduce a root `package.json`/lockfile. | Do not enable repo-wide `--strict` `checkJs` (2,059+ findings in 2026-12-01, far more now) or type-check test suites (`36` files, 39% of LOC). |
| **Swift (`macos/gui-hog`)** | **Keep `swiftc -typecheck` local in `bin/ade-gui-build --check`.** Do not add a required macOS CI leg. | **Option D (bounded local slice when `gui-hog` is next edited):** Migrate `macos/gui-hog/*.swift` to `-swift-version 6` in `bin/ade-gui-build` (using `-default-isolation MainActor` if Swift 6.2+ is the Mac floor, else explicit `@MainActor` on `Dialog`, `StatusApp`, `ExceptionsController`, `nextArg`), and clean up the `Actions.swift:43-53` `outData` concurrent capture + `Runner` `Sendable` strategy (`Synchronization.Mutex` on `macosx15` or `@unchecked Sendable`). | Do not leave `-strict-concurrency=complete` permanently as warnings in fail-open `ade-gui-build` (warnings will rot unread). |

---

## 1. Current Repository Inventory (2026-12-18 vs. 2026-12-01)

All counts below were measured directly from `git ls-files` on the 2026-12-18 worktree.

### 1.1 Growth Since Issue `#1175`

| Dimension | 2026-12-01 (`#1175`) | 2026-12-18 (Current Repo) | Delta / Significance |
|---|---:|---:|---|
| Tracked JS/TS source files (excl. `.d.*`) | 57 (51 JS, 6 TS) | **108** (92 JS, 12 TS, 4 TSX) | **+89% files** |
| Tracked JS/TS source lines (excl. `.d.*`) | ~15,864 | **31,156** | **+96% LOC** |
| Hand-authored `.d.mts` declaration files | 0 | **3** (128 lines) | New pattern in `plugins/ade-fleet-roster/` |
| Extensionless Node shebang scripts | 1 (`bin/ade-trail-check`) | **2** (`bin/ade-trail-check`, `bin/ade-cloud-client`, 87 lines) | Neither selectable by `tsc` or `lang_js.py` |
| Root `package.json` / `tsconfig.json` | None | **Still none** | No repo-wide npm dependency/lockfile |
| Sub-package `package.json` manifests | 0 | **10** | Mostly `"type": "module"` + local test/typecheck scripts; no committed lockfiles |
| Sub-package `tsconfig.json` files | 0 | **6** (all under `plugins/`) | All set `strict: true`, `noEmit: true`; 3 explicitly set `checkJs: false` |
| Oxlint gate (`bin/ade-lint --lang js`) | Planned | **Shipped** (`.oxlintrc.json`, `lib/ade_lint/lang_js.py`) | Zero-findings CI gate active in `test.yml` |
| Swift files / lines (`macos/gui-hog/`) | 6 files / 1,355 lines | **6 files / 2,157 lines** | **+59% LOC** (`#1355`); new `ExceptionsController`, `freezeQueue`, 4 sheet handlers, `Actions.swift` `demoLock` + pipe drain closure |
| Swift lint gate (`bin/ade-lint --lang swift`) | None | **Shipped** (`lib/ade_lint/lang_swift.py`) | `swiftc -parse` + 16 correctness SwiftLint rules (local / best-effort CI) |

### 1.2 JavaScript / TypeScript Breakdown (2026-12-18)

`bin/ade-lint --list --lang js` selects **111** tracked files (108 source files + 3 `.d.mts` declaration files matching `.mts`).

| Extension | Files | Lines | `node --check` via `ade-lint`? | Notes |
|---|---:|---:|---|---|
| `.js` | 32 | 16,589 | 30 checked, 2 skipped | 30 sit under a `package.json` with `"type": "module"`; `.claude/workflows/graph-audit.js` and `opencode-plugins/bg-cargo-gate.js` have no `package.json` `"type"` |
| `.mjs` | 55 | 12,813 | All 55 checked | ES modules across `plugins/`, `pi-extensions/`, `bin/`, `tests/`, `experiments/` |
| `.cjs` | 5 | 804 | All 5 checked | 3 vendored graft helpers (2 ignored in `.oxlintrc.json`) + 2 `experiments/temporal-small/` files |
| `.ts` | 12 | 579 | Not run by Node | Paseo plugin entrypoints (`index.server.ts`, `index.client.ts`, `fleet-feed.ts`, `rpc.ts`), `opencode-plugins/rtk.ts`, 1 test fixture |
| `.tsx` | 4 | 371 | Not run by Node | React / React Native client screens (`plugins/ade-fleet-roster/`, `plugins/ade-questions/`) |
| `.d.mts` | 3 | 128 | Not run by Node | Hand-written types for `.mjs` modules in `plugins/ade-fleet-roster/` (`feed-core.d.mts`, `roster-model.d.mts`, `sanitize.d.mts`) |
| *(extensionless)* | 2 | 87 | Not selected by `lang_js.py` | `bin/ade-cloud-client` (15 lines), `bin/ade-trail-check` (72 lines) |
| **Total** | **113** | **31,371** | **90 checked** | |

**By ownership and area (108 source files, excluding 3 `.d.mts` and 2 extensionless scripts):**
- **Shipped own code:** 68 files, **18,228 lines** (58.5% of LOC)
- **Tests, fixtures, experiments:** 36 files, **12,101 lines** (38.8% of LOC)
- **Vendored / Claude workflow scripts:** 4 files, **827 lines** (2.7% of LOC)
- **Largest shipped subsystems:**
  - `lib/ade-coord/` — 20 files, 9,642 lines (8 shipped + 12 tests; imports `@nats-io/*`, `zod`, `node:sqlite`)
  - `lib/ade-cloud/` — 6 files, 5,234 lines (4 shipped + 2 tests; **zero third-party runtime deps**, Node built-ins only)
  - `plugins/ade-questions/` — 18 files, 3,452 lines (imports `@getpaseo/plugin`, `react`, `react-native`, `node:sqlite`)
  - `plugins/ade-claim/` — 5 files, 2,799 lines
  - `plugins/ade-fleet-roster/` — 9 source files + 3 `.d.mts`, 1,786 lines (imports `@getpaseo/plugin`, `@getpaseo/client`, `react`, `react-native`)
  - `plugins/{ade-codex-plan,ade-yolo,ade-window-name,ade-coord,ade-retired-guard}/` — 22 files, 3,731 lines
  - `opencode-plugins/` (4 files, 1,141 lines), `pi-extensions/` (9 files, 819 lines), `lib/ade-sign/` (3 files, 628 lines, **zero third-party deps**), `bin/*.mjs` (2 files, 424 lines).
- **Existing typing adoption today:**
  - **0 files** use `// @ts-check`.
  - **11 JS files** contain JSDoc type tags (`@param`/`@returns`/`@typedef`/`@type`), all in `plugins/` (`ade-claim`, `ade-retired-guard`, `ade-questions`, `ade-window-name`, `ade-fleet-roster`).
  - **6 `tsconfig.json` files** exist, all under `plugins/`. Every single one sets `"strict": true` and `"noEmit": true`, and every one that sets `"allowJs": true` (`ade-questions`, `ade-retired-guard`, `ade-yolo`) **explicitly disables `checkJs` (`"checkJs": false`)**. `plugins/ade-fleet-roster/tsconfig.json` sets `"allowJs": false` and pairs `.mjs` modules with `.d.mts` declaration files, but hardcodes 9 `paths` entries and `typeRoots` pointing outside the repo (`../../../paseo/node_modules/...`).
  - **Host-provided / external package imports (across the repo):** `@getpaseo/plugin` (17), `@nats-io/jetstream` (9), `@nats-io/transport-node` (6), `@nats-io/obj` (6), `@nats-io/nats-core` (5), `zod` (4), `@earendil-works/pi-ai` (3), `react` (3), `react-native` (3), `@temporalio/{testing,worker,workflow}` (3), `@getpaseo/client` (1), `@opencode-ai/plugin` (1).
  - **Still-open latent hazard from `#1175`:** `.map(JSON.parse)` remains unchanged at `lib/ade-coord/test/plugin-loader-smoke.mjs:55`, `lib/ade-coord/test/plugin-loader-smoke.mjs:64`, and `lib/ade-coord/test/protocol.test.js:184`.

### 1.3 Swift Breakdown (2026-12-18)

All Swift code lives in a single macOS AppKit executable target (`macos/gui-hog/`, **6 files, 2,157 lines**), built directly via `swiftc` in `bin/ade-gui-build` (no `Package.swift`, no Xcode project, no external Swift packages):

| File | Lines | Concurrency-relevant constructs (2026-12-18) |
|---|---:|---|
| `macos/gui-hog/main.swift` | 51 | Top-level `var ai = 0` mutated by `func nextArg()` (`:9-10`) before app run loop |
| `macos/gui-hog/Model.swift` | 603 | Pure value-type structs (`Row`, `LoadSource`, `Hold`, `Snapshot`, `FrozenEntry`, `ExceptionItem`, `ExceptionsList`) and pure formatting/parsing helpers |
| `macos/gui-hog/Actions.swift` | 174 | `final class Runner` now has mutable `demoUserExceptions` guarded by `NSLock` (`:21-26`); `gui()` mutates captured `var outData` inside `DispatchQueue.global().async` (`:43-53`); `liveProc`/`performQuit` use `NSRunningApplication` on main thread |
| `macos/gui-hog/UI.swift` | 932 | `FlippedStackView`, `GuardedWindow`, `Dialog` (`NSApplicationDelegate`, `NSWindowDelegate`), `ExceptionsController` (`:666`); `freezeQueue` serial `DispatchQueue` (`:49`, `:524`); 2 `Timer.scheduledTimer` callbacks (`:153`, `:497`); 10 `DispatchQueue.global().async` closures; 4 `beginSheetModal` completion handlers (`:553`, `:596`, `:657`, `:846`) |
| `macos/gui-hog/StatusItem.swift` | 116 | `StatusApp` (`NSApplicationDelegate`, `NSMenuDelegate`); 1 `Timer.scheduledTimer` callback (`:32`); 3 `DispatchQueue.global().async` closures (`:44`, `:53`, `:101`) |
| `macos/gui-hog/SelfTest.swift` | 281 | In-process logic tests run via `ade-gui-build --self-test` |

`bin/ade-gui-build` currently compiles with:
```python
TARGET_OS = "macosx15"
SWIFTC_ARGS = ["-O", "-swift-version", "5", "-framework", "AppKit", "-framework", "CoreGraphics"]
```
and `bin/ade-gui-build --check` runs `swiftc -typecheck -swift-version 5 -framework AppKit -framework CoreGraphics -target <arch>-apple-macosx15 macos/gui-hog/*.swift`.

---

## 2. External Toolchain Landscape (Verified December 2026)

### 2.1 TypeScript 7 (`tsc` / Native Go Port) & `checkJs` / JSDoc

- **TypeScript 7.0 GA & 7.1 RC status:** Microsoft released TypeScript 7.0 GA on July 8, 2026 as the native Go port shipped directly under the `typescript` npm package (`tsc` executable; the earlier `@typescript/native-preview` package and `tsgo` binary name were the preview channel, and the `microsoft/typescript-go` staging repo was archived on September 1, 2026). TypeScript 7.1 RC shipped on December 4, 2026 with a new multi-entrypoint programmatic API (`typescript/sync`, `typescript/async`, `typescript/fs`, experimental `wasip1` Wasm) and `contentMappers` (requiring `--runExternalCode`).
- **Performance:** Full builds run **8x–12x faster** than TypeScript 6.0 (up to 16.7x with `--checkers 8`) with 6–26% lower memory; on ADE's scale (`#1175` measurements with `tsc` 7.0.2), full checks finish in **< 0.5 s**. Performance is therefore *not* the bottleneck for ADE.
- **Defaults & breaking changes that matter for ADE:** TypeScript 7.0 enforces 6.0's strict defaults and removed options: `strict: true` by default, `types: []` by default (meaning `@types/node` is *not* picked up implicitly — it must be explicitly listed in `compilerOptions.types`), `moduleResolution: "node"`/`"node10"` and `baseUrl` are hard errors, and passing file paths on the CLI when a `tsconfig.json` exists in `cwd` is rejected unless `--ignoreConfig` is passed.
- **JSDoc & `checkJs` semantics (and why noise is high on plain JS):**
  - Per the TypeScript handbook, in `.js` files class properties are inferred only from assignments inside the constructor/body (not static factories like `Broker.create()`), object literals are open-ended (`[x: string]: any`), `null`/`undefined`/`[]` initializers widen to `any`/`any[]`, and unannotated function parameters are optional.
  - Crucially, **`function f({ a, b = 1 } = {})`** in a `.js` file causes `tsc` (verified across TS 5.9, 6.0, 7.0, and 7.1-dev in `#1175`) to drop properties without defaults from the inferred parameter type, producing `TS2353` at callers and `TS2339` inside the body. This single idiom plus static-factory properties accounted for **74% of non-noise findings** (193 of 258) in `#1175`.
  - TypeScript 7.0 also tightened JS/JSDoc rules to align with `.ts`: `@enum` is no longer specially recognized, Closure function syntax (`function(string): void`) is removed, `@class` no longer marks a function as a constructor, standalone `?` and postfix `!` are gone, and `@typedef {T} Name` must place the name inside the tag. Any future JSDoc added to ADE should strictly use TS-7-compatible JSDoc syntax.
- **Extensionless Node scripts (`microsoft/typescript-go#4609` / `#4628`):** Passing an extensionless shebang script (`bin/ade-trail-check`, `bin/ade-cloud-client`) to `tsc` 7.0.2 triggers a Go panic (`ScriptKind must be specified when parsing source file`). Fixed in `#4628` (merged August 10, 2026, Post-7.0 milestone, included in 7.1) to match TS 5/6 by returning error `TS6231` ("Could not resolve the path ... with the extensions ..."). **No version of `tsc` can type-check an extensionless script** via CLI/tsconfig without a `.mjs` module backing a thin shim.

### 2.2 Oxlint Type-Aware Linting (`tsgolint` and `tsrs`)

- **Capabilities (late 2026):** Oxlint reached stable type-aware linting in July 2026 (`oxlint-tsgolint`, backed by Go/TypeScript 7.0) and added **`tsrs`** in November 2026 (a Rust port based on TypeScript 7.1, up to 5x faster than `tsgolint` and 70% lower memory). It implements **60 of 62** `typescript-eslint` type-aware rules (e.g., `typescript/no-floating-promises`, `typescript/no-unsafe-assignment`), and `--type-aware --type-check` can emit full TypeScript diagnostics alongside lint diagnostics in a single pass.
- **Critical constraints for ADE:**
  1. **Requires resolved dependencies & `tsconfig.json`:** Per Oxc's documentation, type-aware linting requires installed `node_modules` (and built `.d.ts` files in monorepos) plus valid TypeScript 7-compatible `tsconfig.json` files. It does *not* eliminate ADE's missing-types problem (`@types/node`, `@nats-io/*`, `@getpaseo/plugin`, `react`, etc.).
  2. **Respects `ignorePatterns`:** Oxlint's `--type-check` checks only files Oxlint lints; Oxc itself notes that whole-project checking still requires `tsc --noEmit`.
  3. **Explicitly incompatible with `bin/ade-lint`'s security boundary:** `lib/ade_lint/lang_js.py:152-153` explicitly refuses any config with `options.typeAware` or `options.typeCheck` enabled (`"it turns on type-aware linting, which starts a program found through the repo's packages"`). Re-enabling it inside `ade-lint` would violate the "never execute code or resolve executables from an untrusted target repo" invariant documented in `docs/lint-gate.md`.

### 2.3 Biome v2 (`Biotype`, v2.0 → v2.6)

- **Capabilities:** Biome v2 (released June 2025; v2.5–v2.6 in 2026) introduced a built-in Rust multi-file module graph and type inference engine (`types` and `project` rule domains) that powers type-informed lint rules like `noFloatingPromises` **without installing TypeScript**.
- **Why Biome v2 is not the answer for ADE:**
  1. **Not a type checker:** Biome implements *targeted type inference for lint rules* (e.g., ~75% recall vs `typescript-eslint` on `noFloatingPromises` at v2 launch), not full TypeScript/JSDoc assignability checking (`TS2322`/`TS2339`/`TS2345`).
  2. **Project scanner overhead & `node_modules` dependency:** Enabling `project` / `types` rules turns on a full workspace + `node_modules` scanner, which still lacks type definitions in a repo with no installed `node_modules`.
  3. **Tooling duplication:** ADE has already standardized on `oxlint` for JS/TS correctness linting in `bin/ade-lint`, `.oxlintrc.json`, and `.github/actions/ade-lint/action.yml`. Adding Biome solely for partial type-informed lint rules adds a second JS toolchain without delivering real static type checking.

### 2.4 Swift 6 Language Mode & Approachable Concurrency (Swift 6.2–6.4)

- **Toolchain status:** Swift 6.0 (September 2024) made complete compile-time data-race safety checking the default under `-swift-version 6`. Swift 6.2 (2025) introduced **Approachable Concurrency**, notably **SE-0466** (`-default-isolation MainActor`), which flips the default isolation of unannotated declarations in a module from `nonisolated` to `@MainActor` so GUI apps and scripts no longer hit hundreds of false-positive diagnostics on single-threaded code. Swift 6.4 shipped in September 2026.
- **Compiler invocation modes (verified from Swift 6 Migration Guide):**
  - `swiftc -parse FILE`: Syntax-only, single-file, requires no SDK or other files. This is what `lib/ade_lint/lang_swift.py` uses because it works without a build or macOS SDK.
  - `swiftc -typecheck -swift-version 5 -strict-concurrency=complete ...`: Runs full type checking and data-race safety analysis as **warnings** (reveals all sites without stopping at early errors).
  - `swiftc -typecheck -swift-version 6 [-default-isolation MainActor] ...`: Enforces full data-race safety as **hard errors**.
- **macOS vs. Linux constraint:** `macos/gui-hog/*.swift` imports `AppKit` and `CoreGraphics` (`bin/ade-gui-build:30`) and uses `NSApplicationDelegate`, `NSWindow`, `NSAlert`, `NSStatusItem`, and `NSRunningApplication`. Although a Swift toolchain can exist on Linux, **Apple's AppKit/CoreGraphics SDKs are macOS-only** — Linux `swiftc` cannot type-check `macos/gui-hog/`. Therefore, Swift type checking cannot be part of ADE's Ubuntu CI gate without provisioning a macOS runner (which ADE intentionally avoids on routine PRs).

---

## 3. Concrete ADE Fit, Gaps, and New Codebase Findings

### 3.1 `bin/ade-lint` Architectural Fit Analysis

`bin/ade-lint` (`docs/lint-gate.md`) is designed around five strict invariants:
1. **Correctness-only, never style or full type-checking** ("It is not a style, formatting or type check", `docs/lint-gate.md:6-7`).
2. **Untrusted-repo safety:** Runs zero code from the target repo, installs zero target-repo packages, vets configs strictly, and refuses code-executing configs (`oxlint.config.ts`, `jsPlugins`, `options.typeAware`, `options.typeCheck`).
3. **Zero-setup portability across any git repo** via the reusable workflow `.github/workflows/ade-lint.yml`.
4. **Fail-closed semantics** (exit 0 clean, 1 findings, 2 error/refused config, 3 missing required tool).
5. **Ubuntu CI first** (Swift is explicitly local-first and best-effort via `--skip swift` when `swiftc` is absent).

Static type checking fails invariants 1, 2, 3, and (for Swift) 5 simultaneously:

| Requirement of Static Type Checking | Conflict with `bin/ade-lint` |
|---|---|
| Needs resolved `node_modules` + `@types/*` (`@types/node`, `@nats-io/*`, `@getpaseo/plugin`, `react`, `zod`) | Installing target-repo npm packages violates untrusted-repo safety and zero-setup portability; running without them produces 500+ noise errors (`TS2591`, `TS2307`). |
| Needs `tsconfig.json` path/project resolution (`plugins/ade-fleet-roster/tsconfig.json` points to `../../../paseo/...`) | Cross-repo relative `paths`/`typeRoots` escape the repository boundary and break on standalone checkouts; TS 7.1 `contentMappers` even execute external code (`--runExternalCode`). |
| Oxlint `--type-aware` / `--type-check` | Already explicitly banned in `lib/ade_lint/lang_js.py:152-153` because it launches a backend resolved via repo packages and requires `tsconfig.json` + installed deps. |
| `swiftc -typecheck` on `macos/gui-hog/` | Requires macOS + AppKit/CoreGraphics SDK + multi-file module flags (`-framework AppKit -target ...`), whereas `lang_swift.py` checks arbitrary Swift files individually with `swiftc -parse`. |

**Conclusion:** Any static type-checking check in ADE MUST live **outside** `bin/ade-lint` — either as a repo-local CI job / script for JS/TS (if adopted later) or inside `bin/ade-gui-build --check` for Swift.

### 3.2 Deep Dive: JS/TS Signal, Noise, and Repo-Specific Gaps

1. **Noise profile from `#1175` still governs plain JS:**
   - Unannotated JS with `--strict false` + `@types/node` produced 339 findings on 52 files (304 non-module findings + 35 missing third-party modules). With the codebase now at 108 source files, raw findings would scale proportionally unless constrained by JSDoc or file scope.
   - Sampled triage in `#1175` (32 findings read in context): **0 real bugs, 1 latent hazard (`.map(JSON.parse)` × 3), 31 harmless**. Note that `#1175` honestly quantified statistical uncertainty: 0/32 gives a ~9% 95% upper bound on defect rate, not zero probability.
2. **Existing plugin `tsconfig.json` fragmentation:**
   - Four plugins (`ade-claim`, `ade-retired-guard`, `ade-window-name`, `ade-yolo`) have `package.json` `"typecheck": "tsc --noEmit -p tsconfig.json"`, and two more (`ade-fleet-roster`, `ade-questions`) have `tsconfig.json`.
   - None of these 6 `tsconfig.json` files is currently invoked in `.github/workflows/test.yml`, and `plugins/ade-fleet-roster/tsconfig.json` cannot succeed in CI because its `paths`/`typeRoots` reference `../../../paseo/node_modules/...`.
   - Crucially, `plugins/ade-fleet-roster/` already discovered a clean zero-build-step pattern for typed `.mjs` + `.tsx` interop: keep runtime logic in plain `.mjs` (zero transpile step, runnable directly under `node --test`) and pair it with small hand-authored `.d.mts` files (`feed-core.d.mts`, `roster-model.d.mts`, `sanitize.d.mts`) for `.ts`/`.tsx` consumers.
3. **Zero-dependency Node libraries are the highest-value typing candidate:**
   - `lib/ade-cloud/` (5,234 lines: NATS WebSocket client, NKeys/JWT crypto) and `lib/ade-sign/` (628 lines: RFC 8785 integer-only JCS canonicalization, Ed25519 signing) have **zero third-party runtime dependencies** (`package.json` has no `dependencies`). Only `@types/node` is needed to type-check them — no `@nats-io/*`, no `@getpaseo/plugin`, no `react`.
   - By contrast, `lib/ade-coord/` (9,642 lines) imports 4 `@nats-io/*` packages + `zod`, and `plugins/` import `@getpaseo/*` + `react` + `react-native`.
4. **Extensionless scripts (`bin/ade-trail-check`, `bin/ade-cloud-client`):**
   - Neither `bin/ade-lint --lang js` nor `tsc` (any version, including TS 7.1) checks them. Keeping them as thin shims over `.mjs` modules (as `bin/ade-cloud-client` already mostly does — it is only 15 lines importing `lib/ade-cloud/client-cli.js`!) is the cleanest pattern if coverage is ever desired.

### 3.3 Deep Dive: Swift 6 Concurrency Audit (Updated for Post-`#1355` Codebase)

When `#1175` measured `macos/gui-hog/*.swift` on 2026-12-01 (1,355 lines), it found 0 real data races and estimated ~26 mechanical sites under `-swift-version 6 -default-isolation MainActor`. Re-auditing the live 2026-12-18 code (2,157 lines after `#1355`) reveals **two important updates**:

1. **`Runner` in `Actions.swift` is no longer stateless (`Actions.swift:21-26`).**
   - `#1175` assumed `Runner` held only `let cfg: Config` and could simply be marked `Sendable`.
   - `#1355` added `private let demoLock = NSLock()` and `private var demoUserExceptions: [ExceptionItem]`. Under Swift 6, a `final class` with mutable stored properties cannot synthesize `Sendable` automatically. Because `bin/ade-gui-build` already targets `macosx15` (`TARGET_OS = "macosx15"`), this can be solved cleanly with `Synchronization.Mutex<[ExceptionItem]>` (available macOS 15+, checked `Sendable`) or `@unchecked Sendable` (keeping `NSLock`).
2. **Concrete Swift 6 concurrency violation introduced in `Actions.swift:43-53`:**
   ```swift
   var outData = Data()
   let readDone = DispatchSemaphore(value: 0)
   DispatchQueue.global().async {
       outData = pipe.fileHandleForReading.readDataToEndOfFile()
       readDone.signal()
   }
   let deadline = Date().addingTimeInterval(timeout)
   while p.isRunning && Date() < deadline { Thread.sleep(forTimeInterval: 0.05) }
   if p.isRunning { p.terminate(); return (-2, "") }
   guard readDone.wait(timeout: .now() + 2) == .success else { return (-2, "") }
   return (p.terminationStatus, String(decoding: outData, as: UTF8.self))
   ```
   - In Swift 6 mode, mutating a captured local `var outData` inside a `@Sendable` closure (`DispatchQueue.global().async`) is a **compile-time error** ("Mutation of captured var `outData` in concurrently-executing code").
   - Functionally, the normal path is ordered by `readDone.signal()` / `readDone.wait()`, so it is not a crash today; on the timeout branch (`p.isRunning`), `gui()` returns `(-2, "")` without waiting on `readDone`, leaving the background closure writing to the boxed `outData` after return. Wrapping `outData` in a small `Mutex<Data>` (or locked box) fixes both the Swift 6 error and the ownership model cleanly.
3. **Expanded UI concurrency surface in `UI.swift` (now 932 lines):**
   - Beyond the original `Dialog` and `StatusApp`, `#1355` added `ExceptionsController: NSObject` (`UI.swift:666`), `freezeQueue` (`DispatchQueue(label: "ade.gui-hog.freeze")` at `:49`), and expanded `beginSheetModal` callbacks from 1 to **4** (`UI.swift:553`, `:596`, `:657`, `:846`), plus **14 `DispatchQueue.global().async`** call sites across `UI.swift`, `StatusItem.swift`, and `Actions.swift`, and **3 `Timer.scheduledTimer`** callbacks (`UI.swift:153`, `:497`, `StatusItem.swift:32`).
   - With `-default-isolation MainActor` (SE-0466, Swift 6.2+), `Dialog`, `StatusApp`, `ExceptionsController`, and `nextArg()` are automatically `@MainActor`-isolated, leaving only the `Runner` isolation (`nonisolated` + `Sendable`/`Mutex`), the `Actions.swift:43-53` `outData` box, the 3 `Timer.scheduledTimer` closures (`MainActor.assumeIsolated`), and the 4 `beginSheetModal` handlers.
   - Without `-default-isolation MainActor` (if any ADE Mac still runs Swift 6.0/6.1), explicit `@MainActor` annotations on `Dialog`, `StatusApp`, `ExceptionsController`, `nextArg()`, and `liveProc`/`performQuit` are required instead — still bounded and localized to 4 files.

---

## 4. Comparison of Tools & Rollout Options

### 4.1 Tool Comparison Matrix

| Tool / Approach | What It Checks | Needs `node_modules` / SDK? | Fits `bin/ade-lint`? | Runtime Cost | ADE Fit (2026-12-18) |
|---|---|---|---|---|---|
| **`oxlint` + `node --check`** *(current)* | Syntax + correctness lint rules | No (self-contained) | **Yes (already shipped)** | < 1 s | **Keep as primary JS/TS gate.** |
| **`tsc --allowJs --checkJs --noEmit`** (TS 7) | Full JS/TS static type checking + JSDoc | Yes (`@types/node` + external pkgs) | **No** (needs deps & repo configs) | < 0.5 s (TS 7 Go) | **Too noisy repo-wide**; viable only on narrow opted-in subsets later. |
| **JSDoc `@param`/`@typedef` + `.d.mts`** | Editor hints + agent-readable contracts + future `checkJs` prep | No runtime cost | N/A (source docs) | 0 | **Good opportunistic investment** on shipped APIs (`lib/ade-*`, `*-lib.mjs`). |
| **`oxlint --type-aware` (`tsgolint` / `tsrs`)** | 60/62 typed lint rules + optional `--type-check` | Yes (`tsconfig.json` + installed deps) | **No** (explicitly refused in `lang_js.py:152`) | Fast (Rust/Go) | **Not now** — same missing-types blocker as `tsc`; revisit only if ADE adopts a root `package.json` + `tsconfig`. |
| **Biome v2 (`types`/`project` domains)** | Partial type-informed lint rules (~75% recall on floating promises) | Partial (scans `node_modules` if present) | **No** (duplicates Oxlint) | Fast (Rust) | **Skip** — not a full typechecker and overlaps with Oxlint. |
| **`swiftc -parse` + `swiftlint`** *(current)* | Syntax + 16 correctness rules | Swift toolchain only (no SDK) | **Yes (already shipped)** | < 2 s | **Keep as `ade-lint` Swift gate.** |
| **`swiftc -typecheck -swift-version 6`** | Full Swift type checking + strict data-race safety | Yes (macOS AppKit/CoreGraphics SDK) | **No** (macOS-only; belongs in `ade-gui-build`) | ~1–3 s local | **Worth one small slice in `bin/ade-gui-build`** when `gui-hog` is next edited. |

### 4.2 Concrete Rollout Options (Updated from `#1175`)

| Option | Scope & Implementation | Estimated Effort | Regression Risk | Recommendation |
|---|---|---|---|---|
| **A. Status quo for JS/TS (no type gate)** | Rely on `bin/ade-lint --lang js` (`oxlint` + `node --check`) and existing `node --test` / pytest suites. Clean up the 3 `.map(JSON.parse)` test sites opportunistically. | None (or 1-line cleanup × 3) | None | **Adopt now for JS/TS.** |
| **B-lite. Targeted `tsc --noEmit` on zero-dep Node libs** | Standalone (non-`ade-lint`) report-only CI check installing `typescript` + `@types/node` in `$RUNNER_TEMP` (same pattern as `.github/actions/ade-lint` for `oxlint`, zero root `package.json` required), targeting only `lib/ade-cloud/*.js` and `lib/ade-sign/*.js` (no tests, `--checkJs --strict false` or `@ts-check` opt-in). | Small (1 workflow step + JSDoc cleanup on ~6 files) | None at runtime (`--noEmit`) | **Deferred pilot candidate** if `lib/ade-cloud/` or `lib/ade-sign/` hits a type-shaped bug or keeps growing rapidly. |
| **B. Broad `checkJs` merge-base delta on shipped JS/TS** | Report-only `tsc --noEmit` over `lib/ade-coord/*.js` + `plugins/*/server/*-lib.mjs` (no tests). Requires resolving `@types/node`, `@nats-io/*`, `@getpaseo/plugin`, `zod` (either via a root dev `package.json` + lockfile or ad-hoc CI install) and fixing `plugins/ade-fleet-roster/tsconfig.json`'s external `../../../paseo/` paths. | Medium (dependency/lockfile policy + CI job + noise triage) | None at runtime (`--noEmit`) | **Not yet.** Revisit only if a type-shaped defect escapes `oxlint` + behaviour tests in `lib/ade-coord/` or `plugins/`. |
| **C. Opportunistic JSDoc & `.d.mts` contracts** | Add TS-7-compatible JSDoc `@param`/`@typedef` on option-object parameters (`= {}` defaults) and factory classes (`CoordDaemon`, `Broker`/`FaultProxy`, `lib/ade-cloud/`, `plugins/*/server/*-lib.mjs`), or `.d.mts` twins where `.ts`/`.tsx` imports `.mjs` (matching `plugins/ade-fleet-roster/`), only when touching those files. | Incremental (comments / `.d.mts` only) | None | **Adopt opportunistically.** Improves agent readability and eliminates the #1 `checkJs` noise source ahead of any future Option B/B-lite. |
| **D. Swift 6 language mode in `bin/ade-gui-build`** | Switch `SWIFTC_ARGS` in `bin/ade-gui-build` from `-swift-version 5` to `-swift-version 6` (with `-default-isolation MainActor` if Swift 6.2+ is guaranteed on all ADE Macs, else explicit `@MainActor` on `Dialog`, `StatusApp`, `ExceptionsController`, `nextArg`). Fix `Actions.swift:43-53` `outData` concurrent capture and `Runner` `Sendable`/`Mutex` conformance, plus `MainActor.assumeIsolated` in the 3 timer and 4 sheet callbacks. Stays local macOS-only via `bin/ade-gui-build --check` and `--self-test`. | Small (1 bounded slice across 4 Swift files + `bin/ade-gui-build`) | Low-to-moderate (actor-isolation edits affect runtime thread assertions; verify with `ade-gui-build --self-test`, `tests/test_gui_hog_3b.py`, and manual dialog + menu-bar smoke test) | **Recommended as one small, non-urgent slice** the next time `macos/gui-hog/` is touched. |
| **D'. Swift 5 + `-strict-concurrency=complete` warnings** | Add `-strict-concurrency=complete` while staying on `-swift-version 5`. | Trivial (1 flag) | None | **Use only as a temporary diagnostic step while executing Option D**, never as a permanent flag in fail-open `ade-gui-build`. |
| **E. Strict `tsc --strict` across repo JS** | Fix 1,300+ implicit-`any` and control-flow findings across 108 files. | High (multi-PR churn across coordination & plugin code) | Moderate (control-flow rewrites in coordination/crypto code) | **Reject.** Same cost/benefit verdict as `#1148` Option A for Python. |

---

## 5. Decision Triggers, Open Questions, and Unverified Items

### Triggers That Would Change This Recommendation

Re-evaluate **Option B-lite / Option B** (JS/TS type gate) if any of the following occur:
1. A runtime bug caused by property typo, wrong argument shape, or `null`/`undefined` mismatch escapes `oxlint` and `node --test` in `lib/ade-cloud/`, `lib/ade-sign/`, `lib/ade-coord/`, or `plugins/`.
2. The repo introduces a root `package.json` + lockfile for another reason (lowering the incremental cost of pinning `typescript` + `@types/node` to near zero).
3. `.ts`/`.tsx` client plugins expand further and need CI validation of their existing `tsconfig.json` files (which first requires decoupling `plugins/ade-fleet-roster/tsconfig.json` from `../../../paseo/`).

### Open Questions for Lead Decision (Before Implementing B-lite or D)

1. **Root `package.json` policy (Option B / B-lite only):** If ADE ever adds a JS/TS type check in CI, should it stay zero-root-manifest (ephemeral `npm install` in `$RUNNER_TEMP`, matching `.github/actions/ade-lint/action.yml` for `oxlint`) or commit a dev-only root `package.json` + lockfile?
2. **Minimum Swift toolchain floor on ADE Macs (Option D only):** Can every Mac running `ade update` be assumed to have Swift 6.2+ (Xcode 26 / CLT 26, required for SE-0466 `-default-isolation MainActor`), or should Option D avoid `-default-isolation` and use explicit `@MainActor` annotations so Swift 6.0/6.1 Macs keep building cleanly?
3. **Plugin `tsconfig.json` hygiene:** Should the 4 plugin `"typecheck"` scripts (`ade-claim`, `ade-retired-guard`, `ade-window-name`, `ade-yolo`) and `ade-fleet-roster/tsconfig.json` remain developer-local helpers, or should `ade-fleet-roster`'s `../../../paseo/` path assumptions be documented/decoupled?

### Not Verified in This Environment (Linux Cloud Worktree)

- This research ran on a Linux VM without `tsc`, `oxlint`, `swiftc`, or the macOS AppKit SDK installed; therefore:
  - Live `tsc` diagnostic counts on the expanded 108-file JS/TS codebase (2026-12-18) were **not** re-run; empirical error distributions cite the 2026-12-01 `#1175` measurements (`tsc` 7.0.2 on 52 files) explicitly.
  - Live `swiftc -typecheck -swift-version 6` diagnostic counts on the expanded 2,157-line `macos/gui-hog/` (post-`#1355`) were **not** compiled; the new concurrency sites in `Actions.swift` (`:21-26`, `:43-53`) and `UI.swift` (`:49`, `:553`, `:596`, `:657`, `:666`, `:846`) were identified by static source inspection against Swift 6 strict concurrency rules and SE-0466.

---

## 6. Verified References

### Repository Evidence
- Issue `#1175` (2026-12-01 empirical measurements for JS/TS and Swift) and sibling Issue `#1148` (Python typing evaluation)
- [`bin/ade-lint`](../bin/ade-lint), [`lib/ade_lint/lang_js.py`](../lib/ade_lint/lang_js.py), [`lib/ade_lint/lang_swift.py`](../lib/ade_lint/lang_swift.py)
- [`docs/lint-gate.md`](lint-gate.md), [`.oxlintrc.json`](../.oxlintrc.json), [`config/lint/oxlint-default.json`](../config/lint/oxlint-default.json), [`config/lint/swiftlint-default.yml`](../config/lint/swiftlint-default.yml)
- [`.github/actions/ade-lint/action.yml`](../.github/actions/ade-lint/action.yml), [`.github/workflows/ade-lint.yml`](../.github/workflows/ade-lint.yml), [`.github/workflows/test.yml`](../.github/workflows/test.yml)
- [`bin/ade-gui-build`](../bin/ade-gui-build), `macos/gui-hog/{Actions,Model,SelfTest,StatusItem,UI,main}.swift`
- `plugins/*/tsconfig.json`, `plugins/ade-fleet-roster/{client,shared}/*.d.mts`, `{lib,plugins,opencode-plugins,experiments}/**/package.json`

### External Primary Sources (Verified 2026-12-18)
1. Microsoft TypeScript Blog — *Announcing TypeScript 7.0* (July 8, 2026): https://devblogs.microsoft.com/typescript/announcing-typescript-7-0/
2. Microsoft TypeScript Blog — *Announcing TypeScript 7.1 RC* (December 4, 2026): https://devblogs.microsoft.com/typescript/announcing-typescript-7-1-rc/
3. TypeScript Documentation — *Type Checking JavaScript Files* (updated December 9, 2026): https://www.typescriptlang.org/docs/handbook/type-checking-javascript-files.html
4. `microsoft/typescript-go#4609` — *Extensionless root file panics the compiler: "ScriptKind must be specified when parsing source file"* (closed by `#4628`, August 10, 2026): https://github.com/microsoft/typescript-go/issues/4609
5. Oxc Documentation — *Oxlint Type-Aware Linting*: https://oxc.rs/docs/guide/usage/linter/type-aware.html
6. Oxc Blog — *Faster type-aware linting with `tsrs`* (November 16, 2026): https://oxc.rs/blog/2026-11-17-faster-type-aware-linting-with-tsrs
7. Biome Blog — *Biome v2—codename: Biotype* (June 17, 2025): https://biomejs.dev/blog/biome-v2/
8. Swift.org Documentation — *Migrating to Swift 6: Enable data-race safety checking*: https://www.swift.org/migration/documentation/swift-6-concurrency-migration-guide/enabledataracesafety/
9. Swift Evolution Proposal SE-0466 — *Control default actor isolation inference* (Implemented in Swift 6.2): https://github.com/swiftlang/swift-evolution/blob/main/proposals/0466-control-default-actor-isolation.md
