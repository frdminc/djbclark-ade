# Research Report: Google ARTEMIS Alongside `handqa` for Android QA

**Date:** 2026-12-18
**Issue:** [#1423](https://github.com/frdminc/djbclark-ade/issues/1423)
**Scope:** Research-only evaluation (zero code, configuration, MCP, or device mutations). Assesses Google ARTEMIS for exploratory Android testing and failure diagnosis alongside [`handqa`](https://github.com/frdminc/handqa), [docs/handqa.md](handqa.md), and [docs/qa-harness.md](qa-harness.md). Attached physical phones, the production fleet, and global MCP/IDE configuration remain strictly out of scope.

**Verified primary sources inspected (read-only, 2026-12-18):**
- [`google/artemis`](https://github.com/google/artemis) at `main` commit [`351ca842`](https://github.com/google/artemis/commit/351ca8422f7b5b54e80a9c1ce03a222e02415b6b) (committed `2026-09-29T00:29:02Z`; Apache-2.0; Python 3.12+; 19.1k stars, 77 open issues, 126 open PRs as of `2026-12-18`)
- [`frdminc/handqa`](https://github.com/frdminc/handqa) at `main` commit [`ea6900c4`](https://github.com/frdminc/handqa/commit/ea6900c4e15401830d0559bfac6b761bc09ee640) (committed `2026-12-13T15:48:52Z`)
- ADE docs: [docs/handqa.md](handqa.md), [docs/qa-harness.md](qa-harness.md), [docs/repo-preflight.md](repo-preflight.md), [docs/mcp-on-demand.md](mcp-on-demand.md), [docs/code-review.md](code-review.md), [AGENTS.md](../AGENTS.md)
- External reporting cross-checked against upstream source: [CheckOps review (`2026-09-15`)](https://checkops.com/blog/google-artemis-android-ai-testing), [Minitap attribution post (`2026-09-11`)](https://www.minitap.ai/blog/i-expected-better-from-google)

---

## I. Executive Summary & Recommendation

**Verdict:** Keep **`handqa`** as the sole real-Android-device and guided human-in-the-loop (HITL) QA harness. **Do not** connect Google ARTEMIS to physical developer phones (such as the Titan 2 Elite or Dann's device), **do not** run `artemis mcp --install` against global IDE/TUI configurations, and **do not** relax `handqa`'s six-tool or consent-gate boundaries to absorb autonomous agent control.

ARTEMIS and `handqa` solve fundamentally different problems:

- **`handqa`** is a **deterministic, zero-LLM, local-only real-device HITL harness** built to verify human hardware-keyboard input, IME behavior, and real-phone UI flows with explicit consent (`StartGate`), screen takeover guards (`ScreenGate`), build-keyed pass ledgers, and hardware-synced MP4 evidence.
- **Google ARTEMIS** is a **stochastic, cloud-VLM-driven autonomous Android agent** with dual execution profiles (`flash` reactive loop; `pro` LangGraph Planner/Operator/Checker loop), multimodal grounding (Accessibility Helper + UIAutomator2 + OCR + Gemini Embodied Reasoning spatial models), a SQLite trace engine (`data_engine.db`), an HTTP SDK (`artemis-client`), a web console, and a 5-tool MCP server.

**Recommended three-part posture:**

1. **Optional emulator-only companion (CLI / `artemis-client`, no global MCP):** If an Android repo needs natural-language exploratory bug-bashing or bug reproduction, run ARTEMIS strictly against an **explicitly selected disposable AVD** (`emulator-*` verified via `ro.kernel.qemu=1`) via a repo-local `qa/` recipe ([docs/qa-harness.md](qa-harness.md)), with `video_analyzer` cloud upload and search grounding disabled, secrets injected via `sudo-secretspec`, and synthetic test data only.
2. **Read-only diagnostic artifact export (no `handqa` changes):** Where an emulator run is used, export sanitized ARTEMIS trace bundles (`steps.json`, annotated tap overlays, `task_plan.md`, redacted Logcat slices) into repo-local `qa/` output directories alongside existing QA reports.
3. **Borrow three zero-LLM patterns clean-room into `handqa` / `qa/` (future follow-up, operator-approved for `frdminc/handqa` per `AGENTS.md` Order 11):**
   - Enumerated, regex-validated read-only ADB probes (`PROBES` / `build_probe_argv` from `artemis/agents/checker/checker.py`).
   - Trial-windowed local Logcat capture (`since_time`/`until_time` scoped to trial timestamps, with local secret/token redaction).
   - Annotated action-overlay screenshots on selector-failure debugging.

**Upstream maturity caveat (as of 2026-12-18):** `google/artemis` has had **no commits to `main` since `2026-09-29`** (`351ca842`, ~11 weeks idle) while accumulating 77 open issues and 126 open PRs. Its default spatial grounding (`object_detector`) is hardcoded to a preview Google model (`gemini-robotics-er-2-preview`), and the repo underwent a public attribution dispute with Minitap (`mobile-use`, Apache-2.0) in September 2026 that was resolved by separating `third_party/mobile_use/` with Apache-2.0 metadata. Treat upstream as an experimental dependency rather than core ADE infrastructure.

---

## II. Side-by-Side Comparison: Google ARTEMIS vs. `handqa`

| Dimension | Google ARTEMIS (`google/artemis@351ca842`) | `handqa` (`frdminc/handqa@ea6900c4`) | ADE Fit / Gap |
|---|---|---|---|
| **Primary role** | Autonomous natural-language UI navigation, exploratory testing, bug reproduction | Real-device guided HITL QA (physical keyboards, IMEs, human gestures, deterministic suites) | Complementary in theory; incompatible on the same physical phone |
| **Device targeting** | Accepts `device_serial` / `ADB_DEVICE_SERIAL` / `ARTEMIS_DEVICE_ID`; **omitting serial auto-selects first idle ready device** via `DevicePool._pick_device` (no emulator-only filter) | **Mandatory `ADB_TARGET`** (`require_serial()`); refuses to start if unset or ambiguous; aligns with `ade-repo-preflight --adb-target` | **High hazard:** ARTEMIS auto-select can grab an attached real phone or Tailscale ADB endpoint |
| **On-device footprint** | Default `ARTEMIS_HELPER_AUTO_INSTALL=true` installs `com.artemis.helper` APK, enables Accessibility Service, opens loopback `:18888`, kills lingering `uiautomator2`, sets `svc power stayon usb`, runs `wm dismiss-keyguard` and `CLOSE_SYSTEM_DIALOGS` | FIRERPA 10.12 as `shell` user over mTLS (`lamda.pem`, no root, no control APK) + optional `dev.hitlbar.overlay` APK (`QAOVERLAY` UID-verified logcat); restores display/timeout/stay-awake/heads-up on exit | **Direct conflict on real phones:** Accessibility Helper vs. FIRERPA `UiAutomation`; `CLOSE_SYSTEM_DIALOGS` violates `handqa` Rule 4 |
| **Concurrency locks** | `DeviceExecutionLock` (ARTEMIS-only lock/queue metadata) | Kernel lock `~/.local/state/plektra-qa/locks/<ro.serialno>.lock` shared across USB/LAN/Tailscale | Locks do not interoperate; concurrent runs would collide |
| **Input & IME boundary** | Autonomous tap/swipe/type via UIAutomator `send_text`, ADBKeyboard broadcast, or `adb shell input text` (`input_ime.py`) | Never types for the human (`execute_ui_action` has no `set_text`, Rule 2); never alters IME or force-stops keyboard (Rule 3) | ARTEMIS cannot test real physical-keyboard/IME input and violates `handqa` Rule 2 if used on HITL targets |
| **Assertions & scoring** | LLM-judged `CheckVerdict` (`verify`/`assert` -> `passed`/`failed`/`inconclusive`) in Pro mode only; `verdicts_allow_release` fails open on `inconclusive` and **never blocks release on `assert` failure** (`assert_failure_policy` defaults to `"continue"`) | Deterministic YAML `expect`, `expect_ci_first`, `verify_mode: text\|clipboard\|confirm`, WPM timing, test-bench `fault: typo` separation, exit code `1` on failure | ARTEMIS scoring is probabilistic and prone to false passes; cannot replace deterministic assertions |
| **Replay capability** | **No deterministic device replay.** `replay_steps` and web console replay only inspect recorded traces/videos; re-running (`batch` / SDK) re-runs the full LLM loop | Deterministic YAML suite re-execution + durable build-keyed pass ledger (`~/.local/state/plektra-qa/ledger/<suite>.json`) + `Redo` / `◀ Prev` state rollback | ARTEMIS "replay" is inspection-only, not repeatable regression execution |
| **Artifacts produced** | SQLite WAL `traces/data_engine.db` (`sessions`, `steps`, `traces`, `failed_outputs`, `history_chunks`, `video_recordings`), `traces/<id>/` (`status.json`, `steps.json`, `stdout.log`, `stderr.log`, `notes/task_plan.md`, `notifications.jsonl`, `recording.mp4`, before/after screenshots, tap-overlay PNGs); on-demand Logcat in Pro trace spans | Recorded MP4 (`scrcpy --no-control` + host TTS audio + `getevent` key/touch HUD + synchronized terminal panel + `"Terminal log"` subtitle track + chapters), `.chapters.txt`, trial table/JSON, persistent pass ledger | ARTEMIS has richer step-trace SQLite/overlay introspection; `handqa` has far stronger hardware-input + audio-visual evidence |
| **Step latency** | `flash`: ~3–5 s/step (unbounded turns by default); `pro`: ~15–40 s/step | Local ADB/FIRERPA milliseconds; paced by human typing | ARTEMIS Pro is unsuitable for large CI regression suites |
| **Model & network deps** | Requires cloud LLM/VLM keys (`GEMINI_API_KEY`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, etc.) or local Ollama/vLLM; default `object_detector` requires `gemini-robotics-er-2-preview`; optional `OCR_API_KEY` / `VISION_API_KEY` (Google Cloud Vision) | **Zero LLM calls, zero external network egress**; offline TTS (`Kokoro-82M` / `say` / `espeak-ng`) | Major cost, latency, and data-egress delta |
| **MCP & rules footprint** | 5-tool stdio MCP (`mobile_run_task`, `mobile_manage_task`, `mobile_get_device_state`, `mobile_inspect_trace`, `mobile_diagnose`); `artemis mcp --install` mutates global IDE configs + global `rules.md` | 6-tool stdio MCP (`handqa-mcp` via `just qa-mcp`); rules live exclusively in `handqa` README §8 via `skill-everywhere` symlink | Global `artemis mcp --install` conflicts with [docs/mcp-on-demand.md](mcp-on-demand.md) and `AGENTS.md` Order 11 |

---

## III. Deep Technical Analysis (Primary-Source Findings)

### A. Device Targeting, Auto-Selection, and On-Device Mutations

1. **Auto-selection hazard (`artemis/runtime/device_pool.py`):**
   - `DevicePool._build_statuses` computes `is_emulator = serial.startswith("emulator-") or "127.0.0.1" in serial or "localhost" in serial`.
   - However, `DevicePool._pick_device` **ignores `is_emulator`**. When `preferred_serial` is `None`, it picks the first idle `state == "device"` entry returned by `adb devices -l` (or falls back to `ready_devs[0]` to queue). On a developer Mac where a Titan 2 Elite or Tailscale ADB phone is connected alongside or instead of an emulator, omitting `device_serial` in an MCP tool call or CLI run will silently target the physical phone.
   - Even if an emulator filter relied solely on `DeviceStatus.is_emulator`, `127.0.0.1` / `localhost` is **not** a safe emulator indicator in ADE: `handqa` README §3 explicitly supports `adb forward` over `127.0.0.1` to physical devices. A safe emulator-only check must require `serial.startswith("emulator-")` **and** `adb -s <serial> shell getprop ro.kernel.qemu` returning `1`.
   - Furthermore, `DevicePool._explicit_serial_error` intentionally **fails open** when `devices` is empty/indeterminate (comment: *"Fail open on an indeterminate or empty enumeration... so downstream fails with a clear no-device error"*), whereas `ade-repo-preflight --adb-target` ([docs/repo-preflight.md](repo-preflight.md#adb-target-resolution)) fails closed immediately on zero or ambiguous targets.

2. **Persistent on-device Accessibility Helper & UiAutomation collision (`artemis/runtime/helper_manager.py`, `artemis/clients/accessibility_client.py`):**
   - Unless `ARTEMIS_HELPER_AUTO_INSTALL=false` is set, the first task on a device installs the bundled `ArtemisAccessibilityHelper.apk` (`com.artemis.helper`), enables `com.artemis.helper/.ArtemisAccessibilityService` in Android `secure` settings, forwards a dynamic host port (`adb forward tcp:0 tcp:18888`), and pushes a host-local session token via `am broadcast -a com.artemis.helper.SET_TOKEN`.
   - As `helper_manager.py` itself documents, Android unbinds all accessibility services whenever a `UiAutomation` connection runs without `FLAG_DONT_SUPPRESS_ACCESSIBILITY_SERVICES`. On re-attach, ARTEMIS actively kills `com.wetest.uia2.Main` (`uiautomator2`) processes. Running ARTEMIS against a phone managed by `handqa`/FIRERPA risks suppressing the helper, perturbing accessibility-sensitive app behavior, or contending with FIRERPA's `UiAutomation` session.

3. **Awake service and state sanitization (`artemis/runtime/awake_service.py`):**
   - Positively, `_discover_connected_device_ids()` restricts background keep-awake management to `ARTEMIS_DEVICE_ID` / `ADB_DEVICE_SERIAL` or serials currently claimed by ARTEMIS's `DeviceExecutionLock` — it does **not** sweep unrelated devices on the same ADB server.
   - However, on any device ARTEMIS claims (with default `ARTEMIS_KEEP_DEVICE_AWAKE=true`), it executes `svc power stayon usb`, `KEYCODE_WAKEUP`, `wm dismiss-keyguard`, `pkill -f screenrecord`, and `am broadcast -a android.intent.action.CLOSE_SYSTEM_DIALOGS` (`sanitize_device_state`). Dismissing system dialogs automatically contradicts `handqa` Rule 4 ("Do not click dialogs the harness has not seen before"), and killing `screenrecord` would interfere with external recording if locks were bypassed.

4. **MCP self-heal mutation (`mcp_server/tools/diagnose.py`, `mcp_server/rules.md`):**
   - `mcp_server/rules.md` instructs IDE agents to invoke `mobile_diagnose(attempt_fix=true)` on errors, which can regenerate ADB RSA keys, restart the ADB server, clear locks, or provision the Accessibility Helper APK. Restarting `adb` violates `ade-repo-preflight`'s non-disruptive ADB discipline on a shared host and can drop active `handqa` or wireless ADB sessions.

### B. Assertion, Verification, and Replay Semantics

1. **Flash vs. Pro asymmetry (`config/artemis.jsonc`, README):**
   - **`flash`** (~3–5 s/step): single reactive model loop with compressed history and `click_sequence` bursts; **no** task plan, **no** pre-execution Safety Net, **no** Checker verification, **no** ADB shell or Logcat tools, and `max_turns: 0` (unbounded by default, bounded only by context compression).
   - **`pro`** (~15–40 s/step): LangGraph multi-agent loop with Planner (`task_plan.md`), Operator (Explorer perception + XML-first/pixel-fallback pre-execution Safety Net + ADB/Logcat/video tools), and read-only Checker (`--verification-level off|final|checkpoints|strict`).
2. **Checker fail-open nuances (`artemis/agents/checker/checker.py`):**
   - Checker is well-engineered on tool safety: it has zero device-action tools and exposes exactly **8 enumerated read-only ADB probes** (`alarms`, `battery`, `foreground`, `notifications`, `setting`, `content`, `packages`, `prop`) built through `build_probe_argv` with strict regex validation (no shell concatenation, mutating subcommands structurally inexpressible).
   - However, its verdicts are still **LLM-generated** (`CheckVerdict`), and `verdicts_allow_release(report)` returns `True` when every `verify` item is `"passed"` **or `"inconclusive"`**, explicitly noting: *"Assert failures never block release."* By default `config/artemis.jsonc` also sets `checker.midway_checks: false` and `checker.assert_failure_policy: "continue"`. Without inspecting individual verdicts (or switching to `strict` + `assert_failure_policy: "halt"`), an exploratory run can report overall success despite a failed assertion or an inconclusive check.
3. **Benchmark caveats:**
   - ARTEMIS's `99%+` AndroidWorld claim is self-reported (as noted in CheckOps's 2026-09-15 review and Minitap's 2026-09-11 post, the AndroidWorld leaderboard does not independently verify submissions). Moreover, completing generic consumer-app tasks ("set driving route in Google Maps") does not measure **defect detection sensitivity** or **false-pass rate** on an engineering team's own app.
4. **"Replay" is inspection, not deterministic re-execution:**
   - `artemis/interfaces/cli/commands/trace.py`, `artemis/tools/history.py` (`replay_steps`), and the web console (`localhost:8000`) replay recorded trace steps and video for human/agent inspection. Neither the CLI (`artemis batch`) nor the SDK (`packages/artemis-client`) compiles a trace into a deterministic Espresso/UIAutomator/Maestro/YAML script. Every re-run invokes the full multimodal LLM pipeline again.

### C. Artifact Formats & Diagnostic Utility

- **ARTEMIS on-disk artifacts (`artemis/data_engine/storage.py`, `mcp_server/tools/inspect_trace.py`):**
  - Shared SQLite WAL database at `traces/data_engine.db` storing `sessions`, `steps` (timestamps, `pre_image_name`, `post_image_name`, `action_taken`, `operator_raw_thinking`, `operator_native_thinking`, `last_execution_result`, `extra_metadata`), `traces` (parent/child tool spans + JSON payloads), `failed_outputs`, `background_tasks`, `history_chunks`, and `video_recordings`.
  - Per-session directory `traces/<trace_id>/` containing `status.json`, `stdout.log`, `stderr.log`, `steps.json`, `notes/task_plan.md`, `notifications.jsonl`, `recording.mp4`/`.mkv`, screenshots, and generated `action_overlay_screenshot` PNGs (drawing red tap markers over the pre-action screenshot).
  - **Logcat handling (`artemis/tools/mobile/log_utils.py`, `artemis/agents/log_analyzer/log_analyzer.py`):** Logcat is pulled via ADB on demand (`read_logs` / `search_logs` with `since_time`/`until_time` relative to `session_start_time`) inside Pro mode and analyzed by `LogAnalyzerNode`. It is not automatically captured as a raw standalone `.log` file during Flash runs.
- **`handqa` on-disk artifacts (`frdminc/handqa` README §4–§5):**
  - Composite MP4 (`~/handqa-recordings/handqa-*.mp4` + passing-clips `*-final.mp4`) with `scrcpy --no-control` video, host TTS audio, top `getevent` key/touch overlay (~0.1 s sync), synchronized right-hand terminal log panel + toggleable `"Terminal log"` subtitle stream, and embedded chapters + `.chapters.txt`.
  - Structured trial pass/fail/WPM/accuracy table and persistent IME-build-keyed JSON ledger (`~/.local/state/plektra-qa/ledger/<suite>.json`).
- **Diagnostic comparison:** ARTEMIS's `action_overlay_screenshot` and SQLite span graph (`mobile_inspect_trace`) are genuinely useful for debugging *why an autonomous agent mis-tapped or hit an unexpected screen*, whereas `handqa`'s `getevent` HUD + key-layer attribution + build ledger are uniquely tailored to diagnosing *hardware-keyboard, IME, and human-interaction bugs*.

### D. Model Dependencies, Network Egress, and Secret Hygiene

Inspection of `.env.example`, `config/artemis.jsonc`, `artemis/llm/router.py`, `artemis/utils/ocr_api.py`, and `artemis/agents/video_analyzer/gemini_files.py` reveals **six outbound data flows** leaving the host during a default ARTEMIS run:

| Data Leaving the Host | Default Destination (in `config/artemis.jsonc`) | Trigger / Toggle | Risk on Real or Non-Synthetic Devices |
|---|---|---|---|
| **Full-resolution screen screenshots** (every step) | Configured LLM/VLM provider (`gemini-3.8-flash` default) + `object_detector` (`gemini-robotics-er-2-preview`) | Always on (unless using `local-ollama` / `vllm`, where `object_detector` flash grounding breaks per upstream comments) | Exposes notifications, status bar, auth tokens, messages, personal apps |
| **Accessibility / UIAutomator XML trees & visible text** | Configured LLM/VLM provider | Always on | Exposes full view text, package/activity names, focused inputs |
| **Raw screenshots to Cloud OCR** | `https://vision.googleapis.com/v1/images:annotate` (`ocr_api.py`) | Enabled whenever `OCR_API_KEY` or `VISION_API_KEY` is set in the environment or loaded from `.env` via `settings.get_api_key("ocr")` (`artemis/config/settings.py`) | Second external copy of every OCR'd screenshot |
| **Raw Logcat excerpts & crash traces** | `log_analyzer` & `diagnoser_expert` LLM **with `"enable_grounding": true`** | Pro mode log/failure diagnosis | Logcat frequently contains bearer tokens, PII, or internal URLs; **search grounding** can echo log error strings into external Google Search queries |
| **Recorded screen video (`.mp4` / chunks + audio)** | **Google Gemini Files API** (`gemini_files.py`) | `video_analyzer.enabled: true` (default) with Gemini API keys; cloud files persist until cleanup (`> 7200 s` TTL for abandoned files) | Uploads entire device screen recordings to cloud storage |
| **Prompts, task plans, history capsules** | Configured LLM/VLM provider (`gemini-3.8-flash` / `gemini-3.5-flash-lite`) | Always on | Carries test account descriptions and app flow details |

**Additional ADE security & policy mismatches:**
- **Model lock-in for spatial grounding:** Although `artemis/llm/router.py` supports `google`, `vertexai`, `openai`, `anthropic`, `openrouter`, `xai`, `ollama`, and `vllm`, `config/artemis.jsonc` explicitly warns that `object_detector` (used by `explorer.mode = "flash"`) **must** use `gemini-robotics-er-2-preview` (*"Non-ER models will fail spatial coordinate detection"*). Running completely offline via `local-ollama` (`llama3.2-vision`) requires switching Explorer to slower multi-turn `pro`/`ultra` modes and disabling native Gemini video analysis.
- **Secret storage:** ARTEMIS defaults to plaintext `.env` files or literal `env` blocks in IDE MCP configs. Under ADE policy ([docs/code-review.md](code-review.md) rule 3, [docs/mcp-on-demand.md](mcp-on-demand.md)), API keys must be resolved at invocation time via `sudo-secretspec run` (never committed or stored as literals in TUI config files).
- **MCP RAM & config sprawl:** `artemis mcp --install` writes eager stdio MCP server entries and global `rules.md` files into `~/.claude/rules/artemis.md`, `~/.gemini/rules/artemis.md`, `~/.codex/config.toml`, etc. This directly contradicts ADE's measured MCP-on-demand architecture ([docs/mcp-on-demand.md](mcp-on-demand.md): avoiding per-session stdio bloat), canonical `skills/` symlink distribution ([docs/skill-everywhere.md](skill-everywhere.md)), and `AGENTS.md` Order 11.

---

## IV. Evaluation of Integration Options & Boundary Impact

### Option 1 — Emulator-Only Companion (Recommended for Pilot)

Run ARTEMIS **strictly as an opt-in, repo-local CLI or `artemis-client` tool** wired under a target Android repo's `qa/` directory ([docs/qa-harness.md](qa-harness.md)), targeting only an explicitly named disposable Android emulator:

- **Hard targeting wrapper:** Resolve the target via `ade-repo-preflight --adb-target --serial "$EMU_SERIAL"` **plus** assert `[[ "$EMU_SERIAL" == emulator-* ]]` and `adb -s "$EMU_SERIAL" shell getprop ro.kernel.qemu` == `1`. Never invoke ARTEMIS without an explicit `device_serial`.
- **Privacy-hardened config overlay:** Keep a repo-local `artemis.jsonc` setting `video_analyzer.enabled = false`, `log_analyzer.enable_grounding = false`, `diagnoser_expert.enable_grounding = false`, and `ARTEMIS_KEEP_DEVICE_AWAKE = false`. Clear **every** Cloud Vision OCR credential source that `is_ocr_configured()` / `perform_ocr()` consults: strip both `OCR_API_KEY` and `VISION_API_KEY` from the process environment (`env -u OCR_API_KEY -u VISION_API_KEY`) and ensure no `.env` file loaded by `artemis/config/settings.py` supplies `OCR_API_KEY` or `VISION_API_KEY` to `settings.get_api_key("ocr")` (since `perform_ocr()` is also invoked outside Explorer tools, e.g., in `checker.py`). Inject `GEMINI_API_KEY` (or alternative provider key) strictly via `sudo-secretspec run`.
- **Synthetic-only data rule:** Only run against disposable AVDs with synthetic fixture accounts and no personal apps, Google account sign-ins, or production credentials.
- **No global MCP install:** Do not run `artemis mcp --install`. Keep ARTEMIS off global TUI configs (`~/.claude.json`, `~/.codex/config.toml`, `~/.gemini/jetski/mcp_config.json`) so idle sessions pay zero RAM and zero accidental device-control risk.
- **Boundary impact on `handqa`:** **None.** Per [docs/qa-harness.md](qa-harness.md) ("Multiple implementations and upstream boundary"), a repo may host both a real-device `handqa` harness and an emulator-only exploratory runner as long as `qa/README.md` and `qa/SETUP.md` state clearly when to use each.

### Option 2 — Importing ARTEMIS Diagnostic Artifacts into Existing QA Workflow (Recommended Companion Step)

Build a small read-only export script (repo-local `qa/` recipe) that reads `traces/data_engine.db` and `traces/<trace_id>/` after an emulator run and emits a compact, redacted bundle (`summary.json`, `task_plan.md`, `steps.json`, tap-overlay PNGs, and redacted Logcat excerpt):

- **Value:** Gives coding agents and reviewers structured step evidence and visual tap overlays without requiring the ARTEMIS web console or live MCP server to stay running.
- **Privacy gate:** Scrub token shapes (bearer headers, API keys, emails) before copying any trace or Logcat text into repo-accessible QA logs, mirroring `handqa`'s pre-share review rule.
- **Boundary impact on `handqa`:** **None.** Read-only post-processing of emulator outputs.

### Option 3 — Adapting Useful Ideas into `handqa` (Selective Clean-Room Adoption Only)

#### Safe to adopt without changing `handqa`'s tool or approval boundaries

1. **Enumerated read-only ADB probes** (modeled on `artemis/agents/checker/checker.py`'s `PROBES` + `build_probe_argv`): fixed argv templates (`dumpsys`, `settings get`, `getprop`, `pm list packages`) with regex-validated parameters and zero shell concatenation. Useful for deterministic preflight checks and post-trial verification without opening a free-form shell tool.
2. **Trial-windowed local Logcat sidecar** (modeled on `artemis/tools/mobile/log_utils.py`'s `since_time`/`until_time` relative to run start): capture a bounded, locally stored, token-scrubbed Logcat slice per failed trial alongside the existing `handqa` MP4 and ledger — never uploaded to any external LLM.
3. **Failure screenshot tap/selector overlays:** optionally annotate `inspect_ui_fast` screenshots locally with target selector bounds when a trial fails with `click target not found` or `input field not found`.

#### Changes that WOULD break `handqa`'s existing tool and approval boundaries (Do Not Adopt)

| Proposed Capability | Boundary Violated in `handqa` / ADE | Why It Must Stay Blocked |
|---|---|---|
| Autonomous text injection (`set_text` / `input text`) or autonomous multi-step agent loop in `handqa-mcp` | `handqa` README §8 Rule 2 ("Never type for the person"); six-tool contract in `handqa/mcp_server.py` | Defeats real physical-keyboard/IME testing and removes human-in-the-loop accountability on real phones |
| Skipping `StartGate` / `ScreenGate` for unattended real-phone runs | `handqa` README §8 Rules 1, 6, 7 (`handqa/start_gate.py`, `handqa/screen_gate.py`) | Real phones are operator-held devices; runs must never start or record without explicit human consent |
| Auto-installing `ArtemisAccessibilityHelper.apk` or switching IME / killing `UiAutomation` | `handqa` README §8 Rule 3; FIRERPA `UiAutomation` ownership | Alters accessibility/IME state on developer phones and can break keyboard-under-test or FIRERPA |
| Auto-dismissing system dialogs (`CLOSE_SYSTEM_DIALOGS`) or auto-restarting `adb` (`attempt_fix=true`) | `handqa` README §8 Rule 4; `ade-repo-preflight` non-mutating ADB rule | Can hide crash/ANR dialogs under test or drop active Tailscale/USB sessions |
| Omitting `ADB_TARGET` / pool auto-selection | [docs/handqa.md](handqa.md); [docs/repo-preflight.md](repo-preflight.md#adb-target-resolution); `runlock` | Risk of driving the wrong phone or colliding with an active `handqa` lock |
| Uploading real-phone screenshots, video, or Logcat to cloud VLM / Gemini Files / Cloud Vision / Search Grounding | `handqa` local-only privacy boundary & Rule 6 recording consent | Leaks real-device notifications, status bar, and private state outside the host |

---

## V. Local Proof Status & Reproducible Disposable-Emulator Protocol

### Sandbox Verification Status (2026-12-18)

No live emulator execution was performed in this remote Linux research environment because:
1. `/dev/kvm` is not present (`ls: cannot access '/dev/kvm': No such file or directory`), and no Android `emulator` binary or AVD image is installed in the sandbox (only `/opt/android-sdk/platform-tools/adb` and `sdkmanager` exist).
2. No external LLM provider credentials (`GEMINI_API_KEY`, etc.) are configured in this read-only research task, and installing packages or mutating host configs is outside the task's research-only scope.

### Reproducible Local Proof Protocol (Workstation with KVM or Apple Silicon AVD)

To gather empirical repeatability, false-pass, and egress numbers on a local workstation before wiring ARTEMIS into any repo's `qa/` directory, run the following isolated proof with **zero physical phones attached** (or with `ANDROID_SERIAL` / explicit `device_serial` pinned and verified):

1. **Create and boot a disposable AVD with synthetic fixture app:**
   - Start a clean, ephemeral emulator (for example, Pixel API 34/35 AVD with `-no-snapshot-save -wipe-data`) and capture its serial (`EMU_SERIAL=emulator-5554`).
   - Verify hard emulator invariants before running anything:
     ```bash
     test "$(adb -s "$EMU_SERIAL" shell getprop ro.kernel.qemu | tr -d '\r')" = "1"
     ```
   - Install a deterministic synthetic fixture APK (for example, `handqa`'s built-in test bench or a tiny 3-screen debug APK with two seeded defect builds: **Bug A** wrong computed total on confirmation screen; **Bug B** silent `RuntimeException` logged in Logcat without a visible crash dialog).

2. **Isolate ARTEMIS configuration and audit network egress:**
   - Clone `google/artemis` at pinned commit `351ca8422f7b5b54e80a9c1ce03a222e02415b6b` into a scratch directory; do **not** run `./start.sh` or `artemis mcp --install`.
   - Override `config/artemis.jsonc` in the scratch clone to disable `video_analyzer.enabled`, `log_analyzer.enable_grounding`, and `diagnoser_expert.enable_grounding`; set `ARTEMIS_KEEP_DEVICE_AWAKE=false`; clear all Cloud Vision OCR credential sources (`env -u OCR_API_KEY -u VISION_API_KEY`, and ensure no `.env` file loaded by `artemis/config/settings.py` provides `OCR_API_KEY` or `VISION_API_KEY` to `settings.get_api_key("ocr")`).
   - Inject `GEMINI_API_KEY` solely through `sudo-secretspec run` (never a plaintext `.env`).
   - Route ARTEMIS's HTTP client through a local logging proxy (or capture destination IPs/SNI via `tcpdump`) during one `flash` and one `pro` run to record the exact remote hosts, request counts, and payload byte totals (verifying zero traffic to `vision.googleapis.com` and zero Gemini Files uploads when disabled, and measuring baseline upload volume when enabled).

3. **Run the comparison matrix ($N = 5$ trials per cell):**
   - **Cells:** (a) ARTEMIS `--profile flash`, (b) ARTEMIS `--profile pro --verification-level final`, (c) ARTEMIS `--profile pro --verification-level strict` (`assert_failure_policy: "halt"`), and (d) baseline deterministic check (`handqa` / ADB UIAutomator script) on the same fixture flow across the clean build, **Bug A** build, and **Bug B** build.
   - **Metrics to record:**
     - **Repeatability:** pass/fail consistency across 5 runs on the clean build, plus step count variance and median/P95 wall-clock duration.
     - **Failure scoring & false-pass rate:** how often each profile catches Bug A (visual/semantic mismatch) and Bug B (Logcat-only failure), and whether `final` mode silently releases on `inconclusive` verdicts or `assert` failures.
     - **Artifact usefulness:** whether `traces/data_engine.db` + `steps.json` + `action_overlay_screenshot` + Pro Logcat summary give faster root-cause triage than `handqa`'s MP4 + `getevent` HUD + raw Logcat slice.
     - **Cost & egress:** total input/output tokens and USD per run (via `artemis/services/token_meter.py`), plus exact egress byte counts by destination host.

4. **Go / No-Go gate for emulator-only `qa/` adoption:**
   - Proceed to an opt-in repo-local `qa/` recipe **only if** (i) emulator-only serial enforcement (`emulator-*` + `ro.kernel.qemu=1`) passes negative tests with a second dummy ADB target present, (ii) `strict` mode catches both seeded bugs with `0/5` false passes, (iii) egress stays confined to the single approved LLM endpoint with zero video/OCR/grounding leaks, and (iv) per-run cost and runtime are acceptable for on-demand exploratory runs.

---

## VI. Sources & Citations

1. **Google ARTEMIS repository (`main` at `351ca8422f7b5b54e80a9c1ce03a222e02415b6b`, `2026-09-29`):**
   - Repository root & README: <https://github.com/google/artemis>
   - MCP server docs & rules: `mcp_server/README.md`, `mcp_server/rules.md`, `mcp_server/tools/task_runner.py`, `mcp_server/tools/inspect_trace.py`, `artemis/interfaces/cli/commands/mcp.py`
   - Configuration & model router: `.env.example`, `config/artemis.jsonc`, `artemis/config/settings.py`, `artemis/llm/router.py`
   - Device targeting, helper APK & awake service: `artemis/runtime/device_pool.py`, `artemis/runtime/helper_manager.py`, `artemis/clients/accessibility_client.py`, `artemis/runtime/awake_service.py`, `artemis/drivers/android/input_ime.py`
   - Verification, traces, Logcat, OCR & Gemini Files upload: `artemis/agents/checker/checker.py`, `artemis/data_engine/storage.py`, `artemis/interfaces/cli/commands/trace.py`, `artemis/interfaces/cli/commands/batch.py`, `artemis/tools/mobile/log_utils.py`, `artemis/agents/log_analyzer/log_analyzer.py`, `artemis/utils/ocr_api.py`, `artemis/agents/video_analyzer/gemini_files.py`
2. **`frdminc/handqa` (`main` at `ea6900c4e15401830d0559bfac6b761bc09ee640`, `2026-12-13`):**
   - Repository & README §1–§9: <https://github.com/frdminc/handqa>
   - MCP server & config: `handqa/mcp_server.py`, `handqa/config.py`
3. **ADE documentation (`djbclark-ade`, checked `2026-12-18`):**
   - [docs/handqa.md](handqa.md), [docs/qa-harness.md](qa-harness.md), [docs/repo-preflight.md](repo-preflight.md), [docs/mcp-on-demand.md](mcp-on-demand.md), [docs/code-review.md](code-review.md), [AGENTS.md](../AGENTS.md)
4. **Independent reviews & provenance reporting:**
   - CheckOps (`2026-09-15`): [Google Artemis Review: AI Agent for Android Testing](https://checkops.com/blog/google-artemis-android-ai-testing)
   - Minitap (`2026-09-11`): [I expected better from Google](https://www.minitap.ai/blog/i-expected-better-from-google)
