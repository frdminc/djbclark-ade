# A. Ordinary-agent permissions and readback

A1. **2026-11-12 operator decision:** ordinary agent openings, children, trusted
internal reviewers and successors run YOLO. Preserve explicit operator
restrictions; external-security-critical work uses the restricted review
boundary. The November 6 slim plan's blanket restricted-review wording does not
overrule this later decision. No automatic trust classifier or retired route is
introduced. Self-compact/handoff entry points are a separate unit; they consume
`plan_unattended_config` and `verify_unattended_snapshot` from `bin/paseo_yolo.py`.

A2. Evidence is two steps: a native catalog/control provides concrete IDs/options,
then a fresh native inspect proves exact agent identity, provider, live
unarchived status, current mode, and mode membership (or the effective option).
A create/set-mode receipt alone is not proof. Missing fields and mode drift fail
verification. Uppercase CLI inspect may omit option readback; Cursor then remains
unverified through that interface, even when its create hook requested auto_accept.

| A3. Native provider | Source-backed selection, also requiring native evidence | Remaining limit |
|---|---|---|
| Claude | `bypassPermissions` in exact catalog | Installed runtime/readback still required |
| Codex | `full-access` in exact catalog | Same |
| Antigravity | `full-access` in exact catalog | Same; availability/entitlement gates unchanged |
| Native Copilot | `allow-all` in exact catalog | No router row added; retired CLI remains retired |
| Cursor | Advertised ACP toggle `auto_accept`, native option readback | CLI inspect lacking options cannot verify/repair it |
| grok | Advertised ACP toggle `auto_accept` (un-retired 2026-12-08, @xai-official/grok; same fail-closed toggle check as Cursor) | CLI inspect lacking options cannot verify/repair it |
| Pi | No invented mode: source returns an empty mode list | `bin/paseo_yolo.py` still reports it unverified (no readback); the `ade-yolo` plugin (2026-11-12 ruling: Pi never raises permission requests, assuming no UI-prompting Pi extension is installed) admits a ready, modeless Pi catalog explicitly, no other provider |
| Hermes / other dynamic providers | Native unique `isUnattended` marker if actually available | Otherwise explicit unavailable; no invented ID or label reconstruction |
| omp / OpenCode / retired client IDs | Refused by ordinary planner | No route reactivation |

A4. **Auto Accept provider defaults (operator, 2026-12-20).** The `ade-yolo` create hook writes
`providerOptions.auto_accept: true`, so the agent runs unattended. The new-agent form in the Paseo
GUI shows a draft built before the hook runs, though. That draft reads the provider's `listControls`,
which carry only the provider defaults from the host's `~/.paseo/config.json`, plus the user's
remembered toggles and a cached control list (about 5 minutes). So a Cursor + Auto draft showed Auto
Accept off, or hid it, while the agent it created auto-accepted.
- Verified on mac, 2026-12-20, Paseo 0.21.1 fork 13: the CLI and GUI creates had no permission
  card and saved `auto_accept: true`.
- The fix is a provider default on every host except dann. Set `auto_accept: true` in
  `agents.providers.<id>.options` for the providers with an Auto Accept toggle, `cursor` and
  `grok`, merged into any existing options record:

  ```json
  { "agents": { "providers": { "cursor": { "options": { "auto_accept": true } } } } }
  ```

- Apply it with an atomic edit that keeps a backup, then run `paseo daemon reload --json`.
  `agents.providers` is a reloadable path, so no restart is needed. A draft opened before the
  reload, or a remembered toggle, can still show the old value until the cache refreshes.
- With the default in place, the draft shows Auto Accept on, and the launch is unattended even
  without the hook. The hook stays as the per-agent record and the readback stamp.
- **Restricted creates.** Paseo merges the default under the agent's own options when the session
  starts, after the hook, so on its own it would also auto-accept the creates `ade-yolo` leaves
  restricted (`ade-yolo.skip`, `ade.work-scope: external-security-critical|operator-restrictive`,
  modes `plan`, `read-only`, `dontAsk`). The create hook therefore writes an explicit
  `providerOptions.auto_accept: false` on such a create for a toggle provider (Cursor, grok,
  enrolled Hermes profiles) unless the request set the key itself; the agent's own value wins over
  the default. A caller can also pass `auto_accept: false` explicitly. An exempt agent created before
  this guard and saved without the key takes the default when it is resumed.
- **Not set for Hermes or OpenCode.** Plain `hermes` has no Auto Accept toggle: its unattended
  route is the `full-access` mode, and it reads `auto_accept` only as an expiring legacy fallback,
  so a default there would just bypass restrictions. OpenCode is retired. The operator's `/steps`
  pick ("Cursor+Hermes+OpenCode") named both; they were dropped on 2026-12-20 after the adversary
  review of PR 1789, which leaves every live toggle provider covered. grok already had the default
  on every host, so the pick did not need to name it.
- Applied 2026-12-20 on vps-hub, mac and bigmac (the mac lead did the two Macs); each host now
  sets the default for `cursor` and `grok` only. On mac, the draft for Cursor + Auto showed Auto
  Accept on after the reload.

# B. Commands and effects

B1. `bin/ade-agent-mode check FULL_ID [--home PATH] [--json]` reads native inspect
and provider availability. Exit 0 is verified or explicit restrictive exemption,
1 is drift/unverified live mode, 2 is unavailable/invalid. A prefix that native
Paseo resolves to a different full ID is refused. No files, modes, prompts,
archives, reloads or daemon settings are written.

B2. `bin/ade-agent-mode repair FULL_ID [--dry-run|--yes] [--home PATH] [--json]`
plans by default; `--dry-run` is explicit plan-only spelling. A needed repair is
planned only for an already-live idle unarchived agent with a source-backed
catalogued mode. **`--yes` currently refuses a needed mutation (exit 2):** native
`setAgentMode` first ensures an interactive session, and an agent can close
between any idle check and that call. Native source exposes no atomic live-only
precondition, so this command never dispatches that potentially reopening call.
A second inspect would narrow the race, not fix it. Already-verified agents are
no-ops; explicit restrictive modes remain exempt. `--home` selects the same
native daemon for all reads. No remote host inference or hidden retry is made.

B3. Unstamped legacy agents are allowed on resume/open with a warning naming agent id,
provider and saved mode, even with drift or missing evidence; no mode is changed and no catalog is
required. Stamped agents still refuse drift or missing evidence. Identity and retired-provider checks
remain. Closed/running drift repair is refused; applying idle drift repair remains
blocked on an atomic native live-only mutation. The open hook cannot patch mode
configuration, so a refused agent needs an explicitly created verified successor
or a future native atomic config/open facility. This unit does not automatically
restart anything or claim continuous live monitoring. A resume preflight checks
saved values only; `check` after opening establishes current evidence. Mode
changes after a check can still drift; repeat native readback at the next
consequential boundary.

B4. The direct-Claude `review-pr` / `review-launch` restricted boundary is kept
for external-security-critical review. Since 2026-11-12 (W2) `review-pr` also
has a trusted internal runtime: for a PR the operator's login and user id (`djbclark`, not the repository owner) authored and whose head the operator pushed (`head_pusher_check`),
`--runtime auto` (the default) launches `review-launch --mode trusted`
(`--permission-mode bypassPermissions`, Bash added, no read-boundary claim); any
other author, and `--runtime restricted`, keep `--mode review`. The trusted
launch proves its own init event (tools, `bypassPermissions`, cwd, no MCP) and
nothing more; it is not a Paseo-created agent, so the native create/readback
evidence above does not apply to it, and an ordinary Paseo review path for
trusted work remains separate, unbuilt work. See
[docs/review-boundary.md](review-boundary.md).

B5. The installed plugin applies to UI/CLI/MCP creates and resume/refresh/import
opens. The dialogue launchers and `bin/ade-worker-run` pass
source-backed native modes, then verify inspect before accepting the launch;
unverified new agents receive a native stop request and a refused result.
The first pointer may already have reached that new runtime; this is not a
pre-send transaction. Unknown/dynamic modes through these legacy CLI paths
refuse rather than fall back to a prompting provider default. Cursor's native
SDK create hook remains distinct from these CLI-only paths. No new call sites
should adopt the transitional shim.

# C. Source evidence and validation

C1. Upstream snapshot [4df5307e](https://github.com/getpaseo/paseo/tree/4df5307eaab6b22d06fe54a45c68211b3413f45c), inspected 2026-11-12:
[native mode manifests](https://github.com/getpaseo/paseo/blob/4df5307eaab6b22d06fe54a45c68211b3413f45c/packages/protocol/src/provider-manifest.ts),
[Antigravity catalog](https://github.com/getpaseo/paseo/blob/4df5307eaab6b22d06fe54a45c68211b3413f45c/plugins/antigravity-provider/server/internal/catalog.ts),
[ACP auto_accept](https://github.com/getpaseo/paseo/blob/4df5307eaab6b22d06fe54a45c68211b3413f45c/packages/server/src/server/agent/providers/acp-agent.ts),
[Pi mode limitation](https://github.com/getpaseo/paseo/blob/4df5307eaab6b22d06fe54a45c68211b3413f45c/packages/server/src/server/agent/providers/pi/agent.ts),
[hook payloads/failure behavior](https://github.com/getpaseo/paseo/blob/4df5307eaab6b22d06fe54a45c68211b3413f45c/packages/server/src/server/plugins/lifecycle/index.ts),
[SDK provider snapshot/controls and agent refresh](https://github.com/getpaseo/paseo/blob/4df5307eaab6b22d06fe54a45c68211b3413f45c/packages/client/src/index.ts),
[CLI provider labels](https://github.com/getpaseo/paseo/blob/4df5307eaab6b22d06fe54a45c68211b3413f45c/packages/cli/src/commands/provider/ls.ts),
[mode mutation and interactive-open behavior](https://github.com/getpaseo/paseo/blob/4df5307eaab6b22d06fe54a45c68211b3413f45c/packages/server/src/server/agent/agent-manager.ts).
The upstream protocol's `AgentMode` wire schema omits `isUnattended`; source-known
IDs plus actual catalog membership cover those modes without inventing a flag.
This source snapshot is evidence, not a runtime version pin.

C2. Mock tests cover catalog identity/availability, missing/duplicate IDs,
advertised controls and absent readback, explicit restriction, resume drift,
exact effective readback, default no-mutation planning, native repair capability refusal, fail-stop launch
readback and no restart/send repair paths. This cloud environment has no Paseo
executable or daemon; no live permission switches, plugin installations, provider
accounts or runtime acceptance are claimed. After operator-authorized install,
verify current UI/CLI/MCP children and resumed agents on each available provider,
including negative drift and unsupported-field diagnostics. Unsupported cases
remain open until authoritative native evidence is available.

C3. **Cursor ACP auth on headless Linux (`vps-hub`, snapshot 2026-12-20, `cursor-agent` `2026.12.15-99da7c2`):**
On Linux without `secret-tool`, `cursor-agent` stores credentials in
`~/.config/cursor/auth.json` (mode `0600`). Two upstream CLI defects interact
when running Paseo's `["cursor-agent", "acp"]` provider on a headless host:
1. `agent status` (`src/commands/status.ts`) reports `✓ Logged in` whenever
   `accessToken` and `refreshToken` exist, even if `auth.json` was persisted by
   an earlier API-key exchange (carrying an `apiKey` field). When `cursor-agent
   acp` starts without `--api-key` or `CURSOR_API_KEY`, `runAcp` calls
   `auth-status.ts` in `LOGIN` mode; seeing `apiKey` alongside an unexpired
   `accessToken` triggers `clearAuthentication()`, overwriting `auth.json` with
   `{"signedOut": true}` and failing `session/new` with `Authentication
   required` (while `authenticate {methodId: "cursor_login"}` fails trying to
   open a browser).
2. `runAcp` (`src/commands/acp.ts`) checks only `t.apiKey ?? env.CURSOR_API_KEY`
   and `authToken`; it does not invoke `src/api-key-file.ts`, so
   `--api-key-file` and `CURSOR_API_KEY_FILE` are ignored in ACP mode.
The clean secret-free fix on headless Linux is a real browser OAuth login via
`NO_OPEN_BROWSER=1 agent login` (completed in a browser on another machine),
which writes `{accessToken, refreshToken}` (and optional `dpopKey`) without an
`apiKey` field to `~/.config/cursor/auth.json`; `cursor-agent acp` then
authenticates directly on startup with no changes to `~/.paseo/config.json` and
no API key in argv or env.
