# Claude accounts without cswap: per-account profiles (2026-12-05)

**Status:** the MIT profile is configured on bigmac and can serve Opus, Sonnet, and Haiku 5.5.
The helper (`bin/ade-claude-account`, `config/claude-accounts.toml`) is read-only except for `prepare`.
The live `~/.paseo/config.json` and the one-time sign-in are the operator's (AGENTS.md order 11).
**Ruling (operator, 2026-12-05):** "we should make use of the different accounts via djbclark-ade routing, not via cswap. cswap
is only there as it may be useful for account data it provides. If this is actually not true ... we can just remove it."
`com.djbclark.cswap-auto` was stopped and launchd-disabled the same day; site-public-djbclark `25681aa` keeps the role from
reloading it (`site_agents_cswap_enabled: false`).

## A. Two accounts today

Slot 2 `djbclark@gmail.com` Max 20x ($200, the live default login) and slot 3 `djbclark@mit.edu` Pro ($20). aiuse reports both under
one `pool_id` (`anthropic:subscription`), split by the row's `account`. A plain `claude` launch (Paseo's default provider) always
runs as the default login, so routing may only count the default login's headroom as launchable (PR 1313 does that in
`route_agent`).

## B. Does anything still need cswap? (evidence, 2026-12-05)

| Consumer | What it takes from cswap | Evidence | Without cswap |
|---|---|---|---|
| aiuse | `cswap list --json` is the **only** multi-account Claude source; cswap polls `api.anthropic.com/api/oauth/usage` with the credentials it keeps per slot in the Keychain (service `claude-swap`) | `~/src/aiuse/src/aiuse/collectors/cswap.py`, `usage_sources.py:32` (claude order: cswap, codexbar, caut, ...), `docs/cswap-reliability.md` (a direct OAuth collector was rejected as "duplicates cswap credential machinery"), `report.py:504` ("multi-account Claude is cswap-only") | the **Pro account disappears**: the fallbacks (CodexBar, caut, tokscale) read the active login only |
| CodexBar | `cswap --list --json` on every Claude refresh (claude-swap integration) | steipete/CodexBar `docs/claude.md`; its alternatives are `tokenAccounts` (OAuth tokens) or a per-account Claude config dir | Pro card disappears unless a token account / config dir is added |
| Paseo `usage ls` / Usage screen | nothing: it reads the daemon's login only | `paseo usage ls --json` shows the Max account only | unchanged; a **profile provider** adds the Pro account (section D) |
| PR 1313 `route_agent` | `~/.claude-swap-backup/sequence.json` as a cross-check of the live login | `active_claude_account()` in the PR diff: an absent file is `None` (the live login wins); a **stale** file that names another account makes the answer unknown (fail closed) | delete the file with cswap, or drop the cross-check |
| `~/ops/site-public-djbclark/bin/claude-statusline` | `cswap list --json` for the 5h/7d/Fable segments | `command -v cswap && ... \|\| :` (fails soft) | statusline loses those segments for the active account |
| djbclark-ade | install component `cswap` (`config/ade.toml:811`, "Hard dependency"), `docs/install-catalog.md:555`, `vendor/README.md:39`, deny rules `Bash(cswap switch *)` / `Bash(cswap use *)` in `agents/claude/settings.json.tmpl:845`, retired hook `cswap_quota_context.sh` | rg of this repo | install/doc cleanup only |
| site-public-djbclark | `justfile` (install-cswap, status), `brew/fragments/ai-quota-tools.yml`, role `site_agents` (plist template, defaults, tasks, README), `shell/*` comments | rg of the repo | cleanup only |

**Verdict: cswap cannot be removed cleanly yet.** The only loss that matters is *seeing* the Pro account in aiuse and CodexBar,
because cswap is the one thing that holds and polls its credentials. Paseo does not depend on it. Nothing needs cswap to
*launch* work: per-account launching is Claude Code's own `CLAUDE_CONFIG_DIR` (section C).

### Path to removal (do not run until the operator decides)

1. **Do the profile first** (section D); `ade-claude-account status` reads `ready`.
2. **Give aiuse a non-cswap source for the profile account** (another repo, so the operator's yes first): a collector that reads
   each configured profile dir and calls the usage endpoint with that dir's own credentials. The Paseo plugin
   `kostilal/claude-accounts` does exactly this and refreshes an expired login by running `claude -p /usage` in that dir (no model
   call), so aiuse never handles refresh tokens itself. Alternative with no aiuse code: add the Pro login to CodexBar as a token
   account / config dir. Until one of them reports `djbclark@mit.edu`, keep cswap as **data only** (daemon off, CLI installed).
3. Then, in this order: `aiuse` `[collectors] cswap enabled=false` (or `--no-cswap`) and confirm both accounts still appear in
   `aiuse --available --json`; turn off CodexBar's claude-swap integration; `uv tool uninstall claude-swap`; delete the Keychain
   items of service `claude-swap` and `~/.claude-swap-backup/` (they hold the slot-3 OAuth credentials: `security
   delete-generic-password -s claude-swap -a <account>` per item; list them with `security find-generic-password -s claude-swap`
   first); remove the repo references in the table above; remove `~/Library/LaunchAgents/com.djbclark.cswap-auto.plist` and the
   `launchctl disable` override. No step needs a daemon restart.

## C. Launching on a chosen account without cswap and without the machine-wide login

Claude Code keeps credentials **per `CLAUDE_CONFIG_DIR`**. Official docs (https://code.claude.com/docs/en/authentication, "Credential
management" and "Log in with multiple accounts"): with `CLAUDE_CONFIG_DIR` set, Claude Code "keeps the `.credentials.json` file under
that directory instead ... and keys the macOS Keychain entry to that directory too, so a session with a different
`CLAUDE_CONFIG_DIR` reads a different entry", and "Each directory has its own settings, session history, and claude.ai login". On
macOS the item is `Claude Code-credentials-<first 8 hex of sha256 of the NFC-normalised, unresolved CLAUDE_CONFIG_DIR string>`
(cswap's `session.keychain_service_name`, read from the Claude Code binary; the helper implements the same formula and checks it
against the sha256 digest in its tests). So a worker started with `CLAUDE_CONFIG_DIR=~/.claude-accounts/pro` runs as the Pro
account while `~/.claude`, `~/.claude.json` and every other session stay on the Max login.

Paseo exposes this as a **profile provider** (https://paseo.sh/docs/custom-providers.md: `agents.providers.<id>` with `extends`,
`label`, `env`; the same mechanism as the existing `claude-mcp-chrome-devtools` entry):

```json
{ "agents": { "providers": { "claude-mit": {
    "extends": "claude", "label": "Claude (MIT)",
    "env": { "CLAUDE_CONFIG_DIR": "/Users/djbclark/.claude-accounts/pro" } } } } }
```

`bin/ade-claude-account provider pro` prints exactly this (absolute path: Claude hashes the raw string). `route_agent` then needs
one more `[[service]]` whose `agent = "claude-mit"` and whose reading is the aiuse rows with `account = djbclark@mit.edu`; the
launcher already passes `--provider <agent>` (`Choice.dispatch`). That routing change depends on PR 1313's account-keyed row split
(`other_accounts`), so it is a **follow-up after 1313 merges** and is not in this change.

Hazards (all from upstream, checked 2026-12-05):

* A provider that sets no `CLAUDE_CONFIG_DIR` **inherits the daemon's**; if the daemon was ever started from a shell or session
  with it set, the default `claude` provider silently runs on that account (getpaseo/paseo#8709, closed as an environment issue).
  Keep the daemon started from a clean shell; `ade-claude-account status` cannot see the daemon's env.
* `claude setup-token` tokens cannot read usage; a signed-in config dir can.
* Two stores for one OAuth grant (a copy of cswap's slot-3 token in the profile) risks refresh-token rotation invalidating the
  other. The profile therefore gets its **own** sign-in, never a copied token.

## D. Paseo usage for the second account

getpaseo/paseo#3589 ("Usage panel is empty when a Claude or Codex provider sets its own config dir") is **closed**: PR #11149
(commit `3680a4a18`, in v0.18.2 and v0.19.0; this host runs 0.19.1) discovers configured custom-provider accounts, and Paseo reads
the hashed Keychain item for a non-default dir. So once `claude-mit` is defined and signed in, `paseo usage ls --json` and the
Usage screen should list the Pro account, with strict source scoping; confirm that with the live check below. No upstream issue is
needed (nothing missing); if the live check shows the Pro account absent, file it as a bug against #11149.

**A bare profile has NO hooks, deny rules or global instructions.** Each `CLAUDE_CONFIG_DIR` has its own settings, and this machine has no
managed-settings file, so the secret-read deny list, the PreToolUse/Stop/UserPromptSubmit gates, the `permissions.deny` rules, the
sandbox/env blocks and `~/.claude/CLAUDE.md` live only in `~/.claude`. A profile therefore **links** `settings.json` and `CLAUDE.md`
(required) and `agents`, `skills`, `commands`, `rules` (advisory) from `~/.claude` (the layout cswap's own session profiles use);
`ade-claude-account status` reports `ready` only when both required links resolve (realpath) to the `~/.claude` files, and a routing
service for `claude-mit` must refuse a profile whose `status` is not `ready`. Deliberately NOT shared: user-scope MCP servers
(they live in `~/.claude.json`, which is per login) and history/transcripts. The profile dir and its parent must be mode 0700 and
real directories owned by you (Claude creates transcripts at 755 inside it); `status` checks that too (`dir_private`).

## E. One-time operator steps (nothing here is done by agents)

0. `bin/ade-claude-account prepare pro`: creates `~/.claude-accounts/pro` mode 0700 and links the shared files into it. It writes only
   inside the profile dir, never `~/.claude`, and never replaces a real file (it prints `LEFT ...` instead). Run it BEFORE the sign-in.
1. `bin/ade-claude-account login pro` prints `env CLAUDE_CONFIG_DIR=/Users/djbclark/.claude-accounts/pro claude auth login`. Run it
   in a terminal and finish the browser OAuth as **djbclark@mit.edu**. This is the only interactive step.
2. Add the `claude-mit` provider JSON (`bin/ade-claude-account provider pro`) under `agents.providers` in `~/.paseo/config.json`,
   then `paseo reload` (not a daemon restart).
3. Add the provider id to `YOLO_BY_PROVIDER` in `plugins/ade-yolo/server/yolo-lib.mjs` and `YOLO_MODE_BY_PROVIDER` in
   `bin/paseo_yolo.py`, using mode `bypassPermissions` like `claude`, and merge the change. Without it Paseo refuses an ordinary create with
   `ade-yolo: <id>: no source-backed/catalog-marked unattended mode or supported control` (2026-12-07: `claude-mit`, PR #1374). The plugin runs from
   its registered source (`paseo plugin ls` shows the directory; today the master checkout, although `plugins/ade-yolo/README.md` still describes a
   pinned-worktree install): update that source, run `paseo plugin disable ade-yolo` then `paseo plugin enable ade-yolo`, and confirm a new
   launch succeeds. Exempt, attach-only and legacy-resume paths skip this check.
4. `bin/ade-claude-account status` must print `pro: ready`; then `paseo provider ls --json` lists `claude-mit`, and
   `paseo usage ls --json` should show the Pro account.

## F. The helper

`bin/ade-claude-account` (module `bin/ade_claude_account.py`, config `config/claude-accounts.toml`): `status [ID] [--json]` (exit 0
all ready, 1 not ready, 2 bad config), `provider ID`, `login ID`, and `prepare ID` (the only writer: profile dir, plus its parent only when that is missing; exit 3 and nothing written on a REFUSED path). `status` is read-only: it reads `<dir>/.claude.json`
(`oauthAccount.emailAddress` only), the Paseo provider's `env.CLAUDE_CONFIG_DIR`, checks that the provider is registered in both `ade-yolo` tables (`YOLO_BY_PROVIDER` in `plugins/ade-yolo/server/yolo-lib.mjs` and `YOLO_MODE_BY_PROVIDER` in `bin/paseo_yolo.py`), and asks the Keychain whether the hashed item
exists (attribute lookup, never `-w`, so no decryption and no prompt). It never writes `~/.paseo/config.json`, never signs in and
never prints a credential. Tests: `tests/test_ade_claude_account.py`.

## Routing

The router uses `claude-mit` only with a ready profile and fresh aiuse quota for the account in
`config/claude-accounts.toml`. The MIT subscription has its own 20% reserve floor and capacity.
Its quota and reservations are separate from the default Claude subscription.

`bin/route_agent.py plan --kinds code --account-pool claude-mit` restricts the plan to MIT.
`--account-pool claude` selects the default account and waives its keeper low-bid cap.
Separate-role restrictions, quota floors, freshness, model eligibility, and frontier
reservation requirements still apply.

On 2026-12-10, authenticated MIT launches served Opus, Sonnet, and Haiku 5.5. Claude Code rejected
Mythos 5.2 and reported exhausted usage credits for Fable 5.2 by both full model ID and alias.
The MIT route has frontier disabled pending a successful authenticated probe.
