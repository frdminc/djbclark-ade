# S9 cloud agents ↔ Paseo: updated plan & architecture

Snapshot **2026-12-10** (initial paper slice 2026-11-10; **unpaused by operator
ruling on 2026-12-06** after a Gemini 4 Carbon frontier architecture/security
consult and a 4-item `/steps` decision walk; live `vps-hub` cutover on
`cloud-nats.fiefd.com` and bounded Phase-1 vendor probes completed 2026-12-10).

Authority for product intent remains [`docs/setup-plan.md`](setup-plan.md)
**§ S9** ("Cloud agents talk to Paseo agents, and Paseo agents run them") plus
implementation contract **§8** ("S9 signing prerequisite"), amended by the
2026-12-06 and 2026-12-10 operator decisions below.

**Status:** **Phases 0–3 code/infra shipped and `wss://cloud-nats.fiefd.com:443`
live on `vps-hub` (`site-djbclark` `597cd66`, Let's Encrypt TLS 1.3 via
Cloudflare DNS-01, `ade-cloud-client ping` verified 2026-12-10).** Cloud
dispatch remains explicit/opt-in (no automatic `route_agent.py plan` waves; no
S9.4b in-container Paseo daemon pairing).

## A. Operator unpause decisions (2026-12-06 `/steps`)

1. **S9 vs. S5a policy (amending §B2):** Unpause full S9 (Phases 0–3) now
   under **5 deterministic structural defenses** (section C below), keeping
   S5a probabilistic classifier (`jev-latest`, 32% recall at `p >= 0.9`)
   reader adoption decoupled while reserving the S5a metadata seam in
   `ade-cloud-inbox`.
2. **`vps-hub` public port-443 topology:** Run a **dedicated, air-gapped
   `ade-nats-cloud.service`** edge broker on `vps-hub` bound directly to
   `91.90.82.78:443` and `[2a02:c207:2373:6421::1]:443` with DNS-01 ACME TLS
   1.3 + `iptables` `connlimit`/`hashlimit` + `fail2ban` (and Tailscale-only
   `100.82.208.87:4223` for Mac intake). Keeps `100.82.208.87:443` free for
   `briefs-tailscale-serve` and accounts for `hyades-dnat`.
3. **Sandbox egress policy for default-locked vendors:** Configure dedicated
   ADE cloud environments in **Claude Code Cloud** and **Codex Cloud** with
   domain-allowlisted egress restricted to our NATS WSS hostname (`cloud-nats.<domain>`)
   plus required git/package hosts (never unrestricted internet), auto-falling
   back to Tier-2 GitHub (`ade-cloud-relay --signed`) when blocked.
4. **Grok Bot transport convergence:** Keep `frdminc/peer-link` + Cursor
   Automation webhook for **Chief of Staff** and **Coding** through Phases 1–2
   (adding item-24 envelope signing and wiring `bin/ade-browser-task` S7 to
   `peer-link`), deferring any Grok Bot NATS migration to Phase 3+.
5. **Expanded vendor scope:** Add **Grok Build 2.0** (Cloud Send / Remote
   Control) and **Cline Cloud Agents** (ClinePass, preserving the
   `techno-euphora` repo scope) to the Phase-1 probe matrix, and record
   **OpenCode Go**'s verified non-hosted-sandbox status.

## B. Transport architecture: NATS WSS/443 primary + GitHub fallback (Holepunch/Keet rejected)

1. **Why Holepunch / Keet is explicitly rejected for vendor cloud sandboxes:**
   Consistent with the 2026-12-04 `holepunch-keet-slice.md` consult, Hyperswarm
   / HyperDHT depend on UDP hole punching (`libudx`), which managed cloud
   sandboxes drop at TCP/443 egress proxies; ephemeral containers pay cold DHT
   joins, require JS/Bare native addons (`libudx`/`libsodium`), and still need
   an always-on `blind-peer` on `vps-hub` when `bigmac` sleeps. If direct P2P
   sync between persistent, unrestricted-UDP hosts is ever wanted in Phase 4+,
   **iroh** (native Rust QUIC with HTTPS/443 relay fallback) goes ahead of a
   `hyper:` `blind-peer` adapter, and `Autobase` is permanently off the table.
2. **Why `ade-nats-cloud` MUST be separate from `ade-nats` (`ADE_COORD_V1`):**
   - `ade-nats` (`100.82.208.87:4222`) enforces a strict single-token `jq -e`
     gate (`site-public-djbclark/nixos/modules/ade-nats.nix`) and runs
     immutable `ADE_COORD_V1` (`deny_delete: true, deny_purge: true, max_age: 0`).
   - Mixing untrusted internet WebSockets or broker-level JetStream
     export/import into `ade-nats` would couple local Paseo role handoffs to
     public-443 DoS/CVEs and expose `ADE_COORD_V1` before item-24 signature
     verification.
   - Instead, `ade-nats-cloud.service` (`MemoryMax = "256M"`, `GOMEMLIMIT = "96MiB"`,
     `StateDirectory = "nats-cloud"`, `max_file_store = 512MB`) runs in
     **Operator JWT mode** (`resolver_preload` holding public `SYS`, `BRIDGE`,
     `CLOUD` JWTs; no signing seeds on `vps-hub`). `CLOUD` User JWTs restrict
     `allowed_connection_types = ["WEBSOCKET"]`, lock pub/sub to one session
     `ade.cloud.in.<S>.{hello,msg}` and pre-created pull consumer `out_<S>`,
     cap payloads at `256 KiB` / `10 MiB` / `8` subs, expire in `<= 4h` (hard
     cap `12h`), and revoke immediately via `$SYS.REQ.CLAIMS.UPDATE` on run end.
     `SYS` and `BRIDGE` JWTs set `allowed_connection_types = ["STANDARD"]`,
     cryptographically barring admin/bridge auth over public `:443`.
   - **`vps-hub` port-443 constraints:** Deployed live (`site-djbclark` `597cd66`)
     as an explicit public IPv4 listener on `91.90.82.78:443` (never
     `0.0.0.0:443`, which collides with `briefs-tailscale-serve` on
     `100.82.208.87:443`), plus Tailscale-only `100.82.208.87:4223` and
     loopback monitor `127.0.0.1:8223` (the 2026-12-06 ruling also allowed a
     future explicit public IPv6 bind `[2a02:c207:2373:6421::1]:443`, which is
     not enabled in the shipped IPv4-only NixOS module). Uses ACME DNS-01
     (keeping `:80` closed), and Hyades agents dial `100.82.208.87:4223` over
     Tailscale (avoiding `hyades-dnat` on `91.90.82.78:443`).
3. **Two-plane split (honoring [`docs/nats-record-only-ruling.md`](nats-record-only-ruling.md)):**
   - **Record plane:** NATS JetStream (`ADE_CLOUD_IN_V1` / `ADE_CLOUD_OUT_V1`,
     `max_age = 72h`, `Nats-Msg-Id = envelope.nonce`) carries item-24 signed
     envelopes; Tier-2 fallback carries identical item-24 envelopes over GitHub
     (`bin/ade-cloud-relay --signed` / `peer-link`).
   - **Wake plane:** Cloud → Mac uses `bin/ade-cloud-intake` on the Mac
     (verify-before-parse diode dialing `100.82.208.87:4223`) sending a
     **100% constant-template, payload-free** `paseo send --no-wait` wake only
     when the target lead is `idle`, unarchived, and `PendingPermissions == []`.
     Mac → Cloud publishes the signed envelope to `ade.cloud.out.<S>.msg` first,
     then wakes sleeping runs with a pointer via the vendor's native follow-up verb.

## C. Five deterministic structural defenses (replacing S5a block in §B2)

1. **Zero autonomous dispatch from cloud content:** Verified `cloud` / `relay`
   messages never auto-launch local workers, never trigger `--perm all` runs,
   never execute shell/git mutations, and never satisfy `ade-merge-ready` or
   `adversary-marker`.
2. **Payload-free Paseo wakes:** Zero bytes of cloud-controlled text ever enter
   a `paseo send` prompt; wakes are gated on `Status == "idle"` and
   `PendingPermissions == []`.
3. **Verify-before-parse software diode:** `bin/ade-verify-message` runs all
   item-24 gates (including Step 3b registry provenance/owner match, expiry,
   SQLite replay, payload hash, and domain-separated Ed25519 signature) before
   any payload reaches a lead's inbox. In Phase 2, `bin/ade-cloud-intake`
   persists the verified inbox entry durably alongside the replay commit (and
   before acknowledging JetStream) so a mid-intake crash never silently drops a
   message behind a spent nonce.
4. **Mandatory `<untrusted-cloud-message>` fencing & marker stripping:**
   `bin/ade-cloud-inbox read` frames all cloud content with
   `provenance="cloud" operator_approval="false"` and strips/flags
   `adversary-verdict` and `ade-relay` markers.
5. **Pre-plumbed S5a seam:** Inbox metadata records
   `gate_verdict: "unverified_s5a_deferred"` so `bin/ade-injection-gate` drops
   in cleanly with zero wire migration when S5a reader adoption resumes.

## D. Active vendor bidirectional matrix (updated 2026-12-10)

Prepaid API-credit surfaces (`Claude Managed Agents API` per Carried #16,
`OpenAI Responses/Agents API` at `$0`, and `Google Gemini Interactions API` per
`docs/model-routing.md` B9a) remain **barred** from S9 routing unless
explicitly funded and accepted.

| Vendor & Surface | Billing Pool & Policy | Outbound (Mac → Cloud) | Inbound & `wss://:443` Egress | Phase-1 Probe Status (2026-12-10) |
|---|---|---|---|---|
| **1. Cursor Cloud Agents `v1`** ([`bin/cursor-cloud`](../bin/cursor-cloud)) | Subscription `cursor` / `cursor-cloud` (`shares_pool = "cursor"`). **Eligible.** | `launch` (`autoCreatePR: false`), `followup` (`POST .../runs`), `status`, `run`, `list`, `models`, `usage`, `stop`, `archive`, `delete --yes` (`CURSOR_API_KEY` from env or `sudo-secretspec` unless `CURSOR_CLOUD_NO_REEXEC` is set). | Outbound TCP/443 enabled by default (direct TLS 1.3 `wss://cloud-nats.fiefd.com:443` + NATS `INFO` verified 2026-12-10); optional HMAC `statusChange` webhook. | **Verified 2026-12-10:** `launch`/`status`/`run`/`usage`/`archive`/`delete --yes` + direct WSS TLS 1.3 & NATS `INFO` receipt passed; authenticated in-sandbox signed pub/pull still to run. |
| **2. Anthropic Claude Code Cloud** (`claude.ai/code`) | Subscription `claude` (keeper-reserved; transient workers require `>= 60%`). **Eligible.** | Creating a new cloud session via `claude --cloud` is interactive-only (`-p --cloud` rejected in `2.1.340`); messaging an existing session works headlessly via `claude -p "msg" --cloud <session-id>` (plus `ListAgents` + `SendMessage`). | HTTP proxy allowlist; proposed dedicated ADE `--environment` allowlisting `cloud-nats.fiefd.com` (`HTTPS_PROXY` `CONNECT` tunnel, unverified), else Tier-2 GitHub. | **Verified 2026-12-10:** CLI create vs. follow-up boundary confirmed; allowlisted `--environment` WSS probe pending. |
| **3. OpenAI Codex Cloud** (`codex exec --cloud`) | Subscription `codex` (`openai:codex`). **Routing eligibility gated on Carried #15.** | Verified headless launch via `codex exec --cloud` (and `--env <ENV_ID>`) in `codex-cli 0.175.0` (`codex cloud` subcommand removed, exits 2); `followup`/`cancel`/diff lifecycle verbs remain unverified. | Agent-phase internet blocked by default proxy (`HTTPS_PROXY` + `SSL_CERT_FILE`, `curl exit 56` on 2026-12-10); proposed saved `--env <ENV_ID>` allowlisting `cloud-nats.fiefd.com` pending probe, else Tier-2 GitHub. | **Verified 2026-12-10:** headless `codex exec --cloud` launch + default-env WSS block confirmed; allowlisted `--env` WSS probe and lifecycle verbs pending. |
| **4. Google Antigravity Remote Agents** (`antigravity.google.com/remote`, `agy --remote-agent`) | Subscription `antigravity` (Google AI Ultra 20x shared Gemini pool; separate Google cloud-VM probe target after Google's 2026-10-29 Jules turndown notice: read-only 2026-11-11, permanent sunset 2026-12-31). **Eligible.** | Managed Google cloud Linux VMs via Antigravity app/web and interactive CLI `agy --remote-agent` (`-i`/`-c`/`--conversation`/`--project`; `agy 1.5.24` confirmed `-p`/`--print` unsupported, exits 2). | Isolated cloud Linux VM (`wss://cloud-nats.fiefd.com:443` unverified from inside an interactive remote session) + GitHub fallback (`ade-cloud-relay --signed`). | **Verified 2026-12-10:** interactive-only CLI boundary confirmed; interactive remote-VM WSS canary pending. |
| **5. xAI Grok Build 2.0** (`grok` CLI Cloud Send / Remote Control) | Subscription `grok` pool (note `grok` stays `never_route` for automatic router slices unless opted in). **Probe in Phase 1.** | Probe `grok` CLI Cloud Send, Remote Control, and ACP/headless cloud task verbs. | Probe managed sandbox outbound TCP/443 `wss://` vs. GitHub fallback. | **P1-9:** check current Grok Build 2.0 cloud-agent CLI/API, billing pool attribution (`aiuse`), and sandbox egress. |
| **6. Cline Cloud Agents** (`cline` / ClinePass) | **Repo-scoped:** `clinepass` is restricted to `techno-euphora` (`>= 40%` headroom) + Hermes/Dann ([`docs/model-routing.md`](model-routing.md) B8a). | Browser/CLI hosted sandboxes pushing `cline/` branches (up to 10 parallel); probe CLI/SDK programmatic launch, follow-up, and stop. | Probe container outbound TCP/443 `wss://` vs. `cline/` branch + GitHub relay. | **P1-10:** verify programmatic Cline Cloud CLI/API verbs, `clinepass` billing isolation, and `techno-euphora` scope enforcement. |
| **7. xAI / Cursor Grok Bots** (`Chief of Staff`, `Coding`) | Unified X Subscription weekly pool as of 2026-12-27. Operator-directed only after the hold through 2026-12-29. | `frdminc/peer-link` (`peer_mail.py`) + Cursor Automation webhook (`api2.cursor.sh/automations/webhook/<uuid>`). | Persistent Debian 13 VM (unrestricted outbound TCP/443); keep `peer-link` + item-24 signing through Phases 1–2. | **P1-8:** wire `bin/ade-browser-task` (S7) to `peer-link` with item-24 signed envelopes. |
| **Non-target: OpenCode Go / Go Plus** | Model-access subscription only (`opencode` TUI retired 2026-11-08; Pi-only policy). | No vendor-hosted cloud-agent sandbox service (running `opencode` remotely requires BYO infra such as OpenSandbox/k8s). | N/A | Recorded — no cloud-agent adapter needed. |

## E. Phased rollout plan (Phase 0 → Phase 3)

### Phase 0 — Item-24 signing core, schemas & doc freeze (**SHIPPED 2026-12-06**)
- `lib/ade-sign/` (Node 22+ zero-dep RFC 8785 integer-only JCS + domain-separated Ed25519).
- `bin/ade_sign.py` + `bin/ade-sign-message`, `bin/ade-verify-message`, `bin/ade-sign-approval`, `bin/ade-check-approval`, `bin/ade-sign-keys`.
- `config/schemas/signed-agent-message.v1.schema.json`, `config/schemas/operator-approval.v1.schema.json`, `tests/fixtures/item24/`, `tests/test_ade_sign.py`, `lib/ade-sign/test/ade_sign.test.js`.

### Phase 1 — Vendor probes, outbound launchers, `--profile cloud` & Tier-2 signed fallback (**SHIPPED 2026-12-06..2026-12-10**)
1. **Shipped (PRs #1357, #1359, #1361, #1394):** extended `bin/cursor-cloud` (`stop`/`archive`/`delete`), wired `bin/ade-browser-task` (S7) to `peer-link` + item-24 signing, added `--signed` item-24 support + NATS seed/JWT secret guards (`S[UAONCX][A-Z2-7]{56}`, `BEGIN NATS USER JWT`) to `bin/ade-cloud-relay` and `bin/ade-template-check`, and shipped `just install --profile cloud` ([`bin/ade-cloud-profile`](../bin/ade-cloud-profile): `plan`, `install`, `verify`; `--dry-run` default, `--yes` writes into `--target` default `~/.local/share/ade-cloud`, failing closed via `dir_fd` `O_NOFOLLOW` preflight against symlinks, secret patterns, `.env`/`.env.*` files, operator approval tools, scheduled jobs, system installs, and Paseo daemon pairing).
2. **Bounded live probes completed 2026-12-10** against `wss://cloud-nats.fiefd.com:443` (`ade-cloud-vps-hub`, Let's Encrypt TLS 1.3; TLS 1.2 rejected with alert 70; `WEBSOCKET`-only JWT verified rejecting tailnet TCP `100.82.208.87:4223` with `Authorization Violation`):

| Vendor | CLI / Surface Tested (2026-12-10) | Launch & Lifecycle | Runtime & Egress Result | Routing Implication |
|---|---|---|---|---|
| **Cursor Cloud** | `bin/cursor-cloud` (`cursor:auto`, `chargedCents: 0`) | `launch` (`autoCreatePR: false`), `status`, `run`, `usage`, `archive`, `delete --yes` all passed (`rc=0`, 47.1s, zero remote branch pushed). | Node `v22.24.0` (OpenSSL `3.5.10`), no proxy (`HTTPS_PROXY` unset), `.cursor/environment.json` absent. Direct TLS 1.3 `wss://cloud-nats.fiefd.com:443` **succeeded in ~374 ms**, receiving NATS `INFO` (`server_name: ade-cloud-vps-hub`). | **Verified TLS 1.3 + NATS `INFO` egress** with zero proxy config (authenticated in-sandbox signed pub/pull still to run). |
| **OpenAI Codex Cloud** | `codex-cli 0.175.0` (`codex exec --cloud`, `openai:codex`) | `codex cloud` subcommand removed (`rc=2`); headless `codex exec --cloud` (and `--env <ENV_ID>`) launched cleanly and completed in 54s (`followup`/`cancel` unverified). | Node `v24.22.3`; `HTTPS_PROXY` (`proxy`) and `SSL_CERT_FILE` set. Default environment rejected `wss://cloud-nats.fiefd.com:443` (`curl exit 56`, no NATS `INFO`). | Proposed allowlisted `--env <ENV_ID>` for Tier-1 WSS remains **unverified pending a successful WSS probe from that env**; use Tier-2 GitHub (`ade-cloud-relay --signed`) until verified. |
| **Anthropic Claude Code Cloud** | `claude 2.1.340` (`claude --cloud`) | `claude -p --cloud` rejected: creating a new cloud session is interactive-only; messaging an existing session IS headless via `claude -p "msg" --cloud <session-id>`. | Interactive onboarding required before first unattended profile launch on `~/.claude-accounts/pro`; allowlisted `claude.ai/code` `--environment` needed for `wss://cloud-nats.fiefd.com:443`. | Use interactive/web creation + headless `-p --cloud <session-id>` follow-ups; allowlisted env for WSS, else Tier-2 GitHub. |
| **Google Antigravity Remote** | `agy 1.5.24` (`agy --remote-agent`) | `agy --remote-agent -p` exited `2`: `--remote-agent does not support --print yet`. | Interactive-only (`-i`/`-c`/`--conversation`/`--project`); outbound `wss://cloud-nats.fiefd.com:443` from the remote Linux VM remains to be verified inside an interactive session or once `--print` lands. | Interactive-only today (no headless CLI wrapper yet). |
| **Grok Build 2.0 & Cline Cloud** | Doc-only (per 2026-12-06 operator ruling) | Not live-probed in this pass. | Preserved as planned probe rows; `clinepass` stays strictly `techno-euphora`-scoped. | Explicit opt-in future probes only. |

### Phase 2 — `vps-hub` `ade-nats-cloud` edge broker & real-time WSS data plane (**SHIPPED 2026-12-06..2026-12-10**)
1. **`site-public-djbclark` (`site-djbclark#357` + live cutover `597cd66` on `deploy-vps-hub`, 2026-12-10):** registered `91.90.82.78:443`, `100.82.208.87:4223`, and `127.0.0.1:8223` in `registry/ports.yml`; shipped `nixos/modules/ade-nats-cloud.nix`, `nixos/vps-hub/ade-nats-cloud.nix`, and `nixos/tests/ade-nats-cloud.nix`; moved `fiefd.com` DNS to Cloudflare (`cloud-nats.fiefd.com -> 91.90.82.78`, apex/`www` reserved), staged Mac-only signing seeds in `sudo-secretspec` and public-only JWT bundle + ACME token in `/etc/credstore/` on `vps-hub`, and verified live Let's Encrypt TLS 1.3 + `ade-cloud-client ping` (`ade-cloud-vps-hub`).
2. **`djbclark-ade` (PRs #1375, #1395):** shipped `bin/ade-cloud-creds` (`init-hierarchy`/`mint`/`verify`/`revoke`), zero-dep Node `>=22.13` WSS/TCP client (`lib/ade-cloud/client-cli.js` + `bin/ade-cloud-client`), ACID intake diode (`bin/ade_cloud_intake.py`), and fenced inbox (`bin/ade_cloud_inbox.py`). Deferred non-blocking follow-up from PR #1395 (`4830989187`): unifying `cloud-inbox/inbox.db` and `ade_sign.py`'s default replay DB if cross-transport replay dedup is ever required.

### Phase 3 — Route ladder integration, observability & explicit non-goals (**SHIPPED 2026-12-07**)
1. **Shipped (PR #1397):** updated [`docs/orchestration-practices.md`](orchestration-practices.md) §5a.10 route ladder to place **Signed Cloud Inbox (`ade-cloud-inbox` over NATS WSS)** as Rung 3a ahead of GitHub comment relay (`ade-cloud-relay --signed`, Rung 3b), integrated cloud wait states with [`docs/wait-kinds.md`](wait-kinds.md), and added the cloud inbox detector to [`bin/ade-selfeval`](../bin/ade-selfeval).
2. Keep cloud dispatch explicit/opt-in (outside automatic `route_agent.py plan` waves) until `calibrate` evidence exists; keep **S9.4b (in-container Paseo daemon pairing)** off by default.

## F. Pointers

| Doc | Role |
|---|---|
| [`docs/setup-plan.md`](setup-plan.md) § S9, contract §8 | Product intent and signing prerequisite |
| [`docs/signed-agent-message.md`](signed-agent-message.md) | Item-24 Phase 0 signing contract, schemas, CLI, and §I rulings |
| [`docs/nats-record-only-ruling.md`](nats-record-only-ruling.md) | Record vs. prompt split governing `ade-nats-cloud` |
| [`docs/threat-model.md`](threat-model.md) | Cloud-agent push / PR / permission-card threats |
| [`docs/orchestration-practices.md`](orchestration-practices.md) §5a.10 | Route ladder and `bin/ade-cloud-relay` |
| [`docs/model-routing.md`](model-routing.md) | Subscription vs. API billing boundaries and `clinepass` repo scope |
