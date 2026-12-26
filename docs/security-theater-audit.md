# Security-theater audit (Carried #116, 2026-12-19)

Read-only audit of `frdminc/djbclark-ade` at HEAD `d23f785267474a43087aa3f42f6e8a6ba2983124` (queue item
[116-frontier-audit-for-security-theater.md](queue.d/carried/116-frontier-audit-for-security-theater.md)),
producing a ranked list for `/steps`. **No control, hook, guard, shim, runbook, or skill was edited.**

> **Operator baseline (2026-11-22, Carried #116):** "Having a human cut and paste text means nothing, it is totally
> useless from a security POV, it is just creating unnecessary work and confusion for the human." Approvals should use
> Touch ID (`sudo-ask`), and later limited-duration override tokens where appropriate.

## I. Method, scope, and files read

- **Scope:** `djbclark-ade` only. Private and site ops repos (`~/ops/site-*`, `bigmac` `/etc/sudoers*`, `sudo-ask`
  source, `install-drafts` rev 12-14) are **out of scope and unverified**; claims depending on them are marked
  **unverified**.
- **Out of scope unless clearly justified (real controls):** [`docs/code-review.md`](code-review.md) rule 1
  adversary-verdict merge gate, secret-read denial (`claude/hooks/secret_read_gate.py`), peer-trust rules
  ([`docs/peer-trust.md`](peer-trust.md)), and top threats in [`docs/threat-model.md`](threat-model.md) (§4.1–4.12).
- **Criteria:** A control is ranked as theater or disproportionate friction when (a) it imposes manual human or caller
  ceremony (copy-pasting hashes, retyping flags/words, repeated dialogs, magic prompt strings) while (b) an adversary
  who meets the threat model bypasses it trivially, citing the actual code path. Seatbelts against *honest accidents*
  under the single-user trust model ([`threat-model.md:409-410`](threat-model.md)) are distinguished from authentication
  theater.
- **Public literature checked** (approval fatigue & security theater framing):
  - Bruce Schneier, *Beyond Security Theater* (2009) — defines security theater as visible measures reactive to
    specific incidents that feel protective without improving real security.
  - NIST (Stanton, Theofanos, Prettyman, Furman), *Security Fatigue* (*IT Professional*, 2016) — recommends limiting
    security decisions, making the safe choice simple, and designing for consistency.
  - Anthropic Engineering, *Beyond permission prompts* (2025) — links frequent approval clicks directly to approval
    fatigue (84% prompt reduction via OS sandboxing).
  - Distler, Lenzini, Lallemand, Koenig, *The Framework of Security-Enhancing Friction* (NSPW 2020) — distinguishes
    habituation-prone warnings from effective friction and notes circumvention/resignation under excess friction.
  - SpecStory (*Approval fatigue*, 2026) and Developers Digest (*Approval Fatigue Is an Agent Security Bug*, 2026) —
    coding-agent approval fatigue and path-display mismatch (GhostApproval).
- **Files read:**
  - Docs: `docs/queue.d/carried/116-frontier-audit-for-security-theater.md`, `docs/threat-model.md`,
    `docs/approval-window.md`, `docs/peer-trust.md`, `docs/git-guard.md`, `docs/archived-send-guard.md`,
    `docs/bash-habits-gate.md`, `docs/signed-agent-message.md`, `docs/rollout.md`, `docs/slim/log.md`,
    `docs/slim/operator-batch.md`, `docs/code-review.md`, `docs/review-boundary.md`, `docs/adversary-gh-shim.md`,
    `docs/context-hygiene.md` (§2a), `docs/self-session.md` (§H), `skills/rollout/SKILL.md`,
    `skills/rollout/references/lessons.md`, `skills/rollout/examples/paseo.rollout.toml`.
  - Code: `claude/hooks/{frontier_agent_gate,handed_off_predecessor_guard,archived_send_gate,adversary_marker_gate,upstream_review_gate,secret_read_gate,ref_integrity_gate,agent_footer_gate,bg_test_gate}.py`,
    `libexec/agent-bin/{paseo,gh,git}`, `libexec/git-hooks/reference-transaction`,
    `bin/{ade-merge-ready,ade_window_exception.py,ade-window-exception,ade-sign-keys,ade_sign.py,ade-self-session,ade_self_session.py,ade-update-auto,ade_herdr_handoff.py,ade-herdr-handoff,ade_install.py,ade_user_install.py,ade_rollout_check.py,ade_claims.py,ade-git-guard,ade_send_guard.py,ade-paseo-guard,ade_venice_guard.py,ade_permit_guard.py,ade_approval_window.py,ade_gates.py,ade-operator-run,load-watch,ci_capacity_fallback.py,route_agent.py,ade-worker-run}`,
    `agents/claude/settings.json.tmpl`, `plugins/ade-retired-guard/server/hook.mjs`.
- **Sweeps run:** `rg` across `docs`, `skills`, `claude/hooks`, `libexec/agent-bin`, `bin`, and `plugins` for
  typed/pasted confirmations, `APPLY-`, `GO v`, `--confirm`, `--operator-attested`, `ACP_OPERATOR_APPROVED`,
  `ADE_ALLOW_*`, `sudo-ask`, `question-card`, and `permissionDecision`.

## II. Ranked findings (highest theater / friction-to-security ratio first)

Note: the Paseo 0.17.1 `GO v0171 …` / `APPLY-…` runbook text referenced in Carried #116 does not live in this
repository (it lives in the external install-drafts kit, **unverified** here), and
[`docs/rollout.md:123`](rollout.md) and [`skills/rollout/references/lessons.md:22-23`](../skills/rollout/references/lessons.md)
already ban typed/pasted confirmation words for new rollouts. Findings below are controls still present in
`djbclark-ade` at HEAD.

### 1. Copy-paste HTML comment marker workflow (`approve-paste`)

- **Control:** `bin/ade-merge-ready:651-681` (`print_approve_paste`), `bin/ade-merge-ready:2230-2245`,
  `docs/review-boundary.md:431,439-440`.
- **Cost to operator:** Copy raw HTML comment markers (`<!-- ... -->`) per outside or App-pushed PR, switch to a
  browser or CLI outside `herdr` (because `herdr` rewrites HTML comments on paste, `bin/ade-merge-ready:658-663`), and
  paste each into a GitHub issue comment.
- **Threat answered:** `threat-model.md` §4.3 (`docs/threat-model.md:236-278`) — proving owner approval on outside or
  App-pushed PRs.
- **Why it adds little/nothing:** Pasting text adds zero cryptographic or presence security over an API comment; GitHub
  trusts the comment solely because of the posting `User` account (`docs/code-review.md:28-38`). Worse, manual paste
  creates a failure mode where `herdr` silently mangles the marker (`bin/ade-merge-ready:659-662`). `approve-post`
  already handles the API call directly (`bin/ade-merge-ready:1255-1285`).
- **Proposal:** **`drop`** `approve-paste` (retain `approve-post` dry-run output for inspection and `--json` preview).
  Precondition: fix Finding #3 so `approve-post`'s confirmation actually enforces biometric presence.

### 2. Typed `--i-reviewed` flag (and hand-copied `--expect-head`) on `approve-post`

- **Control:** `bin/ade-merge-ready:2034-2038,2248-2251` (`--i-reviewed`);
  `bin/ade-merge-ready:1138-1159,2061-2070,2268-2272,2280-2289` (`--expect-head N=40hex`).
- **Cost to operator:** Every batch `approve-post --yes` requires typing `--i-reviewed`, `--yes`, AND pasting every
  40-hex `--expect-head N=<sha>` printed by dry-run.
- **Threat answered:** `threat-model.md` §4.3 (`docs/threat-model.md:236-278`) — unreviewed or stale-head approvals.
- **Why it adds little/nothing:** `--i-reviewed` is a pure boolean flag (`bin/ade-merge-ready:2248-2251`); any agent or
  script calling `--yes` passes `--i-reviewed` verbatim without proving a human reviewed anything. By contrast,
  `--expect-head` **is real TOCTOU protection** (refuses if GitHub's live `headRefOid` moved between review and post,
  `bin/ade-merge-ready:1155-1159`) — only requiring the *human* to copy-paste 40-hex SHAs from dry-run stdout is
  friction. The `sudo-ask` dialog already displays `PR N head <40-hex>` (`bin/ade-merge-ready:1208-1211`).
- **Proposal:** **`drop`** `--i-reviewed` (let the `sudo-ask` confirmation carry the attestation) and **`automate`**
  `--expect-head` population from a local `review-pr` receipt or dry-run state file while keeping the server-side
  `headRefOid` check in `bin/ade-merge-ready:1155-1159`.

### 3. `sudo-ask --no-window -k /usr/bin/printf` NOPASSWD contradiction (click-only billed as Touch ID)

- **Control:** `bin/ade-merge-ready:1162-1165,1230-1244`, `bin/ade_window_exception.py:5-6,250-264`,
  `bin/load-watch:3460-3508`, `docs/context-hygiene.md:227-236`, `docs/review-boundary.md:451-473`.
- **Cost to operator:** Modal Allow dialog on every `approve-post`, every `ade-window-exception approve`, and every
  non-ticket/non-window `load-watch ci decide` (`local`/`pending`).
- **Threat answered:** `threat-model.md` §4.3 (`approve-post`), §4.10 (`load-watch ci decide`); **none** for
  `ade-window-exception` (`docs/context-hygiene.md:251-252` explicitly calls the ledger "a record, not a lock against
  a same-user agent").
- **Why it adds little/nothing:** **Contradiction in repo docs/code (bigmac `/etc/sudoers*` is unverified here):**
  `bin/ade_window_exception.py:5-6,251-252` explicitly states that `sudo -k /usr/bin/printf` is `NOPASSWD` on
  `bigmac`, so **no Touch ID prompt is shown** — only a mouse click on Allow. Yet
  `bin/ade-merge-ready:1163-1165,1234-1235` and `bin/load-watch:3463` invoke the exact same
  `[SUDO_ASK, "--no-window", "-k", "/usr/bin/printf", "%s\\n", text]` (`bin/ade-merge-ready:1242`,
  `bin/load-watch:3499`) and claim it yields "Touch ID/password" while forbidding `/usr/bin/true` *because* `/usr/bin/true`
  may be `NOPASSWD`. If `/usr/bin/printf` is `NOPASSWD`, `approve-post` provides click-only theater instead of
  biometric presence. Even with Touch ID, a same-uid agent holding `djbclark`'s `gh` token bypasses `approve-post`
  directly (`bin/ade-merge-ready:1217-1218`).
- **Proposal:** First **verify** `bigmac`'s `/etc/sudoers*` rule for `/usr/bin/printf` (precondition). If `NOPASSWD`
  applies, fix `approve-post` to invoke a root-checked non-`NOPASSWD` helper (real Touch ID / PAM presence). For
  `ade-window-exception` (reversible, single-session token ceiling) and routine `load-watch ci decide`, **`replace
  with Touch ID window`** (already wired for `load-watch-ci-local` at `bin/load-watch:3480-3484`).

### 4. Rollout `fresh-dialog` multiplication and `question-card` as an "authenticated channel"

- **Control:** `docs/rollout.md:95-124`, `bin/ade_rollout_check.py:31-38,336-359,615-619`,
  `skills/rollout/examples/paseo.rollout.toml:94-103,303-361,396-450`.
- **Cost to operator:** On a single macOS cutover, console confirmation plus `mac-vendor-quit` plus **five** separate
  sequential `fresh-dialog` Allow clicks (`mac-stop`, `mac-snapshot`, `mac-stage`, `mac-swap`, `mac-launch`), plus
  `mac-updater-online-quit` and rollback dialogs (7+ clicks per host). Classic approval-fatigue trigger (Distler et al.
  2020; NIST 2016). On Linux, separate `operator-message` question-card replies for quiet override, `nix-promote`,
  `nix-rollback`, and `paseo-plugin-updates`.
- **Threat answered:** Operational availability / host safety (`threat-model.md` §4.6, §4.10); no standalone threat entry
  for rollout sequencing.
- **Why it adds little/nothing:**
  1. Five back-to-back identical Allow dialogs during a planned cutover train reflex clicking instead of inspection.
  2. For Linux, `bin/ade_rollout_check.py:38` accepts only `"question-card"` as an `operator_channels` value, yet
     `docs/rollout.md:113-116` explicitly admits a question card is *"a convention, not a mechanism: Paseo answers
     pending requests over a loopback route that another local agent could reach, and `bin/ade-approval-window` keeps
     questions pending only by policy."* So `operator-message` cannot distinguish operator from same-uid agent.
- **Proposal:** **`replace with Touch ID window`** — open one run-scoped, time-limited rollout grant (bound to host +
  runbook digest, e.g., 30–60 min) covering routine intermediate `--apply` steps (`snapshot`, `stage`, `swap`,
  `launch`), keeping a separate prompt only for irreversible or offline-boundary steps (`mac-vendor-quit`). Reword
  `docs/rollout.md:104-117` so `question-card` is labelled a recorded human-notice convention, not an authenticated
  channel. Precondition: root-owned scoped grant schema (Section IV).

### 5. Self-asserted boolean/text attestation CLI flags (5 tools, same anti-pattern)

- **Controls:**
  1. `bin/ade-self-session:93-94,105`, `bin/ade_self_session.py:3564-3569,4728-4737` — `reroute --operator-attested
     TEXT` (accepts any 1–1024 printable chars) and `link --operator-attested` (bare bool).
  2. `bin/ade-sign-keys:36,40,51-60,89-99` — `add`/`revoke --store static --confirm` (bare bool).
  3. `bin/ade-update-auto:3644-3653,4006-4010` — `--unhold --confirm-unhold` (bare bool for non-detached holds).
  4. `bin/ade-herdr-handoff:12,58,157`, `bin/ade_herdr_handoff.py:1557-1588` — `--rebind-claims ... --confirm-ownership`
     (bare bool checked before any `herdr` call).
  5. `bin/route_agent.py:6233-6234,6290-6319,6525-6527`, `bin/ade-worker-run:1450-1453` — `recover --settle
     --operator-confirmed` (bare bool).
- **Cost to operator:** Extra round-trip refusal and re-invocation typing a required flag on every manual link, static
  key add/revoke, manual unhold, Herdr claim rebind, or ambiguous frontier reservation settle (often handed straight to
  the caller in the error text itself).
- **Threat answered:** `threat-model.md` §4.9 (state tampering) for `ade-sign-keys` static operator registry
  (`docs/signed-agent-message.md:83-85`); §4.9 / operational errors for the other four.
- **Why it adds little/nothing:** Every single check is a bare `if not flag:` or printable-text check in the same
  user-space process. An adversary (or careless agent copying the refusal hint printed at `bin/ade-worker-run:1450-1458`,
  `bin/ade_herdr_handoff.py:1582-1586`, `bin/ade-update-auto:3650`, or `bin/ade-sign-keys:57,96`) bypasses it simply
  by appending the flag (and `"ok"` for `reroute --operator-attested`). Meanwhile the *real* guards already run in code:
  archived/live/cycle checks (`bin/ade_self_session.py:4750-4767`), live Paseo census check
  (`bin/route_agent.py:6290-6308`), and Herdr pane/ancestor verification (`bin/ade_herdr_handoff.py:1570-1575`).
  For `ade-sign-keys`, a bare `--confirm` gives zero protection to the TOML file that defines the operator approval key.
- **Proposal:**
  - `ade-sign-keys add|revoke --store static`: **`replace with Touch ID window`** (require `sudo-ask` or move static
    operator pubkeys to a root-owned file before Phase 1 ships live keys; today zero keys are shipped,
    `docs/signed-agent-message.md:21`).
  - `ade-self-session reroute|link`, `ade-update-auto --confirm-unhold`, `ade-herdr-handoff --confirm-ownership`,
    `route_agent.py recover --operator-confirmed`: **`drop`** the self-asserted boolean/text flag and keep the
    existing state/census preconditions plus JSONL audit log (or gate `ade-self-session link` with Touch ID only if the
    operator wants human presence on manual lead relinking).

### 6. Fragmented agent-settable env-var "operator approval" hatches (7 variables)

- **Controls:**
  - `ACP_OPERATOR_APPROVED=frontier-agent|fable-deep` (`claude/hooks/frontier_agent_gate.py:8-9,55,198`; also
    `FRONTIER_GATE_OFF=1` at line `190`).
  - `ACP_OPERATOR_APPROVED=git-guard` (`bin/ade_claims.py:213,3030,3096,3451-3456`).
  - `ADE_ALLOW_ARCHIVED_SEND=<full-id>` and `ADE_ALLOW_REPLACED_SEND=<full-id>`
    (`bin/ade_send_guard.py:53-54,1194,1291`, `claude/hooks/archived_send_gate.py:41-42,651`).
  - `ADE_ALLOW_VENICE=1` (`bin/ade_venice_guard.py:32,367-370,412-419`; popped before exec at
    `bin/ade-paseo-guard:373`).
  - `ADE_ALLOW_PEER_PERMIT=<target>:<req_id>` (`bin/ade_permit_guard.py:48,499`; popped before exec at
    `bin/ade-paseo-guard:374`).
  - `ADE_ALLOW_LIVE_WORKTREE_REMOVE=1` (`bin/ade_claims.py:2504,2626`).
  - `ADE_USER_INSTALL_TRUST_VENDOR=1` (`bin/ade_user_install.py:52-54,476-483`).
- **Cost to operator:** Memorizing/pasting 7 distinct variable names and exact 36-char UUIDs (or `UUID:REQ_ID` pairs),
  plus hook-vs-shell mismatches (the hook reads only an inline command prefix, never `export`,
  `docs/archived-send-guard.md:234-240`).
- **Threat answered:** `threat-model.md` §4.1/4.9/4.10 (accidental peer/git/worktree disruption) and spend control
  (Venice, Fable); §4.7 (supply chain) for `ADE_USER_INSTALL_TRUST_VENDOR`.
- **Why it adds little/nothing:** As *honest-mistake speed bumps* they have modest value (explicit opt-in + audit log).
  As *operator authentication* they provide zero security: any same-uid agent or injected shell command simply prepends
  `ADE_ALLOW_VENICE=1` or `ACP_OPERATOR_APPROVED=git-guard` (`bin/ade_venice_guard.py:367-370`,
  `claude/hooks/archived_send_gate.py:651`), or calls real `paseo`/`git` directly (`docs/archived-send-guard.md:336-342`,
  `docs/git-guard.md:268-269` via `ADE_REAL_GIT`/`ADE_PYTHON`). `ADE_USER_INSTALL_TRUST_VENDOR=1` merely duplicates
  `--yes` for vendor HTTPS installers that the operator already chose to run.
- **Proposal:** **`drop`** `ADE_USER_INSTALL_TRUST_VENDOR=1` (keep `--dry-run` default and `--yes` note). For real
  spend/consent gates (`ADE_ALLOW_VENICE`, `frontier` bypass, `ADE_ALLOW_PEER_PERMIT`), **`replace with Touch ID
  window`** (or scoped token) if operator-only enforcement matters; otherwise leave the rest explicitly labelled as
  logged accident seatbelts and consolidate around fewer, consistent per-command flags.

### 7. Triple-flag system install gate (`--yes --system --apply-system`)

- **Control:** `bin/ade_install.py:4006-4015`.
- **Cost to operator:** Must pass three separate opt-in flags on the same command to execute `system_argv` (before OS
  `sudo` / Touch ID prompts anyway).
- **Threat answered:** `threat-model.md` §4.6 / accidental privileged host mutation.
- **Why it adds little/nothing:** The real boundary is OS privilege elevation inside `system_argv`. Any caller passing
  `--yes --system` simply appends `--apply-system` when told by line `4013-4014`.
- **Proposal:** **`drop`** `--apply-system` (keep `--dry-run` default; require `--yes --system` and let `sudo-ask` gate
  elevation).

### 8. `frontier-reason: TEXT` magic prompt line in `frontier_agent_gate.py`

- **Control:** `claude/hooks/frontier_agent_gate.py:22,54,135-139,230-233`, `bin/ade_gates.py:165-179`,
  `agents/claude/settings.json.tmpl:370-377` (`onFailure: "block"`).
- **Cost to operator:** Sub-agent launches on Fable/Mythos prompt with `ask` (blocking automation, and excluded from
  the approval window at `docs/approval-window.md:97-102`) unless the caller injects a magic `frontier-reason:` line.
- **Threat answered:** None in `threat-model.md` (quota/cost rationing for scarce Fable, not security).
- **Why it adds little/nothing:** `bin/ade_gates.py:165-179` checks only that the string is printable, single-line,
  and within `FRONTIER_REASON_MIN..MAX` (10–200 chars per `claude/hooks/frontier_agent_gate.py:22,232`). Any agent —
  including a prompt-injected one — bypasses the `ask` prompt autonomously by inserting
  `frontier-reason: needs frontier reasoning` (while the daily counter at `claude/hooks/frontier_agent_gate.py:140-143`
  is the actual cap).
- **Proposal:** **`drop`** the mandatory `frontier-reason:` line (keep the daily counter and quota-floor checks in
  `claude/hooks/frontier_agent_gate.py:132-143` as the real budget guard; log the sub-agent `description` instead).

### 9. `ref_integrity_gate.py` Stop-hook blocking loop for `Ref:` labels

- **Control:** `claude/hooks/ref_integrity_gate.py:9-19,43-51,53-54`.
- **Cost to operator:** Extra model turn, latency, and token cost whenever a 200+ char reply omits `Ref: <BOT>-<id>` —
  even though the hook *already mints* the exact `Ref:` line and hands it back in the block reason
  (`claude/hooks/ref_integrity_gate.py:13-15,49-50`). Explicitly matches Carried #116's "prompts an agent could answer
  itself" scope.
- **Threat answered:** None (post-labeling convenience, `docs/ref-labels.md`).
- **Why it adds little/nothing:** Not a security control; forcing an LLM turn to echo a string the hook already
  generated wastes operator wait time on every miss.
- **Proposal:** **`automate`** — move `Ref:` footer ownership to the daemon/UI layer (as Better Paseo already does per
  `claude/hooks/ref_integrity_gate.py:37-41`) or append post-turn instead of blocking `Stop`.

### 10. `archived_send_gate.py` `ask_control()` prompt for `stop`/`interrupt`

- **Control:** `claude/hooks/archived_send_gate.py:1069-1071,1129-1131`, `docs/archived-send-guard.md:229-230`.
- **Cost to operator:** Interactive `ask` prompt on every recognized `paseo agent stop`, `interrupt`, or
  `mcp__paseo__cancel_agent`, kept pending even when the sudo-ask approval window is open (`docs/archived-send-guard.md:230`).
- **Threat answered:** None directly in `threat-model.md` (prevents accidental interruption of another session).
- **Why it adds little/nothing:** Same-uid agents bypass it via `BASH_ENV` resetting `PATH` to real `paseo`
  (`docs/archived-send-guard.md:336-342`) or calling loopback MCP/WS directly (`docs/approval-window.md:354-356`).
  Meanwhile agents can already resume their own archived workers without asking (`docs/archived-send-guard.md:131-141`).
- **Proposal:** **`replace with Touch ID window`** (allow stopping/interrupting *own* workers when proven by
  `owner_proof`, or any agent while a Touch ID window is open; keep `ask` only for stopping another lead outside a
  window).

### 11. Historical paste-block ceremony in `docs/slim/operator-batch.md` (doc pattern only)

- **Control:** `docs/slim/operator-batch.md:38-46,51` (paste output of A18–A24 as one block into the final PR);
  `docs/slim/log.md:8,14-17,24-25`.
- **Cost to operator:** Manual copy-paste of multi-command terminal output and waive snippets (historical 2026-11-06/12
  only; not a live gate).
- **Threat answered:** None (historical migration audit trail).
- **Why it adds little/nothing:** Pasted terminal text is unauthenticated; `docs/slim/operator-batch.md:3` already
  marks it historical. Included only so future runbooks do not copy the pattern.
- **Proposal:** **`drop`** as a template pattern (keep historical file intact for provenance; link/upload evidence via
  automated scripts in future migrations).

## III. Controls examined and judged REAL (one line each)

- **Adversary-verdict merge gate (`docs/code-review.md` rule 1, `bin/adversary_marker.py`, `adversary-marker` Action):** real external-PR gate once ruleset-required; out of scope to weaken (uses GitHub `User` attribution and `head_pusher_check`).
- **Secret-read denial (`claude/hooks/secret_read_gate.py`):** real defense-in-depth against accidental secret leaks into transcripts (`threat-model.md` §4.2); out of scope.
- **Peer-trust boundary & external-review exception (`claude/hooks/peer_trust_gate.py`, `docs/peer-trust.md`):** real provenance check separating Paseo envelopes from untrusted tool output/GitHub text (`threat-model.md` §4.1, §5 item 9); out of scope.
- **`bin/review-launch` / `bin/review-pr` read-only sandbox:** real confinement for untrusted outside-PR reviews (worktree-only tools, no MCP/hooks, exit-77 tripwire, `threat-model.md` §4.1).
- **`libexec/agent-bin/gh` + `bin/ade-gh-guard` + `claude/hooks/adversary_marker_gate.py`:** real accident guard preventing agents from carelessly posting live APPROVE markers plus JSONL write audit (`docs/adversary-gh-shim.md`).
- **`claude/hooks/upstream_review_gate.py`:** real outbound safety gate blocking accidental writes to `cfengine`/`NorthernTechHQ` and Jira (`docs/upstream-review-gate.md`).
- **Root-owned approval window reader (`bin/ade_approval_window.py:84-131`):** real OS boundary (`root:wheel`, `O_NOFOLLOW`, inode re-check, 24 h max, fail closed) — an agent cannot open or extend `/var/db/sudo-ask/grant` (`docs/approval-window.md:351-352`).
- **`bin/ade-merge-ready --expect-head N=40hex` (`bin/ade-merge-ready:1138-1159`):** real TOCTOU check refusing to approve a moved tip head (only *hand-copying* the SHA is friction, Finding #2).
- **`bin/ade-git-guard` + `libexec/git-hooks/reference-transaction` (`docs/git-guard.md`):** real claim/ref seatbelt against careless cross-agent overwrites, with zero human prompts on normal work.
- **`plugins/ade-retired-guard/server/hook.mjs`:** real server-side daemon guard rolling back accidental opens of retired agents (`docs/archived-send-guard.md:445-451`).
- **`bin/ade_send_guard.py` redirect/refuse (excluding env hatches):** real liveness seatbelt preventing resurrection of handed-off or archived non-owned agents (`docs/archived-send-guard.md`).
- **`bin/ade_permit_guard.py` elicitation block (excluding env hatch):** real seatbelt stopping peers from spoofing `ask_question`/elicitation answers via CLI/MCP (`bin/ade_permit_guard.py:20-27`).
- **`claude/hooks/bg_test_gate.py` & `claude/hooks/bash_habits_gate.py`:** real machine-availability and silent-footgun guardrails (`threat-model.md` §4.10; auto-rewrites `sed`/`open`/GNU flags with zero operator prompts).
- **`claude/hooks/handed_off_predecessor_guard.py`:** real zero-friction `UserPromptSubmit` warning preventing duplicate work in stale tabs.
- **`claude/hooks/agent_footer_gate.py`:** real zero-friction `updatedInput` auto-injector (replaced a relaunch-forcing deny on 2026-10-18).
- **Item-24 Ed25519 signature + single-use replay store (`docs/signed-agent-message.md`, `bin/ade_sign.py`):** real cryptographic contract (Phase 0, zero keys shipped); only its 5–15 min single-action TTL is a UX gap (Section IV).
- **`bin/ci_capacity_fallback.py` token/budget/attestation gate:** real fail-closed spend cap checking `approval-gate`, budgets, and atomic `(repo, head_sha, job)` dedup (`bin/ci_capacity_fallback.py:1125-1185`).

## IV. Open decisions needing the operator (`/steps`)

1. **Limited-duration override token scope and lifetime (Carried #116):** Today `docs/approval-window.md` offers one
   machine-wide Touch ID window (`sudo-ask grant`, 60 s–24 h, `bin/ade_approval_window.py:43-44`) covering *all* agents
   equally, while item-24 approval tokens (`docs/signed-agent-message.md:104,159-172`, `bin/ade_sign.py:81-82`) are
   single-use with a `5 m` default / `15 m` hard max (`APPROVAL_MAX_TTL_SEC = 900`). Decide whether to add **scoped**
   timed windows (e.g., per-capability scopes: `rollout:<host>:<digest>`, `venice`, `frontier`, `static-keys`,
   `agent-stop`; default TTL 15–60 min, hard cap 24 h) or keep one coarse window plus `always-prompt` for
   `approve-post` and `mac-vendor-quit`.
2. **`bigmac` `/etc/sudoers*` check for `/usr/bin/printf` (Finding #3):** Confirm on `bigmac` (out of scope here)
   whether `sudo -k /usr/bin/printf` is `NOPASSWD`. If yes, decide whether `approve-post` should switch to a real
   Touch ID / non-`NOPASSWD` command so `always-prompt` matches hardware presence.
3. **Static signing-key storage (Finding #5 item 2):** Before Phase 1 ships any operator approval key in
   `docs/signed-agent-message.md`, decide whether static operator pubkeys move to a root-owned file (like
   `/var/db/sudo-ask/grant`) or require `sudo-ask` Touch ID instead of `--confirm`.
4. **Rollout `question-card` replacement (Finding #4):** Decide whether Linux rollouts stay on `question-card` as an
   explicitly *unauthenticated* human-notice convention or wait for an authenticated remote Touch ID / signed
   approval token (e.g., Carried #152 YubiKey `ed25519-sk`).
5. **Cleanup order for Findings #1, #2, #5–#10:** Pick which `drop` items to bundle into the first low-risk PR
   (`approve-paste`, `--i-reviewed`, `--apply-system`, `ADE_USER_INSTALL_TRUST_VENDOR`, `frontier-reason:`, and
   self-asserted `--confirm-*`/`--operator-*` flags) vs. which require design follow-up (scoped Touch ID windows,
   `Ref:` UI ownership).
