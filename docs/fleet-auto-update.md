# Fleet auto-update: keep every Paseo / djbclark-ade box current without a human (design, 2026-12-17)

**Status: design only.** Nothing here is built, installed or switched on. Every change outside `djbclark-ade` needs
the operator's yes (AGENTS.md order 11). Unattended changes to the privileged boundary need a ruling that amends
order 12 (section D).

Operator request, 2026-12-17: "In general I think we need to make sure djbclark-ade is upgraded everywhere; for example,
the sudo-ask version on mac is old. And we need to figure out how to keep all of our paseo/djbclark-ade boxes up to date
without human intervention." Same day: "and include djbclark-ade related projects like sudo-secretspec and aiuse".

Scope: `vps-hub` (NixOS, `srv_N-kMZYxz7uv1`), `mac` (macOS, `srv_Tx7RCZhoP1fs`), `bigmac` (macOS, `srv_3QHQeiJniWBD`,
offline today). `dann` is excluded: it runs its own (AGENTS.md order 14).

Parent queue item: Carried 32 (one-step install and automatic updates). This design re-bases its S4 section
([setup-plan.md](setup-plan.md) "S4. Updates and keeping everything current") on what exists on 2026-12-17.

Prior art / docs checked: `bin/ade-update`, `bin/ade-update-auto`, `bin/ade-tool-updates` + `libexec/ade-updates.d/`,
`bin/ade-install update`, `config/ade.toml` `[install.component]` / `[install.jobs]`, `config/forks.toml`,
[ade-tool-updates.md](ade-tool-updates.md), [scheduling.md](scheduling.md), [rollout.md](rollout.md) +
`skills/rollout`, `skills/tell-all-local`, [fleet-load-distribution.md](fleet-load-distribution.md),
[fork-picks.md](fork-picks.md), `skills/paseo-fleet-transfer`; `site-public-djbclark` `nixos/` (flake, `vps-hub`,
`docs/nixos-in-git.md`), `roles/site_agents` (`host-updates.d/`), `roles/paseo_desktop`, `roles/sudo_ask_grant`,
`bin/paseo-local-upgrade`, `bin/hourly-updates`; `frdminc/sudo-secretspec` `packaging/README.md`, `APT.md`,
`homebrew/install-or-upgrade.sh`; `frdminc/aiuse` README and workflows. Web (WebSearch): NixOS
`restartIfChanged` behaviour on `switch` (the upgrade unit itself sets `restartIfChanged = false`; per-service
override is the documented workaround, [NixOS auto-upgrade module](https://git.uninsane.org/colin/nixpkgs/src/commit/7ce8bc5d48b68b0e7a700b197fe9582bc2007cd9/nixos/modules/tasks/auto-upgrade.nix),
[discourse](https://discourse.nixos.org/t/postope-tailscale-service-restart/61003)); `gh attestation verify` and
`gh release verify-asset` for release-asset provenance ([GitHub docs](https://docs.github.com/en/code-security/how-tos/secure-your-supply-chain/secure-your-dependencies/verify-release-integrity),
[gh manual](https://cli.github.com/manual/gh_attestation_verify)).

tool-find: `bin/tool-find host update keep current` matched `bin/ade-update`, `bin/ade-update-auto`,
`bin/ade-tool-updates` (and unrelated `dyn-update.py`). The design extends `ade-update-auto`; it adds no new tool.

## A. Inventory (host × component), 2026-12-17

Readings: `vps-hub` read live and read-only at about 19:50 UTC (`--version`, `git`, `systemctl --user list-timers`,
`paseo daemon status`, `paseo plugin ls`, `uv tool list`). `mac`: only `paseo --host wss://mac.greyhound-sidemirror.ts.net:7263`
`daemon status`, `schedule ls`, `plugin ls`, `provider ls`, `host ls` (all read-only). `bigmac`: offline (`host ls`
shows `connecting`), nothing read. "Behind" counts use each checkout's last fetch; nothing was fetched for this doc.

| Component | How installed / updated today | Automatic? | vps-hub (live) | mac | bigmac |
|---|---|---|---|---|---|
| djbclark-ade checkout `~/src/djbclark-ade` | `bin/ade-update` (fetch, collision-checked `merge --ff-only`); `ade-update-check` job runs `--check` daily | check only; apply is manual (the `update-auto` inventory row has no plist) | `97835eda` = `origin/master` (the lead fast-forwarded it by hand today; it was 5 behind) | not readable | not readable |
| skill links, `~/.local/bin` links, `~/.claude` links | `ade-update` apply (`skill-everywhere`, `BIN_LINKS`), `ade-update --fix-links` | manual (rides on `ade-update`) | `ade-update --check` exit 0 on 2026-12-16 (queue "Done" line) | same, 2026-12-16 | same, 2026-12-16 |
| ADE scheduled jobs | `bin/ade-sched reconcile --yes` from `config/ade.toml [install.jobs]` | manual | 10 `com.djbclark.*` timers present (load-watch, deadline-sweep, aiuse-sample, ade-progress, pr-policy, ade-tool-updates, harden-check, keys-check, ade-update-check); no `update-auto`; PR #1510 (systemd admission) still open | not readable for launchd | not readable |
| ADE Paseo schedules | `ade-sched reconcile --yes` creates `context-budget` | manual | `context-budget` active | **missing** (only two completed one-shot schedules) | not readable |
| ADE directory Paseo plugins (`ade-*`) | loaded from the checkout; code changes need a plugin/daemon reload | rides on checkout + restart | `ade-claim`, `ade-coord`, `ade-retired-guard`, `ade-window-name`, `ade-yolo` running | those plus `ade-codex-plan` | not readable |
| third-party Paseo plugins | `ade-tool-updates` unit `30-paseo-plugins` (non-fork only) | daily 04:30 | timer installed, never run yet (next 2026-12-18 04:30 UTC) | plugin set differs from vps-hub (below) | not readable |
| site-public `bin/` (`bgrun`, `hermes-ping`, `sudo-ask` client, ...) | `~/.local/bin` symlinks into `~/ops/site-public-djbclark` on `master`; agents commit there in place | no pull job | `6b0c880`, even with origin (fetched 17:34) | not readable | not readable |
| site-private (`memory/`, `bin/`) | `~/ops/site-private-djbclark` on `master` | no pull job | **diverged**: 2 local unpushed memory commits (2026-12-10, 2026-12-13), 82 behind as of its 2026-12-13 fetch | not readable | not readable |
| stayturgid (Ansible product) | `~/ops/stayturgid` | no pull job | 2 behind as of its 2026-12-09 fetch | not readable | not readable |
| Mac host packages (Homebrew, uv, npm, pnpm, Kiri) | site-public `host-updates` + `host-updates.d/` under jobber, nightly 03:10; `paseo` cask always held | yes (Mac) | n/a (NixOS: `system.autoUpgrade` nightly 04:00 UTC from `deploy-vps-hub`, weekly `nixos-lock-update` workflow) | yes, status not readable | yes, status not readable |
| Paseo daemon | vps-hub: `paseo-nix` flake input (`frdminc/paseo-nix`, locked `bdadb39`, 2026-12-14), switched by `nixos-upgrade`; Mac: Paseo.app fork build swapped by `bin/paseo-local-upgrade` (automated apply holds by design until a native maintenance API exists) | vps-hub: yes, via weekly lock bump + nightly switch, **with no quiet gate**; Mac: manual | `0.21.1`, `forkBuild` "djbclark fork 13", `paseo.service` up since 2026-12-16 18:40 UTC | `0.21.1`, "djbclark fork 13" | last seen `0.21.1` (`host ls` from mac; offline) |
| AI TUIs (claude, codex, pi, agy, graft, ...) | `ade-tool-updates` units 10 to 60 (non-brew), Mac Homebrew casks via `host-updates` | daily | claude `2.1.345`, codex `0.176.0`, pi `1.8.0`, agy `1.5.24`, graft `0.30.1` (0.31.0 available), cswap `1.4.0`, just `1.59.0` | not readable | not readable |
| aiuse | catalog says `uv tool install git+https://github.com/djbclark/aiuse` (stale org); releases are PyPI + `frdminc/aiuse` Homebrew tap + nix flake; site-public `20-uv` skips `file:`/`git+` installs | vps-hub: no (installed from `file:///home/djbclark/src/aiuse`) | **`5.10.0`** installed; `~/src/aiuse` is at `v5.11.0` | likely brew tap (not readable) | not readable |
| sudo-ask (4 parts) | client `bin/sudo-ask` and `bin/approval-gate` (symlinks into site-public, follow the ops checkout); `SudoAskDialog.app` (built by `just sudo-ask-dialog-build --if-stale`, only inside `just deploy-mac`); root helper `/usr/local/libexec/sudo-ask-granted` + `/etc/sudoers.d/sudo-ask-grant` (`just sudo-ask-grant-setup`, Touch ID, `--check --diff` is read-only) | no; the root parts never update by themselves | not installed (Linux; `bgrun` defaults to CI-first without it) | **operator reports old**; which part is old is not readable from vps-hub | not readable |
| sudo-secretspec | vps-hub: NixOS module from flake input `frdminc/sudo-secretspec/sudo-main` (locked `96f8c3a`, 2026-12-06); Mac: Homebrew tap `frdminc/sudo-secretspec` + `packaging/homebrew/install-or-upgrade.sh`, then a separate, interactive broker activation | vps-hub: **yes**, by the weekly `nix flake update` (all inputs) + nightly switch, gated only by the CI build; Mac: keg maybe by `host-updates` `brew upgrade` (to verify), broker activation manual | `0.21.1-sudo.15` | not readable | not readable |
| Hermes | Mac: gateway + dashboard (site_agents); fork enrolled in `config/forks.toml` (`frdminc/hermes-agent`), so `ade-tool-updates` and `ade-install update` hold it | no | CLI only, `v0.22.2` (2026-10-15), detached checkout of upstream, last fetched 2026-10-17; no service | not readable | not readable |

Plugin drift (enabled, `plugin ls`): mac has `baton`, `ade-codex-plan`, `paseo-chat-polish`, `tell-agent`, `vitals`;
vps-hub has `github-board`, `go-to-session`, `paseo-switcher`, `resources`, `transcript-search`. Nothing says which set
each host should have.

## B. Gaps

1. **No host applies djbclark-ade by itself.** `ade-update-auto --apply` (mid-turn skip, durable deferral, ff-only
   apply, `ade-install update`, failure ping; operator ruling 2026-11-12) is built and tested, but no plist installs it
   (`config/ade.toml` row `update-auto`: "plist pending"). Live hooks, `bgrun`, `load-watch` and the `ade-*` plugins read
   the shared checkout, so a merged fix is not live until someone pulls by hand (vps-hub was 5 behind today).
2. **The ops checkouts have no pull job at all.** site-public carries `bgrun`, `hermes-ping` and the `sudo-ask` client;
   site-private carries `memory/`. vps-hub's site-private has diverged (2 unpushed local commits), which an ff-only
   job must report, not fix.
3. **Job drift is not repaired.** mac lacks `context-budget` because `ade-sched reconcile` never ran there. Linux
   reconcile installs nothing until #1510 merges.
4. **vps-hub restarts Paseo with no quiet gate.** A `paseo-nix` bump reaches the host through the weekly lock workflow;
   the nightly `switch` (04:00 to 04:45 UTC, 23:00 to 23:45 New York) restarts `paseo.service` because the unit has no
   `restartIfChanged = false`, and `KillMode=control-group` ends every agent. `allowReboot = true` (03:00 to 05:00 UTC)
   does the same on a kernel change. Order 1 and `~/CLAUDE.md` item 5 say restarts must be timed.
5. **The Mac Paseo app has no unattended path,** by design (`paseo-local-upgrade` holds automated apply until a
   native maintenance API exists). That is correct today; it means "Paseo current on the Macs" stays attended.
6. **The privileged layer is split two ways.** On vps-hub the broker is already updated unattended (all flake inputs
   bump weekly; the gate is "it builds"), with no disposable-boundary canary: this conflicts with order 12. On the Mac,
   the broker and the `sudo-ask` root helper only change when the operator runs an installer, so they drift (the
   operator's "old sudo-ask").
7. **aiuse is not on a release channel on Linux.** It is installed from a local checkout, and both update paths skip
   that: `ade-install update` (`uv tool upgrade`) and site-public `20-uv` (excludes `file:`). It is one minor
   version behind. The catalog `source` still names `djbclark/aiuse`.
8. **The catalog does not know who updates what on which OS.** `paseo` says `npm update -g @getpaseo/cli`; vps-hub
   runs it from nix and the Macs from a fork app (the fork hold saves us today). `sudo-secretspec`'s Linux
   `update_argv` stages release media into `~/.local/lib`, which is meaningless on a NixOS-module host.
9. **No fleet-wide version view.** A lead on one host cannot see another host's checkout SHA, tool versions or last
   update result without SSH (vps-hub cannot SSH to the Macs, by design) or a read-only `paseo --host` that only shows
   Paseo-level facts.
10. **No soak or ring order.** Every host that does auto-update takes `master`/`latest` the night it lands; a bad
    merge breaks every host's hooks at once.
11. **Two nightly updaters, two reports.** `ade-tool-updates` (04:30) and the proposed `update --auto` would run apart,
    with separate locks and separate pings.
12. **Hermes on vps-hub is two months stale,** on an upstream checkout although the fork is enrolled; whether vps-hub
    should run Hermes at all is unrecorded.

## C. Design: one unattended updater per host

### C.1 Extend, do not add

Extend `bin/ade-update-auto` into the per-host updater. Reasons: it is the S4 tool the operator already ruled on
(2026-11-12: scheduled apply with mid-turn skip, durable deferral, failure ping); its state file
(`~/.local/state/djbclark-ade/update-auto.json`) and exits (`0`, `4`, `5`, `6`, `10`) exist; the inventory already has its
row. `bin/ade-tool-updates` stays the run-parts engine for user-scope tools and becomes one **stage** of the updater
(its own 04:30 timer is retired once the stage is live, so there is one lock, one run and one report per night). No
new binary.

The updater is a **pull** model: each host updates itself from its own scheduler. Nothing pushes to another host, so
the vps-hub → Mac SSH gap does not block it (section E covers what still needs cross-host reach).

### C.2 Schedule

- One `ade-sched` job, `com.djbclark.ade-update-auto` (`config/launchd/com.djbclark.ade-update-auto.plist`, rendered to
  launchd on the Macs and a systemd user timer on Linux), `StartCalendarInterval` 05:15 local, `RunAtLoad` false. After
  `host-updates` (03:10, Mac) and `nixos-upgrade` (04:00 to 04:45 UTC, vps-hub), so the updater sees the night's host
  layer. Inventory row `update-auto`: `chosen = false` until the operator rules (G.1).
- A second, short **retry window** (`StartInterval 1800` from 05:15 to 07:45, implemented as "exit 6 deferred and retry
  later" inside the job, not a second plist) for the restart-class stage only.
- Kill switches: `ADE_UPDATE_AUTO=off` in the job environment, or the file `~/.config/ade/update-auto.hold` (any
  content; its first line is the reason shown in every report). The hold file is also what an automatic failure writes
  (C.6).

### C.3 Stages, in order

Each stage reports `ok`, `skipped <why>`, `deferred <why>`, `refused <why>` or `failed <why>` into the run record. A
`refused` or `failed` stage stops later stages **that depend on it** (column 3); independent stages still run.

| # | Stage | Depends on | What it does |
|---|---|---|---|
| 0 | preflight | none | Take `~/.local/state/djbclark-ade/update-auto.lock` (flock; a held lock exits 0 "already running"). Respect the kill switches. Record host id (`paseo daemon status` `serverId`), OS, interactive-host state (`ade-fleet interactive show --json`), AC power on a Mac, free disk (refuse below 10 GB). Skip the whole run when the host updater's `brew_flock` is held (same rule as `ade-tool-updates`). |
| 1 | observe | 0 | `ade-update --check --json`; for each extra primary checkout (C.4) a fetch and the same collision check; `ade-sched diff --json`; `ade-install doctor --json`; current versions of every component in section A. Writes the "before" half of the run record. |
| 2 | soak / ring gate | 1 | Pick the **target commit** for djbclark-ade: the newest `origin/master` commit that is at least `soak_hours` old (default 12) **and**, for ring 1 and 2 hosts, already reported `verified` by a ring 0 host (read from the beacon, C.7; when no ring 0 report is readable, soak alone, doubled). Rings: 0 = vps-hub, 1 = a non-interactive Mac, 2 = the interactive Mac (`ade-fleet interactive show`). A host with `update-auto.hold` stops here. |
| 3 | checkouts | 2 | `ade-update` apply to the **target commit** (needs a small `--to <sha>` option; today it takes the fetched tip), then the extra checkouts (C.4). |
| 4 | links | 3 | Part of `ade-update` apply already: `skill-everywhere` relink, `BIN_LINKS`, `~/.claude` links (`--fix-links` when `--check` reports link rows only), the graft helper copy. |
| 5 | jobs | 3 | `ade-sched reconcile --yes --json` **only** when stage 1's `ade-sched diff` showed drift or stage 3 moved the checkout. On Linux this waits for #1510. Creates missing Paseo schedules (`context-budget` on mac). |
| 6 | user tools | 0 | `ade-tool-updates --json` (units 10 to 60) and `ade-install update --yes --json` for catalog components whose `update_owner` (C.8) is `ade` on this OS. Keeps the S4 contract: one retry per doctor-failing component, reported, never rolled back silently. |
| 7 | site layer, observe | 3 | Read-only checks owned by site-public, reported, never applied: `host-updates` last result (Mac), `nixos-version --configuration-revision` vs `deploy-vps-hub` (vps-hub), `just sudo-ask-grant-check` (Mac, read-only), `SudoAskDialog.app` staleness (`build.py --if-stale --dry-run` once it exists). Applying them is section D or a site-public job. |
| 8 | restart-class | 3, 6 | Anything that needs a Paseo daemon restart or reload: a new daemon build that is installed but not running (vps-hub after C.5), a changed `ade-*` directory plugin, a plugin update that asks for a restart. Queued in the run record and executed only through the quiet gate (C.5). Mac Paseo.app swaps are **never** done here (B.5); the stage stages and verifies the build with `paseo-local-upgrade` dry-run and reports. |
| 9 | verify | all | `ade-update --check` exit 0; `ade-sched diff` clean; scoped `ade-install doctor`; `paseo daemon status` reachable, `daemonVersion`/`forkBuild` as expected, every previously running plugin `running`; load-watch beacon fresh. Writes the "after" half. |
| 10 | report | all | Atomic run record; beacon `ade_update` block (C.7); at most one `hermes-ping` per event (C.6). |

### C.4 Primary checkouts: ff-only, never touch local work

The updater acts as the **designated promoter** of AGENTS.md order 9 exception (b): a serialized, clean,
`git merge --ff-only` of a primary checkout, no commit made there. That exception says "approved": the operator's
ruling that turns the job on (G.2) is the approval, recorded in the inventory row's `notes`.

Checkouts (a list in `config/ade.toml [update_auto] checkouts`, per host, default):
`~/src/djbclark-ade` (through `ade-update`), `~/ops/site-public-djbclark`, `~/ops/site-private-djbclark`,
`~/ops/stayturgid`. Repos with their own release channel (aiuse, sudo-secretspec, paseo) are **not** pulled here; their
installed artifact is what matters (C.8, section D).

Rules, the same for every checkout (move `ade-update`'s `collides()` and status parsing into a shared module,
`bin/ade_ff_checkout.py`, so there is one implementation):

1. The branch must be the remote's default branch (`refs/remotes/origin/HEAD`, never a typed name), with an upstream.
2. Refuse (`refused`) on: an unresolved merge, rebase, cherry-pick or bisect; a detached HEAD; local commits not on
   the remote (diverged: vps-hub's site-private today); an active claim on the checkout by another owner
   (`ade_claims`); any path the fast-forward would change or create that is modified, staged, untracked or ignored in
   the tree (the existing collision check).
3. Never stash, reset, rebase, merge with a commit, or `commit -a`. Local edits that the fast-forward does not touch
   stay exactly as they are (the shared checkout often carries another session's edit, AGENTS.md order 9).
4. A refusal is an event (C.6): "site-private on vps-hub: diverged (2 local, N remote); not pulled". The owner fixes it.
5. `~/ops` rule: agents still commit there in place (`~/CLAUDE.md` item 21, pre-ops-promotion). The job takes the
   same `ops_release_lock` flock that `just ops-release-deploy` uses, so it never fast-forwards under a release cut.

### C.5 Paseo upgrades and the quiet gate

Never mid-turn, never during the operator's work, never by interrupting anyone. The unattended path uses a
**passive** gate: it waits for quiet, it does not create quiet. `ade-tell-all-local run`/`quiet` (which messages
agents and asks them to pause) stays for attended rollouts (`skills/rollout`).

Gate, all true, re-checked immediately before the restart (and the restart is abandoned if any reading is older than
60 s):

1. Inside the host's maintenance window (default 03:00 to 08:00 local; per host in the overlay).
2. `paseo ls -g --background --json` on this daemon: no agent `running` or `initializing` (the existing
   `ade-update-auto` mid-turn rule), no pending permission or question card (`paseo permit ls --json`), no
   `ade.nosteer_until` lease in force.
3. No standalone TUI or Hermes turn on the host (`ade-tell-all-local plan --quiet --json`, which only reads).
4. Operator idle: on the interactive Mac, HID idle time (`ioreg -c IOHIDSystem`) at least 30 minutes; any host that
   `ade-fleet interactive show` names as interactive must also be idle. vps-hub: no operator terminal attached to a
   Paseo terminal in the last 30 minutes (Paseo terminal list).
5. The standing watcher is told first (`load-watch watcher show`), so the restart is not read as an incident.

If the gate fails, the stage is `deferred` (exit 6, existing contract) and retried inside the window. After **3
consecutive nights** deferred, one ping asks the operator to pick a time (`/steps` through the lead), and nothing is
forced.

Per host:

- **vps-hub.** Split "install" from "restart". In site-public `nixos/vps-hub/configuration.nix`, set
  `systemd.services.paseo.restartIfChanged = false`, so `nixos-upgrade` switches the package but leaves the running
  daemon alone (the NixOS upgrade unit uses the same setting on itself). The updater's stage 8 sees that the running
  `ExecStart` store path differs from the current unit file and restarts `paseo.service` through the gate. The
  restart needs root: a narrow polkit rule (site-public) that lets `djbclark` run only `systemctl restart
  paseo.service`. Kernel reboots: the stock `system.autoUpgrade` module has no hook for a custom gate before its
  reboot, so set `allowReboot = false` and let the updater request the reboot through the same gate (a second polkit
  verb), or leave reboots attended (decision G.4).
- **mac / bigmac.** The fork app swap stays attended (`paseo-local-upgrade`, its own holds, its own rollback).
  Stage 8 only reports "fork build N is published, this host runs M" and stages the bundle. When Paseo ships the
  native maintenance API that `paseo-local-upgrade` waits for, the same gate drives `paseo-local-upgrade --apply` and
  this paragraph changes.
- **Plugins.** Third-party plugin updates (`30-paseo-plugins`) already never restart the daemon. A plugin that needs a
  restart to load new code joins the stage 8 queue; `ade-*` directory plugins likewise after a checkout move (the
  `ade-update --check --json` plugin fingerprint says whether the loaded code differs).
- **Desired plugin set.** Add `[[update_auto.plugins]]` per host role to the site overlay and report drift in stage 1
  (report only; installing or enabling a plugin stays a lead decision).

### C.6 Rollback, hold and reporting

Rollback per layer:

| Layer | Automatic rollback | How |
|---|---|---|
| djbclark-ade and ops checkouts | yes, only when stage 9 fails and HEAD is still exactly the commit the job moved to and the tree has no new changes | `git merge --ff-only` cannot go back, so the job uses `git reset --keep <pre>` on its own fast-forward only (it refuses if anything else moved); then writes `update-auto.hold` so the next night does not repeat it |
| ADE jobs | yes | `ade-sched` ledger: reconcile back to the previous checkout's inventory after the checkout rollback |
| user tools | no (S4 contract) | one retry, then reported; the evidence file names the previous version for a manual pin |
| Paseo daemon, vps-hub | no (root) | rolling back means switching to the previous NixOS generation, which is root-only and stays attended; the job pings with the exact command from site-public `docs/nixos-in-git.md` |
| Paseo app, Mac | n/a (attended) | `paseo-local-upgrade --rollback --apply` |
| privileged | section D | |

Reporting:

- Run record: `~/.local/state/djbclark-ade/update-auto.json` (exists; extend with `stages[]`, `before`, `after`,
  `target_commit`, `ring`, `deferred_nights`), atomic replace, 0600, plus one JSON line per run in
  `update-auto.jsonl`.
- `hermes-ping` (`~/CLAUDE.md` item 12): **one line per event**, event key `(host, stage, outcome, target)`, deduplicated
  through the run record, so a nightly repeat of the same refusal is not re-sent. Events: a stage `failed`; a `refused`
  checkout (first time per target); an automatic rollback; a hold written; the 3rd consecutive deferral; a privileged
  component that drifted from its pin (section D). A clean run sends nothing; a successful **restart** sends one line
  (it is a visible event). Full URLs, never `repo#N`.

### C.7 Fleet view

Add an `ade_update` block to the load-watch beacon (`~/.local/state/load-watch/beacon.json`, published on
`ade.fleet.v1.health.<host>` through `coord.sock`, [fleet-load-distribution.md](fleet-load-distribution.md) IV.E):
`ade_head`, `ops_heads{}`, `paseo{version, fork_build, running_store_path_matches}`, `tools{}` (the section A columns),
`privileged{component: {version, pin_ok}}`, `last_run{ts, outcome, target_commit}`, `hold`. Small (under 2 KB), no
secrets, copied from the run record (the beacon never runs probes). `ade-fleet status` gets a `versions` view. This is
also how ring 1 and 2 read ring 0's `verified` (C.3 stage 2).

### C.8 Catalog: who updates what, per OS

Add `update_owner` to `[[install.component]]`, a table keyed by OS: `ade` (stage 6 runs `update_argv`), `host`
(site-public `host-updates` / Homebrew / NixOS), `fork` (held; fork builds), `privileged` (section D only), `none`.
Seed values: `paseo` = `{mac = "fork", linux = "host"}`; `sudo-secretspec` = `{mac = "privileged", linux = "privileged"}`;
`aiuse` = `{mac = "host", linux = "ade"}` with `update_argv` from the PyPI release (`uv tool install --upgrade aiuse`)
and `source = "https://github.com/frdminc/aiuse"`; `hermes` = `fork`. `ade-install update` refuses any component whose
owner on this OS is not `ade`, so no catalog row can reach a fork, a nix-managed package or the broker by accident.

## D. Privileged components (sudo-ask, sudo-secretspec)

Order 12: the installed broker, its sudoers policy, the vault and the service account are shared production
infrastructure; installing, upgrading or rolling back the operational broker is operator-approved, from release media,
with a tested rollback; experiments happen on a disposable boundary. The same applies to the `sudo-ask` root helper
and its sudoers drop-in (the approval window's denylist deliberately keeps both behind a fresh Touch ID).

**Turning any of this on needs an operator ruling that amends order 12.** Until then the updater only observes and
reports drift for these components (stage 7), and vps-hub's existing unattended broker bump (B.6) is a finding the
operator should rule on (G.6).

Proposed "privileged lane", for both components:

1. **Release media only, pinned.** A reviewed pin file, `config/privileged-pins.toml` (in this repo, public: versions
   and digests only), names per component and platform: version, signed tag, artifact SHA-256, and the expected signer
   workflow. The updater never takes "latest". A bot may open the pin-bump PR when a release appears (as
   `nixos-lock-update` does); a human or the lead merges it after the canary.
   - sudo-secretspec already publishes signed tags, immutable GitHub releases and build-provenance attestations for
     the Linux tarball, the `.deb` and the Homebrew bottle (`packaging/README.md`). Verify with `sha256sum -c`,
     `gh attestation verify --repo frdminc/sudo-secretspec --signer-workflow ...` and
     `gh release verify-asset <tag> <file>`.
   - sudo-ask has no release media: it ships as files in site-public. Its lane needs a tagged site-public release
     (`ops-release.json` exists, `just ops-release-*` tooling exists) with a SHA-256 of `files/sudo-ask-granted` and the
     rendered sudoers drop-in. The non-root parts (client script, dialog app) are user scope and follow the ff stage.
2. **Disposable-boundary canary, in CI, for the exact digest.** Linux: a NixOS VM test in site-public `nixos/tests/`
   (the pattern `ade-nats.nix` already uses) that boots the broker module at the pinned input and runs
   `sudo-secretspec doctor`, a set/get round trip of a throwaway key, and an audit-chain check; plus the existing
   `test-boundary` build (`/opt/sudo-secretspec-test`, its own identity) on a throwaway runner. macOS: a GitHub macOS
   runner (or a Tart VM on a Mac, `skills/tart`) installs the pinned bottle, runs the same checks, and for sudo-ask runs
   `sudo-ask-grant-setup.sh` against a temporary prefix plus the helper's denylist self-test. The canary result is
   recorded next to the pin (run URL + digest). No canary pass for the exact digest: no apply.
3. **Apply.** vps-hub: the pin is a flake input lock; `nix flake update` excludes `sudo-secretspec` (the weekly
   workflow updates the other inputs only), and the pin-bump PR moves it; the nightly `switch` applies it. That is
   root, but through the declared module, not an agent. Mac: everything up to the root step runs unattended (download,
   verify, canary result present, snapshot, backup run); the root step itself (`install-or-upgrade.sh` + broker
   activation, or `sudo-ask-grant-setup.sh --live`) shows **one** Touch ID dialog, at a time chosen by the quiet gate
   (C.5) while the operator is present (HID idle under 5 minutes, inside working hours), announced by one
   `hermes-ping`. Recommendation: do not build a root LaunchDaemon that upgrades the broker with no human: it would be
   a new root trust anchor that can replace the boundary it exists to protect (G.7).
4. **Snapshot before.** `sudo-secretspec-backup` on-demand capture (`backup.py once`) and its status; keep the
   previous keg / previous NixOS generation / a root-owned copy of the previous helper and drop-in.
5. **Health checks after.** Broker: `sudo-secretspec doctor`, `sudo-secretspec check` against the canary key, the
   backup daemon's public status, one real `sudo-secretspec get` of a non-secret probe key by an agent identity.
   sudo-ask: `just sudo-ask-grant-check` (no diff), `sudo-ask --status`, `approval-gate status`, the helper self-test.
6. **Automatic rollback on a failed health check.** Broker: previous keg via `install-or-upgrade.sh <previous
   version>`, or the previous NixOS generation; helper: `sudo-ask-grant-setup.sh --rollback --live`. Re-run the
   health checks, write `update-auto.hold`, ping. A rollback that also fails is the one event that pages loudly
   (every agent's secret resolution depends on it: the 2026-11-19 outage).
7. **Who may trigger.** Only the per-host updater, only for a pin on `master`, only with a canary record for that
   digest; never a lead or worker ad hoc.

What "sudo-ask is old on mac" most likely is: the root helper or the dialog app, because the client script follows the
ops checkout while the helper changes only on `just sudo-ask-grant-setup` and the app only on `just deploy-mac`. Stage 7
will name which part differs; the fix today is the attended `just sudo-ask-grant-check` then `just sudo-ask-grant-setup`
on the mac console.

## E. Reaching other hosts

The pull model removes the need for cross-host dispatch for routine updates. Cross-host reach is still needed for
three things:

1. **Status.** Read-only today, two routes: `paseo --host <url> daemon status|schedule ls|plugin ls|provider ls` (used
   for section A; Paseo-level facts only) and, once C.7 lands, the `ade_update` beacon block over NATS for everything
   else. No SSH.
2. **Bootstrap** (a host that has no updater yet: mac, bigmac). One run of `bin/ade-sched reconcile --yes --name
   update-auto` on that host. Routes, best first: the operator or a lead already on that Mac runs it; a lead on
   another Mac uses its existing Mac-origin SSH (`{bigmac, mac} → ...`, fleet-load-distribution II); from vps-hub there
   is no route today. `paseo --host mac schedule create` could start an agent on mac that runs it (the host grants
   `automation.manage`), but that is a paid model run and a write on another host, so it needs the operator's yes
   (G.9).
3. **"Update now"** (after an urgent fix). Add two allowlisted verbs to the planned Phase 2 Core NATS RPC
   (`ade.fleet.v1.exec.<host>`, fleet-load-distribution IV.A): `update.status` and `update.run-now` (no arguments
   beyond a stage list from a fixed set). The target runs its own updater with its own gates; the caller never runs
   code there.

The `route_agent.py` / `ade-worker-run` gap (a vps-hub lead cannot place a worker on a Mac:
`no_phase1_transport_from_linux`, `no_beacon`) is the same Phase 2 transport and is not needed for updates. The
`no_beacon` half is separate: it means mac's beacon was not readable on vps-hub; check that mac's `load-watch` publishes
through `coord.sock` once mac's checkout is current. SSH from vps-hub to mac fails host-key verification; that is
deliberate ("zero broad SSH keys on vps-hub", fleet-load-distribution IX.12) and this design does not change it.

## F. Phased plan (small PRs)

| # | Repo | PR | Needs |
|---|---|---|---|
| F1 | `frdminc/djbclark-ade` | this design doc + queue item | merge |
| F2 | `frdminc/djbclark-ade` | `ade-update-auto --inventory --json` (stage 1 only, read-only) and the beacon `ade_update` block; `ade-fleet status` versions view | merge |
| F3 | `frdminc/djbclark-ade` | catalog `update_owner` per OS, aiuse source/`update_argv` fix, `ade-install update` refuses non-`ade` owners | merge |
| F4 | `frdminc/djbclark-ade` | `bin/ade_ff_checkout.py` (shared collision check), `ade-update --to <sha>`, extra checkouts, soak/ring gate, hold file, event dedupe, `com.djbclark.ade-update-auto.plist` with `chosen = false` | merge; switching on is G.1/G.2 |
| F5 | `frdminc/djbclark-ade` | fold `ade-sched reconcile` (after #1510) and `ade-tool-updates` into stages 5 and 6; retire the separate 04:30 timer | #1510 |
| F6 | `frdminc/djbclark-ade` | stage 8 quiet gate (C.5) as a read-only `--gate-only` check first; then the restart action | G.3 |
| F7 | `frdminc/site-djbclark` (site-public, `~/ops/site-public-djbclark`) | `systemd.services.paseo.restartIfChanged = false`, polkit rule for `systemctl restart paseo.service`, reboot policy; exclude `sudo-secretspec` from the weekly `nix flake update`; sudo-ask dialog rebuild after ff | operator yes (order 11), G.4, G.6 |
| F8 | `frdminc/sudo-secretspec` and site-public `nixos/tests/` | canary jobs for the exact release digest (NixOS VM test, macOS runner), canary record format | operator yes (order 11) |
| F9 | `frdminc/djbclark-ade` + site-public | privileged lane: `config/privileged-pins.toml`, verify, snapshot, attended-root apply, health checks, rollback | **order 12 amendment** (G.6, G.7) |
| F10 | per host, no PR | bootstrap: `ade-sched reconcile --yes` on mac and bigmac (installs `context-budget` and, once chosen, `update-auto`) | G.9 |
| F11 | `frdminc/djbclark-ade` | NATS `update.status` / `update.run-now` verbs with the Phase 2 RPC | fleet Phase 2 |

## G. Operator decisions needed (recommendation first)

1. **Turn on the scheduled per-host updater** (`update-auto`, stages 0 to 7 and 9 to 10; restart-class stays report-only
   until decision 3) on vps-hub, mac and bigmac, rings vps-hub → non-interactive Mac → interactive Mac, 12-hour soak.
   Recommended: yes. Alternative: check-only everywhere (today's state).
2. **Make the updater the designated ff-only promoter** (order 9 exception (b)) for `~/src/djbclark-ade`,
   `~/ops/site-public-djbclark`, `~/ops/site-private-djbclark` and `~/ops/stayturgid`, refusing on any local work or
   divergence. Recommended: yes for all four. Alternative: djbclark-ade only.
3. **Unattended Paseo daemon restarts at passive quiet** (no running agent, no pending card, operator idle 30 minutes,
   inside 03:00 to 08:00 local), never sending quiesce messages, deferring up to 3 nights then asking. Recommended:
   yes, vps-hub first. Alternative: every daemon restart attended.
4. **vps-hub: stop `nixos-upgrade` from restarting Paseo** (`restartIfChanged = false` + polkit restart through the
   gate) and **move kernel reboots behind the same gate** (`allowReboot = false`; the updater requests the reboot).
   Recommended: yes to both (site-public change, order 11). Alternative: keep restarts, but at least set the window to
   the operator's night.
5. **Mac Paseo.app fork swaps stay attended** until `paseo-local-upgrade`'s native-maintenance hold lifts.
   Recommended: yes (no change). Alternative: none safe today.
6. **Amend order 12 for a privileged lane:** pinned release media, CI canary on a disposable boundary for the exact
   digest, snapshot, health checks, automatic rollback; on vps-hub take `sudo-secretspec` out of the weekly blanket
   `nix flake update` and move it only by reviewed pin PR. Recommended: yes. Alternative: keep both the vps-hub blanket
   bump (unattended, no canary) and the Mac manual installs as they are.
7. **Fully unattended root apply on the Macs** (a root LaunchDaemon upgrading the broker and the sudo-ask helper with no
   Touch ID). Recommended: no; keep one Touch ID at a quiet, announced time. Alternative: yes, with the lane above.
8. **aiuse on Linux from its PyPI release** (`uv tool install aiuse`) instead of `file:///home/djbclark/src/aiuse`, so
   the updater can move it. Recommended: yes. Alternative: keep the checkout install and add an ff + reinstall step.
9. **Bootstrap mac and bigmac** by one `ade-sched reconcile --yes` run on each, done by the operator at the console or
   by a lead already on that Mac. Recommended: yes. Alternative: a one-time `paseo --host mac schedule create` from
   vps-hub (a paid agent run on another host).
10. **Ping policy:** one `hermes-ping` per (host, stage, outcome, target) event, clean runs silent, deferrals pinged on
    the 3rd night only. Recommended: yes. Alternative: a daily digest line per host.
