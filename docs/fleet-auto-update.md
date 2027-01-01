# Fleet auto-update: keep every Paseo / djbclark-ade box current without a human (design, 2026-12-17)

**Status: design only.** Nothing here is built, installed or switched on. The operator ruled on section G on 2026-12-17 (G, "Operator rulings"); each ruling takes effect only as its phase (F) ships. Every change outside `djbclark-ade` needs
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
| ADE scheduled jobs | `bin/ade-sched reconcile --yes` from `config/ade.toml [install.jobs]` | manual | 9 `com.djbclark.*` timers present (load-watch, deadline-sweep, aiuse-sample, ade-progress, pr-policy, ade-tool-updates, harden-check, keys-check, ade-update-check); no `update-auto`; PR #1510 (systemd admission) merged on `master` after this reading (de0fc3f36) | not readable for launchd | not readable |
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
   reconcile gained systemd admission with #1510 (merged 2026-12-17), but no Linux host has run it since.
4. **vps-hub restarts Paseo with no quiet gate.** A `paseo-nix` bump reaches the host through the weekly lock workflow;
   the nightly `switch` (04:00 to 04:45 UTC, 23:00 to 23:45 New York) restarts `paseo.service` because the unit has no
   `restartIfChanged = false`, and `KillMode=control-group` ends every agent. `allowReboot = true` (03:00 to 05:00 UTC)
   does the same on a kernel change. Order 1 and `~/CLAUDE.md` item 5 say restarts must be timed.
5. **The Mac Paseo app has no unattended path,** by design (`paseo-local-upgrade` holds automated apply until a
   native maintenance API exists). That is correct today; it means "Paseo current on the Macs" stays attended.
6. **The privileged layer is split two ways.** On vps-hub the broker was updated unattended until 2026-12-17 (all
   flake inputs bumped weekly; the gate was "it builds"), with no disposable-boundary canary, which conflicts with
   order 12. **Closed for `sudo-secretspec` on 2026-12-17 in site-public:** commit `988a460` makes the weekly job hold
   the `sudo-secretspec` input. Holding the source rev alone was not enough, because the input followed the root
   `nixpkgs`, so every weekly nixpkgs bump rebuilt the broker binary. Commit `4804a3a` therefore adds an input
   `nixpkgs-broker`, pinned by rev (`1a679097`, that day's root rev, so the deployed broker path did not change), which
   `sudo-secretspec` follows; the workflow holds both inputs and fails if the evaluated
   `config.services.sudo-secretspec.package.outPath` changes across the update. Checked with `nix eval`: moving the
   root nixpkgs leaves the broker path alone, moving `nixpkgs-broker` changes it. `4804a3a` was promoted to
   `deploy-vps-hub` on 2026-12-17 and applies at the 04:00 UTC run. **Still open:** the same weekly
   `nix flake update --flake ./nixos` moves `paseo-nix` (the daemon every agent runs in) and `rex` (a third-party
   mutable tarball, `https://pkgs.superlogical.com/rex/nix/stable.tar.gz`) with no soak (F7). On the Mac,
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
| 2 | soak / ring gate | 1 | Pick a **target commit for every checkout** in C.4 (djbclark-ade and each `~/ops` checkout, the same rule for all): the newest commit on the remote default branch that this host **first saw** in a fetch at least `soak_hours` ago (default 12; the first-seen time per commit is kept in the run record, never taken from the commit date, which an author sets) **and**, for ring 1 and 2 hosts, that a ring 0 host already reported `verified` for that checkout (read from the beacon, C.7). **When no ring 0 report is readable, ring 1 and 2 do not take the commit** (fail closed: `deferred`, and a ring 0 beacon unreadable for 3 nights is one ping); soak alone never admits a commit to ring 1 or 2. Rings: 0 = vps-hub, 1 = a non-interactive Mac, 2 = the interactive Mac (`ade-fleet interactive show`). Ring 0 cannot exercise the Mac-only parts of a checkout (vps-hub has no `sudo-ask`, no `approval-gate` use, no dialog build), so its `verified` for site-public means only "the Linux parts passed": a ring 2 host also needs a ring 1 Mac's `verified` for that target (none readable: ring 2 does not take it). Exception, so ring 2 cannot stall forever: when **no ring 1 host is online** (`paseo host ls` on the ring 2 host shows none `connected`; today bigmac is the only ring 1 host and is offline), ring 2 may admit a commit on ring 0's `verified` plus the soak, and one ping per target says so ("ring 2 admitted <checkout> <sha> without ring 1"); the Mac-only parts then get their first real test on ring 2. A ring 1 host that is online but whose beacon is unreadable still blocks (fail closed), and so does an unreadable ring 0. A wrong or forged `verified` in a beacon can only let a commit through after the 12-hour soak, never skip the soak; that is accepted. A host with `update-auto.hold` stops here. |
| 3 | checkouts | 2 | `ade-update` apply to the **target commit** (needs a small `--to <sha>` option, which refuses unless the sha is a descendant of HEAD and an ancestor of the fetched remote default branch; today it takes the fetched tip), then each extra checkout (C.4) to its own target commit. |
| 4 | links | 3 | Part of `ade-update` apply already: `skill-everywhere` relink, `BIN_LINKS`, `~/.claude` links (`--fix-links` when `--check` reports link rows only), the graft helper copy. |
| 5 | jobs | 3 | `ade-sched reconcile --yes --json` **only** when stage 1's `ade-sched diff` showed drift or stage 3 moved the checkout. On Linux this uses the systemd admission from #1510 (merged). Creates missing Paseo schedules (`context-budget` on mac). |
| 6 | user tools | 0 | `ade-tool-updates --json` (units 10 to 60) and `ade-install update --yes --json` for catalog components whose `update_owner` (C.8) is `ade` on this OS. Keeps the S4 contract: one retry per doctor-failing component, reported, never rolled back silently. |
| 7 | site layer, observe | 3 | Read-only checks owned by site-public, reported, never applied: `host-updates` last result (Mac), `nixos-version --configuration-revision` vs `deploy-vps-hub` (vps-hub), `just sudo-ask-grant-check` (Mac, read-only), `SudoAskDialog.app` staleness (`build.py --if-stale --dry-run` once it exists). Applying them is section D or a site-public job. |
| 8 | restart-class | 3, 6 | Anything that needs a Paseo daemon restart or reload: a new daemon build that is installed but not running (vps-hub after C.5), a changed `ade-*` directory plugin, a plugin update that asks for a restart. Queued in the run record and executed only through the quiet gate (C.5). Mac Paseo.app swaps are **never** done here (B.5); the stage stages and verifies the build with `paseo-local-upgrade` dry-run and reports. |
| 9 | verify | all | `ade-update --check --to <target>` exit 0 (to-build, F4: checks HEAD equals the soaked target and that links, hooks and the plugin fingerprint match it, without comparing to the upstream tip; bare `--check` exits 10 whenever a newer, still-unsoaked commit exists, so it would fail every correctly applied soaked target); `ade-sched diff` clean; scoped `ade-install doctor`; `paseo daemon status` reachable, `daemonVersion`/`forkBuild` as expected, every previously running plugin `running`; load-watch beacon fresh. **Per-checkout smoke checks** for every checkout stage 3 moved, from an argv list per checkout in the overlay (`[update_auto.checkouts.<name>] smoke`). Seed for site-public, all read-only and existing today: `bgrun --version`, `sudo-ask --status` (Mac; documented exit 0 = a grant window is open, 1 = none, so both 0 and 1 pass and only another exit or a crash fails), `approval-gate status` (its exit on a healthy host is confirmed when F4 seeds the list); `hermes-ping` has no dry-run mode, so its smoke check is to-build (F4) and until then only `bash -n`. A failed smoke check is a stage 9 failure for that checkout: an automatic rollback for djbclark-ade, a hold and a loud ping for an `~/ops` checkout (C.4 rule 3, C.6). Writes the "after" half. |
| 10 | report | all | Atomic run record; beacon `ade_update` block (C.7); at most one `hermes-ping` per event (C.6). |

### C.4 Primary checkouts: ff-only, never touch local work

The updater acts as the **designated promoter** of AGENTS.md order 9 exception (b): a serialized, clean,
`git merge --ff-only` of a primary checkout, no commit made there. That exception says "approved": the operator's
ruling that turns the job on (G.2) is the approval, recorded in the inventory row's `notes`. Exception (b) covers the
fast-forward only; the djbclark-ade rollback and unhold verbs (rule 3) go beyond it and are approved by G.2 by name.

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
   stay exactly as they are (the shared checkout often carries another session's edit, AGENTS.md order 9). The job
   uses only these git write verbs, all named in G.2:
   - **forward, every checkout:** `git merge --ff-only <target>` (order 9 exception (b)).
   - **automatic rollback, `~/src/djbclark-ade` only:** `git switch --detach <pre>`. Agents never commit in that
     checkout (order 9), so a detached HEAD strands nobody's commits. The branch ref is never moved or rewritten (no
     `reset`), and git itself refuses the switch if a local edit would be overwritten (then: hold and ping only).
     Before the switch the job takes an `ade_claims` claim on the checkout (owner `update-auto`, held until unhold),
     so `ade-git-guard` refuses any other git write there for the length of the hold.
   - **unhold, `~/src/djbclark-ade` only:** refuses unless HEAD still equals the recorded rollback commit `<pre>`,
     no path that the return switch or the fast-forward would change is modified, staged or untracked (the C.4
     collision check, scoped to those paths, not the whole tree), and stage 2 finds a soaked target strictly newer
     than the commit that
     was rolled back (the fix). Then `git switch <default branch>` and `git merge --ff-only <target>` in one stage,
     stage 4, and the claim is released. Otherwise it stays detached and held; a hold still in place after 3
     days sends one ping naming what blocks the unhold.
   - **The `~/ops` checkouts get no automatic checkout rollback.** Agents commit there in place (`~/CLAUDE.md` item
     21), and `git-commit-own` commits before it notices a detached HEAD (it then refuses only the push), so a
     detached rollback would strand their commits and an unhold would orphan them. A failed smoke check there writes
     the hold (no further fast-forward of that checkout on this host) and pings loudly with the bad commit; the fix
     is a revert by the commit's owner, which the next run fast-forwards to after its soak. The bad commit stays live
     on that host until then; soak and ring order (stage 2) limit it to the ring that found it.
4. A refusal is an event (C.6): "site-private on vps-hub: diverged (2 local, N remote); not pulled". The owner fixes it.
5. `~/ops` rule: agents still commit there in place (`~/CLAUDE.md` item 21, pre-ops-promotion). The job takes the
   same `ops_release_lock` flock that `just ops-release-deploy` uses, so it never fast-forwards under a release cut.

### C.4a Collision recovery: owner and loop (operator, 2026-12-20)

**Owner: the djbclark-ade LEAD** (operator via the mac relay agent, 2026-12-20: "ADE lead owns resolving the current
checkout collisions now and recurring collisions in future"). This covers every refusal the updater (C.4 rule 2) or a
manual `ade-update` reports on mac, bigmac or vps-hub, and the ADE-managed parts kept current there: the checkout,
skill links, `BIN_LINKS`, `~/.claude` hook links, the graft helper copy, the `libexec` copies, and `ade-install`
components such as `ade-send-registered` (`ade-user-install link ade-send-registered`; `ade-update` does not create
it). dann is excluded (it runs its own). The LEAD may delegate a host step to an agent on that host, but stays the
owner until the host verifies.

**Basis and limits.** This loop is a **manual LEAD action** under that operator ruling. The restore in step 5 is
order 9 exception (c) (runtime-health maintenance on the real target), limited to paths proven tool-generated in
step 4. It is **not** a verb of the unattended updater: C.4 rule 3's closed list is unchanged. F13 automates
detection only.

The loop, per host, until all three verify:

1. **Detect.** A `refused` stage event (C.6), `ade-update --check` exit 10, or a peer's report names the host and the
   checkout.
2. **Surface.** Record the exact paths (`git status --porcelain=v1 -z`), the HEAD, and the owner of each path: a live
   agent's claim (`ade_claims`), a session that edited it, or a tool that rewrote it (for example graft or Trail
   session-start rewiring). Never guess an owner from the file name.
3. **Claim, then preserve.** Take a short `ade_claims` claim on the checkout first (`--ttl 1`). Then write the backup
   under `~/.local/state/djbclark-ade/collision-backups/<UTC ts>-<host>/` (directory 0700, files 0600; kept 30 days):
   `tracked.diff` (`git diff --binary HEAD` of the listed paths), a copy of every untracked file (these can hold
   local secrets such as `settings.local.json`), and `MANIFEST.txt` (host, HEAD, paths, and the per-path evidence from
   step 4). Never `stash`, `reset`, `clean` or `checkout -f`.
4. **Decide, per path.** Restore a path only when **every hunk** is attributed to the tool, with the evidence recorded
   in the manifest. Examples: the file's blob equals the tool's stock output, or every changed line lies inside the
   tool's managed block (`<!-- graft:start -->` … `<!-- trail:end -->` and the like). A path with any other hunk
   (mixed or unexplained) is left alone for its owner, and the operator is asked if no owner is found. An agent's
   intended change goes through a claimed worktree and a PR (order 9); its owner migrates it. A deliberate local
   override (for example `.claude/settings.local.json`) is documented as one and left alone.
5. **Restore.** Just before the restore, re-run `git diff --binary HEAD -- <paths>` and compare it byte for byte with
   `tracked.diff`; on any difference, abort and go back to step 2. Restore with
   `git checkout --pathspec-from-file=<file> --pathspec-file-nul HEAD --`, where the file lists only tracked paths,
   NUL-separated. `ade-git-guard` refuses a path checkout in an unclaimed shared checkout, and that refusal is
   correct. Release the claim. Tell the owner of any restored path, if there is one, where the backup is. An
   untracked file is left in place, unless it blocks the fast-forward. In that case it is moved (never deleted) into
   the backup directory after its copy is verified, and only when no owner is found.
6. **Update.** Run the supported `ade-update` (ff-only, C.4); its apply step creates missing `BIN_LINKS`.
   `ade-update --fix-links` repairs only the `~/.claude` command, agent and hook links. Install a missing `ade-install`
   component with `ade-user-install`.
7. **Verify, on each of mac, bigmac and vps-hub:**
   1. HEAD equals the target commit.
   2. There is no tracked drift.
   3. `ade-update --check --to <target>` exits 0. A bare `--check` exits 10 as soon as master moves on.
   4. The graft helper's git blob is the same in the checkout, in `~/.claude/helpers/` and in the commit.
   5. `command -v ade-send-registered` resolves to `~/.local/bin`.

   Record the results in the table below and send them to whoever reported the refusal.

Plugin manifest drift, deliberate source or disabled overrides, and changes that need a restart keep their own
rollout gates (C.5, `skills/rollout`); this loop does not restart anything.

**Recurrence: graft/Trail upgrade rewire.** A graft or Trail version bump (from `ade-tool-updates`) rewires the repo
at the next session start. It overwrites the committed graft helper with the stock shim, rewrites `.claude/settings.json`
and `.cursor/hooks.json`, and on mac at 0.31.0 migrated graft to Trail (the `AGENTS.md`/`GEMINI.md` managed block
included). It also replaces the live `~/.claude/helpers/` copy with the stock shim, which drops the PR #827
hardening. This is Carried 47(b)/55 and upstream trailhq/Trail-Code#830. The long-term fix is F13.

Run of 2026-12-20 (first pass; target `bdb350fb`):

| Host | Before | Paths restored | Backup dir | After | `--check` | helper blob (checkout = live = committed) | `ade-send-registered` |
|---|---|---|---|---|---|---|---|
| mac | `6805220a` (121 behind), Trail migration in the tree | 12 tracked, including `AGENTS.md` and `GEMINI.md` (every hunk inside the graft/Trail managed block, checked after the restore from the backup) and 6 deleted graft files; Trail files left untracked | `…/20261220T025321Z-mac/` | `bdb350fb` | 0 (bare `--check`, run right after; the apply created the missing `ade-new-worktree` bin link) | `2d061c17` | `~/.local/bin` |
| bigmac | `bdb350fb`, refused on the graft helper | 4 tracked | `…/20261220T024935Z-bigmac/` | `bdb350fb` | 0 | `2d061c17` | `~/.local/bin` |
| vps-hub | `bdb350fb`, refused on the graft helper | 5 tracked (adds `skills/graft/SKILL.md`); `settings.local.json`, `uv.lock` and `error.log` kept untracked | `…/20261220T024418Z-vps-hub/` | `bdb350fb` | 0 | `2d061c17` | `~/.local/bin` |

Before this run, all three hosts' live `~/.claude/helpers/` graft hook was graft's stock shim, not the hardened
committed copy. This first pass predates the rules above: it backed up before claiming, did not re-compare before
the restore, and checked the managed-block evidence after the restore rather than before it. Its backups were
made 0700/0600 afterwards.

#### F13 drift detection design

The operator chose on 2026-12-29 to retain ADE-managed hardened Graft wiring on mac, bigmac and vps-hub.
Recovery receipts confirm the tracked files and installed helper were restored on all three hosts.
An ordinary version refresh can change the wiring independently of the automatic handover decision, even
without Trail on the executable search path. A clean check immediately after an upgrade can precede
the rewrite at the next startup.
[Fleet recovery receipts](https://github.com/frdminc/djbclark-ade/issues/1412#issuecomment-8175024231),
[Mac recovery receipt](https://github.com/frdminc/djbclark-ade/issues/1412#issuecomment-8181666901).

On 2026-12-30 the vps-hub updater installed Graft 0.34.1 at 04:30 UTC. At 04:59–05:00 UTC
the primary checkout and a linked review worktree each acquired 12 changes and the installed
helper reverted to the stock shim. In this release, `reconcileWiring` refreshes a stale stamp even
when `shouldMoveToTrail` returns false. During refresh, `wiringName` selects Trail if
`repoWiredForTrail` sees the tracked `.trail/hook.cjs`. Setting `GRAFT_NO_TRAIL_SWITCH=1`
alone therefore leaves this path open. A six-case disposable check of 0.34.1 used an empty search
path, disabled handover, a simulated Claude host and a recording callback in place of the writer.
With a missing or 0.33.1 stamp, the callback selected Trail with the inert hook present and Graft
without it. A current stamp suppressed refresh in both cases. Test both refresh and handover when
evaluating an upstream fix.

1. Add a check after a Graft or Trail upgrade and reuse it in a scheduled host check. Enumerate the
   canonical checkout and its registered linked worktrees. Compare the tracked wiring to each checkout's
   own recorded revision and examine the installed helper separately against the canonical committed blob.
   Report missing or unreadable targets explicitly. A dirty path is evidence for triage and needs
   per-hunk attribution before any restore under C.4a.
2. Track a separate episode for each host and target path. Each checkout and the installed helper
   are independent targets. Persist episode state across checks. A dirty worktree cannot suppress
   a later alert for a replaced helper. Retire only the target that a successful comparison found
   clean. Missing, unreadable or skipped targets and failed enumeration leave open episodes intact.
3. Preserve the first observation in a private C.4a backup with host, target, revision, affected
   paths, expected and observed evidence, and the helper bytes when available. Keep raw diffs and
   contents on the host. If collection fails or the source changes, mark the backup incomplete,
   alert immediately and retry on subsequent checks in the same episode. Preserve partial evidence
   and append the successful capture separately. Never overwrite the first capture.
4. Notify the lead with the target, summary, backup location and completeness. Deduplicate identical
   findings only after successful notification. Retry failed delivery. Preserve and report new drift
   within an episode, including additional affected paths, and send one update when an incomplete
   backup succeeds. Require manual C.4a attribution and recovery for every restore.
5. Test disposable Linux and macOS primary and linked checkouts with ordinary edits, wiring
   replacement, missing files and matching or replaced helpers. Keep one worktree dirty while the
   helper drifts, then clean only the helper and replace it again. Expect independent alerts for
   both helper incidents. Simulate a failed backup, a mid-copy change, unreadable input, failed
   notification and a process restart. Verify retries preserve evidence, repeated observations stay
   quiet after delivery, and only a successful clean comparison resets that target.

The [upstream managed-wiring request](https://github.com/trailhq/Trail-Code/issues/711#issuecomment-8182773397)
asks automatic upkeep to preserve ADE's files at both SessionStart and MCP startup, with missing,
current and stale stamps. Manual graph queries and explicit setup remain available. Treat
[upstream PR #878](https://github.com/trailhq/Trail-Code/pull/878) as progress on refresh scope until
a release demonstrates that both startup paths preserve managed wiring. The existing handover
opt-out alone is insufficient. Revisit migration through [Carried 179](queue.md#carried) after
disposable verification and a rollback rehearsal.

### C.5 Paseo upgrades and the quiet gate

Never mid-turn, never during the operator's work, never by interrupting anyone. The unattended path uses a
**passive** gate: it waits for quiet, it does not create quiet. `ade-tell-all-local run`/`quiet` (which messages
agents and asks them to pause) stays for attended rollouts (`skills/rollout`).

An idle agent is not the same as no work. On vps-hub `paseo.service` runs with `KillMode=control-group`, so a restart
ends **every process in the daemon's cgroup**: a Claude `run_in_background` shell (a `bgrun` test, a `wait-file`
waiter), a background Agent-tool sub-agent, a long command in a Paseo terminal, a `gh-pr-wait` listener. Killing those
discards paid work (`~/CLAUDE.md` item 9). The gate therefore checks processes, not only agent status. Any reading
that fails or cannot be parsed counts as busy (fail closed).

Gate, all true:

1. Inside the host's maintenance window (default 03:00 to 08:00 local; per host in the overlay).
2. `paseo ls -g --background --json` on this daemon: no agent `running` or `initializing` (the existing
   `ade-update-auto` mid-turn rule), no pending permission or question card (`paseo permit ls --json`), no
   `ade.nosteer_until` lease in force.
3. No standalone TUI or Hermes turn on the host (`ade-tell-all-local plan --quiet --json`, which only reads).
4. Operator idle: on the interactive Mac, HID idle time (`ioreg -c IOHIDSystem`) at least 30 minutes; any host that
   `ade-fleet interactive show` names as interactive must also be idle. vps-hub: no operator terminal attached to a
   Paseo terminal in the last 30 minutes (Paseo terminal list).
5. **No background work in the daemon's process tree.** vps-hub: read the cgroup named by
   `systemctl show -p ControlGroup paseo.service` (its `cgroup.procs`, recursively) and walk the tree. Allowed: the
   daemon's main PID, each idle agent's provider process (the TUI/ACP CLI Paseo started) and the MCP server children
   that provider started at session start, matched by executable against an allowlist in the overlay
   (`[update_auto.quiet] allowed_exes`). Any other process (a shell, `bgrun`, a test runner, `gh`, `sleep`, a waiter,
   a sub-agent's CLI) means busy. Mac: the same walk over the process tree under the Paseo app's daemon. The walk
   is read-only (`/proc`, `ps`).
6. **No other registered work:** no Paseo terminal with a running foreground command; no held `bgrun` slot; no
   active `bin/deadline` registration; no Agent-tool sub-agent whose report says `STATUS: working` with no `.done`
   (the `ade-subagent-stalls` scan, read-only); no `gh-pr-wait` listener. **Residual:** a Claude Agent-tool
   sub-agent runs inside its parent's process, so item 5 cannot see it, and one launched without the dispatch footer
   has no report stub. Mitigation: also count as busy any sub-agent transcript
   (`~/.claude/projects/*/<session>/subagents/*.jsonl`) written in the last 10 minutes (a read-only mtime check);
   the Agent-tool footer hook already gives most launches a stub. A sub-agent that is silent for 10 minutes and has
   no stub can still be killed; that is accepted and the post-restart ping names the parent sessions.
7. No Paseo schedule on this daemon is due within the next 30 minutes (`paseo schedule ls --json`), and no ADE
   launchd/systemd job (`ade-sched` ledger) that starts an agent is due within it.
8. The standing watcher is told first (`load-watch watcher show`), so the restart is not read as an incident. When
   the watcher itself runs on the daemon being restarted, it is covered by items 2 and 5 (it must be idle) and is
   told by the post-restart ping instead.

**Order of the restart:** (a) take a reading of 1 to 8; (b) pause every active Paseo schedule on this daemon
(`paseo schedule pause`, ids recorded in the run record); (c) take a **fresh** reading of 1 to 8 and abandon unless
it passes and was taken within 5 s of (d); (d) restart; (e) verify (stage 9); (f) resume the paused schedules
(a crashed run leaves their ids in the run record, and the next run resumes them first). There is **no admission
block for incoming messages or cross-host dispatch**: Paseo has no maintenance API to refuse new turns, so a queued
`paseo send` from another host, or a dispatch, that starts a turn in the seconds between (c) and (d) is killed. That
residual window is accepted only because it is a few seconds long; stage 9 lists any agent whose status moved to
`error` or `closed` across the restart and pings it as an event. When Paseo ships the maintenance API that
`paseo-local-upgrade` already waits for, (b) also pauses message intake.

If the gate fails, the stage is `deferred` (exit 6, existing contract) and retried inside the window. After **3
consecutive nights** deferred, one ping asks the operator to pick a time (`/steps` through the lead), and nothing is
forced.

**Order 12 (shared runtime).** Order 12's last sentence covers the Paseo daemon, its hooks, `bgrun` and `load-watch`:
they are swapped "only with explicit approval and a tested rollback". G.1 to G.3 are that explicit approval, for the
swaps they name; each takes effect only after its rollback (C.6) has passed once in rehearsal (in CI where possible,
then once attended on the host).

Per host:

- **vps-hub.** Split "install" from "restart". In site-public `nixos/vps-hub/configuration.nix`, set
  `systemd.services.paseo.restartIfChanged = false`, so `nixos-upgrade` switches the package but leaves the running
  daemon alone (the NixOS upgrade unit uses the same setting on itself). The updater's stage 8 sees that the running
  `ExecStart` store path differs from the current unit file and restarts `paseo.service` through the gate.
  Permissions are not a gate on vps-hub: `djbclark` is wheel and NOPASSWD there (site-public
  `nixos/vps-hub/sudo-secretspec.nix`), so every agent can already restart Paseo or reboot, and no polkit rule can
  make "only the updater may restart" true. The design therefore makes the gated path the **only supported** path,
  not the only possible one: a root-owned oneshot unit, `paseo-maintenance.service` (site-public), that runs the gate
  check itself (as `djbclark`, through `runuser`), records the running `ExecStart` store path and the current system
  generation, restarts, runs the stage 9 Paseo checks, and on failure rolls back (C.6) and writes the hold. The
  updater only starts that unit. Kernel reboots: the stock `system.autoUpgrade` module has no hook for a custom gate
  before its reboot, so set `allowReboot = false` and give the same unit a reboot mode behind the same gate, or leave
  reboots attended (decision G.4).
- **mac / bigmac.** The fork app swap stays attended (`paseo-local-upgrade`, its own holds, its own rollback), and so
  does any other daemon restart on a Mac (an `ade-*` plugin reload included): G.3 covers vps-hub only.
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
| `~/src/djbclark-ade` | yes, only when stage 9 (or its smoke checks) fails, HEAD is still exactly the commit the job moved to, no claim by another owner, and `git status --porcelain` matches the reading taken before the move | take the hold claim, then `git switch --detach <pre>` (C.4 rule 3; no `reset`, the branch stays where it is; if git refuses, hold and ping only). Then, in order: **re-run stage 4** from the restored tree (relink skills, `BIN_LINKS`, `~/.claude` hook links, the graft helper copy), so no link made by the bad commit points at a removed file; check links, hooks and the plugin fingerprint with `ade-update --check --to <pre>` (to-build, F4, the same option stage 9 uses: no fetch, no upstream comparison, and it accepts a detached HEAD equal to `<pre>`; today's `--check` stops on a detached HEAD with "has no upstream", `bin/ade-update` `update()`), which must exit 0, else ping loudly "links broken"; write `update-auto.hold` naming `<pre>` and the rolled-back commit |
| `~/ops` checkouts | no (agents commit there in place) | hold and a loud ping naming the bad commit; its owner reverts it upstream (C.4 rule 3) |
| ADE jobs | yes | after the checkout rollback and relink: `ade-sched` ledger, reconcile back to the restored checkout's inventory |
| user tools | no (S4 contract) | one retry, then reported; the evidence file names the previous version for a manual pin |
| Paseo daemon, vps-hub | yes, inside `paseo-maintenance.service` (C.5), when the stage 9 Paseo checks fail after the restart | before the restart the unit records the running `ExecStart` store path. On failure it picks the **newest system generation whose `paseo.service` `ExecStart` equals that recorded store path** (`nix-env --list-generations -p /nix/var/nix/profiles/system`, reading each generation's `etc/systemd/system/paseo.service`), never simply "the previous one" (deferred restarts can leave several nightly generations that all carry the new build); if none matches, it refuses and pages. It switches with `nix-env -p /nix/var/nix/profiles/system --switch-generation <gen>` and `<gen>/bin/switch-to-configuration switch` (this also rolls back anything else that changed since, which is accepted), then runs **`systemctl restart paseo.service` explicitly**, because with `restartIfChanged = false` the switch alone leaves the bad daemon running. It verifies the recorded running path, reruns the Paseo checks, and holds the failed Paseo build. Revert the affected Paseo input on `deploy-vps-hub` through protected promotion so later switches keep the known-good daemon while unrelated updates continue. Apply the rollback policy below. A rollback whose checks also fail pages loudly. Rehearsed before G.3 takes effect: in a NixOS VM test (the `nixos/tests/` pattern) with a deliberately broken daemon build and two deferred generations, asserting that the recorded store path is the one running afterwards; then once attended on vps-hub |
| Paseo daemon, after an `ade-*` plugin or checkout change | yes | checkout rollback (row 1), then one more gated restart through the same unit |
| Paseo app, Mac | n/a (attended) | `paseo-local-upgrade --rollback --apply` |
| privileged | section D | |

**Host update holds (operator ruling, 2026-12-25, [#1935](https://github.com/frdminc/djbclark-ade/issues/1935)).**
Scope a hold to the failing component or its candidate build so unrelated updates, including OS security
updates, continue. Never create or re-place `/var/lib/hermes-migration/upgrade.hold` or stop
`nixos-upgrade.timer` outside a live rollback. If a live rollback needs a temporary pause, clear it and
restore the timer before leaving the rollback. Keep the failed component on its known-good input through
protected promotion. Never repoint the `hermes-held-staging` GC root on ordinary deploys.

Reporting:

- Run record: `~/.local/state/djbclark-ade/update-auto.json` (exists; extend with `stages[]`, `before`, `after`,
  `target_commit`, `ring`, `deferred_nights`), atomic replace, 0600, plus one JSON line per run in
  `update-auto.jsonl`.
- `hermes-ping` (`~/CLAUDE.md` item 12): **one line per event**, event key `(host, stage, outcome, target)`, deduplicated
  through the run record, so a nightly repeat of the same refusal is not re-sent. Events: a stage `failed`; a `refused`
  checkout (first time per target); an automatic rollback; a hold written; the 3rd consecutive deferral; a privileged
  component that drifted from its pin (section D). A clean run sends nothing; a successful **restart** sends one line
  (it is a visible event). Full URLs, never `repo#N`.

**Shipped as F4 (2026-12-18, PR #1632).** Per-host staged checkout promotion, rollback, and unhold guard:

- **Operator usage:**
  - `bin/ade-update-auto --promote [--repo PATH] [--json] [--ring {0,1,2}] [--soak-hours H] [--no-fetch] [--ops-release-lock PATH] [--overlay PATH] [--state-path PATH] [--ops-dir PATH] [--hold-file PATH]`
    runs preflight, checkout inspection, 12-hour local first-seen soak + fail-closed ring gate, fast-forward promotion (`git merge --ff-only --no-autostash`), stage 9 verification + overlay smoke checks, detached-HEAD rollback/hold (`djbclark-ade` only), and deduped pings. Human-readable output prints the effective `ring=<N>`.
  - `bin/ade-update-auto --unhold [--repo PATH] [--json] [--to SHA] [--confirm-unhold] [--ring {0,1,2}] [--soak-hours H] [--no-fetch] [--overlay PATH] [--state-path PATH] [--hold-file PATH]`
    clears a detached-HEAD `djbclark-ade` rollback hold only when HEAD equals `<pre>`, a soaked and ring-verified fix strictly newer than the rolled-back commit exists, no scoped collisions exist, and post-unhold relink/check passes. Non-detached (`ops` or manual) holds require explicit `--confirm-unhold`.
  - `bin/ade-update --to <40-hex-sha>` fast-forwards strictly to the validated commit (`--no-autostash`); `bin/ade-update --check --to <40-hex-sha>` verifies HEAD/links/hooks/plugin fingerprint offline with no fetch (accepting detached HEAD when equal); `--allow-detached` relinks from a detached rollback tree when HEAD equals `--to`.
- **Exit codes (`bin/ade-update-auto`):** `0` ok / current / held / disabled / `already_running` (run-level lock held); `2` usage error or non-detached `--unhold` without `--confirm-unhold`; `4` checkout/verify/overlay/rollback failure; `5` observe-only default mode; `6` deferred (mid-turn busy/unknown fleet, soaking, ring gate blocked, `ops_release_lock` unconfigured/held, or state-lock timeout).
- **Locks, state keys, and files:**
  - Run-level flock `<state-dir>/update-auto.lock` serializes concurrent `--promote` and `--unhold` runs (kernel-released on crash; held lock exits `0` with `status="already_running"`). Sibling `<state>.lock` serializes atomic read-modify-write updates to `update-auto.json`; run summaries append to sibling `update-auto.jsonl` (mode `0600`).
  - State keys in `update-auto.json`: `schema_version`, `updated_at`, `repo`, `ring`, `status`, `target_commit`, `stages`, `first_seen`, `sent_events`, `hold`, `hold_record`, `deferred_nights`, `ring0_unreadable_nights`, `apply_seq`, `before_locked`, `before`, `after`, `last_run`, `ade_update`.
- **Fail-closed configuration (`[update_auto]` in canonical config or `--overlay` TOML):**
  - `ops_release_lock = "<path>"` (or CLI `--ops-release-lock PATH`): required to fast-forward any `ops` checkout (C.4 rule 5). When unconfigured, `ops` checkouts are deferred with `reason="ops_release_lock_unconfigured"` and never fast-forwarded.
  - `ring0_hosts = [...]` / `ring1_hosts = [...]`: configurable ring membership (defaults `["vps-hub"]` and `["bigmac"]`). Unknown hosts on any OS fail closed to ring `2`.
  - Ring 2 online-peer detection parses the real `paseo host ls --json` schema (`enabled is True`, `status == "online"`, host name from `label` with `targetDescription`/`serverId` fallback) and fails closed to `ring1_online_status_unknown` on non-empty unknown/unmappable rows. Ring verification requires strict `last_run.outcome == "verified"`.
  - `[update_auto.checkouts.<name>] smoke`: list of argv lists or `{ argv = [...], ok_rcs = [...] }` tables run in stage 9.
  - Automatic rollback refuses when the pre-move `git status --porcelain` snapshot is unavailable (holds and pings instead). Event dedupe never records failed/missing `hermes-ping` deliveries and persists `sent_events` across state-lock timeouts.
- **Schedule / `config/ade.toml` deferral:** `config/launchd/com.djbclark.ade-update-auto.plist` ships with `chosen = false` (`StartCalendarInterval` 05:15 local, `RunAtLoad = false`). Linking the plist path on `[[install.jobs]] name = "update-auto"` in `config/ade.toml` is intentionally deferred to a post-#1614/#1583 follow-up (and enabling requires G.1/G.2).

### C.7 Fleet view

Add an `ade_update` block to the load-watch beacon (`~/.local/state/load-watch/beacon.json`, published on
`ade.fleet.v1.health.<host>` through `coord.sock`, [fleet-load-distribution.md](fleet-load-distribution.md) IV.E):
`ade_head`, `ops_heads{}`, `paseo{version, fork_build, running_store_path_matches}`, `tools{}` (the section A columns),
`privileged{component: {version, pin_ok}}`, `last_run{ts, outcome, target_commit}`, `hold`. Small (under 2 KB), no
secrets, copied from the run record (the beacon never runs probes). `ade-fleet status` gets a `versions` view. This is
also how ring 1 and 2 read ring 0's `verified` (C.3 stage 2).

**Shipped as F2 (2026-12-18, PR #1566).** What is live is stage 1 only, read-only, and it exits 0:

- `bin/ade-update-auto --inventory [--json] [--no-fetch] [--no-write-state] [--state-path P] [--ops-dir D] [--hold-file F]`
  reads the djbclark-ade checkout, the `~/ops` primary checkouts (`git fetch --quiet` of the remote-tracking refs only),
  `ade-update --check`, Paseo `daemon status` / `plugin ls`, the section A tool versions and the hold file. It is
  mutually exclusive with `--apply` / `--apply-checkout` and installs, restarts and links nothing. `ade-install doctor`
  and `ade-sched diff` run only when `--repo` is the canonical checkout. `--no-fetch` skips the fetch,
  `--no-write-state` skips the record, `--state-path` / `--ops-dir` / `--hold-file` override the default paths.
- **The privileged components are never executed to learn a version (2026-12-18, review of #1566; order 12).**
  `sudo-ask` has no `--version` (any other argument opens a Touch ID approval dialog), and `sudo-secretspec` is the
  live broker. Their `privileged{}` row is read from the install path (a nix store output or a Homebrew keg) and is
  `unknown` when the path carries no version (the `sudo-ask` script in the site-public checkout); the local record
  then also holds `path`, a 16-hex content hash and the `mtime` (not sent in the beacon). Tests prove it with fakes on
  a temp `PATH`: no `sudo-*` process starts.
- **State record.** `update-auto.json` is written under a flock on `update-auto.json.lock` (read, merge and atomic
  write happen under the lock; a concurrent `--apply` is merged, never overwritten with a stale copy). When the lock
  stays held, `--inventory` reports `state_skipped` and still exits 0. The tool chmods 0700 only its own default state
  directory, or a custom `--state-path` directory it created; an existing caller-supplied directory is never chmodded.
- **Receiving side.** `ade-fleet` treats a remote `ade_update` block as untrusted display data: only the seven known
  keys are read, a block over 16 KiB is refused (shown as `-`), and the sender's allow-list builder
  (`load_watch_fleet.build_ade_update_block`) re-applies key patterns, hex-sha and ISO-timestamp checks, secret
  redaction, per-field length caps and the 2 KiB bound; control, C1, format (zero-width, bidi) and line-separator
  characters are dropped. The block is only displayed; no path from it triggers an update.
- `ade-fleet status versions` (also `status --versions`, with `--json`) prints one row per host from the beacon block;
  a host with no block (legacy beacon) shows `-`.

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

1. **Release media only, pinned, one pin source per platform, approved by the operator.** The updater never takes
   "latest".
   - **Linux (vps-hub): the pin is site-public `nixos/flake.lock`**: the `sudo-secretspec` input and the
     `nixpkgs-broker` input it follows (B.6). The identity that matters is the broker's **built out path**
     (`config.services.sudo-secretspec.package.outPath`), because a nixpkgs change alone rebuilds the binary; a
     source rev or `narHash` is not enough. A broker pin PR moves `sudo-secretspec`, `nixpkgs-broker`, or both.
     There is no second copy for Linux.
   - **macOS: the pin is `config/privileged-pins.toml`** in this repo (public: versions and digests only): per
     component, version, signed tag, artifact SHA-256 and the expected signer workflow.
   - A CI check in this repo reads both and fails when the two platforms name different broker versions without an
     entry saying why (so a split is deliberate, never drift).
   - **Every privileged version is approved by the operator**, never by a lead (order 12 makes each broker version
     an operator-approved install; G.6). macOS: the one Touch ID dialog (step 3) names component, version and digest,
     so he approves each version at apply time. Linux: site-public `master` keeps direct commits (operator ruling
     2026-12-17) and djbclark-ade's merge gate does not apply there, so "the operator moves the broker pin" stays a
     rule; what is enforced is the canary at the `deploy-vps-hub` promotion (step 2), and the promotion pings when
     it changes the broker pin, so a move without him is visible. A bot may open the pin-bump PR when a release
     appears (as `nixos-lock-update` does).
   - sudo-secretspec already publishes signed tags, immutable GitHub releases and build-provenance attestations for
     the Linux tarball, the `.deb` and the Homebrew bottle (`packaging/README.md`). Verify with `sha256sum -c`,
     `gh attestation verify --repo frdminc/sudo-secretspec --signer-workflow ...` and
     `gh release verify-asset <tag> <file>`.
   - sudo-ask has no release media: it ships as files in site-public. Its lane needs a tagged site-public release
     (`ops-release.json` exists, `just ops-release-*` tooling exists) with a SHA-256 of `files/sudo-ask-granted` and the
     rendered sudoers drop-in. The non-root parts (client script, dialog app) are user scope and follow the ff stage.
2. **Disposable-boundary canary, in CI, for the exact digest.** Linux: a NixOS VM test in site-public `nixos/tests/`
   (the pattern `ade-nats.nix` already uses) that evaluates and records the broker's out path, boots the broker module at that exact build and runs
   `sudo-secretspec doctor`, a set/get round trip of a throwaway key, and an audit-chain check; plus the existing
   `test-boundary` build (`/opt/sudo-secretspec-test`, its own identity) on a throwaway runner. macOS: a GitHub macOS
   runner (or a Tart VM on a Mac, `skills/tart`) installs the pinned bottle and runs the same checks. For sudo-ask the
   existing seams are `sudo-ask-grant-setup.sh --behaviour-checks` (a fake `sudo`) and `--ticket-checks`; a mode that
   installs into a temporary prefix and a helper denylist self-test **do not exist yet** and are to-build (F8). The
   canary result is recorded next to the pin (run URL + digest). No canary pass for the exact digest: no apply.
   **Where that is enforced.**
   - vps-hub: **nothing enforces it today.** On 2026-12-17 site-public `master` and `deploy-vps-hub` had no branch
     protection and no rulesets, site-public has no merge-marker gate, and the documented deploy (`~/CLAUDE.md` item
     36) is a manual `git push origin master:deploy-vps-hub` that no workflow sees. The Linux lane therefore has a
     **prerequisite to build**, ruled by the operator on 2026-12-17 (the order 11 yes for it): **protect
     `deploy-vps-hub` only**, with a ruleset that allows no direct push, requires promotion by PR or workflow, and
     requires the canary check keyed on the broker's evaluated out path (`config.services.sudo-secretspec.package.outPath`), not only the source rev or `narHash`. `master` keeps direct commits until
     the ops-promotion pilot. `nixos-upgrade` reads only `deploy-vps-hub`, so once the ruleset is on, an un-canaried
     broker cannot reach the host. Sequencing (F7b): apply the ruleset only after the canary check exists (a required
     check that never reports blocks every deploy), and only after the item 36 deploy has moved to that promotion PR
     or workflow.
   - **The Linux lane is closed for `sudo-secretspec` since 2026-12-17** (B.6: `988a460` + `4804a3a`; the weekly
     workflow holds `sudo-secretspec` and `nixpkgs-broker` and fails if the broker out path changes): there is no
     automated privileged apply. Until F7b's ruleset is on, the broker moves only when the operator himself moves one
     of those two inputs and deploys, attended, with this section's canary, snapshot and health checks run by hand
     around it. `paseo-nix` and `rex` still move weekly (B.6, F7); they are shared runtime, not the privileged
     boundary.
   - macOS: the updater itself refuses any pin without a canary record for that digest (step 3), and every apply
     needs the operator's Touch ID, so the Mac lane does not wait for the site-public ruleset.
3. **Apply.** vps-hub, once the step 2 prerequisite is in place: the weekly job holds `sudo-secretspec` and `nixpkgs-broker` and fails on a broker out-path change (B.6,
   shipped 2026-12-17), the operator's pin change moves it, the `deploy-vps-hub` promotion admits it only with a passing canary, and the
   nightly `switch` applies it. That is root, but through the declared module, not an agent.
   Mac: everything up to the root step runs unattended (download, verify, canary record present). The root step has its
   own **privileged gate**, separate from the Paseo quiet gate of C.5 (which wants the operator away; this one wants
   him present):
   - the operator is present: HID idle under 5 minutes, inside working hours (overlay, default 10:00 to 18:00 local);
   - the **agent-safety checks** of C.5 items 2, 3, 5 and 6 (no agent running or initializing, no pending card or
     lease, no standalone TUI or Hermes turn, no background work in the daemon's process tree, no other registered
     work), so no turn or background job is resolving a secret while the broker is swapped (the 2026-11-19 outage);
   - it does **not** use C.5's maintenance window (item 1) or operator-idle rule (item 4): those want the operator
     away, this gate wants him present, so the two gates are never required together;
   - one `hermes-ping` announces it two minutes ahead: "Touch ID for <component> <version> on <host>; stay until the
     health checks pass".
   The root step is **one root script under one authorization**: snapshot (step 4), upgrade (`install-or-upgrade.sh`
   + broker activation, or `sudo-ask-grant-setup.sh --live`), health checks (step 5), and on failure rollback (step 6)
   and the health checks again, all inside the same `sudo` invocation. That invocation goes through `sudo-ask
   --no-window --reason "<component> <version> <sha256>"` (both existing options): `--no-window` so an open approval
   grant window cannot let the root step through without a fresh Touch ID, and `--reason` so the dialog names exactly
   what is being installed. The script is part of the pinned, verified
   media, never fetched separately. So an apply costs **exactly one Touch ID, rollback included**; the dialog stays
   open with the result, and the operator stays until it shows the health checks passed or the rollback completed.
   Recommendation: do not build a root LaunchDaemon that upgrades the broker with no human: it would be a new root
   trust anchor that can replace the boundary it exists to protect (G.7).
4. **Snapshot before.** `sudo-secretspec-backup` on-demand capture (`backup.py once`) and its status; keep the
   previous keg / previous NixOS generation / a root-owned copy of the previous helper and drop-in.
5. **Health checks after.** Broker: `sudo-secretspec doctor`, `sudo-secretspec check` against the canary key, the
   backup daemon's public status, one real `sudo-secretspec get` of a non-secret probe key by an agent identity.
   sudo-ask: `just sudo-ask-grant-check` (no diff), `sudo-ask-grant-setup.sh --verify --live` (exists), `sudo-ask
   --status` (exit 0 or 1 both pass: 1 only means no grant window is open), `approval-gate status`; a helper self-test is to-build (step 2).
6. **Automatic rollback on a failed health check,** inside the same root script and authorization as the apply (step
   3), so it needs no second Touch ID. Broker: previous keg via `install-or-upgrade.sh <previous version>`. On vps-hub
   there is no Touch ID: an `OnSuccess=` unit on `nixos-upgrade.service` (site-public, F7) runs the step 5 checks as soon
   as the switch finishes (until it exists they run at the updater's 05:15 start, so a broken broker can serve agents
   for up to about 75 minutes after a 04:00 switch: a stated residual), and on failure starts a
   root-owned oneshot unit (site-public, the same shape as `paseo-maintenance.service`) that switches to the previous
   NixOS generation and reruns the checks. Hold the failed broker input and revert it on `deploy-vps-hub`
   through operator-approved protected promotion. Follow the host update hold rule in the rollback table section.
   Helper: `sudo-ask-grant-setup.sh --rollback --live`. Re-run the health checks, write
   `update-auto.hold`, ping. A rollback that also fails is the one event that pages loudly (every agent's secret
   resolution depends on it: the 2026-11-19 outage).
7. **Who may trigger.** Only the per-host updater (Mac) or the declared NixOS path (vps-hub, through the protected
   `deploy-vps-hub`), only for a pin the operator approved, only with a canary record for that digest; never a lead or worker ad hoc. On vps-hub
   this is a rule, not a permission: `djbclark` is NOPASSWD there (C.5).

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
| F2 | `frdminc/djbclark-ade` | `ade-update-auto --inventory --json` (stage 1 only, read-only) and the beacon `ade_update` block; `ade-fleet status` versions view. **Shipped 2026-12-18 (PR #1566; details in C.7):** privileged versions come from the install path, never by running `sudo-ask` / `sudo-secretspec`; locked atomic state write; received block sanitized | merge |
| F3 | `frdminc/djbclark-ade` | catalog `update_owner` per OS, aiuse source/`update_argv` fix, `ade-install update` refuses non-`ade` owners | merge |
| F4 | `frdminc/djbclark-ade` | `bin/ade_ff_checkout.py` (shared collision check), `ade-update --to <sha>`, extra checkouts, soak/ring gate, hold file, the djbclark-ade rollback claim and unhold guard, `ade-update --check --to <sha>` (target-aware verify, detached HEAD allowed when equal), event dedupe, `com.djbclark.ade-update-auto.plist` with `chosen = false`. **Implemented (2026-12-18, PR #1632; details in C.6):** `bin/ade_ff_checkout.py`, `bin/ade-update --to` / `--check --to` / `--allow-detached` (`--no-autostash`), `bin/ade-update-auto --promote` / `--unhold` (run-level `update-auto.lock`, 12 h first-seen soak, fail-closed ring gate + configurable ring lists, required `--ops-release-lock` for `ops` checkouts, `ade_claims` rollback hold + unhold guard, `(host, stage, outcome, target)` event dedupe, `update-auto.jsonl`), and `config/launchd/com.djbclark.ade-update-auto.plist` (`chosen = false`; linking in `config/ade.toml` deferred until post-#1614/#1583 follow-up) | merge; switching on is G.1/G.2 |
| F5 | `frdminc/djbclark-ade` | fold `ade-sched reconcile` (systemd admission from #1510, merged) and `ade-tool-updates` into stages 5 and 6; retire the separate 04:30 timer | merge |
| F6 | `frdminc/djbclark-ade` | stage 8 quiet gate (C.5, items 1 to 8 including the process-tree walk) as a read-only `--gate-only` check first, run nightly in report mode for at least a week to tune the allowlist; then the restart order (schedule pause, fresh reading, restart, verify, resume) | G.3 |
| F7 | `frdminc/site-djbclark` (site-public, `~/ops/site-public-djbclark`) | `systemd.services.paseo.restartIfChanged = false`; root-owned `paseo-maintenance.service` (gate, restart, verify; on failure the generation matching the recorded store path plus an explicit `paseo.service` restart; reboot mode) plus its NixOS VM rehearsal test; `allowReboot = false`; weekly lock workflow: `sudo-secretspec` and `nixpkgs-broker` held with a broker out-path check (**shipped** 2026-12-17, `988a460`, `4804a3a`); still to do: hold `paseo-nix` and `rex` as well and move them by their own soaked bump PRs; `OnSuccess=` broker health check after `nixos-upgrade`; sudo-ask dialog rebuild after ff | operator yes (order 11): G.4 given 2026-12-17 for the Paseo and reboot parts; the rest per item |
| F7b | `frdminc/site-djbclark` | ruleset on `deploy-vps-hub` only: no direct push, promotion by PR or workflow, canary check (keyed on the broker out path) required; move the `~/CLAUDE.md` item 36 deploy to that promotion. Sequencing: (1) apply the ruleset only once the canary check (F8) exists and reports; (2) only once the item 36 deploy runs through the promotion PR or workflow. Until both are done there is no automated privileged apply (the weekly broker bump already stopped on 2026-12-17, B.6) | operator yes given 2026-12-17 (order 11); F8 |
| F8 | `frdminc/sudo-secretspec` and site-public `nixos/tests/` | canary jobs for the exact release digest (NixOS VM test, macOS runner), canary record format; to-build sudo-ask seams: temporary-prefix install mode and helper denylist self-test | operator yes (order 11) |
| F9 | `frdminc/djbclark-ade` + site-public | privileged lane: `config/privileged-pins.toml` (macOS pin) + cross-platform consistency check, verify, privileged gate, one root script (snapshot, apply, health checks, rollback under one authorization), vps-hub broker rollback unit | **order 12 amendment** (G.6, G.7) |
| F10 | per host, no PR | bootstrap: `ade-sched reconcile --yes` on mac and bigmac (installs `context-budget` and, once chosen, `update-auto`) | G.9 |
| F11 | `frdminc/djbclark-ade` | NATS `update.status` / `update.run-now` verbs with the Phase 2 RPC | fleet Phase 2 |
| F12 | `frdminc/djbclark-ade` | AGENTS.md order 12 amendment text for the privileged lane as ruled (G.6, G.7, rulings block), a separate PR after this design merges; this PR does not edit AGENTS.md | this PR merged |
| F13 | `frdminc/djbclark-ade` + upstream | graft/Trail upgrade-rewire guard (C.4a), **detect, back up and ping only**: after `ade-tool-updates` bumps graft or Trail, a stage-4 check finds a stock-shim helper or rewired committed files, writes the C.4a backup and pings the LEAD, who runs the manual loop. A scheduled check-only run also surfaces the unhardened live helper between bumps. Automating the restore would add a verb to C.4 rule 3 and needs its own operator ruling amending G.2. Even then it would cover only paths whose whole diff mechanically matches tool output, and would refuse anything else. See the [F13 drift detection design](#f13-drift-detection-design) and the [upstream managed-wiring request](https://github.com/trailhq/Trail-Code/issues/711#issuecomment-8182773397). | merge |

## G. Operator decisions needed (recommendation first)

1. **Turn on the scheduled per-host updater** (`update-auto`, stages 0 to 7 and 9 to 10; restart-class stays report-only
   until decision 3) on vps-hub, mac and bigmac, rings vps-hub → non-interactive Mac → interactive Mac, a 12-hour soak
   counted from when each host first fetched a commit, applied to every checkout. This is also the order 12
   shared-runtime approval for the hooks, `bgrun` and `load-watch` that the checkouts carry, effective once the
   checkout rollback (C.6) has passed one rehearsal. Recommended: yes. Alternative: check-only everywhere (today's
   state).
2. **Make the updater the designated promoter** (order 9 exception (b)) for `~/src/djbclark-ade`,
   `~/ops/site-public-djbclark`, `~/ops/site-private-djbclark` and `~/ops/stayturgid`: forward only by
   `git merge --ff-only <soaked target>`, with the same soak, ring order and per-checkout smoke checks for every
   checkout, refusing on any local work, claim or divergence. Automatic rollback only in `~/src/djbclark-ade`, where
   agents never commit: `git switch --detach <previous>` under a claim that blocks git writes for the length of the
   hold (never `reset`; the branch ref is untouched), a relink, `ade-update --check --to <previous>` and a hold; unhold only
   while HEAD still equals the rollback commit. The `~/ops` checkouts get a hold and a loud ping, never an automatic
   rollback (agents commit there in place). Recommended: yes for all four. Alternative: djbclark-ade only
   until the ops-promotion pilot passes (site-public `master` still takes unreviewed direct commits).
3. **Unattended Paseo daemon restarts on vps-hub at passive quiet,** through a root-owned `paseo-maintenance.service`.
   The gate (all true, fail closed): inside 03:00 to 08:00 local; no agent running or initializing and no pending card
   or lease; no standalone TUI or Hermes turn; operator idle 30 minutes; **no process in the daemon's cgroup other than
   the daemon, idle agents' provider CLIs and their MCP servers**; no Paseo terminal running a command, held `bgrun`
   slot, active `deadline`, working Agent-tool sub-agent (report stub, or a transcript written in the last 10
   minutes) or `gh-pr-wait` listener; no schedule due within 30 minutes.
   Order: pause Paseo schedules, fresh reading within 5 s, restart, verify, resume. There is no admission block for
   incoming messages until Paseo has a maintenance API, so a turn started in those seconds is killed (accepted,
   reported). On a failed verify it switches to the newest generation whose daemon store path matches the one recorded before the restart (refusing and paging if none does), restarts `paseo.service` explicitly, checks it, and writes a hold; it takes effect only after
   that rollback has passed a VM test and one attended rehearsal. This is the order 12 shared-runtime approval for the
   daemon. Never sends quiesce messages; defers up to 3 nights, then asks. Mac daemon restarts stay attended.
   Recommended: yes. Alternative: every daemon restart attended.
4. **vps-hub: stop `nixos-upgrade` from restarting Paseo** (`restartIfChanged = false`; restarts only through
   `paseo-maintenance.service`) and **move kernel reboots behind the same gate** (`allowReboot = false`; the unit's
   reboot mode). `djbclark` is NOPASSWD on vps-hub, so this makes the gated path the only supported one, not the only
   possible one. Recommended: yes to both (site-public change, order 11). Alternative: keep restarts, but at least set
   the window to the operator's night.
5. **Mac Paseo.app fork swaps stay attended** until `paseo-local-upgrade`'s native-maintenance hold lifts.
   Recommended: yes (no change). Alternative: none safe today.
6. **Amend order 12 for a privileged lane:** one pin source per platform (vps-hub: site-public `flake.lock`; macOS:
   `config/privileged-pins.toml`, with a consistency check), **every version approved by the operator**, the CI
   canary on a disposable boundary for the exact digest (Linux: enforced only by a `deploy-vps-hub` ruleset, a
   prerequisite with its own order 11 yes; the Linux lane is closed for `sudo-secretspec` since 2026-12-17 (`988a460`, `4804a3a`: the weekly job holds it
   and `nixpkgs-broker` and fails on a broker out-path change), and the canary keys on that out path;
   macOS: the updater
   refuses an un-canaried pin and the operator's Touch ID approves each version), snapshot, health checks, automatic
   rollback. On vps-hub `sudo-secretspec` (with
   `nixpkgs-broker`) moves only by the operator's pin change through the protected `deploy-vps-hub` promotion;
   `paseo-nix` and `rex` still move weekly until they get their own soaked bump PRs (F7). Recommended: yes. Alternative: keep both the vps-hub blanket bump (unattended, no canary)
   and the Mac manual installs as they are.
7. **Fully unattended root apply on the Macs** (a root LaunchDaemon upgrading the broker and the sudo-ask helper with no
   Touch ID). Recommended: no; instead one Touch ID per apply, rollback included (one root script under one
   authorization), at a time the privileged gate picks: operator present (HID idle under 5 minutes, working hours),
   no agent mid-turn, announced two minutes ahead, operator stays until the health checks pass. Alternative: yes, with
   the lane above.
8. **aiuse on Linux from its PyPI release** (`uv tool install aiuse`) instead of `file:///home/djbclark/src/aiuse`, so
   the updater can move it. Recommended: yes. Alternative: keep the checkout install and add an ff + reinstall step.
9. **Bootstrap mac and bigmac** by one `ade-sched reconcile --yes` run on each, done by the operator at the console or
   by a lead already on that Mac. Recommended: yes. Alternative: a one-time `paseo --host mac schedule create` from
   vps-hub (a paid agent run on another host).
10. **Ping policy:** one `hermes-ping` per (host, stage, outcome, target) event, clean runs silent, deferrals pinged on
    the 3rd night only. Recommended: yes. Alternative: a daily digest line per host.

### Operator rulings (2026-12-17, `/steps`)

The operator took the recommended option on every decision asked (item 5 was not asked), as worded at head
`9457ed38`, and ruled once more on
site-public in a second `/steps` round. Each ruling takes effect only as its phase (F) ships, and only after that
phase's rehearsal and test preconditions pass (C.5 "Order 12", C.6, D). Edits made after the ruling, in answer to
the second adversary review, only narrow or correct what was approved: G.2's automatic rollback is limited to
djbclark-ade; G.3's rollback picks the generation by store path and restarts the daemon explicitly; G.6's Linux lane
stays off until the `deploy-vps-hub` ruleset below is on.

1. Updater on: **yes**.
2. Promoter for all four checkouts: **yes**.
3. Gated vps-hub night Paseo restarts: **yes**.
4. `restartIfChanged = false` and `allowReboot = false` behind the gate: **yes**; this is the order 11 yes for that
   site-public change (F7, the Paseo and reboot parts).
5. Mac Paseo.app swaps stay attended: unchanged, not asked.
6. Amend order 12 for the privileged lane: **yes**. AGENTS.md is not edited here; the amendment text is its own PR
   after this design merges (F12).
7. Fully unattended Mac root apply: **no**; one announced Touch ID with the operator present (D.3).
8. aiuse on Linux from PyPI: **yes**; done on vps-hub on 2026-12-17 (aiuse 5.11.0 from PyPI).
9. Bootstrap: mac through the Paseo LEAD `fae60843` already on mac; bigmac when it is online.
10. Ping per event, clean runs silent: **yes**.
11. site-public (second round): "protect `deploy-vps-hub` only. A ruleset requires PR or workflow promotion and the
    canary check, and allows no direct push. `master` keeps direct commits until the ops-promotion pilot." This is
    the order 11 yes for that site-public change (F7b). Apply the ruleset only once the canary check exists and once
    the `~/CLAUDE.md` item 36 deploy runs through that promotion; until both are done the privileged lane stays off
    (fail closed).
