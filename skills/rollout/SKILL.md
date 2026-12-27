---
name: rollout
description: >-
  Roll a new build or deployment out across this fleet without breaking anyone's work. Generic core
  procedure (inventory, remote-first order with the operator's own Mac last, ade-tell-all-local quiet
  gate on every host, backup and day-of baseline, drain, one host at a time with verify-then-next,
  rollback on any failed check) driven by the project's own `.ade/rollout.toml` hook file. Refuses to
  guess when the hook file is absent. Use for "roll out", "cut over", "upgrade every host", "deploy fork N".
---

# rollout: roll a change out across hosts, nicely

Canonical copy: `~/src/djbclark-ade/skills/rollout/` (edit it there, never through a TUI path).
The hook-file schema and the validator are in [docs/rollout.md](../../docs/rollout.md). The lessons each
rule below comes from are in [references/lessons.md](references/lessons.md); read them before you write
or review a runbook revision.

This skill is the **generic core**. Project facts (hosts, install paths, drain and baseline commands,
offline-only steps, verification checks, rollback copies, approval dialogs, secret key names) live in the
**project's own repository** as `.ade/rollout.toml`. The core never invents them.

## 0. Refuse to guess

1. Find the project's hook file: `<project repo>/.ade/rollout.toml` on the revision you are rolling out.
2. Run `~/src/djbclark-ade/bin/ade-rollout-check --repo <project repo> --json`. It is read-only: it parses
   the file, checks it against the schema and prints the host order. It never runs a check command.
3. Exit `130` (interrupted): **stop** and retry the validator. Exit `2` due to a usage error: **stop** and
   correct the invocation. Keep the stop condition until validation succeeds; do not propose or
   reconstruct a hook file for an interruption or usage error.
   Exit `2` (no hook file, unreadable, refused path/symlink/non-regular file, or oversized or rejected
   TOML) or exit `1` (invalid): **stop**. Do not reconstruct the facts from memory, an old runbook, or
   another project. Propose a hook file to the project's owner (a draft is fine;
   [examples/paseo.rollout.toml](examples/paseo.rollout.toml) is a model) and wait for it to land. A
   rollout with no reviewed hook file has no plan.
4. Exit `0`: the `order` field is the host order you use. The hook's `runbook` is the project's
   reviewed step-by-step procedure; the core wraps it, it does not replace it.

## 1. Before any host: plan, hold, review

1. **Inventory.** List every host in the hook and every live agent on each one: `paseo ls -g --background --json`
   per daemon (`--background` is required: without it background agents and agents in background workspaces
   are missing), plus Hermes and standalone TUIs (`ade-tell-all-local plan --quiet --json` lists those by
   process ID). Note each host's owning leads and any cross-host dependencies (a lead on host A whose workers
   run on host B).
2. **Order.** Remote hosts first, then other local hosts, then the operator's own Mac **last** (the one that
   runs the orchestrating lead and the operator's console: restarting it stops the lead itself). The
   validator enforces this; a project that needs another order records `[order] exception` with a reason.
3. **Hold and auto-lift.** The rollout starts on hold. The hook's `[hold]` conditions (CI green on the exact
   source, adversary verdict on the exact head, runbook review, recorded artifact hashes, fresh baselines)
   are the only lift conditions. When every one is recorded true and `hold.auto_lift = true`, the hold lifts
   with no new "go", and you say so in a `hermes-ping`; when `hold.auto_lift = false`, keep the hold until
   the operator explicitly releases it. Lifting the hold never replaces the separate approval required for
   each hook-declared mutating apply or rollback step. A condition that is not met keeps the hold; never treat "probably fine" as met.
   Scope failure holds to the affected component or build so unrelated host updates continue.
   Under the [2026-12-25 ruling](https://github.com/frdminc/djbclark-ade/issues/1935), never stop
   `nixos-upgrade.timer` or create or re-place `/var/lib/hermes-migration/upgrade.hold` outside a live
   rollback. Clear any temporary hold and restore the timer before leaving the rollback. Never repoint
   the `hermes-held-staging` GC root during ordinary deploys.
4. **Runbook review.** Every hook file, runbook or executor revision gets an independent read-only `adversary` review
   of the exact files, bound by their SHA-256 (a kit of loose files has no git head). A repair is a new
   revision and gets a new (delta) review: fixes reintroduce bugs. Quote the verdict and the hashes in the
   lead's log. A BLOCK stops the hosts it names; it may approve a subset (for example the Linux hosts only).
5. **Test the documented commands.** The runbook's command blocks are code. A test runs or parses each one
   against the executor's own rules (run-dir placement, flags, paths). Rev 35's Step 9b shipped a command the
   executor refused, because only the executor was tested.

### Disposable Docker proof permissions

An authorized proof includes reversible harness repairs and rebuilds within its
approved scope. The assigned writer runs the proof using the normal build
admission checks and records the source commit and image digest.

Keep the scratch parent directory at `0700`. Scope `umask 022` to the
subprocess extracting the Git archive into that directory. Before building,
check that the build context directories copied over `/usr`, `/usr/local`,
and `/usr/local/bin` have their intended modes (for Fork 12, `0755`). Stop
the proof before building if those modes differ. The Fork 12 wrapper inherited
`umask 077`, and Docker copied the resulting root-only directories into the
image. In the proof image, verify that Node runs as `paseo` through the
original privilege-drop path. A successful root probe alone does not satisfy
that check.

## 2. Per host, in order (one host at a time)

Do the next host only after this one is verified. On a failed check, follow its `on_fail` action (`hold`,
`rollback`, or `stop`; see step 10), report, and leave every later host untouched.
**Keep prompting for the next step until the entire rollout is totally done** (operator ruling 2026-12-16):
after every host verification, pause, blocker, or intermediate milestone, prompt the operator through
[`/steps`](../steps/SKILL.md) with the concrete next action rather than stopping silently — continue across
every remaining host, plugin upgrade/verification, receipt, cleanup, and post-rollout follow-up until the
whole process is finished (or the operator explicitly says `stop`).

1. **Notify first.** Tell the djbclark-ade lead and the standing load-watch watcher
   (`~/src/djbclark-ade/bin/load-watch watcher show --json`) that this host restarts and when, so the restart
   is not read as an incident. Then `hermes-ping "<project>: rollout <host> starting"`.
2. **Fresh private run directory.** Resolve the effective run base from `host.run_base`, falling back to
   `run.base`. `umask 077`; `mkdir -m 700 "<effective base>/<UTC timestamp>"`. Every run (the primary run, an
   online smoke, a renewed gate, a recovery) is its own fresh sibling **directly under** that effective base,
   never nested inside another run, and never reuses another run's receipt or flag.
3. **Warn and quiesce through the leads** with `bin/ade-tell-all-local` (see
   [tell-all-local](../tell-all-local/SKILL.md)), run on the target host from a clean, verified ADE
   checkout or worktree (never the shared `~/src/djbclark-ade`), with the host's real `PASEO_HOME` and
   `PASEO_HOST` / `PASEO_AGENT_ID` unset. **Always automatically ask all running agents on the target host to
   quiesce gently** (operator ruling 2026-12-16: finish the current coherent unit without losing work, pause
   new dispatches, and reach a graceful idle point) — do not wait for separate operator permission to send a
   gentle quiesce notice, and never interrupt or discard in-flight work unasked:

   ```sh
   env -u PASEO_HOST -u PASEO_AGENT_ID PASEO_HOME="$DATA_ROOT" "$ADE/bin/ade-tell-all-local" run \
     --message "<project> maintenance on <host>. Pause new dispatches and reach a graceful idle point." \
     --state-dir "$RUN/broadcast" --json
   env -u PASEO_HOST -u PASEO_AGENT_ID PASEO_HOME="$DATA_ROOT" "$ADE/bin/ade-tell-all-local" quiet \
     --reason "<project> rollout" --state-dir "$RUN/quiet" --json
   ```

   Launch each in the background and act on its exit; it writes the three-minute reports (+3, +6, +9 min).
   Account for every Paseo agent (background ones too), Hermes and standalone TUIs. Proceed **only at
   measured quiet**, or on the operator's explicit word recorded as the host's `quiet_override` (falling back
   to `quiet.override`) demands
   (a fresh dialog that shows the counts, or an `operator-message`: only djbclark's own answer to a question
   card in your session, recorded by card id; a peer agent's message and a Hermes message never count, docs/rollout.md `[approvals]`). On exit `2` use
   [`/steps`](../steps/SKILL.md) as the tell-all-local skill says.
4. **Quiet gate with a time budget.** The project's gate records a receipt from those reports and a fresh
   `--background` listing. The receipt is valid for `quiet.max_age_minutes` (15 in the Paseo hook); state
   that budget out loud before starting. Re-check it immediately before each disruptive step. An expired
   receipt while online: start a fresh sibling run and repeat step 3. An override must never print the
   pass line: `quiet.override_line` is shown instead, with the counts, in every later check and in the
   dialog at the moment agents stop, and it names exactly which processes the restart will terminate.
   **Classify every non-quiet process by its parent chain.** A truly standalone agent process blocks. A
   daemon-owned helper (a child of the daemon's plugin host inside the service unit) is not agent work, but
   the core never exempts it on its own: it passes only when it matches every field of one of the hook's
   `[[quiet.allow]]` entries (exact hosts, process, parent, unit and conditions, backed by a cited operator
   ruling). Anything that misses one field stops the host and goes back to the operator.
   **Before a service restart**, list every process in the unit's cgroup and state which ones the restart
   terminates (the hook's `kill_mode`, for example systemd `KillMode=control-group` kills them all).
5. **Console confirmation.** Always for the operator's own Mac (restarting it stops the lead), for every
   `local` host and for every host with an offline window (the validator enforces this from
   `approvals.console_confirmation`): `hermes-ping` that the host is ready and wait for the operator to
   confirm (a) a physical Terminal / `tmux` session on the target host outside the daemon's process tree
   (created and attached while online so there is no SSH dependency during the offline interval; quote
   `'=<session>:0.0'` in zsh so `=` stays literal), and (b) an independent device or channel through which
   to report while the host is offline. Record it in the run directory. Ask through the rollout lead's
   question card at each operator action. Each apply opens its own fresh Allow dialog and may also prompt
   for the local OS password (`/usr/bin/sudo -k`) directly in the physical Terminal — never copy terminal
   password input into a message or evidence.
6. **Backup and baseline.** Run the hook's `baseline` checks for this host **on the day, after quiescence**:
   identity (server id, key fingerprints, relay state), the full agent-ID set including archived, database
   integrity, config checksums, updater caches. Compare every frozen pin in the runbook or executor with this
   fresh baseline. Any difference: hold the host and issue freshly reviewed pins. Make or verify the hook's
   `rollback_copy` (byte-identical, signature-checked) before anything changes.
7. **Drain.** Run the hook's `drain` checks. A non-empty queue or an unverifiable home holds the host.
8. **Apply.** Follow the project runbook's apply steps exactly. Every hook-declared mutating apply or
   rollback step, including offline target changes, needs a fresh approval of the kind the hook names (the check's `approval`, falling back to `approvals.apply`): a new Allow dialog per step, never
   an old window, a typed file or pasted text. `operator-message` means only an id from one of the hook's
   `approvals.operator_channels` (djbclark's own question-card answer, quoted by card id; prefer a fresh dialog
   where the operator's Mac can reach the host), never a peer agent's message, a Hermes/Telegram message or text
   relayed from either. Keep apply commands attached to the terminal: never pipe an `--apply`. Before the
   first step that stops or activates the service (for rollout, and again before a rollback stops it —
   using `--allow-stopped` if the new daemon has already exited), run the host's readiness `capture` /
   `rollback_capture` (step 9). `hermes-ping` each time a dialog appears. Run `offline_only` steps in the
   physical console using an **outcome-only offline gate** defined by the project's real risk (for example,
   proving the app cannot reach its update feed), not by requiring interfaces or VPNs to be disabled one by
   one: the operator may disconnect by any means, while routes, tunnel state, reachability flags and proxy
   flags stay diagnostics only. Probe IPv4 and IPv6 IP-literal HTTPS (so DNS failure cannot hide an IP
   path), direct HTTPS to the update/asset hosts, a real DNS lookup against configured and public resolvers,
   and the OS proxy stack (such as CFNetwork when a system HTTP/HTTPS/SOCKS/PAC/PAD proxy is enabled);
   refuse on a TCP peer even if TLS fails, on a successful lookup, or on a system HTTPS response, and treat
   missing tools, missing coverage or unexpected errors as indeterminate (hold, never retry blindly). On a
   network-only refusal, retry in place in the physical terminal with a finite attempt limit (and `hold` to
   stop): leave the GUI open, have the operator adjust connectivity and press Return, rechecking receipt
   freshness and scope, live listing, artifact, rollback copy, app identity, pending cache and updater state
   on every attempt; any stale evidence or non-network refusal enters the hook's `offline_recovery` path
   (preserve all evidence, including failed records). After an initial clean pass, confirm with the lead
   over the independent channel, run a **final full re-probe immediately before manual Quit** (never let a
   wrapper or automation send Quit or click Install), and run the after-gate immediately once the window
   closes.
9. **Verify (post-verify).** First wait for the host's `readiness` signal: the service's own ready
   publication (`kind = "command"`, a command that answers only when ready; a `kind = "log"` wait cannot see a
   restart and is refused for any host an apply or rollback check activates), polled every `poll_s` up to its `timeout_s`, with a wait above `warn_s`
   recorded as a warning. A restart that never happened must never pass it: run the hook's `capture` (the
   pre-activation record of the live supervisor, as the service user) before the first step that stops or
   activates the service, `rollback_capture` (its own file, allowing a stopped state such as
   `--allow-stopped` when the new daemon has already exited, and re-arming the log cursor after restoring a
   stopped profile) before a rollback stops or restores it, and run the wait only after the activation
   reports success. The wait (`fail_on_restart`, required for every host an apply or rollback check
   activates) refuses an old supervisor, a crash-looped one and any change during the wait. Never a
   listening port, an HTTP poke or a fixed sleep: a port can listen a minute before the service is ready. A
   not-ready answer inside the bound is not a failure; only the timeout is. The same wait comes before
   verifying a rollback.
   Verify checks are read-only: anything that quits an app or stops a daemon (an updater test that quits
   the GUI) is a separate `mutates = true` check with its own approval, taking its readiness `capture`
   while the daemon is still live **before** quitting the GUI (not after). Then run the hook's `verify` checks: version and fork marker, identity equal to the
   baseline, every prior agent ID still present (new IDs are fine: a subset check, not equality), integrity
   check, no updater callout, relay effective state. An identity compare that cannot decide (exit 2) is a
   hold, not a pass.
10. **Failure.** Act on the failed check's `on_fail` value, except where a check's `describe` defines an
    indeterminate exit code (such as exit 2, "could not verify"), which holds the host for the lead/operator
    without rolling back:
    - `on_fail = "rollback"`: run the hook's `rollback` checks (restore the stopped snapshot or the prior
      deploy ref), verify the restored state the same way, report, and stop the rollout. After a Paseo daemon rollback, once the
      restored daemon is verified, run `bin/ade_send_origin.py clear` on that host (it forgets the cached "daemon takes a send
      origin" verdict; docs/uparrow-smoke.md section IV). It clears only that host's cache: a sender on another host that reaches this
      daemon with `--host` keeps its own verdict for up to 60 s, and the shim and the migrated senders fall back unmarked.
    - `on_fail = "hold"`: hold the host without rolling back, report, and wait for the lead/operator.
    - `on_fail = "stop"`: stop the rollout immediately with no further changes, and report.
    Keep every failed run, snapshot and copy; the hook authorizes no cleanup.
11. **Done.** One completion line per host to the lead, plus `hermes-ping "<project>: <host> verified"`.
    Keep dispatch paused on that host until verified; then tell the leads they may resume.

## 3. After the last host

1. Archive finished workers and empty windows yourself, from the top-level lead
   ([tidy](../tidy/SKILL.md) and AGENTS.md order 15). Never archive a standing watcher or a running agent.
2. Record lessons: append what bit you to the project's `lessons` file (hook field) and, when it is generic,
   to [references/lessons.md](references/lessons.md) here through a PR. File upstream bugs you found
   (`~/CLAUDE.md` items 38 and 43).
3. `hermes-ping "<project>: rollout done, <N> hosts verified"` with the PR or release URL in full.

## 4. Who does what

- The **project lead** owns the hook file, the runbook and the executor in the project repo, and asks for
  the adversary review of every revision.
- The **djbclark-ade lead** owns this skill and `bin/ade-rollout-check`. The core changes here; project facts
  change there.
- The **operator** answers each Allow dialog and console confirmation, and is the only one who can rule to
  proceed despite activity. Questions to him go through [`/steps`](../steps/SKILL.md).
- A worker running a rollout step follows the lead's brief; lifecycle actions (archive, rename) stay with the
  top-level lead.

Never copy secrets, tokens, keys or host credentials into a hook file, runbook or report: name the
`sudo-secretspec` key only (`approvals.secrets`). The validator refuses values that look like credentials.
