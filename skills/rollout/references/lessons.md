# Rollout lessons

Where each rule in [../SKILL.md](../SKILL.md) and each validator check in `bin/ade_rollout_check.py`
comes from. Sources: the Paseo fork 10 cutover kit (runbook revisions 31-42, 2026-12-05/06) and its adversary
reviews, and the Paseo 0.17.1 / 0.17.3 cutovers (2026-11-22/23). Add a lesson here when it is generic;
project-specific ones go to the project's own `lessons` file (hook field).

## A. Fork 10, revisions 31-42

1. **Receipt expiry and offline recovery (rev 32, MEDIUM).** The quiet receipt was valid for 15 minutes,
   the runbook never said so, and the steps after it (drain, identity, baseline, network teardown, quit,
   stop, the Allow dialog) could take longer. A stale receipt then refused `stop` with the Mac already
   offline, the receipt could not be renewed inside the run, and a fresh run needed agent acks that need
   the network. The operator was left choosing between breaking the offline rule and an override.
   **Rule:** state the time budget (`quiet.max_age_minutes`); renew by starting a fresh sibling run while
   online; every offline window has a documented way back online (`offline_recovery`, required by the
   validator); re-check freshness with the digest plus a live listing, not only file ages.
2. **Override visibility (rev 32 MEDIUM, rev 35 and 36 LOW).** A typed `operator-proceed.json` switched
   the measured quiet check off, and the stop dialog showed the same text as a measured pass, so the
   operator would click Allow without seeing that running agents were about to die. Later the override
   output still contained the literal `QUIET PASS`, so a text match could not tell an override from a
   measured pass. The operator's ruling of 2026-11-22: pasted or typed confirmation "means nothing" as
   security; approval is a fresh Touch ID / sudo-ask dialog. **Rule:** an override is its own fresh dialog
   showing the counts (N running, M pending, K standalone TUIs); every later check and the dialog at the
   moment agents stop name it; the override line never contains the pass line (validator check); on hosts
   with no dialog, an authenticated operator message id is quoted in the promotion notice.
3. **The 9b run-dir / nested-run mismatch (rev 35, MEDIUM, blocked macOS use).** Step 9b put its online
   smoke run at `$RUN/online-smoke-quiescence`, but the executor accepts only run directories directly under
   the run base, so both commands refused. The tests covered the executor but not the runbook's command
   text. **Rule:** every run is a fresh mode-0700 sibling directly under `run.base`; test the documented
   command blocks themselves.
4. **Stale receipt via `--recovery` (rev 35, part of the 9b finding).** The only nested pattern that worked
   was the rollback form `--run-dir "$RUN" --recovery`. An operator copying it for 9b would have written the
   9b receipt into `$RUN/rollback-quiescence`, and a later real rollback would then have reused that old
   receipt, with freshness reduced to "same agent states as the 9b receipt". **Rule:** a gate purpose (step 1,
   online smoke, rollback) never borrows another purpose's flag, directory or receipt; the runbook says
   "never pass `--recovery` for step 9b" in so many words, and a receipt is bound to its run and host.
5. **A vendor app quit installs a cached update (RUNBOOK rev 36 step 10).** Vendor Paseo 0.19.1's ordinary
   `before-quit` handler installs an already-downloaded update when automatic updates are enabled
   (`installUpdateOnQuit` re-checks the feed first). Quitting the old app online could therefore install the
   cached vendor 0.19.2 over the fork before its updater-disable marker existed. **Rule:** a step whose side
   effects need the network to go wrong is `offline_only`: prove the app cannot reach its update feed with
   outcome-based probes (revised in rev 42; see item 10 below), then quit manually, then run an after-gate
   that checks the app identity, the untouched cache and an inactive updater. Leave the updater cache in
   place and pin its hashes.
6. **Pins drift on the day-of baseline (rev 33 III.7, rev 35 II, rev 36 III.2).** The `mac` host's updater
   cache changed from 0.19.1 to 0.19.2 files between the frozen pins and the day of the cutover, and its
   rollback-copy path differed from the shared pin. Both failed closed, but only because the executor
   compared everything. **Rule:** re-capture the baseline on the day, after quiescence; compare every
   frozen pin with it; a difference holds the host and needs a freshly reviewed pin. Pins are data that
   tests rarely check against a measurement (a one-nibble typo survived a mutant), so the day-of compare is
   the real check.

7. **A daemon's own helper looked like a standalone agent (live vps-hub cutover, 2026-12-05).** The rev 35
   quiet gate refused (rc 1) on one "standalone Codex" PID. It was `codex app-server` spawned by Paseo's
   `plugin-process.js`, a daemon child inside `paseo.service`: socket stdio, no tty, no Paseo agent or
   session id, cwd `~/.paseo`, idle, no rollout JSONL. The unit restart (`KillMode=control-group`) kills it
   and the daemon respawns its plugin helpers. The operator ruled (2026-12-05T22:21:26Z, question card in the
   fork-10 lead session `9989e1d7-833d-47d1-91c9-154ea4c9060b`) to proceed past only that idle child on
   vps-hub, dann and vps-primary; the approval covers the restart terminating it with the unit; any other
   non-quiet process still stops the host; the Macs keep the rev 36 gate. **Rule:** the gate classifies
   processes by parent chain and reports daemon-owned helpers separately, but exempts one only through an
   exact-match `[[quiet.allow]]` entry in the project's hook file that cites the ruling (validator: named
   hosts, no wildcards, the host's own unit, `terminated_by_restart = true`); before a service restart, list
   the unit's cgroup and say what the restart terminates (`kill_mode`); an override names what it terminates.

8. **Smoke before the service was ready (live vps-hub promotion, 2026-12-05).** The install succeeded, but
   the first post-install smoke (`paseo ls -g --json`) failed `DAEMON_NOT_READY` and triggered a rollback.
   Timeline: service start 22:27:34Z, worker listening on its port at +6 s, smoke at +32 s, supervisor
   "Worker ready" only at +62 s. The rollback to the previous build then hit the same `DAEMON_NOT_READY`.
   **Rule:** post-install and post-rollback verification first wait for the service's own readiness
   publication, bounded by the hook's `readiness.timeout_s` (required per host, validator check); never a
   port-listen probe or a fixed sleep; only a timeout past the bound counts as a failed check. The fix in
   FLEET rev 38 (`fork10_wait_ready.py`, two-phase) records the supervisor with `--capture` as the service user
   just before activation (separate files for rollout and rollback), then after success polls every 5 s for a
   NEW supervisor (other PID, later start, NRestarts 0) publishing its own PID, listener and server id in
   `paseo.pid`, warns above 120 s, gives up at 300 s, and fails at once if systemd reports the unit stopped or
   the identity changed. Rev 37 took the old supervisor only when the wait started, so a restart that never
   happened (or a crash loop before the wait) passed. Hence `readiness.fail_on_restart = true` plus the hook's
   `capture`, `rollback_capture` and `rollback_run` for every host an apply or rollback check activates. Quitting a Mac GUI
   also stops its daemon (C7), so a verify step never quits it: that is a mutating check with its own dialog.

9. **Physical Mac console, `tmux` target, and fresh Allow + `sudo -k` password prompts (live Mac cutover,
   rev 41/42).** SSH can prepare and observe a Terminal while online, but cannot be a dependency during an
   offline interval. Create and attach a `tmux` session in a physical Terminal outside the daemon's process
   tree before disconnecting, and confirm an independent device/channel for reporting while offline. Quote
   `'=<session>:0.0'` when targeting the pane from zsh so `=` stays literal. Each apply step opens its own
   fresh Allow dialog (`sudo-ask --no-window -k`) and may follow it with a local OS `Password:` prompt from
   `/usr/bin/sudo -k` in the physical Terminal. **Rule:** ask through the rollout lead's question card at
   each operator action, verify receipts from the executor's exit and logged measured result, never copy
   terminal password input into a message or evidence, and never let automation or a retry wrapper send Quit
   or click Install.

10. **Disabling Wi-Fi left default routes and reachability flags while probes failed — outcome-only offline
    gate and retry in place (live Mac cutover, rev 41/42).** Turning off Wi-Fi left IPv4 and IPv6
    default-route lookups succeeding and `scutil --nwi` reporting reachable-with-transient-connection flags
    while a VPN interface remained present, even though both HTTPS probes failed with DNS resolution errors
    (`curl` rc 6). The first failed before-check also wrote an `ok: false` record with no valid main-log
    cursor, so `window-facts` printed an unknown row until a fresh pass. **Rule:** define offline checks by
    the project's real risk (the app cannot fetch or confirm an update), not by requiring interfaces or VPNs
    to be disabled one by one; the operator may disconnect by any means, and routes, tunnel state,
    reachability flags and proxy flags are diagnostics only (report the relevant interface when exposed).
    Probe IPv4 and IPv6 IP-literal TLS/HTTPS (so a DNS failure cannot hide an IP path), direct HTTPS to the
    actual update and asset hosts, a real DNS lookup against configured and public resolvers, and the OS
    proxy stack (CFNetwork/`nscurl` on macOS) whenever an HTTP, HTTPS, SOCKS or PAC/PAD proxy is enabled.
    Refuse on a TCP peer even after TLS fails, on a successful lookup, or on a system HTTPS response; treat
    missing commands, missing proxy/DNS coverage, proxy timeouts/TLS errors and unexpected errors as
    indeterminate (hold; note a resolving local cache can conservatively hold, and fixed probes cannot prove
    every path is down, nor can a single ICMP failure establish offline status). Keep retry in the physical
    terminal with a finite attempt limit (and `hold` to stop): on a network-only refusal, leave the GUI open
    and recheck receipt freshness/scope, live listing, artifact, rollback copy, app identity, pending cache
    and updater state on every attempt; stale evidence or any non-network refusal enters the documented
    hold/recovery path. Preserve all evidence (including `ok: false` records). After an initial clean pass,
    confirm with the lead over the independent channel, run a **final full re-probe immediately before manual
    Quit** to narrow the interval in which a link could return, and run the after-gate immediately once the
    window closes. Hold on uncertain evidence.

11. **macOS two-phase readiness helper and stopped-daemon rollback path (rev 41/42 `mac_wait_ready.py`).**
    macOS has no systemd `NRestarts` counter, and a rollback may begin after the new daemon has already
    crashed or exited. **Rule:** `mac_wait_ready.py` mirrors the Linux two-phase contract: `--capture`
    records the live supervisor PID, start time, child worker, observed worker restarts from retained
    `daemon.log`, and the `daemon.log` device/inode/offset cursor before the offline window; `--before FILE`
    polls every 5 s (warn > 120 s, timeout 300 s) for a new supervisor PID and start time, a single stable
    child worker, 0 restarts during startup, `"Worker ready"` in `daemon.log` (following retained rotations
    up to 32 MiB), and published `listen` and `serverId` in `paseo.pid` (verifying elapsed time <= 300 s).
    Separate capture files are used for activation and rollback. For rollback, `--capture --allow-stopped`
    records `supervisor: null` when no supervisor or worker is running so a stopped daemon does not block
    rollback capture, and restoring the stopped snapshot replaces `daemon.log` so rollback launch re-arms
    the log cursor while preserving the pre-rollback supervisor identity check. Likewise, a mutating online
    quit-smoke check must run `--capture` while the daemon is still live **before** quitting the GUI, not
    after.

## B. Smaller fork 10 findings worth keeping

1. **Background agents (rev 33 III.1).** `paseo ls -g --json` leaves out background agents and agents in
   background workspaces. Every listing used as a gate adds `--background` (validator check on
   `quiet.listing`).
2. **Log a STOP raised after approval (rev 31 III.2).** Open the run log before the post-approval re-checks,
   so an approval is never recorded without its outcome.
3. **Undefined exit codes (rev 31 III.5).** An identity compare's exit 2 ("could not verify") was not in the
   runbook. Every helper exit code the runbook uses has a stated meaning; "could not verify" holds.
4. **Shared checkout (rev 32 III.7a).** Running `ade-tell-all-local` from the shared `~/src/djbclark-ade`
   means running whatever branch another session left there. Use a clean, verified worktree.
5. **Linux had no consumer for the receipt (rev 32 III.3).** A gate with no `--check` right before the
   restart is advisory. Re-check immediately before each disruptive step on every platform.
6. **Typed approval files are forgeable (rev 33 III.2).** Any process running as the operator can write
   them. The protection that counts is the fresh dialog at the moment of harm, whose text is derived from
   the receipt.
7. **Hash then load the same bytes (rev 32 III.6).** Read a pinned helper once, check its hash, then
   execute those bytes; never re-read it, and never let a cached `.pyc` stand in for it.

## C. Paseo 0.17.1 and 0.17.3 cutovers (2026-11-22/23)

1. Agent continuity is a **subset** check (every prior ID still present; new IDs, such as a handoff writer,
   are fine), not equality.
2. A transient helper process can refuse a launch; re-check a few seconds later before refusing.
3. A backup tool's transient snapshot mount (Carbon Copy Cloner) made `lsof` warn: pause scheduled backups
   before the window.
4. Never pipe an `--apply`; the executor's TTY check refuses it, by design.
5. Wait for an exit marker by polling the pane output; a single-quoted `\n` in a match pattern is a literal
   backslash-n.
6. An empty argument (`--run-dir ''`) must be refused cleanly, not treated as absent.
7. A reboot unloads the updater's launchd job, and quitting the fork GUI also stops its managed daemon
   (fork 4 install, 2026-11-27).
