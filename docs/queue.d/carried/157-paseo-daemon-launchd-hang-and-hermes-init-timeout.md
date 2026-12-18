---
id: 157
status: open
---
**Paseo daemon hangs in a broken launchd context, and Hermes ACP start-up sits near Paseo's 10 s timeout** (found 2026-12-13 fixing "ACP provider hermes did not initialize" on the bigmac and vps-hub daemons).
     Findings (two separate causes of the one message):
     - **bigmac (macOS)**: the daemon's whole app-launched process tree (Paseo.app -> supervisor -> worker) was in a launchd bootstrap context where every child hung at start-up. A `sample` of a hung Hermes launcher showed `notify_register_check`; a `sample` of a freshly spawned worker showed `bootstrap_look_up` -> `_os_trace_get_logd_port`. Symptoms since about 13:00: `gh api graphql` failures, `git fetch` timeouts, `ade-claim` hook "Plugin RPC timed out", hundreds of `ps -p <daemon pid>` failures an hour from session-recovery, and Hermes "did not initialize". The Data volume was about 99% full, a suspect for the logd/notifyd stall. `hermes acp` started by hand over ssh initialized in 1.4 s. A restart from inside the same tree hung the new worker too; only `paseo daemon stop --force` plus `paseo daemon start` from an ssh shell recovered it. Recovered state: the daemon is now parented by an ssh shell, not the app.
     - **vps-hub (Linux)**: `hermes acp` initializes in about 8.5 s at load average 8, close to the 10 s `AcpRuntime.start` default (`packages/plugin/src/server/acp-internal/connection.ts`), so the `hermes` provider flips to `error` under ordinary contention; `paseo provider models hermes` reproduces it. `startupTimeoutMs` is not reachable from `agents.providers.<id>` config.
     Upstream (searched `getpaseo/paseo`, open and closed, for "did not initialize", "startupTimeoutMs", "ACP startup timeout", "hermes ACP" and supervisor/worker-timeout terms):
     - Joined [#10809](https://github.com/getpaseo/paseo/issues/10809) (Hermes intermittent init failure; fix PR [#10811](https://github.com/getpaseo/paseo/pull/10811) is open) with the vps-hub timing and a per-provider timeout suggestion. Related: #11859, #12582, #10415.
     - Filed [#13259](https://github.com/getpaseo/paseo/issues/13259): the supervisor never times out a worker that hangs before listening.
     - Filed [#13260](https://github.com/getpaseo/paseo/issues/13260): `paseo daemon restart` prints "Password required" but the restart still happens.
     Status (rechecked 2026-12-16):
     - Done: the Paseo desktop app on bigmac reconnected to the daemon after the reboot (verified 2026-12-14 19:34). bigmac `gh auth status` is valid again. Missing `~/.claude` links are now fixed by `bin/ade-update --fix-links` (#1489), and `bin/ade-update --check` exits 0 on mac, bigmac and vps-hub.
     - Open, Hermes on vps-hub: upstream PR #10811 is filed as fork pick `paseo-hermes-acp-startup-timeout` (`config/fork-picks.toml`, order 137, `status = "queued"`, `trial_required`, target `desktop-build-13`). It still conflicts upstream. vps-hub runs Paseo 0.19.3 and its `hermes` provider still shows `error`. After a Linux build with the pick reaches vps-hub (paseo-nix), check `paseo provider ls` there.
     - Open, upstream threads: check #10809, #13259 and #13260 for maintainer replies and answer in the thread.
     - Open, bigmac disk: the Data volume is at 95% (46 GiB free). Free space with `diskfree` before it reaches the 99% that preceded the launchd stall.
     - Open, health check: consider a bigmac check that flags daemon children stuck in `bootstrap_look_up` or `notify_register_check` (zero-CPU launcher, `daemon status` showing `listen: null`) so this is caught before agents fail.
