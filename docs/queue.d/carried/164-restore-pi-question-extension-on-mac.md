---
id: 164
status: open
---
**Restore Pi question extension on mac** (2026-12-10; verified by `efd177cb`): `docs/pi-services.md` says every Pi host includes `npm:@juicesharp/rpiv-ask-user-question`, but `mac` (`srv_Tx7RCZhoP1fs`) lacks the package in `~/.pi/agent/settings.json`. The `com.djbclark.hourly-updates` LaunchAgent never calls `bin/ade-tool-updates` and its `PATH` omits `~/.local/bin`; `20-pi-extensions` skips when it cannot find `pi`. Wire the updater into the mac schedule with the user bin directory on its runtime `PATH`, then verify the package in Pi settings and a working question prompt on mac.
