---
name: kobo
description: >-
  Develop, deploy, and debug software strictly for Rakuten Kobo Firmware 6.0+
  (6.0.279225+, e.g., Clara Colour kobo12) using Qt 6 / Chromium WebEngine /
  kobuild / Nickelite / NickelModManager / KOReader (koreader-kobov5) / FBInk /
  ARMv7hf Linux binaries / Elixir Nerves (Spin42/kobo_firmware) or Buildroot
  pivot_root dual-boot, USB/SSH/Tailscale onboarding, and Paseo picklists. Use
  when choosing the best stack for a Kobo use case, targeting a Kobo e-reader,
  upgrading pre-6.0 devices to 6.0+, configuring OpenSSH/Nickelite/Tailscale,
  cross-compiling Qt 6 plugins, or building Paseo e-ink UIs. Firmware < 6.0
  (4.x / 5.x) is strictly prohibited.
---

# Rakuten Kobo Software Development & Onboarding (Firmware `6.0+` Only)

Companion repository for prior art, QA harness (`qa/Justfile`), and Paseo e-ink picklist UI: [`frdminc/kobo-linux-ai-skill`](https://github.com/frdminc/kobo-linux-ai-skill).

## 1. Strict Target Policy (`6.0+` Only — `< 6.0` Prohibited)

1. **Firmware `6.0+` (`6.0.279225+`, Clara Colour `kobo12`) ONLY:**
   - **Prohibited `< 6.0` rule:** Do **not** develop, build, test, package, or maintain fallback code, installers, or docs for deprecated Firmware `4.x` or `5.x`.
   - **Mandatory backup-then-upgrade rule:** First connect over USB and back up `.kobo/` and `.adds/` off-device (§3.1). Then inspect `.kobo/version`: if `< 6.0.279225`, upgrade forward to `6.0.279225+` (`More > Settings > Device information > Check for updates`, or extract the official `6.0+` firmware ZIP on your host and copy its unzipped contents into `/Volumes/KOBOeReader/.kobo/` while mounted over USB — never copy the `.zip` archive itself — then safely eject). On `5.18.270971` or `6.0.274403`, never roll back, factory reset, or **sign out** — upgrade forward directly. Legacy Kobo models whose official firmware line ended below `6.0` are outside the scope of this skill.
   - **Banned legacy artifacts (never produce or stage):** `.kobo/KoboRoot.tgz`, Qt 5 / `qmake` / `NickelTC` / `kobuild:nickel-qt5`, Qt 5 `NickelMenu` `v0.6.0`, upstream `shermp/NickelDBus` `v0.2.0` (`qndb`, Qt 5 `NickelTC` / `KoboRoot.tgz`), `kobopatch` / web patchers, `4.x` KOReader one-click bundles or built-in Dropbear `:2222` SSH, `devmodeon` telnet (`4.x`-only), and `QtWebKit` ES5-only browser fallbacks.
2. **Embedded ARMv7hf Linux, NOT Android (`InkBox`/`postmarketOS` impossible vs `pivot_root` dual-boot possible):** Stock Kobo e-readers (Clara Colour N367B / `kobo12` / `spa_colour`, Clara BW `N365`, Libra Colour on MT8113t + Linux 4.9.77, ~512 MiB RAM, BusyBox + glibc) run Kobo's Qt **Nickel** shell as `root`. There is **no `adb`**, no Shizuku, no Termux, and no `AccessibilityService`. Bootloader/kernel replacement (`InkBox OS`, `postmarketOS`) cannot boot on Clara Colour due to signature-verified boot (`CONFIG_FIT_SIGNATURE=y`), soldered eMMC (no internal microSD), and proprietary Kaleido 3 / MediaTek drivers — **never flash boot partitions or custom kernels**. However, because Kobo's signed `4.9.77` kernel leaves `CONFIG_MODULE_SIG` off, **`pivot_root` dual-booting over `/sbin/init`** (`Spin42/kobo_firmware` Nerves or `Spin42/buildroot-kobo`) *does* work while keeping the stock signed kernel and stock fallback intact.
3. **`6.0+` Stack & 3 Critical Packaging Traps:**
   - **Runtime stack:** Yocto + **Qt 6.5.2** (`CMake` / C++17+, RHI graphics, `glibc 2.35`, `PT_GNU_RELRO` + `DT_BIND_NOW` on `libnickel.so`) and **Chromium** WebEngine.
   - **Archive name (`.kobo/Kobo.tgz`):** Firmware `6.0+` ignores `KoboRoot.tgz`. Package hooks strictly as **`.kobo/Kobo.tgz`** (extracts into `/usr/local/Kobo/`), and never stage `.kobo/Kobo.tgz` alongside `.kobo/update.tar` (optional stage1 `KFMon`).
   - **Qt 6 `/usr/local/Kobo/imageformats/` auto-load:** Qt 6 auto-loads *every* shared library inside `/usr/local/Kobo/imageformats/`. Never leave backup `.so` files, failsafe copies, or half-written binaries inside `imageformats/` — failsafes belong one directory up in `/usr/local/Kobo/` (e.g., `/usr/local/Kobo/libnm.so.failsafe`).
   - **Full `rootfs.img` OTA wipes:** `6.0+` OTAs replace `/` wholesale, wiping `/usr/local/Kobo/`, `/etc/`, and `/opt/`, while FAT32 `/mnt/onboard/.adds/` persists. Keep all persistent binaries, configs, backed-up state, and re-seed scripts in `/mnt/onboard/.adds/` (and optionally use `NickelModManager`'s **Restore after firmware updates**). Direct non-Nickel boots must also run `bootcount-ctl reset` within 4 boots or `Mount` shows a factory-reset prompt whose tap wipes userdata.

## 2. Choose the Best `6.0+` Stack by Use Case

1. **Companion UI / AI picklists alongside reading (default for Paseo):** **`Nickelite` Modal Browser + Host HTTP Server** (`nickel_browser:modal:<url> <css>`) — zero native cross-compile; runs inside stock Nickel on `6.0+` Chromium WebEngine. Verified `6.0.279225` `Nickelite` capabilities ([feature matrix](https://github.com/open-source-arena/Nickelite/blob/main/docs/feature-matrix.md)): `cmd_spawn`, `cmd_output`, `nickel_browser:modal` (+ CSS injection), `nickel_wifi`, `nickel_setting:dark_mode`, `nickel_screenshot:capture`, `kfmon`, and `.adds/nickelite/tab.ini` short-tap override (`nickel_extras` games/sketchpad, legacy Bluetooth actions, and Pocket/Reading Life are unsupported/removed on Qt 6).
2. **Native shell menus, dialogs, or system hooks inside Nickel:** **Native Qt 6 C++ `NickelHook` plugin** — compile with a provenance-audited digest-pinned `ghcr.io/nicoverbruggen/kobuild@sha256:<audited-64-hex-digest>` image (mounting source `:ro`), package as `.kobo/Kobo.tgz`, pair with `Nickelite` / `NickelModManager`, and keep persistent state under `/mnt/onboard/.adds/`.
3. **Reading-session plugins, Lua scripts, or pocket Linux terminal:** **`KOReader` (`koreader-kobov5` `v2026.07+`)** in `/mnt/onboard/.adds/koreader` — LuaJIT `.koplugin` widgets, built-in Terminal emulator, and MTK `hotspot.koplugin`; on `6.0.279225`, exit KOReader via **`Exit -> Reboot device`** (`Exit -> Exit` can freeze on boot animation).
4. **Headless daemon, tunnel, CLI utility, or single-binary `/dev/fb0` tool on stock OS:** **Static Go / Rust (`armv7-unknown-linux-musleabihf`) + `FBInk` / `efbpad`** — store binaries under `/mnt/onboard/.adds/` (survives `6.0+` `rootfs.img` OTAs) and copy executables to ext4 `/opt/bin/` with `chmod 755`. Unpack legacy userland tarballs (`KoboStuff`, `efbpad`) on host first — **never** drop `KoboRoot.tgz` into `.kobo/`. Use `FBInk` Kaleido 3 color RGBA safely only when standalone or Nickel is paused/stopped.
5. **Dedicated Elixir/OTP appliance, Phoenix/Scenic-style kiosk, IoT node, or full custom Buildroot Linux owning the whole device (10s tap dual-boot to stock Nickel):** **[`Spin42/kobo_firmware`](https://github.com/Spin42/kobo_firmware) (`nerves_system_kobo_clara_colour`, `ex_kobo_eink`, `kobo_wifi`, `fbink_nif`) or [`Spin42/buildroot-kobo`](https://github.com/Spin42/buildroot-kobo)** via `init-nerves` `pivot_root` on Clara Colour (`spa_colour`). Experimental/bring-up status; extracts stock MT8113 `mdpd`/`nvram_daemon`/`init_bin` LUTs & `wmt_*` Wi-Fi blobs into an image on `/mnt/onboard/.nerves/` and swaps `/sbin/init`. **Three `6.0+` caveats:** (a) enable OpenSSH via stock `.kobo/ssh-enabled` (ignore older README `KoboRoot.tgz` Dropbear notes); (b) `6.0+` full-`rootfs.img` OTAs wipe `/sbin/init` while `/mnt/onboard/.nerves/` survives, so re-run `mix kobo.install --reinstall` after OTAs; (c) run `bootcount-ctl reset` (or boot stock Nickel cleanly) before 4 consecutive non-Nickel boots or startup shows a factory-reset prompt whose tap wipes userdata.

## 3. Connecting & Developer Onboarding (Details: [references/device-onboarding.md](references/device-onboarding.md))

1. **USB backup first, then upgrade to `6.0.279225+`:** Mount `/Volumes/KOBOeReader` over a data-capable USB cable and back up `.kobo/` and `.adds/` off-device **before** changing or upgrading anything. Check `.kobo/version`, upgrade `< 6.0.279225` units forward to `6.0.279225+`, always write Unix **LF** line endings, and safely eject (`diskutil eject`) before unplugging.
2. **`Kobo eReader.conf` essentials:** Set `[FeatureSettings] ExcludeSyncFolders` so Nickel skips `.adds/`; set `[DeveloperSettings] AutoUsbGadget=true`; never set `FullScreenBrowser=true` (traps UI until reboot). Search `devmodeon` (Annotations) only for temporary CFA/syslog diagnostics (`devmodeoff` hides it).
3. **Stock OpenSSH (`6.0+` port `22` only):**
   - Create empty `.kobo/ssh-enabled` (rename `ssh-disabled` if present), eject, reboot, set `root` password via interactive `ssh root@<kobo-ip>`, and confirm `uname -a` + `/etc/kobo-version`.
   - `ForceCommand /etc/ssh/initial_ssh_setup.sh` breaks `ssh root@ip cmd`, `scp`, `sftp`, and `ssh-copy-id`: pipe commands via stdin (`printf '%s\n' 'uname -a' | ssh root@ip`) and transfer persistent payloads via `base64` heredoc into `/mnt/onboard/.adds/` (using `mkdir -p`, copying to ext4 `/opt/bin/` + `chmod 755` for execution).
   - `root`'s home in `/etc/passwd` is `/`, so SSH authorized keys live at **`/.ssh/authorized_keys`** (not `/root/.ssh/authorized_keys`). Once key-based stdin SSH succeeds, harden `/etc/ssh/sshd_config` (`PasswordAuthentication no`, `KbdInteractiveAuthentication no`, `sshd -t` / `sshd -T`) and keep a host script to re-apply hardening after `6.0+` OTAs.
4. **Tailscale, TLS CAs & MTK hardware quirks:**
   - Stock firmware ships **no root CA bundle**: copy Mozilla `cacert.pem` to `/etc/ssl/certs/ca-certificates.crt` before running TLS/Tailscale binaries.
   - Storage tiers: `/var/*` is `tmpfs` (wiped each boot; use `/var/run/tailscale/tailscaled.sock`); `/mnt/onboard/.adds/` is FAT32 (persists across OTAs, no Unix sockets/perms); `/etc/`, `/.ssh/`, and `/opt/` are ext4 but wiped on every `6.0+` `rootfs.img` OTA. Store public keys (`authorized_keys.pub`) and your re-seed script under `/mnt/onboard/.adds/`; prefer re-authenticating Tailscale after OTAs via an auth key in `sudo-secretspec` (note: backing up `tailscaled.state` onto FAT32 `/mnt/onboard/.adds/` exposes the Tailscale node private key to any USB-connected host — keep node state on ext4 `/opt/tailscale/` unless you explicitly accept that USB exposure trade-off). Because `6.0+` OTAs wipe `/etc/init.d/rcS` (while `.kobo/ssh-enabled` survives), trigger your post-OTA re-seed script once over interactive SSH (`ssh root@<ip>` using password/recovery, restoring `/.ssh/authorized_keys` before `/etc/ssh/sshd_config`) or a `Nickelite` `cmd_spawn` menu entry. Run **`tailscale set --accept-dns=false`** so `/etc/resolv.conf` stays intact, start boot hooks with `nohup setsid`, and `sync` before reboot.
   - MTK Kobos drop Wi-Fi on sleep (`nickel_wifi:autoconnect`), need Nickel to toggle Wi-Fi once after boot (`wmt_loader`/`wmt_launcher`), and can freeze on suspend while plugged into a charger. BLE keyboards can be paired via `bluetoothctl` for `efbpad` (`/dev/input/event*`).

## 4. E-Ink Web UI & Paseo Picklist Rules (Details: [references/ui-and-toolchains.md](references/ui-and-toolchains.md))

1. **Firmware `6.0+` Chromium Baseline (no `< 6.0` workarounds):**
   - Baseline every view in **server-rendered HTML + `<form method="POST">`** so core interactions need zero client JS; progressive JS may target modern `6.0+` Chromium WebEngine cleanly (no `QtWebKit` ES5 compromises).
2. **E-ink ergonomics & consent safety:**
   - Stark `#000` on `#fff`, 2–3px solid borders, >=48px tap targets, pagination instead of scrollbars, zero animations/shadows/hover states that ghost on Kaleido 3.
   - Escape all agent/PR/prompt strings as inert text, preserve `1. ... (Recommended)` ordering (`steps` convention), **never auto-submit on option tap** (require an explicit **Submit** button + idempotent `requestId`/`decisionRevision` token), and never ask for secrets in web forms (`sudo-secretspec` only).
3. **Reuse `djbclark-ade` Paseo primitives:** Connect host bridges through `~/src/djbclark-ade/bin/ade_paseo_client.py` (`PaseoClient`, `PaseoClient().mcp.send_agent_prompt(...)`, `WsClient`) and `~/src/djbclark-ade/bin/ade_send_guard.py`.

## 5. ADE Build, Port & Device QA Discipline

1. **Builds & tests:** Run local checks through `~/.local/bin/bgrun` (`load-watch ci decide` first); run heavy container/cross-compile builds on CI.
2. **Ports & Paseo scripts:** Register persistent ports or `ephemeral_processes` patterns in `~/ops/site-public-djbclark/registry/ports.yml`. Follow `~/src/djbclark-ade/docs/paseo-workspace-setup.md` (on-demand `type: "service"` scripts on `${HOST:-127.0.0.1}:${PASEO_PORT}` only; never `worktree.setup`, `worktree.teardown`, or `worktree.terminals`). When binding `127.0.0.1:${PASEO_PORT}`, expose it to the Kobo only over `ssh -N -R 127.0.0.1:<kobo-port>:127.0.0.1:${PASEO_PORT} root@<kobo-ip>`, Tailscale Serve, or an authenticated LAN proxy.
3. **Device QA protocol:** Follow `~/src/djbclark-ade/docs/qa-harness.md` (`qa/README.md`, `qa/SETUP.md`, `qa/Justfile` with explicit `<target>`), announce hardware use with `🚨📱🚨 USING — <host> — <why> — ~N min`, and include the full 4-field Paseo designation + interaction venue on HITL turns.
