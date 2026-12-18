---
id: 147
status: open
---
**Arch / Omarchy (`linux/aarch64`) full install completion** (2026-12-06; `system_argv_arch` + `skills/try-omarchy` + `bin/ade-try-omarchy-status` landed here, and `tendcf` tracked in [frdminc/tendcf#166](https://github.com/frdminc/tendcf/issues/166)): `bin/ade_user_install.py` `install_sudo_secretspec` currently rejects `linux/aarch64` because `frdminc/sudo-secretspec` (`v0.21.1-sudo.14`, checked 2026-12-06) publishes `x86_64-unknown-linux-gnu.tar.gz` and `arm64.deb` but no `aarch64-unknown-linux-gnu.tar.gz` tarball (or Arch package). Once `sudo-secretspec` publishes an `aarch64-unknown-linux-gnu.tar.gz` asset, accept `linux/aarch64` in `bin/ade_user_install.py` and verify an end-to-end `ade-install` dry-run/doctor pass inside Try Omarchy.
