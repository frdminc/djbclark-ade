### Added
- `skills/try-omarchy/SKILL.md` and read-only probe `bin/ade-try-omarchy-status` (`bin/ade_try_omarchy.py`) adding Try Omarchy (`omacom/try-omarchy`, stock `aarch64` Arch/Omarchy Linux VM on Apple Silicon) as a GUI VM option and an opportunistic local `linux/aarch64` + `systemd` + `pacman` test target when already running, without auto-launching the GUI app unasked (#1354).
- `system_argv_arch` catalog support (`bin/ade_install.py` `linux_distro_family`, `bin/ade_install_catalog.py`, `bin/ade_config_edit.py`, `config/install.schema.json`, `config/ade.schema.json`, `config/ade.toml`, `docs/install-catalog.md`) so `ade-install` picks Arch/Omarchy `pacman -S --noconfirm --needed` recipes for `git`, `gh` (`github-cli`), `node`, and `npm` when `/etc/os-release` reports Arch or Omarchy (#1354).

### Changed
- Updated `skills/vm-and-containers/SKILL.md`, `skills/ci-resources/SKILL.md`, `docs/skills.md`, and `docs/queue.md` to include Try Omarchy in the VM router, coexistence rules, and Arch/Omarchy `linux/aarch64` platform roadmap (#1354).
