---
id: 14
status: open
order: 28
---
**First release tag and `ade-update` LOWs** (2026-10-20; plist scaffold 2026-11-09; Linux systemd path #374):
    tag once CI, rule 10 and `ade-update` are settled (the final slim-down PR is a natural point). Daily `--check`
    plist is `config/launchd/com.djbclark.ade-update-check.plist` (folded into full `ade-install apply` / `just sched-reconcile-checks` on Linux write backends; launchd reconcile write path is #520 landing on master); Linux
    systemd unit path landed (#374); `just update` / `just doctor` / `just install` aliases exist on the
    transitional catalog. First release tag remains.
