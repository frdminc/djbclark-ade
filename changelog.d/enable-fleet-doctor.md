### Changed

- The `ade-fleet-doctor` scheduled job (`ade-fleet doctor --all --fix --notify`, every 15 min) is now `chosen = true` for vps-hub, mac and bigmac (operator approval 2026-12-18); each host installs it with `bin/ade-sched install`. (#1583)
