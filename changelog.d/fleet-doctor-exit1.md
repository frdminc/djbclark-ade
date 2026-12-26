### Fixed

- A scheduled job can list extra success exit codes with the plist key `SuccessExitStatus`. systemd renders `SuccessExitStatus=`, cron's wrapper exits 0 for those codes, and launchd is unchanged because an interval job is not marked failed. `ade-fleet-doctor` and `ade-queue-age` treat exit 1 (findings) as success, and `ade-vm-reaper` treats exit 1 (a successful stop) as success. Exit 2 stays a failure. (#1797)
- `ade-fleet doctor` and `ade-vm-reaper` log an unexpected exception as one line and exit 2, and the `ade-fleet`, `ade-queue-age`, and `ade-vm-reaper` entry scripts do the same when the module fails to import, so a crash is not success code 1. `SuccessExitStatus` accepts only 1..125. (#1797)
