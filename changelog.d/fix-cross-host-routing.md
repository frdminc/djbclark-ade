### Added

- Added registered-host lead lookup and guarded Paseo messaging with correlated acknowledgements. Installs `ade-send-registered` and teaches the workflow in shared skills and worker briefs. (#1294)
- The registered-host send path (`ade-send-registered`, `completion-notice --registered-hosts`) now runs the same fleet-lead fence as the legacy guard: an unreadable lead authority and a transferring lead are refused, and a predecessor is redirected only to a verified live successor. The local-daemon broker-owner check compares the known local serverId first and opens a daemon socket only when it is unknown. (#1294)
