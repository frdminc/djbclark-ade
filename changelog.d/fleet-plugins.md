### Added

- Added the Fork 15 Paseo fleet plugin manifest and rollout reconciler, with updater protection derived from manifest ownership (#1611)
- Enforced native source pins for protected managed plugins on daemons that advertise plugin source pinning (#1611)
- Made plugin migration preflight its source before removal and preserved mutation receipts across verify and dry-run (#1611)
