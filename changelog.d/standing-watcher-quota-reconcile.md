### Changed

- Reconcile depleted standing watchers during fleet idle sweeps before `/loose` delivery, including `error` and closed-tab sessions, with verified Pi replacement pools. (#1914)
- Idle sweep reconciliation complements per-agent quota switches on `/loose` delivery; manually pinning a standing watcher onto an exhausted Pi pool is still overridden on the next idle sweep when `choose_sweep_model` finds a healthy replacement. (#1914)

### Fixed

- Closed standing watchers can switch Pi models under `--require-quiescent`, and the pre-switch eligibility recheck still runs for a closed watcher. (#1914)
- Standing-watcher quota reconcile identifies watchers from the registered watcher id and structured labels, not from a window display name. (#1914)
