### Fixed

- Resolved moved/renamed GitHub `origin` repositories canonically via `gh repo view --json nameWithOwner` in `bin/ade-pr-open` so PR creation (`-R`/`--head`), PR verification, and changelog fragment stamping work when `origin` still points to a prior owner, and cancelled obsolete active `pull_request` CI runs on the superseded pre-fill `(#PR)` head SHA after pushing the stamped fragment (#1537).
