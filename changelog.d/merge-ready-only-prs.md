### Fixed

- `ade-merge-ready --prs N` no longer runs the review-bot gate for every other merge_now tip, which made it run for minutes on a busy repo; only the named PRs are gate-checked. (#1924)
