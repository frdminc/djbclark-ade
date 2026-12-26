### Added

- Added read-only `bin/ade-ready` and `bin/ade_ready.py` (parallel-dev item 4) to classify `docs/queue.d/carried/*.md` items as `ready`, `claimed`, `blocked`, or `unscoped` against strict active claims (`ade_claims.list_claims("active", strict=True)`), emit deterministic table and `--json` reports, fail closed with exit 2 on unreadable registries or invalid fragments/patterns, warn on `git log` dependency typos, and support opt-in `--prs` lookups (#1874)
