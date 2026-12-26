### Fixed

- Measure Pi-hosted `cursor/*` sessions with a Composer context ceiling and a tail-scan fallback when tree replay undercounts (fixes `/loose` staying on `keep_working_context_unknown` while the harness reports very high fill, e.g. ~187% on Grok Build); `Service.lifecycle` runs `context-watch` for those routes (#1855).