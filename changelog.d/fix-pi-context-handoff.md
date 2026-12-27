### Fixed

- Add the Pi extension `pi-extensions/context-handoff`, registered by the ADE installer, which asks a Pi session to run `/self-handoff` at the boundary and hard context tiers and after overflow or repeated compaction, and sends one `hermes-ping` when that handoff is overdue. Standing roles such as `load-watch-mac` keep the handoff instruction. (#1912)
- Report a Pi session whose newest record is a compaction with that compaction's `tokensBefore` and the model window, marked as pre-compaction, in `bin/context-watch`. (#1912)
- Read the Pi Cursor model window from `cursor-models-cache.json`, and make `ade-self-session lifecycle` choose a handoff when a Pi session has compacted more than once and its context is unmeasured or the pre-compaction size exceeded the model window. (#1912)
