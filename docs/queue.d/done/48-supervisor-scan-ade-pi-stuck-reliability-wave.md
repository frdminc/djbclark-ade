---
id: 48
status: done
---
**Supervisor-scan & `ade-pi-stuck` reliability wave** (former Carried 93, 88, 80, 79; 2026-11-26): updated `bin/ade-pi-stuck` to read aiuse schema-1.8 `unavailable` pools as `usable: False` so exhausted/near-empty `opencode:go` and `clinepass:default` sub-accounts flag as exhausted instead of `unmapped`, added fail-closed `O_NOFOLLOW`/regular-file/bounded timeout fallback to `~/.cache/aiuse/snapshots/latest.json` (`AIUSE_SNAPSHOT`, marked `stale=True`/`fresh=False` so `KNOWN_EMPTY` stays fail-closed, reporting `quota_source`), pinned explicit `clinepass-djbclark`/`clinepass-t-e` sub-account handling and tests, and updated `bin/ade-supervisor-scan` to write `.redirect-noted.*` on first redirect resolution while keeping the `ADE_SUPERVISOR_LEAD` "still names" hint gated on delivery via `.redirect-env-noted.*` so quiet runs stop repeating 288 redirect lines/day ([docs/scheduling.md](scheduling.md)).
