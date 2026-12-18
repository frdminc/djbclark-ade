---
id: 13
status: open
order: 27
---
**`ade-backup-stores` LOWs and schedule** (PR 24 rounds 4-22): a launchd schedule, a generation retention,
    `O_NOFOLLOW` walks, the unscrubbed `.part`; and scrub or delete the first generation (it predates the credential
    scrub). Lives in `bin/ade-backup-stores`.
