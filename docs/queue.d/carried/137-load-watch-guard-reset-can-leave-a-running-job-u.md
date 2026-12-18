---
id: 137
status: open
---
**`load-watch guard reset` can leave a running job unwatched** (2026-12-01, queued only): when `launchctl enable` fails the job stays unwatched, and the command reports success when there is no known plist.
