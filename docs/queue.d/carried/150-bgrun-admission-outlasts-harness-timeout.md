---
id: 150
status: open
---
**Local test runs time out while waiting for bgrun admission** (2026-12-07): During Mythos routing validation, the session reported losing three queued pytest runs when the harness hit its two-hour background command limit. A serial `bin/ade-lint` run held the load gate for about 3.5 hours. Reproduce with a competing long-running job and verify how the harness handles a launcher waiting for admission. Keep load admission in place and make the wait durable or report that admission timed out before the tests started.
