---
id: 120
status: open
order: 70
---
**Update the Resources plugin to catch non-CPU/non-RAM load-producing causes like `/watch load`** (operator, 2026-11-24; priority: at the END of the queue, after the other Carried items; queued only, not built): extend the Paseo Resources plugin (`zedobaia/resources`, `ZedObaia/paseo-plugins` `plugins/resources`, [docs/paseo-host-ram-plugins.md](paseo-host-ram-plugins.md)) so it detects and surfaces load-producing causes beyond plain CPU and RAM — matching `/watch load` (`bin/load-watch` / `skills/watch/SKILL.md`: per-core 1/5/15m load averages, compressor churn, `swapins`/`pageins`, I/O or uninterruptible-wait load spikes, and non-CPU/RAM incident drivers). Check upstream issues/PRs on `ZedObaia/paseo-plugins` first and upstream any plugin change (order 8).
