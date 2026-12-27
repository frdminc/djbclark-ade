---
id: 184
status: open
---
**Re-ask the Paseo Progress "When you answer a working agent" setting after Fork 15+ is rolled out** (operator 2026-12-25, /steps: keep "Send right away", ask again after the rollout). Trigger: vps-hub, mac and bigmac all report fork 15 or later (`paseo daemon status --json`, `forkBuild`; all fork 13 on 2026-12-25) and `bin/ade-uparrow-smoke` passes. Then offer "Wait" via /steps. No problem with "Send right away" was recorded from 2026-12-18 to 2026-12-25.
