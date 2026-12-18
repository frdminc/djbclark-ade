---
id: 69
status: open
order: 12
---
**Enforce Paseo workspace layout so the multi-window mess never recurs** (operator, 2026-11-17): the live roster held ~37 workspaces with duplicate `WORKER djbclark-ade (Wave 7/8)` windows, legacy `MAIN *` names, and stray/untitled windows (`watch`, `paseo4herdr`, `Dann Home`) in violation of `docs/workspace-layout.md` (at most LEAD/WORKER/OTHER per lead and repo, tabs in the fitting box, no lead id in the name, supersedes MAIN/WORKERS/USER). `bin/ade-tidy` and the `ade-window-name` plugin correct names reactively, but nothing prevents the pile-up; plan and implement automatic enforcement (a `workspace.create.after`/`agent.open.before` hook that applies the three-box rule and refuses/renames duplicate or `MAIN` windows, or a scheduled `ade-tidy --apply` under a lock) so cleanup is not a recurring manual slice. Preserve running agents, the lead, and other leads' live chains during any enforcement; no archiving of a non-idle agent.
