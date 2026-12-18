---
id: 40
status: open
order: 50
---
**Settings template: remaining merge gaps** (operator, 2026-11-14, ec-01; refresh st-40 2026-11-15; applied by `bin/ade-settings-apply` via `ade update`, st-apply, PR 759, docs/claude-settings-apply.md): still open: `agents/claude/modify_merge.py` `merge_owned` replaces each `hooks.<Event>` list wholesale, so a future modify_ apply would drop the live-only registrations (Paseo's own `hooks claude <Event>` hooks, graft `pre-edit`/`pre-bash`/`post-bash-fail`, the collie beacons, the live `|| exit 0` suffix on graft hooks) and the `siyuan` `deniedMcpServers` entry; the template does not carry them on purpose (`ade-settings-apply` never applies non-ADE hooks). Next: make `merge_owned` retain live entries or retire it.
