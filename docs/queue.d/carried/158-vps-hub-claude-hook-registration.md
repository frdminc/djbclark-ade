---
id: 158
status: open
---
**vps-hub Claude hook registration lags the Macs** (from the 2026-12-14 bigmac Paseo / hermes-init / ade-update handoff; checked 2026-12-16): vps-hub now has its 20 `~/.claude/hooks` links, and its `~/.claude/settings.json` registers 23 hook commands from that directory. Compared with mac, it registers no `PostCompact`, `SubagentStart`, `SubagentStop` or `TeammateIdle` hooks, and fewer entries for the shared events (for example `PreToolUse` 13 against 15). Compare event by event against mac and bigmac (key names and hook script names only, never values), decide which differences are intentional on Linux, and then align `settings.json` on vps-hub. Changing `settings.json` is a live install outside the repo, so it needs the operator's yes first (order 11).
