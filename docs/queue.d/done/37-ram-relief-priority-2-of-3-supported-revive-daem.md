---
id: 37
status: done
---
**RAM relief Priority 2 of 3: supported revive, daemon bloat tracking, and safe idle-agent hibernation** (former Carried 91, 96, 97; 2026-11-24): `bin/ade-revive` ([PR 973](https://github.com/djbclark/djbclark-ade/pull/973), [docs/archived-send-guard.md](archived-send-guard.md)) provides message-free un-archive via `paseo agent reload` with succession/ownership fail-closed checks and audit logging; `bin/ram-census --daemons` and `bin/ade-tidy --idle-hours` ([PR 974](https://github.com/djbclark/djbclark-ade/pull/974), [docs/ram-relief-p2.md](ram-relief-p2.md)) track macOS daemon RSS/uptime with advisory reboot-due thresholds and safely hibernate eligible idle agents while preserving running turns, pending cards, watchers, claims, children, and unreported paid work.
