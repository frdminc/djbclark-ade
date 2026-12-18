---
id: 153
status: open
---
**Attach operator-opened Paseo tabs to repo leads** (2026-12-08): Blocked on a Paseo app/daemon contract that records authoritative, immutable operator-tab creation provenance and exposes it to plugins. Once available, ADE should use it to attach the tab to the live repo lead or atomically register it when no lead exists, queue notices idempotently, and preserve succession and role exclusions. Treat missing or unreadable provenance as ineligible.
