---
id: 33
status: open
order: 47
---
**Pi-only third-party client** (operator, 2026-11-08): migration and archive-only history search shipped;
    omp/OpenCode/Crush are archived, never fallbacks. Dynamic defaults use explicit per-pool acceptance and
    task boundaries (`docs/pi-defaults.md`); normal startup and an unpinned live request passed after activation.
    Restored Grok subscription access (Pi and vendor ACP) and Antigravity Pi passed basic tool checks
    (`docs/pi-services.md`); Grok uses the cancelled plan's remaining allowance and stays manual-only.
    Machine-readable gate: `config/pi-pool-acceptance.toml` + `bin/ade-pi-pools check` (Cursor/Z.ai accepted
    2026-11-08; Grok/Antigravity/SIPB/Go still `accepted=false` until the operator flips them after
    continuation/quota/identity acceptance). Claude API credits remain billing-blocked, separate from the
    vendor subscription. Security implementation and SIPB reliability work are deferred; prior evidence
    remains in `docs/tui-security-and-pi-migration.md`.
