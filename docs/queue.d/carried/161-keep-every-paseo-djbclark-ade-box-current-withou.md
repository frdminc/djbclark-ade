---
id: 161
status: open
---
**Keep every Paseo / djbclark-ade box current without a human** (operator, 2026-12-17: "make sure djbclark-ade is upgraded everywhere; for example, the sudo-ask version on mac is old", "include djbclark-ade related projects like sudo-secretspec and aiuse"): design in [fleet-auto-update.md](fleet-auto-update.md) (inventory, gaps, one pull-model updater per host built by extending `bin/ade-update-auto`, ff-only primary checkouts, soak/ring order, passive quiet gate for Paseo restarts, privileged lane for sudo-ask and sudo-secretspec that needs an order 12 amendment, phased PRs F1 to F11, ten operator decisions in section G). Re-bases Carried 32 S4. Next: the operator rules on section G; then F2 (read-only inventory + beacon block).
