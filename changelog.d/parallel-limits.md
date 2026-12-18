### Changed

- Remove routing's frontier, per-pool, and canary agent-count caps. Frontier launches still charge the reservation and census estimates against quota. Add audited operator overrides for the frontier quota floors and label workers launched from override reservations. Apply the non-Claude frontier floor to Codex, Neon, Carbon, and Cursor Grok. Debit estimates for metered subscription slices in each plan. (#1614)
