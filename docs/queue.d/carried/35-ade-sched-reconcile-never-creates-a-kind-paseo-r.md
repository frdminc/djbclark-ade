---
id: 35
status: open
order: 48
---
**`ade-sched reconcile` never creates a `kind = "paseo"` row** (2026-11-13): the admission factory has a launchd
    adapter only, so a Paseo schedule step gets the default `JobAdmission` and defers (exit 6, "shared admission
    incomplete"). `context-budget` was created by hand that day (`paseo schedule create`, id c98b8f3c, operator yes), so
    the ledger does not own it. Next: a Paseo-schedule admission adapter (or record manual create as the path and let
    reconcile adopt a matching live row). Lives in `bin/ade_sched.py` (`JobAdmission`, admit factory), `docs/scheduling.md`.
