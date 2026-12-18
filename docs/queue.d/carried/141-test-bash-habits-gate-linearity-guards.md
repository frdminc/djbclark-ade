---
id: 141
status: open
---
**`test_bash_habits_gate` linearity guards** (2026-12-01, PR 1181 adversary Low; queued only): `run_linear` already has a subprocess timeout of `UNBUDGETED + 30` s; what remains is how large and how broad that backstop is for a slowdown that blocks without using CPU, and the newline guard limit (12 CPU s) could be tighter.
