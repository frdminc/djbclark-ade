# Queue — carried work, closed items, done items

Triaged 2026-11-07 by the slim-down (E11; `docs/slim/PLAN.md` J5: the queue stays a doc). Each entry is one line: what,
why it is still open (or how it closed), where it lives now. **The full text of every entry before the triage is in git
history**: `git show pre-slim-2026-11-06:docs/queue.md` (2,114 lines). New work is queued
under **Carried**, newest first, one line each, with `bin/ade-queue new`; an item leaves when it ships (into its doc) or is dropped (say why).
This file is generated from `docs/queue.d/` (one fragment per item, since 2026-12-06).
