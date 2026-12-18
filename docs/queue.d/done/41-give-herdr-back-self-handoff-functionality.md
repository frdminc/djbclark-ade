---
id: 41
status: done
---
**Give `herdr` back self-handoff functionality** (former Carried 122; 2026-11-25): Phase 1 shipped in [PR 996](https://github.com/djbclark/djbclark-ade/pull/996) (non-Paseo local-handoff mode and `bin/ade_self_session.py` Paseo-only hint); Phase 2 shipped in [PR 999](https://github.com/djbclark/djbclark-ade/pull/999) (automated Herdr self-handoff via `bin/ade-herdr-handoff` / `bin/ade_herdr_handoff.py`, linked via `bin/ade-update` `BIN_LINKS`, 3-way Paseo / Herdr / standalone mode split in `claude/hooks/context_size_nudge.py`, and updated [docs/self-session.md](self-session.md#h-automated-herdr-self-handoff-binade-herdr-handoff-2026-11-25), [docs/context-hygiene.md](context-hygiene.md), [skills/self-handoff/SKILL.md](../skills/self-handoff/SKILL.md), [skills/baton/SKILL.md](../skills/baton/SKILL.md), and [skills/herdr/SKILL.md](../skills/herdr/SKILL.md)).
