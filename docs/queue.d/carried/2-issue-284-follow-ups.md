---
id: 2
status: open
order: 18
---
**Issue 284 follow-ups** (2026-11-04): the goal / verify-until-pass loop (evaluate the Paseo plugin `37chengshan/goal-mode`
   first), Codex and opencode wiring of `secret_read_gate.py` and `post-edit-check --hook`, a Claude `filesystem.denyRead`
   live trial (template/render landed 2026-11-09 in `agents/claude/settings.json.tmpl` via `bin/render-secret-deny`;
   applying denyRead and enabling `sandbox.enabled` in live `~/.claude/settings.json` still needs the operator's yes,
   order 11), a Codex deny-read profile (openai/codex#22179), whether `hook-deadline` passes exit 2 through, applying the
   template's new hook and deny entries live (operator's yes, order 11), the gate's slow-glob budget LOW, and
   `bin/instruction-lint` over `~/AGENTS.md` and `home-agents.mdc`. Lives in `docs/secret-deny.md`, `docs/post-edit-check.md`.
