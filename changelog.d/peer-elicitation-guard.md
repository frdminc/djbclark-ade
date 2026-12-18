### Fixed

- Added fail-closed peer-elicitation and permission-response guards (`bin/ade_permit_guard.py`, `bin/ade-paseo-guard`, `libexec/agent-bin/paseo`, `claude/hooks/archived_send_gate.py`, `agents/claude/settings.json.tmpl`) blocking agents from answering operator `ask_question`/`elicitation:*` cards, `--all`, remote/`--home` targets, or non-owned peer agents (`getpaseo/paseo#12787`). (#1439)
- Updated `AGENTS.md` (standing order 10) and `docs/messaging-architecture.md` to forbid answering peer `[agent_needs_permission]` / `elicitation:*` cards and require `notifyOnFinish: false` on peer MCP `send_agent_prompt` calls. (#1439)
