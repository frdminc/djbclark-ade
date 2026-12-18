---
id: 108
status: open
---
**A local session outside Paseo has no inbox or reply route** (2026-11-21, source: session fc3aebe6's report via lead eeba6fa1; queued only, not built): fc3aebe6 was a plain-terminal Claude session with no name and no Paseo id. It is no NATS role (subjects are per role, `docs/nats-jetstream-implementation-plan.md:25`), so it has no inbox, and `docs/signed-agent-message.md` is paper only. The only documented route is `ListAgents` + `SendMessage` between Claude Code sessions (`docs/orchestration-practices.md:288-306`, 5a item 6; ack form 6b); Codex, Pi, Cursor and Hermes agents have no route, and an unnamed session is a poor `ListAgents` row. Today the rule is "name a reply file". Design a reply route: a NATS per-session subject, or a standard reply-file convention (a `Reply file:` line in the `paseo send` body) that the archived-send guard and `docs/orchestration-practices.md` announce, so any TUI can answer such a session.
