---
id: 14
status: closed
---
`frontier_agent_gate._guard_state` keeps its own reader (2026-11-01): the hook calls `ade_gates.read_guard_state()` (E7).
