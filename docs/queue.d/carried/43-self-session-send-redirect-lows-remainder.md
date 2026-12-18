---
id: 43
status: open
order: 52
---
**Self-session send-redirect Lows, remainder** (2026-11-15; sr-43 fixed a, c, e): (b) a stale `AGENT_RUNNING` survives a crash in a second archive call (R1); left on purpose (rv-753 B1): it is hour-bounded and fails toward the live, acknowledged successor, whereas clearing it before each retry call opens a window where peers reach the predecessor being archived; an in-flight marker (`ARCHIVE_IN_FLIGHT` with a stamp, counted as a wait for about 120 s) is the later design. (d) the one-hour `ACK_WINDOW_SECONDS` can still expire during a long `finish` retry (N2). Left on purpose: expiry falls back to the predecessor, the safe direction (no third-agent misroute, no archived target), and a longer or renewable window needs a heartbeat stamp that a stuck handoff could also keep alive (`accept` keeps the first stamp for that reason). Reports `~/.local/state/agent-reports/a4e18327-55e8-434c-ad2c-5ef6b65edf41/rq-38r-report.md`, `~/.local/state/agent-reports/9aed22b1-98b6-4779-8ba9-09da19b49ae5/lead-adversary-review-pr-736-r2-report.md`.
