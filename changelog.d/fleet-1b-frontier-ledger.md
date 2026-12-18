### Added

- **Shared NATS CAS frontier reservation ledger and fail-closed cross-host recovery**: Upgrade `bin/ade_frontier_reservations.py` and `bin/route_agent.py` to support shared JetStream CAS storage (`ade.fleet.v1.frontier.ledger`), `origin_server_id` / `target_server_id`, host-qualified `<server_id>:<agent_id>` consumers, target-side `verify_remote_claim` handshake, `+5.0 s` cross-host reconciliation clock-skew margin, and fail-closed `recover --settle` inspection of `target_server_id` (#1371).
