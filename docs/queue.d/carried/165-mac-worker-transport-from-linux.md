---
id: 165
status: open
---
**Route workers from vps-hub to the Mac** (2026-12-18): `bin/route_agent.py plan --host mac` from vps-hub rejects the Mac (`no_beacon`; with a beacon it would still need `rpc_exec_ready` and a live caller `coord.sock`, else `no_phase1_transport_from_linux`) and falls back to vps-hub. `ade-worker-run --target-host` goes over SSH, and vps-hub has no SSH to the Macs by design (docs/fleet-load-distribution.md IX.12; a known_hosts pin was tried and reverted, site-public d076bdd). The workaround was a bare `paseo run --host` with hand-set `ade.lead` labels, which bypasses the router, the report stub and the launch receipt. Fix along the design: first find why `mac` publishes no `ade.fleet.v1.health.mac` beacon (its `load-watch` launchd sampler and `coord.sock`), then land the Phase 2 scoped NATS RPC. A Paseo-daemon transport (`hub.execute`) would be a second transport and needs an operator ruling first.
