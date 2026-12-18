---
id: 165
status: open
---
**Route workers from vps-hub to the Mac** (2026-12-18): `bin/route_agent.py plan --host mac` from vps-hub rejects the Mac (`no_phase1_transport_from_linux`, `no_beacon`) and falls back to vps-hub, and `ade-worker-run --target-host` goes over SSH, which fails because vps-hub has no SSH route to the Mac, deliberately (a known_hosts pin, site-public d3b8039, was reverted in d076bdd). The workaround was a bare `paseo run --host wss://mac…:7263` with hand-set `ade.lead` labels (worker a786ea0b), which bypasses the router, the report stub and the launch receipt. Fix: give `ade-worker-run` a Paseo-daemon transport for registered online hosts (`paseo host ls` status online, `hub.execute` permission) and teach the router to accept it; see docs/fleet-load-distribution.md.
