### Fixed
- Expanded `route_agent.operator_disabled()` through `Service.pool` provider bindings (`s.pool[0]`) as well as `shares_pool` to a fixed point, so disabling `omp` in aiuse's `[disabled_services]` also excludes `anthropic` (refs #1664) (#1690)
