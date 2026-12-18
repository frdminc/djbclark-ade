### Fixed

- Frontier reservation reconciliation never silently drops an unreconciled `settling` row on timeout (`SETTLE_MAX_S`): its estimate stays subtracted until a verified post-release pool reading (`reading_at >= released_at`) arrives, writes prune `settling` rows only when BOTH reconciled and past `settle_until`, and admission fails closed past timeout (`route_agent.py reserve` exits 75 and `plan`/`adjust` unroute `frontier` on that pool and its `shares_pool` peers with instructions to refresh via `aiuse --available --live`) (#1350).

### Changed

- `route_agent.py reserve`, `plan`, `adjust`, and `ls` query a live Paseo frontier consumer census (`paseo_agent_rows()`) to count unreserved live frontier agents against `frontier_per_wave` and pool headroom, surface them in `ls [--pool POOL] [--json]` as `state: "unreserved"`, and fail closed if the census is unreadable (#1350).
- `bin/ade-worker-run` requires `--reservation <ID>` (pointing to an active `held` reservation on the target pool or its `shares_pool` peers) when dispatching `--label ade.kind=frontier` or `[dispatch].frontier_models` workers, and automatically attaches the spawned agent ID to the reservation after `paseo run` returns (#1350).
