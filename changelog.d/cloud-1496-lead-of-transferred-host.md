### Fixed

- `ade-lead-of get` (human and `--json`) now reports `host` and `server_id` for verified and discovered leads, checks enrolled `lead_<repo>` / `ADE_FLEET_LEADS_V1` lead role records and connected Paseo hosts (including `ade.transferred_from` labels and CLI `--host` peers) when no live lead exists locally, and fails closed to the stale record (listing unreachable hosts) when a remote host cannot be reached. (#1606)
