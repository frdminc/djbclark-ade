---
id: 155
status: open
---
**Dedicated read-only GitHub App installation token for frdminc fleet/ADE reads (Phase 2 quota isolation)** (2026-12-10; operator): route read-only ADE and fleet GitHub API calls targeting `frdminc/*` (and optionally `djbclark/*`) through a dedicated read-only GitHub App installation token so fleet automation gets an independent 5,000 REST + 5,000 GraphQL/hr bucket separate from `djbclark` personal PATs used by interactive `gh`, Paseo, and third-party upstream OSS repos (Phase 1 ETag/GraphQL/reserve fixes across Paseo, Ops `fleet-watch`, and ADE land first).
