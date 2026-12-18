---
id: 100
status: open
---
**PR 867: dated-quota design notes L1, L2, N1-N3** (2026-11-21, [PR 867](https://github.com/djbclark/djbclark-ade/pull/867) review, merged; carried to the build slice of `docs/dated-quota-overrides.md`): (L1) `plenty_min` wording: `bin/route_agent.py:286-288` is its only reader (it gates `plenty_kinds` and effort, not admission) while `bin/route_adjust.py:193-197` calls it a floor; (L2) the CI `pool_id` lint needs a named source for the pool_id list (aiuse's `semantics.pool_id_map`) and must fail closed when aiuse is missing; (N1-N3) doc notes: the PR body names them only as "N1-N3 doc notes", so read the review report before the build slice.
