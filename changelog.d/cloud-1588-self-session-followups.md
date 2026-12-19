### Fixed

- Guarded `ade-self-session finish` successor workspace pinning with the same recorded repo-lead and solo-window (`shared-window`) checks used for subtitling, serialized automatic bare-`LEAD <repo>` subtitle renames on `ade-worker-run rename-lead`'s lock order (`<successor>.lock`, then `_global.lock`), preserved verified subtitle outcomes on repeat `finish`, reused live location snapshots to eliminate redundant `paseo` CLI lookups, and updated `docs/self-session.md` with the 2026-12-18 lock/check-then-act contract and sidebar policy reconciliation (#1607)
