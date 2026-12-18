---
id: 0a
status: done
order: -1
---
**The graft/Trail session hook imported repo-controlled JavaScript** (Carried 82; fixed 2026-11-19 in [PR 827](https://github.com/djbclark/djbclark-ade/pull/827)): project code is now reachable only with an exact `ADE_GRAFT_ALLOW_PROJECT_HOOKS=1`, and containment is judged by directory identity (`dev:ino`) rather than text, so case aliases, PATH sentinels, `TRAIL_HOME` records and node-lib/globalRoot candidates cannot reach the repo. Header states the residual limits (hardlinks/bind mounts, transitive imports, races, trusted launcher/npm). Upstream: trailhq/Trail-Code#866.
