---
id: 76
status: open
order: 7
---
**bg/CI-route classifier defects** (peer 6e2313fe / sqlite-rebase wave, 2026-11-18): (a) `scripts/github-ci-run` prefers a local `refs/heads/ci/base` over `refs/remotes/<remote>/ci/base`, so a stale local ci/base shadows a fixed remote one and every bg offload overlays the old workflow -> repo-wide false red (e.g. missing yyjson install). Fix: prefer the remote-tracking ref, fall back to a local branch only when it is ff/equal, warn when behind. (b) the bg offload classifier is defeated by a leading `env VAR=val` prefix — `bg env SECRETSPEC_TEST_PROVIDERS=… cargo test …` is read as the command and offloaded instead of classified as a targeted run. Fix: strip leading `env VAR=val` assignments before classifying (as bg already does for other wrappers).
