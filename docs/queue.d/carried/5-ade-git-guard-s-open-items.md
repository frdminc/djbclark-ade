---
id: 5
status: open
order: 21
---
**ade-git-guard's open items** (2026-10-25 onward; W2–W4 + doctor probe + W2 `--ttl`/dry-run 2026-11-10):
   `plugins/ade-claim/` W2–W4 + W2 follow-up land on master; W2 always passes `ade_claims.py new --ttl` and
   supports `ADE_CLAIM_DRY_RUN` observe-only; `ade-install` catalog/doctor observe `paseo_plugin=ade-claim` as
   missing/disabled/ok and **never** install or enable. Still open: live Mac `paseo plugin install` of `ade-claim`
   and `ade-yolo` (or dry-run first) + observe/`new --ttl` hook path (E8 F4), the O2 redesign's residual (writes
   outside the caller's claimed workspace, with failing tests and an adversary round), the six-case enforcement
   pilot (S4) before any hard refusal (`bin/ade-claim-pilot --fixture` covers cases 1–2 in CI; 3–6 need live),
   and the optional narrowing E8 declined (F3: a security decision for the operator). Lives in
   `docs/git-guard.md`; YOLO plugin: `plugins/ade-yolo/` (#526). Rollout (observe-only install → go-live) is tracked in
   https://github.com/djbclark/djbclark-ade/issues/638 (2026-11-13: `ADE_CLAIM_DRY_RUN` gates only W2, so an observe mode
   for every hook comes before the install).
