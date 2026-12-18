### Added
- `skills/rollout/`: the generic rollout core (inventory, remote hosts first and the operator's own Mac last,
  an `ade-tell-all-local` warning and quiet gate on every host, day-of backup and baseline, drain, one host
  at a time with verify-then-next, rollback on any failed check, `hermes-ping` on events, lessons recorded),
  with the fork-10 lessons in `references/lessons.md` and a draft Paseo hook file to propose to
  frdminc/paseo; `docs/rollout.md` documents the per-project `.ade/rollout.toml` schema, including
  exact-match `[[quiet.allow]]` rules backed by an operator ruling, a structured `readiness` wait that needs a
  pre-activation `capture`, so a restart that never happened cannot pass it, and operator-only `operator-message` channels; `bin/ade-rollout-check` validates a
  hook file read-only (unknown keys, port-probe or sleep readiness, consoleless operator-Mac cutovers and
  mutating read-only checks are errors) and refuses when it is absent or invalid (#1336).
