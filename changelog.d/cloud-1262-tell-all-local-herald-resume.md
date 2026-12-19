### Fixed

- `bin/ade_tell_all_local.py`: excluded Herald TTS summarizer helpers (`herald.role=summarizer` or exact title `"Herald summary"` with `paseo.parent-agent-id` / `parentAgentId`) in `Snapshot.read` and `helper_reason`, cleared vanished ephemeral non-assigned helpers from `pending()`, and enqueued `paseo send --behavior queue` immediately in lead-routed `quiet`/`run` modes when a target is `idle` or `running` with no pending permissions (#1539)

### Added

- `bin/ade_tell_all_local.py`, `skills/tell-all-local/SKILL.md`: added `--resume` (with freshness bound `--resume-max-age`, defaulting to `max(3 * --interval, 1800)s`) to seed validated acknowledged and in-flight deliveries from `latest.json` across follow-up wait cycles (`--max-reports 1 --resume`) without re-messaging already-notified leads (#1539)
