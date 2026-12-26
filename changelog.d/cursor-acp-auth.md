### Added

- Added an `ade-yolo` regression test confirming modeless `cursor/auto` resume (`currentModeId: null`) reaches `listControls` without null draft fields (#1803).
- Documented the headless Linux `cursor-agent acp` authentication root cause (API-key-persisted `auth.json` wiped to `{"signedOut": true}` by ACP `LOGIN` check, `--api-key-file` ignored in `runAcp`, and `NO_OPEN_BROWSER=1 agent login` OAuth fix) in `docs/agent-modes.md` (#1803).
