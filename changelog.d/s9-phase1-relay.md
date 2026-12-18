### Added

- Wired `bin/ade-browser-task relay` (`bin/ade_browser_task.py`) to `peer-link` (`--via auto|peer-link|coding-bot`, `--peer-link-comm`, `--peer-link-from`, `--peer-link-to`, `--publish`), writing rendered prompts to a `0600` temp file inside a `0700` temp directory cleaned up on exit and failing closed to `unsent` when no comm dir is configured (#1359)

### Security

- Added NATS NKey seed (`S[UAONCX][A-Z2-7]{56}`) and `-----BEGIN NATS USER JWT-----` secret detection patterns to `bin/ade-template-check`, `bin/ade-cloud-relay`, and `bin/ade_browser_task.py` argv and rendered-body guards (#1359)
