### Added

- Read-only `frdminc` GitHub App manifest (`.github/fleet-ro-app-manifest.json`), pure-stdlib zero-disk `/dev/fd` RS256 JWT signer and cached read-only installation token minter (`bin/ade_gh_app_token.py`), child-process token wrapper (`bin/ade-gh-ro-token`), deterministic `operator-script` setup helper (`bin/ade-gh-ro-app-setup`), `docs/github-ro-app.md`, and offline unit tests (`tests/test_ade_gh_app_token.py`) for an independent 5,000 REST + 5,000 GraphQL/hr read-only bucket via `sudo-secretspec` (#1449)
