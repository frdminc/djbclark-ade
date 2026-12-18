# Read-only `frdminc` GitHub App token (`frdminc-fleet-ro`)

*Snapshot date: 2026-12-10*

A dedicated, org-private (`public: false`), strictly read-only GitHub App on `frdminc` gives fleet and ADE read-only GitHub calls (`gh api`, `gh pr list`, `gh pr view`, `gh run list`, GraphQL queries) their own **5,000 REST core + 5,000 GraphQL points/hour** installation bucket, completely independent of the operator's personal `djbclark` GitHub PAT/OAuth quota.

## Files

- Manifest: [`.github/fleet-ro-app-manifest.json`](../.github/fleet-ro-app-manifest.json) — org-private (`public: false`), strictly read-only permissions (`actions`, `checks`, `contents`, `issues`, `metadata`, `pull_requests`, `statuses` all `"read"`), `default_events: []`, `hook_attributes.active: false`.
- Library: [`bin/ade_gh_app_token.py`](../bin/ade_gh_app_token.py) — pure-stdlib RS256 JWT signer using `openssl dgst -sha256 -sign /dev/fd/<pipe>` (zero private-key files on disk, zero secrets on argv, portable across macOS/Linux/NixOS), redirect-refusing HTTP client, fail-closed read-only permission enforcement, and atomic `0600`/`O_NOFOLLOW`/`flock` 1-hour installation token cache scoped by `api_base` at `~/.local/state/djbclark-ade/gh-ro-token/token.json`.
- Token wrapper CLI: [`bin/ade-gh-ro-token`](../bin/ade-gh-ro-token) (`status`, `run`).
- One-click operator setup: [`bin/ade-gh-ro-app-setup`](../bin/ade-gh-ro-app-setup) (`operator-script` convention).

## Managed credentials (`sudo-secretspec`)

All three values live exclusively in `sudo-secretspec` under `[profiles.default]` (never in git, env files, or agent prompts):

| Secret name | Purpose |
|---|---|
| `FRDMINC_FLEET_RO_GH_APP_ID` | Numeric GitHub App ID |
| `FRDMINC_FLEET_RO_GH_APP_INSTALLATION_ID` | Numeric installation ID on `frdminc` |
| `FRDMINC_FLEET_RO_GH_APP_PRIVATE_KEY` | RSA private key PEM (signed in-memory via `/dev/fd` pipe only) |

## Setup (one operator command)

```sh
~/src/djbclark-ade/bin/ade-gh-ro-app-setup --dry-run   # preflight only
~/src/djbclark-ade/bin/ade-gh-ro-app-setup             # interactive 2-click browser setup
```

`ade-gh-ro-app-setup` verifies that the App's own registered permissions are strictly `"read"` with zero webhook events (both on manifest conversion and on `--import-existing` via `GET /app`) before storing the private key in `sudo-secretspec`.

Setup exit codes: `0` ok, `2` usage, `3` preflight, `4` cancel/timeout, `5` GitHub conversion/scope/install error, `6` `sudo-secretspec` write/round-trip failure, `7` post-flight token/`/rate_limit` verification failure.

Alternative when reusing an already-created strictly read-only App:

```sh
~/src/djbclark-ade/bin/ade-gh-ro-app-setup --import-existing --app-id <ID> --pem-file /path/to/key.pem
```

## Usage (`bin/ade-gh-ro-token`)

Verify quota buckets (non-secret output only):

```sh
bin/ade-gh-ro-token status [--json] [--refresh] [--reason TEXT] [--openssl-bin PATH] [--secretspec-bin PATH]
```

Run a read-only `gh` command against the independent installation bucket:

```sh
bin/ade-gh-ro-token run [--refresh] [--reason TEXT] [--openssl-bin PATH] [--secretspec-bin PATH] -- \
  gh pr list -R frdminc/djbclark-ade --json number,title
```

Environment variables:
- `ADE_GH_RO_TOKEN_CACHE`: override the cached installation token file path (default `~/.local/state/djbclark-ade/gh-ro-token/token.json`).
- `ADE_GH_APP_API_BASE`: override the GitHub API base URL (`https://api.github.com` or loopback `http://127.0.0.1:<port>` for offline tests only).

`ade-gh-ro-token` exit codes: `0` ok (or child exit code for `run`), `1` `status` failure, `2` usage error, `3` token minting failure before child launch, `126` child execution failure.

`ade-gh-ro-token run` injects `GH_TOKEN` and removes `GITHUB_TOKEN` only for the child process. Every minted and cached token is verified fail-closed to hold strictly `"read"` permissions; any write or admin permission causes immediate refusal.
