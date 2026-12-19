---
name: operator-script
description: >-
  Standard pattern for deterministic, operator-runnable Python scripts that handle
  human-in-the-loop flows (OAuth consent, credential imports, daemon/app cutovers,
  interactive setup) without an AI turn babysitting secrets. Use when asked to
  write a script the operator runs themselves that talks back to the owning agent.
---

# operator-script — deterministic Python scripts for operator-in-the-loop work

Canonical copy: `~/src/djbclark-ade/skills/operator-script/` (linked into every TUI via
`bin/skill-everywhere`). Starter template:
`skills/operator-script/templates/operator_script.py`.

## When to use

Reach for this pattern whenever an operator-in-the-loop procedure would otherwise take
multiple chat turns of pasting URLs, copying secrets, or checking intermediate state —
for example OAuth/PKCE consent flows, vault credential imports, cutover/upgrade scripts,
or one-time interactive device setups.

Instead of driving each step with an AI turn (risking secret leakage into transcripts or
wasted back-and-forth), write **one deterministic, idempotent Python script** that the
operator runs once. The script verifies prerequisites, performs the work safely inside
the secret boundary, measures the real outcome, and notifies the owning agent directly.

## Six non-negotiable invariants

1. **Deterministic and idempotent.** Follow a fixed pipeline:
   `preflight -> numbered steps -> measure/verify -> notify -> one-line verdict`.
   Re-running after a partial failure or fix must be safe. Support `--dry-run` so the
   operator (and tests) can preview every side effect before touching state.
2. **Preflight with named failures and exact fix lines.** Before mutating anything or
   opening a browser, check runtime prerequisites (Python version, required binaries,
   vault declarations, expected identifier shape via length + `sha8` fingerprint). On
   failure, exit `3` with the exact mismatch and the exact command that fixes it — never
   a vague "it didn't work".
   - **Match a declaration, never a phrase.** A friendly error message is prose and will
     change (for example `"is not resolved"` vs `"is not defined in profile"`); a
     declaration list is data. Any preflight that asserts on error text or uses a
     substring check (`MY_NAME` satisfied by `MY_NAME_SUFFIX`) is a latent silent pass.
     Verify every write target against `sudo-secretspec export-declarations` using exact
     set membership (`ss_assert_declared`) **before** spending any one-shot human
     interaction (such as an OAuth authorization code).
3. **Secrets move `vault -> memory -> vault` only.**
   - Read secrets only via `sudo-secretspec get NAME --reason "..."` (`stdin=DEVNULL`,
     `stdout=PIPE` as raw bytes, `stderr=DEVNULL` — never echo, log, or attach raw
     broker exceptions as `__cause__`/`__context__`). Strip at most one trailing
     broker framing newline so payload characters are preserved.
   - Write secrets only via `sudo-secretspec set NAME --reason "..."` on **stdin**
     (never on argv, never in a temp file, never in a log, never pasted into chat).
     Because `sudo-secretspec`'s piped `set` trims leading/trailing whitespace, reject
     values with leading/trailing whitespace or embedded NULs rather than silently
     storing an altered credential.
   - Treat `--reason`, binary paths/`PATH`, and notification messages as trusted
     non-secret inputs; never interpolate secrets into them, state files, or tracebacks.
4. **Honest, deterministic exit codes.** Map every failure class consistently:
   - `0` — succeeded and post-flight measurement passed
   - `2` — CLI usage or invalid input file/argument
   - `3` — preflight failed (missing tool, mismatched vault item, bad state, or an
     undeclared write target caught before spending a human interaction)
   - `4` — operator cancelled, denied consent, or timed out waiting for interaction
   - `5` — external operation or protocol exchange failed
   - `6` — storing credential or persisting state failed
   - `7` — post-flight verification/measurement failed
5. **Measure, don't assume.** Never treat an exit code `0` or HTTP `200` as proof of
   durability or correctness. Inspect and print the real runtime properties returned by
   the system — for example:
   - OAuth token responses: read `refresh_token_expires_in` and warn loudly if a
     Testing-mode app issued a ~7-day expiring token instead of a durable credential.
   - File writes: verify actual mode (`0o600`) and parsed content after atomic
     `tempfile.mkstemp` -> `fchmod(0o600)` -> `fsync` -> `os.replace`.
   - Service/cutover scripts: run an independent live readback probe after the action.
6. **Direct, boring agent notification.** When finished (or on a terminal failure worth
   reporting), notify the owning agent directly with
   `paseo send --json --no-wait --behavior queue` carrying **state, lengths, and `sha8`
   fingerprints only** — never raw secrets or untrusted response bodies — and verify the
   structured JSON receipt (`.status`) alongside the exit code (`rc == 0` with
   `sent`/`completed`/`queued`, or `rc == 5` with `queued`). Validate the target agent ID
   as a canonical UUID (never starting with `-`); resolve the repo lead via
   `bin/ade-lead-of get <repo> --json` (requiring `verified: true`) when not pinned by
   `--notify-agent`.

## Conventions

- **Stdlib-first Python 3.9+:** prefer zero third-party dependencies so the script runs
  anywhere with `/usr/bin/env python3` (use `uv run --with ...` only when a native
  crypto/parser library such as `bcrypt` is strictly required).
- **Browser opens:** use `~/src/djbclark-ade/bin/open-clean <url>` or `open <url>`
  (never hardcode a browser name like Orion or Chrome).
- **Atomic file writes:** stage in the destination directory with `tempfile.mkstemp`,
  `os.fchmod(fd, 0o600)`, `flush()`, `os.fsync(fd)`, and `os.replace(tmp, target)`.
- **Installation:** install operator-runnable scripts atomically (temp alongside +
  `mv -f` on the realpath) into `~/.local/bin/<name>` when meant for direct shell use.
- **Testing:** every operator script should have offline unit tests using synthetic
  fake `sudo-secretspec` and `paseo` binaries in `tmp_path` to prove argv/stdin secret
  isolation, preflight failure codes, `--dry-run`, and non-secret notification payloads.

## Generic manifest-driven runner (`bin/ade-operator-run`)

For standard operator secret-entry and interactive local step workflows, prefer the shared
runner [`bin/ade-operator-run`](../../bin/ade-operator-run) instead of writing a one-off
per-session Python wrapper:

```bash
ade-operator-run [--dry-run] [--notify-agent UUID] [--report-json PATH] <manifest.json>
```

Write a temporary, **strictly non-secret** JSON manifest (`version: 1`, owner-only mode
`0600`, no symlinks, capped at 256 KiB, nesting depth 32, and 10,000 nodes with clean
exit `2` errors) describing:

- `preflight`: read-only checks (`binary`, `path_exists`, `secret_declared`,
  `secret_present` with optional `expected_len`/`expected_sha8`, and argv-only `command`).
  In live runs, every write target in `secrets` is also checked for exact declaration
  membership (`sudo-secretspec export-declarations` or `secretspec.toml`) before any
  human prompt.
- `secrets`: secret targets with `source` (`getpass`, `file_base64`, or `file`) and
  `backend` (`sudo-secretspec` or `secretspec`), written strictly via **stdin** (never
  argv, logs, or temp files) with `len` + `sha8` reporting only and automatic post-flight
  readback digest verification.
  - Every prompt displays the destination vault target (`backend`, `profile`, `provider`,
    and `cwd`) before accepting input; when `provider` is omitted on `secretspec`, the
    prompt notes that SecretSpec resolves the provider from `<cwd>/secretspec.toml` (or
    user config).
  - Manifest-supplied `file_path` entries require explicit `[y/N]` operator confirmation
    with quoted path display before the file is opened or stored (declining or EOF exits
    `4`); manifest paths (`file_path`, `cwd`, `path`, `declarations_file`) containing
    control characters (`\x00-\x1f`, `\x7f`, C1) or Unicode format/bidi characters (e.g.,
    U+202E) are rejected with exit `2`.
  - `secretspec` `provider` values are restricted to verified bare vault provider names
    from SecretSpec's provider catalog (`keyring`, `onepassword`, `lastpass`, `pass`,
    `gopass`, `protonpass`, `passbolt`, `keeper`, `doppler`, `vault`, `openbao`, `bw`,
    `bws`, `awssm`, `awsps`, `gcsm`, `akv`, `scaleway`, `setec`, `infisical`). Bare
    names only are accepted — URI spellings (`onepassword://vault`, `dotenv://...`) and
    plaintext/file/env providers (`dotenv`, `file`, `env`, `null`) are refused with exit
    `2` (configure URI-scoped aliases in `secretspec.toml` or omit `provider`).
  - `sudo-secretspec` read/write operations (`secrets`, `secret_present`, and
    `secretspec` defaults) support `profile: "default"` only and do not accept `provider`
    overrides (rejected with exit `2`; use `backend: "secretspec"` for multi-profile
    writes or explicit vault providers). Read-only `preflight` `secret_declared` checks
    on `sudo-secretspec` may specify any profile because `export-declarations` returns
    all profiles.
- `steps`: optional non-secret local steps executed with argv lists only (never
  `shell=True`).
- `postflight`: independent post-flight measurements (`secret_present`, `file_mode`,
  `path_exists`, `command`) mapped to exit `7` on failure.
- `notify`: optional `agent_id` (canonical UUID) or `repo` (resolved strictly via
  `bin/ade-lead-of get <repo> --json` requiring `verified: true`, matching `repo`,
  `state: "live"`, and canonical UUID `lead`) for
  `paseo send --json --no-wait --behavior queue` carrying non-secret measurements only
  and verifying the top-level JSON receipt `.status`.

Key runtime guarantees:

- `--dry-run` validates the manifest and previews actions **without** performing live
  vault reads (skips `sudo-secretspec export-declarations`, `secret_present`, and
  `skip_if_present`), reading manifest `file_path` contents, running command checks or
  steps, sending notifications, or writing reports — so `--dry-run` never triggers
  Touch ID / `sudo-ask`.
- `--report-json PATH` atomically writes a private (`0600`) non-secret JSON summary on
  success and on post-validation runtime failures in live mode (recording `exit_code`,
  `phase`, and `notified`; skipped in `--dry-run` and on CLI/manifest validation errors).
- `bin/ade-operator-run` rejects manifests that are group/world-writable, symlinked,
  exceed size/depth/node limits, contain control/bidi characters in paths, contain
  forbidden secret-bearing keys (`value`, `secret`, `token`, `password`, `pem`, etc.),
  or embed secret-like literals (PEM keys, PATs, API key prefixes, NATS seeds, Bearer
  tokens).
- Fake CLIs for offline tests can be injected explicitly via `--sudo-secretspec-bin`,
  `--secretspec-bin`, `--paseo-bin`, `--lead-of-bin` (or the corresponding
  `ADE_OPERATOR_*_BIN` environment variables) without mutating `PATH`.

## Starting from the template (custom flows)

When a flow needs custom protocol logic beyond the manifest runner (for example a local
loopback OAuth/PKCE HTTP callback server), copy
`skills/operator-script/templates/operator_script.py` into your target repository's
tools directory, fill in `SCRIPT_NAME`, `preflight_checks()`, `execute()`, and
`measure()`, and add focused offline tests.

Reference consumer: `techno-euphora`'s `dann-consent.py` (Gmail OAuth PKCE consent flow
with vault client-ID `sha8` preflight, stdin-only refresh-token storage,
`refresh_token_expires_in` warning, and direct non-secret `paseo send` to the repo lead).
