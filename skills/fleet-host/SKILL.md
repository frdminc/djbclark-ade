---
name: fleet-host
description: >-
  Switch which Mac is the interactive desktop host or inspect cross-host fleet status via
  `bin/ade-fleet`. Use for "/fleet-host", "switch interactive host to mac", "I'm on bigmac now",
  "both macs headless", "which host is interactive", or "fleet status". Manual operator switch
  only; agents must never switch the interactive host autonomously.
---

# fleet-host: switch interactive host and inspect fleet status

Canonical copy: `~/src/djbclark-ade/skills/fleet-host/` (edit it there, never through a TUI path; linked into every TUI via `skill-everywhere`).
Design and invariants: fleet load-distribution design (PR #1363, §III and §IV.B–D).

## Hard boundary — manual operator switch only

- **Agents MUST NEVER run `ade-fleet interactive set` autonomously** (not on load spikes, not on idle heuristics, not to relieve a busy host, and not as a side effect of another task).
- Only run `ade-fleet interactive set <target>` when the operator directly asks to change the interactive host (for example: *"switch interactive host to mac"*, *"I'm on bigmac now"*, *"both macs headless"*, or `"/fleet-host mac"`).
- Switching the interactive host **never kills or cancels running agents or builds**. Running jobs finish naturally; only new dispatches, new builds, `load-watch` profiles, and `gui-hog thaw --all` on the outgoing Mac are affected.
- Read-only inspection (`interactive show`, `status`, `probe`, `check-repo`) is safe at any time without asking.

## 1. Switch the interactive host (direct operator request only)

1. Confirm the target matches a configured interactive candidate (`bigmac`, `mac`) or `none` (both Macs headless). If ambiguous, ask the operator before switching.
2. Run:

   ```sh
   ~/src/djbclark-ade/bin/ade-fleet interactive set <bigmac|mac|none> --reason "<short operator reason>" --json
   ```

3. Report concisely to the operator:
   - The new `interactive_host`, `previous_host`, and total-order tuple `(hlc_ms, nats_seq, writer_host)`.
   - Per-host sync verification (`nats` status and every `ssh_sync` peer's `ok` / error result).
   - Whether `gui-hog thaw --all` ran cleanly on the outgoing Mac (if switching away from a Mac).
   - Any read-only `warnings` about active agents or build slots already running on the newly interactive host (confirming they were left running).

## 2. Inspect current interactive host and fleet health

- Current interactive host and mirror drift:

  ```sh
  ~/src/djbclark-ade/bin/ade-fleet interactive show --json
  ```

- Unified fleet status table (reads local and cached beacons, zero SSH):

  ```sh
  ~/src/djbclark-ade/bin/ade-fleet status
  ```

- Diagnostic beacon probe (add `--refresh` only when an explicit live SSH refresh is needed):

  ```sh
  ~/src/djbclark-ade/bin/ade-fleet probe
  ~/src/djbclark-ade/bin/ade-fleet probe --refresh
  ```

- Validate a repository's optional `.ade/fleet.toml`:

  ```sh
  ~/src/djbclark-ade/bin/ade-fleet check-repo --repo <DIR>
  ```
