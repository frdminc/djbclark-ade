---
name: ade
description: >-
  One entry point for djbclark-ade itself: orient and find an existing ADE tool
  before hand-rolling one (/ade, /ade find), keep this machine's checkout and
  skill links current (/ade update: fast-forward pull, relink skills, CHANGELOG
  delta), onboard another repo onto the ADE (/ade onboard <repo>), and run a
  read-only health and drift check (/ade doctor). Use for "update the ADE",
  "pull the toolchain", "are my skills current", "is there an ADE tool for X",
  "start using djbclark-ade in this repo", "ADE doctor", or after a new skill or
  changelog entry lands upstream.
argument-hint: "[find <purpose> | update | onboard <repo> | doctor]"
---

# djbclark-ade entry point: use, find, update, onboard, doctor

Read the first word of the arguments (or of the request) and run that section only:

| Argument | Section | Writes? |
|---|---|---|
| none, `use`, `find <purpose>` | [A. Use and find](#a-use-and-find) | no |
| `update` | [B. Update](#b-update) | the canonical checkout and its links only |
| `onboard <repo>` | [C. Onboard](#c-onboard) ([references/onboard.md](references/onboard.md)) | the target repo, in a claimed worktree, plus its shared git hooks directory |
| `doctor` | [D. Doctor](#d-doctor) | no (only the `git fetch` of `ade-update --check`) |

The canonical checkout is `~/src/djbclark-ade`. Commands are its own
scripts; each has its usage text at the top of the file. Read exit codes and JSON, never
prose, and never read an exit status through a pipe: write `cmd > out.log 2>&1; echo "rc=$?" > out.rc`.

## A. Use and find

1. **Look before you build.** Before writing a new script or skill, run
   `~/src/djbclark-ade/bin/tool-find <2-4 purpose words>` (`--json`, `--kind script|module|skill|binary`,
   `--limit N`). It is keyword and stem search, not semantic: on a miss, retry with
   concrete nouns. For MCP servers use the `mcp-find` skill (`~/src/djbclark-ade/bin/mcp-find`). A new
   `bin/` or `tools/` script carries a `tool-find:` line in its brief and PR
   (`docs/tool-discovery.md`).
2. **Read the map, not the tree.** `~/src/djbclark-ade/AGENTS.md` is the doc index; `docs/skills.md`
   lists every skill; `graft ask "<question>" --source --no-refresh` answers "where is X" in any
   graft-indexed repo.
3. **Route to the specialist skill; do not restate it here.**

| Need | Skill |
|---|---|
| Split work across agents, collect reports | `fan-out` |
| Find and message a peer across registered Paseo hosts | `agent-surfaces` |
| Which model, effort or pool; quota | `model-routing` |
| Replace this whole session or lead | `self-handoff` |
| Split-brain crash recovery or opaque rejection triage | [docs/incident-recovery.md](../../docs/incident-recovery.md) |
| Tidy a repo's Paseo windows and workers | `tidy` |
| Machine load, standing watchers | `watch` |
| Questions or decisions for the operator | `steps` |
| Loose ends before finishing | `loose` |
| Code navigation | `graft` |
| MCP capability lookup | `mcp-find` |

## B. Update

Runs `~/src/djbclark-ade/bin/ade-update`, the one update command (README "Install and update (this
machine)"). It changes nothing outside the documented update steps: checkout
fast-forward, skill links, the `~/.local/bin/<tool>` links of `BIN_LINKS`, the canonical
`~/.claude/helpers/graft-hooks.cjs` regular-file copy (0755) and its exclusive
`*.bak-<UTC stamp>` backups, plus the settings, GUI bundle and state steps described in
`bin/ade-update`. The helper comes from the committed target revision on `master` at
fetched `origin/master`; local helper edits, another branch, empty or invalid source
prevent installation. Node validates syntax without executing the helper.

1. Read-only first: `~/src/djbclark-ade/bin/ade-update --check` (add `--json` for a
   machine-readable report). It fetches and changes nothing else.
   The JSON includes local directory plugin source, status, checkout fingerprint,
   and the observed daemon epoch. The loaded digest is null until Paseo can
   attest to it. Plugin observation reads daemon status and the plugin list.
2. Apply: `~/src/djbclark-ade/bin/ade-update`. It pulls with `--ff-only` of the commit
   it checked, relinks missing skills with `skill-everywhere`, creates or repairs the
   `~/.local/bin/<tool>` links of `BIN_LINKS` (`git-commit-own`, `load-watch`,
   `agent-id`, …; only a missing link or a stale one into a djbclark-ade checkout, never
   a regular file or a foreign symlink), installs the validated helper copy atomically
   with a backup, and prints the CHANGELOG entries new since `~/.local/state/ade/applied`.
3. Read the exit code and the report, not the prose: `0` current; `10` behind (under
   `--check`) or a skill, `CLAUDE.md`, `~/.claude` or `~/.local/bin` tool link still
   wrong, helper copy drift or refused helper source; `2` usage or a local modification
   blocks the pull; `3` the branch cannot fast-forward; `4` git, network,
   skill-everywhere, the helper validation tool or file I/O, or the state file failed.
4. Run it yourself, in the background when a fetch may be slow
   (`run_in_background: true`); never read its result through a pipe.

Handling each exit:

- `10` with skill rows: `~/src/djbclark-ade/bin/skill-everywhere --check NAME` shows the
  missing client; a row the script leaves alone is a real directory or another
  installer's link, so report it and do not overwrite it.
- `10` with Claude command, agent, or hook links: on the current canonical checkout,
  run `~/src/djbclark-ade/bin/ade-update --fix-links`. It backs up any displaced entries
  under `~/.local/state/djbclark-ade/link-backups/` and reports live foreign links for
  inspection. It repairs links independently of the update and settings steps.
- `10` with a bin-link row: a regular file or foreign symlink sits at
  `~/.local/bin/<tool>`; report it with the printed fix, never overwrite it. A tool
  listed as skipped is not in this checkout yet.
- `2` or `3`: a local modification or diverged branch is the operator's work. Say which
  path or branch, and do not stash, reset or merge it. Ask the owner.
- `4`: fix the cause the message names, then re-run `--check`.

Outside the canonical checkout (a second clone, a worktree) `ade-update` is report-only
for skill links and the helper copy (no live writes or fix commands). Do not point it at
another checkout to "fix" links. The `--auto`, `--apply-checkout` and `--apply` modes are
for the scheduled job (`bin/ade-update-auto`), not for an interactive update.

Done means: re-run `ade-update --check` and expect exit `0`. Report the new HEAD and any
CHANGELOG lines. If an agent TUI still lacks a new skill, start a new session (or
`/reload-skills` in Claude Code); a present link does not prove a running TUI reloaded
its catalog.

## C. Onboard

Bring another repo onto the ADE (instruction files, graft, git guard, review bots,
baseline lint, QA harness pointer, fork enrollment, `~/s` view). Load
[references/onboard.md](references/onboard.md) and walk its checklist in order. It is
idempotent: every step checks before it writes, so a re-run on an onboarded repo changes
nothing. Changing a repo other than djbclark-ade needs the operator's yes first
(`AGENTS.md` standing order 11); ask through `steps`, then work in a claimed worktree of
that repo (order 9), never its shared checkout.

## D. Doctor

Read-only, except the `git fetch` that `ade-update --check` makes in the canonical
checkout (remote-tracking refs only). Run each check, record its exit code, and report one line per check (`ok`,
`drift: <what>`, or `error: <what>`); change nothing, even when a fix is printed. A
non-zero exit is a finding, not a reason to stop the remaining checks.

| Check | Command | Healthy |
|---|---|---|
| Checkout, skill and tool links, helper copy | `~/src/djbclark-ade/bin/ade-update --check --json` | exit `0` |
| Every skill linked into every installed TUI | `~/src/djbclark-ade/bin/skill-everywhere --check --all` | exit `0` |
| Installed components (probes, PATH, Pi pools) | `~/src/djbclark-ade/bin/ade-install doctor --json` | no failing component |
| Instruction files: structure and references | `~/src/djbclark-ade/bin/instruction-lint --root REPO --check-refs` | exit `0` |
| Instruction files: digest to compare later | `~/src/djbclark-ade/bin/instruction-lint --root REPO --digest --no-home --json` | prints `combined_sha256` |
| Workspace claims | `~/src/djbclark-ade/bin/ade-git-guard claim ls --state active --json` | no stale claim of yours |
| `~/s` view matches `~/src` | `just -f ~/s/justfile plan` | no pending change except live worktrees |

`REPO` is the checkout under test (`~/src/djbclark-ade` for the ADE itself).
`--digest` cannot be combined with `--check-refs`: run them as two commands. For an
onboarded repo, also re-run the "Verify" step of
[references/onboard.md](references/onboard.md); every item there only reads (it checks
`graft/INDEX.md` rather than running the graft CLI, which can rewrite hook files). <!-- optional: generated index -->
