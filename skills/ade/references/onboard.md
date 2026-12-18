# Onboarding checklist for `/ade onboard <repo>`

Bring one repo onto djbclark-ade. Copy the checklist into your notes and tick each item.
Every step **checks first and writes only when the check fails**, so a re-run on an
onboarded repo is a no-op; a step whose check finds something unexpected stops and
reports, it never overwrites. `REPO` is the repo's shared checkout under `~/src/<name>`;
`WT` is your claimed worktree of it. Commands are verified against the scripts in
`~/src/djbclark-ade/bin/` (usage text at the top of each).

```
[ ] 0 Permission, fork check, worktree
[ ] 1 AGENTS.md + CLAUDE.md symlink
[ ] 2 graft
[ ] 3 git guard hooks + claim
[ ] 4 review bots
[ ] 5 instruction-lint baseline
[ ] 6 qa/ harness (only for device/HITL QA)
[ ] 7 fork enrollment (only for a maintained fork)
[ ] 8 ~/s registration
[ ] 9 Verify
```

## 0. Permission, fork check, worktree

- A repo other than djbclark-ade needs the operator's explicit yes before any write
  (`AGENTS.md` standing order 11). Ask once, through `steps`, naming the repo.
- **Greenfield local directory (no `.git` or no `origin` remote yet, 2026-12-01):**
  When `REPO` is a brand-new local directory under `~/src/<name>` (for example, a new
  Paseo project directory), initialize it locally before creating the onboard worktree:
  1. Run `git -C REPO init -b main` and install the git guard hooks right away:
     `~/src/djbclark-ade/bin/ade-git-guard install REPO`.
  2. Write minimal `.gitignore` (at least `/graft/` plus `graft init` untracked paths:
     `/.adal/`, `/.gemini/`, `/.grok/`, `/.kiro/`, `/.windsurf/`,
     `/.github/copilot-instructions.md`) and `.ignore` (`!graft/`), then create the
     initial seed commit with `git-commit-own --no-push "chore: initialize repository" .gitignore .ignore`
     in `REPO` (`ade-git-guard`'s `claims_for_workspace_branch` scopes remote-less repos
     by common git dir so unrelated active `main` claims do not block `refs/heads/main`).
  3. Reuse an existing `ade-onboard` worktree/claim if present (`git -C REPO worktree list` and
     `python3 ~/src/djbclark-ade/bin/ade_claims.py list --state active`; exit `4` if held by
     another owner). Otherwise create `WT` from `main`
     (`git -C REPO worktree add -b ade-onboard WT main`) and claim `WT` with
     `ade_claims.py new --path WT --purpose "ade onboard"`. Keep commits local (`--no-push`)
     until the operator chooses a public (`frdminc/<name>`) or private (`djbclark/<name>`)
     GitHub remote (skip Step 4 override unless needed, and follow the local-only completion
     path in Step 9).
- **Existing repo — fork or own repo?** Read the origin with `git -C REPO remote get-url origin`, then ask
  GitHub about **that** repo by name: `gh repo view OWNER/NAME --json isFork,parent`
  (never without the argument: it would describe the repo of your cwd). Treat it as a
  fork when `isFork` is true, when origin is a third party's repo, or when origin is not
  on GitHub. **A fork keeps its upstream's layout** (`~/CLAUDE.md` item 20): steps 1, 2
  and 4 then add nothing to tracked files; local-only state goes in `.git/info/exclude`.
- Never edit `REPO` itself once seeded. `WT` is `~/src/<name>-ade-onboard-wt`. If `WT` already exists
  and its claim is yours, reuse it. Otherwise, for an existing repo with `origin`, run
  `git -C REPO fetch origin` and `git -C REPO remote set-head origin --auto`, then
  `git -C REPO worktree add -b ade-onboard WT refs/remotes/origin/HEAD`. Git resolves the
  default branch from that symbolic ref itself; never type the branch name into a
  command, because the remote's owner chooses it and it can hold shell metacharacters.
  Then claim it:
  `python3 ~/src/djbclark-ade/bin/ade_claims.py new --path WT --purpose "ade onboard"`
  (default TTL 72 h; the owner defaults to `PASEO_AGENT_ID`, and a session outside Paseo
  passes `--owner-session ID`; exit `4` means another owner holds the path: stop and ask).
  `git -C WT status` must be clean before you start.

## 1. AGENTS.md + CLAUDE.md symlink

Check: `readlink WT/CLAUDE.md` prints `AGENTS.md` and `WT/AGENTS.md` is a regular file.
Done if both hold. Otherwise, own repo only (a fork: leave upstream's agent files alone
and put local notes under a fork-only path such as `qa/AGENTS.md`):

| State found | Action |
|---|---|
| Only `CLAUDE.md`, a regular file | `git -C WT mv CLAUDE.md AGENTS.md`, then `ln -s AGENTS.md WT/CLAUDE.md` |
| Both regular files | Merge `CLAUDE.md` into `AGENTS.md`, `git -C WT rm CLAUDE.md`, then `ln -s AGENTS.md WT/CLAUDE.md` |
| Only `AGENTS.md` | `ln -s AGENTS.md WT/CLAUDE.md` |
| Neither | Write a short `AGENTS.md` (what the repo is; build and test through `~/.local/bin/bgrun`; pointers to its docs), then `ln -s AGENTS.md WT/CLAUDE.md` |
| `CLAUDE.md` is a symlink to anything else | Report it and stop; do not replace it |
| Any other state (`AGENTS.md` a symlink or directory, …) | Report it and stop |

Never use `ln -f`: a leftover file must make the step fail, not be clobbered. Do not
copy the ADE's standing orders into the new file; agents already load them.

The shared home instructions and ADE skills supply the registered-host
messaging rule. When the repo must also work in a harness that skips home
instructions, add a pointer to the [agent-surfaces skill](../../agent-surfaces/SKILL.md)
and the [ade-send-registered helper](../../../bin/ade-send-registered) to its own instructions where
repository policy permits. The send command is `ade-send-registered FULL-UUID --prompt TEXT`.

## 2. graft

- Check: `test -f WT/graft/INDEX.md`.
- Build: `graft build` in `WT` (deterministic, no API key). The graft CLI writes more than
  `graft/`: it rewrites tracked agent files (a managed `<!-- graft:start -->` …
  `<!-- graft:end -->` block in `AGENTS.md`, `GEMINI.md`; also `opencode.json`,
  `.mcp.json`, `.claude/` and `.cursor/` hook files) and adds untracked per-client
  directories (`.adal/`, `.gemini/`, `.grok/`, `.kiro/`, `.windsurf/`,
  `.github/copilot-instructions.md` <!-- placeholder: in the target repo -->); the list is `docs/queue.md` item 47 in djbclark-ade.
  Review `git -C WT status --short` after the build.
- Own repo: keep the managed block (`instruction-lint` strips it), commit `.ignore`
  (portable, re-admits `graft/` to ripgrep), keep `/graft/` in `.gitignore`
  (`graft/.cache/` embeds local paths; djbclark-ade `AGENTS.md` "Graft files in git"),
  and ignore or commit the per-client files on purpose, never by accident.
- Fork: commit nothing graft writes. Revert its edits to tracked upstream files
  (`git -C WT checkout -- PATHS`) and list `graft/`, `.ignore` and every untracked
  per-client path in `.git/info/exclude`.

## 3. git guard hooks + claim

- Check: `git -C WT config --get core.hooksPath` prints nothing, both stubs exist in the
  repository's common hooks directory (`git -C WT rev-parse --git-common-dir`, then
  `<common-dir>/hooks/reference-transaction` and `<common-dir>/hooks/pre-push`), and
  `~/src/djbclark-ade/bin/ade-git-guard claim ls --state active --json` lists your claim
  for `WT`.
- Install: `~/src/djbclark-ade/bin/ade-git-guard install WT`. The stubs go into the
  **shared** hooks directory of the repository, so they also apply to `REPO` and to the
  operator's own git there, and they outlive `WT`; an existing hook is kept as
  `NAME.pre-ade` and chained. Exit `2` not a repository; `78` `core.hooksPath` is set
  (another hook manager owns hooks: report it, do not unset it); `73` a `NAME.pre-ade`
  file is in the way (report it). `docs/git-guard.md` explains what the hooks and the
  PATH shim refuse.

## 4. Review bots

- The listed bots in `~/src/djbclark-ade/config/review-bots.toml` apply to every repo by
  default; nothing to add when they fit.
- Only when this repo must add or drop a bot: commit `.github/ade-review-bots.toml` <!-- optional: per-repo override --> on
  its default branch (format and rules: djbclark-ade `docs/review-boundary.md`,
  "Per-repo override"). A fork gets no such file unless the operator asks.

## 5. instruction-lint baseline

Two read-only runs (they cannot be combined). Write the output outside both checkouts:

```sh
OUT="$(mktemp -d)"
~/src/djbclark-ade/bin/instruction-lint --root WT --check-refs --json > "$OUT/lint.json"
~/src/djbclark-ade/bin/instruction-lint --root WT --digest --no-home --json > "$OUT/digest.json"
```

Fix every error in files you own; record warnings and the `combined_sha256` in the PR
body as the baseline. `--since GIT_REF` limits a later run to new lines.

## 6. qa/ harness (only for device/HITL QA)

Skip the `qa/` scaffold unless the repo is tested on real devices or with a human in the loop.
Otherwise follow djbclark-ade `docs/qa-harness.md`: `qa/README.md` and `qa/SETUP.md` required,
`qa/Justfile` recommended, `qa/AGENTS.md` optional (recommended on forks). Real Android
devices go through `handqa` (`docs/handqa.md`); non-Android SSH/embedded-Linux devices
(such as Rakuten Kobo via `skills/kobo`) use the same `qa/` discovery pair with explicit
target host/IP parameters and `sudo-secretspec` credential names.

- **Web / HTTP services (unrelated to device-QA skip):** For any owned HTTP/web repo
  considering Paseo workspace `scripts`, follow `docs/paseo-workspace-setup.md`
  (on-demand `type: "service"` with OS ephemeral `PASEO_PORT` only; skip `worktree.setup`,
  `worktree.teardown`, and `worktree.terminals`).

## 7. Fork enrollment (only for a maintained fork)

A fork we patch and keep rebased is enrolled by a `[[component]]` entry in
djbclark-ade `config/forks.toml`, added by a reviewed djbclark-ade PR, never by hand on a
live checkout (`docs/fork-maintenance.md`, `docs/fork-sync.md`). Check it afterwards with
`~/src/djbclark-ade/bin/ade-fork-sync --id COMPONENT plan` (read-only). Desired
cherry-picks go in `config/fork-picks.toml` (`docs/fork-picks.md`). Every local change is
also filed upstream (`AGENTS.md` standing order 8).

## 8. ~/s registration

- Check: `just -f ~/s/justfile plan` (prints what an update would change; `check` exits
  `1` when the farm is out of date).
- Fix: `just -f ~/s/justfile` (the default `update` recipe), only when `REPO` itself is a
  new `~/src/*` entry. Your `WT` under `~/src` also shows up as a pending change: that is
  expected while it exists, not something to register.

## 9. Verify

Every line only reads; all must hold before you open the PR:

1. Own repo: `readlink WT/CLAUDE.md` prints `AGENTS.md`.
2. `test -f WT/graft/INDEX.md`, and `git -C WT status --short` lists only the changes you
   mean to commit (fork: none of graft's files).
3. `git -C WT config --get core.hooksPath` prints nothing, both hook stubs exist (step 3),
   and the claim is listed.
4. The step 5 lint has no errors in files you changed.
5. `just -f ~/s/justfile plan` lists no `~/src` entry other than your `WT`.

Then finish according to whether `REPO` has a GitHub remote:

- **With remote (`origin` configured):** Commit with `git-commit-own` and push the branch.
  Open the PR **in the repo you onboarded**: for a fork, first run `gh repo set-default OWNER/NAME`
  with the fork's own name from inside `WT` (check with `gh repo set-default --view`), so the PR
  targets the fork and never the upstream parent. That setting is stored in the shared
  repository's `.git/config` and stays after `WT` is removed, which is what a fork needs;
  filing upstream is the separate order-8 step. After the merge, release the claim:
  `python3 ~/src/djbclark-ade/bin/ade_claims.py release --id CLAIM_ID`.
- **Greenfield local-only repo (no remote yet):** Commit locally with
  `git-commit-own --no-push`, fast-forward `REPO`'s `main` cleanly (`git -C REPO merge --ff-only ade-onboard`),
  release the claim (`python3 ~/src/djbclark-ade/bin/ade_claims.py release --id CLAIM_ID`),
  then clean up `WT` and the temporary branch (`git -C REPO worktree remove WT` and
  `git -C REPO branch -d ade-onboard`).
