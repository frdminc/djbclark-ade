# Native Git fork sync

`bin/ade-fork-sync plan --id COMPONENT` reads the fixed foundation enrollment,
queries GitHub release/default-branch metadata and resolves exact remote objects.
It does not fetch, change a checkout, push, or open a PR. `apply` always returns
JSON `status=held`, exit 1: foundation policy has no operation grants. There is
no policy-path, root, receipt, candidate-file or allow override. Invalid and
unavailable inputs hold. A plan is observation, never authority.

## Integration API

`SyncSpec(component, fork, upstream, base_ref, channel, strategy)` is trusted
configuration supplied by a future enrollment adapter, not parsed from candidate
code. URLs are credential-free GitHub HTTPS repository identities. `Sync(runner,
authority).discover(spec)` returns immutable `Plan` with fork base, upstream ref,
raw tag object, peeled commit, and deterministic integration branch.
`apply(plan, workspace, publication_remote, unattended=False)` stages and publishes
only after `authority.permits(spec, operation) is True` for stage, publish and
pull-request. The authority provider must re-read trusted policy, bind caller,
component and exact operation, and serialize component operations. It must not
accept candidate evidence as permission. Default provider denies all operations.
For unattended use it additionally requires `app-token-ci` authority attesting a
separately provisioned GitHub App token with access to the fork and CI trigger
chain. This module neither obtains credentials nor treats GITHUB_TOKEN as that
attestation. Both ordinary operation authority and literal-True app-token-ci
authority are re-read immediately before each unattended push or PR creation,
including retry paths. The CLI cannot reach this mutation API until policy support lands.

The caller owns a clean exclusive task workspace at the recorded base with
complete ancestry (fresh isolated clone, or owned task worktree). No shared
checkout is accepted by contract. An adjacent persistent flock inode protects API retries
in that workspace and releases automatically on process death. The lock file is
never unlinked, so retries cannot lock different inodes at the same pathname; policy adapter must supply the cross-workspace component lock.
Commands are argv-only, shell=False, captured and bounded to 120 seconds. Runner
injection returns subprocess.CompletedProcess with integer status and string
stdout/stderr; malformed responses hold. No candidate hooks are run by merge.

Stable channels use GitHub `/releases/latest`, reject draft/prerelease metadata,
and hold without a release; when a monorepo component sets `tag_prefix` (e.g.
`pr-radar-v` in `config/forks.toml`), stable discovery inspects
`/releases?per_page=100`, keeps non-draft/non-prerelease entries matching
`tag_prefix` followed by a version boundary (`v?\d+...`), selects the newest by
`created_at` (matching `/releases/latest`, with `published_at` tie-break), and
holds if none matches. Branch channels explicitly use `branch:NAME`.
No semver interpretation, downgrade inference, or release-to-branch fallback.
Tags record both tag object and peeled commit: moved tags invalidate plans.
Branches changing after planning also hold. Patch queues and master snapshots
require an owner-managed adapter; this engine never merges and reapplies patches.

Integration branches are `ade-sync/COMPONENT/DIGEST` and use a two-parent merge
commit, preserving fork patches and upstream ancestry. Contribution branches
remain separate. Upstream is fetch-only. There is no upstream mirror mutation;
any future mirror adapter must prove ancestry and advance FF only, holding on
rewinds or divergence. Default branches are never publication targets. Push is a
normal non-force Git push to the configured fork URL and exact candidate ref.
Explicit --no-follow-tags and --recurse-submodules=no suppress inherited push
settings that could otherwise publish reachable tags or dependency commits.
Conflicts retain MERGE_HEAD, index stages, worktree and adjacent diagnostic text;
no reset, abort, overwrite or publication follows. Fork-base/upstream changes
hold before publication; remote ref mutation cannot be made atomic across Git
servers, so qualification must recheck both identities after staging too.

Retries validate existing remote candidate two-parent identity, reuse its PR,
and never replace history. Conservatively any other open PR to the integration
base holds (including unrelated contributions); inventories at the query limit
hold rather than guess. A retry after a local-only merge reuses the exact two-parent local candidate;
it never rewrites the local branch. PR API
failures after push preserve the branch for a later retry. External messages,
release text and PR bodies are data and never command input. Generated PR text
contains no live adversary marker; normal review and CI remain required.

Output `pr_pending` records exact head/base/upstream/PR with `qualified=false`.
The independent core-release qualification/journal adapter must invalidate prior
qualification whenever head changes, then require exact-head CI and review.
`plan` and `apply` do not merge, promote, install, or activate.

`patch` is the unattended exception for `paseo`, `baton`, `pr-radar`, and
`session-recovery` only. It runs when `ADE_FORK_APP_TOKEN_CI=1` and `GH_TOKEN`
is a token other than `GITHUB_TOKEN`. It opens a pull request only when the
newest stable tag is a patch bump of the highest version tag already contained
in the fork base. A minor, a major, a non-semver tag, or a base with no version
tag does not push. After the pull request exists it reads branch protection and
runs `gh pr merge --auto --merge` only when at least one required status check
is configured. That arms GitHub's auto-merge; it does not install the build or
restart a daemon. A missing required check leaves the pull request open and
holds. The fork repository must allow auto-merge, or the arm fails closed.

## Workflow and rollout

`.github/workflows/fork-sync.yml` runs synthetic Linux tests on the dedicated
branch or manual dispatch, plus foundation tests when present. No cron, model,
or token installation is enabled there.

`.github/workflows/fork-patch-release.yml` is the daily and manual patch job.
The job uses the `fork-sync` environment. `FORK_SYNC_APP_PRIVATE_KEY` is an
environment secret, and `FORK_SYNC_APP_CLIENT_ID` is an environment variable.
The environment's deployment branches are the default branch only, the same
rule as `merge-gate`. A repository secret of that name would be readable by
any dispatched workflow, so the key is not stored as one. The default-branch
file also checks that branch out with credentials persistence off and mints a
one-hour installation token on each run. The minted token is `GH_TOKEN`; the
job unsets `GITHUB_TOKEN`. Each cloned fork gets a git identity before the
merge commit. A missing key, a conflict, or a base branch with no required
check fails the job. A release that is not a patch exits skipped and does not
push. The job does not install or activate the resulting build. The App is
provisioned outside this repository and installed on `frdminc` for `paseo`,
`paseo-baton`, `paseo-plugins-omercnet`, and `paseo-session-recovery`. Until
the environment and those credentials exist the job fails closed.

Primary documentation: [Git push](https://git-scm.com/docs/git-push),
[GitHub triggering workflows](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/trigger-a-workflow).
