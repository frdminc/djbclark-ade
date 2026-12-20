# Fork CI offload

Snapshot 2026-12-20.

## Design

GitHub Free allows 20 concurrent standard hosted jobs. The upstream
`frdminc` repositories share the organization's pool. Push workflows
of a public upstream in a public fork owned by `danjcla` use that account's pool. A pull request
against `frdminc` still uses the upstream pool. [GitHub Actions limits](https://docs.github.com/en/actions/reference/limits),
[CI usage baseline](ci-usage.md).

Set upstream repository variable `ADE_FORK_CI=on` to opt in. Unset or
`off` selects the existing upstream test paths. No change to ruleset
27237596 accompanies this setup. The upstream Actions jobs still emit
`pytest-linux` and `context-policy` from integration 15368.
`adversary-marker` stays with integration 5655191.

1. `fork-ci-mirror.yml` takes branch pushes in `frdminc/djbclark-ade`,
   including `cloud/*`, and pushes the exact event commit to the same
   branch in `danjcla/djbclark-ade`. It uses a bare repository, runs no
   checked-out code and ignores tags and deletions. A stale event exits
   once the upstream branch tip has moved. The explicit Git lease prevents
   overwriting a concurrent fork update based on stale observations.
2. On fork pushes, `fork-ci.yml` runs `fork-pytest-linux` and
   `fork-context-policy` at that SHA. The fork always runs the full suite.
   The upstream Tests workflow keeps its original triggers, including
   master-only pushes. Outside-fork PRs and upstream pushes, schedules
   and manual dispatches keep their existing upstream test paths. The
   push-triggered fork workflow uses distinct job names so its checks
   cannot satisfy the upstream ruleset.
3. For an eligible same-repository PR, the upstream jobs compare the
   synthetic merge commit's tree with the PR head's tree, fetching only
   commit metadata. A difference or an unavailable comparison selects the
   original upstream jobs so changes to the base still receive integration
   testing. On a match, both jobs use the same fail-closed verifier.
   It checks the newest matching GitHub Actions run in the public fork,
   requiring the exact head SHA and branch, repository and head repository,
   `.github/workflows/fork-ci.yml`, and a `push` event. The run must be completed
   successfully with exactly the two expected jobs. Both must have succeeded
   in runner group `GitHub Actions` (ID 0). Each verifier
   makes at most two bounded API requests and exits with a fork run URL or
   the workflow URL when evidence is unavailable.
4. The lead runs `bin/gh-pr-wait fork-ci PR_NUMBER --wait 120` in the
   background for an offloaded PR, followed by the normal checks wait.
   This opt-in command checks once a minute off-runner. After the fork
   passes, it requests `gh run rerun --failed` only if all upstream failures
   came from the verifier step on that PR's current head. Exit 0 means the
   retry was requested or Tests already passed, exit 1 means evidence or
   the upstream run is still pending or REST quota is low, and exit 2 means
   investigation is needed. A failed fork run needs diagnosis and a new push or a successful
   fork retry before re-invoking the helper. The host uses its existing
   authenticated `gh` identity with upstream write access. There is no
   callback credential in the fork. [GitHub workflow reruns](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/re-run-workflows-and-jobs),
   [workflow runs API](https://docs.github.com/en/rest/actions/workflow-runs).

## Trust boundary

The exact commit binds the workflow and source to the same files the PR
provides. A different commit with an always-green workflow cannot provide
evidence for the reviewed head. A commit that changes its own workflow
still has the same ability to change its tests as in upstream PR CI.
Review workflow changes as part of the PR. The merge-tree comparison
preserves the original integration check when the base adds different files.
The verifier trusts GitHub's public Actions API and accepts successful job
conclusions only inside the selected successful run. API errors, unavailable
evidence, wrong origins, skipped jobs and missing runner metadata fail the
verifier. Protect the `danjcla` account with 2FA, keep sole operator
control of the fork and configure no self-hosted runners. Keep the fork
public under the pinned full name and retain the account login. Disable
offload before renaming, transferring or deleting either identity. Confirm
ownership and hosted runner metadata in the canary before relying on its
results.
[GitHub workflow jobs API](https://docs.github.com/en/rest/actions/workflow-jobs).

The mirror workflow executes the pushed workflow definition with access to
an upstream repository secret. Anyone who can push workflow changes to an
upstream branch (including agents writing `cloud/*`) is already in that
repository's push-workflow trust boundary. Scope the mirror credential to
this single disposable public fork with Contents and Workflows write only,
plus mandatory Metadata read. It can update the fork and its workflows.
Neither upstream write access nor credentials for other repositories belong
in the fork. The token is passed to Git through a temporary askpass helper
and stays out of URLs and logs. Checkouts in Tests disable persisted
credentials. The mirror has an empty default-token permission set.

## Operator setup

1. Create the public `danjcla/djbclark-ade` fork and enable GitHub Actions.
   Use it exclusively for CI mirror branches. Disable inherited workflows
   in the fork except Fork CI to avoid duplicate work from other push
   triggers. Confirm that both Fork CI jobs use standard GitHub-hosted
   runners. Check that fork branch
   protection permits the mirror to update rewritten branches with a lease.
2. Store the fork-scoped credential as `ADE_CI_MIRROR_TOKEN` in the upstream
   repository. Confirm a token-authenticated push triggers Actions.
   [GitHub token trigger behavior](https://docs.github.com/en/actions/concepts/security/github_token).
3. Confirm the mirror, Tests and Fork CI workflows are on the branches being pushed.
   Set `ADE_FORK_CI=on` for the upstream repository when ready for a pilot.
   Open an upstream-owned canary branch from the current base and push a
   fresh commit. Confirm the same branch and SHA appear in the fork, the
   fork runs both suites, and the lead helper retries any early upstream
   verifier failure. Inspect the final Actions check names and the App's
   adversary check before using this for the merge queue.
4. Refresh existing PR branches from the current base and push a new SHA
   to pick up mirroring and the verifier. A successful mirror update of
   an already-equal fork ref produces no new push event. For failed fork
   CI, retry that fork run or push a new commit.

## Rollback and rollout

Set `ADE_FORK_CI=off` or remove the variable. Use fresh PR pushes to
trigger upstream CI again. Work already queued may need to finish or
be superseded before its old result disappears. Disabling fork Actions
and revoking the mirror credential are optional clean-up after rollback.

After the ADE pilot, consider tendcf, site-djbclark, sudo-secretspec, aiuse,
paseo and fiefd in that order. Each rollout needs operator approval and
its own public fork, scoped token, explicit repository and workflow
identity, equivalent test coverage and review of its existing required jobs.
