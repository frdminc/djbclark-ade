# GitHub Actions CI pools

The frdminc organization and the danjcla account have separate standard hosted runner pools.
`ade-ci-pools` measures both and maintains the danjcla forks. The per-run routing decision
is tracked separately and depends on [PR #1710](https://github.com/frdminc/djbclark-ade/pull/1710).

## Collecting data

`bin/ade-ci-pools sample` uses the active GitHub CLI account to read Actions metadata.
It refreshes the inventory of visible frdminc repositories hourly and samples the seven
configured danjcla forks. It polls up to 20 least-recently-probed repositories per
invocation, at most once per minute per repository, with a cap of 60 REST calls
and a 500-call core quota reserve. At five-minute intervals, this caps sample
traffic at 720 calls per hour. A repository with no recent workflows or pending
active runs costs one run-list request. Discovery reserves exactly one run-list
request per remaining repository in the current batch. Run-list pagination
may use any calls above that reserve. After discovery, the sampler shares the
remaining calls across the oldest pending job detail, including repositories
outside the current rotation. A stable inventory of 150 repositories takes
eight normal-quota invocations to probe once. The sample prints the current
sweep length.

Run-list queries use fixed time windows, split when necessary to stay below
GitHub's 1,000-result cap. The discovery cursor advances page by page and
moves to the end of the window as soon as its run IDs are queued. Subsequent
windows look back 10 minutes by default to pick up late-visible runs. For
repositories with completed runs, the default 75-minute rerun lookback also
revisits prior runs by creation time. The larger lookback allows a rerun at
+30 minutes to be seen on the next 40-minute sweep under normal quota.
Both settings are configurable. Reruns outside the lookback can still be
missed. A higher attempt is queued even when the previous attempt was
completed. Job detail advances independently, with resume at the next
attempt and page after the call budget runs out. The repository and job ID
key deduplicates results across overlapping windows.

A pending detail request that returns HTTP 404 is dropped and counted in
`deleted_runs` only if the repository's run listing or metadata lookup succeeds
in the same sample. When repository access cannot be confirmed, the run stays
pending and the API error is reported. Stale listings of a confirmed deletion
are ignored within the lookback. Other API failures stay retryable. Repository discovery problems,
API errors, and low quota can delay coverage. In-flight data is a series of
observations made throughout a batch.

Budget truncation is an expected partial result and exits 0 when there are
no API errors. The sampler persists the `budget_limited` flag. API failures
exit 1, including when a budget limit was also reached. The report verdict
gives the count of fully sampled frdminc repositories across the report
window and names coverage limits. The JSON coverage also gives the count of
distinct repos with any observation.

The sampler captures queued and in-progress runs and jobs, including other active states
such as approval waits. Completed job records contain repository, workflow path, event,
branch, runner classification, conclusion, timestamps, queue wait
(`started_at - created_at`), and duration (`completed_at - started_at`).
Execution timestamps for jobs without a runner are excluded from wait and runtime
calculations. Group and labels identify recognized hosted and self-hosted runners.
Ambiguous runners stay unknown. Standard hosted labels allow classification when
GitHub omits the runner group. GitHub may delay job creation until a dependency,
approval, or workflow concurrency slot clears, so job wait excludes time before
the job was created and can include delays unrelated to runner capacity.

The sampler stores `jobs.jsonl`, `samples.jsonl`, and its cursor under
`~/.local/state/djbclark-ade/ci-pools/`. It serializes reads and writes with a lock,
appends telemetry and atomically replaces the cursor, and deduplicates completed jobs by repository and job ID.
It stores metadata only. The files retain data for subsequent reports.

## Fork synchronization

Run `bin/ade-ci-pools sync-forks` to preview. The tool fetches the upstream and fork
heads into separate namespaces in a bare cache under
`~/.cache/djbclark-ade/ci-forks/`. Dry-run uses its own tree-filtered cache; the apply
cache retains full objects for pushes. The upstream default branch is processed first.
With `--apply`, the tool pushes exact upstream commit SHAs using ordinary
fast-forward refspecs. Ahead and diverged branches are skipped. Apply reports
each new upstream/fork tip pair once and counts unchanged skips separately.
A failed branch does not stop work on the rest. An empty fork receives the
upstream default ref first; the sync does not change repository settings.

Deletion requires evidence from a prior apply that the upstream branch existed.
Its fork tip must be an ancestor of the current upstream default or its last
known common SHA. The fork default is excluded from deletion. Apply rechecks
that the upstream branch remains absent and guards the delete against the
observed fork SHA with a lease. An ordinary update never uses a forced refspec
or a lease. A concurrent fork advance causes the delete to fail instead of
deleting the unseen tip. Branches already absent upstream when the job first
runs lack deletion evidence and are retained.

Apply prefers the fine-grained mirror credential named by
`sync.mirror_secret_name` (default `GITHUB_TOKEN_DANJCLA_CI_MIRROR`). Custom
names must start with `GITHUB_TOKEN_`.
`sudo-secretspec run --reason ... --` injects the value into the push helper.
The helper passes the selected credential as `ADE_CI_PUSH_TOKEN` to Git and
its password helper using the child environment. The configured token covers
the seven mirrors and needs Contents and Workflows write plus Metadata read.

Only when the broker successfully starts the helper and the configured name
is absent does apply fall back to `gh auth token --user danjcla`.
The fallback login needs the scope to update workflow files. Broker refusal,
execution failure, and empty values fail closed. Apply prints which source it
used without printing either credential. Pushes disable system and global Git
configuration, hooks, inherited credential helpers, and HTTP redirects.

Mirrored branches can run workflows as danjcla in the fork. Keep the forks
secret-free. Treat fork results as advisory unless the upstream `ADE_FORK_CI`
verifier pins the fork run to the upstream head through the
[offload workflow](https://github.com/frdminc/djbclark-ade/pull/1710) and
[authenticated verification](https://github.com/frdminc/djbclark-ade/pull/1725).

Apply saves
the successful first-sync branch and SHA pairs and recounts matching push runs
on later syncs to allow delayed registration. The first count is provisional.
The count covers matching runs in the first sync window plus five minutes
and is finalized after another 15 minutes. A dry-run triggers zero runs.

Exit codes for sync are 0 for success, 1 for new ahead/diverged skips or
push and repository failures, 2 for usage, and 3 for environment or credentials.

## Scheduling and the December 27 decision

The inventory offers two unchosen, five-minute jobs for vps-hub.
The lead installs them there after reviewing the dry-run, danjcla permissions,
and the projected first-sync cost. To install the sync job from the canonical
checkout on vps-hub:

```sh
bin/ade-sched --backend systemd install config/launchd/com.djbclark.ade-ci-pools-sync.plist \
  --set "__STATE__=$HOME/.local/state/djbclark-ade/ade-ci-pools-sync-job" \
  --ade "$HOME/src/djbclark-ade"
```

This activates the timer. The catalog entry remains `chosen = false` until
explicitly opted in there. Keep the two inventory intervals and
`config/ci-pools.toml` in sync. Start collection on December 20, 2026 and review
daily with `bin/ade-ci-pools report --days 1`. Record the first-sync run count
once the apply job has run. Leave per-run routing with its
follow-up.

On December 27, run `bin/ade-ci-pools report --days 7` and save the JSON with
`--json` for further comparison. Check sample coverage and inspect the worst
queued snapshots and hourly p90 values. By default an active hour has at least
one measured hosted-job wait, a slow hour has a p90 above five minutes, and
significant delay means a p90 above ten minutes in more than 10% of active UTC
hours. Queue percentiles use nearest rank. Runner-minutes come from completed
jobs and are clipped to the report window. Hosted peak combines measured job
intervals and in-progress observations and is a lower bound. Queued snapshot totals
combine repositories observed during one sweep. Repo peaks use the
same shared account plan limit.

Recommend Enterprise if the frdminc wait threshold is exceeded and the queued
periods line up with the hosted pool approaching its limit. Check approval
waits, workflow concurrency, runner labels and coverage before attributing
over-limit waits to plan capacity. Keep Free if the threshold stays below the
configured cutoff with adequate coverage. Extend measurement if the week has
substantial gaps or the attribution is unclear.

| GitHub plan | Concurrent standard hosted jobs |
| --- | ---: |
| Free | 20 |
| Pro | 40 |
| Team | 60 |
| Enterprise | 500 |

See [GitHub Actions limits](https://docs.github.com/en/actions/reference/limits).
