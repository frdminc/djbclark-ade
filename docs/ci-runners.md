# CI runners for public and private repositories

**Policy as of 2026-12-27.**

| Scope | Runner policy |
|---|---|
| Private `frdminc` Linux x64 | Use Groundbox → Ubicloud → Blacksmith → owned ephemeral overflow on `vps-hub` or eligible `bigmac` slots. Block when exhausted or unavailable. |
| Private macOS if needed | Use an admitted on-demand Tart guest or opt in to capped WarpBuild for an eligible job. Defer a permanent macOS runner. |
| Public `frdminc` | Keep free GitHub-hosted Linux and macOS and [fork-CI offload](fork-ci-offload.md). Use paid capacity only as an opt-in fallback when the hosted pool stalls or fails. Public fork PRs never run on self-hosted capacity. |
| Personal private `djbclark/*` | Use repo-level self-hosted registration or transfer into `frdminc` for organization runner groups and org-only Blacksmith/WarpBuild access. |

## Private Linux capacity and fallback

| Order | Runner | Free 2-vCPU minutes/month | Reference rate (Dec 27 planning snapshot) |
|---|---|---:|---:|
| 1 | [Groundbox](https://groundbox.dev), `groundbox-2vcpu-ubuntu-2404` | 3,000, live with no card. Flex uses half the allowance per minute. | $0.0035/min, billed per second |
| 2 | [Ubicloud](https://www.ubicloud.com/docs), `ubicloud-standard-2-ubuntu-2404` | 1,250 advertised. Live for workflow label changes, with a $2.50/month invoice credit pending verification. | $0.00125/min at standard 2 vCPU, one-minute billing floor |
| 3 | [Blacksmith](https://www.blacksmith.sh/pricing), `blacksmith-2vcpu-ubuntu-2404` | 3,000 | $0.004/min |
| 4 | Owned ephemeral Linux runners | Available `vps-hub` and eligible `bigmac` slots | — |

Groundbox's 3,000 monthly 2-vCPU minutes reset on the account signup day
(Jan 27 is the next reset) without rollover. The same pool covers private jobs
and public repos below 50 stars. Public organization repos with 50+ stars
can get a separate pool through the `groundbox-free-for-open-source` app.
Once the team allowance runs out, CI draws from the remaining one-time $5
credit, then stops or falls back to GitHub. Reference rates at 2/4/8/16 vCPU
are $0.0035/$0.007/$0.013/$0.0245 per minute, billed per second. Free runners
support Linux x86-64, 20 concurrent jobs and a hard 60-minute job cap.
macOS and Windows are waitlisted. The Free trial permits two live sandboxes
at up to 2 vCPU, 4 GB RAM and 60 minutes each. Keep Groundbox card-free,
public repos on GitHub-hosted CI, and account-wide **Groundbox first**
interception of `ubuntu-latest` off. [Groundbox open-source policy](https://groundbox.dev/open-source)

Prefer per-second billing for short, frequent jobs. At about 5,000 runs per
month, `techno-euphora` averages 7.36 billed seconds, about 613 minutes per
month. Its estimated range is 544–683 minutes, or 18–23% of the Groundbox
allowance. Ubicloud's one-minute floor would meter at least 5,000 minutes
for the same jobs, $6.25 at standard 2-vCPU rates, above the $2.50 credit.
Reserve Ubicloud for lower-frequency private workflows such as `peer-link`.

Owned slots also serve trusted same-repo internal jobs that require our
infrastructure. Skip unavailable or exhausted providers and block once the
free chain and owned slots run out. Apply Ubicloud’s approved billing exception
only within the controls below.
[WarpBuild](https://www.warpbuild.com/pricing) has no recurring free allowance.
It is an emergency or macOS opt-in only, under the existing $2/job and $10/month
caps ($0.008/min Linux 4x and $0.08/min macOS 6x for reference).

Restrict both the `groundbox-for-organizations` and `ubicloud-managed-runners`
GitHub Apps to **Only select repositories** and select private repositories only.
For **all** third-party runners (including Blacksmith and WarpBuild), require
secret-free read-only jobs with no `environment:` and no fork PR execution.
Keep secrets, environments, write permissions, release and merge gates on
GitHub-hosted or trusted owned runners. Fork PRs stay on GitHub-hosted.

For an eligible job, use this runner expression and restrict its token:

```yaml
runs-on: ${{ vars.CI_RUNNER || 'groundbox-2vcpu-ubuntu-2404' }}
permissions:
  contents: read
```

Use `groundbox-flex-2vcpu` as the default when the job can wait.
Groundbox's least-privilege app has Actions, Contents and Metadata read
access, organization runner write access and no secret access. For repos
using this expression, keep **Variables: read/write**, **Every feature**
and Groundbox automatic switching disabled. `CI_RUNNER` holds a full
runner label. The Groundbox switcher writes the mode values `groundbox`
or `github`, which would stall jobs with this expression. Its hosted
fallback can also fail under the $0 Actions budget. Use manual or ADE
updates and review every job that reads the variable before changing it.
The private label lint checks literal defaults using dotted and bracket
variable selectors. Verify the configured value and runner-group access
separately.

The Groundbox app has `organization_self_hosted_runners: write` and lacks
`administration: write`. Its just-in-time runners join the organization's
**Default** group. In GitHub **Settings → Actions → Runner groups → Default**,
allow the intended repositories through **All repositories** or explicit
selection. Keep the app itself limited to selected private repositories.
If Groundbox says **assigned** while GitHub says **queued**, check the Default
group's repository access. On Dec 27, selecting **All repositories** cleared
that stall in `frdminc`.

```sh
bin/ci-capacity-fallback private-fallback --repo frdminc/techno-euphora \
  --attested-no-secrets --attested-no-environment --attested-read-only \
  --attested-not-fork --exhausted groundbox --json
```

The read-only router verifies repository privacy with authenticated `gh`.
Pass `--exhausted` or `--unavailable` once per affected provider, including
`self-hosted` when owned slots cannot take the job. The router reports why
it skipped disabled providers. Use `--flex` for the selected provider's
Flex default or `--preferred-label` for another label it offers. The
`self-hosted` fallback step returns `ade-linux-x64` as the runner label.
Register it only on owned Linux x64 overflow slots, such as a
`vps-hub` runner with `[self-hosted, linux, x64, ade-linux-x64, vps-hub]`.
Keep it off ARM64 `bigmac` slots. Apply `ci_runner_value` after checking
free capacity and runner access. When the router returns `block`, hold the
job. Clearing the variable reactivates the Groundbox default.

Ubicloud requires a card and meters usage monthly. The $2.50 credit applies
at invoicing, so the console can show `Remaining Credits $0.00` before an
invoice offsets usage. Verify the credit line on the first invoice with usage
before assuming it is free. At $0.00125/min, $2.50 can cover up to 2,000
standard 2-vCPU minutes if no other service consumes the credit. Retain the
advertised 1,250-minute allowance in the policy for conservative planning.
VMs, Managed Postgres, Kubernetes and AI inference share the credit.

The operator approved Ubicloud for Step 4 workflow labels. Its Privacy.com
virtual card has a $5/year hard limit. Set the $1 usage alert. The $5 console cutoff checks every
five minutes and can lag actual spend. Keep premium runners disabled and
keep payment methods off the other providers. The Dec 27 new-account quota
sliders default to 2 vCPU and top out at 8. Use 4–8 private and total vCPU
and 0 public vCPU to prevent accidental public spend. Ubicloud provides 30 GB cache
per repo, transparent cache is on, and SSH debugging is available for running
jobs. Use Linux x86-64 `ubicloud-standard-{2,4,8,16,30,60}-ubuntu-{2204,2404}`
or Linux ARM `ubicloud-standard-{2,4,8,16,30}-arm-ubuntu-{2204,2404}`.
See the [staged setup and enforcement](ci-self-hosted.md) for private
allowlists, rollout checks and lint.

### Groundbox build cache and Docker builds

The Free team remote [Build Cache](https://app.groundbox.dev/docs/build-caches)
provides 5 GB of LRU storage, a 30-day TTL and a 32 MB external per-entry
upload cap. Turborepo, Gradle, sccache, Bazel and Nx can reach
`https://api.groundbox.dev/build-cache` from GitHub-hosted `ubuntu-latest`
without consuming Groundbox CI minutes. Use `cache:read` for eligible PR
jobs and reserve `cache:write` for trusted default-branch runs. Leave
credentials out of fork PRs and never give those jobs write access to the
shared cache.

[Remote Docker Builds](https://app.groundbox.dev/builds) use BuildKit on
8 vCPU and 16 GB with 50 GB of cache per project. Billing runs at $0.013/min
from builder startup through its 10-minute idle timeout. A one-minute build
with no follow-on activity bills about 11 minutes ($0.143). Skip this for
routine CI. [Docker Builds documentation](https://app.groundbox.dev/docs/builds)

### Dec 27 pilot and rollout

| Repository | Status and result |
|---|---|
| [techno-euphora PR 129](https://github.com/frdminc/techno-euphora/pull/129) | Merged. Groundbox `groundbox-2vcpu` took 10–11 s wall time (2–4 s queue/boot, 6–9 s execution, 5.475–7.578 s billed per run). Four pilot runs used 0.4907 of 3,000 free minutes and cost $0. Blacksmith took 14–17 s wall time (7–8 s queue/boot, 6–10 s execution). |
| [peer-link PR 11](https://github.com/frdminc/peer-link/pull/11) | Merged. Ubicloud `ubicloud-standard-2-ubuntu-2404` took 63 s workflow wall time (19 s queue/boot, 43 s execution), with warm gitleaks, pip and uv caches. The console showed $0.00. The invoice credit still needs verification. |
| [site-private-dann PR 4](https://github.com/frdminc/site-private-dann/pull/4) and [ci-image-plektra-ghcr-staging PR 2](https://github.com/frdminc/ci-image-plektra-ghcr-staging/pull/2) | Migration PRs opened with `CI_RUNNER` fallbacks to `groundbox-2vcpu-ubuntu-2604` and `groundbox-2vcpu-ubuntu-2404`, respectively. |
| stayturgid PR 515 | Closed. APK release signing requires the existing trusted boundary, the 180-minute workflow exceeded the Free 60-minute cap, and the public repo was under 50 stars. The ansible-core deduplication moved to stayturgid PR 516. |

**Update 2026-12-14.** Treat the `forgejo.mit.edu/djbclark/*` namespace as lost. The `SIPB/*` upstreams on `forgejo.mit.edu` remain public. Recovery recreates those repositories from local checkout history in private `frdminc` repositories, subject to a clean history scan and name availability. Apply the current private-runner policy to recovered repositories. Review imported workflows before enabling them. The recovery plan tracked Forgejo registry recovery and Hyades deployment recovery as separate efforts.

**Update 2026-12-26.** Hyades deployment recovery was retired. Firecrawl and SearXNG are moving to `bigmac` Kiri/Docker, `hyades-podman` was retired, and `frdminc/hyades-bench` was archived.

**Update 2026-11-25 (public runner policy, operator ruling via Paseo fork build 3 lead `afd98dd (afd98ddc-8604-4b0e-ac1b-13f7b58e6c62)`):** *"Let's change the rules to only use warpbuild if github isn't available or is failing. As I recall the speedup was not that substantial?"*

- **Public repositories:** Default and stay on GitHub-hosted runners (`macos-26` for macOS and `ubuntu-latest` for Linux, both free on public repos). Use [WarpBuild](https://www.warpbuild.com/docs/ci/quick-start) **only as a fallback when GitHub-hosted runners are unavailable or failing** (for example: a GitHub Actions runner outage, missing runner capacity/architecture, or a job that OOMs or fails on the GitHub-hosted runner's 3 vCPU / 7 GB spec).
- **Speedup promotion rule removed:** The prior `> 10 min` and `>= 1.5x` (50% faster) promotion gate is retired. Move a public job back to GitHub-hosted when the runner is available and passing.
- On 2026-11-25, Paseo's `fork-desktop-build.yml` was also switched from `warp-macos-26-arm64-6x` back to free GitHub-hosted `macos-26`.

**History (superseded defaults):** On 2026-11-22 (operator ruling via lead `4184015 (41840155-eb9e-4a7d-b449-a3b439d0daee)`), all four `frdminc` repos with any WarpBuild job (`warpbuild-pilot`, `tendcf`, `paseo`, `sudo-secretspec`; all public) were audited (**US$4.83 in 30 days**, 11 jobs, 71 billed minutes, 91% macOS 6x/12x, all from branch-only or one-off pilot workflows, none from default-branch CI) and moved to free runners (`sudo-secretspec` `ci/base` `linux-ci.yml`, `paseo` `fork-desktop-build.yml`; `warpbuild-pilot` `test.yml` is `workflow_dispatch` only; `tendcf` `spike/macos-check8-warp` deleted). The WarpBuild **spend cap is an operator-chosen target of US$10/month** for the `frdminc` org (2026-11-22), **not yet set**: the WarpBuild sign-in was refused, so an agent could not set it, and a hard-cap setting is unconfirmed (the operator sets it in the console at <https://app.warpbuild.com>; per-job cost is on Insights > Spend, CI tab; the app may offer only budget alerts, so confirm the setting exists before relying on it). Billing rounds each job up to whole minutes with a 1-minute floor.

The earlier **2026-11-13** snapshot (which promoted jobs `> 10 min` and `>= 1.5x` / 50% faster on WarpBuild) is superseded by the 2026-11-25 fallback-only rule above. In the 2026-11-13 pilot (section C), `djbclark-ade` measured only 1.07x on Linux and 1.22x on macOS and stays on GitHub-hosted runners under `djbclark`.

## A. Labels (WarpBuild's own mapping, `mcp__warpbuild__suggest_runner_labels`)

Use these `warp-*` labels when selecting the WarpBuild emergency or macOS opt-in for private CI or the opt-in fallback for eligible public jobs during a hosted outage or capacity failure.

| GitHub-hosted | WarpBuild |
|---|---|
| `ubuntu-latest`, `ubuntu-24.04` | `warp-ubuntu-2404-x64-4x` |
| `macos-latest`, `macos-26` | `warp-macos-26-arm64-6x` |
| `ubuntu-22.04` | `warp-ubuntu-2204-x64-4x` |
| `macos-15` | `warp-macos-15-arm64-6x` |
| `macos-14` | `warp-macos-14-arm64-6x` |

Public list prices ([WarpBuild cloud runners](https://www.warpbuild.com/docs/ci/cloud-runners), page updated 2026-12-08, read
2026-12-14), the rates in `config/ci-capacity.toml`: `warp-macos-26-arm64-6x` (6 vCPU, 14 GB) **USD 0.08/min**, the same for the
macOS 15 and 14 6x runners; the Ubuntu x64 4x runners (4 vCPU, 16 GB) USD 0.008/min. WarpBuild's `warp-macos-latest-arm64-6x`
aliases **macOS 15**, not 26, so use versioned `warp-*` labels only. Hosted `macos-latest` is mapped to the macOS 26 runner here;
pin `macos-26` or `macos-15` in a workflow when the OS version matters. Prices change: re-read the page before relying on a quote.

Same-size mapping for other labels; go bigger (`8x`, `12x`) only when a smaller runner cannot complete the job (for example, OOM). Change only `runs-on`.
Leave self-hosted labels and `runs-on` expressions alone and list them in the PR.

## B. Configuring WarpBuild

1. For a public job, record the outage, error, OOM, or failed run link before switching to WarpBuild.
2. The WarpBuild GitHub app must be installed on the **organization** and have access to the repository. Select only the eligible repositories in the app and runner group. A personal-account repo cannot use WarpBuild (section C).
3. Public repo: the org's Default runner group (id 1, where WarpBuild registers) must allow public repositories
   (`gh api -X PATCH orgs/<org>/actions/runner-groups/1 -F allows_public_repositories=true`, needs `admin:org`: add it with
   `gh auth refresh -s admin:org` and drop it afterwards, or use the web UI). That opens every runner in the group to every repo the group
   reaches, so set group 1 to `visibility=selected` with eligible private CI repositories and public fallback repositories. Install the app on "Only select repositories".
4. Set `runs-on` on eligible read-only, secret-free jobs and confirm a job starts on the expected `warp-*` runner. Return public fallback jobs to GitHub-hosted capacity after recovery.
5. MCP server (user scope): `claude mcp add --transport http --scope user warpbuild https://mcp.warpbuild.com/mcp && claude mcp login warpbuild`
   (the old `docs/apply-toolchain-prompt.md` is archived under `docs/history/`, so the entry lives here). Prefer `--scope local` in the repo
   being configured, or `claude mcp remove warpbuild` after setup: at user scope its vendor-written instructions load into every session, and
   `send_setup_report` sends repo details to WarpBuild.

## C. Personal accounts are not supported

WarpBuild registers its runners through its GitHub app at **organization** level. The MCP's `get_onboarding_status` reports
`personal_account_not_supported: true` for `djbclark` (a `User`), even with the app installed on it, and personal accounts have no org runner
groups to allow public repositories on. On 2026-11-13, PR #655 (`djbclark/djbclark-ade`, public, personal account) moved `pytest-linux` and the
macOS leg to WarpBuild labels: the jobs stayed `queued` with no runner assigned, and `GET /runner_instance` listed zero instances.
WarpBuild's [FAQ](https://www.warpbuild.com/faq) says the same ("requires a GitHub organization and cannot be installed on a personal account"), and
its [migration guide](https://www.warpbuild.com/migrate/github-hosted-to-warpbuild) says it registers runners in the org's Default runner group (id 1).
So a repository owned by a personal account stays on GitHub-hosted runners; moving it needs a transfer to an organization (operator's call).

### Org pilot (2026-11-13): it works in an organization

`frdminc/warpbuild-pilot` (public, runner group 1 = selected repositories, "Allow public repositories" on) ran this repo's Tests workflow
twice, once with `warp-*` labels and once on GitHub-hosted twins of the same tree (test.yml only; same 7 `adversary-marker` test failures on
both sides because that workflow file was left out of the copy). Jobs started within seconds on `warp-4x-x64-…` and `warp-6x-arm64-…` runners.

| Job | WarpBuild | GitHub-hosted | Gain |
|---|---|---|---|
| pytest-linux (suite 794 s vs 851 s) | `warp-ubuntu-2404-x64-4x` 13.4 min | `ubuntu-latest` 14.4 min | about 7% |
| macOS pytest (suite 1361 s vs 1646 s) | `warp-macos-26-arm64-6x` 23.1 min | `macos-latest` 28.1 min | about 18% |

Evidence: runs 43514103522 (warp) and 43514108143 (GitHub) in that repository. Speed-up: 1.07x Linux, 1.22x macOS, both below the
1.5x gate, so djbclark-ade was not transferred (an audit for the transfer, kept in the lead's state, found the private `ade-merge-gate`
App cannot follow the repo to an org).

## D. API access

`https://api.warpbuild.com/api/v1`, `Authorization: Bearer wkey-…` (a key with the `ci` scope from <https://app.warpbuild.com/settings/api-keys>).
Pass a key from a file or the environment, never on argv. The name `WARPBUILD_API_KEY` stays declared in `sudo-secretspec` with no
value: the UUID first stored there got 403 from `/runner_instance` and `/reports/billing/ci` and was deleted (operator, 2026-11-13). Store a
`wkey-` key there only when a script needs the API. The MCP's OAuth session (`mcp__warpbuild__call_api`) works without one.

## E. Cost and exposure

WarpBuild bills per job in whole minutes with a one-minute minimum. Before enabling private CI, estimate the sum across jobs, matrix legs, retries and scheduled runs against the USD 10/month organization target. Bound runtimes with `timeout-minutes` and cancel superseded runs. The USD 2/job and USD 10/month limits in `config/ci-capacity.toml` govern the fallback dispatcher. Direct workflow runs require their own controls in GitHub and WarpBuild. WarpBuild runs the VM and can see the job's secrets and tokens.

1. **Never move** a job that has `secrets.*`, an `environment:` or any write permission, in either private CI or public fallback (examples: `adversary-marker.yml`
   `marker`, the merge gate, and `roster.yml` `publish`). Only read-only, secret-free jobs qualify.
2. Public repo: Settings -> Actions -> General -> "Approval for running fork pull request workflows from contributors" -> "Require approval
   for all external contributors". It covers fork `pull_request` runs only: never run `pull_request_target`, `workflow_run` or `issue_comment`
   jobs that check out or execute PR code, and never on WarpBuild.
3. Keep fork PR runs on GitHub-hosted capacity. Review workflow changes before
   approving an external contribution.
4. Standard `warp-*` runners are ephemeral VMs. Public repos use no snapshot runners (`;snapshot.key=…`), and no `snapshot-save` outside a
   push to the default branch: PR runs can read a snapshot by its alias.

## F. Shared CI runner capacity fallback (`bin/ci-capacity-fallback`, `load-watch ci fallback`, 2026-12-01)

When GitHub-hosted runners fail to acquire due to capacity exhaustion (for example, `frdminc/sudo-secretspec` PR #19 run `46606736210`: attempts 1–7 had zero executed steps and a no-hosted-runner annotation before attempt 8 acquired), `bin/ci_capacity_fallback.py` (`bin/ci-capacity-fallback`, wired into `bin/load-watch ci fallback` and `config/ci-capacity.toml`) runs a deterministic, exact-head fallback policy:

1. **Separate capacity from test failure:** zero executed steps plus a no-hosted-runner / acquisition capacity annotation classifies as `capacity`; any failure with executed steps or without a capacity annotation classifies as `test_failure` and never triggers capacity fallback.
2. **Exact-head provenance & no replay:** state is keyed strictly by `(repo, 40-hex head_sha, job)`. Running (`noop_running`) and already-passed (`noop_already_passed`) jobs are never replayed, and attempts from older SHAs never leak into the current head.
3. **Max 2 initial hosted attempts -> local UI impact prediction -> admitted isolated local VM:** after 2 hosted capacity attempts on the same `(repo, head_sha, job)`, `predict_local_ui_impact` combines host pressure (`load1/core`, compressor churn, pageins, swapins, available MB), foreground UI responsiveness (`foreground_stall_ms`), measured job peaks (`peak_ram_mb`, `peak_cores`), and `tart`/Apple `container` mutual exclusion (`skills/ci-resources/SKILL.md`). If admitted, it routes to `run_local_isolated_vm` with explicit `evidence_label: "local-isolated-vm"`.
4. **5-minute cooldown + 1 final hosted attempt:** when local isolated VM execution is not admitted, the router waits out `cooldown_seconds` (`300 s`, `cooldown_wait`) and allows one final hosted acquisition attempt (`retry_hosted_final`).
5. **Post-cooldown WarpBuild fallback vs operator options:** if attempt 3 also hits capacity:
   - When an active, eligible time-limited operator approval window (`approval-gate check --gate load-watch-ci-warpbuild-fallback`, fail-closed; this uses the machine-wide sudo-ask approval window, not a spend-specific grant) is open **and** fail-closed caller attestations (`--attested-no-secrets`, `--attested-no-environment`, `--attested-read-only`, `--attested-not-fork`, allowed org repo, allowlisted event, compatible SKU), expiry (`ttl >= 1`, `expires_epoch > now`), estimated-cost budget caps (`max_single_job_usd` and rolling `monthly_budget_usd` in `config/ci-capacity.toml`, returning `recommended_timeout_minutes` so callers bound actual runtime), and atomic `(repo, head_sha, job)` dedup (failing closed if the dispatch ledger is corrupted/unreadable) all pass, the router defaults to `dispatch_warpbuild_auto` without prompting (or `would_dispatch_warpbuild_auto` under `--dry-run`, with zero secret reads and zero token logging).
   - Otherwise, it returns `present_options` with (a) eligible WarpBuild SKU and whole-minute rounded cost estimate, (b) local expected load/UI impact plus strictly informational user-chosen `optional_app_closures` (`auto_quit: false`, never auto-quitting apps), or (c) `defer`.


### Shared runner-pool cooldown

Matrix jobs of one runner pool run out of capacity together. Pass `--runner-label` to `record`; when another job of the same pool
recorded capacity on the same `(repo, head_sha)` within `cooldown_seconds`, `decide` answers `cooldown_wait`
(`cooldown_scope: "runner-pool"`) instead of any hosted retry. A pool is the hosted label, or the name `[hosted.pools]` maps it to.
A job's own two immediate retries are unchanged, attempt limits still apply, and a record without a label shares nothing.

### Host-relative signals and app-closure savings

`ci-capacity-fallback host-signals` prints what this host can report, read-only: event-loop delay (both platforms); swap use,
compressor size and the thermal CPU speed limit (macOS; Apple silicon often reports no limit); `/proc/pressure/{cpu,memory,io}`
PSI `some avg10` (Linux). Merge the keys into the `pressure` object of `decide --pressure-json`. Each present value is judged
against `[local_ui]`; an invalid one refuses local admission, an absent one is not judged (the existing load, churn, paging and
memory readings stay required).

`ci-capacity-fallback app-savings --app NAME [--app NAME]` estimates what closing apps **you name** might save, from the
gui-hog history (`bin/gui_hog_savings.py`): median CPU cores, and the memory the app held (an upper bound; a freeze itself frees
none). It closes nothing.

### Local CI substitutes and Cargo `target-dir`

On this machine, `~/.cargo/config.toml` sets a shared `target-dir` (`/Users/djbclark/.cargo/target-shared`), which breaks CI scripts and local CI substitutes that hardcode `./target` (for example Swift xcframework packaging paths or `trybuild` snapshot paths). Any local CI substitute running Cargo must either resolve the active target directory dynamically via `cargo metadata --format-version 1 --no-deps | jq -r .target_directory` or override it with `CARGO_TARGET_DIR=target` for that run.

## G. Repo opt-in trusted dispatch

`gh run rerun` replays the same workflow with the same `runs-on`, so a workflow that hardwires `runs-on: ${{ matrix.os }}` cannot
move to another runner. A repository opts in by (1) adding the contract below to the workflow on its default branch and (2) an
`[[dispatch.opt_in]]` row in `config/ci-capacity.toml`. A repository, workflow or job without a row is refused. Rows ship for
`frdminc/sudo-secretspec`: `test.yml` job `tests-macos`, `sdks.yml` job `swift`, and `test-boundary.yml` job `lifecycle`
(`local_allowed = false`), all on `warp-macos-26-arm64-6x`, with `main` and `sudo-main` hosted-only.

```bash
git show origin/BRANCH:.github/workflows/test.yml | \
  bin/ci-capacity-fallback dispatch-plan --repo OWNER/REPO --head <40-hex> --branch BRANCH --workflow test.yml \
    --job tests-macos --runner-label warp-macos-26-arm64-6x --timeout-minutes 20 [--source-sha <40-hex>] \
    --workflow-file -
```

It validates the request and prints the `gh workflow run` argv (`"executes": false`). Pass `--workflow-file PATH` (or `-` for stdin from `git show origin/BRANCH:...`) to verify the pushed branch's workflow file declares top-level `on.workflow_dispatch.inputs` with all four `ade-ci-fallback-dispatch/v1` inputs before claiming a dispatch slot (preventing HTTP 422 errors on pre-opt-in branch heads). It checks no spend approval: run the argv only after section F's gate (`dispatch_warpbuild_auto`, or the operator's pick) allows the spend. If a live `gh workflow run` fails before GitHub accepts the run (for example HTTP 422 on a pre-opt-in branch head) **and** you have confirmed no run started for that exact `head_sha` (`gh run list --workflow <workflow> --commit <40-hex>` is empty), release the recorded claim so the `(repo, head_sha, job)` slot and monthly budget are not stranded:

```bash
bin/ci-capacity-fallback release-dispatch --repo OWNER/REPO --head <40-hex> --job tests-macos --reason "gh-workflow-run-422"
```

`timeout_minutes` is capped so one job cannot exceed `max_single_job_usd`.

### Contract `ade-ci-fallback-dispatch/v1`: location and schema

| Part | Where (repository `djbclark/djbclark-ade`) |
|---|---|
| Specification and workflow template | `docs/ci-runners.md` section G (this section) |
| Version and opt-in rows | `config/ci-capacity.toml` `[dispatch]`, `contract_version = 1` (any other value is refused) |
| Validator and plan output | `bin/ci_capacity_fallback.py` `plan_trusted_dispatch`, run as `bin/ci-capacity-fallback dispatch-plan` |
| Rates and labels | `config/ci-capacity.toml` `[[warpbuild.skus]]` |

**Routing** of one `(repo, 40-hex head_sha, job)`; section F decides, this contract only carries out the last row:

| Order | Where it runs | When (`decide` action) | How the commit is pinned |
|---|---|---|---|
| 1 | GitHub-hosted | the first two capacity attempts (`retry_hosted`) | rerun of the same run, same `head_sha` |
| 2 | Local, unless `local_allowed = false` | `run_local_isolated_vm`; the `bgrun` fallback on `local 16` | the caller runs that exact `head_sha`; never a hosted check |
| 3 | GitHub-hosted, once more after the cooldown | `cooldown_wait`, then `retry_hosted_final` | as row 1 |
| 4 | WarpBuild, the SKU of the hosted label | `dispatch_warpbuild_auto`, or the operator's pick from `present_options` | `expected_sha` equals `github.sha` |

Attestation, release, publish and signing jobs, jobs with secrets, an `environment` or write permission, and hosted-only
branches use rows 1 and 3 only.

**Workflow inputs** (all `required: false`, all strings). All empty is an ordinary hosted run. A fallback sets the first four
together; any partial set fails the guard.

| Input | `dispatch-plan` flag | Value |
|---|---|---|
| `expected_sha` | `--head` | `^[0-9a-f]{40}$`, equal to `github.sha` |
| `runner_label` | `--runner-label` | one of the opt-in row's `runner_labels` |
| `timeout_minutes` | `--timeout-minutes` | integer, 1 to the cost cap (25 for the 6x macOS runner at the shipped $2.00 cap; WarpBuild rounds runner minutes up, so pass `<= 24` to leave a 1-minute setup margin under $2.00) |
| `fallback_job` | `--job` | one of the row's `fallback_jobs`: `test.yml` `tests-macos`, `sdks.yml` `swift`, `test-boundary.yml` `lifecycle` |
| `source_sha` (optional) | `--source-sha` | 40 hex: the merge commit to test; its second parent is `expected_sha` and it is that open same-repository PR's `merge_commit_sha`. Empty tests `expected_sha` |

**Opt-in row** (`[[dispatch.opt_in]]`): `repo` (`owner/name`, owner in `[warpbuild] allowed_orgs`), `workflow` (`.yml` or `.yaml`
file name), `fallback_jobs` (non-empty), `runner_labels` (non-empty, `[[warpbuild.skus]]` names), `hosted_only_branches`
(optional fnmatch patterns, added to `[dispatch] hosted_only_branches`), `local_allowed` (optional boolean, default `true`).
A job may appear in one row per repository and workflow; split rows to give jobs different settings.

**Plan output** (JSON on stdout; a refusal exits nonzero and prints no plan): `contract` (`"ade-ci-fallback-dispatch/v1"`),
`contract_version` (1), `repo`, `head_sha`, `ref` (branch name), `workflow`, `job`, `local_allowed`, `inputs` (as above),
`argv` (the `gh workflow run` command), `executes` (always `false`).

### The local `bgrun` leg

The repository provides **nothing**: no script path and no fixed command line. The operator-side caller runs, inside a checkout
of `head_sha`:

```bash
BG_CI_PLATFORM=macos BG_CI_JOB=<fallback_job> ~/.local/bin/bgrun <the repo's own local test command>
```

**Trust, isolation, and branch boundary (fail closed):**

- **Unisolated host execution, not a VM:** `bgrun` runs directly on this Mac (not inside a Tart VM or Apple container). It
  must **never** be recorded as `local-isolated-vm` (label any recorded evidence `local-unisolated-host`; `run_local_isolated_vm`
  in `decide` is reserved strictly for an admitted isolated VM).
- **Trusted same-repo branch heads only:** never run fork PR code, `pull_request_target`, unattested heads, or detached HEADs /
  tags locally. `decide` fails closed on both local VM and WarpBuild legs unless `from_fork`, `uses_secrets`, `has_environment`,
  and `has_write_permissions` are all positively attested `False`, `event` is present and in `allowed_events` (never
  `pull_request_target` or empty), and `--branch` is present and not hosted-only. `load-watch ci route` always checks detached
  HEAD even when explicit `--branch` is passed (applying the stricter of observed and claimed branches), denies `refs/pull/`
  tracking refs (`gh pr checkout`) on every repo, and for opted-in repos requires a trusted `refs/heads/` upstream tracking
  remote anchored strictly to `github.com` (never a fork, host-spoofed URL, or untracked local branch; all answer `wait denied`).
- **Two-attempt hosted threshold and `capacity` vs legacy `ci route` separation:** `capacity`-classified attempts intentionally
  stay out of legacy `load-watch ci route` (which counts only `failure`/`cancelled`/`slow` attempts) and route strictly via
  `ci-capacity-fallback decide` (`load-watch ci fallback`). Legacy `load-watch ci route` requires at least `2` recorded hosted
  failures/cancellations (matching `initial_hosted_attempts = 2`) before opening `local 16` — a single failure stays `ci`. Set
  `BG_CI_JOB` to the `fallback_job` name (`bgrun` otherwise uses the command text).

`local_allowed = false` makes `decide` refuse the local VM (`local-not-allowed`) and `ci route` answer `wait denied`. The job is
recognised by repository name (any git remote, or the directory) and by a job text naming the job or the workflow (`lifecycle`,
`test-boundary`). It is not a sandbox: a command whose job text names neither, a command run by hand, and `bgrun`'s own targeted
or `ci decide local` paths are not blocked by it. Never run such a job locally by any path.

### Workflow template

Keep the repository's own jobs and add these parts (shown for `test.yml`; change the allowed job per workflow):

```yaml
on:
  workflow_dispatch:
    inputs:
      expected_sha: {type: string, required: false, default: ''}
      runner_label: {type: string, required: false, default: ''}
      timeout_minutes: {type: string, required: false, default: ''}
      fallback_job: {type: string, required: false, default: ''}
      source_sha: {type: string, required: false, default: ''}
permissions:
  contents: read
concurrency:
  group: ${{ github.workflow }}-${{ github.ref }}-${{ inputs.fallback_job || 'hosted' }}
  cancel-in-progress: false
jobs:
  guard:
    runs-on: ubuntu-latest
    outputs:
      runner: ${{ steps.check.outputs.runner }}
      job: ${{ steps.check.outputs.job }}
      checkout: ${{ steps.check.outputs.checkout }}
    steps:
      - id: check
        shell: bash
        env:
          GH_TOKEN: ${{ github.token }}
          REPO: ${{ github.repository }}
          EVENT: ${{ github.event_name }}
          REF_TYPE: ${{ github.ref_type }}
          REF_NAME: ${{ github.ref_name }}
          RUN_SHA: ${{ github.sha }}
          EXPECTED_SHA: ${{ inputs.expected_sha }}
          RUNNER: ${{ inputs.runner_label }}
          MINUTES: ${{ inputs.timeout_minutes }}
          JOB: ${{ inputs.fallback_job }}
          SOURCE_SHA: ${{ inputs.source_sha }}
        run: |
          set -euo pipefail
          [ -n "$RUNNER$EXPECTED_SHA$MINUTES$JOB$SOURCE_SHA" ] || exit 0
          for v in "$RUNNER" "$EXPECTED_SHA" "$MINUTES" "$JOB"; do [ -n "$v" ] || exit 1; done
          [ "$EVENT" = workflow_dispatch ] || exit 1
          [ "$REF_TYPE" = branch ] || exit 1
          case "$REF_NAME" in main|sudo-main|release/*|release-*) exit 1 ;; esac
          [[ "$EXPECTED_SHA" =~ ^[0-9a-f]{40}$ ]] || exit 1
          [ "$EXPECTED_SHA" = "$RUN_SHA" ] || exit 1
          case "$RUNNER" in warp-macos-26-arm64-6x) ;; *) exit 1 ;; esac
          case "$JOB" in tests-macos) ;; *) exit 1 ;; esac
          [[ "$MINUTES" =~ ^[1-9][0-9]?$ ]] || exit 1
          [ "$MINUTES" -le 25 ] || exit 1
          if [ -n "$SOURCE_SHA" ]; then
            [[ "$SOURCE_SHA" =~ ^[0-9a-f]{40}$ ]] || exit 1
            parents=$(gh api -H "X-GitHub-Api-Version: 2022-11-28" "repos/$REPO/git/commits/$SOURCE_SHA" --jq '[.parents[].sha] | join(" ")')
            [[ "$parents" =~ ^[0-9a-f]{40}\ ${EXPECTED_SHA}$ ]] || exit 1
            found=$(gh api -H "X-GitHub-Api-Version: 2022-11-28" "repos/$REPO/commits/$EXPECTED_SHA/pulls" --jq '[.[] | select(.state == "open"
              and .head.sha == env.EXPECTED_SHA and .head.repo.full_name == env.REPO
              and .merge_commit_sha == env.SOURCE_SHA)] | length')
            [ "$found" -ge 1 ] || exit 1
          fi
          {
            echo "runner=$RUNNER"
            echo "job=$JOB"
            echo "checkout=${SOURCE_SHA:-$EXPECTED_SHA}"
          } >> "$GITHUB_OUTPUT"
  tests-macos:
    needs: guard
    if: needs.guard.outputs.job == '' || needs.guard.outputs.job == 'tests-macos'
    name: tests-macos (${{ matrix.os }})${{ format('{0}{1}{2}{3}{4}', inputs.expected_sha, inputs.runner_label, inputs.timeout_minutes, inputs.fallback_job, inputs.source_sha) != '' && ' [fallback run]' || '' }}
    strategy:
      # Keep fallback matrices single-OS (matching the guard's target SKU); multi-OS matrices must split or filter rows.
      matrix: {os: [macos-26]}
    runs-on: ${{ needs.guard.outputs.runner || matrix.os }}
    timeout-minutes: ${{ fromJSON(needs.guard.outputs.runner && inputs.timeout_minutes || '60') }}
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ needs.guard.outputs.checkout || github.sha }}
          persist-credentials: false
  tests-linux:
    needs: guard
    if: needs.guard.outputs.job == ''
    name: tests-linux${{ format('{0}{1}{2}{3}{4}', inputs.expected_sha, inputs.runner_label, inputs.timeout_minutes, inputs.fallback_job, inputs.source_sha) != '' && ' [fallback run]' || '' }}
    runs-on: ubuntu-latest
    steps:
      - run: echo "the repository's own steps"
```

Rules:

1. **Exact commit.** `workflow_dispatch` runs a branch head; the guard requires it to equal `expected_sha`, so a moved branch, or
   a fork commit named only by its SHA, never runs. `source_sha` is accepted only as GitHub's own merge commit of that head.
2. **No untrusted code on paid runners.** Only fallback inputs yield a runner, and only on `workflow_dispatch`; the guard keys on
   the inputs, so another workflow dispatching or calling this one without them stays hosted. Never add this to
   `pull_request_target`. The guard is not a sandbox: a fork PR carries its own workflow file, so approval for external
   contributors and runner-group limits (section E) are still required.
3. **Only the affected job runs.** Every other job is skipped in a fallback run, so passing and running jobs are untouched; the
   concurrency group carries `fallback_job`, so fallbacks of different jobs do not cancel each other.
4. **Inputs reach scripts through `env`**, never `${{ }}` inside `run`. Every allowed label and job is spelled out.
5. **Hosted-only stays hosted.** Attestation, release, publish, signing and any job with secrets, an `environment` or write
   permission never reads the runner output. A skipped job reports success to a required check, so check the PR's required
   checks come from the hosted run, not from a fallback run on the same commit.

Not yet run on GitHub: the guard script is tested locally with a stub `gh`. A private repository may also need
`pull-requests: read` for the pull-request lookup.
