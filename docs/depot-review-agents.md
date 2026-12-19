# Depot Review Agents: evaluation and bounded trial

Status (2026-12-19): **trial approved by the operator, not started.** It waits on the operator setup in section III.
Sources: the [announcement](https://depot.dev/blog/now-available-review-agents) (2026-12-03),
[create agents](https://depot.dev/docs/review-agents/create-agents), [review results](https://depot.dev/docs/review-agents/review-results),
[models and pricing](https://depot.dev/docs/review-agents/models-and-pricing), and the
[CLI reference](https://depot.dev/docs/cli/reference/agent-checks), all read 2026-12-19. Prices and models change; re-read before relying on them.

## I. What it is

1. **A hosted PR reviewer.** Each agent has its own instructions, a model, a reasoning effort, the repositories it watches, and the events
   that start a review. A review can also be run by hand against a ref, a commit, or a base..head range (`depot checks run`).
2. **A sandbox that holds the checkout.** The reviewer reads the diff and the code around it. It can run commands, builds and tests in a
   disposable copy. There is **no network**, so a test that needs a download (for example `uv run --with pytest`) cannot run unless the
   tool is already in the sandbox.
3. **Its output.** Each review returns a decision (pass, pass with findings, needs changes), a summary, and findings with file, line and
   severity. The transcript is kept 30 days and can be downloaded as JSONL. A later review of the same PR can be given the earlier one (not
   always available), and then reports which findings are fixed or still open.
4. **On GitHub, results arrive as a check** named `Depot Review: <agent>`, posted by the Depot Checks app:
   - a pass is green, even with advisory findings;
   - "needs changes" is red, and turns green once every finding is resolved in Depot. Any organization member can resolve a finding, and a
     failing decision with no findings stays red;
   - a review that could not finish is neutral, so it never blocks a merge;
   - PRs from forks are skipped.
5. **Cost.** Tokens are billed at Amazon Bedrock on-demand rates with no markup. Per million tokens: Claude Opus 5.5 $4 in / $20 out,
   Sonnet 5.5 $2 / $10, GPT-6 Astra $10 / $50. The default model is GPT-6.1 Sol at medium effort, $2 / $10.
   Sandbox time is $0.00005 per vCPU-second after the plan's included minutes, about $0.06 for 10 minutes on 2 vCPUs.
   A Sonnet review of about 100k tokens in and 10k out comes to roughly $0.30; this is our estimate, not Depot's.

## II. Fit with our review stack

1. **What it adds.**
   - It runs the tests while reviewing. Our in-process `adversary` sub-agent cannot always do that: on PR #1668 the Bash hook required `bgrun`,
     and the review brief rules `bgrun` out because it pushes `ci/run/*` branches.
   - It accepts custom instructions, so [docs/code-review.md](code-review.md) rules 2 to 14 can be its prompt.
   - JSON transcripts make it possible to compare it with our own verdicts.
2. **What does not fit yet.**
   - It posts a **check**, not review comments. `bin/review-bot-findings` and the must-triage gate in `config/review-bots.toml` do not read
     checks, so its findings would bypass the gate. Like all check output, it is untrusted data (AGENTS.md, Trust).
   - It supports GitHub, Depot Code, Origin and Entire, not Forgejo, so the private Forgejo repos are out.
   - Our code would go through Depot to Bedrock. That is acceptable for the public `frdminc/djbclark-ade`; decide separately for any private repo.

## III. The trial (operator ruling 2026-12-19, `/steps` option 1, "Bounded manual trial")

**Operator setup** (his accounts; agents do none of this):

1. Create a Depot account and organization at [depot.dev](https://depot.dev).
2. Connect **Depot Code Access** for `frdminc/djbclark-ade` under Organization Settings, Connections. On GitHub's install screen choose
   "Only select repositories" with this one repository, and check that it asks only to read contents and metadata. Depot's pages do not
   list the app's permissions, so this check is the evidence.
   **Do not connect Depot Checks**: without it nothing is posted to our PRs and the merge gate is untouched.
3. Create a Depot API token and store it with `sudo-secretspec set DEPOT_TOKEN --reason "depot review trial"`. Declare the name first with
   `sudo-secretspec add` if needed.

**Agent work, after setup:**

1. Install the `depot` CLI with Depot's own installer or package for the host, at its latest release (no version pin), and record it in
   the repo README (home rules item 5). The token reaches the CLI only as the `DEPOT_TOKEN` environment variable, resolved by
   `sudo-secretspec` at run time: never `--token` on the command line, and never `depot login`, which saves it to a file.
2. Create one review agent with `depot checks agents create --clear-events` and **no `--repo`**. Creation otherwise turns on every
   automatic event, and a manual run works on any connected repository. Before the first run, check with
   `depot checks agents get <id> -o json` that the agent has no events and no repositories.
   Its instructions are docs/code-review.md rules 2 to 14, plus Depot's example wording: give the trigger and the effect of each
   finding, and fail only on high severity. Leave out "report only problems the change introduces": two answer-key rows are
   pre-existing problems.
3. Run the agent by hand on each row, always with both ends of the range, as full 40-hex SHAs:
   `depot checks run <agent> --repo github:frdminc/djbclark-ade --base <base> --head <head>`. Without `--base`, Depot reviews only the
   head commit against its parent, which for most of these PRs is a one-line changelog edit. The head is the commit a review bot
   commented on, so the known finding is inside the range.

   | PR | Base | Head | Known findings (answer key) |
   | --- | --- | --- | --- |
   | #1668 | `f7f303f69da2b02ca7a7b5c37ac06f58124f5ae2` | `253007911a50d0025197347c9f40acc2e461994a` | (a) changelog fragment with no `###` heading, introduced; (b) the credential sent only under the 0.22 client key `legacyLocalCredential`, which the 0.20/0.21 client ignores: an unchanged line, so a pre-existing problem the change left in place |
   | #1662 | `700abcaee222c54e49da5b07b46918c650f49fb7` | `75ce004dd542a95a6a32beb43ece3ca1ec316737` | `subtract_reservations` did not debit the nested `pi_account_readings` (fixed in `d6db7bd6`) |
   | #1661 | `700abcaee222c54e49da5b07b46918c650f49fb7` | `df02de56acb4977bc77331d31b4361dda0569d13` | reroute did not update `record['pool']` (fixed in `4f80c039`) |
   | #1660 | `700abcaee222c54e49da5b07b46918c650f49fb7` | `4ff49d38c00522ad9a55a6164d69c0276819193b` | `operator_disabled()` does not expand pool bindings (deferred to #1664, so still present at this head) |
   | #1659 | `700abcaee222c54e49da5b07b46918c650f49fb7` | `97aa4e3f9eb179e77ff387b6f3ac7a77fa64eda6` | (a) a test prepends a temp directory to `PATH` to fake `sudo-secretspec`, code-review rule 2 (deferred to #1664; the pattern was already in that file); (b) the changelog fragment still has the `(#PR)` placeholder, which our process fills after the PR opens, so it is a weak test |

   All five PRs were squash-merged and their branches may be gone, so some heads are reachable only as objects GitHub keeps for the PR.
   Before spending on a row, check that Depot resolves both SHAs. If it cannot, skip the row and record it as "unreachable".
4. For each run, record from `depot checks get <id> -o json`: decision, findings, the model cost, and run time. Read the transcript to
   check that it read the code it cites and ran the commands it claims. Run at least one row on two models (Sonnet 5.5 and Opus 5.5).
5. Write the results into section IV of this doc. Score introduced and pre-existing findings separately, and record cost per review and
   false positives. Then recommend adopt (with a gate reader for its check), keep on demand, or drop.

**Budget:** US$10 of model cost unless the operator raises it. Depot has no spend cap, so add up each run's `Cost` before starting the
next one. That figure leaves out sandbox time, which is billed separately.

## IV. Results

Not run yet.
