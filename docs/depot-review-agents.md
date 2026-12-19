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
   severity. The transcript is kept 30 days and can be downloaded as JSONL. A later review of the same PR is given the earlier one and reports
   which findings are fixed or still open.
4. **On GitHub, results arrive as a check** named `Depot Review: <agent>`, posted by the Depot Checks app:
   - a pass is green, even with advisory findings;
   - "needs changes" is red, and turns green once every finding is resolved in Depot;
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
2. Connect **Depot Code Access** (read only) for `frdminc/djbclark-ade` under Organization Settings, Connections.
   **Do not connect Depot Checks**: without it nothing is posted to our PRs and the merge gate is untouched.
3. Create a Depot API token and store it with `sudo-secretspec set DEPOT_TOKEN --reason "depot review trial"`. Declare the name first with
   `sudo-secretspec add` if needed.

**Agent work, after setup:**

1. Install the `depot` CLI by the normal path for the host, at its latest release (no version pin).
2. Create one review agent. Its instructions are docs/code-review.md rules 2 to 14, plus the blast-radius wording from Depot's own example:
   report only bugs the change introduces, give the trigger and the effect, and fail only on high severity.
   **Clear every automatic event**, so reviews run only by hand.
3. Run the agent by hand against these heads. Each one's known findings are the answer key:

   | PR | Head | Known findings |
   | --- | --- | --- |
   | #1668 | `253007911a50` | changelog fragment with no heading; the local credential sent only under the 0.22 client key (`legacyLocalCredential`) |
   | #1662 | the head before its bot fix | `subtract_reservations` did not debit `pi_account_readings` |
   | #1661 | the head before its bot fix | reroute did not set `record['pool']` |
   | #1659 | the head before its bot fix | the bot findings fixed in #1659 |
   | #1660 | its merged head | `operator_disabled()` does not expand pool bindings (deferred to #1664) |

4. For each run, record from `depot checks get <id> -o json`: decision, findings, the model cost, and run time. Read the transcript to
   check that it ran what it claims. Run at least one PR on two models (Sonnet 5.5 and Opus 5.5).
5. Write the results into section IV of this doc: what it caught and missed against the answer key, cost per review, and false positives.
   Then recommend adopt (with a gate reader for its check), keep on demand, or drop.

**Budget:** stop at US$10 of model cost unless the operator raises it.

## IV. Results

Not run yet.
