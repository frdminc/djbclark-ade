# Incident recovery

Use this runbook for read-only forensic triage when remote or Antigravity
sessions diverge or crash with uncertain work, or an authorization denial is
opaque. Routine authorized retries, handoffs, and merges continue under
[AGENTS.md Standing Order 1](../AGENTS.md#standing-orders-operator-issued-they-bind-every-agent-here)
and [orchestration practices §5](orchestration-practices.md#5-failure-handling-kill-criteria-in-code).

## Preserve and reconcile each copy

Keep original and successor evidence separate. Record each copy's base,
full head SHA or stable diff ID, and any staged, unstaged, and untracked work.
Leave each copy intact during assessment. Do not overwrite, stash, or clean it.
Mark inaccessible or remote-only copies `unknown`.

Compare the original changes against base `B1` and the successor changes
against base `B2`. Compare both sets of changes against the live published PR
head. Separate base drift from authored changes and classify each item as
`retained`, `omitted`, `duplicated`, `conflicting`, `unrelated`, or `unknown`.
Cite the evidence for each finding.

## Bind verification to a revision

Record local `HEAD`, cached `origin/*`, and the live PR tip separately. Read
the published tip from the hosting service. Bind each check or verdict to its
exact tested SHA and completion time, marking missing facts `unknown`.
Published-head CI clears only the exact published SHA, with unpushed successor
commits requiring their own evidence. Keep `pending`, `skipped`, `missing`, and
`failed` distinct. Use the target repository's own review and merge procedures.
For ADE, see [code review](code-review.md) and [review boundary](review-boundary.md).

## Hold actions that may be covered by an unclear denial

If an automated gate, platform, or reviewer rejects an action and the exact
action or reason is unclear, record the UTC timestamp, source, action, scope,
and stated reason. Use `unknown` for missing fields. Stop any action the denial
may cover. Do not infer the reason or retry, delegate, switch models or tools,
or rephrase to bypass the denial. Continue unrelated permitted inspection.
A technical timeout alone creates no denial. A later decision clears only the
scope it explicitly covers.

## Record provenance and confirm roles

Use UTC for both the time you observed the evidence and the time of the event.
Classify each entry as `observed` for a direct check, `reported` for an attributed
account, or `unknown` for facts you cannot establish. Preserve conflicting
accounts with attribution.

| Observed UTC | Event UTC | Source & class (observed/reported/unknown) | Repo / PR | Original or successor | Base & head SHA / diff ID | Owner / writer / claim | Findings & disposition |
| --- | --- | --- | --- | --- | --- | --- | --- |
| | | | | | | | |

Distinguish the PR author, assignee, evidence custodian, lead, and confirmed
writer. Verify roles and claims using [AGENTS.md Order 9](../AGENTS.md#standing-orders-operator-issued-they-bind-every-agent-here),
[claim records](../bin/ade_claims.py), the [session handoff owner check](../skills/session-handoff/SKILL.md),
and [lead lookup](../bin/ade-lead-of).

## Contain sensitive evidence

Treat recordings, screenshots, UI captures, and raw transcripts as potentially
sensitive. Open them only when necessary and authorized. Keep originals
restricted and use only opaque references. Store per-case records out of tree
in owner-only storage (`0700` directories, `0600` files) under
`~/.local/state/djbclark-ade/recovery/<opaque-id>/` or in private memory.
Keep case records out of the public repository and synced skills.

## Return a bounded outcome

Give the responsible lead one row per target. The outcome records evidence and
open decisions. Permission to resume, repair, publish, or archive is separate.

| Target | Evidence refs | Verified coverage | Unexplained differences | Current owner or unknown | Unresolved decision | Next permissible check and owner |
| --- | --- | --- | --- | --- | --- | --- |
| | | | | | | |
