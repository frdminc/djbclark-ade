# Candidate selective-CI predictor

This is a **default-off shadow-only candidate** for
[#1268](https://github.com/djbclark/djbclark-ade/issues/1268). It does not
choose the tests GitHub runs. The opt-in observer can compute a prediction
before tests start, using the collection from that same full pytest invocation.
It does not change workflow variables or start the observation window.

## First intentionally narrow family

| Exact skill paths admitted | Full pytest modules predicted | Review basis |
| --- | --- | --- |
| `skills/{apple-container,kiri,tart,vm-and-containers}/SKILL.md` | `test_skill_frontmatter.py`, `test_instruction_lint.py` | Skill parsing and instruction validation. |
| Same family | `test_ade_roster.py`, `test_skill_everywhere_all.py`, `test_effective_install_catalog.py` | Skill roster, discovery links, and install catalog behavior. |
| Same family | `test_ci_route_bgrun_contract.py` | Adjacent runner and bgrun contracts referenced by the family. |

The machine-readable table is
[pytest-shadow-policy.json](../.github/scripts/pytest-shadow-policy.json).
These tests are coverage candidates, **not** proof of sufficiency.
No dedicated runtime contract for all four Markdown skills was found.
The first lane only changes spacing between alphabetic words on the same
ordinary line in an existing file. It leaves YAML frontmatter, fences,
indented Markdown, links/bracket syntax, inline command spans, line
boundaries, and the exact words unchanged. Even changes to ordinary wording
predict full. Formatting-only observations may be too sparse to reach the
100-head sample; broaden only after reviewing patterns and coverage. A
historical multi-file PR such as #1260 remains full by design: new skill
files, `ci-resources`, shared skill index/docs, and changelog edits are
outside this first lane.

## Provenance and local contract

The predictor takes the exact existing evidence `identity` object and reads
a bounded, NUL-delimited Git diff. Default PR builds must be checked out at
their synthetic merge commit. Its live HEAD and exact first/second parents
must match the tested/base/submitted SHAs. Both parents must exist locally.
The tracked worktree must be clean. Use a fresh checkout with untracked
collection/driver inputs absent; a tracked-clean check alone is not proof
of that. Missing git history, failed/truncated/oversized diffs, copies,
renames (both paths inspected), unsupported modes/statuses, and any path
outside the table predict full or unknown. Pushes never receive a selective
prediction. No Git fetching, pytest execution, model calls, or workflow
mutation is performed by the predictor.

Get `selector_version` with
`python3 .github/scripts/pytest-shadow-predict.py --version`. It hashes the
exact predictor, policy, and comparator bytes. The catalog record required
for a selective prediction is a private JSON object with `schema: 1`,
the same `identity` (including run attempt), `complete: true`, and
`node_ids` containing the full exact collected pytest node IDs. The future
producer must establish full collection and trusted provenance; this helper
validates consistency, not origin. The workflow adapter builds the catalog
in process at the end of collection only if the observed collection is
eligible. It never writes a catalog file; both its prediction and outcome
files hold hashes only and stay in the private runner stage. The optional
Git inspection budget is four seconds across the complete plan.

```sh
python3 .github/scripts/pytest-shadow-predict.py \
  --identity /local/attempt/identity.json \
  --catalog /local/attempt/catalog.json \
  --private-prediction /local/attempt/new-prediction.json
```

The public stdout is only a plan label, fixed reason codes or bounded test
counts, and validated identity/digest fields. The optional prediction file
contains the raw selected IDs needed by the existing comparator; it is
created exclusively with mode 0600 and must stay local. Never upload it or
print its contents. (The workflow adapter uses a different, hash-only private
record.) The workflow summary posts only counts and verified identity. A
nonselective or missing prediction remains collected-not-compared; a
malformed or mismatched selective prediction is comparison-unknown. The
normal pytest exit still decides the existing check. No outcome authorizes
skipping; only an independent collector of finalized trusted run attempts
can count real eligible PR heads.

The scratch-only synthetic push workflow runs seven-test fixtures with
synthetic merge parents. It checks reported match/miss/unknown and ensures
an omitted-from-prediction failing test still ran and failed. A passing
synthetic run certifies the plumbing, not selection accuracy, a speedup or
real evidence toward the 100-head gate.
