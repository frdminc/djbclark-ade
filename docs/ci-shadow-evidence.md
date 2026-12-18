# Selective Linux CI shadow evidence

Report-only foundation for [#1268](https://github.com/djbclark/djbclark-ade/issues/1268).
This does **not** change a workflow, the existing suite selector, or which tests
run. The collector and opt-in workflow hook below can exercise outcome capture.
Normal CI leaves the hook off, and this does not enable the comparison pilot.

Run `python3 .github/scripts/pytest-shadow-evidence.py prediction.json outcome.json`.
It produces a single bounded observation: `match` (no failures outside the
prediction), `miss` (at least one), or `unknown` (not usable). An unknown
observation is not a pass. The CLI always exits zero for input problems; it
must not be used as a gate or as a test-selection command.

Both input objects have `schema: 1` and identical `identity` objects:
`event`, `tested_sha`, `pr_head_sha`, `pr_base_sha`, `push_before_sha`,
`pr_number`, `run_id`, `run_attempt`, `selector_version`. Populate
`tested_sha` from the actual checkout (`git rev-parse HEAD`), not from
the submitted head. A default PR checkout normally tests a synthetic merge
commit. The selector version is `sha256-` followed by the 64 lowercase
hexadecimal digits of its content digest. PR-specific fields are null for pushes; push-before is null for
PRs. Missing or zero comparison SHA, dispatch, and mismatched identity are
not usable. Capture observation metadata for both phases from the same
test checkout and the same run/attempt; the helper validates consistency,
not CI source provenance.

The prediction adds `plan` (`select` or `full`), `selected` (up to 512
exact collected pytest node IDs), and `exclusions` (counts by
`outside-family` or `outside-mapping`, spanning every unselected ID).
Full plans, a selection covering the entire suite, and selections where all
predicted tests were skipped do not contribute evidence. A separately reviewed selector
will have to classify the exact tree/diff, inspect both rename sides,
and fail closed to full for unknown or mixed changes. This helper
deliberately does **not** attempt to classify a changed path.

The outcome adds `session_complete` (actual producer completion marker),
`pytest_exit` (only 0 or 1 accepted), `collected` (full-suite collection
count), and `results` (one exact node ID and terminal outcome per collected
item: `[node_id, "passed"|"failed"|"error"|"skipped"]`). When an outcome
includes `node_encoding: "sha256"`, each node ID is instead the SHA-256 of
its exact UTF-8 spelling (64 lowercase hex digits); the comparator hashes
the original prediction IDs before joining. A test/setup error
counts as a failure. Cancelled runs, incomplete results, collection errors,
and missing records are unknown. Do not infer session completion just from
the file's existence or pytest exit code. Do not approximate exact IDs from
JUnit classname/name strings: a future collector must bind those outcomes
to exact collected node IDs and verify it handles parametrization, skipped
items, setup/teardown failures, and retries. Keep raw records private; the
comparison result contains counts/provenance and hash-only IDs/samples, not
raw parameters or test output.

The pure `summarize()` helper counts at most once per submitted PR head
across reruns and other test bases, does not count push/unknown observations,
and reports distinct PRs separately. Any recorded miss stays visible; do not
selectively discard unsuccessful observations. Conflicting completed records
for one run attempt are an error. A downstream collector must still verify
artifact provenance, identify infrastructure-only failures, measure p90
time saved, and check the minimum observation window and 100 eligible heads.
No observation may be treated as authorization to skip tests.

## Opt-in outcome collector

The collector reads pytest's exact IDs from its collection and report hooks;
it does not change the suite, its selection, or pytest's exit status. To try it manually on an isolated exact checkout from
its root, use a valid `identity` JSON object (no outer schema envelope) and
an unused, attempt-specific outcome filename:

```sh
ADE_SHADOW_IDENTITY=/absolute/path/identity.json \
ADE_SHADOW_OUTCOME=/absolute/path/new-outcome.json \
PYTHONPATH="$PWD/.github/scripts" \
python -m pytest tests/ -q -p ade_pytest_shadow_collect
```

The collector requires exactly the named suite invocation above, checks the
Git HEAD before and after the session, rejects pytest's configured extra
options and parallel processes, and rejects a changed collection list, failed collection, deselection, or
duplicate IDs. A custom discovery hook that prevents an item from ever being
collected is outside this producer's visibility; the rollout must verify
that the normal repo collection inputs and plugin/config policy are intact,
and measure full catalog parity before counting any shadow observation. It requires one terminal history per collected
item, including setup and teardown. Unsupported rerun or overlapping
reports record unknown rather than combining across attempts. Abrupt exit,
missing prerequisites, or an unwritable destination can leave no outcome
file. A preexisting destination is never replaced and must not be reused.
The parser accepts only outcome schema 1 and the expected encoding.

Never upload raw JUnit or pytest report files for this comparison. Copy only
the bounded outcome envelope or final comparison; it contains hashes,
terminal categories, and exact run context, not parameters or stack traces.
The workflow adapter verifies the pytest process exit and same-attempt stage
before writing a counts-only job summary. To count a reported comparison, a
separate reader must verify the final job/run conclusion and source trust;
never count a cancelled run or an untrusted PR artifact even if its summary
already appeared. No output is an unknown, not a pass.
The reporting step is nonblocking and confers no artifact trust.

### Linux workflow opt-in (proposal)

Leave repository variable `ADE_CI_SHADOW_ENABLED` unset or false to keep the
stock `uv run --with pytest --with pyyaml python -m pytest tests/ -q`
invocation. Enabling it requires the literal value `true` and
`ADE_CI_SHADOW_SELECTOR_VERSION` set to a reviewed prospective selector
digest in the identity format above. Verify the exact checkout and
configuration before enabling, including full collection parity in the
target runner. The existing prose/docs-only short-circuit and every other
job stay independent.

With the flag set, the harness uses the same pytest arguments and interpreter
features. It opts in programmatically to avoid changing Python's module
search path. Missing shadow setup falls back to running the same pytest
suite without the observer. The full test step still exits with the actual
pytest status. Only the independent summary step is marked nonblocking.
The optional predictor uses the same invocation's in-memory collection before
tests execute. It never changes the collected items; an unknown or nonselective
plan contributes no comparison. The observer keeps the hashed selection and
results in its private runner stage, then joins on exact checked-out HEAD,
event base/head, run/attempt and version after checking the actual pytest
exit and test step outcome. Only counts and provenance are posted, never
raw or hashed node IDs, test logs or JUnit; no artifact is uploaded. The
summary alone does not establish a completed trusted attempt or permit skips.
