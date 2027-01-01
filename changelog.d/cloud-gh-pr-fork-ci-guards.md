### Fixed

- Hardened `bin/gh_pr_fork_ci.py` with strict API payload shape checks, bool-rejecting integer validation (fixing `runner_group_id=False`, `total_count=True`, and `number=True` edge cases), control-character rejection for PR head refs, positive-int run ID checks before URL formatting or reruns, UTF-8 `replace` decoding for `gh` output, a `MAX_WAIT_MINUTES` cap on `--wait`, and `AttributeError`/`RecursionError`/`KeyboardInterrupt` handling. (#1749)
