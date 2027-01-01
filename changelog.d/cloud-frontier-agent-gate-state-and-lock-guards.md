### Fixed

- `claude/hooks/frontier_agent_gate.py`: validated JSON object shapes, finite past timestamps, and `fromtimestamp` conversion in `_count_today` so non-finite, extreme, or non-object state rows raise `ValueError` and fail closed; closed lock file descriptors on acquisition failure and in a `finally` block after unlocking; and appended a random hex suffix to day-counter temp files so stale PID-named leftovers cannot block counter writes. (#1739)
