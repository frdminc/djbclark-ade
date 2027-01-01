### Fixed

- Bounded `run_linear` in `tests/test_bash_habits_gate.py` with a per-limit wall-clock timeout (`min(UNBUDGETED + 30, max(30, limit * 6))`, overridable and validated), killed the subprocess group on timeout, reported both wall and CPU limits on `AssertionError`, and added unit tests covering blocking timeouts and invalid values while keeping the 12 CPU s newline guard limit. (#1724)
