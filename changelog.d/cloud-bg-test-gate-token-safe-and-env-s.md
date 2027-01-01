### Fixed

- `claude/hooks/bg_test_gate.py`: replaced the substring `SAFE.search` bypass with token-based `_has_safe_flag` matching (skipping `-k`/`-m` filter values after the test command word and stopping at `--`), stopped wrapper flag parsing on `--`, and expanded `env -S` / `env --split-string` payloads with bounded recursion (#1738).
