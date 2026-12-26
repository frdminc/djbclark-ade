### Fixed

- `lib/ade_lint/lang_config.py`: formatted duplicate YAML mapping keys via `_format_yaml_key()` with `hex()` fallback on `ValueError` so huge hex keys exceeding CPython's `int_max_str_digits` limit report `duplicate key` (exit 1) instead of failing with `Exceeds the limit` (exit 2). (#1728)
