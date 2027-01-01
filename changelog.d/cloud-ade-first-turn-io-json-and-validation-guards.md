### Fixed

- Hardened `bin/ade_first_turn.py` against blocking FIFOs, growing/multibyte oversized reads, invalid limits and NUL paths, unsafe or overflowing timestamps, non-finite or duplicate-key JSON, successor path traversal, and malformed record/header/config/usage shapes (#1785)
