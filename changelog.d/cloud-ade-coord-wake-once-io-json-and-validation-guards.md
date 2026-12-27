### Security

- Hardened `bin/ade_coord_wake_once.py` with `O_NOFOLLOW | O_NONBLOCK` regular-file checks and bounded reads for sibling `ade_coord.py` and coordination JSON files, strict JSON pre-validation (size, iterative depth, Python 3.10 integer-digit cap, duplicate-key and non-finite constant rejection, and `bool`-for-`int` schema checks), strict role and environment validation (`MAX_HOME_LEN=4096` chars/UTF-8 bytes/controls/bidi/surrogates), `KeyboardInterrupt` exit `130`, and diagnostic sanitization delegated to shared `lib/ade_diag_redact.py` for parser output (#1894)
