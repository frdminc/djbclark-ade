### Security

- Hardened `bin/go_model_policy.py` with bounded `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` regular-file I/O, strict JSON parsing guards (size cap, digit cap, finite floats, duplicate-key rejection, recursion handling, and `bool` rejection for numeric policy fields), strict model, path, context, timeout, and permission validation rejecting control, bidi, surrogate, and overlong inputs, and an O(N) idempotent diagnostic sanitizer covering terminal escapes, headers, userinfo URIs, PEM/PPK blocks, provider keys, and escaped/env/YAML/JSON/CLI/prose credentials (#1900)
