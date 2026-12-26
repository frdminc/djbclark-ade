### Fixed

- Hardened `claude/hooks/handed_off_predecessor_guard.py` so bad UTF-8 or closed stdin never suppresses the warning, symlinked leaf `ADE_SELF_SESSION_STATE` directories and embedded NUL/unresolvable paths fail open cleanly, deep/oversized JSON returns `None` without crashing, and non-string record fields or control characters in tokens and displayed paths cannot be coerced or inject extra lines (#1743)
