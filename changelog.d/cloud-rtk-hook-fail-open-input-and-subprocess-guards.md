### Fixed

- Hardened `claude/hooks/rtk_hook.py` to fail open on stdin read/decode errors, JSON `RecursionError`, non-dict event payloads, non-string `cwd`, non-dict `tool_input`, non-string `command`, and missing `importlib` spec/loader, and stopped mutating the caller's event dict in place in `_with_gate_fixes` (#1741)
