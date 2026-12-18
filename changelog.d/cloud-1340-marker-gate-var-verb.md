### Security
- `claude/hooks/adversary_marker_gate.py`: treated `$`, backtick, and `$(` in `gh` group, verb, or pre-verb positions as possible writes in the unexpanded Bash hook, failing closed on live APPROVE markers while keeping already-expanded `argv` handling and benign post-verb reads unchanged (#1532)
