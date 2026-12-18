---
id: 60
status: open
order: 63
---
**No manual-pin helper for Pi/Go launches** (2026-11-15; `~/.local/state/agent-reports/6e2de465-43c1-4f2c-b605-ebe2ffb72a1e/pi-go-report.md` F1): the working pin is `env -u PASEO_AGENT_ID -u PASEO_AGENT_CWD -u PASEO_WORKSPACE_ID paseo run --provider pi/opencode-go/<model> --thinking <level> --cwd <dir> ...`, because `paseo run` inside a Paseo agent silently ignores `--cwd` otherwise; Go stays outside `route_agent` (pools.go is the operator's file); add a helper or doc.
