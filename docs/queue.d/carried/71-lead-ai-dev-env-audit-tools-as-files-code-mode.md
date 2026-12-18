---
id: 71
status: open
order: 10
---
**Lead AI dev-env audit + Tools-as-Files / Code Mode** (operator, 2026-11-17; start only after the current bug fixes land): audit the ADE harness, MCP config, token/context overhead and skill infrastructure, then design and implement a "Tools as Files / Code Mode" architecture so MCP tools are discovered lazily on disk and orchestrated via code execution rather than injected as raw JSON schemas into every model context. Full spec (references, Phase 1 read-only audit, Phase 2 proposal+approval gate, Phase 3 implementation+benchmark): [docs/tools-as-files-audit.md](tools-as-files-audit.md). Pause after Phase 2 for operator confirmation before applying changes; no file modifications during Phase 1.
