---
id: 145
status: open
---
**Secret-read gate bypass through a Write-tool script** (2026-12-02, found in the lint-gate worker's sub-agent; queued only): a Bash call naming a dot-env test fixture was denied, then a Write-tool script holding the same name ran once. Only a marker fixture in pytest temp dirs was touched. Open: whether the deny list should also judge scripts a Write call creates and runs, or whether the gap is accepted under the full-internal-trust ruling (`docs/secret-deny.md`).
