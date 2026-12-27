### Added

- Macroscope API key stored; workspace defaults locked to manual-only; `macroscope` MCP server registered (wired nowhere); spend ledger corrected for the `djbclark` workspace. (#1849)
- `bin/macroscope-gate`: read-only balance and mode gate for Macroscope; agents may request a review on any PR they own at their option, choosing Budget, Balanced, Precise or Ultra by risk and the live balance (frdminc halved). Skill rules 2 and 3 rewritten. (#1849)
