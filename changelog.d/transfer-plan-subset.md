### Added

- Add `--agents ID[,ID...]` (full UUIDs or unique >=8-hex prefixes checked across the full source host, fail-closed on short, unknown, or ambiguous IDs) and `--live-only` (skip archived, closed, and `ade.retired=1` rows) filters to `ade-tell-all-local transfer-plan`, derive destination parity requirements from the selected set only, preserve workspace-level quiesce and excluded-role blockers, and emit an `excluded` list of `{agent_id, reason}` entries in the plan output. (#1839)
