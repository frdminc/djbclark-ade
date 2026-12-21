### Added

- Add `--agents ID[,ID...]` (full UUIDs or unique prefixes, fail-closed on unknown or ambiguous IDs) and `--live-only` (skip archived, closed, and `ade.retired=1` rows) filters to `ade-tell-all-local transfer-plan`, derive destination parity requirements from the selected set only, and emit an `excluded` list of `{agent_id, reason}` entries in the plan output. (#1839)
