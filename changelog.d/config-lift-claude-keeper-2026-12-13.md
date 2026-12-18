### Changed

- Temporarily lift the `keeper = ["claude"]` reserved-pool reservation in `config/ade.toml` (operator ruling 2026-12-13) so Mythos 5.2 frontier slices for the secretspec security reviews can route; the keeper-pool tests and the frozen legacy routing fixture follow the shipped policy. Restore the reservation when those slices finish. (#1480)
