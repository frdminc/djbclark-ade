### Added

- Added standalone stdlib-only `bin/ade_model_prices.py`, offline unit tests (`tests/test_ade_model_prices.py`), trimmed 4-provider fixture (`tests/fixtures/models_dev_sample.json`, fetched 2026-12-19), and `docs/model-prices.md` to fetch, parse, cache (atomic `0600`, symlink-refusing), merge with a 5x sanity guard, and look up USD-per-1M-token model prices from `models.dev` and OpenRouter without wiring into `bin/route_agent.py` or `config/ade.toml` (#1701)
