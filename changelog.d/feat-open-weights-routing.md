### Added

- Added `docs/open-weights-routing.md` documenting December 2026 quota-burn math and coding/research routing matrices across OpenCode Go, ClinePass, Z.ai, Venice.ai, Synthetic.new, and peer open-weights plans (#1364)

### Changed

- Updated `config/ade.toml` model defaults for Pi `clinepass` (`mimo-v2.6-flash` bulk/mechanical, `glm-5.3-flash` code, `mimo-v2.6-pro` research, `kimi-k3.1-pro` judgment), Pi `go` (`hy4-flash` bulk/mechanical, `glm-5.3-flash` code, `hy4` research, `kimi-k3.1-pro` judgment; strictly `open_weights = true`), and `[hermes.models].clinepass` (replaced deprecated `deepseek-v4-flash`) (#1364)
- Refreshed `config/go-model-policy.json` to `2026-12-06`, classifying new December 2026 Go models and promoting `glm-5.3` (`$200/$400` cap) alongside `hy4` and `hy4-flash` into `routine_models` (#1364)
