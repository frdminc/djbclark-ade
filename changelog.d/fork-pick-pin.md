### Added
- `config/fork-picks.toml`: Fork 15 pick `paseo-plugin-source-pin` (frdminc/paseo#42, merged as `a4a51d9a`), the daemon-level `paseo plugin install --pin` source lock that `bin/ade-paseo-plugins` reads, targeted at `desktop-build-15`. (#1633)
- `config/fork-picks.toml`: Fork 15 pick `paseo-everything-auto-drains` (frdminc/paseo#43, merged as `b22ce200`). Stop no longer holds any queued message, every dispatch failure retries with bounded backoff, and compaction is waited out and then drained. Targeted at `desktop-build-15`. (#1633)
