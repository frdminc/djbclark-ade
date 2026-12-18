### Added

- `bin/ade-host-parity` / `bin/ade_host_parity.py`: added a strictly read-only `~/.paseo/config.json` and parity drift audit (`--paseo-config`, `--fleet-overlay`, `--json`, `--human`) checking listener bind posture (loopback/Tailscale vs wildcard/public), `worktrees.servicePorts` shape/validity, `serverId` consistency with `--expect-server` and `fleet.toml`, scrubbed paired-host metadata, and read-only provider/`ade-*` plugin fingerprint summaries with `O_NOFOLLOW`/malformed-JSON fail-closed handling and backward-compatible additive JSON fields (#1620)
