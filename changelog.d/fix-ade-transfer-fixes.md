### Fixed

- Read the live Paseo daemon address from its PID file before falling back to configuration. (#1275)
- Allow unstamped legacy Paseo imports before their agent snapshots exist. (#1275)
- Use PATH-resolved Bash for ADE Git hooks and generated stubs on NixOS. (#1275)

### Added

- Document the five-phase cross-host Paseo fleet transfer and NATS role cutover. (#1275)
