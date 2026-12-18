### Changed

- Defaulted idle fleet sweeps to direct contact of eligible agents, including dispatched workers, with a three-second stagger and an explicit non-worker option. (#1413)
- Documented standalone worker finish requests and owner-authorized revival. (#1413)

### Fixed

- Kept internal, Herald, baton-writer, and retired helpers out of broadcasts even when workers were included. (#1413)
