### Fixed

- `ade-host-parity` accepts GNU `sed` when `gsed` is absent or not GNU. No GNU sed on PATH stays `path:gsed`. A `gsed` that exists but is not GNU sed stays `path:gsed-not-gnu`. (#1813)
