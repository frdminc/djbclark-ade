### Added
- Add `ADE-FLEET-EXEC-V1` Ed25519 signed 7-verb fleet RPC core (`lib/ade-sign/index.js`, `lib/ade-coord/fleet-rpc.js`) with `node:sqlite` WAL replay store, key-to-host binding, interactive-Mac lock, `ExecStreamBuffer` `.hb` chunk replay, `ade-fleet-exec --shadow-lock-fd` + `*_file` support, `15 s` NATS keepalive, and `rpc_exec_ready` router gate (#1433)
