### Added

- Implemented Phase 0 of the item-24 signed agent-message and operator-approval contract: zero-dependency Node 22+ RFC 8785 integer-only JCS and domain-separated Ed25519 core (`lib/ade-sign/`), split static TOML + dynamic SQLite public-key registry and durable host-local SQLite WAL replay/spent-approval store (`bin/ade_sign.py`), key-less CLI tools (`bin/ade-sign-message`, `bin/ade-verify-message`, `bin/ade-sign-approval`, `bin/ade-check-approval`, `bin/ade-sign-keys`), v1 JSON Schemas (`config/schemas/`), golden fixtures (`tests/fixtures/item24/`), and unit/CLI tests (`tests/test_ade_sign.py`, `lib/ade-sign/test/ade_sign.test.js`) (#1356)

### Changed

- Unpaused S9 (`docs/s9-cloud-paseo.md`) and updated `docs/signed-agent-message.md` with the 2026-12-06 operator decisions: 5 deterministic structural defenses decoupling S5a, isolated `ade-nats-cloud` WSS/443 edge broker topology on `vps-hub`, explicit rejection of Holepunch/Keet for cloud sandboxes, `peer-link` retention for Grok Bots through Phases 1–2, and an expanded 7-vendor cloud-agent matrix adding Grok Build 2.0 and Cline Cloud Agents (#1356)

### Security

- Added Step 3b registry provenance and sender-identity binding to `bin/ade-verify-message`, closing the paper-spec gap where a valid cloud key could claim `provenance: "operator"`, and enforced domain-separated signature prefixes (`ADE-MSG-V1\0` vs. `ADE-APPROVAL-V1\0`) plus post-signature atomic replay commits (#1356)
