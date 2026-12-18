### Security

- Hardened `bin/ade-cloud-relay` outbound filtering to refuse additional provider key prefixes (`gsk_`, `fc-`, `pplx-`, `tskey-`, `r8_`, `lin_api_`, `dop_v1_`, `SG.`), space-separated API/access/secret key assignments, AWS temporary `ASIA` key IDs, at-mentions immediately following non-ASCII letters, and URL-encoded, JSON-escaped, per-UID Claude temp, and root home directory private path variants (#1530)
