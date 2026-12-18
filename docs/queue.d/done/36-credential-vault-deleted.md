---
id: 36
status: done
---
**Credential vault deleted** (former Carried 12; 2026-11-19): `~/.local/state/ade/credential-bak/` held 15 dated `.bak` copies of key-holding configs, moved there 2026-10-20 on the operator's "keep 30 days"; the operator approved the delete in `steps`, `ade_install.observe_credential_bak()` reads `ok`, and the probe (which never deletes) stays in `bin/ade_install.py`. `tests/test_ade_jobs_inventory.py` no longer depends on a machine's copy ([PR 807](https://github.com/djbclark/djbclark-ade/pull/807)).
