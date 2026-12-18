---
id: 142
status: open
---
**Upstream ruff note for the lint gate** (2026-12-02; checked 2026-12-03, nothing to file): against ruff 0.17.6, `extend` expanding environment variables and `~` is documented (`ruff config extend`), so not a bug; a missing variable fails with its name only. A tracked file named `@list` is no longer expanded into arguments, with or without `--` (0.16.8 and earlier; 0.16.9 and later treat it as a file). No issue or PR on either found in astral-sh/ruff. Close when this lands.
