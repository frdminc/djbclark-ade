---
id: 149
status: open
---
**ade-queue hardening (deferred Lows of #1377)** (2026-12-06; queued only): (1) a symlinked section directory is reported but still read: skip it; (2) `split` follows a symlinked `docs/queue.md` or `docs/queue.d`; (3) `validate` accepts a body with a blank line, an unindented line or a `---` line, which `split` cannot re-read; (4) no tests for the `_header.md` symlink, a symlinked `docs/`, and a hidden top-level `.md`; (5) wording: the symlinked `_section.md` and `docs/` messages, the docstring key list (`order`), the Carried 148 edit not named in the changelog. The live-queue test `test_real_repo_has_the_item_numbers_cited_elsewhere` is dropped in #1378 (Codex thread on #1377). Advisory, not yet built: nothing checks that queue numbers cited in other docs (for example `docs/central-questions-plan.md` "Carried 65") still resolve to an item; a future guard belongs in `bin/ade-queue validate` as an advisory citation check.
