---
id: 47
status: done
---
**Paseo workspace setup & scripts evaluation** (former Carried 125; 2026-11-26): studied `paseo.json` `worktree.setup`/`teardown`/`terminals`, on-demand `scripts`, `servicePorts`, service proxy (`*.localhost:7263`), and `untrustedSource` gating in `~/src/paseo` against our repos, `ports.yml`, `bgrun`/CI-first, RAM, and trust rules in [docs/paseo-workspace-setup.md](paseo-workspace-setup.md); verdict: do not adopt `worktree.setup`/`teardown`/`terminals` across our repos, keep upstream `paseo.json` untouched, and selectively allow on-demand `scripts` (`type: "service"`) with ephemeral `findFreePort()` only for owned multi-worktree web/HTTP apps; clarified `.worktreeinclude` wording in `AGENTS.md` order 9. No live `paseo.json` or `~/.paseo/config.json` changes applied.
