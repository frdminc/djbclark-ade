---
id: 62
status: open
order: 65
---
**mg-52: the `gh` shim, follow-ups** (2026-11-16, operator ruling B2 + B5 after [PR 749](https://github.com/djbclark/djbclark-ade/pull/749); **landed [PR 761](https://github.com/djbclark/djbclark-ade/pull/761)**; [docs/adversary-gh-shim.md](adversary-gh-shim.md)): `libexec/agent-bin/gh` + `bin/ade-gh-guard` judge a `gh` write's real argv, files and stdin with the hook's own `judge`. Open: (a) PATH wiring is the ade-claim plugin's W4 hook in `enforce` mode only (observe mode, the default, installs nothing); (b) a `gh alias` that expands to a write is not seen (the shim sees the alias name). (c) **closed 2026-11-16**: PR 749 closed unmerged because the structural shim supersedes the lexer-only approach and the existing hook stays the backstop.
