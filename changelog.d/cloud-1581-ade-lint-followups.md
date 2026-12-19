### Fixed

- Addressed `ade-lint` follow-ups from #1567: validated every requested language before writing `--list` stdout so refusals emit no partial output, scoped fail-closed non-UTF-8 path refusal to files selected by a requested language, parsed `env -a` / `--argv0` in shell shebang discovery, and resolved `sleep` via `shutil.which("sleep")` with a shell-builtin ready marker in `tests/test_ade_lint_actionlint.py` for NixOS portability (#1598)
