### Fixed

- Hardened `bin/ade_fork_guard.py` (`_npm_pkg_name`, `is_fork_pi_extension`, `is_protected_app`) to fail closed on unparseable or non-registry `npm:` specs (tarball URLs/files, `npm:` aliases, `npm:github:...` refs, malformed `@scope/` specs) with clear skip reasons, validated `npm_packages` in `load_fork_catalog`, and documented the `@getpaseo/cli`, versioned `npm:` spec, fail-closed, and `npm_packages` guards in `docs/ade-tool-updates.md` (#1596).
