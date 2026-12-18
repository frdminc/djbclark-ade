---
name: portability-audit
description: Audit explicit Git checkouts and linked worktrees for macOS, Debian, Ubuntu and NixOS portability. Use for inventory, staged Git gates and native verification planning.
---

# Portability audit

Run the scanner from a trusted ADE installation with Python 3.9+ (3.10+ for the
fixture tests) and a Git supporting `worktree list --porcelain -z`,
`diff --ita-invisible-in-index` and `GIT_NO_LAZY_FETCH`. Use a trusted
absolute PATH for Git and its runtime. Supply checkout directories explicitly.

```sh
ade-portability --worktrees ~/src/project-a ~/src/project-b
printf '%s\0' ~/src/project-a ~/src/project-b | ade-portability --roots-from /dev/stdin
ade-portability --staged .
ade-portability --index --strict .
ade-portability --targets debian ubuntu nixos -- .
```

Working mode reads the first 8 KiB of each tracked working file. `--index`
reads stage-zero Git mode and blob data, including files absent from sparse
working trees. `--staged` uses that same index view for paths changed against
HEAD, including mode changes and additions to an unborn branch. The index
comparison includes unchanged paths when testing for collisions. Deleted
paths have no staged content. `--worktrees` expands registered worktrees once
per Git common directory. Canonical checkout paths remove duplicates even
when reached through a symlink or subdirectory. Each linked worktree retains
its own index and working content.

Output is JSON Lines. Each finding includes the checkout root, relative path
(with the unavailable-worktree diagnostic using its registered absolute path),
rule, severity and message. A successful scan ends with a summary of sampled
files, skips, worktrees, errors and advisories. Exit 0 means no gated findings,
1 means errors or advisories promoted by `--strict`, and 2 means the invocation
or scan failed. Strict mode is useful after the advisory baseline is triaged.

Pass a trusted `--policy targets.json` to declare intentional host-specific
paths. Paths are Git-relative and use Python's case-sensitive `fnmatch`
(`*` can match slashes). The last matching declaration intersects the
invocation's target list. Use `[]` for paths outside the audit. Case collisions
are checkout-wide whenever macOS is selected, since files with a Linux
runtime target still have to coexist in a Mac checkout.

```json
{
  "paths": {
    "services/launchd/*": ["macos"],
    "services/systemd/*": ["debian", "ubuntu", "nixos"],
    "fixtures/nonportable/*": []
  }
}
```

## Generated hooks and interpreter selection

The field observation that prompted this audit was a generated hook stub
with `#!/bin/bash` on NixOS. This NixOS host has `/bin/sh` and `/usr/bin/env`
but lacks `/bin/bash`. The current ADE Git guard's own stub template already
uses `#!/usr/bin/env bash`. Inspect the actual generated artifact in the
generator's disposable test directory as well as the template. For an explicit
generated file inside a disposable checkout, run
`ade-portability --extra generated/pre-commit .`. The scanner leaves live
hook directories alone. A path outside a checkout, or under its Git metadata
directory, needs separate inspection or a copied fixture.

`#!/usr/bin/env bash` needs Bash on the actual hook or service PATH. It can
select a different version from the interactive shell. `#!/bin/sh` is suitable
only for the intended sh dialect. Test Bash version assumptions such as
associative arrays and `mapfile`, and exercise POSIX scripts under a real
POSIX-oriented shell such as dash. Use `ade-lint --repo <checkout>` on trusted
source for ShellCheck coverage, including sh dialect checks, and
`gnu-tools-check <scoped-path>` for ADE's Mac GNU-tool conventions. The
inventory leaves command-body analysis to those tools and native tests.

Check command **availability** in the production PATH, then check **options
and behavior** with the actual tools. Examples include GNU and BSD
`sed -i`, `stat -c` versus `stat -f`, and differing `date` options.
Review hard-coded paths such as `/opt/homebrew`, `/nix/store` and
`/run/current-system`, plus launchd and systemd integration, in the intended
target context. Validate installer output, symlink resolution, actual volume
case behavior, executable mode and argument passing on representative native
macOS and NixOS machines and Debian/Ubuntu images. Use booted systems for
service-manager behavior. Assert outputs, exit codes and effects under
non-interactive PATH and locale.

## Opt-in gate

In a trusted repository, chain this into the existing executable Git
`pre-commit` hook. Use the absolute path of a reviewed scanner installation.

```sh
#!/bin/sh
exec /absolute/path/to/ade-portability --staged --hook-index .
```

Git may provide a temporary index for a path-limited commit. `--hook-index`
opts into honoring that index, only for a single explicit repository.
`git commit --no-verify`, Git plumbing, another clone without the hook,
or hook configuration overrides can bypass local enforcement. For CI, run
`/absolute/path/to/ade-portability --index .` as a named check on the checked-out
candidate commit and require it in the branch ruleset. Maintain the scanner
and any gating policy outside candidate control if the check is a trust
boundary. Fresh checkouts of existing trees may need an initial inventory
before enabling this gate.

## Prior art and limits

- ShellCheck's shell selection and Debian's checkbashisms cover shell syntax
  and dialect. Neither provides an inventory of commands installed on target
  hosts. [ShellCheck manual](https://github.com/koalaman/shellcheck/blob/master/shellcheck.1.md)
  [Debian Policy](https://www.debian.org/doc/debian-policy/ch-files.html#scripts)
- Will it run on a Mac records native command and shell probes from macOS,
  Ubuntu and BusyBox and analyzes pasted shell in the browser. The recorded
  results are useful for concrete GNU/BSD option questions. Its published
  matrix leaves Debian and NixOS host setup outside coverage. ShellSpec runs
  authored behavioral tests under selected shells and in CI. Neither
  workflow inventories a local set of independent Git indexes.
  [Native probe checker](https://barbaros.dev/will-it-run-on-a-mac/)
  [ShellSpec](https://github.com/shellspec/shellspec)
- pre-commit-hooks has case-conflict, executable/shebang, symlink and
  mixed-line-ending checks. Shell formatting with shfmt can be reviewed
  as a diff. Git attributes can enforce LF for known script paths with
  `*.sh text eol=lf`. Nixpkgs `patchShebangs` rewrites executable
  scripts to interpreter paths provided by a derivation. Review output
  and diffs in a disposable checkout or build, and change generated stubs
  in their generator. A generic rewrite cannot establish Bash dialect,
  PATH, or command semantics across hosts.
  [pre-commit-hooks](https://github.com/pre-commit/pre-commit-hooks)
  [shfmt manual](https://github.com/mvdan/sh/blob/master/cmd/shfmt/shfmt.1.scd)
  [Git attributes](https://git-scm.com/docs/gitattributes)
  [Nixpkgs manual](https://nixos.org/manual/nixpkgs/stable/#patch-shebangs.sh)

The scanner never executes checkout files, follows symlinks inside a checkout,
recurses into submodules, downloads missing objects or repairs files. It
looks for lexical absolute/escaping symlink destinations without resolving
links or checking dangling targets. It skips untracked files unless explicitly
named with `--extra`, missing/sparse working files, special files, submodules,
and index blobs over 64 KiB. Large index executables, symlinks and `.sh` paths
get an advisory. Text/binary identification is a NUL-byte heuristic. Case
checks approximate case-insensitive macOS volumes using Unicode
normalization and case folding. Content analysis is sampled, so issues
farther into scripts are outside coverage. Git metadata is bounded at 16 MiB
per listing, 30 seconds per Git call, 50,000 index entries per worktree by
default and 5,000 worktrees per invocation. Prefer a quiescent checkout and
use index modes for gate decisions. Concurrent writes can produce a mixed
view. `--staged` compares changes to HEAD; use `--index` in CI to cover all
checked-in content.
