# Lint gate: `bin/ade-lint`

Status 2026-12-02: the dispatcher checks Python (slice D0), shell (slice D1), GitHub Actions workflows (slice D2), JavaScript/TypeScript (slice D3), Swift (slice D4, where a Swift toolchain is available) and config syntax (JSON/JSONC/TOML/YAML, slice D7). Other languages are queued in [queue.md](queue.md).

`bin/ade-lint` is one correctness-only lint gate for any git repo. It lints the tracked files of each language it knows,
with the repo's own linter config where there is one and a per-language default where there is none. It is not a style,
formatting or type check. This repo runs it in the `context-policy` job of `.github/workflows/test.yml`.

## Run it

```sh
ade-lint                      # the git repo holding the current directory
ade-lint --repo ~/src/NAME    # another repo (a subdirectory means its whole repo)
ade-lint --list               # "<language><TAB><file>" for each selected file (exits 2 on control chars; use --null)
ade-lint --list --null        # the same, each line ended by NUL: a file name may hold a newline or control char
ade-lint --lang python        # one language (repeatable)
ade-lint --skip swift         # every language but that one (repeatable)
ade-lint --lang swift         # Swift only (needs a Swift toolchain)
```

`ade-update` links it as `~/.local/bin/ade-lint` (step 3d, `BIN_LINKS` in `bin/ade-update`). It needs Python 3.11 or newer (`tomllib` in `lang_python.py` and `lang_config.py`, plus `os.path.realpath(..., strict=True)` in `lang_python.py` and `lang_js.py`, which is 3.10+) and git; each language needs its linter, only in repos that have such files (python: `ruff`; js: `oxlint`, and `node` for `node --check`; config: `pyyaml` for YAML files, while JSON/JSONC use stdlib `json` and TOML uses stdlib `tomllib`). `lang_config.py` itself avoids 3.10+ syntax so `--lang config` can still check JSON/JSONC on Apple's Python 3.9 and exit 3 cleanly when a repo has `.toml` or `.yml`/`.yaml` files.

| Exit | Meaning (the highest one that applies) |
|---|---|
| 0 | clean, or the repo has no file of any language checked |
| 1 | findings |
| 2 | a check could not run: usage, not a git repo, git or linter failure, unreadable input, a refused linter config, a tracked file reached through a symlinked directory, a selected file with a non-UTF-8 path, or a selected filename with newlines or control characters under `--list` without `--null` |
| 3 | a tool the repo's files need is not available, or does not answer `--version` (a `uvx` that cannot fetch ruff) |

A failed command is never read as "nothing found". A language runs only when the repo has tracked files for it, and one
language failing does not stop the others.

### Using it from another repo

Add a workflow like this to the calling repository:

```yaml
name: Correctness lint

on: [push, pull_request]

permissions:
  contents: read

jobs:
  lint:
    uses: djbclark/djbclark-ade/.github/workflows/ade-lint.yml@master
    with:
      ade-ref: master
```

The reusable workflow checks out the caller's event revision and the ADE source into separate directories.
Both checkouts disable persisted credentials. The job uses a GitHub-hosted Ubuntu runner and needs no
additional secrets.

**To pin the lint code, pin both refs.** The optional `ade-ref` defaults to `master`. A caller that pins the
workflow with `uses: ...@<sha>` and leaves out `ade-ref` still runs the companion action and `bin/ade-lint` from
`master`. To use a fixed version of the lint code, put the same full commit SHA in `uses:` and `ade-ref: <sha>`.
Use an ADE branch or tag containing the companion action, or a SHA you verified belongs to one. Keep `ade-ref`
literal in the caller workflow and leave event data out of it.

GitHub's [self-repository syntax](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax)
can load the companion action from the exact commit that defines the reusable workflow via
`uses: $/.github/actions/ade-lint`. Once [actionlint supports this syntax](https://github.com/rhysd/actionlint/issues/780),
the workflow can use it to keep those revisions together.

The workflow detects languages from the caller's tracked files. It uses ShellCheck from the runner or
installs it with apt, and uses uv in the ADE checkout to supply ruff for Python, `actionlint-py` and
`zizmor` for workflows, and `pyyaml` for config syntax
(`--no-project --no-config`), and installs oxlint for JavaScript and TypeScript through npm with
`--ignore-scripts` in a runner temporary directory. Tool versions float. For Swift it tries to find
`swiftc` and install SwiftLint from Homebrew. With a working `swiftc` alone, the gate runs the syntax
check and warns that the SwiftLint rules did not run. Without a working `swiftc`, the workflow warns and
passes `--skip swift`.

The gate runs against the caller checkout with `bin/ade-lint --repo`. Exit 1, 2, or 3 fails the job.
To enforce the zizmor threshold in CI, pass `strict-workflows: true` to the reusable workflow or composite action.
The composite action accepts the literal values `true` and `false`; the default is `false`.
The caller checkout must satisfy the [trusted-clone assumptions](#running-it-on-a-repo-you-do-not-trust).
Use an ordinary `pull_request` event for fork PRs and leave caller code and artifacts unexecuted before
the lint step.

## What is checked

**Paseo** (`ade-lint --lang paseo`) is opt-in. It checks tracked Python argv expressions and direct shell commands
that statically identify a Paseo send. Pass an explicit `--behavior queue` for routine messages. The check does
not execute scripts, expand shell variables or decide whether a local control message is authorized.

**Files:** `git ls-files` in the target. Untracked files, deleted files, symlinks and submodules are not checked. The
whole run is refused (exit 2) when a tracked file is reached through a symlinked directory (it could be any file on the
machine), or when the index lists a path git never checks out (absolute, or with a `..` or `.git` part). When a
requested language selects a tracked file whose path is not valid UTF-8, that check is refused with exit 2 in every mode
(including `--list` and `--list --null`), while unrelated non-UTF-8 tracked files that no requested language selects do
not block the run (2026-12-18). Under `--list`, every requested language's selected paths are validated before anything
is written to stdout, so a refusal (a non-UTF-8 path, or a newline or control character without `--null`; pass `--null`
for NUL-delimited output) exits 2 with no partial stdout (2026-12-18).

**Python** (`lib/ade_lint/lang_python.py`): `*.py` and extensionless files whose first line is a python shebang, through
`ruff check` (`ruff` from PATH, else `uvx ruff`).

- A file with a ruff config of the repo's own (`.ruff.toml`, `ruff.toml`, or a `pyproject.toml` with a `[tool.ruff]`
  table, in its directory or any directory above it up to the repo root) is checked with ruff's own discovery and
  `--force-exclude`. The repo's rules and excludes apply, whatever they are.
- Every other file is checked with [config/lint/ruff-default.toml](../config/lint/ruff-default.toml): the rules of this
  repo's `ruff.toml` (`E9`, `F`, `B`, `PLE`, `PLW1510`, `BLE001`; `F811` and `PLW1510` off under `tests/`). The lowest
  Python 3 minor that the whole nearest `requires-python` allows (`>=3.9,!=3.9.*` gives py310) is passed as
  `--target-version`. A config above the repo or in your home
  directory does not apply.
- Excludes (the repo's, or ruff's defaults such as `venv`) can skip files under a repo config. A second, silent run
  (`--verbose --exit-zero`) asks ruff how many it read: the summary says `X of N file(s) checked` and a warning gives
  the number skipped. The exit status does not change. If ruff does not say, or the count run cannot start, the summary says the number is not known.

This repo's own `ruff.toml` is found by that discovery. A test (`tests/test_ade_lint.py`) fails if a second ruff config
is tracked here, because it would narrow the CI gate for its subtree.

**Swift** (`lib/ade_lint/lang_swift.py`, slice D4): `*.swift`, **where a Swift toolchain exists** (the macOS machines,
and a runner that has one). It is a local gate first: a Linux CI job without `swiftc` leaves Swift out (see "Using it from another repo") and never fails for the lack of it. Two tools, both from PATH, both optional on their own:

- `swiftc -parse FILE`, one file at a time (several files in one run would make a top-level statement in a second file
  an error). It is a syntax check only: no SDK, module, type or warning-as-error pass, because those need a project to
  build, and a file read alone has no project. Exit 1 is a finding, any other non-zero status could not check (2).
- `swiftlint lint --no-cache --quiet --strict --reporter json --config config/lint/swiftlint-default.yml`: **correctness
  rules only**, chosen with `only_rules`: `class_delegate_protocol`, `discarded_notification_center_observer`,
  `duplicate_conditions`, `duplicate_enum_cases`, `duplicated_key_in_dictionary_literal`, `identical_operands`,
  `invalid_swiftlint_command`, `invisible_character`, `notification_center_detachment`,
  `ns_number_init_as_function_reference`, `nsobject_prefer_isequal`, `override_in_extension`,
  `self_in_property_initialization`, `unhandled_throwing_task`, `unused_setter_value`, `valid_ibinspectable`. Each finds
  code that is wrong (a crash, a dead branch, a leak, a callback that never fires), not code that is untidy, and none
  needs SourceKit or a build. No style, naming, length, ordering or "prefer X" rule (SwiftLint's own default set is mostly
  those); `force_cast`, `force_try`, `force_unwrapping`, `unused_import` and the analyzer rules are left out on purpose.
  SwiftLint does not parse for syntax errors (it exits 0 on a file that does not parse), which is why `swiftc -parse`
  runs too. A rule name SwiftLint does not know makes the run exit 2 (SwiftLint itself only warns), so a rule it drops in
  a later release stops the gate instead of quietly shrinking it.

Which tools are present decides what runs: both give both checks; one gives its check and a warning that the other did
not run (the summary line is then not a full "clean"); neither exits 3. A tool that is found but cannot answer
`--version` (the Xcode shim without developer tools) counts as not present. The findings are printed one per line as
`path:line:col: severity: reason (rule)`, relative to the repo, with control characters replaced. `swiftc`'s own
diagnostics (which quote source lines) are captured and printed the same way, never raw. SwiftLint's "Could not read
contents of" (it exits 0 for a file it could not read) is exit 2.

`swiftc` ships with the toolchain. SwiftLint is `brew install swiftlint` (macOS and Linux bottles, unpinned).

**Workflows** (`lib/ade_lint/lang_actionlint.py`): tracked `.github/workflows/<name>.yml` and `.yaml`, directly in that
directory (GitHub reads no other), through `actionlint` (from PATH, else `uvx --from actionlint-py actionlint`).

- **Not selected: `.forgejo/workflows` and `.gitea/workflows`.** actionlint knows GitHub's contexts and runner labels
  only: a valid Forgejo workflow gets `undefined variable "forgejo"` and, for `runs-on: ubuntu`, `label "ubuntu" is
  unknown` (seen with actionlint 1.7.12). Nested directories under `.github/workflows` are not workflows to GitHub and
  are not selected either.
- **Config:** the repo's own `.github/actionlint.yaml` (else `.yml`) applies when it is a tracked regular file; there is no
  shipped default, because actionlint's built-in checks are correctness checks. An untracked config is not applied (as in
  CI). Through it the repo can add runner labels (`self-hosted-runner.labels`), declare `config-variables`, and
  suppress findings by regular expression per path glob (`paths.<glob>.ignore`; Go regular expressions, so no
  catastrophic backtracking): a clean run means "clean by that repo's rules". A config actionlint cannot read is exit 2.
- **Where it runs:** in a temporary copy that holds only the selected workflows and that config, with no `.git`. Local
  actions (`uses: ./dir`) and local reusable workflows (`uses: ./.github/workflows/x.yml`) are therefore **not
  resolved**: the `with:` inputs and `needs.*.outputs` of such calls are not validated. This is the price of the
  guarantee below, and a gap to close with a YAML-aware pre-check, not a feature.
- **shellcheck and pyflakes:** actionlint runs them on `run:` scripts when it can find them. Here that is when they are on
  PATH outside the target repo, named by absolute path (the summary line says which, or that `run:` scripts are not
  checked). shellcheck goes through a wrapper (written in the temporary directory) that adds `--severity=warning`, so only
  errors and warnings count and info diagnostics (SC2086 and the like) do not, and `--norc`. pyflakes has no config.
  Which of them ran decides what a clean run means: CI (`ubuntu`: shellcheck 0.9.0, no pyflakes) and your machine can
  differ.
- Summary and exit codes: 0 clean, 1 findings (`actionlint` exit 1), 2 any other `actionlint` exit (2 usage, 3 a fatal
  error such as an unreadable config or file), 3 neither `actionlint` nor `uvx` on PATH, or one that cannot answer
  `-version`.
- **zizmor:** audits those same workflows in the temporary copy, offline, using no config files or inline ignores.
  The audit reports findings with at least medium severity and medium confidence. To make those findings fail the
  gate, run `ade-lint --lang actionlint --strict-workflows --repo DIR`. `unpinned-uses` findings from the audit
  are always listed as advisory regardless of severity, confidence, or mode. Without zizmor on PATH, the default
  advisory audit is skipped with a message and strict mode exits 3. An audit that runs but fails exits 2.
  In advisory mode, if actionlint already reported findings (exit 1), an incomplete zizmor audit is reported
  and actionlint's findings status is retained.
  The repository baseline has two findings at the threshold, so strict mode is opt-in while they are triaged.

`bin/py-lint` stays as the alias for **this repo only**, with its config pinned and ruff's own flags and exit codes
(`bin/py-lint --fix`); see [post-edit-check.md](post-edit-check.md).

**Shell** (`lib/ade_lint/lang_shell.py`) checks tracked `*.sh`, `*.bash`, and extensionless files with a first-line
`sh`, `bash`, or `dash` shebang, including common `env` forms. ShellCheck comes from PATH and runs with
`-S warning` for warnings and errors. Ubuntu's hosted `ubuntu-latest` runner already provides it.
A second pass uses `-S info` with the same source and config restrictions. It displays only info-level diagnostics
and prints an advisory count. The existing warning/error gate determines whether ShellCheck findings fail the gate.

The nearest regular `.shellcheckrc` at or below the repo root applies to each script. The gate translates
`disable` (individual numeric check IDs), `enable`, `shell`, and `source-path` (one directory per directive,
including `SCRIPTDIR`) into ShellCheck flags. It accepts `external-sources=false`. Unknown or malformed directives,
`external-sources=true`, blanket disables, ranges, suppression of parsing diagnostics, and non-regular configs fail the check. Without a repo config,
ShellCheck's built-in rules apply at the same severity. No default config file is needed.

**JavaScript and TypeScript** (`lib/ade_lint/lang_js.py`): `*.js`, `*.mjs`, `*.cjs`, `*.jsx`, `*.ts`, `*.mts`, `*.cts`
and `*.tsx` through `oxlint` (from PATH only; no runner fallback, see above), and some of them through `node --check`.
oxlint is run as `oxlint -f json -c CONFIG --disable-nested-config --no-error-on-unmatched-pattern -- FILES` in the repo
root, never with `--fix`, and `ade-lint` prints its diagnostics itself (`file:line:col: severity rule: message`).

- A file whose **nearest** config is a `.oxlintrc.json` or `.oxlintrc.jsonc` (in its directory or the nearest one above
  it, up to the repo root; oxlint's nested configs do not merge, and nor does `ade-lint`) is checked with that file:
  the repo's rules, severities, plugins, `ignorePatterns` and `.eslintignore` apply, whatever they are. A `warn`
  diagnostic is shown but is no failure, as in oxlint itself (`options.denyWarnings` and `maxWarnings` still make it
  one).
- Every other file is checked with [config/lint/oxlint-default.json](../config/lint/oxlint-default.json): oxlint's
  `correctness` category as errors, with oxlint's default plugins (eslint, typescript, unicorn, oxc) and no ignore
  files (`--no-ignore`: every tracked file selected is read, `.gitignore`d or not). Style, `suspicious` and `pedantic`
  categories, the type-aware linter and `tsc` are not enabled. The default also gates three specific ESLint rules
  for likely logic errors: `no-constructor-return`, `no-self-compare` and `no-unreachable-loop`.
- Excludes (`ignorePatterns`, `.eslintignore`) can skip files under a repo config: oxlint's own count of files read
  (`number_of_files`) is compared with the files selected, and the summary says `X of N file(s) checked` and a warning
  gives the cause. This is exact; an exit status does not change.
- **`node --check`** (compiles, runs nothing) also reads every `.mjs` and `.cjs` file, and each `.js` file whose nearest
  `package.json` below the repo root names `"type": "module"` or `"commonjs"`. Choice: a `.js` file with no such
  `type` is left to oxlint, because node alone decides by the code (and by its own version, `--experimental-detect-
  module` is on only from Node 20.19/22.7) whether it is a module, and a `.js` file with JSX, Flow or bundler-only ES
  modules is no bug. `.ts` files are not given to node. The summary line names how many `.js` files were left out.
  A syntax error is a finding (exit 1); any other node exit status is exit 2.

This repo's own `.oxlintrc.json` sets the same category and rules and ignores the two copies of the hook helper that `graft init` writes
(upstream's layout; the next `graft init` would undo an edit). A config of your own may be untracked (as for ruff); a
symlink and every `extends` target must be tracked.

Tool results: oxlint exit 0 and 1 are read with its JSON report (a report that cannot be read, or any other exit
status, is exit 2); a missing `oxlint`, or a missing `node` when a file needs `node --check`, is exit 3, and a tool
that does not answer `--version` too. A failed oxlint run does not stop `node --check`.

**Config** (`lib/ade_lint/lang_config.py`, slice D7): tracked `*.json`, `*.jsonc`, `*.toml`, `*.yml` and `*.yaml` files
(including `.github/workflows/*.yml`, syntax-only here alongside `actionlint`), parsed in-process without running code
or reading repo linter configs.

- **Explicit lockfile exclusions:** `package-lock.json`, `npm-shrinkwrap.json` and `pnpm-lock.yaml` (exact basename,
  case-insensitive) are excluded because they are machine-generated lockfiles owned by package managers and routinely
  exceed safe size limits. No other `*lock*` file (such as `skills-lock.json`) or `tests/fixtures/` path is excluded by
  guess.
- **JSON vs JSONC:** `*.jsonc` and unambiguous JSON-with-comments names (`tsconfig.json`, `tsconfig.*.json`,
  `jsconfig.json`, `jsconfig.*.json`, `devcontainer.json`, `.oxlintrc.json`, and direct children `.vscode/*.json`) are
  parsed with an in-process, line- and column-preserving comment (`//`, `/* */`) and trailing-comma stripper over stdlib
  `json` (malformed commas such as `[,]`, `{,}`, `[1,,]` and `{"a":,}` are still rejected). Every other `*.json` file
  uses strict RFC 8259 JSON. Both modes reject duplicate object keys and Python's non-standard `NaN`/`Infinity`
  constants, and require valid UTF-8 (a UTF-8 BOM is accepted). Any other project-specific JSON-with-comments file should
  use `.jsonc` or standard JSON.
- **TOML:** parsed with stdlib `tomllib` (Python 3.11+). If a repo has `.toml` files and `tomllib` is absent (Python
  3.10 or older, such as Apple's `/usr/bin/python3` 3.9), JSON/YAML files still run and the check exits 3 (`NO_TOOL`)
  with a clear stderr notice.
- **YAML:** parsed in-process with PyYAML's `CSafeLoader` (else `SafeLoader`), supporting multi-document streams
  (`safe_load_all` semantics), checking duplicate explicit mapping keys on the composed AST before merge flattening
  (distinguishing `1` from `true` and allowing `<<: *base` merges, including anchored mappings inside sequences, while
  rejecting duplicate `<<:`), and rejecting undefined aliases and unsafe tags (`!!python/...`, including MkDocs
  `!!python/name:...` under the no-`!!python` policy). Local application tags (`!Ref`, `!Sub`, `!reference`, `!vault`,
  `!include`, `!secret`, ...) are tolerated as opaque plain data without importing, executing, or fetching anything.
  DECIDED 2026-12-02: if PyYAML is not installed and the repo has tracked YAML files, JSON/TOML still run and the check
  exits 3 (`NO_TOOL`) rather than falling back to `yamllint` or skipping silently. Probed with `yamllint 1.38.0` on
  2026-12-02: `yamllint -f parsable -d "rules: {}"` exited 0 on `# yamllint disable-file` followed by broken syntax,
  exited 0 on `!!python/object/apply:os.system`, and exited 0 on undefined aliases (`a: *nope`); silently skipping YAML
  would violate the fail-closed gate rule.
- **Output and exit codes:** findings print one per line as `path:line:col: message` (`0:0` when the stdlib hook has no
  position, e.g. a JSON duplicate key), with control characters cleaned. Exit 0 clean, 1 syntax/encoding/duplicate-key
  findings, 2 unreadable/non-regular file or safety limit exceeded (file size, nesting depth, cyclic anchor, alias
  expansion, event cap), 3 missing `tomllib` (Python < 3.11) or missing PyYAML for files the repo actually has.

## Running it on a repo you do not trust

`ade-lint` runs no program from the target repo: tools come only from absolute PATH entries outside it (the linter gets
that same trimmed PATH), child linters and `git` receive `/dev/null` on stdin (2026-12-18), git runs with
`core.fsmonitor` off (`git ls-files` would otherwise run the command the repo's
git config names), and ruff has no plugins. It writes nothing there: ruff runs with `--no-cache --no-fix --no-fix-only`,
whatever the config says. A file whose name starts with `@` or `-` is passed as `./name`: ruff up to 0.16 reads `@name` as a
file of arguments (even after `--`), which would lint, and quote, any file it lists, and any version reads `-` as
standard input.

The target repo can still influence the result and the output:

- Its ruff config decides what is checked: it can select no rules, ignore every file or exclude them all (ruff then
  warns and exits 0; `ade-lint` reports `0 of N file(s) checked`). `# noqa` comments suppress findings. A clean run
  means "clean by that repo's rules".
- A config can make the run fail (bad TOML, unknown rule, `required-version`) or slow (a wide `src` glob).
- `requires-python` changes the Python version the default rules assume.

- ShellCheck always runs with `--norc`, and the gate passes only the settings it validated. ShellCheck skips
  ambient rc files and EditorConfig, receives no `SHELLCHECK_OPTS`, and has closed input. Warning-pass output is
  captured and cleaned of control characters and `::`/`##[` workflow-command prefixes before printing (2026-12-18). Its
  source allowlist is the selected scripts in the same invocation. Untracked files, symlink aliases resolving outside that
  allowlist, and paths outside the checkout cannot become source inputs. A repo can choose dialect and checks
  through the permitted config and native inline directives. Scripts may redirect source lookup and suppress
  individual diagnostics with inline annotations. Blanket, range and parser-error suppressions are refused in scripts as
  well, because ShellCheck can return clean after giving up on a file when its parse errors are hidden.


### Workflows: what the target repo can influence

- It decides which findings count, through its `.github/actionlint.yaml` (labels, variables, `paths` ignore rules) and
  the workflows' own content: a finding is only as good as the workflow it is about. A config can also make the run fail
  (bad YAML, a regular expression that does not compile).
- It cannot run a program: `actionlint`, `shellcheck`, `pyflakes` and `uvx` come from PATH entries outside the repo, the
  tool runs in a temporary copy, and its PATH has no entry from the repo.
- It cannot make `actionlint` read a file of this machine into the output. Without a `.git`, actionlint resolves no
  `uses: ./...` path, so `uses: ./../../x` (which, with a project root, reads `x/action.yml` anywhere and quotes parse
  errors; seen with 1.7.12) reads nothing. A config that is a symlink (it could name any file, and actionlint quotes a
  config it cannot parse) stops the run, and the copy never follows a link. A temporary directory inside a git
  repository (`TMPDIR`) stops the run, because actionlint would take that repo as the project root.
  The shellcheck wrapper drops `-x` (actionlint always passes it) and clears `SHELLCHECK_OPTS`, so shellcheck follows
  no `source`: without that, `source /dev/zero` grew shellcheck past 2 GB in 3 s, `source /dev/tty` read the
  operator's terminal, and any `source`/`# shellcheck source=` path was a yes/no probe of host files (actionlint 1.7.12,
  shellcheck 0.11.0). It now says "SC1091 Not following", which actionlint ignores.
- It cannot make a selected file look checked when it was not: every selected file is copied or the run stops
  (exit 2), and actionlint has no exclude list of its own. A tracked symlink is not a workflow (the dispatcher leaves
  symlinks out, here as for python). An untracked or ignored workflow is not checked, because git does not list it.
- A workflow can still make the tool slow (a huge file, many steps); the limit is `core.TOOL_TIMEOUT` (15 minutes).
  Every tool runs in its own session (no controlling terminal), and on a timeout, an error, Ctrl-C, SIGTERM or SIGHUP
  (ade-lint turns the last two into an exit with status 128 + the signal) the whole process group is killed, so helpers
  (`uvx` -> actionlint -> shellcheck/pyflakes) do not outlive the run. SIGKILL of ade-lint itself cannot be caught:
  the tool and its helpers then run on until they end.
- A tracked file name with a control character (a newline, ESC, DEL, C1) stops the run (exit 2, name shown with
  `repr`): in actionlint's output a name such as `b\n::error ...` would start a line that GitHub treats as a workflow
  command. The python module has the same weakness for ruff's output (follow-up).
- `actionlint-py`, which `uv --with` and the `uvx` fallback fetch, is a repackaging with an sdist only (1.7.12.25,
  checked 2026-12-02): its build code runs at install time and downloads rhysd's release binary, checked against a
  checksum file shipped in the same sdist. The trust root is that package's maintainers, wider than ruff's wheels. Prefer
  a release binary of `rhysd/actionlint` on PATH where that matters.
- On a shared, world-writable temporary directory another local user could plant `.git` and `.github/workflows` there
  between the check and the run (macOS per-user `TMPDIR` and CI runners are not exposed).
- `shellcheck` missing: the run still exits 0 and only the summary line says `run:` scripts were not checked.
- **Known limit:** local actions and local reusable workflows are not resolved (see "Where it runs"); queued as a
  follow-up.

Not covered, because it happens before `ade-lint` starts or is yours: the `python3` your PATH gives the shebang, `RUFF_*`
and other environment variables, and your own git and uv configuration. Give it a checkout you cloned: in a directory
whose `.git` someone else made (an unpacked archive), the git config there can move the repo root (`core.worktree`),
and a hardlink to a file elsewhere is an ordinary file. Nothing guards against files changing during the run.

### Swift: what a target repo can influence

`swiftc` and `swiftlint` come from absolute PATH entries outside the repo and get the same trimmed PATH. Neither is given
a config of the repo's, and neither can run code the repo supplies: `swiftc -parse` stops after parsing, so no macro,
plugin, build script or `Package.swift` manifest is evaluated (a `Package.swift` is parsed as a source file, never run);
SwiftLint reads YAML, and its `custom_rules` are regular expressions (a Swift custom rule needs a SwiftLint built with
Bazel, never an official build; its README), and no repo config is read in the first place. Seen with swiftc 6.4 and SwiftLint 0.65.1:

- **The repo's `.swiftlint.yml`, and a nested one in a subdirectory, do not apply.** `--config FILE` makes that file the
  whole configuration (SwiftLint's README: "treated as an override ... you can't use nested configurations"), and a probe
  confirmed that a nested config disabling a rule and a root config naming `parent_config`/`child_config` (a local path, or a URL
  that SwiftLint fetches) changed nothing. DECIDED 2026-12-02: ignoring it is the one deviation from "the repo's own
  config wins", because SwiftLint's default rules are style rules and a repo config is by nature a style config, so
  applying it would make the gate not correctness-only; it can narrow the check with `excluded`/`only_rules`, make it
  fetch a remote file, and SwiftLint quotes a config it cannot parse. Parsing the YAML here to vet it would need a YAML
  library that this stdlib-only tool does not have. The cost: a repo's custom regex rules and excludes are not honoured.
- **Comments in the Swift files can suppress findings:** `// swiftlint:disable ...` (and `:next`, `:this`, `:previous`)
  switch a rule off for the lines they name. A clean run means "clean unless the file says otherwise".
- A file can make the run fail or take long (a parser or lint crash, a very large file): exit 2.
- `swiftc` reports an error with the source line quoted from the file it reads, which is the repo's own file; no other
  file is read. That output is captured and has control characters (ESC, BEL, ...) replaced before it is shown. A file named `-x.swift` or `@x.swift` is passed as `./-x.swift`, since `swiftc` and `swiftlint` take `@file`
  as a response file and `-` as an option.
- Output text that comes from a repo (a file name, a rule's message that names a key) has control characters replaced
  before it is printed.

Not covered, because it is yours: `swiftc`'s own environment (`SDKROOT`, `DEVELOPER_DIR`, `SWIFT_*`), SwiftLint's
`SWIFTLINT_*` variables, and your user-level toolchain settings. SwiftLint is run without `--fix`, without `--format`
and without the `--use-script-input-files` options.

### Refused ruff configs

Ruff quotes the line of a config it cannot parse, and a config can `extend` any path, so a config in the target could
print a file of the machine running the check (the CI token in `.git/config`, `/proc/self/environ`) into its log.
Before ruff runs, `ade-lint` reads every `.ruff.toml`, `ruff.toml` and `pyproject.toml` (with or without a
`[tool.ruff]` table, tracked or not) in the directory of each selected file and in every directory above it up to the
repo root, follows its `extend` chain, and refuses the whole run (exit 2) when any of these holds:

- the config is a symlink that does not resolve to a git-tracked regular file of the repo;
- an `extend` contains `~` or `$`, even if it would stay in the repo (ruff expands `~`, `$VAR`, `${VAR}` and
  `${VAR:-default}`);
- an `extend` does not name a git-tracked regular file of the repo, both with `..` collapsed as text (what ruff opens)
  and as the system resolves it. Untracked files and everything under `.git/` fail this;
- an `extend` is not a string, or `tool` or `tool.ruff` in a `pyproject.toml` is not a table (ruff also reads an array
  there, which would hide an `extend`);
- the chain is a cycle or longer than 16 files;
- one of these files does not parse with Python's `tomllib`. This is stricter than ruff, which accepts some TOML 1.1
  syntax (a multi-line inline table) that Python 3.14 does not.

The message names the config and the rule, and quotes nothing read from a file. In practice: extend a tracked file by
a plain path; copy a shared config from outside the repo into it. Your own untracked config in a checkout is allowed,
under the same `extend` rules.

### Configs outside the repo, and other settings

Configs the target cannot write are not vetted. Seen with ruff 0.17.6:

- Files under the shipped default (`--config`): ruff reads no other config, from the repo, above it or your home
  directory. (`ade-lint` itself reads `requires-python` from the repo's `pyproject.toml` files, vetted as above.)
- Files under a repo config: when the repo root has no config of its own (only a subdirectory does), ruff also loads
  the nearest config above the root, else your user config (`$XDG_CONFIG_HOME/ruff/` or `~/.config/ruff/`), and quotes
  it if it cannot parse it. In CI those are the runner's own.
- `cache-dir`, `src` and `namespace-packages` can name paths outside the repo and expand variables. No probe made one
  print a variable's value or another file's content, and `--no-cache` leaves `cache-dir` unused. The same held for a
  symlinked ignore file, and for the `pyproject.toml` beside an extended config (ruff reads its `requires-python`).
  Re-check these when ruff changes how it reads config.

### oxlint: code the repo's config could run

oxlint runs code of the target repo in three ways, probed with oxlint 1.96.0 and Node 26: it loads an
`oxlint.config.ts` by itself (even one in a subdirectory, for files there); a config's `jsPlugins` load a script; and
`--type-aware` (or `options.typeAware`) starts a type-aware linter found through the repo's packages. `ade-lint`
prevents all three:

- oxlint always gets one explicit `-c FILE` (the vetted repo config, or the shipped default) and
  `--disable-nested-config`: with `-c` it loads no other config, so a config of code that is not the nearest one is
  never read, and the shipped default never sees the repo's configs or `.eslintignore`.
- Before oxlint runs, the nearest config of each file is read, with its `extends` tree. The whole run is refused (exit
  2, nothing from the repo runs, not even `--version`) when: the nearest directory with anything named `.oxlintrc*` or
  `oxlint.config.*` holds one that is not `.oxlintrc.json`/`.oxlintrc.jsonc` (a config of code), or holds two; a
  config is not a git-tracked regular file of the repo (a symlink must lead to one); it does not parse as JSON with
  comments and trailing commas (a key given twice is refused: two readers may keep a different one); it is not an
  object, or has a key other than `$schema categories env extends globals ignorePatterns options overrides plugins
  rules settings`, or an `overrides` item with a key other than `env excludeFiles files globals plugins rules`, or an
  `options` key other than `denyWarnings maxWarnings reportUnusedDisableDirectives respectEslintDisableDirectives
  typeAware typeCheck`: this refuses `jsPlugins` (it is named in the message) and any key a later oxlint adds, until
  someone reads what it does; `options.typeAware` or `typeCheck` is on; an `extends` is not a string path with a
  `.json` or `.jsonc` ending and no `~` or `$`, does not name a git-tracked regular file of the repo both as written
  and with `..` collapsed, or leads to a cycle or a tree of more than 64 files. No message quotes anything read from a
  file. A file `oxlint.config.ts` is also a TypeScript file of its own directory, so it is always refused.
- `node --check` reads `package.json` only to find `"type"` (a symlinked one decides nothing) and, like oxlint, gets
  the PATH without any entry inside the repo.

What the target repo can still do: choose its rules, severities and `ignorePatterns`/`.eslintignore`/`settings` (a clean
run means "clean by that repo's rules"); make the run fail or slow (a rule oxlint does not know, a huge file); and
suppress findings with `// oxlint-disable` and `eslint-disable` comments. `--no-ignore` applies only under the shipped
default. oxlint's and node's output is printed by `ade-lint` with control characters turned into `?` (node's cut to 2,000 characters per file); oxlint's own failure text
(a config it cannot load) is printed after the same change, cut to its last 2,000 characters. Seen, not guarded:
oxlint reads a `tsconfig.json` near each file for the `import` plugin's resolution (a bad one, even one that
`extends` a file outside the repo, printed nothing in a probe); environment variables of oxlint and node (`NODE_OPTIONS`) and your own npm configuration are yours.

### Config: what a target repo can influence

`lang_config.py` is parse-only and in-process: it runs no program, loads no config file from the target repo, fetches
nothing from the network, and never constructs arbitrary Python objects (`yaml.CSafeLoader` / `yaml.SafeLoader` only;
`!!python/...` raises `ConstructorError`). Each file is opened with `O_NOFOLLOW | O_NONBLOCK` and checked with
`stat.S_ISREG` before reading, so a raced symlink or FIFO is refused (exit 2) without following or blocking.

Hard safety caps (all exit 2, never stopping the remaining files):

- **File size and integer digits:** `MAX_FILE_BYTES = 5 MiB` (checked both via `fstat` and bounded `read(limit + 1)`),
  and integer literals are explicitly capped at `MAX_INT_DIGITS = 4,300` digits before `int()` conversion in JSON/JSONC
  (`parse_int`) and for all YAML `!!int` scalars (`construct_bounded_int`, on the unstripped value after removing `_`
  and at most one leading sign/base prefix), in addition to catching Python 3.11+'s `int_max_str_digits` `ValueError`
  across all formats — preventing quadratic integer conversion even on Apple's Python 3.9. Pure-Python PyYAML
  `SafeLoader` also caps `%YAML` directive version numbers at `MAX_YAML_DIRECTIVE_DIGITS = 9` digits, matching libyaml's
  `CSafeLoader` (2026-12-18).
- **Nesting depth:** `MAX_NESTING = 128`, enforced by linear pre-scanners before `json.loads` and `tomllib.loads`
  (plus an iterative post-parse depth walk for TOML dotted keys like `a.b.c... = 1`) and by a streaming `yaml.parse`
  pre-pass before `yaml.load_all`.
- **YAML alias bombs, cycles, and base-60 scalars:** the streaming `yaml.parse` pre-pass tracks each anchor's expanded
  node weight and subtree depth before construction, refusing cyclic anchors (`&a [*a]`), alias-amplified nesting past
  `MAX_NESTING`, alias expansion past `MAX_YAML_ALIAS_NODES = 100,000` nodes, and streams past
  `MAX_YAML_EVENTS = 500,000` events. Custom `tag:yaml.org,2002:int` and `tag:yaml.org,2002:float` constructors also
  refuse YAML 1.1 base-60 (`1:00:...`) scalars with more than `MAX_YAML_SEXAGESIMAL_COLONS = 8` colons (avoiding
  quadratic bigint CPU and float `OverflowError`), and a per-file exception guard guarantees one bad file reports
  exit 2 without stopping the remaining files while still letting `MemoryError`, `KeyboardInterrupt`, `SystemExit`,
  and `core.Terminated` propagate.
- **Terminal safety:** file paths and parser messages have all C0/DEL/C1 control characters, Unicode line separators
  and bidi controls (`\x00-\x1f`, `\x7f-\x9f`, `\u200e`, `\u200f`, `\u2028-\u202e`, `\u2066-\u2069`) replaced with `?`
  (newlines/tabs in messages collapsed to a single space), legacy `##[` sequences broken to `#?[` in both paths and
  messages, paths whose trimmed start begins with `:` prefixed with `./`, and messages capped at 500 characters, so
  neither a filename (including `::warning ...` or `##[warning]`) nor an echoed key can emit escape sequences or
  inject a GitHub workflow command.

## Add a language

Add **one file**, `lib/ade_lint/lang_<name>.py` (letters, digits, `_`). The dispatcher finds it by name; no list is edited.

```python
from ade_lint import core

def select(root, tracked):
    """The files of this language among the repo's tracked files (paths relative to root)."""

def check(root, files):
    """Lint them. Return core.CLEAN, core.FINDINGS, core.FAILED or core.NO_TOOL, or core.Checked(code, n) when the
    linter may skip some of `files` (n: how many it read, None if unknown)."""
```

`check` is called only when `select` returned something. Rules for a module:

- Get programs from `core.find_tool(name, root)`, run them with `core.run_tool(argv, root)` (`core.read_tool` to keep
  the output), pass file names through `core.batches` (it cuts long lists and defuses `@name`), and put `--` before
  them where the tool takes it. Read scripts' first lines with `core.shebang_line`. A tool that cannot answer
  `--version` is `core.NO_TOOL`.
- Raise `core.LintError` when something cannot be read or run. A tool exit status that is neither "clean" nor "findings"
  is `core.FAILED`.
- Never run anything from the target repo and never write to it. Check whether the linter's config can load code
  (plugins, config files written in a programming language) or turn on fixing, and switch that off. Check whether it
  can make the linter read another file and quote it (an include, a symlinked config), and refuse that before it runs.
- The repo's own config wins; ship a correctness-only default under `config/lint/`, under a file name the tool does not
  pick up by itself.
- Add the tests as `tests/test_ade_lint_<name>.py` (a file of your own, so parallel changes do not collide), a paragraph
  under "What is checked" and "Running it on a repo you do not trust", and make sure the CI step in `test.yml` has the tool.
- This repo's baseline is zero findings: fix them in the same PR.
