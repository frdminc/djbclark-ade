"""JavaScript and TypeScript: `oxlint` (correctness rules) and `node --check`. Module of `bin/ade-lint`.

`*.js *.mjs *.cjs *.jsx *.ts *.mts *.cts *.tsx` go through oxlint. A file whose nearest oxlint config in the repo is
`.oxlintrc.json` or `.oxlintrc.jsonc` is checked under that config (`oxlint -c FILE`, the repo's rules and ignores
apply, whatever they are); every other file is checked under `config/lint/oxlint-default.json` (oxlint's correctness
category as errors, with no ignore files). `.mjs`, `.cjs` and the `.js` files whose nearest `package.json` says
`"type"` also go through `node --check`, which compiles a file and runs nothing.

oxlint can run the target repo's code: it loads `oxlint.config.ts` by itself and a config can name `jsPlugins` or ask
for the type-aware linter. Nothing here lets it: oxlint is always given one explicit config (`-c`, which turns off its
own lookup), a repo config is read and vetted first (`read_config`), and one that is not plain JSON, names code, or
leads outside the repo's tracked files stops the check.
"""
from __future__ import annotations

import json
import os
import re
import sys
from collections.abc import Collection, Sequence
from pathlib import Path

from ade_lint import core

DEFAULT_CONFIG = Path(os.path.realpath(__file__)).parents[2] / "config" / "lint" / "oxlint-default.json"
SUFFIXES = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx")
NODE_SUFFIXES = (".js", ".mjs", ".cjs")
JSON_CONFIGS = (".oxlintrc.json", ".oxlintrc.jsonc")
# Every file name oxlint might read as a config, now or in a later version (`oxlint.config.ts` is read, and run, by
# itself): when the nearest directory with one holds anything but a single JSON config, the run is refused.
CONFIG_FAMILY = re.compile(r"^(\.oxlintrc|oxlint\.config)(\..*)?$")
CONFIG_FILE_LIMIT = 64  # files in one `extends` tree
EXTEND_SUFFIXES = (".json", ".jsonc")
# What a config may hold. `jsPlugins` (code) is left out on purpose; so is any key a later oxlint adds, until it is
# looked at. oxlint itself rejects keys outside its own list.
TOP_KEYS = frozenset({"$schema", "categories", "env", "extends", "globals", "ignorePatterns", "options", "overrides",
                      "plugins", "rules", "settings"})
OVERRIDE_KEYS = frozenset({"env", "excludeFiles", "files", "globals", "plugins", "rules"})
OPTION_KEYS = frozenset({"denyWarnings", "maxWarnings", "reportUnusedDisableDirectives",
                         "respectEslintDisableDirectives", "typeAware", "typeCheck"})
CONTROL_LINE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
WORKFLOW_CMD_PREFIX = re.compile(r"^(\s*)::")
OUTPUT_TAIL = 2000


def select(root: Path, tracked: Sequence[str]) -> list[str]:
    """The tracked JavaScript and TypeScript files."""
    return [rel for rel in tracked if rel.endswith(SUFFIXES)]


def _clean_inline(text: str) -> str:
    """Replace control characters (including CR, LF, and tab) and neutralize legacy `##[` workflow commands."""
    return CONTROL_LINE.sub("?", text).replace("##[", "#?[")


def _clean_line(text: str) -> str:
    """Text from the repo or a tool for one output line: control chars, `##[`, and leading `::` commands."""
    return WORKFLOW_CMD_PREFIX.sub(r"\1:?:", _clean_inline(text))


def _clean_multiline(text: str) -> str:
    """Multi-line tool output cleaned line by line (`_clean_line`), preserving only `\\n` line breaks."""
    return "\n".join(_clean_line(line) for line in text.split("\n"))


_clean = _clean_line


def _strip_jsonc(text: str) -> str:
    """`text` as plain JSON: `//` and `/* */` comments and trailing commas removed, strings left alone."""
    out: list[str] = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            out.append(text[i:j + 1])
            i = j + 1
        elif text.startswith("//", i):
            end = text.find("\n", i)
            i = n if end < 0 else end
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            if end < 0:
                raise ValueError("unterminated comment")
            out.append(" ")
            i = end + 2
        else:
            out.append(c)
            i += 1
    plain = "".join(out)
    result: list[str] = []
    i, n = 0, len(plain)
    while i < n:
        c = plain[i]
        if c == '"':
            j = i + 1
            while j < n and plain[j] != '"':
                j += 2 if plain[j] == "\\" else 1
            result.append(plain[i:j + 1])
            i = j + 1
            continue
        if c == ",":
            k = i + 1
            while k < n and plain[k] in " \t\r\n":
                k += 1
            if k < n and plain[k] in "}]":
                i += 1
                continue
        result.append(c)
        i += 1
    return "".join(result)


def _no_duplicates(pairs: list[tuple[str, object]]) -> dict:
    """A JSON object, refusing a key given twice (two readers may keep a different one)."""
    seen: dict[str, object] = {}
    for key, value in pairs:
        if key in seen:
            raise ValueError("duplicate key")
        seen[key] = value
    return seen


def _tracked(root: Path, tracked: Collection[str], path: str) -> bool:
    """True when `path`, with symlinks followed, is a git-tracked regular file of the repo at `root` (a real path)."""
    try:
        real = os.path.realpath(path, strict=True)
    except (OSError, ValueError):
        return False
    return os.path.relpath(real, root) in tracked


def _parse(path: str, shown: str) -> dict:
    """One config file as a JSON object. The parser's message is dropped: it can quote the file."""
    try:
        with open(path, "rb") as fh:
            text = fh.read().decode("utf-8-sig")
    except (OSError, UnicodeDecodeError) as e:
        raise core.LintError(f"cannot read {shown}: {getattr(e, 'strerror', None) or 'not UTF-8'}") from None
    try:
        data = json.loads(_strip_jsonc(text), object_pairs_hook=_no_duplicates)
    except (ValueError, RecursionError):
        raise core.LintError(f"cannot parse {shown} as JSON (comments and trailing commas are allowed, a repeated "
                             "key is not); oxlint was not run (the parser's message is withheld, it quotes the "
                             "file)") from None
    if not isinstance(data, dict):
        raise core.LintError(f"{shown} is not a JSON object; oxlint was not run")
    return data


def _vet(data: dict, refused) -> list[str]:
    """Raise `refused(why)` unless `data` (one config file) holds only keys known to be safe, and return its `extends`."""
    if "jsPlugins" in data or any(isinstance(o, dict) and "jsPlugins" in o for o in _list(data.get("overrides"))):
        raise refused("it names `jsPlugins`, which load code")
    if not set(data) <= TOP_KEYS:
        raise refused("it has a key that is not known to be safe (docs/lint-gate.md)")
    overrides = data.get("overrides", [])
    if not isinstance(overrides, list) or not all(isinstance(o, dict) and set(o) <= OVERRIDE_KEYS for o in overrides):
        raise refused("`overrides` is not a list of objects with known keys")
    options = data.get("options", {})
    if not isinstance(options, dict) or not set(options) <= OPTION_KEYS:
        raise refused("`options` is not an object with known keys")
    if any(options.get(k) not in (None, False) for k in ("typeAware", "typeCheck")):
        raise refused("it turns on type-aware linting, which starts a program found through the repo's packages")
    extends = data.get("extends", [])
    if not isinstance(extends, list) or not all(isinstance(e, str) for e in extends):
        raise refused("`extends` is not a list of strings")
    return extends


def _list(value: object) -> list:
    return value if isinstance(value, list) else []


def read_config(root: Path, tracked: Collection[str], path: Path) -> None:
    """Vet the oxlint config at `path` and every file its `extends` lead to, or raise LintError so oxlint never runs.

    Allowed: JSON or JSONC files that are, or resolve to, git-tracked regular files of the repo; known keys only (no
    `jsPlugins`, no `options.typeAware` or `typeCheck`); `extends` entries that are plain paths to tracked `.json`
    or `.jsonc` files (oxlint expands nothing, but a `~`, a `$` or a package name is no path of the repo), at most
    CONFIG_FILE_LIMIT files, no cycle. No message quotes anything read from a file.
    """
    shown = path.relative_to(root).as_posix()

    def refused(why: str) -> core.LintError:
        return core.LintError(f"refused the oxlint config {shown}: {why}; oxlint was not run (docs/lint-gate.md)")

    seen: list[str] = []
    stack: list[tuple[str, tuple[str, ...]]] = [(str(path), ())]
    while stack:
        current, ancestors = stack.pop()
        if current in ancestors:
            raise refused("its `extends` tree has a cycle")
        if len(seen) >= CONFIG_FILE_LIMIT:
            raise refused(f"its `extends` tree has more than {CONFIG_FILE_LIMIT} files")
        # A config of your own, untracked, is allowed (as for ruff); a symlink and every `extends` target must be tracked.
        if (ancestors or os.path.realpath(current) != current) and not _tracked(root, tracked, current):
            raise refused("a config file of its `extends` tree is not a git-tracked regular file of this repo "
                          "(a symlink must lead to one)")
        seen.append(current)
        data = _parse(current, shown if current == str(path) else f"a file in the `extends` tree of {shown}")
        for extend in _vet(data, refused):
            if "~" in extend or "$" in extend or not extend.lower().endswith(EXTEND_SUFFIXES):
                raise refused("an `extends` is not a plain path to a `.json` or `.jsonc` file")
            joined = os.path.join(os.path.dirname(current), extend)
            target = os.path.normpath(joined)
            if not (_tracked(root, tracked, target) and _tracked(root, tracked, joined)):
                raise refused("an `extends` does not name a git-tracked file of this repo")
            stack.append((target, (*ancestors, current)))


def _config_names(root: Path, directory: Path) -> list[str]:
    try:
        with os.scandir(root / directory) as entries:
            return sorted(e.name for e in entries if CONFIG_FAMILY.match(e.name))
    except OSError as e:
        raise core.LintError(f"cannot list {(root / directory)}: {e.strerror}") from e


def plan(root: Path, files: Sequence[str], tracked: Collection[str]) -> dict[str | None, list[str]]:
    """Group `files` by the nearest oxlint config of the repo (root-relative path), None for the shipped default.

    The nearest directory above a file (its own first, the repo root last) that holds anything oxlint reads as a
    config decides; farther ones are never loaded, because oxlint is given that one file with `-c`. Raises LintError,
    before oxlint runs, when that directory holds more than one such file, or one that is not a JSON config, or
    when the config is refused by `read_config`."""
    groups: dict[str | None, list[str]] = {}
    cache: dict[Path, str | None] = {}
    vetted: set[str] = set()
    for rel in files:
        for directory in Path(rel).parents:
            if directory not in cache:
                names = _config_names(root, directory)
                if not names:
                    cache[directory] = ""
                    continue
                shown = (directory / names[0]).as_posix()
                if not set(names) <= set(JSON_CONFIGS):
                    raise core.LintError(
                        f"refused the oxlint config {(directory / names[0]).as_posix()} ({', '.join(names)}): oxlint "
                        "runs a config written in code (`oxlint.config.ts`) when it finds one; use a "
                        "`.oxlintrc.json`; oxlint was not run (docs/lint-gate.md)")
                if len(names) != 1:
                    raise core.LintError(
                        f"refused the oxlint configs in {directory.as_posix()}/ ({', '.join(names)}): two in one "
                        "directory are ambiguous; oxlint was not run (docs/lint-gate.md)")
                if shown not in vetted:
                    read_config(root, tracked, root / shown)
                    vetted.add(shown)
                cache[directory] = shown
            if cache[directory]:
                groups.setdefault(cache[directory], []).append(rel)
                break
        else:
            groups.setdefault(None, []).append(rel)
    return groups


def node_files(root: Path, files: Sequence[str]) -> tuple[list[str], list[str]]:
    """(files for `node --check`, `.js` files left to oxlint alone).

    `.mjs` is always a module and `.cjs` always a script. A `.js` file is one or the other by `"type"` in the nearest
    `package.json` below the repo root; without it, node (and which version) decides by looking at the code, and a
    `.js` file that holds JSX, Flow or bundler-only ES modules would be flagged for what is not a bug."""
    kinds: dict[Path, bool] = {}
    checked: list[str] = []
    left: list[str] = []
    for rel in files:
        if rel.endswith((".mjs", ".cjs")):
            checked.append(rel)
        elif rel.endswith(".js"):
            for directory in Path(rel).parents:
                if directory not in kinds:
                    package = root / directory / "package.json"
                    if not (package.is_file() and not package.is_symlink()):
                        continue  # no package.json here: look higher (kinds has no entry)
                    try:
                        declared = json.loads(package.read_bytes().decode("utf-8-sig")).get("type")
                    except (OSError, ValueError, AttributeError, RecursionError):
                        declared = None
                    kinds[directory] = declared in ("module", "commonjs")
                if directory in kinds:
                    (checked if kinds[directory] else left).append(rel)
                    break
            else:
                left.append(rel)
    return checked, left


def _tool_version(program: str, name: str, root: Path) -> str | None:
    """`program --version`, or None (after saying so) when it does not answer."""
    probe = core.read_tool([program, "--version"], root)
    if probe.returncode != 0:
        detail = _clean_multiline(probe.stderr.decode("utf-8", "replace").strip()[-OUTPUT_TAIL:])
        print(f"ade-lint: js: `{name} --version` failed (exit {probe.returncode}), so {name} is not available\n"
              f"{detail}", file=sys.stderr, flush=True)
        return None
    return probe.stdout.decode("utf-8", "replace").strip()


def _report(out: str) -> dict | None:
    try:
        report = json.loads(out)
    except ValueError:
        return None
    ok = (isinstance(report, dict) and isinstance(report.get("diagnostics"), list)
          and isinstance(report.get("number_of_files"), int))
    return report if ok else None


def _show(diagnostic: object) -> tuple[str, bool]:
    """One oxlint diagnostic as a line, and whether it is an error."""
    d = diagnostic if isinstance(diagnostic, dict) else {}
    labels = d.get("labels") if isinstance(d.get("labels"), list) else []
    span = labels[0].get("span", {}) if labels and isinstance(labels[0], dict) else {}
    filename = _clean_inline(str(d.get("filename", "?")))
    if filename.lstrip().startswith("::"):
        filename = f"./{filename}"
    where = f"{filename}:{_clean_line(str(span.get('line', 0)))}:{_clean_line(str(span.get('column', 0)))}"
    raw_severity = str(d.get("severity", "error"))
    severity = _clean_line(raw_severity)
    code = f" {_clean_line(str(d['code']))}" if d.get("code") else ""
    message = _clean_line(str(d.get("message", "")))
    line = f"{where}: {severity}{code}: {message}"
    if d.get("help"):
        line += f" (help: {_clean_line(str(d['help']))})"
    return _clean_line(line), raw_severity != "warning"


def _oxlint(root: Path, oxlint: str, groups: dict[str | None, list[str]]) -> core.Checked:
    result, seen, warnings = core.CLEAN, 0, 0
    for config, group in sorted(groups.items(), key=lambda item: item[0] or ""):
        # `-c` turns off oxlint's own config lookup (it would run an `oxlint.config.ts`), and so the nested one.
        argv = [oxlint, "-f", "json", "--no-error-on-unmatched-pattern", "--disable-nested-config",
                "-c", core.file_argument(config) if config else str(DEFAULT_CONFIG)]
        if config is None:
            argv.append("--no-ignore")  # the repo's ignore files belong to its own config
        for batch in core.batches(group):
            p = core.read_tool([*argv, "--", *batch], root)
            out = p.stdout.decode("utf-8", "replace")
            report = _report(out)
            if p.returncode not in (0, 1) or report is None:
                detail = _clean_multiline((p.stderr.decode("utf-8", "replace") + out).strip()[-OUTPUT_TAIL:])
                print(f"ade-lint: js: oxlint could not check (exit {p.returncode})\n{detail}", file=sys.stderr,
                      flush=True)
                return core.Checked(core.FAILED, None)
            seen += report["number_of_files"]
            errors = 0
            for diagnostic in report["diagnostics"]:
                line, is_error = _show(diagnostic)
                print(line, flush=True)
                errors += is_error
                warnings += not is_error
            if errors or p.returncode == 1:
                if not errors:
                    print("ade-lint: js: oxlint exited 1 with no error to show (a limit of the config, such as "
                          "`maxWarnings`)", file=sys.stderr, flush=True)
                result = max(result, core.FINDINGS)
    if warnings:
        print(f"ade-lint: js: oxlint: {warnings} warning(s) shown; the repo's config makes them no failure",
              file=sys.stderr, flush=True)
    return core.Checked(result, seen)


def _node_check(root: Path, node: str, files: Sequence[str]) -> int:
    result = core.CLEAN
    for rel in files:
        # Shown through `_clean_multiline`: node quotes the offending source line (escapes, workflow commands).
        p = core.read_tool([node, "--check", "--", core.file_argument(rel)], root)
        rc = p.returncode
        text = (p.stdout + p.stderr).decode("utf-8", "replace").strip()
        if text and rc != 0:
            print(_clean_multiline(text[:OUTPUT_TAIL]), file=sys.stderr, flush=True)
        if rc == 1:
            result = max(result, core.FINDINGS)
        elif rc != 0:
            print(f"ade-lint: js: node could not check {_clean_line(rel)} (exit {rc})", file=sys.stderr, flush=True)
            result = max(result, core.FAILED)
    return result


def check(root: Path, files: Sequence[str]) -> int | core.Checked:
    root = Path(os.path.realpath(root))
    tracked = frozenset(core.tracked_files(root))
    groups = plan(root, files, tracked)  # first: it refuses unsafe configs before any tool runs in the repo
    syntax, left = node_files(root, files)
    oxlint = core.find_tool("oxlint", root)
    node = core.find_tool("node", root) if syntax else None
    result = core.CLEAN
    if oxlint is None:
        print("ade-lint: js: `oxlint` is not on PATH (outside the target repo); install it (`npm install --global "
              "oxlint`); `npx`, `bunx` and `pnpm dlx` are not tried, they run a program from the repo's own "
              "node_modules", file=sys.stderr)
        result = core.NO_TOOL
    elif _tool_version(oxlint, "oxlint", root) is None:
        result = core.NO_TOOL
    if syntax and node is None:
        print("ade-lint: js: `node` is not on PATH (outside the target repo), so `node --check` cannot run",
              file=sys.stderr)
        result = core.NO_TOOL
    elif syntax and _tool_version(node, "node", root) is None:
        result = core.NO_TOOL
    if result == core.NO_TOOL:
        return core.NO_TOOL
    own = sum(len(g) for c, g in groups.items() if c)
    print(f"ade-lint: js: oxlint: {own} file(s) under {sum(1 for c in groups if c)} config(s) of the repo, "
          f"{len(files) - own} under the shipped default; node --check: {len(syntax)} file(s)"
          + (f", {len(left)} `.js` file(s) without a package.json \"type\" left to oxlint" if left else ""),
          file=sys.stderr, flush=True)
    checked = _oxlint(root, oxlint, groups)
    result = max(result, checked.code)
    if syntax:
        result = max(result, _node_check(root, node, syntax))
    seen = checked.files
    if seen is not None and seen < len(files) and checked.code != core.FAILED:
        print(f"ade-lint: js: warning: oxlint checked {seen} of {len(files)} file(s); the repo's own `ignorePatterns` "
              "or ignore files skip the rest", file=sys.stderr, flush=True)
    return core.Checked(result, seen)
