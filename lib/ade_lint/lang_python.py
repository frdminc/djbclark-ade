"""Python: `ruff check`, correctness rules only. Module of `bin/ade-lint`; `bin/py-lint` shares its discovery.

A file with a ruff config of its own in the repo (`.ruff.toml`, `ruff.toml`, or a `pyproject.toml` with a
`[tool.ruff]` table, in its directory or above, up to the repo root) is checked with ruff's native discovery, so the
repo's rules and excludes apply. Every other file is checked with `config/lint/ruff-default.toml`.

Ruff quotes a config it cannot parse, and a config can `extend` any path, so every config ruff could read under the
repo is vetted (`read_config`) before ruff runs; one that leads outside the repo's tracked files stops the check.
"""
from __future__ import annotations

import os
import re
import shutil
import sys
from collections.abc import Callable, Collection, Sequence
from pathlib import Path
from typing import TextIO

from ade_lint import core

DEFAULT_CONFIG = Path(os.path.realpath(__file__)).parents[2] / "config" / "lint" / "ruff-default.toml"
RUFF_CHOICES = (("ruff",), ("uvx", "ruff"))
OWN_CONFIG_NAMES = (".ruff.toml", "ruff.toml")
CONFIG_NAMES = (*OWN_CONFIG_NAMES, "pyproject.toml")
EXTEND_LIMIT = 16  # configs in one `extend` chain
SPECIFIER = re.compile(r"^\s*(~=|==|!=|<=|>=|<|>)\s*(\d+(?:\.\d+)*)(\.\*)?\s*$")  # one clause of a requires-python
LOWEST_MINOR, HIGHEST_MINOR = 7, 40  # the 3.x that --target-version may name: ruff does not know older ones
# ruff's verbose log; the only place it says how many files it linted (`--show-files` misses `lint.exclude`).
CHECKED_LINE = re.compile(r"^[^\n]*\[ruff::commands::check\]\[DEBUG\] Checked (\d+) files? in", re.MULTILINE)
NOTHING_TO_CHECK = "No Python files found under the given path(s)"
WORKFLOW_CMD_PREFIX = re.compile(r"^(\s*)::")


def _clean_line(text: str) -> str:
    """Neutralize control characters, legacy `##[`, and leading `::` GitHub workflow commands on one line."""
    return WORKFLOW_CMD_PREFIX.sub(r"\1:?:", core.diagnostic_line(text).replace("##[", "#?["))


def _clean_multiline(text: str) -> str:
    """Clean multi-line tool output line by line, keeping only `\\n` breaks."""
    return "\n".join(_clean_line(line) for line in text.splitlines())


def _emit_cleaned(data: bytes, stream: TextIO) -> None:
    """Print tool output cleaned line by line without adding a prefix."""
    for line in data.decode("utf-8", "replace").splitlines():
        print(_clean_line(line), file=stream, flush=True)


def select(root: Path, tracked: Sequence[str]) -> list[str]:
    """The tracked python files: `*.py`, plus extensionless python-shebang scripts."""
    return [rel for rel in tracked
            if rel.endswith(".py") or ("." not in Path(rel).name and b"python" in core.shebang_line(root / rel))]


def tracked_python_files(root: Path) -> list[str]:
    files = select(root, core.tracked_files(root))
    for rel in files:
        core.check_utf8_path(rel)
    return files


def ruff_command(find: Callable[[str], str | None] | None = None) -> list[str] | None:
    """argv prefix for ruff: ruff itself, else `uvx ruff`, else None. `find(name)` gives the program to run;
    by default the bare name when it is on PATH."""
    find = find or (lambda name: name if shutil.which(name) else None)
    for program, *rest in RUFF_CHOICES:
        found = find(program)
        if found:
            return [found, *rest]
    return None


def _parse(path: Path, shown: str) -> dict:
    """One TOML file. The parser's message is dropped, because it quotes the file."""
    try:
        import tomllib
    except ImportError as e:  # pragma: no cover - Python 3.10 or older
        raise core.LintError(f"reading {shown} needs Python 3.11 or newer") from e
    try:
        return tomllib.loads(path.read_bytes().decode("utf-8-sig"))
    except OSError as e:
        raise core.LintError(f"cannot read {shown}: {e.strerror}") from None
    except (ValueError, RecursionError):
        raise core.LintError(f"cannot parse {shown} as TOML; ruff was not run (the parser's message is withheld, "
                             "it quotes the file)") from None


def _table(data: object, key: str) -> dict:
    value = data.get(key) if isinstance(data, dict) else None
    return value if isinstance(value, dict) else {}


def _tracked(root: Path, tracked: Collection[str], path: str) -> bool:
    """True when `path`, with symlinks followed, is a git-tracked regular file of the repo at `root` (a real path)."""
    try:
        real = os.path.realpath(path, strict=True)
    except (OSError, ValueError):
        return False
    return os.path.relpath(real, root) in tracked


def read_config(root: Path, tracked: Collection[str], path: Path) -> dict:
    """The parsed `.ruff.toml`, `ruff.toml` or `pyproject.toml` at `path`, which ruff finds under `root`.

    Raises LintError, so that ruff never runs, unless all of this holds: a symlinked config resolves to a tracked file;
    every `extend` in its chain is a string without `~` or `$` (ruff expands both) that names a tracked file; the chain
    ends within EXTEND_LIMIT files; in a pyproject.toml, `tool` and `tool.ruff` are tables (ruff also reads an array
    there, field by field, which would hide an `extend`). No message quotes anything read from a file.
    """
    shown = path.relative_to(root).as_posix()

    def refused(why: str) -> core.LintError:
        return core.LintError(f"refused the ruff config {shown}: {why}; ruff was not run (docs/lint-gate.md)")

    current = str(path)
    if os.path.realpath(current) != current and not _tracked(root, tracked, current):
        raise refused("it is a symlink to something that is not a git-tracked file of this repo")
    first = data = _parse(path, shown)
    chain = [current]
    while True:
        settings = data
        if os.path.basename(current) == "pyproject.toml":
            tool = data.get("tool", {})
            settings = tool.get("ruff", {}) if isinstance(tool, dict) else None
            if not isinstance(settings, dict):
                raise refused("`tool` or `tool.ruff` in a pyproject.toml of its chain is not a table")
        extend = settings.get("extend")
        if extend is None:
            return first
        if not isinstance(extend, str) or "~" in extend or "$" in extend:
            raise refused("an `extend` in its chain is not a plain path (`~` and `$` are not allowed)")
        joined = os.path.join(os.path.dirname(current), extend)
        current = os.path.normpath(joined)  # ruff collapses `..` before it opens the file
        if not (_tracked(root, tracked, current) and _tracked(root, tracked, joined)):
            raise refused("an `extend` in its chain does not name a git-tracked file of this repo")
        if current in chain:
            raise refused("its `extend` chain is a cycle")
        if len(chain) >= EXTEND_LIMIT:
            raise refused(f"its `extend` chain is longer than {EXTEND_LIMIT} files")
        chain.append(current)
        data = _parse(Path(current), f"a file in the `extend` chain of {shown}")


def _directory_facts(root: Path, tracked: Collection[str], directory: Path) -> tuple[bool, str | None]:
    """(this directory holds a ruff config, the `requires-python` of its pyproject.toml or None). Each config file
    in it goes through `read_config`, tracked or not."""
    own = False
    requires = None
    for name in CONFIG_NAMES:
        path = directory / name
        if not path.is_file():
            continue
        data = read_config(root, tracked, path)
        if name != "pyproject.toml":
            own = True
            continue
        own = own or "ruff" in _table(data, "tool")
        value = _table(data, "project").get("requires-python")
        requires = value if isinstance(value, str) else None
    return own, requires


def _allows_minor(op: str, wanted: tuple[int, ...], wild: bool, minor: int) -> bool:
    """True when some version 3.<minor>.x meets the clause `op wanted` (`wild`: it ended in `.*`)."""
    low, high = (3, minor, 0), (3, minor + 1, 0)  # the versions of this minor: low <= v < high
    bound = (*wanted, 0, 0, 0)[:3]
    if op == "~=":
        return _allows_minor(">=", wanted, False, minor) and _allows_minor("==", wanted[:-1], True, minor)
    if op in ("==", "!="):
        if not wild:
            return low <= bound < high if op == "==" else True
        head = wanted[:2]
        same = head == (3, minor)[:len(head)]
        return same if op == "==" else not (same and len(wanted) <= 2)  # `!=3.9.*` rules out the whole of 3.9
    return {">=": high > bound, ">": high > bound, "<": low < bound, "<=": low <= bound}[op]


def target_version(requires_python: str) -> str | None:
    """ruff's `--target-version`: the lowest 3.x (not below 3.7) that the whole `requires-python` specifier allows
    (`>=3.9,!=3.9.*` gives py310), else None: no 3.x lower bound, or nothing fits."""
    clauses = []
    for part in requires_python.split(","):
        found = SPECIFIER.match(part)
        if found:
            clauses.append((found[1], tuple(int(n) for n in found[2].split(".")), bool(found[3])))
    if not any(op in (">=", ">", "~=", "==") and wanted[0] == 3 and len(wanted) >= 2 for op, wanted, _ in clauses):
        return None
    return next((f"py3{m}" for m in range(LOWEST_MINOR, HIGHEST_MINOR)
                 if all(_allows_minor(op, wanted, wild, m) for op, wanted, wild in clauses)), None)


def plan(root: Path, files: Sequence[str]) -> tuple[list[str], dict[str | None, list[str]]]:
    """Split `files` into (those under a ruff config of the repo's own, the rest grouped by target version).

    `--config FILE` turns off ruff's reading of `requires-python`, so the default group passes it on: without it a
    repo on a newer Python gets false "undefined name" findings for builtins its version has.

    This reads, and so vets, every config in the directories of `files` and above them up to the root: everything
    ruff can find for these files there. It raises before ruff runs if one is refused.
    """
    root = Path(os.path.realpath(root))
    tracked = frozenset(core.tracked_files(root))
    cache: dict[Path, tuple[bool, str | None]] = {}
    own: list[str] = []
    default: dict[str | None, list[str]] = {}
    for rel in files:
        parents = [root / p for p in Path(rel).parents]  # nearest first, the repo root last
        for directory in parents:
            if directory not in cache:
                cache[directory] = _directory_facts(root, tracked, directory)
        if any(cache[d][0] for d in parents):
            own.append(rel)
            continue
        requires = next((cache[d][1] for d in parents if cache[d][1] is not None), None)
        default.setdefault(target_version(requires) if requires else None, []).append(rel)
    return own, default


def checked_count(root: Path, argv: Sequence[str], files: Sequence[str]) -> int | None:
    """How many of `files` ruff lints under the repo's own excludes, from a second, verbose run whose output is
    otherwise dropped. None when ruff does not say."""
    total = 0
    for batch in core.batches(files):
        p = core.read_tool([*argv, "--verbose", "--exit-zero", "--", *batch], root)
        log = p.stderr.decode("utf-8", "replace")
        found = CHECKED_LINE.findall(log)
        if p.returncode != 0 or not (found or NOTHING_TO_CHECK in log):
            return None
        total += int(found[-1]) if found else 0
    return total


def check(root: Path, files: Sequence[str]) -> int | core.Checked:
    ruff = ruff_command(lambda name: core.find_tool(name, root))
    if ruff is None:
        print("ade-lint: python: neither `ruff` nor `uvx` is on PATH (outside the target repo); install ruff "
              "(`uv tool install ruff`) or run through `uv run --no-project --with ruff python`", file=sys.stderr)
        return core.NO_TOOL
    own, default = plan(root, files)  # first: it refuses unsafe configs before anything runs in the repo
    probe = core.read_tool([*ruff, "--version"], root)
    if probe.returncode != 0:  # `uvx` exits 1 when it cannot fetch ruff, which a check run would read as findings
        detail = _clean_multiline(probe.stderr.decode("utf-8", "replace").strip()[-2000:])
        print(f"ade-lint: python: `{' '.join(ruff)} --version` failed (exit {probe.returncode}), so ruff is not "
              f"available\n{detail}", file=sys.stderr, flush=True)
        return core.NO_TOOL
    # A gate reads: no cache (a repo's config can point `cache-dir` anywhere) and no fixes (it can set `fix = true`).
    base = [*ruff, "check", "--no-cache", "--no-fix", "--no-fix-only"]
    # `--force-exclude`: the repo's excludes apply to the files named on the command line too.
    own_argv = [*base, "--force-exclude"]
    runs = [(own_argv, own)] if own else []
    for version, group in sorted(default.items(), key=lambda item: item[0] or ""):
        pinned = ["--target-version", version] if version else []
        runs.append(([*base, "--config", str(DEFAULT_CONFIG), *pinned], group))
    print(f"ade-lint: python: {len(own)} file(s) under the repo's own ruff config, "
          f"{len(files) - len(own)} under the shipped default", file=sys.stderr, flush=True)
    result = core.CLEAN
    for argv, group in runs:
        for batch in core.batches(group):
            proc = core.read_tool([*argv, "--", *batch], root)
            _emit_cleaned(proc.stdout, sys.stdout)
            _emit_cleaned(proc.stderr, sys.stderr)
            rc = proc.returncode
            if rc == 1:
                result = max(result, core.FINDINGS)
            elif rc != 0:
                print(f"ade-lint: python: ruff could not check (exit {rc})", file=sys.stderr, flush=True)
                result = max(result, core.FAILED)
    if result == core.FAILED:
        return core.Checked(result, None)
    try:
        seen = checked_count(root, own_argv, own) if own else 0
    except core.LintError:  # the count is extra: the lint result stands, the number is unknown
        seen = None
    if seen is None:
        print("ade-lint: python: warning: ruff did not say how many files it checked under the repo's own config",
              file=sys.stderr, flush=True)
        return core.Checked(result, None)
    if seen < len(own):
        print(f"ade-lint: python: warning: ruff checked {seen} of {len(own)} file(s) under the repo's own config; "
              f"its excludes (or ruff's default ones) skip {len(own) - seen}", file=sys.stderr, flush=True)
    return core.Checked(result, len(files) - len(own) + seen)
