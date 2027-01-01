"""Swift: `swiftc -parse` (syntax) and `swiftlint lint` with correctness rules only. Module of `bin/ade-lint`.

Local only in practice: it needs a Swift toolchain, which a Linux CI runner may not have (docs/lint-gate.md).
Without a project to build there is no type check: `-parse` reads each file on its own, so a syntax error is a
finding and nothing that needs an SDK, a module or another file is looked at.

SwiftLint runs with `config/lint/swiftlint-default.yml` (`only_rules`: a short list of rules that find bugs) and with
nothing else: not the repo's `.swiftlint.yml` and not a nested one (`--config` makes it an override). A repo's config
is a style config in nearly every case, it can name `parent_config` or `child_config` (any path, or a URL SwiftLint fetches), and
SwiftLint quotes a config it cannot parse, so it is not read at all.
"""
from __future__ import annotations

import json
import os
import re
import sys
from collections.abc import Sequence
from pathlib import Path

from ade_lint import core

DEFAULT_CONFIG = Path(os.path.realpath(__file__)).parents[2] / "config" / "lint" / "swiftlint-default.yml"
STDERR_TAIL = 2000  # characters of a failed tool's error output that are shown
# SwiftLint only warns (exit 0) about a rule name it does not know, so a removed or misspelled one would silently lose
# its check; this phrase makes it a failure instead.
UNKNOWN_RULE = "is not a valid rule identifier"
# SwiftLint prints this and exits 0 for a file it could not read, which would make the file look clean.
UNREADABLE = "Could not read contents of"
WORKFLOW_CMD_PREFIX = re.compile(r"^(\s*)::")


def select(root: Path, tracked: Sequence[str]) -> list[str]:
    """The tracked `*.swift` files."""
    return [rel for rel in tracked if rel.endswith(".swift")]


def printable(text: str) -> str:
    """`text` with every control or unprintable character replaced and legacy `##[` workflow commands neutralized:
    file names and messages come from the repo, and must not be able to drive the terminal or forge CI commands."""
    return "".join(c if c.isprintable() else "?" for c in text).replace("##[", "#?[")


def _clean_output_line(line: str) -> str:
    """Clean one output line with `printable` and neutralize any leading GitHub `::` workflow command."""
    return WORKFLOW_CMD_PREFIX.sub(r"\1:?:", printable(line))


def printable_text(text: str) -> str:
    """Multi-line `text` cleaned line by line (`_clean_output_line`), preserving only the line break."""
    return "\n".join(_clean_output_line(line) for line in text.split("\n"))


def _usable(root: Path, name: str, probe: Sequence[str]) -> str | None:
    """Absolute path of tool `name` when it answers `probe`, else None (with the reason on stderr when it is on PATH
    but broken: an Xcode shim without developer tools finds the program and cannot run it)."""
    found = core.find_tool(name, root)
    if found is None:
        return None
    answer = core.read_tool([found, *probe], root)
    if answer.returncode != 0:
        detail = _clean_output_line(answer.stderr.decode("utf-8", "replace").strip()[-STDERR_TAIL:])
        print(f"ade-lint: swift: `{name} {' '.join(probe)}` failed (exit {answer.returncode}), so {name} is not "
              f"available\n{detail}", file=sys.stderr, flush=True)
        return None
    return found


def parse_check(swiftc: str, root: Path, files: Sequence[str]) -> int:
    """`swiftc -parse` on each file alone. A top-level expression is an error in a second file of one invocation, so
    they never share one."""
    result = core.CLEAN
    for rel in files:
        p = core.read_tool([swiftc, "-parse", core.file_argument(rel)], root)
        rc = p.returncode
        # swiftc quotes the source lines it complains about: print them cleaned, never raw.
        shown = printable_text((p.stdout + p.stderr).decode("utf-8", "replace"))
        if shown.strip():
            print(shown.rstrip("\n"), file=sys.stderr, flush=True)
        if rc == 1:
            result = max(result, core.FINDINGS)
        elif rc != 0:
            print(f"ade-lint: swift: swiftc could not check {printable(rel)} (exit {rc})", file=sys.stderr, flush=True)
            result = max(result, core.FAILED)
    return result


def lint_check(swiftlint: str, root: Path, files: Sequence[str]) -> int:
    """`swiftlint lint` over `files` under the shipped default config; the findings are printed one per line."""
    real_root = os.path.realpath(root)
    result = core.CLEAN
    base = [swiftlint, "lint", "--no-cache", "--quiet", "--strict", "--reporter", "json", "--config", str(DEFAULT_CONFIG)]
    for batch in core.batches(files):
        p = core.read_tool([*base, "--", *batch], root)
        err = p.stderr.decode("utf-8", "replace")
        try:
            found = json.loads(p.stdout.decode("utf-8", "replace"))
            if not isinstance(found, list) or not all(isinstance(f, dict) for f in found):
                raise ValueError("not a list of findings")
        except ValueError:
            found = None
        if UNKNOWN_RULE in err:
            print(f"ade-lint: swift: swiftlint does not know a rule of {DEFAULT_CONFIG.name}; fix the list there "
                  f"(docs/lint-gate.md)\n{printable_text(err.strip()[:STDERR_TAIL])}", file=sys.stderr, flush=True)
            result = max(result, core.FAILED)
        elif UNREADABLE in err:
            print(f"ade-lint: swift: swiftlint could not read a file, so it was not checked\n"
                  f"{printable_text(err.strip()[:STDERR_TAIL])}", file=sys.stderr, flush=True)
            result = max(result, core.FAILED)
        elif found is None or p.returncode not in (0, 2) or (p.returncode == 2 and not found):
            print(f"ade-lint: swift: swiftlint could not check (exit {p.returncode})\n"
                  f"{printable_text(err.strip()[-STDERR_TAIL:])}", file=sys.stderr, flush=True)
            result = max(result, core.FAILED)
        elif found:
            for item in found:
                where = printable(os.path.relpath(os.path.realpath(str(item.get("file", ""))), real_root))
                if where.lstrip().startswith("::"):
                    where = f"./{where}"
                print(f"{where}:{printable(str(item.get('line', 0)))}:{printable(str(item.get('character', 0)))}: "
                      f"{printable(str(item.get('severity', 'error'))).lower()}: "
                      f"{printable(str(item.get('reason', '')))} ({printable(str(item.get('rule_id', '')))})")
            result = max(result, core.FINDINGS)
    return result


def check(root: Path, files: Sequence[str]) -> int:
    swiftc = _usable(root, "swiftc", ["--version"])
    swiftlint = _usable(root, "swiftlint", ["--version"])
    if swiftc is None and swiftlint is None:
        print("ade-lint: swift: neither `swiftc` nor `swiftlint` is on PATH (outside the target repo), so the Swift "
              "files were not checked; this check runs where a Swift toolchain is installed (docs/lint-gate.md)",
              file=sys.stderr)
        return core.NO_TOOL
    if swiftc is None:
        print("ade-lint: swift: warning: `swiftc` is not available, so syntax was not checked", file=sys.stderr, flush=True)
        if os.environ.get("GITHUB_ACTIONS") == "true":  # shows on the checks page, not only in the log
            print("::warning title=ade-lint swift::swiftc is not available on this runner, so only SwiftLint ran "
                  "(Swift syntax check skipped)", flush=True)
    if swiftlint is None:
        print("ade-lint: swift: warning: `swiftlint` is not available, so its rules were not run (`brew install "
              "swiftlint`)", file=sys.stderr, flush=True)
        if os.environ.get("GITHUB_ACTIONS") == "true":  # shows on the checks page, not only in the log
            print("::warning title=ade-lint swift::swiftlint is not available on this runner, so only swiftc -parse "
                  "ran (SwiftLint correctness rules skipped)", flush=True)
    result = core.CLEAN
    if swiftc is not None:
        result = max(result, parse_check(swiftc, root, files))
    if swiftlint is not None:
        result = max(result, lint_check(swiftlint, root, files))
    return result
