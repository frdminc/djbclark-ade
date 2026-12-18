"""Bourne-family shell scripts: ShellCheck warnings and errors with bounded config and source discovery."""

from __future__ import annotations

import json
import re
import shlex
import stat
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path

from ade_lint import core

SHELLS = {b"sh", b"bash", b"dash"}
SHELL_DIALECTS = {"sh", "bash", "dash", "ksh", "busybox"}
DISABLE = re.compile(r"(?:SC)?([0-9]{4})")
ANNOTATION = re.compile(rb"#[^\w#\n]*shellcheck\b([^\n]*)")
INLINE_DISABLE = re.compile(rb"(?<![\w-])disable=['\"]?([a-zA-Z0-9,-]+)")
# ShellCheck can stop parsing or skip analysis entirely when these diagnostics fire.
PARSE_ERRORS = {"1070", "1071", "1072", "1073", "1088", "1089"}
ENABLE = re.compile(r"[a-z-]+(?:,[a-z-]+)*")
ENV_ASSIGNMENT = re.compile(rb"[A-Za-z_][A-Za-z_0-9]*=")


def _shell_shebang(line: bytes) -> bool:
    words = line[2:].split()
    if not words:
        return False
    executable, *args = words
    if executable.rsplit(b"/", 1)[-1] == b"env":
        for arg in args:
            if arg in {b"-S", b"--split-string", b"-i", b"--ignore-environment", b"--"} or ENV_ASSIGNMENT.match(arg):
                continue
            return arg.rsplit(b"/", 1)[-1] in SHELLS
        return False
    return executable.rsplit(b"/", 1)[-1] in SHELLS


def select(root: Path, tracked: Sequence[str]) -> list[str]:
    """Select .sh and .bash paths and extensionless sh/bash/dash scripts."""
    return [rel for rel in tracked if rel.endswith((".sh", ".bash"))
            or ("." not in Path(rel).name and _shell_shebang(core.shebang_line(root / rel)))]


def _disabled_codes(value: str) -> list[str] | None:
    matches = [DISABLE.fullmatch(code) for code in value.split(",")]
    if not all(matches):
        return None
    return [match[1] for match in matches if match]


def _vet_annotations(root: Path, files: Sequence[str]) -> None:
    """Keep parse failures visible even when a script uses inline suppressions."""
    for rel in files:
        try:
            with (root / rel).open("rb") as script:
                for lineno, line in enumerate(script, 1):
                    for annotation in ANNOTATION.findall(line):
                        for value in INLINE_DISABLE.findall(annotation):
                            codes = _disabled_codes(value.decode("ascii"))
                            if codes is None or PARSE_ERRORS.intersection(codes):
                                raise core.LintError(f"refused ShellCheck suppression in {rel!r}:{lineno}: "
                                                     "use individual IDs and keep parsing checks enabled")
        except OSError as error:
            raise core.LintError(f"cannot read {rel!r}: {error.strerror}") from None


def _config_args(path: Path) -> tuple[str, ...] | None:
    """Translate safe .shellcheckrc directives to flags. None means keep looking in parent directories."""
    try:
        mode = path.lstat().st_mode
    except FileNotFoundError:
        return None
    except OSError as error:
        raise core.LintError(f"cannot stat {path}: {error.strerror}") from None
    if not stat.S_ISREG(mode):
        raise core.LintError(f"refused ShellCheck config {path}: expected a regular file")
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError):
        raise core.LintError(f"cannot read ShellCheck config {path} as UTF-8") from None
    args = []
    for lineno, line in enumerate(lines, 1):
        try:
            settings = shlex.split(line, comments=True)
        except ValueError:
            raise core.LintError(f"cannot parse ShellCheck config {path}:{lineno}") from None
        for setting in settings:
            key, _, value = setting.partition("=")
            codes = _disabled_codes(value) if key == "disable" else None
            if codes and not PARSE_ERRORS.intersection(codes):
                args.append("--exclude=" + ",".join(codes))
            elif key == "enable" and ENABLE.fullmatch(value):
                args.append(f"--enable={value}")
            elif key == "shell" and value in SHELL_DIALECTS:
                args.append(f"--shell={value}")
            elif key == "source-path" and value and ":" not in value and "\0" not in value:
                args.append(f"--source-path={value}")
            elif key != "external-sources" or value != "false":
                raise core.LintError(f"refused ShellCheck config {path}:{lineno}: unsupported or unsafe directive; "
                                     "see docs/lint-gate.md")
    return tuple(args)


def _groups(root: Path, files: Sequence[str]) -> dict[tuple[str, ...], list[str]]:
    configs: dict[Path, tuple[str, ...] | None] = {}
    groups: dict[tuple[str, ...], list[str]] = {}
    for rel in files:
        args = None
        for parent in Path(rel).parents:
            path = root / parent / ".shellcheckrc"
            if path not in configs:
                configs[path] = _config_args(path)
            args = configs[path]
            if args is not None:
                break
        groups.setdefault(args or (), []).append(rel)
    return groups


def _info_pass(tool: str, root: Path, args: Sequence[str], batch: Sequence[str]) -> int:
    proc = core.read_tool([tool, "--norc", "-S", "info", "-f", "json", *args, "--", *batch], root,
                          omit_env=("SHELLCHECK_OPTS",), stdin=subprocess.DEVNULL)
    try:
        report = json.loads(proc.stdout)
        if (proc.returncode not in (0, 1) or not isinstance(report, list)
                or (proc.returncode == 1 and not report)):
            raise ValueError
        lines = [
            core.diagnostic_line(f"{entry['file']}:{entry['line']}:{entry['column']}: "
                                 f"info SC{entry['code']}: {entry['message']}")
            for entry in report if entry["level"] == "info"
        ]
    except (KeyError, ValueError, TypeError):
        raise core.LintError(f"ShellCheck info pass could not check (exit {proc.returncode})") from None
    for line in lines:
        print(f"ade-lint: shell: {line}", flush=True)
    return len(lines)


def check(root: Path, files: Sequence[str]) -> int | core.Checked:
    tool = core.find_tool("shellcheck", root)
    if tool is None:
        raise core.LintError("shellcheck is not on PATH outside the target repo; install ShellCheck", core.NO_TOOL)
    groups = _groups(root, files)
    _vet_annotations(root, files)
    # SHELLCHECK_OPTS accepts arbitrary flags and input files. A source of '-' can reach stdin.
    probe = core.read_tool([tool, "--version"], root, omit_env=("SHELLCHECK_OPTS",), stdin=subprocess.DEVNULL)
    if probe.returncode:
        raise core.LintError(f"`shellcheck --version` failed (exit {probe.returncode})", core.NO_TOOL)
    result = core.CLEAN
    advisory = 0
    for args, group in groups.items():
        for batch in core.batches(group):
            rc = core.run_tool([tool, "--norc", "-S", "warning", *args, "--", *batch], root,
                               omit_env=("SHELLCHECK_OPTS",), stdin=subprocess.DEVNULL)
            if rc not in (0, 1):
                print(f"ade-lint: shell: ShellCheck could not check (exit {rc})", file=sys.stderr, flush=True)
                result = core.FAILED
                continue
            if rc == 1:
                result = max(result, core.FINDINGS)
            advisory += _info_pass(tool, root, args, batch)
    print(f"ade-lint: shell: ShellCheck info: {advisory} advisory finding(s)", file=sys.stderr, flush=True)
    return core.Checked(result, None) if result == core.FAILED else result
