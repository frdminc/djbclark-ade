"""Bourne-family shell scripts: ShellCheck warnings and errors with bounded config and source discovery."""

from __future__ import annotations

import errno
import json
import os
import re
import shlex
import stat
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import TextIO

from ade_lint import core

SHELLS = {b"sh", b"bash", b"dash"}
SHELL_DIALECTS = {"sh", "bash", "dash", "ksh", "busybox"}
DISABLE = re.compile(r"(?:SC)?([0-9]{4})")
ANNOTATION = re.compile(rb"#[^\w#\n]*shellcheck\b([^\n]*)")
INLINE_DISABLE = re.compile(rb"(?<![\w-])disable=['\"]?([a-zA-Z0-9,-]+)")
# ShellCheck can stop parsing or skip analysis entirely when these diagnostics fire.
PARSE_ERRORS = {"1070", "1071", "1072", "1073", "1088", "1089"}
ENABLE = re.compile(r"[a-z-]+(?:,[a-z-]+)*")
MAX_SHEBANG_STEPS = 64
MAX_CONFIG_BYTES = 256 * 1024
WORKFLOW_CMD_PREFIX = re.compile(r"^(\s*)::")
ENV_ASSIGNMENT = re.compile(rb"[A-Za-z_][A-Za-z_0-9]*=")
ENV_NO_ARG_LONG = frozenset({
    b"--ignore-environment",
    b"--null",
    b"--debug",
    b"--block-signal",
    b"--default-signal",
    b"--ignore-signal",
    b"--list-signal-handling",
})
ENV_ARG_LONG = frozenset({b"--argv0", b"--unset", b"--chdir"})
ENV_PREFIX_LONG = (
    b"--argv0=",
    b"--unset=",
    b"--chdir=",
    b"--block-signal=",
    b"--default-signal=",
    b"--ignore-signal=",
)


def _split_shebang_args(raw: bytes) -> list[bytes]:
    try:
        return [token.encode("latin-1") for token in shlex.split(raw.decode("latin-1"))]
    except ValueError:
        return raw.split()


def _shell_shebang(line: bytes) -> bool:
    stripped = line[2:].strip()
    if not stripped:
        return False
    parts = stripped.split(None, 1)
    executable = parts[0]
    if executable.rsplit(b"/", 1)[-1] != b"env":
        return executable.rsplit(b"/", 1)[-1] in SHELLS
    if len(parts) < 2:
        return False
    tokens = _split_shebang_args(parts[1])
    options_ended = False
    steps = 0
    while tokens:
        steps += 1
        if steps > MAX_SHEBANG_STEPS:
            return False
        arg = tokens.pop(0)
        if options_ended:
            if ENV_ASSIGNMENT.match(arg):
                continue
            return arg.rsplit(b"/", 1)[-1] in SHELLS
        if arg == b"--":
            options_ended = True
            continue
        if arg in (b"-", b"-S", b"--split-string") or arg in ENV_NO_ARG_LONG or arg.startswith(ENV_PREFIX_LONG):
            continue
        if arg.startswith(b"--split-string="):
            extra = arg[len(b"--split-string="):]
            if extra:
                tokens = _split_shebang_args(extra) + tokens
            continue
        if arg in ENV_ARG_LONG:
            if not tokens:
                return False
            tokens.pop(0)
            continue
        if arg.startswith(b"-") and not arg.startswith(b"--"):
            short = arg[1:]
            for idx, ch in enumerate(short):
                if ch in b"i0v":
                    continue
                if ch in b"auCP":
                    if idx + 1 >= len(short):
                        if not tokens:
                            return False
                        tokens.pop(0)
                    break
                if ch == ord(b"S"):
                    extra = short[idx + 1:]
                    if extra:
                        tokens = _split_shebang_args(extra) + tokens
                    break
                return False
            continue
        if ENV_ASSIGNMENT.match(arg):
            continue
        return arg.rsplit(b"/", 1)[-1] in SHELLS
    return False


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
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise core.LintError(f"refused ShellCheck config {path}: expected a regular file") from None
        raise core.LintError(f"cannot read ShellCheck config {path}: {error.strerror}") from None
    try:
        try:
            info = os.fstat(fd)
        except OSError as error:
            raise core.LintError(f"cannot stat {path}: {error.strerror}") from None
        if not stat.S_ISREG(info.st_mode):
            raise core.LintError(f"refused ShellCheck config {path}: expected a regular file")
        if info.st_size > MAX_CONFIG_BYTES:
            raise core.LintError(f"refused ShellCheck config {path}: exceeds {MAX_CONFIG_BYTES} bytes")
        chunks: list[bytes] = []
        total = 0
        limit = MAX_CONFIG_BYTES + 1
        try:
            while total < limit:
                chunk = os.read(fd, limit - total)
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
        except OSError as error:
            raise core.LintError(f"cannot read ShellCheck config {path}: {error.strerror}") from None
    finally:
        os.close(fd)
    if total > MAX_CONFIG_BYTES:
        raise core.LintError(f"refused ShellCheck config {path}: exceeds {MAX_CONFIG_BYTES} bytes")
    try:
        lines = b"".join(chunks).decode("utf-8").splitlines()
    except UnicodeError:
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


def _clean_line(text: str) -> str:
    """Neutralize control characters, leading `::`, and legacy `##[` workflow-command prefixes."""
    return WORKFLOW_CMD_PREFIX.sub(r"\1:?:", core.diagnostic_line(text).replace("##[", "#?["))


def _emit_cleaned(data: bytes, stream: TextIO) -> None:
    """Print ShellCheck output cleaned of control characters and GitHub workflow-command prefixes."""
    text = data.decode("utf-8", "replace")
    if not text:
        return
    for raw_line in text.splitlines():
        cleaned = _clean_line(raw_line)
        if cleaned.strip():
            print(f"ade-lint: shell: {cleaned}", file=stream, flush=True)
        else:
            print("", file=stream, flush=True)


def _info_pass(tool: str, root: Path, args: Sequence[str], batch: Sequence[str]) -> int:
    proc = core.read_tool([tool, "--norc", "-S", "info", "-f", "json", *args, "--", *batch], root,
                          omit_env=("SHELLCHECK_OPTS",), stdin=subprocess.DEVNULL)
    try:
        report = json.loads(proc.stdout)
        if (proc.returncode not in (0, 1) or not isinstance(report, list)
                or (proc.returncode == 1 and not report)):
            raise ValueError
        lines = [
            _clean_line(f"{entry['file']}:{entry['line']}:{entry['column']}: "
                        f"info SC{entry['code']}: {entry['message']}")
            for entry in report if entry["level"] == "info"
        ]
    except (KeyError, ValueError, TypeError, RecursionError):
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
            proc = core.read_tool([tool, "--norc", "-S", "warning", *args, "--", *batch], root,
                                  omit_env=("SHELLCHECK_OPTS",), stdin=subprocess.DEVNULL)
            _emit_cleaned(proc.stdout, sys.stdout)
            _emit_cleaned(proc.stderr, sys.stderr)
            rc = proc.returncode
            if rc not in (0, 1):
                print(f"ade-lint: shell: ShellCheck could not check (exit {rc})", file=sys.stderr, flush=True)
                result = core.FAILED
                continue
            if rc == 1:
                result = max(result, core.FINDINGS)
            advisory += _info_pass(tool, root, args, batch)
    print(f"ade-lint: shell: ShellCheck info: {advisory} advisory finding(s)", file=sys.stderr, flush=True)
    return core.Checked(result, None) if result == core.FAILED else result
