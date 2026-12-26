"""Find statically recognizable Paseo send commands that omit the behavior."""
from __future__ import annotations

import ast
import re
import shlex
from collections.abc import Iterator, Sequence
from pathlib import Path

from . import core

_BEHAVIORS = {"queue", "steer", "interrupt"}
_VALUE_OPTIONS = {"--prompt", "--prompt-file", "--image", "--host", "--home", "-o", "--format"}
_PASEO_NAMES = {"paseo", "paseo_bin", "paseo_cli", "paseo_cmd"}
_SHELL_SEND = re.compile(r"^\s*(?:(?:command|exec)\s+)?(?:paseo|\$paseo)\s+(?:agent\s+)?send(?=\s|$)")
WORKFLOW_CMD_PREFIX = re.compile(r"^(\s*)::")


def _clean_line(line: str) -> str:
    return WORKFLOW_CMD_PREFIX.sub(r"\1:?:", core.diagnostic_line(line)).replace("##[", "#?[")


def source_kind(path: Path) -> str | None:
    if path.suffix in {".py", ".sh", ".bash", ".zsh"}:
        return "python" if path.suffix == ".py" else "shell"
    if not path.suffix:
        interpreter = core.shebang_line(path)
        if b"python" in interpreter:
            return "python"
        if re.search(rb"\b(?:bash|zsh|sh)\b", interpreter):
            return "shell"
    return None


def select(root: Path, files: Sequence[str]) -> list[str]:
    return [name for name in files if "tests" not in Path(name).parts and source_kind(root / name)]


def has_behavior(words: Sequence[str | None]) -> bool:
    options = iter(words)
    behavior = None
    for word in options:
        if word == "--":
            break
        if word == "--behavior":
            behavior = next(options, None)
        elif word and word.startswith("--behavior="):
            behavior = word.removeprefix("--behavior=")
        elif word in _VALUE_OPTIONS:
            next(options, None)
    return behavior in _BEHAVIORS


def literal(node: ast.AST) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def is_paseo(node: ast.AST) -> bool:
    if isinstance(node, ast.Name):
        return node.id in _PASEO_NAMES
    if isinstance(node, ast.Attribute):
        return node.attr in _PASEO_NAMES
    return Path(literal(node) or ".").name == "paseo"


def python_commands(source: str) -> Iterator[tuple[int, list[str | None]]]:
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, (ast.List, ast.Tuple)) and node.elts and is_paseo(node.elts[0]):
            tail = node.elts[1:]
        elif (
            isinstance(node, ast.BinOp)
            and isinstance(node.op, ast.Add)
            and is_paseo(node.left)
            and isinstance(node.right, (ast.List, ast.Tuple))
        ):
            tail = node.right.elts
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "paseo_cmd":
            tail = node.args
        elif (
            isinstance(node, ast.Call)
            and is_paseo(node.func)
            and node.args
            and isinstance(node.args[0], (ast.List, ast.Tuple))
        ):
            tail = node.args[0].elts
        else:
            continue
        words = [literal(value) for value in tail]
        if words[:1] == ["send"]:
            yield node.lineno, words[1:]
        elif words[:2] == ["agent", "send"]:
            yield node.lineno, words[2:]


def shell_commands(source: str) -> Iterator[tuple[int, list[str | None]]]:
    # Recognize direct commands. Expanded aliases, substitutions and arbitrary
    # shell programs require runtime checks.
    def _logical_lines() -> Iterator[tuple[int, str]]:
        pending = ""
        start = 1
        for lineno, line in enumerate(source.splitlines(), 1):
            if not pending:
                start = lineno
            if line.endswith("\\"):
                pending += line[:-1]
                continue
            yield start, pending + line
            pending = ""
        if pending:
            yield start, pending

    for start, line in _logical_lines():
        match = _SHELL_SEND.search(line)
        if match is None:
            continue
        scanner = shlex.shlex(line[match.end():], posix=False, punctuation_chars="();<>|&")
        scanner.whitespace_split = True
        words = []
        try:
            for word in scanner:
                if word == "--" or (word and word[0] in "();<>|&"):
                    break
                words.extend(shlex.split(word, posix=True) if word.startswith(("'", '"')) else [word])
        except ValueError:
            continue
        yield start, words


def check(root: Path, files: Sequence[str]) -> int:
    result = core.CLEAN
    for name in files:
        path = root / name
        try:
            source = path.read_text(encoding="utf-8")
            commands = python_commands(source) if source_kind(path) == "python" else shell_commands(source)
            for lineno, words in commands:
                if not has_behavior(words):
                    print(_clean_line(f"{name}:{lineno}: Paseo send needs an explicit --behavior"), flush=True)
                    result = max(result, core.FINDINGS)
        except (OSError, UnicodeError, SyntaxError, ValueError, RecursionError) as exc:
            print(_clean_line(f"{name}: cannot check Paseo sends ({type(exc).__name__})"), flush=True)
            result = max(result, core.FAILED)
    return result
