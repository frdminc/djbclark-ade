"""Config syntax: tracked JSON, JSONC, TOML and YAML files, parse-only and in-process. Module of `bin/ade-lint`.

Checks syntax of tracked `*.json`, `*.jsonc`, `*.toml`, `*.yml` and `*.yaml` files (including `.github/workflows`,
syntax-only here alongside `actionlint`). Never executes code or fetches external resources from a file:
- JSON (`*.json`): strict RFC 8259 via stdlib `json` (rejects comments, trailing commas, `NaN`/`Infinity`, duplicate
  keys).
- JSONC (`*.jsonc`, plus explicit unambiguous JSON-with-comments names: `tsconfig.json`, `tsconfig.*.json`,
  `jsconfig.json`, `jsconfig.*.json`, `devcontainer.json`, `.oxlintrc.json`, and `.vscode/*.json`): line- and
  column-preserving comment and trailing-comma stripper over stdlib `json` (still rejects `[,]`, `{,}`, `[1,,]`,
  `NaN`/`Infinity`, duplicate keys).
- TOML (`*.toml`): stdlib `tomllib` (Python 3.11+).
- YAML (`*.yml`, `*.yaml`): PyYAML `CSafeLoader` (else `SafeLoader`) only, preceded by a streaming `yaml.parse` pre-pass
  that bounds nesting depth, cyclic anchors, and alias expansion (billion-laughs defense) before safe construction;
  checks duplicate mapping keys on the composed AST before merge flattening, bounds YAML 1.1 base-60 scalars,
  tolerates non-python local application tags (`!Ref`, `!Sub`, `!reference`, `!vault`, ...) as opaque plain data, and
  rejects unsafe tags (`!!python/...`).

Explicitly excluded machine-generated lockfiles (never by guess): `package-lock.json`, `npm-shrinkwrap.json`,
`pnpm-lock.yaml`.
"""
from __future__ import annotations

import errno
import json
import os
import re
import stat
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from ade_lint import core

JSON_SUFFIX = ".json"
JSONC_SUFFIX = ".jsonc"
TOML_SUFFIX = ".toml"
YAML_SUFFIXES = (".yml", ".yaml")

# Machine-generated package lockfiles excluded explicitly by exact basename (never a wildcard guess).
EXCLUDED_LOCKFILES = frozenset({
    "package-lock.json",
    "npm-shrinkwrap.json",
    "pnpm-lock.yaml",
})

# Unambiguous `.json` basenames whose official specifications allow comments and trailing commas (JSONC).
JSONC_BASENAMES = frozenset({
    "tsconfig.json",
    "jsconfig.json",
    "devcontainer.json",
    ".oxlintrc.json",
})
JSONC_NAME_RE = re.compile(r"^(?:tsconfig|jsconfig)\..+\.json$", re.IGNORECASE)

# Safety caps against hostile inputs (memory, stack, base-60, huge decimal ints, and alias-expansion bombs).
MAX_FILE_BYTES = 5 * 1024 * 1024  # 5 MiB
MAX_NESTING = 128
MAX_INT_DIGITS = 4300  # matches CPython 3.11+ int_max_str_digits default; enforced explicitly for Python 3.9 too
MAX_YAML_ALIAS_NODES = 100_000
MAX_YAML_EVENTS = 500_000
MAX_YAML_SEXAGESIMAL_COLONS = 8
MAX_YAML_DIRECTIVE_DIGITS = 9  # matches libyaml MAX_NUMBER_LENGTH for %YAML major/minor version numbers
MAX_MESSAGE_CHARS = 500

# Terminal-safety cleaning: strip C0, DEL, C1, Unicode line separators and bidi controls so no repo string can inject
# escape sequences, reorder text, or forge fake lines (e.g. GitHub workflow commands).
CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f-\x9f\u200e\u200f\u2028-\u202e\u2066-\u2069]")
WHITESPACE_RUN = re.compile(r"[\t\r\n]+")
TOML_LOC_RE = re.compile(r"\s*\(at line (\d+), column (\d+)\)\s*$")
YAML_MERGE_TAG = "tag:yaml.org,2002:merge"
YAML_VALUE_TAG = "tag:yaml.org,2002:value"
YAML_INT_TAG = "tag:yaml.org,2002:int"
YAML_FLOAT_TAG = "tag:yaml.org,2002:float"

_YAML_LOADER_CACHE: dict[tuple[int, type[Any]], type[Any]] = {}


class _FileReadError(Exception):
    """Unreadable or non-regular file (exit 2)."""


class _FileLimitError(Exception):
    """File exceeded a safety limit before or during parsing (exit 2)."""


class _YamlLimitError(Exception):
    """YAML scalar or structure exceeded a safety limit during construction (exit 2)."""

    def __init__(self, line: int, col: int, message: str):
        super().__init__(message)
        self.line = line
        self.col = col
        self.message = message


class _JsoncSyntaxError(Exception):
    def __init__(self, line: int, col: int, message: str):
        super().__init__(message)
        self.line = line
        self.col = col
        self.message = message


class _DuplicateKeyError(Exception):
    def __init__(self, key: str):
        super().__init__(key)
        self.key = key


class _InvalidConstantError(Exception):
    def __init__(self, token: str):
        super().__init__(token)
        self.token = token


def _clean_path(path: str) -> str:
    """Path from the repo for a terminal: strip control/bidi chars and neutralize legacy `##[` workflow commands."""
    return CONTROL_CHARS.sub("?", path).replace("##[", "#?[")


def _clean_message(text: str) -> str:
    """Single-line, terminal-safe, length-capped diagnostic message with legacy `##[` workflow commands neutralized."""
    single = WHITESPACE_RUN.sub(" ", text)
    cleaned = CONTROL_CHARS.sub("?", single).replace("##[", "#?[").strip()
    if len(cleaned) > MAX_MESSAGE_CHARS:
        return cleaned[:MAX_MESSAGE_CHARS - 3] + "..."
    return cleaned


def _format_finding(rel: str, line: int, col: int, message: str) -> str:
    shown = _clean_path(rel)
    if shown.lstrip().startswith(":"):
        shown = f"./{shown}"
    return f"{shown}:{line}:{col}: {_clean_message(message)}"


def _line_col(text: str, index: int) -> tuple[int, int]:
    """1-based (line, col) for byte/char offset `index` in `text`."""
    line = text.count("\n", 0, index) + 1
    last_nl = text.rfind("\n", 0, index)
    return line, index - last_nl


def file_kind(rel: str) -> str | None:
    """Return `'json'`, `'jsonc'`, `'toml'`, `'yaml'`, or None when `rel` is not selected."""
    parts = rel.split("/")
    low_name = parts[-1].lower()
    if low_name in EXCLUDED_LOCKFILES:
        return None
    if low_name.endswith(JSONC_SUFFIX):
        return "jsonc"
    if low_name.endswith(JSON_SUFFIX):
        if low_name in JSONC_BASENAMES or JSONC_NAME_RE.match(low_name):
            return "jsonc"
        if len(parts) >= 2 and parts[-2].lower() == ".vscode":
            return "jsonc"
        return "json"
    if low_name.endswith(TOML_SUFFIX):
        return "toml"
    if low_name.endswith(YAML_SUFFIXES):
        return "yaml"
    return None


def select(root: Path, tracked: Sequence[str]) -> list[str]:
    """The tracked JSON, JSONC, TOML and YAML files, excluding explicitly listed machine-generated lockfiles."""
    del root
    return [rel for rel in tracked if file_kind(rel) is not None]


def _load_tomllib() -> Any:
    """Return stdlib `tomllib` (Python 3.11+), else None."""
    try:
        import tomllib
    except ImportError:
        return None
    return tomllib


def _load_pyyaml() -> Any:
    """Return PyYAML (`yaml`), else None."""
    try:
        import yaml
    except ImportError:
        return None
    return yaml


def _read_bounded(path: Path, max_bytes: int | None = None) -> bytes:
    """Read a regular file without following symlinks, without blocking on FIFOs, and capped at `max_bytes`."""
    limit = MAX_FILE_BYTES if max_bytes is None else max_bytes
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError as e:
        if e.errno == errno.ELOOP:
            raise _FileReadError("refused symlink (expected a regular file)") from None
        raise _FileReadError(e.strerror or str(e)) from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise _FileReadError("not a regular file")
        if st.st_size > limit:
            raise _FileLimitError(f"file exceeds size limit ({limit} bytes)")
    except BaseException:
        os.close(fd)
        raise
    try:
        with os.fdopen(fd, "rb") as fh:
            raw = fh.read(limit + 1)
    except OSError as e:
        raise _FileReadError(e.strerror or str(e)) from None
    if len(raw) > limit:
        raise _FileLimitError(f"file exceeds size limit ({limit} bytes)")
    return raw


def _strip_jsonc(text: str) -> str:
    """Convert JSONC to plain JSON while preserving exact line and column positions.

    Removes `//` and `/* ... */` comments (replacing non-newline characters with spaces so line and column offsets
    stay identical) and trailing commas immediately before `}` or `]` (only when preceded by a value/closing token,
    never turning `[,]` or `[1,,]` into valid JSON). Raises `_JsoncSyntaxError` on an unterminated `/*` comment.
    """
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
            end = text.find("\n", i + 2)
            if end < 0:
                end = n
            for ch in text[i:end]:
                out.append("\r" if ch == "\r" else " ")
            i = end
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            if end < 0:
                line, col = _line_col(text, i)
                raise _JsoncSyntaxError(line, col, "unterminated block comment")
            for ch in text[i:end + 2]:
                out.append(ch if ch in "\r\n" else " ")
            i = end + 2
        else:
            out.append(c)
            i += 1
    plain = "".join(out)

    result: list[str] = []
    prev_sig: str | None = None
    i, n = 0, len(plain)
    while i < n:
        c = plain[i]
        if c == '"':
            j = i + 1
            while j < n and plain[j] != '"':
                j += 2 if plain[j] == "\\" else 1
            result.append(plain[i:j + 1])
            prev_sig = '"'
            i = j + 1
            continue
        if c == ",":
            k = i + 1
            while k < n and plain[k] in " \t\r\n":
                k += 1
            if k < n and plain[k] in "}]" and prev_sig not in (None, "{", "[", ",", ":"):
                result.append(" ")
                prev_sig = ","
                i += 1
                continue
            result.append(",")
            prev_sig = ","
            i += 1
            continue
        result.append(c)
        if c not in " \t\r\n":
            prev_sig = c
        i += 1
    return "".join(result)


def _check_json_nesting(text: str, max_depth: int) -> tuple[int, int] | None:
    """Return `(line, col)` where `{`/`[` nesting exceeds `max_depth`, else None."""
    depth = 0
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == '"':
            i += 1
            while i < n and text[i] != '"':
                i += 2 if text[i] == "\\" else 1
            i += 1
            continue
        if c in "{[":
            depth += 1
            if depth > max_depth:
                return _line_col(text, i)
        elif c in "}]":
            depth = max(0, depth - 1)
        i += 1
    return None


def _no_dup_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    seen: dict[str, Any] = {}
    for key, value in pairs:
        if key in seen:
            raise _DuplicateKeyError(key)
        seen[key] = value
    return seen


def _reject_constant(token: str) -> Any:
    raise _InvalidConstantError(token)


def _parse_bounded_int(token: str) -> int:
    """Bound JSON decimal integer length before `int()` so Python 3.9 (no int_max_str_digits) cannot stall."""
    if len(token.lstrip("+-")) > MAX_INT_DIGITS:
        raise ValueError(f"integer literal exceeds limit ({MAX_INT_DIGITS} digits)")
    return int(token)


def _check_json(
    text: str,
    *,
    allow_comments: bool,
    max_depth: int | None = None,
) -> tuple[int, int, str, int] | None:
    """Parse JSON or JSONC. Return `(line, col, msg, code)` on finding/limit, else None."""
    depth_limit = MAX_NESTING if max_depth is None else max_depth
    try:
        plain = _strip_jsonc(text) if allow_comments else text
    except _JsoncSyntaxError as e:
        return e.line, e.col, e.message, core.FINDINGS
    too_deep = _check_json_nesting(plain, depth_limit)
    if too_deep is not None:
        return too_deep[0], too_deep[1], f"nesting depth exceeds limit ({depth_limit})", core.FAILED
    try:
        json.loads(
            plain,
            object_pairs_hook=_no_dup_pairs,
            parse_constant=_reject_constant,
            parse_int=_parse_bounded_int,
        )
    except json.JSONDecodeError as e:
        return e.lineno, e.colno, e.msg, core.FINDINGS
    except _DuplicateKeyError as e:
        return 0, 0, f"duplicate key {e.key!r}", core.FINDINGS
    except _InvalidConstantError as e:
        return 0, 0, f"non-standard JSON constant {e.token!r}", core.FINDINGS
    except RecursionError:
        return 0, 0, f"nesting depth exceeds limit ({depth_limit})", core.FAILED
    except (ArithmeticError, ValueError) as e:
        return 0, 0, str(e), core.FAILED
    return None


def _check_toml_nesting(text: str, max_depth: int) -> tuple[int, int] | None:
    """Pre-scan TOML brackets/braces outside strings and comments. Return `(line, col)` if depth > `max_depth`."""
    depth = 0
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == "#":
            nl = text.find("\n", i + 1)
            i = n if nl < 0 else nl + 1
            continue
        if text.startswith('"""', i):
            i += 3
            while i < n:
                if text[i] == "\\":
                    i += 2
                    continue
                if text.startswith('"""', i):
                    i += 3
                    extra = 0
                    while i < n and text[i] == '"' and extra < 2:
                        i += 1
                        extra += 1
                    break
                i += 1
            continue
        if text.startswith("'''", i):
            end = text.find("'''", i + 3)
            if end < 0:
                break
            i = end + 3
            extra = 0
            while i < n and text[i] == "'" and extra < 2:
                i += 1
                extra += 1
            continue
        if c == '"':
            i += 1
            while i < n and text[i] not in '"\n':
                i += 2 if text[i] == "\\" else 1
            i += 1
            continue
        if c == "'":
            i += 1
            while i < n and text[i] not in "'\n":
                i += 1
            i += 1
            continue
        if c in "[{":
            depth += 1
            if depth > max_depth:
                return _line_col(text, i)
        elif c in "]}":
            depth = max(0, depth - 1)
        i += 1
    return None


def _exceeds_container_depth(root_obj: Any, max_depth: int) -> bool:
    """Iterative check for parsed dict/list nesting depth (catches deeply nested TOML dotted keys without recursion)."""
    stack: list[tuple[Any, int]] = [(root_obj, 0)]
    while stack:
        obj, depth = stack.pop()
        if isinstance(obj, dict):
            next_depth = depth + 1
            if next_depth > max_depth:
                return True
            for value in obj.values():
                if isinstance(value, (dict, list)):
                    stack.append((value, next_depth))
        elif isinstance(obj, list):
            next_depth = depth + 1
            if next_depth > max_depth:
                return True
            for item in obj:
                if isinstance(item, (dict, list)):
                    stack.append((item, next_depth))
    return False


def _toml_error_location(err: Exception, text: str) -> tuple[int, int, str]:
    """Extract `(line, col, msg)` from `tomllib.TOMLDecodeError` on Python 3.11 through 3.14+."""
    lineno = getattr(err, "lineno", None)
    colno = getattr(err, "colno", None)
    msg = getattr(err, "msg", None)
    if isinstance(lineno, int) and isinstance(colno, int) and isinstance(msg, str):
        return lineno, colno, msg
    raw = str(err)
    match = TOML_LOC_RE.search(raw)
    if match:
        return int(match.group(1)), int(match.group(2)), raw[:match.start()]
    if "(at end of document)" in raw:
        lines = text.splitlines()
        return max(len(lines), 1), 1, raw
    return 0, 0, raw


def _check_toml(
    text: str,
    tomllib_mod: Any,
    *,
    max_depth: int | None = None,
) -> tuple[int, int, str, int] | None:
    """Parse TOML with stdlib `tomllib`. Return `(line, col, msg, code)` on finding/limit, else None."""
    depth_limit = MAX_NESTING if max_depth is None else max_depth
    too_deep = _check_toml_nesting(text, depth_limit)
    if too_deep is not None:
        return too_deep[0], too_deep[1], f"nesting depth exceeds limit ({depth_limit})", core.FAILED
    try:
        parsed = tomllib_mod.loads(text)
    except tomllib_mod.TOMLDecodeError as e:
        line, col, msg = _toml_error_location(e, text)
        return line, col, msg, core.FINDINGS
    except RecursionError:
        return 0, 0, f"nesting depth exceeds limit ({depth_limit})", core.FAILED
    except (ArithmeticError, ValueError) as e:
        return 0, 0, str(e), core.FAILED
    if _exceeds_container_depth(parsed, depth_limit):
        return 0, 0, f"nesting depth exceeds limit ({depth_limit})", core.FAILED
    return None


def _yaml_mark_loc(mark: Any) -> tuple[int, int]:
    if mark is None:
        return 0, 0
    return int(mark.line) + 1, int(mark.column) + 1


def _yaml_error_location(err: Exception) -> tuple[int, int, str]:
    mark = getattr(err, "problem_mark", None) or getattr(err, "context_mark", None)
    line, col = _yaml_mark_loc(mark)
    problem = getattr(err, "problem", None)
    msg = str(problem) if problem else str(err)
    return line, col, msg


def _yaml_safe_loader(yaml_mod: Any) -> type[Any]:
    """Build and cache a `CSafeLoader` (else `SafeLoader`) subclass with bounded base-60 scalars and opaque local tags.

    - Bounds YAML 1.1 sexagesimal (`1:00:...`) int/float scalars (both implicit and explicit `!!int`/`!!float`) so
      quadratic bigint multiplication and float `OverflowError` cannot DoS or crash checking.
    - Tolerates local application tags (`!Ref`, `!Sub`, `!reference`, `!vault`, `!include`, `!secret`, ...) as opaque
      plain data without importing, executing, or fetching anything.
    - Refuses `!!python/...` (`tag:yaml.org,2002:python/...`) and `!python/...` tags.
    """
    base = getattr(yaml_mod, "CSafeLoader", None) or yaml_mod.SafeLoader
    key = (id(yaml_mod), base)
    cached = _YAML_LOADER_CACHE.get(key)
    if cached is not None:
        return cached

    class SafeConfigLoader(base):
        pass

    if hasattr(base, "scan_yaml_directive_number"):
        def scan_yaml_directive_number(self: Any, start_mark: Any) -> int:
            ch = self.peek()
            if not ("0" <= ch <= "9"):
                raise yaml_mod.scanner.ScannerError(
                    "while scanning a directive",
                    start_mark,
                    f"expected a digit, but found {ch!r}",
                    self.get_mark(),
                )
            length = 0
            while "0" <= self.peek(length) <= "9":
                length += 1
                if length > MAX_YAML_DIRECTIVE_DIGITS:
                    raise yaml_mod.scanner.ScannerError(
                        "while scanning a %YAML directive",
                        start_mark,
                        "found extremely long version number",
                        self.get_mark(),
                    )
            value = int(self.prefix(length))
            self.forward(length)
            return value

        SafeConfigLoader.scan_yaml_directive_number = scan_yaml_directive_number

    def construct_bounded_int(loader: Any, node: Any) -> Any:
        raw = loader.construct_scalar(node)
        if raw.count(":") > MAX_YAML_SEXAGESIMAL_COLONS:
            line, col = _yaml_mark_loc(getattr(node, "start_mark", None))
            raise _YamlLimitError(
                line,
                col,
                f"YAML base-60 integer exceeds limit ({MAX_YAML_SEXAGESIMAL_COLONS} colons)",
            )
        # Never .strip() here: PyYAML's construct_yaml_int checks unstripped prefixes, and any whitespace-led
        # explicit `!!int` falls through to decimal int(). Cap all bases uniformly at MAX_INT_DIGITS.
        cleaned = raw.replace("_", "")
        body = cleaned[1:] if cleaned[:1] in "+-" else cleaned
        if body.startswith(("0x", "0X", "0b", "0B", "0o", "0O")):
            body = body[2:]
        if len(body) > MAX_INT_DIGITS:
            line, col = _yaml_mark_loc(getattr(node, "start_mark", None))
            raise _YamlLimitError(
                line,
                col,
                f"YAML integer exceeds limit ({MAX_INT_DIGITS} digits)",
            )
        return base.construct_yaml_int(loader, node)

    def construct_bounded_float(loader: Any, node: Any) -> Any:
        raw = loader.construct_scalar(node)
        if raw.count(":") > MAX_YAML_SEXAGESIMAL_COLONS:
            line, col = _yaml_mark_loc(getattr(node, "start_mark", None))
            raise _YamlLimitError(
                line,
                col,
                f"YAML base-60 float exceeds limit ({MAX_YAML_SEXAGESIMAL_COLONS} colons)",
            )
        return base.construct_yaml_float(loader, node)

    def construct_opaque_local_tag(loader: Any, suffix: str, node: Any) -> Any:
        if suffix.lower().startswith(("python/", "python:")):
            raise yaml_mod.constructor.ConstructorError(
                None,
                None,
                f"refused unsafe Python YAML tag '!{suffix}'",
                node.start_mark,
            )
        if isinstance(node, yaml_mod.ScalarNode):
            return (node.tag, loader.construct_scalar(node))
        if isinstance(node, yaml_mod.SequenceNode):
            return loader.construct_sequence(node, deep=True)
        if isinstance(node, yaml_mod.MappingNode):
            return loader.construct_mapping(node, deep=True)
        return None

    SafeConfigLoader.add_constructor(YAML_INT_TAG, construct_bounded_int)
    SafeConfigLoader.add_constructor(YAML_FLOAT_TAG, construct_bounded_float)
    SafeConfigLoader.add_multi_constructor("!", construct_opaque_local_tag)
    _YAML_LOADER_CACHE[key] = SafeConfigLoader
    return SafeConfigLoader


def _is_unsafe_python_tag(tag: str | None) -> bool:
    """True for `!!python/...` (`tag:yaml.org,2002:python/...`) or local `!python/...` / `!python:...` tags."""
    if not tag:
        return False
    low = tag.lower()
    return low.startswith(("tag:yaml.org,2002:python/", "tag:yaml.org,2002:python:", "!python/", "!python:"))


def _format_yaml_key(constructed: Any) -> str:
    """Format a constructed YAML mapping key without hitting CPython's `int_max_str_digits` limit."""
    try:
        return repr(constructed)
    except ValueError:
        if isinstance(constructed, int) and not isinstance(constructed, bool):
            return hex(constructed)
        return f"<{type(constructed).__name__}>"


def _check_yaml_duplicate_keys(loader: Any, root_node: Any, yaml_mod: Any) -> tuple[int, int, str, int] | None:
    """Check duplicate explicit mapping keys on the composed AST before `flatten_mapping` mutates nodes in place.

    Visits each node once (by object identity) so anchored mappings merged in multiple places are checked cleanly
    without false positives from merged keys.
    """
    visited: set[int] = set()
    stack: list[Any] = [root_node]
    while stack:
        node = stack.pop()
        nid = id(node)
        if nid in visited:
            continue
        visited.add(nid)
        if isinstance(node, yaml_mod.MappingNode):
            seen: set[tuple[type[Any], Any]] = set()
            seen_merge = False
            for key_node, val_node in node.value:
                stack.append(val_node)
                stack.append(key_node)
                tag = getattr(key_node, "tag", None)
                if tag == YAML_MERGE_TAG:
                    if seen_merge:
                        line, col = _yaml_mark_loc(getattr(key_node, "start_mark", None))
                        return line, col, "found duplicate merge key '<<'", core.FINDINGS
                    seen_merge = True
                    continue
                if not isinstance(key_node, yaml_mod.ScalarNode):
                    continue  # non-scalar keys are unhashable; SafeLoader rejects them in construct_document
                if tag == YAML_VALUE_TAG:
                    # Mirror SafeLoader.flatten_mapping (which normalizes key tag `=` to str) without mutating key_node.
                    constructed = loader.construct_scalar(key_node)
                else:
                    prev_deep = loader.deep_construct
                    try:
                        constructed = loader.construct_object(key_node, deep=True)
                    except yaml_mod.constructor.ConstructorError:
                        # Restore loader state left behind when construct_object fails so construct_document raises
                        # the true ConstructorError rather than "found unconstructable recursive node".
                        loader.recursive_objects.pop(key_node, None)
                        loader.deep_construct = prev_deep
                        continue
                typed_key = (type(constructed), constructed)
                try:
                    hash(typed_key)
                except TypeError:
                    continue
                if typed_key in seen:
                    line, col = _yaml_mark_loc(getattr(key_node, "start_mark", None))
                    return line, col, f"found duplicate key {_format_yaml_key(constructed)}", core.FINDINGS
                seen.add(typed_key)
        elif isinstance(node, yaml_mod.SequenceNode):
            for item_node in node.value:
                stack.append(item_node)
    return None


def _check_yaml_stream(
    text: str,
    yaml_mod: Any,
    base_loader: type[Any],
    *,
    max_depth: int,
    max_alias_nodes: int,
    max_events: int,
) -> tuple[int, int, str, int] | None:
    """Linear-time streaming YAML event pre-pass: bounds depth, cyclic anchors, alias expansion, and event count."""
    depth = 0
    events = 0
    alias_expanded = 0
    anchor_gen = 0
    # Each container frame: [anchor_name_or_None, anchor_gen, total_expanded_weight, max_child_depth]
    stack: list[list[Any]] = []
    # Map anchor_name -> (gen, None) while that anchor's container is still open, else (gen, (weight, subtree_depth)).
    anchors: dict[str, tuple[int, tuple[int, int] | None]] = {}

    try:
        for ev in yaml_mod.parse(text, Loader=base_loader):
            events += 1
            if events > max_events:
                line, col = _yaml_mark_loc(getattr(ev, "start_mark", None))
                return line, col, f"YAML event count exceeds limit ({max_events})", core.FAILED

            if isinstance(ev, yaml_mod.DocumentStartEvent):
                anchors.clear()
                stack.clear()
                depth = 0
                continue

            if isinstance(ev, (yaml_mod.SequenceStartEvent, yaml_mod.MappingStartEvent)):
                tag = getattr(ev, "tag", None)
                if _is_unsafe_python_tag(tag):
                    line, col = _yaml_mark_loc(getattr(ev, "start_mark", None))
                    return line, col, f"refused unsafe Python YAML tag {tag!r}", core.FINDINGS
                depth += 1
                if depth > max_depth:
                    line, col = _yaml_mark_loc(getattr(ev, "start_mark", None))
                    return line, col, f"nesting depth exceeds limit ({max_depth})", core.FAILED
                anchor = getattr(ev, "anchor", None)
                gen = 0
                if anchor is not None:
                    anchor_gen += 1
                    gen = anchor_gen
                    anchors[anchor] = (gen, None)
                stack.append([anchor, gen, 1, 0])
                continue

            if isinstance(ev, (yaml_mod.SequenceEndEvent, yaml_mod.MappingEndEvent)):
                depth = max(0, depth - 1)
                if stack:
                    anchor, gen, weight, max_child_depth = stack.pop()
                    subtree_depth = 1 + max_child_depth
                    if anchor is not None:
                        current = anchors.get(anchor)
                        if current is not None and current[0] == gen:
                            anchors[anchor] = (gen, (weight, subtree_depth))
                    if stack:
                        stack[-1][2] += weight
                        if subtree_depth > stack[-1][3]:
                            stack[-1][3] = subtree_depth
                continue

            if isinstance(ev, yaml_mod.ScalarEvent):
                tag = getattr(ev, "tag", None)
                if _is_unsafe_python_tag(tag):
                    line, col = _yaml_mark_loc(getattr(ev, "start_mark", None))
                    return line, col, f"refused unsafe Python YAML tag {tag!r}", core.FINDINGS
                anchor = getattr(ev, "anchor", None)
                if anchor is not None:
                    anchor_gen += 1
                    anchors[anchor] = (anchor_gen, (1, 0))
                if stack:
                    stack[-1][2] += 1
                continue

            if isinstance(ev, yaml_mod.AliasEvent):
                anchor = ev.anchor
                line, col = _yaml_mark_loc(getattr(ev, "start_mark", None))
                entry = anchors.get(anchor)
                if entry is None:
                    return line, col, f"found undefined alias {anchor!r}", core.FINDINGS
                target = entry[1]
                if target is None:
                    return line, col, f"cyclic YAML anchor {anchor!r}", core.FAILED
                weight, subtree_depth = target
                if depth + subtree_depth > max_depth:
                    return line, col, f"nesting depth via alias exceeds limit ({max_depth})", core.FAILED
                alias_expanded += weight
                if alias_expanded > max_alias_nodes:
                    return line, col, f"YAML alias expansion exceeds limit ({max_alias_nodes} nodes)", core.FAILED
                if stack:
                    stack[-1][2] += weight
                    if subtree_depth > stack[-1][3]:
                        stack[-1][3] = subtree_depth
    except yaml_mod.YAMLError as e:
        line, col, msg = _yaml_error_location(e)
        return line, col, msg, core.FINDINGS
    except RecursionError:
        return 0, 0, f"nesting depth exceeds limit ({max_depth})", core.FAILED
    return None


def _check_yaml(
    text: str,
    yaml_mod: Any,
    *,
    max_depth: int | None = None,
    max_alias_nodes: int | None = None,
    max_events: int | None = None,
) -> tuple[int, int, str, int] | None:
    """Parse YAML safely with bounded depth and alias expansion, rejecting duplicate keys and unsafe tags."""
    depth_limit = MAX_NESTING if max_depth is None else max_depth
    alias_limit = MAX_YAML_ALIAS_NODES if max_alias_nodes is None else max_alias_nodes
    event_limit = MAX_YAML_EVENTS if max_events is None else max_events
    safe_loader = _yaml_safe_loader(yaml_mod)
    pre = _check_yaml_stream(
        text,
        yaml_mod,
        safe_loader,
        max_depth=depth_limit,
        max_alias_nodes=alias_limit,
        max_events=event_limit,
    )
    if pre is not None:
        return pre
    loader = safe_loader(text)
    try:
        while loader.check_node():
            root_node = loader.get_node()
            if root_node is None:
                continue
            dup = _check_yaml_duplicate_keys(loader, root_node, yaml_mod)
            if dup is not None:
                return dup
            loader.construct_document(root_node)
    except _YamlLimitError as e:
        return e.line, e.col, e.message, core.FAILED
    except yaml_mod.YAMLError as e:
        line, col, msg = _yaml_error_location(e)
        return line, col, msg, core.FINDINGS
    except RecursionError:
        return 0, 0, f"nesting depth exceeds limit ({depth_limit})", core.FAILED
    except (ArithmeticError, ValueError) as e:
        return 0, 0, str(e), core.FAILED
    finally:
        loader.dispose()
    return None


def check(root: Path, files: Sequence[str]) -> int | core.Checked:
    """Syntax-check selected JSON, JSONC, TOML and YAML files in `root`."""
    kinds = [(rel, file_kind(rel)) for rel in files]
    n_toml = sum(1 for _, kind in kinds if kind == "toml")
    n_yaml = sum(1 for _, kind in kinds if kind == "yaml")

    tomllib_mod = _load_tomllib() if n_toml else None
    yaml_mod = _load_pyyaml() if n_yaml else None

    result = core.CLEAN
    if n_toml and tomllib_mod is None:
        print(
            f"ade-lint: config: TOML syntax check needs Python 3.11 or newer (stdlib tomllib); "
            f"{n_toml} TOML file(s) were not checked",
            file=sys.stderr,
            flush=True,
        )
        result = max(result, core.NO_TOOL)
    if n_yaml and yaml_mod is None:
        print(
            f"ade-lint: config: PyYAML is not installed, so {n_yaml} YAML file(s) were not checked; "
            "install PyYAML or run via `uv run --with pyyaml ...`",
            file=sys.stderr,
            flush=True,
        )
        result = max(result, core.NO_TOOL)

    checked = 0
    for rel, kind in kinds:
        if kind is None:
            continue
        if kind == "toml" and tomllib_mod is None:
            continue
        if kind == "yaml" and yaml_mod is None:
            continue

        try:
            raw = _read_bounded(root / rel)
        except (_FileReadError, _FileLimitError) as e:
            print(_format_finding(rel, 0, 0, str(e)), flush=True)
            result = max(result, core.FAILED)
            continue

        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError as e:
            print(_format_finding(rel, 1, 1, f"invalid UTF-8: {e.reason}"), flush=True)
            checked += 1
            result = max(result, core.FINDINGS)
            continue

        try:
            if kind == "json":
                outcome = _check_json(text, allow_comments=False)
            elif kind == "jsonc":
                outcome = _check_json(text, allow_comments=True)
            elif kind == "toml":
                outcome = _check_toml(text, tomllib_mod)
            else:
                outcome = _check_yaml(text, yaml_mod)
        except MemoryError:
            raise
        except Exception as e:  # noqa: BLE001 - one bad file must fail closed without hiding later files
            outcome = (0, 0, f"parser error ({type(e).__name__}): {e}", core.FAILED)

        if outcome is None:
            checked += 1
            continue

        line, col, msg, code = outcome
        print(_format_finding(rel, line, col, msg), flush=True)
        if code == core.FINDINGS:
            checked += 1
        result = max(result, code)

    if checked != len(files):
        return core.Checked(result, checked)
    return result
