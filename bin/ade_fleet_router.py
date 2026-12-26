"""Joint (model pool x host) fleet router for bin/route_agent.py plan (Phase 1B-2).

Implements docs/fleet-load-distribution.md §V.A:
- Zero live SSH probes inside `plan`: reads ONLY local cached beacons, local fleet config overlay,
  and local/cached interactive-host state (< 50 ms).
- Enforces hard host gates: eligible_workers, online peer, beacon validity (-10 s <= age <= 90 s),
  admit_workers_ok, running+reserved < max_agents, OS affinity (ui-automation -> macos),
  required capabilities, allow_private_repos, Phase-1B launch transport (Mac-origin SSH; Linux stays local),
  and target-host provider_catalogs availability.
- Quality-preserving two-tier ranking:
  * `frontier`: pool choice is 100% lexicographically primary; host tier only chooses WHERE to run it.
  * `judgment`, `code`, `research`, `ui-automation`: Tier 1 (non-interactive) beats Tier 2 (interactive)
    only when `tier1_rank - tier2_rank <= max_host_rank_tradeoff` (default 2).
  * `bulk`, `mechanical`: Tier 1 preferred across all eligible pools.
"""
from __future__ import annotations

import errno
import json
import math
import os
import platform
import re
import shlex
import socket
import stat
import subprocess
import sys
import time
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

try:
    import tomllib  # type: ignore[import-not-found]
except ModuleNotFoundError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]


DEFAULT_STALE_S = 90.0
DEFAULT_FUTURE_SKEW_S = 10.0
DEFAULT_MAX_RANK_TRADEOFF = 2
# Mirrors config/fleet.toml [fleet.profiles.headless] admit_per_core; used only when a beacon omits `admit_per_core`.
DEFAULT_HEADLESS_ADMIT_PER_CORE = 2.0
RANK_BOUNDED_KINDS = frozenset({"judgment", "code", "research", "ui-automation"})
HEAVY_CAPS = frozenset({"xcode", "swift", "browser", "tart", "apple-container"})
BACKGROUND_LINUX_KINDS = frozenset({"bulk", "mechanical", "research", "code", "lead"})
ABS_MEM_SATURATION_MB = 16384.0
WARM_REPO_BONUS = 0.20

_MAX_JSON_BYTES = 1024 * 1024
_MAX_TOML_BYTES = 1024 * 1024
_MAX_SUBPROCESS_STDOUT_BYTES = 1024 * 1024
_MAX_STRUCT_DEPTH = 32
_MAX_STRUCT_NODES = 50_000
_MAX_NUMBER_CHARS = 100
_MAX_INT_BITS = 340
_MAX_SERVER_ID_LEN = 128
_MAX_REFUSED_REASONS = 16
_MAX_REASON_ITEM_LEN = 128
_MAX_REASON_SCAN_CHARS = 4096
_PASEO_TIMEOUT_S = 3.0
_BAD_STR_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_LONE_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_HOST_NAME_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,252}\Z")
_SAFE_INT_RE = re.compile(r"\A[+-]?[0-9]+\Z")
_JSON_WS_RE = re.compile(r"[ \t\r\n]+")
_TOML_HWS_RE = re.compile(r"[ \t\r]+")
_ANSI_INTRO_RE = re.compile(r"[\x1b\x90\x98\x9b\x9d\x9e\x9f]")
_ANSI_STR_TERM_RE = re.compile(r"\x07|\x1b\\|\x9c|\n")
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_DIR_OPEN_FLAGS = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC
_LEAF_OPEN_FLAGS = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC


@dataclass
class HostPlacement:
    target_host: str
    target_server_id: str | None
    is_remote: bool
    host_tier: str  # "non-interactive" | "interactive" | "local"
    host_reason: str
    host_candidates_rejected: dict[str, list[str]] = field(default_factory=dict)
    selected_service: str | None = None
    selected_model: str | None = None
    constraint_warnings: list[str] = field(default_factory=list)
    # True when no eligible host may take the slice now because every candidate, the caller's own host
    # included, is over its load ceiling. `target_host` then names the caller's host only so consumers
    # that need a name keep working; a launcher must queue or refuse, never start the worker there.
    deferred: bool = False


def local_host_name() -> str:
    env = (
        os.environ.get("ADE_FLEET_LOCAL_HOST")
        or os.environ.get("ADE_FLEET_HOST_NAME")
        or os.environ.get("LW_HOST_NAME")
    )
    if env and env.strip():
        return env.strip()
    return socket.gethostname().split(".", 1)[0].lower()


def _has_bad_str_chars(value: str) -> bool:
    return any(ch == "\x00" or unicodedata.category(ch) in _BAD_STR_CATEGORIES for ch in value)


def _strip_ansi(text: str) -> str:
    n = len(text)
    if n == 0 or _ANSI_INTRO_RE.search(text) is None:
        return text
    out: list[str] = []
    i = 0
    while i < n:
        m = _ANSI_INTRO_RE.search(text, i)
        if m is None:
            out.append(text[i:])
            break
        start = m.start()
        if start > i:
            out.append(text[i:start])
        ch = text[start]
        if ch == "\x9b":
            j = start + 1
            while j < n and 0x30 <= ord(text[j]) <= 0x3F:
                j += 1
            while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                j += 1
            if j < n and 0x40 <= ord(text[j]) <= 0x7E:
                j += 1
            i = j
        elif ch in "\x90\x98\x9d\x9e\x9f":
            tm = _ANSI_STR_TERM_RE.search(text, start + 1)
            if tm is None:
                break
            i = tm.end()
        else:
            nxt = start + 1
            if nxt >= n:
                break
            c2 = text[nxt]
            if c2 == "[":
                j = nxt + 1
                while j < n and 0x30 <= ord(text[j]) <= 0x3F:
                    j += 1
                while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                    j += 1
                if j < n and 0x40 <= ord(text[j]) <= 0x7E:
                    j += 1
                i = j
            elif c2 in "]PX^_":
                tm = _ANSI_STR_TERM_RE.search(text, nxt + 1)
                if tm is None:
                    break
                i = tm.end()
            elif 0x20 <= ord(c2) <= 0x2F:
                j = nxt + 1
                while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                    j += 1
                if j < n and 0x30 <= ord(text[j]) <= 0x7E:
                    j += 1
                i = j
            elif c2 in "\x1b\x90\x98\x9b\x9d\x9e\x9f":
                i = nxt
            else:
                i = nxt + 1
    return "".join(out)


def _sanitize_reason_token(raw: Any, max_len: int = _MAX_REASON_ITEM_LEN) -> str:
    try:
        text = raw if isinstance(raw, str) else str(raw)
    except Exception:  # noqa: BLE001
        return ""
    if len(text) > _MAX_REASON_SCAN_CHARS:
        text = text[:_MAX_REASON_SCAN_CHARS]
    stripped = _strip_ansi(text)
    cleaned = "".join(
        ch for ch in stripped if ch != "\x00" and unicodedata.category(ch) not in _BAD_STR_CATEGORIES
    ).strip()
    if len(cleaned) > max_len:
        cleaned = cleaned[:max_len]
    return cleaned


def _is_valid_host_name(value: Any) -> bool:
    return (
        isinstance(value, str)
        and bool(value)
        and not value.startswith("-")
        and not value.endswith(".")
        and ".." not in value
        and not _has_bad_str_chars(value)
        and not any(ch.isspace() for ch in value)
        and _HOST_NAME_RE.fullmatch(value) is not None
    )


def _close_fd(fd: int) -> None:
    try:
        os.close(fd)
    except OSError:
        pass


def _validated_home_dir() -> Path | None:
    if "HOME" not in os.environ:
        try:
            home_str = str(Path.home())
        except (OSError, RuntimeError, ValueError):
            return None
    else:
        home_str = os.environ["HOME"]
    if (
        not isinstance(home_str, str)
        or not home_str
        or home_str != home_str.strip()
        or _has_bad_str_chars(home_str)
        or home_str.startswith("~")
        or not home_str.startswith("/")
        or ".." in [p for p in home_str.split("/") if p]
    ):
        return None
    return Path(home_str)


def _validate_user_path(raw: Any, *, home_dir: Path | None = None) -> Path | None:
    if not isinstance(raw, str) or not raw:
        return None
    if raw != raw.strip() or _has_bad_str_chars(raw):
        return None
    if raw == "~":
        return _validated_home_dir() if home_dir is None else home_dir
    if raw.startswith("~"):
        if not raw.startswith("~/"):
            return None
        rest = raw[2:]
        if not rest or rest.startswith(("/", "\\")):
            return None
        if ".." in [p for p in rest.split("/") if p]:
            return None
        home = _validated_home_dir() if home_dir is None else home_dir
        if home is None:
            return None
        return home / rest
    if ".." in [p for p in raw.split("/") if p]:
        return None
    return Path(raw)


def _safe_float(val: Any, default: float | None = None) -> float | None:
    if val is None or type(val) is bool:
        return default
    if type(val) is int or type(val) is float:
        try:
            f = float(val)
        except (OverflowError, ValueError):
            return default
        return f if math.isfinite(f) else default
    if type(val) is str:
        s = val.strip()
        if not s or len(s) > _MAX_NUMBER_CHARS or _has_bad_str_chars(s):
            return default
        try:
            f = float(s)
        except (ValueError, OverflowError):
            return default
        return f if math.isfinite(f) else default
    return default


def _safe_int(val: Any, default: int | None = None) -> int | None:
    if val is None or type(val) is bool:
        return default
    if type(val) is int:
        return val if val.bit_length() <= _MAX_INT_BITS else default
    if type(val) is float:
        if not math.isfinite(val):
            return default
        try:
            n = int(val)
        except (OverflowError, ValueError):
            return default
        return n if n.bit_length() <= _MAX_INT_BITS else default
    if type(val) is str:
        s = val.strip()
        if (
            not s
            or len(s) > _MAX_NUMBER_CHARS
            or _has_bad_str_chars(s)
            or _SAFE_INT_RE.fullmatch(s) is None
        ):
            return default
        try:
            n = int(s)
        except ValueError:
            return default
        return n if n.bit_length() <= _MAX_INT_BITS else default
    return default


def _read_regular_bytes_nofollow(path: Path | str, max_bytes: int) -> bytes | None:
    if type(max_bytes) is not int or max_bytes < 0:
        return None
    try:
        raw = os.fspath(path)
    except TypeError:
        return None
    if (
        not isinstance(raw, str)
        or not raw
        or "\x00" in raw
        or _LONE_SURROGATE_RE.search(raw) is not None
        or raw.endswith("/")
    ):
        return None
    is_abs = raw.startswith("/")
    start_dir = "/" if is_abs else "."
    rel = raw.lstrip("/") if is_abs else raw
    parts = [p for p in rel.split("/") if p and p != "."]
    if not parts or ".." in parts:
        return None
    dir_parts, leaf = parts[:-1], parts[-1]
    dir_fd = -1
    file_fd = -1
    try:
        dir_fd = os.open(start_dir, _DIR_OPEN_FLAGS)
        for depth, part in enumerate(dir_parts):
            try:
                next_fd = os.open(part, _DIR_OPEN_FLAGS, dir_fd=dir_fd)
            except OSError as exc:
                if (
                    exc.errno == errno.ELOOP
                    and sys.platform == "darwin"
                    and is_abs
                    and depth == 0
                    and part in ("var", "tmp", "etc")
                ):
                    st_link = os.lstat(part, dir_fd=dir_fd)
                    target = os.readlink(part, dir_fd=dir_fd)
                    if (
                        not stat.S_ISLNK(st_link.st_mode)
                        or st_link.st_uid != 0
                        or target not in (f"private/{part}", f"/private/{part}")
                    ):
                        return None
                    priv_fd = os.open("private", _DIR_OPEN_FLAGS, dir_fd=dir_fd)
                    try:
                        priv_st = os.fstat(priv_fd)
                        if not stat.S_ISDIR(priv_st.st_mode) or priv_st.st_uid != 0:
                            return None
                        cand_fd = os.open(part, _DIR_OPEN_FLAGS, dir_fd=priv_fd)
                        try:
                            next_st = os.fstat(cand_fd)
                            if not stat.S_ISDIR(next_st.st_mode) or next_st.st_uid != 0:
                                _close_fd(cand_fd)
                                return None
                        except BaseException:
                            _close_fd(cand_fd)
                            raise
                        next_fd = cand_fd
                    finally:
                        _close_fd(priv_fd)
                else:
                    return None
            old_fd = dir_fd
            dir_fd = next_fd
            _close_fd(old_fd)
        file_fd = os.open(leaf, _LEAF_OPEN_FLAGS, dir_fd=dir_fd)
        st = os.fstat(file_fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            return None
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(file_fd, min(65536, max_bytes + 1 - total))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                return None
            chunks.append(chunk)
        return b"".join(chunks)
    except OSError:
        return None
    finally:
        if file_fd >= 0:
            _close_fd(file_fd)
        if dir_fd >= 0:
            _close_fd(dir_fd)


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant: {token}")


def _parse_json_float(token: str) -> float:
    if len(token) > _MAX_NUMBER_CHARS:
        raise ValueError("JSON float token too long")
    val = float(token)
    if not math.isfinite(val):
        raise ValueError("non-finite JSON float")
    return val


def _parse_json_int(token: str) -> int:
    if len(token) > _MAX_NUMBER_CHARS:
        raise ValueError("JSON integer token too long")
    val = int(token)
    if val.bit_length() > _MAX_INT_BITS:
        raise ValueError("JSON integer exceeds safe size")
    return val


def _reject_dup_json_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, val in pairs:
        if key in out:
            raise ValueError(f"duplicate JSON key: {key!r}")
        out[key] = val
    return out


def _prescan_json_bounds(
    text: str,
    *,
    max_depth: int,
    max_nodes: int,
    max_number_chars: int = _MAX_NUMBER_CHARS,
) -> None:
    n = len(text)
    i = 0
    depth = 0
    nodes = 0
    # True for object ({), False for array ([).
    containers: list[bool] = []
    expect_key = False
    while i < n:
        ch = text[i]
        if ch in " \t\r\n":
            m = _JSON_WS_RE.match(text, i)
            i = m.end() if m is not None else i + 1
            continue
        if ch == '"':
            if not expect_key:
                nodes += 1
                if nodes > max_nodes:
                    raise ValueError("JSON node limit exceeded")
            j = i + 1
            while True:
                q = text.find('"', j)
                if q < 0:
                    raise ValueError("unterminated JSON string")
                bs = 0
                k = q - 1
                while k >= j and text[k] == "\\":
                    bs += 1
                    k -= 1
                if bs % 2 == 0:
                    i = q + 1
                    break
                j = q + 1
            continue
        if ch in "{[":
            depth += 1
            if depth > max_depth:
                raise ValueError("JSON nesting depth exceeded")
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON node limit exceeded")
            is_obj = ch == "{"
            containers.append(is_obj)
            expect_key = is_obj
            i += 1
            continue
        if ch in "}]":
            depth -= 1
            if depth < 0 or not containers:
                raise ValueError("unbalanced JSON closing delimiter")
            if containers.pop() != (ch == "}"):
                raise ValueError("mismatched JSON closing delimiter")
            expect_key = False
            i += 1
            continue
        if ch == ":":
            expect_key = False
            i += 1
            continue
        if ch == ",":
            expect_key = bool(containers) and containers[-1]
            i += 1
            continue
        if ch == "-" or ("0" <= ch <= "9"):
            j = i + 1
            while j < n and text[j] in "0123456789+-.eE":
                j += 1
                if j - i > max_number_chars:
                    raise ValueError("JSON number token too long")
            if not expect_key:
                nodes += 1
                if nodes > max_nodes:
                    raise ValueError("JSON node limit exceeded")
            i = j
            continue
        if ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (text[j].isalpha() or text[j] == "_"):
                j += 1
                if j - i > 5:
                    raise ValueError("invalid JSON literal")
            tok = text[i:j]
            if tok not in ("true", "false", "null"):
                raise ValueError(f"invalid JSON literal: {tok}")
            if not expect_key:
                nodes += 1
                if nodes > max_nodes:
                    raise ValueError("JSON node limit exceeded")
            i = j
            continue
        raise ValueError("unexpected character in JSON")
    if depth != 0:
        raise ValueError("unclosed JSON container")


def _skip_toml_quoted(text: str, i: int) -> int:
    n = len(text)
    if text.startswith('"""', i):
        j = i + 3
        while True:
            q = text.find('"', j)
            if q < 0:
                raise ValueError("unterminated TOML multiline basic string")
            bs = 0
            k = q - 1
            while k >= j and text[k] == "\\":
                bs += 1
                k -= 1
            if bs % 2 == 0 and text.startswith('"""', q):
                end = q + 3
                extra = 0
                while extra < 2 and end < n and text[end] == '"':
                    end += 1
                    extra += 1
                return end
            j = q + 1
    if text.startswith("'''", i):
        q = text.find("'''", i + 3)
        if q < 0:
            raise ValueError("unterminated TOML multiline literal string")
        end = q + 3
        extra = 0
        while extra < 2 and end < n and text[end] == "'":
            end += 1
            extra += 1
        return end
    if text[i] == '"':
        j = i + 1
        while True:
            q = text.find('"', j)
            if q < 0:
                raise ValueError("unterminated TOML basic string")
            bs = 0
            k = q - 1
            while k >= j and text[k] == "\\":
                bs += 1
                k -= 1
            if bs % 2 == 0:
                return q + 1
            j = q + 1
    q = text.find("'", i + 1)
    if q < 0:
        raise ValueError("unterminated TOML literal string")
    return q + 1


def _prescan_toml_bounds(
    text: str,
    *,
    max_depth: int,
    max_nodes: int,
    max_number_chars: int = _MAX_NUMBER_CHARS,
) -> None:
    n = len(text)
    i = 0
    containers: list[str] = []
    nodes = 1
    line_start = True
    expect_value = False
    after_eq = False
    key_segments = 1
    while i < n:
        ch = text[i]
        if ch in " \t\r":
            m = _TOML_HWS_RE.match(text, i)
            i = m.end() if m is not None else i + 1
            continue
        if ch == "\n":
            line_start = True
            after_eq = False
            key_segments = 1
            expect_value = bool(containers) and containers[-1] == "["
            i += 1
            continue
        if ch == "#":
            nl = text.find("\n", i + 1)
            if nl < 0:
                break
            i = nl
            continue
        if ch in "\"'":
            i = _skip_toml_quoted(text, i)
            line_start = False
            after_eq = False
            expect_value = False
            continue
        if line_start and not containers and ch == "[":
            is_arr_tbl = i + 1 < n and text[i + 1] == "["
            if is_arr_tbl and i + 2 < n and text[i + 2] == "[":
                raise ValueError("invalid TOML table header")
            j = i + (2 if is_arr_tbl else 1)
            segments = 1
            closed = False
            while j < n:
                hc = text[j]
                if hc == "\n":
                    raise ValueError("unterminated TOML table header")
                if hc in "\"'":
                    j = _skip_toml_quoted(text, j)
                    continue
                if hc == ".":
                    segments += 1
                    if segments > max_depth:
                        raise ValueError("TOML table depth exceeded")
                    j += 1
                    continue
                if hc == "]":
                    if is_arr_tbl:
                        if j + 1 >= n or text[j + 1] != "]":
                            raise ValueError("unterminated TOML array-of-tables header")
                        j += 2
                    else:
                        j += 1
                    closed = True
                    break
                j += 1
            if not closed:
                raise ValueError("unterminated TOML table header")
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("TOML node limit exceeded")
            line_start = False
            after_eq = False
            expect_value = False
            key_segments = 1
            i = j
            continue
        line_start = False
        if ch in "[{":
            containers.append(ch)
            if len(containers) > max_depth:
                raise ValueError("TOML nesting depth exceeded")
            if not after_eq:
                nodes += 1
                if nodes > max_nodes:
                    raise ValueError("TOML node limit exceeded")
            after_eq = False
            key_segments = 1
            expect_value = ch == "["
            i += 1
            continue
        if ch in "]}":
            expected = "[" if ch == "]" else "{"
            if not containers or containers.pop() != expected:
                raise ValueError("mismatched TOML closing delimiter")
            after_eq = False
            expect_value = False
            key_segments = 1
            i += 1
            continue
        if ch == "=":
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("TOML node limit exceeded")
            after_eq = True
            expect_value = True
            key_segments = 1
            i += 1
            continue
        if ch == ",":
            after_eq = False
            key_segments = 1
            if containers and containers[-1] == "[":
                nodes += 1
                if nodes > max_nodes:
                    raise ValueError("TOML node limit exceeded")
                expect_value = True
            else:
                expect_value = False
            i += 1
            continue
        if expect_value and (ch in "-+" or ("0" <= ch <= "9")):
            j = i + 1
            while j < n and text[j] not in " \t\r\n#,]}":
                j += 1
                if j - i > max_number_chars:
                    raise ValueError("TOML numeric token too long")
            i = j
            after_eq = False
            expect_value = False
            continue
        if ch == "." and not expect_value and (not containers or containers[-1] == "{"):
            key_segments += 1
            if len(containers) + key_segments - 1 > max_depth:
                raise ValueError("TOML key depth exceeded")
        after_eq = False
        expect_value = False
        i += 1
    if containers:
        raise ValueError("unclosed TOML container")


def _validate_structured_data(data: Any, *, max_depth: int = _MAX_STRUCT_DEPTH, max_nodes: int = _MAX_STRUCT_NODES) -> None:
    stack: list[tuple[Any, int]] = [(data, 0)]
    nodes = 0
    while stack:
        node, depth = stack.pop()
        nodes += 1
        if nodes > max_nodes:
            raise ValueError("structured data node limit exceeded")
        if depth > max_depth:
            raise ValueError("structured data depth limit exceeded")
        if isinstance(node, dict):
            for key, val in node.items():
                if not isinstance(key, str) or _LONE_SURROGATE_RE.search(key) is not None:
                    raise ValueError("invalid structured dict key")
                if depth + 1 > max_depth:
                    raise ValueError("structured data depth limit exceeded")
                if nodes + len(stack) >= max_nodes:
                    raise ValueError("structured data node limit exceeded")
                stack.append((val, depth + 1))
        elif isinstance(node, (list, tuple)):
            for item in node:
                if depth + 1 > max_depth:
                    raise ValueError("structured data depth limit exceeded")
                if nodes + len(stack) >= max_nodes:
                    raise ValueError("structured data node limit exceeded")
                stack.append((item, depth + 1))
        elif isinstance(node, str):
            if _LONE_SURROGATE_RE.search(node) is not None:
                raise ValueError("lone surrogate in structured string")
        elif type(node) is bool or node is None:
            continue
        elif isinstance(node, float):
            if not math.isfinite(node):
                raise ValueError("non-finite float in structured data")
        elif isinstance(node, int) and node.bit_length() > _MAX_INT_BITS:
            raise ValueError("integer exceeds safe size in structured data")


def _loads_strict_json(text: str, *, max_bytes: int = _MAX_JSON_BYTES) -> Any:
    if not isinstance(text, str):
        raise ValueError("JSON input must be str")
    if _LONE_SURROGATE_RE.search(text) is not None:
        raise ValueError("raw lone surrogate in JSON text")
    if len(text.encode("utf-8", errors="strict")) > max_bytes:
        raise ValueError("JSON payload exceeds byte cap")
    _prescan_json_bounds(text, max_depth=_MAX_STRUCT_DEPTH, max_nodes=_MAX_STRUCT_NODES)
    data = json.loads(
        text,
        parse_constant=_reject_json_constant,
        parse_float=_parse_json_float,
        parse_int=_parse_json_int,
        object_pairs_hook=_reject_dup_json_pairs,
    )
    _validate_structured_data(data, max_depth=_MAX_STRUCT_DEPTH, max_nodes=_MAX_STRUCT_NODES)
    return data


def _load_json_safe(path: Path) -> Any:
    try:
        raw = _read_regular_bytes_nofollow(path, _MAX_JSON_BYTES)
        if raw is None:
            return None
        text = raw.decode("utf-8", errors="strict")
        return _loads_strict_json(text, max_bytes=_MAX_JSON_BYTES)
    except (OSError, ValueError, TypeError, OverflowError, RecursionError):
        return None


def _load_toml_safe(path: Path) -> dict[str, Any] | None:
    if tomllib is None:
        return None
    toml_err = getattr(tomllib, "TOMLDecodeError", ValueError)
    try:
        raw = _read_regular_bytes_nofollow(path, _MAX_TOML_BYTES)
        if raw is None:
            return None
        text = raw.decode("utf-8", errors="strict")
        if _LONE_SURROGATE_RE.search(text) is not None:
            return None
        _prescan_toml_bounds(text, max_depth=_MAX_STRUCT_DEPTH, max_nodes=_MAX_STRUCT_NODES)
        data = tomllib.loads(text)
        if not isinstance(data, dict):
            return None
        _validate_structured_data(data, max_depth=_MAX_STRUCT_DEPTH, max_nodes=_MAX_STRUCT_NODES)
        return data
    except (OSError, ValueError, TypeError, OverflowError, RecursionError, toml_err):
        return None


def _state_order_key(rec: dict[str, Any] | None) -> tuple[int, int, str]:
    if not isinstance(rec, dict):
        return (-1, -1, "")
    hlc = _safe_int(rec.get("hlc_ms"), 0)
    nseq = _safe_int(rec.get("nats_seq"), 0)
    if hlc is None or nseq is None:
        return (-1, -1, "")
    return (hlc, nseq, str(rec.get("writer_host") or ""))


def _unwrap_interactive(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    if isinstance(raw.get("record"), dict):
        rec = dict(raw["record"])
        seq_val = raw.get("seq")
        if type(seq_val) is int and seq_val.bit_length() <= _MAX_INT_BITS:
            raw_ns = rec.get("nats_seq", 0)
            if type(raw_ns) is bool:
                return None
            if raw_ns is None or raw_ns == 0 or raw_ns == "":
                inner_seq = 0
            else:
                inner_seq = _safe_int(raw_ns)
            if inner_seq is None or inner_seq < 0:
                return None
            rec["nats_seq"] = max(inner_seq, seq_val)
        return rec
    return raw


def _discover_coord_state_dir() -> Path | None:
    raw_cfg = os.environ.get("ADE_COORD_CONFIG", "")
    cfg_path: Path | None = None
    if raw_cfg:
        cfg_path = _validate_user_path(raw_cfg)
        if cfg_path is None:
            return None
    else:
        raw_marker = os.environ.get("ADE_COORD_ENROLLMENT_MARKER", "")
        if raw_marker:
            marker = _validate_user_path(raw_marker)
            if marker is None:
                return None
        else:
            home = _validated_home_dir()
            if home is None:
                return None
            marker = home / ".local/state/ade-coord/enrollment.json"
        mdata = _load_json_safe(marker)
        if isinstance(mdata, dict) and isinstance(mdata.get("config"), str) and mdata["config"]:
            cfg_path = _validate_user_path(mdata["config"])
            if cfg_path is None:
                return None
    if cfg_path is None:
        return None
    cdata = _load_json_safe(cfg_path)
    if isinstance(cdata, dict) and isinstance(cdata.get("state_dir"), str) and cdata["state_dir"]:
        return _validate_user_path(cdata["state_dir"])
    return None


def load_fleet_snapshot(
    *,
    overlay_path: Path | None = None,
    tracked_path: Path | None = None,
    fleet_state_dir: Path | None = None,
    coord_state_dir: Path | None = None,
    local_beacon_path: Path | None = None,
) -> dict[str, Any]:
    """Read local tracked+overlay fleet config, interactive state, and cached beacons (< 50 ms, zero SSH)."""
    ade_root = Path(__file__).resolve().parent.parent
    t_path = ade_root / "config" / "fleet.toml" if tracked_path is None else tracked_path
    o_path: Path | None
    if overlay_path is not None:
        o_path = overlay_path
    else:
        raw_overlay = os.environ.get("ADE_FLEET_OVERLAY", "")
        if raw_overlay:
            o_path = _validate_user_path(raw_overlay)
        else:
            home = _validated_home_dir()
            o_path = (home / ".config/djbclark-ade/fleet.toml") if home is not None else None

    settings: dict[str, Any] = {
        "enabled": False,
        "beacon_stale_seconds": DEFAULT_STALE_S,
        "beacon_future_skew_seconds": DEFAULT_FUTURE_SKEW_S,
        "max_host_rank_tradeoff": DEFAULT_MAX_RANK_TRADEOFF,
        "default_interactive": "bigmac",
    }
    hosts: dict[str, dict[str, Any]] = {}

    for src in (_load_toml_safe(t_path), _load_toml_safe(o_path) if o_path is not None else None):
        if not isinstance(src, dict):
            continue
        fl = src.get("fleet")
        if not isinstance(fl, dict):
            continue
        for k, v in fl.items():
            if k not in ("host", "profiles", "sync_deny"):
                settings[k] = v
        raw_hosts = fl.get("host")
        if isinstance(raw_hosts, list):
            for h in raw_hosts:
                if isinstance(h, dict) and _is_valid_host_name(h.get("name")):
                    hname = h["name"]
                    prev = hosts.get(hname)
                    hosts[hname] = {**prev, **h} if isinstance(prev, dict) else dict(h)

    env_en = os.environ.get("ADE_FLEET_ENABLED", "").strip().lower()
    if env_en in ("1", "true", "yes"):
        settings["enabled"] = True
    elif env_en in ("0", "false", "no"):
        settings["enabled"] = False

    fstate: Path | None
    if fleet_state_dir is not None:
        fstate = fleet_state_dir
    else:
        raw_fstate = os.environ.get("ADE_FLEET_STATE_DIR", "")
        if raw_fstate:
            fstate = _validate_user_path(raw_fstate)
        else:
            home = _validated_home_dir()
            fstate = (home / ".local/state/djbclark-ade/fleet") if home is not None else None
    cdir = _discover_coord_state_dir() if coord_state_dir is None else coord_state_dir

    candidates: list[dict[str, Any]] = []
    if fstate is not None:
        loc_i = _unwrap_interactive(_load_json_safe(fstate / "interactive-host.json"))
        if isinstance(loc_i, dict) and isinstance(loc_i.get("interactive_host"), str):
            candidates.append(loc_i)
    if cdir is not None:
        cac_i = _unwrap_interactive(_load_json_safe(cdir / "fleet_interactive_cache.json"))
        if isinstance(cac_i, dict) and isinstance(cac_i.get("interactive_host"), str):
            candidates.append(cac_i)
    interactive_rec = max(candidates, key=_state_order_key) if candidates else None
    interactive_host = (
        str(interactive_rec["interactive_host"])
        if interactive_rec is not None
        else str(settings.get("default_interactive") or "")
    )

    beacons: dict[str, dict[str, Any]] = {}
    if cdir is not None:
        raw_b = _load_json_safe(cdir / "fleet_beacons.json")
        if isinstance(raw_b, dict):
            bmap = raw_b.get("beacons") if isinstance(raw_b.get("beacons"), dict) else raw_b
            if isinstance(bmap, dict):
                for hname, entry in bmap.items():
                    if not isinstance(hname, str) or not isinstance(entry, dict):
                        continue
                    inner = entry.get("beacon") if isinstance(entry.get("beacon"), dict) else entry
                    if isinstance(inner, dict):
                        beacons[hname] = inner
    # Also read local load-watch beacon.json so self always has a fresh beacon even without coord daemon.
    lb_path: Path | None
    if local_beacon_path is not None:
        lb_path = local_beacon_path
    else:
        home = _validated_home_dir()
        lb_path = (home / ".local/state/load-watch/beacon.json") if home is not None else None
    loc_b = _load_json_safe(lb_path) if lb_path is not None else None
    if isinstance(loc_b, dict) and isinstance(loc_b.get("host"), str):
        h = loc_b["host"]
        prev = beacons.get(h)
        loc_ts = _safe_float(loc_b.get("ts_epoch"), 0.0)
        prev_ts = _safe_float(prev.get("ts_epoch"), 0.0) if isinstance(prev, dict) else 0.0
        if prev is None or (loc_ts if loc_ts is not None else 0.0) >= (prev_ts if prev_ts is not None else 0.0):
            beacons[h] = loc_b

    return {
        "settings": settings,
        "hosts": hosts,
        "interactive_host": interactive_host,
        "interactive_record": interactive_rec,
        "beacons": beacons,
    }


def load_repo_constraints(repo_dir: Path | None) -> dict[str, Any]:
    if repo_dir is None:
        return {}
    try:
        raw_dir = os.fspath(repo_dir)
    except TypeError:
        return {}
    if not isinstance(raw_dir, str) or not raw_dir or _has_bad_str_chars(raw_dir):
        return {}
    p = Path(raw_dir) / ".ade" / "fleet.toml"
    data = _load_toml_safe(p)
    if not isinstance(data, dict):
        return {}
    return dict(data)


def read_online_server_ids(paseo_cli: str = "paseo") -> set[str] | None:
    """Fast local daemon peer table read (`paseo host ls --json`), returning online serverIds or None."""
    if (
        not isinstance(paseo_cli, str)
        or not paseo_cli
        or paseo_cli != paseo_cli.strip()
        or paseo_cli.startswith("-")
        or _has_bad_str_chars(paseo_cli)
    ):
        return None
    timeout = _safe_float(_PASEO_TIMEOUT_S)
    if timeout is None or timeout <= 0:
        return None
    try:
        r = subprocess.run(
            [paseo_cli, "host", "ls", "--json"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
        if type(r.returncode) is not int or r.returncode != 0:
            return None
        if r.stdout is None or not isinstance(r.stdout, str):
            return None
        raw_out = r.stdout if r.stdout else "[]"
        if len(raw_out.encode("utf-8", errors="replace")) > _MAX_SUBPROCESS_STDOUT_BYTES:
            return None
        rows = _loads_strict_json(raw_out, max_bytes=_MAX_SUBPROCESS_STDOUT_BYTES)
        if not isinstance(rows, list):
            return None
        return {
            row["serverId"]
            for row in rows
            if (
                isinstance(row, dict)
                and row.get("status") == "online"
                and isinstance(row.get("serverId"), str)
                and row["serverId"]
                and not _has_bad_str_chars(row["serverId"])
            )
        }
    except (OSError, ValueError, TypeError, OverflowError, RecursionError, subprocess.SubprocessError):
        return None


def _beacon_age_ok(beacon: dict[str, Any], now_ts: float, stale_s: float, skew_s: float) -> tuple[bool, str]:
    if not isinstance(beacon, dict):
        return False, "malformed_beacon"
    now = _safe_float(now_ts)
    stale = _safe_float(stale_s)
    skew = _safe_float(skew_s)
    if now is None or stale is None or stale <= 0 or skew is None or skew < 0:
        return False, "invalid_beacon_bounds"
    ts = _safe_float(beacon.get("ts_epoch"))
    if ts is None:
        return False, "missing_beacon_ts"
    age = now - ts
    if not math.isfinite(age):
        return False, "invalid_beacon_ts"
    if age < -skew:
        return False, f"clock_skew({age:.1f}s)"
    if age > stale:
        return False, f"stale_beacon({age:.1f}s)"
    return True, "ok"


def _has_warm_repo(beacon: dict[str, Any], repo_name: str | None) -> bool:
    if not isinstance(beacon, dict) or not repo_name or not isinstance(repo_name, str):
        return False
    target = repo_name.strip().lower()
    if not target:
        return False
    raw = beacon.get("warm_repos")
    if not isinstance(raw, list):
        return False
    for item in raw:
        if isinstance(item, str) and item.strip().lower() == target:
            return True
    return False


def _effective_memory_mb(beacon: dict[str, Any], cap_gb: float) -> tuple[float, float]:
    b = beacon if isinstance(beacon, dict) else {}
    cap_raw = _safe_float(cap_gb, 16.0)
    cap = cap_raw if (cap_raw is not None and cap_raw > 0) else 16.0
    default_total = cap * 1024.0
    if not math.isfinite(default_total) or default_total <= 0:
        default_total = 16.0 * 1024.0

    raw_mem_avail = _safe_float(b.get("mem_avail_mb"))
    mem_avail = max(0.0, raw_mem_avail) if raw_mem_avail is not None else 0.0
    raw_mem_total = _safe_float(b.get("mem_total_mb"))
    mem_total = max(1024.0, raw_mem_total if (raw_mem_total is not None and raw_mem_total > 0) else default_total)
    if not math.isfinite(mem_total):
        mem_total = max(1024.0, default_total)

    slice_max = _safe_float(b.get("slice_mem_max_mb"))
    slice_used = _safe_float(b.get("slice_non_reclaimable_mb"))
    eff_avail = mem_avail
    eff_total = mem_total
    if slice_max is not None and slice_max > 0:
        eff_total = max(1024.0, min(mem_total, slice_max))
        if slice_used is not None and slice_used >= 0:
            slice_avail = max(0.0, slice_max - slice_used)
            eff_avail = min(eff_avail, slice_avail) if raw_mem_avail is not None else slice_avail
    if not math.isfinite(eff_avail) or eff_avail < 0:
        eff_avail = 0.0
    if not math.isfinite(eff_total) or eff_total < 1024.0:
        eff_total = 1024.0
    return eff_avail, eff_total


def heavy_host_sort_key(
    host: dict[str, Any], beacon: dict[str, Any]
) -> tuple[bool, float]:
    """Ascending key for eligible worker or build hosts."""
    h = host if isinstance(host, dict) else {}
    cap_raw = _safe_float(h.get("memory_cap_gb"), 16.0)
    cap_gb = cap_raw if (cap_raw is not None and cap_raw > 0) else 16.0
    available, _ = _effective_memory_mb(beacon, cap_gb)
    return h.get("memory_preferred") is not True, -available


def _capacity_score(
    beacon: dict[str, Any],
    host_cfg: dict[str, Any],
    *,
    warm_repo: bool = False,
    extra_reserved: int = 0,
    kind: str | None = None,
    required_caps: list[str] | None = None,
) -> float:
    b = beacon if isinstance(beacon, dict) else {}
    h = host_cfg if isinstance(host_cfg, dict) else {}
    b_max = _safe_int(b.get("max_agents"))
    h_max = _safe_int(h.get("max_agents_headless"), 10)
    h_max_ok = h_max if (h_max is not None and h_max > 0) else 10
    max_a = max(1, b_max if (b_max is not None and b_max > 0) else h_max_ok)
    run_a = max(0, _safe_int(b.get("running_agents"), 0) or 0)
    res_a = max(0, _safe_int(b.get("reserved_agents"), 0) or 0)
    extra_a = max(0, _safe_int(extra_reserved, 0) or 0)
    used_a = run_a + res_a + extra_a
    free_ratio = max(0.0, min(1.0, (max_a - used_a) / max_a))

    lpc = max(0.0, _safe_float(b.get("load1_per_core"), 0.0) or 0.0)
    cap_raw = _safe_float(h.get("memory_cap_gb"), 16.0)
    cap_gb = cap_raw if (cap_raw is not None and cap_raw > 0) else 16.0
    host_os = str(h.get("os") or b.get("os") or "").lower()
    is_interactive = bool(b.get("interactive") is True or b.get("profile") == "interactive")
    load_limit = _safe_float(b.get("admit_per_core"))
    if load_limit is None or load_limit <= 0:
        if is_interactive:
            load_limit = 2.5
        elif host_os == "macos" and cap_gb >= 32.0:
            load_limit = 6.0
        else:
            load_limit = DEFAULT_HEADLESS_ADMIT_PER_CORE
    load_headroom = max(0.0, min(1.0, (load_limit - lpc) / load_limit))

    eff_avail, eff_total = _effective_memory_mb(b, cap_gb)

    mem_ratio = max(0.0, min(1.0, eff_avail / eff_total))
    mem_abs = max(0.0, min(1.0, eff_avail / ABS_MEM_SATURATION_MB))
    mem_headroom = 0.4 * mem_ratio + 0.6 * mem_abs

    pressure_penalty = 0.0
    churn = max(0.0, _safe_float(b.get("compressor_churn_pages_s"), 0.0) or 0.0)
    if churn > 5000.0:
        pressure_penalty += min(0.35, 0.35 * (churn - 5000.0) / 25000.0)
    pageins = max(0.0, _safe_float(b.get("pageins_s"), 0.0) or 0.0)
    if pageins > 1000.0:
        pressure_penalty += min(0.25, 0.25 * (pageins - 1000.0) / 3000.0)
    swapins = max(0.0, _safe_float(b.get("swapins_s"), 0.0) or 0.0)
    if swapins > 50.0:
        pressure_penalty += min(0.25, 0.25 * (swapins - 50.0) / 250.0)
    psi_full = max(0.0, _safe_float(b.get("slice_psi_full_avg10"), 0.0) or 0.0)
    if psi_full > 5.0:
        pressure_penalty += min(0.50, 0.50 * (psi_full - 5.0) / 45.0)
    pressure_penalty = min(0.75, pressure_penalty)

    affinity_bonus = 0.0
    if isinstance(required_caps, (list, tuple, set, frozenset)):
        req_cap_set = {c.strip().lower() for c in required_caps if isinstance(c, str) and c.strip()}
    else:
        req_cap_set = set()
    if req_cap_set & HEAVY_CAPS and cap_gb >= 32.0:
        affinity_bonus = 0.25
    elif (
        kind in BACKGROUND_LINUX_KINDS
        and not req_cap_set
        and host_os == "linux"
        and not h.get("interactive_candidate")
    ):
        affinity_bonus = 0.15

    score = (
        free_ratio * 2.0
        + load_headroom * 1.0
        + mem_headroom * 1.0
        + (WARM_REPO_BONUS if warm_repo else 0.0)
        + affinity_bonus
        - pressure_penalty
    )
    return round(score, 4) if math.isfinite(score) else 0.0


_CLAUDE_CLI_ALIASES = frozenset({"opus", "sonnet", "haiku", "fable"})
_EFFORT_SUFFIX_RE = re.compile(r"-(?:low|medium|high|max|xhigh)$", re.IGNORECASE)


def _catalog_matches_model(models: list[Any], model_spec: str) -> bool:
    tok = model_spec.split()[0].strip()
    if not tok or tok.lower() in _CLAUDE_CLI_ALIASES:
        return True
    bare_tok = tok.split("/")[-1]
    stripped_tok = _EFFORT_SUFFIX_RE.sub("", bare_tok)
    if "*" in tok or "?" in tok:
        # Match version-only wildcards (* = dotted digits, ? = single digit) per bin/model_family.py.
        pat_str = "^" + re.escape(bare_tok).replace(r"\*", r"[0-9]+(?:\.[0-9]+)*").replace(r"\?", r"[0-9]") + "$"
        pat = re.compile(pat_str)
        return any(
            pat.match(str(m)) is not None or pat.match(str(m).split("/")[-1]) is not None
            for m in models
        )
    for m in models:
        ms = str(m)
        ms_bare = ms.split("/")[-1]
        if ms == tok or ms_bare == bare_tok or (stripped_tok and ms_bare == stripped_tok):
            return True
    return False


def host_supports_provider(
    beacon: dict[str, Any],
    provider: str,
    *,
    mcp_profile: str | None = None,
    model_family: str | None = None,
    is_remote: bool = False,
) -> tuple[bool, str]:
    avail = beacon.get("providers_available")
    if isinstance(avail, list) and avail:
        if provider not in avail:
            return False, f"provider_unavailable:{provider}"
    elif is_remote:
        return False, f"provider_inventory_empty:{provider}"
    if mcp_profile:
        raw_mcps = beacon.get("mcp_profiles")
        mcps = raw_mcps if isinstance(raw_mcps, list) else []
        if mcp_profile not in mcps and (not isinstance(avail, list) or mcp_profile not in avail):
            return False, f"mcp_unavailable:{mcp_profile}"
    if model_family:
        cats = beacon.get("provider_catalogs")
        if isinstance(cats, dict) and isinstance(cats.get(provider), dict):
            models = cats[provider].get("models")
            if isinstance(models, list) and models:
                if not _catalog_matches_model(models, model_family):
                    tok = model_family.split()[0].strip()
                    return False, f"model_unavailable:{provider}/{tok}"
    return True, "ok"


def _resolve_caller_rpc_ready(explicit: bool | None) -> bool:
    """True iff caller has a live, trusted, accepting `coord.sock` for Phase 2C Core NATS RPC."""
    if explicit is not None:
        return bool(explicit)
    import socket  # noqa: PLC0415
    import stat  # noqa: PLC0415

    try:
        import ade_fleet_state as _fs  # noqa: PLC0415

        sock_path = _fs.resolve_coord_sock()
        if sock_path is None:
            return False
        pst = os.lstat(sock_path.parent)
        if stat.S_ISLNK(pst.st_mode) or not stat.S_ISDIR(pst.st_mode) or pst.st_uid != os.geteuid():
            return False
        sst = os.lstat(sock_path)
        if stat.S_ISLNK(sst.st_mode) or not stat.S_ISSOCK(sst.st_mode) or sst.st_uid != os.geteuid():
            return False
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(0.2)
            sock.connect(str(sock_path))
            return True
        finally:
            sock.close()
    except Exception:  # noqa: BLE001 - fail closed when daemon is stopped or socket is stale
        return False


def _normalize_caps(required_caps: Any) -> tuple[set[str], bool]:
    if required_caps is None:
        return set(), False
    if not isinstance(required_caps, (list, tuple, set, frozenset)):
        return set(), True
    caps: set[str] = set()
    invalid = False
    for item in required_caps:
        if isinstance(item, str) and item and item == item.strip() and not _has_bad_str_chars(item):
            caps.add(item)
        else:
            invalid = True
    return caps, invalid


def filter_candidate_hosts(
    snapshot: dict[str, Any],
    *,
    caller_host: str,
    caller_os: str | None = None,
    requested_host: str = "auto",
    required_os: str = "any",
    required_caps: list[str] | None = None,
    repo_private: bool | None = True,
    online_server_ids: set[str] | None = None,
    extra_reserved_by_host: dict[str, int] | None = None,
    caller_rpc_ready: bool | None = None,
    now_ts: float | None = None,
) -> tuple[list[tuple[dict[str, Any], dict[str, Any], str]], dict[str, list[str]]]:
    """Return `(eligible_list, rejected_reasons)` where each eligible item is `(host_cfg, beacon, tier)`."""
    eligible: list[tuple[dict[str, Any], dict[str, Any], str]] = []
    rejected: dict[str, list[str]] = {}
    if not _is_valid_host_name(caller_host):
        rejected["<invalid>"] = ["invalid_caller_host"]
        return eligible, rejected
    if not isinstance(requested_host, str):
        rejected["<invalid>"] = ["invalid_requested_host"]
        return eligible, rejected
    if requested_host not in ("auto", "local") and not _is_valid_host_name(requested_host):
        bad_key = requested_host if (requested_host and not _has_bad_str_chars(requested_host)) else "<invalid>"
        rejected[bad_key] = ["invalid_requested_host"]
        return eligible, rejected

    t = time.time() if now_ts is None else _safe_float(now_ts)
    if t is None:
        bad_key = requested_host if requested_host not in ("auto", "local") else "<clock>"
        rejected[bad_key] = ["invalid_now_ts"]
        return eligible, rejected

    snap = snapshot if isinstance(snapshot, dict) else {}
    settings = snap.get("settings") if isinstance(snap.get("settings"), dict) else {}
    hosts = snap.get("hosts") if isinstance(snap.get("hosts"), dict) else {}
    beacons = snap.get("beacons") if isinstance(snap.get("beacons"), dict) else {}
    interactive_host = snap.get("interactive_host") if isinstance(snap.get("interactive_host"), str) else ""
    stale_s = _safe_float(settings.get("beacon_stale_seconds"), DEFAULT_STALE_S)
    if stale_s is None or stale_s <= 0:
        stale_s = DEFAULT_STALE_S
    skew_s = _safe_float(settings.get("beacon_future_skew_seconds"), DEFAULT_FUTURE_SKEW_S)
    if skew_s is None or skew_s < 0:
        skew_s = DEFAULT_FUTURE_SKEW_S
    req_os_invalid = (
        not isinstance(required_os, str)
        or not required_os
        or required_os != required_os.strip()
        or _has_bad_str_chars(required_os)
    )
    req_caps, req_caps_invalid = _normalize_caps(required_caps)
    online_set = (
        {
            s
            for s in online_server_ids
            if isinstance(s, str) and s and s == s.strip() and not _has_bad_str_chars(s) and len(s) <= _MAX_SERVER_ID_LEN
        }
        if isinstance(online_server_ids, (set, frozenset, list, tuple))
        else None
    )
    extra_map = extra_reserved_by_host if isinstance(extra_reserved_by_host, dict) else {}
    c_os = (
        caller_os
        if (isinstance(caller_os, str) and caller_os and not _has_bad_str_chars(caller_os))
        else ("macos" if platform.system().lower() == "darwin" else platform.system().lower())
    ).lower()

    if requested_host not in ("auto", "local") and requested_host not in hosts:
        rejected[requested_host] = ["unknown_host"]
        return eligible, rejected

    for name, hcfg in sorted((k, v) for k, v in hosts.items() if isinstance(k, str)):
        if requested_host not in ("auto", "local") and name != requested_host:
            continue
        if requested_host == "local" and name != caller_host:
            continue
        if not _is_valid_host_name(name) or not isinstance(hcfg, dict):
            bad_key = name if not _has_bad_str_chars(name) else "<invalid>"
            rejected[bad_key] = ["malformed_host_entry"]
            continue

        reasons: list[str] = []
        if not hcfg.get("eligible_workers", False):
            reasons.append("not_eligible_workers")

        is_local = name == caller_host
        srv_id = hcfg.get("server_id")
        if not is_local:
            if not isinstance(srv_id, str) or not srv_id.strip():
                reasons.append("missing_server_id")
            elif _has_bad_str_chars(srv_id) or srv_id != srv_id.strip() or len(srv_id) > _MAX_SERVER_ID_LEN:
                reasons.append("invalid_server_id")
            elif online_set is None:
                reasons.append("peer_status_unknown")
            elif srv_id not in online_set:
                reasons.append("peer_offline")

        # Phase 1B / 2C launch transport gate: Linux-origin (vps-hub) stays local unless the target beacon
        # advertises `rpc_exec_ready: true` AND caller has live Core NATS RPC (`coord.sock`).
        beacon_for_transport = beacons.get(name) if isinstance(beacons.get(name), dict) else {}
        if not is_local:
            if c_os != "macos":
                if not (
                    beacon_for_transport.get("rpc_exec_ready") is True
                    and _resolve_caller_rpc_ready(caller_rpc_ready)
                ):
                    reasons.append("no_phase1_transport_from_linux")
            elif not (hcfg.get("ssh_alias") or hcfg.get("ssh_target")):
                if not (
                    beacon_for_transport.get("rpc_exec_ready") is True
                    and _resolve_caller_rpc_ready(caller_rpc_ready)
                ):
                    reasons.append("missing_ssh_alias")

        host_os = str(hcfg.get("os") or "").lower()
        if req_os_invalid:
            reasons.append("invalid_required_os")
        elif required_os != "any" and host_os != required_os.lower():
            reasons.append(f"os_mismatch:{host_os}!={required_os}")

        raw_caps = hcfg.get("capabilities")
        host_caps = {x for x in raw_caps if isinstance(x, str)} if isinstance(raw_caps, list) else set()
        if req_caps_invalid:
            reasons.append("invalid_required_cap")
        missing_caps = sorted(req_caps - host_caps)
        if missing_caps:
            reasons.append(f"missing_caps:{','.join(missing_caps)}")

        if repo_private is not False and not hcfg.get("allow_private_repos", False):
            reasons.append("private_repo_disallowed")

        beacon = beacons.get(name)
        if not isinstance(beacon, dict):
            reasons.append("no_beacon")
        else:
            ok_age, why_age = _beacon_age_ok(beacon, t, stale_s, skew_s)
            if not ok_age:
                reasons.append(why_age)
            if beacon.get("admit_workers_ok") is not True:
                bref = beacon.get("refused_reasons")
                if not bref:
                    bref_items = ["admit_refused"]
                elif isinstance(bref, (list, tuple)):
                    cleaned = [
                        tok
                        for x in bref[:_MAX_REFUSED_REASONS]
                        if (tok := _sanitize_reason_token(x))
                    ]
                    if len(bref) > _MAX_REFUSED_REASONS:
                        cleaned.append(f"+{len(bref) - _MAX_REFUSED_REASONS}_more")
                    bref_items = cleaned or ["admit_refused"]
                else:
                    tok = _sanitize_reason_token(bref)
                    bref_items = [tok] if tok else ["admit_refused"]
                reasons.append(f"admit_workers_refused:{','.join(bref_items)}")
            raw_max = beacon.get("max_agents")
            raw_run = beacon.get("running_agents")
            raw_res = beacon.get("reserved_agents")
            max_a = 0 if raw_max is None else _safe_int(raw_max)
            run_a = 0 if raw_run is None else _safe_int(raw_run)
            res_a = 0 if raw_res is None else _safe_int(raw_res)
            if max_a is None or run_a is None or res_a is None or max_a < 0 or run_a < 0 or res_a < 0:
                reasons.append("malformed_beacon")
            else:
                extra_res = max(0, _safe_int(extra_map.get(name, 0), 0) or 0)
                if max_a > 0 and (run_a + res_a + extra_res) >= max_a:
                    reasons.append(f"agents_full:{run_a + res_a + extra_res}/{max_a}")

        if reasons:
            rejected[name] = reasons
            continue

        assert beacon is not None
        is_interactive = (
            name == interactive_host
            or beacon.get("profile") == "interactive"
            or beacon.get("interactive") is True
        )
        tier = "interactive" if is_interactive else "non-interactive"
        eligible.append((hcfg, beacon, tier))

    return eligible, rejected


def _check_local_constraints(
    local_hcfg: dict[str, Any] | None,
    caller_os: str,
    eff_os: str,
    required_caps: list[str] | None,
) -> list[str]:
    """Check whether the local fallback host satisfies explicit OS and capability hard constraints."""
    violations: list[str] = []
    lh = local_hcfg if isinstance(local_hcfg, dict) else {}
    local_os = str(lh.get("os") or caller_os or "").lower()
    if (
        not isinstance(eff_os, str)
        or not eff_os
        or eff_os != eff_os.strip()
        or _has_bad_str_chars(eff_os)
    ):
        violations.append("invalid_required_os")
    elif eff_os != "any" and local_os != eff_os.lower():
        violations.append(f"os_mismatch:{local_os or 'unknown'}!={eff_os}")
    req_caps, req_caps_invalid = _normalize_caps(required_caps)
    if req_caps_invalid:
        violations.append("invalid_required_cap")
    if req_caps:
        raw_caps = lh.get("capabilities")
        local_caps = {x for x in raw_caps if isinstance(x, str)} if isinstance(raw_caps, list) else set()
        missing = sorted(req_caps - local_caps)
        if missing:
            violations.append(f"missing_caps:{','.join(missing)}")
    return violations


def _over_load_ceiling(reasons: list[str] | None) -> bool:
    """True when a host's rejection reasons say its beacon refused new workers for load."""
    for r in reasons or []:
        head, _, tail = str(r).partition(":")
        if head == "admit_workers_refused" and "load" in {x.strip() for x in tail.split(",")}:
            return True
    return False


def _local_fallback_placement(
    *,
    chost: str,
    local_srv: str | None,
    local_hcfg: dict[str, Any] | None,
    caller_os: str,
    eff_os: str,
    required_caps: list[str] | None,
    reason: str,
    rejected: dict[str, list[str]] | None = None,
    selected_service: str | None = None,
    selected_model: str | None = None,
) -> HostPlacement:
    rej = dict(rejected or {})
    over = _over_load_ceiling(rej.get(chost))
    violations = _check_local_constraints(local_hcfg, caller_os, eff_os, required_caps)
    eff_reason = reason
    if over:
        # Every other host was ruled out and the caller's own host is over its load ceiling too:
        # placing the worker here is the pile-on the ceiling exists to stop. Queue or refuse instead.
        return HostPlacement(
            target_host=chost,
            target_server_id=local_srv,
            is_remote=False,
            host_tier="deferred",
            host_reason=f"all_hosts_over_load_ceiling_defer({reason})",
            host_candidates_rejected=rej,
            selected_service=selected_service,
            selected_model=selected_model,
            constraint_warnings=violations,
            deferred=True,
        )
    if violations:
        eff_reason = f"{reason};constraint_unsatisfied:{','.join(violations)}"
        existing = list(rej.get(chost) or [])
        for v in violations:
            if v not in existing:
                existing.append(v)
        rej[chost] = existing
    return HostPlacement(
        target_host=chost,
        target_server_id=local_srv,
        is_remote=False,
        host_tier="local",
        host_reason=eff_reason,
        host_candidates_rejected=rej,
        selected_service=selected_service,
        selected_model=selected_model,
        constraint_warnings=violations,
    )


def _select_heavy_host(
    eligible: list[tuple[dict[str, Any], dict[str, Any], str]],
    candidates: list[dict[str, Any]],
    *,
    caller_host: str,
    mcp_profile: str | None,
    rejected: dict[str, list[str]],
) -> HostPlacement | None:
    # Preserve the planner's candidate order for a given host.
    for host, beacon, tier in sorted(
        eligible, key=lambda row: (*heavy_host_sort_key(row[0], row[1]), row[0]["name"])
    ):
        provider_reasons = []
        for candidate in candidates:
            ok, reason = host_supports_provider(
                beacon,
                str(candidate.get("provider") or ""),
                mcp_profile=mcp_profile,
                model_family=str(candidate.get("model") or "") or None,
                is_remote=host["name"] != caller_host,
            )
            if ok:
                return HostPlacement(
                    target_host=host["name"],
                    target_server_id=host.get("server_id"),
                    is_remote=host["name"] != caller_host,
                    host_tier=tier,
                    host_reason=(
                        f"memory_heavy_preferred({host['name']})"
                        if host.get("memory_preferred") is True
                        else "memory_heavy_fallback:no_eligible_memory_preferred_host"
                    ),
                    host_candidates_rejected=rejected,
                    selected_service=candidate.get("service"),
                    selected_model=candidate.get("model"),
                )
            provider_reasons.append(reason)
        rejected[host["name"]] = list(dict.fromkeys(provider_reasons))
    return None


def select_host_for_slice(
    *,
    kind: str,
    mem: str = "normal",
    ranked_candidates: list[dict[str, Any]],
    snapshot: dict[str, Any],
    caller_host: str | None = None,
    caller_os: str | None = None,
    requested_host: str = "auto",
    requested_os: str | None = None,
    required_caps: list[str] | None = None,
    repo_private: bool | None = True,
    mcp_profile: str | None = None,
    online_server_ids: set[str] | None = None,
    extra_reserved_by_host: dict[str, int] | None = None,
    repo_name: str | None = None,
    caller_rpc_ready: bool | None = None,
    now_ts: float | None = None,
) -> HostPlacement:
    """Jointly pick `(service, host)` honoring frontier pool primacy and `max_host_rank_tradeoff`."""
    chost = local_host_name() if caller_host is None else caller_host
    if not _is_valid_host_name(chost):
        return HostPlacement(
            target_host="",
            target_server_id=None,
            is_remote=False,
            host_tier="deferred",
            host_reason="invalid_caller_host",
            host_candidates_rejected={"<invalid>": ["invalid_caller_host"]},
            deferred=True,
        )
    c_os = (
        caller_os
        if (isinstance(caller_os, str) and caller_os and not _has_bad_str_chars(caller_os))
        else ("macos" if platform.system().lower() == "darwin" else platform.system().lower())
    ).lower()
    snap = snapshot if isinstance(snapshot, dict) else {}
    settings = snap.get("settings") if isinstance(snap.get("settings"), dict) else {}
    hosts = snap.get("hosts") if isinstance(snap.get("hosts"), dict) else {}
    local_hcfg = hosts.get(chost) if isinstance(hosts.get(chost), dict) else None
    local_srv = (local_hcfg or {}).get("server_id")
    eff_os = requested_os if requested_os is not None else ("macos" if kind == "ui-automation" else "any")
    ranked_candidates = (
        [c for c in ranked_candidates if isinstance(c, dict)]
        if isinstance(ranked_candidates, (list, tuple))
        else []
    )

    def fallback_reason(reason: str) -> str:
        return f"memory_heavy_fallback:{reason}" if mem == "heavy" else reason

    if not isinstance(requested_host, str) or (
        requested_host not in ("auto", "local") and not _is_valid_host_name(requested_host)
    ):
        bad_key = (
            requested_host
            if (isinstance(requested_host, str) and requested_host and not _has_bad_str_chars(requested_host))
            else "<invalid>"
        )
        return _local_fallback_placement(
            chost=chost,
            local_srv=local_srv,
            local_hcfg=local_hcfg,
            caller_os=c_os,
            eff_os=eff_os,
            required_caps=required_caps,
            reason=fallback_reason("invalid_requested_host"),
            rejected={bad_key: ["invalid_requested_host"]},
        )

    if requested_host == "local":
        return _local_fallback_placement(
            chost=chost,
            local_srv=local_srv,
            local_hcfg=local_hcfg,
            caller_os=c_os,
            eff_os=eff_os,
            required_caps=required_caps,
            reason=fallback_reason("pinned_local"),
        )

    if settings.get("enabled") is not True and requested_host == "auto":
        return _local_fallback_placement(
            chost=chost,
            local_srv=local_srv,
            local_hcfg=local_hcfg,
            caller_os=c_os,
            eff_os=requested_os if requested_os is not None else "any",
            required_caps=required_caps,
            reason=fallback_reason("fleet_disabled"),
        )

    eligible, rejected = filter_candidate_hosts(
        snap,
        caller_host=chost,
        caller_os=c_os,
        requested_host=requested_host,
        required_os=eff_os,
        required_caps=required_caps,
        repo_private=repo_private,
        online_server_ids=online_server_ids,
        extra_reserved_by_host=extra_reserved_by_host,
        caller_rpc_ready=caller_rpc_ready,
        now_ts=now_ts,
    )

    if not eligible or not ranked_candidates:
        return _local_fallback_placement(
            chost=chost,
            local_srv=local_srv,
            local_hcfg=local_hcfg,
            caller_os=c_os,
            eff_os=eff_os,
            required_caps=required_caps,
            reason=fallback_reason(
                "no_eligible_fleet_host_fallback_local" if requested_host == "auto"
                else f"requested_host_ineligible:{requested_host}"
            ),
            rejected=rejected,
        )

    if mem == "heavy":
        primary = ranked_candidates[0]
        if kind == "frontier":
            candidates = [primary]
        elif kind in RANK_BOUNDED_KINDS:
            raw_primary_rank = _safe_int(primary.get("rank"), 999)
            primary_rank = 999 if raw_primary_rank is None else raw_primary_rank
            max_tradeoff = _safe_int(settings.get("max_host_rank_tradeoff"), DEFAULT_MAX_RANK_TRADEOFF)
            if max_tradeoff is None or max_tradeoff < 0:
                max_tradeoff = DEFAULT_MAX_RANK_TRADEOFF
            candidates = [primary]
            for candidate in ranked_candidates[1:]:
                raw_cand_rank = _safe_int(candidate.get("rank"), 999)
                cand_rank = 999 if raw_cand_rank is None else raw_cand_rank
                if (cand_rank - primary_rank) <= max_tradeoff:
                    candidates.append(candidate)
        else:
            candidates = ranked_candidates
        placement = _select_heavy_host(
            eligible, candidates, caller_host=chost, mcp_profile=mcp_profile, rejected=rejected
        )
        if placement is not None:
            return placement
        return _local_fallback_placement(
            chost=chost,
            local_srv=local_srv,
            local_hcfg=local_hcfg,
            caller_os=c_os,
            eff_os=eff_os,
            required_caps=required_caps,
            reason=fallback_reason("no_matching_provider_on_eligible_hosts_fallback_local"),
            rejected=rejected,
            selected_service=primary.get("service"),
            selected_model=primary.get("model"),
        )

    extra_map = extra_reserved_by_host if isinstance(extra_reserved_by_host, dict) else {}

    # 1. FRONTIER: 100% pool-primary (never downgrade winning frontier model to avoid interactive Mac).
    if kind == "frontier":
        winner = ranked_candidates[0]
        prov = str(winner.get("provider") or "")
        mfam = str(winner.get("model") or "") or None
        t1: list[tuple[float, dict[str, Any], dict[str, Any]]] = []
        t2: list[tuple[float, dict[str, Any], dict[str, Any]]] = []
        for hcfg, beacon, tier in eligible:
            ok_p, why_p = host_supports_provider(
                beacon, prov, mcp_profile=mcp_profile, model_family=mfam, is_remote=(hcfg["name"] != chost)
            )
            if not ok_p:
                rejected.setdefault(hcfg["name"], []).append(why_p)
                continue
            cap = _capacity_score(
                beacon,
                hcfg,
                warm_repo=_has_warm_repo(beacon, repo_name),
                extra_reserved=extra_map.get(hcfg["name"], 0),
                kind=kind,
                required_caps=required_caps,
            )
            (t1 if tier == "non-interactive" else t2).append((cap, hcfg, beacon))
        if t1:
            t1.sort(key=lambda x: (-x[0], x[1]["name"]))
            cap, hcfg, _b = t1[0]
            return HostPlacement(
                target_host=hcfg["name"],
                target_server_id=hcfg.get("server_id"),
                is_remote=hcfg["name"] != chost,
                host_tier="non-interactive",
                host_reason=f"frontier_pool_primary_tier1(cap={cap})",
                host_candidates_rejected=rejected,
                selected_service=winner.get("service"),
                selected_model=winner.get("model"),
            )
        if t2:
            t2.sort(key=lambda x: (-x[0], x[1]["name"]))
            cap, hcfg, _b = t2[0]
            return HostPlacement(
                target_host=hcfg["name"],
                target_server_id=hcfg.get("server_id"),
                is_remote=hcfg["name"] != chost,
                host_tier="interactive",
                host_reason=f"frontier_pool_primary_tier2_spillover(cap={cap})",
                host_candidates_rejected=rejected,
                selected_service=winner.get("service"),
                selected_model=winner.get("model"),
            )
        return _local_fallback_placement(
            chost=chost,
            local_srv=local_srv,
            local_hcfg=local_hcfg,
            caller_os=c_os,
            eff_os=eff_os,
            required_caps=required_caps,
            reason="frontier_no_host_with_winning_pool_fallback_local",
            rejected=rejected,
            selected_service=winner.get("service"),
            selected_model=winner.get("model"),
        )

    # 2. Non-frontier kinds: preserve plan()'s primary service (plan_order=0) within each tier;
    # only consider a Tier-1 alternative (plan_order > 0) when the primary has no Tier-1 host,
    # bounded by max_host_rank_tradeoff for quality-sensitive kinds.
    max_tradeoff = _safe_int(settings.get("max_host_rank_tradeoff"), DEFAULT_MAX_RANK_TRADEOFF)
    if max_tradeoff is None or max_tradeoff < 0:
        max_tradeoff = DEFAULT_MAX_RANK_TRADEOFF
    tier1_pairs: list[tuple[int, int, float, dict[str, Any], dict[str, Any]]] = []
    tier2_pairs: list[tuple[int, int, float, dict[str, Any], dict[str, Any]]] = []

    for plan_order, cand in enumerate(ranked_candidates):
        rank = _safe_int(cand.get("rank"), 999)
        if rank is None:
            rank = 999
        prov = str(cand.get("provider") or "")
        mfam = str(cand.get("model") or "") or None
        for hcfg, beacon, tier in eligible:
            ok_p, _why_p = host_supports_provider(
                beacon, prov, mcp_profile=mcp_profile, model_family=mfam, is_remote=(hcfg["name"] != chost)
            )
            if not ok_p:
                continue
            cap = _capacity_score(
                beacon,
                hcfg,
                warm_repo=_has_warm_repo(beacon, repo_name),
                extra_reserved=extra_map.get(hcfg["name"], 0),
                kind=kind,
                required_caps=required_caps,
            )
            entry = (plan_order, rank, -cap, cand, hcfg)
            (tier1_pairs if tier == "non-interactive" else tier2_pairs).append(entry)

    # Order within each tier by plan_order first (preserving plan()'s quota/pressure/wave-cap choice),
    # then capacity descending, then host name for determinism.
    tier1_pairs.sort(key=lambda x: (x[0], x[2], x[4]["name"]))
    tier2_pairs.sort(key=lambda x: (x[0], x[2], x[4]["name"]))

    best_t1 = tier1_pairs[0] if tier1_pairs else None
    best_t2 = tier2_pairs[0] if tier2_pairs else None
    primary_cand = ranked_candidates[0]
    primary_rank = _safe_int(primary_cand.get("rank"), 999)
    if primary_rank is None:
        primary_rank = 999

    if best_t1 is not None:
        t1_ord, t1_rank, neg_cap, cand, hcfg = best_t1
        if t1_ord > 0 and kind in RANK_BOUNDED_KINDS:
            baseline_rank = best_t2[1] if (best_t2 is not None and best_t2[0] == 0) else primary_rank
            if (t1_rank - baseline_rank) > max_tradeoff:
                if best_t2 is not None and (best_t2[0] == 0 or (best_t2[1] - primary_rank) <= max_tradeoff):
                    _t2_ord, t2_rank, _t2_neg_cap, t2_cand, t2_hcfg = best_t2
                    return HostPlacement(
                        target_host=t2_hcfg["name"],
                        target_server_id=t2_hcfg.get("server_id"),
                        is_remote=t2_hcfg["name"] != chost,
                        host_tier="interactive",
                        host_reason=f"rank_tradeoff_exceeded(t1_r{t1_rank}-t2_r{t2_rank}>{max_tradeoff})",
                        host_candidates_rejected=rejected,
                        selected_service=t2_cand.get("service"),
                        selected_model=t2_cand.get("model"),
                    )
                return _local_fallback_placement(
                    chost=chost,
                    local_srv=local_srv,
                    local_hcfg=local_hcfg,
                    caller_os=c_os,
                    eff_os=eff_os,
                    required_caps=required_caps,
                    reason=f"rank_tradeoff_exceeded_fallback_local(t1_r{t1_rank}-p_r{primary_rank}>{max_tradeoff})",
                    rejected=rejected,
                    selected_service=primary_cand.get("service"),
                    selected_model=primary_cand.get("model"),
                )
        return HostPlacement(
            target_host=hcfg["name"],
            target_server_id=hcfg.get("server_id"),
            is_remote=hcfg["name"] != chost,
            host_tier="non-interactive",
            host_reason=f"tier1_non_interactive(r{t1_rank},cap={-neg_cap})",
            host_candidates_rejected=rejected,
            selected_service=cand.get("service"),
            selected_model=cand.get("model"),
        )

    if best_t2 is not None:
        t2_ord, t2_rank, neg_cap, cand, hcfg = best_t2
        if t2_ord > 0 and kind in RANK_BOUNDED_KINDS and (t2_rank - primary_rank) > max_tradeoff:
            return _local_fallback_placement(
                chost=chost,
                local_srv=local_srv,
                local_hcfg=local_hcfg,
                caller_os=c_os,
                eff_os=eff_os,
                required_caps=required_caps,
                reason=f"rank_tradeoff_exceeded_tier2_fallback_local(t2_r{t2_rank}-p_r{primary_rank}>{max_tradeoff})",
                rejected=rejected,
                selected_service=primary_cand.get("service"),
                selected_model=primary_cand.get("model"),
            )
        return HostPlacement(
            target_host=hcfg["name"],
            target_server_id=hcfg.get("server_id"),
            is_remote=hcfg["name"] != chost,
            host_tier="interactive",
            host_reason=f"tier2_interactive_spillover(r{t2_rank},cap={-neg_cap})",
            host_candidates_rejected=rejected,
            selected_service=cand.get("service"),
            selected_model=cand.get("model"),
        )

    return _local_fallback_placement(
        chost=chost,
        local_srv=local_srv,
        local_hcfg=local_hcfg,
        caller_os=c_os,
        eff_os=eff_os,
        required_caps=required_caps,
        reason="no_matching_provider_on_eligible_hosts_fallback_local",
        rejected=rejected,
    )


def inject_target_host_flag(dispatch: str | None, target_host: str) -> str | None:
    """Insert `--target-host <target_host>` into an `ade-worker-run ... -- ...` dispatch string."""
    if dispatch is None or dispatch == "":
        return dispatch
    if not isinstance(dispatch, str) or _has_bad_str_chars(dispatch):
        return None
    if target_host is None or target_host == "":
        return dispatch
    if not _is_valid_host_name(target_host):
        raise ValueError("invalid target_host")
    if "--target-host" in dispatch:
        return dispatch
    quoted = shlex.quote(target_host)
    marker = " -- "
    if marker in dispatch:
        head, tail = dispatch.split(marker, 1)
        return f"{head} --target-host {quoted}{marker}{tail}"
    return f"{dispatch} --target-host {quoted}"
