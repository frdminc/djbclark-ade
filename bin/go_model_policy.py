"""Shared Go cost policy for routing and ACP entry points; no provider calls.

The JSON is also consumed directly by the native OpenCode plugin. A low monthly
cap alone is not a cost classification: inexpensive Luna remains routine.
"""
from __future__ import annotations

import errno
import json
import math
import os
from pathlib import Path
import re
import stat
import sys
from typing import Any
import unicodedata

_LIB_DIR = str(Path(__file__).resolve().parents[1] / "lib")
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)

from ade_diag_redact import (
    DEFAULT_MAX_LEN as _DEFAULT_DIAG_LEN,
    REDACTED as _REDACT,
    sanitize_diagnostic as _shared_sanitize_diagnostic,
)

POLICY_PATH = Path(__file__).resolve().parents[1] / "config/go-model-policy.json"

MAX_POLICY_BYTES = 1024 * 1024
MAX_PATH_LEN = 4096
MAX_MODEL_LEN = 256
MAX_CONTEXT_LEN = 64
MAX_JSON_INT_DIGITS = 1000
MAX_DIAGNOSTIC_LEN = _DEFAULT_DIAG_LEN
_MAX_CONTEXT_INT_BITS = 1024

_UNSAFE_UNICODE_CATS = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_CONTEXT_RE = re.compile(r"([0-9]+(?:\.[0-9]+)?)([km]?)", re.ASCII)
_MODEL_PREFIX = "opencode-go/"


def _has_unsafe_chars(text: str) -> bool:
    if text.isascii():
        return any(ord(ch) <= 0x1F or ord(ch) == 0x7F for ch in text)
    return any(unicodedata.category(ch) in _UNSAFE_UNICODE_CATS for ch in text)


def _has_path_unsafe_chars(text: str) -> bool:
    return _has_unsafe_chars(text)


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_strict_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _truncate_safe(text: str, max_chars: int, max_bytes: int | None = None) -> str:
    """Truncate without splitting UTF-8 characters, combining sequences, or [REDACTED]."""
    if max_chars <= 0 or (max_bytes is not None and max_bytes <= 0):
        return ""
    if len(text) <= max_chars and (
        max_bytes is None or len(text.encode("utf-8", errors="replace")) <= max_bytes
    ):
        return text
    ellipsis = "..." if max_chars >= 3 and (max_bytes is None or max_bytes >= 3) else ""
    char_budget = max_chars - len(ellipsis)
    byte_budget = (max_bytes - len(ellipsis)) if max_bytes is not None else None
    limit = min(len(text), char_budget)
    if byte_budget is None:
        cut = limit
    else:
        used_bytes = 0
        cut = 0
        while cut < limit:
            ch_bytes = len(text[cut].encode("utf-8", errors="replace"))
            if used_bytes + ch_bytes > byte_budget:
                break
            used_bytes += ch_bytes
            cut += 1
    # Never cut through a combining sequence.
    while cut > 0 and cut < len(text) and unicodedata.combining(text[cut]):
        cut -= 1
    # Never leave a partial `[REDACTED]` marker (search window extends past `cut`).
    red_len = len(_REDACT)
    win_start = max(0, cut - red_len + 1)
    win_end = min(len(text), cut + red_len)
    red_pos = text.rfind(_REDACT, win_start, win_end)
    if red_pos != -1 and red_pos < cut < red_pos + red_len:
        cut = red_pos
    return text[:cut] + ellipsis


def _sanitize_diagnostic(text: object, max_len: int = MAX_DIAGNOSTIC_LEN) -> str:
    """Delegate diagnostic redaction and sanitization to shared `lib/ade_diag_redact.py`."""
    return _shared_sanitize_diagnostic(text, max_len=max_len, single_line=True)


def _safe_repr(value: object, max_len: int = MAX_MODEL_LEN) -> str:
    if isinstance(value, str):
        return repr(_sanitize_diagnostic(value, max_len=max_len))
    return repr(_sanitize_diagnostic(repr(value), max_len=max_len))


def _validate_policy_path(path: Path | str) -> str:
    raw = os.fspath(path)
    if not isinstance(raw, str) or not raw:
        raise ValueError("invalid policy path")
    if len(raw) > MAX_PATH_LEN or _has_path_unsafe_chars(raw):
        raise ValueError("invalid policy path")
    if len(raw.encode("utf-8")) > MAX_PATH_LEN:
        raise ValueError("invalid policy path")
    return raw


def _read_regular_utf8(path: Path | str, max_bytes: int = MAX_POLICY_BYTES) -> str:
    raw = _validate_policy_path(path)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(raw, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError("policy path must not be a symlink") from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("policy path must be a regular file")
        if st.st_size > max_bytes:
            raise ValueError(f"policy file exceeds {max_bytes} bytes")
        chunks: list[bytes] = []
        total = 0
        while total <= max_bytes:
            chunk = os.read(fd, min(65536, max_bytes + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > max_bytes:
            raise ValueError(f"policy file exceeds {max_bytes} bytes")
    finally:
        os.close(fd)
    return b"".join(chunks).decode("utf-8", errors="strict")


def _parse_int_strict(raw: str) -> int:
    digits = raw[1:] if raw.startswith(("-", "+")) else raw
    if len(digits) > MAX_JSON_INT_DIGITS:
        raise ValueError("JSON integer exceeds maximum digit count")
    return int(raw)


def _parse_float_strict(raw: str) -> float:
    if len(raw) > MAX_JSON_INT_DIGITS:
        raise ValueError("JSON number exceeds maximum length")
    val = float(raw)
    if not math.isfinite(val):
        raise ValueError("JSON number must be finite")
    return val


def _reject_json_constant(raw: str) -> Any:
    raise ValueError(f"non-standard JSON constant {_safe_repr(raw, max_len=32)} is not allowed")


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if _has_unsafe_chars(key):
            raise ValueError("JSON object key contains forbidden characters")
        if key in out:
            raise ValueError("duplicate key in JSON object")
        out[key] = value
    return out


def _load_json_strict(text: str, max_bytes: int = MAX_POLICY_BYTES) -> Any:
    if not isinstance(text, str):
        raise ValueError("JSON input must be text")
    if len(text) > max_bytes or len(text.encode("utf-8", errors="strict")) > max_bytes:
        raise ValueError(f"JSON input exceeds {max_bytes} bytes")
    try:
        return json.loads(
            text,
            object_pairs_hook=_no_duplicate_keys,
            parse_int=_parse_int_strict,
            parse_float=_parse_float_strict,
            parse_constant=_reject_json_constant,
        )
    except RecursionError as exc:
        raise ValueError("JSON nesting depth exceeded") from exc


def _validate_model_list(items: Any, field: str) -> list[str]:
    if not isinstance(items, list):
        raise ValueError("invalid or overlapping Go model classifications")
    for item in items:
        if (
            not isinstance(item, str)
            or not item
            or len(item) > MAX_MODEL_LEN
            or not item.isascii()
            or _has_unsafe_chars(item)
            or any(ch.isspace() for ch in item)
        ):
            raise ValueError(f"invalid Go model entry in {field}")
    return items


def _validate_policy_data(data: Any) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise ValueError("Go model policy must be a JSON object")
    if "routine_models" not in data or "advisory_models" not in data:
        raise ValueError("invalid or overlapping Go model classifications")
    routine = _validate_model_list(data["routine_models"], "routine_models")
    advisory = _validate_model_list(data["advisory_models"], "advisory_models")
    if {m.lower() for m in routine} & {m.lower() for m in advisory}:
        raise ValueError("invalid or overlapping Go model classifications")
    if "advisory_timeout_seconds" in data:
        val = data["advisory_timeout_seconds"]
        if not _is_strict_number(val) or val <= 0:
            raise ValueError("invalid advisory_timeout_seconds in Go model policy")
    for int_field in (
        "advisory_context_tokens",
        "minimum_growth_tokens",
        "compact_cooldown_seconds",
        "handoff_after_compactions",
        "handoff_cooldown_seconds",
        "handoff_max_wakes",
    ):
        if int_field in data:
            val = data[int_field]
            if not _is_strict_int(val) or val <= 0:
                raise ValueError(f"invalid {int_field} in Go model policy")
    for map_field in ("routine_context", "advisory_context"):
        if map_field in data:
            mapping = data[map_field]
            if not isinstance(mapping, dict) or not all(
                isinstance(k, str) and _is_strict_int(v) and v > 0 for k, v in mapping.items()
            ):
                raise ValueError(f"invalid {map_field} in Go model policy")
    return data


def policy() -> dict[str, Any]:
    raw = _read_regular_utf8(POLICY_PATH)
    data = _load_json_strict(raw)
    return _validate_policy_data(data)


def classification(model: Any) -> str | None:
    if not isinstance(model, str):
        return None
    if len(model) < len(_MODEL_PREFIX):
        return None
    prefix = model[: len(_MODEL_PREFIX)]
    if not prefix.isascii() or prefix.lower() != _MODEL_PREFIX:
        return None
    if len(model) > MAX_MODEL_LEN or _has_unsafe_chars(model):
        return "unclassified"
    name = model[len(_MODEL_PREFIX) :]
    if not name or not name.isascii() or any(ch.isspace() for ch in name):
        return "unclassified"
    name_low = name.lower()
    data = policy()
    if name_low in data["routine_models"]:
        return "routine"
    if name_low in data["advisory_models"]:
        return "advisory"
    return "unclassified"


def context_tokens(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        if value < 0 or value.bit_length() > _MAX_CONTEXT_INT_BITS:
            return None
        try:
            result = float(value)
        except OverflowError:
            return None
        return result if math.isfinite(result) else None
    if isinstance(value, float):
        return value if math.isfinite(value) and value >= 0 else None
    if not isinstance(value, str):
        return None
    if not value or len(value) > MAX_CONTEXT_LEN or not value.isascii() or _has_unsafe_chars(value):
        return None
    match = _CONTEXT_RE.fullmatch(value.lower())
    if not match:
        return None
    try:
        result = float(match[1]) * {"": 1, "k": 1000, "m": 1000000}[match[2]]
    except OverflowError:
        return None
    return result if math.isfinite(result) else None


def refusal(
    model: Any,
    *,
    advisory: Any = False,
    timeout: Any = 0,
    perm: Any = "all",
    context: Any = None,
) -> str | None:
    category = classification(model)
    if category is None or category == "routine":
        return None
    if category == "unclassified":
        return f"Go model {_safe_repr(model)} is unclassified; classify its cost before using it"
    data = policy()
    if not isinstance(advisory, bool) or not advisory:
        return f"Go model {_safe_repr(model)} is advisory-only; use a routine Flash/MiniMax/Luna model for execution"
    if not isinstance(perm, str) or perm != "read-only":
        return "Go advisory use requires --perm read-only"
    timeout_limit = data.get("advisory_timeout_seconds")
    if not _is_strict_number(timeout_limit) or timeout_limit <= 0:
        raise ValueError("invalid advisory_timeout_seconds in Go model policy")
    if not _is_strict_number(timeout) or not 0 < timeout <= timeout_limit:
        return f"Go advisory use requires 0 < --timeout <= {timeout_limit} seconds"
    if context is not None:
        context_limit = data.get("advisory_context_tokens")
        if not _is_strict_int(context_limit) or context_limit <= 0:
            raise ValueError("invalid advisory_context_tokens in Go model policy")
        tokens = context_tokens(context)
        if tokens is None or not 0 < tokens <= context_limit:
            return f"Go advisory --context must be at most {context_limit} tokens"
    return None
