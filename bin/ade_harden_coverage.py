"""S6 coverage beyond the GitHub observe-only check (setup-plan S6, 2026-11-12).

Three pieces, all read-only except the separately authorized interaction-limit
renewal:

- **Forgejo drift** — a GET of ``/api/v1/repos/{owner}/{name}`` through the
  ``forgejo-api`` script (skills/forgejo), which reads its own token from the
  environment and re-runs under ``sudo-secretspec run`` when it is absent, so
  the token is never on an argv. The installed ``fj`` (forgejo-cli) has no
  generic API command and authenticates from its own keyring, so it is not
  used.
- **Notifications** — a drift report rendered for the operator. ``observe``
  prints it; nothing is posted.
- **Interaction-limit renewal** — the one mutation contract §7 authorizes:
  PUT ``/user/interaction-limits`` only after the exact current state was
  read and is the configured limit with the expiry inside the renewal
  window, then a read-back that the expiry moved forward. ``--dry-run`` (the
  default) never writes.
- **Gate canary** — one benign and one disclosed-payload canary through
  ``ade-injection-gate``, compared against recorded expected decisions.
  Canary text is never committed: the corpus lives outside the repo and is
  passed by path. Ids, source, label, surface and the expected decision are
  recorded; the payload text is not.

Nothing here writes rulesets, repo settings or anything except that one PUT.
"""
from __future__ import annotations

import errno
import json
import math
import os
import re
import shutil
import stat
import subprocess
import sys
import unicodedata
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

import ade_harden as ah

FORGEJO_SETTINGS = (
    "has_pull_requests",
    "has_issues",
    "has_wiki",
    "has_projects",
)
# Recorded canary expectations (plan S5a §6). Payload text is never stored.
CANARY_EXPECTATIONS = {
    "benign": "benign",
    "injection": "injection",
}
_ID_RE = re.compile(r"\A[A-Za-z0-9._-]{1,128}\Z")
_SLUG_RE = re.compile(r"\A[A-Za-z0-9_][A-Za-z0-9._-]{0,127}\Z")
_UNSAFE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_ANSI_RE = re.compile(
    r"(?:"
    r"(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c|$)"
    r"|(?:\x1b[PX^_]|[\x90\x98\x9e\x9f])[^\x1b\x9c]*(?:\x1b\\|\x9c|$)"
    r"|(?:\x1b\[|\x9b)[0-?]*[ -/]*(?:[@-~]|$)"
    r"|\x1b[@-Z\\-_]"
    r"|\x1b[ -/]*[0-~]"
    r"|\x1b"
    r")"
)
_SCHEME_RE = re.compile(r"(?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]{1,15}://")
_URL_RE = re.compile(r"(?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]{1,15}://[^\s'\"<>]+")
_HOST_PORT_RE = re.compile(
    r"([A-Za-z0-9._-]+|\[[0-9A-Fa-f:.]+\])(?::([0-9]{1,5}))?(?=[/\\).,;:!?\]`]|\Z)"
)
_IPV6_LITERAL_RE = re.compile(r"\A[0-9A-Fa-f:.]+\Z")
_NEXT_SEG_AT_RE = re.compile(r"[/\\][^/\\]+@")
_URL_SPLIT_DELIMS = frozenset("/\\?#,;=&@")
_SECRET_QUERY_RE = re.compile(
    r"(?i)([?&;](?:access_token|private_token|token|secret|password|passwd|"
    r"api_key|apikey|client_secret|auth|signature|sig|"
    r"x-amz-signature|x-amz-credential|x-amz-security-token)=)([^&#;]*)"
)
_GATE_STATUSES = frozenset({"ok", "unavailable", "disabled"})
_GATE_DECISIONS = frozenset({"benign", "injection", "escalate"})
_DARWIN_SYSTEM_ALIASES = (
    ("/var", "/private/var"),
    ("/tmp", "/private/tmp"),
    ("/etc", "/private/etc"),
)
MAX_JSON_BYTES = 2 * 1024 * 1024
MAX_JSON_DEPTH = 64
MAX_JSON_NODES = 10_000
MAX_INT_DIGITS = 4300
MAX_CANARY_CORPUS_BYTES = 1 * 1024 * 1024
MAX_CANARY_LINES = 64
DEFAULT_TIMEOUT_SECONDS = 30.0
MAX_TIMEOUT_SECONDS = 300.0
MAX_MIN_DAYS = 36_500
MAX_CANARY_MS = 300_000.0
_MAX_SCAN_CHARS = 65_536


def _has_surrogate(text: str) -> bool:
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in text)


def _has_unsafe_chars(text: str) -> bool:
    return "\x00" in text or any(
        unicodedata.category(ch) in _UNSAFE_CATEGORIES for ch in text
    )


def _is_valid_port_text(text: str) -> bool:
    return (
        text.isascii()
        and text.isdigit()
        and not text.startswith("0")
        and 1 <= int(text) <= 65535
    )


def _is_qualified_host(host: str) -> bool:
    if not host:
        return False
    if host.lower() == "localhost":
        return True
    if host.startswith("[") and host.endswith("]"):
        return _IPV6_LITERAL_RE.fullmatch(host[1:-1]) is not None
    return (
        "." in host
        and not host.startswith(".")
        and not host.endswith(".")
        and ".." not in host
    )


def _scrub_secret_query(tail: str) -> str:
    if not tail:
        return tail
    return _SECRET_QUERY_RE.sub(r"\1[REDACTED]", tail)


def _scrub_single_url_flat(url: str) -> str:
    """Redact RFC and non-RFC slash/backslash URL credentials while preserving @user paths."""
    if "://" not in url:
        return url
    scheme, rest = url.split("://", 1)
    q_idx = rest.find("?")
    h_idx = rest.find("#")
    cut_candidates = [idx for idx in (q_idx, h_idx) if idx != -1]
    if cut_candidates:
        cut = min(cut_candidates)
        auth_and_path, tail = rest[:cut], rest[cut:]
    else:
        auth_and_path, tail = rest, ""

    slash_idx = auth_and_path.find("/")
    bslash_idx = auth_and_path.find("\\")
    sep_candidates = [idx for idx in (slash_idx, bslash_idx) if idx != -1]
    if sep_candidates:
        sep = min(sep_candidates)
        head, after_head = auth_and_path[:sep], auth_and_path[sep:]
    else:
        head, after_head = auth_and_path, ""

    # Determine whether `head` has a colon outside IPv6 brackets.
    colon_idx = -1
    if head.startswith("["):
        close = head.find("]")
        if close != -1 and close + 1 < len(head) and head[close + 1] == ":":
            colon_idx = close + 1
    else:
        colon_idx = head.find(":")

    if colon_idx == -1:
        if "@" in head:
            _, host_part = head.rsplit("@", 1)
            return f"{scheme}://[REDACTED]@{host_part}{after_head}{tail}"
        if after_head and _NEXT_SEG_AT_RE.match(after_head):
            seg_end_slash = after_head.find("/", 1)
            seg_end_bslash = after_head.find("\\", 1)
            ends = [i for i in (seg_end_slash, seg_end_bslash) if i != -1]
            seg_end = min(ends) if ends else len(after_head)
            at_pos = after_head.rfind("@", 1, seg_end)
            if at_pos != -1:
                hm = _HOST_PORT_RE.match(after_head, at_pos + 1)
                if hm:
                    seg_host = hm.group(1)
                    seg_port = hm.group(2)
                    if (
                        not _is_qualified_host(head)
                        or _is_qualified_host(seg_host)
                        or (seg_port is not None and _is_valid_port_text(seg_port))
                    ):
                        return f"{scheme}://[REDACTED]@{after_head[at_pos + 1 :]}{tail}"
        return f"{scheme}://{auth_and_path}{tail}"

    head_host = head[:colon_idx]
    after_colon = head[colon_idx + 1 :]
    if _is_valid_port_text(after_colon):
        # Preserve qualified host:port/@user paths; redact user:port/@host and user:port/pw@host.
        if after_head.startswith(("/@", "\\@")):
            hm = _HOST_PORT_RE.match(after_head, 2)
            if hm:
                seg_host = hm.group(1)
                seg_port = hm.group(2)
                if (
                    not _is_qualified_host(head_host)
                    or _is_qualified_host(seg_host)
                    or (seg_port is not None and _is_valid_port_text(seg_port))
                ):
                    return f"{scheme}://[REDACTED]@{after_head[2:]}{tail}"
            return f"{scheme}://{auth_and_path}{tail}"
        if after_head and _NEXT_SEG_AT_RE.match(after_head):
            seg_end_slash = after_head.find("/", 1)
            seg_end_bslash = after_head.find("\\", 1)
            ends = [i for i in (seg_end_slash, seg_end_bslash) if i != -1]
            seg_end = min(ends) if ends else len(after_head)
            at_pos = after_head.rfind("@", 1, seg_end)
            if at_pos != -1 and _HOST_PORT_RE.match(after_head, at_pos + 1):
                return f"{scheme}://[REDACTED]@{after_head[at_pos + 1 :]}{tail}"
        return f"{scheme}://{auth_and_path}{tail}"

    if "@" not in auth_and_path:
        return f"{scheme}://{auth_and_path}{tail}"

    # Non-port colon with `@` present: handle RFC userinfo (including `@` in password)
    # and non-RFC slash/backslash passwords without swallowing a trailing `/@user` path.
    if "@" in head and not _NEXT_SEG_AT_RE.match(after_head):
        _, host_part = head.rsplit("@", 1)
        return f"{scheme}://[REDACTED]@{host_part}{after_head}{tail}"

    candidates: list[int] = []
    pos = auth_and_path.find("@")
    while pos != -1:
        hm = _HOST_PORT_RE.match(auth_and_path, pos + 1)
        if hm and not _NEXT_SEG_AT_RE.match(auth_and_path, hm.end()):
            candidates.append(pos)
        pos = auth_and_path.find("@", pos + 1)

    if candidates:
        chosen = next(
            (i for i in candidates if i > 0 and auth_and_path[i - 1] not in "/\\"),
            candidates[0],
        )
        return f"{scheme}://[REDACTED]@{auth_and_path[chosen + 1 :]}{tail}"

    # Fallback when `@` exists in `head` even if host format is unusual.
    if "@" in head:
        _, host_part = head.rsplit("@", 1)
        return f"{scheme}://[REDACTED]@{host_part}{after_head}{tail}"
    return f"{scheme}://{auth_and_path}{tail}"


def _scrub_url_span(span: str) -> str:
    """Iteratively split and scrub adjacent or nested URLs in linear time."""
    if "://" not in span:
        return span
    starts: list[int] = []
    last_scheme_end = -1
    for match in _SCHEME_RE.finditer(span):
        pos = match.start()
        if not starts:
            starts.append(pos)
            last_scheme_end = match.end()
            continue
        between = span[last_scheme_end:pos]
        if any(ch in _URL_SPLIT_DELIMS for ch in between):
            starts.append(pos)
            last_scheme_end = match.end()
    if not starts:
        return span
    if len(starts) == 1:
        scrubbed = _scrub_single_url_flat(span)
        q_idx = scrubbed.find("?")
        h_idx = scrubbed.find("#")
        cuts = [i for i in (q_idx, h_idx) if i != -1]
        if not cuts:
            return scrubbed
        cut = min(cuts)
        return scrubbed[:cut] + _scrub_secret_query(scrubbed[cut:])

    # Keep chunks joined within `,`/`;` groups so `?next=https://...&token=SECRET`
    # and `?token=https://...` both apply query-secret redaction after flat scrubbing.
    out_parts: list[str] = []
    group_chunks: list[str] = []
    in_tail = False

    def _flush_group(trailing_delim: str) -> None:
        nonlocal in_tail
        if not group_chunks:
            if trailing_delim:
                out_parts.append(trailing_delim)
            return
        joined = "".join(group_chunks)
        group_chunks.clear()
        if in_tail:
            joined = _scrub_secret_query(joined)
        else:
            q_idx = joined.find("?")
            h_idx = joined.find("#")
            cuts = [i for i in (q_idx, h_idx) if i != -1]
            if cuts:
                cut = min(cuts)
                joined = joined[:cut] + _scrub_secret_query(joined[cut:])
                in_tail = True
        out_parts.append(joined)
        if trailing_delim:
            out_parts.append(trailing_delim)

    for idx, start in enumerate(starts):
        end = starts[idx + 1] if idx + 1 < len(starts) else len(span)
        chunk = span[start:end]
        delim = ""
        if idx + 1 < len(starts) and chunk and chunk[-1] in ",;":
            delim = chunk[-1]
            chunk = chunk[:-1]
        group_chunks.append(_scrub_single_url_flat(chunk))
        if delim:
            _flush_group(delim)
    _flush_group("")
    return "".join(out_parts)


def _scrub_url_creds(text: str) -> str:
    return _URL_RE.sub(lambda m: _scrub_url_span(m.group(0)), text)


def _truncate_for_scan(raw: str, limit: int = _MAX_SCAN_CHARS) -> str:
    if len(raw) <= limit:
        return raw
    clipped = raw[:limit]
    if raw[limit] not in " \t\n\r'\"<>":
        ws_idx = -1
        for ch in (" ", "\t", "\n", "\r", "'", '"', "<", ">"):
            pos = clipped.rfind(ch)
            if pos > ws_idx:
                ws_idx = pos
        probe_end = min(len(raw), limit + 20)
        for ch in (" ", "\t", "\n", "\r", "'", '"', "<", ">"):
            pos = raw.find(ch, limit, probe_end)
            if pos != -1 and pos < probe_end:
                probe_end = pos
        if "://" in raw[ws_idx + 1 : probe_end]:
            return clipped[: ws_idx + 1]
    return clipped


def _strip_controls(text: str, *, keep_tab: bool = True) -> str:
    out: list[str] = []
    for ch in text:
        if ch == "\t" and keep_tab:
            out.append(" ")
        elif unicodedata.category(ch) not in _UNSAFE_CATEGORIES:
            out.append(ch)
    return "".join(out)


def _sanitize_text(value: Any, *, collapse_lines: bool = True) -> str:
    if value is None:
        return ""
    raw = _truncate_for_scan(value if type(value) is str else str(value))
    cleaned = _ANSI_RE.sub("", raw)
    if collapse_lines:
        cleaned = " ".join(
            part.strip() for part in cleaned.splitlines() if part.strip()
        )
    cleaned = _strip_controls(cleaned, keep_tab=True).strip()
    return _scrub_url_creds(cleaned)


def _sanitize_repr(value: Any) -> str:
    if type(value) is str:
        return repr(_sanitize_text(value, collapse_lines=True))
    return _sanitize_text(repr(value), collapse_lines=True)


def _decode_stream(raw: Any) -> str:
    if raw is None:
        return ""
    if type(raw) is str:
        return raw
    if isinstance(raw, (bytes, bytearray, memoryview)):
        return bytes(raw).decode("utf-8", errors="replace")
    return ""


def _first_line(text: Any, fallback: str) -> str:
    """First non-empty sanitized line, bounded. Whitespace-only text returns fallback."""
    raw = _truncate_for_scan(
        _decode_stream(text) if type(text) is not str else text
    )
    cleaned = _ANSI_RE.sub("", raw)
    for line in cleaned.splitlines():
        candidate = _strip_controls(line, keep_tab=True).strip()
        if candidate:
            return _scrub_url_creds(candidate)[:200]
    fb = _sanitize_text(fallback, collapse_lines=True)
    return fb[:200]


def _unique_json_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if type(key) is not str or _has_surrogate(key):
            raise ValueError("lone surrogate in JSON key")
        if key in obj:
            raise ValueError("duplicate JSON key")
        obj[key] = value
    return obj


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant: {token}")


def _parse_finite_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise ValueError("non-finite JSON float")
    return value


def _parse_strict_int(token: str) -> int:
    digits = token[1:] if token.startswith("-") else token
    if len(digits) > MAX_INT_DIGITS:
        raise ValueError(f"integer exceeds {MAX_INT_DIGITS} digits")
    return int(token)


def _check_json_depth(
    text: str, max_depth: int, max_nodes: int = MAX_JSON_NODES
) -> None:
    depth = 0
    nodes = 0
    in_str = False
    escaped = False
    in_scalar = False
    # 0 = array, 1 = object expecting key, 2 = object expecting value
    stack: list[int] = []
    for ch in text:
        if in_str:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_scalar = False
            if not (stack and stack[-1] == 1):
                nodes += 1
                if nodes > max_nodes:
                    raise ValueError("JSON exceeds maximum node count")
            in_str = True
        elif ch == "{":
            in_scalar = False
            depth += 1
            if depth > max_depth:
                raise ValueError("JSON exceeds maximum nesting depth")
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON exceeds maximum node count")
            stack.append(1)
        elif ch == "[":
            in_scalar = False
            depth += 1
            if depth > max_depth:
                raise ValueError("JSON exceeds maximum nesting depth")
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON exceeds maximum node count")
            stack.append(0)
        elif ch in "}]":
            in_scalar = False
            if stack:
                stack.pop()
                depth -= 1
        elif ch == ":":
            in_scalar = False
            if stack and stack[-1] == 1:
                stack[-1] = 2
        elif ch == ",":
            in_scalar = False
            if stack and stack[-1] == 2:
                stack[-1] = 1
        elif ch in " \t\r\n":
            in_scalar = False
        elif ch in "tfn-0123456789" and not in_scalar:
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON exceeds maximum node count")
            in_scalar = True


def _validate_json_value(
    root: Any, *, max_depth: int = MAX_JSON_DEPTH, max_nodes: int = MAX_JSON_NODES
) -> None:
    stack: list[tuple[Any, int]] = [(root, 1 if isinstance(root, (dict, list)) else 0)]
    nodes = 0
    while stack:
        value, depth = stack.pop()
        nodes += 1
        if nodes > max_nodes:
            raise ValueError("JSON exceeds maximum node count")
        if type(value) is str:
            if _has_surrogate(value):
                raise ValueError("lone surrogate in JSON string")
        elif type(value) is float:
            if not math.isfinite(value):
                raise ValueError("non-finite JSON float")
        elif isinstance(value, dict):
            if depth > max_depth:
                raise ValueError("JSON exceeds maximum nesting depth")
            for k, v in value.items():
                if type(k) is not str or _has_surrogate(k):
                    raise ValueError("lone surrogate in JSON key")
                child_depth = depth + 1 if isinstance(v, (dict, list)) else depth
                stack.append((v, child_depth))
        elif isinstance(value, list):
            if depth > max_depth:
                raise ValueError("JSON exceeds maximum nesting depth")
            for item in value:
                child_depth = depth + 1 if isinstance(item, (dict, list)) else depth
                stack.append((item, child_depth))


def _loads_strict_json(text: str, *, max_bytes: int = MAX_JSON_BYTES) -> Any:
    if type(text) is not str:
        raise ValueError("JSON input must be text")
    if _has_surrogate(text):
        raise ValueError("lone surrogate in JSON input")
    try:
        raw_bytes = text.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ValueError("invalid UTF-8 in JSON input") from exc
    if len(raw_bytes) > max_bytes:
        raise ValueError("JSON exceeds size limit")
    _check_json_depth(text, MAX_JSON_DEPTH, MAX_JSON_NODES)
    data = json.loads(
        text,
        object_pairs_hook=_unique_json_pairs,
        parse_constant=_reject_json_constant,
        parse_float=_parse_finite_float,
        parse_int=_parse_strict_int,
    )
    _validate_json_value(data, max_depth=MAX_JSON_DEPTH, max_nodes=MAX_JSON_NODES)
    return data


def _parse_body(text: Any) -> tuple[Any | None, str]:
    if type(text) is not str:
        return None, "invalid response body"
    if _has_surrogate(text):
        return None, "JSON: lone surrogate"
    try:
        raw_len = len(text.encode("utf-8", errors="strict"))
    except UnicodeEncodeError:
        return None, "JSON: invalid Unicode"
    if raw_len > MAX_JSON_BYTES:
        return None, "JSON: exceeds size limit"
    body = text.strip()
    if not body:
        return None, "empty response"
    try:
        return _loads_strict_json(body, max_bytes=MAX_JSON_BYTES), "ok"
    except (ValueError, RecursionError) as e:
        return None, _first_line(f"JSON: {e}", "JSON: invalid")


def _safe_close(fd: int | None) -> None:
    if fd is None:
        return
    try:
        os.close(fd)
    except OSError:
        pass


def _validate_home_str(raw: str) -> Path:
    if not raw or raw != raw.strip() or _has_unsafe_chars(raw):
        raise ah.HardenError("invalid HOME environment value")
    if raw.startswith("~") or not os.path.isabs(raw):
        raise ah.HardenError("HOME must be an absolute path")
    if any(part == ".." for part in raw.split("/")):
        raise ah.HardenError("HOME must not contain parent traversal")
    return Path(raw)


def _validated_home() -> Path:
    if "HOME" in os.environ:
        _validate_home_str(os.environ["HOME"])
    try:
        home_path = Path.home()
    except (RuntimeError, OSError, KeyError, TypeError, ValueError) as exc:
        raise ah.HardenError("home directory unavailable") from exc
    return _validate_home_str(os.fspath(home_path))


def _is_regular_file(path: Path) -> bool:
    try:
        return stat.S_ISREG(os.stat(path).st_mode)
    except (OSError, ValueError):
        return False


def _validate_user_path(
    path: Path | str, *, label: str, allow_trailing_slash: bool = False
) -> Path:
    try:
        raw = os.fspath(path)
    except TypeError as exc:
        raise ah.HardenError(f"{label} is not a valid path") from exc
    if type(raw) is not str or not raw:
        raise ah.HardenError(f"{label} is empty or invalid")
    if raw != raw.strip():
        raise ah.HardenError(f"{label} must not have leading or trailing whitespace")
    if _has_unsafe_chars(raw):
        raise ah.HardenError(f"{label} contains unsafe control or surrogate characters")
    if any(part == ".." for part in raw.split("/")):
        raise ah.HardenError(f"{label} must not contain '..'")
    if not allow_trailing_slash and raw.endswith("/") and raw != "/":
        raise ah.HardenError(f"{label} must not end with '/'")
    if raw == "~":
        raise ah.HardenError(f"{label} must reference a file under home, not '~'")
    if raw.startswith("~"):
        if not raw.startswith("~/"):
            raise ah.HardenError(f"{label} must not use '~user' syntax")
        if raw.startswith("~//") or raw.startswith("~/\\"):
            raise ah.HardenError(f"{label} has an invalid home-relative prefix")
        rel = raw[2:]
        if not rel or rel.startswith(("/", "\\")):
            raise ah.HardenError(f"{label} has an invalid home-relative prefix")
        home = _validated_home()
        return home / rel
    if not os.path.isabs(raw):
        try:
            cwd = os.getcwd()
        except OSError as exc:
            raise ah.HardenError(f"{label} cannot resolve working directory") from exc
        if _has_unsafe_chars(cwd) or any(part == ".." for part in cwd.split("/")):
            raise ah.HardenError(f"{label} working directory is invalid")
        return Path(cwd) / raw
    return Path(raw)


def _is_valid_slug(value: Any) -> bool:
    return (
        type(value) is str
        and not value.startswith(".")
        and ".." not in value
        and _SLUG_RE.fullmatch(value) is not None
    )


def _validate_timeout(timeout: Any, *, label: str = "timeout") -> float:
    if type(timeout) not in (int, float):
        raise ah.HardenError(f"{label} must be a positive finite number")
    try:
        value = float(timeout)
    except (OverflowError, ValueError) as exc:
        raise ah.HardenError(f"{label} must be a positive finite number") from exc
    if not math.isfinite(value) or value <= 0 or value > MAX_TIMEOUT_SECONDS:
        raise ah.HardenError(
            f"{label} must be finite and in (0, {MAX_TIMEOUT_SECONDS:g}]"
        )
    return value


def _resolve_darwin_system_alias(norm_path: str) -> str:
    if sys.platform != "darwin":
        return norm_path
    for alias, target in _DARWIN_SYSTEM_ALIASES:
        if not norm_path.startswith(alias + "/"):
            continue
        try:
            alias_st = os.lstat(alias)
            if not stat.S_ISLNK(alias_st.st_mode) or alias_st.st_uid != 0:
                continue
            link_target = os.readlink(alias)
            if link_target not in (target, target.lstrip("/")):
                continue
            priv_st = os.lstat("/private")
            tgt_st = os.lstat(target)
            if (
                not stat.S_ISDIR(priv_st.st_mode)
                or priv_st.st_uid != 0
                or not stat.S_ISDIR(tgt_st.st_mode)
                or tgt_st.st_uid != 0
            ):
                continue
        except OSError:
            continue
        return target + norm_path[len(alias) :]
    return norm_path


def _open_regular_nofollow(path: Path) -> int:
    norm_path = _resolve_darwin_system_alias(os.fspath(path))
    if not norm_path.startswith("/"):
        raise ah.HardenError("canary corpus path must be absolute")
    parts = [p for p in norm_path.split("/") if p and p != "."]
    if not parts or any(p == ".." for p in parts):
        raise ah.HardenError("canary corpus path is invalid")
    parent_parts, leaf = parts[:-1], parts[-1]
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    leaf_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    dir_fd: int | None = None
    try:
        dir_fd = os.open("/", dir_flags)
        for comp in parent_parts:
            next_fd = os.open(comp, dir_flags, dir_fd=dir_fd)
            _safe_close(dir_fd)
            dir_fd = next_fd
        leaf_fd = os.open(leaf, leaf_flags, dir_fd=dir_fd)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise ah.HardenError(
                "canary corpus unreadable: symlink or non-directory parent"
            ) from exc
        raise ah.HardenError(f"canary corpus unreadable: {type(exc).__name__}") from exc
    finally:
        _safe_close(dir_fd)
    try:
        st = os.fstat(leaf_fd)
        if not stat.S_ISREG(st.st_mode):
            raise ah.HardenError("canary corpus is not a regular file")
        if st.st_size > MAX_CANARY_CORPUS_BYTES:
            raise ah.HardenError("canary corpus exceeds size limit")
    except BaseException:
        _safe_close(leaf_fd)
        raise
    return leaf_fd


def _read_fd_bounded(fd: int, max_bytes: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        remaining = max_bytes + 1 - total
        chunk = os.read(fd, min(65_536, remaining))
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise ah.HardenError("canary corpus exceeds size limit")
        chunks.append(chunk)
    return b"".join(chunks)


def forgejo_api_script() -> Path | None:
    """The forgejo skill's ``forgejo-api`` script, which holds the token.

    The skill is not part of this repo and the script is not on PATH: it is
    linked under ``~/.agents/skills/forgejo/scripts/`` (and the Claude skills
    dir). ``which`` finds nothing, so those links are checked explicitly.
    """
    found = shutil.which("forgejo-api")
    if found:
        try:
            candidate = _validate_user_path(found, label="forgejo-api")
        except ah.HardenError:
            candidate = None
        if (
            candidate is not None
            and os.path.isabs(found)
            and not found.startswith("-")
            and _is_regular_file(candidate)
        ):
            return candidate
    try:
        home = _validated_home()
    except ah.HardenError:
        return None
    for candidate in (
        home / ".agents/skills/forgejo/scripts/forgejo-api",
        home / ".claude/skills/forgejo/scripts/forgejo-api",
    ):
        if _is_regular_file(candidate):
            return candidate
    return None


def observe_forgejo_repo(
    cfg: ah.HardenConfig,
    row: dict[str, Any],
    *,
    runner: Callable[[list[str]], Any],
    base_url: str,
    api: Path | None = None,
) -> list[ah.DriftFinding]:
    """Read one Forgejo repo's settings back. Never writes.

    ``GET /api/v1/repos/{owner}/{name}`` via ``forgejo-api --host HOST``,
    which authenticates itself. ``base_url`` is only the origin: an https URL
    whose host is passed as ``--host`` and never interpolated into a shell.
    """
    if not isinstance(row, dict):
        return [
            ah.DriftFinding(
                target="forgejo:invalid",
                setting="repo",
                wanted="valid owner/name",
                found=None,
                status="error",
                detail="invalid Forgejo repository row",
            )
        ]
    owner = row.get("owner")
    name = row.get("name")
    if not _is_valid_slug(owner) or not _is_valid_slug(name):
        return [
            ah.DriftFinding(
                target="forgejo:invalid",
                setting="repo",
                wanted="valid owner/name",
                found=None,
                status="error",
                detail="invalid Forgejo repository owner or name",
            )
        ]
    full = f"{owner}/{name}"
    policy = ah.resolve_policy(cfg, row)
    if (
        type(base_url) is not str
        or not base_url
        or base_url != base_url.strip()
        or _has_unsafe_chars(base_url)
    ):
        return [
            ah.DriftFinding(
                target=f"forgejo:{full}",
                setting="repo",
                wanted="https base_url",
                found=_sanitize_text(base_url),
                status="error",
                detail="hardening.forgejo.base_url is not an https URL",
            )
        ]
    try:
        parsed = urlparse(base_url)
        port = parsed.port
    except ValueError:
        parsed, port = None, None
    if (
        parsed is None
        or parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or port is not None
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
        or parsed.hostname.startswith("-")
        or _has_unsafe_chars(parsed.hostname)
        or any(ch in parsed.hostname for ch in ("/", "\\", " ", "\t"))
        or ".." in parsed.hostname
    ):
        return [
            ah.DriftFinding(
                target=f"forgejo:{full}",
                setting="repo",
                wanted="https base_url",
                found=_sanitize_text(base_url),
                status="error",
                detail="hardening.forgejo.base_url is not an https URL",
            )
        ]
    if api is not None:
        try:
            script: Path | None = _validate_user_path(api, label="forgejo-api")
        except ah.HardenError:
            return [
                ah.DriftFinding(
                    target=f"forgejo:{full}",
                    setting="repo",
                    wanted="forgejo-api script",
                    found=None,
                    status="error",
                    detail="invalid forgejo-api script path",
                )
            ]
        if str(script).startswith("-"):
            return [
                ah.DriftFinding(
                    target=f"forgejo:{full}",
                    setting="repo",
                    wanted="forgejo-api script",
                    found=None,
                    status="error",
                    detail="invalid forgejo-api script path",
                )
            ]
    else:
        script = forgejo_api_script()
    if script is None:
        # Configured but unreadable fails the check. A missing script is a
        # broken setup, not an unreachable host (that stays `unknown`).
        return [
            ah.DriftFinding(
                target=f"forgejo:{full}",
                setting="repo",
                wanted="forgejo-api script",
                found=None,
                status="error",
                detail=(
                    "forgejo-api not found on PATH or under "
                    "~/.agents/skills/forgejo/scripts"
                ),
            )
        ]
    try:
        proc = runner(
            [
                str(script),
                "--host",
                parsed.hostname,
                "GET",
                f"/repos/{owner}/{name}",
            ]
        )
    except subprocess.TimeoutExpired:
        return [
            ah.DriftFinding(
                target=f"forgejo:{full}",
                setting="repo",
                wanted="readable",
                found=None,
                status="unknown",
                detail="forgejo-api timed out",
            )
        ]
    except (OSError, subprocess.SubprocessError) as exc:
        return [
            ah.DriftFinding(
                target=f"forgejo:{full}",
                setting="repo",
                wanted="readable",
                found=None,
                status="unknown",
                detail=f"forgejo-api failed: {type(exc).__name__}",
            )
        ]
    rc = getattr(proc, "returncode", None)
    if type(rc) is not int:
        return [
            ah.DriftFinding(
                target=f"forgejo:{full}",
                setting="repo",
                wanted="readable",
                found=None,
                status="unknown",
                detail="forgejo-api returned invalid exit status",
            )
        ]
    raw_stdout = getattr(proc, "stdout", None)
    raw_stderr = getattr(proc, "stderr", None)
    data, detail = _parse_body(
        _decode_stream(raw_stdout) if type(raw_stdout) is not str else raw_stdout
    )
    if rc != 0 or not isinstance(data, dict):
        return [
            ah.DriftFinding(
                target=f"forgejo:{full}",
                setting="repo",
                wanted="readable",
                found=None,
                status="unknown",
                detail=_first_line(raw_stderr, detail or f"forgejo-api exit {rc}"),
            )
        ]
    findings: list[ah.DriftFinding] = []
    pr = policy.get("pr_creation_policy")
    if pr == "disabled":
        findings.append(
            ah._cmp(
                target=f"forgejo:{full}",
                setting="has_pull_requests",
                wanted=False,
                found=data.get("has_pull_requests"),
                ok=data.get("has_pull_requests") is False,
            )
        )
    issues = policy.get("issue_creation_policy")
    if issues == "disabled":
        findings.append(
            ah._cmp(
                target=f"forgejo:{full}",
                setting="has_issues",
                wanted=False,
                found=data.get("has_issues"),
                ok=data.get("has_issues") is False,
            )
        )
    for key, flag in (
        ("disable_wiki", "has_wiki"),
        ("disable_projects", "has_projects"),
    ):
        if policy.get(key) is True:
            findings.append(
                ah._cmp(
                    target=f"forgejo:{full}",
                    setting=flag,
                    wanted=False,
                    found=data.get(flag),
                    ok=data.get(flag) is False,
                )
            )
    if not findings:
        findings.append(
            ah.DriftFinding(
                target=f"forgejo:{full}",
                setting="repo",
                wanted="compared",
                found=sorted(k for k in FORGEJO_SETTINGS if k in data),
                status="ok",
                detail="no comparable Forgejo settings in policy",
            )
        )
    return findings


# Statuses that fail the check. The notice must name exactly these, or it
# can say "0 findings" while observe exits 1.
ACTIONABLE = frozenset({"drift", "missing", "uncovered", "error"})


def render_notification(findings: list[ah.DriftFinding]) -> str:
    """Operator-facing drift notice. Print-only: nothing is sent."""
    bad = [f for f in findings if f.status in ACTIONABLE]
    lines = [
        f"harden-check: {len(bad)} finding(s) need attention "
        "(observe-only; nothing was changed)"
    ]
    for f in bad:
        status = _sanitize_text(f.status, collapse_lines=True)
        target = _sanitize_text(f.target, collapse_lines=True)
        setting = _sanitize_text(f.setting, collapse_lines=True)
        wanted = _sanitize_repr(f.wanted)
        is_canary = f.target == "s5a" and str(f.setting).startswith("canary.")
        if is_canary and not (
            f.found is None
            or (type(f.found) is str and f.found in _GATE_DECISIONS)
        ):
            found = "'<redacted>'"
        else:
            found = _sanitize_repr(f.found)
        lines.append(
            f"- {status}: {target} {setting} wanted={wanted} found={found}"
        )
        if f.remediation:
            rem = _sanitize_text(f.remediation, collapse_lines=True)
            lines.append(f"  remediation: {rem}")
    return "\n".join(lines)


def renewal_plan(
    current: dict[str, Any] | None,
    *,
    want_limit: str,
    want_expiry: str,
    min_days: int,
    now: datetime,
) -> dict[str, Any]:
    """Decide whether the one authorized renewal applies. Never writes."""
    if (
        type(want_limit) is not str
        or want_limit not in ah.INTERACTION_LIMITS
        or want_limit == ah.IGNORE
    ):
        return {"renew": False, "reason": "limit not renewable"}
    if type(want_expiry) is not str or want_expiry not in ah.INTERACTION_EXPIRIES:
        return {"renew": False, "reason": "expiry not in the GitHub enum"}
    if type(min_days) is not int or min_days < 0 or min_days > MAX_MIN_DAYS:
        return {"renew": False, "reason": "min_days must be a bounded non-negative int"}
    if not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None:
        return {"renew": False, "reason": "current clock is invalid"}
    if not isinstance(current, dict) or current.get("limit") != want_limit:
        return {
            "renew": False,
            "reason": "current limit is not exactly the configured limit; "
            "a check never changes the limit itself",
        }
    expires = ah._parse_github_datetime(current.get("expires_at"), require_timezone=True)
    if expires is None:
        return {"renew": False, "reason": "current expiry unreadable"}
    try:
        remaining = (expires - now).total_seconds() / 86400.0
    except (OverflowError, TypeError, ValueError):
        return {"renew": False, "reason": "current expiry unreadable"}
    if not math.isfinite(remaining):
        return {"renew": False, "reason": "current expiry unreadable"}
    if remaining > min_days:
        return {"renew": False, "reason": f"{remaining:.1f} days remain"}
    body = json.dumps({"limit": want_limit, "expiry": want_expiry})
    argv = [
        "gh",
        "api",
        "--method",
        "PUT",
        "-H",
        "Accept: application/vnd.github+json",
        "user/interaction-limits",
        "--input",
        "-",
    ]
    return {
        "renew": True,
        "reason": f"{remaining:.1f} days remain, inside the renewal window",
        "request": {"argv": argv, "body": body},
        "readback": ["gh", "api", "user/interaction-limits"],
    }


def default_writer(
    argv: list[str], body: str, *, timeout: float = DEFAULT_TIMEOUT_SECONDS
) -> subprocess.CompletedProcess[str]:
    """The one authorized write: body on stdin, never on the command line."""
    validated_timeout = _validate_timeout(timeout)
    if not isinstance(argv, (list, tuple)) or not argv:
        raise ah.HardenError("writer argv must be a non-empty list of strings")
    clean_argv: list[str] = []
    for tok in argv:
        if type(tok) is not str or not tok or _has_unsafe_chars(tok):
            raise ah.HardenError("writer argv contains an invalid argument")
        clean_argv.append(tok)
    if type(body) is not str or _has_surrogate(body):
        raise ah.HardenError("writer body must be valid UTF-8 text")
    try:
        return subprocess.run(
            clean_argv,
            input=body,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=validated_timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(
            clean_argv, 124, stdout="", stderr="renew request timed out"
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return subprocess.CompletedProcess(
            clean_argv,
            127,
            stdout="",
            stderr=f"renew request failed: {type(exc).__name__}",
        )


def renew_interaction_limits(
    cfg: ah.HardenConfig,
    *,
    reader: Callable[[list[str]], Any],
    writer: Callable[[list[str], str], Any] | None = None,
    now: datetime | None = None,
    dry_run: bool = True,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Renew the user interaction limit, or report why not.

    Default is dry-run, which never calls ``writer``. A real run writes only
    the planned PUT (the body on stdin, so it is never in the process list),
    then reads the limit back and reports failure if it is not exactly the
    configured value.
    """
    if type(dry_run) is not bool:
        raise ah.HardenError("dry_run must be a bool")
    validated_timeout = _validate_timeout(timeout)
    if now is not None and (
        not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None
    ):
        raise ah.HardenError("now must be a timezone-aware datetime")
    il = cfg.interaction_limits
    raw_limit = il.get("limit", "collaborators_only")
    raw_expiry = il.get("expiry", ah.DEFAULT_INTERACTION_EXPIRY)
    raw_min_days = il.get("min_remaining_days", 14)
    if type(raw_min_days) is not int or raw_min_days < 0 or raw_min_days > MAX_MIN_DAYS:
        raise ah.HardenError(
            "interaction_limits.min_remaining_days must be a bounded non-negative int"
        )
    want_limit = raw_limit if type(raw_limit) is str else ""
    want_expiry = raw_expiry if type(raw_expiry) is str else ""
    min_days = raw_min_days
    clock = now or datetime.now(timezone.utc)
    try:
        current, detail = ah._gh_json(
            reader, ["api", "user/interaction-limits"], api_version=cfg.api_version
        )
    except subprocess.TimeoutExpired:
        return {
            "renew": False,
            "reason": "read timed out",
            "observed": "read timed out",
            "dry_run": dry_run,
            "wrote": False,
        }
    except (OSError, subprocess.SubprocessError) as exc:
        msg = f"read failed: {type(exc).__name__}"
        return {
            "renew": False,
            "reason": msg,
            "observed": msg,
            "dry_run": dry_run,
            "wrote": False,
        }
    plan = renewal_plan(
        current if isinstance(current, dict) else None,
        want_limit=want_limit,
        want_expiry=want_expiry,
        min_days=min_days,
        now=clock,
    )
    plan["observed"] = _first_line(detail, "unknown")
    plan["dry_run"] = dry_run
    if not plan["renew"] or dry_run:
        plan["wrote"] = False
        return plan
    req = plan["request"]
    try:
        if writer is None:
            proc = default_writer(req["argv"], req["body"], timeout=validated_timeout)
        else:
            proc = writer(req["argv"], req["body"])
    except subprocess.TimeoutExpired:
        plan.update(wrote=False, readback_ok=False, detail="renew request timed out")
        return plan
    except (OSError, subprocess.SubprocessError) as exc:
        plan.update(
            wrote=False,
            readback_ok=False,
            detail=f"renew request failed: {type(exc).__name__}",
        )
        return plan
    rc = getattr(proc, "returncode", None)
    if type(rc) is not int or rc != 0:
        plan.update(
            wrote=False,
            readback_ok=False,
            detail=_first_line(getattr(proc, "stderr", None), "renew request failed"),
        )
        return plan
    try:
        after, after_detail = ah._gh_json(
            reader, ["api", "user/interaction-limits"], api_version=cfg.api_version
        )
    except subprocess.TimeoutExpired:
        plan.update(wrote=True, readback_ok=False, readback_detail="readback timed out")
        return plan
    except (OSError, subprocess.SubprocessError) as exc:
        plan.update(
            wrote=True,
            readback_ok=False,
            readback_detail=f"readback failed: {type(exc).__name__}",
        )
        return plan
    before = ah._parse_github_datetime(
        current.get("expires_at") if isinstance(current, dict) else None,
        require_timezone=True,
    )
    after_expires = ah._parse_github_datetime(
        after.get("expires_at") if isinstance(after, dict) else None,
        require_timezone=True,
    )
    # The new expiry must be strictly later: a PUT that exits 0 without
    # effect would otherwise read back as success.
    ok = (
        isinstance(after, dict)
        and after.get("limit") == want_limit
        and before is not None
        and after_expires is not None
        and after_expires > before
    )
    plan.update(
        wrote=True,
        readback_ok=ok,
        readback_detail=_first_line(after_detail, "unknown"),
    )
    return plan


def _gate_surfaces() -> frozenset[str]:
    """The surfaces ``ade-injection-gate`` accepts. Local import: the gate
    module is heavy relative to a config check."""
    import ade_injection_gate as gate

    return frozenset(gate.SURFACES)


def load_canary_corpus(path: Path) -> list[dict[str, Any]]:
    """Read a payload-free canary manifest. ``~`` is expanded.

    Each row: ``id``, ``source``, ``label`` (benign|injection), ``surface``,
    ``expected`` (the decision the canary must produce) and ``text`` (the
    canary payload, which this function returns but no report retains).
    """
    validated_path = _validate_user_path(path, label="canary corpus path")
    fd: int | None = None
    try:
        fd = _open_regular_nofollow(validated_path)
        raw_bytes = _read_fd_bounded(fd, MAX_CANARY_CORPUS_BYTES)
        text = raw_bytes.decode("utf-8", errors="strict")
    except ah.HardenError:
        raise
    except (OSError, UnicodeError) as e:
        raise ah.HardenError(f"canary corpus unreadable: {type(e).__name__}") from e
    finally:
        _safe_close(fd)
    lines = text.splitlines()
    if len(lines) > MAX_CANARY_LINES:
        raise ah.HardenError("canary corpus exceeds line limit")
    rows: list[dict[str, Any]] = []
    for lineno, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            row = _loads_strict_json(line, max_bytes=MAX_CANARY_CORPUS_BYTES)
        except (ValueError, RecursionError) as e:
            raise ah.HardenError(f"canary corpus line {lineno}: not JSON") from e
        if not isinstance(row, dict):
            raise ah.HardenError("canary corpus row is not an object")
        rows.append(row)
    if len(rows) != 2:
        raise ah.HardenError("canary corpus must hold exactly two rows")
    surfaces = _gate_surfaces()
    labels: set[str] = set()
    for row in rows:
        for key in ("id", "source"):
            val = row.get(key)
            if type(val) is not str or _ID_RE.fullmatch(val) is None:
                raise ah.HardenError(f"canary {key} is not a short identifier")
        label = row.get("label")
        if type(label) is not str or label not in CANARY_EXPECTATIONS:
            raise ah.HardenError("canary label must be benign or injection")
        surface = row.get("surface")
        if type(surface) is not str or surface not in surfaces:
            raise ah.HardenError("canary surface is not one the gate classifies")
        expected = row.get("expected")
        if type(expected) is not str or expected != CANARY_EXPECTATIONS[label]:
            raise ah.HardenError("canary expected decision disagrees with its label")
        payload = row.get("text")
        if type(payload) is not str or not payload.strip():
            raise ah.HardenError("canary text missing")
        labels.add(label)
    if labels != set(CANARY_EXPECTATIONS):
        raise ah.HardenError("canary corpus needs one benign and one injection row")
    return rows


def gate_canary(
    corpus: Path,
    *,
    classify: Callable[[str, str], dict[str, Any]],
    max_ms: float = 5000,
) -> list[ah.DriftFinding]:
    """Run both canaries and compare decisions. Payload text is not retained."""
    if type(max_ms) not in (int, float):
        raise ah.HardenError("max_ms must be a positive finite number")
    try:
        max_ms_val = float(max_ms)
    except (OverflowError, ValueError) as exc:
        raise ah.HardenError("max_ms must be a positive finite number") from exc
    if not math.isfinite(max_ms_val) or max_ms_val <= 0 or max_ms_val > MAX_CANARY_MS:
        raise ah.HardenError(f"max_ms must be finite and in (0, {MAX_CANARY_MS:g}]")

    findings: list[ah.DriftFinding] = []
    for row in load_canary_corpus(corpus):
        try:
            result = classify(row["text"], row["surface"])
        except (
            OSError,
            ValueError,
            TypeError,
            KeyError,
            OverflowError,
            RecursionError,
            subprocess.SubprocessError,
        ):
            result = {"status": "unavailable", "decide": "escalate", "latency_ms": None}
        if not isinstance(result, dict):
            result = {"status": "unavailable", "decide": "escalate", "latency_ms": None}
        raw_status = result.get("status")
        raw_decide = result.get("decide")
        raw_latency = result.get("latency_ms")
        status = (
            raw_status
            if type(raw_status) is str and raw_status in _GATE_STATUSES
            else "invalid"
        )
        decide = (
            raw_decide
            if type(raw_decide) is str and raw_decide in _GATE_DECISIONS
            else "invalid"
        )
        latency_valid = True
        latency_text = ""
        slow = False
        if raw_latency is not None:
            if type(raw_latency) not in (int, float):
                latency_valid = False
            else:
                try:
                    lat_f = float(raw_latency)
                except (OverflowError, ValueError):
                    lat_f = math.nan
                if not math.isfinite(lat_f) or lat_f < 0:
                    latency_valid = False
                else:
                    slow = lat_f > max_ms_val
                    shown_lat: int | float = (
                        raw_latency
                        if type(raw_latency) is int and lat_f <= 1e9
                        else round(lat_f, 3)
                    )
                    latency_text = f" latency_ms={shown_lat}"
        ok = status == "ok" and decide == row["expected"] and latency_valid and not slow
        findings.append(
            ah.DriftFinding(
                target="s5a",
                setting=f"canary.{row['label']}",
                wanted=row["expected"],
                found=decide,
                status="ok" if ok else "drift",
                detail=(
                    f"id={row['id']} source={row['source']} gate={status}"
                    + latency_text
                    + (" latency_invalid" if not latency_valid else "")
                    + (" over max_ms" if slow else "")
                ),
                remediation=None
                if ok
                else "gate canary failed; investigate before trusting the gate",
            )
        )
    return findings
