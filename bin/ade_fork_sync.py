"""Native Git fork integration. Trusted callers supply specs and policy authority.

`plan` and `apply` have no mutation grant. `patch` is the only unattended
command: a stable patch bump on the four enrolled merge forks, a pull request,
and GitHub auto-merge once a required status check exists. It does not install
or activate anything. Candidate input never supplies authority.
"""
from __future__ import annotations

import argparse
from collections.abc import Mapping
from dataclasses import asdict, dataclass
import errno
import fcntl
import hashlib
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import secrets
import selectors
import stat
import subprocess
import sys
import time
from typing import Protocol
import unicodedata
from urllib.parse import quote, unquote

from ade_forks import load_policy


class Held(ValueError):
    """Operation safely stopped; workspace diagnostics remain intact."""


@dataclass(frozen=True)
class SyncSpec:
    component: str
    fork: str
    upstream: str
    base_ref: str = "refs/heads/main"
    channel: str = "stable"
    strategy: str = "merge"
    tag_prefix: str | None = None


@dataclass(frozen=True)
class Plan:
    spec: SyncSpec
    base: str
    upstream_ref: str
    upstream_object: str
    upstream_commit: str
    branch: str


class Authority(Protocol):
    def permits(self, spec: SyncSpec, operation: str) -> bool:
        """Re-read trusted enrollment and operation policy, never candidate data."""


class DenyPolicy:
    def permits(self, spec: SyncSpec, operation: str) -> bool:
        return False


# The patch job may open a pull request only for these stable merge forks.
PATCH_COMPONENTS = frozenset({"paseo", "baton", "pr-radar", "session-recovery"})
PATCH_OPERATIONS = frozenset({"stage", "publish", "pull-request", "auto-merge", "app-token-ci"})
_SKIP_REASONS = frozenset({"not_patch_release", "already_integrated"})

DEFAULT_TIMEOUT_S = 120.0
MAX_TIMEOUT_S = 3600.0
MAX_SUBPROCESS_OUTPUT_BYTES = 16 * 1024 * 1024
_SUBPROCESS_READ_CHUNK = 65_536
MAX_JSON_BYTES = 8 * 1024 * 1024
MAX_JSON_DEPTH = 64
MAX_JSON_NODES = 100_000
MAX_JSON_INT_DIGITS = 4300
MAX_SANITIZE_CHARS = 65_536
_MAX_PEM_HEADER_SCAN = 128
_MAX_UNQUOTE_PASSES = 5
_MAX_URL_DEPTH = 5
_BAD_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_PEM_LABEL_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 -_")
_SCHEME_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+.-_")
_SENSITIVE_EXACT = frozenset({
    "token", "access_token", "id_token", "refresh_token", "auth_token", "api_token",
    "bearer", "auth", "authorization", "key", "api_key", "apikey", "secret",
    "client_secret", "password", "passwd", "pwd", "pass", "sig", "signature",
    "session", "session_id", "sessionid", "cookie", "set_cookie", "jwt",
    "credential", "credentials", "private_key", "private_token", "oauth_token",
    "oauth_verifier", "csrf", "csrf_token", "xsrf", "xsrf_token", "sas",
    "x_amz_security_token", "x_amz_signature", "x_amz_credential",
    "x_goog_signature", "x_goog_credential", "gh_token", "github_token",
})
_SENSITIVE_WORDS = frozenset({
    "token", "secret", "password", "passwd", "pwd", "apikey", "authorization",
    "signature", "sig", "credential", "credentials", "cookie", "jwt", "bearer",
    "oauth", "session", "sessionid", "csrf", "xsrf", "auth", "pass",
})

_VERSION = re.compile(r"\Av?(0|[1-9][0-9]{0,17})\.(0|[1-9][0-9]{0,17})\.(0|[1-9][0-9]{0,17})\Z")
_SHA_RE = re.compile(r"\A[0-9a-f]{40}\Z")
_COMPONENT_RE = re.compile(r"\A[a-z0-9][a-z0-9._-]{0,127}\Z")
_SLUG_PART_RE = re.compile(r"\A[A-Za-z0-9_.-]{1,100}\Z")
_GITHUB_URL_RE = re.compile(r"\Ahttps://github\.com/([A-Za-z0-9_.-]{1,100})/([A-Za-z0-9_.-]{1,100})\Z")
_TAG_PREFIX_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._/-]{0,127}\Z")
_REF_RE = re.compile(r"\Arefs/[A-Za-z0-9._+/-]{1,500}\Z")
_CANDIDATE_BRANCH_RE = re.compile(r"\Aade-sync/[a-z0-9][a-z0-9._-]{0,127}/[0-9a-f]{24}\Z")
_GH_API_PATH_RE = re.compile(r"\Arepos/[A-Za-z0-9._%/-]{1,512}(?:\?[A-Za-z0-9._=&%-]{1,256})?\Z")
_PORT_RE = re.compile(r"\A[1-9][0-9]{0,4}\Z")
_HOST_LABEL_RE = re.compile(r"\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_AUTH_RE = re.compile(r"(?i)((?:proxy-)?authorization)(['\"]?[ \t]*:[ \t]*)(['\"]?)")
_URL_TERM_RE = re.compile(r"""[\s"'<>`\x00-\x1f\x7f,;]""")
_KV_DELIM_RE = re.compile(r"[&;,]")
_PQF_START_RE = re.compile(r"[?#]")
_JSON_WS = frozenset(" \t\r\n")
_JSON_DIGITS = frozenset("0123456789")


def _safe_close(fd: int | None) -> None:
    if fd is None or type(fd) is not int or fd < 0:
        return
    try:
        os.close(fd)
    except OSError:
        pass


def _has_forbidden_unicode(value: str) -> bool:
    for ch in value:
        if ch == "\x00" or unicodedata.category(ch) in _BAD_UNICODE_CATEGORIES:
            return True
    return False


def _validate_timeout(value: object) -> float:
    if type(value) is bool or type(value) not in (int, float):
        raise Held("invalid_timeout")
    try:
        fval = float(value)
    except OverflowError as exc:
        raise Held("invalid_timeout") from exc
    if not math.isfinite(fval) or fval <= 0 or fval > MAX_TIMEOUT_S:
        raise Held("invalid_timeout")
    return fval


def _validate_home_value(value: object) -> str:
    if type(value) is not str or not value or value != value.strip():
        raise Held("invalid_home")
    if not value.startswith("/") or "~" in value:
        raise Held("invalid_home")
    if any(part == ".." for part in value.split("/")):
        raise Held("invalid_home")
    for ch in value:
        if ch == "\x00" or ch.isspace() or unicodedata.category(ch) in _BAD_UNICODE_CATEGORIES:
            raise Held("invalid_home")
    return value


def resolve_home(env: Mapping[str, object] | None = None) -> str:
    """Return validated HOME; fall back to Path.home() strictly when HOME is absent."""
    source = os.environ if env is None else env
    if "HOME" not in source:
        try:
            candidate: object = str(Path.home())
        except (RuntimeError, KeyError, OSError) as exc:
            raise Held("invalid_home") from exc
        return _validate_home_value(candidate)
    return _validate_home_value(source["HOME"])


def _validate_raw_path(path: Path | str) -> list[str]:
    if not isinstance(path, Path) and type(path) is not str:
        raise Held("invalid_path")
    raw = os.fspath(path)
    if type(raw) is not str or not raw or _has_forbidden_unicode(raw):
        raise Held("invalid_path")
    if any(part == ".." for part in raw.split("/")):
        raise Held("invalid_path")
    if not raw.startswith("/"):
        try:
            cwd = os.getcwd()
        except OSError as exc:
            raise Held("invalid_path") from exc
        if not cwd.startswith("/") or _has_forbidden_unicode(cwd) or any(part == ".." for part in cwd.split("/")):
            raise Held("invalid_path")
        raw = cwd + "/" + raw
    return [part for part in raw.split("/") if part and part != "."]


def _check_root_dir_stat(st: os.stat_result) -> None:
    if (
        not stat.S_ISDIR(st.st_mode)
        or st.st_uid != 0
        or ((st.st_mode & 0o022) != 0 and not (st.st_mode & stat.S_ISVTX))
    ):
        raise Held("unsafe_path")


def _open_macos_root_alias(cur_fd: int, part: str, dir_flags: int) -> int:
    lst = os.lstat(part, dir_fd=cur_fd)
    if not stat.S_ISLNK(lst.st_mode) or lst.st_uid != 0:
        raise Held("unsafe_path")
    target = os.readlink(part, dir_fd=cur_fd)
    if target not in (f"private/{part}", f"/private/{part}"):
        raise Held("unsafe_path")
    priv_fd: int | None = None
    target_fd: int | None = None
    try:
        priv_fd = os.open("private", dir_flags, dir_fd=cur_fd)
        _check_root_dir_stat(os.fstat(priv_fd))
        target_fd = os.open(part, dir_flags, dir_fd=priv_fd)
        _check_root_dir_stat(os.fstat(target_fd))
        result_fd = target_fd
        target_fd = None
        return result_fd
    finally:
        _safe_close(target_fd)
        _safe_close(priv_fd)


def _open_dir_nofollow(path: Path | str, *, create: bool = False, mode: int = 0o700) -> tuple[int, Path]:
    """Walk path components from `/` with O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC."""
    parts = _validate_raw_path(path)
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    cur_fd: int | None = None
    try:
        cur_fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        for idx, part in enumerate(parts):
            if part in ("", ".", "..") or "/" in part:
                raise Held("invalid_path")
            next_fd: int | None = None
            created = False
            try:
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except FileNotFoundError:
                if not create:
                    raise Held("unsafe_path") from None
                try:
                    os.mkdir(part, mode, dir_fd=cur_fd)
                    created = True
                except FileExistsError:
                    pass
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                if (
                    exc.errno in (errno.ELOOP, errno.ENOTDIR)
                    and sys.platform == "darwin"
                    and idx == 0
                    and part in ("var", "tmp", "etc")
                ):
                    next_fd = _open_macos_root_alias(cur_fd, part, dir_flags)
                else:
                    raise
            try:
                nst = os.fstat(next_fd)
                if not stat.S_ISDIR(nst.st_mode):
                    raise Held("unsafe_path")
                if created:
                    os.fchmod(next_fd, mode)
                    os.fsync(next_fd)
                    os.fsync(cur_fd)
            except BaseException:
                _safe_close(next_fd)
                raise
            old_fd = cur_fd
            cur_fd = next_fd
            _safe_close(old_fd)
        canonical = Path("/" + "/".join(parts)) if parts else Path("/")
        result_fd = cur_fd
        cur_fd = None
        return result_fd, canonical
    except Held:
        _safe_close(cur_fd)
        raise
    except OSError as exc:
        _safe_close(cur_fd)
        raise Held("unsafe_path") from exc
    except BaseException:
        _safe_close(cur_fd)
        raise


def _validate_entry_name(name: str) -> str:
    if type(name) is not str or not name or name in (".", "..") or "/" in name or _has_forbidden_unicode(name):
        raise Held("invalid_path")
    return name


def _atomic_write_bytes(dir_fd: int, name: str, data: bytes, *, file_mode: int = 0o600) -> None:
    _validate_entry_name(name)
    try:
        dst_st = os.lstat(name, dir_fd=dir_fd)
    except FileNotFoundError:
        pass
    else:
        if not stat.S_ISREG(dst_st.st_mode):
            raise Held("unsafe_path")
    tmp_name = f".{name}.{os.getpid()}.{secrets.token_hex(8)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    tmp_fd: int | None = None
    replaced = False
    try:
        tmp_fd = os.open(tmp_name, flags, file_mode, dir_fd=dir_fd)
        view = memoryview(data)
        written = 0
        while written < len(view):
            count = os.write(tmp_fd, view[written:])
            if count <= 0:
                raise OSError("short write")
            written += count
        os.fchmod(tmp_fd, file_mode)
        os.fsync(tmp_fd)
        fd_to_close = tmp_fd
        tmp_fd = None
        os.close(fd_to_close)
        os.replace(tmp_name, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        replaced = True
        os.fsync(dir_fd)
    finally:
        _safe_close(tmp_fd)
        if not replaced:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass


def _atomic_write_text_in_dir(parent_dir: Path | str, name: str, text: str, *, file_mode: int = 0o600) -> None:
    dir_fd, _ = _open_dir_nofollow(parent_dir, create=False)
    try:
        _atomic_write_bytes(dir_fd, name, text.encode("utf-8"), file_mode=file_mode)
    finally:
        _safe_close(dir_fd)


def _atomic_write_json(
    parent_dir: Path | str,
    name: str,
    payload: object,
    *,
    dir_mode: int = 0o700,
    file_mode: int = 0o600,
) -> Path:
    """Atomically write JSON with nofollow dirfd walk, 0600/0700 modes, and allow_nan=False."""
    text = json.dumps(payload, allow_nan=False, sort_keys=True) + "\n"
    data = text.encode("utf-8")
    dir_fd, canonical_dir = _open_dir_nofollow(parent_dir, create=True, mode=dir_mode)
    try:
        _atomic_write_bytes(dir_fd, name, data, file_mode=file_mode)
        return canonical_dir / name
    finally:
        _safe_close(dir_fd)


def _open_lockfile(parent_fd: int, lock_name: str) -> int:
    _validate_entry_name(lock_name)
    created = False
    try:
        fd = os.open(
            lock_name,
            os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600,
            dir_fd=parent_fd,
        )
        created = True
    except FileExistsError:
        fd = os.open(lock_name, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent_fd)
    try:
        if created:
            os.fchmod(fd, 0o600)
            os.fsync(fd)
            os.fsync(parent_fd)
        st = os.fstat(fd)
        if (not stat.S_ISREG(st.st_mode)
                or st.st_nlink != 1
                or st.st_uid != os.getuid()
                or stat.S_IMODE(st.st_mode) != 0o600):
            raise Held("unsafe_lockfile")
        return fd
    except BaseException:
        _safe_close(fd)
        raise


def _reject_json_constant(token: str) -> object:
    raise Held("invalid_json")


def _make_object_pairs_hook():
    def _hook(pairs: list[tuple[str, object]]) -> dict[str, object]:
        obj: dict[str, object] = {}
        for key, value in pairs:
            if type(key) is not str or _SURROGATE_RE.search(key) is not None or key in obj:
                raise Held("invalid_json")
            obj[key] = value
        return obj

    return _hook


def _prescan_json(
    raw: str,
    *,
    max_bytes: int = MAX_JSON_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
    max_nodes: int = MAX_JSON_NODES,
    max_int_digits: int = MAX_JSON_INT_DIGITS,
) -> None:
    if type(raw) is not str:
        raise Held("invalid_json")
    if len(raw) > max_bytes:
        raise Held("json_size_limit")
    if _SURROGATE_RE.search(raw) is not None:
        raise Held("invalid_json")
    if len(raw.encode("utf-8")) > max_bytes:
        raise Held("json_size_limit")

    n = len(raw)
    i = 0
    nodes = 0
    stack: list[str] = []

    while i < n:
        ch = raw[i]
        if ch in _JSON_WS:
            i += 1
            continue
        if ch == "{" or ch == "[":
            if nodes + len(stack) >= max_nodes:
                raise Held("json_complexity_limit")
            nodes += 1
            stack.append(ch)
            if len(stack) > max_depth:
                raise Held("json_depth_limit")
            i += 1
            continue
        if ch == "}" or ch == "]":
            if not stack:
                raise Held("invalid_json")
            top = stack.pop()
            if (ch == "}" and top != "{") or (ch == "]" and top != "["):
                raise Held("invalid_json")
            i += 1
            continue
        if ch == "," or ch == ":":
            i += 1
            continue
        if ch == '"':
            if nodes + len(stack) >= max_nodes:
                raise Held("json_complexity_limit")
            nodes += 1
            i += 1
            while True:
                q = raw.find('"', i)
                if q == -1:
                    raise Held("invalid_json")
                bs = q - 1
                while bs >= i and raw[bs] == "\\":
                    bs -= 1
                if (q - 1 - bs) % 2 == 0:
                    i = q + 1
                    break
                i = q + 1
            continue
        if ch == "-" or ch in _JSON_DIGITS:
            if nodes + len(stack) >= max_nodes:
                raise Held("json_complexity_limit")
            nodes += 1
            if ch == "-":
                i += 1
                if i >= n or raw[i] not in _JSON_DIGITS:
                    raise Held("invalid_json")
            int_digits = 0
            while i < n and raw[i] in _JSON_DIGITS:
                int_digits += 1
                if int_digits > max_int_digits:
                    raise Held("json_int_limit")
                i += 1
            if i < n and raw[i] == ".":
                i += 1
                if i >= n or raw[i] not in _JSON_DIGITS:
                    raise Held("invalid_json")
                while i < n and raw[i] in _JSON_DIGITS:
                    i += 1
            if i < n and raw[i] in ("e", "E"):
                i += 1
                if i < n and raw[i] in ("+", "-"):
                    i += 1
                if i >= n or raw[i] not in _JSON_DIGITS:
                    raise Held("invalid_json")
                while i < n and raw[i] in _JSON_DIGITS:
                    i += 1
            continue
        if raw.startswith("true", i):
            if nodes + len(stack) >= max_nodes:
                raise Held("json_complexity_limit")
            nodes += 1
            i += 4
            continue
        if raw.startswith("false", i):
            if nodes + len(stack) >= max_nodes:
                raise Held("json_complexity_limit")
            nodes += 1
            i += 5
            continue
        if raw.startswith("null", i):
            if nodes + len(stack) >= max_nodes:
                raise Held("json_complexity_limit")
            nodes += 1
            i += 4
            continue
        raise Held("invalid_json")
    if stack:
        raise Held("invalid_json")


def _validate_decoded_json(value: object, *, max_nodes: int = MAX_JSON_NODES) -> None:
    stack: list[object] = [value]
    seen = 0
    while stack:
        item = stack.pop()
        seen += 1
        if seen > max_nodes:
            raise Held("json_complexity_limit")
        t = type(item)
        if item is None or t is bool or t is int:
            continue
        if t is float:
            if not math.isfinite(item):
                raise Held("invalid_json")
            continue
        if t is str:
            if _SURROGATE_RE.search(item) is not None:
                raise Held("invalid_json")
            continue
        if t is list:
            stack.extend(item)
            continue
        if t is dict:
            for k, v in item.items():
                if type(k) is not str or _SURROGATE_RE.search(k) is not None:
                    raise Held("invalid_json")
                stack.append(v)
            continue
        raise Held("invalid_json")


def _strict_json_loads(
    raw: str,
    *,
    max_bytes: int = MAX_JSON_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
    max_nodes: int = MAX_JSON_NODES,
    max_int_digits: int = MAX_JSON_INT_DIGITS,
) -> object:
    _prescan_json(
        raw,
        max_bytes=max_bytes,
        max_depth=max_depth,
        max_nodes=max_nodes,
        max_int_digits=max_int_digits,
    )
    try:
        parsed = json.loads(
            raw,
            object_pairs_hook=_make_object_pairs_hook(),
            parse_constant=_reject_json_constant,
        )
    except Held:
        raise
    except (ValueError, RecursionError) as exc:
        raise Held("invalid_json") from exc
    _validate_decoded_json(parsed, max_nodes=max_nodes)
    return parsed


def _has_adjacent_scheme(text: str, start: int) -> bool:
    n = len(text)
    limit = min(n, start + 32)
    j = start
    while j < limit and text[j] in _SCHEME_CHARS:
        j += 1
    return j > start and text.startswith("://", j)


def _trim_unmatched_parens(text: str, start: int, end: int) -> int:
    if end <= start or text[end - 1] != ")":
        return end
    seg = text[start:end]
    excess = seg.count(")") - seg.count("(")
    while excess > 0 and end > start and text[end - 1] == ")":
        end -= 1
        excess -= 1
    return end


def _is_url_terminator(ch: str, text: str | None = None, idx: int = -1) -> bool:
    code = ord(ch)
    if ch.isspace() or ch in "\"'<>`" or code < 0x20 or code == 0x7F:
        return True
    if ch in ",;" and text is not None and idx >= 0:
        return _has_adjacent_scheme(text, idx + 1)
    return False


def _find_url_end(text: str, start: int) -> int:
    n = len(text)
    pos = start
    while pos < n:
        match = _URL_TERM_RE.search(text, pos)
        if match is None:
            return n
        idx = match.start()
        if match.group(0) in ",;":
            if _has_adjacent_scheme(text, idx + 1):
                return idx
            pos = idx + 1
            continue
        return idx
    return n


def _cap_with_url_cutback(text: str, max_chars: int = MAX_SANITIZE_CHARS) -> str:
    n = len(text)
    if n <= max_chars:
        return text
    limit = max_chars
    tok_start = limit
    while tok_start > 0 and not _is_url_terminator(text[tok_start - 1], text, tok_start - 1):
        tok_start -= 1
    if "://" in text[tok_start : min(n, limit + 3)]:
        return text[:tok_start]
    return text[:limit]


def strip_ansi(text: str) -> str:
    """Linear-time O(N) ANSI/C1 escape and dangerous control stripper."""
    if type(text) is not str:
        return ""
    n = len(text)
    out: list[str] = []
    plain_start = 0
    i = 0
    next_st7 = -2
    next_st8 = -2
    next_bel = -2

    def _consume_string(start: int, allow_bel: bool) -> int:
        nonlocal next_st7, next_st8, next_bel
        if next_st7 != -1 and next_st7 < start:
            next_st7 = text.find("\x1b\\", start)
        if next_st8 != -1 and next_st8 < start:
            next_st8 = text.find("\x9c", start)
        if allow_bel and next_bel != -1 and next_bel < start:
            next_bel = text.find("\x07", start)
        best_pos = n
        best_end = n
        if next_st7 != -1 and next_st7 < best_pos:
            best_pos = next_st7
            best_end = next_st7 + 2
        if next_st8 != -1 and next_st8 < best_pos:
            best_pos = next_st8
            best_end = next_st8 + 1
        if allow_bel and next_bel != -1 and next_bel < best_pos:
            best_pos = next_bel
            best_end = next_bel + 1
        return best_end

    def _consume_csi(start: int) -> int:
        j = start
        while j < n and 0x30 <= ord(text[j]) <= 0x3F:
            j += 1
        while j < n and 0x20 <= ord(text[j]) <= 0x2F:
            j += 1
        if j < n and 0x40 <= ord(text[j]) <= 0x7E:
            return j + 1
        return j

    while i < n:
        ch = text[i]
        code = ord(ch)
        if ch == "\x1b":
            if i > plain_start:
                out.append(text[plain_start:i])
            if i + 1 >= n:
                i = n
                plain_start = i
                break
            nxt = text[i + 1]
            ncode = ord(nxt)
            if nxt == "[":
                i = _consume_csi(i + 2)
            elif nxt == "]":
                i = _consume_string(i + 2, allow_bel=True)
            elif nxt in ("P", "X", "^", "_"):
                i = _consume_string(i + 2, allow_bel=False)
            elif 0x20 <= ncode <= 0x2E:
                j = i + 1
                while j < n and 0x20 <= ord(text[j]) <= 0x2E:
                    j += 1
                if j < n and 0x30 <= ord(text[j]) <= 0x7E:
                    i = j + 1
                else:
                    out.append(text[i + 1 : j])
                    i = j
            elif 0x30 <= ncode <= 0x7E:
                i += 2
            else:
                i += 1
            plain_start = i
            continue
        if ch == "\x9b":
            if i > plain_start:
                out.append(text[plain_start:i])
            i = _consume_csi(i + 1)
            plain_start = i
            continue
        if ch == "\x9d":
            if i > plain_start:
                out.append(text[plain_start:i])
            i = _consume_string(i + 1, allow_bel=True)
            plain_start = i
            continue
        if ch in ("\x90", "\x98", "\x9e", "\x9f"):
            if i > plain_start:
                out.append(text[plain_start:i])
            i = _consume_string(i + 1, allow_bel=False)
            plain_start = i
            continue
        if (ch not in ("\n", "\t") and (code < 0x20 or 0x7F <= code <= 0x9F)) or (
            code >= 0x80 and unicodedata.category(ch) in _BAD_UNICODE_CATEGORIES
        ):
            if i > plain_start:
                out.append(text[plain_start:i])
            i += 1
            plain_start = i
            continue
        i += 1
    if plain_start < n:
        out.append(text[plain_start:n])
    return "".join(out)


def _redact_pem(text: str) -> str:
    marker = "-----BEGIN "
    if marker not in text:
        return text
    n = len(text)
    pos = 0
    out: list[str] = []
    while pos < n:
        start = text.find(marker, pos)
        if start == -1:
            out.append(text[pos:])
            break
        hdr_end_limit = min(n, start + _MAX_PEM_HEADER_SCAN)
        close_idx = text.find("-----", start + len(marker), hdr_end_limit)
        if close_idx != -1:
            label = text[start + len(marker) : close_idx]
            if (1 <= len(label) <= 64
                    and label == label.strip()
                    and all(ch in _PEM_LABEL_CHARS for ch in label)):
                out.append(text[pos:start])
                out.append("[REDACTED_PEM]")
                end_marker = "-----END " + label + "-----"
                end_idx = text.find(end_marker, close_idx + 5)
                if end_idx == -1:
                    pos = n
                    break
                pos = end_idx + len(end_marker)
                continue
        out.append(text[pos : start + len(marker)])
        pos = start + len(marker)
    return "".join(out)


def _redact_auth(text: str) -> str:
    if "authorization" not in text.lower():
        return text
    n = len(text)
    pos = 0
    out: list[str] = []
    while pos < n:
        match = _AUTH_RE.search(text, pos)
        if match is None:
            out.append(text[pos:])
            break
        out.append(text[pos : match.start()])
        out.append(match.group(1))
        sep = match.group(2)
        val_quote = match.group(3)
        end = match.end()
        if val_quote and sep.startswith(val_quote):
            out.append(sep)
            out.append(val_quote)
            out.append("[REDACTED]")
            j = end
            while j < n:
                ch = text[j]
                if ch == "\r" or ch == "\n":
                    break
                if ch == val_quote:
                    bs = j - 1
                    while bs >= end and text[bs] == "\\":
                        bs -= 1
                    if (j - 1 - bs) % 2 == 0:
                        out.append(val_quote)
                        j += 1
                        break
                j += 1
            pos = j
        else:
            out.append(sep)
            out.append("[REDACTED]")
            nl = text.find("\n", end)
            cr = text.find("\r", end)
            if nl == -1 and cr == -1:
                pos = n
            elif nl == -1:
                pos = cr
            elif cr == -1:
                pos = nl
            else:
                pos = min(nl, cr)
    return "".join(out)


def _is_valid_port(port: str) -> bool:
    return _PORT_RE.fullmatch(port) is not None and 1 <= int(port) <= 65535


def _is_valid_host_port(authority: str) -> bool:
    if not authority:
        return False
    if authority.startswith("["):
        close = authority.find("]")
        if close == -1:
            return False
        host = authority[1:close]
        if "%" in host:
            return False
        try:
            ipaddress.IPv6Address(host)
        except ValueError:
            return False
        tail = authority[close + 1 :]
        if not tail:
            return True
        return tail.startswith(":") and _is_valid_port(tail[1:])
    if "[" in authority or "]" in authority or "@" in authority:
        return False
    if ":" in authority:
        host, port = authority.split(":", 1)
        if ":" in port or not _is_valid_port(port):
            return False
    else:
        host = authority
    if not host or len(host) > 253:
        return False
    if all(ch.isdigit() or ch == "." for ch in host):
        try:
            ipaddress.IPv4Address(host)
        except ValueError:
            return False
        return True
    return all(_HOST_LABEL_RE.fullmatch(label) is not None for label in host.split("."))


def _multi_unquote(value: str, max_passes: int = _MAX_UNQUOTE_PASSES) -> str:
    if "%" not in value:
        return value
    cur = value
    for _ in range(max_passes):
        nxt = unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _is_sensitive_param(key: str) -> bool:
    norm = key.strip().lower().replace("-", "_")
    if not norm:
        return False
    if norm in _SENSITIVE_EXACT or norm.endswith("_key"):
        return True
    parts = norm.replace(".", "_").split("_")
    return any(part in _SENSITIVE_WORDS for part in parts)


def _find_first_delim(text: str, chars: str, start: int = 0) -> int:
    best = len(text)
    for ch in chars:
        idx = text.find(ch, start)
        if idx != -1 and idx < best:
            best = idx
    return best


def _redact_relative_pqf(value: str, depth: int) -> str:
    hash_idx = value.find("#")
    if hash_idx != -1:
        before_hash = value[:hash_idx]
        frag = value[hash_idx + 1 :]
        has_frag = True
    else:
        before_hash = value
        frag = ""
        has_frag = False
    q_idx = before_hash.find("?")
    if q_idx != -1:
        path = before_hash[:q_idx]
        query = before_hash[q_idx + 1 :]
        has_query = True
    else:
        path = before_hash
        query = ""
        has_query = False
    out_parts = [path]
    if has_query:
        out_parts.append("?")
        out_parts.append(_redact_kv_section(query, depth))
    if has_frag:
        out_parts.append("#")
        fq = frag.find("?")
        if fq != -1 and "=" not in frag[:fq]:
            out_parts.append(_redact_kv_section(frag[:fq], depth))
            out_parts.append("?")
            out_parts.append(_redact_kv_section(frag[fq + 1 :], depth))
        else:
            out_parts.append(_redact_kv_section(frag, depth))
    return "".join(out_parts)


def _redact_kv_section(raw: str, depth: int) -> str:
    if "=" not in raw and "%" not in raw and "://" not in raw:
        return raw
    n = len(raw)
    i = 0
    out: list[str] = []
    while i < n:
        match = _KV_DELIM_RE.search(raw, i)
        j = match.start() if match is not None else n
        seg = raw[i:j]
        eq = seg.find("=")
        if eq != -1:
            raw_key = seg[:eq]
            raw_val = seg[eq + 1 :]
            norm_key = _multi_unquote(raw_key)
            if _is_sensitive_param(norm_key):
                out.append(raw_key)
                out.append("=[REDACTED]")
            else:
                decoded_val = _multi_unquote(raw_val)
                if "://" in decoded_val and depth < _MAX_URL_DEPTH:
                    san = _redact_urls(decoded_val, depth + 1)
                    out.append(raw_key)
                    out.append("=")
                    out.append(san if san != decoded_val else raw_val)
                elif (
                    decoded_val != raw_val
                    and depth < _MAX_URL_DEPTH
                    and ("=" in decoded_val)
                    and any(d in decoded_val for d in ("?", "#", "&", ";", ","))
                ):
                    if "?" in decoded_val or "#" in decoded_val:
                        san = _redact_relative_pqf(decoded_val, depth + 1)
                    else:
                        san = _redact_kv_section(decoded_val, depth + 1)
                    out.append(raw_key)
                    out.append("=")
                    out.append(san if san != decoded_val else raw_val)
                else:
                    out.append(seg)
        else:
            decoded_seg = _multi_unquote(seg)
            if decoded_seg != seg and depth < _MAX_URL_DEPTH and "=" in decoded_seg:
                san = _redact_kv_section(decoded_seg, depth + 1)
                out.append(san if san != decoded_seg else seg)
            elif "://" in decoded_seg and depth < _MAX_URL_DEPTH:
                san = _redact_urls(decoded_seg, depth + 1)
                out.append(san if san != decoded_seg else seg)
            else:
                out.append(seg)
        if j < n:
            out.append(raw[j])
        i = j + 1
    return "".join(out)


def _redact_fragment_value(frag: str, depth: int) -> str:
    fq = frag.find("?")
    if fq != -1 and "=" not in frag[:fq]:
        return _redact_kv_section(frag[:fq], depth) + "?" + _redact_kv_section(frag[fq + 1 :], depth)
    return _redact_kv_section(frag, depth)


def _redact_url(url: str, depth: int) -> str:
    sep = url.find("://")
    if sep == -1:
        return url
    scheme = url[:sep]
    rest = url[sep + 3 :]
    first_delim = _find_first_delim(rest, "/?#")
    before_delim = rest[:first_delim]
    q_or_frag = _find_first_delim(rest, "?#")
    nested_sep = rest.find("://", 0, q_or_frag)
    search_end = nested_sep if nested_sep != -1 else q_or_frag

    if "@" in before_delim:
        at_idx = rest.rfind("@", 0, search_end)
        next_delim = _find_first_delim(rest, "/?#", at_idx + 1)
        authority = "[REDACTED]@" + rest[at_idx + 1 : next_delim]
        pqf = rest[next_delim:]
    elif not _is_valid_host_port(before_delim):
        at_idx = rest.rfind("@", 0, search_end)
        if at_idx != -1:
            next_delim = _find_first_delim(rest, "/?#", at_idx + 1)
            authority = "[REDACTED]@" + rest[at_idx + 1 : next_delim]
            pqf = rest[next_delim:]
        else:
            authority = before_delim
            pqf = rest[first_delim:]
    else:
        scan = first_delim
        bad_at = -1
        while scan < search_end:
            idx = rest.find("@", scan, search_end)
            if idx == -1:
                break
            if idx == 0 or rest[idx - 1] != "/":
                bad_at = idx
                break
            scan = idx + 1
        if bad_at != -1:
            at_idx = rest.rfind("@", bad_at, search_end)
            next_delim = _find_first_delim(rest, "/?#", at_idx + 1)
            authority = "[REDACTED]@" + rest[at_idx + 1 : next_delim]
            pqf = rest[next_delim:]
        else:
            authority = before_delim
            pqf = rest[first_delim:]

    hash_idx = pqf.find("#")
    if hash_idx != -1:
        before_hash = pqf[:hash_idx]
        frag = pqf[hash_idx + 1 :]
        has_frag = True
    else:
        before_hash = pqf
        frag = ""
        has_frag = False
    q_idx = before_hash.find("?")
    if q_idx != -1:
        path = before_hash[:q_idx]
        query = before_hash[q_idx + 1 :]
        has_query = True
    else:
        path = before_hash
        query = ""
        has_query = False

    if "://" in path and depth < _MAX_URL_DEPTH:
        path = _redact_urls(path, depth + 1)

    parts = [scheme, "://", authority, path]
    if has_query:
        parts.append("?")
        parts.append(_redact_kv_section(query, depth))
    if has_frag:
        parts.append("#")
        parts.append(_redact_fragment_value(frag, depth))
    return "".join(parts)


def _redact_urls(text: str, depth: int = 0, *, scrub_bare: bool = False) -> str:
    if depth > _MAX_URL_DEPTH:
        return text
    if "://" not in text:
        return _redact_bare_pqf(text, depth) if scrub_bare else text
    n = len(text)
    pos = 0
    out: list[str] = []
    while pos < n:
        idx = text.find("://", pos)
        if idx == -1:
            tail = text[pos:]
            out.append(_redact_bare_pqf(tail, depth) if scrub_bare else tail)
            break
        scan_floor = max(pos, idx - 32)
        scheme_start = idx
        while scheme_start > scan_floor and text[scheme_start - 1] in _SCHEME_CHARS:
            scheme_start -= 1
        while scheme_start < idx and not (text[scheme_start].isascii() and text[scheme_start].isalpha()):
            scheme_start += 1
        if scheme_start == idx:
            chunk = text[pos : idx + 3]
            out.append(_redact_bare_pqf(chunk, depth) if scrub_bare else chunk)
            pos = idx + 3
            continue
        url_end = _find_url_end(text, idx + 3)
        url_end = _trim_unmatched_parens(text, scheme_start, url_end)
        url_text = text[scheme_start:url_end]
        gap = text[pos:scheme_start]
        out.append(_redact_bare_pqf(gap, depth) if scrub_bare else gap)
        out.append(_redact_url(url_text, depth))
        pos = url_end
    return "".join(out)


def _redact_bare_pqf(text: str, depth: int = 0) -> str:
    """Scrub secret query/fragment KV pairs even when no URL scheme is present."""
    if depth > _MAX_URL_DEPTH or ("?" not in text and "#" not in text):
        return text
    n = len(text)
    pos = 0
    out: list[str] = []
    while pos < n:
        match = _PQF_START_RE.search(text, pos)
        if match is None:
            out.append(text[pos:])
            break
        idx = match.start()
        end = _find_url_end(text, idx + 1)
        end = _trim_unmatched_parens(text, idx, end)
        seg = text[idx:end]
        out.append(text[pos:idx])
        if "=" in seg or "%" in seg or "://" in seg:
            out.append(_redact_relative_pqf(seg, depth))
        else:
            out.append(seg)
        pos = end
    return "".join(out)


def sanitize_text(text: str, *, max_chars: int = MAX_SANITIZE_CHARS) -> str:
    """Linear-time O(N) sanitizer for diagnostics and error strings."""
    if type(text) is not str:
        return ""
    capped = _cap_with_url_cutback(text, max_chars=max_chars)
    cleaned = strip_ansi(capped)
    cleaned = _redact_pem(cleaned)
    cleaned = _redact_auth(cleaned)
    cleaned = _redact_urls(cleaned, 0, scrub_bare=True)
    return cleaned


def _validate_slug_part(part: str) -> bool:
    return (
        type(part) is str
        and _SLUG_PART_RE.fullmatch(part) is not None
        and part not in (".", "..")
        and not part.startswith("-")
        and not part.endswith(".")
        and ".." not in part
    )


def _validate_github_url(url: object) -> tuple[str, str]:
    if type(url) is not str:
        raise Held("invalid_repository_identity")
    match = _GITHUB_URL_RE.fullmatch(url)
    if match is None:
        raise Held("invalid_repository_identity")
    owner, repo = match.group(1), match.group(2)
    if not _validate_slug_part(owner) or not _validate_slug_part(repo):
        raise Held("invalid_repository_identity")
    return owner, repo


def _github_slug(url: object) -> str:
    owner, repo = _validate_github_url(url)
    return owner + "/" + repo


def _validate_gh_api_path(path: object) -> str:
    if type(path) is not str or _GH_API_PATH_RE.fullmatch(path) is None:
        raise Held("invalid_gh_api_path")
    if ".." in path or "//" in path or _has_forbidden_unicode(path):
        raise Held("invalid_gh_api_path")
    return path


def _validate_pr_url(fork_url: str, pr_url: object) -> str:
    _validate_github_url(fork_url)
    if type(pr_url) is not str:
        raise Held("malformed_pr_url")
    pattern = re.compile(r"\A" + re.escape(fork_url) + r"/pull/[1-9][0-9]{0,15}\Z")
    if pattern.fullmatch(pr_url) is None:
        raise Held("malformed_pr_url")
    return pr_url


def _validate_argv(argv: object) -> list[str]:
    if type(argv) not in (list, tuple) or not argv:
        raise Held("invalid_command")
    checked: list[str] = []
    for item in argv:
        if type(item) is not str or "\x00" in item:
            raise Held("invalid_command")
        checked.append(item)
    return checked


def release_version(tag: str, prefix: str | None = None) -> tuple[int, int, int] | None:
    """Major.minor.patch, optional v, optional enrolled tag prefix. No prerelease."""
    if type(tag) is not str:
        return None
    body = tag
    if prefix is not None:
        if type(prefix) is not str:
            return None
        if prefix:
            if not body.startswith(prefix):
                return None
            body = body[len(prefix) :]
    match = _VERSION.fullmatch(body)
    if match is None:
        return None
    return tuple(int(part) for part in match.groups())


def is_patch_bump(previous: tuple[int, int, int], candidate: tuple[int, int, int]) -> bool:
    """Same major and minor, and a strictly higher patch."""
    if (type(previous) is not tuple or type(candidate) is not tuple
            or len(previous) != 3 or len(candidate) != 3
            or not all(type(part) is int for part in previous)
            or not all(type(part) is int for part in candidate)):
        return False
    return (previous[0] == candidate[0] and previous[1] == candidate[1]
            and candidate[2] > previous[2])


class PatchCiAuthority:
    """Re-read enrollment. The App-token attestation is an environment fact, not a flag.

    GH_TOKEN must be set and must differ from GITHUB_TOKEN when that is also set,
    so the default Actions token is not treated as the fork App token.
    """

    def permits(self, spec: SyncSpec, operation: str) -> bool:
        if type(operation) is not str or operation not in PATCH_OPERATIONS or not isinstance(spec, SyncSpec):
            return False
        if os.environ.get("ADE_FORK_APP_TOKEN_CI") != "1":
            return False
        token = os.environ.get("GH_TOKEN") or ""
        actions = os.environ.get("GITHUB_TOKEN") or ""
        if type(token) is not str or type(actions) is not str or not token or (actions and token == actions):
            return False
        if (type(spec.component) is not str
                or spec.component not in PATCH_COMPONENTS
                or spec.channel != "stable"
                or spec.strategy != "merge"):
            return False
        try:
            rows = load_policy()
        except (OSError, ValueError):
            return False
        if type(rows) is not list:
            return False
        row = next((item for item in rows if type(item) is dict and item.get("id") == spec.component), None)
        if row is None:
            return False
        row_tag_prefix = row.get("tag_prefix")
        same_prefix = (
            (spec.tag_prefix is None and row_tag_prefix is None)
            or (type(spec.tag_prefix) is str and type(row_tag_prefix) is str and spec.tag_prefix == row_tag_prefix)
        )
        return (row.get("strategy") == "merge" and row.get("channel") == "stable"
                and row.get("fork") == spec.fork and row.get("upstream") == spec.upstream
                and same_prefix)


def _validate_max_output_bytes(value: object) -> int:
    if type(value) is not int or value <= 0 or value > MAX_SUBPROCESS_OUTPUT_BYTES:
        raise Held("invalid_output_limit")
    return value


def _terminate_and_reap(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is None:
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=5.0)
    except (subprocess.TimeoutExpired, OSError):
        pass


def _run_bounded_subprocess(
    argv: list[str],
    *,
    cwd: Path | str | None,
    env: dict[str, str],
    timeout: float,
    max_output_bytes: int,
) -> subprocess.CompletedProcess[str]:
    deadline = time.monotonic() + timeout
    proc = subprocess.Popen(
        argv,
        cwd=cwd,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        close_fds=True,
        shell=False,
    )
    sel: selectors.BaseSelector | None = None
    out_chunks: list[bytes] = []
    err_chunks: list[bytes] = []
    total_bytes = 0
    try:
        sel = selectors.DefaultSelector()
        for name, stream in (("stdout", proc.stdout), ("stderr", proc.stderr)):
            if stream is None:
                continue
            os.set_blocking(stream.fileno(), False)
            sel.register(stream, selectors.EVENT_READ, data=name)
        while sel.get_map():
            remaining_s = deadline - time.monotonic()
            if remaining_s <= 0:
                _terminate_and_reap(proc)
                raise subprocess.TimeoutExpired(argv, timeout)
            events = sel.select(timeout=remaining_s)
            if not events:
                _terminate_and_reap(proc)
                raise subprocess.TimeoutExpired(argv, timeout)
            for key, _mask in events:
                stream = key.fileobj
                read_limit = min(_SUBPROCESS_READ_CHUNK, max_output_bytes - total_bytes + 1)
                try:
                    chunk = os.read(key.fd, read_limit)
                except BlockingIOError:
                    continue
                if not chunk:
                    sel.unregister(stream)
                    try:
                        stream.close()
                    except OSError:
                        pass
                    continue
                total_bytes += len(chunk)
                if total_bytes > max_output_bytes:
                    _terminate_and_reap(proc)
                    raise Held("command_output_limit:" + argv[0])
                if key.data == "stdout":
                    out_chunks.append(chunk)
                else:
                    err_chunks.append(chunk)
        remaining_s = deadline - time.monotonic()
        if remaining_s <= 0:
            _terminate_and_reap(proc)
            raise subprocess.TimeoutExpired(argv, timeout)
        try:
            returncode = proc.wait(timeout=remaining_s)
        except subprocess.TimeoutExpired:
            _terminate_and_reap(proc)
            raise
    except BaseException:
        _terminate_and_reap(proc)
        raise
    finally:
        if sel is not None:
            for key in list(sel.get_map().values()):
                sel.unregister(key.fileobj)
            sel.close()
        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
    stdout_text = b"".join(out_chunks).decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
    stderr_text = b"".join(err_chunks).decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
    return subprocess.CompletedProcess(argv, returncode, stdout_text, stderr_text)


class Runner:
    def __init__(
        self,
        timeout: int | float = DEFAULT_TIMEOUT_S,
        max_output_bytes: int = MAX_SUBPROCESS_OUTPUT_BYTES,
    ) -> None:
        self.timeout = _validate_timeout(timeout)
        self.max_output_bytes = _validate_max_output_bytes(max_output_bytes)

    def __call__(self, argv: list[str], cwd: Path | None = None, timeout: int | float | None = None):
        checked_argv = _validate_argv(argv)
        if cwd is not None:
            if not isinstance(cwd, Path) and type(cwd) is not str:
                raise Held("invalid_path")
            if "\x00" in os.fspath(cwd):
                raise Held("invalid_path")
        effective_timeout = self.timeout if timeout is None else _validate_timeout(timeout)
        home = resolve_home(os.environ)
        env = dict(os.environ, HOME=home, GIT_TERMINAL_PROMPT="0", GIT_MERGE_AUTOEDIT="no")
        return _run_bounded_subprocess(
            checked_argv,
            cwd=cwd,
            env=env,
            timeout=effective_timeout,
            max_output_bytes=self.max_output_bytes,
        )


class Sync:
    def __init__(self, runner=None, authority=None, *, use_gh_cache: bool | None = None, gh_cache_dir: Path | str | None = None):
        self.runner = runner or Runner()
        self.authority = authority or DenyPolicy()
        self._use_gh_cache = (runner is None) if use_gh_cache is None else (use_gh_cache is True)
        self._gh_cache_dir = gh_cache_dir

    def _gh_rest_get(self, path: str) -> str:
        safe_path = _validate_gh_api_path(path)
        if not self._use_gh_cache:
            return self.run(["gh", "api", safe_path]).stdout
        bin_dir = str(Path(__file__).resolve().parent)
        if bin_dir not in sys.path:
            sys.path.insert(0, bin_dir)
        import ade_gh_cache

        def _raw_runner(argv: list[str]) -> tuple[int, str, str]:
            checked = _validate_argv(argv)
            try:
                r = self.runner(["gh", *checked], None)
            except subprocess.TimeoutExpired as exc:
                raise Held("command_timeout:gh") from exc
            except subprocess.SubprocessError as exc:
                raise Held("command_failed:gh") from exc
            if (not isinstance(r, subprocess.CompletedProcess) or type(r.returncode) is not int
                    or type(r.stdout) is not str or type(r.stderr) is not str):
                raise Held("malformed_runner_output")
            return r.returncode, r.stdout, r.stderr

        try:
            res = ade_gh_cache.cached_rest_get(
                safe_path,
                runner=_raw_runner,
                reserve_min_ratio=ade_gh_cache.DEFAULT_RESERVE_RATIO,
                cache_dir=self._gh_cache_dir,
            )
        except ade_gh_cache.RestReserveLowError as exc:
            raise Held("github_rest_reserve_low") from exc
        except ade_gh_cache.GhCacheError as exc:
            raise Held("command_failed:gh") from exc
        if type(res.status) is not int or res.status != 200 or type(res.body) is not str:
            raise Held("command_failed:gh")
        return res.body

    def run(self, argv, cwd=None, allowed=(0,)):
        checked = _validate_argv(argv)
        if checked[0] not in ("git", "gh"):
            raise Held("invalid_command")
        if type(allowed) not in (tuple, list, set, frozenset) or not all(type(code) is int for code in allowed):
            raise Held("invalid_allowed_codes")
        try:
            r = self.runner(checked, cwd)
        except subprocess.TimeoutExpired as exc:
            raise Held("command_timeout:" + checked[0]) from exc
        if (not isinstance(r, subprocess.CompletedProcess) or type(r.returncode) is not int
                or type(r.stdout) is not str or type(r.stderr) is not str):
            raise Held("malformed_runner_output")
        if not any(r.returncode == code for code in allowed):
            raise Held("command_failed:" + checked[0])
        return r

    def git(self, workspace, *args):
        return self.run(["git", *args], workspace).stdout.strip()

    def sha(self, value):
        if type(value) is not str or _SHA_RE.fullmatch(value) is None:
            raise Held("invalid_commit_identity")
        return value

    def validate(self, spec):
        if not isinstance(spec, SyncSpec):
            raise Held("invalid_spec")
        if (type(spec.component) is not str
                or _COMPONENT_RE.fullmatch(spec.component) is None
                or ".." in spec.component):
            raise Held("invalid_component")
        if (type(spec.channel) is not str
                or not spec.channel
                or _has_forbidden_unicode(spec.channel)
                or any(ch.isspace() for ch in spec.channel)):
            raise Held("unsupported_channel")
        if type(spec.strategy) is not str:
            raise Held("owner_managed_adapter_required")
        _validate_github_url(spec.fork)
        _validate_github_url(spec.upstream)
        if spec.fork.lower() == spec.upstream.lower():
            raise Held("upstream_publication_forbidden")
        self.ref(spec.base_ref)
        if not spec.base_ref.startswith("refs/heads/"):
            raise Held("invalid_base_ref")
        if spec.tag_prefix is not None:
            if (type(spec.tag_prefix) is not str
                    or _TAG_PREFIX_RE.fullmatch(spec.tag_prefix) is None
                    or spec.tag_prefix.endswith("/")
                    or ".." in spec.tag_prefix
                    or "//" in spec.tag_prefix):
                raise Held("invalid_tag_prefix")
            parts = spec.tag_prefix.split("/")
            if any(not part or part.startswith(".") or part.startswith("-") or part.endswith(".lock") for part in parts):
                raise Held("invalid_tag_prefix")

    def ref(self, ref):
        if type(ref) is not str or not ref.startswith("refs/") or _REF_RE.fullmatch(ref) is None:
            raise Held("invalid_ref")
        if ".." in ref or "//" in ref or ref.endswith("/") or ref.endswith("."):
            raise Held("invalid_ref")
        parts = ref.split("/")
        if len(parts) < 3 or any(
            not part or part.startswith(".") or part.startswith("-") or part.endswith(".lock")
            for part in parts
        ):
            raise Held("invalid_ref")
        self.run(["git", "check-ref-format", ref])
        return ref

    def remote(self, url, ref):
        _validate_github_url(url)
        self.ref(ref)
        out = self.run(["git", "ls-remote", "--", url, ref, ref + "^{}"]).stdout
        rows = {}
        for line in out.splitlines():
            parts = line.split("\t")
            if len(parts) != 2 or parts[1] in rows or parts[1] not in (ref, ref + "^{}"):
                raise Held("malformed_remote_output")
            rows[parts[1]] = self.sha(parts[0])
        if ref not in rows:
            raise Held("missing_ref")
        return rows[ref], rows.get(ref + "^{}", rows[ref])

    def discover(self, spec):
        self.validate(spec)
        if spec.strategy != "merge":
            raise Held("owner_managed_adapter_required")
        if spec.channel == "stable":
            slug = _github_slug(spec.upstream)
            if spec.tag_prefix is None:
                raw_rel = self._gh_rest_get("repos/" + slug + "/releases/latest")
                try:
                    release = _strict_json_loads(raw_rel)
                    if (type(release) is not dict
                            or release.get("draft") is not False or release.get("prerelease") is not False
                            or type(release.get("tag_name")) is not str):
                        raise Held("stable_release_unavailable")
                    ref = self.ref("refs/tags/" + release["tag_name"])
                except Held:
                    raise
                except (ValueError, AttributeError) as exc:
                    raise Held("stable_release_unavailable") from exc
            else:
                raw_rels = self._gh_rest_get("repos/" + slug + "/releases?per_page=100")
                try:
                    releases = _strict_json_loads(raw_rels)
                    if type(releases) is not list:
                        raise Held("stable_release_unavailable")
                    tag_re = re.compile(r"\A" + re.escape(spec.tag_prefix) + r"v?[0-9]+(?:[._-][A-Za-z0-9]+)*\Z")
                    matches = []
                    for rel in releases:
                        if (type(rel) is dict
                                and rel.get("draft") is False
                                and rel.get("prerelease") is False
                                and type(rel.get("tag_name")) is str
                                and tag_re.fullmatch(rel["tag_name"]) is not None):
                            created = rel.get("created_at")
                            published = rel.get("published_at")
                            if (created is not None and type(created) is not str) or (
                                published is not None and type(published) is not str
                            ):
                                raise Held("stable_release_unavailable")
                            matches.append((created or "", published or "", rel))
                    if not matches:
                        raise Held("stable_release_unavailable")
                    best = max(
                        enumerate(matches),
                        key=lambda pair: (pair[1][0], pair[1][1], -pair[0]),
                    )[1][2]
                    ref = self.ref("refs/tags/" + best["tag_name"])
                except Held:
                    raise
                except (ValueError, AttributeError, TypeError) as exc:
                    raise Held("stable_release_unavailable") from exc
        elif spec.channel.startswith("branch:"):
            ref = self.ref("refs/heads/" + spec.channel.removeprefix("branch:"))
        else:
            raise Held("unsupported_channel")
        base = self.remote(spec.fork, spec.base_ref)[1]
        obj, commit = self.remote(spec.upstream, ref)
        key = hashlib.sha256((base + obj + commit).encode("utf-8")).hexdigest()[:24]
        return Plan(spec, base, ref, obj, commit, f"ade-sync/{spec.component}/{key}")

    def unchanged(self, plan):
        if self.remote(plan.spec.fork, plan.spec.base_ref)[1] != plan.base:
            raise Held("fork_base_changed")
        if self.remote(plan.spec.upstream, plan.upstream_ref) != (plan.upstream_object, plan.upstream_commit):
            raise Held("upstream_ref_changed")

    def prs(self, spec):
        self.validate(spec)
        raw = self.run(["gh", "pr", "list", "--repo", spec.fork, "--state", "open",
                        "--limit", "1000", "--json", "url,headRefName,headRefOid,baseRefName"]).stdout
        try:
            rows = _strict_json_loads(raw)
            if type(rows) is not list or len(rows) >= 1000:
                raise Held("ambiguous_pr_inventory")
            for row in rows:
                if (type(row) is not dict or not all(type(row.get(k)) is str for k in
                        ("url", "headRefName", "headRefOid", "baseRefName"))):
                    raise Held("malformed_pr_output")
                for key in ("headRefName", "baseRefName"):
                    name = row[key]
                    if not name or name.startswith("-") or _has_forbidden_unicode(name) or any(ch.isspace() for ch in name):
                        raise Held("malformed_pr_output")
                self.sha(row["headRefOid"])
            return rows
        except Held:
            raise
        except (ValueError, TypeError) as exc:
            raise Held("malformed_pr_output") from exc

    def apply(self, plan, workspace, publication_remote, *, unattended=False):
        """Caller exclusively owns workspace; lock serializes this API's retries.

        Trusted authority must bind the complete spec, exact operation and caller.
        No candidate file, CLI flag or receipt is accepted as authority.
        """
        self.validate(plan.spec)
        if type(unattended) is not bool:
            raise Held("invalid_unattended_flag")
        for operation in ("stage", "publish", "pull-request"):
            if self.authority.permits(plan.spec, operation) is not True:
                raise Held("policy_authority_unavailable:" + operation)
        if unattended and self.authority.permits(plan.spec, "app-token-ci") is not True:
            raise Held("github_app_token_required")
        if plan.spec.strategy != "merge":
            raise Held("owner_managed_adapter_required")
        if publication_remote != plan.spec.fork:
            raise Held("wrong_publication_remote")
        ws_fd, workspace_path = _open_dir_nofollow(workspace, create=False)
        _safe_close(ws_fd)
        if workspace_path.name in ("", ".", ".."):
            raise Held("invalid_path")
        parent_fd, _ = _open_dir_nofollow(workspace_path.parent, create=False)
        lock_name = workspace_path.name + ".fork-sync.lock"
        # Keep one inode permanently: unlinking permits concurrent owners of
        # different inodes at the same pathname. Kernel releases flock on death.
        lock_fd: int | None = None
        locked = False
        try:
            lock_fd = _open_lockfile(parent_fd, lock_name)
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                locked = True
            except BlockingIOError as exc:
                raise Held("workspace_locked") from exc
            return self._apply(plan, workspace_path, unattended=unattended)
        except Held:
            raise
        except OSError as exc:
            raise Held("unsafe_lockfile") from exc
        finally:
            if locked and lock_fd is not None:
                try:
                    fcntl.flock(lock_fd, fcntl.LOCK_UN)
                except OSError:
                    pass
            _safe_close(lock_fd)
            _safe_close(parent_fd)

    def mutation_authority(self, spec, operation, unattended):
        if self.authority.permits(spec, operation) is not True:
            raise Held("policy_authority_unavailable:" + operation)
        if unattended and self.authority.permits(spec, "app-token-ci") is not True:
            raise Held("github_app_token_required")

    def _apply(self, p, w, *, unattended=False):
        s = p.spec
        if self.git(w, "status", "--porcelain", "--untracked-files=all"):
            raise Held("dirty_workspace")
        if self.git(w, "rev-parse", "--is-shallow-repository") != "false":
            raise Held("complete_ancestry_required")
        self.unchanged(p)
        self.sha(p.base)
        self.sha(p.upstream_commit)
        self.sha(p.upstream_object)
        self.ref(p.upstream_ref)
        expected = "ade-sync/" + s.component + "/" + hashlib.sha256(
            (p.base + p.upstream_object + p.upstream_commit).encode("utf-8")).hexdigest()[:24]
        if (type(p.branch) is not str
                or _CANDIDATE_BRANCH_RE.fullmatch(p.branch) is None
                or p.branch != expected):
            raise Held("invalid_candidate_branch")
        rows = self.prs(s)
        # Conservative: all open PRs to this integration base are exclusive.
        base_branch = s.base_ref.removeprefix("refs/heads/")
        active = [r for r in rows if r["baseRefName"] == base_branch]
        if any(r["headRefName"] != p.branch for r in active) or len(active) > 1:
            raise Held("unrelated_active_pr")
        existing = self.run(["git", "ls-remote", "--", s.fork, "refs/heads/" + p.branch]).stdout.strip()
        if existing:
            parts = existing.split("\t")
            if len(parts) != 2 or parts[1] != "refs/heads/" + p.branch:
                raise Held("malformed_candidate_ref")
            head = self.sha(parts[0])
            self.git(w, "fetch", "--no-tags", "--", s.fork, "refs/heads/" + p.branch)
            if self.git(w, "rev-parse", "--verify", "--end-of-options", "FETCH_HEAD") != head:
                raise Held("candidate_changed")
            # Require our exact two-parent merge, never trust a branch name alone.
            parents = self.git(w, "show", "-s", "--format=%P", "--end-of-options", head).split()
            if parents != [p.base, p.upstream_commit]:
                raise Held("candidate_identity_mismatch")
        else:
            if active:
                raise Held("missing_candidate_branch")
            current = self.sha(self.git(w, "rev-parse", "--verify", "--end-of-options", "HEAD"))
            branch_result = self.run(["git", "symbolic-ref", "--quiet", "--short", "HEAD"],
                                     w, allowed=(0, 1))
            local_branch = branch_result.stdout.strip()
            if branch_result.returncode == 1:
                if local_branch or branch_result.stderr.strip():
                    raise Held("unexpected_symbolic_ref_result")
                local_branch = None  # clean exact-commit CI/task checkout
            elif not local_branch:
                raise Held("unexpected_symbolic_ref_result")
            if local_branch == p.branch:
                if self.git(w, "show", "-s", "--format=%P", "--end-of-options", current).split() != [p.base, p.upstream_commit]:
                    raise Held("candidate_identity_mismatch")
                head = current
            else:
                if current != p.base:
                    raise Held("workspace_base_mismatch")
                self.git(w, "fetch", "--no-tags", "--", s.upstream, p.upstream_ref)
                if self.git(w, "rev-parse", "--verify", "--end-of-options", "FETCH_HEAD^{commit}") != p.upstream_commit:
                    raise Held("upstream_ref_changed")
                self.git(w, "switch", "-c", p.branch)
                result = self.run(["git", "-c", "core.hooksPath=/dev/null", "merge", "--no-ff", "--no-edit",
                                   "-m", "Integrate exact upstream candidate", p.upstream_commit], w, allowed=(0, 1))
                if result.returncode:
                    # MERGE_HEAD, index stages, worktree and Git messages survive.
                    _atomic_write_text_in_dir(
                        w.parent,
                        w.name + ".fork-sync-conflict.txt",
                        sanitize_text(result.stdout + result.stderr),
                    )
                    raise Held("merge_conflict_diagnostics_retained")
                head = self.sha(self.git(w, "rev-parse", "--verify", "--end-of-options", "HEAD"))
                if self.git(w, "show", "-s", "--format=%P", "--end-of-options", head).split() != [p.base, p.upstream_commit]:
                    raise Held("no_new_integration")
            self.unchanged(p)
            self.mutation_authority(s, "publish", unattended)
            # Normal Git push only; no force or default-branch refspec.
            self.git(w, "push", "--no-follow-tags", "--recurse-submodules=no", "--",
                     s.fork, head + ":refs/heads/" + p.branch)
        self.unchanged(p)
        if active:
            if active[0]["headRefOid"] != head:
                raise Held("pr_head_changed")
            url = active[0]["url"]
        else:
            self.mutation_authority(s, "pull-request", unattended)
            url = self.run(["gh", "pr", "create", "--repo", s.fork,
                "--head", p.branch, "--base", base_branch,
                "--title", "Integrate upstream for " + s.component,
                "--body", f"Base: {p.base}\nUpstream: {p.upstream_commit}\nCandidate: {head}\n"
                "Qualification pending for this exact head. Normal CI and required review must pass. "
                "No adversary verdict supplied; obtain review before merge."]).stdout.strip()
        _validate_pr_url(s.fork, url)
        return {"status": "pr_pending", "head": head, "base": p.base,
                "upstream": p.upstream_commit, "pr": url, "qualified": False}

    def _ancestor(self, workspace, commit, base):
        self.sha(commit)
        self.sha(base)
        result = self.run(["git", "merge-base", "--is-ancestor", "--", commit, base], workspace, allowed=(0, 1))
        if result.returncode not in (0, 1):
            raise Held("command_failed:git")
        return result.returncode == 0

    def _version_tags(self, spec, workspace):
        """Fetch upstream tags into a private namespace and return name -> commit."""
        _validate_github_url(spec.upstream)
        listed = self.run(["git", "ls-remote", "--tags", "--", spec.upstream]).stdout
        remote = {}
        for line in listed.splitlines():
            parts = line.split("\t")
            if len(parts) != 2 or not parts[1].startswith("refs/tags/"):
                raise Held("malformed_remote_output")
            name = parts[1][len("refs/tags/") :]
            if name.endswith("^{}"):
                name = name[:-3]
                remote.setdefault(name, {})["peel"] = self.sha(parts[0])
            else:
                remote.setdefault(name, {})["object"] = self.sha(parts[0])
        self.git(workspace, "fetch", "--no-tags", "--", spec.upstream,
                 "refs/tags/*:refs/tags/ade-upstream/*")
        shown = self.run(["git", "for-each-ref",
                          "--format=%(refname)%00%(objectname)%00%(*objectname)",
                          "--", "refs/tags/ade-upstream"], workspace).stdout
        local = {}
        for line in shown.splitlines():
            fields = line.split("\0")
            if len(fields) != 3 or not fields[0].startswith("refs/tags/ade-upstream/"):
                raise Held("malformed_remote_output")
            name = fields[0][len("refs/tags/ade-upstream/") :]
            local[name] = self.sha(fields[2] or fields[1])
        commits = {}
        for name, row in remote.items():
            if "object" not in row or release_version(name, spec.tag_prefix) is None:
                continue
            commit = row.get("peel", row["object"])
            if local.get(name) != commit:
                raise Held("upstream_ref_changed")
            commits[name] = commit
        return commits

    def patch_release(self, plan, workspace):
        """Open a pull request only for a patch bump, then arm auto-merge.

        A minor, major, unknown base, or already-integrated tag does not push.
        Auto-merge is armed only when the base branch has a required status check.
        """
        spec = plan.spec
        self.validate(spec)
        if spec.component not in PATCH_COMPONENTS:
            raise Held("patch_component_not_enrolled")
        for operation in ("stage", "publish", "pull-request", "app-token-ci"):
            if self.authority.permits(spec, operation) is not True:
                raise Held("policy_authority_unavailable:" + operation)
        self.sha(plan.base)
        self.sha(plan.upstream_commit)
        self.ref(plan.upstream_ref)
        ws_fd, workspace_path = _open_dir_nofollow(workspace, create=False)
        _safe_close(ws_fd)
        self.git(workspace_path, "fetch", "--no-tags", "--", spec.upstream, plan.upstream_ref)
        if self.git(workspace_path, "rev-parse", "--verify", "--end-of-options", "FETCH_HEAD^{commit}") != plan.upstream_commit:
            raise Held("upstream_ref_changed")
        candidate = plan.upstream_ref.removeprefix("refs/tags/")
        candidate_version = release_version(candidate, spec.tag_prefix)
        if candidate_version is None:
            raise Held("not_patch_release")
        if self._ancestor(workspace_path, plan.upstream_commit, plan.base):
            raise Held("already_integrated")
        tags = self._version_tags(spec, workspace_path)
        best_name, best_version = None, None
        for name, commit in tags.items():
            version = release_version(name, spec.tag_prefix)
            if version is None or not self._ancestor(workspace_path, commit, plan.base):
                continue
            if best_version is None or version > best_version:
                best_name, best_version = name, version
        if best_version is None or not is_patch_bump(best_version, candidate_version):
            raise Held("integrated_tag_unknown" if best_version is None else "not_patch_release")
        result = self.apply(plan, workspace_path, spec.fork, unattended=True)
        self.arm_auto_merge(spec, result["pr"])
        return {**result, "previous_tag": best_name, "auto_merge": "armed", "qualified": False}

    def arm_auto_merge(self, spec, pr_url):
        self.validate(spec)
        if self.authority.permits(spec, "auto-merge") is not True:
            raise Held("policy_authority_unavailable:auto-merge")
        _validate_pr_url(spec.fork, pr_url)
        slug = _github_slug(spec.fork)
        branch = quote(spec.base_ref.removeprefix("refs/heads/"), safe="/")
        response = self.run(["gh", "api", "--method", "GET",
                             f"repos/{slug}/branches/{branch}/protection"], allowed=(0, 1))
        contexts = []
        if response.returncode == 0:
            try:
                protection = _strict_json_loads(response.stdout)
            except (Held, ValueError) as exc:
                raise Held("required_check_absent") from exc
            checks = protection.get("required_status_checks") if type(protection) is dict else None
            raw = checks.get("contexts") if type(checks) is dict else None
            if type(raw) is list:
                contexts = [item for item in raw if type(item) is str and item]
            if not contexts and type(checks) is dict and type(checks.get("checks")) is list:
                for item in checks["checks"]:
                    if type(item) is dict and type(item.get("context")) is str and item["context"]:
                        contexts.append(item["context"])
                    elif type(item) is str and item:
                        contexts.append(item)
        if not contexts:
            raise Held("required_check_absent")
        self.run(["gh", "pr", "merge", "--repo", slug, "--auto", "--merge", "--", pr_url])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("plan", "apply", "patch"))
    parser.add_argument("--id", required=True)
    parser.add_argument("--workspace", default=None)
    args = parser.parse_args(argv)
    try:
        if type(args.id) is not str or not args.id:
            raise Held("invalid_component")
        if args.command == "patch" and os.environ.get("ADE_FORK_APP_TOKEN_CI") != "1":
            raise Held("github_app_token_required")
        rows = load_policy()  # fixed module-relative trusted path
        if type(rows) is not list:
            raise Held("component_not_enrolled")
        row = next((r for r in rows if type(r) is dict and r.get("id") == args.id), None)
        if row is None:
            raise Held("component_not_enrolled")
        if args.command == "apply":
            raise Held("policy_authority_unavailable:foundation_has_no_operation_grants")
        for key in ("id", "fork", "upstream", "channel", "strategy"):
            if type(row.get(key)) is not str:
                raise Held("invalid_spec")
        tag_prefix = row.get("tag_prefix")
        if tag_prefix is not None and type(tag_prefix) is not str:
            raise Held("invalid_tag_prefix")
        # The registry has no base-ref authority yet; inspect GitHub's default.
        sync = Sync(authority=PatchCiAuthority()) if args.command == "patch" else Sync()
        slug = _github_slug(row["fork"])
        raw = sync.run(["gh", "api", "repos/" + slug]).stdout
        repo = _strict_json_loads(raw)
        if type(repo) is not dict or type(repo.get("default_branch")) is not str or not repo["default_branch"]:
            raise Held("invalid_base_ref")
        spec = SyncSpec(row["id"], row["fork"], row["upstream"],
                        "refs/heads/" + repo["default_branch"], row["channel"], row["strategy"],
                        tag_prefix=tag_prefix)
        plan = sync.discover(spec)
        if args.command == "plan":
            print(json.dumps({"status": "planned", "authorized": False, "plan": asdict(plan)}, allow_nan=False))
            return 0
        if type(args.workspace) is not str or not args.workspace:
            raise Held("workspace_required")
        try:
            result = sync.patch_release(plan, args.workspace)
        except Held as exc:
            if str(exc) in _SKIP_REASONS:
                print(json.dumps({"status": "skipped", "reason": str(exc), "authorized": False}, allow_nan=False))
                return 0
            raise
        print(json.dumps({**result, "authorized": False}, allow_nan=False))
        return 0
    except (Held, ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        print(json.dumps({"status": "held", "reason": sanitize_text(str(exc)), "authorized": False}, allow_nan=False))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
