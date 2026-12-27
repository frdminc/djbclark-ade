"""ade_gh_cache: shared GitHub REST ETag cache, cached login, and 20% REST-core reserve ledger.

Pure stdlib (Python 3.9+), zero external dependencies. Used by `bin/ade-merge-ready`,
`bin/review_bots.py`, `bin/ade_fork_sync.py`, and `bin/ade-gh-guard` to reduce shared
GitHub REST core API consumption:

- Conditional GETs (`If-None-Match` via `gh api <path> -i`): HTTP 304 Not Modified returns
  the cached body at 0 REST quota cost.
- Passive REST-core rate-limit ledger (`rate-limit-*.json`, 0600, atomic write, flock):
  updated for free from `X-RateLimit-*` response headers whenever `X-RateLimit-Resource`
  is `core`. `check_rest_reserve()` guards non-essential REST callers at a 20% reserve
  floor (default 1,000/5,000) without making extra `rate_limit` API calls.
- Cached `gh api user` login (`login-<hash>.json`, 24h TTL, keyed by real `gh` binary
  identity + `GH_HOST` + `GH_CONFIG_DIR`/`XDG_CONFIG_HOME` + `hosts.yml` fingerprint +
  token env fingerprints).
- Lightweight REST-risk classification for `bin/ade-gh-guard` (warn below 20% REST core;
  shed `--watch` REST polls below 20%, non-essential REST reads below 5% or when
  `ADE_GH_SHED_REST=1`, and conditional `If-None-Match` GETs only at 0 remaining unless
  `ADE_GH_ALLOW_LOW_QUOTA=1`; never blocks GraphQL, `rate_limit`, `gh event`, `--help`,
  or writes).

Cache directory defaults to `~/.local/state/djbclark-ade/gh-cache` (override via
`ADE_GH_CACHE_DIR`). Never persists tokens, cookies, or authorization headers.
"""
from __future__ import annotations

from dataclasses import dataclass
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Mapping
from urllib.parse import unquote

_LIB_DIR = str(Path(__file__).resolve().parents[1] / "lib")
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)

from ade_diag_redact import sanitize_diagnostic as _shared_sanitize_diagnostic

ENV_CACHE_DIR = "ADE_GH_CACHE_DIR"
ENV_ALLOW_LOW_QUOTA = "ADE_GH_ALLOW_LOW_QUOTA"
ENV_SHED_REST = "ADE_GH_SHED_REST"

DEFAULT_RESERVE_RATIO = 0.20
CRITICAL_SHED_RATIO = 0.05
DEFAULT_LOGIN_TTL_S = 86400
MAX_LEDGER_AGE_S = 3600
MAX_CACHE_FILE_BYTES = 4 * 1024 * 1024
MAX_BODY_BYTES = 2 * 1024 * 1024
MAX_HOSTS_YML_BYTES = 64 * 1024
MAX_ETAG_LEN = 256
MAX_JSON_DEPTH = 64
MAX_JSON_NODES = 100_000
MAX_JSON_INT_DIGITS = 64
MAX_TIMEOUT_S = 300.0
MAX_PATH_LEN = 4096
MAX_HEADER_COUNT = 32
MAX_HEADER_LEN = 4096
MAX_HTTP_CHAINS = 16
MAX_HTTP_HEADERS = 256
MAX_DIAG_PRE_SANITIZE_CHARS = 65_536
MAX_DIAG_CHARS = 300
MAX_INT_STR_LEN = 20
LOCK_TIMEOUT_S = 5.0
LOCK_POLL_INTERVAL_S = 0.02

_HTTP_STATUS_RE = re.compile(r"^HTTP/\d(?:\.\d)?\s+(\d{3})(?:\s[^\r\n]*)?\r?$", re.IGNORECASE)
_ETAG_SAFE_RE = re.compile(r"^[\x21-\x7e]{1,256}$")
_LOGIN_SAFE_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})(?:\[bot\])?$")
_HOST_SAFE_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9][!#$%&'*+\-.^_`|~0-9A-Za-z]*$")
_MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_GLOBAL_VALUE_FLAGS = frozenset({"-R", "--repo", "--hostname"})
_API_VALUE_FLAGS = frozenset({
    "-H", "--header",
    "-q", "--jq",
    "-t", "--template",
    "-p", "--preview",
    "--hostname",
    "--cache",
    "-X", "--method",
})

_LONE_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")

GhRawRunner = Callable[[list[str]], tuple[int, str, str]]


class GhCacheError(RuntimeError):
    """Base error for `ade_gh_cache` operations."""


class RestReserveLowError(GhCacheError):
    """Raised when local REST-core reserve is below threshold and a network call would spend quota."""

    def __init__(self, decision: ReserveDecision) -> None:
        super().__init__(decision.reason)
        self.decision = decision


class RestGetError(GhCacheError):
    """Raised when a `gh api` REST GET fails with a non-304/non-200 error."""

    def __init__(self, returncode: int, status: int | None, detail: str) -> None:
        self.returncode = returncode
        self.status = status
        self.detail = sanitize_diagnostic(detail)
        super().__init__(self.detail)


@dataclass(frozen=True)
class ReserveDecision:
    ok: bool
    remaining: int | None = None
    limit: int | None = None
    reset_epoch: int | None = None
    reason: str = ""


@dataclass(frozen=True)
class RestGetResult:
    status: int
    body: str
    from_cache: bool = False
    not_modified: bool = False
    etag: str = ""


def _has_ctrl_or_nul(value: str) -> bool:
    return any(ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F for ch in value)


def _is_finite_real(val: Any) -> bool:
    return not isinstance(val, bool) and isinstance(val, (int, float)) and math.isfinite(val)


def _check_owner(st: os.stat_result) -> bool:
    return not hasattr(os, "getuid") or st.st_uid == os.getuid()


def _validate_timeout(timeout: float) -> float:
    if not _is_finite_real(timeout) or timeout <= 0 or timeout > MAX_TIMEOUT_S:
        raise GhCacheError(f"invalid timeout: {timeout!r} (must be finite in (0, {MAX_TIMEOUT_S:g}])")
    return float(timeout)


def _validate_gh_bin(gh_bin: str) -> str:
    if (
        not isinstance(gh_bin, str)
        or not gh_bin
        or len(gh_bin) > MAX_PATH_LEN
        or _has_ctrl_or_nul(gh_bin)
        or gh_bin != gh_bin.strip()
        or gh_bin.startswith("-")
    ):
        raise GhCacheError("invalid gh binary path")
    return gh_bin


def _validate_env(env: Mapping[str, str] | None) -> dict[str, str] | None:
    if env is None:
        return None
    if not isinstance(env, Mapping):
        raise GhCacheError("env must be a mapping")
    out: dict[str, str] = {}
    for k, v in env.items():
        if not isinstance(k, str) or not isinstance(v, str):
            raise GhCacheError("env keys and values must be strings")
        if not k or "=" in k or _has_ctrl_or_nul(k) or "\x00" in v:
            raise GhCacheError("invalid env entry")
        out[k] = v
    return out


def _validate_path_str(raw: str, label: str) -> Path:
    if not isinstance(raw, str) or not raw or len(raw) > MAX_PATH_LEN or _has_ctrl_or_nul(raw):
        raise GhCacheError(f"invalid {label}")
    return Path(raw).expanduser()


def sanitize_diagnostic(text: object) -> str:
    """Sanitize diagnostic/stderr/error text via shared linear-time `ade_diag_redact`."""
    return _shared_sanitize_diagnostic(text, max_len=None, single_line=False)


def _format_diag_detail(raw: str, fallback: str) -> str:
    bounded = raw[:MAX_DIAG_PRE_SANITIZE_CHARS] if len(raw) > MAX_DIAG_PRE_SANITIZE_CHARS else raw
    cleaned = sanitize_diagnostic(bounded).replace("\n", " ").replace("\t", " ").strip()
    if not cleaned:
        return sanitize_diagnostic(fallback)[:MAX_DIAG_CHARS]
    return cleaned[:MAX_DIAG_CHARS]


def resolve_cache_dir(
    cache_dir: Path | str | None = None,
    *,
    env: Mapping[str, str] | None = None,
) -> Path:
    if cache_dir is not None:
        return _validate_path_str(str(cache_dir), "cache directory")
    src = os.environ if env is None else env
    raw = src.get(ENV_CACHE_DIR) or ""
    if raw and _has_ctrl_or_nul(raw):
        raise GhCacheError(f"invalid {ENV_CACHE_DIR}")
    raw_stripped = raw.strip()
    if raw_stripped:
        return _validate_path_str(raw_stripped, ENV_CACHE_DIR)
    home_raw = src.get("HOME") or str(Path.home())
    if _has_ctrl_or_nul(home_raw):
        raise GhCacheError("invalid HOME directory")
    home = Path(home_raw).expanduser()
    return home / ".local" / "state" / "djbclark-ade" / "gh-cache"


def _resolve_host(host: str | None, env: Mapping[str, str]) -> str:
    raw_val = host if host is not None else (env.get("GH_HOST") or "github.com")
    if not isinstance(raw_val, str) or _has_ctrl_or_nul(raw_val):
        raise GhCacheError("invalid GitHub host")
    raw = raw_val.strip().lower()
    if not raw:
        return "github.com"
    if len(raw) > 253 or not _HOST_SAFE_RE.fullmatch(raw):
        raise GhCacheError(f"invalid GitHub host: {sanitize_diagnostic(raw)[:64]!r}")
    return raw


def _open_safe_dir_fd(path: Path, *, root: Path | None = None, create: bool = False) -> int | None:
    """Open `path` as a non-symlink directory fd owned by the current user; optionally create (0700)."""
    dir_flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    if _has_ctrl_or_nul(str(path)) or (root is not None and _has_ctrl_or_nul(str(root))):
        return None
    use_dir_fd = os.open in os.supports_dir_fd
    try:
        if root is not None:
            try:
                rel = path.relative_to(root)
            except ValueError:
                rel = None
            if rel is not None:
                if root.is_symlink():
                    return None
                if create and not root.exists():
                    root.mkdir(parents=True, exist_ok=True, mode=0o700)
                try:
                    cur_fd = os.open(str(root), dir_flags)
                except OSError:
                    return None
                try:
                    st_root = os.fstat(cur_fd)
                    if not stat.S_ISDIR(st_root.st_mode) or not _check_owner(st_root):
                        os.close(cur_fd)
                        return None
                    if (st_root.st_mode & 0o777) != 0o700:
                        try:
                            os.fchmod(cur_fd, 0o700)
                        except OSError:
                            pass
                    for idx, part in enumerate(rel.parts):
                        if part in ("", ".", ".."):
                            os.close(cur_fd)
                            return None
                        if use_dir_fd:
                            if create:
                                try:
                                    os.mkdir(part, 0o700, dir_fd=cur_fd)
                                except FileExistsError:
                                    pass
                            next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
                        else:
                            sub_path = root.joinpath(*rel.parts[: idx + 1])
                            if sub_path.is_symlink():
                                os.close(cur_fd)
                                return None
                            if create:
                                sub_path.mkdir(exist_ok=True, mode=0o700)
                            next_fd = os.open(str(sub_path), dir_flags)
                        os.close(cur_fd)
                        cur_fd = next_fd
                        st_sub = os.fstat(cur_fd)
                        if not stat.S_ISDIR(st_sub.st_mode) or not _check_owner(st_sub):
                            os.close(cur_fd)
                            return None
                        if (st_sub.st_mode & 0o777) != 0o700:
                            try:
                                os.fchmod(cur_fd, 0o700)
                            except OSError:
                                pass
                    return cur_fd
                except OSError:
                    try:
                        os.close(cur_fd)
                    except OSError:
                        pass
                    return None

        if path.is_symlink():
            return None
        if create and not path.exists():
            path.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd = os.open(str(path), dir_flags)
        try:
            st = os.fstat(fd)
            if not stat.S_ISDIR(st.st_mode) or not _check_owner(st):
                os.close(fd)
                return None
            if (st.st_mode & 0o777) != 0o700:
                try:
                    os.fchmod(fd, 0o700)
                except OSError:
                    pass
            return fd
        except OSError:
            try:
                os.close(fd)
            except OSError:
                pass
            return None
    except OSError:
        return None


def _ensure_safe_dir(path: Path, *, root: Path | None = None) -> bool:
    """Create `path` (0700) and verify neither `root` nor any component from `root` to `path` is a symlink."""
    fd = _open_safe_dir_fd(path, root=root, create=True)
    if fd is None:
        return False
    try:
        os.close(fd)
    except OSError:
        pass
    return True


def _read_bytes_safe(
    path: Path,
    max_bytes: int,
    *,
    root: Path | None = None,
    require_single_link: bool = True,
    check_owner: bool = False,
) -> bytes | None:
    """Read a regular non-symlink file with bounded size; return None on any error."""
    if max_bytes < 0 or _has_ctrl_or_nul(str(path)):
        return None
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    dir_fd: int | None = None
    try:
        if root is not None and os.open in os.supports_dir_fd:
            dir_fd = _open_safe_dir_fd(path.parent, root=root, create=False)
            if dir_fd is None:
                return None
            fd = os.open(path.name, flags, dir_fd=dir_fd)
        else:
            if root is not None and (root.is_symlink() or path.parent.is_symlink()):
                return None
            fd = os.open(str(path), flags)
    except OSError:
        return None
    finally:
        if dir_fd is not None:
            try:
                os.close(dir_fd)
            except OSError:
                pass
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            return None
        if require_single_link and st.st_nlink != 1:
            return None
        if check_owner and not _check_owner(st):
            return None
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, max_bytes + 1 - total)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > max_bytes:
                return None
        return b"".join(chunks)
    except OSError:
        return None
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _check_json_depth(text: str, max_depth: int = MAX_JSON_DEPTH) -> bool:
    """Monotonic O(N) JSON nesting-depth pre-check before calling `json.loads`."""
    depth = 0
    in_str = False
    escape = False
    for ch in text:
        if in_str:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "{" or ch == "[":
            depth += 1
            if depth > max_depth:
                return False
        elif ch == "}" or ch == "]":
            depth -= 1
            if depth < 0:
                return False
    return not in_str and depth == 0


def _reject_json_constant(val: str) -> Any:
    raise ValueError(f"non-finite JSON constant rejected: {val}")


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, val in pairs:
        if key in out:
            raise ValueError("duplicate JSON object key rejected")
        out[key] = val
    return out


def _parse_json_int(raw: str) -> int:
    digits = raw[1:] if raw.startswith("-") else raw
    if len(digits) > MAX_JSON_INT_DIGITS:
        raise ValueError("JSON integer exceeds maximum digit limit")
    return int(raw)


def _validate_json_obj(obj: Any, max_nodes: int = MAX_JSON_NODES) -> bool:
    """Iterative check rejecting lone surrogates, non-finite floats, and huge node counts."""
    stack: list[Any] = [obj]
    seen = 0
    while stack:
        cur = stack.pop()
        seen += 1
        if seen > max_nodes:
            return False
        if isinstance(cur, str):
            if _LONE_SURROGATE_RE.search(cur):
                return False
        elif isinstance(cur, float):
            if not math.isfinite(cur):
                return False
        elif isinstance(cur, dict):
            for k, v in cur.items():
                if not isinstance(k, str) or _LONE_SURROGATE_RE.search(k):
                    return False
                stack.append(v)
        elif isinstance(cur, list):
            stack.extend(cur)
    return True


def _read_json_safe(path: Path, max_bytes: int = MAX_CACHE_FILE_BYTES, *, root: Path | None = None) -> dict[str, Any] | None:
    """Read a regular non-symlink single-link JSON object with bounded size, depth, int length, and unique keys."""
    raw = _read_bytes_safe(path, max_bytes, root=root, require_single_link=True, check_owner=True)
    if raw is None:
        return None
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return None
    if not _check_json_depth(text, MAX_JSON_DEPTH):
        return None
    try:
        obj = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_int=_parse_json_int,
            parse_constant=_reject_json_constant,
        )
    except (ValueError, UnicodeDecodeError, RecursionError):
        return None
    if not isinstance(obj, dict) or not _validate_json_obj(obj):
        return None
    return obj


def _is_safe_existing_target(name: str, *, dir_fd: int | None, full_path: Path) -> bool:
    """Return True if target does not exist, or is an owned single-link regular non-symlink file."""
    try:
        st = os.lstat(name, dir_fd=dir_fd) if (dir_fd is not None and os.lstat in os.supports_dir_fd) else os.lstat(full_path)
    except FileNotFoundError:
        return True
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode) and st.st_nlink == 1 and _check_owner(st)


def _write_json_atomic(path: Path, payload: dict[str, Any], *, root: Path | None = None) -> bool:
    """Atomically write a 0600 JSON object beside `path` with fsync; fail-open returning False on errors."""
    try:
        data = json.dumps(payload, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError, RecursionError, OverflowError, UnicodeEncodeError):
        return False
    if len(data) > MAX_CACHE_FILE_BYTES:
        return False
    dir_fd = _open_safe_dir_fd(path.parent, root=root, create=True)
    if dir_fd is None:
        return False
    tmp_name: str | None = None
    fd_owned: int | None = None
    try:
        if not _is_safe_existing_target(path.name, dir_fd=dir_fd, full_path=path):
            return False
        fd, tmp_name = tempfile.mkstemp(prefix=".tmp-", suffix=".json", dir=str(path.parent))
        fd_owned = fd
        st_tmp = os.fstat(fd)
        if not stat.S_ISREG(st_tmp.st_mode) or st_tmp.st_nlink != 1 or not _check_owner(st_tmp):
            return False
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as f:
            fd_owned = None
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if not _is_safe_existing_target(path.name, dir_fd=dir_fd, full_path=path):
            return False
        if os.replace in os.supports_dir_fd:
            os.replace(os.path.basename(tmp_name), path.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        else:
            os.replace(tmp_name, path)
        tmp_name = None
        try:
            os.fsync(dir_fd)
        except OSError:
            pass
        return True
    except (OSError, TypeError, ValueError):
        return False
    finally:
        if fd_owned is not None:
            try:
                os.close(fd_owned)
            except OSError:
                pass
        if tmp_name is not None:
            try:
                if os.unlink in os.supports_dir_fd:
                    os.unlink(os.path.basename(tmp_name), dir_fd=dir_fd)
                else:
                    os.unlink(tmp_name)
            except OSError:
                pass
        try:
            os.close(dir_fd)
        except OSError:
            pass


def _unlink_safe(path: Path, *, root: Path | None = None) -> bool:
    """Unlink an owned single-link regular non-symlink file via dir_fd; return True if removed."""
    dir_fd = _open_safe_dir_fd(path.parent, root=root, create=False)
    if dir_fd is None:
        return False
    try:
        try:
            st = os.lstat(path.name, dir_fd=dir_fd) if os.lstat in os.supports_dir_fd else os.lstat(path)
        except FileNotFoundError:
            return False
        if not stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode) or st.st_nlink != 1 or not _check_owner(st):
            return False
        if os.unlink in os.supports_dir_fd:
            os.unlink(path.name, dir_fd=dir_fd)
        else:
            os.unlink(path)
        return True
    except OSError:
        return False
    finally:
        try:
            os.close(dir_fd)
        except OSError:
            pass


def _auth_fingerprint(env: Mapping[str, str]) -> str:
    """Hash current `gh` auth context (`hosts.yml` + token env vars + config dir) without storing secrets."""
    cfg_dir_raw = env.get("GH_CONFIG_DIR") or ""
    xdg_raw = env.get("XDG_CONFIG_HOME") or ""
    home_raw = env.get("HOME") or ""
    cfg_invalid = False
    if cfg_dir_raw.strip():
        if _has_ctrl_or_nul(cfg_dir_raw):
            cfg_dir = Path("invalid")
            cfg_invalid = True
        else:
            cfg_dir = Path(cfg_dir_raw.strip()).expanduser()
    elif xdg_raw.strip():
        if _has_ctrl_or_nul(xdg_raw):
            cfg_dir = Path("invalid")
            cfg_invalid = True
        else:
            cfg_dir = Path(xdg_raw.strip()).expanduser() / "gh"
    else:
        if _has_ctrl_or_nul(home_raw):
            cfg_dir = Path("invalid")
            cfg_invalid = True
        else:
            home = Path(home_raw or str(Path.home())).expanduser()
            cfg_dir = home / ".config" / "gh"

    hosts_sig = "invalid" if cfg_invalid else "missing"
    if not cfg_invalid:
        hosts_path = cfg_dir / "hosts.yml"
        try:
            st = os.lstat(hosts_path)
            if stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode):
                raw = _read_bytes_safe(hosts_path, MAX_HOSTS_YML_BYTES, require_single_link=False, check_owner=False)
                content_hash = hashlib.sha256(raw).hexdigest()[:16] if raw is not None else "oversized"
                hosts_sig = f"{st.st_ino}:{st.st_mtime_ns}:{st.st_size}:{content_hash}"
        except OSError:
            pass

    token_material = "\0".join(
        (
            env.get("GH_TOKEN") or "",
            env.get("GITHUB_TOKEN") or "",
            env.get("GH_ENTERPRISE_TOKEN") or "",
            env.get("GITHUB_ENTERPRISE_TOKEN") or "",
        )
    )
    tok_hash = hashlib.sha256(token_material.encode("utf-8", errors="replace")).hexdigest()[:16]
    return hashlib.sha256(f"{cfg_dir}\0{hosts_sig}\0{tok_hash}".encode("utf-8", errors="replace")).hexdigest()[:16]


def parse_http_response(raw: str) -> tuple[int | None, dict[str, str], str]:
    """Parse `gh api ... -i` HTTP header block(s) and body into `(status, lower_headers, body)`.

    Only unwraps chained HTTP header blocks on 1xx informational or 3xx redirect (excluding 304)
    responses so a `200 OK` body starting with `HTTP/...` can never spoof status or headers.
    When `raw` does not begin with an HTTP status line, returns `(None, {}, raw)`.
    """
    text = raw if isinstance(raw, str) else ""
    n = len(text)
    pos = 0
    status_code: int | None = None
    headers: dict[str, str] = {}
    for _ in range(MAX_HTTP_CHAINS):
        while pos < n and text[pos] in "\r\n":
            pos += 1
        first_nl = text.find("\n", pos)
        first_line = text[pos:] if first_nl < 0 else text[pos:first_nl]
        m = _HTTP_STATUS_RE.match(first_line)
        if not m:
            if status_code is None:
                return None, {}, text
            return status_code, headers, text[pos:]
        sep_idx = text.find("\r\n\r\n", pos)
        sep_len = 4
        nl_idx = text.find("\n\n", pos)
        if nl_idx >= 0 and (sep_idx < 0 or nl_idx < sep_idx):
            sep_idx = nl_idx
            sep_len = 2
        status_code = int(m.group(1))
        header_block = text[pos:] if sep_idx < 0 else text[pos:sep_idx]
        cur_headers: dict[str, str] = {}
        hdr_count = 0
        for line in header_block.split("\n")[1:]:
            if hdr_count >= MAX_HTTP_HEADERS:
                break
            if line.endswith("\r"):
                line = line[:-1]
            if ":" in line:
                k, v = line.split(":", 1)
                cur_headers[k.strip().lower()] = v.strip()
                hdr_count += 1
        headers = cur_headers
        if sep_idx < 0:
            return status_code, headers, ""
        pos = sep_idx + sep_len
        # Only unwrap subsequent header blocks for 1xx or redirect 3xx (never 200 or 304).
        can_chain = (100 <= status_code < 200) or (300 <= status_code < 400 and status_code != 304)
        if not can_chain:
            return status_code, headers, text[pos:]
        next_pos = pos
        while next_pos < n and text[next_pos] in "\r\n":
            next_pos += 1
        next_nl = text.find("\n", next_pos)
        next_line = text[next_pos:] if next_nl < 0 else text[next_pos:next_nl]
        if not _HTTP_STATUS_RE.match(next_line):
            return status_code, headers, text[pos:]
    return status_code, headers, text[pos:]


def _rate_limit_path(
    cache_dir: Path | str | None = None,
    *,
    host: str | None = None,
    env: Mapping[str, str] | None = None,
) -> tuple[Path, Path]:
    proc_env = os.environ if env is None else env
    root = resolve_cache_dir(cache_dir, env=proc_env)
    h = _resolve_host(host, proc_env)
    auth_fp = _auth_fingerprint(proc_env)
    digest = hashlib.sha256(f"{h}\0{auth_fp}".encode("utf-8")).hexdigest()[:16]
    return root, root / f"rate-limit-{digest}.json"


def _parse_nonneg_int(val: Any) -> int | None:
    if isinstance(val, bool):
        return None
    if isinstance(val, int) and val >= 0:
        return val
    if isinstance(val, str):
        s = val.strip()
        if s and len(s) <= MAX_INT_STR_LEN and s.isascii() and s.isdigit():
            return int(s)
    return None


def _acquire_flock_bounded(lock_fd: int, timeout_s: float = LOCK_TIMEOUT_S) -> bool:
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except BlockingIOError:
            if time.monotonic() >= deadline:
                return False
            time.sleep(LOCK_POLL_INTERVAL_S)
        except OSError:
            return False


def record_rate_limit(
    headers: Mapping[str, str],
    *,
    cache_dir: Path | str | None = None,
    host: str | None = None,
    env: Mapping[str, str] | None = None,
    now: float | None = None,
) -> bool:
    """Passively record REST `core` rate-limit headers from an HTTP response. Returns True if written."""
    if not isinstance(headers, Mapping):
        return False
    low: dict[str, str] = {}
    wanted = ("x-ratelimit-resource", "x-ratelimit-limit", "x-ratelimit-remaining", "x-ratelimit-reset")
    for k, v in headers.items():
        if not isinstance(k, str):
            continue
        kl = k.lower()
        if kl in wanted and isinstance(v, (str, int)) and not isinstance(v, bool):
            low[kl] = str(v).strip()
    resource = (low.get("x-ratelimit-resource") or "core").lower()
    if resource != "core":
        return False
    limit = _parse_nonneg_int(low.get("x-ratelimit-limit"))
    remaining = _parse_nonneg_int(low.get("x-ratelimit-remaining"))
    reset = _parse_nonneg_int(low.get("x-ratelimit-reset"))
    if limit is None or limit <= 0 or remaining is None or reset is None:
        return False
    ts = float(time.time() if now is None else now)
    if not _is_finite_real(ts):
        return False
    root, path = _rate_limit_path(cache_dir, host=host, env=env)
    dir_fd = _open_safe_dir_fd(root, root=root, create=True)
    if dir_fd is None:
        return False
    lock_path = path.with_suffix(".lock")
    lock_flags = (
        os.O_CREAT
        | os.O_RDWR
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    lock_fd: int | None = None
    locked = False
    try:
        if os.open in os.supports_dir_fd:
            lock_fd = os.open(lock_path.name, lock_flags, 0o600, dir_fd=dir_fd)
        else:
            if lock_path.is_symlink():
                return False
            lock_fd = os.open(str(lock_path), lock_flags, 0o600)
        st_lock = os.fstat(lock_fd)
        if not stat.S_ISREG(st_lock.st_mode) or st_lock.st_nlink != 1 or not _check_owner(st_lock):
            return False
        if (st_lock.st_mode & 0o777) != 0o600:
            try:
                os.fchmod(lock_fd, 0o600)
            except OSError:
                pass
        if not _acquire_flock_bounded(lock_fd):
            return False
        locked = True
        existing = _read_json_safe(path, root=root)
        if existing is not None:
            ex_reset = _parse_nonneg_int(existing.get("reset"))
            ex_rem = _parse_nonneg_int(existing.get("remaining"))
            ex_lim = _parse_nonneg_int(existing.get("limit"))
            # Never let a response from an older window overwrite a newer reset window.
            if ex_reset is not None and reset < ex_reset:
                return False
            # Within the same reset window and limit, never let a stale higher remaining roll back a lower one.
            if ex_reset == reset and ex_lim == limit and ex_rem is not None and remaining > ex_rem:
                return False
        return _write_json_atomic(
            path,
            {
                "resource": "core",
                "limit": limit,
                "remaining": remaining,
                "reset": reset,
                "updated_at": ts,
            },
            root=root,
        )
    except OSError:
        return False
    finally:
        if lock_fd is not None:
            if locked:
                try:
                    fcntl.flock(lock_fd, fcntl.LOCK_UN)
                except OSError:
                    pass
            try:
                os.close(lock_fd)
            except OSError:
                pass
        try:
            os.close(dir_fd)
        except OSError:
            pass


def read_rate_limit(
    *,
    cache_dir: Path | str | None = None,
    host: str | None = None,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any] | None:
    root, path = _rate_limit_path(cache_dir, host=host, env=env)
    obj = _read_json_safe(path, root=root)
    if obj is None:
        return None
    limit = _parse_nonneg_int(obj.get("limit"))
    remaining = _parse_nonneg_int(obj.get("remaining"))
    reset = _parse_nonneg_int(obj.get("reset"))
    updated = obj.get("updated_at")
    if limit is None or limit <= 0 or remaining is None or reset is None or not _is_finite_real(updated):
        return None
    return {
        "limit": limit,
        "remaining": remaining,
        "reset": reset,
        "updated_at": float(updated),
    }


def _fmt_utc(epoch: int) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))


def check_rest_reserve(
    *,
    min_ratio: float = DEFAULT_RESERVE_RATIO,
    min_abs: int | None = None,
    cache_dir: Path | str | None = None,
    host: str | None = None,
    env: Mapping[str, str] | None = None,
    now: float | None = None,
) -> ReserveDecision:
    """Check whether passive local REST-core telemetry stays above `min_ratio` (default 20%)."""
    if not _is_finite_real(min_ratio) or min_ratio < 0.0 or min_ratio > 1.0:
        raise GhCacheError("invalid min_ratio")
    if min_abs is not None and (isinstance(min_abs, bool) or not isinstance(min_abs, int) or min_abs < 0):
        raise GhCacheError("invalid min_abs")
    ts = float(time.time() if now is None else now)
    if not _is_finite_real(ts):
        raise GhCacheError("invalid now timestamp")
    ledger = read_rate_limit(cache_dir=cache_dir, host=host, env=env)
    if ledger is None:
        return ReserveDecision(ok=True)
    reset = ledger["reset"]
    elapsed = ts - ledger["updated_at"]
    if ts >= reset or elapsed < 0 or elapsed > MAX_LEDGER_AGE_S:
        return ReserveDecision(
            ok=True,
            remaining=ledger["remaining"],
            limit=ledger["limit"],
            reset_epoch=reset,
        )
    limit = ledger["limit"]
    remaining = ledger["remaining"]
    floor = max(int(limit * min_ratio), int(min_abs or 0))
    if remaining == 0 or remaining < floor:
        return ReserveDecision(
            ok=False,
            remaining=remaining,
            limit=limit,
            reset_epoch=reset,
            reason=(
                f"GitHub REST core reserve low ({remaining}/{limit}, floor {floor}, "
                f"resets {_fmt_utc(reset)})"
            ),
        )
    return ReserveDecision(
        ok=True,
        remaining=remaining,
        limit=limit,
        reset_epoch=reset,
    )


def _validate_rest_path(path: str) -> str:
    if not isinstance(path, str):
        raise GhCacheError("REST path must be a string")
    if _has_ctrl_or_nul(path) or len(path) > MAX_PATH_LEN:
        raise GhCacheError(f"invalid GitHub REST path: {_format_diag_detail(path, 'invalid path')!r}")
    cleaned = path.strip()
    if (
        not cleaned
        or cleaned.startswith(("-", "/"))
        or "://" in cleaned
        or "#" in cleaned
        or "\\" in cleaned
        or any(ch.isspace() for ch in cleaned)
    ):
        raise GhCacheError(f"invalid GitHub REST path: {_format_diag_detail(path, 'invalid path')!r}")
    decoded_full = unquote(unquote(cleaned))
    if _has_ctrl_or_nul(decoded_full):
        raise GhCacheError(f"invalid GitHub REST path: {_format_diag_detail(path, 'invalid path')!r}")
    base_part = cleaned.split("?", 1)[0]
    decoded_base = unquote(unquote(base_part))
    if (
        "\\" in decoded_base
        or ".." in base_part.split("/")
        or ".." in decoded_base.split("/")
        or "." in decoded_base.split("/")
    ):
        raise GhCacheError(f"path traversal refused in GitHub REST path: {_format_diag_detail(path, 'traversal')!r}")
    return cleaned


def _normalize_extra_headers(extra_headers: tuple[str, ...]) -> tuple[str, ...]:
    if not isinstance(extra_headers, (tuple, list)) or len(extra_headers) > MAX_HEADER_COUNT:
        raise GhCacheError("extra_headers must be a bounded tuple or list")
    norm: list[str] = []
    for hdr in extra_headers:
        if not isinstance(hdr, str) or len(hdr) > MAX_HEADER_LEN or _has_ctrl_or_nul(hdr) or ":" not in hdr:
            raise GhCacheError(f"invalid HTTP header: {_format_diag_detail(str(hdr), 'invalid header')!r}")
        name, val = hdr.split(":", 1)
        clean_name = name.strip()
        if not clean_name or not _HEADER_NAME_RE.fullmatch(clean_name):
            raise GhCacheError(f"invalid HTTP header name: {_format_diag_detail(clean_name, 'invalid header')!r}")
        if clean_name.lower() == "if-none-match":
            raise GhCacheError("caller must not supply If-None-Match in extra_headers")
        norm.append(f"{clean_name.lower()}:{val.strip()}")
    norm.sort()
    return tuple(norm)


def _etag_entry_path(
    host: str,
    path: str,
    *,
    extra_headers_norm: tuple[str, ...],
    auth_fp: str,
    cache_dir: Path | str | None = None,
    env: Mapping[str, str] | None = None,
) -> tuple[Path, Path]:
    root = resolve_cache_dir(cache_dir, env=env)
    hdr_key = "\n".join(extra_headers_norm)
    key = hashlib.sha256(f"{host.lower()}\0{auth_fp}\0{path}\0{hdr_key}".encode("utf-8")).hexdigest()
    return root, root / "etag" / f"{key}.json"


def _reap_process_group(proc: subprocess.Popen[str]) -> None:
    """Terminate a child process group created with `start_new_session=True` and close pipes safely."""
    try:
        killed_group = False
        if (
            hasattr(os, "killpg")
            and hasattr(os, "getpgid")
            and hasattr(os, "getpgrp")
            and isinstance(proc.pid, int)
            and proc.pid > 0
        ):
            try:
                pgid = os.getpgid(proc.pid)
                if pgid > 0 and pgid != os.getpgrp():
                    os.killpg(pgid, signal.SIGKILL)
                    killed_group = True
            except (ProcessLookupError, PermissionError, OSError):
                pass
        if not killed_group:
            try:
                proc.kill()
            except OSError:
                pass
        try:
            proc.communicate(timeout=5.0)
        except (subprocess.TimeoutExpired, OSError, ValueError):
            try:
                proc.wait(timeout=1.0)
            except (subprocess.TimeoutExpired, OSError, ValueError):
                pass
    finally:
        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass


def _default_gh_runner(
    gh_bin: str = "gh",
    timeout: float = 30.0,
    env: Mapping[str, str] | None = None,
) -> GhRawRunner:
    clean_bin = _validate_gh_bin(gh_bin)
    clean_timeout = _validate_timeout(timeout)
    clean_env = _validate_env(env)

    def _run(argv: list[str]) -> tuple[int, str, str]:
        if not isinstance(argv, (list, tuple)):
            raise GhCacheError("gh argv must be a sequence")
        cmd: list[str] = [clean_bin]
        for arg in argv:
            if not isinstance(arg, str) or _has_ctrl_or_nul(arg):
                raise GhCacheError("invalid gh command argument")
            cmd.append(arg)
        proc: subprocess.Popen[str] | None = None
        try:
            proc = subprocess.Popen(
                cmd,
                shell=False,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                stdin=subprocess.DEVNULL,
                text=True,
                errors="replace",
                env=clean_env,
                start_new_session=True,
            )
            stdout, stderr = proc.communicate(timeout=clean_timeout)
        except subprocess.TimeoutExpired as exc:
            if proc is not None:
                _reap_process_group(proc)
            raise RestGetError(-1, None, f"gh command timed out after {clean_timeout:g}s") from exc
        except OSError as exc:
            if proc is not None:
                _reap_process_group(proc)
            err_msg = _format_diag_detail(exc.strerror or "", type(exc).__name__)
            raise RestGetError(-1, None, f"gh execution failed ({type(exc).__name__}): {err_msg}") from exc
        except subprocess.SubprocessError as exc:
            if proc is not None:
                _reap_process_group(proc)
            raise RestGetError(-1, None, f"gh subprocess error ({type(exc).__name__})") from exc
        except BaseException:
            if proc is not None:
                _reap_process_group(proc)
            raise
        return proc.returncode, stdout or "", stderr or ""

    return _run


def _validate_runner_result(res: Any) -> tuple[int, str, str]:
    if (
        not isinstance(res, tuple)
        or len(res) != 3
        or type(res[0]) is not int
        or not isinstance(res[1], str)
        or not isinstance(res[2], str)
    ):
        raise RestGetError(-1, None, "malformed gh runner output")
    return res[0], res[1], res[2]


def cached_rest_get(
    path: str,
    runner: GhRawRunner | None = None,
    *,
    gh_bin: str = "gh",
    timeout: float = 30.0,
    host: str | None = None,
    extra_headers: tuple[str, ...] = (),
    cache_404_ttl_s: float = 0.0,
    reserve_min_ratio: float | None = None,
    cache_dir: Path | str | None = None,
    env: Mapping[str, str] | None = None,
    now: float | None = None,
) -> RestGetResult:
    """Perform a conditional GET via `gh api <path> -i` with ETag/`If-None-Match` caching.

    - HTTP 304 Not Modified returns the cached body without spending GitHub REST quota.
    - Requires `rc == 0` for HTTP 200 so truncated mid-stream errors never poison the ETag cache.
    - Passively records `X-RateLimit-*` core headers on every HTTP response.
    - When `reserve_min_ratio` is set and local REST core is below the floor (without a
      cached ETag, or when remaining == 0), raises `RestReserveLowError` without hitting GitHub.
    """
    proc_env = os.environ if env is None else env
    clean_path = _validate_rest_path(path)
    eff_host = _resolve_host(host, proc_env)
    norm_hdrs = _normalize_extra_headers(extra_headers)
    if runner is None:
        _validate_gh_bin(gh_bin)
        _validate_timeout(timeout)
        _validate_env(env)
    if not _is_finite_real(cache_404_ttl_s) or cache_404_ttl_s < 0:
        raise GhCacheError("invalid cache_404_ttl_s")
    if reserve_min_ratio is not None and (not _is_finite_real(reserve_min_ratio) or reserve_min_ratio < 0.0 or reserve_min_ratio > 1.0):
        raise GhCacheError("invalid reserve_min_ratio")
    ts = float(time.time() if now is None else now)
    if not _is_finite_real(ts):
        raise GhCacheError("invalid now timestamp")
    auth_fp = _auth_fingerprint(proc_env)
    root, entry_path = _etag_entry_path(
        eff_host,
        clean_path,
        extra_headers_norm=norm_hdrs,
        auth_fp=auth_fp,
        cache_dir=cache_dir,
        env=proc_env,
    )
    cached = _read_json_safe(entry_path, root=root)

    if (
        cache_404_ttl_s > 0
        and cached is not None
        and cached.get("status") == 404
        and _is_finite_real(cached.get("validated_at"))
        and 0 <= (ts - float(cached["validated_at"])) < cache_404_ttl_s
    ):
        return RestGetResult(status=404, body="", from_cache=True, not_modified=False, etag="")

    cached_etag = ""
    if (
        cached is not None
        and cached.get("status") == 200
        and isinstance(cached.get("body"), str)
        and isinstance(cached.get("etag"), str)
        and _ETAG_SAFE_RE.fullmatch(cached["etag"])
    ):
        cached_etag = cached["etag"]

    if reserve_min_ratio is not None:
        dec = check_rest_reserve(
            min_ratio=reserve_min_ratio,
            cache_dir=cache_dir,
            host=eff_host,
            env=proc_env,
            now=ts,
        )
        # An unconditional request (no ETag) or a fully depleted 0-remaining core window cannot proceed.
        if not dec.ok and (not cached_etag or dec.remaining == 0):
            raise RestReserveLowError(dec)

    # Keep `clean_path` immediately after `api` (no `--`) so existing `gh api <endpoint>`
    # callers and fake `gh` stubs match; `_validate_rest_path` rejects leading `-`.
    argv: list[str] = ["api", clean_path, "-i"]
    if eff_host != "github.com":
        argv.extend(["--hostname", eff_host])
    for hdr in extra_headers:
        argv.extend(["-H", hdr])
    if cached_etag:
        argv.extend(["-H", f"If-None-Match: {cached_etag}"])

    call = runner or _default_gh_runner(gh_bin=gh_bin, timeout=timeout, env=env)
    rc, stdout, stderr = _validate_runner_result(call(argv))
    status, headers, body = parse_http_response(stdout)
    if headers:
        record_rate_limit(headers, cache_dir=cache_dir, host=eff_host, env=proc_env, now=ts)

    stderr_first = stderr[:256].strip()
    is_304 = status == 304 or (
        status is None and rc != 0 and bool(re.fullmatch(r"gh:\s+HTTP 304(?:\b[^\r\n]*)?", stderr_first))
    )
    if is_304 and cached is not None and cached.get("status") == 200 and isinstance(cached.get("body"), str):
        new_etag = headers.get("etag") or cached_etag
        if _ETAG_SAFE_RE.fullmatch(new_etag):
            _write_json_atomic(
                entry_path,
                {
                    "status": 200,
                    "etag": new_etag,
                    "body": cached["body"],
                    "validated_at": ts,
                },
                root=root,
            )
        return RestGetResult(
            status=200,
            body=cached["body"],
            from_cache=True,
            not_modified=True,
            etag=new_etag,
        )

    # Require rc == 0 on HTTP 200 so mid-stream network drops never return or cache truncated JSON.
    if rc == 0 and (status == 200 or status is None):
        resp_etag = (headers.get("etag") or "").strip()
        if (
            status == 200
            and _ETAG_SAFE_RE.fullmatch(resp_etag)
            and not _LONE_SURROGATE_RE.search(body)
            and len(body.encode("utf-8")) <= MAX_BODY_BYTES
        ):
            _write_json_atomic(
                entry_path,
                {
                    "status": 200,
                    "etag": resp_etag,
                    "body": body,
                    "validated_at": ts,
                },
                root=root,
            )
        return RestGetResult(
            status=200,
            body=body,
            from_cache=False,
            not_modified=False,
            etag=resp_etag,
        )

    # Only fall back to string matching when HTTP status was unparsed (never override a real 403/500/502).
    if status == 404 or (status is None and rc != 0 and ("HTTP 404" in stderr or "HTTP 404" in stdout)):
        if cache_404_ttl_s > 0 and status == 404:
            _write_json_atomic(entry_path, {"status": 404, "validated_at": ts}, root=root)
        elif status == 404:
            _unlink_safe(entry_path, root=root)
        return RestGetResult(status=404, body=body, from_cache=False, not_modified=False, etag="")

    detail = _format_diag_detail(stderr or stdout, f"gh api {clean_path} failed (rc={rc})")
    raise RestGetError(rc, status, detail)


def _gh_identity_key(gh_bin: str, env: Mapping[str, str]) -> str:
    resolved = gh_bin
    try:
        if os.sep in gh_bin:
            resolved = os.path.realpath(gh_bin)
        else:
            for d in (env.get("PATH") or "").split(os.pathsep):
                cand = os.path.join(d, gh_bin) if d and not _has_ctrl_or_nul(d) else ""
                if cand and os.path.isfile(cand) and os.access(cand, os.X_OK):
                    resolved = os.path.realpath(cand)
                    break
        st = os.stat(resolved)
        bin_sig = f"{resolved}:{st.st_mtime_ns}:{st.st_size}"
    except OSError:
        bin_sig = resolved
    try:
        host = _resolve_host(None, env)
    except GhCacheError:
        host = "invalid"
    auth_fp = _auth_fingerprint(env)
    return hashlib.sha256(f"{bin_sig}\0{host}\0{auth_fp}".encode("utf-8", errors="replace")).hexdigest()[:24]


def cached_gh_login(
    gh_bin: str = "gh",
    runner: GhRawRunner | None = None,
    *,
    ttl_s: float = DEFAULT_LOGIN_TTL_S,
    cache_dir: Path | str | None = None,
    env: Mapping[str, str] | None = None,
    now: float | None = None,
) -> str:
    """Return the authenticated GitHub login, caching for `ttl_s` (24h) per `gh` + auth identity."""
    proc_env = os.environ if env is None else env
    _validate_gh_bin(gh_bin)
    if runner is None:
        _validate_env(env)
    if not _is_finite_real(ttl_s) or ttl_s < 0:
        raise GhCacheError("invalid ttl_s")
    ts = float(time.time() if now is None else now)
    if not _is_finite_real(ts):
        raise GhCacheError("invalid now timestamp")
    root = resolve_cache_dir(cache_dir, env=proc_env)
    key = _gh_identity_key(gh_bin, proc_env)
    path = root / f"login-{key}.json"
    cached = _read_json_safe(path, root=root)
    if (
        cached is not None
        and isinstance(cached.get("login"), str)
        and _LOGIN_SAFE_RE.fullmatch(cached["login"])
        and _is_finite_real(cached.get("updated_at"))
        and 0 <= (ts - float(cached["updated_at"])) < ttl_s
    ):
        return cached["login"]

    call = runner or _default_gh_runner(gh_bin=gh_bin, timeout=30.0, env=env)
    rc, stdout, stderr = _validate_runner_result(call(["api", "user", "-q", ".login"]))
    if rc != 0:
        detail = _format_diag_detail(stderr or stdout, f"rc={rc}")
        raise RuntimeError(f"gh api user failed: {detail}")
    login = (stdout or "").strip()
    if not login:
        raise RuntimeError("gh api user returned empty login")
    if _LOGIN_SAFE_RE.fullmatch(login):
        _write_json_atomic(path, {"login": login, "updated_at": ts}, root=root)
    return login


def _is_safe_api_endpoint(endpoint: str) -> bool:
    ep = endpoint.strip().lower().lstrip("/")
    if not ep:
        return False
    # Handle full URLs like https://api.github.com/rate_limit or https://ghe.example.com/api/graphql.
    if "://" in ep:
        after_scheme = ep.split("://", 1)[1]
        ep = after_scheme.split("/", 1)[1] if "/" in after_scheme else ""
    ep_no_query = ep.split("?", 1)[0].rstrip("/")
    return ep_no_query in ("graphql", "rate_limit") or ep_no_query.endswith(("/graphql", "/rate_limit"))


def classify_gh_rest_risk(argv: list[str]) -> str:
    """Classify a `gh` command's REST-core quota risk for `bin/ade-gh-guard`.

    Returns one of:
      - `"poll_watch"`: blocking REST polling loop (`gh run watch`)
      - `"conditional_read"`: GET `gh api` with `If-None-Match` (0 quota on HTTP 304)
      - `"rest_read"`: read-only REST-core-heavy command (`gh run list|view|download`,
        `gh release list|view`, non-GraphQL/non-`rate_limit` unconditional GET `gh api`)
      - `"safe"`: GraphQL (including `gh pr checks` / `gh pr checks --watch`, which call GraphQL
        `populateStatusChecks`), `rate_limit`, `gh event`, `gh auth`, `--help`, writes/mutations, or unknown
    """
    if not argv:
        return "safe"
    # Help / version invocations never call GitHub APIs.
    for tok in argv:
        if tok == "--":
            break
        if tok in ("-h", "--help", "--version"):
            return "safe"

    # Extract first two non-flag positionals (group, sub) across Cobra-style flags before `--`.
    pos: list[tuple[int, str]] = []
    i = 0
    while i < len(argv):
        tok = argv[i]
        if tok == "--":
            break
        if tok.startswith("-"):
            if tok in _GLOBAL_VALUE_FLAGS and i + 1 < len(argv):
                i += 2
                continue
            if len(pos) == 1 and pos[0][1] == "api":
                # Stop scanning `sub` once we know group is `api`; parsed below.
                break
            # Any other value-taking flag between group and verb (`-R o/r`, `--repo o/r`, etc.):
            if "=" not in tok and tok in ("-R", "--repo", "--hostname") and i + 1 < len(argv):
                i += 2
                continue
            i += 1
            continue
        pos.append((i, tok.lower()))
        if len(pos) == 2 or pos[0][1] == "api":
            break
        i += 1

    if not pos:
        return "safe"
    group_idx, group = pos[0]
    sub = pos[1][1] if len(pos) >= 2 else ""

    if group in ("auth", "event", "browse", "config", "completion", "extension", "ext", "ssh-key", "gpg-key"):
        return "safe"

    if group == "pr" and sub == "checks":
        # `gh pr checks` (including `--watch`) queries GraphQL (`populateStatusChecks`), not REST core;
        # excluding it from REST-core shedding keeps CI inspection and ade-merge-ready's >=100-entry
        # fallback working when REST core is low but GraphQL quota is healthy.
        return "safe"

    if group == "run":
        if sub == "watch":
            return "poll_watch"
        if sub in ("list", "ls", "view", "download"):
            return "rest_read"
        return "safe"

    if group == "release":
        if sub in ("list", "ls", "view"):
            return "rest_read"
        return "safe"

    if group == "api":
        has_body_field = False
        explicit_method = ""
        has_if_none_match = False
        endpoint = ""
        j = group_idx + 1
        after_dd = False
        while j < len(argv):
            tok = argv[j]
            if not after_dd and tok == "--":
                after_dd = True
                j += 1
                continue
            if not after_dd and tok.startswith("-"):
                if tok in ("-X", "--method") and j + 1 < len(argv):
                    explicit_method = argv[j + 1].upper()
                    j += 2
                    continue
                if tok.startswith("--method="):
                    explicit_method = tok.split("=", 1)[1].upper()
                    j += 1
                    continue
                if tok.startswith("-X") and len(tok) > 2:
                    explicit_method = tok[2:].upper()
                    j += 1
                    continue
                if tok == "--input" or tok.startswith("--input="):
                    return "safe"
                if tok in ("-H", "--header") and j + 1 < len(argv):
                    if argv[j + 1].strip().lower().startswith("if-none-match:"):
                        has_if_none_match = True
                    j += 2
                    continue
                if tok.startswith("--header="):
                    if tok.split("=", 1)[1].strip().lower().startswith("if-none-match:"):
                        has_if_none_match = True
                    j += 1
                    continue
                if tok.startswith("-H") and len(tok) > 2:
                    if tok[2:].strip().lower().startswith("if-none-match:"):
                        has_if_none_match = True
                    j += 1
                    continue
                if tok in ("-f", "-F", "--field", "--raw-field") or tok.startswith(("--field=", "--raw-field=")) or (
                    tok.startswith(("-f", "-F")) and len(tok) > 2 and not tok.startswith("--")
                ):
                    has_body_field = True
                    j += 2 if tok in ("-f", "-F", "--field", "--raw-field") else 1
                    continue
                if tok in _API_VALUE_FLAGS and j + 1 < len(argv):
                    j += 2
                    continue
                j += 1
                continue
            if not endpoint:
                endpoint = tok
            j += 1

        if explicit_method in _MUTATING_METHODS:
            return "safe"
        if _is_safe_api_endpoint(endpoint):
            return "safe"
        if has_body_field and explicit_method != "GET":
            return "safe"
        return "conditional_read" if has_if_none_match else "rest_read"

    return "safe"


def extract_gh_hostname(argv: list[str], env: Mapping[str, str] | None = None) -> str:
    """Extract target GitHub hostname (last `--hostname` or `-R HOST/OWNER/REPO` before `--`, else `GH_HOST`)."""
    proc_env = os.environ if env is None else env
    host = (proc_env.get("GH_HOST") or "github.com").strip().lower() or "github.com"
    i = 0
    while i < len(argv):
        tok = argv[i]
        if tok == "--":
            break
        if tok == "--hostname" and i + 1 < len(argv):
            cand = argv[i + 1].strip().lower()
            if cand:
                host = cand
            i += 2
            continue
        if tok.startswith("--hostname="):
            cand = tok.split("=", 1)[1].strip().lower()
            if cand:
                host = cand
            i += 1
            continue
        if tok in ("-R", "--repo") and i + 1 < len(argv):
            parts = argv[i + 1].strip().split("/")
            if len(parts) == 3 and parts[0]:
                host = parts[0].lower()
            i += 2
            continue
        if tok.startswith("--repo="):
            parts = tok.split("=", 1)[1].strip().split("/")
            if len(parts) == 3 and parts[0]:
                host = parts[0].lower()
            i += 1
            continue
        i += 1
    return host
