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
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import time
from typing import Any, Callable, Mapping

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

_HTTP_STATUS_RE = re.compile(r"^HTTP/\d(?:\.\d)?\s+(\d{3})(?:\s[^\r\n]*)?\r?$", re.IGNORECASE)
_ETAG_SAFE_RE = re.compile(r"^[\x21-\x7e]{1,256}$")
_LOGIN_SAFE_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})(?:\[bot\])?$")
_HOST_SAFE_RE = re.compile(r"^[A-Za-z0-9._-]{1,253}$")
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
        self.detail = detail
        super().__init__(detail)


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


def resolve_cache_dir(
    cache_dir: Path | str | None = None,
    *,
    env: Mapping[str, str] | None = None,
) -> Path:
    if cache_dir is not None:
        return Path(cache_dir).expanduser()
    src = os.environ if env is None else env
    raw = (src.get(ENV_CACHE_DIR) or "").strip()
    if raw:
        return Path(raw).expanduser()
    home = Path(src.get("HOME") or str(Path.home())).expanduser()
    return home / ".local" / "state" / "djbclark-ade" / "gh-cache"


def _resolve_host(host: str | None, env: Mapping[str, str]) -> str:
    raw = (host if host is not None else (env.get("GH_HOST") or "github.com")).strip().lower()
    if not raw:
        return "github.com"
    if not _HOST_SAFE_RE.fullmatch(raw):
        raise GhCacheError(f"invalid GitHub host: {raw!r}")
    return raw


def _ensure_safe_dir(path: Path, *, root: Path | None = None) -> bool:
    """Create `path` (0700) and verify neither `root` nor any component from `root` to `path` is a symlink."""
    try:
        if root is not None:
            if root.is_symlink():
                return False
            # Verify every intermediate directory between root and path is not a symlink.
            try:
                rel = path.relative_to(root)
            except ValueError:
                rel = None
            if rel is not None:
                cur = root
                for part in rel.parts:
                    cur = cur / part
                    if cur.is_symlink():
                        return False
        if path.is_symlink():
            return False
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
        if root is not None:
            st_root = os.lstat(root)
            if not stat.S_ISDIR(st_root.st_mode) or stat.S_ISLNK(st_root.st_mode):
                return False
        st = os.lstat(path)
        if not stat.S_ISDIR(st.st_mode) or stat.S_ISLNK(st.st_mode):
            return False
        try:
            os.chmod(path, 0o700)
        except OSError:
            pass
        return True
    except OSError:
        return False


def _read_bytes_safe(path: Path, max_bytes: int) -> bytes | None:
    """Read a regular non-symlink file with bounded size; return None on any error."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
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


def _read_json_safe(path: Path, max_bytes: int = MAX_CACHE_FILE_BYTES, *, root: Path | None = None) -> dict[str, Any] | None:
    """Read a regular non-symlink JSON object with bounded size; return None on any error."""
    if root is not None:
        if root.is_symlink() or path.parent.is_symlink():
            return None
    raw = _read_bytes_safe(path, max_bytes)
    if raw is None:
        return None
    try:
        obj = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    return obj if isinstance(obj, dict) else None


def _write_json_atomic(path: Path, payload: dict[str, Any], *, root: Path | None = None) -> bool:
    """Atomically write a 0600 JSON object beside `path`; fail-open returning False on I/O errors."""
    if not _ensure_safe_dir(path.parent, root=root):
        return False
    if path.is_symlink():
        return False
    data = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    if len(data) > MAX_CACHE_FILE_BYTES:
        return False
    tmp_name: str | None = None
    try:
        fd, tmp_name = tempfile.mkstemp(prefix=".tmp-", suffix=".json", dir=str(path.parent))
        with os.fdopen(fd, "wb") as f:
            os.chmod(f.fileno(), 0o600)
            f.write(data)
            f.flush()
        os.replace(tmp_name, path)
        tmp_name = None
        return True
    except OSError:
        return False
    finally:
        if tmp_name is not None:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


def _auth_fingerprint(env: Mapping[str, str]) -> str:
    """Hash current `gh` auth context (`hosts.yml` + token env vars + config dir) without storing secrets."""
    cfg_dir_raw = (env.get("GH_CONFIG_DIR") or "").strip()
    if cfg_dir_raw:
        cfg_dir = Path(cfg_dir_raw).expanduser()
    else:
        xdg = (env.get("XDG_CONFIG_HOME") or "").strip()
        if xdg:
            cfg_dir = Path(xdg).expanduser() / "gh"
        else:
            home = Path(env.get("HOME") or str(Path.home())).expanduser()
            cfg_dir = home / ".config" / "gh"

    hosts_path = cfg_dir / "hosts.yml"
    hosts_sig = "missing"
    try:
        st = os.lstat(hosts_path)
        if stat.S_ISREG(st.st_mode):
            raw = _read_bytes_safe(hosts_path, MAX_HOSTS_YML_BYTES)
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
    tok_hash = hashlib.sha256(token_material.encode("utf-8")).hexdigest()[:16]
    return hashlib.sha256(f"{cfg_dir}\0{hosts_sig}\0{tok_hash}".encode("utf-8")).hexdigest()[:16]


def parse_http_response(raw: str) -> tuple[int | None, dict[str, str], str]:
    """Parse `gh api ... -i` HTTP header block(s) and body into `(status, lower_headers, body)`.

    Only unwraps chained HTTP header blocks on 1xx informational or 3xx redirect (excluding 304)
    responses so a `200 OK` body starting with `HTTP/...` can never spoof status or headers.
    When `raw` does not begin with an HTTP status line, returns `(None, {}, raw)`.
    """
    text = raw or ""
    status_code: int | None = None
    headers: dict[str, str] = {}
    rest = text
    while True:
        stripped = rest.lstrip("\r\n")
        first_nl = stripped.find("\n")
        first_line = stripped if first_nl < 0 else stripped[:first_nl]
        m = _HTTP_STATUS_RE.match(first_line)
        if not m:
            if status_code is None:
                return None, {}, text
            return status_code, headers, stripped
        sep_idx = stripped.find("\r\n\r\n")
        sep_len = 4
        nl_idx = stripped.find("\n\n")
        if nl_idx >= 0 and (sep_idx < 0 or nl_idx < sep_idx):
            sep_idx = nl_idx
            sep_len = 2
        status_code = int(m.group(1))
        header_block = stripped if sep_idx < 0 else stripped[:sep_idx]
        cur_headers: dict[str, str] = {}
        for line in header_block.splitlines()[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                cur_headers[k.strip().lower()] = v.strip()
        headers = cur_headers
        if sep_idx < 0:
            return status_code, headers, ""
        rest = stripped[sep_idx + sep_len :]
        # Only unwrap subsequent header blocks for 1xx or redirect 3xx (never 200 or 304).
        can_chain = (100 <= status_code < 200) or (300 <= status_code < 400 and status_code != 304)
        if not can_chain:
            return status_code, headers, rest
        next_stripped = rest.lstrip("\r\n")
        next_nl = next_stripped.find("\n")
        next_line = next_stripped if next_nl < 0 else next_stripped[:next_nl]
        if not _HTTP_STATUS_RE.match(next_line):
            return status_code, headers, rest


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
    if isinstance(val, str) and val.strip().isdigit():
        return int(val.strip())
    return None


def record_rate_limit(
    headers: Mapping[str, str],
    *,
    cache_dir: Path | str | None = None,
    host: str | None = None,
    env: Mapping[str, str] | None = None,
    now: float | None = None,
) -> bool:
    """Passively record REST `core` rate-limit headers from an HTTP response. Returns True if written."""
    low = {str(k).lower(): str(v).strip() for k, v in headers.items()}
    resource = (low.get("x-ratelimit-resource") or "core").lower()
    if resource != "core":
        return False
    limit = _parse_nonneg_int(low.get("x-ratelimit-limit"))
    remaining = _parse_nonneg_int(low.get("x-ratelimit-remaining"))
    reset = _parse_nonneg_int(low.get("x-ratelimit-reset"))
    if limit is None or limit <= 0 or remaining is None or reset is None:
        return False
    ts = float(time.time() if now is None else now)
    root, path = _rate_limit_path(cache_dir, host=host, env=env)
    if not _ensure_safe_dir(root, root=root):
        return False
    lock_path = path.with_suffix(".lock")
    if lock_path.is_symlink():
        return False
    try:
        lock_fd = os.open(
            str(lock_path),
            os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0),
            0o600,
        )
    except OSError:
        return False
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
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
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        except OSError:
            pass
        try:
            os.close(lock_fd)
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
    if limit is None or limit <= 0 or remaining is None or reset is None or not isinstance(updated, (int, float)):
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
    ts = float(time.time() if now is None else now)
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
    cleaned = path.strip()
    if (
        not cleaned
        or cleaned.startswith(("-", "/"))
        or "://" in cleaned
        or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned)
    ):
        raise GhCacheError(f"invalid GitHub REST path: {path!r}")
    base_part = cleaned.split("?", 1)[0]
    if ".." in base_part.split("/"):
        raise GhCacheError(f"path traversal refused in GitHub REST path: {path!r}")
    return cleaned


def _normalize_extra_headers(extra_headers: tuple[str, ...]) -> tuple[str, ...]:
    norm: list[str] = []
    for hdr in extra_headers:
        if not isinstance(hdr, str) or any(c in hdr for c in ("\r", "\n", "\x00")) or ":" not in hdr:
            raise GhCacheError(f"invalid HTTP header: {hdr!r}")
        name, val = hdr.split(":", 1)
        if name.strip().lower() == "if-none-match":
            raise GhCacheError("caller must not supply If-None-Match in extra_headers")
        norm.append(f"{name.strip().lower()}:{val.strip()}")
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


def _default_gh_runner(
    gh_bin: str = "gh",
    timeout: float = 30.0,
    env: Mapping[str, str] | None = None,
) -> GhRawRunner:
    def _run(argv: list[str]) -> tuple[int, str, str]:
        p = subprocess.run(
            [gh_bin, *argv],
            check=False,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            stdin=subprocess.DEVNULL,
            env=dict(env) if env is not None else None,
        )
        return p.returncode, p.stdout or "", p.stderr or ""

    return _run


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
    auth_fp = _auth_fingerprint(proc_env)
    ts = float(time.time() if now is None else now)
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
        and isinstance(cached.get("validated_at"), (int, float))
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

    argv: list[str] = ["api", clean_path, "-i"]
    if eff_host != "github.com":
        argv.extend(["--hostname", eff_host])
    for hdr in extra_headers:
        argv.extend(["-H", hdr])
    if cached_etag:
        argv.extend(["-H", f"If-None-Match: {cached_etag}"])

    call = runner or _default_gh_runner(gh_bin=gh_bin, timeout=timeout, env=env)
    rc, stdout, stderr = call(argv)
    status, headers, body = parse_http_response(stdout)
    if headers:
        record_rate_limit(headers, cache_dir=cache_dir, host=eff_host, env=proc_env, now=ts)

    is_304 = status == 304 or (
        status is None and rc != 0 and bool(re.fullmatch(r"gh:\s+HTTP 304(?:\b.*)?", stderr.strip()))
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
        if status == 200 and _ETAG_SAFE_RE.fullmatch(resp_etag) and len(body.encode("utf-8")) <= MAX_BODY_BYTES:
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
    if status == 404 or (status is None and rc != 0 and "HTTP 404" in f"{stderr}\n{stdout}"):
        if cache_404_ttl_s > 0 and status == 404:
            _write_json_atomic(entry_path, {"status": 404, "validated_at": ts}, root=root)
        elif status == 404 and entry_path.exists() and not entry_path.is_symlink():
            try:
                entry_path.unlink()
            except OSError:
                pass
        return RestGetResult(status=404, body=body, from_cache=False, not_modified=False, etag="")

    detail = (stderr or stdout).strip().replace("\n", " ")[:300] or f"gh api {clean_path} failed (rc={rc})"
    raise RestGetError(rc, status, detail)


def _gh_identity_key(gh_bin: str, env: Mapping[str, str]) -> str:
    resolved = gh_bin
    try:
        if os.sep in gh_bin:
            resolved = os.path.realpath(gh_bin)
        else:
            for d in (env.get("PATH") or "").split(os.pathsep):
                cand = os.path.join(d, gh_bin) if d else ""
                if cand and os.path.isfile(cand) and os.access(cand, os.X_OK):
                    resolved = os.path.realpath(cand)
                    break
        st = os.stat(resolved)
        bin_sig = f"{resolved}:{st.st_mtime_ns}:{st.st_size}"
    except OSError:
        bin_sig = resolved
    host = (env.get("GH_HOST") or "github.com").strip().lower()
    auth_fp = _auth_fingerprint(env)
    return hashlib.sha256(f"{bin_sig}\0{host}\0{auth_fp}".encode("utf-8")).hexdigest()[:24]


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
    ts = float(time.time() if now is None else now)
    root = resolve_cache_dir(cache_dir, env=proc_env)
    key = _gh_identity_key(gh_bin, proc_env)
    path = root / f"login-{key}.json"
    cached = _read_json_safe(path, root=root)
    if (
        cached is not None
        and isinstance(cached.get("login"), str)
        and _LOGIN_SAFE_RE.fullmatch(cached["login"])
        and isinstance(cached.get("updated_at"), (int, float))
        and 0 <= (ts - float(cached["updated_at"])) < ttl_s
    ):
        return cached["login"]

    call = runner or _default_gh_runner(gh_bin=gh_bin, timeout=30.0, env=env)
    rc, stdout, stderr = call(["api", "user", "-q", ".login"])
    if rc != 0:
        raise RuntimeError(f"gh api user failed: {(stderr or stdout).strip()}")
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
