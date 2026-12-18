"""ade_gh_app_token: zero-disk GitHub App RS256 JWT signer and read-only installation token minter.

Pure stdlib Python 3.9+ using `openssl dgst -sha256 -sign /dev/fd/<pipe>` (zero
private-key temp files on disk, zero secrets on argv, zero third-party crypto dependencies).

Credentials are declared and stored solely in `sudo-secretspec`:
  - `FRDMINC_FLEET_RO_GH_APP_ID`
  - `FRDMINC_FLEET_RO_GH_APP_INSTALLATION_ID`
  - `FRDMINC_FLEET_RO_GH_APP_PRIVATE_KEY`

Short-lived (~1h) installation tokens are cached atomically (`0600`, `O_NOFOLLOW`, `flock`)
under `~/.local/state/djbclark-ade/gh-ro-token/token.json` (overridable via
`ADE_GH_RO_TOKEN_CACHE`) and refreshed whenever fewer than 300 s remain before expiry.
Never prints or logs private keys or installation tokens.
"""
from __future__ import annotations

import base64
from dataclasses import dataclass, field
from datetime import datetime, timezone
import fcntl
import json
import math
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import time
from typing import Any, Callable, Mapping
import urllib.error
import urllib.parse
import urllib.request

SECRET_APP_ID = "FRDMINC_FLEET_RO_GH_APP_ID"
SECRET_INSTALLATION_ID = "FRDMINC_FLEET_RO_GH_APP_INSTALLATION_ID"
SECRET_PRIVATE_KEY = "FRDMINC_FLEET_RO_GH_APP_PRIVATE_KEY"
ALL_SECRET_NAMES = (SECRET_APP_ID, SECRET_INSTALLATION_ID, SECRET_PRIVATE_KEY)

ENV_TOKEN_CACHE = "ADE_GH_RO_TOKEN_CACHE"
ENV_API_BASE = "ADE_GH_APP_API_BASE"

DEFAULT_API_BASE = "https://api.github.com"
DEFAULT_OPENSSL = "/usr/bin/openssl"
DEFAULT_SECRETSPEC = "sudo-secretspec"
STANDARD_SECRETSPEC_PATHS = (
    "/usr/local/bin/sudo-secretspec",
    "/usr/bin/sudo-secretspec",
    "/run/current-system/sw/bin/sudo-secretspec",
)
REFRESH_MARGIN_S = 300.0
MAX_TOKEN_CACHE_BYTES = 64 * 1024
DEFAULT_HTTP_TIMEOUT_S = 20.0

READ_ONLY_PERMISSIONS: dict[str, str] = {
    "actions": "read",
    "checks": "read",
    "contents": "read",
    "issues": "read",
    "metadata": "read",
    "pull_requests": "read",
    "statuses": "read",
}

_NUMERIC_ID_RE = re.compile(r"^\d{1,15}$")
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


class GhAppTokenError(RuntimeError):
    """Non-secret error raised during GitHub App JWT signing or installation token minting."""


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse all 3xx redirects so Authorization Bearer JWT/tokens are never forwarded."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001, ANN201
        raise urllib.error.HTTPError(req.full_url, code, f"redirect refused ({code})", headers, fp)


@dataclass(frozen=True)
class MintedToken:
    token: str = field(repr=False)
    expires_at: str
    expires_epoch: float
    app_id: str
    installation_id: str
    permissions: dict[str, str] = field(default_factory=dict)
    api_base: str = DEFAULT_API_BASE


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def resolve_openssl_bin(explicit: str | None = None) -> str:
    """Resolve an executable `openssl` binary portably across macOS, Linux, and NixOS."""
    if explicit:
        cand = explicit.strip()
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
        found = shutil.which(cand)
        if found:
            return found
        raise GhAppTokenError(f"openssl binary not executable: {explicit!r}")
    if os.path.isfile(DEFAULT_OPENSSL) and os.access(DEFAULT_OPENSSL, os.X_OK):
        return DEFAULT_OPENSSL
    found = shutil.which("openssl")
    if found:
        return found
    raise GhAppTokenError("openssl binary not found on /usr/bin or PATH")


def resolve_secretspec_bin(explicit: str | None = None) -> str:
    """Resolve `sudo-secretspec` from explicit path, PATH, or standard managed-broker paths."""
    cand = (explicit or DEFAULT_SECRETSPEC).strip()
    if os.path.sep in cand:
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
        raise GhAppTokenError(f"sudo-secretspec binary not executable: {cand!r}")
    found = shutil.which(cand)
    if found:
        return found
    if cand == DEFAULT_SECRETSPEC:
        for std in STANDARD_SECRETSPEC_PATHS:
            if os.path.isfile(std) and os.access(std, os.X_OK):
                return std
    raise GhAppTokenError(f"sudo-secretspec binary not found: {cand!r}")


def validate_numeric_id(value: str, label: str) -> str:
    cleaned = (value or "").strip()
    if not _NUMERIC_ID_RE.fullmatch(cleaned):
        raise GhAppTokenError(f"invalid {label} (expected numeric GitHub ID)")
    return cleaned


def validate_api_base(api_base: str) -> str:
    cleaned = (api_base or DEFAULT_API_BASE).strip().rstrip("/")
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.username or parsed.password or parsed.params or parsed.query or parsed.fragment or parsed.path not in ("", "/"):
        raise GhAppTokenError(f"refused malformed API base: {api_base!r}")
    try:
        port = parsed.port
    except ValueError:
        raise GhAppTokenError(f"refused invalid port in API base: {api_base!r}") from None
    if parsed.scheme == "https" and parsed.hostname == "api.github.com" and port in (None, 443):
        return "https://api.github.com"
    if parsed.scheme == "http" and parsed.hostname in _LOOPBACK_HOSTS and port is not None:
        return cleaned
    raise GhAppTokenError(f"refused non-GitHub/non-loopback API base: {api_base!r}")


def validate_read_only_permissions(perms: Any, *, label: str = "permissions") -> dict[str, str]:
    """Fail-closed check that `perms` is a non-empty dict of string keys with every value == 'read'."""
    if not isinstance(perms, dict) or not perms:
        raise GhAppTokenError(f"refused missing/empty {label}")
    clean: dict[str, str] = {}
    for k, v in perms.items():
        if not isinstance(k, str) or not k or not isinstance(v, str):
            raise GhAppTokenError(f"refused non-string entry in {label}")
        if v != "read":
            raise GhAppTokenError(f"refused non-read permission in {label}: {k}={v!r}")
        clean[k] = v
    return clean


def sign_app_jwt(
    app_id: str,
    pem_bytes: bytes,
    *,
    now: int | None = None,
    openssl_bin: str | None = None,
) -> str:
    """Sign a GitHub App RS256 JWT using `/dev/fd` pipe so PEM material never touches disk or argv."""
    aid = validate_numeric_id(app_id, "app_id")
    if not isinstance(pem_bytes, (bytes, bytearray)) or b"PRIVATE KEY" not in pem_bytes:
        raise GhAppTokenError("invalid GitHub App private key material (missing PEM header)")
    if len(pem_bytes) > 16384:
        raise GhAppTokenError("invalid GitHub App private key material (exceeds 16 KiB)")
    resolved_openssl = resolve_openssl_bin(openssl_bin)

    ts = int(time.time() if now is None else now)
    header = _b64url(json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")).encode("utf-8"))
    payload = _b64url(
        json.dumps({"iat": ts - 60, "exp": ts + 540, "iss": aid}, separators=(",", ":")).encode("utf-8")
    )
    signing_input = f"{header}.{payload}".encode("ascii")

    r_fd, w_fd = os.pipe()
    os.set_inheritable(r_fd, True)
    proc = None
    try:
        proc = subprocess.Popen(
            [resolved_openssl, "dgst", "-sha256", "-sign", f"/dev/fd/{r_fd}"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            pass_fds=(r_fd,),
        )
        os.close(r_fd)
        r_fd = -1
        with os.fdopen(w_fd, "wb") as key_pipe:
            w_fd = -1
            key_pipe.write(pem_bytes)
            if not pem_bytes.endswith(b"\n"):
                key_pipe.write(b"\n")
            key_pipe.flush()
        sig, err = proc.communicate(signing_input, timeout=15)
    except (OSError, subprocess.SubprocessError) as exc:
        raise GhAppTokenError(f"openssl JWT signing failed ({type(exc).__name__})") from None
    finally:
        if r_fd >= 0:
            try:
                os.close(r_fd)
            except OSError:
                pass
        if w_fd >= 0:
            try:
                os.close(w_fd)
            except OSError:
                pass
        if proc is not None and proc.poll() is None:
            proc.kill()
            proc.wait()

    if proc.returncode != 0 or not sig:
        detail = (err or b"").decode("utf-8", "replace").strip().splitlines()
        msg = detail[0][:120] if detail else f"rc={proc.returncode}"
        raise GhAppTokenError(f"openssl RS256 sign failed: {msg}")
    return f"{header}.{payload}.{_b64url(sig)}"


def parse_iso_utc(value: str) -> float:
    cleaned = (value or "").strip()
    if not cleaned:
        raise GhAppTokenError("missing ISO-8601 expiry timestamp")
    try:
        dt = datetime.fromisoformat(cleaned.replace("Z", "+00:00"))
    except ValueError:
        raise GhAppTokenError(f"invalid ISO-8601 timestamp: {cleaned!r}") from None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    ts = dt.timestamp()
    if not math.isfinite(ts):
        raise GhAppTokenError("non-finite expiry timestamp")
    return ts


def _build_opener(parsed: urllib.parse.ParseResult) -> urllib.request.OpenerDirector:
    handlers: list[Any] = [_NoRedirectHandler()]
    if parsed.hostname in _LOOPBACK_HOSTS:
        handlers.append(urllib.request.ProxyHandler({}))
    return urllib.request.build_opener(*handlers)


def _http_json(
    method: str,
    url: str,
    *,
    bearer: str,
    body_obj: dict[str, Any] | None = None,
    timeout: float = DEFAULT_HTTP_TIMEOUT_S,
) -> tuple[int, dict[str, Any]]:
    data = json.dumps(body_obj, separators=(",", ":")).encode("utf-8") if body_obj is not None else None
    headers = {
        "Authorization": f"Bearer {bearer}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "ade-gh-ro-token",
    }
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    parsed = urllib.parse.urlparse(url)
    opener = _build_opener(parsed)
    try:
        with opener.open(req, timeout=timeout) as resp:
            status = int(getattr(resp, "status", 200))
            raw = resp.read(2 * 1024 * 1024)
    except urllib.error.HTTPError as exc:
        raise GhAppTokenError(f"GitHub API {method} {parsed.path} returned HTTP {exc.code}") from None
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise GhAppTokenError(f"GitHub API {method} {parsed.path} failed ({type(exc).__name__})") from None
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise GhAppTokenError(f"GitHub API {method} {parsed.path} returned non-JSON") from None
    if not isinstance(doc, dict):
        raise GhAppTokenError(f"GitHub API {method} {parsed.path} returned non-object JSON")
    return status, doc


def _http_json_list(
    url: str,
    *,
    bearer: str,
    timeout: float = DEFAULT_HTTP_TIMEOUT_S,
) -> list[dict[str, Any]]:
    headers = {
        "Authorization": f"Bearer {bearer}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "ade-gh-ro-token",
    }
    req = urllib.request.Request(url, headers=headers, method="GET")
    parsed = urllib.parse.urlparse(url)
    opener = _build_opener(parsed)
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read(2 * 1024 * 1024)
    except urllib.error.HTTPError as exc:
        raise GhAppTokenError(f"GitHub API GET {parsed.path} returned HTTP {exc.code}") from None
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise GhAppTokenError(f"GitHub API GET {parsed.path} failed ({type(exc).__name__})") from None
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise GhAppTokenError(f"GitHub API GET {parsed.path} returned non-JSON") from None
    if not isinstance(doc, list):
        raise GhAppTokenError(f"GitHub API GET {parsed.path} returned non-list JSON")
    return [x for x in doc if isinstance(x, dict)]


def get_app_metadata(
    app_id: str,
    pem_bytes: bytes,
    *,
    api_base: str = DEFAULT_API_BASE,
    openssl_bin: str | None = None,
    timeout: float = DEFAULT_HTTP_TIMEOUT_S,
) -> dict[str, Any]:
    """Fetch the authenticated GitHub App's own metadata via JWT (`GET /app`)."""
    base = validate_api_base(api_base)
    jwt_tok = sign_app_jwt(app_id, pem_bytes, openssl_bin=openssl_bin)
    _, doc = _http_json("GET", f"{base}/app", bearer=jwt_tok, timeout=timeout)
    return doc


def list_app_installations(
    app_id: str,
    pem_bytes: bytes,
    *,
    api_base: str = DEFAULT_API_BASE,
    openssl_bin: str | None = None,
    timeout: float = DEFAULT_HTTP_TIMEOUT_S,
) -> list[dict[str, Any]]:
    """List installations of this GitHub App via JWT (`GET /app/installations?per_page=100`)."""
    base = validate_api_base(api_base)
    jwt_tok = sign_app_jwt(app_id, pem_bytes, openssl_bin=openssl_bin)
    return _http_json_list(f"{base}/app/installations?per_page=100", bearer=jwt_tok, timeout=timeout)


def mint_installation_token(
    app_id: str,
    installation_id: str,
    pem_bytes: bytes,
    *,
    api_base: str = DEFAULT_API_BASE,
    openssl_bin: str | None = None,
    enforce_read_only: bool = True,
    now: int | None = None,
    timeout: float = DEFAULT_HTTP_TIMEOUT_S,
) -> MintedToken:
    """Mint a short-lived (~1h) strictly read-only installation token for `installation_id`."""
    aid = validate_numeric_id(app_id, "app_id")
    iid = validate_numeric_id(installation_id, "installation_id")
    base = validate_api_base(api_base)
    jwt_tok = sign_app_jwt(aid, pem_bytes, now=now, openssl_bin=openssl_bin)
    payload: dict[str, Any] = {"permissions": dict(READ_ONLY_PERMISSIONS)} if enforce_read_only else {}
    _, doc = _http_json(
        "POST",
        f"{base}/app/installations/{iid}/access_tokens",
        bearer=jwt_tok,
        body_obj=payload,
        timeout=timeout,
    )
    tok = doc.get("token")
    exp_str = doc.get("expires_at")
    if not isinstance(tok, str) or not tok.strip() or not isinstance(exp_str, str):
        raise GhAppTokenError("GitHub access_tokens response missing token or expires_at")
    if enforce_read_only:
        clean_perms = validate_read_only_permissions(doc.get("permissions"), label="installation permissions")
    else:
        raw_perms = doc.get("permissions")
        clean_perms = (
            {k: v for k, v in raw_perms.items() if isinstance(k, str) and isinstance(v, str)}
            if isinstance(raw_perms, dict)
            else {}
        )
    return MintedToken(
        token=tok.strip(),
        expires_at=exp_str,
        expires_epoch=parse_iso_utc(exp_str),
        app_id=aid,
        installation_id=iid,
        permissions=clean_perms,
        api_base=base,
    )


def probe_rate_limit(
    token: str,
    *,
    api_base: str = DEFAULT_API_BASE,
    timeout: float = DEFAULT_HTTP_TIMEOUT_S,
) -> dict[str, Any]:
    """Read non-secret core and GraphQL quota buckets for `token` via `GET /rate_limit`."""
    base = validate_api_base(api_base)
    _, doc = _http_json("GET", f"{base}/rate_limit", bearer=token, timeout=timeout)
    resources = doc.get("resources")
    if not isinstance(resources, dict):
        raise GhAppTokenError("rate_limit response missing resources")
    out: dict[str, Any] = {}
    for key in ("core", "graphql"):
        bucket = resources.get(key)
        if isinstance(bucket, dict):
            out[key] = {
                "limit": bucket.get("limit"),
                "remaining": bucket.get("remaining"),
                "used": bucket.get("used"),
                "reset": bucket.get("reset"),
            }
    return out


def ss_get_secret_bytes(
    name: str,
    *,
    reason: str,
    secretspec_bin: str | None = None,
    timeout: float = 15.0,
) -> bytes:
    """Read one managed secret directly into memory via `sudo-secretspec get NAME --machine`.

    `sudo-secretspec get --machine` frames stdout with a 1-byte status prefix:
      - `b"M"` (0x4d, 1 byte): declared secret is unset
      - `b"V"` (0x56) + raw UTF-8 value bytes: exact secret value
    """
    resolved_ss = resolve_secretspec_bin(secretspec_bin)
    try:
        p = subprocess.run(
            [resolved_ss, "get", name, "--machine", "--reason", reason],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise GhAppTokenError(f"sudo-secretspec get {name} failed ({type(exc).__name__})") from None
    if p.returncode != 0 or not p.stdout:
        raise GhAppTokenError(f"sudo-secretspec get {name} unavailable (rc={p.returncode})")
    raw = p.stdout
    if raw == b"M":
        raise GhAppTokenError(f"sudo-secretspec secret {name} is declared but unset")
    if not raw.startswith(b"V"):
        raise GhAppTokenError(f"sudo-secretspec get {name} returned malformed machine frame")
    val = raw[1:]
    if not val:
        raise GhAppTokenError(f"sudo-secretspec get {name} returned empty value")
    return val


def default_token_cache_path(env: Mapping[str, str] | None = None) -> Path:
    src = os.environ if env is None else env
    raw = (src.get(ENV_TOKEN_CACHE) or "").strip()
    if raw:
        return Path(raw).expanduser()
    home = Path(src.get("HOME") or str(Path.home())).expanduser()
    return home / ".local" / "state" / "djbclark-ade" / "gh-ro-token" / "token.json"


def _ensure_cache_parent(parent: Path) -> None:
    if parent.is_symlink():
        raise GhAppTokenError("refused symlink token cache parent directory")
    existed = parent.exists()
    try:
        parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if not existed:
            os.chmod(parent, 0o700)
    except OSError as exc:
        raise GhAppTokenError(f"cannot prepare token cache directory ({type(exc).__name__})") from None


def _read_cached_token(path: Path, now: float, *, expected_api_base: str) -> MintedToken | None:
    if path.parent.is_symlink() or path.is_symlink():
        return None
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_uid != os.geteuid()
            or (st.st_mode & 0o077) != 0
            or st.st_size > MAX_TOKEN_CACHE_BYTES
        ):
            return None
        raw = os.read(fd, MAX_TOKEN_CACHE_BYTES + 1)
        if len(raw) > MAX_TOKEN_CACHE_BYTES:
            return None
    except OSError:
        return None
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(doc, dict):
        return None
    tok = doc.get("token")
    exp_at = doc.get("expires_at")
    exp_ep = doc.get("expires_epoch")
    aid = doc.get("app_id")
    iid = doc.get("installation_id")
    perms = doc.get("permissions")
    cached_base = doc.get("api_base")
    if (
        not isinstance(tok, str) or not tok
        or not isinstance(exp_at, str)
        or isinstance(exp_ep, bool)
        or not isinstance(exp_ep, (int, float))
        or not math.isfinite(float(exp_ep))
        or not isinstance(aid, str) or not _NUMERIC_ID_RE.fullmatch(aid)
        or not isinstance(iid, str) or not _NUMERIC_ID_RE.fullmatch(iid)
        or not isinstance(cached_base, str) or cached_base != expected_api_base
    ):
        return None
    try:
        clean_perms = validate_read_only_permissions(perms, label="cached permissions")
        parsed_exp = parse_iso_utc(exp_at)
    except GhAppTokenError:
        return None
    if abs(parsed_exp - float(exp_ep)) > 2.0:
        return None
    if (parsed_exp - now) <= REFRESH_MARGIN_S:
        return None
    return MintedToken(
        token=tok,
        expires_at=exp_at,
        expires_epoch=parsed_exp,
        app_id=aid,
        installation_id=iid,
        permissions=clean_perms,
        api_base=cached_base,
    )


def _write_cached_token(path: Path, minted: MintedToken) -> None:
    if path.parent.is_symlink() or path.is_symlink():
        return
    try:
        _ensure_cache_parent(path.parent)
    except GhAppTokenError:
        return
    payload = json.dumps(
        {
            "api_base": minted.api_base,
            "app_id": minted.app_id,
            "expires_at": minted.expires_at,
            "expires_epoch": minted.expires_epoch,
            "installation_id": minted.installation_id,
            "permissions": minted.permissions,
            "token": minted.token,
        },
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    tmp_name: str | None = None
    try:
        fd, tmp_name = tempfile.mkstemp(prefix=".tmp-", suffix=".json", dir=str(path.parent))
        with os.fdopen(fd, "wb") as f:
            os.chmod(f.fileno(), 0o600)
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_name, path)
        tmp_name = None
    except OSError:
        return
    finally:
        if tmp_name is not None:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


def get_or_mint_token(
    *,
    reason: str = "mint read-only frdminc GitHub App installation token",
    cache_path: Path | None = None,
    api_base: str | None = None,
    secretspec_bin: str | None = None,
    openssl_bin: str | None = None,
    secret_reader: Callable[[str, str], bytes] | None = None,
    force_refresh: bool = False,
    env: Mapping[str, str] | None = None,
    now: float | None = None,
) -> MintedToken:
    """Return a cached or freshly minted strictly read-only installation token."""
    proc_env = os.environ if env is None else env
    ts = float(time.time() if now is None else now)
    cpath = cache_path or default_token_cache_path(proc_env)
    eff_base = validate_api_base(api_base or proc_env.get(ENV_API_BASE) or DEFAULT_API_BASE)

    if cpath.parent.is_symlink() or cpath.is_symlink():
        raise GhAppTokenError("refused symlink token cache path")

    if not force_refresh:
        cached = _read_cached_token(cpath, ts, expected_api_base=eff_base)
        if cached is not None:
            return cached

    _ensure_cache_parent(cpath.parent)
    lock_path = Path(f"{cpath}.lock")
    if lock_path.is_symlink():
        raise GhAppTokenError("refused symlink token cache lock")
    try:
        lock_fd = os.open(
            str(lock_path),
            os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0),
            0o600,
        )
    except OSError as exc:
        raise GhAppTokenError(f"cannot open token cache lock ({type(exc).__name__})") from None
    try:
        st_lock = os.fstat(lock_fd)
        if not stat.S_ISREG(st_lock.st_mode) or st_lock.st_uid != os.geteuid():
            raise GhAppTokenError("refused non-regular or foreign-owned token cache lock")
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
        except OSError as exc:
            raise GhAppTokenError(f"cannot lock token cache ({type(exc).__name__})") from None
        if not force_refresh:
            cached = _read_cached_token(cpath, ts, expected_api_base=eff_base)
            if cached is not None:
                return cached
        read_fn = secret_reader or (
            lambda name, rsn: ss_get_secret_bytes(name, reason=rsn, secretspec_bin=secretspec_bin)
        )
        try:
            app_id = read_fn(SECRET_APP_ID, reason).decode("utf-8", "strict")
            inst_id = read_fn(SECRET_INSTALLATION_ID, reason).decode("utf-8", "strict")
        except UnicodeDecodeError:
            raise GhAppTokenError("GitHub App ID or installation ID is not valid UTF-8") from None
        pem_bytes = read_fn(SECRET_PRIVATE_KEY, reason)
        minted = mint_installation_token(
            app_id,
            inst_id,
            pem_bytes,
            api_base=eff_base,
            openssl_bin=openssl_bin,
            enforce_read_only=True,
            now=int(ts),
        )
        _write_cached_token(cpath, minted)
        return minted
    finally:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        except OSError:
            pass
        try:
            os.close(lock_fd)
        except OSError:
            pass
