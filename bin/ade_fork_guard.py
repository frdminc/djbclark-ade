"""Shared fork-protection policy for ADE tool/plugin updaters.

Reads `config/forks.toml` (plus hard-coded owned GitHub namespaces and protected
forked runtimes) so every drop-in under `libexec/ade-updates.d/` enforces the
exact same never-overwrite-a-fork boundary.
"""
from __future__ import annotations

import errno
import math
import os
import re
import signal
import stat
import subprocess
import sys
import time
import tomllib
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

_KILL_GRACE_SEC = 5.0
_REAP_POLL_SEC = 0.02
_MAX_POLICY_BYTES = 1024 * 1024
_MAX_TOML_DEPTH = 32
_MAX_TOML_NODES = 10_000
_MAX_PATH_LEN = 4096
_MAX_SOURCE_LEN = 2048
_MAX_SPEC_LEN = 512
_MAX_ID_LEN = 256
_BAD_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_MACOS_ROOT_ALIASES = frozenset({"var", "tmp", "etc"})
_DIR_OPEN_FLAGS = (
    os.O_RDONLY
    | os.O_DIRECTORY
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_CLOEXEC", 0)
)
_FILE_OPEN_FLAGS = (
    os.O_RDONLY
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_NONBLOCK", 0)
    | getattr(os, "O_CLOEXEC", 0)
)
_ANSI_OSC_RE = re.compile(r"(?:\x1b\]|\x9d)(?:[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)|[^\x07\x1b\x9c\r\n]*)")
_ANSI_DCS_RE = re.compile(r"(?:\x1b[PX^_]|\x90|\x98|\x9e|\x9f)(?:[^\x1b\x9c]*(?:\x1b\\|\x9c)|[^\x1b\x9c\r\n]*)")
_ANSI_CSI_RE = re.compile(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]?")
_ANSI_ESC_RE = re.compile(r"\x1b(?:[ -/]+[@-~]|[@-Z\\-_])|\x1b")
_URL_CANDIDATE_RE = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*://)([^\s\"'<>`]+)")
_HOST_LIKE_RE = re.compile(
    r"^(?:\[[0-9A-Fa-f:]+\]|[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*)(?::\d{1,5})?(?:[/:?#]|$)"
)
_HOST_PORT_RE = re.compile(
    r"^(?:\[[0-9A-Fa-f:]+\]|[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*):(\d{1,5})\Z"
)


def _has_disallowed_chars(text: str) -> bool:
    return any(ch == "\x00" or unicodedata.category(ch) in _BAD_UNICODE_CATEGORIES for ch in text)


def _strip_ansi(text: str) -> str:
    cleaned = _ANSI_OSC_RE.sub("", text)
    cleaned = _ANSI_DCS_RE.sub("", cleaned)
    cleaned = _ANSI_CSI_RE.sub("", cleaned)
    return _ANSI_ESC_RE.sub("", cleaned)


def _strip_disallowed_chars(text: str) -> str:
    return "".join(ch for ch in text if ch != "\x00" and unicodedata.category(ch) not in _BAD_UNICODE_CATEGORIES)


def _is_host_port(segment: str) -> bool:
    m = _HOST_PORT_RE.fullmatch(segment)
    if not m:
        return False
    port = int(m.group(1))
    return 1 <= port <= 65535


def _redact_single_url(match: re.Match[str]) -> str:
    scheme, rest = match.group(1), match.group(2)
    q_idx = rest.find("?")
    h_idx = rest.find("#")
    cut = len(rest)
    if q_idx != -1:
        cut = min(cut, q_idx)
    if h_idx != -1:
        cut = min(cut, h_idx)
    main = rest[:cut]
    suffix = rest[cut:]

    first_slash = main.find("/")
    head = main if first_slash == -1 else main[:first_slash]
    if "@" in head:
        _, host_part = head.rsplit("@", 1)
        path = "" if first_slash == -1 else main[first_slash:]
        return f"{scheme}[REDACTED]@{host_part}{path}{suffix}"

    if ":" in head and "@" in main:
        host_port = _is_host_port(head)
        at_positions = [i for i, ch in enumerate(main) if ch == "@"]
        # Split before any trailing `/@user` path segment so a slash password
        # before `@host/@user` does not swallow the host.
        slash_at_idx = main.find("/@")
        before_slash_at = [
            i for i in at_positions
            if (slash_at_idx == -1 or i < slash_at_idx) and _HOST_LIKE_RE.match(main[i + 1:])
        ]
        if before_slash_at:
            chosen = before_slash_at[-1]
            return f"{scheme}[REDACTED]@{main[chosen + 1:]}{suffix}"
        if not host_port:
            slash_at_hosts = [
                i for i in at_positions
                if i > 0 and main[i - 1] == "/" and _HOST_LIKE_RE.match(main[i + 1:])
            ]
            if slash_at_hosts:
                chosen = slash_at_hosts[0]
                return f"{scheme}[REDACTED]@{main[chosen + 1:]}{suffix}"
    return match.group(0)


def _redact_url_creds(text: str) -> str:
    return _URL_CANDIDATE_RE.sub(_redact_single_url, text)


def _sanitize_text(text: str) -> str:
    return _redact_url_creds(_strip_disallowed_chars(_strip_ansi(text)))


def _validate_timeout(value: int | float, *, name: str = "timeout") -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a positive finite number")
    fval = float(value)
    if not math.isfinite(fval) or fval <= 0.0:
        raise ValueError(f"{name} must be a positive finite number")
    return fval


def _validate_path_str(
    raw: object,
    label: str,
    *,
    allow_empty: bool = False,
    allow_trailing_sep: bool = False,
) -> str:
    if not isinstance(raw, str):
        raise ValueError(f"{label} must be a string")
    if raw == "":
        if allow_empty:
            return ""
        raise ValueError(f"{label} must not be empty")
    if raw != raw.strip():
        raise ValueError(f"{label} must not have leading or trailing whitespace")
    if _has_disallowed_chars(raw):
        raise ValueError(f"{label} contains disallowed control or format characters")
    if len(raw) > _MAX_PATH_LEN:
        raise ValueError(f"{label} exceeds maximum path length")
    if raw.startswith("~"):
        if raw.startswith(("~//", "~/\\")):
            raise ValueError(f"{label} must not use malformed home prefix")
        if raw != "~" and not raw.startswith("~/"):
            raise ValueError(f"{label} must not use ~user syntax")
    if not allow_trailing_sep and raw.endswith(("/", "\\")):
        raise ValueError(f"{label} must refer to a file, not a directory")
    if ".." in Path(raw).parts:
        raise ValueError(f"{label} must not contain '..' path components")
    return raw


def _expand_env_path(raw: str, label: str, *, allow_trailing_sep: bool) -> Path:
    if raw == "~" or raw.startswith("~/"):
        home_env = os.environ.get("HOME")
        if home_env is not None:
            if home_env == "" or home_env != home_env.strip() or _has_disallowed_chars(home_env):
                raise ValueError(f"{label} cannot expand '~' with invalid HOME")
        expanded = Path(raw).expanduser()
        expanded_str = str(expanded)
        if expanded_str.startswith("~") or not expanded.is_absolute():
            raise ValueError(f"{label} cannot expand '~' to an absolute path")
        _validate_path_str(expanded_str, label, allow_trailing_sep=allow_trailing_sep)
        return expanded
    return Path(raw)


def _open_dir_step(cur_fd: int, part: str, idx: int, label: str) -> int:
    try:
        return os.open(part, _DIR_OPEN_FLAGS, dir_fd=cur_fd)
    except FileNotFoundError:
        raise
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR) and sys.platform == "darwin" and idx == 0 and part in _MACOS_ROOT_ALIASES:
            try:
                lst = os.lstat(part, dir_fd=cur_fd)
                target = os.readlink(part, dir_fd=cur_fd) if stat.S_ISLNK(lst.st_mode) else ""
            except OSError as exc2:
                raise ValueError(f"refusing unsafe directory component for {label}: /{part}") from exc2
            if not stat.S_ISLNK(lst.st_mode) or lst.st_uid != 0 or target not in (f"private/{part}", f"/private/{part}"):
                raise ValueError(f"refusing symlinked directory component for {label}: /{part}") from exc
            try:
                priv_fd = os.open("private", _DIR_OPEN_FLAGS, dir_fd=cur_fd)
            except OSError as exc3:
                raise ValueError(f"refusing invalid macOS alias target for {label}: /private/{part}") from exc3
            try:
                if os.fstat(priv_fd).st_uid != 0:
                    raise ValueError(f"refusing non-root /private directory for {label}")
                nxt = os.open(part, _DIR_OPEN_FLAGS, dir_fd=priv_fd)
                try:
                    if os.fstat(nxt).st_uid != 0:
                        raise ValueError(f"refusing non-root /private/{part} directory for {label}")
                except BaseException:
                    try:
                        os.close(nxt)
                    except OSError:
                        pass
                    raise
                return nxt
            finally:
                try:
                    os.close(priv_fd)
                except OSError:
                    pass
        if exc.errno == errno.ELOOP:
            raise ValueError(f"refusing symlink in path for {label}: {part}") from exc
        if exc.errno == errno.ENOTDIR:
            raise ValueError(f"refusing symlink or non-directory component in path for {label}: {part}") from exc
        raise


def _read_regular_bytes(path: Path | str, *, label: str, max_bytes: int = _MAX_POLICY_BYTES) -> bytes:
    if not isinstance(path, (str, os.PathLike)):
        raise ValueError(f"{label} path must be a Path or str")
    fspath = os.fspath(path)
    raw_path = _validate_path_str(fspath, label, allow_trailing_sep=False)
    target = Path(raw_path)
    if not target.is_absolute():
        cwd = os.getcwd()
        _validate_path_str(cwd, f"{label} cwd", allow_trailing_sep=True)
        target = Path(cwd) / target
    parts = target.parts[1:]
    if not parts or any(part in ("", ".", "..") for part in parts):
        raise ValueError(f"unsafe {label} path")

    cur_fd = os.open("/", _DIR_OPEN_FLAGS)
    cur_owned = True
    try:
        for idx, part in enumerate(parts[:-1]):
            nxt = _open_dir_step(cur_fd, part, idx, label)
            old_fd = cur_fd
            cur_fd = nxt
            try:
                os.close(old_fd)
            except OSError:
                pass
        leaf = parts[-1]
        try:
            fd = os.open(leaf, _FILE_OPEN_FLAGS, dir_fd=cur_fd)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise ValueError(f"refusing symlink for {label}") from exc
            raise
        fd_owned = True
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(f"refusing non-regular file for {label}")
            if st.st_size > max_bytes:
                raise ValueError(f"{label} exceeds maximum size ({max_bytes} bytes)")
            fh = os.fdopen(fd, "rb")
            fd_owned = False
            with fh:
                chunks = bytearray()
                while len(chunks) <= max_bytes:
                    chunk = fh.read(min(65536, max_bytes + 1 - len(chunks)))
                    if not chunk:
                        break
                    chunks.extend(chunk)
            if len(chunks) > max_bytes:
                raise ValueError(f"{label} exceeds maximum size ({max_bytes} bytes)")
            return bytes(chunks)
        finally:
            if fd_owned:
                try:
                    os.close(fd)
                except OSError:
                    pass
    finally:
        if cur_owned:
            try:
                os.close(cur_fd)
            except OSError:
                pass


def _validate_toml_tree(data: dict[str, Any], label: str) -> None:
    stack: list[tuple[Any, int]] = [(data, 0)]
    nodes = 0
    while stack:
        node, depth = stack.pop()
        nodes += 1
        if nodes > _MAX_TOML_NODES:
            raise ValueError(f"{label}: TOML structure exceeds node limit ({_MAX_TOML_NODES})")
        if depth > _MAX_TOML_DEPTH:
            raise ValueError(f"{label}: TOML nesting exceeds depth limit ({_MAX_TOML_DEPTH})")
        if isinstance(node, dict):
            for key, value in node.items():
                if not isinstance(key, str) or "\x00" in key or any(unicodedata.category(c) == "Cs" for c in key):
                    raise ValueError(f"{label}: invalid TOML key")
                stack.append((value, depth + 1))
        elif isinstance(node, list):
            for item in node:
                stack.append((item, depth + 1))
        elif isinstance(node, float):
            if not math.isfinite(node):
                raise ValueError(f"{label}: non-finite float in TOML")
        elif isinstance(node, str):
            if "\x00" in node or any(unicodedata.category(c) == "Cs" for c in node):
                raise ValueError(f"{label}: invalid string character in TOML")


def _parse_toml_bounded(raw: bytes, label: str) -> dict[str, Any]:
    if len(raw) > _MAX_POLICY_BYTES:
        raise ValueError(f"{label} exceeds maximum size ({_MAX_POLICY_BYTES} bytes)")
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError(f"{label}: invalid UTF-8: {exc}") from exc
    if "\x00" in text:
        raise ValueError(f"{label}: embedded NUL byte in TOML")
    try:
        data = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, RecursionError, ValueError) as exc:
        raise ValueError(f"{label}: invalid TOML: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"{label}: top-level TOML document must be a table")
    _validate_toml_tree(data, label)
    return data


def _pgrp_alive(pgid: int) -> bool:
    if pgid <= 0:
        return False
    try:
        os.killpg(pgid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _wait_pgrp_gone(pgid: int, deadline: float) -> bool:
    while True:
        if not _pgrp_alive(pgid):
            return True
        rem = deadline - time.monotonic()
        if rem <= 0.0:
            return False
        time.sleep(min(_REAP_POLL_SEC, rem))


def _close_proc_streams(proc: subprocess.Popen[str]) -> None:
    for stream in (proc.stdin, proc.stdout, proc.stderr):
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass


def terminate_process_group(
    proc: subprocess.Popen[str],
    *,
    grace_sec: float = _KILL_GRACE_SEC,
) -> tuple[str, str]:
    grace = _validate_timeout(grace_sec, name="grace_sec")
    pgid = proc.pid
    if pgid > 0:
        try:
            os.killpg(pgid, signal.SIGTERM)
        except (ProcessLookupError, OSError):
            try:
                proc.terminate()
            except OSError:
                pass
    else:
        try:
            proc.terminate()
        except OSError:
            pass

    term_deadline = time.monotonic() + grace
    out = ""
    err = ""
    communicated = False
    try:
        rem = max(0.0, term_deadline - time.monotonic())
        out_r, err_r = proc.communicate(timeout=rem)
        out = out_r or ""
        err = err_r or ""
        communicated = True
        if _wait_pgrp_gone(pgid, term_deadline):
            return out, err
    except (subprocess.TimeoutExpired, OSError):
        pass

    # Leader or surviving descendant in the process group is still alive -> SIGKILL the whole group.
    if pgid > 0:
        try:
            os.killpg(pgid, signal.SIGKILL)
        except (ProcessLookupError, OSError):
            try:
                proc.kill()
            except OSError:
                pass
    else:
        try:
            proc.kill()
        except OSError:
            pass

    kill_deadline = time.monotonic() + grace
    if not communicated:
        try:
            rem = max(0.0, kill_deadline - time.monotonic())
            out_r, err_r = proc.communicate(timeout=rem)
            out = out_r or out
            err = err_r or err
        except (subprocess.TimeoutExpired, OSError):
            _close_proc_streams(proc)
            proc.poll()

    if not _wait_pgrp_gone(pgid, kill_deadline):
        note = f"warning: process group {pgid} still present after SIGKILL"
        err = f"{err}\n{note}".strip() if err else note
    return out, err


_terminate_pg = terminate_process_group


def run_safe(
    argv: list[str],
    *,
    input_text: str | None = None,
    env: dict[str, str] | None = None,
    cwd: Path | str | None = None,
    timeout: int | float = 240,
) -> subprocess.CompletedProcess[str]:
    """Run an argv list in its own process group with timeout/OSError isolation."""
    timeout_sec = _validate_timeout(timeout, name="timeout")
    try:
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE if input_text is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
            cwd=cwd,
            start_new_session=True,
        )
    except OSError as exc:
        return subprocess.CompletedProcess(
            args=argv,
            returncode=127,
            stdout="",
            stderr=_sanitize_text(str(exc)),
        )
    try:
        out, err = proc.communicate(input=input_text, timeout=timeout_sec)
        return subprocess.CompletedProcess(
            args=argv,
            returncode=proc.returncode,
            stdout=out or "",
            stderr=err or "",
        )
    except subprocess.TimeoutExpired:
        out, err = _terminate_pg(proc)
        detail = f"timed out after {timeout}s"
        stderr = f"{err}\n{detail}".strip() if err else detail
        return subprocess.CompletedProcess(
            args=argv,
            returncode=124,
            stdout=out,
            stderr=stderr,
        )
    except OSError as exc:
        out, err = _terminate_pg(proc)
        detail = _sanitize_text(str(exc))
        stderr = f"{err}\n{detail}".strip() if err else detail
        return subprocess.CompletedProcess(
            args=argv,
            returncode=127,
            stdout=out,
            stderr=stderr,
        )


def _first_sanitized_line(raw: object, limit: int) -> str:
    if isinstance(raw, bytes):
        text = raw.decode("utf-8", errors="replace")
    elif isinstance(raw, str):
        text = raw
    else:
        return ""
    stripped_ansi = _strip_ansi(text)
    for line in stripped_ansi.splitlines():
        cleaned = _redact_url_creds(_strip_disallowed_chars(line)).strip()
        if cleaned:
            return cleaned[:limit].rstrip()
    return ""


def first_detail_line(proc: subprocess.CompletedProcess[str], limit: int = 240) -> str:
    if isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0:
        raise ValueError("limit must be a positive int")
    detail = _first_sanitized_line(proc.stderr, limit) or _first_sanitized_line(proc.stdout, limit)
    return detail if detail else f"exit {proc.returncode}"

OWNED_GITHUB_ORGS = frozenset({"djbclark", "frdminc"})
PROTECTED_APP_IDS = frozenset({"paseo", "@getpaseo/cli", "hermes", "hermes-agent"})
LOCAL_CLAUDE_MARKETPLACES = frozenset({"local", "djbclark-ade", "macroscope-local"})

_GITHUB_SSH_RE = re.compile(
    r"^(?:git@|ssh://git@)github\.com\.?[:/](?P<owner>[^/]+)/(?P<repo>[^/\s#?]+?)(?:\.git)?/?\Z",
    re.I,
)
_GITHUB_GIT_PREFIX_RE = re.compile(
    r"^git:(?:https?://)?github\.com\.?/(?P<owner>[^/]+)/(?P<repo>[^/\s#?]+?)(?:\.git)?(?:[#@?].*)?\Z",
    re.I,
)
_GITHUB_SLUG_RE = re.compile(r"^(?P<owner>[A-Za-z0-9_.-]+)/(?P<repo>[A-Za-z0-9_.-]+?)(?:\.git)?\Z")
_GITHUB_SLUG_PART_RE = re.compile(r"^[A-Za-z0-9_.-]+\Z")


@dataclass(frozen=True)
class ForkCatalog:
    """Normalized set of protected component IDs, catalog IDs, GitHub slugs, and npm packages."""

    component_ids: frozenset[str] = field(default_factory=frozenset)
    catalog_ids: frozenset[str] = field(default_factory=frozenset)
    github_slugs: frozenset[str] = field(default_factory=frozenset)
    owned_orgs: frozenset[str] = OWNED_GITHUB_ORGS
    protected_apps: frozenset[str] = PROTECTED_APP_IDS
    npm_packages: frozenset[str] = field(default_factory=frozenset)


def _valid_github_slug(owner: str, repo: str) -> str | None:
    o = owner.lower()
    r = repo.lower()
    if o in ("", ".", "..") or r in ("", ".", ".."):
        return None
    if not _GITHUB_SLUG_PART_RE.fullmatch(o) or not _GITHUB_SLUG_PART_RE.fullmatch(r):
        return None
    return f"{o}/{r}"


def normalize_github_slug(value: str) -> str | None:
    """Extract lowercase `owner/repo` from a GitHub URL, git: ref, or owner/repo string."""
    if not isinstance(value, str) or len(value) > _MAX_SOURCE_LEN or _has_disallowed_chars(value):
        return None
    raw = value.strip()
    if not raw:
        return None
    for pat in (_GITHUB_GIT_PREFIX_RE, _GITHUB_SSH_RE):
        m = pat.match(raw)
        if m:
            return _valid_github_slug(m.group("owner"), m.group("repo"))
    if "://" in raw:
        try:
            parsed = urlparse(raw)
            host = (parsed.hostname or "").rstrip(".").lower()
        except ValueError:
            return None
        if host == "github.com":
            parts = [p for p in parsed.path.strip("/").split("/") if p]
            if len(parts) >= 2:
                repo = parts[1][:-4] if parts[1].lower().endswith(".git") else parts[1]
                return _valid_github_slug(parts[0], repo)
        return None
    if raw.lower().startswith("github.com/"):
        parts = [p for p in raw.split("/", 3)[1:] if p]
        if len(parts) >= 2:
            repo = parts[1].split("#", 1)[0].split("?", 1)[0].split("@", 1)[0]
            repo = repo[:-4] if repo.lower().endswith(".git") else repo
            return _valid_github_slug(parts[0], repo)
        return None
    if not raw.startswith(("/", ".", "~", "npm:", "file:")):
        m = _GITHUB_SLUG_RE.match(raw)
        if m:
            return _valid_github_slug(m.group("owner"), m.group("repo"))
    return None


def is_local_source(value: str) -> bool:
    """True when `value` points to a local filesystem path or file: URI."""
    if not isinstance(value, str) or len(value) > _MAX_SOURCE_LEN or _has_disallowed_chars(value):
        return False
    raw = value.strip()
    if not raw:
        return False
    return (
        raw.startswith(("/", "~/", "./", "../", "file:"))
        or raw in (".", "..", "~")
    )


def default_forks_toml(ade_root: Path | None = None) -> Path:
    env_override = os.environ.get("ADE_FORKS_TOML")
    if env_override is not None and env_override != "":
        raw_override = _validate_path_str(env_override, "ADE_FORKS_TOML", allow_trailing_sep=False)
        return _expand_env_path(raw_override, "ADE_FORKS_TOML", allow_trailing_sep=False)
    if ade_root is not None:
        if not isinstance(ade_root, (str, os.PathLike)):
            raise ValueError("ade_root must be a Path or str")
        raw_root = _validate_path_str(os.fspath(ade_root), "ade_root", allow_trailing_sep=True)
        return Path(raw_root) / "config" / "forks.toml"
    env_root = os.environ.get("ADE_ROOT")
    if env_root is not None and env_root != "":
        raw_env_root = _validate_path_str(env_root, "ADE_ROOT", allow_trailing_sep=True)
        return _expand_env_path(raw_env_root, "ADE_ROOT", allow_trailing_sep=True) / "config" / "forks.toml"
    return Path(__file__).resolve().parent.parent / "config" / "forks.toml"


def _validate_catalog_str(value: object, field_name: str, comp_label: str, *, max_len: int) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a string for component {comp_label}")
    if _has_disallowed_chars(value) or len(value) > max_len:
        raise ValueError(f"invalid {field_name} for component {comp_label}")
    return value


def load_fork_catalog(path: Path | None = None) -> ForkCatalog:
    """Load `config/forks.toml`. Missing file raises FileNotFoundError (fail closed)."""
    target = path if path is not None else default_forks_toml()
    raw = _read_regular_bytes(target, label="forks.toml", max_bytes=_MAX_POLICY_BYTES)
    data = _parse_toml_bounded(raw, "forks.toml")
    if "schema_version" in data:
        sv = data["schema_version"]
        if type(sv) is not int or sv != 1:
            raise ValueError(f"forks.toml: unsupported schema_version: {sv!r}")
    raw_components = data.get("component")
    if raw_components is None:
        components: list[Any] = []
    elif isinstance(raw_components, list):
        components = raw_components
    else:
        raise ValueError("forks.toml: component must be a list of tables")

    comp_ids: set[str] = set()
    cat_ids: set[str] = set()
    slugs: set[str] = set()
    npm_pkgs: set[str] = set()
    for comp in components:
        if not isinstance(comp, dict):
            raise ValueError("forks.toml: component entries must be tables")
        raw_cid = comp.get("id")
        if raw_cid is None:
            cid = ""
        else:
            cid = _validate_catalog_str(raw_cid, "id", "<unknown>", max_len=_MAX_ID_LEN).strip().lower()
            if cid:
                comp_ids.add(cid)
        comp_label = cid or "<unknown>"

        raw_cat_ids = comp.get("catalog_ids")
        if raw_cat_ids is not None:
            if not isinstance(raw_cat_ids, list):
                raise ValueError(f"catalog_ids must be a list for component {comp_label}")
            for item in raw_cat_ids:
                s = _validate_catalog_str(item, "catalog_ids entry", comp_label, max_len=_MAX_ID_LEN).strip().lower()
                if s:
                    cat_ids.add(s)

        if "npm_packages" in comp:
            raw_npm = comp["npm_packages"]
            if not isinstance(raw_npm, list):
                raise ValueError(
                    f"npm_packages must be a list for component {comp_label}"
                )
            for item in raw_npm:
                if not isinstance(item, str):
                    raise ValueError(
                        f"invalid npm_packages entry for component {comp_label}: {item!r}"
                    )
                if _has_disallowed_chars(item) or len(item) > _MAX_SPEC_LEN:
                    raise ValueError(
                        f"invalid npm_packages entry for component {comp_label}"
                    )
                pkg = _npm_pkg_name(item)
                if not pkg:
                    raise ValueError(
                        f"invalid npm_packages entry for component {comp_label}: {_sanitize_text(item)[:120]!r}"
                    )
                npm_pkgs.add(pkg)

        for key in ("fork", "upstream"):
            if key not in comp or comp[key] is None:
                continue
            val = _validate_catalog_str(comp[key], key, comp_label, max_len=_MAX_SOURCE_LEN)
            slug = normalize_github_slug(val)
            if slug:
                slugs.add(slug)

    return ForkCatalog(
        component_ids=frozenset(comp_ids),
        catalog_ids=frozenset(cat_ids),
        github_slugs=frozenset(slugs),
        npm_packages=frozenset(npm_pkgs),
    )


def _unparseable_npm_reason(raw: str) -> str:
    summary = " ".join(_sanitize_text(raw).split())[:120]
    return f"unparseable npm spec ({summary})" if summary else "unparseable npm spec"


def is_protected_app(name: str, catalog: ForkCatalog) -> tuple[bool, str]:
    if not isinstance(name, str) or len(name) > _MAX_SPEC_LEN or _has_disallowed_chars(name):
        return True, "invalid app/package spec"
    raw = name.strip().lower()
    if not raw:
        return True, "empty app/package spec"
    key = _npm_pkg_name(raw)
    if not key:
        return True, _unparseable_npm_reason(raw)
    candidates = (raw,) if key == raw else (raw, key)
    for candidate in candidates:
        if candidate in catalog.protected_apps:
            return True, f"protected fork/app ({candidate})"
        if (
            candidate in catalog.component_ids
            or candidate in catalog.catalog_ids
            or candidate in catalog.npm_packages
        ):
            return True, f"listed in config/forks.toml ({candidate})"
    return False, ""


def is_fork_git_source(source: str, catalog: ForkCatalog) -> tuple[bool, str]:
    if not isinstance(source, str) or len(source) > _MAX_SOURCE_LEN or _has_disallowed_chars(source):
        return True, "invalid git source"
    raw = source.strip()
    if not raw:
        return False, ""
    if is_local_source(raw):
        return True, "local path"
    slug = normalize_github_slug(raw)
    if slug:
        owner = slug.split("/", 1)[0]
        if owner in catalog.owned_orgs:
            return True, f"owned fork namespace ({owner}/*)"
        if slug in catalog.github_slugs:
            return True, f"matches config/forks.toml ({slug})"
    return False, ""


_NPM_PKG_NAME_RE = re.compile(r"^(?:@[a-z0-9][a-z0-9._~-]*/)?[a-z0-9][a-z0-9._~-]*\Z")
_NPM_VERSION_SPEC_RE = re.compile(r"^[a-z0-9*^~<>=|+. _-]+\Z")


def _npm_pkg_name(raw_pkg: str) -> str:
    """Return lowercase registry package name from an npm spec, or "" if unparseable.

    Accepts plain or `npm:`-prefixed registry package names with an optional simple
    `@<version-or-dist-tag>` specifier (preserving `@scope/name`). Rejects non-registry
    sources that npm accepts (tarball URLs/files, `npm:` aliases, `github:`/`git+` refs,
    GitHub `owner/repo` shorthand, `file:`/local paths) and malformed specs so callers
    can fail closed.
    """
    if not isinstance(raw_pkg, str) or len(raw_pkg) > _MAX_SPEC_LEN or _has_disallowed_chars(raw_pkg):
        return ""
    pkg = raw_pkg.strip().lower()
    if pkg.startswith("npm:"):
        pkg = pkg[4:]
        if not pkg or pkg[0].isspace():
            return ""
    if not pkg:
        return ""

    if pkg.startswith("@"):
        scope, sep, rest = pkg.partition("/")
        if not sep or not rest:
            return ""
        name_part, at, version_spec = rest.partition("@")
        candidate = f"{scope}/{name_part}"
    else:
        candidate, at, version_spec = pkg.partition("@")

    if not _NPM_PKG_NAME_RE.fullmatch(candidate):
        return ""
    if ".." in candidate or ".tgz" in candidate or ".tar" in candidate:
        return ""

    if at:
        spec = version_spec.strip()
        if (
            not spec
            or ".." in spec
            or ".tgz" in spec
            or ".tar" in spec
            or not _NPM_VERSION_SPEC_RE.fullmatch(spec)
            or not any(c.isalnum() or c == "*" for c in spec)
        ):
            return ""

    return candidate


def is_pi_goal_source(source: str) -> bool:
    """True when a Pi package/extension source refers to `pi-goal` (npm, git, or local path)."""
    if not isinstance(source, str) or len(source) > _MAX_SOURCE_LEN or _has_disallowed_chars(source):
        return False
    raw = source.strip()
    if not raw:
        return False
    low = raw.lower()
    if low.startswith("npm:"):
        return _npm_pkg_name(raw) == "pi-goal"
    slug = normalize_github_slug(raw)
    if slug and slug.endswith("/pi-goal"):
        return True
    norm = raw.rstrip("/").lower()
    return norm.endswith("/pi-goal") or norm == "pi-goal"


def is_fork_pi_extension(source: str, catalog: ForkCatalog) -> tuple[bool, str]:
    if not isinstance(source, str) or len(source) > _MAX_SOURCE_LEN or _has_disallowed_chars(source):
        return True, "invalid source"
    raw = source.strip()
    if not raw:
        return True, "empty source"
    if is_local_source(raw):
        return True, "local extension path"
    if raw.lower().startswith("npm:"):
        pkg = _npm_pkg_name(raw)
        if not pkg:
            return True, _unparseable_npm_reason(raw)
        if pkg.startswith(("@djbclark/", "@frdminc/")):
            return True, f"owned npm scope ({pkg})"
        if pkg in catalog.protected_apps:
            return True, f"protected fork/app ({pkg})"
        if pkg in catalog.component_ids or pkg in catalog.catalog_ids or pkg in catalog.npm_packages:
            return True, f"listed in config/forks.toml ({pkg})"
        return False, ""
    return is_fork_git_source(raw, catalog)


def load_paseo_protected_ids() -> frozenset[str]:
    """Read the bundled fleet policy even when the legacy catalog is overridden."""
    from ade_paseo_plugins import load_manifest

    manifest = Path(__file__).resolve().parent.parent / "config" / "paseo-plugins.toml"
    raw = _read_regular_bytes(manifest, label="paseo-plugins.toml", max_bytes=_MAX_POLICY_BYTES)
    _parse_toml_bounded(raw, "paseo-plugins.toml")
    try:
        plugins = load_manifest(raw)
    except (tomllib.TOMLDecodeError, UnicodeDecodeError, RecursionError) as exc:
        raise ValueError(f"paseo-plugins.toml: invalid manifest: {exc}") from exc
    if not isinstance(plugins, list):
        raise ValueError("paseo-plugins.toml: manifest must return a list")
    protected: set[str] = set()
    for entry in plugins:
        if not isinstance(entry, dict):
            raise ValueError("paseo-plugins.toml: plugin entries must be tables")
        pid = entry.get("id")
        kind = entry.get("kind")
        fork = entry.get("fork")
        if not isinstance(pid, str) or not pid or _has_disallowed_chars(pid) or len(pid) > _MAX_SPEC_LEN:
            raise ValueError("paseo-plugins.toml: invalid plugin id")
        if not isinstance(kind, str) or type(fork) is not bool:
            raise ValueError(f"paseo-plugins.toml: invalid kind or fork flag for {pid}")
        if kind in ("ade", "owned") or fork:
            protected.add(pid)
    return frozenset(protected)


def _check_paseo_identity(identity: Any, catalog: ForkCatalog) -> tuple[bool, str]:
    if identity is None:
        return False, ""
    if not isinstance(identity, dict):
        return True, "invalid Paseo plugin identity"
    raw_kind = identity.get("kind")
    if raw_kind is not None:
        if not isinstance(raw_kind, str) or len(raw_kind) > _MAX_ID_LEN or _has_disallowed_chars(raw_kind):
            return True, "invalid Paseo plugin identity kind"
        if raw_kind.strip().lower() == "directory":
            return True, "directory plugin"
    for field_name in ("remote", "url", "repo", "gitUrl", "path"):
        val = identity.get(field_name)
        if val is None:
            continue
        if not isinstance(val, str):
            return True, f"invalid Paseo plugin {field_name}"
        if val.strip() or _has_disallowed_chars(val):
            is_fork, reason = is_fork_git_source(val, catalog)
            if is_fork:
                return True, reason
    reg = identity.get("registry")
    if reg is not None:
        if not isinstance(reg, dict):
            return True, "invalid Paseo plugin registry"
        raw_reg_id = reg.get("id")
        if raw_reg_id is not None:
            if not isinstance(raw_reg_id, str) or len(raw_reg_id) > _MAX_SPEC_LEN or _has_disallowed_chars(raw_reg_id):
                return True, "invalid Paseo plugin registry id"
            reg_id = raw_reg_id.strip().lower()
            if reg_id:
                if ".." in reg_id:
                    return True, "invalid Paseo plugin registry id"
                owner = reg_id.split("/", 1)[0]
                if owner in catalog.owned_orgs:
                    return True, f"owned registry namespace ({reg_id})"
                if reg_id in catalog.github_slugs:
                    return True, f"matches config/forks.toml ({reg_id})"
    return False, ""


def is_fork_paseo_plugin(
    plugin: dict[str, Any], catalog: ForkCatalog, protected_ids: frozenset[str] | None = None,
) -> tuple[bool, str]:
    """Judge a Paseo plugin row (from `plugin ls --json` or `plugin update --all --check --json`)."""
    if not isinstance(plugin, dict):
        return True, "invalid Paseo plugin entry"
    raw_pid = plugin.get("id")
    if raw_pid is not None:
        if not isinstance(raw_pid, str) or len(raw_pid) > _MAX_SPEC_LEN or _has_disallowed_chars(raw_pid):
            return True, "invalid Paseo plugin id"
        pid = raw_pid.strip().lower()
    else:
        pid = ""
    if pid in (load_paseo_protected_ids() if protected_ids is None else protected_ids):
        return True, f"protected by the Paseo fleet manifest ({pid})"
    if pid in catalog.component_ids or pid in catalog.catalog_ids or f"paseo-plugin-{pid}" in catalog.catalog_ids:
        return True, f"listed in config/forks.toml ({pid})"

    raw_outcome = plugin.get("outcome")
    if raw_outcome is not None:
        if not isinstance(raw_outcome, str) or len(raw_outcome) > _MAX_ID_LEN or _has_disallowed_chars(raw_outcome):
            return True, "invalid Paseo plugin outcome"
        if raw_outcome.strip().lower() == "local":
            return True, "local directory plugin"

    for container_name in ("current", "installation"):
        container = plugin.get(container_name)
        if container is None:
            continue
        if not isinstance(container, dict):
            return True, f"invalid Paseo plugin {container_name}"
        is_fork, reason = _check_paseo_identity(container.get("identity"), catalog)
        if is_fork:
            return True, reason

    for field_name in ("remote", "url", "repo", "gitUrl", "source"):
        val = plugin.get(field_name)
        if val is None:
            continue
        if not isinstance(val, str):
            return True, f"invalid Paseo plugin {field_name}"
        if val.strip() or _has_disallowed_chars(val):
            is_fork, reason = is_fork_git_source(val, catalog)
            if is_fork:
                return True, reason

    return False, ""


def is_fork_claude_marketplace(name: str, meta: dict[str, Any], catalog: ForkCatalog) -> tuple[bool, str]:
    if not isinstance(name, str) or len(name) > _MAX_SPEC_LEN or _has_disallowed_chars(name):
        return True, "invalid Claude marketplace name"
    mname = name.strip().lower()
    if not mname:
        return True, "empty Claude marketplace name"
    if mname in LOCAL_CLAUDE_MARKETPLACES:
        return True, f"local/owned Claude marketplace ({mname})"
    if not isinstance(meta, dict):
        return True, "invalid Claude marketplace metadata"
    if "source" in meta and meta["source"] is not None:
        src = meta["source"]
        if not isinstance(src, dict):
            return True, f"invalid Claude marketplace source ({mname})"
        raw_kind = src.get("source")
        if raw_kind is not None:
            if not isinstance(raw_kind, str) or len(raw_kind) > _MAX_ID_LEN or _has_disallowed_chars(raw_kind):
                return True, f"invalid Claude marketplace source kind ({mname})"
            if raw_kind.strip().lower() in ("directory", "local", "path", "file"):
                return True, f"local directory marketplace ({mname})"
        for field_name in ("repo", "url", "path"):
            val = src.get(field_name)
            if val is None:
                continue
            if not isinstance(val, str):
                return True, f"invalid Claude marketplace {field_name} ({mname})"
            if val.strip() or _has_disallowed_chars(val):
                is_fork, reason = is_fork_git_source(val, catalog)
                if is_fork:
                    return True, reason
    return False, ""


def is_fork_claude_plugin(
    plugin_id: str,
    local_marketplaces: set[str] | frozenset[str],
    catalog: ForkCatalog,
) -> tuple[bool, str]:
    if not isinstance(plugin_id, str) or len(plugin_id) > _MAX_SPEC_LEN or _has_disallowed_chars(plugin_id):
        return True, "invalid plugin id"
    if not isinstance(local_marketplaces, (set, frozenset)):
        return True, "invalid local marketplaces"
    raw = plugin_id.strip()
    if not raw:
        return True, "empty plugin id"
    name_part, _, market = raw.partition("@")
    if "@" in market:
        return True, "invalid plugin id"
    m_lower = market.strip().lower()
    normalized_local = {m.strip().lower() for m in local_marketplaces if isinstance(m, str)}
    if m_lower and (m_lower in normalized_local or m_lower in LOCAL_CLAUDE_MARKETPLACES):
        return True, f"from local/fork marketplace ({m_lower})"
    p_lower = name_part.strip().lower()
    if p_lower in catalog.component_ids or p_lower in catalog.catalog_ids:
        return True, f"listed in config/forks.toml ({p_lower})"
    return False, ""
