"""ade_user_install: user-scoped tool bootstrap (no shell=True, no root).

Fetches known release binaries into ``~/.local/bin`` (or ``--prefix``), or
symlinks a repo ``bin/`` entry there. Used by ``ade-install apply`` via
``install_argv``. Does not run package managers that need root; those stay
behind ``needs_system`` + a later ``--system`` unit.

Also wraps the Hermes vendor install script so ``ade-install`` can fetch it
before running it.

Linux ``sudo-secretspec`` is the exception that is still user-scoped here: the
release has no single apt argv, so this helper resolves ``releases/latest``,
fetches the versioned tarball + ``.sha256``, extracts media, and reports (or
optionally runs) the ``libexec`` installer argv. Privilege-boundary install
remains opt-in via ``--declarations``.
"""
from __future__ import annotations

import errno
import hashlib
import hmac
import io
import json
import math
import os
import platform
import re
import secrets
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from pathlib import Path
from typing import Any, Callable

BIN = Path(__file__).resolve().parent
REPO_ROOT = BIN.parent

_LIB_DIR = str(Path(__file__).resolve().parents[1] / "lib")
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)

from ade_diag_redact import (  # noqa: E402
    DEFAULT_MAX_LEN as MAX_DIAGNOSTIC_LEN,
    sanitize_diagnostic as _shared_sanitize_diagnostic,
)

MAX_HOME_LEN = 4096
MAX_PATH_LEN = 4096
MAX_NAME_LEN = 255
MAX_JSON_BYTES = 1024 * 1024
MAX_JSON_DEPTH = 64
MAX_JSON_INT_DIGITS = 1000
MAX_SCRIPT_BYTES = 2 * 1024 * 1024
MAX_SHA256_BYTES = 1024 * 1024
MAX_DOWNLOAD_BYTES = 256 * 1024 * 1024
MAX_ARCHIVE_MEMBERS = 10000
MAX_ARCHIVE_MEMBER_BYTES = 256 * 1024 * 1024
MAX_ARCHIVE_TOTAL_BYTES = 512 * 1024 * 1024
MAX_SUBPROCESS_OUTPUT_BYTES = 1024 * 1024
INSTALL_SUBPROCESS_TIMEOUT_SECONDS = 300.0
HERMES_INSTALL_TIMEOUT_SECONDS = 300.0
_REAP_WAIT_SECONDS = 2.0

USER_AGENT = "djbclark-ade-user-install/1"
HERMES_INSTALL_SCRIPT = "https://hermes-agent.nousresearch.com/install.sh"
_SAFE_SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
_SAFE_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$")

# Vendor HTTPS fetch + run/extract has the same trust model as the official
# curl|bash installers this replaces (TLS to the publisher CDN; no forever pin —
# standing order 8). Non-dry-run Hermes installs refuse unless the
# operator sets ADE_USER_INSTALL_TRUST_VENDOR=1 so apply --yes cannot silently
# execute an unverified script/tarball.
VENDOR_TRUST_ENV = "ADE_USER_INSTALL_TRUST_VENDOR"

SECRETSPEC_OWNER = "frdminc"
SECRETSPEC_REPO = "sudo-secretspec"
SECRETSPEC_LINUX_TRIPLE = "x86_64-unknown-linux-gnu"

UrlOpen = Callable[[str], bytes]
TagResolver = Callable[[str, str], str]
CmdRunner = Callable[[list[str], Path], "subprocess.CompletedProcess[str]"]


_BIDI_CODEPOINTS = frozenset(
    {
        0x061C,
        0x200E,
        0x200F,
        0x202A,
        0x202B,
        0x202C,
        0x202D,
        0x202E,
        0x2066,
        0x2067,
        0x2068,
        0x2069,
    }
)
_ZERO_WIDTH_CODEPOINTS = frozenset({0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF})


def _has_unsafe_chars(text: str) -> bool:
    for ch in text:
        code = ord(ch)
        if code <= 0x1F or 0x7F <= code <= 0x9F or 0xD800 <= code <= 0xDFFF:
            return True
        if code in _BIDI_CODEPOINTS or code in _ZERO_WIDTH_CODEPOINTS:
            return True
    return False


def _has_path_unsafe_chars(text: str) -> bool:
    for ch in text:
        code = ord(ch)
        if code <= 0x1F or 0x7F <= code <= 0x9F or 0xD800 <= code <= 0xDFFF:
            return True
        if code in _BIDI_CODEPOINTS:
            return True
    return False


def _default_home_for_help() -> Path:
    env_home = os.environ.get("HOME", "")
    if env_home and env_home.startswith("/") and not _has_path_unsafe_chars(env_home):
        return Path(env_home)
    return Path("~")


DEFAULT_PREFIX = _default_home_for_help() / ".local" / "bin"


def sanitize_diagnostic(text: object, max_len: int | None = MAX_DIAGNOSTIC_LEN) -> str:
    """Delegate diagnostic redaction and sanitization to shared `lib/ade_diag_redact.py`."""
    return _shared_sanitize_diagnostic(text, max_len=max_len, single_line=True)


class UserInstallError(ValueError):
    """Refused or failed user-scoped install."""


def _validate_path_str(
    raw: str,
    *,
    label: str,
    max_len: int = MAX_PATH_LEN,
    require_abs: bool = False,
) -> str:
    if not isinstance(raw, str) or not raw:
        raise UserInstallError(f"invalid {label}")
    if len(raw) > max_len or _has_path_unsafe_chars(raw):
        raise UserInstallError(f"invalid {label}")
    try:
        raw_bytes = raw.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise UserInstallError(f"invalid {label}") from exc
    if len(raw_bytes) > max_len:
        raise UserInstallError(f"invalid {label}")
    if raw.startswith("-"):
        raise UserInstallError(f"invalid {label}")
    path = Path(raw)
    if ".." in path.parts:
        raise UserInstallError(f"invalid {label}")
    if require_abs and not path.is_absolute():
        raise UserInstallError(f"invalid {label}")
    return raw


def _safe_home() -> Path:
    env_home = os.environ.get("HOME")
    if env_home is None or not env_home.strip():
        raise UserInstallError("HOME is not set or blank")
    if env_home.startswith("~"):
        raise UserInstallError("invalid HOME: must not start with '~'")
    validated = _validate_path_str(env_home, label="HOME", max_len=MAX_HOME_LEN, require_abs=True)
    return Path(validated)


def _expand_and_validate_path(
    raw: Path | str,
    *,
    label: str,
    max_len: int = MAX_PATH_LEN,
    require_abs: bool = False,
) -> Path:
    text = _validate_path_str(os.fspath(raw), label=label, max_len=max_len)
    if text == "~":
        expanded = str(_safe_home())
    elif text.startswith(("~/", "~\\")):
        home = _safe_home()
        tail = text[2:].replace("\\", "/")
        expanded = str(home / tail)
    elif text.startswith("~"):
        expanded = os.path.expanduser(text)
        if expanded.startswith("~"):
            raise UserInstallError(f"invalid {label}: unexpanded '~'")
    else:
        expanded = text
    validated = _validate_path_str(
        expanded,
        label=label,
        max_len=max_len,
        require_abs=require_abs,
    )
    return Path(validated)


def _validate_entry_name(name: str, *, label: str) -> str:
    if (
        not isinstance(name, str)
        or not name
        or len(name) > MAX_NAME_LEN
        or _has_path_unsafe_chars(name)
        or "/" in name
        or "\\" in name
        or name in (".", "..")
        or name.startswith("-")
    ):
        raise UserInstallError(f"refusing {label} {sanitize_diagnostic(name, max_len=64)!r}")
    return name


def _validate_version(version: str, *, label: str) -> str:
    if (
        not isinstance(version, str)
        or not version
        or _has_unsafe_chars(version)
        or "/" in version
        or "\\" in version
        or ".." in version
        or version.startswith(".")
        or not _SAFE_VERSION_RE.match(version)
    ):
        raise UserInstallError(f"refusing {label} {sanitize_diagnostic(version, max_len=64)!r}")
    return version


def _validate_slug(slug: str, *, label: str) -> str:
    if (
        not isinstance(slug, str)
        or not slug
        or _has_unsafe_chars(slug)
        or slug in (".", "..")
        or ".." in slug
        or not _SAFE_SLUG_RE.match(slug)
    ):
        raise UserInstallError(f"refusing {label} {sanitize_diagnostic(slug, max_len=64)!r}")
    return slug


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
    raise ValueError(f"non-standard JSON constant {sanitize_diagnostic(raw, max_len=32)!r} is not allowed")


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if _has_unsafe_chars(key):
            raise ValueError("JSON object key contains forbidden characters")
        if key in out:
            raise ValueError("duplicate key in JSON object")
        out[key] = value
    return out


def _check_json_depth(text: str, max_depth: int = MAX_JSON_DEPTH) -> None:
    depth = 0
    in_str = False
    escaped = False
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
            in_str = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                raise ValueError("JSON nesting depth exceeded")
        elif ch in "}]":
            if depth > 0:
                depth -= 1


def _load_json_strict(text: str, max_bytes: int = MAX_JSON_BYTES) -> Any:
    if not isinstance(text, str):
        raise ValueError("JSON input must be text")
    if len(text) > max_bytes or len(text.encode("utf-8", errors="strict")) > max_bytes:
        raise ValueError(f"JSON input exceeds {max_bytes} bytes")
    _check_json_depth(text)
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


def _read_regular_bytes(
    path: Path | str,
    *,
    max_bytes: int = MAX_JSON_BYTES,
    label: str = "file",
) -> bytes:
    raw = _validate_path_str(os.fspath(path), label=label)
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
            raise UserInstallError(f"{label} must not be a symlink") from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise UserInstallError(f"{label} must be a regular file")
        if st.st_size > max_bytes:
            raise UserInstallError(f"{label} exceeds {max_bytes} bytes")
        chunks: list[bytes] = []
        total = 0
        while total <= max_bytes:
            chunk = os.read(fd, min(65536, max_bytes + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > max_bytes:
            raise UserInstallError(f"{label} exceeds {max_bytes} bytes")
    finally:
        os.close(fd)
    return b"".join(chunks)


def _verify_regular_file(
    path: Path | str,
    *,
    max_bytes: int | None = None,
    label: str = "file",
) -> Path:
    raw = _validate_path_str(os.fspath(path), label=label)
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
            raise UserInstallError(f"{label} must not be a symlink") from exc
        raise UserInstallError(f"{label} not readable: {sanitize_diagnostic(exc)}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise UserInstallError(f"{label} must be a regular file")
        if max_bytes is not None and st.st_size > max_bytes:
            raise UserInstallError(f"{label} exceeds {max_bytes} bytes")
    finally:
        os.close(fd)
    return Path(raw)


def _fsync_dir_fd(dir_fd: int) -> None:
    try:
        os.fsync(dir_fd)
    except OSError as exc:
        unsupported = {errno.EINVAL, errno.EROFS}
        for attr in ("ENOTSUP", "EOPNOTSUPP"):
            val = getattr(errno, attr, None)
            if val is not None:
                unsupported.add(val)
        if exc.errno not in unsupported:
            raise


def _open_dir_fd(parent: Path) -> int:
    parent_resolved = _validate_path_str(os.fspath(parent.resolve()), label="directory")
    dir_flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    return os.open(parent_resolved, dir_flags)


def _atomic_write_bytes(dest: Path, data: bytes, *, mode: int = 0o600) -> None:
    _validate_path_str(os.fspath(dest), label="destination path")
    name = _validate_entry_name(dest.name, label="destination filename")
    dest.parent.mkdir(parents=True, exist_ok=True)
    dir_fd = _open_dir_fd(dest.parent)
    tmp_name = ""
    fd = -1
    replaced = False
    open_flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        for _ in range(16):
            candidate = f".{name}.tmp.{secrets.token_hex(12)}"
            try:
                fd = os.open(candidate, open_flags, 0o600, dir_fd=dir_fd)
                tmp_name = candidate
                break
            except FileExistsError:
                continue
        if fd == -1:
            raise UserInstallError("could not allocate temporary file for atomic write")
        view = memoryview(data)
        written = 0
        while written < len(view):
            n_bytes = os.write(fd, view[written:])
            if n_bytes <= 0:
                raise OSError(errno.EIO, "short write")
            written += n_bytes
        os.fchmod(fd, mode & 0o777)
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_name, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        replaced = True
        _fsync_dir_fd(dir_fd)
    except BaseException:
        if fd != -1:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_name and not replaced:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
        raise
    finally:
        os.close(dir_fd)


def _atomic_symlink(link_name: str, target: Path, parent_dir: Path) -> str:
    safe_name = _validate_entry_name(link_name, label="link name")
    target_str = _validate_path_str(os.fspath(target), label="link target")
    target_resolved = target.resolve()
    parent_dir.mkdir(parents=True, exist_ok=True)
    dir_fd = _open_dir_fd(parent_dir)
    tmp_name = ""
    replaced = False
    try:
        try:
            st = os.lstat(safe_name, dir_fd=dir_fd)
        except FileNotFoundError:
            st = None
        if st is not None:
            if stat.S_ISLNK(st.st_mode):
                existing = os.readlink(safe_name, dir_fd=dir_fd)
                existing_path = Path(existing)
                if not existing_path.is_absolute():
                    existing_path = parent_dir.resolve() / existing_path
                try:
                    if existing_path.resolve() == target_resolved:
                        return "unchanged"
                except OSError:
                    pass
            elif stat.S_ISDIR(st.st_mode):
                raise UserInstallError(
                    f"refusing to replace directory with symlink: {sanitize_diagnostic(parent_dir / safe_name)}"
                )
        for _ in range(16):
            candidate = f".{safe_name}.lnk.{secrets.token_hex(12)}"
            try:
                os.symlink(target_str, candidate, dir_fd=dir_fd)
                tmp_name = candidate
                break
            except FileExistsError:
                continue
        if not tmp_name:
            raise UserInstallError("could not allocate temporary symlink")
        os.replace(tmp_name, safe_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        replaced = True
        _fsync_dir_fd(dir_fd)
        return "linked"
    except BaseException:
        if tmp_name and not replaced:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
        raise
    finally:
        os.close(dir_fd)


def _resolve_executable(name: str) -> str | None:
    found = shutil.which(name)
    if not found:
        return None
    try:
        validated = _validate_path_str(found, label=name, require_abs=True)
        st = os.stat(validated)
    except (OSError, UserInstallError):
        return None
    if not stat.S_ISREG(st.st_mode) or not os.access(validated, os.X_OK):
        return None
    return validated


def _reap_process(proc: subprocess.Popen[bytes], *, start_new_session: bool) -> None:
    try:
        if not start_new_session and proc.poll() is None:
            # Foreground (terminal-attached) child: we share its process group, so never
            # killpg. Ask politely first (``sudo`` relays SIGTERM to its command), then SIGKILL.
            proc.terminate()
            try:
                proc.wait(timeout=_REAP_WAIT_SECONDS)
            except subprocess.TimeoutExpired:
                pass
        if (
            start_new_session
            and hasattr(os, "killpg")
            and type(proc.pid) is int
            and proc.pid > 1
            and proc.pid != os.getpgrp()
        ):
            os.killpg(proc.pid, signal.SIGKILL)
        elif proc.poll() is None:
            proc.kill()
    except (OSError, ProcessLookupError):
        pass
    try:
        proc.wait(timeout=_REAP_WAIT_SECONDS)
    except subprocess.TimeoutExpired:
        pass


def _has_interactive_terminal() -> bool:
    try:
        return sys.stdin.isatty()
    except (AttributeError, ValueError, OSError):
        return False


def _run_subprocess_bounded(
    cmd: list[str],
    *,
    cwd: Path | str | None = None,
    env: dict[str, str] | None = None,
    timeout: float = INSTALL_SUBPROCESS_TIMEOUT_SECONDS,
    max_output_bytes: int = MAX_SUBPROCESS_OUTPUT_BYTES,
    interactive: bool = False,
) -> tuple[subprocess.CompletedProcess[str], bool]:
    """Run ``cmd`` with bounded time and captured-output size.

    By default the child is detached (new session, no controlling terminal, stdin
    ``/dev/null``) so it cannot block on a prompt. With ``interactive=True`` the child
    stays in our session and inherits stdin so terminal authentication (e.g. a ``sudo``
    password prompt on ``/dev/tty``) still works; stdout/stderr remain captured, and the
    timeout and output caps still apply.
    """
    if not math.isfinite(timeout) or timeout <= 0:
        raise UserInstallError("subprocess timeout must be positive and finite")
    if max_output_bytes <= 0:
        raise UserInstallError("subprocess output limit must be positive")
    start_new_session = not interactive
    proc = subprocess.Popen(
        cmd,
        cwd=str(cwd) if cwd is not None else None,
        env=env,
        stdin=None if interactive else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=start_new_session,
        close_fds=True,
    )
    deadline = time.monotonic() + timeout
    buffers: dict[str, list[bytes]] = {"stdout": [], "stderr": []}
    totals = {"stdout": 0, "stderr": 0}
    truncated = False
    selector: selectors.BaseSelector | None = None
    try:
        selector = selectors.DefaultSelector()
        if proc.stdout is not None:
            os.set_blocking(proc.stdout.fileno(), False)
            selector.register(proc.stdout, selectors.EVENT_READ, data="stdout")
        if proc.stderr is not None:
            os.set_blocking(proc.stderr.fileno(), False)
            selector.register(proc.stderr, selectors.EVENT_READ, data="stderr")
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired(cmd, timeout)
            events = selector.select(timeout=min(remaining, 0.25))
            for key, _mask in events:
                stream = key.fileobj
                name = str(key.data)
                fd = stream.fileno()
                try:
                    chunk = os.read(fd, 65536)
                except BlockingIOError:
                    continue
                if not chunk:
                    selector.unregister(stream)
                    continue
                remaining_budget = max_output_bytes + 1 - totals[name]
                if remaining_budget > 0:
                    if len(chunk) > remaining_budget:
                        buffers[name].append(chunk[:remaining_budget])
                        totals[name] += remaining_budget
                        truncated = True
                    else:
                        buffers[name].append(chunk)
                        totals[name] += len(chunk)
                        if totals[name] > max_output_bytes:
                            truncated = True
                else:
                    truncated = True
        remaining = deadline - time.monotonic()
        if remaining <= 0 and proc.poll() is None:
            raise subprocess.TimeoutExpired(cmd, timeout)
        returncode = proc.wait(timeout=max(0.0, remaining))
    except BaseException:
        _reap_process(proc, start_new_session=start_new_session)
        raise
    finally:
        if selector is not None:
            selector.close()
        if proc.stdout is not None:
            proc.stdout.close()
        if proc.stderr is not None:
            proc.stderr.close()
    stdout_text = b"".join(buffers["stdout"]).decode("utf-8", errors="replace")
    stderr_text = b"".join(buffers["stderr"]).decode("utf-8", errors="replace")
    return subprocess.CompletedProcess(cmd, returncode, stdout=stdout_text, stderr=stderr_text), truncated


def _validate_https_url(url: str) -> str:
    if not isinstance(url, str) or not url or _has_unsafe_chars(url):
        raise UserInstallError("invalid download URL")
    if any(ch.isspace() for ch in url):
        raise UserInstallError("invalid download URL")
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise UserInstallError(f"refusing non-https URL {sanitize_diagnostic(url)}")
    return url


class _HttpsOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        _validate_https_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def host_triplet() -> tuple[str, str]:
    """Return (os_key, arch_key) for asset selection."""
    system = platform.system().lower()
    machine = platform.machine().lower()
    if system == "darwin":
        os_key = "darwin"
    elif system == "linux":
        os_key = "linux"
    else:
        raise UserInstallError(
            f"unsupported OS for user install: {sanitize_diagnostic(system, max_len=64)!r}"
        )
    if machine in ("x86_64", "amd64"):
        arch = "x86_64"
    elif machine in ("aarch64", "arm64"):
        arch = "aarch64"
    else:
        raise UserInstallError(
            f"unsupported arch for user install: {sanitize_diagnostic(machine, max_len=64)!r}"
        )
    return os_key, arch


def _read_stream_bounded(stream: Any, *, max_bytes: int, label: str) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while total <= max_bytes:
        chunk = stream.read(min(65536, max_bytes + 1 - total))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    if total > max_bytes:
        raise UserInstallError(f"{label} exceeds {max_bytes} bytes")
    return b"".join(chunks)


def _urlopen(
    url: str,
    *,
    timeout: float = 60.0,
    accept: str = "application/octet-stream",
    max_bytes: int = MAX_DOWNLOAD_BYTES,
) -> bytes:
    safe_url = _validate_https_url(url)
    if not math.isfinite(timeout) or timeout <= 0:
        raise UserInstallError("download timeout must be positive and finite")
    if max_bytes <= 0:
        raise UserInstallError("download byte limit must be positive")
    req = urllib.request.Request(
        safe_url,
        headers={"User-Agent": USER_AGENT, "Accept": accept},
        method="GET",
    )
    opener = urllib.request.build_opener(_HttpsOnlyRedirectHandler)
    try:
        with opener.open(req, timeout=timeout) as resp:
            return _read_stream_bounded(
                resp,
                max_bytes=max_bytes,
                label=f"response from {sanitize_diagnostic(safe_url)}",
            )
    except urllib.error.HTTPError as e:
        try:
            e.close()
        except OSError:
            pass
        raise UserInstallError(f"HTTP {e.code} fetching {sanitize_diagnostic(safe_url)}") from e
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise UserInstallError(
            f"network error fetching {sanitize_diagnostic(safe_url)}: {sanitize_diagnostic(e)}"
        ) from e


def _github_latest_tag(owner: str, repo: str) -> str:
    safe_owner = _validate_slug(owner, label="GitHub owner")
    safe_repo = _validate_slug(repo, label="GitHub repo")
    url = f"https://api.github.com/repos/{safe_owner}/{safe_repo}/releases/latest"
    raw = _urlopen(
        url,
        timeout=30.0,
        accept="application/vnd.github+json",
        max_bytes=MAX_JSON_BYTES,
    )
    try:
        text = raw.decode("utf-8", errors="strict")
        data = _load_json_strict(text, max_bytes=MAX_JSON_BYTES)
    except (UnicodeDecodeError, ValueError, RecursionError) as e:
        raise UserInstallError(
            f"could not resolve latest release for {safe_owner}/{safe_repo}: {sanitize_diagnostic(e)}"
        ) from e
    if not isinstance(data, dict):
        raise UserInstallError(f"{safe_owner}/{safe_repo}: latest release payload must be an object")
    tag = data.get("tag_name")
    if not isinstance(tag, str) or not tag:
        raise UserInstallError(f"{safe_owner}/{safe_repo}: latest release missing tag_name")
    ver = tag[1:] if tag.startswith("v") else tag
    return _validate_version(ver, label=f"{safe_owner}/{safe_repo} release tag")


def uv_download_url(os_key: str, arch: str) -> str:
    if os_key == "linux":
        asset = f"uv-{arch}-unknown-linux-gnu.tar.gz"
    elif os_key == "darwin":
        # Apple ships arm64 as aarch64 in uv assets; x86_64 stays x86_64.
        asset = f"uv-{arch}-apple-darwin.tar.gz"
    else:
        raise UserInstallError(f"uv: no asset for os={sanitize_diagnostic(os_key, max_len=32)}")
    return f"https://github.com/astral-sh/uv/releases/latest/download/{asset}"


def just_download_url(os_key: str, arch: str, version: str) -> str:
    ver = _validate_version(version, label="just version")
    if os_key == "linux":
        asset = f"just-{ver}-{arch}-unknown-linux-musl.tar.gz"
    elif os_key == "darwin":
        asset = f"just-{ver}-{arch}-apple-darwin.tar.gz"
    else:
        raise UserInstallError(f"just: no asset for os={sanitize_diagnostic(os_key, max_len=32)}")
    return f"https://github.com/casey/just/releases/download/{ver}/{asset}"


def secretspec_linux_asset_names(version: str) -> tuple[str, str]:
    """Return (tarball, sha256 sidecar) names for a resolved Linux release version.

    Version is the tag without a leading ``v`` (e.g. ``0.21.1-sudo.5``). Asset
    names are versioned; callers must resolve latest first — never pin a URL.
    """
    ver = _validate_version(version, label="sudo-secretspec version")
    base = f"sudo-secretspec-{ver}-{SECRETSPEC_LINUX_TRIPLE}.tar.gz"
    return base, f"{base}.sha256"


def secretspec_linux_download_urls(version: str) -> dict[str, str]:
    """Build GitHub release download URLs for the resolved version (not pinned)."""
    ver = version[1:] if version.startswith("v") else version
    tarball, sha_name = secretspec_linux_asset_names(ver)
    tag = f"v{ver}"
    base = (
        f"https://github.com/{SECRETSPEC_OWNER}/{SECRETSPEC_REPO}/releases/download/"
        f"{tag}"
    )
    return {
        "version": ver,
        "tag": tag,
        "tarball_name": tarball,
        "sha256_name": sha_name,
        "tarball_url": f"{base}/{tarball}",
        "sha256_url": f"{base}/{sha_name}",
        # releases/latest is the discovery surface in packaging/README; assets
        # themselves are versioned under the tag download path above.
        "latest_page": (
            f"https://github.com/{SECRETSPEC_OWNER}/{SECRETSPEC_REPO}/releases/latest"
        ),
    }


def _parse_sha256_sidecar(text: str, *, expected_name: str) -> str:
    """Parse a ``sha256sum``-style sidecar; return the hex digest for expected_name."""
    if not isinstance(text, str) or len(text) > MAX_SHA256_BYTES or "\x00" in text:
        raise UserInstallError("invalid sha256 sidecar content")
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        digest, name = parts[0], parts[-1]
        name = name.lstrip("*")
        if name == expected_name or Path(name).name == expected_name:
            if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest.lower()):
                raise UserInstallError(
                    f"invalid sha256 digest in sidecar: {sanitize_diagnostic(digest, max_len=80)!r}"
                )
            return digest.lower()
    raise UserInstallError(
        f"sha256 sidecar missing entry for {sanitize_diagnostic(expected_name, max_len=128)!r}"
    )


def _ensure_no_symlink_components(base_resolved: Path, target: Path) -> None:
    rel = target.relative_to(base_resolved)
    cur = base_resolved
    for part in rel.parts:
        cur = cur / part
        if cur.is_symlink():
            raise UserInstallError(f"refusing symlink path component in archive dest: {sanitize_diagnostic(part)}")


def _extract_tar_gz_root(blob: bytes, dest_dir: Path) -> Path:
    """Extract a release tarball into dest_dir; return the single top-level dir."""
    if not isinstance(blob, (bytes, bytearray)) or len(blob) > MAX_DOWNLOAD_BYTES:
        raise UserInstallError("archive exceeds maximum allowed size")
    _validate_path_str(os.fspath(dest_dir), label="extract destination")
    if dest_dir.is_symlink():
        raise UserInstallError("refusing symlink extract destination")
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest_resolved = dest_dir.resolve()
    total_bytes = 0
    member_count = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as tar:
            for member in tar.getmembers():
                member_count += 1
                if member_count > MAX_ARCHIVE_MEMBERS:
                    raise UserInstallError("archive exceeds maximum member count")
                raw_name = member.name
                if _has_path_unsafe_chars(raw_name) or "\\" in raw_name:
                    raise UserInstallError(
                        f"refusing unsafe archive member {sanitize_diagnostic(raw_name, max_len=128)!r}"
                    )
                norm = raw_name[2:] if raw_name.startswith("./") else raw_name
                if not norm or norm == ".":
                    continue
                if raw_name.startswith("/") or norm.startswith("/"):
                    raise UserInstallError(
                        f"refusing unsafe archive member {sanitize_diagnostic(raw_name, max_len=128)!r}"
                    )
                parts = Path(norm).parts
                if any(part in ("", ".", "..") for part in parts):
                    raise UserInstallError(
                        f"refusing unsafe archive member {sanitize_diagnostic(raw_name, max_len=128)!r}"
                    )
                if member.issym() or member.islnk() or not (member.isfile() or member.isdir()):
                    raise UserInstallError(
                        f"refusing unsafe archive member {sanitize_diagnostic(raw_name, max_len=128)!r}"
                    )
                target = (dest_resolved / norm).resolve()
                if dest_resolved not in target.parents and target != dest_resolved:
                    raise UserInstallError(
                        f"archive member escapes dest: {sanitize_diagnostic(raw_name, max_len=128)!r}"
                    )
                _ensure_no_symlink_components(dest_resolved, target)
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                if member.size < 0 or member.size > MAX_ARCHIVE_MEMBER_BYTES:
                    raise UserInstallError(
                        f"archive member exceeds size limit: {sanitize_diagnostic(raw_name, max_len=128)!r}"
                    )
                src = tar.extractfile(member)
                if src is None:
                    raise UserInstallError(
                        f"archive member {sanitize_diagnostic(raw_name, max_len=128)!r} not readable"
                    )
                with src:
                    data = _read_stream_bounded(
                        src,
                        max_bytes=min(MAX_ARCHIVE_MEMBER_BYTES, MAX_ARCHIVE_TOTAL_BYTES - total_bytes),
                        label=f"archive member {sanitize_diagnostic(raw_name, max_len=128)}",
                    )
                total_bytes += len(data)
                if total_bytes > MAX_ARCHIVE_TOTAL_BYTES:
                    raise UserInstallError("archive exceeds maximum extracted size")
                target.parent.mkdir(parents=True, exist_ok=True)
                _ensure_no_symlink_components(dest_resolved, target.parent)
                mode = (member.mode & 0o755) if member.mode else 0o644
                _atomic_write_bytes(target, data, mode=mode)
    except (tarfile.TarError, EOFError, zlib.error, OSError) as exc:
        raise UserInstallError(f"failed to extract archive: {sanitize_diagnostic(exc)}") from exc
    tops = [p for p in dest_dir.iterdir() if p.name not in (".", "..")]
    if len(tops) != 1 or tops[0].is_symlink() or not tops[0].is_dir():
        top_names = [sanitize_diagnostic(p.name, max_len=64) for p in tops]
        raise UserInstallError(
            f"expected one top-level directory in sudo-secretspec media, got {top_names!r}"
        )
    return tops[0]


def install_sudo_secretspec(
    *,
    prefix: Path,
    dry_run: bool = False,
    declarations: Path | None = None,
    run_install: bool = False,
    urlopen: UrlOpen | None = None,
    resolve_tag: TagResolver | None = None,
    runner: CmdRunner | None = None,
) -> dict[str, Any]:
    """Linux multi-step sudo-secretspec media helper (no pinned release URL).

    Resolves the latest GitHub release tag, builds the versioned asset URLs,
    downloads tarball + ``.sha256``, verifies, extracts under
    ``{prefix.parent}/lib/sudo-secretspec/<version>/``, and reports the
    ``libexec`` installer argv. Running the privileged installer requires both
    ``declarations`` and ``run_install=True`` (opt-in; later unit by default).
    """
    prefix_path = _expand_and_validate_path(prefix, label="prefix").resolve()
    decl_validated = (
        _expand_and_validate_path(declarations, label="declarations")
        if declarations is not None
        else None
    )
    os_key, arch = host_triplet()
    if os_key != "linux" or arch != "x86_64":
        raise UserInstallError(
            f"sudo-secretspec Linux helper supports linux/x86_64 only "
            f"(got {os_key}/{arch}; use brew on macOS)"
        )
    resolve = resolve_tag or _github_latest_tag
    version = resolve(SECRETSPEC_OWNER, SECRETSPEC_REPO)
    meta = secretspec_linux_download_urls(version)
    lib_base = (prefix_path.parent / "lib" / "sudo-secretspec").resolve()
    stage_root = (lib_base / meta["version"]).resolve()
    if stage_root.parent != lib_base:
        raise UserInstallError("sudo-secretspec stage path escapes lib directory")
    media_dir = (
        stage_root
        / "extract"
        / f"sudo-secretspec-{meta['version']}-{SECRETSPEC_LINUX_TRIPLE}"
    )
    libexec = media_dir / "libexec" / "sudo-secretspec"
    install_argv: list[str] = [
        "sudo",
        str(libexec),
        "install",
        "--declarations",
        str(decl_validated) if decl_validated is not None else "/path/secretspec.toml",
    ]
    # Never put secret values on argv — only a declarations file path.
    attestation_argv = [
        "gh",
        "attestation",
        "verify",
        meta["tarball_name"],
        "--repo",
        f"{SECRETSPEC_OWNER}/{SECRETSPEC_REPO}",
    ]
    if dry_run:
        return {
            "id": "sudo-secretspec",
            "action": "would-fetch-extract",
            "version": meta["version"],
            "tag": meta["tag"],
            "latest_page": meta["latest_page"],
            "tarball_url": meta["tarball_url"],
            "sha256_url": meta["sha256_url"],
            "stage_root": str(stage_root),
            "media_dir": str(media_dir),
            "dest": str(media_dir),
            "attestation_argv": attestation_argv,
            "libexec_install_argv": install_argv,
            "run_install": False,
            "note": (
                "dry-run: resolve releases/latest → versioned asset → sha256 → extract; "
                "libexec install is opt-in via --declarations --run-install"
            ),
        }

    fetch = urlopen or _urlopen
    tarball_blob = fetch(meta["tarball_url"])
    sha_blob = fetch(meta["sha256_url"])
    if not isinstance(tarball_blob, bytes) or len(tarball_blob) > MAX_DOWNLOAD_BYTES:
        raise UserInstallError("sudo-secretspec tarball exceeds maximum allowed size")
    if not isinstance(sha_blob, bytes) or len(sha_blob) > MAX_SHA256_BYTES:
        raise UserInstallError("sudo-secretspec sha256 sidecar exceeds maximum allowed size")
    try:
        sha_text = sha_blob.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise UserInstallError(f"invalid sha256 sidecar encoding: {sanitize_diagnostic(exc)}") from exc
    expected = _parse_sha256_sidecar(sha_text, expected_name=meta["tarball_name"])
    actual = hashlib.sha256(tarball_blob).hexdigest()
    if not hmac.compare_digest(actual, expected):
        raise UserInstallError(
            f"sudo-secretspec sha256 mismatch: expected {expected}, got {actual}"
        )
    if stage_root.is_symlink():
        raise UserInstallError("refusing symlink sudo-secretspec stage directory")
    if stage_root.exists():
        shutil.rmtree(stage_root)
    stage_root.mkdir(parents=True, exist_ok=True)
    # Write verified tarball + sidecar beside an extract/ subdir (not mixed in).
    tarball_path = stage_root / meta["tarball_name"]
    _atomic_write_bytes(tarball_path, tarball_blob, mode=0o644)
    _atomic_write_bytes(stage_root / meta["sha256_name"], sha_blob, mode=0o644)
    extract_root = stage_root / "extract"
    extracted = _extract_tar_gz_root(tarball_blob, extract_root)
    media_dir = extracted
    libexec = media_dir / "libexec" / "sudo-secretspec"
    _verify_regular_file(libexec, label="extracted libexec installer")

    result: dict[str, Any] = {
        "id": "sudo-secretspec",
        "action": "staged",
        "version": meta["version"],
        "tag": meta["tag"],
        "tarball_url": meta["tarball_url"],
        "sha256_url": meta["sha256_url"],
        "sha256": actual,
        "stage_root": str(stage_root),
        "media_dir": str(media_dir),
        "dest": str(media_dir),
        "tarball_path": str(tarball_path),
        "attestation_argv": [
            "gh",
            "attestation",
            "verify",
            str(tarball_path),
            "--repo",
            f"{SECRETSPEC_OWNER}/{SECRETSPEC_REPO}",
        ],
        "libexec_install_argv": [
            "sudo",
            str(libexec),
            "install",
            "--declarations",
            str(decl_validated) if decl_validated is not None else "/path/secretspec.toml",
        ],
        "run_install": False,
    }

    if run_install:
        if decl_validated is None:
            raise UserInstallError(
                "--run-install requires --declarations PATH (no secrets on argv)"
            )
        decl = decl_validated.resolve()
        _verify_regular_file(decl, label="declarations file")
        argv = ["sudo", str(libexec), "install", "--declarations", str(decl)]
        result["libexec_install_argv"] = argv
        try:
            if runner is not None:
                proc = runner(argv, media_dir)
                truncated = False
            else:
                proc, truncated = _run_subprocess_bounded(
                    argv,
                    cwd=media_dir,
                    timeout=INSTALL_SUBPROCESS_TIMEOUT_SECONDS,
                    max_output_bytes=MAX_SUBPROCESS_OUTPUT_BYTES,
                    # Privileged install: keep a terminal path so ``sudo`` can prompt for a
                    # password when run from an interactive terminal; detached otherwise.
                    interactive=_has_interactive_terminal(),
                )
        except subprocess.TimeoutExpired as exc:
            raise UserInstallError(
                f"libexec install timed out after {INSTALL_SUBPROCESS_TIMEOUT_SECONDS:.0f}s"
            ) from exc
        except OSError as exc:
            raise UserInstallError(
                f"libexec install failed to execute: {sanitize_diagnostic(exc)}"
            ) from exc
        result["run_install"] = True
        result["install_returncode"] = proc.returncode
        result["install_stdout"] = sanitize_diagnostic(proc.stdout or "", max_len=2000)
        result["install_stderr"] = sanitize_diagnostic(proc.stderr or "", max_len=2000)
        if truncated:
            result["install_output_truncated"] = True
        if proc.returncode != 0:
            result["action"] = "install-failed"
            detail = sanitize_diagnostic((proc.stderr or proc.stdout or "").strip(), max_len=500)
            raise UserInstallError(f"libexec install exited {proc.returncode}: {detail}")
        result["action"] = "installed"
    return result


def _extract_named_binary(blob: bytes, *, name: str, dest: Path) -> None:
    """Extract a single named file from a tar.gz into dest (mode 0755)."""
    safe_name = _validate_entry_name(name, label="binary name")
    _validate_path_str(os.fspath(dest), label="binary destination")
    if not isinstance(blob, (bytes, bytearray)) or len(blob) > MAX_DOWNLOAD_BYTES:
        raise UserInstallError("archive exceeds maximum allowed size")
    member_count = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as tar:
            member = None
            for m in tar.getmembers():
                member_count += 1
                if member_count > MAX_ARCHIVE_MEMBERS:
                    raise UserInstallError("archive exceeds maximum member count")
                if _has_path_unsafe_chars(m.name) or "\\" in m.name:
                    raise UserInstallError(
                        f"refusing unsafe archive member {sanitize_diagnostic(m.name, max_len=128)!r}"
                    )
                if m.name.startswith("/") or ".." in Path(m.name).parts:
                    raise UserInstallError(
                        f"refusing unsafe archive member {sanitize_diagnostic(m.name, max_len=128)!r}"
                    )
                base = Path(m.name).name
                if base == safe_name and m.isfile():
                    member = m
                    break
            if member is None:
                raise UserInstallError(f"archive missing file {safe_name!r}")
            if member.size < 0 or member.size > MAX_ARCHIVE_MEMBER_BYTES:
                raise UserInstallError(f"archive member {safe_name!r} exceeds size limit")
            src = tar.extractfile(member)
            if src is None:
                raise UserInstallError(f"archive member {safe_name!r} not readable")
            with src:
                data = _read_stream_bounded(
                    src,
                    max_bytes=MAX_ARCHIVE_MEMBER_BYTES,
                    label=f"archive member {safe_name}",
                )
    except (tarfile.TarError, EOFError, zlib.error, OSError) as exc:
        raise UserInstallError(f"failed to extract {safe_name!r}: {sanitize_diagnostic(exc)}") from exc
    _atomic_write_bytes(dest, data, mode=0o755)


def install_uv(*, prefix: Path, dry_run: bool = False) -> dict[str, Any]:
    prefix_path = _expand_and_validate_path(prefix, label="prefix").resolve()
    os_key, arch = host_triplet()
    url = uv_download_url(os_key, arch)
    dest = prefix_path / "uv"
    if dry_run:
        return {"id": "uv", "action": "would-fetch", "url": url, "dest": str(dest)}
    blob = _urlopen(url)
    _extract_named_binary(blob, name="uv", dest=dest)
    return {"id": "uv", "action": "installed", "url": url, "dest": str(dest)}


def install_just(*, prefix: Path, dry_run: bool = False) -> dict[str, Any]:
    prefix_path = _expand_and_validate_path(prefix, label="prefix").resolve()
    os_key, arch = host_triplet()
    version = _github_latest_tag("casey", "just")
    url = just_download_url(os_key, arch, version)
    dest = prefix_path / "just"
    if dry_run:
        return {
            "id": "just",
            "action": "would-fetch",
            "url": url,
            "dest": str(dest),
            "version": version,
        }
    blob = _urlopen(url)
    _extract_named_binary(blob, name="just", dest=dest)
    return {
        "id": "just",
        "action": "installed",
        "url": url,
        "dest": str(dest),
        "version": version,
    }


def link_repo_bin(
    name: str,
    *,
    root: Path,
    prefix: Path,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Symlink ``root/bin/<name>`` into ``prefix/<name>``."""
    safe_name = _validate_entry_name(name, label="link name")
    root_path = _expand_and_validate_path(root, label="root").resolve()
    prefix_path = _expand_and_validate_path(prefix, label="prefix").resolve()
    bin_dir = (root_path / "bin").resolve()
    src = (bin_dir / safe_name).resolve()
    # Stay inside the chosen root's bin/.
    if bin_dir not in src.parents and src.parent != bin_dir:
        raise UserInstallError(f"link source escapes repo bin/: {sanitize_diagnostic(src)}")
    if not src.is_file():
        raise UserInstallError(f"missing repo bin tool: {sanitize_diagnostic(src)}")
    _verify_regular_file(src, label="repo bin tool")
    dest = prefix_path / safe_name
    if dry_run:
        return {"id": safe_name, "action": "would-link", "src": str(src), "dest": str(dest)}
    try:
        action = _atomic_symlink(safe_name, src, prefix_path)
    except OSError as exc:
        raise UserInstallError(f"failed to link {safe_name!r}: {sanitize_diagnostic(exc)}") from exc
    return {"id": safe_name, "action": action, "src": str(src), "dest": str(dest)}


def _require_vendor_trust(tool: str) -> None:
    if os.environ.get(VENDOR_TRUST_ENV, "").strip() in ("1", "true", "yes"):
        return
    raise UserInstallError(
        f"{tool}: refusing unverified vendor download/exec without "
        f"{VENDOR_TRUST_ENV}=1 (TLS-to-publisher only; same trust as curl|bash; "
        "no forever digest pin — order 8). Dry-run needs no trust env."
    )


def install_hermes(*, dry_run: bool = False) -> dict[str, Any]:
    """Download Hermes install.sh and run it with argv (bash script --non-interactive).

    Avoids ``curl|bash`` by fetching via urllib, writing a temp file, then
    ``subprocess.run([bash, path, --non-interactive], shell=False)``.
    """
    if dry_run:
        return {
            "id": "hermes",
            "action": "would-run-script",
            "url": HERMES_INSTALL_SCRIPT,
            "argv": ["bash", "<temp>/install.sh", "--non-interactive"],
            "trust": VENDOR_TRUST_ENV,
        }
    _require_vendor_trust("hermes")
    bash_bin = _resolve_executable("bash")
    if bash_bin is None:
        raise UserInstallError("bash executable not found")
    blob = _urlopen(
        HERMES_INSTALL_SCRIPT,
        timeout=60.0,
        accept="text/plain,*/*",
        max_bytes=MAX_SCRIPT_BYTES,
    )
    if not blob:
        raise UserInstallError("hermes install.sh download was empty")
    with tempfile.TemporaryDirectory(prefix="ade-hermes-install-") as tmp:
        script = Path(tmp) / "install.sh"
        _atomic_write_bytes(script, blob, mode=0o700)
        try:
            proc, truncated = _run_subprocess_bounded(
                [bash_bin, str(script), "--non-interactive"],
                timeout=HERMES_INSTALL_TIMEOUT_SECONDS,
                max_output_bytes=MAX_SUBPROCESS_OUTPUT_BYTES,
            )
        except subprocess.TimeoutExpired as exc:
            raise UserInstallError(
                f"hermes install.sh timed out after {HERMES_INSTALL_TIMEOUT_SECONDS:.0f}s"
            ) from exc
        except OSError as exc:
            raise UserInstallError(
                f"hermes install.sh failed to execute: {sanitize_diagnostic(exc)}"
            ) from exc
        # Keep vendor progress off our stdout so `ade-user-install hermes --json` stays parseable.
        if proc.stdout:
            sys.stderr.write(sanitize_diagnostic(proc.stdout, max_len=4096) + "\n")
        if proc.stderr:
            sys.stderr.write(sanitize_diagnostic(proc.stderr, max_len=4096) + "\n")
        if truncated:
            sys.stderr.write("hermes install.sh output truncated\n")
        if proc.returncode != 0:
            raise UserInstallError(
                f"hermes install.sh exited {proc.returncode} (url={HERMES_INSTALL_SCRIPT})"
            )
    return {
        "id": "hermes",
        "action": "installed",
        "url": HERMES_INSTALL_SCRIPT,
        "argv": ["bash", "install.sh", "--non-interactive"],
    }


def run_tool(
    tool: str,
    *,
    root: Path | None = None,
    prefix: Path | None = None,
    dry_run: bool = False,
    link_name: str | None = None,
    declarations: Path | None = None,
    run_install: bool = False,
) -> dict[str, Any]:
    root_path = (
        REPO_ROOT.resolve()
        if root is None
        else _expand_and_validate_path(root, label="root").resolve()
    )
    if prefix is None:
        prefix_path = (_safe_home() / ".local" / "bin").resolve()
    else:
        prefix_path = _expand_and_validate_path(prefix, label="prefix").resolve()
    decl_path = (
        _expand_and_validate_path(declarations, label="declarations")
        if declarations is not None
        else None
    )
    if tool == "uv":
        return install_uv(prefix=prefix_path, dry_run=dry_run)
    if tool == "just":
        return install_just(prefix=prefix_path, dry_run=dry_run)
    if tool == "hermes":
        return install_hermes(dry_run=dry_run)
    if tool == "link":
        if not link_name:
            raise UserInstallError("link requires a bin name")
        return link_repo_bin(link_name, root=root_path, prefix=prefix_path, dry_run=dry_run)
    if tool == "sudo-secretspec":
        return install_sudo_secretspec(
            prefix=prefix_path,
            dry_run=dry_run,
            declarations=decl_path,
            run_install=run_install,
        )
    raise UserInstallError(
        f"unknown tool {sanitize_diagnostic(tool, max_len=64)!r} "
        "(want uv|just|hermes|link|sudo-secretspec)"
    )


def main(argv: list[str] | None = None) -> int:
    import argparse

    p = argparse.ArgumentParser(
        prog="ade-user-install",
        description=(
            "User-scoped uv/just fetch, Hermes installer wrap, "
            "repo bin/ symlink, Linux sudo-secretspec staging, or shared ADE host provisioning."
        ),
    )
    p.add_argument(
        "tool",
        choices=("uv", "just", "hermes", "link", "sudo-secretspec", "host-parity"),
        help="what to install",
    )
    p.add_argument(
        "name",
        nargs="?",
        help="bin/ name when tool=link",
    )
    p.add_argument("--root", default=None, help="repository root (default: parent of this bin/)")
    p.add_argument(
        "--prefix",
        default=None,
        help=f"install prefix directory (default: {DEFAULT_PREFIX})",
    )
    p.add_argument(
        "--declarations",
        default=None,
        help=(
            "path to secretspec.toml for sudo-secretspec libexec install "
            "(never a secret value; required with --run-install)"
        ),
    )
    p.add_argument(
        "--run-install",
        action="store_true",
        help=(
            "after staging Linux media, run sudo ./libexec/sudo-secretspec "
            "install --declarations PATH (opt-in privilege boundary)"
        ),
    )
    p.add_argument("--dry-run", action="store_true", help="print planned action; change nothing")
    p.add_argument("--apply", action="store_true", help="apply the host-parity plan (default: read-only)")
    p.add_argument("--instructions", type=Path, help="canonical home instruction file for host-parity")
    p.add_argument("--claude-account", action="append", default=[], help="configured Claude profile to prepare (repeatable)")
    p.add_argument("--json", action="store_true")
    try:
        args = p.parse_args(argv)
        if args.apply and args.dry_run:
            p.error("--apply and --dry-run are mutually exclusive")
        if args.tool != "host-parity" and (args.apply or args.instructions or args.claude_account):
            p.error("--apply, --instructions and --claude-account apply to host-parity only")
        if args.tool == "host-parity" and (args.name or args.declarations or args.run_install):
            p.error("host-parity takes no bin name or SecretSpec staging flags")
        if args.tool == "host-parity":
            import ade_parity_install

            home = _safe_home().resolve()
            raw_instructions = (
                args.instructions
                if args.instructions is not None
                else home / "ops/site-public-djbclark/home-agents.md"
            )
            validated_accounts = [
                _validate_entry_name(acct, label="claude account")
                for acct in args.claude_account
            ]
            root_path = (
                REPO_ROOT.resolve()
                if args.root is None
                else _expand_and_validate_path(args.root, label="root").resolve()
            )
            prefix_path = (
                (home / ".local/bin").resolve()
                if args.prefix is None
                else _expand_and_validate_path(args.prefix, label="prefix").resolve()
            )
            instructions_path = _expand_and_validate_path(
                raw_instructions,
                label="instructions",
            ).resolve()
            try:
                result = ade_parity_install.provision(
                    root_path,
                    home,
                    prefix_path,
                    instructions_path,
                    validated_accounts,
                    apply=args.apply,
                )
            except (OSError, ValueError) as exc:
                raise UserInstallError(f"host-parity refused: {sanitize_diagnostic(exc)}") from None
        else:
            if args.root is not None and not args.root:
                raise UserInstallError("invalid root")
            if args.prefix is not None and not args.prefix:
                raise UserInstallError("invalid prefix")
            if args.declarations is not None and not args.declarations:
                raise UserInstallError("invalid declarations")
            result = run_tool(
                args.tool,
                root=Path(args.root) if args.root is not None else None,
                prefix=Path(args.prefix) if args.prefix is not None else None,
                dry_run=args.dry_run,
                link_name=args.name,
                declarations=Path(args.declarations) if args.declarations is not None else None,
                run_install=args.run_install,
            )
    except KeyboardInterrupt:
        return 130
    except (UserInstallError, OSError, ValueError) as e:
        print(sanitize_diagnostic(str(e)), file=sys.stderr)
        return 2
    if args.json or args.tool == "host-parity":
        json.dump(result, sys.stdout, indent=2, sort_keys=True, allow_nan=False)
        sys.stdout.write("\n")
    else:
        print(
            f"ade-user-install: {sanitize_diagnostic(result.get('action'), max_len=64)} "
            f"id={sanitize_diagnostic(result.get('id'), max_len=64)} "
            f"dest={sanitize_diagnostic(result.get('dest'), max_len=256)}"
        )
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
