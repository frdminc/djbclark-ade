"""firecrawl_wiley_tdm: Opt-in Wiley TDM PDF API lane for bin/firecrawl-router (stdlib only).

Feature-flagged (default OFF: FIRECRAWL_ROUTER_WILEY_TDM=off; supports "off" | "on" | "auto"),
Hyades-first + OA-first, fail-closed full-text PDF lane scoped strictly to POST /v1/scrape
and POST /v2/scrape for Wiley Online Library URLs / Wiley DOIs when Hyades and Open Access
fallback both failed.

How it works:
  1. Loads WILEY_TDM_TOKEN (UUID) lazily in memory via sudo-secretspec (KeyState) — never in
     LaunchAgent plists, argv, os.environ, URLs, logs, or exceptions.
  2. Connects to https://api.wiley.com:443/onlinelibrary/tdm/v1/articles/{encoded_doi} over
     the loopback SOCKS5 tunnel (default 127.0.0.1:18830 -> pastebin MIT IP) using RFC 1928
     ATYP=0x03 (remote DNS on MIT host) and end-to-end TLS (CERT_REQUIRED, check_hostname,
     TLSv1.2+, server_hostname="api.wiley.com") so the SSH hop never sees the token or PDF.
  3. Enforces Wiley's published rate limits client-side (default >= 10.0 s spacing and <= 60
     requests per 10-minute sliding window, max 1 concurrent request, non-blocking fail-closed).
  4. Strips Wiley-TDM-Client-Token unconditionally on any 3xx redirect (and sensitive headers
     cross-origin) and follows presigned HTTPS:443 redirects only through SSRF-pinned global-IP
     connections.
  5. Validates %PDF- magic + %%EOF tail, converts in a private 0700 temp dir via pdftotext +
     pdfinfo with scrubbed_env() and killpg teardown, and returns a Firecrawl v2 JSON response
     with backend "wiley-tdm" and mandatory provenance warning.
  6. Router._scrape_with_llm() blocks third-party cloud LLM extraction on backend "wiley-tdm"
     by default (FIRECRAWL_ROUTER_WILEY_ALLOW_CLOUD_LLM=off) to respect Wiley Terms of Use.
"""

from __future__ import annotations

import argparse
from collections import deque
from collections.abc import Mapping
from dataclasses import dataclass
import http.client
import importlib.util
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import stat
import struct
import sys
import threading
import time
import unicodedata
import urllib.parse


# ---- Low-level safe I/O and Unicode helpers --------------------------------

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)

MAX_SIBLING_BYTES = 1 * 1024 * 1024
MAX_REQUEST_BYTES = 1 * 1024 * 1024
MAX_JSON_DEPTH = 32
MAX_JSON_NODES = 100_000
MAX_URL_LENGTH = 4096
MAX_HEADER_COUNT = 256
MAX_HEADER_BYTES = 16 * 1024
MAX_SOCKS_TIMEOUT_S = 120.0
MAX_SOCKS_FRAME_BYTES = 512
MAX_RMTREE_DEPTH = 32

_FORBIDDEN_UNICODE_CATS = frozenset(("Cc", "Cf", "Cs", "Zl", "Zp"))

SENSITIVE_HEADERS = frozenset((
    "authorization",
    "proxy-authorization",
    "x-forwarded-authorization",
    "cookie",
    "set-cookie",
    "cookie2",
    "x-api-key",
    "x-auth-token",
    "x-access-token",
    "x-secret-key",
    "x-session-token",
    "private-token",
    "wiley-tdm-client-token",
    "x-ovh-application",
    "x-ovh-consumer",
    "x-ovh-signature",
))


def _build_all_forbidden_unicode_regexes() -> tuple[re.Pattern[str], re.Pattern[str], re.Pattern[str], re.Pattern[str]]:
    raw_ranges: list[tuple[int, int]] = []
    start: int | None = None
    for cp in range(0x110000):
        bad = unicodedata.category(chr(cp)) in _FORBIDDEN_UNICODE_CATS
        if bad and start is None:
            start = cp
        elif not bad and start is not None:
            raw_ranges.append((start, cp - 1))
            start = None
    if start is not None:
        raw_ranges.append((start, 0x10FFFF))

    def _compile_excluding(ex: frozenset[int]) -> re.Pattern[str]:
        parts: list[str] = []
        for lo, hi in raw_ranges:
            cur = lo
            for skip in sorted(x for x in ex if lo <= x <= hi):
                if cur < skip:
                    parts.append(f"\\U{cur:08x}" if cur == skip - 1 else f"\\U{cur:08x}-\\U{skip - 1:08x}")
                cur = skip + 1
            if cur <= hi:
                parts.append(f"\\U{cur:08x}" if cur == hi else f"\\U{cur:08x}-\\U{hi:08x}")
        return re.compile("[" + "".join(parts) + "]")

    return (
        _compile_excluding(frozenset()),
        _compile_excluding(frozenset((0x0A,))),
        _compile_excluding(frozenset((0x09,))),
        _compile_excluding(frozenset((0x09, 0x0A))),
    )


(
    _FORBIDDEN_UNI_RE,
    _FORBIDDEN_UNI_NO_LF_RE,
    _FORBIDDEN_UNI_NO_TAB_RE,
    _FORBIDDEN_UNI_NO_LF_TAB_RE,
) = _build_all_forbidden_unicode_regexes()
_C1_CTRL_RE = re.compile(r"[\x80-\x9f]")
_ASCII_BAD_ALL_RE = re.compile(r"[\x00-\x1f\x7f]")
_ASCII_BAD_LF_TAB_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def _has_forbidden_unicode(text: str) -> bool:
    """True when text contains Cc, Cf, Cs, Zl, or Zp characters."""
    if not text:
        return False
    if text.isascii():
        return _ASCII_BAD_ALL_RE.search(text) is not None
    return _FORBIDDEN_UNI_RE.search(text) is not None


def _strip_forbidden_unicode(
    text: str,
    *,
    allow_newlines: bool = False,
    allow_tabs: bool = False,
    cr_to_newline: bool = False,
) -> str:
    """Remove Cc (optionally keeping LF/TAB), Cf, Cs, Zl, and Zp in linear O(N) C-speed time."""
    if not text:
        return ""
    if allow_newlines and allow_tabs:
        if "\r" not in text and text.isascii():
            return text if _ASCII_BAD_LF_TAB_RE.search(text) is None else _ASCII_BAD_LF_TAB_RE.sub("", text)
        if cr_to_newline and "\r" in text:
            text = text.replace("\r\n", "\n").replace("\r", "\n")
        return _FORBIDDEN_UNI_NO_LF_TAB_RE.sub("", text)
    if cr_to_newline and "\r" in text:
        text = text.replace("\r\n", "\n").replace("\r", "\n")
    if allow_newlines:
        return _FORBIDDEN_UNI_NO_LF_RE.sub("", text)
    if allow_tabs:
        return _FORBIDDEN_UNI_NO_TAB_RE.sub("", text)
    if text.isascii():
        return text if _ASCII_BAD_ALL_RE.search(text) is None else _ASCII_BAD_ALL_RE.sub("", text)
    return _FORBIDDEN_UNI_RE.sub("", text)


def _safe_read_file_bounded(path: str, max_bytes: int) -> bytes:
    """Read a regular non-symlink file with O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC and strict byte cap."""
    if not isinstance(path, str) or not path or _has_forbidden_unicode(path):
        raise OSError("invalid path")
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
        raise ValueError("invalid max_bytes")
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError("not a regular file")
        if st.st_size < 0 or st.st_size > max_bytes:
            raise OSError("file exceeds byte limit")
        chunks: list[bytes] = []
        total = 0
        while True:
            rem = (max_bytes + 1) - total
            chunk = os.read(fd, min(65536, rem))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise OSError("file exceeds byte limit")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _is_safe_basename(name: str) -> bool:
    return (
        isinstance(name, str)
        and bool(name)
        and name not in (".", "..")
        and "/" not in name
        and "\\" not in name
        and not _has_forbidden_unicode(name)
    )


def _open_private_dir_fd(
    path: str,
    *,
    create: bool = False,
    require_no_group_world_write: bool = False,
) -> int | None:
    """Open a user-owned non-symlink directory as dir_fd, optionally creating and tightening to 0700."""
    if not isinstance(path, str) or not path or _has_forbidden_unicode(path):
        return None
    norm = os.path.normpath(path)
    if not norm or _has_forbidden_unicode(norm):
        return None
    if create:
        parent = os.path.dirname(norm)
        try:
            if parent and parent != norm:
                os.makedirs(parent, mode=0o700, exist_ok=True)
            os.mkdir(norm, 0o700)
        except FileExistsError:
            pass
        except OSError:
            return None
    flags = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    try:
        dir_fd = os.open(norm, flags)
    except OSError:
        return None
    try:
        st = os.fstat(dir_fd)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
            os.close(dir_fd)
            return None
        if create and (st.st_mode & 0o077) != 0:
            os.fchmod(dir_fd, 0o700)
            st = os.fstat(dir_fd)
            if (st.st_mode & 0o077) != 0:
                os.close(dir_fd)
                return None
        if require_no_group_world_write and (st.st_mode & 0o022) != 0:
            os.close(dir_fd)
            return None
        return dir_fd
    except BaseException:
        try:
            os.close(dir_fd)
        except OSError:
            pass
        raise


def _atomic_write_dir_fd(dir_fd: int, name: str, data: bytes, *, mode: int = 0o600) -> None:
    """Atomically write bytes via dir_fd + O_EXCL + O_NOFOLLOW + O_CLOEXEC + fchmod-before-fsync."""
    if not _is_safe_basename(name):
        raise ValueError("unsafe target filename")
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("data must be bytes-like")
    tmp_name = f".{name}.{os.getpid()}.{secrets.token_hex(8)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC
    fd = os.open(tmp_name, flags, mode, dir_fd=dir_fd)
    replaced = False
    try:
        view = memoryview(data)
        written = 0
        total = len(view)
        while written < total:
            try:
                n = os.write(fd, view[written:])
            except InterruptedError:
                continue
            if n <= 0:
                raise OSError("short write")
            written += n
        os.fchmod(fd, mode)
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_name, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        replaced = True
        os.fsync(dir_fd)
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if not replaced:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass


def _safe_stat_pdf_dir_fd(
    dir_fd: int,
    run_dir: str,
    name: str,
    max_bytes: int,
) -> tuple[str | None, str]:
    """Verify name inside dir_fd is a regular user-owned non-symlink PDF within max_bytes."""
    if not _is_safe_basename(name):
        return None, "missing-artifact"
    base_real = os.path.realpath(run_dir)
    cand_path = os.path.join(run_dir, name)
    cand_real = os.path.realpath(cand_path)
    try:
        if os.path.commonpath([base_real, cand_real]) != base_real or cand_real == base_real:
            return None, "path-escape"
    except ValueError:
        return None, "path-escape"
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    try:
        fd = os.open(name, flags, dir_fd=dir_fd)
    except OSError:
        return None, "artifact-open"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, "artifact-not-regular"
        if st.st_uid != os.getuid():
            return None, "artifact-owner"
        if st.st_size <= 0:
            return None, "artifact-empty"
        if st.st_size > max_bytes:
            return None, "artifact-too-large"
        head = os.read(fd, 5)
    except OSError:
        return None, "artifact-read"
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    if head != b"%PDF-":
        return None, "not-pdf-magic"
    return cand_real, ""


def _rmtree_dir_fd(parent_fd: int, name: str, *, max_depth: int = MAX_RMTREE_DEPTH) -> None:
    """Iteratively remove directory name under parent_fd without following symlinks."""
    if not _is_safe_basename(name):
        return
    dir_flags = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    try:
        root_fd = os.open(name, dir_flags, dir_fd=parent_fd)
    except OSError:
        return
    uid = os.getuid()
    try:
        rst = os.fstat(root_fd)
        if not stat.S_ISDIR(rst.st_mode) or rst.st_uid != uid:
            os.close(root_fd)
            return
    except OSError:
        try:
            os.close(root_fd)
        except OSError:
            pass
        return

    # Each frame: (parent_fd_or_none, child_name, dir_fd, pending_children_list, visited_bool)
    stack: list[tuple[int | None, str, int, list[str], bool]] = [(parent_fd, name, root_fd, [], False)]
    try:
        while stack:
            pfd, dname, dfd, pending, visited = stack[-1]
            if not visited:
                try:
                    entries = os.listdir(dfd)
                except OSError:
                    entries = []
                stack[-1] = (pfd, dname, dfd, entries, True)
                continue
            if pending:
                child = pending.pop()
                if not _is_safe_basename(child):
                    continue
                try:
                    cst = os.lstat(child, dir_fd=dfd)
                except OSError:
                    continue
                if stat.S_ISDIR(cst.st_mode) and not stat.S_ISLNK(cst.st_mode):
                    if cst.st_uid != uid or len(stack) >= max_depth:
                        continue
                    try:
                        sub_fd = os.open(child, dir_flags, dir_fd=dfd)
                    except OSError:
                        continue
                    try:
                        sst = os.fstat(sub_fd)
                        if not stat.S_ISDIR(sst.st_mode) or sst.st_uid != uid:
                            os.close(sub_fd)
                            continue
                    except OSError:
                        try:
                            os.close(sub_fd)
                        except OSError:
                            pass
                        continue
                    stack.append((dfd, child, sub_fd, [], False))
                else:
                    try:
                        os.unlink(child, dir_fd=dfd)
                    except OSError:
                        pass
                continue
            stack.pop()
            try:
                os.close(dfd)
            except OSError:
                pass
            if pfd is not None:
                try:
                    os.rmdir(dname, dir_fd=pfd)
                except OSError:
                    pass
    finally:
        for _, _, dfd, _, _ in stack:
            try:
                os.close(dfd)
            except OSError:
                pass


# ---- Sibling module loader -------------------------------------------------


def _load_sibling(name: str, filename: str):
    if name in sys.modules:
        return sys.modules[name]
    mod_path = Path(__file__).resolve().parent / filename
    try:
        src_bytes = _safe_read_file_bounded(str(mod_path), MAX_SIBLING_BYTES)
    except OSError as exc:
        raise ImportError(f"firecrawl_wiley_tdm: sibling missing or unsafe: {mod_path}") from exc
    spec = importlib.util.spec_from_file_location(name, str(mod_path))
    if spec is None or spec.loader is None:
        raise ImportError(f"firecrawl_wiley_tdm: cannot load sibling: {mod_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    try:
        code = compile(src_bytes, str(mod_path), "exec")
        exec(code, mod.__dict__)
    except BaseException:
        sys.modules.pop(name, None)
        raise
    return mod


_MB = _load_sibling("firecrawl_mit_bridge", "firecrawl_mit_bridge.py")
_OA = _load_sibling("firecrawl_oa_fallback", "firecrawl_oa_fallback.py")

parse_url = _MB.parse_url
valid_host = _MB.valid_host
redact_url = _MB.redact_url
scrubbed_env = _MB.scrubbed_env
run_bounded = _MB.run_bounded
_decode_capped_utf8 = _MB._decode_capped_utf8
_safe_stat_inside = _MB._safe_stat_inside
requested_pdf_max_pages = _MB.requested_pdf_max_pages
CONTROL_CHARS_RE = _MB.CONTROL_CHARS_RE
MAX_PDF_BYTES = _MB.MAX_PDF_BYTES
MAX_MARKDOWN_BYTES = _MB.MAX_MARKDOWN_BYTES
MAX_PDFINFO_STDOUT_BYTES = _MB.MAX_PDFINFO_STDOUT_BYTES
PDFTOTEXT_TIMEOUT = _MB.PDFTOTEXT_TIMEOUT
PDFINFO_TIMEOUT = _MB.PDFINFO_TIMEOUT
ORPHAN_MIN_AGE_S = _MB.ORPHAN_MIN_AGE_S
SCRAPE_ROUTES = _MB.SCRAPE_ROUTES
_parse_int_clamped = _MB._parse_int_clamped
_resolve_bin = _MB._resolve_bin

extract_identifier = _OA.extract_identifier
normalize_doi = _OA.normalize_doi
needs_oa_fallback = _OA.needs_oa_fallback
resolve_global = _OA.resolve_global
_make_ssl_context = _OA._make_ssl_context
_PinnedHTTPSConnection = _OA._PinnedHTTPSConnection
_read_bounded_response = _OA._read_bounded_response
_safe_reason_tag = _OA._safe_reason_tag
KeyState = _OA.KeyState
load_secret_key = _OA.load_secret_key


# ---- Constants -------------------------------------------------------------

VALID_WILEY_MODES = frozenset(("off", "on", "auto"))
VALID_ON_OFF = frozenset(("on", "off"))

WILEY_API_HOST = "api.wiley.com"
WILEY_API_PREFIX = "/onlinelibrary/tdm/v1/articles/"
WILEY_USER_AGENT = "firecrawl-router-wiley-tdm/1.0"

WILEY_DOI_PREFIXES = (
    "10.1002/",
    "10.1111/",
    "10.1029/",
    "10.1113/",
    "10.1046/",
    "10.1049/",
    "10.1096/",
    "10.1100/",
    "10.15252/",
)

SAFE_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$",
    re.ASCII,
)

WILEY_SECRET_NAME = "WILEY_TDM_TOKEN"
WILEY_SECRET_REASON = "firecrawl-router: Wiley TDM API token (memory only)"
DEFAULT_SECRETSPEC_BIN = "/usr/local/bin/sudo-secretspec"
DEFAULT_STATE_DIR = os.path.expanduser("~/.local/state/firecrawl-wiley-tdm")
DEFAULT_SOCKS_HOST = "127.0.0.1"
DEFAULT_SOCKS_PORT = 18830

DEFAULT_MIN_SPACING_S = 10.0
MIN_SPACING_FLOOR_S = 5.0
MAX_SPACING_CAP_S = 120.0
DEFAULT_MAX_PER_10MIN = 60
RATE_WINDOW_S = 600.0

FETCH_CONNECT_TIMEOUT_S = 8.0
FETCH_DEADLINE_S = 35.0
TOTAL_WILEY_BUDGET_S = 45.0
MAX_REDIRECTS = 5

WILEY_401_COOLDOWN_S = 600.0
WILEY_403_COOLDOWN_S = 60.0
WILEY_429_COOLDOWN_S = 120.0
WILEY_5XX_COOLDOWN_S = 30.0


# ---- Linear O(N) diagnostic sanitizer --------------------------------------

_REDACTED = "[REDACTED]"

_URL_SCHEMES = frozenset((
    "https", "http", "ftp", "ftps", "ssh", "git", "sftp", "ws", "wss",
    "postgres", "postgresql", "mysql", "mariadb", "redis", "rediss",
    "mongodb", "mongodb+srv", "amqp", "amqps", "smtp", "smtps",
    "imap", "imaps", "pop3", "pop3s", "ldap", "ldaps",
    "socks", "socks4", "socks4a", "socks5", "socks5h",
    "nats", "sqlite", "file", "svn", "rsync", "mssql", "oracle",
    "clickhouse", "cockroachdb", "kafka", "grpc", "grpcs",
    "docker", "tcp", "udp", "tls", "ssl",
))

_AUTH_STOP_CHARS = frozenset((" ", "\t", "\r", "\n", '"', "'", "<", ">", "(", ")", "{", "}", ",", ";", "?", "#"))

_PEM_BEGIN_RE = re.compile(
    r"-----BEGIN (?:[A-Z0-9]+ ){0,4}(?:PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----"
)
_PPK_BEGIN_RE = re.compile(r"PuTTY-User-Key-File-[23]:[^\r\n]*")
_PPK_STANDALONE_LINE_RE = re.compile(
    r"(?im)(?<![A-Za-z0-9_-])(Private-(?:Hash|MAC|Blob))[ \t]*[:=][ \t]*([^\r\n]+)"
)
_PPK_PRIVATE_LINES_RE = re.compile(
    r"(?im)(?<![A-Za-z0-9_-])Private-Lines[ \t]*[:=][ \t]*([^\r\n]+)"
)
_DER_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9+/=_-])(?:"
    r"MC4CAQAwBQYDK2V[wu]BCIEI[A-Za-z0-9+/=_-]{16,}"
    r"|MFECAQEwBQYDK2V[wu]BCIEI[A-Za-z0-9+/=_-]{16,}"
    r"|MIGHAgEAMBMGByqGSM49[A-Za-z0-9+/=_-]{24,}"
    r"|MEECAQAwEwYHKoZIzj0[A-Za-z0-9+/=_-]{24,}"
    r"|MII[BEJ][A-Za-z0-9+/=_-]{40,}"
    r"|b3BlbnNzaC1rZXktdjE[A-Za-z0-9+/=_-]{8,}"
    r"|LS0tLS1CRUdJTi[A-Za-z0-9+/=_-]{16,}"
    r"|302e020100300506032b657[0e]04220420[0-9a-fA-F]{16,}"
    r")"
)
_WEBHOOK_PATTERNS = (
    re.compile(r"https://hooks\.slack\.com/(?:services|workflows|triggers)/(\[REDACTED\]|[A-Za-z0-9/_-]{8,})", re.I),
    re.compile(
        r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api(?:/v\d+)?/webhooks/\d+/(\[REDACTED\]|[A-Za-z0-9_-]{8,})",
        re.I,
    ),
    re.compile(
        r"https://[a-z0-9.-]+\.(?:webhook\.office\.com|logic\.azure\.com|api\.powerplatform\.com)/(\[REDACTED\]|[^\s\"'<>)\]]{8,})",
        re.I,
    ),
    re.compile(r"https://hooks\.zapier\.com/hooks/catch/(\[REDACTED\]|[A-Za-z0-9/_-]{8,})", re.I),
    re.compile(r"https://api\.telegram\.org/bot(\[REDACTED\]|[^/\s\"'<>)\]]{8,})", re.I),
    re.compile(r"https://chat\.googleapis\.com/v1/spaces/(\[REDACTED\]|[^\s\"'<>)\]]{12,})", re.I),
    re.compile(r"https://[a-z0-9.-]+/hooks/(\[REDACTED\]|[A-Za-z0-9_-]{16,})", re.I),
)
_PCT_HEX_RE = re.compile(r"%([0-7][0-9A-Fa-f])")
_URL_TRIGGER_RE = re.compile(r":|//")

_AUTH_SCAN_RE = re.compile(r"[\s\"'<>(){},;?#\[\]@:/\\]")
_PCT_HEX_MAP = {
    f"{hi}{lo}": chr(int(hi + lo, 16))
    for hi in "01234567"
    for lo in "0123456789abcdefABCDEF"
}

_AUTH_HEADER_NAMES = frozenset((
    "authorization",
    "proxy-authorization",
    "x-forwarded-authorization",
))
_COOKIE_HEADER_NAMES = frozenset((
    "cookie",
    "set-cookie",
    "cookie2",
))
_SECRET_HEADER_NAMES = frozenset((
    "wiley-tdm-client-token",
    "x-api-key",
    "api-key",
    "apikey",
    "x-apikey",
    "x-auth-token",
    "x-access-token",
    "x-secret-key",
    "x-session-token",
    "x-csrf-token",
    "x-xsrf-token",
    "x-gitlab-token",
    "x-vault-token",
    "x-goog-api-key",
    "x-amz-security-token",
    "x-amz-signature",
    "x-webhook-signature",
    "x-webhook-secret",
    "x-hub-signature",
    "x-hub-signature-256",
    "x-slack-signature",
    "x-stripe-signature",
    "stripe-signature",
    "private-token",
    "x-firebase-appcheck",
    "openalex-api-key",
    "core-api-key",
    "springer-api-key",
    "x-ovh-application",
    "x-ovh-consumer",
    "x-ovh-signature",
    "x-ovh-app-key",
    "x-ovh-app-secret",
    "x-ovh-consumer-key",
))
_X_HEADER_SUFFIXES = (
    "-token",
    "-key",
    "-secret",
    "-signature",
    "-sig",
    "-auth",
    "-password",
    "-cookie",
)

_KV_SECRET_KEYS = frozenset((
    "apikey", "api_key", "api-key",
    "apisecret", "api_secret", "api-secret",
    "apitoken", "api_token", "api-token",
    "accesskey", "access_key", "access-key",
    "accesstoken", "access_token", "access-token",
    "refreshtoken", "refresh_token", "refresh-token",
    "idtoken", "id_token", "id-token",
    "authtoken", "auth_token", "auth-token",
    "authkey", "auth_key", "auth-key",
    "clientsecret", "client_secret", "client-secret",
    "clientkey", "client_key", "client-key",
    "privatetoken", "private_token", "private-token",
    "privatekey", "private_key", "private-key",
    "secretkey", "secret_key", "secret-key",
    "secret", "password", "passwd", "pwd", "pass",
    "dbpassword", "db_password", "db-password",
    "proxypass", "proxy_pass", "proxy-pass",
    "proxypassword", "proxy_password", "proxy-password",
    "token", "bearer", "jwt", "cookie", "set-cookie",
    "sessionid", "session_id", "session-id",
    "sessiontoken", "session_token", "session-token",
    "session", "sid",
    "csrftoken", "csrf_token", "csrf-token",
    "xsrftoken", "xsrf_token", "xsrf-token",
    "webhooksecret", "webhook_secret", "webhook-secret",
    "hooksecret", "hook_secret",
    "signingsecret", "signing_secret", "signing-secret",
    "signingkey", "signing_key", "signing-key",
    "masterkey", "master_key", "master-key",
    "encryptionkey", "encryption_key", "encryption-key",
    "consumerkey", "consumer_key", "consumer-key",
    "applicationkey", "application_key", "application-key",
    "applicationsecret", "application_secret", "application-secret",
    "appkey", "app_key", "app-key",
    "appsecret", "app_secret", "app-secret",
    "ovhapplicationkey", "ovh_application_key", "ovh-application-key",
    "ovhapplicationsecret", "ovh_application_secret", "ovh-application-secret",
    "ovhconsumerkey", "ovh_consumer_key", "ovh-consumer-key",
    "ovhappkey", "ovh_app_key", "ovh_app_secret", "ovhappsecret",
    "ovhconsumer", "ovh_consumer",
    "ovh-application", "ovh-consumer", "ovh-signature",
    "wileytdmtoken", "wiley_tdm_token", "wiley-tdm-token",
    "openalexapikey", "openalex_api_key",
    "coreapikey", "core_api_key",
    "springernatureapikey", "springer_nature_api_key",
    "awssecretaccesskey", "aws_secret_access_key",
    "awssessiontoken", "aws_session_token",
    "x-amz-signature", "x-amz-security-token", "x-amz-credential",
    "x-goog-signature", "x-goog-credential",
    "sharedaccesskey", "accountkey",
    "sig", "signature", "sas", "auth",
))

_KEY_SEP_RE = re.compile(
    r"(?<![A-Za-z0-9_])([A-Za-z][A-Za-z0-9_-]{1,47})[\"'`]?[ \t]*([:=]+)[ \t]*"
)
_OBS_FOLD_RE = re.compile(r"(?:(?:\r?\n|\r)[ \t]+)?")
_AUTH_SCHEME_PREFIX_RE = re.compile(
    r"(?i)(?:(?:\"\"|''|\"|')?)"
    r"((?:bearer|basic|token|digest|apikey|bot|oauth|ssws|mac|negotiate|ntlm|hawk)"
    r"(?:[ \t_:+=-]|%(?:25)*20|%(?:25)*09)+)?"
    r"([^\r\n\"',;]+)"
)
_COOKIE_VAL_RE = re.compile(r"(?:(?:\"\"|''|\"|')?)([^\r\n\"']+)")
_LINE_VAL_RE = re.compile(r"([^\r\n]+)")
_KV_VAL_RE = re.compile(
    r"(?:\"\"([^\r\n\"]+)\"\"|''([^\r\n']+)''|\"([^\r\n\"]+)\"|'([^\r\n']+)'"
    r"|\[\[(\[REDACTED\]|[^\r\n\]]+)\]\]|\{\{([^\r\n\}]+)\}\}|\(\(([^\r\n\)]+)\)\)|<<([^\r\n>]+)>>"
    r"|(\[REDACTED\]|[^\s\"'&;,)\]>}]+))"
)
_BARE_KEY_VAL_RE = re.compile(
    r"(?:\"([^\r\n\"]{8,})\"|'([^\r\n']{8,})'|(\[REDACTED\]|[^\s\"'&;,)\]>}]{8,}))"
)

_STANDALONE_AUTH_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])"
    r"(bearer|basic|oauth|ssws|digest|hawk)"
    r"((?:[ \t_:+=-]|%(?:25)*20|%(?:25)*09)+)"
    r"([A-Za-z0-9+/=._~:%-]+)",
)
_STANDALONE_TOKEN_SCHEME_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])"
    r"(token)"
    r"((?:[ \t:+=-]|%(?:25)*20|%(?:25)*09)+)"
    r"([A-Za-z0-9+/=._~:%-]+)",
)

_AUTH_PROSE_WORDS = frozenset((
    "auth", "authentication", "authorization", "usage", "help", "info",
    "mode", "error", "check", "setup", "config", "validation", "formatting",
    "header", "headers", "scheme", "token", "required", "missing", "invalid",
    "expired", "provided", "format", "credentials", "value", "test", "tests",
    "example", "none", "null", "true", "false",
))

_CLI_SECRET_FLAG_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])"
    r"(?:--(?:api-key|apikey|api-secret|api-token|token|auth-token|access-token"
    r"|refresh-token|id-token|bearer|bearer-token|client-secret|secret|secret-key"
    r"|password|passwd|pwd|pass|db-password|proxy-pass|proxy-password"
    r"|private-token|private-key|session|session-token|cookie|auth"
    r"|webhook-secret|signing-secret|consumer-key|application-key"
    r"|application-secret|app-key|app-secret|master-key|encryption-key"
    r"|wiley-tdm-token|user|proxy-user)|-[uU])"
    r"(?:([ \t]+)|=)"
    r"(?:\"\"([^\r\n\"]+)\"\"|''([^\r\n']+)''|\"([^\r\n\"]+)\"|'([^\r\n']+)'"
    r"|\[\[(\[REDACTED\]|[^\r\n\]]+)\]\]|\{\{([^\r\n\}]+)\}\}|\(\(([^\r\n\)]+)\)\)|<<([^\r\n>]+)>>"
    r"|(\[REDACTED\]|[^\s\"',;)\]>}]+))",
)

_CLI_SHORT_P_RE = re.compile(
    r"(?<![A-Za-z0-9_-])-p(?:([ \t]+)|=)(?:\"([^\r\n\"]+)\"|'([^\r\n']+)'|(\[REDACTED\]|[^\s\"',;)\]>}]+))"
)

_QUERY_KEY_RE = re.compile(
    r"(?i)([?&])(key|sv|se|sp|sr|code)=(\[REDACTED\]|[^&#\s\"'<>)\]]+)"
)

_TOKEN_PREFIX_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:"
    r"sk-(?:proj-|svcacct-|admin-|ant-(?:api|oat|ort|admin)\d{2}-|or-v1-)?[A-Za-z0-9_-]{16,}"
    r"|gh[pousr]_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|(?:AKIA|ASIA|AROA|AIDA|AGPA|ANPA|ANVA|APKA)[0-9A-Z]{16}"
    r"|AIza[0-9A-Za-z_-]{30,}"
    r"|ya29\.[0-9A-Za-z._-]{16,}"
    r"|1//[0-9A-Za-z._-]{20,}"
    r"|GOCSPX-[0-9A-Za-z_-]{20,}"
    r"|xox[abposr]-[0-9A-Za-z-]{10,}"
    r"|xapp-[0-9A-Za-z-]{10,}"
    r"|[sr]k_(?:live|test)_[0-9A-Za-z]{16,}"
    r"|whsec_[0-9A-Za-z]{16,}"
    r"|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"
    r"|npm_[A-Za-z0-9]{20,}"
    r"|pypi-[A-Za-z0-9_-]{20,}"
    r"|hf_[A-Za-z0-9]{20,}"
    r"|r8_[A-Za-z0-9]{20,}"
    r"|gsk_[A-Za-z0-9]{20,}"
    r"|pplx-[A-Za-z0-9]{20,}"
    r"|xai-[A-Za-z0-9]{20,}"
    r"|ntn_[A-Za-z0-9]{20,}"
    r"|secret_[A-Za-z0-9]{30,}"
    r"|gl(?:pat|ptt|oas|rt)-[A-Za-z0-9_-]{16,}"
    r"|lin_api_[A-Za-z0-9]{20,}"
    r"|do[por]_v1_[a-f0-9]{32,}"
    r"|tskey-(?:auth|api|client|oauth)-[A-Za-z0-9_-]{12,}"
    r"|hv[sb]\.[A-Za-z0-9_-]{20,}"
    r"|sbp_[a-f0-9]{20,}"
    r"|fc-[a-f0-9]{24,}"
    r"|re_[A-Za-z0-9_]{20,}"
    r"|pscale_tkn_[A-Za-z0-9_]{20,}"
    r"|napi_[A-Za-z0-9]{20,}"
    r"|flyv1_[A-Za-z0-9_-]{16,}"
    r"|fm[12]_[A-Za-z0-9+/=_-]{20,}"
    r"|AGE-SECRET-KEY-1[0-9A-Z]{50,}"
    r"|vck_[A-Za-z0-9]{20,}"
    r"|vercel_[A-Za-z0-9_]{20,}"
    r"|cfut_[A-Za-z0-9_-]{20,}"
    r"|cft_[A-Za-z0-9_-]{20,}"
    r"|dckr_pat_[A-Za-z0-9_-]{20,}"
    r"|shp(?:at|ca|pa|ss)_[0-9a-fA-F]{32}"
    r"|sntrys_[A-Za-z0-9+/=_-]{20,}"
    r"|sq0(?:atp|csp)-[A-Za-z0-9_-]{20,}"
    r"|dp\.pt\.[A-Za-z0-9_-]{20,}"
    r"|ATATT3x[A-Za-z0-9_=-]{20,}"
    r"|key-[0-9a-f]{32}"
    r"|\$1\$[0-9a-fA-F]{40}"
    r"|\d{6,12}:AA[A-Za-z0-9_-]{30,}"
    r"|[MN][A-Za-z0-9_-]{23,28}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,40}"
    r"|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
    r"|eyJ[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*){4}"
    r")"
)


_OSC_END_RE = re.compile(r"[\x07\x18\x1a\x1b\x9c]")
_ST_END_RE = re.compile(r"[\x18\x1a\x1b\x9c]")
_CSI_END_RE = re.compile(r"[^\x20-\x3f]")


def _strip_ansi(text: str) -> str:
    """Strip ECMA-48 / ANSI / VT / xterm escape sequences and 8-bit C1 controls in linear O(N) time."""
    if "\x1b" not in text and (text.isascii() or _C1_CTRL_RE.search(text) is None):
        return text
    out: list[str] = []
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        code = ord(ch)
        if code == 0x1B:  # ESC
            i += 1
            if i >= n:
                break
            nxt = ord(text[i])
            if nxt == 0x5B:  # CSI: ESC [
                i += 1
                m = _CSI_END_RE.search(text, i)
                if m is None:
                    break
                b = ord(m.group(0))
                i = m.start()
                if b in (0x18, 0x1A) or 0x40 <= b <= 0x7E:
                    i += 1
                continue
            if nxt == 0x5D:  # OSC: ESC ]
                i += 1
                m = _OSC_END_RE.search(text, i)
                if m is None:
                    break
                b = ord(m.group(0))
                i = m.start()
                if b == 0x1B:
                    if i + 1 < n and text[i + 1] == "\\":
                        i += 2
                else:
                    i += 1
                continue
            if nxt in (0x50, 0x58, 0x5E, 0x5F):  # DCS / SOS / PM / APC
                i += 1
                while i < n:
                    m = _ST_END_RE.search(text, i)
                    if m is None:
                        i = n
                        break
                    b = ord(m.group(0))
                    i = m.start()
                    if b == 0x1B:
                        if i + 1 < n and text[i + 1] == "\\":
                            i += 2
                            break
                        if i + 1 < n and text[i + 1] == "\x1b":
                            i += 2
                            continue
                        break
                    i += 1
                    break
                continue
            if nxt in (0x4E, 0x4F):  # SS2 / SS3
                i += 1
                if i < n and ord(text[i]) != 0x1B:
                    i += 1
                continue
            if 0x20 <= nxt <= 0x2F:  # nF sequence (charset/DEC)
                i += 1
                while i < n and 0x20 <= ord(text[i]) <= 0x2F:
                    i += 1
                if i < n and 0x30 <= ord(text[i]) <= 0x7E:
                    i += 1
                continue
            if 0x30 <= nxt <= 0x7E:  # 2-byte Fe/Fp/Fs sequence (incl. ESC \ ST)
                i += 1
                continue
            continue
        if code == 0x9B:  # 8-bit CSI
            i += 1
            m = _CSI_END_RE.search(text, i)
            if m is None:
                break
            b = ord(m.group(0))
            i = m.start()
            if b in (0x18, 0x1A) or 0x40 <= b <= 0x7E:
                i += 1
            continue
        if code == 0x9D:  # 8-bit OSC
            i += 1
            m = _OSC_END_RE.search(text, i)
            if m is None:
                break
            b = ord(m.group(0))
            i = m.start()
            if b == 0x1B:
                if i + 1 < n and text[i + 1] == "\\":
                    i += 2
            else:
                i += 1
            continue
        if code in (0x90, 0x98, 0x9E, 0x9F):  # 8-bit DCS / SOS / PM / APC
            i += 1
            while i < n:
                m = _ST_END_RE.search(text, i)
                if m is None:
                    i = n
                    break
                b = ord(m.group(0))
                i = m.start()
                if b == 0x1B:
                    if i + 1 < n and text[i + 1] == "\\":
                        i += 2
                        break
                    if i + 1 < n and text[i + 1] == "\x1b":
                        i += 2
                        continue
                    break
                i += 1
                break
            continue
        if code in (0x8E, 0x8F):  # 8-bit SS2 / SS3
            i += 1
            if i < n and ord(text[i]) != 0x1B:
                i += 1
            continue
        if 0x80 <= code <= 0x9F:  # Remaining C1 control bytes
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _is_already_redacted(segment: str) -> bool:
    s = segment.strip()
    return s == _REDACTED


def _trim_secret_value_span(text: str, start: int, end: int) -> tuple[int, int]:
    """Strip matching outer wrappers/quotes around a captured value span."""
    while end > start and text[end - 1] in (" ", "\t", "\r", "\n"):
        end -= 1
    while start < end and text[start] in (" ", "\t"):
        start += 1
    for left, right in (('""', '""'), ("''", "''"), ("[[", "]]"), ("{{", "}}"), ("((", "))"), ("<<", ">>"), ('"', '"'), ("'", "'")):
        ll = len(left)
        lr = len(right)
        if end - start >= ll + lr and text[start:start + ll] == left and text[end - lr:end] == right:
            return start + ll, end - lr
    for left in ('""', "''", "[[", "{{", "((", "<<"):
        ll = len(left)
        if end - start > ll and text[start:start + ll] == left:
            start += ll
            break
    if end > start and text[start] in ('"', "'"):
        start += 1
    return start, end


def _extend_obs_fold(text: str, end: int) -> int:
    """Extend a header value end offset across RFC 7230 obs-fold continuation lines."""
    n = len(text)
    cur = end
    while cur < n:
        if text[cur] == "\r" and cur + 1 < n and text[cur + 1] == "\n":
            nl_end = cur + 2
        elif text[cur] in ("\n", "\r"):
            nl_end = cur + 1
        else:
            break
        if nl_end < n and text[nl_end] in (" ", "\t"):
            nxt = nl_end
            while nxt < n and text[nxt] not in ("\r", "\n"):
                nxt += 1
            cur = nxt
        else:
            break
    return cur


def _find_key_block_spans(text: str) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    n = len(text)
    if "-----BEGIN " in text:
        max_pem_end = 0
        for m in _PEM_BEGIN_RE.finditer(text):
            start = m.start()
            if start < max_pem_end:
                continue
            end_marker = text.find("-----END ", m.end())
            if end_marker == -1:
                spans.append((start, n))
                break
            tail = text.find("-----", end_marker + 9)
            if tail == -1:
                spans.append((start, n))
                break
            end_pos = tail + 5
            spans.append((start, end_pos))
            max_pem_end = end_pos
    if "PuTTY-User-Key-File-" in text:
        max_ppk_end = 0
        for m in _PPK_BEGIN_RE.finditer(text):
            start = m.start()
            if start < max_ppk_end:
                continue
            mac_idx = text.find("Private-MAC:", m.end())
            if mac_idx == -1:
                mac_idx = text.find("private-mac:", m.end())
            if mac_idx == -1:
                spans.append((start, n))
                break
            val_end = mac_idx + len("Private-MAC:")
            while val_end < n and text[val_end] in (" ", "\t"):
                val_end += 1
            while val_end < n and text[val_end] not in ("\r", "\n", " ", "\t"):
                val_end += 1
            spans.append((start, val_end))
            max_ppk_end = val_end
    if "private-" in text or "Private-" in text or "PRIVATE-" in text:
        for m in _PPK_STANDALONE_LINE_RE.finditer(text):
            s, e = _trim_secret_value_span(text, m.start(2), m.end(2))
            if e > s and not _is_already_redacted(text[s:e]):
                spans.append((s, e))
        max_priv_end = 0
        for m in _PPK_PRIVATE_LINES_RE.finditer(text):
            s, e = m.start(1), m.end(1)
            if s < max_priv_end:
                continue
            first_val = text[s:e].strip()
            if not first_val or _is_already_redacted(first_val):
                continue
            cur = e
            while cur < n:
                if text[cur] == "\r" and cur + 1 < n and text[cur + 1] == "\n":
                    line_start = cur + 2
                elif text[cur] in ("\n", "\r"):
                    line_start = cur + 1
                else:
                    break
                line_end = line_start
                while line_end < n and text[line_end] not in ("\r", "\n"):
                    line_end += 1
                line = text[line_start:line_end].strip()
                if not line:
                    break
                if re.match(r"^[A-Za-z][A-Za-z0-9-]*:", line):
                    break
                cur = line_end
            spans.append((s, cur))
            max_priv_end = cur
    if any(p in text for p in ("MC4", "MFEC", "MIGH", "MEEC", "MII", "b3Bl", "LS0t", "302e02")):
        for m in _DER_KEY_RE.finditer(text):
            spans.append((m.start(), m.end()))
    return spans


def _is_scheme_before_colon(text: str, colon_pos: int) -> tuple[int, bool]:
    """Return (scheme_start, True) if text[:colon_pos] ends with a known URL scheme token."""
    j = colon_pos
    limit = max(0, colon_pos - 20)
    while j > limit:
        ch = text[j - 1]
        if ch.isalnum() or ch in ("+", ".", "-"):
            j -= 1
        else:
            break
    if j == colon_pos:
        return colon_pos, False
    if j > 0 and (text[j - 1].isalnum() or text[j - 1] == "_"):
        return colon_pos, False
    scheme = text[j:colon_pos].lower()
    return (j, True) if scheme in _URL_SCHEMES else (colon_pos, False)


_SIMPLE_URL_USERINFO_RE = re.compile(
    r"(?i)\b(?:https?|ftp|ftps|ssh|git|sftp|wss?|postgres(?:ql)?|mysql|mariadb|"
    r"rediss?|mongodb(?:\+srv)?|amqps?|smtps?|imaps?|pop3s?|ldaps?|socks(?:4a?|5h?)?)"
    r"://(\[REDACTED\]|[^/\s\"'<>(){},;?#\[\]@:\\]+(?::[^/\s\"'<>(){},;?#\[\]@:\\]*)?)@(?=[A-Za-z0-9\[])"
)


def _find_url_userinfo_spans(text: str) -> list[tuple[int, int]]:
    """Linear O(N) monotonic scanner redacting userinfo across scheme/slash/bracket URL variants."""
    if "@" not in text:
        return []
    spans: list[tuple[int, int]] = []
    # Fast C-level path for canonical scheme://user[:pass]@host URLs.
    simple_matches = 0
    for sm in _SIMPLE_URL_USERINFO_RE.finditer(text):
        simple_matches += 1
        s, e = sm.start(1), sm.end(1)
        if e - s != 10 or text[s:e] != _REDACTED:
            spans.append((s, e))
    if simple_matches and "///" not in text and "\\" not in text and text.count("@") == simple_matches:
        return spans

    n = len(text)
    i = 0
    while i < n:
        trig = _URL_TRIGGER_RE.search(text, i)
        if trig is None:
            break
        i = trig.start()
        ch = text[i]
        auth_start = -1
        is_scheme = False
        if ch == ":" and i > 0:
            _, is_scheme = _is_scheme_before_colon(text, i)
            if is_scheme:
                j = i + 1
                while j < n and text[j] in ("/", "\\"):
                    j += 1
                auth_start = j
        elif ch == "/" and i + 1 < n and text[i + 1] == "/":
            if i == 0 or not text[i - 1].isalnum():
                j = i
                while j < n and text[j] in ("/", "\\"):
                    j += 1
                auth_start = j

        if auth_start == -1:
            i = trig.end()
            continue

        j = auth_start
        last_at = -1
        at_count = 0
        first_slash = -1
        first_bslash = -1
        seen_colon = False
        while j < n:
            sm = _AUTH_SCAN_RE.search(text, j)
            if sm is None:
                j = n
                break
            pos = sm.start()
            c = sm.group(0)
            if c in _AUTH_STOP_CHARS:
                j = pos
                break
            if c in ("[", "]"):
                if c == "[" and last_at != -1 and pos == last_at + 1:
                    close_b = text.find("]", pos + 1)
                    if close_b != -1 and close_b < n:
                        j = close_b + 1
                        continue
                j = pos
                break
            if c == "@":
                last_at = pos
                at_count += 1
                j = pos + 1
                continue
            if c == ":" and last_at == -1:
                if first_slash != -1:
                    s_pos, ok = _is_scheme_before_colon(text, pos)
                    if ok and s_pos > first_slash:
                        j = s_pos
                        break
                seen_colon = True
                j = pos + 1
                continue
            if c == "/":
                if last_at != -1:
                    j = pos
                    break
                if first_slash == -1:
                    first_slash = pos
                j = pos + 1
                continue
            if c == "\\":
                if first_bslash == -1 and last_at == -1:
                    first_bslash = pos
                j = pos + 1
                continue
            j = pos + 1

        if last_at != -1:
            host_part = text[last_at + 1:j]
            if host_part and not _is_already_redacted(text[auth_start:last_at]):
                if any(hc.isalnum() for hc in host_part):
                    if first_slash == -1:
                        if auth_start < last_at:
                            spans.append((auth_start, last_at))
                    elif at_count >= 2:
                        if seen_colon and first_slash > auth_start and ":" in text[auth_start:first_slash]:
                            spans.append((auth_start, last_at))
                        else:
                            sub_start = first_slash + 1
                            while sub_start < last_at and text[sub_start] in ("/", "\\", "@"):
                                sub_start += 1
                            if sub_start < last_at and not _is_already_redacted(text[sub_start:last_at]):
                                spans.append((sub_start, last_at))
                    elif seen_colon and (first_bslash != -1 or ":" in text[auth_start:first_slash]):
                        if auth_start < last_at:
                            spans.append((auth_start, last_at))
                    elif is_scheme and first_bslash != -1 and first_bslash < last_at:
                        if auth_start < last_at:
                            spans.append((auth_start, last_at))
        i = j if j > i else i + 1
    return spans


def _find_webhook_spans(text: str) -> list[tuple[int, int]]:
    if "://" not in text:
        return []
    low = text.lower()
    if not any(
        tok in low
        for tok in (
            "hooks.slack.com",
            "discord",
            "webhook.office.com",
            "logic.azure.com",
            "powerplatform.com",
            "hooks.zapier.com",
            "api.telegram.org",
            "chat.googleapis.com",
            "/hooks/",
        )
    ):
        return []
    spans: list[tuple[int, int]] = []
    for pat in _WEBHOOK_PATTERNS:
        for m in pat.finditer(text):
            s, e = m.start(1), m.end(1)
            val = text[s:e]
            if not val.startswith(_REDACTED):
                spans.append((s, e))
    return spans


_PURE_KV_SECRET_KEYS = _KV_SECRET_KEYS - _AUTH_HEADER_NAMES - _COOKIE_HEADER_NAMES - _SECRET_HEADER_NAMES
_KV_SECRET_SUFFIXES = (
    "_api_key", "-api-key", "_api_secret", "-api-secret",
    "_secret_key", "-secret-key", "_private_key", "-private-key",
    "_access_key", "-access-key", "_auth_key", "-auth-key",
    "_consumer_key", "-consumer-key", "_app_key", "-app-key",
    "_application_key", "-application-key", "_secret", "-secret",
    "_password", "-password", "_passwd", "-passwd", "_token", "-token",
)


def _find_header_auth_cli_kv_spans(text: str) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    has_sep = ":" in text or "=" in text
    has_nl = "\n" in text or "\r" in text
    low: str | None = None

    if has_sep:
        kv_match = _KV_VAL_RE.match
        for km in _KEY_SEP_RE.finditer(text):
            kl = km.group(1).lower()
            if kl in ("https", "http", "ftp", "ssh", "wss", "ws"):
                continue
            if kl in _PURE_KV_SECRET_KEYS or (not kl.startswith("x-") and kl.endswith(_KV_SECRET_SUFFIXES)):
                vm = kv_match(text, km.end())
                if vm is not None and vm.lastindex is not None:
                    s, e = vm.start(vm.lastindex), vm.end(vm.lastindex)
                    if e - s == 10 and text[s:e] == _REDACTED:
                        continue
                    if text[s] == "h" and "@" in text[s:e] and text[s:e].startswith(("http://", "https://")):
                        continue
                    spans.append((s, e))
                continue

            val_start = km.end()
            if has_nl:
                fold = _OBS_FOLD_RE.match(text, val_start)
                if fold is not None and fold.end() > val_start:
                    val_start = fold.end()

            if kl in _AUTH_HEADER_NAMES:
                am = _AUTH_SCHEME_PREFIX_RE.match(text, val_start)
                if am is not None:
                    scheme_part = am.group(1) or ""
                    s = am.start(2)
                    e = _extend_obs_fold(text, am.end(2)) if has_nl else am.end(2)
                    s, e = _trim_secret_value_span(text, s, e)
                    if e > s:
                        val = text[s:e]
                        if val != _REDACTED and (scheme_part or val.lower() not in _AUTH_PROSE_WORDS):
                            spans.append((s, e))
                continue

            if kl in _COOKIE_HEADER_NAMES:
                cm = _COOKIE_VAL_RE.match(text, val_start)
                if cm is not None:
                    s = cm.start(1)
                    e = _extend_obs_fold(text, cm.end(1)) if has_nl else cm.end(1)
                    s, e = _trim_secret_value_span(text, s, e)
                    if e > s and text[s:e] != _REDACTED:
                        spans.append((s, e))
                continue

            if kl in _SECRET_HEADER_NAMES or (kl.startswith("x-") and kl.endswith(_X_HEADER_SUFFIXES)):
                lm = _LINE_VAL_RE.match(text, val_start)
                if lm is not None:
                    s = lm.start(1)
                    e = _extend_obs_fold(text, lm.end(1)) if has_nl else lm.end(1)
                    s, e = _trim_secret_value_span(text, s, e)
                    if e > s and text[s:e] != _REDACTED:
                        spans.append((s, e))
                continue

            if kl == "key" and km.group(2).startswith("="):
                bm = _BARE_KEY_VAL_RE.match(text, km.end())
                if bm is not None and bm.lastindex is not None:
                    s, e = bm.start(bm.lastindex), bm.end(bm.lastindex)
                    if text[s:e] != _REDACTED:
                        spans.append((s, e))

        if "?" in text or "&" in text:
            for m in _QUERY_KEY_RE.finditer(text):
                s, e = m.start(3), m.end(3)
                if text[s:e] != _REDACTED:
                    spans.append((s, e))

    if low is None:
        low = text.lower()
    if any(w in low for w in ("bearer", "basic", "oauth", "ssws", "digest", "hawk")):
        has_special_sep = any(c in text for c in ("_", ":", "+", "=", "%"))
        for m in _STANDALONE_AUTH_RE.finditer(text):
            val = m.group(3)
            if len(val) < 4 or val.startswith("[REDACTED") or val.startswith(("http://", "https://")):
                continue
            is_plain_space = not has_special_sep or m.group(2).isspace()
            if is_plain_space and (
                val.lower() in _AUTH_PROSE_WORDS
                or (m.group(1).lower() == "basic" and val.islower() and val.isalpha())
            ):
                continue
            spans.append((m.start(3), m.end(3)))

    if "token" in low and (has_sep or "+" in text or "%" in text or " " in text or "\t" in text):
        has_special_sep = has_sep or "+" in text or "%" in text
        for m in _STANDALONE_TOKEN_SCHEME_RE.finditer(text):
            val = m.group(3)
            if len(val) < 4 or val.startswith("[REDACTED"):
                continue
            is_plain_space = not has_special_sep or m.group(2).isspace()
            if is_plain_space and val.lower() in _AUTH_PROSE_WORDS:
                continue
            spans.append((m.start(3), m.end(3)))

    if "-" in text:
        for m in _CLI_SECRET_FLAG_RE.finditer(text):
            spaced = m.group(1) is not None
            val_group = m.lastindex
            if val_group is None or val_group < 2:
                continue
            s, e = m.start(val_group), m.end(val_group)
            val = text[s:e]
            if spaced and val_group == 10 and val.startswith("-"):
                if val.startswith("--") or (len(val) == 2 and val[1].isalpha()):
                    continue
            if val != _REDACTED:
                spans.append((s, e))

        if "-p" in text:
            for m in _CLI_SHORT_P_RE.finditer(text):
                spaced = m.group(1) is not None
                val_group = m.lastindex
                if val_group is None or val_group < 2:
                    continue
                s, e = m.start(val_group), m.end(val_group)
                val = text[s:e]
                if spaced and val_group == 4 and (val.startswith("-") or (val.isdigit() and 1 <= len(val) <= 5)):
                    continue
                if val != _REDACTED:
                    spans.append((s, e))

    return spans


_TOKEN_FAST_CHARS = (
    "-", "_", "$", "1//", "SG.", "hvs.", "hvb.", "dp.pt.", "ya29.",
    "AKIA", "ASIA", "AROA", "AIDA", "AGPA", "ANPA", "ANVA", "APKA",
    "AIza", "ATATT3x", "eyJ", ":AA",
)
_DISCORD_FAST_RE = re.compile(r"\.[A-Za-z0-9_-]{6}\.")


def _find_token_prefix_spans(text: str) -> list[tuple[int, int]]:
    if not any(ch in text for ch in _TOKEN_FAST_CHARS):
        if "." not in text or _DISCORD_FAST_RE.search(text) is None:
            return []
    return [(m.start(), m.end()) for m in _TOKEN_PREFIX_RE.finditer(text)]


def _has_any_secret_trigger(text: str) -> bool:
    if any(ch in text for ch in ("@", ":", "=", "-", "_", "$", "%", "1//")):
        return True
    if any(p in text for p in ("SG.", "hvs.", "hvb.", "dp.pt.", "ya29.", "AKIA", "ASIA", "AROA", "AIDA", "AGPA", "ANPA", "ANVA", "APKA", "AIza", "ATATT3x", "eyJ", "MC4", "MFEC", "MIGH", "MEEC", "MII", "b3Bl", "LS0t", "302e02")):
        return True
    if "." in text and _DISCORD_FAST_RE.search(text) is not None:
        return True
    low = text.lower()
    return any(w in low for w in ("bearer ", "basic ", "token ", "oauth ", "ssws ", "digest ", "hawk "))


def _apply_spans(
    text: str,
    spans: list[tuple[int, int]],
    replacement: str = _REDACTED,
) -> str:
    """Replace sorted/merged non-overlapping spans with replacement in O(N + K log K) time."""
    if not spans:
        return text
    n = len(text)
    cleaned: list[tuple[int, int]] = []
    sorted_ok = True
    prev_s = -1
    for s, e in spans:
        if s < 0:
            s = 0
        if e > n:
            e = n
        if e <= s:
            continue
        if text[s] in ("[", " ", "\t") and _is_already_redacted(text[s:e]):
            continue
        if s < prev_s:
            sorted_ok = False
        prev_s = s
        cleaned.append((s, e))
    if not cleaned:
        return text
    if not sorted_ok:
        cleaned.sort()
    out: list[str] = []
    pos = 0
    ms, me = cleaned[0]
    for s, e in cleaned[1:]:
        if s <= me:
            if e > me:
                me = e
        else:
            if ms > pos:
                out.append(text[pos:ms])
            out.append(replacement)
            pos = me
            ms, me = s, e
    if ms > pos:
        out.append(text[pos:ms])
    out.append(replacement)
    if me < n:
        out.append(text[me:])
    return "".join(out)


def _pct_decode_with_map(
    text: str,
    orig_starts: list[int] | None = None,
    orig_ends: list[int] | None = None,
) -> tuple[str, list[int], list[int]] | None:
    """Single-pass percent-decoder tracking exact original [start, end) coordinates."""
    if "%" not in text:
        return None
    first = _PCT_HEX_RE.search(text)
    if first is None:
        return None
    chars: list[str] = []
    starts: list[int] = []
    ends: list[int] = []
    pos = 0
    n = len(text)
    for m in _PCT_HEX_RE.finditer(text, first.start()):
        s, e = m.start(), m.end()
        if s > pos:
            chars.append(text[pos:s])
            if orig_starts is not None and orig_ends is not None:
                starts.extend(orig_starts[pos:s])
                ends.extend(orig_ends[pos:s])
            else:
                starts.extend(range(pos, s))
                ends.extend(range(pos + 1, s + 1))
        chars.append(_PCT_HEX_MAP[m.group(1)])
        if orig_starts is not None and orig_ends is not None:
            starts.append(orig_starts[s])
            ends.append(orig_ends[e - 1])
        else:
            starts.append(s)
            ends.append(e)
        pos = e
    if pos < n:
        chars.append(text[pos:])
        if orig_starts is not None and orig_ends is not None:
            starts.extend(orig_starts[pos:n])
            ends.extend(orig_ends[pos:n])
        else:
            starts.extend(range(pos, n))
            ends.extend(range(pos + 1, n + 1))
    return "".join(chars), starts, ends


def _pct_quick_decode(text: str) -> str | None:
    if "%" not in text or _PCT_HEX_RE.search(text) is None:
        return None
    return _PCT_HEX_RE.sub(lambda m: _PCT_HEX_MAP[m.group(1)], text)


def _find_all_inline_spans(text: str) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    spans.extend(_find_webhook_spans(text))
    spans.extend(_find_url_userinfo_spans(text))
    spans.extend(_find_header_auth_cli_kv_spans(text))
    spans.extend(_find_token_prefix_spans(text))
    return spans


def sanitize_diagnostic(raw: object, *, max_len: int | None = None) -> str:
    """Redact secrets, URL userinfo, ANSI escapes, and forbidden Unicode in linear O(N) time.

    Idempotent: sanitize_diagnostic(sanitize_diagnostic(x)) == sanitize_diagnostic(x).
    When max_len is given, truncation happens AFTER redaction so partial secrets cannot leak.
    """
    if raw is None:
        return ""
    if isinstance(raw, (bytes, bytearray, memoryview)):
        text = bytes(raw).decode("utf-8", "replace")
    elif isinstance(raw, str):
        text = raw
    else:
        text = str(raw)
    if not text:
        return ""

    # Pass 1 & 2: strip ANSI/VT/C1 escape sequences and forbidden Unicode controls.
    text = _strip_ansi(text)
    text = _strip_forbidden_unicode(text, allow_newlines=True, allow_tabs=True, cr_to_newline=True)

    # Pass 3: multi-line private key blocks (PEM/PGP/PPK), standalone PPK hash/mac, DER keys.
    key_spans = _find_key_block_spans(text)
    if key_spans:
        text = _apply_spans(text, key_spans)

    # Pass 4-7: raw-level webhooks, URL userinfo, headers/auth/CLI/KV, and secret token prefixes.
    inline_spans = _find_all_inline_spans(text)
    if inline_spans:
        text = _apply_spans(text, inline_spans)

    # Pass 8: single- and double-percent-encoded views (enc1/enc2/pct_mixed), mapped back to raw indices.
    if "%" in text:
        q1 = _pct_quick_decode(text)
        if q1 is not None and _has_any_secret_trigger(q1):
            has_d1_non_pct = _has_any_secret_trigger(q1.replace("%", ""))
            q2 = _pct_quick_decode(q1) if "%" in q1 else None
            has_d2 = q2 is not None and _has_any_secret_trigger(q2.replace("%", ""))
            if has_d1_non_pct or has_d2:
                mapped_spans: list[tuple[int, int]] = []
                dec1 = _pct_decode_with_map(text)
                if dec1 is not None:
                    d1_text, d1_starts, d1_ends = dec1
                    if has_d1_non_pct:
                        for s, e in _find_key_block_spans(d1_text) + _find_all_inline_spans(d1_text):
                            if e > s and s < len(d1_starts) and (e - 1) < len(d1_ends):
                                mapped_spans.append((d1_starts[s], d1_ends[e - 1]))
                    if has_d2 and "%" in d1_text:
                        dec2 = _pct_decode_with_map(d1_text, d1_starts, d1_ends)
                        if dec2 is not None:
                            d2_text, d2_starts, d2_ends = dec2
                            for s, e in _find_key_block_spans(d2_text) + _find_all_inline_spans(d2_text):
                                if e > s and s < len(d2_starts) and (e - 1) < len(d2_ends):
                                    mapped_spans.append((d2_starts[s], d2_ends[e - 1]))
                if mapped_spans:
                    text = _apply_spans(text, mapped_spans)

    if max_len is not None and not isinstance(max_len, bool) and max_len >= 0:
        if len(text) > max_len:
            text = text[:max_len]
    return text


# ---- Strict JSON and HTTP/URL validation helpers ---------------------------


def _check_json_depth_iterative(text: str, max_depth: int) -> None:
    """Reject JSON nesting deeper than max_depth in O(N) without recursion."""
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
        elif ch in ("{", "["):
            depth += 1
            if depth > max_depth:
                raise ValueError("json nesting depth exceeded")
        elif ch in ("}", "]"):
            depth -= 1
            if depth < 0:
                raise ValueError("malformed json nesting")


def _unique_json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("duplicate json key")
        out[k] = v
    return out


def _reject_json_constant(token: str) -> object:
    raise ValueError(f"non-finite json constant: {token}")


def _validate_json_tree_iterative(
    root: object,
    *,
    max_depth: int,
    max_nodes: int,
) -> None:
    """Validate parsed JSON tree iteratively for depth, node count, finiteness, and surrogates."""
    stack: list[tuple[object, int]] = [(root, 0)]
    nodes = 0
    while stack:
        val, depth = stack.pop()
        nodes += 1
        if nodes > max_nodes:
            raise ValueError("json node count exceeded")
        if isinstance(val, dict):
            if depth + 1 > max_depth:
                raise ValueError("json nesting depth exceeded")
            for k, v in val.items():
                if not isinstance(k, str):
                    raise ValueError("json object key must be string")
                if any(unicodedata.category(ch) == "Cs" for ch in k):
                    raise ValueError("json key contains lone surrogate")
                stack.append((v, depth + 1))
        elif isinstance(val, list):
            if depth + 1 > max_depth:
                raise ValueError("json nesting depth exceeded")
            for item in val:
                stack.append((item, depth + 1))
        elif isinstance(val, float):
            if not math.isfinite(val):
                raise ValueError("json float is non-finite")
        elif isinstance(val, str):
            if any(unicodedata.category(ch) == "Cs" for ch in val):
                raise ValueError("json string contains lone surrogate")


def _parse_strict_json_bounded(
    raw: bytes | bytearray | memoryview | None,
    *,
    max_bytes: int = MAX_REQUEST_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
    max_nodes: int = MAX_JSON_NODES,
) -> object:
    """Decode and parse JSON with byte cap, iterative depth cap, and NaN/Infinity/dup-key rejection."""
    if raw is None or len(raw) == 0:
        return {}
    if not isinstance(raw, (bytes, bytearray, memoryview)):
        raise TypeError("json body must be bytes-like")
    if len(raw) > max_bytes:
        raise ValueError("json body exceeds byte limit")
    text = bytes(raw).decode("utf-8", "strict")
    _check_json_depth_iterative(text, max_depth)
    doc = json.loads(
        text,
        object_pairs_hook=_unique_json_object,
        parse_constant=_reject_json_constant,
    )
    _validate_json_tree_iterative(doc, max_depth=max_depth, max_nodes=max_nodes)
    return doc


def _validate_http_url(url: str) -> tuple[str, str, int] | None:
    """Validate http/https URL rejecting credentials, backslashes, NUL, and Cc/Cf/Cs/Zl/Zp."""
    if not isinstance(url, str) or not url or len(url) > MAX_URL_LENGTH:
        return None
    if "\\" in url or _has_forbidden_unicode(url):
        return None
    if any(ord(ch) <= 32 or ord(ch) == 127 for ch in url):
        return None
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return None
    if parts.scheme not in ("https", "http"):
        return None
    if parts.username is not None or parts.password is not None:
        return None
    return parse_url(url)


def _validate_outbound_headers(headers: Mapping[str, str]) -> bool:
    if len(headers) > MAX_HEADER_COUNT:
        return False
    total = 0
    for k, v in headers.items():
        if not isinstance(k, str) or not isinstance(v, str) or not k:
            return False
        if _has_forbidden_unicode(k) or _has_forbidden_unicode(v):
            return False
        if any(c in k for c in (" ", "\t", ":")):
            return False
        total += len(k) + len(v)
        if total > MAX_HEADER_BYTES:
            return False
    return True


def _strip_sensitive_headers(headers: Mapping[str, str], *, cross_origin: bool) -> dict[str, str]:
    """Always strip Wiley-TDM-Client-Token on redirect; strip all sensitive headers cross-origin."""
    out: dict[str, str] = {}
    for k, v in headers.items():
        kl = k.lower()
        if kl == "wiley-tdm-client-token":
            continue
        if cross_origin and kl in SENSITIVE_HEADERS:
            continue
        out[k] = v
    return out


def _collect_response_headers(raw_headers: list[tuple[str, str]]) -> tuple[dict[str, str], bool]:
    """Lowercase response headers with count bound and duplicate Location/Content-Type checks."""
    if len(raw_headers) > MAX_HEADER_COUNT:
        return {}, False
    out: dict[str, str] = {}
    loc_values: list[str] = []
    ct_values: list[str] = []
    total = 0
    for item in raw_headers:
        if not isinstance(item, tuple) or len(item) != 2:
            return {}, False
        k, v = item
        if not isinstance(k, str) or not isinstance(v, str):
            return {}, False
        total += len(k) + len(v)
        if total > MAX_HEADER_BYTES * 4:
            return {}, False
        kl = k.lower()
        if kl == "location":
            loc_values.append(v)
        elif kl == "content-type":
            ct_values.append(v.split(";", 1)[0].strip().lower())
        out[kl] = v
    if len(set(loc_values)) > 1:
        return {}, False
    if len(set(ct_values)) > 1:
        return {}, False
    return out, True


def _make_strict_ssl_context() -> ssl.SSLContext:
    """Create explicit TLSv1.2+ verifying SSLContext."""
    ctx = _make_ssl_context()
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def _is_finite_positive(value: object) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
        and value > 0
    )


def is_wiley_target(host: str, doi: str) -> bool:
    """True when the request targets a Wiley Online Library host or known Wiley DOI prefix."""
    h = (host or "").strip().lower()
    d = (doi or "").strip().lower()
    if not d:
        return False
    if h == "onlinelibrary.wiley.com" or h.endswith(".onlinelibrary.wiley.com"):
        return True
    if h in ("doi.org", "dx.doi.org") and any(d.startswith(p) for p in WILEY_DOI_PREFIXES):
        return True
    return False


def _is_loopback_ip(host: str) -> bool:
    if not isinstance(host, str) or not host or host != host.strip():
        return False
    if "%" in host or _has_forbidden_unicode(host):
        return False
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    if getattr(ip, "ipv4_mapped", None) is not None:
        return False
    return ip.is_loopback


def _recv_exact(sock: socket.socket, n: int, deadline: float) -> bytes:
    if isinstance(n, bool) or not isinstance(n, int) or n <= 0 or n > MAX_SOCKS_FRAME_BYTES:
        raise ValueError("socks5: invalid frame read length")
    if not isinstance(deadline, (int, float)) or isinstance(deadline, bool) or not math.isfinite(deadline):
        raise ValueError("socks5: invalid deadline")
    buf = bytearray()
    while len(buf) < n:
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("socks5: handshake timeout")
        sock.settimeout(min(MAX_SOCKS_TIMEOUT_S, left))
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise OSError("socks5: unexpected EOF")
        buf.extend(chunk)
    return bytes(buf)


def socks5_connect(
    socks_host: str,
    socks_port: int,
    dest_host: str,
    dest_port: int,
    timeout: float,
) -> socket.socket:
    """Open a TCP socket to dest_host:dest_port via loopback SOCKS5 (ATYP=0x03 remote DNS)."""
    if not isinstance(socks_host, str) or _has_forbidden_unicode(socks_host):
        raise ValueError("socks5: proxy host must be a loopback IP literal")
    socks_host_clean = socks_host.strip()
    if socks_host_clean != socks_host or not _is_loopback_ip(socks_host_clean):
        raise ValueError("socks5: proxy host must be a loopback IP literal")
    if isinstance(socks_port, bool) or not isinstance(socks_port, int) or not (1 <= socks_port <= 65535):
        raise ValueError("socks5: invalid proxy port")
    if isinstance(dest_port, bool) or not isinstance(dest_port, int) or not (1 <= dest_port <= 65535):
        raise ValueError("socks5: invalid target port")
    if not _is_finite_positive(timeout):
        raise ValueError("socks5: invalid timeout")
    if not isinstance(dest_host, str) or _has_forbidden_unicode(dest_host) or dest_host != dest_host.strip():
        raise ValueError("socks5: invalid target hostname")
    dest_clean = dest_host.lower()
    if not valid_host(dest_clean):
        raise ValueError("socks5: invalid target hostname")
    host_b = dest_clean.encode("ascii")
    if not host_b or len(host_b) > 255:
        raise ValueError("socks5: invalid target hostname")

    eff_timeout = min(MAX_SOCKS_TIMEOUT_S, max(0.5, float(timeout)))
    deadline = time.monotonic() + eff_timeout
    sock = socket.create_connection((socks_host_clean, socks_port), timeout=eff_timeout)
    try:
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise TimeoutError("socks5: handshake timeout")
        sock.settimeout(min(MAX_SOCKS_TIMEOUT_S, rem))
        # RFC 1928 greeting: VER=5, NMETHODS=1, METHOD=0 (no auth)
        sock.sendall(b"\x05\x01\x00")
        greeting = _recv_exact(sock, 2, deadline)
        if greeting != b"\x05\x00":
            raise OSError(f"socks5: unsupported auth reply {greeting!r}")
        # CONNECT request with ATYP=0x03 (domain name resolved remotely on MIT host)
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise TimeoutError("socks5: handshake timeout")
        sock.settimeout(min(MAX_SOCKS_TIMEOUT_S, rem))
        req = b"\x05\x01\x00\x03" + bytes([len(host_b)]) + host_b + struct.pack("!H", dest_port)
        sock.sendall(req)
        hdr = _recv_exact(sock, 4, deadline)
        if hdr[0] != 5 or hdr[1] != 0 or hdr[2] != 0:
            raise OSError(f"socks5: connect failed rep=0x{hdr[1]:02x}")
        atyp = hdr[3]
        if atyp == 1:
            _recv_exact(sock, 4 + 2, deadline)
        elif atyp == 4:
            _recv_exact(sock, 16 + 2, deadline)
        elif atyp == 3:
            alen = _recv_exact(sock, 1, deadline)[0]
            _recv_exact(sock, alen + 2, deadline)
        else:
            raise OSError(f"socks5: unknown atyp=0x{atyp:02x}")
        return sock
    except BaseException:
        try:
            sock.close()
        except OSError:
            pass
        raise


class _Socks5HTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection tunneling over loopback SOCKS5 with end-to-end TLS verification."""

    def __init__(
        self,
        host: str,
        port: int = 443,
        *,
        socks_host: str = DEFAULT_SOCKS_HOST,
        socks_port: int = DEFAULT_SOCKS_PORT,
        timeout: float = FETCH_CONNECT_TIMEOUT_S,
        context: ssl.SSLContext | None = None,
    ):
        eff_timeout = float(timeout) if _is_finite_positive(timeout) else FETCH_CONNECT_TIMEOUT_S
        eff_timeout = min(MAX_SOCKS_TIMEOUT_S, eff_timeout)
        super().__init__(
            host,
            port,
            timeout=eff_timeout,
            context=context if context is not None else _make_strict_ssl_context(),
        )
        self._socks_host = socks_host
        self._socks_port = socks_port
        self._tls_hostname = host

    def connect(self) -> None:
        raw = socks5_connect(
            self._socks_host,
            self._socks_port,
            self._tls_hostname,
            self.port,
            self.timeout if self.timeout is not None else FETCH_CONNECT_TIMEOUT_S,
        )
        try:
            self.sock = self._context.wrap_socket(raw, server_hostname=self._tls_hostname)
        except BaseException:
            try:
                raw.close()
            except OSError:
                pass
            raise


class WileyRateLimiter:
    """Thread-safe non-blocking rate limiter enforcing Wiley's spacing & 10-min cap."""

    def __init__(
        self,
        *,
        min_spacing_s: float = DEFAULT_MIN_SPACING_S,
        max_per_10min: int = DEFAULT_MAX_PER_10MIN,
        clock=time.monotonic,
    ):
        if (
            isinstance(min_spacing_s, bool)
            or not isinstance(min_spacing_s, (int, float))
            or not math.isfinite(min_spacing_s)
            or min_spacing_s < 0
        ):
            raise ValueError("invalid min_spacing_s")
        if isinstance(max_per_10min, bool) or not isinstance(max_per_10min, int) or max_per_10min < 1:
            raise ValueError("invalid max_per_10min")
        self.min_spacing_s = float(min_spacing_s)
        self.max_per_10min = max_per_10min
        self._clock = clock
        self._lock = threading.Lock()
        self._timestamps: deque[float] = deque()

    def try_acquire(self) -> bool:
        with self._lock:
            now = self._clock()
            cutoff = now - RATE_WINDOW_S
            while self._timestamps and self._timestamps[0] <= cutoff:
                self._timestamps.popleft()
            if len(self._timestamps) >= self.max_per_10min:
                return False
            if self._timestamps and (now - self._timestamps[-1]) < self.min_spacing_s:
                return False
            self._timestamps.append(now)
            return True


@dataclass
class WileyTdmConfig:
    mode: str = "off"                         # "off" | "on" | "auto"
    secretspec_bin: str = DEFAULT_SECRETSPEC_BIN
    socks_host: str = DEFAULT_SOCKS_HOST
    socks_port: int = DEFAULT_SOCKS_PORT
    state_dir: str = DEFAULT_STATE_DIR
    min_spacing_s: float = DEFAULT_MIN_SPACING_S
    max_per_10min: int = DEFAULT_MAX_PER_10MIN
    allow_cloud_llm: bool = False             # FIRECRAWL_ROUTER_WILEY_ALLOW_CLOUD_LLM=off
    pdftotext_bin: str = ""
    pdfinfo_bin: str = ""
    pdftotext_timeout: float = PDFTOTEXT_TIMEOUT
    pdfinfo_timeout: float = PDFINFO_TIMEOUT
    fetch_deadline_s: float = FETCH_DEADLINE_S
    total_budget_s: float = TOTAL_WILEY_BUDGET_S


def _env_str(env: Mapping[str, str], key: str) -> str | None:
    val = env.get(key)
    return val if isinstance(val, str) else None


def build_wiley_tdm(env: Mapping[str, str], log=sys.stderr) -> WileyTdm | None:
    """Build WileyTdm from env vars, or None when disabled/invalid (fail-closed)."""
    if not isinstance(env, Mapping):
        return None
    raw_mode = (_env_str(env, "FIRECRAWL_ROUTER_WILEY_TDM") or "off").strip().lower()
    if raw_mode not in VALID_WILEY_MODES:
        print(
            f"firecrawl-router: unknown FIRECRAWL_ROUTER_WILEY_TDM={sanitize_diagnostic(raw_mode, max_len=64)!r}; failing closed (off)",
            file=log,
            flush=True,
        )
        return None
    if raw_mode == "off":
        return None

    socks_host = (
        _env_str(env, "FIRECRAWL_ROUTER_WILEY_SOCKS_HOST")
        or _env_str(env, "FIRECRAWL_ROUTER_MIT_SOCKS_HOST")
        or DEFAULT_SOCKS_HOST
    ).strip()
    if not _is_loopback_ip(socks_host):
        print(
            f"firecrawl-router: non-loopback FIRECRAWL_ROUTER_WILEY_SOCKS_HOST={sanitize_diagnostic(socks_host, max_len=64)!r}; failing closed (off)",
            file=log,
            flush=True,
        )
        return None

    socks_port = _parse_int_clamped(
        _env_str(env, "FIRECRAWL_ROUTER_WILEY_SOCKS_PORT") or _env_str(env, "FIRECRAWL_ROUTER_MIT_SOCKS_PORT"),
        DEFAULT_SOCKS_PORT,
        1,
        65535,
    )

    if "FIRECRAWL_ROUTER_WILEY_SECRETSPEC_BIN" in env:
        secretspec_bin = (_env_str(env, "FIRECRAWL_ROUTER_WILEY_SECRETSPEC_BIN") or "").strip()
    elif "FIRECRAWL_ROUTER_OA_SECRETSPEC_BIN" in env:
        secretspec_bin = (_env_str(env, "FIRECRAWL_ROUTER_OA_SECRETSPEC_BIN") or "").strip()
    else:
        secretspec_bin = DEFAULT_SECRETSPEC_BIN
    if secretspec_bin and _has_forbidden_unicode(secretspec_bin):
        return None

    raw_state_dir = (_env_str(env, "FIRECRAWL_ROUTER_WILEY_STATE_DIR") or DEFAULT_STATE_DIR).strip()
    if not raw_state_dir or _has_forbidden_unicode(raw_state_dir):
        return None

    try:
        raw_sp_str = _env_str(env, "FIRECRAWL_ROUTER_WILEY_MIN_SPACING_S")
        raw_sp = float(raw_sp_str if raw_sp_str else DEFAULT_MIN_SPACING_S)
        min_spacing = (
            raw_sp
            if (math.isfinite(raw_sp) and MIN_SPACING_FLOOR_S <= raw_sp <= MAX_SPACING_CAP_S)
            else DEFAULT_MIN_SPACING_S
        )
    except (ValueError, OverflowError, TypeError):
        min_spacing = DEFAULT_MIN_SPACING_S

    max_per_10min = _parse_int_clamped(
        _env_str(env, "FIRECRAWL_ROUTER_WILEY_MAX_PER_10MIN"),
        DEFAULT_MAX_PER_10MIN,
        1,
        DEFAULT_MAX_PER_10MIN,
    )

    raw_llm = (_env_str(env, "FIRECRAWL_ROUTER_WILEY_ALLOW_CLOUD_LLM") or "off").strip().lower()
    if raw_llm not in VALID_ON_OFF:
        print(
            f"firecrawl-router: unknown FIRECRAWL_ROUTER_WILEY_ALLOW_CLOUD_LLM={sanitize_diagnostic(raw_llm, max_len=64)!r}; failing closed (off)",
            file=log,
            flush=True,
        )
        raw_llm = "off"

    pdftotext_bin = _resolve_bin(
        _env_str(env, "FIRECRAWL_ROUTER_WILEY_PDFTOTEXT_BIN")
        or _env_str(env, "FIRECRAWL_ROUTER_OA_PDFTOTEXT_BIN")
        or _env_str(env, "FIRECRAWL_ROUTER_MIT_PDFTOTEXT_BIN"),
        "pdftotext",
        "/opt/homebrew/bin/pdftotext",
    )
    if pdftotext_bin and _has_forbidden_unicode(pdftotext_bin):
        pdftotext_bin = ""
    pdfinfo_bin = _resolve_bin(
        _env_str(env, "FIRECRAWL_ROUTER_WILEY_PDFINFO_BIN")
        or _env_str(env, "FIRECRAWL_ROUTER_OA_PDFINFO_BIN")
        or _env_str(env, "FIRECRAWL_ROUTER_MIT_PDFINFO_BIN"),
        "pdfinfo",
        "/opt/homebrew/bin/pdfinfo",
    )
    if pdfinfo_bin and _has_forbidden_unicode(pdfinfo_bin):
        pdfinfo_bin = ""

    cfg = WileyTdmConfig(
        mode=raw_mode,
        secretspec_bin=secretspec_bin,
        socks_host=socks_host,
        socks_port=socks_port,
        state_dir=raw_state_dir,
        min_spacing_s=min_spacing,
        max_per_10min=max_per_10min,
        allow_cloud_llm=(raw_llm == "on"),
        pdftotext_bin=pdftotext_bin,
        pdfinfo_bin=pdfinfo_bin,
    )
    return WileyTdm(cfg, log=log)


class WileyTdm:
    """Opt-in Wiley TDM PDF API runtime over loopback SOCKS5."""

    def __init__(
        self,
        config: WileyTdmConfig,
        *,
        log=sys.stderr,
        reply_cls=None,
        socks_conn_factory=_Socks5HTTPSConnection,
        direct_conn_factory=_PinnedHTTPSConnection,
        resolver=resolve_global,
        clock=time.monotonic,
    ):
        self.config = config
        self.log = log
        self._reply_cls = reply_cls
        self._socks_conn_factory = socks_conn_factory
        self._direct_conn_factory = direct_conn_factory
        self._resolver = resolver
        self._clock = clock
        self._sem = threading.BoundedSemaphore(1)
        self._rate_limiter = WileyRateLimiter(
            min_spacing_s=config.min_spacing_s,
            max_per_10min=config.max_per_10min,
            clock=clock,
        )
        self._state_lock = threading.Lock()
        self._cooldown_until: float = 0.0
        self.key_state = (
            KeyState(
                lambda: load_secret_key(
                    self.config.secretspec_bin,
                    WILEY_SECRET_NAME,
                    WILEY_SECRET_REASON,
                    validator=SAFE_UUID_RE,
                    label="wiley-tdm",
                    log=self.log,
                )
            )
            if config.secretspec_bin
            else None
        )
        if self.enabled:
            self._ensure_private_state_dir()
            self.sweep_orphans()

    @property
    def enabled(self) -> bool:
        return self.config.mode in ("on", "auto")

    @property
    def allow_cloud_llm(self) -> bool:
        return self.config.allow_cloud_llm

    def _ensure_private_state_dir(self) -> bool:
        dir_fd = _open_private_dir_fd(self.config.state_dir, create=True)
        if dir_fd is None:
            return False
        try:
            os.close(dir_fd)
        except OSError:
            pass
        return True

    def sweep_orphans(self, min_age_s: float = ORPHAN_MIN_AGE_S) -> None:
        if not isinstance(min_age_s, (int, float)) or isinstance(min_age_s, bool) or not math.isfinite(min_age_s):
            return
        state_fd = _open_private_dir_fd(
            self.config.state_dir,
            create=False,
            require_no_group_world_write=True,
        )
        if state_fd is None:
            return
        now = time.time()
        uid = os.getuid()
        try:
            try:
                names = os.listdir(state_fd)
            except OSError:
                return
            for name in names:
                if not name.startswith("run-") or not _is_safe_basename(name):
                    continue
                try:
                    est = os.lstat(name, dir_fd=state_fd)
                    if (
                        stat.S_ISDIR(est.st_mode)
                        and not stat.S_ISLNK(est.st_mode)
                        and est.st_uid == uid
                        and now - est.st_mtime > min_age_s
                    ):
                        _rmtree_dir_fd(state_fd, name)
                except OSError:
                    pass
        finally:
            try:
                os.close(state_fd)
            except OSError:
                pass

    def _in_cooldown(self) -> bool:
        with self._state_lock:
            return self._clock() < self._cooldown_until

    def _set_cooldown(self, seconds: float) -> None:
        if not isinstance(seconds, (int, float)) or isinstance(seconds, bool) or not math.isfinite(seconds):
            return
        with self._state_lock:
            self._cooldown_until = max(self._cooldown_until, self._clock() + max(0.0, float(seconds)))

    def maybe_fetch(
        self,
        method: str,
        path: str,
        body: bytes | None,
        primary_reply,
        fallback_reason_str: str,
        reply_cls=None,
    ) -> tuple[object | None, str | None, str]:
        """Try Wiley TDM PDF API for failed Wiley scrapes. Fail-closed on any error."""
        rcls = reply_cls or self._reply_cls or type(primary_reply)
        if not self.enabled:
            return None, None, ""
        if not isinstance(method, str) or method != "POST":
            return None, None, ""
        if not isinstance(path, str) or len(path) > MAX_URL_LENGTH or _has_forbidden_unicode(path):
            return None, None, ""
        route = path.split("?", 1)[0].rstrip("/")
        if route not in SCRAPE_ROUTES:
            return None, None, ""
        try:
            req_doc = _parse_strict_json_bounded(body)
        except (ValueError, TypeError, UnicodeDecodeError, RecursionError):
            return None, None, ""
        if not isinstance(req_doc, dict) or not isinstance(req_doc.get("url"), str):
            return None, None, ""
        url = req_doc["url"]
        parsed = _validate_http_url(url)
        if parsed is None:
            return None, None, ""
        _, host, _ = parsed
        reason_str = fallback_reason_str if isinstance(fallback_reason_str, str) else ""
        if not needs_oa_fallback(url, host, req_doc, primary_reply, reason_str):
            return None, None, ""

        ident = extract_identifier(url)
        if ident is None or ident[0] != "doi":
            return None, None, ""
        doi = ident[1]
        if not isinstance(doi, str) or _has_forbidden_unicode(doi):
            return None, None, ""
        if not is_wiley_target(host, doi):
            return None, None, ""

        token = self.key_state.get() if self.key_state is not None else None
        if not isinstance(token, str) or not SAFE_UUID_RE.fullmatch(token):
            return None, None, "" if self.config.mode == "auto" else "no-token"
        if (
            not self.config.pdftotext_bin
            or _has_forbidden_unicode(self.config.pdftotext_bin)
            or not os.path.isfile(self.config.pdftotext_bin)
            or not os.access(self.config.pdftotext_bin, os.X_OK)
        ):
            return None, None, "pdftotext-missing"
        if self._in_cooldown():
            return None, None, "cooldown"
        if not self._sem.acquire(blocking=False):
            return None, None, "busy"
        try:
            if not self._rate_limiter.try_acquire():
                return None, None, "rate-limited"
            return self._execute_fetch(url, doi, token, req_doc, rcls)
        except Exception:  # noqa: BLE001 - fail closed unconditionally
            return None, None, "internal-error"
        finally:
            self._sem.release()

    def _execute_fetch(
        self,
        requested_url: str,
        doi: str,
        token: str,
        req_doc: dict,
        reply_cls,
    ) -> tuple[object | None, str | None, str]:
        if not self._ensure_private_state_dir():
            return None, None, "state-dir-invalid"
        total_budget = self.config.total_budget_s if _is_finite_positive(self.config.total_budget_s) else TOTAL_WILEY_BUDGET_S
        fetch_budget = self.config.fetch_deadline_s if _is_finite_positive(self.config.fetch_deadline_s) else FETCH_DEADLINE_S
        now = time.monotonic()
        deadline = now + total_budget
        fetch_deadline = min(deadline, now + fetch_budget)
        pdf_bytes, f_err = self._download_pdf(doi, token, fetch_deadline)
        if pdf_bytes is None:
            return None, None, _safe_reason_tag(f_err or "fetch-failed")
        return self._convert_and_build_reply(
            pdf_bytes=pdf_bytes,
            requested_url=requested_url,
            doi=doi,
            req_doc=req_doc,
            deadline=deadline,
            reply_cls=reply_cls,
        )

    def _socks_request(
        self,
        url: str,
        *,
        headers: dict[str, str],
        max_bytes: int,
        deadline: float,
    ) -> tuple[int, dict[str, str], bytes | None, str]:
        parsed = _validate_http_url(url)
        if parsed is None:
            return 0, {}, None, "invalid-url"
        scheme, host, port = parsed
        if scheme != "https" or port != 443:
            return 0, {}, None, "scheme-or-port"
        if not _validate_outbound_headers(headers):
            return 0, {}, None, "invalid-headers"
        if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or max_bytes <= 0:
            return 0, {}, None, "invalid-limit"
        if not isinstance(deadline, (int, float)) or isinstance(deadline, bool) or not math.isfinite(deadline):
            return 0, {}, None, "timeout"
        parts = urllib.parse.urlsplit(url)
        raw_path = parts.path or "/"
        target = urllib.parse.quote(raw_path, safe="/:@!$&'()*+,;=-._~%")
        if parts.query:
            target = f"{target}?{urllib.parse.quote(parts.query, safe='/:@!$&\'()*+,;=-._~%?')}"
        try:
            if _has_forbidden_unicode(target):
                return 0, {}, None, "invalid-url"
            target.encode("ascii")
        except UnicodeEncodeError:
            return 0, {}, None, "invalid-url"
        rem = deadline - time.monotonic()
        if rem <= 0.1:
            return 0, {}, None, "timeout"
        conn = None
        try:
            conn = self._socks_conn_factory(
                host,
                443,
                socks_host=self.config.socks_host,
                socks_port=self.config.socks_port,
                timeout=min(FETCH_CONNECT_TIMEOUT_S, rem),
                context=_make_strict_ssl_context(),
            )
            conn.request("GET", target, headers=headers)
            resp = conn.getresponse()
            resp_headers, hdr_ok = _collect_response_headers(list(resp.getheaders()))
            if not hdr_ok:
                return 0, {}, None, "invalid-headers"
            status = resp.status
            if isinstance(status, bool) or not isinstance(status, int) or not (100 <= status <= 599):
                return 0, {}, None, "socks-error"
            if 300 <= status < 400:
                resp.read(1024)
                return status, resp_headers, b"", ""
            data, err = _read_bounded_response(resp, conn, max_bytes, deadline)
            return status, resp_headers, data, err
        except (OSError, http.client.HTTPException, ssl.SSLError, ValueError):
            return 0, {}, None, "socks-error"
        finally:
            if conn is not None:
                try:
                    conn.close()
                except OSError:
                    pass

    def _download_pdf(self, doi: str, token: str, deadline: float) -> tuple[bytes | None, str]:
        if not isinstance(doi, str) or not doi or _has_forbidden_unicode(doi):
            return None, "invalid-doi"
        if normalize_doi(doi, already_unquoted=True) is None:
            return None, "invalid-doi"
        if not isinstance(token, str) or not SAFE_UUID_RE.fullmatch(token):
            return None, "invalid-token"
        if not isinstance(deadline, (int, float)) or isinstance(deadline, bool) or not math.isfinite(deadline):
            return None, "timeout"

        encoded_doi = urllib.parse.quote(doi, safe="")
        cur_url = f"https://{WILEY_API_HOST}{WILEY_API_PREFIX}{encoded_doi}"
        left_wiley_api = False

        for hop in range(MAX_REDIRECTS + 1):
            parsed = _validate_http_url(cur_url)
            if parsed is None:
                return None, "invalid-url"
            scheme, host, port = parsed
            if scheme != "https" or port != 443:
                return None, "scheme-or-port"
            is_wiley_api = (hop == 0 and host == WILEY_API_HOST)
            base_headers = {
                "User-Agent": WILEY_USER_AGENT,
                "Accept": "application/pdf",
                "Accept-Encoding": "identity",
            }
            if is_wiley_api:
                headers = dict(base_headers)
                headers["Wiley-TDM-Client-Token"] = token
                status, resp_hdrs, data, err = self._socks_request(
                    cur_url,
                    headers=headers,
                    max_bytes=MAX_PDF_BYTES,
                    deadline=deadline,
                )
            elif host == WILEY_API_HOST:
                if left_wiley_api:
                    return None, "redirect-back-to-api"
                # Redirect stayed on api.wiley.com: strip token unconditionally, stay on SOCKS5
                headers = _strip_sensitive_headers(base_headers, cross_origin=False)
                status, resp_hdrs, data, err = self._socks_request(
                    cur_url,
                    headers=headers,
                    max_bytes=MAX_PDF_BYTES,
                    deadline=deadline,
                )
            else:
                left_wiley_api = True
                # Presigned redirect off api.wiley.com: token & sensitive headers stripped, SSRF pinned
                headers = _strip_sensitive_headers(base_headers, cross_origin=True)
                status, resp_hdrs, data, err = _OA._pinned_https_request(
                    cur_url,
                    headers=headers,
                    max_bytes=MAX_PDF_BYTES,
                    deadline=deadline,
                    conn_factory=self._direct_conn_factory,
                    resolver=self._resolver,
                )

            if err:
                if err in ("socks-error", "fetch-error", "fetch-timeout", "network-error", "timeout"):
                    self._set_cooldown(WILEY_5XX_COOLDOWN_S)
                return None, err

            if status in (301, 302, 303, 307, 308):
                raw_loc = resp_hdrs.get("location")
                if not isinstance(raw_loc, str):
                    return None, "too-many-redirects"
                if len(raw_loc) > MAX_URL_LENGTH or "\\" in raw_loc or _has_forbidden_unicode(raw_loc):
                    return None, "invalid-url"
                loc = raw_loc.strip(" ")
                if not loc or hop >= MAX_REDIRECTS:
                    return None, "too-many-redirects"
                next_url = urllib.parse.urljoin(cur_url, loc)
                if _validate_http_url(next_url) is None:
                    return None, "invalid-url"
                cur_url = next_url
                continue

            if status == 401:
                if is_wiley_api and self.key_state is not None:
                    self.key_state.disable_for(WILEY_401_COOLDOWN_S)
                    return None, "unauthorized"
                return None, "redirect-unauthorized"
            if status == 403:
                self._set_cooldown(WILEY_403_COOLDOWN_S)
                return None, "access-denied"
            if status == 404:
                return None, "unknown-doi"
            if status == 429:
                self._set_cooldown(WILEY_429_COOLDOWN_S)
                return None, "upstream-429"
            if status != 200 or data is None:
                if status >= 500:
                    self._set_cooldown(WILEY_5XX_COOLDOWN_S)
                return None, f"http-{status}"

            if len(data) > MAX_PDF_BYTES:
                return None, "oa-too-large"
            ct = (resp_hdrs.get("content-type") or "").split(";", 1)[0].strip().lower()
            if ct and ct not in ("application/pdf", "application/octet-stream"):
                return None, "not-pdf"
            if not data.startswith(b"%PDF-"):
                return None, "not-pdf-magic"
            if b"%%EOF" not in data[-4096:]:
                return None, "corrupt-pdf"
            return data, ""

        return None, "too-many-redirects"

    def _read_pdfinfo(self, pdf_path: str, env: dict[str, str], deadline: float) -> tuple[int | None, str]:
        if (
            not self.config.pdfinfo_bin
            or _has_forbidden_unicode(self.config.pdfinfo_bin)
            or not os.path.isfile(self.config.pdfinfo_bin)
            or not os.access(self.config.pdfinfo_bin, os.X_OK)
        ):
            return None, ""
        left = deadline - time.monotonic()
        if left <= 0.2:
            return None, ""
        cfg_timeout = self.config.pdfinfo_timeout if _is_finite_positive(self.config.pdfinfo_timeout) else PDFINFO_TIMEOUT
        res = run_bounded(
            [self.config.pdfinfo_bin, "-enc", "UTF-8", "--", pdf_path],
            env=env,
            timeout=min(cfg_timeout, left),
            max_stdout=MAX_PDFINFO_STDOUT_BYTES,
            kill_on_stdout_cap=True,
        )
        if res.timed_out or res.returncode != 0:
            return None, ""
        num_pages = None
        title = ""
        for line in res.stdout.decode("utf-8", "replace").splitlines():
            key, sep, val = line.partition(":")
            if not sep:
                continue
            k = key.strip().lower()
            v = val.strip()
            if k == "pages" and v.isdigit():
                num_pages = int(v)
            elif k == "title" and v:
                cleaned = CONTROL_CHARS_RE.sub("", v)
                title = _strip_forbidden_unicode(cleaned)[:300]
        return num_pages, title

    def _convert_and_build_reply(
        self,
        *,
        pdf_bytes: bytes,
        requested_url: str,
        doi: str,
        req_doc: dict,
        deadline: float,
        reply_cls,
    ) -> tuple[object | None, str | None, str]:
        state_fd: int | None = None
        run_fd: int | None = None
        run_name: str | None = None
        try:
            if (
                not self.config.pdftotext_bin
                or _has_forbidden_unicode(self.config.pdftotext_bin)
                or not os.path.isfile(self.config.pdftotext_bin)
                or not os.access(self.config.pdftotext_bin, os.X_OK)
            ):
                return None, None, "pdftotext-missing"
            if not isinstance(pdf_bytes, (bytes, bytearray, memoryview)) or len(pdf_bytes) == 0:
                return None, None, "artifact-empty"
            if len(pdf_bytes) > MAX_PDF_BYTES:
                return None, None, "artifact-too-large"

            state_fd = _open_private_dir_fd(
                self.config.state_dir,
                create=True,
                require_no_group_world_write=True,
            )
            if state_fd is None:
                return None, None, "state-dir-invalid"

            for _ in range(16):
                cand_name = f"run-{secrets.token_hex(12)}"
                try:
                    os.mkdir(cand_name, 0o700, dir_fd=state_fd)
                    run_name = cand_name
                    break
                except FileExistsError:
                    continue
            if run_name is None:
                return None, None, "state-dir-invalid"

            run_flags = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
            run_fd = os.open(run_name, run_flags, dir_fd=state_fd)
            rst = os.fstat(run_fd)
            if not stat.S_ISDIR(rst.st_mode) or rst.st_uid != os.getuid():
                return None, None, "state-dir-invalid"
            os.fchmod(run_fd, 0o700)

            run_dir = os.path.join(self.config.state_dir, run_name)
            env = scrubbed_env(include_ssh_auth_sock=False, tmpdir=run_dir, home=run_dir)
            _atomic_write_dir_fd(run_fd, "article.pdf", bytes(pdf_bytes), mode=0o600)
            verified_path, err = _safe_stat_pdf_dir_fd(run_fd, run_dir, "article.pdf", MAX_PDF_BYTES)
            if verified_path is None:
                return None, None, err

            left = deadline - time.monotonic()
            if left <= 0.2:
                return None, None, "budget-timeout"
            max_pages = requested_pdf_max_pages(req_doc)
            cfg_timeout = (
                self.config.pdftotext_timeout
                if _is_finite_positive(self.config.pdftotext_timeout)
                else PDFTOTEXT_TIMEOUT
            )
            res = run_bounded(
                [
                    self.config.pdftotext_bin,
                    "-q",
                    "-enc",
                    "UTF-8",
                    "-nopgbrk",
                    "-l",
                    str(max_pages),
                    "--",
                    verified_path,
                    "-",
                ],
                env=env,
                timeout=min(cfg_timeout, left),
                max_stdout=MAX_MARKDOWN_BYTES + 1,
                kill_on_stdout_cap=True,
            )
            if res.timed_out:
                return None, None, "pdftotext-timeout"
            if res.returncode != 0 and not res.stdout_truncated:
                return None, None, "pdftotext-failed"
            md, dec_trunc = _decode_capped_utf8(res.stdout, MAX_MARKDOWN_BYTES)
            md = _strip_forbidden_unicode(md, allow_newlines=True, allow_tabs=True)
            truncated = dec_trunc or res.stdout_truncated
            if not md.strip():
                return None, None, "pdftotext-empty"
            num_pages, doc_title = self._read_pdfinfo(verified_path, env, deadline)

            safe_source_url = redact_url(requested_url)
            safe_api_url = f"https://{WILEY_API_HOST}{WILEY_API_PREFIX}{urllib.parse.quote(doi, safe='')}"
            metadata: dict[str, object] = {
                "sourceURL": safe_source_url,
                "url": safe_api_url,
                "statusCode": 200,
                "contentType": "application/pdf",
                "proxyUsed": "wiley-tdm",
                "doi": _strip_forbidden_unicode(doi),
            }
            if doc_title:
                metadata["title"] = doc_title
            if num_pages is not None:
                metadata["numPages"] = num_pages

            warn_parts = [
                "Served via official MIT-IP Wiley TDM PDF API (api.wiley.com); "
                "subject to Wiley TDM Terms of Use (non-commercial research; do not redistribute)."
            ]
            if truncated:
                warn_parts.append("Extracted content truncated to 2 MiB.")
            if num_pages is not None and num_pages > max_pages:
                warn_parts.append(f"PDF truncated to first {max_pages} of {num_pages} pages.")

            payload = json.dumps(
                {
                    "success": True,
                    "data": {
                        "markdown": md,
                        "warning": " ".join(warn_parts),
                        "metadata": metadata,
                    },
                },
                allow_nan=False,
            ).encode("utf-8")
            headers = {
                "Content-Type": "application/json",
                "X-Firecrawl-Backend": "wiley-tdm",
            }
            return reply_cls(200, headers, payload), "wiley-tdm", f"wiley-tdm {num_pages or '?'}pp"
        finally:
            if run_fd is not None:
                try:
                    os.close(run_fd)
                except OSError:
                    pass
            if state_fd is not None:
                if run_name is not None:
                    _rmtree_dir_fd(state_fd, run_name)
                try:
                    os.close(state_fd)
                except OSError:
                    pass


def main(argv: list[str] | None = None) -> int:
    """Module CLI entrypoint handling help cleanly and KeyboardInterrupt as exit 130."""
    parser = argparse.ArgumentParser(
        prog="firecrawl_wiley_tdm",
        description="Opt-in Wiley TDM PDF API lane library for firecrawl-router.",
    )
    try:
        parser.parse_args(argv)
    except KeyboardInterrupt:
        return 130
    except SystemExit as exc:
        code = exc.code
        if isinstance(code, int):
            return code
        return 2
    print("firecrawl_wiley_tdm is a library module loaded by firecrawl-router.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        raise SystemExit(130) from None
