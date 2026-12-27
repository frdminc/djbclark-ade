#!/usr/bin/env python3
"""Mechanical checks for a `research` run folder. Standard library only.

    research_check.py fetch  <source_id> <url> <run> [--via-proxy]
                                                       save sources/<source_id>.txt; with RESEARCH_EZPROXY_PREFIX set
                                                       (EZproxy-style prefix) a paywalled page is retried via the proxy;
                                                       prints the HTTP status and final URL of every hop
    research_check.py quotes <run> [--no-update]        every quote occurs in its saved source
    research_check.py numbers <run>                     every number in report.md occurs in a local or cited-sibling quote
    research_check.py refs   <run>                      DOI / arXiv / PMID resolve; titles match
    research_check.py gate   <run> [--min-rows N] [--min-families M]
                                                       excerpt rows (kind "excerpt", or a source whose header says
                                                       "search-result excerpt") are leads and do not count
    research_check.py claims <run>                      every [E####] in report.md exists in this run or a sibling under the parent; ids unique per run; cited excerpt rows noted; cross-run bare ids resolve via sibling evidence; prefer [slug/E####]
    research_check.py all    <run> [--offline]          quotes, numbers, claims, gate, refs
    research_check.py probe  --brief                    print the search-preflight brief to dispatch to a route
    research_check.py probe  <report-file>...           each route's reply proves a live web search and page open
                                                       (exit 1 if any route has no working search)

<run> is the run folder (research/<slug>). Exit 0 when every check passes,
1 when a check fails, 2 on usage or I/O errors. `numbers` is an existence
check: it proves a figure was quoted somewhere, not that it is right.
"""
from __future__ import annotations

import html
import http.client
import http.cookiejar
import io
import json
import math
import os
import re
import secrets
import shutil
import ssl
import stat
import subprocess
import sys
import tempfile
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, NoReturn

USER_AGENT = "research-skill-check/1.0 (+https://github.com/djbclark/site-djbclark)"
ID_RE = re.compile(
    r"(?:\[\^?|\(#)((?:[A-Za-z0-9._-]+[/:])?E\d{4,})[\]\)]"
)  # [E0001], [^E0001], (#E0001), or namespaced [slug/E0001] / [slug:E0001]
SUP_RE = re.compile(r"<sup>.*?</sup>")  # numbered citation superscripts carry no figures
NUM_RE = re.compile(r"(?<![\w.])[-+]?\d[\d,]*(?:\.\d+)?%?")
SOURCE_ID_RE = re.compile(r"[A-Za-z0-9_.-]+")
DOI_RE = re.compile(r"10\.\d{4,9}/[^\s?#\x00-\x1f\x7f]+")
ARXIV_RE = re.compile(r"[A-Za-z0-9._/-]+")
PMID_RE = re.compile(r"\d+")
EMAIL_RE = re.compile(r"[^\s@<>,;\x00-\x1f\x7f]+@[^\s@<>,;\x00-\x1f\x7f]+\.[^\s@<>,;\x00-\x1f\x7f]+")
MIN_ROWS_DEFAULT = 6
MIN_FAMILIES_DEFAULT = 2

MAX_EVIDENCE_BYTES = 16 * 1024 * 1024
MAX_EVIDENCE_LINE_BYTES = 2 * 1024 * 1024
MAX_SOURCE_BYTES = 16 * 1024 * 1024
MAX_REPORT_BYTES = 8 * 1024 * 1024
MAX_PROBE_BYTES = 1024 * 1024
MAX_HTTP_BYTES = 32 * 1024 * 1024
MAX_API_JSON_BYTES = 4 * 1024 * 1024
MAX_PDF_TEXT_BYTES = 16 * 1024 * 1024
MAX_SUBPROCESS_STDERR_BYTES = 64 * 1024
MAX_EXCERPT_HEAD_BYTES = 4096
MAX_REDIRECTS = 5
MAX_TIMEOUT_SECONDS = 120.0
PDFTOTEXT_TIMEOUT_SECONDS = 30
MAX_SIBLINGS = 500
MAX_SOURCE_ID_LEN = 128
MAX_INT_OPT = 1_000_000
_HTTP_CHUNK_BYTES = 65536


# ---------- diagnostic sanitization (shared lib/ade_diag_redact.py) ----------

_RESOLVED_FILE = Path(__file__).resolve()
_LIB_DIR = str(_RESOLVED_FILE.parents[3] / "lib") if len(_RESOLVED_FILE.parents) > 3 else ""


def _candidate_lib_dirs() -> list[str]:
    dirs: list[str] = [_LIB_DIR] if _LIB_DIR else []
    try:
        skill_dir = _RESOLVED_FILE.parents[1]
        marker = skill_dir / ".skill-everywhere"
        if marker.is_file() and not marker.is_symlink():
            first_line = marker.read_text(encoding="utf-8", errors="ignore").splitlines()[0].strip()
            if first_line.startswith("source="):
                src_raw = first_line[len("source="):].strip()
                if src_raw and "\x00" not in src_raw:
                    src_resolved = Path(src_raw).resolve()
                    if len(src_resolved.parents) > 1:
                        dirs.append(str(src_resolved.parents[1] / "lib"))
    except (OSError, IndexError, ValueError):
        pass
    ade_root = os.environ.get("ADE_ROOT", "").strip()
    if ade_root and "\x00" not in ade_root and os.path.isabs(ade_root):
        dirs.append(str(Path(ade_root) / "lib"))
    return dirs


def _fallback_sanitize_diagnostic(
    text: object,
    *,
    max_len: int | None = None,
    single_line: bool = True,
) -> str:
    """Minimal fallback sanitizer when copied outside the repository without lib/ade_diag_redact.py."""
    if isinstance(max_len, bool) or (max_len is not None and not isinstance(max_len, int)):
        raise TypeError("max_len must be an int or None")
    if max_len is not None and max_len <= 0:
        return ""
    if text is None:
        return ""
    s = bytes(text).decode("utf-8", errors="replace") if isinstance(text, (bytes, bytearray)) else str(text)
    s = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", s)
    s = s.replace("\r\n", "\n").replace("\r", "\n")
    s = re.sub(
        r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069\ud800-\udfff]",
        "",
        s,
    )
    def _redact_quoted_or_raw(m: re.Match[str]) -> str:
        prefix, val = m.group(1), m.group(2)
        if val and val[0] in "\"'":
            q = val[0]
            return f"{prefix}{q}[REDACTED]{q}"
        return f"{prefix}[REDACTED]"

    if "://" in s and "@" in s:
        s = re.sub(r"(?i)([a-z][a-z0-9+.-]{0,15}://)[^/\s@]+@", r"\1[REDACTED]@", s)
    s = re.sub(
        r"""(?i)(Bearer[ \t]+)("(?:\\[^\r\n]|[^"\\\r\n])*\\?"?|'(?:\\[^\r\n]|[^'\\\r\n])*\\?'?|[^\s"']+)""",
        _redact_quoted_or_raw,
        s,
    )
    s = re.sub(r"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{16,}|sk-[A-Za-z0-9_-]{16,})", "[REDACTED]", s)
    s = re.sub(
        r"""(?i)((?:token|secret|password|api[-_]?key)["']?[ \t]*[:=][ \t]*)("(?:\\[^\r\n]|[^"\\\r\n])*\\?"?|'(?:\\[^\r\n]|[^'\\\r\n])*\\?'?|[^\s,;}"'\]]+)""",
        _redact_quoted_or_raw,
        s,
    )
    if single_line:
        s = re.sub(r"\s+", " ", s).strip()
    if max_len is not None and len(s) > max_len:
        s = s[: max(0, max_len - 3)] + "..." if max_len >= 3 else s[:max_len]
    return s


if _LIB_DIR and Path(_LIB_DIR, "ade_diag_redact.py").is_file() and _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)

try:
    from ade_diag_redact import (
        DEFAULT_MAX_LEN as MAX_DIAGNOSTIC_LEN,
        sanitize_diagnostic as _shared_sanitize_diagnostic,
    )
except ImportError:
    MAX_DIAGNOSTIC_LEN = 512
    _shared_sanitize_diagnostic = _fallback_sanitize_diagnostic  # type: ignore[assignment]
    for _cand in _candidate_lib_dirs():
        if _cand != _LIB_DIR and Path(_cand, "ade_diag_redact.py").is_file():
            if _cand not in sys.path:
                sys.path.insert(0, _cand)
            try:
                from ade_diag_redact import (
                    DEFAULT_MAX_LEN as MAX_DIAGNOSTIC_LEN,
                    sanitize_diagnostic as _shared_sanitize_diagnostic,
                )
                break
            except ImportError:
                pass


def sanitize_diagnostic(value: object, max_len: int | None = None) -> str:
    """Delegate diagnostic redaction and sanitization to lib/ade_diag_redact.py."""
    return _shared_sanitize_diagnostic(value, max_len=max_len, single_line=True)


# ---------- helpers ----------

def die(msg: str, code: int = 2) -> NoReturn:
    print(f"error: {sanitize_diagnostic(msg, max_len=MAX_DIAGNOSTIC_LEN)}", file=sys.stderr)
    sys.exit(code)


def _reject_json_constant(value: str) -> NoReturn:
    raise ValueError(f"invalid JSON constant: {value}")


def _validate_cli_path(raw: str, label: str = "path") -> str:
    if not raw or "\x00" in raw:
        die(f"invalid {label}")
    return raw


def _validate_source_id(sid: str) -> bool:
    if not sid or len(sid) > MAX_SOURCE_ID_LEN:
        return False
    if sid in (".", "..") or "/" in sid or "\\" in sid or "\x00" in sid:
        return False
    return bool(SOURCE_ID_RE.fullmatch(sid))


def _open_dir_nofollow(path: Path) -> int:
    raw = str(path)
    if not raw or "\x00" in raw:
        raise OSError("invalid directory path")
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    return os.open(raw, flags)


def _read_fd_bounded(fd: int, max_bytes: int, label: str, *, allow_truncate: bool = False) -> bytes:
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        raise OSError(f"{label} is not a regular file")
    if not allow_truncate and st.st_size > max_bytes:
        raise OSError(f"{label} exceeds {max_bytes} byte limit")
    chunks: list[bytes] = []
    total = 0
    while True:
        remaining = max_bytes - total
        if allow_truncate and remaining <= 0:
            break
        read_size = min(_HTTP_CHUNK_BYTES, remaining if allow_truncate else remaining + 1)
        chunk = os.read(fd, read_size)
        if not chunk:
            break
        total += len(chunk)
        if not allow_truncate and total > max_bytes:
            raise OSError(f"{label} exceeds {max_bytes} byte limit")
        chunks.append(chunk)
    return b"".join(chunks)


def _read_file_bytes(
    path: Path,
    max_bytes: int,
    *,
    dir_fd: int | None = None,
    name: str | None = None,
    allow_truncate: bool = False,
) -> bytes:
    target = name if dir_fd is not None and name is not None else str(path)
    if not target or "\x00" in target:
        raise OSError("invalid file path")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(target, flags, dir_fd=dir_fd) if dir_fd is not None else os.open(target, flags)
    try:
        return _read_fd_bounded(fd, max_bytes, str(path), allow_truncate=allow_truncate)
    finally:
        os.close(fd)


def _read_text_file(
    path: Path,
    max_bytes: int,
    *,
    errors: str = "strict",
    dir_fd: int | None = None,
    name: str | None = None,
    allow_truncate: bool = False,
) -> str:
    data = _read_file_bytes(path, max_bytes, dir_fd=dir_fd, name=name, allow_truncate=allow_truncate)
    return data.decode("utf-8", errors=errors)


def _write_all_fd(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    while written < len(view):
        n = os.write(fd, view[written:])
        if n <= 0:
            raise OSError("short write")
        written += n


def _atomic_write_bytes(path: Path, data: bytes, mode: int = 0o600) -> None:
    raw = str(path)
    if not raw or "\x00" in raw or not path.name or path.name in (".", ".."):
        raise OSError("invalid output path")
    parent = path.parent if str(path.parent) else Path(".")
    dir_fd = _open_dir_nofollow(parent)
    tmp_name = ""
    try:
        create_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        fd = -1
        for _ in range(16):
            cand = f".{path.name}.{secrets.token_hex(8)}.tmp"
            try:
                fd = os.open(cand, create_flags, mode, dir_fd=dir_fd)
                tmp_name = cand
                break
            except FileExistsError:
                continue
        if fd < 0:
            raise OSError("failed to create unique temporary file")
        try:
            os.fchmod(fd, mode)
            _write_all_fd(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        try:
            st = os.lstat(path.name, dir_fd=dir_fd)
        except FileNotFoundError:
            st = None
        if st is not None:
            if stat.S_ISLNK(st.st_mode):
                raise OSError(f"refusing to overwrite symlink {path}")
            if not stat.S_ISREG(st.st_mode):
                raise OSError(f"refusing to overwrite non-regular file {path}")
        os.replace(tmp_name, path.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        tmp_name = ""
        os.fsync(dir_fd)
    finally:
        if tmp_name:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
        os.close(dir_fd)


def _atomic_write_text(path: Path, text: str, mode: int = 0o600) -> None:
    _atomic_write_bytes(path, text.encode("utf-8"), mode=mode)


def _read_source_text(
    run: Path,
    sid: str,
    max_bytes: int = MAX_SOURCE_BYTES,
    *,
    allow_truncate: bool = False,
) -> str | None:
    if not _validate_source_id(sid):
        return None
    sources_dir = run / "sources"
    try:
        dir_fd = _open_dir_nofollow(sources_dir)
    except OSError:
        return None
    try:
        return _read_text_file(
            sources_dir / f"{sid}.txt",
            max_bytes,
            errors="replace",
            dir_fd=dir_fd,
            name=f"{sid}.txt",
            allow_truncate=allow_truncate,
        )
    except (OSError, UnicodeDecodeError):
        return None
    finally:
        os.close(dir_fd)


def polite_email() -> str | None:
    for var in ("PAPER_SEARCH_MCP_UNPAYWALL_EMAIL", "UNPAYWALL_EMAIL", "RESEARCH_CONTACT_EMAIL"):
        v = os.environ.get(var)
        if v:
            cleaned = v.strip()
            if EMAIL_RE.fullmatch(cleaned):
                return cleaned
    return None


def load_evidence(run: Path) -> list[dict[str, Any]]:
    path = run / "evidence.jsonl"
    try:
        raw = _read_text_file(path, MAX_EVIDENCE_BYTES, errors="strict")
    except FileNotFoundError:
        die(f"{path} not found")
    except (OSError, UnicodeDecodeError) as exc:
        die(f"cannot read {path}: {exc}")
    rows: list[dict[str, Any]] = []
    with io.StringIO(raw, newline=None) as stream:
        for n, line in enumerate(stream, 1):
            line = line.strip()
            if not line:
                continue
            if len(line.encode("utf-8")) > MAX_EVIDENCE_LINE_BYTES:
                die(f"{path}:{n}: line exceeds {MAX_EVIDENCE_LINE_BYTES} byte limit")
            try:
                row = json.loads(line, parse_constant=_reject_json_constant)
            except (json.JSONDecodeError, ValueError, RecursionError) as exc:
                die(f"{path}:{n}: bad JSON ({exc})")
            if (
                not isinstance(row, dict)
                or not isinstance(row.get("id"), str)
                or not row["id"].strip()
                or any(c in row["id"] for c in ("\x00", "\r", "\n"))
            ):
                die(f"{path}:{n}: row is not an object with a valid string id")
            row["_line"] = n
            rows.append(row)
    return rows


def save_evidence(run: Path, rows: list[dict[str, Any]]) -> None:
    path = run / "evidence.jsonl"
    encoded_lines: list[bytes] = []
    total_bytes = 0
    for row in rows:
        clean = {k: v for k, v in row.items() if not k.startswith("_")}
        try:
            encoded_line = json.dumps(clean, ensure_ascii=False, allow_nan=False).encode("utf-8")
        except (TypeError, ValueError) as exc:
            die(f"cannot serialize {path}: {exc}")
        if len(encoded_line) > MAX_EVIDENCE_LINE_BYTES:
            die(f"cannot write {path}: evidence line exceeds {MAX_EVIDENCE_LINE_BYTES} byte limit")
        line_bytes = encoded_line + b"\n"
        total_bytes += len(line_bytes)
        if total_bytes > MAX_EVIDENCE_BYTES:
            die(f"cannot write {path}: evidence exceeds {MAX_EVIDENCE_BYTES} byte limit")
        encoded_lines.append(line_bytes)
    try:
        _atomic_write_bytes(path, b"".join(encoded_lines), mode=0o600)
    except OSError as exc:
        die(f"cannot write {path}: {exc}")


def normalise(text: str) -> str:
    """Case-fold, unify quotes/dashes/ligatures, drop soft hyphens, collapse whitespace."""
    text = unicodedata.normalize("NFKC", text)
    table = {
        "‘": "'", "’": "'", "“": '"', "”": '"',
        "–": "-", "—": "-", "−": "-", " ": " ",
        "­": "", "…": "...",
    }
    text = text.translate({ord(k): v for k, v in table.items()})
    text = text.casefold()
    return re.sub(r"\s+", " ", text).strip()


def normalise_source(text: str) -> tuple[str, str]:
    """Return (plain, dehyphenated) normalised forms of a source text."""
    plain = normalise(text)
    dehyph = normalise(re.sub(r"-\s*\n\s*", "", text))
    return plain, dehyph


class _TextExtractor(HTMLParser):
    SKIP = {"script", "style", "noscript", "svg", "head"}
    BLOCK = {"p", "div", "br", "li", "h1", "h2", "h3", "h4", "h5", "h6", "tr", "section", "article", "td", "th", "pre", "blockquote"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in self.SKIP:
            self._skip += 1
        elif tag in self.BLOCK:
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if tag in self.SKIP and self._skip:
            self._skip -= 1
        elif tag in self.BLOCK:
            self.parts.append("\n")

    def handle_data(self, data):
        if not self._skip:
            self.parts.append(data)


def html_to_text(raw: str) -> str:
    p = _TextExtractor()
    p.feed(raw)
    p.close()
    text = html.unescape("".join(p.parts))
    text = re.sub(r"[ \t]+", " ", text)
    return re.sub(r"\n{3,}", "\n\n", text).strip()


_COOKIES = http.cookiejar.CookieJar()
_SENSITIVE_REDIRECT_HEADERS = frozenset({
    "authorization",
    "proxy-authorization",
    "cookie",
    "cookie2",
    "x-api-key",
    "x-auth-token",
    "private-token",
    "x-ovh-consumer",
    "x-ovh-application",
    "x-ovh-signature",
})


def _validate_http_url(url: str) -> urllib.parse.SplitResult:
    if not isinstance(url, str) or not url:
        raise ValueError("URL must be a non-empty string")
    if any(ord(c) <= 0x1F or ord(c) == 0x7F or c.isspace() or c == "\\" for c in url):
        raise ValueError("URL contains disallowed control characters, whitespace, or backslash")
    parts = urllib.parse.urlsplit(url)
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"unsupported URL scheme: {scheme or '(empty)'}")
    if not parts.hostname:
        raise ValueError("URL is missing a hostname")
    try:
        _ = parts.port
    except ValueError as exc:
        raise ValueError("URL contains an invalid port") from exc
    if parts.username is not None or parts.password is not None:
        raise ValueError("refusing URL containing embedded credentials")
    return parts


def _origin_tuple(parts: urllib.parse.SplitResult) -> tuple[str, str, int]:
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    port = parts.port if parts.port is not None else (443 if scheme == "https" else 80)
    return (scheme, host, port)


def _tls_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, max_redirects: int = MAX_REDIRECTS) -> None:
        super().__init__()
        self._remaining = max_redirects

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if self._remaining <= 0:
            raise urllib.error.HTTPError(
                req.full_url, code, "too many redirects", headers, fp
            )
        self._remaining -= 1
        try:
            old_parts = _validate_http_url(req.full_url)
            new_parts = _validate_http_url(newurl)
        except ValueError as exc:
            raise urllib.error.URLError(f"refused redirect: {sanitize_diagnostic(exc)}") from exc
        if old_parts.scheme.lower() == "https" and new_parts.scheme.lower() == "http":
            raise urllib.error.URLError("refusing HTTPS-to-HTTP redirect downgrade")
        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is None:
            return None
        same_origin = _origin_tuple(old_parts) == _origin_tuple(new_parts)
        for hdr_dict in (new_req.headers, new_req.unredirected_hdrs):
            for key in list(hdr_dict.keys()):
                low = key.lower()
                if low in ("authorization", "proxy-authorization", "cookie", "cookie2"):
                    hdr_dict.pop(key, None)
                elif not same_origin and low in _SENSITIVE_REDIRECT_HEADERS:
                    hdr_dict.pop(key, None)
        return new_req


def _build_http_opener(*, use_cookies: bool = False, max_redirects: int = MAX_REDIRECTS) -> urllib.request.OpenerDirector:
    opener = urllib.request.OpenerDirector()
    opener.add_handler(urllib.request.ProxyHandler())
    opener.add_handler(urllib.request.UnknownHandler())
    opener.add_handler(urllib.request.HTTPHandler())
    opener.add_handler(urllib.request.HTTPSHandler(context=_tls_context()))
    if use_cookies:
        opener.add_handler(urllib.request.HTTPCookieProcessor(_COOKIES))
    opener.add_handler(_SafeRedirectHandler(max_redirects=max_redirects))
    opener.add_handler(urllib.request.HTTPErrorProcessor())
    opener.add_handler(urllib.request.HTTPDefaultErrorHandler())
    return opener


def http_get(
    url: str,
    accept: str = "*/*",
    timeout: float = 60,
    *,
    max_bytes: int = MAX_HTTP_BYTES,
    use_cookies: bool = False,
) -> tuple[bytes, str, int, str]:
    """GET with strict URL/TLS/redirect validation and bounded reads. Returns
    body, content type, the final HTTP status and the final URL after redirects."""
    _validate_http_url(url)
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout must be a finite positive number")
    eff_timeout = min(float(timeout), MAX_TIMEOUT_SECONDS)
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
        raise ValueError("max_bytes must be a positive integer")
    if any(c in accept for c in ("\r", "\n", "\x00")):
        raise ValueError("Accept header contains control characters")
    opener = _build_http_opener(use_cookies=use_cookies)
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": accept})
    with opener.open(req, timeout=eff_timeout) as resp:
        final_url = str(resp.geturl())
        _validate_http_url(final_url)
        ctype = str(resp.headers.get("Content-Type", ""))
        cl_raw = resp.headers.get("Content-Length")
        if cl_raw is not None:
            try:
                if int(cl_raw.strip()) > max_bytes:
                    raise urllib.error.URLError(f"response exceeds {max_bytes} byte limit")
            except ValueError:
                pass
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = resp.read(min(_HTTP_CHUNK_BYTES, max_bytes - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise urllib.error.URLError(f"response exceeds {max_bytes} byte limit")
            chunks.append(chunk)
        return b"".join(chunks), ctype, int(resp.status), final_url


def http_json(url: str) -> dict[str, Any] | None:
    try:
        body, _, _, _ = http_get(url, accept="application/json", timeout=30, max_bytes=MAX_API_JSON_BYTES)
        data = json.loads(body.decode("utf-8", "replace"), parse_constant=_reject_json_constant)
    except urllib.error.HTTPError as exc:
        exc.close()
        return None
    except (
        urllib.error.URLError,
        http.client.HTTPException,
        json.JSONDecodeError,
        RecursionError,
        TimeoutError,
        OSError,
        ValueError,
    ):
        return None
    return data if isinstance(data, dict) else None



def title_tokens(title: str) -> set[str]:
    return {t for t in re.findall(r"[a-z0-9]+", normalise(title)) if len(t) > 2}


def titles_match(a: str, b: str) -> bool:
    ta, tb = title_tokens(a), title_tokens(b)
    if not ta or not tb:
        return False
    overlap = len(ta & tb) / min(len(ta), len(tb))
    return overlap >= 0.7


# ---------- fetch ----------

PAYWALL_RE = re.compile(r"buy (this )?article|purchase (pdf|access)|access through your institution|get access|rent this article", re.I)
ACCEPT = "text/html,application/pdf,text/plain;q=0.9,*/*;q=0.5"
# EZproxy answers HTTP 200 with this page for a host the library has no stanza for (2026-11-13: an arXiv page
# proxied from an institutional address saved as "via proxy" with 160 words of this text).
PROXY_REFUSED_RE = re.compile(r"has\s+not\s+been\s+configured\s+for\s+access", re.I)


REFUSED_STUB = (b"has not been configured for access", "text/html", 0, "")


def proxy_prefix() -> str:
    """The EZproxy-style prefix: RESEARCH_EZPROXY_PREFIX, else the old name RESEARCH_PROXY_URL (renamed 2026-11-13
    because Hyades' Firecrawl API uses RESEARCH_PROXY_URL for something else; shells opened before the rename have the old one)."""
    return os.environ.get("RESEARCH_EZPROXY_PREFIX") or os.environ.get("RESEARCH_PROXY_URL") or ""


def proxy_stub(body: bytes) -> bool:
    """A proxied body that is a login/paywall stub, not content: a PDF never is; HTML is under 200 words, or under 1000
    words and carries paywall wording. A long article that mentions 'get access' is content."""
    if body[:5] == b"%PDF-":
        return False
    text = html_to_text(body.decode("utf-8", "replace"))
    words = len(text.split())
    return words < 200 or (words < 1000 and bool(PAYWALL_RE.search(text)))


def proxy_refused(body: bytes) -> bool:
    """True for a short HTML page carrying EZproxy's refusal wording (one install's wording: other sites
    customise it, so a miss falls back to the old behaviour). Never true for a PDF or an article-sized page."""
    if body[:5] == b"%PDF-":
        return False
    text = html_to_text(body.decode("utf-8", "replace"))
    return len(text.split()) < 300 and bool(PROXY_REFUSED_RE.search(text))


def fetch_via_proxy(url: str) -> tuple[bytes, str, int, str]:
    """Fetch through an EZproxy-style prefix (RESEARCH_EZPROXY_PREFIX). The first request
    takes the login redirect and collects the session cookie; the second one, with
    the cookie, is redirected straight to the proxied content. Every hop's HTTP
    status and final URL is printed (a worker could not tell a proxied 200 from a
    hand-off page before 2026-10-09)."""
    prefix = proxy_prefix()
    try:
        _validate_http_url(prefix)
        _validate_http_url(url)
        target = prefix + url
        _validate_http_url(target)
    except ValueError as exc:
        die(f"invalid proxy or target URL: {exc}")
    body, ctype, status, final = http_get(target, accept=ACCEPT, use_cookies=True)
    print(f"proxy hop: HTTP {status} {sanitize_diagnostic(final, max_len=140)}", file=sys.stderr)
    for _ in range(2):
        if "pdf" in ctype.lower() or body[:5] == b"%PDF-" or len(body) > 20000:
            break
        # A small HTML hand-off page: EZproxy's /connect sets the session cookie and
        # sends the browser on with a JS `location = '<proxied url>'` or a meta refresh.
        head = body[:4000].decode("utf-8", "replace")
        m = (re.search(r"""location(?:\.href)?\s*=\s*["']([^"']{1,2048})["']""", head, re.I)
             or re.search(r"""http-equiv=["']?refresh["']?[^>]{0,200}url=([^"'>]{1,2048})""", head, re.I))
        if not m:
            break
        hop = urllib.parse.urljoin(final, html.unescape(m.group(1)))
        try:
            final_parts = _validate_http_url(final)
            hop_parts = _validate_http_url(hop)
        except ValueError:
            die("proxy hand-off page points at a non-http(s) or invalid address; refusing to follow it")
        if final_parts.scheme.lower() == "https" and hop_parts.scheme.lower() == "http":
            die("proxy hand-off page attempts HTTPS-to-HTTP downgrade; refusing to follow it")
        body, ctype, status, final = http_get(hop, accept=ACCEPT, use_cookies=True)
        print(f"proxy hop: HTTP {status} {sanitize_diagnostic(final, max_len=140)}", file=sys.stderr)
    return body, ctype, status, final


def looks_paywalled(body: bytes, ctype: str, url: str) -> bool:
    if "pdf" in ctype.lower() or body[:5] == b"%PDF-":
        return False
    text = body.decode("utf-8", "replace")
    if url.lower().endswith(".pdf"):
        return True
    return bool(PAYWALL_RE.search(text)) or len(html_to_text(text).split()) < 200


def _extract_pdf_text(body: bytes, tool: str) -> str:
    abs_tool = os.path.abspath(tool)
    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        pdf = td_path / "in.pdf"
        txt = td_path / "out.txt"
        err_path = td_path / "err.txt"
        create_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        pdf_fd = os.open(str(pdf), create_flags, 0o600)
        try:
            _write_all_fd(pdf_fd, body)
            os.fsync(pdf_fd)
        finally:
            os.close(pdf_fd)
        err_flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        err_fd = os.open(str(err_path), err_flags, 0o600)
        try:
            try:
                proc = subprocess.run(
                    [abs_tool, "-layout", "-enc", "UTF-8", str(pdf), str(txt)],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=err_fd,
                    timeout=PDFTOTEXT_TIMEOUT_SECONDS,
                    close_fds=True,
                    check=False,
                )
            except subprocess.TimeoutExpired:
                die(f"pdftotext timed out after {PDFTOTEXT_TIMEOUT_SECONDS}s")
            except OSError as exc:
                die(f"pdftotext failed to run: {exc}")
            if proc.returncode != 0:
                os.lseek(err_fd, 0, os.SEEK_SET)
                err_bytes = _read_fd_bounded(err_fd, MAX_SUBPROCESS_STDERR_BYTES, str(err_path))
                err_text = err_bytes.decode("utf-8", errors="replace").strip()
                die(f"pdftotext failed: {err_text}")
        finally:
            os.close(err_fd)
        try:
            return _read_text_file(txt, MAX_PDF_TEXT_BYTES, errors="replace")
        except OSError as exc:
            die(f"failed reading pdftotext output: {exc}")


def cmd_fetch(source_id: str, url: str, run: Path, via_proxy: bool = False) -> int:
    if not _validate_source_id(source_id):
        die("source_id must be [A-Za-z0-9_.-]+ (not '.' or '..', max 128 chars)")
    try:
        _validate_http_url(url)
    except ValueError as exc:
        die(f"invalid URL: {exc}")
    out_dir = run / "sources"
    if out_dir.is_symlink():
        die(f"refusing symlinked sources directory: {out_dir}")
    out = out_dir / f"{source_id}.txt"
    proxied = False
    try:
        if via_proxy and proxy_prefix():
            body, ctype, status, final = fetch_via_proxy(url)
            if proxy_refused(body):
                die("the proxy answered HTTP 200 but refused the host (it is not in the library's licence list); "
                    "nothing saved. Fetch it directly.")
            proxied = True
        else:
            body, ctype, status, final = http_get(url, accept=ACCEPT)
            print(f"direct: HTTP {status} {sanitize_diagnostic(final, max_len=140)}", file=sys.stderr)
            if proxy_prefix() and looks_paywalled(body, ctype, url):
                print("direct fetch looks paywalled or empty; retrying through the proxy prefix", file=sys.stderr)
                try:
                    pbody, pctype, pstatus, pfinal = fetch_via_proxy(url)
                except SystemExit:
                    pbody, pctype, pstatus, pfinal = REFUSED_STUB  # hop refused: keep the direct copy
                if proxy_refused(pbody) or proxy_stub(pbody):
                    print("proxy refused the host or returned a login/paywall stub; keeping the direct fetch", file=sys.stderr)
                else:
                    body, ctype, status, final = pbody, pctype, pstatus, pfinal
                    proxied = True
    except urllib.error.HTTPError as exc:
        try:
            reason = exc.reason
            exc_url = exc.url
            code = exc.code
        finally:
            exc.close()
        die(f"fetch failed: HTTP {code} {reason} for {exc_url}")
    except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError, ValueError) as exc:
        die(f"fetch failed: {exc}")
    is_pdf = body[:5] == b"%PDF-" or ("pdf" in ctype.lower() and b"<html" not in body[:2000].lower())
    if is_pdf:
        tool = shutil.which("pdftotext")
        if not tool:
            die("PDF source but pdftotext is not on PATH; save the text by another route")
        text = _extract_pdf_text(body, tool)
    else:
        raw = body.decode("utf-8", "replace")
        text = html_to_text(raw) if "<" in raw[:2000] and "html" in ctype.lower() or raw.lstrip().lower().startswith(("<!doctype", "<html")) else raw
    safe_url = sanitize_diagnostic(url)
    safe_ctype = sanitize_diagnostic(ctype)
    safe_final = sanitize_diagnostic(final)
    header = (f"# source_id: {source_id}\n# url: {safe_url}\n# content_type: {safe_ctype}\n# http_status: {status}\n"
              f"# final_url: {safe_final}\n# via_proxy: {'true' if proxied else 'false'}\n\n")
    try:
        payload = (header + text).encode("utf-8")
    except UnicodeEncodeError as exc:
        die(f"cannot encode {out}: {exc}")
    if len(payload) > MAX_SOURCE_BYTES:
        die(f"source exceeds {MAX_SOURCE_BYTES} byte limit")
    try:
        if out_dir.is_symlink():
            die(f"refusing symlinked sources directory: {out_dir}")
        out_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        die(f"cannot create {out_dir}: {exc}")
    try:
        _atomic_write_bytes(out, payload, mode=0o600)
    except OSError as exc:
        die(f"cannot write {out}: {exc}")
    words = len(text.split())
    print(f"saved {sanitize_diagnostic(out)} (HTTP {status}, {words} words, {'pdf' if is_pdf else 'text'}"
          f"{', via proxy: tag the evidence row via-proxy' if proxied else ''})")
    if words < 50:
        print("warning: very little text extracted; the page may need a browser or a PDF route", file=sys.stderr)
    return 0


# ---------- quotes ----------

def cmd_quotes(run: Path, update: bool = True) -> int:
    rows = load_evidence(run)
    cache: dict[str, tuple[str, str] | None] = {}
    ok = missing = unverifiable = 0
    for row in rows:
        sid = str(row.get("source_id", ""))
        quote = str(row.get("quote", "")).strip()
        if sid not in cache:
            src_text = _read_source_text(run, sid, MAX_SOURCE_BYTES)
            cache[sid] = normalise_source(src_text) if src_text is not None else None
        src = cache[sid]
        safe_id = sanitize_diagnostic(row["id"])
        safe_sid = sanitize_diagnostic(sid)
        if not quote:
            missing += 1
            print(f"MISSING  {safe_id}: empty quote")
            row["verified_quote"] = False
            continue
        if src is None:
            unverifiable += 1
            print(f"UNVERIFIABLE {safe_id}: no sources/{safe_sid}.txt")
            row["verified_quote"] = False
            continue
        q = normalise(quote)
        q_dehyph = normalise(re.sub(r"-\s*\n\s*", "", quote))
        found = q in src[0] or q in src[1] or q_dehyph in src[0] or q_dehyph in src[1]
        row["verified_quote"] = bool(found)
        if found:
            ok += 1
        else:
            missing += 1
            print(f"MISSING  {safe_id} in sources/{safe_sid}.txt: {sanitize_diagnostic(quote[:80])!r}")
    if update:
        save_evidence(run, rows)
    print(f"quotes: {ok} verified, {missing} missing, {unverifiable} unverifiable (of {len(rows)})")
    return 0 if missing == 0 and unverifiable == 0 else 1


# ---------- numbers ----------

def report_body_lines(report: str) -> list[str]:
    """Lines of the report that carry prose: drop code fences, table rows, headers, list markers."""
    lines: list[str] = []
    in_fence = False
    for line in report.splitlines():
        s = line.strip()
        if s.startswith("```"):
            in_fence = not in_fence
            continue
        if s == "## Citation footnotes":
            break

        if in_fence or s.startswith("|") or s.startswith("#"):
            continue
        s = re.sub(r"^\s*(\d+[.)]|[-*+])\s+", "", s)  # list markers
        s = SUP_RE.sub("", s)
        s = ID_RE.sub("", s)
        lines.append(s)
    return lines


def cmd_numbers(run: Path) -> int:
    report_path = run / "report.md"
    try:
        report = _read_text_file(report_path, MAX_REPORT_BYTES, errors="strict")
    except FileNotFoundError:
        die(f"{report_path} not found")
    except (OSError, UnicodeDecodeError) as exc:
        die(f"cannot read {report_path}: {exc}")
    cited = set(ID_RE.findall(report))
    rows, _known, bare_origin, _dupes, rows_by_slug = _namespace_evidence(run)
    local_row_ids = {id(r) for r in rows}
    # Local quotes always count; plus quotes from uniquely resolved cited sibling rows.
    quote_rows = list(rows) + [
        r for r in _rows_for_cites(run, cited, bare_origin, rows_by_slug)
        if id(r) not in local_row_ids
    ]
    # Dedup by (id, quote) when the same local row appears via cite resolution.
    seen_q: set[tuple[str, str]] = set()
    quotes: list[str] = []
    for r in quote_rows:
        key = (str(r.get("id", "")), str(r.get("quote", "")))
        if key in seen_q:
            continue
        seen_q.add(key)
        quotes.append(str(r.get("quote", "")))
    quoted = " ".join(normalise(q) for q in quotes)
    quoted_nums = {n.replace(",", "").rstrip("%").lstrip("+") for n in NUM_RE.findall(quoted)}
    unmatched: dict[str, str] = {}
    for line in report_body_lines(report):
        for tok in NUM_RE.findall(line):
            key = tok.replace(",", "").rstrip("%").lstrip("+")
            if key.lstrip("-") == "" or key in quoted_nums:
                continue
            unmatched.setdefault(key, sanitize_diagnostic(line.strip()[:100]))
    for key, ctx in sorted(unmatched.items()):
        print(f"UNQUOTED {sanitize_diagnostic(key)}: {ctx}")
    print(f"numbers: {len(unmatched)} figures in report.md have no quote containing them "
          f"(existence check only; a match proves a figure was quoted, not that it is right)")
    return 0 if not unmatched else 1


# ---------- refs ----------

def resolve_doi(doi: str) -> tuple[bool, str]:
    """Crossref first, then DataCite (arXiv, Zenodo, datasets), then the bare handle for existence."""
    doi = re.sub(r"^(https?://(dx\.)?doi\.org/|doi:)", "", doi.strip(), flags=re.I)
    if not doi or ".." in doi.split("/") or not DOI_RE.fullmatch(doi):
        return False, ""
    email = polite_email()
    q = f"?mailto={urllib.parse.quote(email, safe='')}" if email else ""
    encoded_doi = urllib.parse.quote(doi, safe="")
    data = http_json(f"https://api.crossref.org/works/{encoded_doi}{q}")
    if data and data.get("status") == "ok":
        msg = data.get("message")
        titles = msg.get("title") if isinstance(msg, dict) else None
        title = str(titles[0]) if isinstance(titles, list) and titles and isinstance(titles[0], str) else ""
        return True, title
    data = http_json(f"https://api.datacite.org/dois/{encoded_doi}")
    if data and isinstance(data.get("data"), dict):
        attrs = data["data"].get("attributes")
        titles = attrs.get("titles") if isinstance(attrs, dict) else None
        first = titles[0] if isinstance(titles, list) and titles and isinstance(titles[0], dict) else {}
        return True, str(first.get("title", ""))
    data = http_json(f"https://doi.org/api/handles/{encoded_doi}")
    if data and data.get("responseCode") == 1:
        return True, ""
    return False, ""


def resolve_arxiv(aid: str) -> tuple[bool, str]:
    aid = re.sub(r"^arxiv:", "", aid.strip(), flags=re.I)
    if not aid or ".." in aid.split("/") or not ARXIV_RE.fullmatch(aid):
        return False, ""
    try:
        body, _, _, _ = http_get(
            f"https://export.arxiv.org/api/query?id_list={urllib.parse.quote(aid, safe='')}",
            accept="application/atom+xml",
            timeout=30,
            max_bytes=MAX_API_JSON_BYTES,
        )
    except urllib.error.HTTPError as exc:
        exc.close()
        return False, ""
    except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError, ValueError):
        return False, ""
    text = body.decode("utf-8", "replace")
    m = re.search(r"<entry>.*?<title>(.*?)</title>", text, re.S)
    if not m or "<id>http://arxiv.org/api/errors" in text:
        return False, ""
    title = html.unescape(re.sub(r"\s+", " ", m.group(1))).strip()
    if title.lower().startswith("error"):
        return False, ""
    return True, title


def resolve_pmid(pmid: str) -> tuple[bool, str]:
    pmid = pmid.strip()
    if not PMID_RE.fullmatch(pmid):
        return False, ""
    email = polite_email()
    q = f"&email={urllib.parse.quote(email, safe='')}" if email else ""
    data = http_json(
        f"https://eutils.ncbi.nlm.nih.gov/entrez/eutils/esummary.fcgi?db=pubmed&id={urllib.parse.quote(pmid, safe='')}&retmode=json{q}"
    )
    if not data:
        return False, ""
    result = data.get("result")
    rec = result.get(pmid) if isinstance(result, dict) else None
    if not isinstance(rec, dict) or "error" in rec:
        return False, ""
    return True, str(rec.get("title") or "")


def cmd_refs(run: Path) -> int:
    rows = load_evidence(run)
    seen: dict[tuple[str, str], tuple[bool, str]] = {}
    failures = 0
    checked = 0
    for row in rows:
        safe_id = sanitize_diagnostic(row["id"])
        ids = row.get("ids") or {}
        if not isinstance(ids, dict):
            print(f"BAD-IDS  {safe_id}: ids is not an object")
            failures += 1
            continue
        pairs = [(k, str(v).strip()) for k, v in ids.items() if v]
        if not pairs:
            continue
        for kind, value in pairs:
            if kind not in ("doi", "arxiv", "pmid"):
                continue
            key = (kind, value)
            if key not in seen:
                fn = {"doi": resolve_doi, "arxiv": resolve_arxiv, "pmid": resolve_pmid}[kind]
                seen[key] = fn(value)
                checked += 1
            resolved, title = seen[key]
            safe_val = sanitize_diagnostic(value)
            if not resolved:
                failures += 1
                print(f"UNRESOLVED {safe_id}: {kind}={safe_val}")
                continue
            claimed = str(row.get("title") or "")
            if claimed and title and not titles_match(claimed, title):
                failures += 1
                print(
                    f"TITLE-MISMATCH {safe_id}: {kind}={safe_val}\n"
                    f"    row:      {sanitize_diagnostic(claimed[:90])}\n"
                    f"    resolved: {sanitize_diagnostic(title[:90])}"
                )
    print(f"refs: {checked} identifiers resolved, {failures} problems")
    return 0 if failures == 0 else 1


# ---------- excerpt rows ----------

EXCERPT_RE = re.compile(r"excerpt|snippet|search[- ]result", re.I)


def is_excerpt(run: Path, row: dict[str, Any], cache: dict[str, bool]) -> bool:
    """A row whose source is a search-result excerpt (kind "excerpt", or a saved
    source whose `# content_type:` header says so) is a lead, not evidence. Seen
    2026-10-09: five refuter rows were excerpts and counted toward the gate."""
    if str(row.get("kind", "")).strip().casefold() == "excerpt":
        return True
    sid = str(row.get("source_id", ""))
    if sid not in cache:
        head_raw = _read_source_text(run, sid, MAX_EXCERPT_HEAD_BYTES, allow_truncate=True)
        head = head_raw[:800] if head_raw is not None else ""
        m = re.search(r"^# content_type:(.*)$", head, re.M)
        cache[sid] = bool(m and EXCERPT_RE.search(m.group(1)))
    return cache[sid]


# ---------- gate ----------

def cmd_gate(run: Path, min_rows: int, min_families: int) -> int:
    all_rows = load_evidence(run)
    cache: dict[str, bool] = {}
    excerpts = [r for r in all_rows if is_excerpt(run, r, cache)]
    rows = [r for r in all_rows if not is_excerpt(run, r, cache)]
    families = {str(r.get("family", "")).strip().casefold() for r in rows if str(r.get("family", "")).strip()}
    verified = sum(1 for r in rows if r.get("verified_quote") is True)
    print(f"gate: {len(rows)} rows ({verified} with verified quotes), {len(families)} source families; "
          f"{len(excerpts)} excerpt rows excluded (leads, not evidence); "
          f"need >= {min_rows} rows from >= {min_families} families")
    if len(rows) < min_rows or len(families) < min_families:
        print("gate: THIN — broaden the search or report the gap; do not synthesise around it")
        return 1
    print("gate: ok")
    return 0


# ---------- claims ----------

def _sibling_runs(run: Path) -> list[Path]:
    """Other run folders beside ``run`` that carry evidence.jsonl (same parent)."""
    try:
        resolved_run = run.resolve()
        parent = resolved_run.parent
        if not parent.is_dir():
            return []
        entries = sorted(parent.iterdir())
    except OSError:
        return []
    out: list[Path] = []
    for child in entries:
        try:
            if child.is_symlink() or not child.is_dir():
                continue
            if child.resolve() == resolved_run:
                continue
            ev = child / "evidence.jsonl"
            if not ev.is_symlink() and ev.is_file():
                if len(out) >= MAX_SIBLINGS:
                    die(f"more than {MAX_SIBLINGS} sibling runs; cannot verify the citation namespace")
                out.append(child)
        except OSError:
            continue
    return out


def _namespace_evidence(
    run: Path,
) -> tuple[list[dict[str, Any]], set[str], dict[str, str], set[str], dict[str, list[dict[str, Any]]]]:
    """Local rows plus known citation keys from this run and siblings.

    Known keys: bare ``E####`` from this run; bare ``E####`` from a sibling when
    that id is unique across the parent namespace and unique within that sibling;
    ``slug/E####`` / ``slug:E####`` only when that sibling's evidence has exactly
    one row with that id (internal duplicates are excluded and tracked).
    Returns (local_rows, known, bare_origin, sibling_dupes, rows_by_slug) where
    bare_origin maps a bare id resolved from a sibling to that sibling's name,
    sibling_dupes holds ``slug/E####`` keys that were duplicate inside a sibling,
    and rows_by_slug maps each run name (including this run) to its evidence rows.
    """
    rows = load_evidence(run)
    local_ids = [str(r["id"]) for r in rows]
    local_counts = Counter(local_ids)
    known: set[str] = set(local_ids)
    bare_origin: dict[str, str] = {}
    sibling_dupes: set[str] = set()
    rows_by_slug: dict[str, list[dict[str, Any]]] = {run.name: rows}
    # Index bare id -> list of run names that own a unique (non-dupe) row for it
    owners: dict[str, list[str]] = {}
    for eid in local_ids:
        if local_counts[eid] == 1:
            owners.setdefault(eid, []).append(run.name)
            known.add(f"{run.name}/{eid}")
            known.add(f"{run.name}:{eid}")
        else:
            sibling_dupes.add(f"{run.name}/{eid}")
    for sib in _sibling_runs(run):
        try:
            sib_rows = load_evidence(sib)
        except SystemExit:
            continue
        rows_by_slug[sib.name] = sib_rows
        sib_counts = Counter(str(r["id"]) for r in sib_rows)
        for eid, cnt in sib_counts.items():
            if cnt > 1:
                sibling_dupes.add(f"{sib.name}/{eid}")
                continue
            owners.setdefault(eid, []).append(sib.name)
            known.add(f"{sib.name}/{eid}")
            known.add(f"{sib.name}:{eid}")
    for eid, names in owners.items():
        uniq = sorted(set(names))
        if run.name in uniq:
            continue  # bare already covered by local known
        if len(uniq) == 1:
            known.add(eid)
            bare_origin[eid] = uniq[0]
    return rows, known, bare_origin, sibling_dupes, rows_by_slug


def _cite_parts(cite: str) -> tuple[str | None, str]:
    if "/" in cite or ":" in cite:
        sep = "/" if "/" in cite else ":"
        slug, eid = cite.split(sep, 1)
        return slug, eid
    return None, cite


def _rows_for_cites(
    run: Path,
    cited: set[str],
    bare_origin: dict[str, str],
    rows_by_slug: dict[str, list[dict[str, Any]]],
) -> list[dict[str, Any]]:
    """Evidence rows that cited markers resolve to (local + unique sibling)."""
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for cite in cited:
        slug, eid = _cite_parts(cite)
        if slug is None:
            slug = bare_origin.get(eid, run.name)
        rows = rows_by_slug.get(slug) or []
        matches = [r for r in rows if str(r["id"]) == eid]
        if len(matches) != 1:
            continue
        key = (slug, eid)
        if key in seen:
            continue
        seen.add(key)
        out.append(matches[0])
    return out


def cmd_claims(run: Path) -> int:
    report_path = run / "report.md"
    try:
        report_text = _read_text_file(report_path, MAX_REPORT_BYTES, errors="strict")
    except FileNotFoundError:
        die(f"{report_path} not found")
    except (OSError, UnicodeDecodeError) as exc:
        die(f"cannot read {report_path}: {exc}")
    rows, known, bare_origin, sibling_dupes, rows_by_slug = _namespace_evidence(run)
    ids = [str(r["id"]) for r in rows]
    id_counts = Counter(ids)
    dupes = sorted(i for i, cnt in id_counts.items() if cnt > 1)
    cited = set(ID_RE.findall(report_text))
    missing = sorted(cited - known)
    uncited_set = set(ids) - {c for c in cited if "/" not in c and ":" not in c}
    # namespaced cites of local ids also count as cited
    for c in cited:
        slug, eid = _cite_parts(c)
        if slug == run.name and eid in id_counts:
            uncited_set.discard(eid)
    uncited = sorted(uncited_set)
    problems = 0
    for d in dupes:
        print(f"DUPLICATE-ID {sanitize_diagnostic(d)}")
        problems += 1
    cited_sibling_dupes = sorted(
        {f"{slug}/{eid}" for c in cited for slug, eid in [_cite_parts(c)]
         if slug is not None and f"{slug}/{eid}" in sibling_dupes}
        | {f"{bare_origin[eid]}/{eid}" for eid in cited if eid in bare_origin
           and f"{bare_origin[eid]}/{eid}" in sibling_dupes}
    )
    for d in cited_sibling_dupes:
        print(f"DUPLICATE-ID {sanitize_diagnostic(d)}: cited but not unique in that sibling's evidence.jsonl")
        problems += 1
    for m in missing:
        print(f"UNKNOWN-ID {sanitize_diagnostic(m)}: cited in report.md but not in this run or a unique sibling evidence.jsonl")
        problems += 1
    for eid, sib in sorted(bare_origin.items()):
        if eid in cited:
            print(f"note: {sanitize_diagnostic(eid)} resolved from sibling run {sanitize_diagnostic(sib)} "
                  f"(prefer [{sanitize_diagnostic(sib)}/{sanitize_diagnostic(eid)}])")
    for u in uncited:
        print(f"note: {sanitize_diagnostic(u)} in evidence.jsonl is not cited (drop it from the evidence table)")
    cache: dict[str, bool] = {}
    local_cited = {c if ("/" not in c and ":" not in c) else c.split("/" if "/" in c else ":", 1)[-1]
                   for c in cited}
    excerpt_cited = sorted(str(r["id"]) for r in rows if str(r["id"]) in local_cited and is_excerpt(run, r, cache))
    for e in excerpt_cited:
        print(f"note: {sanitize_diagnostic(e)} is an excerpt row (search-result text, page not opened): cite it only as a lead")
    print(f"claims: {len(cited)} ids cited, {len(missing)} unknown, {len(dupes)} duplicate, {len(uncited)} uncited, "
          f"{len(excerpt_cited)} excerpt rows cited, {len(bare_origin)} cross-run bare ids in namespace")
    return 0 if problems == 0 else 1


# ---------- probe (search preflight) ----------

PROBE_QUERY = "RFC 9110 HTTP Semantics"
PROBE_BRIEF = f"""Search preflight. Do exactly this and nothing else.
1. Run one live web search for: {PROBE_QUERY}
2. Open (fetch) the first result whose host is rfc-editor.org, datatracker.ietf.org or ietf.org.
3. Write your report with exactly one line:
   PROBE-OK <the url you opened> | <the page title as shown on the page>
If you have no web search tool, no page-fetch tool, either one errored, or you
could only answer from memory, write exactly one line instead:
   NO-SEARCH: <the exact error text, or "no web search tool">
Never answer from memory. Do not retry more than once.
"""
PROBE_OK_RE = re.compile(r"^PROBE-OK\s+(https?://\S+)\s*\|\s*(.+)$", re.M)
PROBE_HOSTS = ("rfc-editor.org", "ietf.org")


def cmd_probe(files: list[str]) -> int:
    bad = 0
    for f in files:
        safe_f = sanitize_diagnostic(f)
        if not f or "\x00" in f:
            print(f"NO-SEARCH {safe_f}: invalid report path")
            bad += 1
            continue
        path = Path(f)
        try:
            text = _read_text_file(path, MAX_PROBE_BYTES, errors="replace")
        except FileNotFoundError:
            print(f"NO-SEARCH {safe_f}: no report file (route never answered)")
            bad += 1
            continue
        except (OSError, UnicodeDecodeError) as exc:
            print(f"NO-SEARCH {safe_f}: unreadable report file ({sanitize_diagnostic(exc)})")
            bad += 1
            continue
        m = PROBE_OK_RE.search(text)
        if m:
            url_str = m.group(1)
            try:
                parts = _validate_http_url(url_str)
                host = (parts.hostname or "").lower()
            except ValueError:
                host = ""
            if host and any(host == h or host.endswith("." + h) for h in PROBE_HOSTS) and "semantics" in m.group(2).lower():
                print(f"ok {safe_f}: {sanitize_diagnostic(url_str)}")
                continue
            print(f"NO-SEARCH {safe_f}: PROBE-OK line does not match the probe page: {sanitize_diagnostic(m.group(0), max_len=120)}")
        else:
            line = next((ln for ln in text.splitlines() if ln.startswith("NO-SEARCH")), None)
            print(f"NO-SEARCH {safe_f}: {sanitize_diagnostic(line) if line else 'no PROBE-OK line in the report'}")
        bad += 1
    print(f"probe: {len(files) - bad} of {len(files)} routes can search")
    return 1 if bad else 0


# ---------- main ----------

_ALLOWED_FLAGS: dict[str, frozenset[str]] = {
    "fetch": frozenset({"--via-proxy"}),
    "probe": frozenset({"--brief"}),
    "quotes": frozenset({"--no-update"}),
    "numbers": frozenset(),
    "refs": frozenset(),
    "gate": frozenset(),
    "claims": frozenset(),
    "all": frozenset({"--offline"}),
}
_ALLOWED_VALUE_OPTS: dict[str, frozenset[str]] = {
    "gate": frozenset({"--min-rows", "--min-families"}),
    "all": frozenset({"--min-rows", "--min-families"}),
}


def _parse_int_opt(name: str, raw: str) -> int:
    if not raw or not re.fullmatch(r"\d+", raw):
        die(f"{name} must be a non-negative integer")
    val = int(raw)
    if val > MAX_INT_OPT:
        die(f"{name} must be <= {MAX_INT_OPT}")
    return val


def _run_cli(argv: list[str]) -> int:
    if len(argv) < 2 or argv[1] in ("-h", "--help"):
        print(__doc__)
        return 2
    sub = argv[1]
    if sub not in _ALLOWED_FLAGS:
        die(f"unknown subcommand {sub!r}")
    args = argv[2:]
    flags: set[str] = set()
    opts: dict[str, int] = {}
    pos: list[str] = []
    allowed_flags = _ALLOWED_FLAGS[sub]
    allowed_opts = _ALLOWED_VALUE_OPTS.get(sub, frozenset())
    end_of_flags = False
    for a in args:
        if not end_of_flags and a == "--":
            end_of_flags = True
            continue
        if not end_of_flags and a.startswith("--"):
            if "=" in a:
                name, val = a.split("=", 1)
                if name not in allowed_opts:
                    die(f"unknown flag {name!r} for {sub}")
                opts[name] = _parse_int_opt(name, val)
            else:
                if a not in allowed_flags:
                    die(f"unknown flag {a!r} for {sub}")
                flags.add(a)
        else:
            pos.append(a)

    if sub == "fetch":
        if len(pos) != 3:
            die("usage: fetch <source_id> <url> <run> [--via-proxy]")
        _validate_cli_path(pos[2], "run directory")
        return cmd_fetch(pos[0], pos[1], Path(pos[2]), via_proxy="--via-proxy" in flags)
    if sub == "probe":
        if "--brief" in flags:
            if pos:
                die("usage: probe --brief | probe <report-file>...")
            print(PROBE_BRIEF, end="")
            return 0
        if not pos:
            die("usage: probe --brief | probe <report-file>...")
        return cmd_probe(pos)
    if len(pos) != 1:
        die(f"usage: {sub} <run>")
    _validate_cli_path(pos[0], "run directory")
    run = Path(pos[0])
    if not run.is_dir():
        die(f"{run} is not a directory")
    min_rows = opts.get("--min-rows", MIN_ROWS_DEFAULT)
    min_families = opts.get("--min-families", MIN_FAMILIES_DEFAULT)
    if sub == "quotes":
        return cmd_quotes(run, update="--no-update" not in flags)
    if sub == "numbers":
        return cmd_numbers(run)
    if sub == "refs":
        return cmd_refs(run)
    if sub == "gate":
        return cmd_gate(run, min_rows, min_families)
    if sub == "claims":
        return cmd_claims(run)
    if sub == "all":
        results = {
            "quotes": cmd_quotes(run),
            "numbers": cmd_numbers(run),
            "claims": cmd_claims(run),
            "gate": cmd_gate(run, min_rows, min_families),
        }
        if "--offline" not in flags:
            results["refs"] = cmd_refs(run)
        failed = [k for k, v in results.items() if v]
        print("all: " + ("ok" if not failed else "FAILED " + ", ".join(failed)))
        return 1 if failed else 0
    die(f"unknown subcommand {sub!r}")
    return 2


def main(argv: list[str]) -> int:
    try:
        return _run_cli(argv)
    except KeyboardInterrupt:
        print("error: interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except KeyboardInterrupt:
        print("error: interrupted", file=sys.stderr)
        sys.exit(130)
