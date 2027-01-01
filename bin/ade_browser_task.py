"""ade_browser_task: render / relay browser-only prompts (setup-plan S7).

First unit (2026-11-10): list and render checked-in templates under
``prompts/browser/``, then relay via ``coding-bot ask`` when that binary is on
PATH. With no coding-bot (or ``relay --dry-run``), print a self-contained
prompt and report ``unsent``. No live browser session, no completion claim,
no secret widening. See docs/browser-task.md.

W22 (2026-11-12): completion readbacks for ``pr-access``, ``issue-access``
and ``github-app-create`` (see ade_browser_task_state.py) plus a bounded
``poll`` loop; sends, receipts and deadline registrations still never prove
completion.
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
import tempfile
import tomllib
import types
import unicodedata
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

BIN = Path(__file__).resolve().parent
if str(BIN) not in sys.path:
    sys.path.insert(0, str(BIN))

TASK_ID_RE = re.compile(r"^[a-z][a-z0-9-]{0,63}$")
ROLE_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
OWNER_REPO_RE = re.compile(r"^[A-Za-z0-9._-]+$")
VAR_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
FRONTMATTER_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]{0,63}$")
ENV_VAR_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
VAR_RE = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}")
FRONTMATTER_BOUNDARY = "---"
RELAY_VIAS = ("auto", "peer-link", "coding-bot")

DEFAULT_SUBPROCESS_TIMEOUT_SECONDS = 120
MAX_PATH_LEN = 4096
MAX_OWNER_REPO_LEN = 100
MAX_VAR_VALUE_LEN = 4096
MAX_TEMPLATE_BYTES = 262_144
MAX_CONFIG_BYTES = 65_536
MAX_CONFIG_DEPTH = 32
MAX_CONFIG_NODES = 2_000
MAX_FRONTMATTER_BYTES = 16_384
MAX_FRONTMATTER_KEYS = 128
MAX_PROMPT_BYTES = 1_048_576
MAX_JSON_BYTES = 262_144
MAX_JSON_NODES = 10_000
MAX_JSON_DEPTH = 32
MAX_SANITIZE_INPUT_CHARS = 65_536
MAX_SIGN_EXP_SECONDS = 86_400
_MAX_INT_DIGITS = 4300
_MAX_INT_BIT_LENGTH = 14285
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_DISALLOWED_UNICODE_CATS = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_URL_SCHEME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+.-")
_URL_STOP_CHARS = frozenset(" \t\r\n\f\v,;\"'`<>(){}")
_IPV6_HOST_CHARS = frozenset("0123456789abcdefABCDEF:.")
_HOST_LABEL_RE = re.compile(r"\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")
_TOML_HWS_RE = re.compile(r"[ \t\r]+")
_SECRET_QUERY_KEYS = frozenset(
    {
        "access_token",
        "api_key",
        "apikey",
        "auth",
        "auth_token",
        "authorization",
        "client_secret",
        "id_token",
        "key",
        "passwd",
        "password",
        "private_token",
        "refresh_token",
        "secret",
        "session",
        "session_id",
        "sig",
        "signature",
        "token",
        "x_amz_credential",
        "x_amz_security_token",
        "x_amz_signature",
        "x_goog_credential",
        "x_goog_signature",
    }
)

# Never ship or run a template that widens access (S7 §4).
WIDEN_TASK_IDS: frozenset[str] = frozenset(
    {
        "add-collaborator",
        "add-bypass-actor",
        "widen-access",
        "grant-access",
        "invite-collaborator",
    }
)

SECRET_ARGV_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY"),
    re.compile(r"-----BEGIN"),
    re.compile(r"(?<![A-Za-z0-9])S[UAONCX][A-Z2-7]{56}(?![A-Za-z0-9])"),
    re.compile(r"(?i)^--?(?:private[-_]?key|pem|client[-_]?secret|token|password)(=|$)"),
)

_AUTH_HEADER_RE = re.compile(
    r"(?i:(?<![A-Za-z0-9_-])(?:proxy-)?authorization\\?[\"']?[ \t]{0,8}[:=][ \t]{0,8}\\?[\"']?"
    r"(?:(?:bearer|basic|token|bot|digest)[ \t]{1,8})?"
    r"(?!\[redacted\]|<redacted>|\\?[\"']?(?:[ \t\r\n]|$))[^\s\"',\\]{4,})"
)

SECRET_BODY_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN"),
    re.compile(r"(?<![A-Za-z0-9])S[UAONCX][A-Z2-7]{56}(?![A-Za-z0-9])"),
    re.compile(r"(?<![A-Za-z0-9])gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"(?<![A-Za-z0-9])sk-[A-Za-z0-9_-]{16,}"),
    re.compile(r"glpat-[A-Za-z0-9_-]{16,}"),
    re.compile(r"hf_[A-Za-z0-9]{20,}"),
    re.compile(r"npm_[A-Za-z0-9]{20,}"),
    re.compile(r"pypi-[A-Za-z0-9_-]{20,}"),
    re.compile(r"ya29\.[A-Za-z0-9_-]{20,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{30,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"xox[abprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\."),
    re.compile(r"(?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]{0,31}://[^/\s:@]{1,128}:[^/\s@]{1,256}@"),
    _AUTH_HEADER_RE,
    re.compile(r"(?i:\bBearer[ \t]{1,16}[A-Za-z0-9._~+/=-]{16,})"),
    re.compile(r"(?i:(?:password|passwd|secret|token|api[_-]?key|access[_-]?key)[\w-]{0,64}[\"']?\s{0,16}[=:]\s{0,16}[\"']?\S{8,})"),
)
_BODY_FAST_PATTERNS: tuple[re.Pattern[str], ...] = SECRET_BODY_PATTERNS[:14] + SECRET_BODY_PATTERNS[15:17]
_KEY_NAME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")
_SECRET_KEY_NAME_RE = re.compile(
    r"^(?:(?:x-)?api[-_]?key|apikey|credential|passw(?:or)?d\w*|"
    r"(?:auth|access|refresh|bot|client|private|id)?[-_]?(?:token|secret)|"
    r"\w*[-_](?:key|secret|token|password)|"
    r"(?:password|passwd|secret|token|api[_-]?key|access[_-]?key)[\w-]*)$",
    re.IGNORECASE,
)
_SKIP_SHARED_SECRET_LABELS = frozenset(
    {"email address", "phone number", "UUID", "long numeric id", "literal home path", "secret-looking key: value"}
)
# Exact peer-link delivery receipt emitted at peer_mail.py:1739:
# "delivered to <to>'s mailbox: <file> (id <label>-<12 hex>)"
PEER_LINK_RECEIPT_RE = re.compile(
    r"^delivered to [^\s']+'s mailbox: \S+ \(id ([A-Za-z0-9._-]+-[0-9a-f]{12})\)\s*$",
    re.MULTILINE,
)
# Confirmed pre-delivery refusal markers from peer-link (before deliver() runs).
_PEER_LINK_PRE_DELIVERY_RE = re.compile(
    r"(?:^usage:\s|peer_mail: message is over \d+ bytes; not sent|no comm dir|refusing to|unknown role)",
    re.IGNORECASE | re.MULTILINE,
)


def _load_shared_secret_patterns() -> tuple[re.Pattern[str], ...]:
    """Load shared credential patterns from bin/ade-template-check via verified fd (floor always applies)."""
    try:
        candidate = BIN / "ade-template-check"
        source = _read_text_nofollow(candidate, max_bytes=MAX_TEMPLATE_BYTES, kind="ade-template-check")
        mod = types.ModuleType("ade_template_check_browser")
        mod.__file__ = str(candidate)
        exec(compile(source, str(candidate), "exec"), mod.__dict__)
        return tuple(rx for label, rx in mod.PATTERNS if label not in _SKIP_SHARED_SECRET_LABELS)
    except Exception:  # noqa: BLE001 — floor patterns always stay active
        return ()


_SHARED_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = ()

SECRET_FLAGS: frozenset[str] = frozenset(
    {
        "--private-key",
        "--pem",
        "--client-secret",
        "--token",
        "--password",
        "--merge-gate-private-key",
        "-private-key",
        "-pem",
        "-client-secret",
        "-token",
        "-password",
    }
)

# argv, optional stdin text → CompletedProcess (tests inject a fake).
Runner = Callable[..., "subprocess.CompletedProcess[str]"]


class BrowserTaskError(ValueError):
    """Invalid template, refused task, or refused argv."""


@dataclass(frozen=True)
class TemplateMeta:
    """Optional YAML-ish frontmatter fields we care about (stdlib parse)."""

    title: str | None = None
    url: str | None = None
    widens_access: bool = False
    raw: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class Template:
    task_id: str
    path: Path
    body: str
    meta: TemplateMeta


@dataclass(frozen=True)
class Rendered:
    task_id: str
    path: Path
    text: str
    url: str | None
    vars_used: dict[str, str]


@dataclass(frozen=True)
class RelayResult:
    status: str  # sent | unsent | dry-run | stored-unnotified | unknown
    task_id: str
    detail: str
    coding_bot: str | None = None
    prompt: str | None = None
    transport: str | None = None
    peer_link: str | None = None
    message_id: str | None = None
    signed: bool = False
    sign_key_id: str | None = None
    sign_nonce: str | None = None


def _safe_close(fd: int) -> None:
    if fd < 0:
        return
    try:
        os.close(fd)
    except OSError:
        pass


def _has_surrogates(value: str) -> bool:
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in value)


def _has_disallowed_chars(value: str, *, allow_whitespace: tuple[str, ...] = ()) -> bool:
    for ch in value:
        if ch in allow_whitespace:
            continue
        if ch == "\x00" or unicodedata.category(ch) in _DISALLOWED_UNICODE_CATS:
            return True
    return False


def _strip_ansi_and_controls(text: str, *, allow_newlines: bool = False) -> str:
    """Strip ANSI CSI/OSC/DCS/SOS/PM/APC/ESC sequences and disallowed controls in strict O(N) time."""
    out: list[str] = []
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        code = ord(ch)
        if ch == "\x1b":
            if i + 1 >= n:
                break
            nxt = text[i + 1]
            if nxt in "]PX^_":
                i += 2
                while i < n:
                    cur = text[i]
                    if cur in ("\x07", "\x9c"):
                        i += 1
                        break
                    if cur == "\x1b" and i + 1 < n and text[i + 1] == "\\":
                        i += 2
                        break
                    i += 1
                continue
            if nxt == "[":
                i += 2
                while i < n and 0x30 <= ord(text[i]) <= 0x3F:
                    i += 1
                while i < n and 0x20 <= ord(text[i]) <= 0x2F:
                    i += 1
                if i < n and 0x40 <= ord(text[i]) <= 0x7E:
                    i += 1
                continue
            ncode = ord(nxt)
            if 0x20 <= ncode <= 0x2E:
                i += 2
                while i < n and 0x20 <= ord(text[i]) <= 0x2F:
                    i += 1
                if i < n and 0x30 <= ord(text[i]) <= 0x7E:
                    i += 1
                continue
            if 0x30 <= ncode <= 0x7E:
                i += 2
                continue
            i += 1
            continue
        if ch in "\x9d\x90\x98\x9e\x9f":
            i += 1
            while i < n:
                cur = text[i]
                if cur in ("\x07", "\x9c"):
                    i += 1
                    break
                if cur == "\x1b" and i + 1 < n and text[i + 1] == "\\":
                    i += 2
                    break
                i += 1
            continue
        if ch == "\x9b":
            i += 1
            while i < n and 0x30 <= ord(text[i]) <= 0x3F:
                i += 1
            while i < n and 0x20 <= ord(text[i]) <= 0x2F:
                i += 1
            if i < n and 0x40 <= ord(text[i]) <= 0x7E:
                i += 1
            continue
        if ch in ("\r", "\n", "\t"):
            out.append(ch if allow_newlines else " ")
            i += 1
            continue
        if 0x20 <= code <= 0x7E:
            out.append(ch)
            i += 1
            continue
        if code == 0 or unicodedata.category(ch) in _DISALLOWED_UNICODE_CATS:
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _is_valid_port(port: str) -> bool:
    return (
        bool(port)
        and port.isascii()
        and port.isdigit()
        and not port.startswith("0")
        and len(port) <= 5
        and 1 <= int(port) <= 65535
    )


def _parse_host_port(seg: str) -> tuple[bool, bool]:
    """Return (is_clean_host, has_port) for an authority candidate."""
    if not seg:
        return False, False
    if seg.startswith("["):
        close = seg.find("]")
        if close == -1:
            return False, False
        ipv6 = seg[1:close]
        if (
            not ipv6
            or ":" not in ipv6
            or "..." in ipv6
            or not all(ch in _IPV6_HOST_CHARS for ch in ipv6)
        ):
            return False, False
        rest = seg[close + 1 :]
        if not rest:
            return True, False
        if rest.startswith(":") and _is_valid_port(rest[1:]):
            return True, True
        return False, False
    if seg.count(":") > 1:
        return False, False
    if ":" in seg:
        host, port = seg.split(":", 1)
        if not _is_valid_port(port):
            return False, True
        has_port = True
    else:
        host = seg
        has_port = False
    if not host or not host.isascii() or ".." in host:
        return False, has_port
    labels = host.split(".")
    if not all(_HOST_LABEL_RE.fullmatch(label) for label in labels):
        return False, has_port
    if len(labels) > 1 or has_port or host.casefold() == "localhost":
        return True, has_port
    return False, False


def _looks_like_host(seg: str) -> bool:
    return bool(seg) and (
        "." in seg or ":" in seg or seg.startswith("[") or seg.casefold() == "localhost"
    )


def _scrub_secret_kv_pairs(segment: str) -> str:
    if not segment or "=" not in segment:
        return segment
    parts = segment.split("&")
    changed = False
    for idx, part in enumerate(parts):
        if "=" not in part:
            continue
        raw_key, _eq, _val = part.partition("=")
        norm = raw_key
        for _ in range(3):
            decoded = unquote(norm)
            if decoded == norm:
                break
            norm = decoded
        if norm.strip().casefold().replace("-", "_") in _SECRET_QUERY_KEYS:
            parts[idx] = raw_key + "=<redacted>"
            changed = True
    return "&".join(parts) if changed else segment


def _scrub_query_and_fragment(qf_part: str) -> str:
    if not qf_part:
        return qf_part
    segments = qf_part.split("#")
    first = segments[0]
    if first.startswith("?"):
        segments[0] = "?<redacted>" if len(first) > 1 else "?"
    for idx in range(1, len(segments)):
        frag = segments[idx]
        q_idx = frag.find("?")
        if q_idx != -1:
            prefix = _scrub_secret_kv_pairs(frag[:q_idx])
            suffix = _scrub_secret_kv_pairs(frag[q_idx + 1 :])
            segments[idx] = prefix + "?" + suffix
        else:
            segments[idx] = _scrub_secret_kv_pairs(frag)
    return "#".join(segments)


def _advance_userinfo_at(before_qf: str, cur_at: int) -> int:
    while True:
        next_at = before_qf.find("@", cur_at + 1)
        if next_at == -1:
            return cur_at
        if before_qf[next_at - 1] == "/":
            slash_pos = before_qf.find("/", cur_at + 1, next_at)
            cur_host = before_qf[cur_at + 1 : next_at - 1] if slash_pos == -1 else before_qf[cur_at + 1 : slash_pos]
            is_clean, _has_port = _parse_host_port(cur_host)
            after_end = before_qf.find("/", next_at + 1)
            after_seg = before_qf[next_at + 1 :] if after_end == -1 else before_qf[next_at + 1 : after_end]
            if is_clean and not _looks_like_host(after_seg):
                return cur_at
        cur_at = next_at


def _scrub_url_segment(
    scheme: str,
    rest: str,
    *,
    inherit_query: bool = False,
    truncated: bool = False,
) -> tuple[str, bool]:
    q_idx = rest.find("?")
    h_idx = rest.find("#")
    if q_idx == -1 and h_idx == -1:
        before_qf = rest
        qf_part = ""
    elif q_idx == -1:
        before_qf = rest[:h_idx]
        qf_part = rest[h_idx:]
    elif h_idx == -1:
        before_qf = rest[:q_idx]
        qf_part = rest[q_idx:]
    else:
        cut = q_idx if q_idx < h_idx else h_idx
        before_qf = rest[:cut]
        qf_part = rest[cut:]

    inherited_q = ""
    if inherit_query:
        amp_idx = before_qf.find("&")
        if amp_idx != -1:
            inherited_q = "&<redacted>" if amp_idx + 1 < len(before_qf) else "&"
            before_qf = before_qf[:amp_idx]

    at_idx = before_qf.find("@")
    if at_idx == -1:
        if truncated and not qf_part and not inherited_q:
            return scheme + "://<redacted>", False
        return scheme + "://" + before_qf + inherited_q + _scrub_query_and_fragment(qf_part), False

    slash_idx = before_qf.find("/")
    if slash_idx == -1 or at_idx < slash_idx:
        redact = True
    else:
        first_seg = before_qf[:slash_idx]
        is_clean, has_port = _parse_host_port(first_seg)
        after_end = before_qf.find("/", at_idx + 1)
        after_seg = before_qf[at_idx + 1 :] if after_end == -1 else before_qf[at_idx + 1 : after_end]
        host_after_at = _looks_like_host(after_seg)
        if not is_clean:
            redact = True
        elif before_qf[at_idx - 1] != "/":
            redact = host_after_at
        else:
            redact = has_port and host_after_at
    if redact:
        redacted_at = _advance_userinfo_at(before_qf, at_idx)
        cleaned_before = "<redacted>" + before_qf[redacted_at:]
    else:
        cleaned_before = before_qf
    return scheme + "://" + cleaned_before + inherited_q + _scrub_query_and_fragment(qf_part), redact


def _find_scheme_start(text: str, sep: int, lower_bound: int) -> int:
    start = sep
    while start > lower_bound and text[start - 1] in _URL_SCHEME_CHARS:
        start -= 1
    while start < sep and not (text[start].isascii() and text[start].isalpha()):
        start += 1
    return start


def _is_url_stop(ch: str) -> bool:
    return ch in _URL_STOP_CHARS or ord(ch) < 0x20 or ord(ch) == 0x7F


def _scrub_url_credentials(text: str, *, truncated_at_end: bool = False) -> tuple[str, bool]:
    """Redact RFC userinfo, slash-bearing passwords, query strings, and secret fragments in strict O(N)."""
    if "://" not in text:
        return text, False
    out: list[str] = []
    saw_cred = False
    n = len(text)
    pos = 0
    while pos < n:
        sep = text.find("://", pos)
        if sep == -1:
            out.append(text[pos:])
            break
        scheme_start = _find_scheme_start(text, sep, pos)
        if scheme_start >= sep:
            out.append(text[pos : sep + 3])
            pos = sep + 3
            continue
        out.append(text[pos:scheme_start])
        chunk_end = sep + 3
        while chunk_end < n and not _is_url_stop(text[chunk_end]):
            chunk_end += 1

        # Collect nested "://" occurrences in this contiguous token in strict O(N) time.
        entries: list[tuple[int, int]] = [(scheme_start, sep)]
        saw_between_delim = False
        delim_scan = sep + 3
        scan = sep + 3
        while scan < chunk_end:
            nested_sep = text.find("://", scan, chunk_end)
            if nested_sep == -1:
                break
            prev_sep = entries[-1][1]
            nested_start = _find_scheme_start(text, nested_sep, prev_sep + 3)
            if nested_start < nested_sep and nested_start > prev_sep + 3:
                if nested_start > delim_scan:
                    if any(ch in "/?#&=@" for ch in text[delim_scan:nested_start]):
                        saw_between_delim = True
                    delim_scan = nested_start
                prev_char = text[nested_start - 1]
                if prev_char != ":" or saw_between_delim:
                    entries.append((nested_start, nested_sep))
                    saw_between_delim = False
                    delim_scan = nested_sep + 3
            scan = nested_sep + 3

        inherit_query = False
        last_index = len(entries) - 1
        for idx, (s_start, s_sep) in enumerate(entries):
            scheme = text[s_start:s_sep]
            rest_end = entries[idx + 1][0] if idx < last_index else chunk_end
            rest = text[s_sep + 3 : rest_end]
            is_tail_truncated = truncated_at_end and idx == last_index and chunk_end == n
            seg_out, seg_cred = _scrub_url_segment(
                scheme,
                rest,
                inherit_query=inherit_query,
                truncated=is_tail_truncated,
            )
            out.append(seg_out)
            if seg_cred:
                saw_cred = True
            if "?" in rest:
                last_q = rest.rfind("?")
                last_h = rest.rfind("#")
                inherit_query = last_q > last_h
        pos = chunk_end
    return "".join(out), saw_cred


def _has_url_userinfo(text: str) -> bool:
    """Linear O(N) check for URL userinfo / credential-bearing authorities."""
    _, has_cred = _scrub_url_credentials(text, truncated_at_end=False)
    return has_cred


def _scrub_urls(text: str, *, truncated_at_end: bool = False) -> str:
    """Linear O(N) URL scrubber redacting userinfo, query parameters, and secret fragments."""
    cleaned, _ = _scrub_url_credentials(text, truncated_at_end=truncated_at_end)
    return cleaned


def _find_secret_key_value_spans(text: str, *, skip_redacted: bool = False) -> list[tuple[int, int]]:
    """Find secret-looking key:value / key=value spans in strict O(N) time by scanning from ':' and '='."""
    if ":" not in text and "=" not in text:
        return []
    spans: list[tuple[int, int]] = []
    n = len(text)
    i = 0
    prev_end = 0
    while i < n:
        colon = text.find(":", i)
        eq = text.find("=", i)
        if colon == -1 and eq == -1:
            break
        if colon == -1:
            sep = eq
        elif eq == -1:
            sep = colon
        else:
            sep = colon if colon < eq else eq
        key_end = sep
        while key_end > prev_end and text[key_end - 1] in " \t":
            key_end -= 1
        quote_end = key_end
        if key_end > prev_end and text[key_end - 1] in "\"'":
            key_end -= 1
        key_start = key_end
        while key_start > prev_end and text[key_start - 1] in _KEY_NAME_CHARS:
            key_start -= 1
        span_start = key_start
        if key_start > prev_end and text[key_start - 1] in "\"'" and quote_end != key_end:
            span_start = key_start - 1
        key_len = key_end - key_start
        matched = False
        if key_len >= 4:
            key = text[max(key_start, key_end - 128) : key_end]
            if _SECRET_KEY_NAME_RE.fullmatch(key):
                val_start = sep + 1
                ws_limit = min(n, val_start + 16)
                while val_start < ws_limit and text[val_start] in " \t":
                    val_start += 1
                if val_start < n and text[val_start] in "\"'":
                    val_start += 1
                if skip_redacted and (
                    text.startswith("[redacted]", val_start) or text.startswith("<redacted>", val_start)
                ):
                    matched = False
                else:
                    val_end = val_start
                    while val_end < n and not text[val_end].isspace() and text[val_end] not in "\"',":
                        val_end += 1
                    if val_end - val_start >= 4:
                        if val_end < n and text[val_end] in "\"'":
                            val_end += 1
                        spans.append((span_start, val_end))
                        i = val_end
                        prev_end = val_end
                        matched = True
        if not matched:
            i = sep + 1
            prev_end = sep + 1
    return spans


def _scrub_secret_key_values(text: str) -> str:
    spans = _find_secret_key_value_spans(text, skip_redacted=True)
    if not spans:
        return text
    out: list[str] = []
    pos = 0
    for start, end in spans:
        out.append(text[pos:start])
        out.append("[redacted]")
        pos = end
    out.append(text[pos:])
    return "".join(out)


def _scrub_secret_patterns(text: str) -> str:
    begin_idx = text.find("-----BEGIN")
    if begin_idx != -1:
        text = text[:begin_idx] + "[redacted]"
    for pat in (*_BODY_FAST_PATTERNS, *_SHARED_SECRET_PATTERNS):
        text = pat.sub("[redacted]", text)
    return _scrub_secret_key_values(text)


def _sanitize_diagnostic(text: Any, *, max_len: int = 300) -> str:
    """Bound, strip ANSI/controls, redact URL userinfo/query/fragments and secrets in O(N) time."""
    if not isinstance(text, str):
        return ""
    truncated = len(text) > MAX_SANITIZE_INPUT_CHARS
    capped = text[:MAX_SANITIZE_INPUT_CHARS]
    cleaned = _strip_ansi_and_controls(capped, allow_newlines=False)
    cleaned = _scrub_urls(cleaned, truncated_at_end=truncated)
    cleaned = _scrub_secret_patterns(cleaned)
    collapsed = " ".join(cleaned.split())
    return collapsed[:max_len]


def _diag_repr(value: Any, *, max_len: int = 80) -> str:
    if isinstance(value, str):
        return repr(_sanitize_diagnostic(value, max_len=max_len))
    return repr(type(value).__name__)


def _validate_path(path: Path | str, *, kind: str, allow_relative: bool = True) -> Path:
    if not isinstance(path, (Path, str)):
        raise BrowserTaskError(f"{kind} must be a path")
    raw = os.fspath(path)
    if not isinstance(raw, str) or not raw:
        raise BrowserTaskError(f"{kind} must be a non-empty path")
    if len(raw) > MAX_PATH_LEN:
        raise BrowserTaskError(f"{kind} exceeds maximum path length ({MAX_PATH_LEN})")
    if _has_disallowed_chars(raw):
        raise BrowserTaskError(f"{kind} contains disallowed control or invisible characters")
    candidate = Path(raw)
    if ".." in candidate.parts:
        raise BrowserTaskError(f"{kind} must not contain '..' traversal segments")
    if not allow_relative and not os.path.isabs(raw):
        raise BrowserTaskError(f"{kind} must be an absolute path")
    return candidate


def _validate_home_value(value: Any) -> Path:
    if not isinstance(value, str) or not value:
        raise BrowserTaskError("HOME must be a non-empty absolute path")
    if value != value.strip():
        raise BrowserTaskError("HOME must not be whitespace or have leading/trailing whitespace")
    if value == "~" or value.startswith("~"):
        raise BrowserTaskError("HOME must not use '~'")
    if len(value) > MAX_PATH_LEN:
        raise BrowserTaskError(f"HOME exceeds maximum path length ({MAX_PATH_LEN})")
    if _has_disallowed_chars(value):
        raise BrowserTaskError("HOME contains disallowed control or invisible characters")
    if not value.startswith("/") or not os.path.isabs(value):
        raise BrowserTaskError("HOME must be an absolute path")
    candidate = Path(value)
    if ".." in candidate.parts:
        raise BrowserTaskError("HOME must not contain '..' traversal segments")
    return candidate


def _resolve_home(env: Mapping[str, str] | None = None) -> Path:
    """Resolve HOME: fall back to validated Path.home() strictly when 'HOME' is absent from env."""
    source = os.environ if env is None else env
    if "HOME" in source:
        return _validate_home_value(source["HOME"])
    try:
        fallback = str(Path.home())
    except (RuntimeError, OSError, ValueError) as exc:
        raise BrowserTaskError(f"cannot determine HOME directory: {_sanitize_diagnostic(str(exc))}") from exc
    return _validate_home_value(fallback)


def _open_nofollow_dir(path: Path | str, *, kind: str = "directory") -> int:
    """Walk path component-by-component with O_NOFOLLOW; allow macOS root /var,/tmp,/etc -> (/)private/<part>."""
    checked = _validate_path(path, kind=kind, allow_relative=True)
    if checked.is_absolute():
        abs_path = checked
    else:
        cwd = _validate_path(os.getcwd(), kind="cwd", allow_relative=False)
        abs_path = Path(cwd, *checked.parts)
    parts = [p for p in abs_path.parts if p not in ("", "/")]
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | _O_CLOEXEC
    dfd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | _O_CLOEXEC)
    try:
        for idx, part in enumerate(parts):
            if part in (".", ".."):
                raise BrowserTaskError(f"{kind} must not contain traversal segments")
            next_fd = -1
            try:
                next_fd = os.open(part, dir_flags, dir_fd=dfd)
            except OSError as exc:
                if exc.errno not in (errno.ELOOP, errno.ENOTDIR):
                    raise
                try:
                    lst = os.lstat(part, dir_fd=dfd)
                except OSError:
                    raise exc from None
                if not stat.S_ISLNK(lst.st_mode):
                    raise exc from None
                if sys.platform == "darwin" and idx == 0 and part in ("var", "tmp", "etc"):
                    if lst.st_uid != 0:
                        raise BrowserTaskError(f"refusing non-root system symlink /{part} in {kind}") from exc
                    try:
                        target = os.readlink(part, dir_fd=dfd)
                    except OSError as link_exc:
                        raise BrowserTaskError(f"cannot inspect symlink /{part} in {kind}") from link_exc
                    if target not in (f"private/{part}", f"/private/{part}"):
                        raise BrowserTaskError(f"refusing unexpected symlink target for /{part} in {kind}") from exc
                    priv_fd = os.open("private", dir_flags, dir_fd=dfd)
                    try:
                        priv_st = os.fstat(priv_fd)
                        if not stat.S_ISDIR(priv_st.st_mode) or priv_st.st_uid != 0:
                            raise BrowserTaskError(f"refusing untrusted /private directory in {kind}")
                        cand_fd = os.open(part, dir_flags, dir_fd=priv_fd)
                        try:
                            target_st = os.fstat(cand_fd)
                            if not stat.S_ISDIR(target_st.st_mode) or target_st.st_uid != 0:
                                raise BrowserTaskError(f"refusing untrusted /private/{part} directory in {kind}")
                        except BaseException:
                            _safe_close(cand_fd)
                            raise
                        next_fd = cand_fd
                    finally:
                        _safe_close(priv_fd)
                else:
                    raise BrowserTaskError(f"refusing symlink in {kind}: {part}") from exc
            try:
                if not stat.S_ISDIR(os.fstat(next_fd).st_mode):
                    raise BrowserTaskError(f"refusing non-directory in {kind}: {part}")
            except BaseException:
                _safe_close(next_fd)
                raise
            old_fd = dfd
            dfd = next_fd
            _safe_close(old_fd)
        return dfd
    except BaseException:
        _safe_close(dfd)
        raise


def _validate_single_filename(name: str, *, kind: str) -> str:
    if not isinstance(name, str) or not name or name in (".", "..") or "/" in name or "\\" in name:
        raise BrowserTaskError(f"invalid {kind} filename")
    if _has_disallowed_chars(name):
        raise BrowserTaskError(f"{kind} filename contains disallowed characters")
    return name


def _read_file_at_nofollow(dir_fd: int, name: str, *, max_bytes: int, kind: str) -> str:
    _validate_single_filename(name, kind=kind)
    flags = os.O_RDONLY | os.O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    try:
        fd = os.open(name, flags, dir_fd=dir_fd)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise BrowserTaskError(f"refusing symlink {kind}: {name}") from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise BrowserTaskError(f"refusing non-regular file for {kind}: {name}")
        if st.st_size > max_bytes:
            raise BrowserTaskError(f"{kind} exceeds maximum size ({max_bytes} bytes)")
        chunks: list[bytes] = []
        total = 0
        remaining = max_bytes + 1
        while remaining > 0:
            chunk = os.read(fd, min(65_536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            remaining -= len(chunk)
        if total > max_bytes:
            raise BrowserTaskError(f"{kind} exceeds maximum size ({max_bytes} bytes)")
        raw = b"".join(chunks)
    finally:
        _safe_close(fd)
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise BrowserTaskError(f"{kind} is not valid UTF-8") from exc
    if _has_surrogates(text):
        raise BrowserTaskError(f"{kind} contains invalid Unicode surrogates")
    return text


def _read_text_nofollow(path: Path, *, max_bytes: int, kind: str) -> str:
    checked = _validate_path(path, kind=kind, allow_relative=True)
    name = _validate_single_filename(checked.name, kind=kind)
    dir_fd = _open_nofollow_dir(checked.parent, kind=f"{kind} directory")
    try:
        return _read_file_at_nofollow(dir_fd, name, max_bytes=max_bytes, kind=kind)
    finally:
        _safe_close(dir_fd)


_SHARED_SECRET_PATTERNS = _load_shared_secret_patterns()


def _write_atomic_private(dir_fd: int, name: str, text: str, *, mode: int = 0o600) -> None:
    _validate_single_filename(name, kind="temp")
    if not isinstance(text, str) or _has_surrogates(text):
        raise BrowserTaskError("payload must be a valid Unicode string without surrogates")
    try:
        data = text.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise BrowserTaskError("payload is not valid UTF-8") from exc
    if len(data) > MAX_PROMPT_BYTES:
        raise BrowserTaskError(f"payload exceeds maximum size ({MAX_PROMPT_BYTES} bytes)")
    tmp_name = f".{name}.{os.getpid()}.{os.urandom(6).hex()}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | _O_CLOEXEC
    fd = os.open(tmp_name, flags, mode, dir_fd=dir_fd)
    replaced = False
    try:
        os.fchmod(fd, mode)
        view = memoryview(data)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write while persisting prompt")
            written += n
        os.fsync(fd)
        _safe_close(fd)
        fd = -1
        os.replace(tmp_name, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        replaced = True
        os.fsync(dir_fd)
    finally:
        _safe_close(fd)
        if not replaced:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass


def _reject_json_constant(value: str) -> Any:
    raise BrowserTaskError(f"invalid JSON constant: {value!r}")


def _prescan_json_bounds(
    raw: str,
    *,
    max_nodes: int = MAX_JSON_NODES,
    max_depth: int = MAX_JSON_DEPTH,
    kind: str = "JSON",
) -> None:
    """Single-pass O(N) pre-parse check blocking excess containers, depth, nodes, and integer digits."""
    n = len(raw)
    i = 0
    depth = 0
    nodes = 0
    while i < n:
        ch = raw[i]
        if ch in " \t\r\n,:":
            i += 1
            continue
        if ch == "{" or ch == "[":
            depth += 1
            if depth > max_depth:
                raise BrowserTaskError(f"{kind} exceeds maximum nesting depth ({max_depth})")
            nodes += 1
            if nodes > max_nodes:
                raise BrowserTaskError(f"{kind} exceeds maximum node count ({max_nodes})")
            i += 1
            continue
        if ch == "}" or ch == "]":
            if depth > 0:
                depth -= 1
            i += 1
            continue
        if ch == '"':
            i += 1
            while i < n:
                quote = raw.find('"', i)
                if quote == -1:
                    i = n
                    break
                bs = 0
                k = quote - 1
                while k >= i and raw[k] == "\\":
                    bs += 1
                    k -= 1
                i = quote + 1
                if bs % 2 == 0:
                    break
            while i < n and raw[i] in " \t\r\n":
                i += 1
            if i < n and raw[i] == ":":
                i += 1
                continue
            nodes += 1
            if nodes > max_nodes:
                raise BrowserTaskError(f"{kind} exceeds maximum node count ({max_nodes})")
            continue
        if ch == "-" or ("0" <= ch <= "9"):
            num_start = i + 1 if ch == "-" else i
            j = num_start
            while j < n and "0" <= raw[j] <= "9":
                j += 1
            int_digits = j - num_start
            is_float = j < n and raw[j] in ".eE"
            if is_float:
                if raw[j] == ".":
                    j += 1
                    while j < n and "0" <= raw[j] <= "9":
                        j += 1
                if j < n and raw[j] in "eE":
                    j += 1
                    if j < n and raw[j] in "+-":
                        j += 1
                    while j < n and "0" <= raw[j] <= "9":
                        j += 1
            elif int_digits > _MAX_INT_DIGITS:
                raise BrowserTaskError(f"{kind} integer exceeds {_MAX_INT_DIGITS} digits")
            i = j if j > i else i + 1
            nodes += 1
            if nodes > max_nodes:
                raise BrowserTaskError(f"{kind} exceeds maximum node count ({max_nodes})")
            continue
        if raw.startswith("true", i):
            i += 4
            nodes += 1
            if nodes > max_nodes:
                raise BrowserTaskError(f"{kind} exceeds maximum node count ({max_nodes})")
            continue
        if raw.startswith("false", i):
            i += 5
            nodes += 1
            if nodes > max_nodes:
                raise BrowserTaskError(f"{kind} exceeds maximum node count ({max_nodes})")
            continue
        if raw.startswith("null", i):
            i += 4
            nodes += 1
            if nodes > max_nodes:
                raise BrowserTaskError(f"{kind} exceeds maximum node count ({max_nodes})")
            continue
        break


def _validate_json_value(
    obj: Any,
    *,
    max_nodes: int = MAX_JSON_NODES,
    max_depth: int = MAX_JSON_DEPTH,
    kind: str = "JSON",
) -> None:
    stack: list[tuple[Any, int]] = [(obj, 0)]
    nodes = 0
    while stack:
        node, depth = stack.pop()
        if depth > max_depth:
            raise BrowserTaskError(f"{kind} exceeds maximum nesting depth ({max_depth})")
        nodes += 1
        if nodes > max_nodes:
            raise BrowserTaskError(f"{kind} exceeds maximum node count ({max_nodes})")
        if node is None or type(node) is bool:
            continue
        if type(node) is int:
            if node.bit_length() > _MAX_INT_BIT_LENGTH:
                raise BrowserTaskError(f"{kind} integer exceeds {_MAX_INT_DIGITS} digits")
            try:
                if len(str(node).lstrip("-")) > _MAX_INT_DIGITS:
                    raise BrowserTaskError(f"{kind} integer exceeds {_MAX_INT_DIGITS} digits")
            except (ValueError, OverflowError) as exc:
                raise BrowserTaskError(f"{kind} integer exceeds {_MAX_INT_DIGITS} digits or representable bounds") from exc
            continue
        if type(node) is float:
            if not math.isfinite(node):
                raise BrowserTaskError(f"{kind} contains non-finite float")
            continue
        if type(node) is str:
            if len(node) > MAX_PROMPT_BYTES:
                raise BrowserTaskError(f"{kind} string exceeds maximum length")
            if _has_surrogates(node):
                raise BrowserTaskError(f"{kind} contains invalid Unicode surrogates")
            continue
        if type(node) is dict:
            for k, v in node.items():
                if type(k) is not str or _has_surrogates(k):
                    raise BrowserTaskError(f"{kind} object key must be a valid string without surrogates")
                if len(k) > MAX_PATH_LEN:
                    raise BrowserTaskError(f"{kind} object key exceeds maximum length")
                if depth + 1 > max_depth:
                    raise BrowserTaskError(f"{kind} exceeds maximum nesting depth ({max_depth})")
                if nodes + len(stack) >= max_nodes:
                    raise BrowserTaskError(f"{kind} exceeds maximum node count ({max_nodes})")
                stack.append((v, depth + 1))
            continue
        if type(node) is list:
            for item in node:
                if depth + 1 > max_depth:
                    raise BrowserTaskError(f"{kind} exceeds maximum nesting depth ({max_depth})")
                if nodes + len(stack) >= max_nodes:
                    raise BrowserTaskError(f"{kind} exceeds maximum node count ({max_nodes})")
                stack.append((item, depth + 1))
            continue
        raise BrowserTaskError(f"{kind} contains unsupported value type: {type(node).__name__}")


def _parse_json_bounded(
    raw: str,
    *,
    max_bytes: int = MAX_JSON_BYTES,
    max_nodes: int = MAX_JSON_NODES,
    max_depth: int = MAX_JSON_DEPTH,
    kind: str = "JSON",
) -> Any:
    if type(raw) is not str:
        raise BrowserTaskError(f"{kind} input must be a string")
    if _has_surrogates(raw):
        raise BrowserTaskError(f"{kind} contains invalid Unicode surrogates")
    try:
        raw_bytes = raw.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise BrowserTaskError(f"{kind} is not valid UTF-8") from exc
    if len(raw_bytes) > max_bytes:
        raise BrowserTaskError(f"{kind} exceeds maximum size ({max_bytes} bytes)")
    _prescan_json_bounds(raw, max_nodes=max_nodes, max_depth=max_depth, kind=kind)

    def _reject_dup_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for k, v in pairs:
            if k in obj:
                raise BrowserTaskError(f"{kind} contains duplicate object key: {_diag_repr(k, max_len=64)}")
            obj[k] = v
        return obj

    def _strict_int(token: str) -> int:
        if len(token.lstrip("-")) > _MAX_INT_DIGITS:
            raise BrowserTaskError(f"{kind} integer exceeds {_MAX_INT_DIGITS} digits")
        return int(token)

    def _strict_float(token: str) -> float:
        value = float(token)
        if not math.isfinite(value):
            raise BrowserTaskError(f"{kind} contains non-finite float")
        return value

    try:
        parsed = json.loads(
            raw,
            parse_constant=_reject_json_constant,
            parse_int=_strict_int,
            parse_float=_strict_float,
            object_pairs_hook=_reject_dup_keys,
        )
    except BrowserTaskError:
        raise
    except (json.JSONDecodeError, ValueError, OverflowError, RecursionError) as exc:
        raise BrowserTaskError(f"invalid {kind}: {_sanitize_diagnostic(str(exc), max_len=160)}") from exc
    _validate_json_value(parsed, max_nodes=max_nodes, max_depth=max_depth, kind=kind)
    return parsed


def _validate_github_url(url: str, *, task_id: str) -> str:
    if (
        type(url) is not str
        or not url
        or _has_disallowed_chars(url)
        or any(ch.isspace() for ch in url)
        or "\\" in url
        or not url.startswith("https://github.com/")
    ):
        raise BrowserTaskError(
            f"task {task_id!r}: url must start with https://github.com/, got {_diag_repr(url, max_len=160)}"
        )
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError as exc:
        raise BrowserTaskError(
            f"task {task_id!r}: invalid url: {_diag_repr(url, max_len=160)}"
        ) from exc
    decoded_path = parsed.path
    for _ in range(3):
        nxt = unquote(decoded_path)
        if nxt == decoded_path:
            break
        decoded_path = nxt
    low_path = parsed.path.lower()
    if (
        parsed.scheme != "https"
        or parsed.netloc != "github.com"
        or parsed.hostname != "github.com"
        or parsed.username is not None
        or parsed.password is not None
        or port is not None
        or parsed.query
        or "?" in url
        or parsed.fragment
        or "#" in url
        or unquote(decoded_path) != decoded_path
        or "%2e" in low_path
        or "%2f" in low_path
        or "%5c" in low_path
        or "\\" in decoded_path
        or "//" in decoded_path
        or _has_disallowed_chars(decoded_path)
        or ".." in parsed.path.split("/")
        or ".." in decoded_path.split("/")
        or "." in parsed.path.split("/")
        or "." in decoded_path.split("/")
    ):
        raise BrowserTaskError(
            f"task {task_id!r}: url must start with https://github.com/, got {_diag_repr(url, max_len=160)}"
        )
    return url


def repo_root_from_here() -> Path:
    return Path(__file__).resolve().parent.parent


def default_prompts_dir(root: Path) -> Path:
    return root / "prompts" / "browser"


def default_github_config_path(root: Path) -> Path:
    return root / "config" / "github.toml"


def refuse_secret_argv(argv: list[str] | None) -> None:
    """Raise BrowserTaskError when argv appears to carry secret material.

    Private keys and tokens never travel on the command line (review rule 3;
    S7 §4: secrets stay with the operator / ``gh secret set``).
    """
    if not argv:
        return
    for i, arg in enumerate(argv):
        if not isinstance(arg, str):
            continue
        low = arg.lower().split("=", 1)[0]
        if low in SECRET_FLAGS:
            raise BrowserTaskError(
                f"refuse secret flag {low!r} on argv; "
                "browser tasks never take secrets (operator stores keys with "
                "`gh secret set … < file`)"
            )
        if _has_url_userinfo(arg):
            raise BrowserTaskError(
                f"refuse secret material on argv (arg[{i}] contains URL userinfo); "
                "browser tasks never take secrets"
            )
        for pat in SECRET_ARGV_PATTERNS:
            if pat.search(arg):
                raise BrowserTaskError(
                    "refuse secret material on argv "
                    f"(arg[{i}] matched {pat.pattern!r}); "
                    "browser tasks never take secrets"
                )


def validate_owner_repo(value: str, *, kind: str) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > MAX_OWNER_REPO_LEN
        or value == "."
        or ".." in value
        or not OWNER_REPO_RE.fullmatch(value)
    ):
        raise BrowserTaskError(
            f"{kind} must match {OWNER_REPO_RE.pattern!r} "
            f"(max {MAX_OWNER_REPO_LEN} chars, no '..'), got {_diag_repr(value)}"
        )
    return value


def validate_task_id(task_id: str) -> str:
    if not isinstance(task_id, str) or not TASK_ID_RE.fullmatch(task_id):
        raise BrowserTaskError(
            f"task id must match {TASK_ID_RE.pattern!r}, got {_diag_repr(task_id)}"
        )
    if task_id in WIDEN_TASK_IDS:
        raise BrowserTaskError(
            f"refuse task {task_id!r}: widens access (S7 never-through-bot)"
        )
    return task_id


def _parse_frontmatter(text: str) -> tuple[TemplateMeta, str]:
    """Parse a minimal ``---\\nkey: value\\n---`` block; body is the rest."""
    if not isinstance(text, str):
        raise BrowserTaskError("template content must be a string")
    if "\x00" in text or _has_surrogates(text):
        raise BrowserTaskError("template contains disallowed NUL or surrogate characters")
    if text.startswith("\ufeff"):
        raise BrowserTaskError("template must not start with a UTF-8 BOM")
    if not (
        text.startswith(FRONTMATTER_BOUNDARY + "\n")
        or text.startswith(FRONTMATTER_BOUNDARY + "\r\n")
    ):
        return TemplateMeta(), text
    lines = text.splitlines()
    i = 1
    fm_bytes = 0
    raw: dict[str, str] = {}
    while i < len(lines) and lines[i].strip() != FRONTMATTER_BOUNDARY:
        line = lines[i]
        i += 1
        fm_bytes += len(line.encode("utf-8")) + 1
        if fm_bytes > MAX_FRONTMATTER_BYTES:
            raise BrowserTaskError(f"frontmatter exceeds maximum size ({MAX_FRONTMATTER_BYTES} bytes)")
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if ":" not in line:
            raise BrowserTaskError(f"frontmatter line needs 'key: value': {_diag_repr(line)}")
        key, _, value = line.partition(":")
        key = key.strip()
        value = value.strip()
        if not FRONTMATTER_KEY_RE.fullmatch(key):
            raise BrowserTaskError(f"invalid frontmatter key: {_diag_repr(key)}")
        if key in raw:
            raise BrowserTaskError(f"duplicate frontmatter key: {key!r}")
        if len(raw) >= MAX_FRONTMATTER_KEYS:
            raise BrowserTaskError(f"frontmatter exceeds maximum key count ({MAX_FRONTMATTER_KEYS})")
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        if _has_disallowed_chars(value):
            raise BrowserTaskError(f"frontmatter value for {key!r} contains disallowed characters")
        raw[key] = value
    if i >= len(lines) or lines[i].strip() != FRONTMATTER_BOUNDARY:
        raise BrowserTaskError("frontmatter missing closing ---")
    body = "\n".join(lines[i + 1 :])
    if body.startswith("\n"):
        body = body[1:]
    raw_widens = raw.get("widens_access", "false").strip().lower()
    if raw_widens in {"true", "yes", "1"}:
        widens = True
    elif raw_widens in {"false", "no", "0"}:
        widens = False
    else:
        raise BrowserTaskError(f"invalid widens_access value: {_diag_repr(raw_widens)}")
    return (
        TemplateMeta(
            title=raw.get("title"),
            url=raw.get("url"),
            widens_access=widens,
            raw=dict(raw),
        ),
        body,
    )


def _template_from_text(path: Path, tid: str, text: str) -> Template:
    meta, body = _parse_frontmatter(text)
    if meta.widens_access:
        raise BrowserTaskError(
            f"{path}: widens_access=true refused (S7 never-through-bot)"
        )
    if not body.strip():
        raise BrowserTaskError(f"{path}: empty body")
    return Template(task_id=tid, path=path, body=body, meta=meta)


def load_template(path: Path, *, task_id: str | None = None) -> Template:
    checked = _validate_path(path, kind="template path")
    tid = validate_task_id(task_id or checked.stem)
    try:
        text = _read_text_nofollow(checked, max_bytes=MAX_TEMPLATE_BYTES, kind="template")
    except OSError as e:
        raise BrowserTaskError(f"{checked}: {_sanitize_diagnostic(str(e))}") from e
    return _template_from_text(checked, tid, text)


def list_templates(prompts_dir: Path) -> list[Template]:
    checked = _validate_path(prompts_dir, kind="prompts directory")
    try:
        dir_fd = _open_nofollow_dir(checked, kind="prompts directory")
    except (FileNotFoundError, NotADirectoryError) as e:
        raise BrowserTaskError(f"{checked}: prompts directory missing") from e
    except OSError as e:
        raise BrowserTaskError(f"{checked}: {_sanitize_diagnostic(str(e))}") from e
    try:
        out: list[Template] = []
        for name in sorted(os.listdir(dir_fd)):
            if not name.endswith(".md") or name.lower() == "readme.md":
                continue
            stem = name[:-3]
            try:
                tid = validate_task_id(stem)
            except BrowserTaskError:
                continue  # skip non-task markdown
            try:
                text = _read_file_at_nofollow(dir_fd, name, max_bytes=MAX_TEMPLATE_BYTES, kind="template")
            except OSError as e:
                raise BrowserTaskError(f"{checked / name}: {_sanitize_diagnostic(str(e))}") from e
            out.append(_template_from_text(checked / name, tid, text))
        return out
    finally:
        _safe_close(dir_fd)


def _skip_toml_quoted(text: str, i: int) -> int:
    n = len(text)
    if text.startswith('"""', i):
        j = i + 3
        while True:
            q = text.find('"', j)
            if q < 0:
                raise ValueError("unterminated TOML multiline basic string")
            bs = 0
            k = q - 1
            while k >= j and text[k] == "\\":
                bs += 1
                k -= 1
            if bs % 2 == 0 and text.startswith('"""', q):
                end = q + 3
                extra = 0
                while extra < 2 and end < n and text[end] == '"':
                    end += 1
                    extra += 1
                return end
            j = q + 1
    if text.startswith("'''", i):
        q = text.find("'''", i + 3)
        if q < 0:
            raise ValueError("unterminated TOML multiline literal string")
        end = q + 3
        extra = 0
        while extra < 2 and end < n and text[end] == "'":
            end += 1
            extra += 1
        return end
    if text[i] == '"':
        j = i + 1
        while True:
            q = text.find('"', j)
            if q < 0:
                raise ValueError("unterminated TOML basic string")
            bs = 0
            k = q - 1
            while k >= j and text[k] == "\\":
                bs += 1
                k -= 1
            if bs % 2 == 0:
                return q + 1
            j = q + 1
    q = text.find("'", i + 1)
    if q < 0:
        raise ValueError("unterminated TOML literal string")
    return q + 1


def _prescan_toml_bounds(
    text: str,
    *,
    max_depth: int = MAX_CONFIG_DEPTH,
    max_nodes: int = MAX_CONFIG_NODES,
    max_number_chars: int = _MAX_INT_DIGITS,
) -> None:
    """Single-pass O(N) pre-parse check blocking excess TOML depth, nodes, and long numeric tokens."""
    n = len(text)
    i = 0
    containers: list[str] = []
    nodes = 1
    line_start = True
    expect_value = False
    after_eq = False
    key_segments = 1
    while i < n:
        ch = text[i]
        if ch in " \t\r":
            m = _TOML_HWS_RE.match(text, i)
            i = m.end() if m is not None else i + 1
            continue
        if ch == "\n":
            line_start = True
            after_eq = False
            key_segments = 1
            expect_value = bool(containers) and containers[-1] == "["
            i += 1
            continue
        if ch == "#":
            nl = text.find("\n", i + 1)
            if nl < 0:
                break
            i = nl
            continue
        if ch in "\"'":
            i = _skip_toml_quoted(text, i)
            line_start = False
            after_eq = False
            expect_value = False
            continue
        if line_start and not containers and ch == "[":
            is_arr_tbl = i + 1 < n and text[i + 1] == "["
            if is_arr_tbl and i + 2 < n and text[i + 2] == "[":
                raise ValueError("invalid TOML table header")
            j = i + (2 if is_arr_tbl else 1)
            segments = 1
            closed = False
            while j < n:
                hc = text[j]
                if hc == "\n":
                    raise ValueError("unterminated TOML table header")
                if hc in "\"'":
                    j = _skip_toml_quoted(text, j)
                    continue
                if hc == ".":
                    segments += 1
                    if segments > max_depth:
                        raise ValueError("TOML table depth exceeded")
                    j += 1
                    continue
                if hc == "]":
                    if is_arr_tbl:
                        if j + 1 >= n or text[j + 1] != "]":
                            raise ValueError("unterminated TOML array-of-tables header")
                        j += 2
                    else:
                        j += 1
                    closed = True
                    break
                j += 1
            if not closed:
                raise ValueError("unterminated TOML table header")
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("TOML node limit exceeded")
            line_start = False
            after_eq = False
            expect_value = False
            key_segments = 1
            i = j
            continue
        line_start = False
        if ch in "[{":
            containers.append(ch)
            if len(containers) > max_depth:
                raise ValueError("TOML nesting depth exceeded")
            if not after_eq:
                nodes += 1
                if nodes > max_nodes:
                    raise ValueError("TOML node limit exceeded")
            after_eq = False
            key_segments = 1
            expect_value = ch == "["
            i += 1
            continue
        if ch in "]}":
            expected = "[" if ch == "]" else "{"
            if not containers or containers.pop() != expected:
                raise ValueError("mismatched TOML closing delimiter")
            after_eq = False
            expect_value = False
            key_segments = 1
            i += 1
            continue
        if ch == "=":
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("TOML node limit exceeded")
            after_eq = True
            expect_value = True
            key_segments = 1
            i += 1
            continue
        if ch == ",":
            after_eq = False
            key_segments = 1
            if containers and containers[-1] == "[":
                nodes += 1
                if nodes > max_nodes:
                    raise ValueError("TOML node limit exceeded")
                expect_value = True
            else:
                expect_value = False
            i += 1
            continue
        if expect_value and (ch in "-+" or ("0" <= ch <= "9")):
            j = i + 1
            while j < n and text[j] not in " \t\r\n#,]}":
                j += 1
                if j - i > max_number_chars:
                    raise ValueError("TOML numeric token too long")
            i = j
            after_eq = False
            expect_value = False
            continue
        if ch == "." and not expect_value and (not containers or containers[-1] == "{"):
            key_segments += 1
            if len(containers) + key_segments - 1 > max_depth:
                raise ValueError("TOML key depth exceeded")
        after_eq = False
        expect_value = False
        i += 1
    if containers:
        raise ValueError("unclosed TOML container")


def load_github_defaults(root: Path) -> dict[str, str]:
    """Best-effort owner/repo/app_name/manifest from config/github.toml."""
    checked_root = _validate_path(root, kind="root")
    path = default_github_config_path(checked_root)
    try:
        dir_fd = _open_nofollow_dir(path.parent, kind="config directory")
    except (FileNotFoundError, NotADirectoryError):
        return {}
    except OSError:
        return {}
    try:
        text = _read_file_at_nofollow(dir_fd, path.name, max_bytes=MAX_CONFIG_BYTES, kind="github config")
    except FileNotFoundError:
        return {}
    except OSError:
        return {}
    finally:
        _safe_close(dir_fd)
    try:
        _prescan_toml_bounds(text)
        data = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, ValueError, RecursionError):
        return {}
    gh = data.get("github")
    if type(gh) is not dict:
        return {}
    out: dict[str, str] = {}
    for key, alias in (
        ("owner", "owner"),
        ("repository", "repo"),
        ("app_name", "app_name"),
        ("manifest", "manifest"),
    ):
        val = gh.get(key)
        if type(val) is str:
            stripped = val.strip()
            if not stripped or len(stripped) > 256 or _has_disallowed_chars(stripped):
                continue
            if alias == "manifest" and (os.path.isabs(stripped) or ".." in Path(stripped).parts):
                continue
            out[alias] = stripped
    if "owner" in out and "repo" in out:
        out["owner_repo"] = f"{out['owner']}/{out['repo']}"
    return out


def build_vars(
    *,
    root: Path,
    owner: str | None = None,
    repo: str | None = None,
    extra: dict[str, str] | None = None,
) -> dict[str, str]:
    defaults = load_github_defaults(root)
    merged = dict(defaults)
    if owner is not None:
        merged["owner"] = validate_owner_repo(owner, kind="owner")
    if repo is not None:
        merged["repo"] = validate_owner_repo(repo, kind="repo")
    if extra is not None:
        if not isinstance(extra, Mapping):
            raise BrowserTaskError("extra variables must be a mapping")
        for k, v in extra.items():
            if not isinstance(k, str) or not VAR_NAME_RE.fullmatch(k):
                raise BrowserTaskError(f"invalid var name {_diag_repr(k)}")
            if not isinstance(v, str) or len(v) > MAX_VAR_VALUE_LEN or _has_disallowed_chars(v):
                raise BrowserTaskError(f"invalid value for var {k!r}")
            merged[k] = v
    if "owner" in merged:
        validate_owner_repo(merged["owner"], kind="owner")
    if "repo" in merged:
        validate_owner_repo(merged["repo"], kind="repo")
    if "owner" in merged and "repo" in merged:
        merged["owner_repo"] = f"{merged['owner']}/{merged['repo']}"
    # Safe defaults for templates that mention the App even without github.toml.
    merged.setdefault("app_name", "ade-merge-gate")
    merged.setdefault("manifest", ".github/app-manifest.json")
    return merged


def render_body(body: str, variables: dict[str, str]) -> tuple[str, dict[str, str]]:
    if not isinstance(body, str):
        raise BrowserTaskError("template body must be a string")
    if not isinstance(variables, Mapping):
        raise BrowserTaskError("template variables must be a mapping")
    used: dict[str, str] = {}
    missing: list[str] = []

    def repl(m: re.Match[str]) -> str:
        key = m.group(1)
        if key not in variables:
            missing.append(key)
            return m.group(0)
        val = variables[key]
        if not isinstance(val, str) or _has_surrogates(val) or "\x00" in val:
            raise BrowserTaskError(f"invalid value for template variable {key!r}")
        used[key] = val
        return val

    text = VAR_RE.sub(repl, body)
    if missing:
        uniq = sorted(set(missing))
        raise BrowserTaskError(
            "template variables missing: " + ", ".join(uniq)
        )
    return text, used


def render_task(
    root: Path,
    task_id: str,
    *,
    owner: str | None = None,
    repo: str | None = None,
    extra: dict[str, str] | None = None,
    prompts_dir: Path | None = None,
) -> Rendered:
    checked_root = _validate_path(root, kind="root")
    tid = validate_task_id(task_id)
    pdir = _validate_path(prompts_dir, kind="prompts directory") if prompts_dir is not None else default_prompts_dir(checked_root)
    filename = f"{tid}.md"
    path = pdir / filename
    try:
        dir_fd = _open_nofollow_dir(pdir, kind="prompts directory")
    except (FileNotFoundError, NotADirectoryError) as exc:
        raise BrowserTaskError(f"unknown task {tid!r} (have: none)") from exc
    except OSError as exc:
        raise BrowserTaskError(f"{pdir}: {_sanitize_diagnostic(str(exc))}") from exc
    try:
        try:
            text_raw = _read_file_at_nofollow(dir_fd, filename, max_bytes=MAX_TEMPLATE_BYTES, kind="template")
        except FileNotFoundError as exc:
            known = [t.task_id for t in list_templates(pdir)]
            raise BrowserTaskError(
                f"unknown task {tid!r} (have: {', '.join(known) or 'none'})"
            ) from exc
        except OSError as exc:
            raise BrowserTaskError(f"{path}: {_sanitize_diagnostic(str(exc))}") from exc
    finally:
        _safe_close(dir_fd)
    tmpl = _template_from_text(path, tid, text_raw)
    variables = build_vars(root=checked_root, owner=owner, repo=repo, extra=extra)
    # Hard requirement for any template that mentions owner/repo placeholders.
    needed = set(VAR_RE.findall(tmpl.body))
    for key in ("owner", "repo", "owner_repo"):
        if key in needed and key not in variables:
            raise BrowserTaskError(
                f"task {tid!r} needs {key}= (pass --owner/--repo or config/github.toml)"
            )
    text, used = render_body(tmpl.body, variables)
    url = tmpl.meta.url
    if url:
        url, url_used = render_body(url, variables)
        used = {**used, **url_used}
        # Injection containment: only hardcoded github.com settings URLs
        # after owner/repo substitution — never open arbitrary hosts from templates.
        url = _validate_github_url(url, task_id=tid)
    final_text = text if text.endswith("\n") else text + "\n"
    if len(final_text.encode("utf-8")) > MAX_PROMPT_BYTES:
        raise BrowserTaskError(f"rendered prompt exceeds maximum size ({MAX_PROMPT_BYTES} bytes)")
    return Rendered(
        task_id=tid,
        path=path,
        text=final_text,
        url=url,
        vars_used=used,
    )


def find_coding_bot(path_env: str | None = None) -> str | None:
    """Return absolute path to ``coding-bot`` if present on PATH."""
    if path_env is not None and not isinstance(path_env, str):
        raise BrowserTaskError("path_env must be a string")
    env = os.environ if path_env is None else {"PATH": path_env}
    found = shutil.which("coding-bot", path=env.get("PATH"))
    if found and os.path.isabs(found) and not _has_disallowed_chars(found):
        return found
    return None


def find_peer_link(path_env: str | None = None) -> str | None:
    """Return absolute path to ``peer-link`` if present on PATH."""
    if path_env is not None and not isinstance(path_env, str):
        raise BrowserTaskError("path_env must be a string")
    env = os.environ if path_env is None else {"PATH": path_env}
    found = shutil.which("peer-link", path=env.get("PATH"))
    if found and os.path.isabs(found) and not _has_disallowed_chars(found):
        return found
    return None


def validate_role(value: str, *, kind: str) -> str:
    if not isinstance(value, str) or not ROLE_RE.fullmatch(value):
        raise BrowserTaskError(f"{kind} role must match {ROLE_RE.pattern}: {_diag_repr(value)}")
    return value


def _sanitized_child_env(
    extra_drop: tuple[str, ...] = (),
    *,
    env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Return an explicit child environment stripped of private signing keys and NATS seeds."""
    source = os.environ if env is None else env
    if "HOME" in source:
        _validate_home_value(source["HOME"])
    drop = {"ADE_SIGN_PRIVATE_KEY_PEM", "ADE_SIGN_PRIVATE_KEY", "ADE_SIGN_PRIVATE_KEY_FILE"}
    for name in extra_drop:
        if isinstance(name, str) and name:
            drop.add(name)
    out_env: dict[str, str] = {}
    for k, v in source.items():
        if (
            k in drop
            or k.startswith("ADE_NATS_CLOUD_")
            or k.endswith(("_PRIVATE_KEY", "_PRIVATE_KEY_PEM", "_SIGNING_SEED"))
        ):
            continue
        out_env[k] = v
    return out_env


def _default_runner(
    argv: list[str],
    *,
    input_text: str | None = None,
    drop_env: tuple[str, ...] = (),
) -> subprocess.CompletedProcess[str]:
    if not isinstance(argv, (list, tuple)) or not argv or not all(isinstance(a, str) and "\x00" not in a for a in argv):
        raise BrowserTaskError("subprocess argv must be a non-empty list of NUL-free strings")
    cmd = list(argv)
    refuse_secret_argv(cmd)
    child_env = _sanitized_child_env(drop_env)
    if input_text is None:
        return subprocess.run(  # noqa: S603 — argv list only, never shell
            cmd,
            stdin=subprocess.DEVNULL,
            env=child_env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            close_fds=True,
            timeout=DEFAULT_SUBPROCESS_TIMEOUT_SECONDS,
        )
    if not isinstance(input_text, str) or _has_surrogates(input_text):
        raise BrowserTaskError("subprocess input must be a valid string without surrogates")
    return subprocess.run(  # noqa: S603 — argv list only, never shell
        cmd,
        input=input_text,
        env=child_env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        close_fds=True,
        timeout=DEFAULT_SUBPROCESS_TIMEOUT_SECONDS,
    )


def refuse_secret_body(body: str) -> None:
    """Refuse rendered prompt text carrying secret material before any transport write."""
    if not isinstance(body, str):
        raise BrowserTaskError("rendered body must be a string")
    if _has_url_userinfo(body) or _find_secret_key_value_spans(body, skip_redacted=False):
        raise BrowserTaskError(
            "refusing to relay prompt containing secret material (never persist credentials in transport)"
        )
    for pat in (*_BODY_FAST_PATTERNS, *_SHARED_SECRET_PATTERNS):
        if pat.search(body):
            raise BrowserTaskError(
                "refusing to relay prompt containing secret material (never persist credentials in transport)"
            )


def refuse_secret_rendered(
    rendered: Rendered,
    *,
    extra_fields: tuple[str | None, ...] = (),
) -> None:
    """Scan every outbound string field (prompt, URL, variable values, and metadata) before signing/delivery."""
    if not isinstance(rendered, Rendered):
        raise BrowserTaskError("rendered must be a Rendered instance")
    if not isinstance(rendered.text, str) or "\x00" in rendered.text or _has_surrogates(rendered.text):
        raise BrowserTaskError("rendered prompt text must be a valid string without NUL or surrogates")
    if len(rendered.text.encode("utf-8")) > MAX_PROMPT_BYTES:
        raise BrowserTaskError(f"rendered prompt exceeds maximum size ({MAX_PROMPT_BYTES} bytes)")
    refuse_secret_body(rendered.text)
    if rendered.url is not None:
        if not isinstance(rendered.url, str) or _has_disallowed_chars(rendered.url):
            raise BrowserTaskError("rendered url must be a valid string without control characters")
        refuse_secret_body(rendered.url)
    if not isinstance(rendered.vars_used, Mapping):
        raise BrowserTaskError("rendered vars_used must be a mapping")
    for k, v in rendered.vars_used.items():
        if not isinstance(k, str) or "\x00" in k or _has_surrogates(k):
            raise BrowserTaskError("rendered variable name must be a valid string")
        if not isinstance(v, str) or "\x00" in v or _has_surrogates(v):
            raise BrowserTaskError("rendered variable value must be a valid string")
        refuse_secret_body(k)
        refuse_secret_body(v)
    for item in extra_fields:
        if item is not None:
            if not isinstance(item, str) or "\x00" in item or _has_surrogates(item):
                raise BrowserTaskError("extra outbound field must be a valid string")
            if item:
                refuse_secret_body(item)


_TOP_OPEN_FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})([^\r\n]*)$")
_TOP_CLOSE_FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})[ \t]*$")
_HTML_OPEN = re.compile(r"<!--|<pre\b|<details\b", re.IGNORECASE)
_HTML_CLOSE = {
    "<!--": re.compile(r"-->"),
    "<pre": re.compile(r"</pre>", re.IGNORECASE),
    "<details": re.compile(r"</details>", re.IGNORECASE),
}


_DETAILS_OPEN = re.compile(r"<details\b[^>]*>", re.IGNORECASE)
_DETAILS_CLOSE = re.compile(r"</details>", re.IGNORECASE)


def _scan_transport_grammar(text: str) -> tuple[list[str], bool, bool, bool]:
    """Unified transport-grammar scanner tracking code fences, HTML comments, <pre>, and nested <details>.

    Returns (signed_blocks, has_unclosed_fence, has_unclosed_html, saw_trailing_after_signed).
    """
    blocks: list[str] = []
    fence: tuple[str, int, bool, list[str]] | None = None
    html_end = None  # active closer regex for <!-- or <pre>
    details_depth = 0
    saw_trailing = False
    for raw in text.splitlines():
        if fence is not None:
            m = _TOP_CLOSE_FENCE.match(raw)
            if m and m.group(1)[0] == fence[0] and len(m.group(1)) >= fence[1]:
                if fence[2]:
                    blocks.append("\n".join(fence[3]).strip())
                fence = None
                continue
            if fence[2]:
                fence[3].append(raw)
            continue
        if blocks and raw.strip():
            saw_trailing = True
        if html_end is None:
            m = _TOP_OPEN_FENCE.match(raw)
            if m:
                delim = m.group(1)
                info = m.group(2).strip()
                if not (delim[0] == "`" and "`" in info):
                    fence = (delim[0], len(delim), info == SIGNED_FENCE_TAG, [])
                    continue
        s = raw
        while s:
            if html_end is not None:
                mc = html_end.search(s)
                if not mc:
                    break
                s = s[mc.end():]
                html_end = None
                continue
            # Outside <!-- / <pre>: scan next HTML opener or </details> closer in left-to-right order.
            m_open = _HTML_OPEN.search(s)
            m_dclose = _DETAILS_CLOSE.search(s) if details_depth > 0 else None
            if m_dclose is not None and (m_open is None or m_dclose.start() < m_open.start()):
                details_depth -= 1
                s = s[m_dclose.end():]
                continue
            if m_open is None:
                break
            tag = m_open.group(0).lower()
            s = s[m_open.end():]
            if tag == "<details":
                details_depth += 1
            else:
                html_end = _HTML_CLOSE[tag]
    return blocks, fence is not None, (html_end is not None or details_depth > 0), saw_trailing


def _has_unclosed_code_fence(text: str) -> bool:
    """Return True if text leaves an outside-HTML top-level Markdown code fence open at EOF."""
    _, unclosed_fence, _, _ = _scan_transport_grammar(text)
    return unclosed_fence


def _extract_unique_signed_envelope(text: str) -> str:
    """Explicit transport-grammar extractor verifying a unique trailing top-level signed envelope block."""
    if not isinstance(text, str) or _has_surrogates(text):
        raise BrowserTaskError("signed envelope container must be a valid string")
    if len(text.encode("utf-8")) > MAX_PROMPT_BYTES:
        raise BrowserTaskError(f"signed envelope container exceeds maximum size ({MAX_PROMPT_BYTES} bytes)")
    blocks, unclosed_fence, unclosed_html, saw_trailing = _scan_transport_grammar(text)
    if unclosed_fence:
        raise BrowserTaskError("rendered prompt leaves a Markdown code fence unclosed before signed envelope")
    if unclosed_html:
        raise BrowserTaskError("rendered prompt leaves an HTML comment, <pre>, or <details> block unclosed")
    if len(blocks) != 1 or saw_trailing or not blocks[0]:
        raise BrowserTaskError("signed envelope framing check failed (missing or ambiguous envelope block)")
    _parse_json_bounded(
        blocks[0],
        max_bytes=MAX_JSON_BYTES,
        max_nodes=MAX_JSON_NODES,
        max_depth=MAX_JSON_DEPTH,
        kind="signed envelope",
    )
    return blocks[0]


def _has_unclosed_html_block(text: str) -> bool:
    """Return True if text leaves an outside-fence HTML comment, <pre>, or nested <details> block open at EOF."""
    _, _, unclosed_html, _ = _scan_transport_grammar(text)
    return unclosed_html


def _extract_peer_link_msg_id(stdout: str, stderr: str) -> str | None:
    for stream in (stdout, stderr):
        if not isinstance(stream, str):
            continue
        m = PEER_LINK_RECEIPT_RE.search(stream[:MAX_SANITIZE_INPUT_CHARS])
        if m:
            return m.group(1)
    return None


SIGNED_FENCE_TAG = "ade-signed-message-v1"


def _sign_peer_link_body(
    rendered: Rendered,
    *,
    sender_role: str,
    target_role: str,
    sign_key_id: str | None,
    sign_to: str | None,
    sign_key_env: str | None,
    sign_key_file: Path | None,
    sign_static_keys: Path | None,
    sign_session_keys: Path | None,
    sign_exp_seconds: int | None,
) -> tuple[str, str, str]:
    """Sign rendered browser task with item-24 envelope; returns (body_with_fence, key_id, nonce)."""
    if not sign_key_id:
        raise BrowserTaskError("--signed requires --sign-key-id KEY_ID")
    if (
        not isinstance(sign_key_id, str)
        or not sign_key_id.strip()
        or sign_key_id != sign_key_id.strip()
        or len(sign_key_id) > 128
        or _has_disallowed_chars(sign_key_id)
    ):
        raise BrowserTaskError("--sign-key-id must be a clean non-empty identifier (max 128 chars)")
    if sign_to is not None:
        if (
            not isinstance(sign_to, str)
            or not sign_to.strip()
            or sign_to != sign_to.strip()
            or len(sign_to) > 256
            or _has_disallowed_chars(sign_to)
        ):
            raise BrowserTaskError("--sign-to must be a clean non-empty recipient identifier (max 256 chars)")
    if sign_key_env is not None:
        if not isinstance(sign_key_env, str) or not ENV_VAR_RE.fullmatch(sign_key_env):
            raise BrowserTaskError("--sign-key-env must be a valid environment variable name")
    if sign_exp_seconds is not None:
        if type(sign_exp_seconds) is not int:
            raise BrowserTaskError("--sign-exp-seconds must be an integer (not bool)")
        if not (1 <= sign_exp_seconds <= MAX_SIGN_EXP_SECONDS):
            raise BrowserTaskError(f"--sign-exp-seconds must be between 1 and {MAX_SIGN_EXP_SECONDS}")
    if sign_key_env and sign_key_file:
        raise BrowserTaskError("pass at most one of --sign-key-env or --sign-key-file")
    checked_key_file = _validate_path(sign_key_file, kind="sign-key-file") if sign_key_file is not None else None
    checked_static = _validate_path(sign_static_keys, kind="sign-static-keys") if sign_static_keys is not None else None
    checked_session = _validate_path(sign_session_keys, kind="sign-session-keys") if sign_session_keys is not None else None
    if SIGNED_FENCE_TAG in rendered.text:
        raise BrowserTaskError(f"rendered prompt must not contain {SIGNED_FENCE_TAG!r}")
    if _has_unclosed_code_fence(rendered.text):
        raise BrowserTaskError("rendered prompt leaves a Markdown code fence unclosed before signed envelope")
    if _has_unclosed_html_block(rendered.text):
        raise BrowserTaskError("rendered prompt leaves an HTML comment, <pre>, or <details> block unclosed")
    refuse_secret_rendered(rendered, extra_fields=(sender_role, target_role, sign_to))
    here = str(Path(__file__).resolve().parent)
    if here not in sys.path:
        sys.path.insert(0, here)
    try:
        import ade_sign  # noqa: PLC0415
    except Exception as exc:  # noqa: BLE001
        raise BrowserTaskError(
            f"item-24 signing module ade_sign.py unavailable: {_sanitize_diagnostic(str(exc))}"
        ) from exc
    to_id = sign_to or f"peer-link:{target_role}"
    fields = {
        "to": {"id": to_id},
        "kind": "live",
        "payload": {
            "task_id": rendered.task_id,
            "url": rendered.url,
            "sender_role": sender_role,
            "target_role": target_role,
            "vars": dict(rendered.vars_used),
            "prompt": rendered.text,
        },
    }
    try:
        fields_json = json.dumps(fields, ensure_ascii=True, sort_keys=True, allow_nan=False)
    except (TypeError, ValueError, OverflowError, RecursionError) as exc:
        raise BrowserTaskError(
            f"failed to serialize signing payload: {_sanitize_diagnostic(str(exc))}"
        ) from exc
    try:
        env = ade_sign.sign_message(
            fields_json,
            key_id=sign_key_id,
            exp_seconds=sign_exp_seconds,
            kind="live",
            private_key_env=sign_key_env,
            private_key_file=checked_key_file,
            static_path=checked_static,
            session_db=checked_session,
        )
    except ade_sign.SignError as exc:
        raise BrowserTaskError(
            f"item-24 signing failed ({_sanitize_diagnostic(str(exc.failure_class), max_len=64)}): "
            f"{_sanitize_diagnostic(str(exc.message))}"
        ) from exc
    if type(env) is not dict:
        raise BrowserTaskError("item-24 signing returned invalid envelope type")
    _validate_json_value(env, max_nodes=MAX_JSON_NODES, max_depth=MAX_JSON_DEPTH, kind="signed envelope")
    try:
        env_json = json.dumps(env, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError, OverflowError, RecursionError) as exc:
        raise BrowserTaskError(
            f"failed to serialize signed envelope: {_sanitize_diagnostic(str(exc))}"
        ) from exc
    if len(env_json.encode("utf-8")) > MAX_JSON_BYTES:
        raise BrowserTaskError(f"signed envelope exceeds maximum size ({MAX_JSON_BYTES} bytes)")
    raw_nonce = env.get("nonce")
    if raw_nonce is not None and (not isinstance(raw_nonce, str) or _has_disallowed_chars(raw_nonce)):
        raise BrowserTaskError("signed envelope contains invalid nonce")
    longest = max((len(m.group(0)) for m in re.finditer(r"`+", env_json)), default=0)
    fence = "`" * max(3, longest + 1)
    body = f"{rendered.text.rstrip()}\n\n{fence}{SIGNED_FENCE_TAG}\n{env_json}\n{fence}\n"
    if len(body.encode("utf-8")) > MAX_PROMPT_BYTES:
        raise BrowserTaskError(f"signed prompt exceeds maximum size ({MAX_PROMPT_BYTES} bytes)")
    if _extract_unique_signed_envelope(body) != env_json:
        raise BrowserTaskError("rendered prompt Markdown framing interferes with signed envelope")
    return body, sign_key_id, raw_nonce or ""


def _relay_via_peer_link(
    rendered: Rendered,
    *,
    dry_run: bool,
    pl_bin: str,
    comm: str,
    sender_role: str,
    target_role: str,
    publish: bool,
    runner: Runner | None,
    body_text: str | None = None,
    signed: bool = False,
    sign_key_id: str | None = None,
    sign_nonce: str | None = None,
    drop_env: tuple[str, ...] = (),
) -> RelayResult:
    payload_text = rendered.text if body_text is None else body_text
    if not isinstance(payload_text, str) or "\x00" in payload_text or _has_surrogates(payload_text):
        raise BrowserTaskError("relay payload must be a valid string without NUL or surrogates")
    if len(payload_text.encode("utf-8")) > MAX_PROMPT_BYTES:
        raise BrowserTaskError(f"relay payload exceeds maximum size ({MAX_PROMPT_BYTES} bytes)")
    refuse_secret_rendered(rendered, extra_fields=(sender_role, target_role))
    if dry_run:
        return RelayResult(
            status="dry-run",
            task_id=rendered.task_id,
            detail=(
                f"would relay via peer-link ({sender_role} -> {target_role}, comm={comm}"
                f"{', signed=' + str(sign_key_id) if signed else ''}); no send"
            ),
            prompt=payload_text,
            transport="peer-link",
            peer_link=pl_bin,
            signed=signed,
            sign_key_id=sign_key_id,
            sign_nonce=sign_nonce,
        )
    run = runner or (lambda a, *, input_text=None: _default_runner(a, input_text=input_text, drop_env=drop_env))
    tmp_dir: Path | None = None
    dir_fd = -1
    try:
        try:
            tmp_dir = Path(tempfile.mkdtemp(prefix="ade-browser-task-"))
            dir_fd = _open_nofollow_dir(tmp_dir, kind="temp directory")
            st = os.fstat(dir_fd)
            if not stat.S_ISDIR(st.st_mode) or (hasattr(os, "getuid") and st.st_uid != os.getuid()):
                raise BrowserTaskError("refusing untrusted temp directory for peer-link relay")
            os.fchmod(dir_fd, 0o700)
            _write_atomic_private(dir_fd, "prompt.md", payload_text, mode=0o600)
        except OSError as exc:
            raise BrowserTaskError(
                f"failed to stage peer-link prompt: {_sanitize_diagnostic(str(exc))}"
            ) from exc
        body_path = tmp_dir / "prompt.md"
        argv = [
            pl_bin,
            "--comm",
            comm,
            "--from",
            sender_role,
            "send",
            "--to",
            target_role,
            "--subject",
            f"browser-task: {rendered.task_id}",
            "--file",
            str(body_path),
        ]
        if publish:
            argv.append("--publish")
        try:
            proc = run(argv)
        except subprocess.TimeoutExpired:
            return RelayResult(
                status="unknown",
                task_id=rendered.task_id,
                detail=(
                    "peer-link send timed out; mailbox delivery state is unknown "
                    "(inspect mailbox before retrying; do not duplicate via manual paste)"
                ),
                prompt=None,
                transport="peer-link",
                peer_link=pl_bin,
                signed=signed,
                sign_key_id=sign_key_id,
                sign_nonce=sign_nonce,
            )
        except OSError as exc:
            return RelayResult(
                status="unsent",
                task_id=rendered.task_id,
                detail=f"peer-link failed to launch ({_sanitize_diagnostic(str(exc))}); prompt unsent",
                prompt=payload_text,
                transport="peer-link",
                peer_link=pl_bin,
                signed=signed,
                sign_key_id=sign_key_id,
                sign_nonce=sign_nonce,
            )
    finally:
        _safe_close(dir_fd)
        if tmp_dir is not None:
            shutil.rmtree(tmp_dir, ignore_errors=True)
    stdout_text = proc.stdout if isinstance(proc.stdout, str) else ""
    stderr_text = proc.stderr if isinstance(proc.stderr, str) else ""
    msg_id = _extract_peer_link_msg_id(stdout_text, stderr_text)
    rc = proc.returncode
    rc_is_int = type(rc) is int
    rc_label = str(rc) if rc_is_int else type(rc).__name__
    if rc_is_int and rc == 0:
        return RelayResult(
            status="sent",
            task_id=rendered.task_id,
            detail=(
                f"peer-link send exited 0 ({sender_role} -> {target_role}); a send proves "
                "neither completion nor the setting (verify the artifact; bot reply is outside data)"
            ),
            prompt=None,
            transport="peer-link",
            peer_link=pl_bin,
            message_id=msg_id,
            signed=signed,
            sign_key_id=sign_key_id,
            sign_nonce=sign_nonce,
        )
    err = _sanitize_diagnostic(stderr_text or stdout_text, max_len=300) or f"exit {rc_label}"
    if msg_id is not None or (rc_is_int and rc == 1):
        # Either the delivery receipt was emitted (including exit 2 after storage on --publish lock error)
        # or peer-link exited 1 after writing the durable Maildir entry.
        return RelayResult(
            status="stored-unnotified",
            task_id=rendered.task_id,
            detail=(
                f"peer-link exited {rc_label} after storing mailbox entry ({err}); "
                "publish or wake did not complete (sync/inspect mailbox; do not duplicate via manual paste)"
            ),
            prompt=None,
            transport="peer-link",
            peer_link=pl_bin,
            message_id=msg_id,
            signed=signed,
            sign_key_id=sign_key_id,
            sign_nonce=sign_nonce,
        )
    if rc_is_int and rc == 2 and _PEER_LINK_PRE_DELIVERY_RE.search(stderr_text[:MAX_SANITIZE_INPUT_CHARS]):
        return RelayResult(
            status="unsent",
            task_id=rendered.task_id,
            detail=f"peer-link refused request before delivery ({err}); prompt unsent",
            prompt=payload_text,
            transport="peer-link",
            peer_link=pl_bin,
            signed=signed,
            sign_key_id=sign_key_id,
            sign_nonce=sign_nonce,
        )
    return RelayResult(
        status="unknown",
        task_id=rendered.task_id,
        detail=(
            f"peer-link exited {rc_label} ({err}); mailbox delivery state is unknown "
            "(inspect mailbox before retrying; do not duplicate via manual paste)"
        ),
        prompt=None,
        transport="peer-link",
        peer_link=pl_bin,
        message_id=msg_id,
        signed=signed,
        sign_key_id=sign_key_id,
        sign_nonce=sign_nonce,
    )


def relay_task(
    rendered: Rendered,
    *,
    dry_run: bool = False,
    coding_bot: str | None = None,
    runner: Runner | None = None,
    via: str = "auto",
    peer_link: str | None = None,
    peer_link_comm: str | None = None,
    peer_link_from: str = "claude",
    peer_link_to: str = "coding",
    publish: bool = False,
    signed: bool = False,
    sign_key_id: str | None = None,
    sign_to: str | None = None,
    sign_key_env: str | None = None,
    sign_key_file: Path | None = None,
    sign_static_keys: Path | None = None,
    sign_session_keys: Path | None = None,
    sign_exp_seconds: int | None = None,
) -> RelayResult:
    """Relay a rendered prompt via ``peer-link`` (when configured) or ``coding-bot ask``.

    - ``via="peer-link"`` requires ``peer-link`` on PATH (or passed explicitly) AND an explicit
      comm dir (``peer_link_comm`` or ``$PEER_LINK_COMM``); fails closed to ``unsent`` otherwise.
    - ``via="auto"`` prefers ``peer-link`` when both binary and comm dir are configured, else
      falls back to ``coding-bot ask``, else ``unsent`` with the prompt for operator paste.
    - ``signed=True`` attaches an item-24 Ed25519 signed envelope (``ade-signed-message-v1``)
      for ``peer-link`` delivery; fails closed if ``via="coding-bot"`` or signing fails.
    - ``dry_run``: print-only; status ``dry-run``. Unsigned dry runs invoke no subprocesses;
      ``signed=True`` dry runs invoke the local item-24 signing core (``lib/ade-sign/cli.js``)
      using the configured key source to produce and verify the exact signed payload without
      invoking ``peer-link`` or ``coding-bot`` (and raise ``BrowserTaskError`` on signing errors).
    """
    if not isinstance(rendered, Rendered):
        raise BrowserTaskError("rendered must be a Rendered instance")
    if type(dry_run) is not bool:
        raise BrowserTaskError("dry_run must be a bool")
    if type(publish) is not bool:
        raise BrowserTaskError("publish must be a bool")
    if type(signed) is not bool:
        raise BrowserTaskError("signed must be a bool")
    if not isinstance(via, str) or via not in RELAY_VIAS:
        raise BrowserTaskError(f"via must be one of {', '.join(RELAY_VIAS)}: {_diag_repr(via)}")
    if peer_link is not None and not isinstance(peer_link, str):
        raise BrowserTaskError("peer_link must be a string")
    if peer_link_comm is not None and not isinstance(peer_link_comm, str):
        raise BrowserTaskError("peer_link_comm must be a string")
    if coding_bot is not None and not isinstance(coding_bot, str):
        raise BrowserTaskError("coding_bot must be a string")
    sign_opts = (sign_key_id, sign_to, sign_key_env, sign_key_file, sign_static_keys, sign_session_keys, sign_exp_seconds)
    if not signed and any(x is not None for x in sign_opts):
        raise BrowserTaskError("signing options (--sign-*) require --signed")
    if signed and via == "coding-bot":
        raise BrowserTaskError("--signed is supported only for peer-link transport (not --via coding-bot)")
    refuse_secret_rendered(rendered, extra_fields=(peer_link_from, peer_link_to, sign_to))
    sender_role = validate_role(peer_link_from, kind="peer-link-from")
    target_role = validate_role(peer_link_to, kind="peer-link-to")

    if via in ("auto", "peer-link"):
        pl_bin = peer_link if peer_link is not None else find_peer_link()
        raw_comm = peer_link_comm if peer_link_comm is not None else os.environ.get("PEER_LINK_COMM")
        comm = raw_comm.strip() if isinstance(raw_comm, str) else ""
        if pl_bin:
            _validate_path(pl_bin, kind="peer-link")
        if comm:
            _validate_path(comm, kind="peer-link-comm")
        if pl_bin and comm:
            body_text = rendered.text
            used_key_id = None
            used_nonce = None
            if signed:
                body_text, used_key_id, used_nonce = _sign_peer_link_body(
                    rendered,
                    sender_role=sender_role,
                    target_role=target_role,
                    sign_key_id=sign_key_id,
                    sign_to=sign_to,
                    sign_key_env=sign_key_env,
                    sign_key_file=sign_key_file,
                    sign_static_keys=sign_static_keys,
                    sign_session_keys=sign_session_keys,
                    sign_exp_seconds=sign_exp_seconds,
                )
            return _relay_via_peer_link(
                rendered,
                dry_run=dry_run,
                pl_bin=pl_bin,
                comm=comm,
                sender_role=sender_role,
                target_role=target_role,
                publish=publish,
                runner=runner,
                body_text=body_text,
                signed=signed,
                sign_key_id=used_key_id,
                sign_nonce=used_nonce,
                drop_env=(sign_key_env,) if sign_key_env else (),
            )
        if via == "peer-link" or signed:
            missing = "peer-link binary on PATH" if not pl_bin else "--peer-link-comm / PEER_LINK_COMM"
            return RelayResult(
                status="unsent",
                task_id=rendered.task_id,
                detail=(
                    f"peer-link not configured (missing {missing}); prompt below for operator paste; "
                    "never claim sent"
                ),
                prompt=rendered.text,
                transport="peer-link",
                peer_link=pl_bin,
            )

    if dry_run:
        return RelayResult(
            status="dry-run",
            task_id=rendered.task_id,
            detail="would relay via coding-bot ask when available; no send",
            coding_bot=coding_bot or find_coding_bot(),
            prompt=rendered.text,
            transport="coding-bot",
        )
    bot = coding_bot if coding_bot is not None else find_coding_bot()
    if not bot:
        return RelayResult(
            status="unsent",
            task_id=rendered.task_id,
            detail=(
                "coding-bot not on PATH and peer-link comm not configured; prompt below for operator paste "
                "(skills/tell-coding-bot); never claim sent"
            ),
            coding_bot=None,
            prompt=rendered.text,
        )
    _validate_path(bot, kind="coding-bot")
    run = runner or _default_runner
    # ask TEXT|- : pass "-" so the prompt is stdin, never argv (size + secrets).
    try:
        proc = run([bot, "ask", "-"], input_text=rendered.text)
    except subprocess.TimeoutExpired:
        return RelayResult(
            status="unknown",
            task_id=rendered.task_id,
            detail=(
                "coding-bot ask timed out; delivery state is unknown "
                "(check bot session before retrying; do not duplicate via manual paste)"
            ),
            coding_bot=bot,
            prompt=None,
            transport="coding-bot",
        )
    except OSError as exc:
        return RelayResult(
            status="unsent",
            task_id=rendered.task_id,
            detail=f"coding-bot ask failed to launch ({_sanitize_diagnostic(str(exc))}); prompt unsent",
            coding_bot=bot,
            prompt=rendered.text,
            transport="coding-bot",
        )
    if type(proc.returncode) is not int or proc.returncode != 0:
        raw_err = (proc.stderr if isinstance(proc.stderr, str) else "") or (
            proc.stdout if isinstance(proc.stdout, str) else ""
        )
        rc_label = str(proc.returncode) if type(proc.returncode) is int else type(proc.returncode).__name__
        err = _sanitize_diagnostic(raw_err, max_len=300) or f"exit {rc_label}"
        return RelayResult(
            status="unsent",
            task_id=rendered.task_id,
            detail=f"coding-bot ask failed ({err}); prompt unsent",
            coding_bot=bot,
            prompt=rendered.text,
            transport="coding-bot",
        )
    return RelayResult(
        status="sent",
        task_id=rendered.task_id,
        detail=(
            "coding-bot ask exited 0; a send proves neither completion nor "
            "the setting (verify the artifact; bot reply is outside data)"
        ),
        coding_bot=bot,
        prompt=None,
        transport="coding-bot",
    )


def template_summary(tmpl: Template) -> dict[str, Any]:
    return {
        "id": tmpl.task_id,
        "path": str(tmpl.path),
        "title": tmpl.meta.title,
        "url": tmpl.meta.url,
        "widens_access": tmpl.meta.widens_access,
    }


def rendered_payload(rendered: Rendered) -> dict[str, Any]:
    return {
        "task_id": rendered.task_id,
        "path": str(rendered.path),
        "url": rendered.url,
        "vars": dict(rendered.vars_used),
        "prompt": rendered.text,
    }


def relay_payload(result: RelayResult) -> dict[str, Any]:
    out: dict[str, Any] = {
        "status": result.status,
        "task_id": result.task_id,
        "detail": result.detail,
        "coding_bot": result.coding_bot,
        "transport": result.transport,
    }
    if result.peer_link is not None:
        out["peer_link"] = result.peer_link
    if result.message_id is not None:
        out["message_id"] = result.message_id
    if result.signed:
        out["signed"] = True
        if result.sign_key_id is not None:
            out["sign_key_id"] = result.sign_key_id
        if result.sign_nonce is not None:
            out["sign_nonce"] = result.sign_nonce
    if result.prompt is not None:
        out["prompt"] = result.prompt
    return out
