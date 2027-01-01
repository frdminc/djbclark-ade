"""gh_pr_infra: gh-pr-wait's handling of GitHub-hosted runner capacity and check-wait status (#1144, #1270; docs/ci-runners.md section F).

    infra_failed_runs     are ALL failed checks jobs that never got a runner (zero steps + acquisition annotation)?
    rerun_once            `rerun-failed-jobs`, only for run attempt 1, once per run on this machine
    cancel_superseded     cancel `queued` pull_request runs of older heads of this PR; never one with started work
    queued_only           are the pending checks all waiting for a runner?
    classify_check_wait   classify `--for checks` status/timeout into active, queued, mixed, terminal failure, marker pending, or unknown metadata
    sanitize_same_repo_url validate a same-repo GitHub Actions/check URL for bounded status output
    sanitize_log_text     O(N) ANSI/control, PEM, authorization header, URL credential, and sensitive-param redactor

Every read fails closed: anything unreadable, truncated or unexpected leaves GitHub alone and the caller's verdict as it
was. Reruns and cancels happen only in repositories of AUTO_ACTION_OWNERS. Only numeric ids are logged: names from
GitHub are untrusted text. `api(args, timeout)` is `gh api` and returns (returncode, stdout, stderr).
"""
from __future__ import annotations

import bisect
import errno
import json
import math
import os
import pwd
import re
import secrets
import stat
import sys
import time
import urllib.parse
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ci_capacity_fallback as ccf  # noqa: E402

AUTO_ACTION_OWNERS = ("djbclark", "frdminc")
PASSING = ("success", "skipped", "neutral")
UNSTARTED = ("queued", "waiting", "pending")
QUEUED_STATUSES = frozenset(("queued", "waiting", "pending", "requested"))
ACTIVE_STATUSES = frozenset(("in_progress",))
HOSTED_RUNNER_GROUPS = ("github actions", "default")
SELF_HOSTED_NOTE_RE = re.compile(r"\bself[- ]hosted\b", re.IGNORECASE)
HEAD_SHA_RE = re.compile(r"^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})\Z")
_HEAD_SHA40_RE = re.compile(r"^[0-9a-fA-F]{40}\Z")
_PRINTABLE_ASCII_RE = re.compile(r"^[\x21-\x7e]+\Z")
_HOST_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\Z"
)
_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._-]{1,100}\Z")
_CREATED_AT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\Z")
_CTL_OR_SURROGATE_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\ud800-\udfff]")
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_REPO_CHECK_URL_SUFFIX_RE = re.compile(
    r"^(?:"
    r"actions/runs/[1-9][0-9]*(?:/(?:job|attempts)/[1-9][0-9]*)?"
    r"|runs/[1-9][0-9]*"
    r"|pull/[1-9][0-9]*/checks(?:\?check_run_id=[1-9][0-9]*)?"
    r"|commit/(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})/checks"
    r")\Z"
)
RERUN_SETTLE_S = 120.0
MAX_RUNS = 10          # failed runs examined per verdict, and superseded runs cancelled per sweep
MAX_JOBS = 40          # non-passing jobs examined per verdict
MAX_STATUS_URLS = 5    # bounded check/run URLs emitted in structured JSON status
MAX_STATUS_URL_LEN = 256
MAX_ID = (1 << 63) - 1
MAX_TIMEOUT_S = 86400.0
MAX_SETTLE_S = 86400.0
MAX_PATH_LEN = 4096
MAX_JSON_BYTES = 8 * 1024 * 1024
MAX_JSON_DEPTH = 32
MAX_JSON_NODES = 100_000
MAX_JSON_DIGITS = 100
MAX_UNQUOTE_PASSES = 4
FALLBACK_HINT = "surface the fallback: bin/load-watch ci fallback (docs/ci-runners.md sections F and G)"

_IGNORED_FSYNC_ERRNOS = frozenset(
    (errno.EINVAL, errno.EROFS, errno.ENOTSUP, getattr(errno, "EOPNOTSUPP", errno.ENOTSUP))
)
_LINK_FALLBACK_ERRNOS = frozenset(
    (errno.EPERM, errno.ENOTSUP, getattr(errno, "EOPNOTSUPP", errno.ENOTSUP), errno.ENOSYS)
)
_MACOS_ROOT_SYMLINKS = ("var", "tmp", "etc")

_JSON_SCAN_RE = re.compile(
    r'"(?:[^"\\]|\\.)*"'
    r"|[\{\}\[\]:,]"
    r"|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?"
    r"|true|false|null"
    r"|\S"
)

_PEM_DASH = "-" * 5
_PEM_BEGIN = _PEM_DASH + "BEGIN "
_PEM_END = _PEM_DASH + "END "
_PEM_HEADER_MAX = 128
_PEM_LABEL_RE = re.compile(r"^[A-Z0-9][A-Z0-9 _-]{0,127}\Z")
_PEM_B64_LINE_RE = re.compile(r"[A-Za-z0-9+/=]{1,128}(?:\r?\n|\Z)")
_PEM_HDR_LINE_RE = re.compile(r"(?:Proc-Type|DEK-Info|Version|Comment|Hash|Charset):[^\r\n]{0,256}(?:\r?\n|\Z)")

_AUTH_HEADER_RE = re.compile(
    r'(?<![A-Za-z0-9_-])(?:Proxy-)?Authorization"?[ \t]*:[ \t]*',
    re.IGNORECASE,
)
_PARAM_PAIR_KEY_RE = re.compile(r"[A-Za-z0-9._-]+=")
_SCHEME_PREFIX_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]{0,31}://")
_PCT_SCHEME_SEP_RE = re.compile(r"%(?:25){0,4}3[aA]%(?:25){0,4}2[fF]%(?:25){0,4}2[fF]")
_PARAM_DELIM_RE = re.compile(r"[?#&;]|%(?:25){0,4}(?:3[fFbB]|2[36])")
_PARAM_EQ_RE = re.compile(r"=|%(?:25){0,4}3[dD]")
_URL_STOP_CHARS = frozenset(" \t\r\n\f\v\"'`<>(){}]?#\\")
_AUTH_STOP_CHARS = frozenset(" \t\r\n\f\v;,)]}>\"'")
_PARAM_VAL_STOP_CHARS = frozenset(" \t\r\n\f\v&;#?\"'`<>()[]{},")
_PCT_TOKEN_STOP_CHARS = _PARAM_VAL_STOP_CHARS | frozenset("=")
_MATRIX_VAL_STOP_CHARS = _PARAM_VAL_STOP_CHARS | frozenset("/")
_SENSITIVE_PARAM_KEYS = frozenset((
    "id_token",
    "id-token",
    "access_token",
    "access-token",
    "refresh_token",
    "refresh-token",
    "token",
    "auth_token",
    "auth-token",
    "oauth_token",
    "oauth-token",
    "bearer",
    "jwt",
    "api_key",
    "api-key",
    "apikey",
    "client_secret",
    "client-secret",
    "secret",
    "password",
    "passwd",
    "pwd",
    "authorization",
    "proxy-authorization",
    "proxy_authorization",
    "session",
    "sessionid",
    "jsessionid",
    "phpsessid",
    "sid",
    "sig",
    "signature",
    "sas",
    "x-amz-signature",
    "x-amz-security-token",
    "x-amz-credential",
    "private_key",
    "private-key",
    "cookie",
))
_ALLOWED_API_METHODS = frozenset(("GET", "POST"))

CLASSIFICATION_ACTIVE_TIMEOUT = "active_timeout"
CLASSIFICATION_QUEUED_TIMEOUT = "queued_timeout"
CLASSIFICATION_MIXED_ACTIVE_QUEUED_TIMEOUT = "mixed_active_queued_timeout"
CLASSIFICATION_TERMINAL_FAILURE = "terminal_failure"
CLASSIFICATION_MARKER_PENDING = "marker_pending"
CLASSIFICATION_UNKNOWN_METADATA = "unknown_metadata"
CLASSIFICATION_CHECKS_PASSED = "checks_passed"
CLASSIFICATION_INFRA_NOT_ACQUIRED = "infra_not_acquired"
RESUMABLE_CLASSIFICATIONS = frozenset((
    CLASSIFICATION_ACTIVE_TIMEOUT,
    CLASSIFICATION_QUEUED_TIMEOUT,
    CLASSIFICATION_MIXED_ACTIVE_QUEUED_TIMEOUT,
    CLASSIFICATION_MARKER_PENDING,
))


def _is_str_clean(value):
    return type(value) is str and _CTL_OR_SURROGATE_RE.search(value) is None


def _is_id(value):
    return type(value) is int and 0 < value <= MAX_ID


def _finite_positive_number(value, *, max_value=None):
    if type(value) is not int and type(value) is not float:
        return None
    try:
        num = float(value)
    except OverflowError:
        return None
    if not math.isfinite(num) or num <= 0.0:
        return None
    if max_value is not None and num > max_value:
        return None
    return num


def _validate_host(host):
    if type(host) is not str or not (1 <= len(host) <= 253):
        return None
    if _HOST_RE.fullmatch(host) is None:
        return None
    return host.lower()


def _validate_segment(value):
    if type(value) is not str or _SEGMENT_RE.fullmatch(value) is None:
        return None
    if value == "." or ".." in value:
        return None
    return value


def _validate_pr_ref(pr_ref, *, need_number=False):
    if pr_ref is None:
        return None
    host = _validate_host(getattr(pr_ref, "host", None))
    owner = _validate_segment(getattr(pr_ref, "owner", None))
    repo = _validate_segment(getattr(pr_ref, "repo", None))
    if host is None or owner is None or repo is None:
        return None
    if need_number:
        number = getattr(pr_ref, "number", None)
        if not _is_id(number):
            return None
        return host, owner, repo, number
    return host, owner, repo


def _validate_api_path(path):
    if type(path) is not str or not path or path.startswith("/"):
        return False
    if "\\" in path or "#" in path or _CTL_OR_SURROGATE_RE.search(path) is not None:
        return False
    path_only = path.split("?", 1)[0]
    if not path_only or "%" in path_only:
        return False
    parts = path_only.split("/")
    if any(not p or p == "." or ".." in p for p in parts):
        return False
    return True


def _reject_json_constant(token):
    raise ValueError(f"unsupported JSON constant: {token}")


def _strict_object_pairs_hook(pairs):
    obj = {}
    for key, value in pairs:
        if type(key) is not str or _SURROGATE_RE.search(key) is not None:
            raise ValueError("invalid JSON key")
        if key in obj:
            raise ValueError("duplicate JSON key")
        obj[key] = value
    return obj


def _strict_parse_int(token):
    if len(token) > MAX_JSON_DIGITS:
        raise ValueError("JSON integer exceeds digit limit")
    return int(token)


def _strict_parse_float(token):
    if len(token) > MAX_JSON_DIGITS:
        raise ValueError("JSON float exceeds digit limit")
    val = float(token)
    if not math.isfinite(val):
        raise ValueError("non-finite JSON float")
    return val


def _prescan_json(text):
    """Iterative O(N) pre-parse guard enforcing JSON depth, node, and digit caps."""
    depth = 0
    nodes = 0
    for match in _JSON_SCAN_RE.finditer(text):
        start, end = match.start(), match.end()
        first = text[start]
        if first == "{" or first == "[":
            depth += 1
            nodes += 1
            if depth > MAX_JSON_DEPTH or nodes > MAX_JSON_NODES:
                return False
        elif first == "}" or first == "]":
            depth -= 1
            if depth < 0:
                return False
        elif first == '"':
            if end - start < 2:
                return False
            nodes += 1
            if nodes > MAX_JSON_NODES:
                return False
        elif first == ":" or first == ",":
            continue
        elif first == "-" or ("0" <= first <= "9"):
            if end - start > MAX_JSON_DIGITS:
                return False
            nodes += 1
            if nodes > MAX_JSON_NODES:
                return False
        elif first == "t" or first == "f" or first == "n":
            nodes += 1
            if nodes > MAX_JSON_NODES:
                return False
        else:
            return False
    return depth == 0


def _validate_parsed_json(root):
    """Iterative post-parse walk rejecting lone surrogates and non-finite floats."""
    stack = [root]
    visited = 0
    while stack:
        node = stack.pop()
        visited += 1
        if visited > MAX_JSON_NODES:
            return False
        ntype = type(node)
        if ntype is dict:
            for k, v in node.items():
                if type(k) is not str or _SURROGATE_RE.search(k) is not None:
                    return False
                stack.append(v)
        elif ntype is list:
            stack.extend(node)
        elif ntype is str:
            if _SURROGATE_RE.search(node) is not None:
                return False
        elif ntype is float:
            if not math.isfinite(node):
                return False
    return True


def _parse_json_strict(text):
    """Parse JSON with byte, depth, node, digit, duplicate-key, finite-float, and surrogate guards."""
    if type(text) is not str or len(text) > MAX_JSON_BYTES:
        return None
    if _SURROGATE_RE.search(text) is not None:
        return None
    if len(text.encode("utf-8")) > MAX_JSON_BYTES:
        return None
    if not _prescan_json(text):
        return None
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_strict_object_pairs_hook,
            parse_int=_strict_parse_int,
            parse_float=_strict_parse_float,
            parse_constant=_reject_json_constant,
        )
    except (ValueError, TypeError, RecursionError):
        return None
    if not _validate_parsed_json(parsed):
        return None
    return parsed


# --- O(N) log and error sanitizer ---


def _strip_ecma48_ansi(text):
    """O(N) manual ECMA-48 escape stripper keeping `ESC /def -> '/def'` and stripping C0/DEL/C1/surrogates."""
    n = len(text)
    if n == 0:
        return ""
    out = []
    chunk_start = 0
    pos = 0
    while pos < n:
        code = ord(text[pos])
        if 0x20 <= code <= 0x7E or code >= 0xA0:
            if 0xD800 <= code <= 0xDFFF:
                if pos > chunk_start:
                    out.append(text[chunk_start:pos])
                pos += 1
                chunk_start = pos
                continue
            pos += 1
            continue
        if code == 0x09 or code == 0x0A or code == 0x0D:
            pos += 1
            continue
        if pos > chunk_start:
            out.append(text[chunk_start:pos])
        if code == 0x1B:
            if pos + 1 >= n:
                pos += 1
                chunk_start = pos
                continue
            nxt = ord(text[pos + 1])
            if nxt == 0x5B:  # 7-bit CSI: ESC [
                k = pos + 2
                while k < n and 0x30 <= ord(text[k]) <= 0x3F:
                    k += 1
                while k < n and 0x20 <= ord(text[k]) <= 0x2F:
                    k += 1
                if k < n and 0x40 <= ord(text[k]) <= 0x7E:
                    pos = k + 1
                else:
                    pos = k
            elif nxt in (0x5D, 0x50, 0x58, 0x5E, 0x5F):  # OSC, DCS, SOS, PM, APC
                allow_bel = nxt == 0x5D
                k = pos + 2
                while k < n:
                    kc = ord(text[k])
                    if allow_bel and kc == 0x07:
                        k += 1
                        break
                    if kc == 0x9C or kc == 0x18 or kc == 0x1A:
                        k += 1
                        break
                    if kc == 0x1B and k + 1 < n and ord(text[k + 1]) == 0x5C:
                        k += 2
                        break
                    k += 1
                pos = k
            elif 0x20 <= nxt <= 0x2E:  # nF sequence (excludes 0x2F '/' so ESC /def -> '/def')
                k = pos + 1
                while k < n and 0x20 <= ord(text[k]) <= 0x2E:
                    k += 1
                if k < n and 0x30 <= ord(text[k]) <= 0x7E:
                    pos = k + 1
                else:
                    pos = k
            elif 0x30 <= nxt <= 0x7E:  # 2-char ESC sequence (e.g. ESC 7)
                pos += 2
            else:
                pos += 1
            chunk_start = pos
            continue
        if code == 0x9B:  # 8-bit C1 CSI
            k = pos + 1
            while k < n and 0x30 <= ord(text[k]) <= 0x3F:
                k += 1
            while k < n and 0x20 <= ord(text[k]) <= 0x2F:
                k += 1
            if k < n and 0x40 <= ord(text[k]) <= 0x7E:
                pos = k + 1
            else:
                pos = k
            chunk_start = pos
            continue
        if code in (0x9D, 0x90, 0x98, 0x9E, 0x9F):  # 8-bit C1 OSC, DCS, SOS, PM, APC
            allow_bel = code == 0x9D
            k = pos + 1
            while k < n:
                kc = ord(text[k])
                if allow_bel and kc == 0x07:
                    k += 1
                    break
                if kc == 0x9C or kc == 0x18 or kc == 0x1A:
                    k += 1
                    break
                if kc == 0x1B and k + 1 < n and ord(text[k + 1]) == 0x5C:
                    k += 2
                    break
                k += 1
            pos = k
            chunk_start = pos
            continue
        pos += 1
        chunk_start = pos
    if chunk_start < n:
        out.append(text[chunk_start:n])
    return "".join(out)


def _index_pem_ends(text):
    """Build {label: ([end_start, ...], [end_after, ...])} in one O(N) pass with 128-char header cap."""
    starts = {}
    afters = {}
    n = len(text)
    pos = 0
    end_len = len(_PEM_END)
    dash_len = len(_PEM_DASH)
    while pos < n:
        idx = text.find(_PEM_END, pos)
        if idx == -1:
            break
        hdr_start = idx + end_len
        hdr_limit = min(n, hdr_start + _PEM_HEADER_MAX)
        end_dash = text.find(_PEM_DASH, hdr_start, hdr_limit)
        if end_dash == -1:
            pos = hdr_start
            continue
        label = text[hdr_start:end_dash]
        if _PEM_LABEL_RE.fullmatch(label) is None or label != label.strip() or "--" in label:
            pos = hdr_start
            continue
        starts.setdefault(label, []).append(idx)
        afters.setdefault(label, []).append(end_dash + dash_len)
        pos = end_dash + dash_len
    return starts, afters


def _redact_pem(text):
    """O(N) 128-char-capped PEM header/block redactor."""
    if _PEM_BEGIN not in text:
        return text
    has_end = _PEM_END in text
    end_starts, end_afters = _index_pem_ends(text) if has_end else ({}, {})
    n = len(text)
    pos = 0
    out = []
    begin_len = len(_PEM_BEGIN)
    dash_len = len(_PEM_DASH)
    while pos < n:
        idx = text.find(_PEM_BEGIN, pos)
        if idx == -1:
            out.append(text[pos:])
            break
        hdr_start = idx + begin_len
        hdr_limit = min(n, hdr_start + _PEM_HEADER_MAX)
        end_dash = text.find(_PEM_DASH, hdr_start, hdr_limit)
        if end_dash == -1:
            out.append(text[pos:hdr_start])
            pos = hdr_start
            continue
        label = text[hdr_start:end_dash]
        if _PEM_LABEL_RE.fullmatch(label) is None or label != label.strip() or "--" in label:
            out.append(text[pos:hdr_start])
            pos = hdr_start
            continue
        out.append(text[pos:idx])
        out.append("[REDACTED_PEM]")
        search_from = end_dash + dash_len
        label_starts = end_starts.get(label)
        if label_starts is not None:
            pos_idx = bisect.bisect_left(label_starts, search_from)
            if pos_idx < len(label_starts):
                pos = end_afters[label][pos_idx]
                continue
        nl = text.find("\n", search_from)
        if nl == -1:
            pos = n
            break
        cur = nl + 1
        while cur < n:
            m_hdr = _PEM_HDR_LINE_RE.match(text, cur)
            if m_hdr is not None:
                cur = m_hdr.end()
                continue
            m_b64 = _PEM_B64_LINE_RE.match(text, cur)
            if m_b64 is not None and (m_b64.end() - cur >= 16 or "=" in text[cur:m_b64.end()]):
                cur = m_b64.end()
                continue
            break
        pos = cur
    return "".join(out)


def _scan_quoted_value(text, start):
    """Return index immediately after a quoted string starting at `start` (stops at newline/EOF)."""
    n = len(text)
    quote = text[start]
    k = start + 1
    while k < n:
        ch = text[k]
        if ch == "\n" or ch == "\r":
            return k
        if ch == "\\":
            k += 2
            continue
        if ch == quote:
            return k + 1
        k += 1
    return n


def _scan_param_value(text, start):
    n = len(text)
    if start < n and (text[start] == '"' or text[start] == "'"):
        return _scan_quoted_value(text, start)
    k = start
    while k < n and text[k] not in _AUTH_STOP_CHARS:
        k += 1
    return k


def _scan_auth_value(text, start):
    """Scan Authorization/Proxy-Authorization value covering single, two-token, quoted, and multi-parameter forms."""
    n = len(text)
    if start >= n or text[start] in ("\r", "\n"):
        return start
    if text[start] == '"' or text[start] == "'":
        return _scan_quoted_value(text, start)
    k = start
    while k < n and text[k] not in _AUTH_STOP_CHARS:
        k += 1
    tok1 = text[start:k]
    if not tok1:
        return start
    if "=" in tok1:
        end = k
    else:
        end = k
        ws = k
        while ws < n and (text[ws] == " " or text[ws] == "\t"):
            ws += 1
        if ws > k and ws < n and text[ws] not in _AUTH_STOP_CHARS:
            if text[ws] == '"' or text[ws] == "'":
                end = _scan_quoted_value(text, ws)
            else:
                k2 = ws
                while k2 < n and text[k2] not in _AUTH_STOP_CHARS:
                    k2 += 1
                tok2 = text[ws:k2]
                if "=" in tok2:
                    eq_idx = tok2.find("=")
                    end = _scan_param_value(text, ws + eq_idx + 1)
                else:
                    end = k2
        elif ws > k and ws < n and (text[ws] == '"' or text[ws] == "'"):
            end = _scan_quoted_value(text, ws)
    # Consume additional comma-separated key=value pairs (e.g. Digest, AWS4-HMAC-SHA256).
    while end < n:
        c = end
        while c < n and (text[c] == " " or text[c] == "\t"):
            c += 1
        if c >= n or text[c] != ",":
            break
        p = c + 1
        while p < n and (text[p] == " " or text[p] == "\t"):
            p += 1
        m_key = _PARAM_PAIR_KEY_RE.match(text, p)
        if m_key is None:
            break
        end = _scan_param_value(text, m_key.end())
    return end


def _redact_auth_headers(text):
    """O(N) redactor for Authorization and Proxy-Authorization header values."""
    if "authorization" not in text.lower():
        return text
    n = len(text)
    out = []
    pos = 0
    while pos < n:
        m = _AUTH_HEADER_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        val_start = m.end()
        val_end = _scan_auth_value(text, val_start)
        if val_end <= val_start:
            out.append(text[pos:val_start])
            pos = val_start
            continue
        out.append(text[pos:val_start])
        if (
            m.group(0).rstrip(" \t:").endswith('"')
            and text[val_start] == '"'
            and val_end - val_start >= 2
            and text[val_end - 1] == '"'
        ):
            out.append('"[REDACTED]"')
        else:
            out.append("[REDACTED]")
        pos = val_end
    return "".join(out)


def _is_valid_port(port_str):
    if not port_str or len(port_str) > 5 or not port_str.isascii() or not port_str.isdigit():
        return False
    if port_str[0] == "0":
        return False
    val = int(port_str)
    return 1 <= val <= 65535


def _unquote_multi(value, *, max_passes=MAX_UNQUOTE_PASSES):
    cur = value
    for _ in range(max_passes):
        if "%" not in cur:
            break
        nxt = urllib.parse.unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _is_scheme_char(ch):
    code = ord(ch)
    return (
        (0x61 <= code <= 0x7A)
        or (0x41 <= code <= 0x5A)
        or (0x30 <= code <= 0x39)
        or ch in "+.-"
    )


def _find_url_token_end(text, start):
    """Find the end of a URL authority+path span starting immediately after `://`."""
    n = len(text)
    k = start
    seen_slash = False
    allow_bracket = True
    while k < n:
        ch = text[k]
        if ch == "[" and not seen_slash and allow_bracket and (k == start or text[k - 1] == "@"):
            br = k + 1
            while br < n and text[br] != "]" and text[br] not in _URL_STOP_CHARS and text[br] != "/":
                br += 1
            if br < n and text[br] == "]":
                k = br + 1
                continue
            allow_bracket = False
        if ch == "/":
            seen_slash = True
        if ch in _URL_STOP_CHARS:
            break
        if ch == ":" and k + 2 < n and text[k + 1] == "/" and text[k + 2] == "/":
            if k + 3 >= n or text[k + 3] not in ("@", "/"):
                break
        if ch == "," or ch == ";":
            if k + 1 >= n or text[k + 1] in _URL_STOP_CHARS:
                break
            if _SCHEME_PREFIX_RE.match(text, k + 1) is not None:
                break
        k += 1
    return k


def _find_first_seg_at_end(first_slash, rest, *, check_pct):
    """Return redaction end inside `rest`'s first segment when a non-slash `@` follows text."""
    second_slash = rest.find("/", 1)
    seg = rest if second_slash == -1 else rest[:second_slash]
    if check_pct and "%" in seg:
        dec_seg = _unquote_multi(seg)
        if dec_seg != seg and dec_seg.rfind("@") > 1:
            pct_at = seg.rfind("%40")
            raw_at = seg.rfind("@")
            if dec_seg.count("@") == seg.count("@") + seg.count("%40"):
                if pct_at > 1 and pct_at > raw_at:
                    return first_slash + pct_at + 3
                if raw_at > 1 and raw_at > pct_at:
                    return first_slash + raw_at + 1
            return first_slash + len(seg)
    at_in_rest = seg.rfind("@")
    if at_in_rest > 1:
        return first_slash + at_in_rest + 1
    return None


def _find_authority_redaction_end(span, *, _check_pct=True):
    """Return index inside `span` up to which credentials must be redacted, or None when clean.

    Handles RFC 3986 userinfo, multiple `@`, non-port values after `:` (empty, `0`, leading zero,
    dotted, out-of-range, slash-only passwords such as `usr:/@` and `usr://@`), `@` preceded by
    non-empty path text (`s/w@host` and `s.com/w@host`, including when authority also contains `@`),
    and pct-encoded authority credentials, while preserving clean `[::1]:8080/@alice/repo`,
    `intranet:8080/@alice/repo`, and `/@alice/repo`.
    """
    if not span:
        return None
    if span[0] == "[":
        close_br = span.find("]")
        host_scan_from = close_br + 1 if close_br != -1 else 0
    else:
        host_scan_from = 0
    first_slash = span.find("/")
    auth = span if first_slash == -1 else span[:first_slash]
    rest = "" if first_slash == -1 else span[first_slash:]

    # Case 1: `@` inside authority (before first `/`); still check first path segment for `@`.
    if "@" in auth:
        if rest:
            rest_end = _find_first_seg_at_end(first_slash, rest, check_pct=_check_pct)
            if rest_end is not None:
                return rest_end
        return auth.rfind("@") + 1

    # Case 2: `:` in authority outside IPv6 brackets.
    colon_idx = auth.find(":", host_scan_from)
    if colon_idx != -1:
        port_part = auth[colon_idx + 1:]
        if rest:
            if not _is_valid_port(port_part):
                at_in_rest = rest.find("@")
                if at_in_rest != -1:
                    return first_slash + at_in_rest + 1
                pct_at_rest = rest.lower().find("%40")
                if pct_at_rest != -1:
                    return first_slash + pct_at_rest + 3
                return len(auth)
        elif port_part and not _is_valid_port(port_part):
            return len(auth)

    # Case 3: No `:` in auth, but `@` appears after non-empty first segment text (`s/w@host`, `s.com/w@host`).
    if rest:
        rest_end = _find_first_seg_at_end(first_slash, rest, check_pct=_check_pct)
        if rest_end is not None:
            return rest_end

    # Case 4: Percent-encoded credentials inside `auth` or first segment (single pass, no deep recursion).
    if _check_pct and "%" in span:
        dec_auth = _unquote_multi(auth)
        if dec_auth != auth:
            if "@" in dec_auth:
                return len(auth)
            dec_br = dec_auth.find("]") + 1 if dec_auth.startswith("[") and "]" in dec_auth else 0
            dec_colon = dec_auth.find(":", dec_br)
            if dec_colon != -1:
                dec_port = dec_auth[dec_colon + 1:]
                if (rest and not _is_valid_port(dec_port)) or (dec_port and not _is_valid_port(dec_port)):
                    return len(auth)
        dec_span = _unquote_multi(span)
        if dec_span != span and _find_authority_redaction_end(dec_span, _check_pct=False) is not None:
            low_span = span.lower()
            pct_at = low_span.find("%40")
            if pct_at != -1:
                return pct_at + 3
            return len(auth)

    return None


def _scrub_urls(text):
    """O(N) `str.find("://")` URL credential scrubber."""
    if "://" not in text:
        return text
    n = len(text)
    out = []
    pos = 0
    while pos < n:
        sep = text.find("://", pos)
        if sep == -1:
            out.append(text[pos:])
            break
        scheme_min = max(pos, sep - 32)
        scheme_start = sep
        while scheme_start > scheme_min and _is_scheme_char(text[scheme_start - 1]):
            scheme_start -= 1
        while scheme_start < sep and not text[scheme_start].isascii():
            scheme_start += 1
        while scheme_start < sep and not text[scheme_start].isalpha():
            scheme_start += 1
        if scheme_start >= sep:
            out.append(text[pos:sep + 3])
            pos = sep + 3
            continue
        start = sep + 3
        end = _find_url_token_end(text, start)
        span = text[start:end]
        redact_end = _find_authority_redaction_end(span)
        if redact_end is None:
            out.append(text[pos:start])
            pos = start
            continue
        out.append(text[pos:start])
        out.append("[REDACTED]")
        if span[redact_end - 1] == "@":
            out.append("@")
        elif redact_end >= 3 and span[redact_end - 3:redact_end].lower() == "%40":
            out.append("@")
        pos = start + redact_end
    return "".join(out)


def _scrub_pct_encoded_urls(text):
    """O(N) scrubber for standalone percent-encoded URLs containing `://` credentials or sensitive params."""
    if "%" not in text:
        return text
    n = len(text)
    out = []
    pos = 0
    while pos < n:
        m = _PCT_SCHEME_SEP_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        tok_start = m.start()
        while tok_start > pos and text[tok_start - 1] not in _PCT_TOKEN_STOP_CHARS:
            tok_start -= 1
        tok_end = m.end()
        while tok_end < n and text[tok_end] not in _PARAM_VAL_STOP_CHARS:
            tok_end += 1
        tok = text[tok_start:tok_end]
        dec = _unquote_multi(tok)
        if dec != tok and (
            _scrub_urls(dec) != dec or _redact_bare_params(dec, _depth=1) != dec
        ):
            out.append(text[pos:tok_start])
            out.append("[REDACTED_URL]")
            pos = tok_end
        else:
            out.append(text[pos:tok_end])
            pos = tok_end
    return "".join(out)


def _redact_bare_params(text, *, _depth=0):
    """O(N) scrubber for query, matrix, and fragment params (raw and pct-encoded) independent of `://`."""
    if _depth > 2:
        return text
    if "=" not in text and ("%" not in text or _PARAM_EQ_RE.search(text) is None):
        return text
    if _PARAM_DELIM_RE.search(text) is None:
        return text
    n = len(text)
    out = []
    pos = 0
    while pos < n:
        m_delim = _PARAM_DELIM_RE.search(text, pos)
        if m_delim is None:
            out.append(text[pos:])
            break
        delim_end = m_delim.end()
        key_limit = min(n, delim_end + 80)
        m_eq = _PARAM_EQ_RE.search(text, delim_end, key_limit)
        if m_eq is None:
            out.append(text[pos:delim_end])
            pos = delim_end
            continue
        raw_key = text[delim_end:m_eq.start()]
        if not raw_key or any(ch in _PARAM_VAL_STOP_CHARS for ch in raw_key):
            out.append(text[pos:delim_end])
            pos = delim_end
            continue
        val_start = m_eq.end()
        delim = m_delim.group(0)
        is_matrix = delim == ";" or (len(delim) > 1 and delim[-2:] in ("3b", "3B"))
        stops = _MATRIX_VAL_STOP_CHARS if is_matrix else _PARAM_VAL_STOP_CHARS
        val_end = val_start
        while val_end < n and text[val_end] not in stops:
            val_end += 1
        val = text[val_start:val_end]
        if "%" in val:
            next_enc = _PARAM_DELIM_RE.search(val)
            if next_enc is not None:
                val_end = val_start + next_enc.start()
                val = text[val_start:val_end]
        key_low = (_unquote_multi(raw_key) if "%" in raw_key else raw_key).strip().lower()
        should_redact = False
        if val:
            if key_low in _SENSITIVE_PARAM_KEYS:
                should_redact = True
            elif "://" in val or "%" in val:
                dec_val = _unquote_multi(val)
                if "://" in dec_val and _scrub_urls(dec_val) != dec_val:
                    should_redact = True
                elif dec_val != val and _depth < 2 and _redact_bare_params(dec_val, _depth=_depth + 1) != dec_val:
                    should_redact = True
        if should_redact:
            out.append(text[pos:val_start])
            out.append("[REDACTED]")
            pos = val_end
        else:
            out.append(text[pos:val_start])
            pos = val_start
    return "".join(out)


def _redact_urls_and_tokens(text):
    text = _scrub_urls(text)
    text = _redact_bare_params(text)
    text = _scrub_pct_encoded_urls(text)
    return text


def sanitize_log_text(text, *, limit=None):
    """Sanitize untrusted log lines or error details in O(N) time."""
    if type(text) is not str:
        return ""
    cleaned = _strip_ecma48_ansi(text)
    cleaned = _redact_pem(cleaned)
    cleaned = _redact_auth_headers(cleaned)
    cleaned = _redact_urls_and_tokens(cleaned)
    cleaned = cleaned.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    if limit is not None:
        if type(limit) is not int or limit <= 0:
            return ""
        if len(cleaned) > limit:
            return cleaned[:limit]
    return cleaned


# --- Core gh-pr-infra logic ---


def auto_actions_allowed(owner, host="github.com"):
    if not _is_str_clean(owner) or not _is_str_clean(host):
        return False
    return host.lower() == "github.com" and owner.lower() in AUTO_ACTION_OWNERS


def _is_hosted_job(job, notes):
    """False when a job targets WarpBuild/self-hosted runners or carries a self-hosted annotation."""
    if type(job) is not dict or type(notes) is not list:
        return False
    labels = job.get("labels")
    if labels is not None:
        if type(labels) is not list:
            return False
        for lbl in labels:
            if not _is_str_clean(lbl):
                return False
            low = lbl.strip().lower()
            if low == "self-hosted" or low.startswith("warp-"):
                return False
    group = job.get("runner_group_name")
    if group is not None:
        if not _is_str_clean(group):
            return False
        group_low = group.strip().lower()
        if group_low and group_low not in HOSTED_RUNNER_GROUPS:
            return False
    for note in notes:
        if type(note) is not dict:
            return False
        parts = []
        for k in ("title", "message", "raw_details"):
            val = note.get(k)
            if val is None:
                continue
            if type(val) is not str:
                return False
            parts.append(val)
        if parts:
            raw_text = " ".join(parts)
            if SELF_HOSTED_NOTE_RE.search(raw_text) or SELF_HOSTED_NOTE_RE.search(_strip_ecma48_ansi(raw_text)):
                return False
    return True


def _call(api, pr_ref, path, timeout, method="GET"):
    """The parsed JSON of one `gh api` call, or None on any failure."""
    if not callable(api):
        return None
    validated = _validate_pr_ref(pr_ref)
    if validated is None or not _validate_api_path(path):
        return None
    if type(method) is not str or method not in _ALLOWED_API_METHODS:
        return None
    t = _finite_positive_number(timeout, max_value=MAX_TIMEOUT_S)
    if t is None:
        return None
    host, owner, repo = validated
    endpoint = f"repos/{urllib.parse.quote(owner, safe='')}/{urllib.parse.quote(repo, safe='')}/{path}"
    result = api(
        [
            "api",
            f"--hostname={host}",
            "-X",
            method,
            "-H",
            "Accept: application/vnd.github+json",
            "--",
            endpoint,
        ],
        t,
    )
    if (type(result) is not tuple and type(result) is not list) or len(result) != 3:
        return None
    rc, out, _err = result
    if type(rc) is not int or rc != 0 or type(out) is not str:
        return None
    if method != "GET" and len(out) <= MAX_JSON_BYTES and not out.strip():
        return {}
    return _parse_json_strict(out)


def _complete_list(payload, key):
    """payload[key] when it is the whole list (total_count agrees) of objects, else None."""
    if type(payload) is not dict or not _is_str_clean(key) or not key:
        return None
    rows, total = payload.get(key), payload.get("total_count")
    if type(rows) is not list or type(total) is not int or total < 0 or total != len(rows):
        return None
    return rows if all(type(r) is dict for r in rows) else None


def infra_failed_runs(api, pr_ref, head_sha, failed_names, timeout):
    """[(run_id, run_attempt)] when every failed check is explained by runner-acquisition capacity, else None.

    `failed_names` are the failed rollup entries' names. A zero-step cancelled sibling (fail-fast) is tolerated beside
    a capacity job; any job that ran a step, or failed without the annotation, means None."""
    if not callable(api) or _validate_pr_ref(pr_ref) is None:
        return None
    if type(head_sha) is not str or _HEAD_SHA40_RE.fullmatch(head_sha) is None:
        return None
    if (type(failed_names) is not list and type(failed_names) is not tuple) or not failed_names:
        return None
    if any(not _is_str_clean(name) for name in failed_names):
        return None
    t = _finite_positive_number(timeout, max_value=MAX_TIMEOUT_S)
    if t is None:
        return None
    runs = _complete_list(_call(api, pr_ref, f"actions/runs?head_sha={head_sha}&per_page=100", t), "workflow_runs")
    if runs is None:
        return None
    head_low = head_sha.lower()
    bad = []
    for r in runs:
        conc = r.get("conclusion")
        if conc is not None and type(conc) is not str:
            return None
        r_sha = r.get("head_sha")
        if (
            type(r.get("status")) is str
            and r["status"] == "completed"
            and conc not in PASSING
            and type(r.get("event")) is str
            and r["event"] == "pull_request"
            and type(r_sha) is str
            and r_sha.lower() == head_low
        ):
            bad.append(r)
    if not bad or len(bad) > MAX_RUNS:
        return None
    found, explained, examined = [], Counter(), 0
    seen_run_ids = set()
    for run in bad:
        run_id, attempt = run.get("id"), run.get("run_attempt")
        if not _is_id(run_id) or not _is_id(attempt) or run_id in seen_run_ids:
            return None
        seen_run_ids.add(run_id)
        jobs = _complete_list(_call(api, pr_ref, f"actions/runs/{run_id}/jobs?filter=latest&per_page=100", t), "jobs")
        if jobs is None:
            return None
        capacity = 0
        seen_job_ids = set()
        for job in jobs:
            j_conc = job.get("conclusion")
            if j_conc is not None and type(j_conc) is not str:
                return None
            if j_conc in PASSING:
                continue
            examined += 1
            job_id, steps = job.get("id"), job.get("steps")
            if examined > MAX_JOBS or not _is_id(job_id) or job_id in seen_job_ids or type(steps) is not list or steps:
                return None
            seen_job_ids.add(job_id)
            j_status = job.get("status")
            j_name = job.get("name")
            if (j_status is not None and type(j_status) is not str) or (j_name is not None and type(j_name) is not str):
                return None
            notes = _call(api, pr_ref, f"check-runs/{job_id}/annotations?per_page=50", t)
            if type(notes) is not list or not _is_hosted_job(job, notes):
                return None
            verdict = ccf.classify_ci_attempt({"status": j_status, "conclusion": j_conc,
                                               "steps": steps, "annotations": notes}).classification
            if verdict == "capacity":
                capacity += 1
            elif verdict != "cancelled":
                return None
            explained[j_name if type(j_name) is str else ""] += 1
        if not capacity:
            return None
        found.append((run_id, attempt))
    if any(n > explained[name] for name, n in Counter(failed_names).items()):
        return None
    return found


def _validate_abs_dir_str(raw):
    if type(raw) is not str or not raw or len(raw) > MAX_PATH_LEN:
        return None
    if raw != raw.strip() or raw.startswith("~"):
        return None
    if _CTL_OR_SURROGATE_RE.search(raw) is not None:
        return None
    if not raw.startswith("/"):
        return None
    if ".." in raw.split("/"):
        return None
    return raw


def _validate_state_dir(state_dir, env=None):
    """Validate state_dir via os.fspath; fall back to HOME strictly when `"HOME" not in env`."""
    if state_dir is None:
        environ = os.environ if env is None else env
        if "HOME" in environ:
            home = environ.get("HOME")
            base = _validate_abs_dir_str(home)
            if base is None:
                raise ValueError("HOME is present but invalid")
        else:
            try:
                pw_home = pwd.getpwuid(os.getuid()).pw_dir
            except (KeyError, OSError, AttributeError) as exc:
                raise ValueError("cannot determine fallback HOME") from exc
            base = _validate_abs_dir_str(pw_home)
            if base is None:
                raise ValueError("fallback HOME is invalid")
        return Path(base) / ".local" / "state" / "djbclark-ade" / "gh-pr-wait"
    try:
        raw = os.fspath(state_dir)
    except (TypeError, ValueError) as exc:
        raise ValueError("invalid state_dir") from exc
    valid = _validate_abs_dir_str(raw)
    if valid is None:
        raise ValueError("state_dir must be a clean absolute path without '..' or '~'")
    return Path(valid)


def _fsync_fd(fd):
    try:
        os.fsync(fd)
    except OSError as exc:
        if exc.errno not in _IGNORED_FSYNC_ERRNOS:
            raise


def _check_dir_stat(st, *, require_owner=False):
    if not stat.S_ISDIR(st.st_mode):
        raise OSError(errno.ENOTDIR, "not a directory")
    if (st.st_mode & 0o022) != 0 and not (st.st_mode & stat.S_ISVTX):
        raise OSError(errno.EPERM, "insecure group/world writable directory")
    if hasattr(os, "geteuid"):
        euid = os.geteuid()
        if require_owner:
            if st.st_uid != euid or (st.st_mode & 0o022) != 0:
                raise OSError(errno.EPERM, "insecure state directory ownership or permissions")
        elif st.st_uid not in (0, euid):
            raise OSError(errno.EPERM, "untrusted ancestor directory owner")


def _open_macos_root_symlink(cur_fd, comp, dir_flags):
    """Open and verify an allowlisted macOS top-level symlink strictly with O_NOFOLLOW."""
    if comp not in _MACOS_ROOT_SYMLINKS:
        raise OSError(errno.ELOOP, "untrusted root symlink")
    strict_flags = dir_flags | getattr(os, "O_NOFOLLOW", 0)
    private_fd = None
    target_fd = None
    try:
        lst = os.lstat(comp, dir_fd=cur_fd)
        if not stat.S_ISLNK(lst.st_mode) or lst.st_uid != 0:
            raise OSError(errno.ELOOP, "untrusted root symlink")
        target = os.readlink(comp, dir_fd=cur_fd)
        if target not in (f"private/{comp}", f"/private/{comp}"):
            raise OSError(errno.ELOOP, "untrusted root symlink target")
        private_fd = os.open("private", strict_flags, dir_fd=cur_fd)
        st_priv = os.fstat(private_fd)
        if (
            not stat.S_ISDIR(st_priv.st_mode)
            or st_priv.st_uid != 0
            or (st_priv.st_mode & 0o022) != 0
        ):
            raise OSError(errno.ELOOP, "insecure root symlink component")
        target_fd = os.open(comp, strict_flags, dir_fd=private_fd)
        st_t = os.fstat(target_fd)
        t_mode = stat.S_IMODE(st_t.st_mode)
        if (
            not stat.S_ISDIR(st_t.st_mode)
            or st_t.st_uid != 0
            or ((t_mode & 0o022) != 0 and not (comp == "tmp" and t_mode == 0o1777))
        ):
            raise OSError(errno.ELOOP, "insecure root symlink component")
        result_fd = target_fd
        target_fd = None
        return result_fd
    finally:
        if target_fd is not None:
            os.close(target_fd)
        if private_fd is not None:
            os.close(private_fd)


def _open_marker_dir(base_dir, *, create=False):
    """Open `<base_dir>/infra-rerun` component-by-component with O_NOFOLLOW/O_NONBLOCK/O_CLOEXEC."""
    parts = [p for p in Path(base_dir).parts[1:] if p not in ("", ".")]
    parts.append("infra-rerun")
    dir_flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    cur_fd = os.open("/", dir_flags)
    try:
        _check_dir_stat(os.fstat(cur_fd), require_owner=False)
        last_idx = len(parts) - 1
        for idx, comp in enumerate(parts):
            created = False
            try:
                next_fd = os.open(comp, dir_flags, dir_fd=cur_fd)
            except FileNotFoundError:
                if not create:
                    raise
                try:
                    os.mkdir(comp, 0o700, dir_fd=cur_fd)
                    created = True
                except FileExistsError:
                    created = False
                next_fd = os.open(comp, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                if sys.platform == "darwin" and idx == 0 and exc.errno == errno.ELOOP:
                    next_fd = _open_macos_root_symlink(cur_fd, comp, dir_flags)
                else:
                    raise
            try:
                is_leaf = idx == last_idx
                _check_dir_stat(os.fstat(next_fd), require_owner=(is_leaf or created))
                if created:
                    os.fchmod(next_fd, 0o700)
                    _fsync_fd(next_fd)
                    _fsync_fd(cur_fd)
            except OSError:
                os.close(next_fd)
                raise
            os.close(cur_fd)
            cur_fd = next_fd
        return cur_fd
    except OSError:
        os.close(cur_fd)
        raise


def _write_marker_atomic(dir_fd, name, data=b"", *, exclusive=True):
    """Write a 0o600 marker via fchmod before fsync(fd), atomic link/replace, and fsync(dir_fd).

    When `exclusive=True`, uses `os.link` so an existing claim marker is never overwritten (preserving
    at-most-once rerun semantics across concurrent waiters).
    """
    tmp_name = f".{name}.tmp.{os.getpid()}.{secrets.token_hex(8)}"
    open_flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    tmp_fd = os.open(tmp_name, open_flags, 0o600, dir_fd=dir_fd)
    linked = False
    try:
        try:
            st = os.fstat(tmp_fd)
            if not stat.S_ISREG(st.st_mode):
                raise OSError(errno.EPERM, "temp marker is not a regular file")
            view = memoryview(data)
            written = 0
            while written < len(view):
                nbytes = os.write(tmp_fd, view[written:])
                if nbytes <= 0:
                    raise OSError(errno.EIO, "short marker write")
                written += nbytes
            os.fchmod(tmp_fd, 0o600)
            _fsync_fd(tmp_fd)
        finally:
            os.close(tmp_fd)
        if exclusive:
            try:
                os.link(tmp_name, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
                linked = True
            except FileExistsError:
                return False
            except OSError as exc:
                if exc.errno not in _LINK_FALLBACK_ERRNOS:
                    raise
                fb_fd = os.open(name, open_flags, 0o600, dir_fd=dir_fd)
                try:
                    if data:
                        view = memoryview(data)
                        written = 0
                        while written < len(view):
                            nbytes = os.write(fb_fd, view[written:])
                            if nbytes <= 0:
                                raise OSError(errno.EIO, "short marker write")
                            written += nbytes
                    os.fchmod(fb_fd, 0o600)
                    _fsync_fd(fb_fd)
                    linked = True
                finally:
                    os.close(fb_fd)
        else:
            os.replace(tmp_name, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            linked = True
        if linked:
            _fsync_fd(dir_fd)
        return linked
    finally:
        try:
            os.unlink(tmp_name, dir_fd=dir_fd)
        except OSError:
            pass


def _marker_name(pr_ref, run_id):
    validated = _validate_pr_ref(pr_ref)
    if validated is None or not _is_id(run_id):
        raise ValueError("invalid pr_ref or run_id for rerun marker")
    _host, owner, repo = validated
    name = f"{owner}__{repo}__{run_id}"
    if "/" in name or ".." in name or len(name) > 255:
        raise ValueError("invalid rerun marker name")
    return name


def _rerun_marker(state_dir, pr_ref, run_id):
    base = _validate_state_dir(state_dir)
    name = _marker_name(pr_ref, run_id)
    return base / "infra-rerun" / name


def rerun_pending_elsewhere(state_dir, pr_ref, run_id, settle_s=RERUN_SETTLE_S):
    """True when another local waiter created the rerun marker for `run_id` within `settle_s`."""
    settle = _finite_positive_number(settle_s, max_value=MAX_SETTLE_S)
    if settle is None:
        return False
    try:
        base = _validate_state_dir(state_dir)
        name = _marker_name(pr_ref, run_id)
    except ValueError:
        return False
    dir_fd = None
    file_fd = None
    try:
        dir_fd = _open_marker_dir(base, create=False)
        file_flags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        file_fd = os.open(name, file_flags, dir_fd=dir_fd)
        st = os.fstat(file_fd)
        if not stat.S_ISREG(st.st_mode):
            return False
        if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
            return False
        if (st.st_mode & 0o022) != 0:
            return False
    except OSError:
        return False
    finally:
        if file_fd is not None:
            os.close(file_fd)
        if dir_fd is not None:
            os.close(dir_fd)
    age = time.time() - st.st_mtime
    return math.isfinite(age) and age < settle


def rerun_once(api, pr_ref, state_dir, run_id, attempt, timeout, log_fn):
    """Request `rerun-failed-jobs` for a first attempt, at most once per run on this machine. True when accepted."""
    if not callable(api) or type(attempt) is not int or attempt != 1:
        return False
    validated = _validate_pr_ref(pr_ref)
    if validated is None or not _is_id(run_id):
        return False
    host, owner, _repo = validated
    if not auto_actions_allowed(owner, host):
        return False
    t = _finite_positive_number(timeout, max_value=MAX_TIMEOUT_S)
    if t is None:
        return False
    try:
        base = _validate_state_dir(state_dir)
        name = _marker_name(pr_ref, run_id)
    except ValueError:
        return False
    dir_fd = None
    try:
        dir_fd = _open_marker_dir(base, create=True)
        if not _write_marker_atomic(dir_fd, name, b"", exclusive=True):
            return False
    except OSError:
        return False
    finally:
        if dir_fd is not None:
            os.close(dir_fd)
    ok = _call(api, pr_ref, f"actions/runs/{run_id}/rerun-failed-jobs", t, method="POST") is not None
    if callable(log_fn):
        log_fn(
            f"infra_not_acquired: run {run_id} never got a runner; one automatic rerun "
            f"{'requested' if ok else 'FAILED'}"
        )
    return ok


def queued_only(check_tuples):
    """(True, n) when there are pending checks and every one is waiting to start (none running)."""
    if type(check_tuples) is not list and type(check_tuples) is not tuple:
        return False, 0
    pending = []
    for entry in check_tuples:
        if (type(entry) is not tuple and type(entry) is not list) or len(entry) != 4:
            return False, 0
        kind, name, state, conclusion = entry
        if (
            not _is_str_clean(kind)
            or type(name) is not str
            or not _is_str_clean(state)
            or not _is_str_clean(conclusion)
        ):
            return False, 0
        if kind == "CheckRun" and state != "COMPLETED":
            pending.append(state.lower() in QUEUED_STATUSES)
        elif kind == "StatusContext" and state in ("PENDING", "EXPECTED"):
            pending.append(False)
    return (bool(pending) and all(pending)), len(pending)


def _created(run):
    if type(run) is not dict:
        return None
    value = run.get("created_at")
    if type(value) is not str or _CREATED_AT_RE.fullmatch(value) is None:
        return None
    try:
        return time.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return None


def cancel_superseded(api, pr_ref, head_sha, timeout, log_fn):
    """Cancel queued pull_request runs of older heads of this PR. Returns the cancelled run ids, or None when the
    sweep could not be judged yet (so the caller may try again).

    A run is cancelled only if: same head branch and head repository, event `pull_request`, another head_sha, created
    before the current head's first run, status `queued` with no job started (re-read just before the cancel), and the
    PR head is still `head_sha`. GitHub has no conditional cancel, so a job starting inside that last gap is possible."""
    if not auto_actions_allowed(getattr(pr_ref, "owner", None), getattr(pr_ref, "host", None)):
        return []
    if type(head_sha) is not str or _HEAD_SHA40_RE.fullmatch(head_sha) is None:
        return []
    if not callable(api) or _validate_pr_ref(pr_ref, need_number=True) is None:
        return None
    t = _finite_positive_number(timeout, max_value=MAX_TIMEOUT_S)
    if t is None:
        return None
    pr_number = pr_ref.number
    head_low = head_sha.lower()

    def _head():
        pr = _call(api, pr_ref, f"pulls/{pr_number}", t)
        head = pr.get("head") if type(pr) is dict else None
        if type(head) is not dict:
            return None
        h_sha = head.get("sha")
        if type(h_sha) is not str or h_sha.lower() != head_low:
            return None
        repo = head.get("repo")
        ref = head.get("ref")
        full = repo.get("full_name") if type(repo) is dict else None
        if not _is_str_clean(ref) or not ref or not _is_str_clean(full) or not full:
            return None
        return ref, full

    where = _head()
    if where is None:
        return None
    ref, full = where
    page = _call(api, pr_ref, f"actions/runs?branch={urllib.parse.quote(ref, safe='')}&per_page=100", t)
    rows = page.get("workflow_runs") if type(page) is dict else None
    if type(rows) is not list:
        return None
    mine = [
        r for r in rows
        if type(r) is dict
        and type(r.get("event")) is str
        and r["event"] == "pull_request"
        and type(r.get("head_branch")) is str
        and r["head_branch"] == ref
        and type(r.get("head_repository")) is dict
        and type(r["head_repository"].get("full_name")) is str
        and r["head_repository"]["full_name"] == full
        and type(r.get("head_sha")) is str
    ]
    current = [ct for r in mine if r["head_sha"].lower() == head_low and (ct := _created(r)) is not None]
    if not current:
        return None
    first = min(current)
    old = []
    seen_ids = set()
    for r in mine:
        rid = r.get("id")
        ct = _created(r)
        if (
            type(r.get("status")) is str
            and r["status"] == "queued"
            and _is_id(rid)
            and rid not in seen_ids
            and ct is not None
            and ct < first
            and r["head_sha"].lower() != head_low
        ):
            seen_ids.add(rid)
            old.append(r)
    done = []
    for run in old[:MAX_RUNS]:
        run_id = run["id"]
        jobs = _complete_list(_call(api, pr_ref, f"actions/runs/{run_id}/jobs?filter=latest&per_page=100", t), "jobs")
        if jobs is None or any(type(j.get("status")) is not str or j["status"] not in UNSTARTED for j in jobs):
            continue
        fresh = _call(api, pr_ref, f"actions/runs/{run_id}", t)
        if (
            type(fresh) is not dict
            or type(fresh.get("status")) is not str
            or fresh["status"] != "queued"
            or type(fresh.get("event")) is not str
            or fresh["event"] != "pull_request"
            or not _is_id(fresh.get("id"))
            or fresh["id"] != run_id
            or type(fresh.get("head_sha")) is not str
            or fresh["head_sha"].lower() == head_low
            or _head() != where
        ):
            continue
        ok = _call(api, pr_ref, f"actions/runs/{run_id}/cancel", t, method="POST") is not None
        if callable(log_fn):
            log_fn(f"superseded head: cancel of queued run {run_id} {'requested' if ok else 'FAILED'}")
        if ok:
            done.append(run_id)
    return done


def sanitize_same_repo_url(url, pr_ref):
    """Validate and canonicalize a same-repo GitHub Actions/check web URL, or return None.

    Rejects foreign hosts, non-HTTPS schemes, userinfo, credentials, fragments, control/non-ASCII bytes,
    backslashes, matrix params, path traversal, double slashes, oversized strings, and non-check/run paths.
    """
    if type(url) is not str or pr_ref is None:
        return None
    if not url or len(url) > MAX_STATUS_URL_LEN or _PRINTABLE_ASCII_RE.fullmatch(url) is None:
        return None
    if not url.startswith("https://"):
        return None
    if "\\" in url or "@" in url or "#" in url or ";" in url or "%" in url:
        return None
    rest = url[8:]
    if not rest or rest.startswith("/") or "//" in rest:
        return None
    validated = _validate_pr_ref(pr_ref)
    if validated is None:
        return None
    want_host, want_owner, want_repo = validated
    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError:
        return None
    if parsed.scheme != "https" or parsed.fragment or parsed.username is not None or parsed.password is not None:
        return None
    if "@" in parsed.netloc or ":" in parsed.netloc or parsed.port is not None:
        return None
    if parsed.netloc.lower() != want_host:
        return None
    if "?" in url and not parsed.query:
        return None
    segments = parsed.path.split("/")
    if len(segments) < 4 or segments[0] != "" or any(not s or s in (".", "..") for s in segments[1:]):
        return None
    if segments[1].lower() != want_owner.lower() or segments[2].lower() != want_repo.lower():
        return None
    suffix_path = "/".join(segments[3:])
    suffix = f"{suffix_path}?{parsed.query}" if parsed.query else suffix_path
    if _REPO_CHECK_URL_SUFFIX_RE.fullmatch(suffix) is None:
        return None
    return f"https://{want_host}/{want_owner}/{want_repo}/{suffix}"


def workflow_run_url(pr_ref, run_id):
    """Build a canonical same-repo GitHub Actions workflow run URL from a validated numeric ID."""
    validated = _validate_pr_ref(pr_ref)
    if validated is None or not _is_id(run_id):
        return None
    host, owner, repo = validated
    url = f"https://{host}/{urllib.parse.quote(owner, safe='')}/{urllib.parse.quote(repo, safe='')}/actions/runs/{run_id}"
    return sanitize_same_repo_url(url, pr_ref)


def classify_check_wait(
    check_tuples,
    *,
    rollup_valid,
    pr_state,
    head_sha,
    reason,
    active_workflow_runs=(),
    unresolved_fail_runs=(),
):
    """Classify `--for checks` wait status without altering merge verdicts or exit codes.

    Distinguishes:
      - active_timeout: healthy check(s) or same-head workflow run(s) actively running past wait budget
      - queued_timeout: all pending checks/runs waiting to start (queued/waiting/pending/requested)
      - mixed_active_queued_timeout: both actively running and queued pending checks/runs exist
      - terminal_failure: latest-head hard failure (exit 1 or observed alongside pending checks on timeout)
      - marker_pending: CI green on current head, waiting solely on pending `adversary-marker` status
      - unknown_metadata: missing/malformed rollup, invalid head, non-open PR on timeout, empty rollup with
        no workflow runs, unrecognized check status, or ambiguous pending status contexts
      - checks_passed / infra_not_acquired / pr_closed / pr_merged for non-timeout terminal outcomes
    """
    failed_checks = 0
    active_checks = 0
    queued_checks = 0
    unknown_checks = 0
    marker_pending = 0
    other_status_pending = 0

    rollup_ok = type(rollup_valid) is bool and rollup_valid
    if rollup_ok:
        if type(check_tuples) is not list and type(check_tuples) is not tuple:
            rollup_ok = False
        else:
            for entry in check_tuples:
                if (type(entry) is not tuple and type(entry) is not list) or len(entry) != 4:
                    rollup_ok = False
                    break
                kind, name, state, conclusion = entry
                if (
                    not _is_str_clean(kind)
                    or type(name) is not str
                    or not _is_str_clean(state)
                    or not _is_str_clean(conclusion)
                ):
                    rollup_ok = False
                    break
                if kind == "CheckRun":
                    if state != "COMPLETED":
                        st_l = state.strip().lower()
                        if st_l in ACTIVE_STATUSES:
                            active_checks += 1
                        elif st_l in QUEUED_STATUSES:
                            queued_checks += 1
                        else:
                            unknown_checks += 1
                    elif conclusion.strip().lower() not in PASSING:
                        failed_checks += 1
                elif kind == "StatusContext":
                    if state in ("PENDING", "EXPECTED"):
                        if name == "adversary-marker":
                            marker_pending += 1
                        else:
                            other_status_pending += 1
                    elif state != "SUCCESS":
                        failed_checks += 1

    active_runs = 0
    queued_runs = 0
    unknown_runs = 0
    active_wf_count = 0
    active_runs_ok = type(active_workflow_runs) is list or type(active_workflow_runs) is tuple
    if active_runs_ok:
        active_wf_count = len(active_workflow_runs)
        for item in active_workflow_runs:
            if (type(item) is not tuple and type(item) is not list) or len(item) != 2:
                unknown_runs += 1
                continue
            rid, st = item
            if not _is_id(rid) or not _is_str_clean(st):
                unknown_runs += 1
                continue
            st_l = st.strip().lower()
            if st_l in ACTIVE_STATUSES:
                active_runs += 1
            elif st_l in QUEUED_STATUSES:
                queued_runs += 1
            else:
                unknown_runs += 1
    else:
        unknown_runs += 1

    fail_runs_ok = type(unresolved_fail_runs) is list or type(unresolved_fail_runs) is tuple
    has_unresolved_fail = False
    if fail_runs_ok and unresolved_fail_runs:
        valid_fail = True
        for item in unresolved_fail_runs:
            if (type(item) is not tuple and type(item) is not list) or len(item) != 2:
                valid_fail = False
                break
            rid, conc = item
            if not _is_id(rid) or not _is_str_clean(conc):
                valid_fail = False
                break
        if valid_fail:
            has_unresolved_fail = True
        else:
            fail_runs_ok = False

    active_total = active_checks + active_runs
    queued_total = queued_checks + queued_runs
    unknown_pending_total = unknown_checks + unknown_runs + other_status_pending
    breakdown = {
        "active": active_total,
        "queued": queued_total,
        "marker_pending": marker_pending,
        "unknown_pending": unknown_pending_total,
        "active_workflow_runs": active_wf_count,
    }

    has_valid_head = _is_str_clean(head_sha) and HEAD_SHA_RE.fullmatch(head_sha.strip()) is not None
    is_open = _is_str_clean(pr_state) and pr_state.strip().upper() == "OPEN"
    reason_ok = _is_str_clean(reason)
    legacy_out = reason if reason_ok else CLASSIFICATION_UNKNOWN_METADATA

    if not reason_ok or reason not in ("timeout", "timeout_queued_runner_capacity"):
        if not reason_ok:
            cls = CLASSIFICATION_UNKNOWN_METADATA
        elif reason == "infra_not_acquired":
            cls = CLASSIFICATION_INFRA_NOT_ACQUIRED
        elif reason == "checks_failed":
            cls = CLASSIFICATION_TERMINAL_FAILURE if (rollup_ok or has_unresolved_fail) else CLASSIFICATION_UNKNOWN_METADATA
        elif reason in ("checks_passed", "checks_empty_allowed"):
            cls = CLASSIFICATION_CHECKS_PASSED
        elif reason in ("pr_closed", "pr_merged"):
            cls = reason
        else:
            cls = CLASSIFICATION_UNKNOWN_METADATA
        return {
            "classification": cls,
            "legacy_reason": legacy_out,
            "last_observed_check_state": None,
            "resumable": False,
            "check_breakdown": breakdown,
            "queue_log_count": 0,
            "queue_log_unit": "check(s)",
        }

    # Timeout classification (fail-closed: never declare pass from stale head, empty rollup, or timeout).
    legacy_reason = "timeout"
    check_state = "unknown"
    cls = CLASSIFICATION_UNKNOWN_METADATA
    queue_log_count = 0
    queue_log_unit = "check(s)"

    if not rollup_ok or not fail_runs_ok:
        pass
    elif failed_checks > 0 or has_unresolved_fail:
        cls = CLASSIFICATION_TERMINAL_FAILURE if (has_valid_head and is_open) else CLASSIFICATION_UNKNOWN_METADATA
    else:
        rollup_only_queued, rollup_pending_n = queued_only(check_tuples)
        if rollup_only_queued and active_runs == 0 and unknown_runs == 0:
            legacy_reason = "timeout_queued_runner_capacity"
            queue_log_count = rollup_pending_n
            queue_log_unit = "check(s)"
            if has_valid_head and is_open:
                check_state = "runner_queue"
                cls = CLASSIFICATION_QUEUED_TIMEOUT
            else:
                check_state = "unknown"
                cls = CLASSIFICATION_UNKNOWN_METADATA
        elif not has_valid_head or not is_open:
            pass
        elif unknown_checks > 0 or unknown_runs > 0:
            pass
        elif active_total > 0 and queued_total > 0:
            check_state = "checks_in_progress"
            cls = CLASSIFICATION_MIXED_ACTIVE_QUEUED_TIMEOUT
        elif active_total > 0:
            check_state = "checks_in_progress"
            cls = CLASSIFICATION_ACTIVE_TIMEOUT
        elif queued_runs > 0 and queued_checks == 0 and marker_pending == 0 and other_status_pending == 0:
            legacy_reason = "timeout_queued_runner_capacity"
            check_state = "runner_queue"
            cls = CLASSIFICATION_QUEUED_TIMEOUT
            queue_log_count = queued_runs
            queue_log_unit = "workflow run(s)"
        elif marker_pending > 0 and queued_total == 0 and other_status_pending == 0:
            check_state = "adversary_marker_pending"
            cls = CLASSIFICATION_MARKER_PENDING

    return {
        "classification": cls,
        "legacy_reason": legacy_reason,
        "last_observed_check_state": check_state,
        "resumable": cls in RESUMABLE_CLASSIFICATIONS,
        "check_breakdown": breakdown,
        "queue_log_count": queue_log_count,
        "queue_log_unit": queue_log_unit,
    }
