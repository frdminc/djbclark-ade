"""Shared linear-time diagnostic redactor for djbclark-ade."""

from __future__ import annotations

import re
from collections.abc import Callable

DEFAULT_MAX_LEN = 512
REDACTED = "[REDACTED]"
__all__ = ["DEFAULT_MAX_LEN", "REDACTED", "sanitize_diagnostic"]

_MAX_RAW_CHARS = 65_536
_MAX_RAW_BYTES = _MAX_RAW_CHARS * 4
_PLACEHOLDERS = frozenset({"[redacted]", "<redacted>", "***", "none", "null", "true", "false", ""})
_BEARER_PROSE = frozenset({"token", "header", "auth", "authentication", "value", "required", "missing", "invalid", "expired"})
_UNQUOTED_KV_STOP = frozenset(" \t\r\n,;\"'}]&)")
_UNQUOTED_CLI_STOP = frozenset(" \t\r\n\"'")
_HEADER_UNQUOTED_STOP = frozenset(",\"'\r\n")
_AUTHORITY_CHARS = frozenset("/?#\"'<>")
_UNPRINTABLE_ERRORS = (
    ArithmeticError,
    AttributeError,
    BufferError,
    EOFError,
    LookupError,
    OSError,
    RuntimeError,
    TypeError,
    UnicodeError,
    ValueError,
)
_HEADER_NAMES = (
    r"Proxy-Authorization|Authorization|Set-Cookie|Cookie"
    r"|X-Api-Key|X-Auth-Token|X-Access-Token|Private-Token|X-CSRF-Token|X-Session-Token"
)
_AUTH_SCHEMES = r"(?:Bearer|Basic|Digest|Token|Negotiate|AWS4-HMAC-SHA256)[ \t]+"
_ENV_PLACEHOLDER_RE = re.compile(r"^\$\{[A-Za-z_][A-Za-z0-9_]*\}$")

_INVISIBLE_RE = re.compile(
    r"[\u00ad\u034f\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ud800-\udfff\ufeff]+"
)
_ANSI_RE = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x1b\][^\x07\x9c\x1b\r\n]*(?:\x07|\x9c|\x1b\\|(?=[\r\n\x1b])|$)"
    r"|\x1b[PX^_][^\x1b\x9c\r\n]*(?:\x1b\\|\x9c|(?=[\r\n\x1b])|$)"
    r"|\x1b\$(?:[()*+][ -~]|[@AB])"
    r"|\x1b[()*+\-./][ -~]"
    r"|\x1b[@-Z\\-_]"
    r"|\x9b[0-?]*[ -/]*[@-~]"
    r"|\x9d[^\x07\x9c\x1b\r\n]*(?:\x9c|\x07|\x1b\\|(?=[\r\n\x1b])|$)"
    r"|[\x90\x98\x9e\x9f][^\x9c\x1b\r\n]*(?:\x9c|\x1b\\|(?=[\r\n\x1b])|$)"
)
_LINE_SEP_RE = re.compile(r"\r\n|\r|\u2028|\u2029")
_CTRL_INVISIBLE_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]+")
_PEM_SCAN_RE = re.compile(
    r"-----(?P<kind>BEGIN|END) (?P<label>[A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?)-----"
    r"|(?P<pub>-----BEGIN [A-Z0-9 ]{0,40}PUBLIC KEY(?: BLOCK)?-----)"
)
_REDACTED_LEN = len(REDACTED)
_REDACTED_LOWER = REDACTED.lower()
_PPK_SPLIT_RE = re.compile(r"\n|\\r\\n|\\n")
_PPK_LINES_RE = re.compile(r"(Private-Lines:[ \t]*)(\d+)", re.IGNORECASE)
_PPK_TAG_RE = re.compile(r"Private-(?:MAC|Hash):[ \t]*", re.IGNORECASE)
_PPK_TAG_STOP = frozenset(" \t\r\n\"'\\,;})")
_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:"
    r"sk-(?:proj|svcacct|admin|ant|or-v1|live|test)-[A-Za-z0-9_-]{12,}"
    r"|sk-(?!redacted\b)[A-Za-z0-9_-]{20,}"
    r"|gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}"
    r"|AIza[0-9A-Za-z_-]{20,}|ya29\.[0-9A-Za-z._-]{20,}|GOCSPX-[0-9A-Za-z_-]{20,}"
    r"|(?:AKIA|ASIA)[0-9A-Z]{16}(?![0-9A-Z])|xox[baprs]-[0-9A-Za-z-]{10,}"
    r"|(?:rk|pk|sk)_(?:live|test)_[0-9A-Za-z]{16,}"
    r"|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
    r"|npm_[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_-]{20,}|hf_[A-Za-z0-9]{20,}"
    r")|(?<![0-9])\d{8,11}:AA[A-Za-z0-9_-]{30,}"
)
_WEBHOOK_RE = re.compile(
    r"(/services/T[A-Z0-9]+/B[A-Z0-9]+/)[A-Za-z0-9]+"
    r"|(/api/(?:v\d+/)?webhooks/\d+/)[A-Za-z0-9._-]+"
    r"|(/webhooks/\d+/)[A-Za-z0-9._-]+"
    r"|(/hooks/catch/\d+/)[A-Za-z0-9._-]+"
)
_URL_SCHEME_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]{0,15}://")
_EXTRAHEADER_RE = re.compile(r"(?<![A-Za-z0-9_-])http\.extraheader[ \t]*[=:][ \t]*", re.IGNORECASE)
_HEADER_RE = re.compile(
    r"(?P<q>(?:\\?[\"'])?)(?<![A-Za-z0-9_-])(?P<name>" + _HEADER_NAMES + r")(?P<sep>(?:\\?[\"'])?[ \t]*:[ \t]*)",
    re.IGNORECASE,
)
_AUTH_SCHEME_RE = re.compile(_AUTH_SCHEMES, re.IGNORECASE)
_ALREADY_REDACTED_HEADER_RE = re.compile(
    r"^(?:" + _HEADER_NAMES + r"):[ \t]*(?:" + _AUTH_SCHEMES + r")?\[REDACTED\]$",
    re.IGNORECASE,
)
_BEARER_RE = re.compile(r"(?<![A-Za-z0-9_-])(Bearer)([ \t]+)([A-Za-z0-9._~+/=-]+)", re.IGNORECASE)
_BASIC_RE = re.compile(r"(?<![A-Za-z0-9_-])(Basic)([ \t]+)([A-Za-z0-9+/=]{8,})", re.IGNORECASE)
_CURL_SHORT_FLAGS = r"[sSLfkivgGNqI046]"
_CURL_USER_ATTACHED_FLAGS = r"[sSLfkiv046]"
_CLI_FLAG_RE = re.compile(
    r"(?<![A-Za-z0-9-])(?P<flag>--(?:token|api[-_]key|password|secret|auth|oauth2-bearer|bearer|header)"
    r"|(?-i:-" + _CURL_SHORT_FLAGS + r"*H))"
    r"(?P<sep>[ \t]*=[ \t]*|[ \t]+|\\?[\"'],[ \t]*(?=\\?[\"']))"
    r"|(?P<short_h>(?:(?<![A-Za-z0-9-\"'])(?-i:-" + _CURL_SHORT_FLAGS + r"*H)(?=\\?[\"'])"
    r"|(?<![A-Za-z0-9-])(?-i:-" + _CURL_SHORT_FLAGS + r"*H)(?=[A-Za-z0-9_][A-Za-z0-9_-]*:)))",
    re.IGNORECASE,
)
_CLI_USER_RE = re.compile(
    r"(?<![A-Za-z0-9-])(?P<flag>--user(?:[ \t]*=[ \t]*|[ \t]+|\\?[\"'],[ \t]*(?=\\?[\"']))"
    r"|(?-i:-" + _CURL_SHORT_FLAGS + r"*u)(?:[ \t]+|\\?[\"'],[ \t]*(?=\\?[\"'])))"
    r"|(?P<short_u>(?:(?<![A-Za-z0-9-\"'])(?-i:-" + _CURL_SHORT_FLAGS + r"*u)(?=\\?[\"'])"
    r"|(?<![A-Za-z0-9-])(?-i:-" + _CURL_USER_ATTACHED_FLAGS + r"*u)(?![ \t=\"'-])(?!\\[\"'])))",
    re.IGNORECASE,
)
_KV_HEAD_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:api[-_]?key|access[-_]?key|secret[-_]?key|client[-_]?secret|private[-_]?key"
    r"|auth[-_]?token|refresh[-_]?token|session[-_]?id|session[-_]?token|signing[-_]?key"
    r"|webhook[-_]?secret|webhook[-_]?url|consumer[-_]?key"
    r"|ovh_(?:app(?:lication)?(?:_key|_secret)?|consumer(?:_key)?|signature)"
    r"|(?:db[-_]?)?password|passphrase|passwd|pwd|secret|token|cookie|credentials?|bearer|x-api-key)"
    r"(?![A-Za-z0-9_-])(?:\\?[\"'])?[ \t]*[=:][ \t]*",
    re.IGNORECASE,
)
_WS_RE = re.compile(r"[ \t\r\n]+")


def _coerce(value: object, *, bounded: bool) -> str:
    if value is None:
        return ""
    if type(value) is str:
        text = value
    elif isinstance(value, (bytes, bytearray)):
        try:
            text = (value[:_MAX_RAW_BYTES] if bounded else value).decode("utf-8", errors="replace")
        except _UNPRINTABLE_ERRORS:
            return "<unprintable>"
    elif isinstance(value, memoryview):
        try:
            if bounded:
                if value.c_contiguous:
                    raw = value.cast("B")[:_MAX_RAW_BYTES].tobytes()
                elif value.ndim == 1 and value.itemsize > 0:
                    limit = (_MAX_RAW_BYTES + value.itemsize - 1) // value.itemsize
                    raw = value[:limit].tobytes()[:_MAX_RAW_BYTES]
                elif value.nbytes > _MAX_RAW_BYTES:
                    return "<unprintable>"
                else:
                    raw = value.tobytes()
            else:
                raw = value.tobytes()
        except _UNPRINTABLE_ERRORS:
            return "<unprintable>"
        text = raw.decode("utf-8", errors="replace")
    else:
        try:
            text = str(value)
        except _UNPRINTABLE_ERRORS:
            return "<unprintable>"
    return text[:_MAX_RAW_CHARS] if (bounded and len(text) > _MAX_RAW_CHARS) else text


def _is_placeholder(val: str) -> bool:
    stripped = val.strip()
    return stripped.lower() in _PLACEHOLDERS or _ENV_PLACEHOLDER_RE.match(stripped) is not None


def _scan_quoted(text: str, start: int, quote: str) -> tuple[int, int]:
    i, n = start, len(text)
    while i < n:
        ch = text[i]
        if ch == "\\" and i + 1 < n and text[i + 1] != "\n":
            i += 2
            continue
        if ch == quote:
            return i, i + 1
        if ch == "\n":
            return i, i
        i += 1
    return n, n


def _scan_escaped_quoted(text: str, start: int, quote: str) -> tuple[int, int]:
    q_char = quote[1]
    i, n = start, len(text)
    while i < n:
        ch = text[i]
        if ch == "\\":
            j = i
            while j < n and text[j] == "\\":
                j += 1
            bs = j - i
            if j < n and text[j] == q_char:
                if bs % 4 == 1:
                    return j - 1, j + 1
                i = j + 1
                continue
            if j < n and text[j] == "\n":
                return j, j
            i = j + (1 if (bs % 2 == 1 and j < n) else 0)
            continue
        if ch == "\n":
            return i, i
        i += 1
    return n, n


def _scan_quoted_any(text: str, start: int, quote: str) -> tuple[int, int]:
    return _scan_escaped_quoted(text, start, quote) if len(quote) == 2 else _scan_quoted(text, start, quote)


def _scan_until(text: str, start: int, stops: frozenset[str]) -> int:
    i, n = start, len(text)
    while i < n and text[i] not in stops:
        i += 1
    return i


def _scan_unquoted_kv(text: str, start: int, stops: frozenset[str]) -> int:
    i, n, brace_depth = start, len(text), 0
    while i < n:
        ch = text[i]
        if ch == "[" and text[i : i + _REDACTED_LEN].lower() == _REDACTED_LOWER:
            i += _REDACTED_LEN
            continue
        if ch == "$" and i + 1 < n and text[i + 1] == "{":
            brace_depth += 1
            i += 2
            continue
        if ch == "{" and brace_depth > 0:
            brace_depth += 1
            i += 1
            continue
        if ch == "}" and brace_depth > 0:
            brace_depth -= 1
            i += 1
            continue
        if ch in stops:
            break
        i += 1
    return i


def _last_non_ws(text: str) -> int:
    i = len(text)
    while i > 0 and text[i - 1].isspace():
        i -= 1
    return i


def _ends_before_newline_content(text: str, val_end: int, last_non_ws: int) -> bool:
    nl = val_end
    while nl < len(text) and text[nl] in " \t":
        nl += 1
    return nl < len(text) and text[nl] == "\n" and nl < last_non_ws


def _match_quoted_placeholder(text: str, start: int) -> int | None:
    if start >= len(text) or text[start] not in "\"'":
        return None
    val_end, after = _scan_quoted(text, start + 1, text[start])
    if after <= val_end or not _is_placeholder(text[start + 1 : val_end]):
        return None
    if after < len(text) and text[after] not in " \t\r\n,":
        return None
    return after


def _scan_unquoted_header(text: str, start: int) -> int:
    i, n = start, len(text)
    while i < n:
        ch = text[i]
        if ch in _HEADER_UNQUOTED_STOP:
            break
        if ch in " \t":
            j = i
            while j < n and text[j] in " \t":
                j += 1
            if j + 1 < n and text[j] == "-" and (text[j + 1].isalpha() or text[j + 1] == "-"):
                break
            i = j
            continue
        i += 1
    while i > start and text[i - 1] in " \t":
        i -= 1
    return i


def _scan_value(
    text: str,
    start: int,
    stops: frozenset[str],
    unquoted_end: Callable[[str, int], int] | None = None,
) -> tuple[str, int, int, int]:
    if start + 1 < len(text) and text[start] == "\\" and text[start + 1] in "\"'":
        q = text[start : start + 2]
        val_end, after = _scan_escaped_quoted(text, start + 2, q)
        return q, start + 2, val_end, after
    if start < len(text) and text[start] in "\"'":
        q = text[start]
        val_end, after = _scan_quoted(text, start + 1, q)
        return q, start + 1, val_end, after
    if unquoted_end is not None:
        val_end = unquoted_end(text, start)
        return "", start, val_end, val_end
    val_end = _scan_unquoted_kv(text, start, stops)
    return "", start, val_end, val_end


def _sub_values(
    text: str,
    pattern: re.Pattern[str],
    stops: frozenset[str],
    transform: Callable[[re.Match[str], str, str], str | None],
    *,
    single_line: bool = False,
    unquoted_end: Callable[[re.Match[str], str, int], int] | None = None,
    wrap_newline: Callable[[re.Match[str]], bool] | None = None,
    allow_wrap_none: Callable[[re.Match[str], str], bool] | None = None,
) -> str:
    out: list[str] = []
    pos = 0
    last_non_ws = _last_non_ws(text) if (single_line and wrap_newline is not None) else 0
    for match in pattern.finditer(text):
        if match.start() < pos:
            continue
        start = match.end()
        end_fn = (lambda s, i, _m=match: unquoted_end(_m, s, i)) if unquoted_end is not None else None
        quote, val_start, val_end, after = _scan_value(text, start, stops, end_fn)
        val = text[val_start:val_end]
        repl = transform(match, quote, val)
        should_wrap = (
            single_line
            and not quote
            and wrap_newline is not None
            and wrap_newline(match)
            and _ends_before_newline_content(text, val_end, last_non_ws)
        )
        if repl is None:
            if should_wrap and (allow_wrap_none is None or allow_wrap_none(match, val)):
                out.append(text[pos:start] + '"' + val.strip() + '"')
                pos = after
            continue
        if should_wrap:
            out.append(text[pos:start] + '"' + repl + '"')
            pos = after
            continue
        closing = quote if (single_line and quote and val_end == after) else text[val_end:after]
        out.append(text[pos:start] + quote + repl + closing)
        pos = after
    out.append(text[pos:])
    return "".join(out)


def _redact_pem(text: str) -> str:
    if "PRIVATE KEY" not in text:
        return text
    out: list[str] = []
    pos = 0
    active_label: str | None = None
    for match in _PEM_SCAN_RE.finditer(text):
        if match.group("pub") is not None:
            if active_label is not None:
                out.append(REDACTED + ("\n" if match.start() > 0 and text[match.start() - 1] == "\n" else ""))
                pos, active_label = match.start(), None
        elif match.group("kind") == "BEGIN" and active_label is None:
            out.append(text[pos : match.start()])
            active_label = match.group("label")
        elif match.group("kind") == "END" and active_label is not None and match.group("label") == active_label:
            out.append(REDACTED)
            pos, active_label = match.end(), None
    out.append(REDACTED if active_label is not None else text[pos:])
    return "".join(out)


def _redact_ppk_tags(line: str, *, single_line: bool) -> str:
    return _sub_values(line, _PPK_TAG_RE, _PPK_TAG_STOP, _kv_repl, single_line=single_line)


def _redact_ppk(text: str, *, single_line: bool = True) -> str:
    lower = text.lower()
    if "private-lines:" not in lower and "private-mac:" not in lower and "private-hash:" not in lower:
        return text
    out: list[str] = []
    skip_lines = 0
    pos = 0
    n = len(text)
    while pos < n:
        sep_m = _PPK_SPLIT_RE.search(text, pos)
        if sep_m is None:
            line, sep, next_pos = text[pos:], "", n
        else:
            line, sep, next_pos = text[pos : sep_m.start()], sep_m.group(0), sep_m.end()
        pos = next_pos
        tag_m = _PPK_TAG_RE.search(line)
        lines_m = _PPK_LINES_RE.search(line)
        if skip_lines > 0 and tag_m is None and lines_m is None:
            skip_lines -= 1
            continue
        if lines_m is not None:
            prefix = _redact_ppk_tags(line[: lines_m.start()], single_line=single_line) + lines_m.group(1) + REDACTED
            if tag_m is not None and tag_m.start() >= lines_m.end():
                skip_lines = 0
                out.append(prefix + " " + _redact_ppk_tags(line[tag_m.start() :], single_line=single_line) + sep)
            else:
                out.append(prefix + sep)
                if not line[lines_m.end() :].strip():
                    limit = n - pos
                    count_tok = lines_m.group(2).lstrip("0")
                    new_skip = (
                        limit
                        if len(count_tok) > len(str(limit))
                        else (min(int(count_tok), limit) if count_tok else 0)
                    )
                    skip_lines = max(skip_lines, new_skip)
        elif tag_m is not None:
            skip_lines = 0
            out.append(_redact_ppk_tags(line, single_line=single_line) + sep)
        else:
            out.append(line + sep)
    return "".join(out)


def _redact_url_userinfo(text: str) -> str:
    if "://" not in text or "@" not in text:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    for match in _URL_SCHEME_RE.finditer(text):
        if match.start() < pos:
            continue
        auth_start = match.end()
        auth_end = auth_start
        while auth_end < n and not text[auth_end].isspace() and text[auth_end] not in _AUTHORITY_CHARS:
            auth_end += 1
        at = text.rfind("@", auth_start, auth_end)
        if at == -1 or text[auth_start:at] == REDACTED:
            continue
        out.append(text[pos:auth_start] + REDACTED)
        pos = at
    out.append(text[pos:])
    return "".join(out)


def _sub_webhook(match: re.Match[str]) -> str:
    return (match.group(1) or match.group(2) or match.group(3) or match.group(4) or "") + REDACTED


def _sub_bearer(match: re.Match[str]) -> str:
    return match.group(0) if match.group(3).lower() in _BEARER_PROSE else match.group(1) + match.group(2) + REDACTED


def _sub_basic(match: re.Match[str]) -> str:
    tok = match.group(3)
    if tok.isalpha() and (tok.islower() or tok.isupper() or tok.istitle()):
        return match.group(0)
    return match.group(1) + match.group(2) + REDACTED


def _kv_repl(_m: re.Match[str], _q: str, val: str) -> str | None:
    return None if _is_placeholder(val) else REDACTED


def _is_header_cli_flag(flag: str) -> bool:
    return flag == "--header" or (not flag.startswith("--") and flag.endswith("h"))


def _cli_flag_repl(match: re.Match[str], quote: str, val: str) -> str | None:
    flag = (match.group("flag") or match.group("short_h")).lower()
    sep = match.group("sep") or ""
    if _is_placeholder(val) or (not quote and "=" not in sep and val.startswith("--")):
        return None
    if _is_header_cli_flag(flag) and _ALREADY_REDACTED_HEADER_RE.match(val.strip()) is not None:
        return None
    return REDACTED


def _cli_unquoted_end(match: re.Match[str], text: str, start: int) -> int:
    flag = (match.group("flag") or match.group("short_h")).lower()
    return _scan_unquoted_header(text, start) if _is_header_cli_flag(flag) else _scan_until(text, start, _UNQUOTED_CLI_STOP)


def _cli_user_repl(_m: re.Match[str], _q: str, val: str) -> str | None:
    colon = val.find(":")
    return None if (colon == -1 or _is_placeholder(val[colon + 1 :])) else val[: colon + 1] + REDACTED


def _cli_is_header_flag(match: re.Match[str]) -> bool:
    return _is_header_cli_flag((match.group("flag") or match.group("short_h")).lower())


def _cli_allow_wrap_none(_m: re.Match[str], val: str) -> bool:
    return _is_placeholder(val) or _ALREADY_REDACTED_HEADER_RE.match(val.strip()) is not None


def _skip_hws(text: str, i: int) -> int:
    n = len(text)
    while i < n and text[i] in " \t":
        i += 1
    return i


def _is_complete_quoted_cookie(text: str, val_end: int, after: int, val: str) -> bool:
    if val_end == after:
        return True
    n = len(text)
    if val == REDACTED and (after == n or text[after] in " \t\r\n}]"):
        return True
    nxt = _skip_hws(text, after)
    if nxt == n or text[nxt] in "\n}]":
        return True
    if text[nxt] != ",":
        return False
    k = _skip_hws(text, nxt + 1)
    if k == n or text[k] in "\n}]":
        return True
    if k + 1 < n and text[k : k + 2] in ('\\"', "\\'"):
        _, kend = _scan_escaped_quoted(text, k + 2, text[k : k + 2])
    elif text[k] in "\"'":
        _, kend = _scan_quoted(text, k + 1, text[k])
    else:
        return False
    m = _skip_hws(text, kend)
    return m < n and text[m] == ":"


def _redact_headers(text: str, *, single_line: bool) -> str:
    text = _sub_values(
        text,
        _EXTRAHEADER_RE,
        _UNQUOTED_CLI_STOP,
        _kv_repl,
        single_line=single_line,
        unquoted_end=lambda _m, s, i: _scan_unquoted_header(s, i),
        wrap_newline=lambda _m: True,
    )
    out: list[str] = []
    pos = 0
    last_non_ws = _last_non_ws(text) if single_line else 0
    for match in _HEADER_RE.finditer(text):
        if match.start() < pos:
            continue
        start, quote, sep = match.end(), match.group("q"), match.group("sep")
        name_l = match.group("name").lower()
        is_auth = name_l in ("authorization", "proxy-authorization")
        is_cookie = name_l in ("cookie", "set-cookie")
        sep_is_quoted = sep.lstrip("\\").startswith(("'", '"'))
        is_quoted_val = sep_is_quoted or not is_cookie
        used_outer_quote = False
        if is_quoted_val and start + 1 < len(text) and text[start : start + 2] in ('\\"', "\\'"):
            cand_quote, cand_start = text[start : start + 2], start + 2
            cand_end, cand_after = _scan_escaped_quoted(text, cand_start, cand_quote)
        elif is_quoted_val and start < len(text) and text[start] in "\"'":
            cand_quote, cand_start = text[start], start + 1
            cand_end, cand_after = _scan_quoted(text, cand_start, cand_quote)
        else:
            cand_quote = ""
            cand_start = cand_end = cand_after = start
        if cand_quote and (
            not is_cookie or _is_complete_quoted_cookie(text, cand_end, cand_after, text[cand_start:cand_end])
        ):
            val_quote, val_start, val_end, after = cand_quote, cand_start, cand_end, cand_after
        elif quote and not (is_cookie and sep_is_quoted):
            val_quote, val_start = "", start
            val_end, after = _scan_quoted_any(text, val_start, quote)
            used_outer_quote = True
        else:
            val_quote, val_start = "", start
            val_end = after = _scan_until(text, val_start, frozenset("\n"))
        if not val_quote and not quote:
            ph_start = val_start
            if is_auth:
                scheme_m = _AUTH_SCHEME_RE.match(text, val_start)
                if scheme_m is not None:
                    ph_start = scheme_m.end()
            ph_end = _match_quoted_placeholder(text, ph_start)
            if ph_end is not None:
                out.append(text[pos:ph_end])
                pos = ph_end
                continue
        val = text[val_start:val_end]
        wrap_unquoted = (
            single_line
            and not val_quote
            and not used_outer_quote
            and _ends_before_newline_content(text, val_end, last_non_ws)
        )
        if _is_placeholder(val):
            if wrap_unquoted:
                out.append(text[pos:start] + '"' + val.strip() + '"')
                pos = after
            continue
        if is_auth:
            scheme = _AUTH_SCHEME_RE.match(val)
            if scheme is not None:
                repl = scheme.group(0) + (f'"{REDACTED}"' if wrap_unquoted else REDACTED)
            else:
                repl = f'"{REDACTED}"' if wrap_unquoted else REDACTED
        else:
            repl = f'"{REDACTED}"' if wrap_unquoted else REDACTED
        close_q = val_quote or (quote if used_outer_quote else "")
        closing = close_q if (single_line and close_q and val_end == after) else text[val_end:after]
        out.append(text[pos:start] + val_quote + repl + closing)
        pos = after
    out.append(text[pos:])
    return "".join(out)


def _truncate(text: str, *, max_len: int | None, max_bytes: int | None) -> str:
    if (max_len is None or len(text) <= max_len) and (max_bytes is None or len(text.encode("utf-8")) <= max_bytes):
        return text
    ellipsis = "..." if (max_len is None or max_len >= 3) and (max_bytes is None or max_bytes >= 3) else ""
    cut = min(len(text), max_len - len(ellipsis)) if max_len is not None else len(text)
    if max_bytes is not None:
        budget, used, new_cut = max_bytes - len(ellipsis), 0, 0
        for ch in text[:cut]:
            step = len(ch.encode("utf-8"))
            if used + step > budget:
                break
            used += step
            new_cut += 1
        cut = new_cut
    if 0 < cut < len(text):
        span = len(REDACTED)
        idx = text.find(REDACTED, max(0, cut - span + 1), min(len(text), cut + span - 1))
        if idx != -1 and idx < cut < idx + span:
            cut = idx
    return text[:cut] + ellipsis


def sanitize_diagnostic(
    value: object,
    *,
    max_len: int | None = DEFAULT_MAX_LEN,
    max_bytes: int | None = None,
    single_line: bool = True,
) -> str:
    """Redact credentials, control sequences, and private keys from diagnostic text."""
    if isinstance(max_len, bool) or isinstance(max_bytes, bool):
        raise TypeError("max_len and max_bytes must be int or None, not bool")
    if (max_len is not None and max_len <= 0) or (max_bytes is not None and max_bytes <= 0):
        return ""
    text = _coerce(value, bounded=(max_len is not None or max_bytes is not None))
    if not text:
        return ""
    text = _CTRL_INVISIBLE_RE.sub("", _ANSI_RE.sub("", _LINE_SEP_RE.sub("\n", _INVISIBLE_RE.sub("", text))))
    text = _redact_ppk(_redact_pem(text), single_line=single_line)
    text = _redact_url_userinfo(_WEBHOOK_RE.sub(_sub_webhook, _TOKEN_RE.sub(REDACTED, text)))
    text = _BASIC_RE.sub(_sub_basic, _BEARER_RE.sub(_sub_bearer, _redact_headers(text, single_line=single_line)))
    text = _sub_values(
        text,
        _CLI_FLAG_RE,
        _UNQUOTED_CLI_STOP,
        _cli_flag_repl,
        single_line=single_line,
        unquoted_end=_cli_unquoted_end,
        wrap_newline=_cli_is_header_flag,
        allow_wrap_none=_cli_allow_wrap_none,
    )
    text = _sub_values(text, _CLI_USER_RE, _UNQUOTED_CLI_STOP, _cli_user_repl, single_line=single_line)
    text = _sub_values(text, _KV_HEAD_RE, _UNQUOTED_KV_STOP, _kv_repl, single_line=single_line)
    if single_line:
        text = _WS_RE.sub(" ", text).strip()
    return _truncate(text, max_len=max_len, max_bytes=max_bytes)
