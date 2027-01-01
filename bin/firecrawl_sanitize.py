"""firecrawl_sanitize: Anti-prompt-injection sanitizer & spotlighting helpers for bin/firecrawl-router (stdlib only).

Aligned with BarnOwl's `goose-helper.py` `_s`/`_f` untrusted-text sanitizer and
`docs/security/argon-injection-review-2026-11-07.md` (`S4.1`, `C0d.2`, `C0d.3`):

  1. Unicode smuggling stream filter (`_clean_unicode_stream`, linear-time `O(N)`):
     strips control chars (`Cc`), format chars (`Cf`: zero-width, bidi overrides,
     Unicode Tag block `U+E0000..U+E007F` used for invisible "ASCII smuggling"),
     private-use (`Co`), unassigned (`Cn`), surrogates (`Cs`), variation
     selectors (`U+FE00..U+FE0F`, `U+E0100..U+E01EF`), Mongolian variation
     selectors and Default_Ignorable fillers (`U+034F`, `U+115F`, `U+1160`,
     `U+17B4`, `U+17B5`, `U+180B..U+180D`, `U+180F`, `U+3164`, `U+FFA0`),
     line/paragraph separators (`Zl`/`Zp`), bare `\\r`, and excessive combining
     marks (> 2 consecutive), replacing each stripped run with a single `U+FFFD`
     so hidden chars cannot silently splice adjacent tokens. Preserves clean
     CRLF (`\\r\\n`) and scholarly math (`x² + ½α`) so clean payloads stay
     byte-for-byte untouched.
  2. HTML comment stripper (`_strip_html_comments`, linear-time `O(N)`): runs
     AFTER Unicode cleaning, splits strictly on `\\n` (never `splitlines()`),
     handles HTML5 short/alternate comments (`<!-->`, `<!--->`, `--!>`), inserts
     `\\ufffd` when stripping a comment flanked by word chars (`ig<!--x-->nore`
     -> `ig\\ufffdnore`), and preserves comments inside Markdown code fences ONLY
     when the fence obeys CommonMark §4.5 (no backticks in backtick info string)
     AND has a verified matching closing fence before EOF.
  3. Covers all Firecrawl content routes (`/scrape`, `/search`,
     `/search/developer`, `/map`, `/crawl`, `/batch/scrape`, `/extract`) and all
     untrusted fields (`markdown`, `answer`, `summary`, `html`, `rawHtml`,
     `links`, `json`, and every string inside `metadata`).
  4. Per-call 128-bit random-nonce spotlighting (`spotlight_untrusted`) for
     `Extractor` prompts.
"""

from __future__ import annotations

import math
import re
import secrets
import unicodedata
import urllib.parse

_VARIATION_SELECTORS = ((0xFE00, 0xFE0F), (0xE0100, 0xE01EF))
_EXTRA_IGNORABLES = frozenset((
    0x034F,  # COMBINING GRAPHEME JOINER
    0x115F,  # HANGUL CHOSEONG FILLER
    0x1160,  # HANGUL JUNGSEONG FILLER
    0x17B4,  # KHMER VOWEL INHERENT AQ
    0x17B5,  # KHMER VOWEL INHERENT AA
    0x180B,  # MONGOLIAN FREE VARIATION SELECTOR ONE
    0x180C,  # MONGOLIAN FREE VARIATION SELECTOR TWO
    0x180D,  # MONGOLIAN FREE VARIATION SELECTOR THREE
    0x180F,  # MONGOLIAN FREE VARIATION SELECTOR FOUR
    0x3164,  # HANGUL FILLER
    0xFFA0,  # HALFWIDTH HANGUL FILLER
))
_MAX_COMBINING_MARKS = 2
_MAX_JSON_DEPTH = 16
_MAX_JSON_NODES = 20_000
_MAX_INT_BITS = 4096
_MAX_ROUTE_DECODE_PASSES = 3
_NONCE_HEX_RE = re.compile(r"\A[0-9a-f]{32}\Z", re.ASCII)

_ANSI_LEADS = frozenset(("\x1b", "\x90", "\x98", "\x9b", "\x9d", "\x9e", "\x9f"))
_ESC_STRING_ST_ONLY = frozenset(("P", "X", "^", "_"))
_C1_STRING_ST_ONLY = frozenset(("\x90", "\x98", "\x9e", "\x9f"))
_SAFE_SINGLELINE_RE = re.compile(r"\A[ -~]*\Z", re.ASCII)
_SAFE_MULTILINE_RE = re.compile(r"\A[ -~\t\n]*\Z", re.ASCII)

_CONTENT_ROUTE_RE = re.compile(
    r"\A/v[0-9]+/(?:scrape|search(?:/developer)?|map|crawl(?:/[^/]+)?|batch/scrape(?:/[^/]+)?|extract(?:/[^/]+)?)\Z",
    re.ASCII,
)
_EXTRACT_ROUTE_RE = re.compile(r"\A/v[0-9]+/extract(?:/[^/]+)?\Z", re.ASCII)


def _has_control_chars(text: str) -> bool:
    for ch in text:
        cp = ord(ch)
        if cp < 0x20 or 0x7F <= cp <= 0x9F:
            return True
    return False


def _normalize_route_path(path: object) -> str | None:
    """Validate and canonicalize a Firecrawl request route, or return None if invalid."""
    if type(path) is not str or not path.startswith("/"):
        return None
    if _has_control_chars(path):
        return None
    raw = path.split("?", 1)[0].split("#", 1)[0]
    decoded = raw
    for _ in range(_MAX_ROUTE_DECODE_PASSES):
        try:
            nxt = urllib.parse.unquote(decoded, errors="strict")
        except UnicodeDecodeError:
            return None
        if nxt == decoded:
            break
        decoded = nxt
    else:
        try:
            if urllib.parse.unquote(decoded, errors="strict") != decoded:
                return None
        except UnicodeDecodeError:
            return None
    if _has_control_chars(decoded) or "\\" in decoded:
        return None
    decoded = decoded.split("?", 1)[0].split("#", 1)[0]
    segs: list[str] = []
    for seg in decoded.split("/"):
        if not seg or seg == ".":
            continue
        if seg == "..":
            if segs:
                segs.pop()
            continue
        segs.append(seg)
    return "/" + "/".join(segs).lower()


def _is_normalized_content_route(route: str) -> bool:
    if route in ("/scrape", "/search", "/search/developer", "/map"):
        return True
    return bool(_CONTENT_ROUTE_RE.fullmatch(route))


def is_content_route(path: str) -> bool:
    """True when `path` is a Firecrawl route that can return untrusted web/document content."""
    route = _normalize_route_path(path)
    if route is None:
        return False
    return _is_normalized_content_route(route)


def _is_variation_selector(cp: int) -> bool:
    for lo, hi in _VARIATION_SELECTORS:
        if lo <= cp <= hi:
            return True
    return False


def _consume_csi(text: str, pos: int) -> int:
    """Return index immediately after a 7-bit or C1 CSI sequence body starting at `pos`."""
    n = len(text)
    j = pos
    while j < n and 0x30 <= ord(text[j]) <= 0x3F:
        j += 1
    while j < n and 0x20 <= ord(text[j]) <= 0x2F:
        j += 1
    if j < n:
        cp = ord(text[j])
        if 0x40 <= cp <= 0x7E or cp in (0x18, 0x1A):
            return j + 1
    return j


def _consume_string_seq(text: str, pos: int, *, allow_bel: bool) -> int:
    """Return index immediately after a 7-bit or C1 OSC/DCS/SOS/PM/APC string (multiline, strict O(N))."""
    n = len(text)
    j = pos
    while j < n:
        ch = text[j]
        if ch == "\x9c" or ch == "\x18" or ch == "\x1a" or (allow_bel and ch == "\x07"):
            return j + 1
        if ch == "\x1b" and j + 1 < n and text[j + 1] == "\\":
            return j + 2
        j += 1
    return n


def _consume_ansi_escape(text: str, start: int) -> int:
    """Return index immediately after an ECMA-48 escape or C1 introducer sequence starting at `start`.

    Uses `0x20..0x2E` for the leading nF intermediate byte so `\\x1b/def` strips only `\\x1b` and keeps `/def`.
    """
    n = len(text)
    lead = text[start]
    if lead == "\x1b":
        if start + 1 >= n:
            return n
        nxt = text[start + 1]
        if nxt == "[":
            return _consume_csi(text, start + 2)
        if nxt == "]":
            return _consume_string_seq(text, start + 2, allow_bel=True)
        if nxt in _ESC_STRING_ST_ONLY:
            return _consume_string_seq(text, start + 2, allow_bel=False)
        cp = ord(nxt)
        if 0x20 <= cp <= 0x2E:
            j = start + 2
            while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                j += 1
            if j < n and 0x30 <= ord(text[j]) <= 0x7E:
                return j + 1
            return j
        if 0x30 <= cp <= 0x7E:
            return start + 2
        return start + 1
    if lead == "\x9b":
        return _consume_csi(text, start + 1)
    if lead == "\x9d":
        return _consume_string_seq(text, start + 1, allow_bel=True)
    if lead in _C1_STRING_ST_ONLY:
        return _consume_string_seq(text, start + 1, allow_bel=False)
    return start + 1


def _clean_unicode_stream(
    text: str,
    *,
    allow_newlines: bool,
    allow_tabs: bool,
) -> tuple[str, int]:
    """Strip invisible/control/smuggling Unicode classes and ECMA-48 escapes in linear time.

    Preserves clean `\\r\\n` when `allow_newlines=True` so benign CRLF replies remain
    byte-for-byte untouched; any bare `\\r` is treated as hostile `Cc` (`\\ufffd`).
    Each contiguous run of hostile/hidden characters is replaced with a single `U+FFFD`.
    """
    if allow_newlines and allow_tabs and _SAFE_MULTILINE_RE.fullmatch(text):
        return text, 0
    if not allow_newlines and not allow_tabs and _SAFE_SINGLELINE_RE.fullmatch(text):
        return text, 0
    out: list[str] = []
    in_run = False
    marks = 0
    stripped_runs = 0
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        if " " <= ch <= "~":
            in_run = False
            marks = 0
            out.append(ch)
            i += 1
            continue
        # Clean CRLF handling: preserve when multiline, collapse to space when single-line.
        if ch == "\r" and i + 1 < n and text[i + 1] == "\n":
            in_run = False
            marks = 0
            if allow_newlines:
                out.append("\r\n")
            else:
                out.append(" ")
            i += 2
            continue

        if ch in _ANSI_LEADS:
            end = _consume_ansi_escape(text, i)
            if not in_run:
                out.append("\ufffd")
                stripped_runs += 1
                in_run = True
            i = end
            continue

        cp = ord(ch)
        cat = unicodedata.category(ch)
        if ch == "\t":
            in_run = False
            marks = 0
            out.append("\t" if allow_tabs else " ")
            i += 1
            continue

        if ch == "\n":
            in_run = False
            marks = 0
            out.append("\n" if allow_newlines else " ")
            i += 1
            continue

        if cat == "Zs" and ch != " ":
            in_run = False
            marks = 0
            out.append(" ")
            i += 1
            continue

        bad = (
            cat in ("Cc", "Cf", "Co", "Cn", "Cs", "Zl", "Zp")
            or _is_variation_selector(cp)
            or cp in _EXTRA_IGNORABLES
        )
        if not bad and cat in ("Mn", "Mc", "Me"):
            marks += 1
            if marks > _MAX_COMBINING_MARKS:
                bad = True
        elif not bad:
            marks = 0

        if bad:
            if not in_run:
                out.append("\ufffd")
                stripped_runs += 1
                in_run = True
            i += 1
            continue

        in_run = False
        out.append(ch)
        i += 1
    return "".join(out), stripped_runs


def _find_html_comment_end(text: str, after_open: int) -> int:
    """Return index immediately after the closing delimiter of an HTML5 comment, or -1 if unclosed.

    `after_open` is the index immediately after `<!--`.
    Handles HTML5 short comments `<!-->` (starts with `>`) and `<!--->` (starts with `->`)
    as well as standard `-->` and HTML5 alternate closer `--!>`.
    """
    n = len(text)
    if after_open < n and text[after_open] == ">":
        return after_open + 1
    if after_open + 1 < n and text[after_open : after_open + 2] == "->":
        return after_open + 2
    pos = after_open
    while pos < n:
        idx = text.find("--", pos)
        if idx == -1:
            return -1
        j = idx + 2
        while j < n and text[j] == "-":
            j += 1
        if j < n and text[j] == ">":
            return j + 1
        if j + 1 < n and text[j : j + 2] == "!>":
            return j + 2
        pos = j + 1
    return -1


def _strip_comments_plain(text: str) -> tuple[str, int]:
    """Strip HTML comments from `text` in O(N) time without fence exemptions."""
    if "<!--" not in text:
        return text, 0
    out: list[str] = []
    pos = 0
    n = len(text)
    count = 0
    while pos < n:
        start = text.find("<!--", pos)
        if start == -1:
            out.append(text[pos:])
            break
        if start > pos:
            out.append(text[pos:start])
        end = _find_html_comment_end(text, start + 4)
        count += 1
        if end == -1:
            # Unclosed comment: drop to end of string so payload cannot survive.
            if start > 0 and text[start - 1].isalnum():
                out.append("\ufffd")
            break
        # Prevent silent token splicing (`ig<!-- x -->nore` -> `ig\ufffdnore`).
        left_word = start > 0 and text[start - 1].isalnum()
        right_word = end < n and text[end].isalnum()
        if left_word and right_word:
            out.append("\ufffd")
        pos = end
    return "".join(out), count


def _parse_fence_open(line: str) -> tuple[str, int] | None:
    """CommonMark §4.5 opening fence parser: at most 3 leading spaces, >=3 backticks or tildes;
    backtick info strings MUST NOT contain any backtick (rejects inline ` ```code``` ` spoofs)."""
    core = line[:-1] if line.endswith("\n") else line
    if core.endswith("\r"):
        core = core[:-1]
    stripped = core.lstrip(" ")
    if len(core) - len(stripped) > 3 or len(stripped) < 3:
        return None
    ch = stripped[0]
    if ch not in ("`", "~"):
        return None
    run = 0
    while run < len(stripped) and stripped[run] == ch:
        run += 1
    if run < 3:
        return None
    info = stripped[run:]
    if ch == "`" and "`" in info:
        return None
    return ch, run


def _is_fence_close(line: str, fence_char: str, fence_len: int) -> bool:
    core = line[:-1] if line.endswith("\n") else line
    if core.endswith("\r"):
        core = core[:-1]
    stripped = core.lstrip(" ")
    if len(core) - len(stripped) > 3 or len(stripped) < fence_len:
        return False
    if stripped[0] != fence_char:
        return False
    run = 0
    while run < len(stripped) and stripped[run] == fence_char:
        run += 1
    return run >= fence_len and stripped[run:].strip(" \t") == ""


def _advance_comment_state(line: str, in_comment: bool) -> bool:
    """Update HTML comment open/closed state across one line in strict O(len(line)) time.

    Tracks state forward from the first opener so nested `<!-->` inside an already-open
    comment never prematurely closes it (only `-->` or `--!>` closes an open comment).
    """
    pos = 0
    n = len(line)
    while pos < n:
        if in_comment:
            idx = line.find("--", pos)
            if idx == -1:
                return True
            j = idx + 2
            while j < n and line[j] == "-":
                j += 1
            if j < n and line[j] == ">":
                in_comment = False
                pos = j + 1
            elif j + 1 < n and line[j : j + 2] == "!>":
                in_comment = False
                pos = j + 2
            else:
                pos = j + 1
        else:
            start = line.find("<!--", pos)
            if start == -1:
                return False
            after = start + 4
            if after < n and line[after] == ">":
                pos = after + 1
            elif after + 1 < n and line[after : after + 2] == "->":
                pos = after + 2
            else:
                in_comment = True
                pos = after
    return in_comment


def _strip_html_comments(text: str, *, preserve_fences: bool) -> tuple[str, int]:
    """Strip HTML comments in strict O(N) time; splits strictly on `\\n` (never `splitlines()`).

    When `preserve_fences=True`, HTML comments inside a Markdown fenced code block are
    preserved ONLY when the fence opens outside any open HTML comment, satisfies
    CommonMark §4.5, AND has a verified matching closing fence before EOF.
    """
    if "<!--" not in text:
        return text, 0
    if not preserve_fences:
        return _strip_comments_plain(text)

    # Split strictly on '\n' preserving '\n' endings.
    parts = text.split("\n")
    lines = [p + "\n" for p in parts[:-1]]
    if parts[-1] != "" or not lines:
        lines.append(parts[-1])

    out: list[str] = []
    plain_buf: list[str] = []
    fence_buf: list[str] = []
    in_fence = False
    in_open_comment = False
    fence_char = ""
    fence_len = 0
    total_stripped = 0

    def _flush_plain() -> None:
        nonlocal total_stripped
        if not plain_buf:
            return
        chunk, n = _strip_comments_plain("".join(plain_buf))
        total_stripped += n
        out.append(chunk)
        plain_buf.clear()

    for line in lines:
        if not in_fence:
            if not in_open_comment:
                opened = _parse_fence_open(line)
                if opened is not None:
                    _flush_plain()
                    in_fence = True
                    fence_char, fence_len = opened
                    fence_buf.append(line)
                    continue
            plain_buf.append(line)
            in_open_comment = _advance_comment_state(line, in_open_comment)
        else:
            fence_buf.append(line)
            if _is_fence_close(line, fence_char, fence_len):
                # Verified closed fence: preserve its lines verbatim.
                out.extend(fence_buf)
                fence_buf.clear()
                in_fence = False
                fence_char = ""
                fence_len = 0

    if in_fence and fence_buf:
        # Unclosed fence at EOF: refuse fence exemption and strip comments inside it too.
        chunk, n = _strip_comments_plain("".join(fence_buf))
        total_stripped += n
        out.append(chunk)
        fence_buf.clear()

    _flush_plain()
    if total_stripped == 0:
        return text, 0
    return "".join(out), total_stripped


def _sanitize_field_counted(text: object, limit: int = 300) -> tuple[str, int]:
    """Single-line metadata sanitizer: strips hidden/smuggling Unicode & HTML comments, collapses whitespace.

    Preserves legitimate scholarly symbols (`x² + ½α`) without destructive NFKC folding.
    """
    if type(text) is not str or type(limit) is not int or limit <= 0:
        return "", 0
    n = len(text)
    bounded = text if limit > n // 4 else text[: limit * 4]
    eff_limit = n if limit > n else limit
    u_clean, n_u = _clean_unicode_stream(bounded, allow_newlines=False, allow_tabs=False)
    c_clean, n_c = _strip_html_comments(u_clean, preserve_fences=False)
    collapsed = " ".join(c_clean.split())[:eff_limit]
    events = n_u + n_c
    if events == 0 and collapsed != text:
        # Newline / multi-space / over-limit normalization in metadata
        if "\n" in text or "\r" in text or "\t" in text:
            events = 1
    return collapsed, events


def sanitize_field(text: object, limit: int = 300) -> str:
    """Single-line metadata sanitizer (returns cleaned string)."""
    cleaned, _ = _sanitize_field_counted(text, limit=limit)
    return cleaned


def sanitize_markdown(text: str) -> tuple[str, int]:
    """Sanitize scraped Markdown / document body for agent & Extractor consumption.

    Runs Unicode smuggling filter FIRST, then strips HTML comments outside verified closed fences.
    Returns `(cleaned_text, stripped_events_count)`.
    """
    if type(text) is not str:
        return "", 0
    if not text:
        return text, 0
    u_clean, n_unicode = _clean_unicode_stream(text, allow_newlines=True, allow_tabs=True)
    c_clean, n_comments = _strip_html_comments(u_clean, preserve_fences=True)
    return c_clean, n_unicode + n_comments


def sanitize_html(text: str) -> tuple[str, int]:
    """Sanitize HTML / rawHtml fields (Unicode smuggling + all HTML comments)."""
    if type(text) is not str:
        return "", 0
    if not text:
        return text, 0
    u_clean, n_unicode = _clean_unicode_stream(text, allow_newlines=True, allow_tabs=True)
    c_clean, n_comments = _strip_html_comments(u_clean, preserve_fences=False)
    return c_clean, n_unicode + n_comments


def _sanitize_json_key(key: str) -> tuple[str, int]:
    """Sanitize a user-schema JSON key without truncating length or collapsing benign spaces."""
    u_clean, n_u = _clean_unicode_stream(key, allow_newlines=False, allow_tabs=False)
    c_clean, n_c = _strip_html_comments(u_clean, preserve_fences=False)
    events = n_u + n_c
    if events == 0 and c_clean != key:
        events = 1
    return c_clean, events


def _is_safe_dict_key(key: object) -> bool:
    t = type(key)
    if t is str or t is bool or key is None:
        return True
    if t is int:
        return key.bit_length() <= _MAX_INT_BITS
    if t is float:
        return math.isfinite(key)
    return False


def _sanitize_dict_key(key: object, *, max_len: int | None = None) -> tuple[object, int, bool]:
    """Return `(safe_key, events, key_changed)` using exact primitive type checks."""
    t = type(key)
    if t is str:
        if max_len is None:
            ck, nk = _sanitize_json_key(key)
        else:
            ck, nk = _sanitize_field_counted(key, limit=max_len)
        diff = ck != key
        return ck, (max(nk, 1) if diff else nk), (nk > 0 or diff)
    if key is None or t is bool:
        return key, 0, False
    if t is int:
        if key.bit_length() > _MAX_INT_BITS:
            return "[redacted:invalid-key]", 1, True
        return key, 0, False
    if t is float:
        if not math.isfinite(key):
            return "[redacted:invalid-key]", 1, True
        return key, 0, False
    return "[redacted:invalid-key]", 1, True


def _insert_unique_key(
    target: dict,
    sk: object,
    val: object,
    dup_cursors: dict[tuple[type, object], int] | None = None,
) -> tuple[object, bool]:
    """Insert `sk` into `target`, disambiguating collisions rather than silently overwriting.

    Runs in O(1) amortized time per key when `dup_cursors` is supplied, and O(log N) via
    galloping + binary search on standalone calls without a cursor map.
    """
    forced_invalid = False
    if not _is_safe_dict_key(sk):
        sk = "[redacted:invalid-key]"
        forced_invalid = True
    try:
        present = sk in target
    except TypeError:
        sk = "[redacted:invalid-key]"
        forced_invalid = True
        present = sk in target
    if not present:
        target[sk] = val
        return sk, forced_invalid
    base = sk if type(sk) is str else repr(sk)
    if dup_cursors is not None:
        ckey = (type(sk), sk)
        i = dup_cursors.get(ckey, 2)
        while f"{base}#dup{i}" in target:
            i += 1
        dup_cursors[ckey] = i + 1
        unique_k = f"{base}#dup{i}"
        target[unique_k] = val
        return unique_k, True
    for i in (2, 3):
        cand = f"{base}#dup{i}"
        if cand not in target:
            target[cand] = val
            return cand, True
    lo = 3
    step = 2
    while f"{base}#dup{lo + step}" in target:
        lo += step
        step *= 2
    hi = lo + step
    while lo + 1 < hi:
        mid = (lo + hi) // 2
        if f"{base}#dup{mid}" in target:
            lo = mid
        else:
            hi = mid
    unique_k = f"{base}#dup{hi}"
    target[unique_k] = val
    return unique_k, True


def _sanitize_json_value(
    val: object,
    depth: int,
    active: set[int],
    budget: list[int],
    _str_sanitizer=None,
) -> tuple[object, int]:
    t = type(val)
    if t is str:
        return sanitize_markdown(val) if _str_sanitizer is None else _str_sanitizer(val)
    if val is None or t is bool:
        return val, 0
    if t is int:
        if val.bit_length() > _MAX_INT_BITS:
            return "[redacted:int-limit]", 1
        return val, 0
    if t is float:
        if not math.isfinite(val):
            return None, 1
        return val, 0
    if t is list:
        oid = id(val)
        if oid in active:
            return "[redacted:cycle]", 1
        if type(depth) is not int or depth < 0 or depth >= _MAX_JSON_DEPTH:
            return "[redacted:max-depth]", 1
        if budget[0] >= _MAX_JSON_NODES:
            return "[redacted:max-nodes]", 1
        budget[0] += 1
        active.add(oid)
        try:
            total = 0
            changed = False
            out_list: list[object] = []
            for item in val:
                if budget[0] >= _MAX_JSON_NODES:
                    out_list.append("[redacted:max-nodes]")
                    total += 1
                    changed = True
                    break
                it = type(item)
                if it is not list and it is not dict:
                    budget[0] += 1
                s_item, n = _sanitize_json_value(item, depth + 1, active, budget, _str_sanitizer)
                total += n
                if n or s_item is not item:
                    changed = True
                out_list.append(s_item)
            return (out_list if changed else val), total
        except RecursionError:
            return "[redacted:max-depth]", 1
        finally:
            active.discard(oid)
    if t is dict:
        oid = id(val)
        if oid in active:
            return "[redacted:cycle]", 1
        if type(depth) is not int or depth < 0 or depth >= _MAX_JSON_DEPTH:
            return "[redacted:max-depth]", 1
        if budget[0] >= _MAX_JSON_NODES:
            return "[redacted:max-nodes]", 1
        budget[0] += 1
        active.add(oid)
        try:
            total = 0
            changed = False
            out_dict: dict[object, object] = {}
            dup_cursors: dict[tuple[type, object], int] = {}
            for k, v in val.items():
                if budget[0] >= _MAX_JSON_NODES:
                    _insert_unique_key(out_dict, "_truncated", "[redacted:max-nodes]", dup_cursors)
                    total += 1
                    changed = True
                    break
                vt = type(v)
                if vt is not list and vt is not dict:
                    budget[0] += 1
                sk, nk, k_changed = _sanitize_dict_key(k)
                sv, nv = _sanitize_json_value(v, depth + 1, active, budget, _str_sanitizer)
                _, collided = _insert_unique_key(out_dict, sk, sv, dup_cursors)
                total += nk + nv + (1 if collided else 0)
                if nk or nv or collided or k_changed or sv is not v:
                    changed = True
            return (out_dict if changed else val), total
        except RecursionError:
            return "[redacted:max-depth]", 1
        finally:
            active.discard(oid)
    return "[redacted:invalid-type]", 1


def sanitize_json_value(val: object, depth: int = 0) -> tuple[object, int]:
    """Recursively sanitize all strings in a JSON-like value, failing closed on depth/cycles/node-budget/non-JSON types."""
    return _sanitize_json_value(val, depth, set(), [0])


def spotlight_untrusted(text: str, nonce: str | None = None) -> tuple[str, str]:
    """Wrap untrusted page text in per-call 128-bit random-nonce delimiters."""
    safe_text = text if type(text) is str else ""
    if (
        type(nonce) is str
        and len(nonce) == 32
        and _NONCE_HEX_RE.fullmatch(nonce)
        and f"UNTRUSTED_WEB_DATA_{nonce}" not in safe_text
    ):
        tok = nonce
    else:
        tok = secrets.token_hex(16)
        while f"UNTRUSTED_WEB_DATA_{tok}" in safe_text:
            tok = secrets.token_hex(16)
    return f"<<<UNTRUSTED_WEB_DATA_{tok}>>>\n{safe_text}\n<<<END_UNTRUSTED_WEB_DATA_{tok}>>>", tok


def _meta_field_limit(key: object) -> int:
    if type(key) is not str:
        return 500
    kl = key.lower()
    if kl in ("url", "sourceurl", "ogurl", "ogimage", "canonical") or kl.endswith(("url", "image")):
        return 2048
    if kl.endswith("description"):
        return 1000
    return 500


def _sanitize_meta_list(
    items: list,
    depth: int,
    active: set[int] | None = None,
    budget: list[int] | None = None,
) -> tuple[bool, int]:
    if type(items) is not list:
        return False, 0
    if type(depth) is not int or depth < 0 or depth >= _MAX_JSON_DEPTH:
        items[:] = ["[redacted:max-depth]"]
        return True, 1
    if active is None:
        active = set()
    if budget is None:
        budget = [0]
    oid = id(items)
    if oid in active:
        return True, 1
    if budget[0] >= _MAX_JSON_NODES:
        items[:] = ["[redacted:max-nodes]"]
        return True, 1
    budget[0] += 1
    active.add(oid)
    mutated = False
    stripped = 0
    try:
        for idx, item in enumerate(items):
            if budget[0] >= _MAX_JSON_NODES:
                items[idx:] = ["[redacted:max-nodes]"]
                stripped += 1
                mutated = True
                break
            it = type(item)
            if it is str:
                budget[0] += 1
                cleaned, n = _sanitize_field_counted(item, limit=500)
                changed = cleaned != item
                if n or changed:
                    items[idx] = cleaned
                    stripped += max(n, 1) if changed else n
                    mutated = True
            elif item is None or it is bool:
                budget[0] += 1
            elif it is int:
                budget[0] += 1
                if item.bit_length() > _MAX_INT_BITS:
                    items[idx] = "[redacted:int-limit]"
                    stripped += 1
                    mutated = True
            elif it is float:
                budget[0] += 1
                if not math.isfinite(item):
                    items[idx] = None
                    stripped += 1
                    mutated = True
            elif it is dict or it is list:
                if id(item) in active:
                    items[idx] = "[redacted:cycle]"
                    stripped += 1
                    mutated = True
                elif depth + 1 >= _MAX_JSON_DEPTH:
                    items[idx] = "[redacted:max-depth]"
                    stripped += 1
                    mutated = True
                elif it is dict:
                    sub_mut, sub_n = _sanitize_metadata_dict(item, depth + 1, active, budget)
                    if sub_mut:
                        mutated = True
                    stripped += sub_n
                else:
                    sub_mut, sub_n = _sanitize_meta_list(item, depth + 1, active, budget)
                    if sub_mut:
                        mutated = True
                    stripped += sub_n
            else:
                budget[0] += 1
                items[idx] = "[redacted:invalid-type]"
                stripped += 1
                mutated = True
        return mutated, stripped
    except RecursionError:
        items[:] = ["[redacted:max-depth]"]
        return True, stripped + 1
    finally:
        active.discard(oid)


def _sanitize_metadata_dict(
    meta: dict,
    depth: int = 0,
    active: set[int] | None = None,
    budget: list[int] | None = None,
) -> tuple[bool, int]:
    if type(meta) is not dict:
        return False, 0
    if type(depth) is not int or depth < 0 or depth >= _MAX_JSON_DEPTH:
        meta.clear()
        meta["_truncated"] = "[redacted:max-depth]"
        return True, 1
    if active is None:
        active = set()
    if budget is None:
        budget = [0]
    oid = id(meta)
    if oid in active:
        return True, 1
    if budget[0] >= _MAX_JSON_NODES:
        meta.clear()
        meta["_truncated"] = "[redacted:max-nodes]"
        return True, 1
    budget[0] += 1
    active.add(oid)
    mutated = False
    stripped = 0
    rebuilt: dict[object, object] = {}
    dup_cursors: dict[tuple[type, object], int] = {}
    key_changed = False
    try:
        for key, val in list(meta.items()):
            if budget[0] >= _MAX_JSON_NODES:
                _insert_unique_key(rebuilt, "_truncated", "[redacted:max-nodes]", dup_cursors)
                stripped += 1
                mutated = True
                key_changed = True
                break
            skey, nk, k_diff = _sanitize_dict_key(key, max_len=200)
            if nk or k_diff:
                stripped += nk
                mutated = True
                key_changed = True
            lim = _meta_field_limit(skey)
            vt = type(val)
            if vt is str:
                budget[0] += 1
                cleaned, n = _sanitize_field_counted(val, limit=lim)
                v_diff = cleaned != val
                if n or v_diff:
                    val = cleaned
                    stripped += max(n, 1) if v_diff else n
                    mutated = True
            elif val is None or vt is bool:
                budget[0] += 1
            elif vt is int:
                budget[0] += 1
                if val.bit_length() > _MAX_INT_BITS:
                    val = "[redacted:int-limit]"
                    stripped += 1
                    mutated = True
            elif vt is float:
                budget[0] += 1
                if not math.isfinite(val):
                    val = None
                    stripped += 1
                    mutated = True
            elif vt is list or vt is dict:
                if id(val) in active:
                    val = "[redacted:cycle]"
                    stripped += 1
                    mutated = True
                elif depth + 1 >= _MAX_JSON_DEPTH:
                    val = "[redacted:max-depth]"
                    stripped += 1
                    mutated = True
                elif vt is list:
                    sub_mut, sub_n = _sanitize_meta_list(val, depth + 1, active, budget)
                    if sub_mut:
                        mutated = True
                    stripped += sub_n
                else:
                    sub_mut, sub_n = _sanitize_metadata_dict(val, depth + 1, active, budget)
                    if sub_mut:
                        mutated = True
                    stripped += sub_n
            else:
                budget[0] += 1
                val = "[redacted:invalid-type]"
                stripped += 1
                mutated = True
            _, collided = _insert_unique_key(rebuilt, skey, val, dup_cursors)
            if collided:
                stripped += 1
                mutated = True
                key_changed = True
        if key_changed or mutated:
            meta.clear()
            meta.update(rebuilt)
        return mutated, stripped
    except RecursionError:
        meta.clear()
        meta["_truncated"] = "[redacted:max-depth]"
        return True, stripped + 1
    finally:
        active.discard(oid)


_DOC_MARKDOWN_KEYS = ("markdown", "answer", "summary", "snippet", "content", "body")
_DOC_HTML_KEYS = ("html", "rawHtml")
_DOC_FIELD_LIMITS = (("title", 300), ("description", 1000), ("url", 2048), ("author", 500), ("repo", 500))
_DOC_HANDLED_KEYS = frozenset(
    (*_DOC_MARKDOWN_KEYS, *_DOC_HTML_KEYS, *(k for k, _ in _DOC_FIELD_LIMITS), "links", "images", "metadata", "json", "extract")
)


def _sanitize_doc_scalar(val: object) -> tuple[bool, object, int]:
    """Validate non-str scalar values (int/float/bool/None/invalid) in document fields."""
    vt = type(val)
    if val is None or vt is bool:
        return False, val, 0
    if vt is int:
        if val.bit_length() > _MAX_INT_BITS:
            return True, "[redacted:int-limit]", 1
        return False, val, 0
    if vt is float:
        if not math.isfinite(val):
            return True, None, 1
        return False, val, 0
    return True, "[redacted:invalid-type]", 1


def _sanitize_doc_object(
    data: dict,
    _depth: int = 0,
    _active: set[int] | None = None,
    _budget: list[int] | None = None,
) -> tuple[bool, int]:
    """Sanitize a Firecrawl document object (scrape / crawl item / batch-scrape item / search item)."""
    if type(data) is not dict:
        return False, 0
    if type(_depth) is not int or _depth < 0 or _depth >= _MAX_JSON_DEPTH:
        return False, 0
    active = set() if _active is None else _active
    budget = [0] if _budget is None else _budget
    oid = id(data)
    if oid in active:
        return False, 0
    if budget[0] >= _MAX_JSON_NODES:
        return False, 0
    budget[0] += 1
    active.add(oid)
    stripped = 0
    mutated = False
    try:
        for key in _DOC_MARKDOWN_KEYS:
            if key not in data:
                continue
            val = data[key]
            vt = type(val)
            if vt is str:
                cleaned, n = sanitize_markdown(val)
                if n or cleaned != val:
                    data[key] = cleaned
                    stripped += max(n, 1) if cleaned != val else n
                    mutated = True
            elif vt is list or vt is dict:
                cleaned_v, n_v = _sanitize_json_value(val, _depth + 1, active, budget)
                if n_v or cleaned_v is not val:
                    data[key] = cleaned_v
                    stripped += max(n_v, 1) if cleaned_v is not val else n_v
                    mutated = True
            else:
                changed, new_val, n_s = _sanitize_doc_scalar(val)
                if changed:
                    data[key] = new_val
                    stripped += n_s
                    mutated = True
        for key in _DOC_HTML_KEYS:
            if key not in data:
                continue
            val = data[key]
            vt = type(val)
            if vt is str:
                cleaned, n = sanitize_html(val)
                if n or cleaned != val:
                    data[key] = cleaned
                    stripped += max(n, 1) if cleaned != val else n
                    mutated = True
            elif vt is list or vt is dict:
                cleaned_v, n_v = _sanitize_json_value(val, _depth + 1, active, budget, sanitize_html)
                if n_v or cleaned_v is not val:
                    data[key] = cleaned_v
                    stripped += max(n_v, 1) if cleaned_v is not val else n_v
                    mutated = True
            else:
                changed, new_val, n_s = _sanitize_doc_scalar(val)
                if changed:
                    data[key] = new_val
                    stripped += n_s
                    mutated = True
        for key, lim in _DOC_FIELD_LIMITS:
            if key not in data:
                continue
            val = data[key]
            vt = type(val)
            if vt is str:
                cleaned, n = _sanitize_field_counted(val, limit=lim)
                if n or cleaned != val:
                    data[key] = cleaned
                    stripped += max(n, 1) if cleaned != val else n
                    mutated = True
            elif vt is dict or vt is list:
                if id(val) in active:
                    data[key] = "[redacted:cycle]"
                    stripped += 1
                    mutated = True
                elif _depth + 1 >= _MAX_JSON_DEPTH:
                    data[key] = "[redacted:max-depth]"
                    stripped += 1
                    mutated = True
                elif vt is dict:
                    sub_mut, sub_n = _sanitize_metadata_dict(val, _depth + 1, active, budget)
                    if sub_mut:
                        mutated = True
                    stripped += sub_n
                else:
                    sub_mut, sub_n = _sanitize_meta_list(val, _depth + 1, active, budget)
                    if sub_mut:
                        mutated = True
                    stripped += sub_n
            else:
                changed, new_val, n_s = _sanitize_doc_scalar(val)
                if changed:
                    data[key] = new_val
                    stripped += n_s
                    mutated = True
        for list_key in ("links", "images"):
            items = data.get(list_key)
            if type(items) is list:
                if id(items) in active:
                    data[list_key] = "[redacted:cycle]"
                    stripped += 1
                    mutated = True
                else:
                    l_mut, l_n = _sanitize_doc_list(items, _depth + 1, active, budget)
                    if l_mut:
                        mutated = True
                    stripped += l_n
        for json_key in ("json", "extract"):
            if json_key in data and data[json_key] is not None:
                cleaned_j, n_j = _sanitize_json_value(data[json_key], _depth + 1, active, budget)
                if n_j or cleaned_j is not data[json_key]:
                    data[json_key] = cleaned_j
                    stripped += max(n_j, 1) if cleaned_j is not data[json_key] else n_j
                    mutated = True
        if "metadata" in data:
            meta = data["metadata"]
            mt = type(meta)
            if mt is dict or mt is list:
                if id(meta) in active:
                    data["metadata"] = "[redacted:cycle]"
                    stripped += 1
                    mutated = True
                elif _depth + 1 >= _MAX_JSON_DEPTH:
                    data["metadata"] = "[redacted:max-depth]"
                    stripped += 1
                    mutated = True
                elif mt is dict:
                    m_mut, m_n = _sanitize_metadata_dict(meta, _depth + 1, active, budget)
                    if m_mut:
                        mutated = True
                    stripped += m_n
                else:
                    m_mut, m_n = _sanitize_meta_list(meta, _depth + 1, active, budget)
                    if m_mut:
                        mutated = True
                    stripped += m_n
            elif mt is str:
                cleaned, n = _sanitize_field_counted(meta, limit=500)
                if n or cleaned != meta:
                    data["metadata"] = cleaned
                    stripped += max(n, 1) if cleaned != meta else n
                    mutated = True
            else:
                changed, new_val, n_s = _sanitize_doc_scalar(meta)
                if changed:
                    data["metadata"] = new_val
                    stripped += n_s
                    mutated = True
        return mutated, stripped
    except RecursionError:
        return True, stripped + 1
    finally:
        active.discard(oid)


def _sanitize_doc_list(
    items: list,
    _depth: int = 0,
    _active: set[int] | None = None,
    _budget: list[int] | None = None,
) -> tuple[bool, int]:
    if type(items) is not list:
        return False, 0
    if _depth >= _MAX_JSON_DEPTH:
        items[:] = ["[redacted:max-depth]"]
        return True, 1
    active = set() if _active is None else _active
    budget = [0] if _budget is None else _budget
    oid = id(items)
    if oid in active:
        return True, 1
    if budget[0] >= _MAX_JSON_NODES:
        items[:] = ["[redacted:max-nodes]"]
        return True, 1
    budget[0] += 1
    active.add(oid)
    mutated = False
    stripped = 0
    try:
        for idx, item in enumerate(items):
            if budget[0] >= _MAX_JSON_NODES:
                items[idx:] = ["[redacted:max-nodes]"]
                stripped += 1
                mutated = True
                break
            it = type(item)
            if it is dict:
                if id(item) in active:
                    items[idx] = "[redacted:cycle]"
                    stripped += 1
                    mutated = True
                elif _depth + 1 >= _MAX_JSON_DEPTH:
                    items[idx] = "[redacted:max-depth]"
                    stripped += 1
                    mutated = True
                else:
                    sub_mut, sub_n = _sanitize_doc_object(item, _depth + 1, active, budget)
                    if sub_mut:
                        mutated = True
                    stripped += sub_n
            elif it is str:
                budget[0] += 1
                cleaned, n = _sanitize_field_counted(item, limit=2048)
                if n or cleaned != item:
                    items[idx] = cleaned
                    stripped += max(n, 1) if cleaned != item else n
                    mutated = True
            elif item is None or it is bool:
                budget[0] += 1
            elif it is int:
                budget[0] += 1
                if item.bit_length() > _MAX_INT_BITS:
                    items[idx] = "[redacted:int-limit]"
                    stripped += 1
                    mutated = True
            elif it is float:
                budget[0] += 1
                if not math.isfinite(item):
                    items[idx] = None
                    stripped += 1
                    mutated = True
            elif it is list:
                if id(item) in active:
                    items[idx] = "[redacted:cycle]"
                    stripped += 1
                    mutated = True
                elif _depth + 1 >= _MAX_JSON_DEPTH:
                    items[idx] = "[redacted:max-depth]"
                    stripped += 1
                    mutated = True
                else:
                    sub_mut, sub_n = _sanitize_doc_list(item, _depth + 1, active, budget)
                    if sub_mut:
                        mutated = True
                    stripped += sub_n
            else:
                budget[0] += 1
                items[idx] = "[redacted:invalid-type]"
                stripped += 1
                mutated = True
        return mutated, stripped
    except RecursionError:
        items[:] = ["[redacted:max-depth]"]
        return True, stripped + 1
    finally:
        active.discard(oid)


def sanitize_firecrawl_reply(path: str, doc: object) -> tuple[bool, int]:
    """Sanitize a Firecrawl JSON response dict in-place on all untrusted content routes.

    Returns `(mutated, stripped_events_count)`. Clean payloads are left byte-for-byte untouched.
    """
    if type(doc) is not dict:
        return False, 0
    route = _normalize_route_path(path)
    if route is None or not _is_normalized_content_route(route):
        return False, 0
    mutated = False
    stripped = 0
    active: set[int] = {id(doc)}
    budget: list[int] = [0]

    # Top-level `links` (used by /map)
    links = doc.get("links")
    if type(links) is list:
        if id(links) in active:
            doc["links"] = "[redacted:cycle]"
            mutated = True
            stripped += 1
        else:
            l_mut, l_n = _sanitize_doc_list(links, 0, active, budget)
            mutated = mutated or l_mut
            stripped += l_n

    # /extract routes return arbitrary user-schema JSON directly under `doc["data"]`.
    data = doc.get("data")
    if _EXTRACT_ROUTE_RE.fullmatch(route) and data is not None:
        cleaned_ex, n_ex = _sanitize_json_value(data, 0, active, budget)
        if n_ex or cleaned_ex is not data:
            doc["data"] = cleaned_ex
            mutated = True
            stripped += max(n_ex, 1) if cleaned_ex is not data else n_ex
        return mutated, stripped

    # Top-level `data` (dict for /scrape & /search v2; list for /search v1 & /crawl & /batch/scrape)
    dt = type(data)
    if dt is dict:
        if id(data) in active:
            doc["data"] = "[redacted:cycle]"
            return True, stripped + 1
        d_mut, d_n = _sanitize_doc_object(data, 0, active, budget)
        mutated = mutated or d_mut
        stripped += d_n
        # Categorized /search or /search/developer dicts (e.g. {"web": [...], "news": [...], "github": [...]})
        active.add(id(data))
        try:
            for key, val in list(data.items()):
                if key in _DOC_HANDLED_KEYS:
                    continue
                if type(val) is list:
                    if id(val) in active:
                        data[key] = "[redacted:cycle]"
                        mutated = True
                        stripped += 1
                    else:
                        s_mut, s_n = _sanitize_doc_list(val, 0, active, budget)
                        mutated = mutated or s_mut
                        stripped += s_n
        finally:
            active.discard(id(data))
    elif dt is list:
        if id(data) in active:
            doc["data"] = "[redacted:cycle]"
            return True, stripped + 1
        l_mut, l_n = _sanitize_doc_list(data, 0, active, budget)
        mutated = mutated or l_mut
        stripped += l_n

    return mutated, stripped
