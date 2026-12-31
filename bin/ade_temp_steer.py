"""ade_temp_steer: reversible provider-gated temporary queue->steer workaround (2026-12-10).

Temporary operator workaround until Paseo Fork 13 (PRs #18/#19: Stop-held peer auto-drain
and native max_queue_wait cooperative soft-steer) is rolled out.

When explicitly enabled via `~/.local/state/djbclark-ade/temp-steer-workaround.json`
(managed by `bin/ade-temp-steer on|off|status`), allows `bin/ade-paseo-guard` to promote
local `paseo send --behavior queue` (or omitted `--behavior`) to `--behavior steer` ONLY
when the live recipient and sender are verified safe for non-aborting native steering:
  - Provider base is in `STEERABLE_PROVIDERS` (`claude`, `codex`, `pi`) — NEVER
    `antigravity`, `hermes`, or unknown (Fork 12 falls back to `replaceAdmittedForegroundTurn`
    and aborts active turns, subagents, and background tasks).
  - `Archived` is `False` and `Status` is `"running"`.
  - `PendingPermissions` is explicitly `[]` (never steer while an operator card is open).
  - Neither recipient nor sender (`PASEO_AGENT_ID`) carries `ade.kind=external-review`,
    and recipient carries no present-empty/invalid/unexpired `ade.nosteer_until` lease
    (label lookup always fails closed when unavailable).
  - Not redirected by succession, not `ADE_ALLOW_REPLACED_SEND` / archived-resume, and
    not targeting a remote `--host` / `PASEO_HOST`.

Fails closed to `queue` on any error, missing field, or ambiguity. Zero overhead when off.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from datetime import datetime, timezone
import errno
import json
import math
import os
from pathlib import Path
import pwd
import re
import secrets
import selectors
import stat
import subprocess
import time
from typing import Any, Callable
import unicodedata

STEERABLE_PROVIDERS: frozenset[str] = frozenset({"claude", "codex", "pi"})
DEFAULT_STATE_REL = Path(".local/state/djbclark-ade/temp-steer-workaround.json")
ENV_STATE_FILE = "ADE_TEMP_STEER_STATE_FILE"
ENV_DISABLE = "ADE_NO_TEMP_STEER"
MAX_STATE_BYTES = 16 * 1024
MAX_SUBPROCESS_STDOUT_BYTES = 4 * 1024 * 1024
MAX_SUBPROCESS_STDERR_BYTES = 64 * 1024
MAX_TIMEOUT_S = 60.0
MAX_PATH_BYTES = 4096
MAX_ID_CHARS = 256
MAX_ISO_CHARS = 64
MAX_REASON_CHARS = 512
MAX_DIAG_CHARS = 512
MAX_LABELS_COUNT = 1024
MAX_AGENTS_COUNT = 10_000
MAX_ARGS_COUNT = 10_000
MAX_TMP_CREATE_ATTEMPTS = 32
_REDACTED = "[REDACTED]"
_INVALID_PATH_SENTINEL = Path("<invalid>")
_DEFAULT_REASON = "operator temporary workaround 2026-12-10 until Paseo Fork 13 PRs #18/#19"
_BAD_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_LINE_BREAK_CHARS = frozenset({"\r", "\n", "\v", "\f", "\x85", "\u2028", "\u2029"})
_CONFLICT = object()
_SCHEME_FIRST = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
_SCHEME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+.-")
_URI_STOP_CHARS = frozenset(" \t'\"<>`")
_AUTH_STOP_CHARS_OR_PCT = frozenset("/\\?#&;%")


def _has_bad_unicode(text: str) -> bool:
    """Return True if `text` contains any Cc, Cf, Cs, Zl, or Zp character (incl. NUL, C1/NEL, BiDi, U+2028/2029)."""
    for ch in text:
        if unicodedata.category(ch) in _BAD_UNICODE_CATEGORIES:
            return True
    return False


# ---------------------------------------------------------------------------
# O(N) diagnostic sanitizer (ANSI/control/BiDi stripping + secret redaction)
# ---------------------------------------------------------------------------

def _find_control_string_end(text: str, start: int, *, allow_bel: bool) -> int:
    """Return index immediately after ST (ESC \\ or 0x9C) or optional BEL (0x07), else len(text).

    Caches each delimiter lookup monotonically so adversarial ESC/BEL/ST runs stay strictly O(N).
    """
    n = len(text)
    i_esc = text.find("\x1b", start)
    i_st = text.find("\x9c", start)
    i_bel = text.find("\x07", start) if allow_bel else -1
    while True:
        nxt = n
        kind = ""
        if i_esc != -1 and i_esc < nxt:
            nxt = i_esc
            kind = "esc"
        if i_st != -1 and i_st < nxt:
            nxt = i_st
            kind = "st"
        if i_bel != -1 and i_bel < nxt:
            nxt = i_bel
            kind = "bel"
        if not kind:
            return n
        if kind == "st" or kind == "bel":
            return nxt + 1
        if nxt + 1 < n and text[nxt + 1] == "\\":
            return nxt + 2
        i_esc = text.find("\x1b", nxt + 1)


_ASCII_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")


def _strip_ansi_and_controls(text: str) -> str:
    """Strip 7-bit/8-bit ANSI escape sequences (incl. unterminated OSC/DCS/SOS/PM/APC/CSI),
    C0/C1 controls, BiDi overrides, zero-width/format chars, surrogates, and Unicode line separators.

    Single-pass O(N): line-breaking controls become spaces so words do not merge; escape/control/Cf
    sequences are removed so split secret tokens cannot evade subsequent redaction.
    """
    if text.isascii() and _ASCII_CTRL_RE.search(text) is None:
        return " ".join(text.split())
    n = len(text)
    out: list[str] = []
    i = 0
    while i < n:
        ch = text[i]
        code = ord(ch)
        if ch == "\x1b":
            if i + 1 >= n:
                break
            nxt = text[i + 1]
            if nxt == "]":  # OSC
                i = _find_control_string_end(text, i + 2, allow_bel=True)
                continue
            if nxt in ("P", "X", "^", "_"):  # DCS, SOS, PM, APC
                i = _find_control_string_end(text, i + 2, allow_bel=False)
                continue
            if nxt == "[":  # CSI
                j = i + 2
                while j < n and 0x30 <= ord(text[j]) <= 0x3F:
                    j += 1
                while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                    j += 1
                if j < n and 0x40 <= ord(text[j]) <= 0x7E:
                    j += 1
                i = j
                continue
            nc = ord(nxt)
            if 0x20 <= nc <= 0x2F:  # nF sequence (charset/mode designation)
                j = i + 2
                while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                    j += 1
                if j < n and 0x30 <= ord(text[j]) <= 0x7E:
                    j += 1
                i = j
                continue
            if 0x30 <= nc <= 0x7E:  # Fp / Fe / Fs two-byte ESC sequence (incl. ESC \, ESC c, ESC 7/8)
                i += 2
                continue
            i += 1
            continue
        if code == 0x9D:  # 8-bit OSC
            i = _find_control_string_end(text, i + 1, allow_bel=True)
            continue
        if code in (0x90, 0x98, 0x9E, 0x9F):  # 8-bit DCS, SOS, PM, APC
            i = _find_control_string_end(text, i + 1, allow_bel=False)
            continue
        if code == 0x9B:  # 8-bit CSI
            j = i + 1
            while j < n and 0x30 <= ord(text[j]) <= 0x3F:
                j += 1
            while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                j += 1
            if j < n and 0x40 <= ord(text[j]) <= 0x7E:
                j += 1
            i = j
            continue
        if ch in _LINE_BREAK_CHARS or ch == "\t":
            out.append(" ")
            i += 1
            continue
        if code < 0x20 or 0x7F <= code <= 0x9F:
            i += 1
            continue
        if code >= 0xAD and unicodedata.category(ch) in _BAD_UNICODE_CATEGORIES:
            i += 1
            continue
        out.append(ch)
        i += 1
    return " ".join("".join(out).split())


def _match_enc_char(text: str, pos: int, target_lower: str, hex_lower: str) -> int:
    """Match literal `target_lower`, single-encoded `%HH`, or double-encoded `%25HH` at `pos`.

    Returns end index after match, or -1. Case-insensitive for hex digits.
    """
    n = len(text)
    if pos >= n:
        return -1
    if text[pos] == target_lower:
        return pos + 1
    if text[pos] == "%" and pos + 2 < n:
        h1 = text[pos + 1]
        h2 = text[pos + 2]
        if h1.lower() == hex_lower[0] and h2.lower() == hex_lower[1]:
            return pos + 3
        if (
            pos + 4 < n
            and h1 == "2"
            and h2 == "5"
            and text[pos + 3].lower() == hex_lower[0]
            and text[pos + 4].lower() == hex_lower[1]
        ):
            return pos + 5
    return -1


def _match_enc_any(text: str, pos: int, specs: tuple[tuple[str, str], ...]) -> tuple[str, int]:
    """Match any `(literal, hex_lower)` pair (raw, `%HH`, or `%25HH`) at `pos`."""
    for lit, hx in specs:
        end = _match_enc_char(text, pos, lit, hx)
        if end != -1:
            return lit, end
    return "", -1


_AUTH_STOP_SPECS = (("/", "2f"), ("\\", "5c"), ("?", "3f"), ("#", "23"), ("&", "26"), (";", "3b"))
_QUERY_STOP_SPECS = (("?", "3f"), ("#", "23"), ("&", "26"), (";", "3b"))
_SLASH_BSLASH_COLON_SPECS = (("/", "2f"), ("\\", "5c"), (":", "3a"))


def _is_redacted_before(text: str, end_pos: int) -> bool:
    """Return True if `text[:end_pos]` ends with `[REDACTED]` (optionally wrapped in extra `]`)."""
    if end_pos < len(_REDACTED) or text[end_pos - 1] != "]":
        return False
    rlen = len(_REDACTED)
    q = end_pos
    limit = max(0, end_pos - 8)
    while q >= rlen and q >= limit:
        if text[q - rlen : q] == _REDACTED:
            return True
        if text[q - 1] == "]":
            q -= 1
            continue
        break
    return False


def _match_scheme_slashes(text: str, pos: int) -> tuple[int, bool]:
    """Check whether `//` (raw/`%2f%2f`/`%252f%252f`) starts at `pos`, preceded by a URI scheme + `:`, `=`, or `[REDACTED]`.

    Returns `(end_of_slashes, is_eq_scheme_rel)` or `(-1, False)`.
    """
    n = len(text)
    if pos >= n:
        return -1, False
    ch = text[pos]
    if ch == "/" and pos + 1 < n and text[pos + 1] == "/":
        end = pos + 2
    elif ch == "/" or ch == "%":
        mid = _match_enc_char(text, pos, "/", "2f")
        if mid == -1:
            return -1, False
        end = _match_enc_char(text, mid, "/", "2f")
        if end == -1:
            return -1, False
    else:
        return -1, False
    # Check preceding `=` (raw, %3d, %253d) for `=//user:pw@host`.
    if pos >= 1 and text[pos - 1] == "=":
        return end, True
    if pos >= 3 and text[pos - 3] == "%" and text[pos - 2 : pos].lower() == "3d":
        return end, True
    if pos >= 5 and text[pos - 5 : pos - 2] == "%25" and text[pos - 2 : pos].lower() == "3d":
        return end, True
    # Check preceding `[REDACTED]` smuggling directly before `//` (e.g. `[REDACTED]//u:pw@host`).
    if pos >= 10 and text[pos - 1] == "]" and _is_redacted_before(text, pos):
        return end, True
    # Check preceding `:` (raw, %3a, %253a) and RFC 3986 scheme name or `[REDACTED]`.
    colon_start = -1
    if pos >= 1 and text[pos - 1] == ":":
        colon_start = pos - 1
    elif pos >= 3 and text[pos - 3] == "%" and text[pos - 2 : pos].lower() == "3a":
        colon_start = pos - 3
    elif pos >= 5 and text[pos - 5 : pos - 2] == "%25" and text[pos - 2 : pos].lower() == "3a":
        colon_start = pos - 5
    if colon_start <= 0:
        return -1, False
    if colon_start >= 10 and text[colon_start - 1] == "]" and _is_redacted_before(text, colon_start):
        return end, False
    j = colon_start
    while j > 0 and text[j - 1] in _SCHEME_CHARS and (colon_start - j) < 32:
        j -= 1
    # Skip a percent-encoded delimiter prefix immediately before the scheme (e.g. `%20https://`, `%2520https://`).
    if j > 0 and text[j - 1] == "%" and j + 2 < colon_start:
        if text[j : j + 2] == "25" and j + 4 < colon_start and all(c in "0123456789abcdefABCDEF" for c in text[j + 2 : j + 4]):
            j += 4
        elif all(c in "0123456789abcdefABCDEF" for c in text[j : j + 2]):
            j += 2
    if j < colon_start and text[j] in _SCHEME_FIRST:
        return end, False
    return -1, False


def _next_at_token(text: str, start: int, *, has_pct: bool = True) -> tuple[int, int]:
    """Return `(at_start, at_end)` for the next `@`, `%40`, or `%2540` at or after `start`, else `(-1, -1)`."""
    if not has_pct:
        i_raw = text.find("@", start)
        return (i_raw, i_raw + 1) if i_raw != -1 else (-1, -1)
    n = len(text)
    i_raw = text.find("@", start)
    i_pct = text.find("%", start)
    while True:
        if i_raw != -1 and (i_pct == -1 or i_raw < i_pct):
            return i_raw, i_raw + 1
        if i_pct == -1:
            return -1, -1
        end = _match_enc_char(text, i_pct, "@", "40")
        if end != -1:
            return i_pct, end
        i_pct = text.find("%", i_pct + 1)
        if i_pct >= n:
            i_pct = -1


def _has_no_slash_between(text: str, start: int, end: int) -> bool:
    """Return True if `[start, end)` contains no raw/pct1/pct2 `/`, `\\`, `?`, `#`, `&`, `;`, or stop chars."""
    p = start
    while p < end:
        c = text[p]
        if c in _URI_STOP_CHARS:
            return False
        if c in _AUTH_STOP_CHARS_OR_PCT:
            lit, _ = _match_enc_any(text, p, _AUTH_STOP_SPECS)
            if lit:
                return False
        p += 1
    return True


_URI_AUTH_SCAN_RE = re.compile(
    r"""[ \t'"<>`/\\?#&;:@]|%(?:2[fF6]|5[cC]|3[fFbBaA]|40|25(?:2[fF6]|5[cC]|3[fFbBaA]|40))"""
)
_URI_AUTH_FAST_RE = re.compile(r"""[ \t'"<>`/\\?#&;:@]""")
_URI_PHASE2_SCAN_RE = re.compile(
    r"""[ \t'"<>`?#&;@]|//|%(?:3[fFbB]|23|26|40|2[fF]|25(?:3[fFbB]|23|26|40|2[fF]))"""
)


def _redact_uri_creds(text: str) -> str:
    """O(N) URI userinfo scrubber handling raw, pct1, pct2, `slash_only_pw`, `=//`, and `[REDACTED]` smuggling."""
    if "@" not in text and "%40" not in text and "%2540" not in text:
        return text
    has_pct = "%" in text
    auth_rx = _URI_AUTH_SCAN_RE if has_pct else _URI_AUTH_FAST_RE
    n = len(text)
    out: list[str] = []
    pos = 0
    next_at_s, next_at_e = _next_at_token(text, 0, has_pct=has_pct)
    i_sl = text.find("/", 0)
    i_pc = text.find("%", 0) if has_pct else -1

    while pos < n and next_at_s != -1:
        if i_sl != -1 and i_sl < pos:
            i_sl = text.find("/", pos)
        if has_pct and i_pc != -1 and i_pc < pos:
            i_pc = text.find("%", pos)
        jumped = False
        slashes_end = -1
        # Fast-skip earlier URLs with no `@`: only the last `scheme://` / `=//` before `next_at_s` can own it.
        if i_pc == -1 or i_pc >= next_at_s:
            last_ds = text.rfind("//", pos, next_at_s)
            if last_ds == -1:
                break
            jump_to = last_ds
            while jump_to > pos:
                # If inside a contiguous `/`, `\`, `:` run ending at `@` (slash_only_pw), walk back to its start.
                if text[jump_to - 1] in ("/", "\\") or (
                    jump_to + 2 <= next_at_s and all(ch in "/\\:" for ch in text[jump_to:next_at_s])
                ):
                    run_s = jump_to
                    while run_s > pos and text[run_s - 1] in ("/", "\\", ":"):
                        run_s -= 1
                    # Check if `run_s` is preceded by `user` right after `scheme://` (e.g. `https://u:///@h`).
                    if run_s > pos and text[run_s] == ":":
                        u_s = run_s
                        while u_s > pos and text[u_s - 1] not in " \t'\"<>`/?#&;\\":
                            u_s -= 1
                        if u_s >= pos + 2 and text[u_s - 2 : u_s] == "//":
                            s_end, _ = _match_scheme_slashes(text, u_s - 2)
                            if s_end != -1:
                                jump_to = u_s - 2
                                slashes_end = s_end
                                break
                    prev_ds = text.rfind("//", pos, run_s)
                    if prev_ds == -1:
                        jump_to = run_s
                        break
                    jump_to = prev_ds
                    continue
                s_end, _ = _match_scheme_slashes(text, jump_to)
                if s_end != -1:
                    slashes_end = s_end
                    break
                prev_ds = text.rfind("//", pos, jump_to)
                if prev_ds == -1:
                    jump_to = -1
                    break
                jump_to = prev_ds
            if jump_to == -1:
                next_at_s, next_at_e = _next_at_token(text, next_at_e, has_pct=has_pct)
                continue
            cand = jump_to
            if has_pct:
                i_sl = text.find("/", cand + 1)
            jumped = True
        else:
            cand = -1
            if i_sl != -1 and (i_pc == -1 or i_sl < i_pc):
                cand = i_sl
                i_sl = text.find("/", cand + 1)
            elif i_pc != -1:
                cand = i_pc
                i_pc = text.find("%", cand + 1)
            else:
                break
        if cand >= next_at_s:
            next_at_s, next_at_e = _next_at_token(text, cand, has_pct=has_pct)
            continue
        if slashes_end == -1:
            if text[cand] == "/" and (cand + 1 >= n or text[cand + 1] not in ("/", "%")):
                if jumped:
                    next_at_s, next_at_e = _next_at_token(text, next_at_e, has_pct=has_pct)
                continue
            slashes_end, _ = _match_scheme_slashes(text, cand)
            if slashes_end == -1:
                if jumped:
                    next_at_s, next_at_e = _next_at_token(text, next_at_e, has_pct=has_pct)
                continue
        if slashes_end > next_at_s:
            next_at_s, next_at_e = _next_at_token(text, slashes_end, has_pct=has_pct)
            continue

        # Phase 1: scan standard authority (before any `/`, `\`, `?`, `#`, `&`, `;`, or URI stop char).
        colon_pos = -1
        colon_end = -1
        first_slash_pos = -1
        first_slash_end = -1
        auth_stop = n
        last_auth_at_s = -1
        last_auth_at_e = -1
        saw_nested_scheme = False
        cur_at_s, cur_at_e = next_at_s, next_at_e

        pm = auth_rx.search(text, slashes_end)
        while pm is not None:
            p = pm.start()
            tok = pm.group(0)
            tok_e = pm.end()
            if tok in _URI_STOP_CHARS:
                auth_stop = p
                break
            if p == cur_at_s:
                last_auth_at_s, last_auth_at_e = cur_at_s, cur_at_e
                cur_at_s, cur_at_e = _next_at_token(text, tok_e, has_pct=has_pct)
                pm = auth_rx.search(text, tok_e)
                continue
            if len(tok) == 1:
                if tok == "/" or tok == "\\":
                    if first_slash_pos == -1:
                        first_slash_pos = p
                        first_slash_end = tok_e
                    auth_stop = p
                    break
                if tok == ":":
                    if colon_pos == -1:
                        colon_pos = p
                        colon_end = tok_e
                    pm = auth_rx.search(text, tok_e)
                    continue
                auth_stop = p
                break
            lit, lit_end = _match_enc_any(text, p, _AUTH_STOP_SPECS)
            if lit:
                if lit in ("/", "\\") and first_slash_pos == -1:
                    first_slash_pos = p
                    first_slash_end = lit_end
                auth_stop = p
                break
            if colon_pos == -1:
                c_end = _match_enc_char(text, p, ":", "3a")
                if c_end != -1:
                    colon_pos = p
                    colon_end = c_end
                    pm = auth_rx.search(text, c_end)
                    continue
            pm = auth_rx.search(text, tok_e)

        if last_auth_at_s != -1:
            out.append(text[pos:slashes_end])
            out.append(_REDACTED)
            out.append(text[last_auth_at_s:last_auth_at_e])
            pos = last_auth_at_e
            next_at_s, next_at_e = _next_at_token(text, pos, has_pct=has_pct)
            continue

        # Phase 2: slash_only_pw (`scheme://u:/@host`, `scheme://u:///@host`, `scheme://u:\@host`, `scheme://u:://@host`)
        # or non-digit-port password containing `/` (`scheme://u:p/w@host`).
        if colon_pos != -1 and first_slash_pos != -1 and first_slash_pos >= colon_end and cur_at_s != -1:
            sp = colon_end
            only_slashes = True
            while sp < cur_at_s:
                sc = text[sp]
                if sc == "/" or sc == "\\" or sc == ":":
                    sp += 1
                    continue
                if sc != "%":
                    only_slashes = False
                    break
                slit, slit_end = _match_enc_any(text, sp, _SLASH_BSLASH_COLON_SPECS)
                if not slit:
                    only_slashes = False
                    break
                sp = slit_end
            if only_slashes:
                out.append(text[pos:slashes_end])
                out.append(_REDACTED)
                out.append(text[cur_at_s:cur_at_e])
                pos = cur_at_e
                next_at_s, next_at_e = _next_at_token(text, pos, has_pct=has_pct)
                continue

            before_first_slash = text[colon_end:first_slash_pos]
            is_port = before_first_slash.isascii() and before_first_slash.isdigit()
            if not is_port and text[slashes_end] == "[":
                rbr = text.find("]", slashes_end + 1, first_slash_pos)
                if rbr != -1 and rbr > slashes_end + 1:
                    ipv6_body = text[slashes_end + 1 : rbr]
                    if all(c in "0123456789abcdefABCDEF:." for c in ipv6_body) and ":" in ipv6_body:
                        if rbr + 1 == first_slash_pos:
                            is_port = True
                        elif (
                            rbr + 2 <= first_slash_pos
                            and text[rbr + 1] == ":"
                            and text[rbr + 2 : first_slash_pos].isascii()
                            and text[rbr + 2 : first_slash_pos].isdigit()
                        ):
                            is_port = True
            if not is_port:
                pw_at_s = -1
                pw_at_e = -1
                qp = first_slash_end
                qm = _URI_PHASE2_SCAN_RE.search(text, first_slash_end)
                while qm is not None:
                    qp = qm.start()
                    qtok = qm.group(0)
                    if qtok in _URI_STOP_CHARS or qtok in ("?", "#", "&", ";"):
                        break
                    if qp == cur_at_s:
                        pw_at_s, pw_at_e = cur_at_s, cur_at_e
                        nxt_as, nxt_ae = _next_at_token(text, pw_at_e, has_pct=has_pct)
                        while nxt_as != -1 and _has_no_slash_fast(text, pw_at_e, nxt_as, has_pct=has_pct):
                            pw_at_s, pw_at_e = nxt_as, nxt_ae
                            nxt_as, nxt_ae = _next_at_token(text, pw_at_e, has_pct=has_pct)
                        break
                    if qtok == "//":
                        if qp > first_slash_end:
                            ns_end, _ = _match_scheme_slashes(text, qp)
                            if ns_end != -1:
                                saw_nested_scheme = True
                                break
                        qm = _URI_PHASE2_SCAN_RE.search(text, qm.end())
                        continue
                    qlit, _ = _match_enc_any(text, qp, _QUERY_STOP_SPECS)
                    if qlit:
                        break
                    if qp > first_slash_end:
                        ns_end, _ = _match_scheme_slashes(text, qp)
                        if ns_end != -1:
                            saw_nested_scheme = True
                            break
                    qm = _URI_PHASE2_SCAN_RE.search(text, qm.end())
                else:
                    qp = n
                if pw_at_s != -1:
                    out.append(text[pos:slashes_end])
                    out.append(_REDACTED)
                    out.append(text[pw_at_s:pw_at_e])
                    pos = pw_at_e
                    next_at_s, next_at_e = _next_at_token(text, pos, has_pct=has_pct)
                    continue
                if jumped:
                    next_at_s, next_at_e = _next_at_token(text, next_at_e, has_pct=has_pct)
                    continue
                if not saw_nested_scheme:
                    i_sl = text.find("/", max(auth_stop, qp))
                    i_pc = text.find("%", max(auth_stop, qp)) if has_pct else -1
                    continue

        if jumped:
            next_at_s, next_at_e = _next_at_token(text, next_at_e, has_pct=has_pct)
            continue

        # Advance cleanly past authority stop.
        if auth_stop > cand:
            if i_sl != -1 and i_sl < auth_stop:
                i_sl = text.find("/", auth_stop)
            if i_pc != -1 and i_pc < auth_stop:
                i_pc = text.find("%", auth_stop)

    if pos == 0:
        return text
    out.append(text[pos:])
    return "".join(out)


_NON_CRED_COLON_PREFIXES = frozenset({
    "mailto", "sip", "sips", "xmpp", "acct", "from", "to", "cc", "bcc", "reply-to", "sender",
})
_BARE_STOP_CHARS = frozenset(" \t'\"<>`,;/?#&\\=(){}")
_BARE_STOP_ENC_3 = frozenset({"%20", "%22", "%23", "%26", "%27", "%2c", "%2f", "%3b", "%3d", "%3f", "%5c"})
_BARE_STOP_ENC_5 = frozenset({
    "%2520", "%2522", "%2523", "%2526", "%2527", "%252c", "%252f", "%253b", "%253d", "%253f", "%255c",
})


def _find_bare_userinfo_start(text: str, floor: int, at_s: int) -> tuple[int, int]:
    """Scan backward from `at_s` to nearest raw/pct1/pct2 delimiter (not before `floor`).

    Returns `(seg_start, first_colon_pos)` where `first_colon_pos` is the earliest raw/`%3a`/`%253a`
    colon inside `[seg_start, at_s)`, or `-1` if none.
    """
    p = at_s
    first_colon = -1
    while p > floor:
        ch = text[p - 1]
        if ch in _BARE_STOP_CHARS:
            break
        if ch == ":":
            first_colon = p - 1
            p -= 1
            continue
        if ch == "%":
            if p + 1 < at_s:
                hx = text[p - 1 : p + 2].lower()
                if hx in _BARE_STOP_ENC_3:
                    p += 2
                    break
                if hx == "%3a":
                    first_colon = p - 1
                    p -= 1
                    continue
            if p + 3 < at_s:
                hx5 = text[p - 1 : p + 4].lower()
                if hx5 in _BARE_STOP_ENC_5:
                    p += 4
                    break
                if hx5 == "%253a":
                    first_colon = p - 1
                    p -= 1
                    continue
        p -= 1
    return p, first_colon


_BARE_STOP_RE = re.compile(r"[ \t'\"<>`,;/?#&\\=(){}]")
_AUTH_STOP_FAST_RE = re.compile(r"[ \t'\"<>`/\\?#&;]")


def _has_no_slash_fast(text: str, start: int, end: int, *, has_pct: bool) -> bool:
    if not has_pct:
        return _AUTH_STOP_FAST_RE.search(text, start, end) is None
    return _has_no_slash_between(text, start, end)


def _redact_bare_userinfo(text: str) -> str:
    """O(N) scrubber for bare `user:pw@` (no `scheme://`) and `[REDACTED]@` multi-`@` smuggling."""
    if "@" not in text and "%40" not in text and "%2540" not in text:
        return text
    has_pct = "%" in text
    if ":" not in text and _REDACTED not in text:
        if not has_pct:
            return text
        low = text.lower()
        if "%3a" not in low and "%253a" not in low:
            return text
    out: list[str] = []
    pos = 0
    floor = 0
    chain_start = -1
    prev_at_e = -1
    at_s, at_e = _next_at_token(text, 0, has_pct=has_pct)
    while at_s != -1:
        if has_pct:
            seg_start, first_colon = _find_bare_userinfo_start(text, floor, at_s)
        elif (
            at_s >= 10
            and at_s - 10 >= floor
            and text[at_s - 10 : at_s] == _REDACTED
            and (at_s - 10 == floor or text[at_s - 11] in _BARE_STOP_CHARS)
        ):
            seg_start = at_s - 10
            first_colon = -1
        else:
            last_delim_end = floor
            for dm in _BARE_STOP_RE.finditer(text, floor, at_s):
                last_delim_end = dm.end()
            seg_start = last_delim_end
            first_colon = text.find(":", seg_start, at_s)
        if prev_at_e != -1 and seg_start == prev_at_e and _has_no_slash_fast(text, prev_at_e, at_s, has_pct=has_pct):
            pass
        else:
            chain_start = seg_start
        seg = text[seg_start:at_s]
        nxt_s, nxt_e = _next_at_token(text, at_e, has_pct=has_pct)
        has_chain_at = nxt_s != -1 and _has_no_slash_fast(text, at_e, nxt_s, has_pct=has_pct)
        matched = False
        if first_colon != -1:
            prefix = text[seg_start:first_colon].lower()
            if has_chain_at or prefix not in _NON_CRED_COLON_PREFIXES:
                matched = True
        elif has_chain_at and seg_start < at_s:
            nxt_seg = text[at_e:nxt_s]
            if seg == _REDACTED or _REDACTED in seg or _REDACTED in nxt_seg:
                matched = True
        if not matched:
            floor = at_e
            prev_at_e = at_e
            at_s, at_e = nxt_s, nxt_e
            continue
        # Collapse the full contiguous no-slash `@`-chain in one pass for strict idempotency.
        rep_start = chain_start if chain_start >= pos else seg_start
        end_at_s, end_at_e = at_s, at_e
        cur_s, cur_e = nxt_s, nxt_e
        while cur_s != -1 and _has_no_slash_fast(text, end_at_e, cur_s, has_pct=has_pct):
            end_at_s, end_at_e = cur_s, cur_e
            cur_s, cur_e = _next_at_token(text, end_at_e, has_pct=has_pct)
        out.append(text[pos:rep_start])
        out.append(_REDACTED)
        out.append(text[end_at_s:end_at_e])
        pos = end_at_e
        floor = pos
        chain_start = -1
        prev_at_e = -1
        at_s, at_e = _next_at_token(text, pos, has_pct=has_pct)
    if pos == 0:
        return text
    out.append(text[pos:])
    return "".join(out)


# Build sensitive markers dynamically so static secret scanners never false-positive on source.
_PEM_BEGIN = "-----" + "BEGIN "
_PEM_END = "-----" + "END "
_PEM_KEY_TYPES = (
    "PRIVATE KEY",
    "RSA PRIVATE KEY",
    "EC PRIVATE KEY",
    "DSA PRIVATE KEY",
    "ENCRYPTED PRIVATE KEY",
    "OPENSSH PRIVATE KEY",
    "PGP PRIVATE KEY BLOCK",
)
_PUTTY_MARKER = "PuTTY-User-Key-File-"
_AWS4_REQ = "aws4_" + "request"
_DIGEST_PARAM_NAMES = frozenset(
    {"username", "realm", "nonce", "uri", "response", "opaque", "cnonce", "nc", "qop", "algorithm", "userhash"}
)
_SIGV4_PARAM_NAMES = frozenset({"credential", "signedheaders", "signature"})
_HAWK_PARAM_NAMES = frozenset({"id", "ts", "nonce", "mac", "ext", "hash", "app", "dlg", "bewit"})
_HAWK_REQUIRED_KEYS = frozenset({"mac", "bewit"})
_AUTH_SCHEME_STOPWORDS = frozenset({
    "of", "a", "an", "the", "is", "are", "was", "were", "be", "to", "in", "on", "at", "by", "for",
    "from", "with", "as", "or", "and", "not", "no", "null", "none", "true", "false", "missing",
    "invalid", "expired", "empty", "required", "token", "tokens", "auth", "authentication",
    "authorization", "header", "headers", "scheme", "format", "value", "values", "usage", "setup",
    "config", "configuration", "test", "tests", "guide", "mode", "type", "bond", "bonds", "check",
    "checks", "note", "notes", "share", "shares", "instrument", "instruments", "access", "basic",
    "report", "message", "error", "request", "response", "user", "client", "server", "key", "keys",
    "failed", "returned", "rejected", "denied", "accepted", "received", "succeeded", "status",
    "reason", "detail", "details", "ok", "after", "before", "while", "got", "see",
})

_TOKEN_PREFIXES = (
    "gh" + "p_",
    "gh" + "o_",
    "gh" + "u_",
    "gh" + "s_",
    "gh" + "r_",
    "github_" + "pat_",
    "s" + "k-",
    "sk_" + "live_",
    "sk_" + "test_",
    "rk_" + "live_",
    "rk_" + "test_",
    "pk_" + "live_",
    "AK" + "IA",
    "AS" + "IA",
    "AG" + "PA",
    "AI" + "DA",
    "AR" + "OA",
    "AI" + "PA",
    "AN" + "PA",
    "AN" + "VA",
    "AB" + "IA",
    "AC" + "CA",
    "xox" + "b-",
    "xox" + "p-",
    "xox" + "a-",
    "xox" + "r-",
    "xox" + "s-",
    "xox" + "e-",
    "xa" + "pp-",
    "AI" + "za",
    "ya" + "29.",
    "GOCS" + "PX-",
    "gl" + "pat-",
    "gl" + "ptt-",
    "gl" + "dt-",
    "gl" + "oas-",
    "gl" + "rt-",
    "h" + "f_",
    "np" + "m_",
    "py" + "pi-",
    "dop_" + "v1_",
    "doo_" + "v1_",
    "dor_" + "v1_",
    "hv" + "s.",
    "hv" + "b.",
    "hv" + "r.",
    "lin_" + "api_",
    "pp" + "lx-",
    "gs" + "k_",
    "r" + "8_",
    "xa" + "i-",
    "AT" + "ATT",
    "sh" + "pat_",
    "sh" + "pss_",
    "sh" + "pca_",
    "sh" + "ppa_",
    "sq0" + "atp-",
    "sq0" + "csp-",
    "nt" + "n_",
    "sb" + "p_",
    "dckr_" + "pat_",
    "age-secret-" + "key-1",
)

_TOKEN_TAIL_RE = re.compile(r"[A-Za-z0-9._~+/=-]{8,}")
_TOKEN_PREFIX_RE = re.compile("(?:" + "|".join(re.escape(p) for p in _TOKEN_PREFIXES) + ")")
_SENDGRID_RE = re.compile(r"SG\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
_TWILIO_RE = re.compile(r"SK[0-9a-f]{32}\b")
_MAILGUN_RE = re.compile(r"key-[0-9a-f]{24,}\b")
_STELLAR_RE = re.compile(r"S[AOUCNX][A-Z2-7]{54,56}(?![A-Za-z0-9])")
_TELEGRAM_RE = re.compile(r"[0-9]{8,10}:AA[A-Za-z0-9_-]{30,}")
_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{4,}")
_ASN1_KEY_RE = re.compile(r"MII[A-Z][A-Za-z0-9+/=]{32,}")
_SLACK_HOOK_RE = re.compile(
    r"hooks\.slack\.com(?:/|%2[fF]|%252[fF])(?:services|triggers)(?:/|%2[fF]|%252[fF])[A-Za-z0-9_/%-]{8,}"
)
_AWS4_SCOPE_RE = re.compile(
    r"[A-Z0-9]{12,}(?:/|%2[fF]|%252[fF])[0-9]{8}"
    r"(?:/|%2[fF]|%252[fF])[a-z0-9-]+(?:/|%2[fF]|%252[fF])[a-z0-9-]+(?:/|%2[fF]|%252[fF])"
    + _AWS4_REQ
)
_ENC_BOUNDARY_3 = frozenset({"%3d", "%3a", "%26", "%20", "%3f", "%3b", "%23", "%2f", "%22", "%27", "%2c", "%5c"})
_ENC_BOUNDARY_5 = frozenset({
    "%253d", "%253a", "%2526", "%2520", "%253f", "%253b", "%2523", "%252f", "%2522", "%2527", "%252c", "%255c",
})


def _is_token_boundary_at(text: str, pos: int) -> bool:
    if pos == 0:
        return True
    prev = text[pos - 1]
    if not (prev.isascii() and (prev.isalnum() or prev == "_")):
        return True
    if pos >= 3 and text[pos - 3 : pos].lower() in _ENC_BOUNDARY_3:
        return True
    if pos >= 5 and text[pos - 5 : pos].lower() in _ENC_BOUNDARY_5:
        return True
    return False


def _apply_bounded_regex(rx: re.Pattern[str], text: str, *, need_tail: bool = False) -> str:
    out: list[str] = []
    pos = 0
    for m in rx.finditer(text):
        start = m.start()
        if start < pos:
            continue
        if not _is_token_boundary_at(text, start):
            continue
        if need_tail:
            tm = _TOKEN_TAIL_RE.match(text, m.end())
            if tm is None:
                continue
            end = tm.end()
        else:
            end = m.end()
        out.append(text[pos:start])
        out.append(_REDACTED)
        pos = end
    if pos == 0:
        return text
    out.append(text[pos:])
    return "".join(out)


def _redact_high_risk_tokens(text: str) -> str:
    text = _apply_bounded_regex(_TOKEN_PREFIX_RE, text, need_tail=True)
    if "SG." in text:
        text = _apply_bounded_regex(_SENDGRID_RE, text)
    if "SK" in text:
        text = _apply_bounded_regex(_TWILIO_RE, text)
    if "key-" in text:
        text = _apply_bounded_regex(_MAILGUN_RE, text)
    if ":AA" in text:
        text = _apply_bounded_regex(_TELEGRAM_RE, text)
    if "eyJ" in text:
        text = _apply_bounded_regex(_JWT_RE, text)
    if "MII" in text:
        text = _apply_bounded_regex(_ASN1_KEY_RE, text)
    if "hooks.slack.com" in text:
        text = _SLACK_HOOK_RE.sub(_REDACTED, text)
    if _AWS4_REQ in text:
        text = _apply_bounded_regex(_AWS4_SCOPE_RE, text)
    if len(text) >= 56 and "S" in text:
        text = _apply_bounded_regex(_STELLAR_RE, text)
    return text

_SENSITIVE_HEADER_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9-])("
    r"X-[A-Za-z0-9-]*(?:Token|Key|Secret|Auth|Pass|Cred|Cookie|Session|Signature)[A-Za-z0-9-]*"
    r"|Private-Token|Job-Token|Api-Key"
    r")\s*:\s*([^\s,'\";]+)"
)
_AUTH_HEADER_PREFIX_RE = re.compile(
    r"""(?i)(?<![A-Za-z0-9-])(?P<q>\\"|["'])?((?:Proxy-)?Authorization)(?(q)(?P=q)|)\s*:\s*"""
)
_COOKIE_HEADER_PREFIX_RE = re.compile(r"(?i)(?<![A-Za-z0-9-])((?:Set-)?Cookie)\s*:\s*")

_SENSITIVE_KV_EQ_KEYS = (
    "aws_secret_access_key",
    "aws_session_token",
    "x-amz-security-token",
    "x-amz-credential",
    "x-amz-signature",
    "x-api-key",
    "x-auth-token",
    "awsaccesskeyid",
    "sharedaccesskey",
    "accountkey",
    "secret_access_key",
    "secret_key",
    "secret-key",
    "private_key",
    "private-key",
    "client_secret",
    "client-secret",
    "webhook_secret",
    "webhook-secret",
    "signing_secret",
    "signing-secret",
    "access_token",
    "access-token",
    "accesstoken",
    "refresh_token",
    "refresh-token",
    "refreshtoken",
    "session_token",
    "session-token",
    "session_id",
    "session-id",
    "sessionid",
    "jsessionid",
    "jsession_id",
    "jsession-id",
    "phpsessid",
    "aspsessionid",
    "cftoken",
    "csrftoken",
    "xsrftoken",
    "bearer_token",
    "bearer-token",
    "auth_token",
    "auth-token",
    "authtoken",
    "csrf_token",
    "csrf-token",
    "xsrf_token",
    "xsrf-token",
    "id_token",
    "id-token",
    "api_secret",
    "api-secret",
    "api_key",
    "api-key",
    "apikey",
    "passphrase",
    "password",
    "passwd",
    "pwd",
    "pass",
    "secret",
    "token",
    "credential",
    "signature",
    "sig",
    "auth",
    "sas",
)
_SENSITIVE_KV_COLON_KEYS = (
    "aws_secret_access_key",
    "aws_session_token",
    "x-amz-security-token",
    "x-amz-credential",
    "x-amz-signature",
    "x-api-key",
    "x-auth-token",
    "awsaccesskeyid",
    "sharedaccesskey",
    "accountkey",
    "secret_access_key",
    "secret_key",
    "secret-key",
    "private_key",
    "private-key",
    "client_secret",
    "client-secret",
    "webhook_secret",
    "webhook-secret",
    "signing_secret",
    "signing-secret",
    "access_token",
    "access-token",
    "accesstoken",
    "refresh_token",
    "refresh-token",
    "refreshtoken",
    "session_token",
    "session-token",
    "bearer_token",
    "bearer-token",
    "auth_token",
    "auth-token",
    "authtoken",
    "csrf_token",
    "csrf-token",
    "xsrf_token",
    "xsrf-token",
    "id_token",
    "id-token",
    "api_secret",
    "api-secret",
    "api_key",
    "api-key",
    "apikey",
    "passphrase",
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
)
_SENSITIVE_KV_EQ_SET = frozenset(_SENSITIVE_KV_EQ_KEYS)
_SENSITIVE_KV_COLON_SET = frozenset(_SENSITIVE_KV_COLON_KEYS)
_KV_EQ_LAST_CHARS = frozenset(k[-1] for k in _SENSITIVE_KV_EQ_KEYS) | frozenset(k[-1].upper() for k in _SENSITIVE_KV_EQ_KEYS)
_KV_COLON_LAST_CHARS = frozenset(k[-1] for k in _SENSITIVE_KV_COLON_KEYS) | frozenset(k[-1].upper() for k in _SENSITIVE_KV_COLON_KEYS)
_KV_SEP_RE = re.compile(r"=|:|%3[dDaA]|%253[dDaA]")
_KV_KEY_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")
_KV_STOP_VALUE_CHARS = frozenset(" \t'\"&;#<>)")


def _is_sensitive_kv_key(word_low: str, allowed: frozenset[str]) -> bool:
    if word_low in allowed:
        return True
    # Match sensitive suffixes after `_` or `-` (e.g. `myauth_token`, `db-password`).
    idx = 0
    n = len(word_low)
    while idx < n:
        ch = word_low[idx]
        if ch == "_" or ch == "-":
            if word_low[idx + 1 :] in allowed:
                return True
        idx += 1
    return False


def _consume_quoted(text: str, start: int) -> int:
    """Return index immediately after matching unescaped quote at `start`, or -1 if unclosed.

    Supports `'...'`, `"..."`, and JSON-escaped `\\"...\\"` strings in strictly O(N) time.
    """
    n = len(text)
    if start >= n:
        return -1
    if text.startswith('\\"', start):
        p = start + 2
        while p < n:
            if text[p] == "\\":
                bs_end = p
                while bs_end < n and text[bs_end] == "\\":
                    bs_end += 1
                bs = bs_end - p
                if bs_end < n and text[bs_end] == '"':
                    if bs == 1:
                        return bs_end + 1
                    p = bs_end + 1
                    continue
                p = bs_end
                continue
            p += 1
        return -1
    q = text[start]
    if q not in ('"', "'"):
        return -1
    p = start + 1
    while p < n:
        c = text[p]
        if c == "\\":
            p += 2
            continue
        if c == q:
            return p + 1
        p += 1
    return -1


def _decode_kv_key(word_low: str) -> str:
    if "%" not in word_low:
        return word_low
    return word_low.replace("%255f", "_").replace("%5f", "_").replace("%252d", "-").replace("%2d", "-")


def _redact_kv_pairs(text: str) -> str:
    """Separator-anchored O(N) sensitive KV/query redactor (raw, pct1, pct2, `=//`, quoted, escaped, unclosed quote)."""
    if "=" not in text and ":" not in text and "%" not in text:
        return text
    n = len(text)
    out: list[str] = []
    pos = 0
    skip_until = 0
    for m in _KV_SEP_RE.finditer(text):
        sep_s = m.start()
        if sep_s < skip_until or sep_s == 0:
            continue
        sep_e = m.end()
        if sep_e - sep_s == 1:
            sep_ch = text[sep_s]
            is_eq = sep_ch == "="
            k_end = sep_s
            prev_c = text[k_end - 1]
            if prev_c == " " or prev_c == "\t":
                while k_end > pos and text[k_end - 1] in " \t":
                    k_end -= 1
                if k_end <= pos:
                    continue
                prev_c = text[k_end - 1]
        else:
            sep_tok = text[sep_s:sep_e].lower()
            is_eq = sep_tok == "%3d" or sep_tok == "%253d"
            k_end = sep_s
            prev_c = text[k_end - 1]
        if prev_c == '"' or prev_c == "'":
            if prev_c == '"' and k_end - 2 >= pos and text[k_end - 2] == "\\":
                k_end -= 2
            else:
                k_end -= 1
            if k_end <= pos:
                continue
            prev_c = text[k_end - 1]
        if prev_c not in (_KV_EQ_LAST_CHARS if is_eq else _KV_COLON_LAST_CHARS):
            continue
        allowed = _SENSITIVE_KV_EQ_SET if is_eq else _SENSITIVE_KV_COLON_SET
        # Collect up to 96 key characters backwards, permitting `%5F`/`%2D`/`%255F`/`%252D` inside keys.
        k_start = k_end
        min_start = max(0, k_end - 96)
        while k_start > min_start:
            kch = text[k_start - 1]
            if kch in _KV_KEY_CHARS:
                k_start -= 1
                continue
            if kch == "%":
                if k_start + 1 < k_end and text[k_start : k_start + 2].lower() in ("5f", "2d"):
                    k_start -= 1
                    continue
                if (
                    k_start + 3 < k_end
                    and text[k_start : k_start + 2] == "25"
                    and text[k_start + 2 : k_start + 4].lower() in ("5f", "2d")
                ):
                    k_start -= 1
                    continue
                break
            break
        # Strip a leading percent-encoded delimiter tail (e.g. `%26password`, `%2526password`, `%23id_token`).
        if k_start > 0 and text[k_start - 1] == "%":
            if k_start + 1 < k_end and text[k_start - 1 : k_start + 2].lower() in _ENC_BOUNDARY_3:
                k_start += 2
            elif k_start + 3 < k_end and text[k_start - 1 : k_start + 4].lower() in _ENC_BOUNDARY_5:
                k_start += 4
        if k_start >= k_end:
            continue
        word_low = _decode_kv_key(text[k_start:k_end].lower())
        if not _is_sensitive_kv_key(word_low, allowed):
            continue
        # Scan value start (skip optional horizontal whitespace for raw `=` / `:`).
        v_start = sep_e
        if sep_e - sep_s == 1:
            while v_start < n and text[v_start] in " \t":
                v_start += 1
        if v_start >= n:
            continue
        if text.startswith('\\"', v_start):
            q_end = _consume_quoted(text, v_start)
            if q_end != -1:
                if q_end == v_start + 4:
                    skip_until = q_end
                    continue
                out.append(text[pos : v_start + 2])
                out.append(_REDACTED)
                out.append('\\"')
                pos = q_end
                skip_until = pos
            else:
                v_end = v_start + 2
                while v_end < n and text[v_end] not in " \t&;#<>":
                    v_end += 1
                out.append(text[pos:v_start])
                out.append(_REDACTED)
                pos = v_end
                skip_until = pos
            continue
        first_c = text[v_start]
        if first_c in ('"', "'"):
            q_end = _consume_quoted(text, v_start)
            if q_end != -1:
                if q_end == v_start + 2:
                    skip_until = q_end
                    continue
                out.append(text[pos : v_start + 1])
                out.append(_REDACTED)
                out.append(first_c)
                pos = q_end
                skip_until = pos
            else:
                v_end = v_start + 1
                while v_end < n and text[v_end] not in " \t&;#<>":
                    v_end += 1
                out.append(text[pos:v_start])
                out.append(_REDACTED)
                pos = v_end
                skip_until = pos
            continue
        v_end = v_start
        while v_end < n and text[v_end] not in _KV_STOP_VALUE_CHARS and text[v_end] != ",":
            v_end += 1
        if v_end <= v_start:
            continue
        out.append(text[pos:v_start])
        out.append(_REDACTED)
        pos = v_end
        skip_until = pos
    if pos == 0:
        return text
    out.append(text[pos:])
    return "".join(out)


_CLI_SECRET_FLAG_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9])(--?(?:password|passwd|passphrase|secret|token|api[-_]?key|access[-_]?token"
    r"|refresh[-_]?token|client[-_]?secret|private[-_]?key|passin|passout))[ \t]+(?!--)([^\s,'\";]+)"
)
_AUTH_SCHEME_HEAD_RE = re.compile(
    r"(?i)\b("
    + "|".join(("Bea" + "rer", "Ba" + "sic", "Token", "ApiKey", "Splunk", "Bot", "NTLM", "Negotiate", "HOBA", "AWS"))
    + r")[ \t]+"
)
_DIGEST_HEAD_RE = re.compile(r"(?i)\b" + "Dig" + "est" + r"[ \t]+")
_SIGV4_HEAD_RE = re.compile(r"(?i)\b" + "AWS4-HMAC-" + "SHA256" + r"[ \t]+")
_HAWK_HEAD_RE = re.compile(r"(?i)\b" + "Ha" + "wk" + r"[ \t]+")
_CUSTOM_SCHEME_TOKEN_RE = re.compile(r"[A-Za-z][A-Za-z0-9+._-]{1,31}")
_NEXT_HEADER_RE = re.compile(r"[A-Za-z0-9_\"'-]+:")
_DUP_REDACTED_RE = re.compile(r"(?:\[REDACTED\]){2,}")
_PARAM_KV_RE = re.compile(r"""([A-Za-z0-9_-]+)\s*=\s*(?:"[^"]*"|'[^']*'|[^\s,;]+)""")
_PARAM_KEY_EQ_RE = re.compile(r"([A-Za-z0-9_-]+)\s*=\s*")


def _redact_pem_blocks(text: str) -> str:
    """Redact terminated and unterminated PEM/PGP private key blocks and PuTTY key headers in O(N)."""
    if _PEM_BEGIN not in text and _PUTTY_MARKER not in text:
        return text
    if _PUTTY_MARKER not in text and "KEY" not in text.upper():
        return text
    n = len(text)
    out: list[str] = []
    pos = 0
    while pos < n:
        i_pem = text.find(_PEM_BEGIN, pos)
        i_putty = text.find(_PUTTY_MARKER, pos)
        if i_pem == -1 and i_putty == -1:
            break
        if i_putty != -1 and (i_pem == -1 or i_putty < i_pem):
            out.append(text[pos:i_putty])
            out.append(_REDACTED)
            return "".join(out)
        hdr_end = text.find("-----", i_pem + len(_PEM_BEGIN))
        if hdr_end == -1 or (hdr_end - i_pem) > 80:
            out.append(text[pos : i_pem + len(_PEM_BEGIN)])
            pos = i_pem + len(_PEM_BEGIN)
            continue
        label = text[i_pem + len(_PEM_BEGIN) : hdr_end].strip().upper()
        if any(kt in label for kt in _PEM_KEY_TYPES):
            end_marker = _PEM_END + label + "-----"
            end_idx = text.find(end_marker, hdr_end + 5)
            out.append(text[pos:i_pem])
            out.append(_REDACTED)
            if end_idx == -1:
                return "".join(out)
            pos = end_idx + len(end_marker)
            continue
        out.append(text[pos : hdr_end + 5])
        pos = hdr_end + 5
    if pos == 0:
        return text
    out.append(text[pos:])
    return "".join(out)


def _match_param_kv_end(text: str, p: int) -> tuple[str, int] | None:
    """Match an escape-aware `key=val` auth param at `p`. Returns `(key_lower, end_pos)` or None."""
    km = _PARAM_KEY_EQ_RE.match(text, p)
    if not km:
        return None
    n = len(text)
    v_start = km.end()
    if v_start < n and (text[v_start] in ('"', "'") or text.startswith('\\"', v_start)):
        q_end = _consume_quoted(text, v_start)
        v_end = q_end if q_end != -1 else n
    else:
        v_end = v_start
        while v_end < n and text[v_end] not in " \t,;":
            v_end += 1
    return km.group(1).lower(), v_end


def _consume_param_list_info(
    text: str,
    start: int,
    allowed_keys: frozenset[str],
    *,
    require_key: bool,
    min_allowed_keys: int = 1,
    required_any_key: frozenset[str] | None = None,
) -> tuple[int, bool]:
    """Consume comma/space-separated escape-aware `key=val` auth params (or `[REDACTED]` smuggling) in O(N).

    Returns `(end_pos, saw_redacted)`. Returns `(start, False)` if not matched as a param list.
    """
    n = len(text)
    p = start
    last_good_p = start
    consumed_any = False
    allowed_count = 0
    saw_required_any = False
    saw_redacted = False
    while p < n:
        while p < n and text[p] in " \t,":
            p += 1
        if p >= n:
            break
        if text.startswith(_REDACTED, p):
            saw_redacted = True
            consumed_any = True
            p += len(_REDACTED)
            # Also swallow any smuggled suffix glued onto `[REDACTED]` (e.g. `[REDACTED]leak`).
            while p < n and text[p] not in " \t,;":
                p += 1
            last_good_p = p
            continue
        kv = _match_param_kv_end(text, p)
        if kv is None:
            break
        k_low, kv_end = kv
        if k_low in allowed_keys or not require_key:
            consumed_any = True
            if k_low in allowed_keys:
                allowed_count += 1
                if required_any_key is not None and k_low in required_any_key:
                    saw_required_any = True
            p = kv_end
            last_good_p = p
            continue
        break
    if not consumed_any:
        return start, False
    if require_key and not saw_redacted:
        if allowed_count < min_allowed_keys and not saw_required_any:
            return start, False
    return last_good_p, saw_redacted


_COOKIE_BARE_ATTRS = frozenset({"httponly", "secure", "partitioned"})


def _redact_cookie_header_values(text: str) -> str:
    """Redact `Cookie:` / `Set-Cookie:` header parameter lists without eating subsequent prose/headers."""
    if "cookie" not in text.lower():
        return text
    out: list[str] = []
    pos = 0
    for m in _COOKIE_HEADER_PREFIX_RE.finditer(text):
        if m.start() < pos:
            continue
        val_start = m.end()
        p = val_start
        n = len(text)
        consumed = False
        last_good_p = val_start
        while p < n:
            if text.startswith(_REDACTED, p):
                consumed = True
                p += len(_REDACTED)
                while p < n and text[p] not in " \t;":
                    p += 1
                last_good_p = p
            else:
                pm = _PARAM_KV_RE.match(text, p)
                if pm:
                    consumed = True
                    p = pm.end()
                    last_good_p = p
                else:
                    # Check bare Set-Cookie attributes (e.g. HttpOnly, Secure, Partitioned).
                    wp = p
                    while wp < n and text[wp] not in " \t;":
                        wp += 1
                    word = text[p:wp]
                    if consumed and word.lower() in _COOKIE_BARE_ATTRS:
                        p = wp
                        last_good_p = p
                    else:
                        if not consumed and word:
                            consumed = True
                            p = wp
                            last_good_p = p
                        else:
                            p = last_good_p
                        break
            # Only continue if followed by `;` (optional whitespace).
            q = p
            while q < n and text[q] in " \t":
                q += 1
            if q < n and text[q] == ";":
                p = q + 1
                while p < n and text[p] in " \t":
                    p += 1
                continue
            break
        if consumed:
            out.append(text[pos : val_start])
            out.append(_REDACTED)
            pos = p
    if pos == 0:
        return text
    out.append(text[pos:])
    return "".join(out)


def _consume_auth_word(text: str, start: int) -> int:
    """Read one non-whitespace auth token stopping at `,;{}()`, preserving `[REDACTED]` brackets."""
    n = len(text)
    p = start
    while p < n and text[p] not in " \t,;{}()":
        p += 1
    return p


def _is_header_label(word: str) -> bool:
    return len(word) > 1 and word.endswith(":") and _NEXT_HEADER_RE.fullmatch(word) is not None


def _looks_like_smuggled_scheme_token(word: str) -> bool:
    if _REDACTED in word:
        return True
    if len(word) >= 6:
        return True
    if len(word) >= 4 and any(c.isdigit() or c in "._~+/=-[]" for c in word):
        return True
    return False


def _consume_auth_smuggled_tail(text: str, start: int, *, allow_any_word: bool) -> int:
    """Consume whitespace-separated (or comma-separated k=v / [REDACTED]) tokens smuggled after `[REDACTED]`."""
    n = len(text)
    p = start
    while p < n:
        q = p
        saw_comma = False
        while q < n and text[q] in " \t":
            q += 1
        if allow_any_word and q < n and text[q] == ",":
            c_q = q + 1
            while c_q < n and text[c_q] in " \t":
                c_q += 1
            if c_q < n and (text.startswith(_REDACTED, c_q) or _PARAM_KEY_EQ_RE.match(text, c_q) is not None):
                saw_comma = True
                q = c_q
        if (q == p and not saw_comma) or q >= n:
            break
        if text[q] in (",", ";", "{", "}", "(", ")"):
            break
        if text[q] in ('"', "'") or text.startswith('\\"', q):
            q_end = _consume_quoted(text, q)
            p = q_end if q_end != -1 else n
            continue
        if allow_any_word:
            kv = _match_param_kv_end(text, q)
            if kv is not None:
                p = kv[1]
                continue
        w_end = _consume_auth_word(text, q)
        if w_end <= q:
            break
        word = text[q:w_end]
        if word.startswith("--") or _is_header_label(word) or word.lower() in _AUTH_SCHEME_STOPWORDS:
            break
        if not allow_any_word and not _looks_like_smuggled_scheme_token(word):
            break
        p = w_end
    return p


def _redact_auth_headers_and_schemes(text: str) -> str:
    """Redact `Authorization:`/`Proxy-Authorization:` headers plus standalone Digest, SigV4, Hawk, and auth schemes."""
    low = text.lower()
    if "authorization" in low:
        out: list[str] = []
        pos = 0
        n = len(text)
        for m in _AUTH_HEADER_PREFIX_RE.finditer(text):
            if m.start() < pos:
                continue
            q_tok = m.group("q")
            val_start = m.end()
            if val_start >= n:
                continue
            if q_tok is not None:
                if text.startswith(q_tok, val_start):
                    q_end = _consume_quoted(text, val_start)
                    inner_start = val_start + len(q_tok)
                    if q_end != -1:
                        inner_end = q_end - len(q_tok)
                        if inner_end > inner_start:
                            out.append(text[pos:inner_start])
                            out.append(_REDACTED)
                            out.append(q_tok)
                            pos = q_end
                    elif n > inner_start:
                        out.append(text[pos:inner_start])
                        out.append(_REDACTED)
                        pos = n
                    continue
                if text[val_start : val_start + 5].startswith(("null", "true", "false")):
                    lit_len = 4 if text.startswith(("null", "true"), val_start) else 5
                    after_lit = val_start + lit_len
                    if after_lit >= n or text[after_lit] in " \t,}]":
                        continue
            p = val_start
            dig_m = _DIGEST_HEAD_RE.match(text, val_start)
            sig_m = _SIGV4_HEAD_RE.match(text, val_start)
            hawk_m = _HAWK_HEAD_RE.match(text, val_start)
            sch_m = _AUTH_SCHEME_HEAD_RE.match(text, val_start)
            if dig_m:
                end_p, saw_red = _consume_param_list_info(text, dig_m.end(), _DIGEST_PARAM_NAMES, require_key=False)
                p = end_p if end_p > dig_m.end() else _consume_auth_word(text, dig_m.end())
                if saw_red:
                    p = _consume_auth_smuggled_tail(text, p, allow_any_word=True)
            elif sig_m:
                end_p, saw_red = _consume_param_list_info(text, sig_m.end(), _SIGV4_PARAM_NAMES, require_key=False)
                p = end_p if end_p > sig_m.end() else _consume_auth_word(text, sig_m.end())
                if saw_red:
                    p = _consume_auth_smuggled_tail(text, p, allow_any_word=True)
            elif hawk_m:
                end_p, saw_red = _consume_param_list_info(text, hawk_m.end(), _HAWK_PARAM_NAMES, require_key=False)
                p = end_p if end_p > hawk_m.end() else _consume_auth_word(text, hawk_m.end())
                if saw_red or (p > hawk_m.end() and _REDACTED in text[hawk_m.end() : p]):
                    p = _consume_auth_smuggled_tail(text, p, allow_any_word=True)
            elif text[val_start] in ('"', "'") or text.startswith('\\"', val_start):
                q_end = _consume_quoted(text, val_start)
                p = q_end if q_end != -1 else n
                if _REDACTED in text[val_start:p]:
                    p = _consume_auth_smuggled_tail(text, p, allow_any_word=True)
            elif sch_m:
                op_s = sch_m.end()
                if op_s < n and (text[op_s] in ('"', "'") or text.startswith('\\"', op_s)):
                    q_end = _consume_quoted(text, op_s)
                    p = q_end if q_end != -1 else n
                else:
                    p = _consume_auth_word(text, op_s)
                if p == op_s:
                    p = sch_m.end()
                elif _REDACTED in text[op_s:p]:
                    p = _consume_auth_smuggled_tail(text, p, allow_any_word=True)
            else:
                w_end = _consume_auth_word(text, val_start)
                word = text[val_start:w_end]
                p = w_end
                if _REDACTED in word:
                    p = _consume_auth_smuggled_tail(text, w_end, allow_any_word=True)
                elif _CUSTOM_SCHEME_TOKEN_RE.fullmatch(word) and word.lower() not in _AUTH_SCHEME_STOPWORDS:
                    sp = w_end
                    while sp < n and text[sp] in " \t":
                        sp += 1
                    if sp > w_end and sp < n and text[sp] not in (",", ";", "{", "}", "(", ")"):
                        param_end, saw_red = _consume_param_list_info(text, sp, frozenset(), require_key=False)
                        if param_end > sp:
                            p = _consume_auth_smuggled_tail(text, param_end, allow_any_word=True) if saw_red else param_end
                        elif text[sp] in ('"', "'") or text.startswith('\\"', sp):
                            q_end = _consume_quoted(text, sp)
                            p = q_end if q_end != -1 else n
                            if _REDACTED in text[sp:p]:
                                p = _consume_auth_smuggled_tail(text, p, allow_any_word=True)
                        else:
                            w2_end = _consume_auth_word(text, sp)
                            w2 = text[sp:w2_end]
                            if (
                                w2
                                and not w2.startswith("--")
                                and not _is_header_label(w2)
                                and w2.lower() not in _AUTH_SCHEME_STOPWORDS
                            ):
                                p = w2_end
                                if _REDACTED in w2:
                                    p = _consume_auth_smuggled_tail(text, p, allow_any_word=True)
            if p > val_start:
                out.append(text[pos:val_start])
                out.append(_REDACTED)
                pos = p
        if pos > 0:
            out.append(text[pos:])
            text = "".join(out)

    # Standalone Digest auth params (outside Authorization header).
    dig_kw = ("dig" + "est")
    if dig_kw in text.lower():
        out = []
        pos = 0
        for m in _DIGEST_HEAD_RE.finditer(text):
            if m.start() < pos:
                continue
            end_p, saw_red = _consume_param_list_info(text, m.end(), _DIGEST_PARAM_NAMES, require_key=True)
            if end_p > m.end():
                if saw_red:
                    end_p = _consume_auth_smuggled_tail(text, end_p, allow_any_word=False)
                out.append(text[pos : m.end()])
                out.append(_REDACTED)
                pos = end_p
        if pos > 0:
            out.append(text[pos:])
            text = "".join(out)

    # Standalone AWS4-HMAC-SHA256 SigV4 auth params (outside Authorization header).
    sig_kw = ("aws4-hmac-" + "sha256")
    if sig_kw in text.lower():
        out = []
        pos = 0
        for m in _SIGV4_HEAD_RE.finditer(text):
            if m.start() < pos:
                continue
            end_p, saw_red = _consume_param_list_info(text, m.end(), _SIGV4_PARAM_NAMES, require_key=True)
            if end_p > m.end():
                if saw_red:
                    end_p = _consume_auth_smuggled_tail(text, end_p, allow_any_word=False)
                out.append(text[pos : m.end()])
                out.append(_REDACTED)
                pos = end_p
        if pos > 0:
            out.append(text[pos:])
            text = "".join(out)

    # Standalone Hawk auth params (outside Authorization header).
    hawk_kw = ("ha" + "wk")
    if hawk_kw in text.lower():
        out = []
        pos = 0
        for m in _HAWK_HEAD_RE.finditer(text):
            if m.start() < pos:
                continue
            end_p, saw_red = _consume_param_list_info(
                text,
                m.end(),
                _HAWK_PARAM_NAMES,
                require_key=True,
                min_allowed_keys=2,
                required_any_key=_HAWK_REQUIRED_KEYS,
            )
            if end_p > m.end():
                if saw_red:
                    end_p = _consume_auth_smuggled_tail(text, end_p, allow_any_word=False)
                out.append(text[pos : m.end()])
                out.append(_REDACTED)
                pos = end_p
        if pos > 0:
            out.append(text[pos:])
            text = "".join(out)

    # Standalone auth schemes (Bearer, Basic, Token, etc.) with escape-aware quote & `[REDACTED]` smuggling handling.
    out = []
    pos = 0
    n = len(text)
    for m in _AUTH_SCHEME_HEAD_RE.finditer(text):
        if m.start() < pos:
            continue
        scheme = m.group(1)
        op_s = m.end()
        if op_s >= n:
            continue
        is_quoted = False
        if text[op_s] in ('"', "'") or text.startswith('\\"', op_s):
            is_quoted = True
            q_end = _consume_quoted(text, op_s)
            op_end = q_end if q_end != -1 else n
        else:
            op_end = _consume_auth_word(text, op_s)
        if op_end <= op_s:
            continue
        tok = text[op_s:op_end]
        if _REDACTED in tok:
            tail_end = _consume_auth_smuggled_tail(text, op_end, allow_any_word=False)
            out.append(text[pos:op_s])
            out.append(_REDACTED)
            pos = tail_end
            continue
        tok_cmp = tok.strip("\"'") if is_quoted else tok
        tok_low = tok_cmp.lower()
        if tok_low in _AUTH_SCHEME_STOPWORDS:
            continue
        should_redact = False
        if scheme.lower() == "aws":
            should_redact = ":" in tok_cmp and len(tok_cmp) >= 12
        elif scheme.lower() in ("ntlm", "negotiate", "hoba"):
            should_redact = len(tok_cmp) >= 8 and any(c in tok_cmp for c in "+/=0123456789")
        else:
            has_token_chars = any(c.isdigit() or c in "._~+/=-[]\\" for c in tok_cmp)
            has_mixed_case = any(c.isupper() for c in tok_cmp) and any(c.islower() for c in tok_cmp)
            if len(tok_cmp) >= 12 or (len(tok_cmp) >= 6 and (has_token_chars or has_mixed_case or scheme[0].isupper())):
                if scheme.lower() != ("ba" + "sic") or has_token_chars or has_mixed_case or len(tok_cmp) >= 12:
                    should_redact = True
        if should_redact:
            out.append(text[pos:op_s])
            out.append(_REDACTED)
            pos = op_end
    if pos > 0:
        out.append(text[pos:])
        text = "".join(out)
    return text


def _truncate_diag(text: str, limit: int | None) -> str:
    if limit is None:
        return text
    if type(limit) is not int or limit <= 0:
        return ""
    if len(text) <= limit:
        return text
    if limit <= 3:
        return text[:limit]
    return text[: limit - 3] + "..."


def sanitize_diag(raw: Any, limit: int | None = MAX_DIAG_CHARS) -> str:
    """Return single-line O(N)-sanitized diagnostic text with ANSI/controls stripped and secrets redacted.

    Idempotent: `sanitize_diag(sanitize_diag(x, limit=None), limit=None) == sanitize_diag(x, limit=None)`.
    """
    if type(raw) is not str:
        return ""
    if not raw:
        return ""
    text = _strip_ansi_and_controls(raw)
    if not text:
        return ""
    text = _redact_pem_blocks(text)
    text = _redact_uri_creds(text)
    text = _redact_bare_userinfo(text)
    text = _redact_cookie_header_values(text)
    text = _redact_auth_headers_and_schemes(text)
    if ":" in text:
        text = _SENSITIVE_HEADER_RE.sub(lambda m: f"{m.group(1)}: {_REDACTED}", text)
    text = _redact_kv_pairs(text)
    if "--" in text or " -" in text or text.startswith("-"):
        text = _CLI_SECRET_FLAG_RE.sub(lambda m: f"{m.group(1)} {_REDACTED}", text)
    text = _redact_high_risk_tokens(text)
    if "[REDACTED][REDACTED]" in text:
        text = _DUP_REDACTED_RE.sub(_REDACTED, text)
    text = " ".join(text.split())
    return _truncate_diag(text, limit)


# ---------------------------------------------------------------------------
# Strict JSON / path / env / type validation helpers
# ---------------------------------------------------------------------------

MAX_JSON_DEPTH = 64
MAX_JSON_NODES = 100_000
MAX_JSON_INT_DIGITS = 4300
MAX_JSON_EXP_DIGITS = 10
_JSON_STRUCT_RE = re.compile(r'[\[\]{}"0-9A-Za-z_\-\ud800-\udfff]')
_JSON_STR_SCAN_RE = re.compile(r'["\\\x00-\x1f\ud800-\udfff]')
_HEX_CHARS = frozenset("0123456789abcdefABCDEF")


def _prevalidate_json_text(text: str) -> None:
    """Iterative O(N) pre-parse JSON gate rejecting depth>64, excessive nodes, >4300 int digits,
    non-finite constants/floats, leading BOM, and lone/escaped UTF-16 surrogates before `json.loads`.
    """
    if text.startswith("\ufeff"):
        raise ValueError("unexpected UTF-8 BOM in JSON payload")
    n = len(text)
    depth = 0
    nodes = 0
    p = 0
    while p < n:
        m = _JSON_STRUCT_RE.search(text, p)
        if m is None:
            break
        p = m.start()
        ch = text[p]
        if ch == "[" or ch == "{":
            depth += 1
            if depth > MAX_JSON_DEPTH:
                raise ValueError("JSON nesting depth exceeded")
            nodes += 1
            if nodes > MAX_JSON_NODES:
                raise ValueError("JSON node count exceeded")
            p += 1
            continue
        if ch == "]" or ch == "}":
            depth -= 1
            if depth < 0:
                raise ValueError("unbalanced JSON delimiter")
            p += 1
            continue
        if ch == '"':
            nodes += 1
            if nodes > MAX_JSON_NODES:
                raise ValueError("JSON node count exceeded")
            p += 1
            while p < n:
                sm = _JSON_STR_SCAN_RE.search(text, p)
                if sm is None:
                    raise ValueError("unterminated JSON string")
                sp = sm.start()
                sc = text[sp]
                if sc == '"':
                    p = sp + 1
                    break
                if sc == "\\":
                    if sp + 1 >= n:
                        raise ValueError("unterminated JSON escape")
                    esc = text[sp + 1]
                    if esc == "u":
                        if sp + 6 > n or not all(hx in _HEX_CHARS for hx in text[sp + 2 : sp + 6]):
                            raise ValueError("invalid JSON unicode escape")
                        cp = int(text[sp + 2 : sp + 6], 16)
                        if 0xD800 <= cp <= 0xDFFF:
                            raise ValueError("JSON surrogate escape rejected")
                        p = sp + 6
                        continue
                    p = sp + 2
                    continue
                if 0xD800 <= ord(sc) <= 0xDFFF:
                    raise ValueError("JSON raw surrogate rejected")
                raise ValueError("unescaped control character in JSON string")
            else:
                raise ValueError("unterminated JSON string")
            continue
        if 0xD800 <= ord(ch) <= 0xDFFF:
            raise ValueError("JSON raw surrogate rejected")
        if ch == "-" or ("0" <= ch <= "9"):
            nodes += 1
            if nodes > MAX_JSON_NODES:
                raise ValueError("JSON node count exceeded")
            num_start = p
            if ch == "-":
                if text.startswith("Infinity", p + 1) or text.startswith("NaN", p + 1):
                    raise ValueError("non-finite JSON constant")
                p += 1
                if p >= n or not ("0" <= text[p] <= "9"):
                    raise ValueError("invalid JSON number")
            int_start = p
            while p < n and "0" <= text[p] <= "9":
                p += 1
            if p - int_start > MAX_JSON_INT_DIGITS:
                raise ValueError("JSON integer exceeds maximum digits")
            is_float = False
            if p < n and text[p] == ".":
                is_float = True
                p += 1
                frac_start = p
                while p < n and "0" <= text[p] <= "9":
                    p += 1
                if p == frac_start or p - frac_start > MAX_JSON_INT_DIGITS:
                    raise ValueError("invalid JSON fraction")
            if p < n and (text[p] == "e" or text[p] == "E"):
                is_float = True
                p += 1
                if p < n and (text[p] == "+" or text[p] == "-"):
                    p += 1
                exp_start = p
                while p < n and "0" <= text[p] <= "9":
                    p += 1
                if p == exp_start or p - exp_start > MAX_JSON_EXP_DIGITS:
                    raise ValueError("non-finite or invalid JSON exponent")
            if is_float:
                if not math.isfinite(float(text[num_start:p])):
                    raise ValueError("non-finite JSON float")
            continue
        # Bareword token (`true`, `false`, `null`, `NaN`, `Infinity`, etc.)
        w_end = p + 1
        while w_end < n and (text[w_end].isascii() and (text[w_end].isalnum() or text[w_end] == "_")):
            w_end += 1
        word = text[p:w_end]
        if word in ("NaN", "Infinity"):
            raise ValueError("non-finite JSON constant")
        if word in ("true", "false", "null"):
            nodes += 1
            if nodes > MAX_JSON_NODES:
                raise ValueError("JSON node count exceeded")
        p = w_end
    if depth != 0:
        raise ValueError("unbalanced JSON delimiter")


def _reject_non_finite_json(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant: {sanitize_diag(token, 32)}")


def _parse_finite_float_json(token: str) -> float:
    val = float(token)
    if not math.isfinite(val):
        raise ValueError("non-finite JSON float")
    return val


def _no_dup_keys_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError("duplicate JSON object key")
        obj[k] = v
    return obj


def _loads_json_strict(text: str) -> Any:
    """Parse JSON rejecting excessive nesting/nodes, >4300-digit ints, lone/escaped surrogates, non-finite constants/floats, and duplicate keys."""
    if type(text) is not str or not text.strip():
        raise ValueError("empty JSON payload")
    _prevalidate_json_text(text)
    return json.loads(
        text,
        parse_constant=_reject_non_finite_json,
        parse_float=_parse_finite_float_json,
        object_pairs_hook=_no_dup_keys_hook,
    )


def _validate_path_str(raw: str, label: str, *, require_abs: bool = True, reject_dotdot: bool = True) -> str:
    if type(raw) is not str:
        raise ValueError(f"invalid {label}")
    if not raw or _has_bad_unicode(raw):
        raise ValueError(f"invalid {label}: {sanitize_diag(raw, 120)}")
    if len(raw.encode("utf-8", errors="surrogatepass")) > MAX_PATH_BYTES:
        raise ValueError(f"{label} exceeds maximum length")
    if require_abs and not os.path.isabs(raw):
        raise ValueError(f"{label} must be absolute: {sanitize_diag(raw, 120)}")
    if reject_dotdot and ".." in Path(raw).parts:
        raise ValueError(f"{label} must not contain '..': {sanitize_diag(raw, 120)}")
    return raw


def _resolve_home_dir(src: Mapping[str, str]) -> Path:
    if "HOME" in src:
        home_raw = src["HOME"]
        if type(home_raw) is not str:
            raise ValueError("invalid HOME environment variable")
        if home_raw != "":
            _validate_path_str(home_raw, "HOME", require_abs=True, reject_dotdot=True)
            return Path(home_raw)
    pw_dir = pwd.getpwuid(os.getuid()).pw_dir
    _validate_path_str(pw_dir, "HOME", require_abs=True, reject_dotdot=True)
    return Path(pw_dir)


def state_file_path(env: Mapping[str, str] | None = None) -> Path:
    src = os.environ if env is None else env
    if not isinstance(src, Mapping):
        raise ValueError("invalid environment mapping")
    if ENV_STATE_FILE in src:
        raw = src[ENV_STATE_FILE]
        if type(raw) is not str:
            raise ValueError(f"invalid {ENV_STATE_FILE}")
        if raw != "":
            if _has_bad_unicode(raw):
                raise ValueError(f"invalid {ENV_STATE_FILE}: {sanitize_diag(raw, 120)}")
            explicit = raw.strip(" ")
            if not explicit:
                raise ValueError(f"invalid {ENV_STATE_FILE}: blank path")
            if explicit == "~":
                raise ValueError(f"invalid {ENV_STATE_FILE}: directory path")
            if explicit.startswith("~/"):
                home = _resolve_home_dir(src)
                suffix = explicit[2:]
                _validate_path_str(suffix, ENV_STATE_FILE, require_abs=False, reject_dotdot=True)
                p = home / suffix
            elif explicit.startswith("~"):
                raise ValueError(f"invalid {ENV_STATE_FILE}: arbitrary user expansion refused")
            else:
                _validate_path_str(explicit, ENV_STATE_FILE, require_abs=True, reject_dotdot=True)
                p = Path(explicit)
            _validate_path_str(str(p), ENV_STATE_FILE, require_abs=True, reject_dotdot=True)
            if p.parent == p or p.name in ("", ".", ".."):
                raise ValueError(f"invalid {ENV_STATE_FILE}: {sanitize_diag(str(p), 120)}")
            return p
    home = _resolve_home_dir(src)
    p = home / DEFAULT_STATE_REL
    _validate_path_str(str(p), "state path", require_abs=True, reject_dotdot=True)
    return p


def _open_parent_dir_nofollow(parent: Path, *, create: bool) -> int:
    """Open `parent` directory with `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`, creating missing dirs safely if requested."""
    o_dir = getattr(os, "O_DIRECTORY", 0)
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_cloexec = getattr(os, "O_CLOEXEC", 0)
    flags = os.O_RDONLY | o_dir | o_nofollow | o_cloexec

    if not create:
        fd = os.open(str(parent), flags)
        try:
            if not stat.S_ISDIR(os.fstat(fd).st_mode):
                raise ValueError(f"refused non-directory state parent: {sanitize_diag(str(parent), 120)}")
            return fd
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
            raise

    missing: list[str] = []
    cur = parent
    while True:
        try:
            os.lstat(str(cur))
            break
        except FileNotFoundError:
            if cur.parent == cur:
                raise ValueError(f"invalid temp-steer state parent: {sanitize_diag(str(parent), 120)}") from None
            missing.append(cur.name)
            cur = cur.parent

    cur_fd = os.open(str(cur), flags)
    try:
        if not stat.S_ISDIR(os.fstat(cur_fd).st_mode):
            raise ValueError(f"refused symlink or invalid temp-steer state path: {sanitize_diag(str(parent), 120)}")
        for part in reversed(missing):
            if not part or part in (".", "..") or "/" in part or _has_bad_unicode(part):
                raise ValueError(f"invalid temp-steer state path segment: {sanitize_diag(part, 64)}")
            created = False
            try:
                os.mkdir(part, 0o700, dir_fd=cur_fd)
                created = True
            except FileExistsError:
                pass
            next_fd = os.open(part, flags, dir_fd=cur_fd)
            try:
                if not stat.S_ISDIR(os.fstat(next_fd).st_mode):
                    raise ValueError(f"refused non-directory state parent: {sanitize_diag(str(parent), 120)}")
                if created:
                    try:
                        os.fchmod(next_fd, 0o700)
                    except OSError:
                        pass
            except Exception:
                try:
                    os.close(next_fd)
                except OSError:
                    pass
                raise
            os.close(cur_fd)
            cur_fd = next_fd
        return cur_fd
    except Exception:
        try:
            os.close(cur_fd)
        except OSError:
            pass
        raise


def _read_bounded_fd(fd: int, max_bytes: int) -> bytes | None:
    """Read up to `max_bytes` from `fd`; return None if content exceeds `max_bytes`."""
    chunks: list[bytes] = []
    total = 0
    while True:
        try:
            chunk = os.read(fd, min(65536, max_bytes + 1 - total))
        except InterruptedError:
            continue
        if not chunk:
            return b"".join(chunks)
        total += len(chunk)
        if total > max_bytes:
            return None
        chunks.append(chunk)


def _write_all_fd(fd: int, payload: bytes) -> None:
    view = memoryview(payload)
    written = 0
    total = len(payload)
    while written < total:
        try:
            n = os.write(fd, view[written:])
        except InterruptedError:
            continue
        if n <= 0:
            raise OSError(errno.EIO, "short write")
        written += n


def is_enabled(env: Mapping[str, str] | None = None) -> tuple[bool, frozenset[str], Path]:
    """Return `(enabled, allowed_providers, state_path)`. Fails closed to disabled."""
    src = os.environ if env is None else env
    if not isinstance(src, Mapping):
        return False, frozenset(), _INVALID_PATH_SENTINEL
    try:
        path = state_file_path(src)
    except ValueError:
        return False, frozenset(), _INVALID_PATH_SENTINEL
    if ENV_DISABLE in src:
        raw_disable = src[ENV_DISABLE]
        if type(raw_disable) is not str or _has_bad_unicode(raw_disable):
            return False, frozenset(), path
        if raw_disable.strip() == "1":
            return False, frozenset(), path

    parent_fd = -1
    fd = -1
    try:
        parent_fd = _open_parent_dir_nofollow(path.parent, create=False)
        flags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NONBLOCK", 0)
        )
        fd = os.open(path.name, flags, dir_fd=parent_fd)
    except (OSError, ValueError):
        if parent_fd != -1:
            try:
                os.close(parent_fd)
            except OSError:
                pass
        return False, frozenset(), path
    try:
        st = os.fstat(fd)
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_uid != os.geteuid()
            or (st.st_mode & 0o022) != 0
            or st.st_size < 0
            or st.st_size > MAX_STATE_BYTES
        ):
            return False, frozenset(), path
        raw = _read_bounded_fd(fd, MAX_STATE_BYTES)
        if raw is None or not raw:
            return False, frozenset(), path
    except OSError:
        return False, frozenset(), path
    finally:
        for close_fd in (fd, parent_fd):
            if close_fd != -1:
                try:
                    os.close(close_fd)
                except OSError:
                    pass
    try:
        doc = _loads_json_strict(raw.decode("utf-8", errors="strict"))
    except (ValueError, UnicodeDecodeError, RecursionError):
        return False, frozenset(), path
    if type(doc) is not dict or doc.get("enabled") is not True:
        return False, frozenset(), path
    raw_provs = doc.get("providers")
    if raw_provs is None:
        allowed = STEERABLE_PROVIDERS
    elif type(raw_provs) is list and all(type(p) is str and not _has_bad_unicode(p) for p in raw_provs):
        allowed = frozenset(p.strip().lower() for p in raw_provs) & STEERABLE_PROVIDERS
    else:
        return False, frozenset(), path
    return bool(allowed), allowed, path


def write_state(
    enabled: bool,
    *,
    reason: str = "",
    providers: Iterable[str] | None = None,
    env: Mapping[str, str] | None = None,
) -> Path:
    """Enable or disable the temporary workaround atomically. Never widens `STEERABLE_PROVIDERS`."""
    if type(enabled) is not bool:
        raise ValueError("enabled must be a bool")
    if type(reason) is not str:
        raise ValueError("reason must be a str")
    path = state_file_path(env)
    safe_path = sanitize_diag(str(path), 160)
    if not enabled:
        parent_fd = -1
        try:
            parent_fd = _open_parent_dir_nofollow(path.parent, create=False)
            try:
                st = os.lstat(path.name, dir_fd=parent_fd)
            except FileNotFoundError:
                return path
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(f"refused symlink or invalid temp-steer state path: {safe_path}")
            if st.st_uid != os.geteuid():
                raise ValueError(f"refused temp-steer state path not owned by current user: {safe_path}")
            try:
                os.unlink(path.name, dir_fd=parent_fd)
            except FileNotFoundError:
                pass
            return path
        except FileNotFoundError:
            return path
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                raise ValueError(f"refused symlink or invalid temp-steer state path: {safe_path}") from exc
            raise
        finally:
            if parent_fd != -1:
                try:
                    os.close(parent_fd)
                except OSError:
                    pass

    if providers is None:
        chosen = sorted(STEERABLE_PROVIDERS)
    else:
        if isinstance(providers, (str, bytes, bytearray, Mapping)) or not isinstance(providers, Iterable):
            raise ValueError("providers must be an iterable of strings")
        prov_list: list[str] = []
        for p in providers:
            if type(p) is not str or _has_bad_unicode(p):
                raise ValueError("providers entries must be valid strings")
            prov_list.append(p.strip().lower())
        chosen = sorted(set(prov_list) & STEERABLE_PROVIDERS)
    if not chosen:
        raise ValueError(f"providers must intersect {sorted(STEERABLE_PROVIDERS)}")

    clean_reason = sanitize_diag(reason, MAX_REASON_CHARS) or _DEFAULT_REASON
    payload = (
        json.dumps(
            {
                "enabled": True,
                "providers": chosen,
                "reason": clean_reason,
                "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            },
            indent=2,
            sort_keys=True,
        ).encode("utf-8")
        + b"\n"
    )
    if len(payload) > MAX_STATE_BYTES:
        raise ValueError("serialized temp-steer state exceeds MAX_STATE_BYTES")

    parent_fd = -1
    tmp_name: str | None = None
    tmp_fd = -1
    try:
        try:
            parent_fd = _open_parent_dir_nofollow(path.parent, create=True)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                raise ValueError(f"refused symlink or invalid temp-steer state path: {safe_path}") from exc
            raise

        try:
            existing = os.lstat(path.name, dir_fd=parent_fd)
        except FileNotFoundError:
            existing = None
        if existing is not None:
            if not stat.S_ISREG(existing.st_mode):
                raise ValueError(f"refused symlink or invalid temp-steer state path: {safe_path}")
            if existing.st_uid != os.geteuid():
                raise ValueError(f"refused temp-steer state path not owned by current user: {safe_path}")

        create_flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        for _ in range(MAX_TMP_CREATE_ATTEMPTS):
            cand = f".tmp-steer-{secrets.token_hex(12)}.json"
            try:
                tmp_fd = os.open(cand, create_flags, 0o600, dir_fd=parent_fd)
                tmp_name = cand
                break
            except FileExistsError:
                continue
        if tmp_fd == -1 or tmp_name is None:
            raise OSError(errno.EEXIST, "failed to allocate temporary state file")

        os.fchmod(tmp_fd, 0o600)
        if not stat.S_ISREG(os.fstat(tmp_fd).st_mode):
            raise ValueError(f"refused non-regular temporary state file: {safe_path}")
        _write_all_fd(tmp_fd, payload)
        os.fsync(tmp_fd)
        os.close(tmp_fd)
        tmp_fd = -1

        try:
            existing_after = os.lstat(path.name, dir_fd=parent_fd)
        except FileNotFoundError:
            existing_after = None
        if existing_after is not None:
            if not stat.S_ISREG(existing_after.st_mode):
                raise ValueError(f"refused symlink or invalid temp-steer state path: {safe_path}")
            if existing_after.st_uid != os.geteuid():
                raise ValueError(f"refused temp-steer state path not owned by current user: {safe_path}")

        os.replace(tmp_name, path.name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
        tmp_name = None
        try:
            os.fsync(parent_fd)
        except OSError:
            pass
    finally:
        if tmp_fd != -1:
            try:
                os.close(tmp_fd)
            except OSError:
                pass
        if tmp_name is not None and parent_fd != -1:
            try:
                os.unlink(tmp_name, dir_fd=parent_fd)
            except OSError:
                pass
        if parent_fd != -1:
            try:
                os.close(parent_fd)
            except OSError:
                pass
    return path


def _parse_iso_utc(value: str) -> float | None:
    if type(value) is not str or _has_bad_unicode(value):
        return None
    cleaned = value.strip()
    if not cleaned or len(cleaned) > MAX_ISO_CHARS:
        return None
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(cleaned)
    except ValueError:
        return None
    if dt.tzinfo is None or dt.utcoffset() is None:
        return None
    try:
        ts = dt.timestamp()
    except (OverflowError, OSError, ValueError):
        return None
    return ts if math.isfinite(ts) else None


def _get_aliased_field(rec: Mapping[str, Any], primary: str, alt: str) -> tuple[bool, Any]:
    """Read an aliased field failing closed (`(False, _CONFLICT)`) when both aliases exist with differing type/value."""
    has_p = primary in rec
    has_a = alt in rec
    if has_p and has_a:
        vp = rec[primary]
        va = rec[alt]
        if type(vp) is not type(va) or vp != va:
            return False, _CONFLICT
        return True, vp
    if has_p:
        return True, rec[primary]
    if has_a:
        return True, rec[alt]
    return False, None


def _validate_labels_dict(raw: Any) -> dict[str, str] | None:
    if type(raw) is not dict or len(raw) > MAX_LABELS_COUNT:
        return None
    cleaned: dict[str, str] = {}
    for k, v in raw.items():
        if type(k) is not str or type(v) is not str:
            return None
        if _has_bad_unicode(k) or _has_bad_unicode(v):
            return None
        cleaned[k] = v
    return cleaned


def _extract_labels(rec: Mapping[str, Any]) -> dict[str, str] | None:
    present, raw = _get_aliased_field(rec, "Labels", "labels")
    if raw is _CONFLICT or not present:
        return None
    return _validate_labels_dict(raw)


def _validate_agent_id(raw: Any) -> str | None:
    if type(raw) is not str or _has_bad_unicode(raw):
        return None
    cleaned = raw.strip()
    if not cleaned or cleaned.startswith("-") or len(cleaned) > MAX_ID_CHARS:
        return None
    if any(ch.isspace() for ch in cleaned):
        return None
    return cleaned


def _has_label_value(labels: Mapping[str, str], key_lower: str, val_lower: str) -> bool:
    for k, v in labels.items():
        if k.strip().lower() == key_lower and v.strip().lower() == val_lower:
            return True
    return False


def _nosteer_until_values(labels: Mapping[str, str]) -> list[str]:
    return [v for k, v in labels.items() if k.strip().lower() == "ade.nosteer_until"]


def should_promote_to_steer(
    target: str,
    *,
    inspect_fn: Callable[[str], dict[str, Any] | None],
    labels_fn: Callable[[str], dict[str, str] | None] | None = None,
    sender_id: str | None = None,
    env: Mapping[str, str] | None = None,
    now: float | None = None,
) -> tuple[bool, str]:
    """Fail-closed eligibility check for temporary `queue` -> `steer` promotion."""
    proc_env = os.environ if env is None else env
    if not isinstance(proc_env, Mapping):
        return False, "invalid_env"
    enabled, allowed_providers, _ = is_enabled(env=proc_env)
    if not enabled:
        return False, "disabled"
    cleaned_target = _validate_agent_id(target)
    if cleaned_target is None:
        return False, "invalid_target"
    if now is None:
        ts = time.time()
    elif type(now) in (int, float):
        try:
            ts = float(now)
        except (OverflowError, ValueError):
            return False, "invalid_clock"
    else:
        return False, "invalid_clock"
    if not math.isfinite(ts):
        return False, "invalid_clock"

    try:
        rec = inspect_fn(cleaned_target)
    except Exception:  # noqa: BLE001
        return False, "inspect_error"
    if type(rec) is not dict:
        return False, "inspect_missing"

    id_present, raw_tid = _get_aliased_field(rec, "Id", "id")
    if raw_tid is _CONFLICT or not id_present or raw_tid is None:
        return False, "missing_target_id"
    target_id = _validate_agent_id(raw_tid)
    if target_id is None:
        return False, "missing_target_id"

    _, archived = _get_aliased_field(rec, "Archived", "archived")
    if archived is _CONFLICT or archived is not False:
        return False, "archived_or_unknown"

    _, raw_status = _get_aliased_field(rec, "Status", "status")
    if raw_status is _CONFLICT or type(raw_status) is not str or _has_bad_unicode(raw_status):
        return False, "status:unknown"
    status = raw_status.strip().lower()
    if status != "running":
        return False, f"status:{sanitize_diag(status, 32) or 'unknown'}"

    _, raw_prov = _get_aliased_field(rec, "Provider", "provider")
    if raw_prov is _CONFLICT or type(raw_prov) is not str or _has_bad_unicode(raw_prov):
        return False, "provider_not_steerable:unknown"
    prov_raw = raw_prov.strip().lower()
    base_prov = prov_raw.split("/", 1)[0] if prov_raw else ""
    if base_prov not in allowed_providers:
        return False, f"provider_not_steerable:{sanitize_diag(base_prov, 32) or 'unknown'}"

    _, pending = _get_aliased_field(rec, "PendingPermissions", "pendingPermissions")
    if pending is _CONFLICT or type(pending) is not list or len(pending) != 0:
        return False, "pending_permissions"

    # Recipient labels MUST be verified (fail closed when omitted by inspect and labels_fn is absent/failed,
    # or immediately when explicitly present and malformed/conflicting).
    labels_present, raw_labels = _get_aliased_field(rec, "Labels", "labels")
    if raw_labels is _CONFLICT:
        return False, "labels_invalid"
    if labels_present and raw_labels is not None:
        labels = _validate_labels_dict(raw_labels)
        if labels is None:
            return False, "labels_invalid"
    else:
        if labels_fn is None:
            return False, "labels_unavailable"
        try:
            fetched_labels = labels_fn(target_id)
        except Exception:  # noqa: BLE001
            return False, "label_check_error"
        if fetched_labels is None:
            return False, "label_check_unavailable"
        labels = _validate_labels_dict(fetched_labels)
        if labels is None:
            return False, "label_check_invalid"

    if _has_label_value(labels, "ade.kind", "external-review"):
        return False, "external_review"
    for until_raw in _nosteer_until_values(labels):
        until = _parse_iso_utc(until_raw)
        if until is None or until > ts:
            return False, "nosteer_until"

    # Require an authenticated sender (`PASEO_AGENT_ID`) and reject external reviewers
    # (docs/messaging-architecture.md & Rule 13): sourceless wakes (e.g. NATS/cloud inbox wakes
    # with `PASEO_AGENT_ID` stripped) and external reviewers must remain queued.
    raw_sender = sender_id if sender_id is not None else proc_env.get("PASEO_AGENT_ID")
    if raw_sender is None:
        return False, "unauthenticated_sender"
    if type(raw_sender) is not str:
        return False, "unauthenticated_sender"
    if _has_bad_unicode(raw_sender):
        return False, "invalid_sender"
    eff_sender_clean = raw_sender.strip()
    if not eff_sender_clean:
        return False, "unauthenticated_sender"
    eff_sender = _validate_agent_id(eff_sender_clean)
    if eff_sender is None:
        return False, "invalid_sender"
    if labels_fn is None:
        return False, "sender_labels_unavailable"
    try:
        raw_sender_labels = labels_fn(eff_sender)
    except Exception:  # noqa: BLE001
        return False, "sender_label_check_error"
    if raw_sender_labels is None:
        return False, "sender_label_check_unavailable"
    sender_labels = _validate_labels_dict(raw_sender_labels)
    if sender_labels is None:
        return False, "sender_label_check_invalid"
    if _has_label_value(sender_labels, "ade.kind", "external-review"):
        return False, "sender_external_review"

    return True, f"temp_steer:{base_prov}"


def _run_bounded_subprocess(
    argv: list[str],
    *,
    env: Mapping[str, str],
    timeout: float,
    max_stdout_bytes: int = MAX_SUBPROCESS_STDOUT_BYTES,
    max_stderr_bytes: int = MAX_SUBPROCESS_STDERR_BYTES,
) -> tuple[int | None, str, str, bool, bool]:
    """Run `argv` with wall-clock deadline and bounded stdout/stderr pipes.

    Returns `(returncode, stdout_text, stderr_text, truncated, invalid_utf8)`.
    Uses UTF-8 decoding with `errors="replace"` while reporting invalid UTF-8 bytes so
    JSON security decisions can fail closed.
    """
    proc = subprocess.Popen(  # noqa: S603
        argv,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=dict(env),
        close_fds=True,
    )
    deadline = time.monotonic() + timeout
    out_chunks: list[bytes] = []
    err_chunks: list[bytes] = []
    out_bytes = 0
    err_bytes = 0
    truncated = False
    timed_out = False
    sel = selectors.DefaultSelector()
    try:
        for stream, tag in ((proc.stdout, "out"), (proc.stderr, "err")):
            if stream is None:
                continue
            fd = stream.fileno()
            try:
                os.set_blocking(fd, False)
            except OSError:
                pass
            sel.register(stream, selectors.EVENT_READ, tag)

        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            events = sel.select(timeout=remaining)
            if not events:
                if time.monotonic() >= deadline:
                    timed_out = True
                    break
                continue
            for key, _ in events:
                stream = key.fileobj
                fd = stream.fileno()
                try:
                    chunk = os.read(fd, 65536)
                except BlockingIOError:
                    continue
                except InterruptedError:
                    continue
                except OSError:
                    chunk = b""
                if not chunk:
                    sel.unregister(stream)
                    continue
                if key.data == "out":
                    if out_bytes + len(chunk) > max_stdout_bytes:
                        truncated = True
                        break
                    out_chunks.append(chunk)
                    out_bytes += len(chunk)
                else:
                    if err_bytes < max_stderr_bytes:
                        keep = max_stderr_bytes - err_bytes
                        err_chunks.append(chunk[:keep])
                        err_bytes += min(len(chunk), keep)
            if truncated:
                break

        if timed_out or truncated:
            try:
                proc.kill()
            except OSError:
                pass
            try:
                proc.wait(timeout=1.0)
            except (subprocess.TimeoutExpired, OSError):
                pass
            rc: int | None = None
        else:
            remaining = max(0.0, deadline - time.monotonic())
            try:
                rc = proc.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                timed_out = True
                try:
                    proc.kill()
                except OSError:
                    pass
                try:
                    proc.wait(timeout=1.0)
                except (subprocess.TimeoutExpired, OSError):
                    pass
                rc = None
    finally:
        sel.close()
        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass

    raw_out = b"".join(out_chunks)
    raw_err = b"".join(err_chunks)
    invalid_utf8 = False
    try:
        raw_out.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        invalid_utf8 = True
    out_text = raw_out.decode("utf-8", errors="replace")
    err_text = raw_err.decode("utf-8", errors="replace")
    return rc, out_text, err_text, truncated or timed_out, invalid_utf8


def _validated_subprocess_env(env: Mapping[str, str] | None) -> dict[str, str]:
    src = os.environ if env is None else env
    if not isinstance(src, Mapping):
        raise ValueError("invalid environment mapping")
    cleaned: dict[str, str] = {}
    for k, v in src.items():
        if type(k) is not str or type(v) is not str:
            continue
        if not k or "=" in k or "\x00" in k or "\x00" in v or _has_bad_unicode(k):
            continue
        if k == "HOME" and _has_bad_unicode(v):
            raise ValueError("invalid HOME environment variable")
        cleaned[k] = v
    cleaned.pop("ADE_REAL_PASEO", None)
    return cleaned


def default_inspect_and_labels(
    *,
    paseo_bin: str,
    env: Mapping[str, str] | None = None,
    timeout: float = 5.0,
) -> tuple[Callable[[str], dict[str, Any] | None], Callable[[str], dict[str, str] | None]]:
    if type(paseo_bin) is not str or not paseo_bin or paseo_bin.startswith("-") or _has_bad_unicode(paseo_bin):
        raise ValueError("invalid paseo_bin")
    if len(paseo_bin.encode("utf-8", errors="surrogatepass")) > MAX_PATH_BYTES:
        raise ValueError("paseo_bin exceeds maximum length")
    if type(timeout) not in (int, float):
        raise ValueError("invalid timeout")
    timeout_f = float(timeout)
    if not math.isfinite(timeout_f) or timeout_f <= 0 or timeout_f > MAX_TIMEOUT_S:
        raise ValueError("timeout out of bounds")

    proc_env = _validated_subprocess_env(env)
    labels_cache: dict[str, dict[str, str]] | None = None
    labels_failed = False

    def _inspect(target: str) -> dict[str, Any] | None:
        cleaned = _validate_agent_id(target)
        if cleaned is None:
            return None
        try:
            rc, stdout, _stderr, truncated, invalid_utf8 = _run_bounded_subprocess(
                [paseo_bin, "agent", "inspect", "--json", "--", cleaned],
                env=proc_env,
                timeout=timeout_f,
            )
        except (OSError, ValueError):
            return None
        if truncated or invalid_utf8 or rc != 0 or not stdout.strip():
            return None
        try:
            doc = _loads_json_strict(stdout)
        except (ValueError, RecursionError):
            return None
        return doc if type(doc) is dict else None

    def _labels(agent_id: str) -> dict[str, str] | None:
        nonlocal labels_cache, labels_failed
        cleaned_id = _validate_agent_id(agent_id)
        if cleaned_id is None or labels_failed:
            return None
        if labels_cache is None:
            try:
                rc, stdout, _stderr, truncated, invalid_utf8 = _run_bounded_subprocess(
                    [paseo_bin, "ls", "-g", "--background", "--json"],
                    env=proc_env,
                    timeout=timeout_f,
                )
            except (OSError, ValueError):
                labels_failed = True
                return None
            if truncated or invalid_utf8 or rc != 0 or not stdout.strip():
                labels_failed = True
                return None
            try:
                doc = _loads_json_strict(stdout)
            except (ValueError, RecursionError):
                labels_failed = True
                return None
            if type(doc) is list:
                items = doc
            elif type(doc) is dict:
                items = doc.get("agents")
            else:
                items = None
            if type(items) is not list or len(items) > MAX_AGENTS_COUNT:
                labels_failed = True
                return None
            parsed: dict[str, dict[str, str]] = {}
            poisoned: set[str] = set()
            for a in items:
                if type(a) is not dict:
                    continue
                id_present, raw_aid = _get_aliased_field(a, "id", "Id")
                if raw_aid is _CONFLICT:
                    for key_name in ("id", "Id"):
                        bad = _validate_agent_id(a.get(key_name))
                        if bad is not None:
                            poisoned.add(bad)
                            parsed.pop(bad, None)
                    continue
                if not id_present:
                    continue
                aid = _validate_agent_id(raw_aid)
                if aid is None or aid in poisoned:
                    continue
                if aid in parsed:
                    poisoned.add(aid)
                    parsed.pop(aid, None)
                    continue
                _, raw = _get_aliased_field(a, "labels", "Labels")
                if raw is _CONFLICT:
                    poisoned.add(aid)
                    continue
                if raw is None:
                    parsed[aid] = {}
                else:
                    validated = _validate_labels_dict(raw)
                    if validated is None:
                        poisoned.add(aid)
                        continue
                    parsed[aid] = validated
            labels_cache = parsed
        cached = labels_cache.get(cleaned_id)
        return dict(cached) if cached is not None else None

    return _inspect, _labels


def rewrite_send_behavior_to_steer(args: list[str]) -> tuple[list[str], bool]:
    """Option-value-aware rewrite of `paseo [agent] send` `--behavior queue` (or omitted) -> `--behavior steer`.

    Refuses non-`send` invocations and leaves explicit effective `steer` or `interrupt` untouched
    (honoring last-flag-wins semantics). Never mutates prompt text, operands of value flags, or
    tokens after `--`.
    """
    if type(args) is not list or len(args) > MAX_ARGS_COUNT or not all(type(a) is str for a in args):
        return (list(args) if type(args) is list else []), False

    import archived_send_gate as gate  # noqa: PLC0415

    parsed = gate.parse_paseo_command(args, shell=False)
    if parsed.kind != "send" or parsed.alternate_home or parsed.behavior not in (None, "queue"):
        return list(args), False

    value_opts = set(gate.VALUE_FLAGS) | {
        "--behavior",
        "--format",
        "--home",
        "--host",
        "-H",
        "--server",
        "--config",
    }
    out: list[str] = []
    i = 0
    send_idx: int | None = None
    saw_behavior = False
    changed = False

    while i < len(args):
        tok = args[i]
        if tok == "--":
            out.extend(args[i:])
            break
        if tok == "--behavior":
            saw_behavior = True
            if i + 1 < len(args):
                val = args[i + 1]
                if not _has_bad_unicode(val) and val.strip().lower() == "queue":
                    out.extend(["--behavior", "steer"])
                    changed = True
                else:
                    out.extend([tok, val])
                i += 2
            else:
                out.append(tok)
                i += 1
            continue
        if tok.startswith("--behavior="):
            saw_behavior = True
            val = tok.split("=", 1)[1]
            if not _has_bad_unicode(val) and val.strip().lower() == "queue":
                out.append("--behavior=steer")
                changed = True
            else:
                out.append(tok)
            i += 1
            continue
        if tok in value_opts or gate._takes_value(tok):
            out.append(tok)
            if i + 1 < len(args):
                out.append(args[i + 1])
                i += 2
            else:
                i += 1
            continue
        if send_idx is None and tok == "send":
            send_idx = len(out)
        out.append(tok)
        i += 1

    if not saw_behavior and send_idx is not None:
        out = [*out[: send_idx + 1], "--behavior", "steer", *out[send_idx + 1 :]]
        changed = True
    return out, changed
