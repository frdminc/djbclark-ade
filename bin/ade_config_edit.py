"""ade_config_edit: comment-preserving atomic scalar set for ADE config TOML.

Pure helper used by ``ade-config set``. Stdlib only. Edits one scalar assignment
in place (or inserts a simple ``key = value`` under an existing/new table header),
then reparses with ``tomllib`` and checks the resulting tree equals the expected
type-aware tree with exactly that path changed.

Does not write unmanaged environment-override sources (ROUTING_POLICY / GATES_TOML).
Does not create ``config/ade.toml`` when absent (that would suppress legacy projection).
Local sets record per-machine choices. Effective-config readers adopt them on
their next load; a set does not prove runtime reload (adoption=recorded-only).
"""
from __future__ import annotations

import contextlib
import copy
import errno
import fcntl
import json
import math
import os
import re
import stat
import tempfile
import time
import tomllib
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

import ade_config as ac
import ade_install_catalog as catalog

ADOPTION_RECORDED_ONLY = "recorded-only"
ADOPTION_NOTE = (
    "local/repo set records the choice in TOML; effective-config readers adopt it "
    "on their next load, but this write does not reload running consumers or "
    "prove runtime adoption"
)

# Safety bounds for file I/O, parsing, path/HOME checks, and diagnostics.
MAX_FILE_BYTES = 8 * 1024 * 1024
MAX_VALUE_BYTES = 1 * 1024 * 1024
MAX_STRING_LEN = 131_072
MAX_ARRAY_ITEMS = 1024
MAX_PATH_LEN = 4096
MAX_HOME_LEN = 4096
MAX_KEY_NAME_LEN = 128
MAX_NEST_DEPTH = 64
MAX_DIAG_CHARS = 4096
MAX_JSON_INT_DIGITS = 64
MAX_TOML_INT = (1 << 63) - 1
MIN_TOML_INT = -(1 << 63)
LOCK_TIMEOUT_SEC = 10.0

# Paths under these roots are refused by the scalar editor (arrays / AoT / selectors).
_REFUSED_ROOTS = frozenset({"service"})
KEY_METADATA_FIELDS = frozenset({"create_url", "verify", "expiry", "notes"})
# W16 (2026-11-12): bounded string-array and choice writes. Anything not listed stays refused.
KEY_ARRAY_FIELDS = frozenset({"verify_argv", "components"})
COMPONENT_ARRAY_FIELDS = frozenset({"install_argv", "update_argv", "probe_argv", "system_argv",
                                    "system_argv_darwin", "system_argv_arch", "platforms"})
JOB_ARRAY_FIELDS = frozenset({"set", "platforms"})
CHOICE_FIELDS = frozenset({"chosen"})
PLATFORM_NAMES = frozenset({"mac", "linux"})
KEY_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
# install row kinds: first path part after ``install`` -> (field allowlist, identity key)
INSTALL_ROWS = {
    "component": (COMPONENT_ARRAY_FIELDS | CHOICE_FIELDS, "id"),
    "jobs": (JOB_ARRAY_FIELDS | CHOICE_FIELDS, "name"),
}

_REDACTED = "[REDACTED]"


def _join(*parts: str) -> str:
    return "".join(parts)


# --- O(N) diagnostic sanitizer ----------------------------------------------------------------

_CTRL_BIDI_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u00ad\u061c\u180e"
    r"\u200b-\u200f\u2028-\u202f\u2060-\u206f\ufeff\ufff9-\ufffb\ud800-\udfff]"
)
_MULTI_BRACKET_REDACTED_RE = re.compile(r"\[+REDACTED\]+")
_REDACTED_TOKEN_RE = re.compile(r"^\[+REDACTED\]+$")
_BASE64_LINE_RE = re.compile(r"^[A-Za-z0-9+/=]{1,256}$")
_SAFE_KV_LEFT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]{0,48}$")
_PORT_RE = re.compile(r"^[0-9]{1,5}$")

_PEM_BEGIN_RE = re.compile(
    _join(
        r"-{5}BEGIN[ ]+[A-Z0-9 ._+-]{0,64}",
        r"(?:PRI", "VATE", r"[ ]+KEY|PGP[ ]+PRI", "VATE", r"[ ]+KEY[ ]+BLOCK|",
        r"SSH2[ ]+ENCRYPTED[ ]+PRI", "VATE", r"[ ]+KEY)-{5}",
    ),
    re.IGNORECASE,
)
_PEM_END_RE = re.compile(
    _join(
        r"-{5}END[ ]+[A-Z0-9 ._+-]{0,64}",
        r"(?:PRI", "VATE", r"[ ]+KEY|PGP[ ]+PRI", "VATE", r"[ ]+KEY[ ]+BLOCK|",
        r"SSH2[ ]+ENCRYPTED[ ]+PRI", "VATE", r"[ ]+KEY)-{5}",
    ),
    re.IGNORECASE,
)
_PPK_HEADER_RE = re.compile(_join(r"Pu", "TTY", r"-User-", "Key", r"-File-[23]:"), re.IGNORECASE)
_PPK_COUNT_RE = re.compile(r"^(?:Public|Private)-Lines:[ \t]*(\d{1,7})\b", re.IGNORECASE)
_PPK_META_RE = re.compile(
    r"^(?:Encryption|Comment|Key-Derivation|Argon2-(?:Memory|Passes|Parallelism|Salt)|"
    r"Public-Lines|Private-Lines|Private-Hash|Private-MAC):",
    re.IGNORECASE,
)
_PPK_SINGLE_FIELD_RE = re.compile(
    r"(?:Private-(?:MAC|Hash)|Argon2-Salt):[ \t]*[A-Za-z0-9+/=_-]{8,}",
    re.IGNORECASE,
)
_PPK_PRIVATE_LINES_INLINE_RE = re.compile(r"Private-Lines:[ \t]*(\d{1,7})", re.IGNORECASE)

_DISCORD_WEBHOOK_RE = re.compile(
    _join(
        r"(https?://(?:(?:ptb|canary)\.)?dis", "cord", r"(?:app)?\.com",
        r"/api/(?:v(?:9|10|\d{1,2})/)?web", "hooks", r"/\d{10,25}/)[A-Za-z0-9_-]{16,}",
    ),
    re.IGNORECASE,
)
_SLACK_WEBHOOK_RE = re.compile(
    _join(
        r"(hooks\.sla", "ck", r"(?:-gov)?\.com/ser", "vices",
        r"/)[A-Za-z0-9_-]{6,}/[A-Za-z0-9_-]{6,}/[A-Za-z0-9_-]{12,}",
    ),
    re.IGNORECASE,
)
_DER_PK_MARKS = ("MII", "MIGH", "MIG2", "MIHu", "MC4CAQAw", "MFkwEwYH", "MHcCAQEE")
_DER_PK_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9+/])(?:",
        r"MI", r"I[A-Za-z0-9+/_-]{48,}={0,2}|",
        r"(?:MC4CAQ", r"Aw|MFkwEw", r"YH|MIGHAg", r"EA|MIG2Ag", r"EA|MIHuAg", r"EA|MHcCAQ", r"EE)",
        r"[A-Za-z0-9+/_-]{36,}={0,2})",
    )
)
_TOKEN_PREFIX_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_])(?:",
        "AGE-SECRET-", "KEY-1[A-Z0-9]{20,}", "|",
        "ey", r"J[A-Za-z0-9_-]{10,}\.ey", r"J[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", "|",
        "github_", "pat_[A-Za-z0-9_]{16,}", "|",
        "(?:gh", "p|gh", "o|gh", "u|gh", "s|gh", "r)_[A-Za-z0-9_]{16,}", "|",
        "(?:gl", "pat|gl", "dt|gl", "rt)-[A-Za-z0-9_-]{16,}", "|",
        "AI", r"za[A-Za-z0-9_-]{20,}", "|",
        "ya", r"29\.[A-Za-z0-9._-]{20,}", "|",
        "(?:AK", "IA|AS", "IA)[A-Z0-9]{16}", "|",
        "xo", "x[baprs]-[A-Za-z0-9-]{16,}", "|",
        "xa", "pp-[A-Za-z0-9-]{16,}", "|",
        "sk", "-[A-Za-z0-9_-]{16,}", "|",
        "hf", "_[A-Za-z0-9]{16,}", "|",
        "(?:sk|rk|pk)_", "(?:live|test)_[A-Za-z0-9]{16,}", "|",
        "np", "m_[A-Za-z0-9]{16,}", "|",
        "py", "pi-[A-Za-z0-9_-]{16,}", "|",
        "SG", r"\.[A-Za-z0-9._-]{20,}", "|",
        "do", "[por]_v1_[A-Za-z0-9]{16,}", "|",
        "lin_", "api_[A-Za-z0-9]{16,}", "|",
        "cf", "[au]t_[A-Za-z0-9_-]{16,}",
        r")",
    )
)

_AUTH_STOPWORDS = frozenset({
    "a", "an", "and", "are", "as", "at", "auth", "authentication", "authorization",
    "bad", "be", "by", "can", "denied", "empty", "end", "error", "expired", "fail",
    "failed", "for", "from", "has", "have", "header", "in", "invalid", "is",
    "missing", "no", "none", "not", "null", "of", "ok", "on", "or", "rejected",
    "required", "scheme", "the", "to", "token", "true", "false", "unauthorized",
    "was", "were", "with",
})

_BOUNDARY_CHARS = frozenset(" \t\n\r\"'([{;,=&")
_TAIL_DELIMS = frozenset(" \t\n\"')]>},;&")
_PCT_DELIMS = ("%26", "%23", "%3b", "%20", "%2526", "%2523", "%253b", "%2520")
_RED_SMUG_BOUNDARY_CHARS = frozenset(" \t\n\r\"'([{;,=:")

_DIGEST_PARAM_KEYS = (
    "username|realm|nonce|uri|qop|nc|cnonce|response|opaque|algorithm|userhash|charset|stale|domain"
)
_DIGEST_PARAM_KEY_RE = re.compile(
    rf"(?:{_DIGEST_PARAM_KEYS})[ \t]*=[ \t]*",
    re.IGNORECASE,
)
_AUTH_SCHEME_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_-])(?:", "Bea", "rer|", "Dig", "est|", "Bas", "ic|", "Tok", "en", r")([ \t]+)"
    ),
    re.IGNORECASE,
)
_HEADER_COLON_RE = re.compile(
    _join(
        r"\b(?:Proxy-", "Author", "ization|", "Author", "ization|",
        "Set-", "Cookie|", "Coo", "kie)([ \t]*[:=][ \t]*)"
    ),
    re.IGNORECASE,
)
_APIKEY_HEADER_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_-])(?:X-Goog-", "Api-Key|", "X-Api-", "Key|",
        "Api-", "Key|", "Api", "Key|", "X-Auth-", "Token|",
        "X-Ovh-", "Application(?:-Key|-Secret)?|",
        "X-Ovh-", "Consumer(?:-Key)?|",
        "X-Ovh-", "App-(?:Key|Secret)|",
        "X-Ovh-", "Signature)([ \t]*[:=][ \t]*|[ \t]+)"
    ),
    re.IGNORECASE,
)
_CLI_LONG_FLAG_RE = re.compile(
    _join(
        r"--(?:oauth2-", "bea", "rer|api-", "key|api", "key|access-", "token|",
        "auth-", "token|refresh-", "token|id-", "token|client-", "secret|",
        "private-", "key|proxy-", "user|author", "ization|bea", "rer|",
        "pass", "word|pass", "wd|pass", "phrase|sec", "ret|tok", "en|",
        "coo", "kie|user)(=[ \t]*|[ \t]+)"
    ),
    re.IGNORECASE,
)
_CLI_SHORT_FLAG_RE = re.compile(r"(?<![A-Za-z0-9_-])(-[uU])([ \t]+|(?=[^\s-]*:))")

_HEADER_ONLY_KEYS = frozenset({
    "authorization", "cookie",
})
_KV_KEY_BASE = _join(
    r"pass", "phrase|pass", "word|pass", "wd|sec", "ret|tok", "en|",
    r"api[-_]?key|creden", "tial|signa", "ture|",
    r"session[-_]?id|sessionid|private[-_]key|access[-_]key|consumer[-_]key|",
    r"application[-_](?:key|secret)|app[-_](?:key|secret)|",
    r"signing[-_](?:key|secret)|encryption[-_]key|master[-_]key|auth[-_]key|ssh[-_]key|",
    r"ovh[-_](?:application|consumer|signature)|",
    r"author", "ization|coo", "kie",
)
_KV_SECRET_PLAIN_RE = re.compile(
    rf"((?:{_KV_KEY_BASE})|(?<![A-Za-z0-9])(?:pass|pwd|pw|tok|jwt))(?:\\{{0,8}}[\"'])?[ \t]*([=:])",
    re.IGNORECASE,
)
_KV_SECRET_PCT_RE = re.compile(
    rf"((?:{_KV_KEY_BASE})|"
    rf"(?:(?<![A-Za-z0-9])|(?<=%3[fF])|(?<=%26)|(?<=%3[bB])|(?<=%20))(?:pass|pwd|pw|tok|jwt))"
    rf"(?:\\{{0,8}}[\"'])?[ \t]*([=:]|%253[dDaA]|%3[dDaA])",
    re.IGNORECASE,
)
_KV_NEEDLES = (
    "pass", "pwd", "pw", "sec", "tok", "key", "cred", "sign",
    "session", "ovh", "author", "coo", "jwt",
)
_KNOWN_URL_SCHEMES = frozenset({
    "http", "https", "ftp", "ftps", "ssh", "git", "git+https", "git+ssh",
    "ws", "wss", "postgres", "postgresql", "mysql", "mariadb", "redis", "rediss",
    "mongodb", "mongodb+srv", "amqp", "amqps", "ldap", "ldaps", "smtp", "smtps",
    "imap", "imaps", "sftp", "scp", "socks4", "socks4a", "socks5", "socks5h",
    "file", "svn", "svn+ssh",
})
_STANDALONE_DBLSLASH_RE = re.compile(r"(?<!:)//[ \t]*(?:=[ \t]*)?")
_PORT_TAIL_RE = re.compile(r"^[0-9]{1,5}(?:[/\s?#\"')\]}>,;]|$)")
_UI_STOP_CHARS = frozenset(" \t\r\n\"'<>)]},;?#")
_UI_STOP_RE = re.compile(r"[ \t\r\n\"'<>)\]},;?#]")


def _strip_escape_sequences(text: str) -> str:
    """Single-pass linear stripper for 7-bit ANSI, ISO-2022, and 8-bit C1 sequences."""
    n = len(text)
    out: list[str] = []
    i = 0
    keep_from = 0
    while i < n:
        ch = text[i]
        if ch == "\x1b":
            if keep_from < i:
                out.append(text[keep_from:i])
            if i + 1 >= n:
                keep_from = n
                break
            nxt = text[i + 1]
            if nxt == "[":
                j = i + 2
                while j < n and 0x30 <= ord(text[j]) <= 0x3F:
                    j += 1
                while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                    j += 1
                if j < n and 0x40 <= ord(text[j]) <= 0x7E:
                    j += 1
                i = j
            elif nxt in "]PX^_":
                j = i + 2
                allow_bel = nxt == "]"
                while j < n:
                    c = text[j]
                    if (allow_bel and c == "\x07") or c == "\x9c":
                        j += 1
                        break
                    if c == "\x1b" and j + 1 < n and text[j + 1] == "\\":
                        j += 2
                        break
                    j += 1
                i = j
            elif nxt in "()*+-./" and i + 2 < n and 0x20 <= ord(text[i + 2]) <= 0x7E:
                i += 3
            elif 0x40 <= ord(nxt) <= 0x5F:
                i += 2
            else:
                i += 1
            keep_from = i
            continue
        code = ord(ch)
        if code in (0x90, 0x98, 0x9B, 0x9D, 0x9E, 0x9F):
            if keep_from < i:
                out.append(text[keep_from:i])
            if code == 0x9B:
                j = i + 1
                while j < n and 0x30 <= ord(text[j]) <= 0x3F:
                    j += 1
                while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                    j += 1
                if j < n and 0x40 <= ord(text[j]) <= 0x7E:
                    j += 1
                i = j
            else:
                j = i + 1
                allow_bel = code == 0x9D
                while j < n:
                    c = text[j]
                    if (allow_bel and c == "\x07") or c == "\x9c":
                        j += 1
                        break
                    if c == "\x1b" and j + 1 < n and text[j + 1] == "\\":
                        j += 2
                        break
                    j += 1
                i = j
            keep_from = i
            continue
        i += 1
    if keep_from < n:
        out.append(text[keep_from:])
    return "".join(out)


def _strip_ansi_and_controls(text: str) -> str:
    if "\r" in text:
        text = text.replace("\r\n", "\n").replace("\r", " ")
    if "\x1b" in text or any(c in text for c in "\x90\x98\x9b\x9d\x9e\x9f"):
        text = _strip_escape_sequences(text)
    if _CTRL_BIDI_RE.search(text):
        text = _CTRL_BIDI_RE.sub("", text)
    if not text.isascii():
        text = "".join(
            ch for ch in text
            if ch in "\n\t" or unicodedata.category(ch) not in {"Cc", "Cf", "Cs", "Zl", "Zp"}
        )
    return text


def _redact_key_blocks(text: str) -> str:
    upper = text.upper()
    has_pem = "-----BEGIN " in upper and ("PRIVATE KEY" in upper or "KEY BLOCK" in upper)
    has_ppk = (
        "PUTTY-USER-KEY-FILE-" in upper
        or "PRIVATE-LINES:" in upper
        or "PRIVATE-MAC:" in upper
        or "PRIVATE-HASH:" in upper
        or "ARGON2-SALT:" in upper
    )
    if not has_pem and not has_ppk:
        return text

    lines = text.split("\n")
    out: list[str] = []
    idx = 0
    total = len(lines)
    while idx < total:
        line = lines[idx]
        pem_m = _PEM_BEGIN_RE.search(line) if has_pem else None
        if pem_m is not None:
            prefix = line[: pem_m.start()]
            rest = line[pem_m.end():]
            end_m = _PEM_END_RE.search(rest)
            if end_m is not None:
                # Single-line or escaped-\n PEM block on one line.
                out.append(prefix + _REDACTED + rest[end_m.end():])
                idx += 1
                continue
            # Multi-line PEM or partial excerpt.
            suffix = ""
            if "\\n" in rest:
                q_end = len(rest)
                for q in ('"', "'"):
                    qp = rest.find(q)
                    if qp != -1 and qp < q_end:
                        q_end = qp
                suffix = rest[q_end:]
                out.append(prefix + _REDACTED + suffix)
                idx += 1
                continue
            idx += 1
            while idx < total:
                em = _PEM_END_RE.search(lines[idx])
                if em is not None:
                    suffix = lines[idx][em.end():]
                    idx += 1
                    break
                idx += 1
            out.append(prefix + _REDACTED + suffix)
            continue

        ppk_m = _PPK_HEADER_RE.search(line) if has_ppk else None
        if ppk_m is not None:
            prefix = line[: ppk_m.start()]
            rest = line[ppk_m.end():]
            if "\\n" in rest:
                mac_m = _PPK_SINGLE_FIELD_RE.search(rest)
                end_pos = mac_m.end() if mac_m is not None else len(rest)
                if mac_m is None:
                    for q in ('"', "'"):
                        qp = rest.find(q)
                        if qp != -1 and qp < end_pos:
                            end_pos = qp
                out.append(prefix + _REDACTED + rest[end_pos:])
                idx += 1
                continue
            expected_lines = 0
            seen_private = False
            idx += 1
            while idx < total:
                cur = lines[idx]
                stripped = cur.strip()
                if not stripped:
                    break
                cnt_m = _PPK_COUNT_RE.match(stripped)
                if cnt_m is not None:
                    expected_lines = min(int(cnt_m.group(1)), total - idx)
                    if stripped.lower().startswith("private-lines:"):
                        seen_private = True
                    idx += 1
                    continue
                if _PPK_META_RE.match(stripped):
                    idx += 1
                    if stripped.lower().startswith(("private-mac:", "private-hash:")):
                        break
                    continue
                if expected_lines > 0 and _BASE64_LINE_RE.match(stripped):
                    expected_lines -= 1
                    idx += 1
                    continue
                if _BASE64_LINE_RE.match(stripped) and (seen_private or expected_lines > 0):
                    idx += 1
                    continue
                break
            out.append(prefix + _REDACTED)
            continue

        if has_ppk:
            pl_m = _PPK_PRIVATE_LINES_INLINE_RE.match(line.strip())
            if pl_m is not None:
                expected_lines = min(int(pl_m.group(1)), total - idx)
                idx += 1
                while idx < total:
                    cur = lines[idx].strip()
                    if not cur:
                        break
                    if expected_lines > 0 and _BASE64_LINE_RE.match(cur):
                        expected_lines -= 1
                        idx += 1
                        continue
                    if _PPK_META_RE.match(cur):
                        idx += 1
                        if cur.lower().startswith(("private-mac:", "private-hash:")):
                            break
                        continue
                    break
                out.append(_REDACTED)
                continue
            if _PPK_SINGLE_FIELD_RE.search(line):
                line = _PPK_SINGLE_FIELD_RE.sub(_REDACTED, line)

        out.append(line)
        idx += 1
    return "\n".join(out)


def _redact_webhooks_and_tokens(text: str) -> str:
    lower = text.lower()
    if "webhooks/" in lower:
        text = _DISCORD_WEBHOOK_RE.sub(r"\1" + _REDACTED, text)
    if "hooks.slack" in lower:
        text = _SLACK_WEBHOOK_RE.sub(r"\1" + _REDACTED, text)
    if any(mark in text for mark in _DER_PK_MARKS):
        text = _DER_PK_RE.sub(_REDACTED, text)
    if any(
        mark in text
        for mark in ("-", "_", "AIza", "ya29.", "AKIA", "ASIA", "eyJ", "SG.")
    ):
        text = _TOKEN_PREFIX_RE.sub(_REDACTED, text)
    return text


def _token_end(text: str, start: int, *, stop_at_pct: bool) -> int:
    if start < len(text) and text[start] == "[":
        rm = _MULTI_BRACKET_REDACTED_RE.match(text, start)
        if rm is not None:
            return rm.end()
    n = len(text)
    i = start
    while i < n:
        ch = text[i]
        if ch in _TAIL_DELIMS:
            break
        if stop_at_pct and ch == "%":
            seg = text[i : i + 5].lower()
            if seg[:3] in _PCT_DELIMS or seg in _PCT_DELIMS:
                break
        i += 1
    return i


def _consume_secret_tail(
    text: str,
    start: int,
    *,
    stop_at_url: bool = True,
    stop_at_flag: bool = True,
    stop_at_pct: bool = False,
    stop_at_kv: bool = True,
    stop_at_header: bool = True,
    require_redacted_for_more: bool = False,
    allow_colon_first: bool = False,
) -> tuple[int, int]:
    """Consume secret value / chained [REDACTED] tails monotonically. Returns (end, tokens_consumed)."""
    n = len(text)
    pos = start
    consumed = 0
    saw_redacted = False
    while pos < n:
        p = pos
        while p < n and text[p] in " \t":
            p += 1
        if p >= n or text[p] in "\n\"')]>},;&":
            break
        if stop_at_pct and text[p] == "%":
            seg = text[p : p + 5].lower()
            if seg[:3] in _PCT_DELIMS or seg in _PCT_DELIMS:
                break
        if text[p] == "[":
            rm = _MULTI_BRACKET_REDACTED_RE.match(text, p)
            if rm is not None:
                saw_redacted = True
                consumed += 1
                pos = rm.end()
                continue
        tok_end = _token_end(text, p, stop_at_pct=stop_at_pct)
        if tok_end == p:
            break
        tok = text[p:tok_end]
        if _REDACTED_TOKEN_RE.match(tok):
            saw_redacted = True
            consumed += 1
            pos = tok_end
            continue
        if consumed > 0 and require_redacted_for_more and not saw_redacted:
            break
        lower_tok = tok.lower()
        if stop_at_url and (lower_tok.startswith("http://") or lower_tok.startswith("https://")):
            break
        if stop_at_flag and consumed > 0 and tok.startswith("-") and len(tok) > 1:
            break
        if (
            stop_at_header
            and (consumed > 0 or not allow_colon_first)
            and tok.endswith(":")
            and len(tok) > 1
            and _SAFE_KV_LEFT_RE.match(tok[:-1])
        ):
            break
        if stop_at_kv and "=" in tok and (
            not tok.endswith("=") or (tok_end < n and text[tok_end] in "\"'")
        ):
            left = tok.split("=", 1)[0]
            if _SAFE_KV_LEFT_RE.match(left):
                break
        if lower_tok in _AUTH_STOPWORDS:
            break
        consumed += 1
        pos = tok_end
        if stop_at_pct and consumed >= 1 and not saw_redacted:
            break
    return pos, consumed


def _consume_digest_params(text: str, start: int) -> int:
    n = len(text)
    pos = start
    count = 0
    while pos < n:
        p = pos
        while p < n and text[p] in " \t,;":
            p += 1
        m = _DIGEST_PARAM_KEY_RE.match(text, p)
        if m is None:
            break
        vp = m.end()
        n_bs = 0
        while vp + n_bs < n and text[vp + n_bs] == "\\":
            n_bs += 1
        q_idx = vp + n_bs
        if q_idx < n and text[q_idx] in "\"'":
            end_q = _find_escaped_quote_end(text, q_idx + 1, text[q_idx], n_bs)
            if end_q == -1:
                break
            pos = end_q + n_bs + 1
        else:
            end_v = vp
            while end_v < n and text[end_v] not in " \t\r\n,;\"')]>":
                end_v += 1
            if end_v == vp:
                break
            pos = end_v
        count += 1
    return pos if count > 0 else start


def _consume_digest_value(
    text: str,
    start: int,
    *,
    next_dclose: int = -2,
    next_nl: int = -2,
) -> tuple[int, int, int]:
    """Consume RFC 7616 Digest params with optional surrounding [[...]] brackets in O(N)."""
    n = len(text)
    open_bracks = 0
    q = start
    while q < n and (text[q] == "[" or (open_bracks > 0 and text[q] in " \t")):
        if text[q] == "[":
            open_bracks += 1
        q += 1
    d_end = _consume_digest_params(text, q)
    if d_end > q:
        end_pos = d_end
        if open_bracks > 0:
            cur = d_end
            while cur < n and text[cur] in "] \t":
                if text[cur] == "]":
                    cur += 1
                    end_pos = cur
                else:
                    cur += 1
            if end_pos > d_end:
                return end_pos, next_dclose, next_nl
        else:
            return end_pos, next_dclose, next_nl
    if open_bracks >= 2:
        close_floor = d_end if d_end > q else q
        if next_dclose != -1 and next_dclose < close_floor:
            next_dclose = text.find("]]", close_floor)
        if next_dclose != -1:
            if next_nl != -1 and next_nl < close_floor:
                next_nl = text.find("\n", close_floor)
            if next_nl == -1 or next_dclose < next_nl:
                end_pos = next_dclose + 2
                while end_pos < n and text[end_pos] == "]":
                    end_pos += 1
                return end_pos, next_dclose, next_nl
    if d_end > q:
        return d_end, next_dclose, next_nl
    return start, next_dclose, next_nl


def _redact_headers_and_auth(text: str) -> str:
    n = len(text)
    if n == 0:
        return text

    # Colon/equals headers (Authorization, Proxy-Authorization, Cookie, Set-Cookie).
    lower = text.lower()
    if any(k in lower for k in ("authorization", "cookie")):
        out: list[str] = []
        emitted = 0
        next_dclose = -2
        next_nl = -2
        for m in _HEADER_COLON_RE.finditer(text):
            if m.start() < emitted:
                continue
            prefix_lower = m.group(0).lower()
            val_start = m.end()
            if "authorization" in prefix_lower:
                scheme_m = _AUTH_SCHEME_RE.match(text, val_start)
                if scheme_m is not None:
                    scheme_word = text[val_start : scheme_m.end(0) - len(scheme_m.group(1))]
                    scheme_lower = scheme_word.lower()
                    if scheme_lower == "digest":
                        d_end, next_dclose, next_nl = _consume_digest_value(
                            text, scheme_m.end(), next_dclose=next_dclose, next_nl=next_nl
                        )
                        if d_end > scheme_m.end():
                            end_pos, _ = _consume_secret_tail(
                                text, d_end, stop_at_url=True, stop_at_flag=True,
                                stop_at_kv=True, stop_at_header=True,
                            )
                            d_end2, next_dclose, next_nl = _consume_digest_value(
                                text, end_pos, next_dclose=next_dclose, next_nl=next_nl
                            )
                            if d_end2 > end_pos:
                                end_pos = d_end2
                            out.append(text[emitted : scheme_m.end()] + _REDACTED)
                            emitted = end_pos
                            continue
                    end_pos, cnt = _consume_secret_tail(
                        text, scheme_m.end(), stop_at_url=True, stop_at_flag=True,
                        stop_at_kv=True,
                    )
                    if cnt > 0:
                        if scheme_lower == "digest":
                            d_end, next_dclose, next_nl = _consume_digest_value(
                                text, end_pos, next_dclose=next_dclose, next_nl=next_nl
                            )
                            if d_end > end_pos:
                                end_pos = d_end
                        out.append(text[emitted : scheme_m.end()] + _REDACTED)
                        emitted = end_pos
                        continue
            # Cookie / Set-Cookie / unschemed Authorization: consume until header terminator.
            p = val_start
            while p < n and text[p] not in "\n\"')]>}":
                if "authorization" in prefix_lower and text[p] in ",;":
                    break
                p += 1
            while p > val_start and text[p - 1] in " \t":
                p -= 1
            if p > val_start:
                out.append(text[emitted:val_start] + _REDACTED)
                emitted = p
        if emitted:
            out.append(text[emitted:])
            text = "".join(out)
            n = len(text)
            lower = text.lower()

    # No-colon / colon API-key & OVH headers.
    if any(k in lower for k in ("api-key", "apikey", "x-auth-token", "x-ovh-")):
        out = []
        emitted = 0
        for m in _APIKEY_HEADER_RE.finditer(text):
            if m.start() < emitted:
                continue
            end_pos, cnt = _consume_secret_tail(
                text, m.end(), stop_at_url=True, stop_at_flag=True,
                stop_at_kv=True, stop_at_header=True,
            )
            if cnt > 0:
                out.append(text[emitted : m.end()] + _REDACTED)
                emitted = end_pos
        if emitted:
            out.append(text[emitted:])
            text = "".join(out)
            n = len(text)
            lower = text.lower()

    # Standalone auth schemes (Bearer / Digest / Basic / Token).
    if any(k in lower for k in ("bearer", "digest", "basic", "token")):
        out = []
        emitted = 0
        search_pos = 0
        next_dclose = -2
        next_nl = -2
        while search_pos < n:
            m = _AUTH_SCHEME_RE.search(text, search_pos)
            if m is None:
                break
            scheme_word = m.group(0)[: -len(m.group(1))]
            scheme_lower = scheme_word.lower()
            if scheme_lower == "digest":
                d_end, next_dclose, next_nl = _consume_digest_value(
                    text, m.end(), next_dclose=next_dclose, next_nl=next_nl
                )
                if d_end > m.end():
                    end_pos, _ = _consume_secret_tail(
                        text, d_end, stop_at_url=True, stop_at_flag=True,
                        stop_at_kv=True, stop_at_header=True,
                    )
                    d_end2, next_dclose, next_nl = _consume_digest_value(
                        text, end_pos, next_dclose=next_dclose, next_nl=next_nl
                    )
                    if d_end2 > end_pos:
                        end_pos = d_end2
                    out.append(text[emitted : m.end()] + _REDACTED)
                    emitted = end_pos
                    search_pos = end_pos
                    continue
                # Digest [REDACTED] <S> / Digest [[REDACTED]] <S> / Digest [REDACTED] response="..."
                peek_end = _token_end(text, m.end(), stop_at_pct=False)
                if not _REDACTED_TOKEN_RE.match(text[m.end() : peek_end]):
                    search_pos = m.end()
                    continue
            elif scheme_lower in ("basic", "token"):
                peek_end = _token_end(text, m.end(), stop_at_pct=False)
                peek_tok = text[m.end() : peek_end]
                if not _REDACTED_TOKEN_RE.match(peek_tok):
                    if peek_tok.lower() in _AUTH_STOPWORDS:
                        search_pos = m.end()
                        continue
                    if scheme_lower == "token" and not (
                        scheme_word in ("Token", "TOKEN")
                        or len(peek_tok) >= 16
                        or any(c.isdigit() or c in "_-." for c in peek_tok)
                    ):
                        search_pos = m.end()
                        continue
            end_pos, cnt = _consume_secret_tail(
                text, m.end(), stop_at_url=True, stop_at_flag=True,
                stop_at_kv=True, stop_at_header=True,
            )
            if cnt > 0:
                if scheme_lower == "digest":
                    d_end, next_dclose, next_nl = _consume_digest_value(
                        text, end_pos, next_dclose=next_dclose, next_nl=next_nl
                    )
                    if d_end > end_pos:
                        end_pos = d_end
                out.append(text[emitted : m.end()] + _REDACTED)
                emitted = end_pos
                search_pos = end_pos
            else:
                search_pos = m.end()
        if emitted:
            out.append(text[emitted:])
            text = "".join(out)
    return text


def _redact_cli_flags(text: str) -> str:
    if "-" not in text:
        return text
    n = len(text)
    out: list[str] = []
    emitted = 0
    for m in _CLI_LONG_FLAG_RE.finditer(text):
        if m.start() < emitted:
            continue
        if m.start() > 0 and text[m.start() - 1] not in _BOUNDARY_CHARS:
            continue
        p = m.end()
        is_user_flag = m.group(0).lower().startswith(("--user", "--proxy-user"))
        if p < n and text[p] in "\"'":
            q = text[p]
            end_q = text.find(q, p + 1)
            if end_q != -1:
                if is_user_flag and end_q + 1 < n and text[end_q + 1] == ":":
                    tail_end, _ = _consume_secret_tail(
                        text, end_q + 2, stop_at_url=True, stop_at_flag=True,
                        stop_at_kv=True, stop_at_header=True,
                    )
                    out.append(text[emitted : m.end()] + _REDACTED)
                    emitted = tail_end if tail_end > end_q + 2 else end_q + 2
                    continue
                out.append(text[emitted : p + 1] + _REDACTED + q)
                emitted = end_q + 1
                continue
        end_pos, cnt = _consume_secret_tail(
            text, p, stop_at_url=True, stop_at_flag=True,
            stop_at_kv=True, stop_at_header=True, allow_colon_first=is_user_flag,
        )
        if cnt > 0:
            out.append(text[emitted : m.end()] + _REDACTED)
            emitted = end_pos
    if emitted:
        out.append(text[emitted:])
        text = "".join(out)
        n = len(text)

    out = []
    emitted = 0
    for m in _CLI_SHORT_FLAG_RE.finditer(text):
        if m.start() < emitted:
            continue
        if m.start() > 0 and text[m.start() - 1] not in _BOUNDARY_CHARS:
            continue
        sep = m.group(2)
        p = m.end()
        if sep == "":
            # Attached -uuser:pass or -Uuser:pass
            end_pos = _token_end(text, p, stop_at_pct=False)
            if end_pos > p:
                out.append(text[emitted : m.end(1)] + " " + _REDACTED)
                emitted = end_pos
            continue
        if p < n and text[p] in "\"'":
            q = text[p]
            end_q = text.find(q, p + 1)
            if end_q != -1:
                if end_q + 1 < n and text[end_q + 1] == ":":
                    tail_end, _ = _consume_secret_tail(
                        text, end_q + 2, stop_at_url=True, stop_at_flag=True,
                        stop_at_kv=True, stop_at_header=True,
                    )
                    out.append(text[emitted : m.end()] + _REDACTED)
                    emitted = tail_end if tail_end > end_q + 2 else end_q + 2
                    continue
                out.append(text[emitted : p + 1] + _REDACTED + q)
                emitted = end_q + 1
                continue
        end_pos, cnt = _consume_secret_tail(
            text, p, stop_at_url=True, stop_at_flag=True,
            stop_at_kv=True, stop_at_header=True, allow_colon_first=True,
        )
        if cnt > 0:
            out.append(text[emitted : m.end()] + _REDACTED)
            emitted = end_pos
    if emitted:
        out.append(text[emitted:])
        text = "".join(out)
    return text


def _is_colon_sep(lower: str, pos: int) -> int:
    ch = lower[pos]
    if ch == ":":
        return 1
    if ch == "%":
        if lower.startswith("%3a", pos):
            return 3
        if lower.startswith("%253a", pos):
            return 5
    return 0


def _is_slash_sep(lower: str, pos: int) -> int:
    ch = lower[pos]
    if ch == "/":
        return 1
    if ch == "%":
        if lower.startswith("%2f", pos):
            return 3
        if lower.startswith("%252f", pos):
            return 5
    return 0


def _match_redacted_left(text: str, end_excl: int, floor: int) -> int:
    """If text[..end_excl] ends with [+REDACTED]+ above floor, return its start index else -1."""
    if end_excl <= floor or text[end_excl - 1] != "]":
        return -1
    rb = text.rfind("[", floor, end_excl)
    if rb == -1:
        return -1
    while rb > floor and text[rb - 1] == "[":
        rb -= 1
    if _REDACTED_TOKEN_RE.match(text[rb:end_excl]):
        return rb
    return -1


def _redact_userinfo(text: str) -> str:
    """Strictly O(N) redaction of raw and 1x/2x pct-encoded URI and bare userinfo."""
    has_pct = "%" in text
    next_at = text.find("@")
    next_p40 = text.find("%40") if has_pct else -1
    next_p2540 = text.find("%2540") if has_pct else -1
    if next_at == -1 and next_p40 == -1 and next_p2540 == -1:
        return text

    n = len(text)
    lower = text.lower() if has_pct else text
    out: list[str] = []
    emitted = 0
    cursor = 0
    scan_floor = 0
    next_stop = -2  # -2 = uncomputed, -1 = no stop char left in text

    while cursor < n:
        if next_at != -1 and next_at < cursor:
            next_at = text.find("@", cursor)
        if has_pct:
            if next_p40 != -1 and next_p40 < cursor:
                next_p40 = text.find("%40", cursor)
            if next_p2540 != -1 and next_p2540 < cursor:
                next_p2540 = text.find("%2540", cursor)
            at_pos = next_at
            at_len = 1
            if next_p40 != -1 and (at_pos == -1 or next_p40 < at_pos):
                at_pos = next_p40
                at_len = 3
            if next_p2540 != -1 and (at_pos == -1 or next_p2540 < at_pos):
                at_pos = next_p2540
                at_len = 5
        else:
            at_pos = next_at
            at_len = 1
        if at_pos == -1:
            break

        after_pos = at_pos + at_len
        is_bare_at_slash = after_pos < n and (
            lower[after_pos] == "/" or (has_pct and bool(_is_slash_sep(lower, after_pos)))
        )
        # O(1) fast path for repeated bare "@" tokens with nothing preceding them.
        if at_pos == scan_floor and not is_bare_at_slash:
            cursor = after_pos
            scan_floor = after_pos
            continue

        # Scan backward from at_pos to scan_floor (strictly monotonic => O(N) total).
        start = at_pos
        seen_colon = False
        colon_pos = -1
        seen_slash = False
        scheme_end = -1
        prev_was_space = False
        saw_redacted_before = False
        saw_slash_before_redacted = False
        redacted_start = -1
        saw_nonscheme_slash_since_scheme = False
        last_slash_end = -1
        i = at_pos - 1
        # C-speed fast jump across long plain runs when '%' and ']' are absent.
        if not has_pct and at_pos - scan_floor > 64:
            stop_idx = -1
            for sc in _UI_STOP_CHARS:
                sp = text.rfind(sc, scan_floor, at_pos)
                if sp > stop_idx:
                    stop_idx = sp
            if stop_idx >= scan_floor and text[stop_idx] not in " \t":
                local_floor = stop_idx + 1
            else:
                local_floor = scan_floor
            c_idx = text.rfind(":", local_floor, at_pos)
            s_idx = text.rfind("/", local_floor, at_pos)
            if stop_idx < scan_floor and c_idx == -1 and s_idx == -1:
                start = local_floor
                i = local_floor - 1
            elif stop_idx < scan_floor:
                i = c_idx if c_idx > s_idx else s_idx
                start = local_floor
        while i >= scan_floor:
            ch = lower[i]
            if ch in "\"'<>},;?#\r\n":
                break
            if ch == "]":
                rb = _match_redacted_left(text, i + 1, scan_floor)
                if rb != -1:
                    saw_redacted_before = True
                    redacted_start = rb
                    start = rb
                    i = rb - 1
                    continue
                break
            if ch == ")":
                break
            if ch in " \t":
                j = i
                while j >= scan_floor and lower[j] in " \t":
                    j -= 1
                if j >= scan_floor:
                    rb = _match_redacted_left(text, j + 1, scan_floor)
                    if rb != -1:
                        saw_redacted_before = True
                        redacted_start = rb
                        prev_was_space = True
                        start = rb
                        i = rb - 1
                        continue
                    if j >= scan_floor + 2 and lower[j - 2 : j + 1] == "://":
                        if scheme_end == -1 or not saw_nonscheme_slash_since_scheme:
                            scheme_end = j + 1
                        saw_nonscheme_slash_since_scheme = False
                        prev_was_space = True
                        start = j - 2
                        i = j - 3
                        continue
                    if has_pct and j >= scan_floor + 8 and lower[j - 8 : j + 1] == "%3a%2f%2f":
                        if scheme_end == -1 or not saw_nonscheme_slash_since_scheme:
                            scheme_end = j + 1
                        saw_nonscheme_slash_since_scheme = False
                        prev_was_space = True
                        start = j - 8
                        i = j - 9
                        continue
                    if has_pct and j >= scan_floor + 14 and lower[j - 14 : j + 1] == "%253a%252f%252f":
                        if scheme_end == -1 or not saw_nonscheme_slash_since_scheme:
                            scheme_end = j + 1
                        saw_nonscheme_slash_since_scheme = False
                        prev_was_space = True
                        start = j - 14
                        i = j - 15
                        continue
                    if lower[j] == ":":
                        seen_colon = True
                        colon_pos = j
                        prev_was_space = True
                        start = j
                        i = j - 1
                        continue
                    if has_pct and j >= scan_floor + 2 and lower[j - 2 : j + 1] == "%3a":
                        seen_colon = True
                        colon_pos = j - 2
                        prev_was_space = True
                        start = j - 2
                        i = j - 3
                        continue
                    if has_pct and j >= scan_floor + 4 and lower[j - 4 : j + 1] == "%253a":
                        seen_colon = True
                        colon_pos = j - 4
                        prev_was_space = True
                        start = j - 4
                        i = j - 5
                        continue
                    if lower[j] in "/f":
                        # Bridge "[REDACTED] / <S>@" and ": / <S>@" (plus pct-encoded variants).
                        k = j
                        while k >= scan_floor:
                            if lower[k] == "/":
                                k -= 1
                            elif has_pct and k >= scan_floor + 2 and lower[k - 2 : k + 1] == "%2f":
                                k -= 3
                            elif has_pct and k >= scan_floor + 4 and lower[k - 4 : k + 1] == "%252f":
                                k -= 5
                            elif lower[k] in " \t":
                                k -= 1
                            else:
                                break
                        rb = _match_redacted_left(text, k + 1, scan_floor)
                        if rb != -1:
                            saw_redacted_before = True
                            redacted_start = rb
                            prev_was_space = True
                            start = rb
                            i = rb - 1
                            continue
                        if k >= scan_floor and lower[k] == ":":
                            seen_slash = True
                            seen_colon = True
                            colon_pos = k
                            prev_was_space = True
                            start = k
                            i = k - 1
                            continue
                        if has_pct and k >= scan_floor + 2 and lower[k - 2 : k + 1] == "%3a":
                            seen_slash = True
                            seen_colon = True
                            colon_pos = k - 2
                            prev_was_space = True
                            start = k - 2
                            i = k - 3
                            continue
                        if has_pct and k >= scan_floor + 4 and lower[k - 4 : k + 1] == "%253a":
                            seen_slash = True
                            seen_colon = True
                            colon_pos = k - 4
                            prev_was_space = True
                            start = k - 4
                            i = k - 5
                            continue
                    if is_bare_at_slash and i == at_pos - 1:
                        prev_was_space = True
                        start = j
                        i = j
                        continue
                break
            if ch == "/" and i >= scan_floor + 1 and lower[i - 1] == "/":
                if i >= scan_floor + 2 and lower[i - 2] == "/":
                    seen_slash = True
                    if saw_redacted_before:
                        saw_slash_before_redacted = True
                    if last_slash_end == -1:
                        last_slash_end = i + 1
                    start = i
                    i -= 1
                    continue
                if i >= scan_floor + 2 and lower[i - 2] == ":":
                    if scheme_end == -1 or not saw_nonscheme_slash_since_scheme:
                        scheme_end = i + 1
                    saw_nonscheme_slash_since_scheme = False
                    start = i - 2
                    i -= 3
                    continue
                if i - 2 < scan_floor or lower[i - 2] in " \t\n\r\"'<>)]},;?#(":
                    bridged_colon = False
                    if i - 2 >= scan_floor and lower[i - 2] in " \t":
                        bp = i - 2
                        while bp >= scan_floor and lower[bp] in " \t":
                            bp -= 1
                        if bp >= scan_floor and lower[bp] == ":":
                            seen_slash = True
                            seen_colon = True
                            colon_pos = bp
                            start = bp
                            i = bp - 1
                            bridged_colon = True
                        elif has_pct and bp >= scan_floor + 2 and lower[bp - 2 : bp + 1] == "%3a":
                            seen_slash = True
                            seen_colon = True
                            colon_pos = bp - 2
                            start = bp - 2
                            i = bp - 3
                            bridged_colon = True
                        elif has_pct and bp >= scan_floor + 4 and lower[bp - 4 : bp + 1] == "%253a":
                            seen_slash = True
                            seen_colon = True
                            colon_pos = bp - 4
                            start = bp - 4
                            i = bp - 5
                            bridged_colon = True
                    if bridged_colon:
                        continue
                    if scheme_end == -1:
                        scheme_end = i + 1
                        saw_nonscheme_slash_since_scheme = False
                        start = i - 1
                        i -= 2
                        continue
                seen_slash = True
                saw_nonscheme_slash_since_scheme = True
                if saw_redacted_before:
                    saw_slash_before_redacted = True
                if last_slash_end == -1:
                    last_slash_end = i + 1
                start = i
                i -= 1
                continue
            if has_pct:
                if ch == "f" and i >= scan_floor + 8 and lower[i - 8 : i + 1] == "%3a%2f%2f":
                    if scheme_end == -1 or not saw_nonscheme_slash_since_scheme:
                        scheme_end = i + 1
                    saw_nonscheme_slash_since_scheme = False
                    start = i - 8
                    i -= 9
                    continue
                if ch == "f" and i >= scan_floor + 14 and lower[i - 14 : i + 1] == "%253a%252f%252f":
                    if scheme_end == -1 or not saw_nonscheme_slash_since_scheme:
                        scheme_end = i + 1
                    saw_nonscheme_slash_since_scheme = False
                    start = i - 14
                    i -= 15
                    continue
                if ch == "a" and i >= scan_floor + 2 and lower[i - 2 : i + 1] == "%3a":
                    seen_colon = True
                    colon_pos = i - 2
                    start = i - 2
                    i -= 3
                    continue
                if ch == "a" and i >= scan_floor + 4 and lower[i - 4 : i + 1] == "%253a":
                    seen_colon = True
                    colon_pos = i - 4
                    start = i - 4
                    i -= 5
                    continue
                if ch == "f" and i >= scan_floor + 2 and lower[i - 2 : i + 1] == "%2f":
                    seen_slash = True
                    saw_nonscheme_slash_since_scheme = True
                    if saw_redacted_before:
                        saw_slash_before_redacted = True
                    if last_slash_end == -1:
                        last_slash_end = i + 1
                    start = i - 2
                    i -= 3
                    continue
                if ch == "f" and i >= scan_floor + 4 and lower[i - 4 : i + 1] == "%252f":
                    seen_slash = True
                    saw_nonscheme_slash_since_scheme = True
                    if saw_redacted_before:
                        saw_slash_before_redacted = True
                    if last_slash_end == -1:
                        last_slash_end = i + 1
                    start = i - 4
                    i -= 5
                    continue
            if ch == ":":
                seen_colon = True
                colon_pos = i
            elif ch == "/":
                seen_slash = True
                saw_nonscheme_slash_since_scheme = True
                if saw_redacted_before:
                    saw_slash_before_redacted = True
                if last_slash_end == -1:
                    last_slash_end = i + 1
            start = i
            i -= 1

        redact_from = -1
        extend_authority = False
        bare_extend_start = -1
        if saw_redacted_before and redacted_start != -1:
            if scheme_end != -1 and not saw_slash_before_redacted and redacted_start > scheme_end:
                redact_from = scheme_end
            else:
                redact_from = redacted_start
            if scheme_end != -1 and not saw_slash_before_redacted:
                extend_authority = True
        elif scheme_end != -1:
            auth = lower[scheme_end:at_pos]
            if not auth:
                if is_bare_at_slash:
                    redact_from = scheme_end
                    extend_authority = True
                elif scheme_end >= 3 and lower[scheme_end - 3 : scheme_end] == "://":
                    sch_name = lower[start : scheme_end - 3]
                    if sch_name and sch_name not in _KNOWN_URL_SCHEMES:
                        redact_from = start
            else:
                # Skip leading slashes/pct-slashes (e.g. https:///alice:/@example.com).
                trim_off = 0
                while trim_off < len(auth):
                    sl = _is_slash_sep(auth, trim_off) if has_pct else (1 if auth[trim_off] == "/" else 0)
                    if not sl:
                        break
                    trim_off += sl
                eff_start = scheme_end + trim_off
                eff_auth = auth[trim_off:]
                if not eff_auth:
                    if is_bare_at_slash:
                        redact_from = eff_start
                        extend_authority = True
                    elif scheme_end >= 3 and lower[scheme_end - 3 : scheme_end] == "://":
                        sch_name = lower[start : scheme_end - 3]
                        if sch_name and sch_name not in _KNOWN_URL_SCHEMES:
                            redact_from = start
                else:
                    first_slash = -1
                    if not has_pct:
                        first_slash = eff_auth.find("/")
                    else:
                        s_idx = 0
                        while s_idx < len(eff_auth):
                            if _is_slash_sep(eff_auth, s_idx):
                                first_slash = s_idx
                                break
                            s_idx += 1
                    if first_slash == -1:
                        redact_from = scheme_end
                        extend_authority = True
                    else:
                        pre_slash = eff_auth[:first_slash]
                        if not has_pct:
                            found_c = pre_slash.find(":")
                            c_len = 1
                        else:
                            c_idx = 0
                            found_c = -1
                            c_len = 0
                            while c_idx < len(pre_slash):
                                cl = _is_colon_sep(pre_slash, c_idx)
                                if cl:
                                    found_c = c_idx
                                    c_len = cl
                                    break
                                c_idx += 1
                        if found_c != -1:
                            after_c = pre_slash[found_c + c_len :]
                            if not _PORT_RE.match(after_c):
                                redact_from = eff_start
                        if redact_from == -1 and last_slash_end != -1:
                            seg_start = max(last_slash_end, eff_start)
                            seg = lower[seg_start:at_pos]
                            if is_bare_at_slash:
                                extend_authority = True
                                bare_extend_start = seg_start
                                if seg:
                                    redact_from = seg_start
                            elif seg and (":" in seg or (has_pct and ("%3a" in seg or "%253a" in seg))):
                                redact_from = seg_start
        elif seen_colon:
            prefix_before_colon = lower[start:colon_pos]
            if not (prefix_before_colon == "mailto" and not seen_slash):
                redact_from = start
        elif is_bare_at_slash:
            seg_start = last_slash_end if last_slash_end != -1 and last_slash_end > start else start
            extend_authority = True
            bare_extend_start = seg_start
            if at_pos > seg_start or prev_was_space:
                redact_from = seg_start

        if extend_authority:
            # Only scan forward for multi-@ authority if another '@'/%40/%2540 exists ahead.
            if next_at != -1 and next_at < after_pos:
                next_at = text.find("@", after_pos)
            if has_pct:
                if next_p40 != -1 and next_p40 < after_pos:
                    next_p40 = lower.find("%40", after_pos)
                if next_p2540 != -1 and next_p2540 < after_pos:
                    next_p2540 = lower.find("%2540", after_pos)
            if (next_at != -1) or (next_p40 != -1) or (next_p2540 != -1):
                if next_stop != -1 and next_stop < after_pos:
                    stop_m = _UI_STOP_RE.search(text, after_pos)
                    next_stop = stop_m.start() if stop_m is not None else -1
                limit_pos = next_stop if next_stop != -1 else n
                scan_from = after_pos
                if is_bare_at_slash:
                    if not has_pct:
                        while scan_from < limit_pos and text[scan_from] == "/":
                            scan_from += 1
                    else:
                        while scan_from < limit_pos:
                            sl = _is_slash_sep(lower, scan_from)
                            if not sl:
                                break
                            scan_from += sl
                while scan_from < limit_pos:
                    if next_at != -1 and next_at < scan_from:
                        next_at = text.find("@", scan_from)
                    cand_pos = next_at
                    cand_len = 1 if next_at != -1 else 0
                    if has_pct:
                        if next_p40 != -1 and next_p40 < scan_from:
                            next_p40 = lower.find("%40", scan_from)
                        if next_p2540 != -1 and next_p2540 < scan_from:
                            next_p2540 = lower.find("%2540", scan_from)
                        if next_p40 != -1 and (cand_pos == -1 or next_p40 < cand_pos):
                            cand_pos = next_p40
                            cand_len = 3
                        if next_p2540 != -1 and (cand_pos == -1 or next_p2540 < cand_pos):
                            cand_pos = next_p2540
                            cand_len = 5
                    if cand_pos == -1 or cand_pos >= limit_pos:
                        break
                    if text.find("/", scan_from, cand_pos) != -1:
                        break
                    if has_pct and (
                        lower.find("%2f", scan_from, cand_pos) != -1
                        or lower.find("%252f", scan_from, cand_pos) != -1
                    ):
                        break
                    at_pos = cand_pos
                    at_len = cand_len
                    scan_from = cand_pos + cand_len
                if redact_from == -1 and bare_extend_start != -1 and at_pos + at_len > after_pos:
                    redact_from = bare_extend_start

        if redact_from != -1:
            span = text[redact_from:at_pos]
            if span != _REDACTED:
                out.append(text[emitted:redact_from] + _REDACTED)
                emitted = at_pos
        cursor = at_pos + at_len
        scan_floor = cursor

    if not emitted:
        return text
    out.append(text[emitted:])
    return "".join(out)


def _match_pct_slash_seq(lower: str, pos: int) -> int:
    if pos < len(lower) and lower[pos] == "%":
        if lower.startswith("%252f", pos):
            return 5
        if lower.startswith("%2f", pos):
            return 3
    return 0


def _match_at_seq(lower: str, pos: int) -> int:
    if pos >= len(lower):
        return 0
    ch = lower[pos]
    if ch == "@":
        return 1
    if ch == "%":
        if lower.startswith("%40", pos):
            return 3
        if lower.startswith("%2540", pos):
            return 5
    return 0


def _redact_redacted_smuggling(text: str) -> str:
    """Linear O(N) redaction of secrets smuggled right after [REDACTED] via :, /, %2f, @, @/."""
    if "REDACTED]" not in text:
        return text
    n = len(text)
    lower = text.lower()
    out: list[str] = []
    emitted = 0
    pos = 0
    while pos < n:
        hit = text.find("REDACTED]", pos)
        if hit == -1:
            break
        r_start = hit
        while r_start > pos and text[r_start - 1] == "[":
            r_start -= 1
        if r_start == hit:
            pos = hit + 9
            continue
        r_end = hit + 9
        while r_end < n and text[r_end] == "]":
            r_end += 1
        p = r_end
        while p < n and text[p] in " \t":
            p += 1
        if p >= n:
            break
        had_space_before_sep = p > r_end

        # Case 1: [REDACTED] + : / :/ / :// / %3a...
        sep_colon = _is_colon_sep(lower, p)
        if sep_colon:
            q = p + sep_colon
            has_slash_after_colon = False
            while q < n:
                sl = _is_slash_sep(lower, q)
                if not sl:
                    break
                has_slash_after_colon = True
                q += sl
            had_space_after = False
            while q < n and text[q] in " \t":
                had_space_after = True
                q += 1
            if not has_slash_after_colon and _PORT_TAIL_RE.match(text[q:]):
                pos = r_end
                continue
            if had_space_after and q < n:
                end_pos, cnt = _consume_secret_tail(
                    text, q, stop_at_url=True, stop_at_flag=True,
                    stop_at_pct=(sep_colon > 1), stop_at_kv=True, stop_at_header=True,
                )
                if cnt > 0:
                    out.append(text[emitted:r_start] + _REDACTED)
                    emitted = end_pos
                    pos = end_pos
                    continue
            elif q < n and text[q] not in _TAIL_DELIMS:
                end_pos = _token_end(text, q, stop_at_pct=(sep_colon > 1))
                if end_pos > q:
                    tok = text[q:end_pos]
                    if tok.lower() not in _AUTH_STOPWORDS and not _REDACTED_TOKEN_RE.match(tok):
                        # Preserve host if followed by @ (handled earlier by _redact_userinfo).
                        out.append(text[emitted:r_start] + _REDACTED)
                        emitted = end_pos
                        pos = end_pos
                        continue
            pos = r_end
            continue

        # Case 2: [REDACTED] + %2f / %252f
        ps = _match_pct_slash_seq(lower, p)
        if ps:
            q = p
            while q < n:
                step = _match_pct_slash_seq(lower, q)
                if not step:
                    break
                q += step
            while q < n and text[q] in " \t":
                q += 1
            if q < n and text[q] not in _TAIL_DELIMS:
                end_pos = _token_end(text, q, stop_at_pct=True)
                if end_pos > q:
                    tok = text[q:end_pos]
                    if tok.lower() not in _AUTH_STOPWORDS and not _REDACTED_TOKEN_RE.match(tok):
                        out.append(text[emitted:r_start] + _REDACTED)
                        emitted = end_pos
                        pos = end_pos
                        continue
            pos = r_end
            continue

        # Case 3: [REDACTED] + /+ (not inside a benign URL path segment like host/.../[REDACTED]/slack)
        if text[p] == "/":
            q = p
            slash_count = 0
            while q < n and text[q] == "/":
                slash_count += 1
                q += 1
            had_space_after = False
            while q < n and text[q] in " \t":
                had_space_after = True
                q += 1
            allow_slash_smug = (
                slash_count >= 2
                or had_space_before_sep
                or had_space_after
                or r_start == 0
                or text[r_start - 1] in _RED_SMUG_BOUNDARY_CHARS
                or (r_start >= 3 and text[r_start - 3 : r_start] == "://")
            )
            if allow_slash_smug and q < n and text[q] not in _TAIL_DELIMS:
                end_pos = _token_end(text, q, stop_at_pct=False)
                if end_pos > q:
                    tok = text[q:end_pos]
                    if tok.lower() not in _AUTH_STOPWORDS and not _REDACTED_TOKEN_RE.match(tok):
                        out.append(text[emitted:r_start] + _REDACTED)
                        emitted = end_pos
                        pos = end_pos
                        continue
            pos = r_end
            continue

        # Case 4: [REDACTED] + @ / %40 / %2540 (red_at_bare_tok and spaced/pct @/ smuggling)
        at_len = _match_at_seq(lower, p)
        if at_len:
            q = p + at_len
            slash_count = 0
            pct_slash = False
            while q < n:
                if text[q] == "/":
                    slash_count += 1
                    q += 1
                else:
                    step = _match_pct_slash_seq(lower, q)
                    if not step:
                        break
                    pct_slash = True
                    slash_count += 1
                    q += step
            had_space_after = False
            while q < n and text[q] in " \t":
                had_space_after = True
                q += 1
            if q >= n or text[q] in _TAIL_DELIMS:
                pos = r_end
                continue
            # Preserve normal path after raw "@/" when no space or double-slash follows.
            if at_len == 1 and slash_count == 1 and not pct_slash and not had_space_after:
                pos = r_end
                continue
            # Consume up to host/port/path boundary (:, /, ?, # or tail delim).
            end_pos = q
            while end_pos < n and text[end_pos] not in " \t\n\"')]>},;:/?#":
                end_pos += 1
            if end_pos > q:
                tok = text[q:end_pos]
                tok_low = tok.lower()
                is_host = (
                    "." in tok
                    or tok_low == "localhost"
                    or tok_low in _AUTH_STOPWORDS
                    or (tok_low in _KNOWN_URL_SCHEMES and text.startswith("://", end_pos))
                    or bool(_REDACTED_TOKEN_RE.match(tok))
                )
                if not is_host:
                    out.append(text[emitted:q] + _REDACTED)
                    emitted = end_pos
                    pos = end_pos
                    continue
            pos = r_end
            continue

        pos = r_end
    if not emitted:
        return text
    out.append(text[emitted:])
    return "".join(out)


def _find_escaped_quote_end(text: str, start: int, quote_char: str, n_bs: int) -> int:
    """Find closing (optionally backslash-escaped) quote starting from inner value index."""
    n = len(text)
    if n_bs == 0:
        j = start
        while j < n:
            ch = text[j]
            if ch == "\n":
                return -1
            if ch == "\\" and j + 1 < n:
                j += 2
                continue
            if ch == quote_char:
                return j
            j += 1
        return -1
    close_seq = ("\\" * n_bs) + quote_char
    close_len = n_bs + 1
    j = start
    while j < n:
        nl = text.find("\n", j)
        hit = text.find(close_seq, j)
        if hit == -1 or (nl != -1 and nl < hit):
            return -1
        # Ensure we didn't match a doubled backslash escape right before close_seq.
        bs_before = 0
        k = hit - 1
        while k >= start and text[k] == "\\":
            bs_before += 1
            k -= 1
        if bs_before % (2 * n_bs) == 0:
            return hit
        j = hit + close_len
    return -1


def _redact_query_params_and_tails(text: str) -> str:
    n = len(text)
    has_eq = "=" in text
    has_col = ":" in text
    text_lower = text.lower() if (has_eq or has_col or "%" in text) else ""
    has_pct = "%" in text and any(p in text_lower for p in ("%3d", "%253d", "%3a", "%253a"))
    if (has_eq or has_col or has_pct) and any(k in text_lower for k in _KV_NEEDLES):
        sep_re = _KV_SECRET_PCT_RE if has_pct else _KV_SECRET_PLAIN_RE
        out: list[str] = []
        emitted = 0
        scan_pos = 0
        while scan_pos < n:
            m = sep_re.search(text, scan_pos)
            if m is None:
                break
            key = m.group(1)
            sep_start = m.start(2)
            sep_end = m.end(2)
            raw_sep = m.group(2)
            is_eq = raw_sep == "=" or (has_pct and raw_sep.lower() in ("%3d", "%253d"))
            is_header_only = key.lower() in _HEADER_ONLY_KEYS
            stop_pct = len(raw_sep) > 1
            p = sep_end
            while p < n and text[p] in " \t":
                p += 1
            if p >= n:
                break
            # Skip optional // or //= (e.g. token=//[REDACTED] <S>, token=//=[REDACTED] <S>).
            if not stop_pct and text[p] in "/=":
                q = p
                while q < n and text[q] in "/= \t":
                    q += 1
                if text.startswith("//", p) or (q > p and q < n and text[q] == "["):
                    p = q
            if p >= n:
                break
            # Check quoted / backslash-escaped quoted value (JSON, escaped JSON, YAML).
            n_bs = 0
            while p + n_bs < n and text[p + n_bs] == "\\":
                n_bs += 1
            q_idx = p + n_bs
            is_quoted = (not stop_pct) and q_idx < n and text[q_idx] in "\"'"
            if is_quoted:
                q_char = text[q_idx]
                val_start = q_idx + 1
                end_q = _find_escaped_quote_end(text, val_start, q_char, n_bs)
                if end_q != -1:
                    inner = text[val_start:end_q]
                    if inner and inner != _REDACTED:
                        prefix_keep = (
                            text[emitted:sep_end] + text[sep_end:val_start]
                            if not is_eq
                            else text[emitted:sep_start] + raw_sep + text[p:val_start]
                        )
                        out.append(prefix_keep + _REDACTED)
                        emitted = end_q
                    scan_pos = end_q + n_bs + 1
                    continue
                # Unclosed quote: redact remainder of line without leaking.
                line_end = text.find("\n", val_start)
                if line_end == -1:
                    line_end = n
                if line_end > val_start and text[val_start:line_end] != _REDACTED:
                    prefix_keep = (
                        text[emitted:val_start]
                        if not is_eq
                        else text[emitted:sep_start] + raw_sep + text[p:val_start]
                    )
                    out.append(prefix_keep + _REDACTED)
                    emitted = line_end
                scan_pos = line_end
                continue
            # Leave unquoted Authorization:/Cookie: headers to _redact_headers_and_auth (keeps crlf_hdr idem).
            if is_header_only and not is_eq:
                scan_pos = sep_end
                continue
            end_pos, cnt = _consume_secret_tail(
                text, p, stop_at_url=(not is_eq), stop_at_flag=True,
                stop_at_pct=stop_pct, stop_at_kv=True, stop_at_header=True,
            )
            if cnt > 0:
                if is_eq:
                    keep = text[emitted:sep_start] + raw_sep
                    if text[sep_start:end_pos] != raw_sep + _REDACTED:
                        out.append(keep + _REDACTED)
                        emitted = end_pos
                else:
                    # Preserve spacing after ':' (e.g. "password: [REDACTED]").
                    sp_end = sep_end
                    while sp_end < p and text[sp_end] in " \t":
                        sp_end += 1
                    if text[sp_end:end_pos] != _REDACTED:
                        out.append(text[emitted:sp_end] + _REDACTED)
                        emitted = end_pos
                scan_pos = end_pos
                continue
            scan_pos = sep_end
        if emitted:
            out.append(text[emitted:])
            text = "".join(out)

    # Standalone chained smuggled tails: "// [REDACTED] <S>" / "//=[REDACTED] <S>" (not "://").
    if "//" in text and "REDACTED" in text:
        out = []
        emitted = 0
        scan_pos = 0
        n = len(text)
        while scan_pos < n:
            m = _STANDALONE_DBLSLASH_RE.search(text, scan_pos)
            if m is None:
                break
            p = m.end()
            tok_end = _token_end(text, p, stop_at_pct=False)
            if not _REDACTED_TOKEN_RE.match(text[p:tok_end]):
                scan_pos = m.end()
                continue
            end_pos, cnt = _consume_secret_tail(
                text, p, stop_at_url=True, stop_at_flag=True,
                stop_at_kv=True, stop_at_header=True,
            )
            if cnt > 0:
                if text[m.start() : end_pos] != "//" + _REDACTED:
                    out.append(text[emitted : m.start()] + "//" + _REDACTED)
                    emitted = end_pos
                scan_pos = end_pos
                continue
            scan_pos = m.end()
        if emitted:
            out.append(text[emitted:])
            text = "".join(out)
    return text


def sanitize_diagnostic(text: Any, *, max_chars: int = MAX_DIAG_CHARS) -> str:
    """Strictly O(N) diagnostic sanitizer: strips ANSI/C1/controls and redacts secrets."""
    s = text if isinstance(text, str) else str(text)
    if not s:
        return s
    s = _strip_ansi_and_controls(s)
    s = _redact_key_blocks(s)
    s = _redact_webhooks_and_tokens(s)
    s = _redact_headers_and_auth(s)
    s = _redact_cli_flags(s)
    s = _redact_userinfo(s)
    s = _redact_redacted_smuggling(s)
    s = _redact_query_params_and_tails(s)
    # Defer bracket collapse to the end of the pipeline.
    if "REDACTED" in s:
        s = _MULTI_BRACKET_REDACTED_RE.sub(_REDACTED, s)
    if "\n" in s or "\t" in s:
        s = s.replace("\n", " ").replace("\t", " ")
    if max_chars > 0 and len(s) > max_chars:
        if max_chars <= 3:
            s = s[:max_chars]
        else:
            s = s[: max_chars - 3] + "..."
    return s


def _validate_text_chars(text: str, *, label: str, allow_newline: bool = False) -> None:
    try:
        text.encode("utf-8")
    except UnicodeEncodeError as e:
        raise EditError(f"{label}: contains invalid Unicode surrogate") from e
    for ch in text:
        if ch == "\x00":
            raise EditError(f"{label}: contains NUL byte")
        if allow_newline and ch == "\n":
            continue
        if unicodedata.category(ch) in {"Cc", "Cf", "Zl", "Zp"}:
            raise EditError(f"{label}: control or bidi characters refused")


def _validate_dir_path(value: Path | str, *, label: str) -> Path:
    if isinstance(value, bytes):
        raise EditError(f"{label}: bytes paths are not supported")
    try:
        raw = os.fspath(value)
    except TypeError as e:
        raise EditError(f"{label}: invalid path type") from e
    if not isinstance(raw, str) or not raw:
        raise EditError(f"{label}: path must be a non-empty string")
    if len(raw) > MAX_HOME_LEN:
        raise EditError(f"{label}: path exceeds {MAX_HOME_LEN} characters")
    try:
        byte_len = len(raw.encode("utf-8"))
    except UnicodeEncodeError as e:
        raise EditError(f"{label}: path contains invalid Unicode surrogate") from e
    if byte_len > MAX_HOME_LEN:
        raise EditError(f"{label}: path exceeds {MAX_HOME_LEN} UTF-8 bytes")
    _validate_text_chars(raw, label=label)
    return Path(raw)


def _check_toml_depth(text: str, *, label: str) -> None:
    """Linear pre-parse check for TOML nesting depth and lone surrogates/NULs."""
    try:
        text.encode("utf-8")
    except UnicodeEncodeError as e:
        raise EditError(f"{label}: invalid Unicode surrogate") from e
    if "\x00" in text:
        raise EditError(f"{label}: NUL byte refused")
    n = len(text)
    i = 0
    depth = 0
    while i < n:
        ch = text[i]
        if ch == "#":
            end = text.find("\n", i)
            i = n if end == -1 else end + 1
            continue
        if ch in "\"'":
            i = _scan_string_end(text, i)
            continue
        if ch in "[{":
            depth += 1
            if depth > MAX_NEST_DEPTH:
                raise EditError(f"{label}: nesting depth exceeds {MAX_NEST_DEPTH}")
        elif ch in "]}":
            if depth > 0:
                depth -= 1
        i += 1


def _no_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, val in pairs:
        if key in out:
            raise EditError(f"duplicate JSON key {key!r}")
        out[key] = val
    return out


def _reject_json_constant(token: str) -> Any:
    raise EditError(f"non-standard JSON constant {token!r} refused")


def _parse_json_int_bounded(raw: str) -> int:
    digits = raw[1:] if raw.startswith("-") else raw
    if len(digits) > MAX_JSON_INT_DIGITS:
        raise EditError(f"JSON integer exceeds {MAX_JSON_INT_DIGITS} digits")
    return int(raw)


def _check_json_depth(text: str, *, label: str) -> None:
    """Linear pre-parse check for JSON nesting depth, NULs, and surrogates."""
    try:
        text.encode("utf-8")
    except UnicodeEncodeError as e:
        raise EditError(f"{label}: invalid Unicode surrogate") from e
    if "\x00" in text:
        raise EditError(f"{label}: NUL byte refused")
    n = len(text)
    i = 0
    depth = 0
    in_str = False
    while i < n:
        ch = text[i]
        if in_str:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
        elif ch in "[{":
            depth += 1
            if depth > MAX_NEST_DEPTH:
                raise EditError(f"{label}: JSON nesting depth exceeds {MAX_NEST_DEPTH}")
        elif ch in "]}":
            if depth > 0:
                depth -= 1
        i += 1


def _parse_json_bounded(text: str, *, path: Path) -> Any:
    _check_json_depth(text, label=str(path))
    try:
        return json.loads(
            text,
            object_pairs_hook=_no_duplicate_json_keys,
            parse_constant=_reject_json_constant,
            parse_int=_parse_json_int_bounded,
        )
    except EditError:
        raise
    except (ValueError, RecursionError, TypeError) as e:
        raise EditError(f"{path}: invalid JSON schema ({e})") from e


def _read_json_schema_safe(path: Path, *, expected_title: str) -> dict[str, Any]:
    text, _ = _read_text_regular(path)
    schema = _parse_json_bounded(text, path=path)
    if not isinstance(schema, dict):
        raise EditError(f"{path}: schema root must be an object")
    try:
        ac._check_schema_node(schema, str(path))
    except RecursionError as e:
        raise EditError(f"{path}: schema nesting is too deep") from e
    except ac.ConfigError as e:
        raise EditError(str(e)) from e
    if schema.get("title") != expected_title:
        raise EditError(f"{path}: unexpected title")
    if schema.get("properties", {}).get("schema_version", {}).get("const") != ac.SCHEMA_VERSION:
        raise EditError(f"{path}: unsupported schema version declaration")
    return schema


class EditError(ac.ConfigError):
    """Unsupported target form, verification failure, or refused write."""

    def __init__(self, message: object = "") -> None:
        super().__init__(sanitize_diagnostic(str(message)))


@dataclass(frozen=True)
class SetTarget:
    """Resolved write destination for one set."""

    path: Path
    file_parts: tuple[str, ...]  # dotted path parts inside the file
    kind: str  # local/unified/legacy_routing/legacy_gates/legacy_context/legacy_key
    target: str  # "local" | "repo"
    created: bool
    key_name: str | None = None
    # Array-of-tables row edit: (header parts, identity field, identity value). None = table path.
    row: tuple[tuple[str, ...], str, str] | None = None


@dataclass(frozen=True)
class SetResult:
    target: SetTarget
    before: Any
    after: Any
    changed: bool
    dry_run: bool
    adoption: str
    adoption_note: str
    text_before: str | None = None
    text_after: str | None = None


def parse_cli_value(raw: str, *, as_string: bool) -> Any:
    """Parse VALUE as a TOML scalar, or force a string with --string."""
    if not isinstance(raw, str):
        raise EditError("VALUE must be a string")
    try:
        raw_bytes = raw.encode("utf-8")
    except UnicodeEncodeError as e:
        raise EditError("VALUE contains invalid Unicode surrogate") from e
    if len(raw_bytes) > MAX_VALUE_BYTES:
        raise EditError(f"VALUE exceeds {MAX_VALUE_BYTES} UTF-8 bytes")
    if "\x00" in raw:
        raise EditError("VALUE contains NUL byte")
    if as_string:
        if len(raw) > MAX_STRING_LEN:
            raise EditError(f"VALUE exceeds {MAX_STRING_LEN} characters")
        return raw
    _check_toml_depth(raw, label="VALUE")
    try:
        wrapped = tomllib.loads(f"_ = {raw}\n")
    except (tomllib.TOMLDecodeError, ValueError, RecursionError) as e:
        raise EditError(
            f"VALUE is not a TOML scalar ({e}); quote it or pass --string"
        ) from e
    value = wrapped["_"]
    if isinstance(value, dict):
        raise EditError("VALUE must be a scalar (bool, number, or string) or an array of strings; not a table")
    if isinstance(value, list):
        _check_string_array(value)
    elif isinstance(value, float) and not math.isfinite(value):
        raise EditError("float VALUE must be finite")
    elif isinstance(value, int) and not isinstance(value, bool) and not (MIN_TOML_INT <= value <= MAX_TOML_INT):
        raise EditError("integer VALUE out of 64-bit TOML range")
    elif isinstance(value, str):
        if len(value) > MAX_STRING_LEN:
            raise EditError(f"VALUE exceeds {MAX_STRING_LEN} characters")
        try:
            value.encode("utf-8")
        except UnicodeEncodeError as e:
            raise EditError("VALUE contains invalid Unicode surrogate") from e
    return value


def _check_string_array(value: Any) -> None:
    if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
        raise EditError("array VALUE must be a TOML array of non-empty strings")
    if len(value) > MAX_ARRAY_ITEMS:
        raise EditError(f"array VALUE exceeds {MAX_ARRAY_ITEMS} items")
    for item in value:
        if len(item) > MAX_STRING_LEN:
            raise EditError(f"array VALUE element exceeds {MAX_STRING_LEN} characters")
        _validate_text_chars(item, label="array VALUE")


def encode_toml_value(value: Any) -> str:
    """Single-line TOML for a scalar or an array of strings."""
    if isinstance(value, list):
        _check_string_array(value)
        return "[" + ", ".join(encode_toml_scalar(v) for v in value) + "]"
    return encode_toml_scalar(value)


def encode_toml_scalar(value: Any) -> str:
    """Encode a Python scalar as a single-line TOML value."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int) and not isinstance(value, bool):
        if not (MIN_TOML_INT <= value <= MAX_TOML_INT):
            raise EditError("integer VALUE out of 64-bit TOML range")
        return str(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise EditError("float VALUE must be finite")
        # Keep a decimal so tomllib round-trips as float, not int.
        text = repr(value)
        if "e" in text.lower() or "." in text:
            return text
        return text + ".0"
    if isinstance(value, str):
        if len(value) > MAX_STRING_LEN:
            raise EditError(f"string VALUE exceeds {MAX_STRING_LEN} characters")
        if "\x00" in value:
            raise EditError("string VALUE contains NUL byte")
        try:
            value.encode("utf-8")
            # JSON basic-string escaping is a safe subset for TOML basic strings.
            return json.dumps(value, ensure_ascii=False, allow_nan=False)
        except (UnicodeEncodeError, ValueError, TypeError, RecursionError) as e:
            raise EditError(f"string VALUE cannot be encoded ({e})") from e
    raise EditError(f"unsupported scalar type {type(value).__name__}")


def values_equal(left: Any, right: Any, _depth: int = 0) -> bool:
    """Type-aware equality: bool is never int/float; int is never float."""
    if _depth > MAX_NEST_DEPTH:
        raise EditError(f"nesting depth exceeds {MAX_NEST_DEPTH}")
    if isinstance(left, bool) or isinstance(right, bool):
        return isinstance(left, bool) and isinstance(right, bool) and left == right
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        if set(left) != set(right):
            return False
        return all(values_equal(left[k], right[k], _depth + 1) for k in left)
    if isinstance(left, list):
        if len(left) != len(right):
            return False
        return all(values_equal(a, b, _depth + 1) for a, b in zip(left, right, strict=False))
    return left == right


def split_dotted_path(dotted: str) -> tuple[str, ...]:
    if not isinstance(dotted, str) or not dotted or dotted.strip() != dotted:
        raise EditError("PATH must be a non-empty dotted path without surrounding whitespace")
    try:
        dotted_bytes = dotted.encode("utf-8")
    except UnicodeEncodeError as e:
        raise EditError("PATH contains invalid Unicode surrogate") from e
    if len(dotted) > MAX_PATH_LEN or len(dotted_bytes) > MAX_PATH_LEN:
        raise EditError(f"PATH exceeds {MAX_PATH_LEN} characters/bytes")
    if dotted.startswith("-"):
        raise EditError(f"PATH {dotted!r}: leading '-' is not allowed")
    _validate_text_chars(dotted, label="PATH")
    if dotted.startswith(("context_budget.", "keys.", "install.")):
        try:
            parts = ac.metadata_path_parts(dotted)
        except ac.ConfigError as error:
            raise EditError(str(error)) from error
    else:
        parts = tuple(dotted.split("."))
    if len(parts) > MAX_NEST_DEPTH:
        raise EditError(f"PATH exceeds maximum depth {MAX_NEST_DEPTH}")
    if any(not p or p.strip() != p for p in parts):
        raise EditError(f"invalid PATH {dotted!r}")
    if any(p == ".." for p in parts):
        raise EditError(f"PATH {dotted!r}: traversal segment '..' is not allowed")
    if parts[0] != "context_budget":
        if any("/" in p or "\\" in p or p.startswith("-") for p in parts):
            raise EditError(f"PATH {dotted!r}: invalid characters in path segment")
    if "[" in dotted or "]" in dotted or "\n" in dotted or "\r" in dotted or "\0" in dotted:
        raise EditError(
            f"PATH {dotted!r}: service selectors and index paths are not supported by scalar set"
        )
    if parts[0] in _REFUSED_ROOTS:
        raise EditError(
            f"PATH {dotted!r}: editing [[{parts[0]}]] / array entries is not supported by scalar set"
        )
    return parts


def get_from_tree(data: dict[str, Any], parts: tuple[str, ...]) -> Any:
    cur: Any = data
    for part in parts:
        if not isinstance(cur, dict) or part not in cur:
            raise KeyError(part)
        cur = cur[part]
    return cur


def set_in_tree(data: dict[str, Any], parts: tuple[str, ...], value: Any) -> dict[str, Any]:
    if not parts:
        raise EditError("empty path")
    if len(parts) > MAX_NEST_DEPTH:
        raise EditError(f"path nesting depth exceeds {MAX_NEST_DEPTH}")
    out = copy.deepcopy(data)
    cur: Any = out
    for part in parts[:-1]:
        if part not in cur or not isinstance(cur[part], dict):
            cur[part] = {}
        cur = cur[part]
    cur[parts[-1]] = copy.deepcopy(value)
    return out


def _install_row_selector(dotted: str, parts: tuple[str, ...]) -> tuple[frozenset[str], str]:
    """Validate ``install.component.ID.FIELD`` / ``install.jobs.NAME.FIELD``; return (fields, identity key)."""
    if len(parts) != 4 or parts[1] not in INSTALL_ROWS or parts[3] not in INSTALL_ROWS[parts[1]][0]:
        allowed = {k: sorted(v[0]) for k, v in INSTALL_ROWS.items()}
        raise EditError(
            f"PATH {dotted!r}: install set supports install.component.ID.FIELD / install.jobs.NAME.FIELD "
            f"for existing rows only, fields {allowed}"
        )
    if len(parts[2]) > MAX_KEY_NAME_LEN:
        raise EditError(f"PATH {dotted!r}: install row identifier exceeds {MAX_KEY_NAME_LEN} characters")
    return INSTALL_ROWS[parts[1]]


def _input_present_safe(path: Path) -> bool:
    try:
        return ac.input_present(path)
    except ac.ConfigError as e:
        raise EditError(str(e)) from e


def resolve_set_target(
    dotted: str,
    *,
    target: str,
    root: Path,
    home: Path,
) -> SetTarget:
    """Choose the real file to edit. Never writes ROUTING_POLICY / GATES_TOML paths."""
    if not isinstance(target, str) or target not in ("local", "repo"):
        raise EditError(f"unknown --target {target!r} (want local or repo)")
    parts = split_dotted_path(dotted)
    install_row = _install_row_selector(dotted, parts) if parts[0] == "install" else None
    if parts[0] == "keys" and (len(parts) != 3 or parts[2] not in KEY_METADATA_FIELDS | KEY_ARRAY_FIELDS):
        raise EditError(
            f"PATH {dotted!r}: keys set only supports named-key metadata "
            f"{sorted(KEY_METADATA_FIELDS | KEY_ARRAY_FIELDS)}"
        )
    if parts[0] == "context_budget" and not (
        parts == ("context_budget", "dirs") or (len(parts) in {3, 4} and parts[1] == "budget")
    ):
        raise EditError(f"PATH {dotted!r}: context set only supports numeric budget leaves and dirs")
    if parts[0] == "keys" and parts[2] in KEY_ARRAY_FIELDS and target == "local":
        raise EditError(
            f"PATH {dotted!r}: key argv/component arrays are repo-reviewed metadata (verify_argv runs with the "
            "secret injected); use --target repo"
        )
    try:
        root = _validate_dir_path(root, label="root").resolve()
        home = _validate_dir_path(home, label="home").resolve()
    except OSError as e:
        raise EditError(f"invalid root/home path: {e.strerror or e}") from e
    _validate_dir_path(root, label="root")
    _validate_dir_path(home, label="home")

    if install_row is not None:
        if target == "local":
            raise EditError(
                f"PATH {dotted!r}: install component/job arrays replace whole in local.toml, so a "
                "local row edit would shadow the entire array; use --target repo"
            )
        new_path = ac.default_new_config_path(root)
        if _input_present_safe(new_path):
            aot = ("install", parts[1])
            return SetTarget(path=new_path, file_parts=(parts[3],), kind="unified", target="repo",
                             created=False, row=(aot, install_row[1], parts[2]))
        path = root / "config/install.toml"
        aot = ("component",) if parts[1] == "component" else ("install", "jobs")
        return SetTarget(path=path, file_parts=(parts[3],), kind="legacy_install", target="repo",
                         created=not _input_present_safe(path), row=(aot, install_row[1], parts[2]))

    if target == "local":
        path = ac.default_local_path(home)
        created = not _input_present_safe(path)
        return SetTarget(
            path=path,
            file_parts=parts,
            kind="local",
            target="local",
            created=created,
        )

    new_path = ac.default_new_config_path(root)
    if _input_present_safe(new_path):
        return SetTarget(
            path=new_path,
            file_parts=parts,
            kind="unified",
            target="repo",
            created=False,
        )

    # Legacy projection: route domain keys live in routing.toml; gates.* in gates.toml.
    if parts[0] == "context_budget":
        path = root / "config/context-budget.toml"
        return SetTarget(path=path, file_parts=parts[1:], kind="legacy_context", target="repo",
                         created=not _input_present_safe(path))
    if parts[0] == "keys":
        path = root / "config/install.toml"
        return SetTarget(path=path, file_parts=(parts[2],), kind="legacy_key", target="repo",
                         created=not _input_present_safe(path), key_name=parts[1],
                         row=(("key",), "name", parts[1]))
    if parts[0] == "gates":
        if len(parts) < 2:
            raise EditError("PATH gates alone is a table; scalar set needs a leaf under gates.*")
        return SetTarget(
            path=ac.default_gates_path(root),
            file_parts=parts[1:],  # strip effective "gates." prefix
            kind="legacy_gates",
            target="repo",
            created=not _input_present_safe(ac.default_gates_path(root)),
        )
    if parts[0] in ac.ROUTING_DOMAIN_KEYS:
        return SetTarget(
            path=ac.default_routing_path(root),
            file_parts=parts,
            kind="legacy_routing",
            target="repo",
            created=not _input_present_safe(ac.default_routing_path(root)),
        )
    raise EditError(
        f"PATH {dotted!r}: with legacy projection (no config/ade.toml), "
        f"repo set only supports routing-domain keys or gates.*"
    )


# --- TOML text scanner (stdlib; not a full parser) -------------------------------------------


def _is_bare_key_char(ch: str) -> bool:
    return ch.isalnum() or ch in "_-"


def _scan_string_end(text: str, start: int) -> int:
    """start points at opening quote(s). Return index past the closing quote(s)."""
    n = len(text)
    if text.startswith('"""', start):
        i = start + 3
        while i < n:
            if text.startswith('"""', i):
                return i + 3
            if text[i] == "\\" and i + 1 < n:
                i += 2
                continue
            i += 1
        raise EditError("unterminated multiline basic string")
    if text.startswith("'''", start):
        i = start + 3
        while i < n:
            if text.startswith("'''", i):
                return i + 3
            i += 1
        raise EditError("unterminated multiline literal string")
    if text[start] == '"':
        i = start + 1
        while i < n:
            ch = text[i]
            if ch == '"':
                return i + 1
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == "\n":
                raise EditError("unterminated basic string")
            i += 1
        raise EditError("unterminated basic string")
    if text[start] == "'":
        i = start + 1
        while i < n:
            if text[i] == "'":
                return i + 1
            if text[i] == "\n":
                raise EditError("unterminated literal string")
            i += 1
        raise EditError("unterminated literal string")
    raise EditError("not a string")


def _scan_scalar_value_end(text: str, start: int) -> int:
    """Return index past a single-line scalar (or refuse arrays/tables/multiline)."""
    n = len(text)
    i = start
    while i < n and text[i] in " \t":
        i += 1
    if i >= n:
        raise EditError("missing value")
    ch = text[i]
    if ch in "[{":
        raise EditError("arrays and inline tables are not supported by scalar set")
    if ch in "\"'":
        end = _scan_string_end(text, i)
        if text.startswith('"""', i) or text.startswith("'''", i):
            raise EditError("multiline strings are not supported by scalar set")
        return end
    # bare: bool / number / special float — stop at whitespace, comment, or newline
    j = i
    while j < n and text[j] not in " \t\r\n#,}]":
        j += 1
    if j == i:
        raise EditError("missing value")
    return j


def _parse_header(line: str) -> tuple[str, tuple[str, ...]] | None:
    """Return ('table'|'aot', parts) for a header line, else None."""
    s = line.strip()
    if not s.startswith("["):
        return None
    return _decode_table_header(s)


def _decode_table_header(line: str) -> tuple[str, tuple[str, ...]]:
    try:
        return ac.decode_table_key_chain(line)
    except ac.ConfigError as error:
        raise EditError(str(error)) from error


def _encode_key(part: str) -> str:
    if re.fullmatch(r"[A-Za-z0-9_-]+", part):
        return part
    try:
        part.encode("utf-8")
        if "\x00" in part:
            raise EditError("key name contains NUL byte")
        return json.dumps(part, ensure_ascii=False, allow_nan=False)
    except (UnicodeEncodeError, ValueError, TypeError, RecursionError) as e:
        raise EditError(f"key name cannot be encoded ({e})") from e


@dataclass
class _AssignmentHit:
    key_start: int
    value_start: int
    value_end: int
    table_parts: tuple[str, ...]
    key: str


def find_scalar_assignment(text: str, table_parts: tuple[str, ...], key: str) -> _AssignmentHit | None:
    """Locate a simple ``key = <scalar>`` under ``[table_parts]``; ignore strings/comments."""
    n = len(text)
    i = 0
    current: tuple[str, ...] = ()
    in_aot = False
    hit: _AssignmentHit | None = None

    while i < n:
        # skip UTF-8 BOM
        if i == 0 and text.startswith("\ufeff"):
            i = 1
            continue
        # newline
        if text[i] in "\r\n":
            i += 1
            continue
        # whitespace at line start
        while i < n and text[i] in " \t":
            i += 1
        if i >= n:
            break
        if text[i] == "#":
            while i < n and text[i] not in "\r\n":
                i += 1
            continue
        # header?
        if text[i] == "[":
            line_end = i
            while line_end < n and text[line_end] not in "\r\n":
                line_end += 1
            line = text[i:line_end]
            # ensure this is a real header, not leftover junk: no string open before [
            parsed = _parse_header(line)
            if parsed is None:
                raise EditError(f"unreadable header near offset {i}")
            kind, parts = parsed
            current = parts
            in_aot = kind == "aot"
            i = line_end
            continue
        # potential key
        if not _is_bare_key_char(text[i]) and text[i] not in "\"'":
            # unknown line content: skip to EOL (may be blank already handled)
            while i < n and text[i] not in "\r\n":
                i += 1
            continue
        key_start = i
        # read key (bare or quoted single-segment only)
        if text[i] in "\"'":
            if text.startswith('"""', i) or text.startswith("'''", i):
                raise EditError("multiline key names are not supported")
            key_end = _scan_string_end(text, i)
            key_literal = text[i:key_end]
            _check_toml_depth(key_literal, label="quoted key")
            try:
                key_name = tomllib.loads(f"_ = {key_literal}\n")["_"]
            except (tomllib.TOMLDecodeError, ValueError, RecursionError) as e:
                raise EditError(f"invalid quoted key: {e}") from e
            if not isinstance(key_name, str):
                raise EditError("key name must be a string")
            j = key_end
        else:
            j = i
            while j < n and _is_bare_key_char(text[j]):
                j += 1
            key_name = text[i:j]
            # dotted bare keys at table body: lead.fable_lead = ...
            if j < n and text[j] == ".":
                # dotted key assignment — unsupported for editing
                while j < n and text[j] not in "\r\n":
                    j += 1
                # if this dotted key matches our full path under root table, refuse explicitly later via miss+present
                i = j
                continue
        while j < n and text[j] in " \t":
            j += 1
        if j >= n or text[j] != "=":
            # not an assignment (e.g. stray token); skip line
            while i < n and text[i] not in "\r\n":
                i += 1
            continue
        j += 1  # skip =
        while j < n and text[j] in " \t":
            j += 1
        value_start = j
        # Refuse editing inside array-of-tables entirely when the current header is AoT.
        if in_aot:
            try:
                value_end = _scan_scalar_value_end(text, value_start)
            except EditError:
                # skip complex AoT value lines
                while i < n and text[i] not in "\r\n":
                    i += 1
                continue
            i = value_end
            while i < n and text[i] not in "\r\n":
                if text[i] == "#":
                    while i < n and text[i] not in "\r\n":
                        i += 1
                    break
                if text[i] not in " \t":
                    raise EditError("trailing tokens after value are not supported")
                i += 1
            continue
        if current == table_parts and key_name == key:
            if value_start < n and text[value_start] == "[":
                value_end = _skip_brackets(text, value_start)
            else:
                value_end = _scan_scalar_value_end(text, value_start)
            # ensure rest of line is only whitespace/comment
            k = value_end
            while k < n and text[k] in " \t":
                k += 1
            if k < n and text[k] not in "#\r\n":
                raise EditError(
                    f"unsupported trailing content after {key!r} assignment"
                )
            if hit is not None:
                raise EditError(
                    f"duplicate assignment for {'.'.join(table_parts + (key,))!r}"
                )
            hit = _AssignmentHit(
                key_start=key_start,
                value_start=value_start,
                value_end=value_end,
                table_parts=table_parts,
                key=key,
            )
            i = k
            while i < n and text[i] not in "\r\n":
                i += 1
            continue
        # skip this assignment's value (may be complex) without editing
        try:
            value_end = _scan_scalar_value_end(text, value_start)
            i = value_end
            while i < n and text[i] not in "\r\n":
                if text[i] == "#":
                    while i < n and text[i] not in "\r\n":
                        i += 1
                    break
                i += 1
        except EditError:
            # complex value (array/inline/multiline): skip whole line region carefully
            # For multiline strings starting here, advance via string scanner.
            while value_start < n and text[value_start] in " \t":
                value_start += 1
            if value_start < n and (
                text.startswith('"""', value_start) or text.startswith("'''", value_start)
                or text[value_start] in "\"'"
            ):
                try:
                    i = _scan_string_end(text, value_start)
                except EditError:
                    raise
                while i < n and text[i] not in "\r\n":
                    i += 1
            elif value_start < n and text[value_start] in "[{":
                # bracket matching outside strings/comments
                i = _skip_brackets(text, value_start)
                while i < n and text[i] not in "\r\n":
                    if text[i] == "#":
                        while i < n and text[i] not in "\r\n":
                            i += 1
                        break
                    i += 1
            else:
                while i < n and text[i] not in "\r\n":
                    i += 1
    return hit


def _skip_brackets(text: str, start: int) -> int:
    """Skip an inline array/table starting at start; respect strings and nesting."""
    n = len(text)
    stack = [text[start]]
    i = start + 1
    while i < n and stack:
        ch = text[i]
        if ch in "\"'":
            i = _scan_string_end(text, i)
            continue
        if ch == "#":
            while i < n and text[i] not in "\r\n":
                i += 1
            continue
        if ch in "[{":
            stack.append(ch)
            if len(stack) > MAX_NEST_DEPTH:
                raise EditError(f"TOML nesting depth exceeds {MAX_NEST_DEPTH}")
            i += 1
            continue
        if ch in "]}":
            open_ch = stack.pop()
            if (open_ch, ch) not in (("[", "]"), ("{", "}")):
                raise EditError("mismatched brackets in TOML value")
            i += 1
            continue
        i += 1
    if stack:
        raise EditError("unterminated array/inline table")
    return i


def find_table_insert_point(text: str, table_parts: tuple[str, ...]) -> tuple[int, bool]:
    """Return (offset, table_exists). Offset is where a new ``key = value`` line may be inserted."""
    n = len(text)
    if not table_parts:
        # Root table: new keys must precede the first header.
        i = 0
        while i < n:
            while i < n and text[i] in " \t\r\n\ufeff":
                i += 1
            if i < n and text[i] == "[":
                return i, True
            while i < n and text[i] not in "\r\n":
                if text[i] == "#":
                    while i < n and text[i] not in "\r\n":
                        i += 1
                elif text[i] in "\"'":
                    i = _scan_string_end(text, i)
                elif text[i] == "[":
                    i = _skip_brackets(text, i)
                else:
                    i += 1
        return n, True
    i = 0
    current: tuple[str, ...] = ()
    in_aot = False
    table_start: int | None = None
    last_content_end: int | None = None
    next_header_start: int | None = None

    while i < n:
        if i == 0 and text.startswith("\ufeff"):
            i = 1
            continue
        while i < n and text[i] in " \t":
            i += 1
        if i >= n:
            break
        if text[i] in "\r\n":
            i += 1
            continue
        if text[i] == "#":
            line_start = i
            while i < n and text[i] not in "\r\n":
                i += 1
            if current == table_parts and not in_aot and table_start is not None:
                last_content_end = i
            continue
        if text[i] == "[":
            line_start = i
            line_end = i
            while line_end < n and text[line_end] not in "\r\n":
                line_end += 1
            parsed = _parse_header(text[line_start:line_end])
            if parsed is None:
                raise EditError(f"unreadable header near offset {line_start}")
            kind, parts = parsed
            if table_start is not None and next_header_start is None and current == table_parts:
                next_header_start = line_start
            current = parts
            in_aot = kind == "aot"
            if parts == table_parts and kind == "table":
                table_start = line_end
                last_content_end = line_end
                next_header_start = None
            i = line_end
            continue
        # body line
        line_start = i
        # advance over assignment / content
        while i < n and text[i] not in "\r\n":
            # handle strings so fake headers in multiline content don't matter for insert
            if text[i] in "\"'":
                i = _scan_string_end(text, i)
                continue
            if text[i] == "#":
                while i < n and text[i] not in "\r\n":
                    i += 1
                break
            i += 1
        if current == table_parts and not in_aot and table_start is not None:
            last_content_end = i
    if table_start is None:
        return len(text), False
    if next_header_start is not None:
        # insert just before the next header; prefer after last content
        return last_content_end if last_content_end is not None else next_header_start, True
    return (last_content_end if last_content_end is not None else len(text)), True


def apply_scalar_edit(text: str, file_parts: tuple[str, ...], value: Any) -> str:
    """Return new file text with exactly one scalar path set, comments preserved."""
    if not file_parts:
        raise EditError("empty file path")
    table_parts = file_parts[:-1]
    key = file_parts[-1]

    encoded = encode_toml_value(value)
    hit = find_scalar_assignment(text, table_parts, key)
    if hit is not None:
        return text[: hit.value_start] + encoded + text[hit.value_end :]

    # Insert
    insert_at, exists = find_table_insert_point(text, table_parts)
    line = f"{_encode_key(key)} = {encoded}"
    if exists:
        prefix = text[:insert_at]
        suffix = text[insert_at:]
        # ensure newline before insertion when needed
        needs_nl_before = bool(prefix) and not prefix.endswith(("\n", "\r"))
        chunk = ("\n" if needs_nl_before else "") + line + "\n"
        # if suffix starts mid-file before a header, keep separation
        return prefix + chunk + suffix

    # Create table header(s) at EOF
    header = ".".join(_encode_key(part) for part in table_parts)
    parts_out: list[str] = []
    body = text
    if body and not body.endswith("\n"):
        body += "\n"
    if body and not body.endswith("\n\n"):
        # one blank line before a new table when file non-empty
        if not body.endswith("\n"):
            body += "\n"
        elif not body.endswith("\n\n") and body != "\n":
            body += "\n"
    if header:
        parts_out.append(f"[{header}]")
    parts_out.append(line)
    addition = "\n".join(parts_out) + "\n"
    return body + addition


def _read_text_regular(path: Path) -> tuple[str, int]:
    """Read a regular file safely; refuse symlinks, hardlinks, FIFOs, and oversized files."""
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        raise
    except OSError as e:
        if e.errno == errno.ELOOP:
            raise EditError(f"{path}: refuses to edit through a symlink") from e
        raise EditError(f"{path}: {e.strerror or e}") from e
    try:
        st = os.fstat(fd)
        if stat.S_ISLNK(st.st_mode):
            raise EditError(f"{path}: refuses to edit through a symlink")
        if not stat.S_ISREG(st.st_mode):
            raise EditError(f"{path}: not a regular file")
        if st.st_nlink != 1:
            raise EditError(f"{path}: refuses to edit a hardlinked file")
        if st.st_size > MAX_FILE_BYTES:
            raise EditError(f"{path}: file exceeds {MAX_FILE_BYTES} bytes limit")
    except BaseException:
        with contextlib.suppress(OSError):
            os.close(fd)
        raise
    try:
        with os.fdopen(fd, "rb") as fh:
            chunks: list[bytes] = []
            total = 0
            limit = MAX_FILE_BYTES + 1
            while total < limit:
                chunk = fh.read(min(65536, limit - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            if total > MAX_FILE_BYTES:
                raise EditError(f"{path}: file exceeds {MAX_FILE_BYTES} bytes limit")
            data = b"".join(chunks)
    except EditError:
        raise
    except OSError as e:
        raise EditError(f"{path}: {e.strerror or e}") from e
    # Reject NULs; TOML is text.
    if b"\x00" in data:
        raise EditError(f"{path}: binary file with NUL bytes")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as e:
        raise EditError(f"{path}: file is not valid UTF-8 ({e})") from e
    return text, stat.S_IMODE(st.st_mode)


def _parse_file_tree(text: str, path: Path) -> dict[str, Any]:
    _check_toml_depth(text, label=str(path))
    try:
        data = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, ValueError, RecursionError) as e:
        raise EditError(f"{path}: not valid TOML after edit planning ({e})") from e
    if not isinstance(data, dict):
        raise EditError(f"{path}: root must be a table")
    return data


def _rows_at(data: dict[str, Any], aot: tuple[str, ...]) -> list[Any]:
    cur: Any = data
    for part in aot:
        if not isinstance(cur, dict) or part not in cur:
            return []
        cur = cur[part]
    if not isinstance(cur, list):
        raise EditError(f"{'.'.join(aot)} must be an array of tables")
    return cur


def _row_index(data: dict[str, Any], row: tuple[tuple[str, ...], str, str]) -> int:
    aot, ident_key, ident = row
    matches = [i for i, r in enumerate(_rows_at(data, aot))
               if isinstance(r, dict) and r.get(ident_key) == ident]
    if len(matches) != 1:
        raise EditError(f"{'.'.join(aot)} {ident_key}={ident!r}: exactly one existing row identity required")
    return matches[0]


def _row_edit(text: str, aot: tuple[str, ...], index: int, field: str, value: Any) -> str:
    """Edit one existing ``[[aot]]`` row body through a synthetic ordinary table.

    Lexical boundaries reuse the scalar scanner's string/bracket skipping. The
    caller additionally proves the complete parsed tree changed only one indexed
    field; no public array reordering or row creation is enabled here.
    """
    headers = []
    i = 0
    while i < len(text):
        while i < len(text) and text[i] in " \t\r\n\ufeff":
            i += 1
        if i >= len(text):
            break
        start = i
        if text[i] == "[":
            end = text.find("\n", i)
            end = len(text) if end == -1 else end
            parsed = _parse_header(text[i:end])
            if parsed is None:
                raise EditError("unsupported catalog header")
            headers.append((start, end, parsed))
            i = end
        else:
            while i < len(text) and text[i] not in "\r\n":
                if text[i] == "#":
                    end = text.find("\n", i)
                    i = len(text) if end == -1 else end
                elif text[i] in "\"'":
                    i = _scan_string_end(text, i)
                elif text[i] in "[{":
                    i = _skip_brackets(text, i)
                else:
                    i += 1
    rows = [i for i, (_, _, parsed) in enumerate(headers) if parsed == ("aot", aot)]
    if index >= len(rows):
        raise EditError("row could not be located in supported TOML text")
    header_index = rows[index]
    start, body_start, _ = headers[header_index]
    end = headers[header_index + 1][0] if header_index + 1 < len(headers) else len(text)
    synthetic = "[__ade_row__]"
    edited = apply_scalar_edit(synthetic + text[body_start:end], ("__ade_row__", field), value)
    if not edited.startswith(synthetic):
        raise EditError("row scalar verification failed")
    return text[:body_start] + edited[len(synthetic):] + text[end:]


def _append_legacy_key_row(text: str, name: str) -> str:
    """Append ``[[key]]`` carrying only its identity (the one supported registry creation)."""
    if not isinstance(name, str) or len(name) > MAX_KEY_NAME_LEN or not KEY_NAME_RE.fullmatch(name):
        raise EditError(f"key identity {name!r}: must match {KEY_NAME_RE.pattern}")
    body = text if not text or text.endswith("\n") else text + "\n"
    return body + ("\n" if body else "") + f"[[key]]\nname = {encode_toml_scalar(name)}\n"


def _metadata_domain(parts: tuple[str, ...]) -> frozenset[str] | None:
    if parts[0] == "context_budget":
        return ac.CONTEXT_BUDGET_DOMAINS
    if parts[0] in {"keys", "install"}:
        return ac.CATALOG_DOMAINS
    return None


def _validate_metadata_effective(data: dict[str, Any], *, root: Path, domains: frozenset[str]) -> None:
    try:
        if domains == ac.CONTEXT_BUDGET_DOMAINS:
            ac.context_budget_config(data)
        else:
            raw = catalog.catalog_from_effective(data)
            cat_schema = _read_json_schema_safe(
                root / "config/install.schema.json",
                expected_title="djbclark-ade install catalog",
            )
            ac.validate_tree(raw, cat_schema, label="effective install catalog")
            catalog.validate_catalog_semantics(raw, path=Path("effective install catalog"))
    except EditError:
        raise
    except (catalog.CatalogValidationError, ac.ConfigError) as error:
        raise EditError(str(error)) from error


def _validate_metadata_candidate(after: dict[str, Any], target: SetTarget, *, root: Path,
                                 home: Path, domains: frozenset[str]) -> None:
    try:
        effective = ac.load_effective(root=root, home=home, domains=domains,
                                      _candidate=(target.path, after))
    except ac.ConfigError as error:
        raise EditError(str(error)) from error
    _validate_metadata_effective(effective.data, root=root, domains=domains)


def validate_target_tree(data: dict[str, Any], target: SetTarget, *, root: Path) -> None:
    """Validate the post-edit file against the real source constraints for that kind."""
    try:
        schema = _read_json_schema_safe(
            ac.default_schema_path(root),
            expected_title="djbclark-ade effective config",
        )
        if target.kind == "local":
            ac.require_schema_version(data, target.path, required=False)
            ac.validate_tree(data, schema, label=str(target.path), partial=True)
            ac.validate_context_budget(data, path=target.path)
            ac._validate_catalog_domains(data, target.path)
            ac.reject_duplicate_services(data.get("service"), label=str(target.path))
            return
        if target.kind == "unified":
            ac.require_schema_version(data, target.path, required=True)
            ac.validate_tree(data, schema, label=str(target.path))
            ac.validate_context_budget(data, path=target.path)
            ac._validate_catalog_domains(data, target.path)
            ac.reject_duplicate_services(data.get("service"), label=str(target.path))
            return
        if target.kind == "legacy_context":
            projected = {"context_budget": data}
            ac.validate_context_budget(projected, path=target.path)
            return
        if target.kind in {"legacy_key", "legacy_install"}:
            ac.require_schema_version(data, target.path, required=True)
            cat_schema = _read_json_schema_safe(
                root / "config/install.schema.json",
                expected_title="djbclark-ade install catalog",
            )
            ac.validate_tree(data, cat_schema, label=str(target.path))
            catalog.validate_catalog_semantics(data, path=target.path)
            return
        if target.kind == "legacy_routing":
            # Full legacy shape, including unrelated [[service]] entries.
            ac.validate_legacy_routing_shape(data, target.path)
            ac.reject_duplicate_services(data.get("service"), label=str(target.path))
            return
        if target.kind == "legacy_gates":
            # Must remain a mapping; frontier numbers when present must be numeric (ade_gates parity).
            if not isinstance(data, dict):
                raise EditError(f"{target.path}: root must be a table")
            frontier = data.get("frontier")
            if frontier is not None:
                if not isinstance(frontier, dict):
                    raise EditError(f"{target.path}: [frontier] must be a table")
                for key, val in frontier.items():
                    if not ac.is_num(val):
                        raise EditError(
                            f"{target.path}: [frontier].{key} must be a number, got {val!r}"
                        )
            floors = data.get("floors")
            if floors is not None and not isinstance(floors, dict):
                raise EditError(f"{target.path}: [floors] must be a table")
            return
    except EditError:
        raise
    except (catalog.CatalogValidationError, ac.ConfigError) as error:
        raise EditError(str(error)) from error
    raise EditError(f"unknown target kind {target.kind!r}")


def _check_existing_regular_no_hardlink(path: Path) -> None:
    try:
        st = path.lstat()
    except FileNotFoundError:
        return
    except OSError as e:
        raise EditError(f"{path}: {e.strerror or e}") from e
    if stat.S_ISLNK(st.st_mode):
        raise EditError(f"{path}: refuses to edit through a symlink")
    if not stat.S_ISREG(st.st_mode):
        raise EditError(f"{path}: not a regular file")
    if st.st_nlink != 1:
        raise EditError(f"{path}: refuses to edit a hardlinked file")


@contextlib.contextmanager
def _file_lock(path: Path) -> Iterator[None]:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as e:
        raise EditError(f"{path.parent}: {e.strerror or e}") from e
    lock_path = path.with_name(path.name + ".lock")
    flags = (
        os.O_CREAT
        | os.O_RDWR
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(lock_path, flags, 0o600)
    except OSError as e:
        if e.errno == errno.ELOOP:
            raise EditError(f"{lock_path}: refuses to lock through a symlink") from e
        raise EditError(f"{lock_path}: {e.strerror or e}") from e
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise EditError(f"{lock_path}: lock file is not a regular file")
        if st.st_nlink != 1:
            raise EditError(f"{lock_path}: refuses to use a hardlinked lock file")
        deadline = time.monotonic() + LOCK_TIMEOUT_SEC
        delay = 0.005
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError as e:
                if e.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EINTR):
                    if time.monotonic() >= deadline:
                        raise EditError(f"{lock_path}: timed out acquiring file lock") from e
                    time.sleep(delay)
                    delay = min(delay * 1.5, 0.05)
                    continue
                raise EditError(f"{lock_path}: flock failed ({e.strerror or e})") from e
        yield
    finally:
        with contextlib.suppress(OSError):
            fcntl.flock(fd, fcntl.LOCK_UN)
        with contextlib.suppress(OSError):
            os.close(fd)


def _atomic_replace(path: Path, text: str, *, mode: int | None) -> None:
    if "\x00" in text:
        raise EditError(f"{path}: refuses to write NUL bytes")
    try:
        encoded = text.encode("utf-8")
    except UnicodeEncodeError as e:
        raise EditError(f"{path}: content contains invalid Unicode surrogate") from e
    if len(encoded) > MAX_FILE_BYTES:
        raise EditError(f"{path}: output exceeds {MAX_FILE_BYTES} bytes limit")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as e:
        raise EditError(f"{path.parent}: {e.strerror or e}") from e
    _check_existing_regular_no_hardlink(path)
    target_mode = 0o600 if mode is None else (stat.S_IMODE(mode) & 0o664)
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as out:
            os.fchmod(out.fileno(), target_mode)
            out.write(encoded)
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp, path)
        dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
        with contextlib.suppress(OSError):
            dir_fd = os.open(path.parent, dir_flags)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
    except OSError as e:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        clean_msg = sanitize_diagnostic(e.strerror if e.strerror else str(e))
        if e.errno is not None:
            raise OSError(e.errno, clean_msg) from e
        raise OSError(clean_msg) from e
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def _check_value_shape(parts: tuple[str, ...], value: Any) -> None:
    """Type the value for its path; arrays only where the allowlist names them."""
    if isinstance(value, dict):
        raise EditError("VALUE must be a scalar or an array of strings")
    is_array_path = (
        parts == ("context_budget", "dirs")
        or (parts[0] == "keys" and len(parts) == 3 and parts[2] in KEY_ARRAY_FIELDS)
        or (parts[0] == "install" and len(parts) == 4 and parts[1] == "component"
            and parts[3] in COMPONENT_ARRAY_FIELDS)
        or (parts[0] == "install" and len(parts) == 4 and parts[1] == "jobs" and parts[3] in JOB_ARRAY_FIELDS)
    )
    if isinstance(value, list):
        if not is_array_path:
            raise EditError("VALUE must be a scalar (arrays are only accepted for the documented array fields)")
        _check_string_array(value)
        if parts[-1] == "platforms" and not set(value) <= PLATFORM_NAMES:
            raise EditError(f"platforms must be drawn from {sorted(PLATFORM_NAMES)}")
        return
    if is_array_path:
        raise EditError(f"{'.'.join(parts)} requires an array of non-empty strings")
    if parts[0] == "context_budget" and not ac.is_num(value):
        raise EditError("context budget values must be finite numeric scalars")
    if parts[0] == "keys" and not isinstance(value, str):
        raise EditError("key metadata values must be strings")
    if parts[0] == "install" and parts[3] in CHOICE_FIELDS and not isinstance(value, bool):
        raise EditError("install chosen must be true or false")


def _install_row_exists(current: dict[str, Any], parts: tuple[str, ...]) -> bool:
    install = current.get("install", {})
    rows = install.get("component" if parts[1] == "component" else "jobs", []) if isinstance(install, dict) else []
    ident_key = INSTALL_ROWS[parts[1]][1]
    return any(isinstance(r, dict) and r.get(ident_key) == parts[2] for r in rows)


def set_scalar(
    dotted: str,
    value: Any,
    *,
    target: str = "local",
    root: Path | None = None,
    home: Path | None = None,
    dry_run: bool = False,
    create_key: bool = False,
) -> SetResult:
    """Set one scalar (or documented string-array) path. Default target is local (per-machine).

    ``create_key`` permits adding a new registry identity (``keys.NAME.FIELD``): a new
    ``[keys.NAME]`` table, or an appended ``[[key]]`` row in the legacy catalog.
    """
    raw_root = root if root is not None else ac.repo_root_from_here()
    if home is not None:
        raw_home: Path | str = home
    else:
        try:
            raw_home = Path.home()
        except (RuntimeError, OSError) as e:
            raise EditError(f"unable to determine HOME: {e}") from e
    try:
        root = _validate_dir_path(raw_root, label="root").resolve()
        home_path = _validate_dir_path(raw_home, label="home").resolve()
    except OSError as e:
        raise EditError(f"invalid root/home path: {e.strerror or e}") from e
    _validate_dir_path(root, label="root")
    _validate_dir_path(home_path, label="home")
    resolved = resolve_set_target(dotted, target=target, root=root, home=home_path)
    parts = split_dotted_path(dotted)
    domains = _metadata_domain(parts)
    _check_value_shape(parts, value)
    if create_key and parts[0] != "keys":
        raise EditError("--create-key applies only to keys.NAME.FIELD paths")
    creating = False
    _check_existing_regular_no_hardlink(resolved.path)

    with _file_lock(resolved.path):
        if parts[0] in {"keys", "install"}:
            try:
                current = ac.load_effective(root=root, home=home_path, domains=ac.CATALOG_DOMAINS)
            except ac.ConfigError as error:
                raise EditError(str(error)) from error
            _validate_metadata_effective(current.data, root=root, domains=ac.CATALOG_DOMAINS)
            if parts[0] == "keys" and parts[1] not in current.data.get("keys", {}):
                if not create_key:
                    raise EditError(
                        f"key {parts[1]!r}: creating a new registry identity needs --create-key"
                    )
                if len(parts[1]) > MAX_KEY_NAME_LEN or not KEY_NAME_RE.fullmatch(parts[1]):
                    raise EditError(f"key identity {parts[1]!r}: must match {KEY_NAME_RE.pattern}")
                creating = True
            if parts[0] == "install" and not _install_row_exists(current.data, parts):
                raise EditError(f"{dotted}: creating new install rows is not supported")
        mode: int | None = None
        exists = _input_present_safe(resolved.path)
        if not exists:
            if resolved.kind != "local":
                raise EditError(
                    f"{resolved.path}: refuses to create a new {resolved.kind} file "
                    "(local is the only create-on-set target; repo set edits the "
                    "current source of that domain)"
                )
            text_before = ""
            before_tree: dict[str, Any] = {}
            before_value = None
            missing_before = True
        else:
            text_before, mode = _read_text_regular(resolved.path)
            before_tree = _parse_file_tree(text_before, resolved.path)
            if creating and resolved.row is not None:
                # Legacy registry: append the identity row first, then edit it like any existing row.
                text_before = _append_legacy_key_row(text_before, parts[1])
                before_tree = _parse_file_tree(text_before, resolved.path)
            try:
                if resolved.row is not None:
                    before_value = _rows_at(before_tree, resolved.row[0])[
                        _row_index(before_tree, resolved.row)][resolved.file_parts[0]]
                else:
                    before_value = get_from_tree(before_tree, resolved.file_parts)
                missing_before = False
            except KeyError:
                before_value = None
                missing_before = True
            if not missing_before and isinstance(before_value, dict):
                raise EditError(f"{dotted}: existing value is a table; scalar set refuses to replace it")
            if not missing_before and isinstance(before_value, list) and not isinstance(value, list):
                raise EditError(f"{dotted}: existing value is an array; scalar set refuses to replace it")

        if not missing_before and values_equal(before_value, value):
            if domains is not None:
                validate_target_tree(before_tree, resolved, root=root)
                _validate_metadata_candidate(before_tree, resolved, root=root, home=home_path, domains=domains)
            return SetResult(
                target=resolved,
                before=before_value,
                after=value,
                changed=False,
                dry_run=dry_run,
                adoption=ADOPTION_RECORDED_ONLY,
                adoption_note=ADOPTION_NOTE,
                text_before=text_before,
                text_after=text_before,
            )

        # If the value exists in the parsed tree but we could not find a simple
        # assignment (dotted key / inline / etc.), refuse rather than double-write.
        if not missing_before and resolved.row is None:
            hit = find_scalar_assignment(
                text_before, resolved.file_parts[:-1], resolved.file_parts[-1]
            )
            if hit is None:
                raise EditError(
                    f"{dotted}: present in parsed TOML but not as a simple "
                    "table key assignment; refused"
                )

        if resolved.row is not None:
            index = _row_index(before_tree, resolved.row)
            text_after = _row_edit(text_before, resolved.row[0], index, resolved.file_parts[0], value)
        else:
            text_after = apply_scalar_edit(text_before, resolved.file_parts, value)
        after_tree = _parse_file_tree(text_after, resolved.path)
        if resolved.row is not None:
            expected = copy.deepcopy(before_tree)
            _rows_at(expected, resolved.row[0])[_row_index(expected, resolved.row)][resolved.file_parts[0]] = (
                copy.deepcopy(value))
        else:
            expected = set_in_tree(before_tree, resolved.file_parts, value)
        if not values_equal(after_tree, expected):
            raise EditError(
                f"{dotted}: edit verification failed "
                "(parsed tree is not exactly the requested change)"
            )
        validate_target_tree(after_tree, resolved, root=root)
        if domains is not None:
            _validate_metadata_candidate(after_tree, resolved, root=root, home=home_path, domains=domains)

        if not dry_run:
            _atomic_replace(resolved.path, text_after, mode=mode)
            # Re-read proof for non-create writes.
            text_read, _ = _read_text_regular(resolved.path)
            if text_read != text_after:
                raise EditError(f"{resolved.path}: read-back mismatch after write")

        return SetResult(
            target=resolved,
            before=before_value,
            after=value,
            changed=True,
            dry_run=dry_run,
            adoption=ADOPTION_RECORDED_ONLY,
            adoption_note=ADOPTION_NOTE,
            text_before=text_before,
            text_after=text_after,
        )
