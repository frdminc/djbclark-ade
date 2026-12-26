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
MAX_DIAGNOSTIC_LEN = 512
MAX_INT_OPT = 1_000_000
_HTTP_CHUNK_BYTES = 65536
_RED = "[REDACTED]"


# ---------- diagnostic sanitization (strictly linear O(N)) ----------

_CTRL_ESC_INVIS_RE = re.compile(
    r"[\x00-\x08\x0a-\x0d\x0e-\x1f\x7f-\x9f\u00ad\u034f\u061c\u115f\u1160"
    r"\u17b4\u17b5\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f\u3164"
    r"\ud800-\udfff\ufe00-\ufe0f\ufeff\uffa0\ufff9-\ufffb"
    r"\U000e0000-\U000e007f\U000e0100-\U000e01ef]"
)
_INVIS_CODEPOINTS = frozenset({
    0x00AD, 0x034F, 0x061C, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x180E,
    0x3164, 0xFEFF, 0xFFA0, 0xFFF9, 0xFFFA, 0xFFFB,
})
_JSON_DELIM_MAP = {
    "20": " ", "23": "#", "25": "%", "26": "&", "2b": "+", "2f": "/",
    "3a": ":", "3b": ";", "3d": "=", "3f": "?", "40": "@",
}
_JSON_ESC_DELIM_RE = re.compile(
    r"\\(?:/|u00(20|23|25|26|2[bBfF]|3[aAbBdDfF]|40)|x(20|23|25|26|2[bBfF]|3[aAbBdDfF]|40))"
)
_ESC_LINE_START = r"(?:(?<=\\n)|(?<=\\r)|(?<![A-Za-z0-9]))"
_ESC_B64_START = r"(?:(?<=\\n)|(?<=\\r)|(?<![A-Za-z0-9+/=_-]))"
_PEM_BEGIN_RE = re.compile(
    r"-----BEGIN ([A-Z0-9 -]{1,64})-----",
    re.I,
)
_PEM_END_RE = re.compile(r"-----END [A-Z0-9 -]{1,64}-----", re.I)
_PPK_HEADER_RE = re.compile(r"PuTTY-User-Key-File-\d+:[^\r\n]*", re.I)
_PPK_TAIL_RE = re.compile(r"Private-(?:MAC|Hash)\s*:\s*(?:[0-9a-fA-F]+|[^\s\"'\\,;]+)", re.I)
_PPK_PRIV_LINES_RE = re.compile(_ESC_LINE_START + r"Private-Lines\s*:\s*\d+", re.I)
_PPK_STANDALONE_MAC_RE = re.compile(
    _ESC_LINE_START + r"(Private-(?:MAC|Hash)|Argon2-Salt)(\s*:\s*)(?!\[REDACTED\])(?:[0-9a-fA-F]{4,}|[^\s\"'\\,;]+)",
    re.I,
)
_DER_PKCS8_LONG_RE = re.compile(
    _ESC_B64_START + r"(?:MII|MIG)[A-Za-z0-9+/=_-]+(?:(?:\\r\\n|\\n|\\r|\r\n|\n|\r)[A-Za-z0-9+/=_-]+)*"
)
_DER_PKCS8_SHORT_RE = re.compile(
    _ESC_B64_START + r"(?:MC4CAQAw|MD4CAQAw|MF4CAQAw|MIGHAgEA|MIGTAgEA|MIG2AgEA|MHcCAQEE)[A-Za-z0-9+/=_-]{20,}"
)
_DER_BREAK_RE = re.compile(r"\\r\\n|\\n|\\r|\r\n|\n|\r")

_SECRET_KV_SET = frozenset({
    "password", "passwd", "pwd", "passphrase",
    "client_secret", "clientsecret", "webhook_secret", "webhooksecret",
    "secret_key", "secretkey", "secret",
    "api_key", "apikey", "access_key", "accesskey",
    "private_key", "privatekey", "signing_key", "signingkey",
    "encryption_key", "encryptionkey", "master_key", "masterkey",
    "license_key", "licensekey", "session_key", "sessionkey",
    "auth_key", "authkey",
    "access_token", "accesstoken", "refresh_token", "refreshtoken",
    "auth_token", "authtoken", "id_token", "idtoken",
    "api_token", "apitoken", "session_token", "sessiontoken",
    "csrf_token", "csrftoken", "xsrf_token", "xsrftoken",
    "bearer_token", "bearertoken", "bot_token", "bottoken",
    "oauth_token", "oauthtoken", "oauth_signature", "oauthsignature",
    "token", "sig", "signature", "hmac",
    "x_amz_signature", "x_amz_security_token", "x_amz_credential",
    "x_goog_signature", "x_goog_credential", "x_goog_security_token",
    "ovh_consumer_key", "ovhconsumerkey", "ovh_cons_key", "ovhconskey",
    "ovh_app_key", "ovhappkey", "ovh_application_key", "ovhapplicationkey",
    "ovh_app_secret", "ovhappsecret", "ovh_application_secret", "ovhapplicationsecret",
    "ovh_ck", "ovh_ak", "ovh_as", "ovh_sig", "ovh_signature",
    "consumer_key", "consumerkey", "application_key", "applicationkey",
    "application_secret", "applicationsecret", "app_key", "appkey",
    "app_secret", "appsecret",
})
_HEADER_SECRET_SET = frozenset({
    "authorization", "proxy_authorization",
    "set_cookie", "set_cookie2", "cookie", "cookie2",
    "x_api_key", "api_key", "apikey", "x_auth_token", "x_access_token",
    "x_session_token", "x_csrf_token", "x_xsrf_token", "x_secret", "x_token",
    "x_webhook_secret", "x_hub_signature", "x_hub_signature_256",
    "x_signature", "x_goog_api_key", "x_amz_security_token", "x_amz_signature",
    "private_token", "job_token", "deploy_token",
    "x_vault_token", "x_nomad_token", "x_consul_token", "x_gitlab_token",
    "x_ovh_application", "x_ovh_consumer", "x_ovh_signature",
})
_JSON_KV_SET = _SECRET_KV_SET | _HEADER_SECRET_SET
_QUERY_SECRET_SET = _SECRET_KV_SET | frozenset({
    "key", "auth", "bearer", "pass", "code", "googleaccessid", "mac", "digest",
})
_CLI_SECRET_FLAG_SET = _SECRET_KV_SET | frozenset({
    "pass", "bearer", "auth", "credential", "credentials", "cookie",
    "db_password", "proxy_password", "pgpassword", "mysql_password", "redis_password",
    "github_token", "gitlab_token", "hf_token", "private_token", "oauth2_bearer",
})
_AUTH_SCHEMES = frozenset({
    "bearer", "basic", "digest", "token", "ntlm", "negotiate",
    "aws4-hmac-sha256", "apikey", "api-key", "mac", "hawk",
})
_PROSE_STOPWORDS = frozenset({
    "a", "an", "and", "are", "as", "at", "auth", "authentication", "authorization",
    "absent", "accepted", "access", "arg", "argument", "based", "be", "been",
    "being", "by", "can", "cache", "cached", "change", "changed", "check", "checks",
    "configured", "could", "credential", "credentials", "denied", "did", "digest",
    "disabled", "do", "does", "empty", "enabled", "encrypted", "encryption",
    "entered", "env", "error", "expected", "expired", "failed", "false", "field",
    "file", "flag", "flow", "for", "format", "found", "from", "grant", "had",
    "has", "hash", "hashed", "have", "header", "headers", "here", "hidden", "http",
    "if", "ignored", "in", "incorrect", "input", "invalid", "is", "it", "its",
    "key", "keys", "keychain", "keyring", "less", "loaded", "login", "manager",
    "masked", "may", "method", "mismatch", "missing", "mode", "must", "my", "name",
    "needed", "no", "none", "not", "null", "of", "ok", "omitted", "on", "only",
    "option", "or", "our", "param", "parameter", "passed", "policy", "prefix",
    "present", "prompt", "prompts", "protected", "provided", "read", "received",
    "redacted", "rejected", "required", "reset", "rules", "salt", "salted", "saved",
    "scheme", "sent", "set", "should", "skipped", "stdin", "store", "stored",
    "strength", "string", "supplied", "support", "supported", "that", "the",
    "their", "there", "this", "to", "token", "tokens", "true", "type", "unset",
    "update", "updated", "used", "using", "valid", "value", "via", "was", "were",
    "will", "with", "without", "would", "wrong", "your",
})
_JSON_ESC_KV_RE = re.compile(
    r'(\\"|\\u0022)([A-Za-z][A-Za-z0-9_-]{1,40})(\\"|\\u0022)'
    r'(\s*:\s*)(\\"|\\u0022)((?:\\(?!").|[^"\\])*)(\\"|\\u0022)'
)
_JSON_KV_RE = re.compile(
    r'"([A-Za-z][A-Za-z0-9_-]{1,40})"(\s*:\s*)"((?:\\.|[^"\\])*)"'
)
_HDR_QUOTED_RE = re.compile(
    r"""(["'])(?P<name>[A-Za-z][A-Za-z0-9_-]{1,32})(?P<sep>\s*:\s*)(?P<val>(?:\\.|(?!\1).)*)\1"""
)
_HDR_PREFIX_RE = re.compile(
    r"""(?<![A-Za-z0-9_-])(?P<name>[A-Za-z][A-Za-z0-9_-]{1,32})(?P<sep>[ \t]*:[ \t]*)"""
)
_NEXT_HDR_BOUNDARY_RE = re.compile(
    r"""[ \t]+(?=[A-Za-z][A-Za-z0-9_-]{1,32}:(?:[ \t]|$))"""
)
_HDR_START_RE = re.compile(
    r"""[A-Za-z][A-Za-z0-9_-]{1,32}:(?:[ \t]|$)"""
)
_STANDALONE_DIGEST_RE = re.compile(
    r"""(?i)(?<![A-Za-z0-9_-])(digest)(\s+)(?:username|realm|nonce|response|cnonce|opaque|uri)\s*=\s*[^\r\n]+"""
)
_KNOWN_TOKEN_SPECS = (
    ("age-secret-key-", True, re.compile(_ESC_LINE_START + r"AGE-SECRET-KEY-[A-Z0-9]{20,}", re.I)),
    ("sk-", False, re.compile(r"(?<![A-Za-z0-9])sk-[A-Za-z0-9_-]{16,}")),
    ("_live_", False, re.compile(r"(?<![A-Za-z0-9_])(?:sk|rk)_live_[A-Za-z0-9]{16,}")),
    ("_test_", False, re.compile(r"(?<![A-Za-z0-9_])(?:sk|rk)_test_[A-Za-z0-9]{16,}")),
    ("AIza", False, re.compile(r"(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{20,}")),
    ("ya29.", False, re.compile(r"(?<![A-Za-z0-9])ya29\.[0-9A-Za-z_.-]{16,}")),
    ("gl", False, re.compile(r"(?<![A-Za-z0-9])gl(?:pat|dt|rt|oas|soat|cbt|ptt|ft|ffct|agent)-[A-Za-z0-9_.-]{11,}[A-Za-z0-9_-]")),
    ("hf_", False, re.compile(r"(?<![A-Za-z0-9_])hf_[A-Za-z0-9]{16,}")),
    ("gh", False, re.compile(r"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})")),
    ("AKIA", False, re.compile(r"(?<![A-Za-z0-9])AKIA[0-9A-Z]{16}(?![A-Za-z0-9])")),
    ("ASIA", False, re.compile(r"(?<![A-Za-z0-9])ASIA[0-9A-Z]{16}(?![A-Za-z0-9])")),
    ("ABIA", False, re.compile(r"(?<![A-Za-z0-9])ABIA[0-9A-Z]{16}(?![A-Za-z0-9])")),
    ("ACCA", False, re.compile(r"(?<![A-Za-z0-9])ACCA[0-9A-Z]{16}(?![A-Za-z0-9])")),
    ("xox", False, re.compile(r"(?<![A-Za-z0-9])xox[baprs]-[A-Za-z0-9-]{10,}")),
    ("xapp-", False, re.compile(r"(?<![A-Za-z0-9])xapp-\d-[A-Za-z0-9-]{16,}")),
    ("npm_", False, re.compile(r"(?<![A-Za-z0-9_])npm_[A-Za-z0-9]{20,}")),
    ("pypi-", False, re.compile(r"(?<![A-Za-z0-9])pypi-[A-Za-z0-9_-]{20,}")),
    ("SG.", False, re.compile(r"(?<![A-Za-z0-9])SG\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}")),
    ("key-", False, re.compile(r"(?<![A-Za-z0-9])key-[0-9a-fA-F]{32}(?![0-9a-fA-F])")),
    ("_v1_", False, re.compile(r"(?<![A-Za-z0-9_])do[por]_v1_[0-9a-fA-F]{32,}")),
    ("SK", False, re.compile(r"(?<![A-Za-z0-9])SK[0-9a-fA-F]{32}(?![0-9a-fA-F])")),
    ("eyJ", False, re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*")),
)
_DISCORD_WEBHOOK_RE = re.compile(
    r"(?i)((?:(?:(?:ptb|canary)\.)?discord(?:app)?\.com)?/api/(?:v\d+/)?webhooks/)[0-9]{1,22}/[A-Za-z0-9._-]+"
)
_SLACK_WEBHOOK_RE = re.compile(
    r"(?i)(hooks\.[a-z0-9-]*slack[a-z0-9.-]*\.(?:com|us|gov)/(?:services|workflows|triggers)/)[A-Za-z0-9_/-]*[A-Za-z0-9_-]"
)
_TEAMS_WEBHOOK_RE = re.compile(
    r"(?i)((?:(?:webhook|outlook|teams)\.office(?:365)?\.(?:com|us|de|cn)/webhook(?:b2)?/|/webhook(?:b2)?/[A-Za-z0-9-]+@[A-Za-z0-9-]+/IncomingWebhook/))[A-Za-z0-9._@/-]*[A-Za-z0-9_-]"
)
_POWER_WORKFLOW_RE = re.compile(
    r"(?i)((?:logic\.azure\.com|api\.powerplatform\.com)(?::\d{1,5})?/(?:powerautomate/automations/direct/)?workflows/)[A-Za-z0-9_-]+"
)
_TELEGRAM_BOT_RE = re.compile(r"(?i)(?<![A-Za-z0-9])(bot)\d{6,12}:[A-Za-z0-9_-]{25,}")
_QUERY_SECRET_RE = re.compile(
    r"([?&])([A-Za-z][A-Za-z0-9_-]{1,40})(=)(\[REDACTED\]|[^&#\s\"'<>)\],;]*)"
)
_BARE_KV_RE = re.compile(
    r"""(?<![A-Za-z0-9_])(?P<k>[A-Za-z][A-Za-z0-9_-]{2,40})(?P<sep>\s*[:=]\s*)(?P<v>\[REDACTED\]|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;)\]\}&]+)"""
)
_PROSE_PW_RE = re.compile(
    r"""(?i)\b(?P<lead>(?:(?:auth(?:enticat(?:e|ed|ing|ion))?|login|log\s+in|connect(?:ed|ing)?|sign(?:ed|ing)?\s+in|using|with|supplied|provided|entered)\s+(?:(?:the|a|my)\s+)?)(?:password|passwd|passphrase|pwd)\s+|(?:password|passwd|passphrase|pwd)\s+(?:is|was|are|were)\s+)(?P<v>\[REDACTED\]|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;)\]}]+)"""
)
_BARE_BEARER_RE = re.compile(
    r"""(?<![A-Za-z0-9_-])(Bearer)(\s+)(?P<v>\[REDACTED\]|[^\s"',;)\]}]+)""",
    re.I,
)
_BARE_BASIC_RE = re.compile(
    r"""(?<![A-Za-z0-9_-])(Basic)(\s+)(?P<v>\[REDACTED\]|[A-Za-z0-9+/=_-]{6,})""",
    re.I,
)
_CLI_LONG_FLAG_RE = re.compile(
    r"""(?<![A-Za-z0-9_-])(?P<flag>--(?P<name>[A-Za-z][A-Za-z0-9_-]{2,40}))(?P<sep>=|\s+)(?P<v>\[REDACTED\]|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;)\]}]+)"""
)
_CLI_USER_FLAG_RE = re.compile(
    r"""(?<![A-Za-z0-9_-])(?:(?P<flag_s>-[uU])(?P<sep_s>=|\s*)|(?P<flag_l>--(?:proxy-)?user)(?P<sep_l>=|\s+))(?P<v>\[REDACTED\](?::[^\s,;)\]}]+)?|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;)\]}]+)"""
)
_CLI_COOKIE_SHORT_RE = re.compile(
    r"""(?<![A-Za-z0-9_-])(?P<flag>-b)(?P<sep>=|\s+)(?P<v>\[REDACTED\]|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;)\]}]+)"""
)
_PCT_PLAIN_TOKEN_RE = re.compile(r"[^\s\"'<>()\[\],;]+")
_PCT_TOKEN_RE = re.compile(r"(?:[^\s\"'<>()\[\],;]+|\[REDACTED\])+")
_NON_SLASH_RE = re.compile(r"[^/]")
_PCT_DELIM_RE = re.compile(r"(?i)%(?:3a|2f|40|3d|25|20|26|3f|23)")
_BARE_USER_SKIP_PREFIXES = frozenset({
    "mailto", "xmpp", "sip", "sips", "from", "to", "cc", "bcc",
    "contact", "email", "author", "owner", "reply-to",
})
_BARE_USER_STOP_CHARS = frozenset(" \t\r\n/\"'<>@(),;[]{}?&=")
_BARE_USER_ALLOWED_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._%+-")
_PLAIN_HOST_RE = re.compile(
    r"(?:localhost|(?:\d{1,3}\.){3}\d{1,3}|\[[0-9a-fA-F:]+\]|"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.[A-Za-z]{2,24})"
    r"(?::\d{1,5})?",
    re.I,
)
_SCHEME_CHAR_SET = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+.-")
_AUTH_STOP_CHARS = frozenset("/?# \t\n\r\"'<>;,)]}")
_WIDE_STOP_CHARS = frozenset("/?#\n\r\"'")
_HOST_DELIM_CHARS = frozenset(" \t\n\r/?#\"')]},;<>")
_BARE_SLASH_PREFIX_CHARS = frozenset(" \t\n\r=:'\"(,;[<")


def _strip_terminal_and_invisible(text: str) -> str:
    if not _CTRL_ESC_INVIS_RE.search(text):
        return text
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        code = ord(ch)
        if ch == "\x1b":
            if i + 1 < n:
                nxt = text[i + 1]
                if nxt == "[":
                    i += 2
                    while i < n and 0x20 <= ord(text[i]) <= 0x3F:
                        i += 1
                    if i < n and 0x40 <= ord(text[i]) <= 0x7E:
                        i += 1
                    continue
                if nxt in "]PX^_":
                    i += 2
                    while i < n:
                        c = text[i]
                        if c == "\x07" or c == "\x9c":
                            i += 1
                            break
                        if c == "\x1b" and i + 1 < n and text[i + 1] == "\\":
                            i += 2
                            break
                        i += 1
                    continue
                if nxt == "$":
                    i += 2
                    if i < n and text[i] in "()*+-./":
                        i += 1
                    if i < n and 0x30 <= ord(text[i]) <= 0x7E:
                        i += 1
                    continue
                if nxt in "()*+-./%#&":
                    i += 2
                    while i < n and 0x20 <= ord(text[i]) <= 0x2F:
                        i += 1
                    if i < n and 0x30 <= ord(text[i]) <= 0x7E:
                        i += 1
                    continue
                if 0x30 <= ord(nxt) <= 0x7E:
                    i += 2
                    continue
            i += 1
            continue
        if ch == "\x9b":
            i += 1
            while i < n and 0x20 <= ord(text[i]) <= 0x3F:
                i += 1
            if i < n and 0x40 <= ord(text[i]) <= 0x7E:
                i += 1
            continue
        if ch in "\x90\x98\x9d\x9e\x9f":
            i += 1
            while i < n:
                c = text[i]
                if c == "\x07" or c == "\x9c":
                    i += 1
                    break
                if c == "\x1b" and i + 1 < n and text[i + 1] == "\\":
                    i += 2
                    break
                i += 1
            continue
        if ch == "\r":
            out.append("\n")
            if i + 1 < n and text[i + 1] == "\n":
                i += 2
            else:
                i += 1
            continue
        if ch == "\n":
            out.append("\n")
            i += 1
            continue
        if ch in "\t\x0b\x0c\x85\u2028\u2029":
            out.append(" ")
            i += 1
            continue
        if (
            code <= 0x1F
            or 0x7F <= code <= 0x9F
            or 0xD800 <= code <= 0xDFFF
            or code in _INVIS_CODEPOINTS
            or 0x200B <= code <= 0x200F
            or 0x202A <= code <= 0x202E
            or 0x2060 <= code <= 0x206F
            or 0xFE00 <= code <= 0xFE0F
            or 0xE0000 <= code <= 0xE007F
            or 0xE0100 <= code <= 0xE01EF
            or unicodedata.category(ch) == "Cf"
        ):
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _normalize_escaped_delimiters(text: str) -> str:
    if "\\" not in text:
        return text

    def _repl(m: re.Match[str]) -> str:
        raw = m.group(0)
        if raw == r"\/":
            return "/"
        hx = (m.group(1) or m.group(2) or "").lower()
        return _JSON_DELIM_MAP.get(hx, raw)

    return _JSON_ESC_DELIM_RE.sub(_repl, text)


def _consume_ppk_body(text: str, pos: int) -> int:
    n = len(text)
    i = pos
    while i < n:
        if text.startswith("\\r\\n", i):
            i += 4
            continue
        if text.startswith("\\n", i) or text.startswith("\\r", i):
            i += 2
            continue
        if text[i] in "\r\n \t":
            i += 1
            continue
        tail = _PPK_TAIL_RE.match(text, i)
        if tail:
            return tail.end()
        if text[i] in "\"'":
            break
        line_start = i
        while i < n and text[i] not in "\r\n\"'":
            if text[i] == "\\" and i + 1 < n and text[i + 1] in "rn":
                break
            i += 1
        seg = text[line_start:i].strip()
        if not seg:
            break
        if re.fullmatch(r"[A-Za-z0-9+/=]+", seg):
            continue
        if re.match(r"^(?:Encryption|Comment|Public-Lines|Key-Derivation|Argon2-\w+|Private-Lines)\s*:", seg, re.I):
            continue
        return line_start
    return i


def _redact_armored_blocks(text: str) -> str:
    if "-----BEGIN" in text or "-----begin" in text or "PRIVATE KEY" in text.upper() or "SECRET KEY" in text.upper():
        out: list[str] = []
        pos = 0
        for m in _PEM_BEGIN_RE.finditer(text):
            if m.start() < pos:
                continue
            label = m.group(1).upper()
            if "PRIVATE KEY" not in label and "SECRET KEY" not in label:
                continue
            out.append(text[pos:m.start()])
            out.append(_RED)
            end_m = _PEM_END_RE.search(text, m.end())
            if end_m:
                pos = end_m.end()
            else:
                if m.start() > 0 and text[m.start() - 1] in "\"'":
                    q = text[m.start() - 1]
                    close = text.find(q, m.end())
                    pos = close if close != -1 else len(text)
                else:
                    pos = len(text)
        if out:
            out.append(text[pos:])
            text = "".join(out)
    low = text.lower()
    if "putty-user-key-file-" in low:
        out = []
        pos = 0
        for m in _PPK_HEADER_RE.finditer(text):
            if m.start() < pos:
                continue
            out.append(text[pos:m.start()])
            out.append(_RED)
            end_pos = _consume_ppk_body(text, m.end())
            pos = end_pos if end_pos > m.end() else m.end()
        if out:
            out.append(text[pos:])
            text = "".join(out)
    if "private-lines" in text.lower():
        out = []
        pos = 0
        for m in _PPK_PRIV_LINES_RE.finditer(text):
            if m.start() < pos:
                continue
            out.append(text[pos:m.start()])
            out.append(_RED)
            end_pos = _consume_ppk_body(text, m.end())
            pos = end_pos if end_pos > m.end() else m.end()
        if out:
            out.append(text[pos:])
            text = "".join(out)
    if "private-mac" in low or "private-hash" in low or "argon2-salt" in low:
        text = _PPK_STANDALONE_MAC_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{_RED}", text)
    if "MII" in text or "MIG" in text:
        def _der_repl(m: re.Match[str]) -> str:
            raw = m.group(0)
            compact = _DER_BREAK_RE.sub("", raw)
            return _RED if len(compact) >= 80 else raw

        text = _DER_PKCS8_LONG_RE.sub(_der_repl, text)
    if "CAQ" in text:
        text = _DER_PKCS8_SHORT_RE.sub(_RED, text)
    return text


def _redact_auth_header_value(val: str) -> str:
    stripped = val.strip()
    if not stripped or stripped == _RED:
        return stripped or _RED
    parts = stripped.split(None, 1)
    if parts and parts[0].lower() in _AUTH_SCHEMES:
        return f"{parts[0]} {_RED}"
    return _RED


def _is_plain_hostname(tok: str) -> bool:
    if not tok or tok == _RED:
        return False
    return bool(_PLAIN_HOST_RE.fullmatch(tok))


def _is_smuggle_stop_token(text: str, start: int, end: int) -> bool:
    if end <= start:
        return True
    tok = text[start:end]
    if _RED in tok or "://" in tok or tok.startswith("-"):
        return True
    if _HDR_START_RE.match(text, start):
        return True
    stripped = tok.rstrip(".,;:!?")
    if stripped and stripped.islower() and stripped.isalpha() and stripped in _PROSE_STOPWORDS:
        return True
    return False


def _collapse_red_smuggle_at(text: str, pos: int, require_double: bool) -> int | None:
    """If text[pos:] starts with [REDACTED] followed by smuggled [REDACTED]/token, return end index."""
    n = len(text)
    if not text.startswith(_RED, pos):
        return None
    end = pos + len(_RED)
    count = 1
    while end < n:
        j = end
        saw_sep = False
        while j < n and text[j] in ":@/ \t":
            saw_sep = True
            j += 1
        if saw_sep and j < n and text[j] == "[" and text.startswith(_RED, j):
            end = j + len(_RED)
            count += 1
            continue
        break
    if require_double and count < 2:
        return None
    # Consume a single trailing smuggled token after horizontal space.
    j = end
    saw_space = False
    while j < n and text[j] in " \t":
        saw_space = True
        j += 1
    if saw_space and j < n and text[j] not in "\r\n,;)]}\"'<>":
        tok_end = j
        while tok_end < n and text[tok_end] not in " \t\r\n,;)]}\"'<>":
            tok_end += 1
        if tok_end > j and not _is_smuggle_stop_token(text, j, tok_end):
            return tok_end
    return end if count >= 2 else None


def _redact_urls_and_smuggling(text: str) -> str:
    n = len(text)
    if "//" in text:
        out: list[str] = []
        emit = 0
        i = 0
        rlen = len(_RED)
        while i < n:
            i = text.find("//", i)
            if i == -1:
                break
            is_scheme = False
            is_bare = False
            if i > 0 and text[i - 1] == ":":
                s_idx = i - 2
                s_lim = max(-1, i - 22)
                while s_idx > s_lim and text[s_idx] in _SCHEME_CHAR_SET:
                    s_idx -= 1
                s_start = s_idx + 1
                if s_start < i - 1 and text[s_start].isalpha():
                    is_scheme = True
            elif i == 0 or text[i - 1] in _BARE_SLASH_PREFIX_CHARS:
                is_bare = True
            if not is_scheme and not is_bare:
                i += 2
                continue
            slash_start = i
            j = i + 2
            if j < n and text[j] == "/":
                ns = _NON_SLASH_RE.search(text, j)
                j = ns.start() if ns is not None else n
            if j == n:
                break
            # eq_dbl_slash_red_red_sp: =//[REDACTED]...[REDACTED] <tok>
            if slash_start > 0 and text[slash_start - 1] == "=" and text[j] == "[":
                smug_end = _collapse_red_smuggle_at(text, j, require_double=True)
                if smug_end is not None:
                    out.append(text[emit:j])
                    out.append(_RED)
                    emit = smug_end
                    i = smug_end
                    continue
            # dbl_slash_eq_red_sp: //[key]=[REDACTED] <tok>
            if is_bare:
                eq_pos = j
                while eq_pos < n and text[eq_pos] not in "/?# \t\r\n\"'<>;,)]}=":
                    eq_pos += 1
                if eq_pos < n and text[eq_pos] == "=":
                    val_start = eq_pos + 1
                    while val_start < n and text[val_start] in " \t":
                        val_start += 1
                    if val_start < n and text[val_start] == "[":
                        smug_end = _collapse_red_smuggle_at(text, val_start, require_double=False)
                        if smug_end is not None:
                            out.append(text[emit:val_start])
                            out.append(_RED)
                            emit = smug_end
                            i = smug_end
                            continue
            # Standard authority scan (linear; stops at first terminator).
            k = j
            last_at = -1
            while k < n:
                ch = text[k]
                if ch == "[" and text.startswith(_RED, k):
                    k += rlen
                    continue
                if ch in _AUTH_STOP_CHARS:
                    break
                if ch == "@":
                    last_at = k
                k += 1
            starts_red = text[j] == "[" and text.startswith(_RED, j)
            # Redaction smuggling with spaces before @host (e.g. //[REDACTED] secret@host).
            if last_at == -1 and starts_red:
                w = k
                while w < n and text[w] not in _WIDE_STOP_CHARS:
                    if text[w] == ":" and w + 2 < n and text[w + 1] == "/" and text[w + 2] == "/":
                        break
                    if text[w] == "@":
                        if w + 1 < n and (text[w + 1].isalnum() or text[w + 1] == "["):
                            last_at = w
                    w += 1
            if last_at > j:
                out.append(text[emit:j])
                out.append(_RED)
                emit = last_at
                i = last_at + 1
                continue
            # scheme://user/pw@host or scheme://[REDACTED]/pw@host (non-host before slash).
            if k < n and text[k] == "/" and k > j:
                first_seg = text[j:k]
                if (
                    first_seg == _RED
                    or ":" in first_seg
                    or ("." not in first_seg and first_seg.lower() != "localhost")
                ):
                    p = k + 1
                    pw_at = -1
                    while p < n:
                        ch = text[p]
                        if ch == "[" and text.startswith(_RED, p):
                            p += rlen
                            continue
                        if ch in _AUTH_STOP_CHARS:
                            break
                        if ch == "@":
                            pw_at = p
                        p += 1
                    if pw_at > k + 1:
                        out.append(text[emit:j])
                        out.append(_RED)
                        emit = pw_at
                        i = pw_at + 1
                        continue
            # scheme://[REDACTED] <tok>, //[REDACTED] <tok>, or //[REDACTED]:[REDACTED] <tok>.
            if last_at == -1 and starts_red:
                smug_end = _collapse_red_smuggle_at(text, j, require_double=False)
                if smug_end is not None and smug_end > j + rlen:
                    out.append(text[emit:j])
                    out.append(_RED)
                    emit = smug_end
                    i = smug_end
                    continue
            # scheme://[REDACTED]:SECRET (non-port suffix without @).
            if last_at == -1 and starts_red and k > j + rlen and text[j + rlen] == ":":
                after_colon = text[j + rlen + 1:k]
                if after_colon and not after_colon.isdigit():
                    out.append(text[emit:j])
                    out.append(_RED)
                    emit = k
                    i = k
                    continue
            i = max(j, k)
        if out:
            out.append(text[emit:])
            text = "".join(out)
    text = _redact_slash_colon_pw(text)
    text = _redact_bare_user_pass(text)
    text = _redact_bare_at_slash(text)
    if "[REDACTED]@" in text:
        out = []
        emit = 0
        pos = 0
        marker = f"{_RED}@"
        mlen = len(marker)
        n = len(text)
        while True:
            idx = text.find(marker, pos)
            if idx == -1:
                break
            tok_start = idx + mlen
            tok_end = tok_start
            while tok_end < n and text[tok_end] not in _HOST_DELIM_CHARS:
                tok_end += 1
            tok = text[tok_start:tok_end]
            if not tok:
                if tok_start < n and text[tok_start] == "/":
                    p = tok_start + 1
                    pw_at = -1
                    while p < n and text[p] not in " \t\r\n?#\"'<>;,)]}":
                        if text[p] == ":" and p + 2 < n and text[p + 1] == "/" and text[p + 2] == "/":
                            break
                        if text[p] == "@":
                            pw_at = p
                        p += 1
                    if pw_at > tok_start + 1:
                        out.append(text[emit:idx])
                        out.append(_RED)
                        emit = pw_at
                        pos = pw_at + 1
                        continue
                    pos = p
                    continue
                pos = tok_start
                continue
            if "@" in tok:
                last_rel = tok.rfind("@")
                after = tok[last_rel + 1:]
                out.append(text[emit:tok_start])
                if after and _is_plain_hostname(after):
                    out.append(tok[last_rel:])
                emit = tok_end
                pos = tok_end
                continue
            if tok == _RED or not _is_plain_hostname(tok):
                out.append(text[emit:idx])
                out.append(_RED)
                emit = tok_end
                pos = tok_end
                continue
            pos = tok_end
        if out:
            out.append(text[emit:])
            text = "".join(out)
    return text


def _redact_slash_colon_pw(text: str) -> str:
    if "/:" not in text or "@" not in text:
        return text
    out: list[str] = []
    emit = 0
    pos = 0
    n = len(text)
    while True:
        idx = text.find("/:", pos)
        if idx == -1:
            break
        pos = idx + 2
        if idx > 0 and text[idx - 1] == ":":
            continue
        j = idx + 2
        while j < n and text[j] not in " \t\r\n@?#\"'<>":
            j += 1
        if j <= idx + 2 or j >= n or text[j] != "@":
            pos = max(pos, j)
            continue
        host_start = j + 1
        host_end = host_start
        while host_end < n and text[host_end] not in _HOST_DELIM_CHARS:
            host_end += 1
        host = text[host_start:host_end]
        if idx > 0 and (text[idx - 1].isalnum() or text[idx - 1] == "_") and not _is_plain_hostname(host):
            pos = host_end
            continue
        if text[idx + 2:j] == _RED:
            pos = j + 1
            continue
        out.append(text[emit:idx + 1])
        out.append(_RED)
        emit = j
        pos = j + 1
    if out:
        out.append(text[emit:])
        return "".join(out)
    return text


def _redact_bare_user_pass(text: str) -> str:
    has_colon = ":" in text
    if "@" not in text or (not has_colon and "/" not in text):
        return text
    out: list[str] = []
    emit = 0
    pos = 0
    n = len(text)
    rlen = len(_RED)
    while True:
        at = text.find("@", pos)
        if at == -1:
            break
        pos = at + 1
        if at >= n - 1 or not (text[at + 1].isalnum() or text[at + 1] in ".[-/"):
            continue
        if not has_colon and at > 0 and text[at - 1] == "/":
            continue
        start = at
        colon = -1
        slash = -1
        while start > emit:
            prev = text[start - 1]
            if prev == "]" and start - emit >= rlen and text[start - rlen:start] == _RED:
                start -= rlen
                continue
            if prev == "/" and start >= 3 and text[start - 3:start] == "://":
                break
            if prev in _BARE_USER_STOP_CHARS:
                if prev == "/":
                    slash = start - 1
                    start -= 1
                    continue
                break
            start -= 1
            if prev == ":" and colon == -1:
                colon = start
        if start == at:
            continue
        seg = text[start:at]
        if seg == _RED:
            continue
        host_end = at + 1
        while host_end < n and text[host_end] not in _HOST_DELIM_CHARS:
            host_end += 1
        host = text[at + 1:host_end]
        if slash == -1:
            if colon == -1 or colon <= start or colon >= at - 1:
                continue
            if start > 0 and text[start - 1] in "_./":
                continue
            user = text[start:colon]
            if user.lower() in _BARE_USER_SKIP_PREFIXES:
                continue
            if user != _RED and not all(c in _BARE_USER_ALLOWED_CHARS for c in user):
                continue
        else:
            if colon != -1:
                first_part = seg.split(":", 1)[0]
                if first_part.lower() in _BARE_USER_SKIP_PREFIXES:
                    continue
                if not _is_plain_hostname(host) and not (
                    colon < slash and host and all(c.isalnum() or c in "._-" for c in host)
                ):
                    continue
            else:
                if not _is_plain_hostname(host):
                    continue
                if start >= 3 and text[start - 3:start] == "://":
                    first_seg = seg.split("/", 1)[0]
                    if _is_plain_hostname(first_seg):
                        continue
                trim = start
                while trim < at and text[trim] == "/":
                    trim += 1
                if trim == at:
                    continue
                start = trim
                seg = text[start:at]
                if seg == _RED:
                    continue
                if start != slash + 1:
                    first_seg = seg.split("/", 1)[0]
                    if first_seg.lower() in _BARE_USER_SKIP_PREFIXES:
                        continue
                    if not all(c in _BARE_USER_ALLOWED_CHARS or c == "/" for c in seg) and _RED not in seg:
                        continue
        out.append(text[emit:start])
        out.append(_RED)
        emit = at
    if out:
        out.append(text[emit:])
        return "".join(out)
    return text


def _redact_bare_at_slash(text: str) -> str:
    if "@" not in text or "/" not in text:
        return text
    out: list[str] = []
    emit = 0
    pos = 0
    n = len(text)
    rlen = len(_RED)
    while True:
        at = text.find("@", pos)
        if at == -1:
            break
        j = at + 1
        last_at = at
        is_ssh_host = False
        while j < n and text[j] not in " \t\r\n\"'<>(),;[]{}?#":
            if text[j] == "/":
                break
            if text[j] == ":" and last_at == at and _is_plain_hostname(text[at + 1:j]):
                is_ssh_host = True
                break
            if text[j] == "@":
                last_at = j
            j += 1
        if is_ssh_host or j >= n or text[j] != "/":
            pos = j
            continue
        if j == at + 1:
            start = at
            while start > emit and text[start - 1] not in " \t\r\n/@\"'<>":
                start -= 1
            pos = j + 1
            if start == at or text[start:at] == _RED:
                continue
            if start > 0 and (text[start - 1].isalnum() or text[start - 1] == "_"):
                continue
            out.append(text[emit:start])
            out.append(_RED)
            emit = at
            continue
        mid = text[at + 1:j]
        if last_at > at:
            after_last = text[last_at + 1:j]
            if after_last and _is_plain_hostname(after_last):
                redact_end = last_at
            else:
                redact_end = j
        else:
            if mid == _RED or _is_plain_hostname(mid):
                pos = j + 1
                continue
            redact_end = j
        start = at
        while start > emit and text[start - 1] not in " \t\r\n/@\"'<>(),;[]{}?&=":
            start -= 1
        if start == at and at - emit >= rlen and text[at - rlen:at] == _RED:
            start = at - rlen
        elif start > 0 and text[start - 1] == "]" and start - emit >= rlen and text[start - rlen:start] == _RED:
            start -= rlen
        out.append(text[emit:start])
        out.append(_RED)
        emit = redact_end
        pos = redact_end if redact_end < j else j + 1
    if out:
        out.append(text[emit:])
        return "".join(out)
    return text


_SMUG_KV_SET = _SECRET_KV_SET | _HEADER_SECRET_SET | _CLI_SECRET_FLAG_SET | frozenset({
    "tok", "pass", "key", "auth", "pwd",
})
_RED_SMUG_PREFIX_RE = re.compile(
    r"""(?i)(?<![A-Za-z0-9_])(?:(?:bearer|basic)[ \t]+|(?:--)?([A-Za-z][A-Za-z0-9_-]{1,40})[ \t]*[:=][ \t]*)$"""
)


def _redact_headers_linear(text: str) -> str:
    out: list[str] = []
    emit = 0
    pos = 0
    n = len(text)
    has_nl = "\n" in text
    while pos < n:
        m = _HDR_PREFIX_RE.search(text, pos)
        if m is None:
            break
        name = m.group("name")
        norm_n = name.lower().replace("-", "_")
        if norm_n not in _HEADER_SECRET_SET:
            pos = m.end()
            continue
        val_start = m.end()
        if has_nl:
            nl = text.find("\n", val_start)
            line_end = nl if nl != -1 else n
        else:
            line_end = n
        bm = _NEXT_HDR_BOUNDARY_RE.search(text, val_start, line_end)
        val_end = bm.start() if bm is not None else line_end
        val = text[val_start:val_end]
        v_strip = val.strip()
        if v_strip in ("", _RED, f'{_RED}"', f"{_RED}'"):
            pos = val_end
            continue
        if norm_n in ("authorization", "proxy_authorization"):
            tail_unq = v_strip.rstrip("\"'")
            parts = tail_unq.split(None, 1)
            if len(parts) == 2 and parts[0].lower() in _AUTH_SCHEMES and parts[1] == _RED:
                pos = val_end
                continue
            new_val = _redact_auth_header_value(val)
        else:
            new_val = _RED
        out.append(text[emit:val_start])
        out.append(new_val)
        emit = val_end
        pos = val_end
    if out:
        out.append(text[emit:])
        return "".join(out)
    return text


def _redact_standalone_digest(text: str) -> str:
    out: list[str] = []
    emit = 0
    pos = 0
    n = len(text)
    while pos < n:
        m = _STANDALONE_DIGEST_RE.search(text, pos)
        if m is None:
            break
        val_start = m.end(2)
        val_end = m.end()
        bm = _NEXT_HDR_BOUNDARY_RE.search(text, val_start, val_end)
        if bm is not None:
            val_end = bm.start()
        out.append(text[emit:m.start()])
        out.append(f"{m.group(1)}{m.group(2)}{_RED}")
        emit = val_end
        pos = val_end
    if out:
        out.append(text[emit:])
        return "".join(out)
    return text


def _redact_red_smug_trailing(text: str) -> str:
    if _RED not in text:
        return text
    out: list[str] = []
    emit = 0
    pos = 0
    n = len(text)
    marker = _RED
    rlen = len(marker)
    while True:
        idx = text.find(marker, pos)
        if idx == -1:
            break
        after_idx = idx + rlen
        if idx == 0 or text[idx - 1] not in " \t=:" or after_idx >= n or text[after_idx] not in ":@/ \t":
            pos = after_idx
            continue
        # Bound prefix lookup to 52 chars (max header/key length + separators).
        win_start = max(emit, idx - 52)
        pm = _RED_SMUG_PREFIX_RE.search(text, win_start, idx)
        if pm is None:
            pos = after_idx
            continue
        key = pm.group(1)
        if key is not None and key.lower().replace("-", "_") not in _SMUG_KV_SET:
            pos = after_idx
            continue
        smug_end = _collapse_red_smuggle_at(text, idx, require_double=False)
        if smug_end is not None and smug_end > after_idx:
            out.append(text[emit:idx])
            out.append(marker)
            emit = smug_end
            pos = smug_end
            continue
        pos = after_idx
    if out:
        out.append(text[emit:])
        return "".join(out)
    return text


def _redact_core_rules(text: str) -> str:
    text = _redact_armored_blocks(text)
    low = text.lower()
    if "\\" in text and ":" in text:
        def _json_esc_repl(m: re.Match[str]) -> str:
            q1, key, q2, sep, q3, val, q4 = m.groups()
            norm_k = key.lower().replace("-", "_")
            if norm_k not in _JSON_KV_SET or not val or val == _RED:
                return m.group(0)
            if norm_k in ("authorization", "proxy_authorization"):
                new_val = _redact_auth_header_value(val)
            else:
                new_val = _RED
            return f"{q1}{key}{q2}{sep}{q3}{new_val}{q4}"

        text = _JSON_ESC_KV_RE.sub(_json_esc_repl, text)
    if '"' in text and ":" in text:
        def _json_repl(m: re.Match[str]) -> str:
            key, sep, val = m.groups()
            norm_k = key.lower().replace("-", "_")
            if norm_k not in _JSON_KV_SET or not val or val == _RED:
                return m.group(0)
            if norm_k in ("authorization", "proxy_authorization"):
                new_val = _redact_auth_header_value(val)
            else:
                new_val = _RED
            return f'"{key}"{sep}"{new_val}"'

        text = _JSON_KV_RE.sub(_json_repl, text)
    if ":" in text:
        def _hdr_q_repl(m: re.Match[str]) -> str:
            quote = m.group(1)
            name = m.group("name")
            norm_n = name.lower().replace("-", "_")
            if norm_n not in _HEADER_SECRET_SET:
                return m.group(0)
            sep = m.group("sep")
            val = m.group("val")
            if norm_n in ("authorization", "proxy_authorization"):
                new_val = _redact_auth_header_value(val)
            else:
                new_val = _RED
            return f"{quote}{name}{sep}{new_val}{quote}"

        if '"' in text or "'" in text:
            text = _HDR_QUOTED_RE.sub(_hdr_q_repl, text)
        text = _redact_headers_linear(text)
    if "digest" in low:
        text = _redact_standalone_digest(text)
    for needle, is_ci, rx in _KNOWN_TOKEN_SPECS:
        if (needle in low) if is_ci else (needle in text):
            text = rx.sub(_RED, text)
    if "webhook" in low:
        text = _DISCORD_WEBHOOK_RE.sub(lambda m: f"{m.group(1)}{_RED}", text)
        text = _TEAMS_WEBHOOK_RE.sub(lambda m: f"{m.group(1)}{_RED}", text)
    if "slack" in low:
        text = _SLACK_WEBHOOK_RE.sub(lambda m: f"{m.group(1)}{_RED}", text)
    if "workflows/" in low:
        text = _POWER_WORKFLOW_RE.sub(lambda m: f"{m.group(1)}{_RED}", text)
    if "bot" in low:
        text = _TELEGRAM_BOT_RE.sub(lambda m: f"{m.group(1)}{_RED}", text)
    if ("?" in text or "&" in text) and "=" in text:
        def _q_repl(m: re.Match[str]) -> str:
            sep, key, eq, val = m.groups()
            if key.lower().replace("-", "_") not in _QUERY_SECRET_SET or not val or val == _RED:
                return m.group(0)
            return f"{sep}{key}{eq}{_RED}"

        text = _QUERY_SECRET_RE.sub(_q_repl, text)
    if "=" in text or ":" in text:
        def _kv_repl(m: re.Match[str]) -> str:
            key = m.group("k")
            if key.lower().replace("-", "_") not in _SECRET_KV_SET:
                return m.group(0)
            sep = m.group("sep")
            val = m.group("v")
            unq = val[1:-1] if len(val) >= 2 and val[0] == val[-1] and val[0] in "\"'" else val
            if not unq or unq == _RED or (unq.startswith("<") and unq.endswith(">")):
                return m.group(0)
            if ":" in sep and "=" not in sep and unq.islower() and unq.isalpha() and unq in _PROSE_STOPWORDS:
                return m.group(0)
            if len(val) >= 2 and val[0] == val[-1] and val[0] in "\"'":
                return f"{key}{sep}{val[0]}{_RED}{val[0]}"
            return f"{key}{sep}{_RED}"

        text = _BARE_KV_RE.sub(_kv_repl, text)
    if "pass" in low or "pwd" in low:
        def _pw_repl(m: re.Match[str]) -> str:
            lead = m.group("lead")
            val = m.group("v")
            unq = val[1:-1] if len(val) >= 2 and val[0] == val[-1] and val[0] in "\"'" else val
            if not unq or unq == _RED or (unq.startswith("<") and unq.endswith(">")):
                return m.group(0)
            if val[0] not in "\"'" and unq.islower() and unq.isalpha() and unq in _PROSE_STOPWORDS:
                return m.group(0)
            return f"{lead}{_RED}"

        text = _PROSE_PW_RE.sub(_pw_repl, text)
    if "bearer" in low:
        def _bearer_repl(m: re.Match[str]) -> str:
            word, sp, val = m.group(1), m.group(2), m.group("v")
            if val == _RED or (val.startswith("<") and val.endswith(">")):
                return m.group(0)
            clean_val = val.rstrip(".,;:!?")
            if clean_val.islower() and clean_val.isalpha() and clean_val in _PROSE_STOPWORDS:
                return m.group(0)
            return f"{word}{sp}{_RED}"

        text = _BARE_BEARER_RE.sub(_bearer_repl, text)
    if "basic" in low:
        def _basic_repl(m: re.Match[str]) -> str:
            word, sp, val = m.group(1), m.group(2), m.group("v")
            if val == _RED:
                return m.group(0)
            if val.islower() and val.isalpha() and val in _PROSE_STOPWORDS:
                return m.group(0)
            return f"{word}{sp}{_RED}"

        text = _BARE_BASIC_RE.sub(_basic_repl, text)
    if "-" in text:
        def _cli_repl(m: re.Match[str]) -> str:
            name = m.group("name")
            if name.lower().replace("-", "_") not in _CLI_SECRET_FLAG_SET:
                return m.group(0)
            flag, sep, val = m.group("flag"), m.group("sep"), m.group("v")
            if sep != "=" and val.startswith("--"):
                return m.group(0)
            unq = val[1:-1] if len(val) >= 2 and val[0] == val[-1] and val[0] in "\"'" else val
            if not unq or unq == _RED:
                return m.group(0)
            return f"{flag}{sep}{_RED}"

        def _cli_user_repl(m: re.Match[str]) -> str:
            flag_s = m.group("flag_s")
            flag = flag_s if flag_s is not None else m.group("flag_l")
            sep = m.group("sep_s") if flag_s is not None else m.group("sep_l")
            val = m.group("v")
            quoted = len(val) >= 2 and val[0] == val[-1] and val[0] in "\"'"
            if quoted:
                unq = val[1:-1]
                if ":" not in unq or unq == _RED:
                    return m.group(0)
                if sep == "" and unq.lower().startswith(("http://", "https://", "rl=", "rl:", "ri:")):
                    return m.group(0)
                return f"{flag}{sep}{val[0]}{_RED}{val[0]}"
            core = val.rstrip(".")
            trail = val[len(core):]
            if ":" not in core or core == _RED:
                return m.group(0)
            if sep == "" and core.lower().startswith(("http://", "https://", "rl=", "rl:", "ri:")):
                return m.group(0)
            return f"{flag}{sep}{_RED}{trail}"

        def _cli_cookie_repl(m: re.Match[str]) -> str:
            flag, sep, val = m.group("flag"), m.group("sep"), m.group("v")
            unq = val[1:-1] if len(val) >= 2 and val[0] == val[-1] and val[0] in "\"'" else val
            if "=" not in unq or unq == _RED:
                return m.group(0)
            return f"{flag}{sep}{_RED}"

        if "--" in text:
            text = _CLI_LONG_FLAG_RE.sub(_cli_repl, text)
        if (":" in text) and ("-u" in low or "-user" in low):
            text = _CLI_USER_FLAG_RE.sub(_cli_user_repl, text)
        if ("=" in text) and ("-b" in text):
            text = _CLI_COOKIE_SHORT_RE.sub(_cli_cookie_repl, text)
    text = _redact_urls_and_smuggling(text)
    text = _redact_red_smug_trailing(text)
    return text


def _redact_percent_encoded(text: str) -> str:
    if "%" not in text or not _PCT_DELIM_RE.search(text):
        return text
    rx = _PCT_TOKEN_RE if "[" in text else _PCT_PLAIN_TOKEN_RE
    out: list[str] = []
    emit = 0
    pos = 0
    n = len(text)
    while pos < n:
        m = rx.search(text, pos)
        if m is None:
            break
        tok = m.group(0)
        if "%" not in tok or not _PCT_DELIM_RE.search(tok):
            pos = m.end()
            continue
        d1 = urllib.parse.unquote(tok)
        decoded = urllib.parse.unquote(d1) if "%" in d1 else d1
        redacted = _redact_core_rules(decoded)
        # Catch percent-encoded header/URL/kv ending in [REDACTED] followed by a raw space + smuggled token.
        if (
            redacted.endswith(_RED)
            and m.end() < n
            and text[m.end()] in " \t"
            and (
                ":" in redacted
                or "=" in redacted
                or "//" in redacted
                or "bearer" in redacted.lower()
                or "basic" in redacted.lower()
            )
        ):
            j = m.end()
            while j < n and text[j] in " \t":
                j += 1
            if j < n and text[j] not in "\r\n,;)]}\"'<>":
                tok_end = j
                while tok_end < n and text[tok_end] not in " \t\r\n,;)]}\"'<>":
                    tok_end += 1
                next_tok = text[j:tok_end]
                if "%" not in next_tok and not _is_smuggle_stop_token(text, j, tok_end):
                    probe = f"{redacted} {next_tok}"
                    probe_red = _redact_core_rules(probe)
                    if probe_red != probe:
                        out.append(text[emit:m.start()])
                        out.append(probe_red)
                        emit = tok_end
                        pos = tok_end
                        continue
        if redacted != decoded:
            out.append(text[emit:m.start()])
            out.append(redacted)
            emit = m.end()
        pos = m.end()
    if out:
        out.append(text[emit:])
        return "".join(out)
    return text


def _collapse_adjacent_redacted(text: str) -> str:
    if f"{_RED}{_RED}" not in text and f"{_RED}:{_RED}" not in text and f"{_RED}@{_RED}" not in text:
        return text
    marker = _RED
    mlen = len(marker)
    out: list[str] = []
    emit = 0
    pos = 0
    n = len(text)
    while True:
        idx = text.find(marker, pos)
        if idx == -1:
            break
        end = idx + mlen
        while end < n:
            if text.startswith(marker, end):
                end += mlen
            elif end + 1 + mlen <= n and text[end] in ":@" and text.startswith(marker, end + 1):
                end += 1 + mlen
            else:
                break
        if end > idx + mlen:
            out.append(text[emit:idx])
            out.append(marker)
            emit = end
            pos = end
        else:
            pos = end
    if out:
        out.append(text[emit:])
        return "".join(out)
    return text


def sanitize_diagnostic(value: object, max_len: int | None = None) -> str:
    """Strip terminal/invisible/bidi/surrogate chars and redact secrets in O(N) time."""
    text = value if isinstance(value, str) else str(value)
    if not text:
        return ""
    text = _strip_terminal_and_invisible(text)
    text = _normalize_escaped_delimiters(text)
    text = _redact_core_rules(text)
    text = _redact_percent_encoded(text)
    text = _collapse_adjacent_redacted(text)
    if "\r" in text or "\n" in text:
        text = text.replace("\r\n", " ").replace("\r", " ").replace("\n", " ")
    if max_len is not None and len(text) > max_len:
        if max_len <= 3:
            return text[:max_len]
        cut = max_len - 3
        bracket = text.rfind("[", max(0, cut - len(_RED)), cut)
        if bracket != -1 and text.startswith(_RED, bracket) and bracket + len(_RED) > cut:
            cut = bracket
        return text[:cut] + "..."
    return text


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


def _read_fd_bounded(fd: int, max_bytes: int, label: str) -> bytes:
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        raise OSError(f"{label} is not a regular file")
    if st.st_size > max_bytes:
        raise OSError(f"{label} exceeds {max_bytes} byte limit")
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = os.read(fd, min(_HTTP_CHUNK_BYTES, max_bytes - total + 1))
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise OSError(f"{label} exceeds {max_bytes} byte limit")
        chunks.append(chunk)
    return b"".join(chunks)


def _read_file_bytes(path: Path, max_bytes: int, *, dir_fd: int | None = None, name: str | None = None) -> bytes:
    target = name if dir_fd is not None and name is not None else str(path)
    if not target or "\x00" in target:
        raise OSError("invalid file path")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(target, flags, dir_fd=dir_fd) if dir_fd is not None else os.open(target, flags)
    try:
        return _read_fd_bounded(fd, max_bytes, str(path))
    finally:
        os.close(fd)


def _read_text_file(
    path: Path,
    max_bytes: int,
    *,
    errors: str = "strict",
    dir_fd: int | None = None,
    name: str | None = None,
) -> str:
    data = _read_file_bytes(path, max_bytes, dir_fd=dir_fd, name=name)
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


def _read_source_text(run: Path, sid: str, max_bytes: int = MAX_SOURCE_BYTES) -> str | None:
    if not _validate_source_id(sid):
        return None
    sources_dir = run / "sources"
    try:
        dir_fd = _open_dir_nofollow(sources_dir)
    except OSError:
        return None
    try:
        return _read_text_file(sources_dir / f"{sid}.txt", max_bytes, errors="replace", dir_fd=dir_fd, name=f"{sid}.txt")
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
    for n, line in enumerate(raw.splitlines(), 1):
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
    lines: list[str] = []
    for row in rows:
        clean = {k: v for k, v in row.items() if not k.startswith("_")}
        try:
            lines.append(json.dumps(clean, ensure_ascii=False, allow_nan=False) + "\n")
        except (TypeError, ValueError) as exc:
            die(f"cannot serialize {path}: {exc}")
    try:
        _atomic_write_text(path, "".join(lines), mode=0o600)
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
    except (
        urllib.error.URLError,
        urllib.error.HTTPError,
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
    try:
        if out_dir.is_symlink():
            die(f"refusing symlinked sources directory: {out_dir}")
        out_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        die(f"cannot create {out_dir}: {exc}")
    safe_url = sanitize_diagnostic(url)
    safe_ctype = sanitize_diagnostic(ctype)
    safe_final = sanitize_diagnostic(final)
    header = (f"# source_id: {source_id}\n# url: {safe_url}\n# content_type: {safe_ctype}\n# http_status: {status}\n"
              f"# final_url: {safe_final}\n# via_proxy: {'true' if proxied else 'false'}\n\n")
    try:
        _atomic_write_text(out, header + text, mode=0o600)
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
    except (urllib.error.URLError, urllib.error.HTTPError, http.client.HTTPException, TimeoutError, OSError, ValueError):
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
        head_raw = _read_source_text(run, sid, MAX_EXCERPT_HEAD_BYTES)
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
        if len(out) >= MAX_SIBLINGS:
            break
        try:
            if child.is_symlink() or not child.is_dir():
                continue
            if child.resolve() == resolved_run:
                continue
            ev = child / "evidence.jsonl"
            if not ev.is_symlink() and ev.is_file():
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
