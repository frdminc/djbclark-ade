#!/usr/bin/env python3
"""Starter template for deterministic, operator-runnable Python scripts (skills/operator-script).

Copy this file into your repository, rename it, and customize:
  1. SCRIPT_NAME, DEFAULT_REASON, and your preflight checks (`preflight_checks`).
  2. The deterministic work step (`execute`).
  3. The post-flight measurement step (`measure`) — always measure real runtime properties
     (expiry, file mode, live probe) rather than assuming exit 0 implies durability.

Secret invariant: secrets move `vault -> process memory -> vault` via `sudo-secretspec get`
(captured stdout, never echoed) and `sudo-secretspec set` (stdin only, never argv/file/log).

Exit codes:
  0    ok (preflight, execute, and post-flight measurement passed)
  2    usage or invalid input argument/file
  3    preflight failed (named cause + exact fix line printed)
  4    operator cancelled, denied, or timed out
  5    external operation or protocol exchange failed
  6    storing credential or persisting state failed
  7    post-flight verification / measurement failed
  130  interrupted by operator (SIGINT / KeyboardInterrupt)
"""
from __future__ import annotations

import argparse
import hashlib
import importlib
import json
import math
import os
import re
import secrets
import selectors
import shutil
import stat
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, NoReturn, Sequence


def _load_toml_module() -> Any:
    for mod_name in ("tomllib", "tomli"):
        try:
            return importlib.import_module(mod_name)
        except ModuleNotFoundError:
            continue
    return None


tomllib: Any = _load_toml_module()

SCRIPT_NAME = "operator-script-template"
DEFAULT_REASON = f"{SCRIPT_NAME}: operator-run workflow"
DEFAULT_TIMEOUT_SEC = 45
MAX_TIMEOUT_SEC = 600
MAX_READ_BYTES = 1024 * 1024
MAX_BROKER_STDOUT_BYTES = 1024 * 1024
MAX_JSON_DEPTH = 32
MAX_JSON_NODES = 10_000
_READ_CHUNK_BYTES = 65_536

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_PREFLIGHT = 3
EXIT_CANCELLED = 4
EXIT_OPERATION = 5
EXIT_STORE = 6
EXIT_VERIFY = 7
EXIT_SIGINT = 130

_REDACTED = "[REDACTED]"
_VAULT_KEY_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,127}$")
_PROFILE_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_INVISIBLE_BIDI_RE = re.compile(
    r"["
    r"\u00ad"
    r"\u034f"
    r"\u0600-\u0605"
    r"\u061c"
    r"\u06dd"
    r"\u070f"
    r"\u0890-\u0891"
    r"\u08e2"
    r"\u115f-\u1160"
    r"\u17b4-\u17b5"
    r"\u180b-\u180f"
    r"\u200b-\u200f"
    r"\u202a-\u202e"
    r"\u2060-\u206f"
    r"\u3164"
    r"\ud800-\udfff"
    r"\ufe00-\ufe0f"
    r"\ufeff"
    r"\uffa0"
    r"\ufff9-\ufffb"
    r"\U000110bd"
    r"\U000110cd"
    r"\U00013430-\U0001343f"
    r"\U0001bca0-\U0001bca3"
    r"\U0001d173-\U0001d17a"
    r"\U000e0000-\U000e007f"
    r"\U000e0100-\U000e01ef"
    r"]+"
)
_ISO_SHIFT_RE = re.compile(r"[\x0e\x0f]+")
_ANSI_ISO_RE = re.compile(
    r"(?:\x1b\]|\x9d)[^\x07\x18\x1a\x1b\x9c]*(?:\x07|\x18|\x1a|\x1b\\|\x9c|$)"
    r"|(?:\x1b[PX^_]|\x90|\x98|\x9e|\x9f)[^\x07\x18\x1a\x1b\x9c]*(?:\x07|\x18|\x1a|\x1b\\|\x9c|$)"
    r"|(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]?"
    r"|\x1b[ -/]*[0-~]"
    r"|\x1b"
    r"|\x9c"
)
_ANSI_START_CHARS = "\x1b\x90\x98\x9b\x9c\x9d\x9e\x9f"
_CTRL_FINAL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]+")
_UNSAFE_PATH_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")

_PEM_BEGIN_RE = re.compile(
    r"(?i)-----BEGIN [A-Z0-9 ]{0,48}?(?:PRIVATE KEY|NATS USER JWT)[A-Z0-9 ]{0,32}-----"
)
_PPK_HEADER_RE = re.compile(r"(?i)PuTTY-User-Key-File-[23]:")
_PPK_ESC_NL = r"(?:\\{1,2}r\\{1,2}n|\\{1,2}n|\\{1,2}r|\r?\n)"
_PPK_FIELD_SEP = r"(?:[ \t]|\\t)*:(?:[ \t]|\\t)*"
_PPK_FIELD_VAL = r"""(?:"([^"\r\n\\]{1,512})"|'([^'\r\n\\]{1,512})'|(\[REDACTED\]|[^\s\\"'`<>,;)\]}]+))"""
_PPK_HEADERLESS_RE = re.compile(
    rf"""(?i)Private-Lines:[ \t]*\d+(?:{_PPK_ESC_NL}(?!Private-(?:MAC|Hash){_PPK_FIELD_SEP})[A-Za-z0-9+/=_-]+)*"""
    rf"""(?:{_PPK_ESC_NL}Private-(?:MAC|Hash){_PPK_FIELD_SEP}[^\s\\"'`<>,;)\]}}]+)?"""
)
_PPK_TERM_FIELD_RE = re.compile(rf"(?i)Private-(?:MAC|Hash){_PPK_FIELD_SEP}")
_PPK_MAC_ONLY_RE = re.compile(rf"(?i)(Private-MAC{_PPK_FIELD_SEP}){_PPK_FIELD_VAL}")
_PPK_HASH_ONLY_RE = re.compile(rf"(?i)(Private-Hash{_PPK_FIELD_SEP}){_PPK_FIELD_VAL}")
_PPK_SALT_RE = re.compile(rf"(?i)(Argon2-Salt{_PPK_FIELD_SEP}){_PPK_FIELD_VAL}")
_DER_PRIVATE_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9+/_-])"
    r"(?:"
    r"(?:MII|MIG|MIH)[A-Za-z0-9+/_-]{75,}[A-Za-z0-9+/_=-]*"
    r"|M[C-H][A-Za-z0-9+/_-]CAQ(?:Aw|EE)[A-Za-z0-9+/_-]{52,}[A-Za-z0-9+/_=-]*"
    r")"
)

_SLASH_PAT = r"(?:/|%2[fF]|%252[fF])"
_WEBHOOK_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            rf"(?i)(discord(?:app)?\.com{_SLASH_PAT}api(?:{_SLASH_PAT}v\d+)?{_SLASH_PAT}webhooks{_SLASH_PAT})"
            rf"[0-9]{{1,22}}{_SLASH_PAT}[A-Za-z0-9._-]+"
        ),
        r"\1[REDACTED]",
    ),
    (
        re.compile(
            rf"(?i)(hooks\.slack(?:-[a-z0-9]+)?\.com{_SLASH_PAT}(?:services|workflows|triggers){_SLASH_PAT})"
            rf"[A-Za-z0-9_-]+(?:{_SLASH_PAT}[A-Za-z0-9._-]+){{1,2}}"
        ),
        r"\1[REDACTED]",
    ),
    (
        re.compile(rf"(?i)(\.webhook\.office\.com{_SLASH_PAT}webhookb2{_SLASH_PAT})[A-Za-z0-9@._/%-]+"),
        r"\1[REDACTED]",
    ),
    (
        re.compile(r"(?i)(hooks\.zapier\.com/hooks/catch/)[0-9]+/[A-Za-z0-9_-]+"),
        r"\1[REDACTED]",
    ),
    (
        re.compile(r"(?i)(/hooks/)[A-Za-z0-9]{20,}"),
        r"\1[REDACTED]",
    ),
    (
        re.compile(r"(?i)(api\.telegram\.org/bot)[0-9]{6,15}:[A-Za-z0-9_-]{20,}"),
        r"\1[REDACTED]",
    ),
    (
        re.compile(r"(?<![A-Za-z0-9_])bot[0-9]{6,15}:[A-Za-z0-9_-]{20,}"),
        "bot[REDACTED]",
    ),
)

_URI_ANCHOR_RE = re.compile(
    r"(?i)(?:://|%3a%2f%2f|%253a%252f%252f|(?<==)[ \t]*//|(?<=\[REDACTED\])(?://|%2f%2f|%252f%252f)|(?<=[\s\"'`(\[,;])//|^//)"
)
_AT_SEP_RE = re.compile(r"(?i)(?:%2540|%40|@)")
_SP_SEP_RE = re.compile(r"(?i)(?:[ \t]|%20|%2520)+")
_SL_SEP_RE = re.compile(r"(?i)(?:/|%2f|%252f)")
_URI_SCHEME_START_RE = re.compile(r"(?i)(?:https?|ftp|ssh|ws|wss|file|unix)://")
_URI_RED_PREFIX_RE = re.compile(r"(?:[^\s\"'`<>@:/%]+:[ \t]*)?\[REDACTED\]")
_URI_RED_SEP_RE = re.compile(r"(?:[:/ \t=]|%20|%2520|%2[fF]|%252[fF]|%3[aAdD]|%253[aAdD])+")
_URI_EMPTY_PORT_SLASH_RE = re.compile(r"""[^\s"'`<>@:/%]*:/[^\s"'`<>?#,;)]+""")
_URI_NEXT_HDR_RE = re.compile(r"(?i)(?:[A-Za-z][A-Za-z0-9-]{0,63}:[ \t]|X-[A-Za-z0-9-]+:)")
_NEXT_HTTP_HDR_BOUNDARY_RE = re.compile(
    r"(?i)(?<=[ \t])(?:[A-Za-z][A-Za-z0-9-]{0,63}:[ \t]|X-[A-Za-z0-9-]+:)"
)
_ESC_CRLF_RE = re.compile(r"\\(?:r\\n|n|r)")
_CLEAN_HOST_RE = re.compile(
    r"(?i)^(?:localhost|\d{1,3}(?:\.\d{1,3}){3}|\[[0-9a-f:]+\]|[a-z0-9-]+(?:\.[a-z0-9-]+)+)(?::\d{1,5})?$"
)
_CLEAN_HOST_STRICT_RE = re.compile(
    r"(?i)^(?:localhost|\d{1,3}(?:\.\d{1,3}){3}|\[[0-9a-f:]+\]|[a-z0-9-]+(?:\.[0-9-]*[a-z][a-z0-9-]*)+)(?::\d{1,5})?$"
)
_CLEAN_SINGLE_LABEL_HOST_RE = re.compile(r"^[a-z](?:[a-z-]{0,28}[a-z])?[0-9]{0,3}$")
_CLEAN_SINGLE_LABEL_PORT_RE = re.compile(r"^[a-z](?:[a-z0-9-]{0,30}[a-z0-9])?:\d{1,5}$")
_RAW_HOST_AFTER_AT_RE = re.compile(
    r"(?i)(?:localhost|\d{1,3}(?:\.\d{1,3}){3}|\[[0-9a-f:]+\]|[a-z0-9-]+(?:\.[0-9-]*[a-z][a-z0-9-]*)+)"
    r"(?=$|[\s:/?#\"'`<>,;)\]}])"
)
_URI_PCT_SEP_RE = re.compile(r"(?i)(?:%252f|%2f|%2520|%20|%253a|%3a)")
_URI_HARD_END_RE = re.compile(r"[\r\n\"'`<>]")
_URI_HOST_STOP_RE = re.compile(r"(?i)(?:%252f|%2f|[/\s?#])")
_URI_PROSE_WORDS = frozenset({
    "or", "and", "email", "mail", "contact", "see", "to", "via", "at", "for",
    "from", "with", "in", "on", "is", "was", "use", "using", "by", "as",
})

_AUTH_HEADER_RE = re.compile(
    r"(?im)(?:(?<=\\n)|(?<=\\r)|\b)("
    r"(?:set-)?cookie|(?:proxy-)?authorization|x-api-key|x-auth-token|x-access-token|"
    r"x-session-token|x-csrf-token|x-xsrf-token|private-token|x-gitlab-token|"
    r"x-github-token|x-ovh-consumer|x-ovh-signature|x-ovh-application|"
    r"x-slack-signature|x-hub-signature(?:-256)?|x-webhook-secret|x-secret"
    r")((?:[ \t]*:|%3[aA]|%253[aA])(?:%20|%2520|[ \t])*)"
    r"(?![\r\n]|\\(?:r\\n|n|r)|[ \t]|%20|%2520|$)([^\r\n\\]*(?:\\(?!(?:r\\n|n|r))[^\r\n\\]*)*)"
)
_DIGEST_STANDALONE_RE = re.compile(
    r"(?i)(?:(?<=%20)|(?<=%2520)|\b)(digest)([ \t]+|%20|%2520)(?:username|realm|nonce|cnonce|uri|response|opaque|nc|qop|algorithm)=[^\r\n]+"
)
_BASIC_STANDALONE_RE = re.compile(
    r"(?i)(?:(?<=%20)|(?<=%2520)|\b)(basic)([ \t]+|%20|%2520)(\[REDACTED\]|[A-Za-z0-9+/=%_-]{8,}(?![A-Za-z0-9+/=%_-]))"
)
_PROSE_BEARER_WORDS = (
    r"token|tokens|auth|authentication|authorization|header|headers|scheme|credential|"
    r"credentials|value|values|prefix|flow|mode|grant|format|string|missing|required|"
    r"invalid|expired|failed|error|not|is|was|must|should|can|will|may|might|could|"
    r"would|or|and|for|with|in|to|from|only|if|when|as|by|on|at|of|be|been|being|has|"
    r"have|had|no|none|null|empty|unset|absent|blank|omitted|dropped|stripped|redacted|"
    r"masked|hidden|configured|provided|present|supplied|passed|sent|received|expected|"
    r"accepted|supported|enabled|disabled|rejected|denied|malformed|valid|unknown|bad|"
    r"good|new|old|same|different|custom|default|standard|http|oauth|jwt|api|access|"
    r"refresh|id|session|client|server|user|app|bot|service|please|see|use|using|via|"
    r"per|type|based|challenge|realm|scope|scopes|proof|signature"
)
_BEARER_STANDALONE_RE = re.compile(
    r"(?i)(?:(?<=%20)|(?<=%2520)|\b)(bearer)([ \t]+|%20|%2520)"
    r"(?!<(?:token|redacted|secret|key|your[-_a-z]+)>)"
    rf"(?!(?:{_PROSE_BEARER_WORDS})(?:[\s,.;:!?)'\"\]]|$))"
    r"((?:\[REDACTED\]|[A-Za-z0-9._~+/=%-])+(?::(?![ \t]|$)(?:\[REDACTED\]|[A-Za-z0-9._~+/=%-]+))*)"
)

_COMBINED_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:"
    r"sk-(?:(?:ant|proj|svcacct|admin|None|live|test)-[A-Za-z0-9_-]{16,}|[A-Za-z0-9_-]{20,})"
    r"|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}"
    r"|whsec_[A-Za-z0-9+/=_-]{16,}"
    r"|AIza[0-9A-Za-z_-]{20,}"
    r"|GOCSPX-[A-Za-z0-9_-]{20,}"
    r"|ya29\.[A-Za-z0-9._-]{20,}"
    r"|gl(?:pat|dt|rt|oas|soat|ft|cbt|imt|ptt|ffct|agent)-[A-Za-z0-9._-]{16,}"
    r"|hf_[A-Za-z0-9]{20,}"
    r"|gh[pousr]_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}(?![A-Za-z0-9_])"
    r"|x(?:ox[baprs]|app)-[A-Za-z0-9-]{10,}"
    r"|npm_[A-Za-z0-9]{20,}"
    r"|pypi-[A-Za-z0-9_-]{20,}"
    r"|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"
    r"|(?:dop_v1_|doo_v1_|dor_v1_)[A-Za-z0-9]{20,}"
    r"|dapi[0-9a-f]{32}(?![0-9a-f])"
    r"|lin_api_[A-Za-z0-9]{20,}"
    r"|pplx-[A-Za-z0-9]{20,}"
    r"|(?:hvs|hvb|hvr)\.[A-Za-z0-9_-]{20,}"
    r"|S[UAONCX][A-Z2-7]{56}(?![A-Z2-7])"
    r"|sbp_[0-9a-f]{20,}"
    r"|tskey-(?:auth|api|client)-[A-Za-z0-9_-]{16,}"
    r"|(?:cfat|cfut)_[A-Za-z0-9_-]{20,}"
    r"|dp\.(?:st|pt)\.[A-Za-z0-9._-]{20,}"
    r"|r8_[A-Za-z0-9]{20,}"
    r"|gsk_[A-Za-z0-9]{20,}"
    r"|xai-[A-Za-z0-9]{20,}"
    r"|shpat_[0-9a-f]{20,}"
    r"|ATATT3xFfGF0[A-Za-z0-9_-]{20,}"
    r"|AC[0-9a-f]{32}(?![0-9a-f])"
    r"|SK[0-9a-f]{32}(?![0-9a-f])"
    r")"
)
_REDACT_AGE_RE = re.compile(r"(?i)(?<![A-Za-z0-9_])AGE-SECRET-KEY-[0-9A-Z]{20,}")
_JWT_RE = re.compile(r"(?<![A-Za-z0-9_-])ey[IJ][A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*")

_CLI_PASSIN_RE = re.compile(r"(?i)(-(?:passin|passout)[ \t]+pass:)([^\s\"'`]+)")
_CLI_SSHPASS_RE = re.compile(r"(?i)\b(sshpass\b[^\n]{0,80}?[ \t]-p[ \t]*)(?!--)([^\s\"'`]+)")
_CLI_MYSQL_RE = re.compile(r"(?i)\b((?:mysql|mysqldump|mariadb)\b[^\n]{0,80}?[ \t]-p)([^\s\"'`]+)")
_CLI_REDIS_RE = re.compile(r"(?i)\b(redis-cli\b[^\n]{0,80}?[ \t](?:-a|--pass)[ \t]+)(?!--)([^\s\"'`]+)")
_CLI_USER_PASS_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])"
    r"((?:--?(?:user|proxy-user)(?:[ \t]*=[ \t]*|[ \t]+)|-u(?:[ \t]*=[ \t]*|[ \t]+|(?!(?:nix|rl|ri)[:/]))))"
    r"(?!(?:https?|ftp|unix|file|ssh|ws|wss)://)"
    r"(\"[^\":\r\n]*:[^\"\r\n]+\"|'[^':\r\n]*:[^'\r\n]+'|[^\s:\"'`]*:[^\s\"'`]+)"
)

_KV_HINT_RE = re.compile(
    r"(?i)(?:pass|pwd|pw|secret|token|key|pat|sid|session|cookie|auth|credential|nonce|opaque|consumer|application|webhook|ovh|sig|hmac|sas|bearer|basic|digest)"
)
_OVH_SEP = r"(?:[_-]|%5[fF]|%255[fF]|%2[dD]|%252[dD])"
_PROSE_STRONG_EXACT_KEYS = (
    r"password|passwd|pwd|pw|passphrase|"
    r"auth[_-]token|access[_-]token|refresh[_-]token|api[_-]key|client[_-]secret"
)
_PROSE_EXTRA_SPECIFIC_KEYS = (
    r"id[_-]token|session[_-]token|bearer[_-]token|api[_-]token|"
    r"bot[_-]token|oauth[_-]token|csrf[_-]token|xsrf[_-]token|webhook[_-]token|"
    r"apikey|private[_-]key|signing[_-]secret|signing[_-]key|"
    r"encryption[_-]key|master[_-]key|webhook[_-]secret|webhook[_-]url|secret[_-]key|"
    r"secret[_-]access[_-]key|aws[_-]secret[_-]access[_-]key|aws[_-]session[_-]token|"
    r"session[_-]id|set[_-]cookie|proxy[_-]authorization|proxy[_-]auth|"
    r"db[_-]password|pgpassword|redis[_-]password|"
    r"smtp[_-]password|proxy[_-]pass|proxy[_-]password|"
    rf"ovh{_OVH_SEP}consumer{_OVH_SEP}key|ovh{_OVH_SEP}cons{_OVH_SEP}key|ovh{_OVH_SEP}application{_OVH_SEP}secret|"
    rf"ovh{_OVH_SEP}application{_OVH_SEP}key|ovh{_OVH_SEP}app{_OVH_SEP}secret|ovh{_OVH_SEP}app{_OVH_SEP}sec|ovh{_OVH_SEP}app{_OVH_SEP}key|"
    rf"ovh{_OVH_SEP}cons{_OVH_SEP}secret|ovh{_OVH_SEP}cons{_OVH_SEP}sec|ovh{_OVH_SEP}consumer|ovh{_OVH_SEP}ck|ovh{_OVH_SEP}as|ovh{_OVH_SEP}ak|"
    r"ovhconsumerkey|ovhconskey|ovhck|ovhas|ovhak|ovhappkey|ovhapplicationsecret|ovhapplicationkey|ovhappsec|ovhconsumer|"
    r"consumer[_-]key|consumerkey|cons[_-]key|conskey|application[_-]secret|"
    r"applicationsecret|application[_-]key|applicationkey|app[_-]secret|appsecret|"
    r"auth[_-]sig|url[_-]sig|signed[_-]url[_-]sig|aws[_-]signature|"
    r"request[_-]sig|api[_-]sig|oauth[_-]signature|x[_-]amz[_-]signature|"
    r"x[_-]amz[_-]credential|x[_-]amz[_-]security[_-]token|x[_-]goog[_-]signature|"
    r"x[_-]goog[_-]credential|x[_-]hub[_-]signature(?:[_-]256)?|x[_-]slack[_-]signature|"
    r"x[_-]ovh[_-]signature|x[_-]ovh[_-]consumer|x[_-]ovh[_-]application|"
    r"x[_-]api[_-]key|x[_-]auth[_-]token|x[_-]access[_-]token|x[_-]session[_-]token|"
    r"x[_-]csrf[_-]token|x[_-]xsrf[_-]token|private[_-]token|x[_-]gitlab[_-]token|"
    r"x[_-]github[_-]token|x[_-]webhook[_-]secret|x[_-]secret"
)
_AMBIGUOUS_EXACT_KV_KEYS = (
    r"secret|token|pat|sid|cookie|authorization|auth|credential|credentials|"
    r"nonce|cnonce|opaque|sig|signature|hmac|sas|bearer|basic|digest"
)
_EXACT_KV_KEYS = rf"{_PROSE_STRONG_EXACT_KEYS}|{_PROSE_EXTRA_SPECIFIC_KEYS}|{_AMBIGUOUS_EXACT_KV_KEYS}"
_SUFFIX_KV_KEYS = (
    r"(?:token|secret|password|passwd|passphrase|api[_-]key|apikey|"
    r"private[_-]key|client[_-]secret|access[_-]token|refresh[_-]token|consumer[_-]key|cons[_-]key|"
    r"application[_-]secret|application[_-]key|signing[_-]secret|webhook[_-]secret|webhook[_-]url|"
    r"session[_-]token|auth[_-]token|bot[_-]token|sig|signature|hmac|credential|security[_-]token)"
)
_PROSE_IS_WAS_KEYS = (
    rf"token|secret|{_PROSE_EXTRA_SPECIFIC_KEYS}"
    rf"|(?-i:[a-z]{{1,15}}(?:[_-][a-z]{{1,15}})?|[A-Z]{{1,15}}(?:[_-][A-Z]{{1,15}})?)[_-](?:{_SUFFIX_KV_KEYS})"
)
_REDACT_KV_KEYS = rf"(?:{_EXACT_KV_KEYS}|[A-Za-z0-9_-]{{1,32}}[_-](?:{_SUFFIX_KV_KEYS}))"
_EXACT_KV_KEY_RE = re.compile(rf"(?i)(?:{_EXACT_KV_KEYS})")
_REDACT_KV_KEY_RE = re.compile(rf"(?i)(?:{_REDACT_KV_KEYS})")
_KEY_PATH_SEP_RE = re.compile(r"(?i)(?:%2540|%252f|%253b|%40|%2f|%3b|[@/])")
_INLINE_KV_SEP_RE = re.compile(r"(?i)(?:%253[ad]|%3[ad]|\\u003[dD]|\\x3[dD]|[=:])")
_KV_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]*")
_UNQUOTED_VAL_ATOM = r"(?:\[REDACTED\]|(?!%20|%2520|%26|%2526)[^\s\"'`&,;)\]}])+"

_PURE_ENC_SEP_RE = re.compile(r"(?i)(?:(?:%252f|%2f)+|%2526|%26)")
_KV_HEAD_LB = r"(?:(?<![A-Za-z0-9_.-])|(?<=\\n)|(?<=\\r)|(?<=%40)|(?<=%2540)|(?<=%2[fF])|(?<=%252[fF])|(?<=%20)|(?<=%2520)|(?<=%22)|(?<=%27)|(?<=%2522)|(?<=%2527))"

_JSON_ESC_KV_HEAD_RE = re.compile(
    rf"(?i)((?<!\\)(?:\\\\)*\\?[\"'](?:{_REDACT_KV_KEYS})(?:\\\\)*\\?[\"'])"
    r"((?:[ \t]|%20|%2520)*(?::|%3[aA]|%253[aA])(?:[ \t]|%20|%2520)*)"
)
_EQ_KV_HEAD_RE = re.compile(
    rf"(?i){_KV_HEAD_LB}"
    rf"((?P<kq>\\\"|\\'|\"|'|%2522|%2527|%22|%27)?(?:{_REDACT_KV_KEYS})(?(kq)(?P=kq)|))"
    r"((?:[ \t]|%20|%2520)*(?:=|%3[dD]|%253[dD]|\\u003[dD]|\\x3[dD])(?:[ \t]|%20|%2520)*)"
)
_PROSE_KV_VALUES = frozenset({
    "missing", "expired", "invalid", "required", "empty", "none", "null", "unset",
    "ok", "failed", "error", "redacted", "not", "is", "was", "too", "must", "cannot",
    "denied", "rejected", "revoked", "present", "absent", "configured", "valid",
    "unknown", "blank", "omitted", "dropped", "stripped", "masked", "hidden",
    "bearer", "basic", "digest", "true", "false", "yes", "no",
})
_REDACT_PROSE_STOP_WORDS = _PROSE_KV_VALUES | frozenset({
    "for", "to", "from", "in", "on", "at", "of", "by", "as", "with", "or", "and",
    "if", "when", "that", "this", "the", "a", "an", "are", "be", "been", "being",
    "can", "could", "may", "might", "shall", "should", "will", "would", "has",
    "have", "had", "do", "does", "did", "check", "checks", "changed", "change",
    "reset", "rotation", "rotated", "rotate", "policy", "prompt", "file", "files",
    "path", "field", "fields", "form", "length", "short", "long", "weak", "strong",
    "mismatch", "match", "matched", "matching", "hash", "hashed", "salt", "salted",
    "store", "stored", "vault", "manager", "entry", "entries", "key", "env", "var",
    "variable", "value", "values", "secret", "header", "auth", "authentication",
    "authorization", "login", "user", "username", "account", "token", "provided",
    "supplied", "passed", "sent", "received", "expected", "accepted", "supported",
    "enabled", "disabled", "malformed", "bad", "good", "new", "old", "same",
    "different", "custom", "default", "standard", "incorrect", "wrong", "correct",
    "fail", "failure", "err", "success", "succeeded", "cant", "only", "also",
    "please", "see", "use", "using", "via", "per", "type", "based", "here", "there",
    "set", "got", "given", "entered", "typed", "required",
})
_RED_TAIL_STOP_WORDS = _PROSE_KV_VALUES | frozenset({"done", "retry", "next", "end", "subcommand"})
_REDACT_BENIGN_ALNUM_TOKENS = frozenset({
    "sha1", "sha256", "sha384", "sha512", "md5", "base64", "utf8", "utf16",
    "ipv4", "ipv6", "http2", "http3", "tls12", "tls13", "oauth2", "python3",
    "node22", "ubuntu24", "ed25519", "x25519", "ed448", "x448", "rsa2048",
    "rsa4096", "ecdsa256", "pkcs8", "x509",
})
_REDACT_LOWER_STEMS = ("secret", "passwd", "passw", "apikey", "privkey", "tok")
_REDACT_HOST_STEMS = ("token", "key", "secret", "pass", "auth", "cred", "tok", "pwd")
_EXC_TYPE_SUFFIXES = ("Error", "Exception", "Warning")
_REDACT_B64_RE = re.compile(r"^[A-Za-z0-9+/=_-]+$")
_JWT_SHAPE_RE = re.compile(r"^[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}$")
_UNQUOTED_COLON_KV_RE = re.compile(
    rf"(?i){_KV_HEAD_LB}((?:{_REDACT_KV_KEYS}))"
    r"((?:[ \t]|%20|%2520)*(?::|%3[aA]|%253[aA])(?:%20|%2520|[ \t])*)"
    r"(?![ \t]|%20|%2520)"
    rf"(\\\"(?:[^\"\\\r\n]|\\(?!\")[^\r\n])*(?:\\\"|(?=\r|\n|$))|\\'(?:[^'\\\r\n]|\\(?!')[^\r\n])*(?:\\'|(?=\r|\n|$))|\"(?:[^\"\\\r\n]|\\[^\r\n])*(?:\"|(?=\r|\n|$))|'(?:[^'\\\r\n]|\\[^\r\n])*(?:'|(?=\r|\n|$))|{_UNQUOTED_VAL_ATOM})"
)
_PROSE_WS = r"(?:[ \t]|%20|%2520)"
_PROSE_STRONG_PROSE_KEYS = (
    r"password|passwd|passphrase|pwd|pw|auth[ \t_-]+token|access[ \t_-]+token|"
    r"refresh[ \t_-]+token|api[ \t_-]+key|client[ \t_-]+secret"
)
_REDACT_PROSE_RE = re.compile(
    rf"(?i){_KV_HEAD_LB}"
    rf"(?:({_PROSE_STRONG_PROSE_KEYS})"
    rf"({_PROSE_WS}*(?:(?::|%3[aA]|%253[aA]){_PROSE_WS}*(?:(?:is|was){_PROSE_WS}+)?|(?:=|%3[dD]|%253[dD]|\\u003[dD]|\\x3[dD]){_PROSE_WS}*)|{_PROSE_WS}+(?!(?:[ \t]|%20|%2520))(?:(?:is|was){_PROSE_WS}+)?)"
    rf"|({_PROSE_IS_WAS_KEYS})({_PROSE_WS}+(?!(?:[ \t]|%20|%2520))(?:is|was){_PROSE_WS}+))"
    rf"(?![ \t]|%20|%2520)(\\\"(?:[^\"\\\r\n]|\\(?!\")[^\r\n])*(?:\\\"|(?=\r|\n|$))|\\'(?:[^'\\\r\n]|\\(?!')[^\r\n])*(?:\\'|(?=\r|\n|$))|\"(?:[^\"\\\r\n]|\\[^\r\n])*(?:\"|(?=\r|\n|$))|'(?:[^'\\\r\n]|\\[^\r\n])*(?:'|(?=\r|\n|$))|{_UNQUOTED_VAL_ATOM})"
)
_CLI_FLAG_NAMES = (
    r"token|access[-_]token|refresh[-_]token|id[-_]token|auth[-_]token|session[-_]token|"
    r"bearer|bearer[-_]token|api[-_]token|bot[-_]token|oauth[-_]token|csrf[-_]token|"
    r"xsrf[-_]token|webhook[-_]token|password|passwd|pwd|pass|passphrase|secret|"
    r"client[-_]secret|api[-_]key|apikey|private[-_]key|signing[-_]secret|signing[-_]key|"
    r"webhook[-_]secret|webhook[-_]url|cookie|set[-_]cookie|authorization|"
    r"proxy[-_]authorization|auth|credential|credentials|consumer[-_]key|cons[-_]key|"
    r"application[-_]secret|application[-_]key|ovh[-_]consumer[-_]key|ovh[-_]cons[-_]key|"
    r"ovh[-_]application[-_]secret|ovh[-_]application[-_]key|ovh[-_]app[-_]sec|ovh[-_]app[-_]key|"
    r"ovh[-_]cons[-_]secret|ovh[-_]cons[-_]sec|ovh[-_]consumer|ovh[-_]ck|ovh[-_]as|ovh[-_]ak|"
    r"ovhconskey|ovhappkey|ovhck|ovhas|ovhak|pat|db[-_]password|"
    r"redis[-_]password|smtp[-_]password|proxy[-_]pass|proxy[-_]password|master[-_]key|"
    r"encryption[-_]key|secret[-_]key|secret[-_]access[-_]key|session[-_]id|sid"
)
_CLI_FLAG_RE = re.compile(
    rf"(?i)(?:(?<![A-Za-z0-9_-])|(?<=\\n)|(?<=\\r)|(?<=%40)|(?<=%2540)|(?<=%2[fF])|(?<=%252[fF])|(?<=%20)|(?<=%2520)|(?<=%22)|(?<=%27)|(?<=%2522)|(?<=%2527))(--?(?:{_CLI_FLAG_NAMES}))"
    r"([ \t]*=[ \t]*|(?:[ \t]|%20|%2520)+(?![ \t]|%20|%2520)|[\"'][ \t]*,[ \t]*(?=[\"']))"
    r"(?!--)"
    rf"(\"(?:[^\"\\\r\n]|\\[^\r\n])*(?:\"|(?=\r|\n|$))|'(?:[^'\\\r\n]|\\[^\r\n])*(?:'|(?=\r|\n|$))|{_UNQUOTED_VAL_ATOM})"
)


class StepError(RuntimeError):
    """Structured failure with a deterministic exit code and optional operator fix hint."""

    def __init__(self, code: int, message: str, *, fix: str | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.fix = fix


@dataclass(frozen=True)
class Measurement:
    """One verified post-flight fact (non-secret) and optional operator warning."""

    label: str
    value: str
    warning: str | None = None


def _redact_pem_blocks(text: str, lower: str) -> str:
    if "-----begin" not in lower:
        return text
    out: list[str] = []
    pos = 0
    while True:
        match = _PEM_BEGIN_RE.search(text, pos)
        if match is None:
            out.append(text[pos:])
            break
        out.append(text[pos:match.start()])
        out.append(_REDACTED)
        end_idx = lower.find("-----end ", match.end())
        if end_idx == -1:
            pos = len(text)
            break
        close_idx = text.find("-----", end_idx + 9)
        if close_idx == -1 or close_idx - end_idx > 96:
            pos = len(text)
            break
        pos = close_idx + 5
    return "".join(out)


def _consume_ppk_value(text: str, start: int, limit: int) -> int:
    if start >= limit:
        return start
    ch = text[start]
    if ch in ('"', "'"):
        i = start + 1
        while i < limit and text[i] not in (ch, "\r", "\n", "\\"):
            i += 1
        if i < limit and text[i] == ch:
            return i + 1
        return i
    i = start
    while i < limit and text[i] not in " \t\r\n\\\"'`<>,;)]}":
        i += 1
    return i


def _ppk_field_repl(match: re.Match[str]) -> str:
    prefix = match.group(1)
    q_dbl = match.group(2)
    q_sgl = match.group(3)
    unq = match.group(4)
    if q_dbl is not None:
        return match.group(0) if q_dbl == _REDACTED else f'{prefix}"{_REDACTED}"'
    if q_sgl is not None:
        return match.group(0) if q_sgl == _REDACTED else f"{prefix}'{_REDACTED}'"
    if unq == _REDACTED or unq.lower() in _PROSE_KV_VALUES:
        return match.group(0)
    return f"{prefix}{_REDACTED}"


def _redact_ppk_blocks(text: str, lower: str) -> str:
    if (
        "putty-user-key-file" not in lower
        and "private-lines:" not in lower
        and "private-mac" not in lower
        and "private-hash" not in lower
        and "argon2-salt" not in lower
    ):
        return text
    if "putty-user-key-file" in lower:
        out: list[str] = []
        pos = 0
        n = len(text)
        while True:
            match = _PPK_HEADER_RE.search(text, pos)
            if match is None:
                out.append(text[pos:])
                break
            out.append(text[pos:match.start()])
            out.append(_REDACTED)
            next_hdr = _PPK_HEADER_RE.search(text, match.end())
            block_limit = n if next_hdr is None else next_hdr.start()
            term_m = _PPK_TERM_FIELD_RE.search(text, match.end(), block_limit)
            if term_m is not None:
                pos = _consume_ppk_value(text, term_m.end(), block_limit)
            else:
                priv_idx = lower.find("private-lines:", match.end(), block_limit)
                search_from = match.end() if priv_idx == -1 else priv_idx + len("private-lines:")
                stop_idx = text.find('"', search_from, block_limit)
                pos = block_limit if stop_idx == -1 else stop_idx
        text = "".join(out)
    text = _PPK_HEADERLESS_RE.sub(_REDACTED, text)
    text = _PPK_MAC_ONLY_RE.sub(_ppk_field_repl, text)
    text = _PPK_HASH_ONLY_RE.sub(_ppk_field_repl, text)
    text = _PPK_SALT_RE.sub(_ppk_field_repl, text)
    return text


def _der_repl(match: re.Match[str]) -> str:
    tok = match.group(0)
    if tok.startswith(("MII", "MIG", "MIH")):
        return _REDACTED if len(tok) >= 80 else tok
    return _REDACTED


def _strip_trailing_dots(text: str, start: int, end: int) -> int:
    while end > start and text[end - 1] == ".":
        end -= 1
    return end


def _skip_ws_or_pct_sp(text: str, pos: int, limit: int) -> int:
    p = pos
    while p < limit:
        ch = text[p]
        if ch in " \t":
            p += 1
        elif ch == "%":
            low_pct = text[p:p + 5].lower()
            if low_pct == "%2520":
                p += 5
            elif low_pct.startswith("%20"):
                p += 3
            else:
                break
        else:
            break
    return p


def _skip_ws_or_pct_sp_back(text: str, pos: int, min_pos: int) -> int:
    p = pos
    while p > min_pos:
        ch = text[p - 1]
        if ch in " \t":
            p -= 1
        elif ch == "0" and p - 3 >= min_pos and text[p - 3:p].lower() == "%20":
            p -= 3
        elif ch == "0" and p - 5 >= min_pos and text[p - 5:p].lower() == "%2520":
            p -= 5
        else:
            break
    return p


def _match_dbl_slash(text: str, pos: int, limit: int) -> int | None:
    if pos + 2 <= limit and text[pos:pos + 2] == "//":
        return pos + 2
    if pos + 6 <= limit and text[pos:pos + 6].lower() == "%2f%2f":
        return pos + 6
    if pos + 10 <= limit and text[pos:pos + 10].lower() == "%252f%252f":
        return pos + 10
    return None


def _match_dbl_slash_back(text: str, pos: int, min_pos: int) -> int:
    if pos - 2 >= min_pos and text[pos - 2:pos] == "//":
        return pos - 2
    if pos - 6 >= min_pos and text[pos - 6:pos].lower() == "%2f%2f":
        return pos - 6
    if pos - 10 >= min_pos and text[pos - 10:pos].lower() == "%252f%252f":
        return pos - 10
    return pos


def _ends_with_eq_sep(text: str, pos: int, min_pos: int) -> bool:
    if pos <= min_pos:
        return False
    if text[pos - 1] == "=":
        return True
    if pos - 3 >= min_pos and text[pos - 3:pos].lower() == "%3d":
        return True
    if pos - 5 >= min_pos and text[pos - 5:pos].lower() == "%253d":
        return True
    return False


def _is_valid_port(port_str: str) -> bool:
    if not port_str or not port_str.isascii() or not port_str.isdigit() or port_str.startswith("0"):
        return False
    val = int(port_str)
    return 1 <= val <= 65535


def _has_redact_host_stem(label: str) -> bool:
    low = label.lower()
    return any(stem in low for stem in _REDACT_HOST_STEMS)


def _is_clean_host_strict(host: str) -> bool:
    if _CLEAN_HOST_STRICT_RE.fullmatch(host) is None:
        return False
    if host.startswith("["):
        if host.endswith("]"):
            return True
        idx = host.rfind("]:")
        return idx != -1 and _is_valid_port(host[idx + 2:])
    if ":" in host:
        _, port_str = host.rsplit(":", 1)
        return _is_valid_port(port_str)
    return True


def _is_clean_single_label_host(host: str) -> bool:
    return (
        _CLEAN_SINGLE_LABEL_HOST_RE.fullmatch(host) is not None
        and not _has_redact_host_stem(host)
    )


def _is_clean_single_label_port(host: str) -> bool:
    if _CLEAN_SINGLE_LABEL_PORT_RE.fullmatch(host) is None:
        return False
    label, port_str = host.split(":", 1)
    return _is_valid_port(port_str) and not _has_redact_host_stem(label)


def _is_cli_flag_token(core: str) -> bool:
    return core.startswith("--") or (
        core.startswith("-")
        and (
            len(core) == 2
            or (
                all("a" <= ch <= "z" or ch in "-_" for ch in core[1:])
                and any("a" <= ch <= "z" for ch in core[1:])
            )
        )
    )


def _is_scheme_redacted(val: str) -> bool:
    low = val.lower()
    for scheme in ("bearer", "basic", "digest"):
        if low.startswith(scheme):
            after = _skip_ws_or_pct_sp(val, len(scheme), len(val))
            if after > len(scheme) and val[after:] == _REDACTED:
                return True
    return False


def _starts_with_pct_quote(text: str, pos: int, limit: int) -> bool:
    if pos >= limit or text[pos] != "%":
        return False
    low_pct = text[pos:min(limit, pos + 5)].lower()
    return low_pct.startswith(("%22", "%27")) or low_pct in ("%2522", "%2527")


def _starts_with_kv_val_quote_or_red(text: str, pos: int, limit: int) -> bool:
    if pos >= limit:
        return False
    ch = text[pos]
    if ch in ('"', "'"):
        return True
    if ch == "\\":
        bs_end = pos
        while bs_end < limit and text[bs_end] == "\\":
            bs_end += 1
        return (bs_end - pos) % 2 == 1 and bs_end < limit and text[bs_end] in ('"', "'")
    return _starts_with_pct_quote(text, pos, limit) or text.startswith(_REDACTED, pos, limit)


def _unwrap_outer_quotes(raw: str) -> str:
    if len(raw) < 2 or raw[0] not in "\"'\\%":
        return raw
    for q in ('\\"', "\\'", '"', "'"):
        if len(raw) >= 2 * len(q) and raw.startswith(q) and raw.endswith(q):
            return raw[len(q):-len(q)]
    if raw[0] == "%":
        low = raw.lower()
        for q in ("%2522", "%2527", "%22", "%27"):
            if len(low) >= 2 * len(q) and low.startswith(q) and low.endswith(q):
                return raw[len(q):-len(q)]
    return raw


def _strip_trailing_colon_sep(tok: str) -> tuple[str, bool]:
    if not tok or tok[-1] not in ":aA":
        return tok, False
    if tok.endswith(":"):
        return tok[:-1], True
    low = tok.lower()
    if low.endswith("%3a"):
        return tok[:-3], True
    if low.endswith("%253a"):
        return tok[:-5], True
    return tok, False


def _classify_kv_prefix_key(raw: str) -> tuple[bool, bool]:
    key = raw
    if key and key[-1] in "=:dDaA":
        key_low = key.lower()
        while key and key[-1] in "=:dDaA":
            if key.endswith("="):
                key = key[:-1]
                key_low = key_low[:-1]
            elif key_low.endswith("%3d"):
                key = key[:-3]
                key_low = key_low[:-3]
            elif key_low.endswith("%253d"):
                key = key[:-5]
                key_low = key_low[:-5]
            elif key_low.endswith("\\u003d"):
                key = key[:-6]
                key_low = key_low[:-6]
            elif key_low.endswith("\\x3d"):
                key = key[:-4]
                key_low = key_low[:-4]
            elif key.endswith(":"):
                key = key[:-1]
                key_low = key_low[:-1]
            elif key_low.endswith("%3a"):
                key = key[:-3]
                key_low = key_low[:-3]
            elif key_low.endswith("%253a"):
                key = key[:-5]
                key_low = key_low[:-5]
            else:
                break
    key = _unwrap_outer_quotes(key)
    if "@" in key or "/" in key or "%" in key:
        key_low = key.lower()
        sep_idx = -1
        sep_len = 0
        for sep in ("@", "/", "%40", "%2f", "%2540", "%252f", "%3b", "%253b"):
            idx = key_low.rfind(sep)
            if idx > sep_idx:
                sep_idx = idx
                sep_len = len(sep)
        if sep_idx != -1:
            prefix_raw = key[:sep_idx]
            tail_key = _unwrap_outer_quotes(key[sep_idx + sep_len:])
            prefix_stripped = _KEY_PATH_SEP_RE.sub("/", prefix_raw).strip("/")
            if not prefix_stripped:
                key = tail_key
            elif _REDACT_KV_KEY_RE.fullmatch(tail_key) is not None and not any(
                _looks_like_smuggled_redact_val(seg)
                for seg in prefix_stripped.split("/")
                if seg
            ):
                key = tail_key
    is_sensitive_key = _REDACT_KV_KEY_RE.fullmatch(key) is not None
    is_valid = is_sensitive_key or _KV_IDENT_RE.fullmatch(key) is not None
    return (is_valid and (is_sensitive_key or not _looks_like_smuggled_redact_val(key)), is_sensitive_key)


def _is_quoted_kv_key_ahead(text: str, q_end: int, content: str, limit: int) -> bool:
    peek_lim = len(text) if limit < len(text) else limit
    after_q = _skip_ws_or_pct_sp(text, q_end, peek_lim)
    if after_q >= peek_lim:
        return False
    low_after = text[after_q:after_q + 5].lower()
    is_eq = (
        text[after_q] == "="
        or low_after.startswith("%3d")
        or low_after == "%253d"
        or _is_esc_eq_ahead(text, after_q, peek_lim)
    )
    if is_eq:
        return _classify_kv_prefix_key(content)[0]
    if text[after_q] == ":":
        colon_len = 1
    elif low_after.startswith("%3a"):
        colon_len = 3
    elif low_after == "%253a":
        colon_len = 5
    else:
        return False
    if not _classify_kv_prefix_key(content)[1]:
        return False
    after_sep = _skip_ws_or_pct_sp(text, after_q + colon_len, peek_lim)
    return _starts_with_kv_val_quote_or_red(text, after_sep, peek_lim)


def _is_kv_prefix_ahead(text: str, tok_start: int, tok_end: int, limit: int) -> bool:
    peek_lim = len(text) if limit < len(text) else limit
    tok = text[tok_start:tok_end]
    if _is_esc_eq_ahead(text, tok_end, peek_lim):
        return _classify_kv_prefix_key(tok)[0]
    tok_low = tok.lower()
    if tok_low.endswith(("=", "%3d", "%253d", "\\u003d", "\\x3d")):
        after = _skip_ws_or_pct_sp(text, tok_end, peek_lim)
        return (
            _classify_kv_prefix_key(tok)[0]
            and _starts_with_kv_val_quote_or_red(text, after, peek_lim)
        )
    key_no_colon, has_trailing_colon = _strip_trailing_colon_sep(tok)
    if has_trailing_colon:
        if not _classify_kv_prefix_key(key_no_colon)[1]:
            return False
        after = _skip_ws_or_pct_sp(text, tok_end, peek_lim)
        if _starts_with_kv_val_quote_or_red(text, after, peek_lim):
            return True
        return after < peek_lim and text[after] not in "\r\n,;)]}&"
    sp = _skip_ws_or_pct_sp(text, tok_end, peek_lim)
    if sp > tok_end and sp < peek_lim:
        if text[sp] not in "=:%\\":
            return False
        ok, is_sensitive_key = _classify_kv_prefix_key(tok)
        if not ok:
            return False
        if _is_esc_eq_ahead(text, sp, peek_lim):
            return True
        if text[sp] == "=":
            sep_end = sp + 1
        elif sp + 3 <= peek_lim and text[sp:sp + 3].lower() == "%3d":
            sep_end = sp + 3
        elif sp + 5 <= peek_lim and text[sp:sp + 5].lower() == "%253d":
            sep_end = sp + 5
        elif is_sensitive_key and text[sp] == ":":
            sep_end = sp + 1
        elif is_sensitive_key and sp + 3 <= peek_lim and text[sp:sp + 3].lower() == "%3a":
            sep_end = sp + 3
        elif is_sensitive_key and sp + 5 <= peek_lim and text[sp:sp + 5].lower() == "%253a":
            sep_end = sp + 5
        else:
            return False
        after = _skip_ws_or_pct_sp(text, sep_end, peek_lim)
        if _starts_with_kv_val_quote_or_red(text, after, peek_lim):
            return True
        if is_sensitive_key and after < peek_lim and text[after] not in "\r\n,;)]}&":
            return True
    return False


def _find_redact_kv_split(text: str, tok_start: int, tok_end: int, limit: int) -> int | None:
    tok = text[tok_start:tok_end]
    has_at = "@" in tok
    has_sl = "/" in tok
    has_pct = "%" in tok
    if not has_at and not has_sl and not has_pct:
        return None
    seps: list[str] = []
    if has_at:
        seps.append("@")
    if has_sl:
        seps.append("/")
    if has_pct:
        seps.extend(("%40", "%2f", "%2540", "%252f", "%3b", "%253b"))
    tok_low = tok.lower() if has_pct else tok
    best_pos = -1
    for sep in seps:
        pos = tok_low.rfind(sep)
        if pos >= 0 and pos > best_pos:
            sep_end = pos + len(sep)
            tail = tok[sep_end:]
            if not tail:
                continue
            sep_m = _INLINE_KV_SEP_RE.search(tail)
            if sep_m is not None and sep_m.end() < len(tail):
                is_kv = _classify_kv_prefix_key(tail[:sep_m.start()])[1]
            else:
                tail_no_colon = _strip_trailing_colon_sep(tail)[0]
                is_kv = (
                    _classify_kv_prefix_key(tail_no_colon)[1]
                    and _is_kv_prefix_ahead(text, tok_start + sep_end, tok_end, limit)
                )
            if is_kv:
                best_pos = pos
    return (tok_start + best_pos) if best_pos >= 0 else None


def _find_prose_redact_split(text: str, tok_start: int, tok_end: int) -> int | None:
    tok = text[tok_start:tok_end]
    has_at = "@" in tok
    has_sl = "/" in tok
    has_pct = "%" in tok
    if not has_at and not has_sl and not has_pct:
        return None
    seps: list[str] = []
    if has_at:
        seps.append("@")
    if has_sl:
        seps.append("/")
    if has_pct:
        seps.extend(("%40", "%2f", "%2540", "%252f", "%3b", "%253b"))
    tok_low = tok.lower() if has_pct else tok
    best_pos = -1
    for sep in seps:
        pos = tok_low.rfind(sep)
        if pos >= 0 and pos > best_pos:
            sep_end = pos + len(sep)
            if sep_end < len(tok) and _is_prose_redact_ahead(text, tok_start + sep_end, tok_end):
                best_pos = pos
    return (tok_start + best_pos) if best_pos >= 0 else None


def _consume_token_span(text: str, q: int, end_lim: int) -> int:
    tok_end = q
    while tok_end < end_lim:
        ch = text[tok_end]
        if ch in " \t\r\n,;)]}&\"'<>\\?#":
            break
        if ch == "[" and tok_end > q and text.startswith(_REDACTED, tok_end, end_lim):
            break
        if ch == "%":
            low_pct = text[tok_end:min(end_lim, tok_end + 5)].lower()
            if low_pct.startswith(("%20", "%26")) or low_pct in ("%2520", "%2526"):
                break
            if (
                tok_end > q
                and (low_pct.startswith(("%22", "%27")) or low_pct in ("%2522", "%2527"))
                and _ends_with_eq_sep(text, tok_end, q)
            ):
                break
        tok_end += 1
    return _strip_trailing_dots(text, q, tok_end)


def _consume_quoted_span(text: str, q: int, line_lim: int) -> tuple[int, int, int] | None:
    """Parse a single-line quoted or JSON-escaped-quoted span with backslash parity.

    Returns (end_pos, content_start, content_end) or None if not an opening secret quote.
    """
    if q >= line_lim:
        return None
    ch = text[q]
    if ch in ('"', "'"):
        open_bs = 0
        quote_ch = ch
        content_start = q + 1
    elif ch == "\\" and q + 1 < line_lim and text[q + 1] in ('"', "'"):
        open_bs = 1
        quote_ch = text[q + 1]
        content_start = q + 2
    else:
        return None
    # Reject closing delimiters of enclosing JSON/string/call forms (e.g. '"}', '",', '"]', '")', '" ').
    if content_start >= line_lim or text[content_start] in " \t\r\n,}]):;":
        return None
    if open_bs == 0:
        i = content_start
        while i < line_lim:
            c = text[i]
            if c == "\\" and i + 1 < line_lim:
                i += 2
                continue
            if c == quote_ch:
                return i + 1, content_start, i
            i += 1
        return None
    i = content_start
    while i < line_lim:
        c = text[i]
        if c == "\\":
            j = i
            while j < line_lim and text[j] == "\\":
                j += 1
            bs_count = j - i
            if j < line_lim and text[j] == quote_ch:
                if bs_count == 1:
                    return j + 1, content_start, i
                i = j + 1
                continue
            i = j
            continue
        if c == quote_ch:
            return i, content_start, i
        i += 1
    return None


def _strip_trailing_eq(tok: str) -> str:
    s = tok.rstrip(".,;:=")
    low = s.lower()
    while True:
        if low.endswith("%253d"):
            s = s[:-5]
            low = low[:-5]
        elif low.endswith("%3d"):
            s = s[:-3]
            low = low[:-3]
        elif s.endswith("="):
            s = s[:-1]
            low = low[:-1]
        else:
            break
    return s


def _has_kv_eq_sep(tok: str) -> bool:
    no_eq = _strip_trailing_eq(tok)
    low = no_eq.lower()
    return "=" in no_eq or "%3d" in low or "%253d" in low


def _is_esc_eq_ahead(text: str, pos: int, end_lim: int) -> bool:
    if pos >= end_lim or text[pos] != "\\":
        return False
    return (
        (pos + 6 <= end_lim and text[pos:pos + 6].lower() == "\\u003d")
        or (pos + 4 <= end_lim and text[pos:pos + 4].lower() == "\\x3d")
    )


def _ends_with_header_colon(tok: str) -> bool:
    pre = tok.rstrip(".,;")
    return pre.endswith(":") or pre.lower().endswith(("%3a", "%253a"))


def _is_quoted_stop_content(content: str) -> bool:
    if not content:
        return True
    if _URI_NEXT_HDR_RE.match(content) is not None or _URI_SCHEME_START_RE.match(content) is not None:
        return True
    if _ends_with_header_colon(content):
        return True
    core = content.rstrip(".,;:")
    if not core or core == "-" or _is_cli_flag_token(core):
        return True
    if _has_kv_eq_sep(content):
        return True
    if core.lower() in _RED_TAIL_STOP_WORDS:
        return True
    return False


def _looks_like_smuggled_redact_val(tok: str) -> bool:
    if not tok:
        return False
    if _ends_with_header_colon(tok):
        return False
    core = tok.rstrip(".,;:")
    if not core or len(core) < 5:
        return False
    core_low = core.lower()
    if core.startswith("[REDACTED") or core_low.startswith(("http://", "https://")) or core.endswith(":"):
        return False
    if _is_cli_flag_token(core):
        return False
    if core_low in _RED_TAIL_STOP_WORDS or core_low in _REDACT_BENIGN_ALNUM_TOKENS:
        return False
    if "=" in core.rstrip("="):
        return False
    upper_count = sum(1 for ch in core if "A" <= ch <= "Z")
    lower_count = sum(1 for ch in core if "a" <= ch <= "z")
    has_digit = any("0" <= ch <= "9" for ch in core)
    has_upper = upper_count > 0
    has_lower = lower_count > 0
    if "/" in core:
        return (
            len(core) >= 16
            and "." not in core
            and has_upper
            and has_lower
            and has_digit
            and _REDACT_B64_RE.fullmatch(core) is not None
        )
    if not has_digit and core.endswith(_EXC_TYPE_SUFFIXES):
        return False
    if has_upper and has_lower and has_digit and not ("." in core and ":" in core):
        return True
    if (
        has_digit
        and (has_upper or has_lower)
        and len(core) >= 6
        and "." not in core
        and ":" not in core
        and "/" not in core
    ):
        return True
    if (
        len(core) >= 8
        and upper_count >= 2
        and lower_count >= 2
        and "." not in core
        and "/" not in core
        and ":" not in core
        and "_" not in core
    ):
        return True
    if (
        len(core) >= 8
        and core.isascii()
        and core.isalpha()
        and core.islower()
        and any(stem in core for stem in _REDACT_LOWER_STEMS)
    ):
        return True
    if len(core) >= 8 and core.endswith("=") and core.rstrip("=") and _REDACT_B64_RE.fullmatch(core) is not None:
        return True
    if _JWT_SHAPE_RE.fullmatch(core) is not None:
        return True
    return False


def _is_ansi_kv_prefix_ahead(text: str, q: int, tok: str, last_tok_end: int) -> bool:
    n = len(text)
    head_slice = text[q : min(n, q + 128)]
    if (
        _EQ_KV_HEAD_RE.match(head_slice) is not None
        or _UNQUOTED_COLON_KV_RE.match(head_slice) is not None
    ):
        return True
    low = tok.lower()
    for sep in ("%253d", "%253a", "%3d", "%3a", "=", ":"):
        if low.endswith(sep):
            stem = tok[:-len(sep)]
            return bool(stem) and _REDACT_KV_KEY_RE.fullmatch(stem) is not None
    if _REDACT_KV_KEY_RE.fullmatch(tok) is not None:
        esc_pos = last_tok_end
        while esc_pos < n:
            prev_pos = esc_pos
            while esc_pos < n and text[esc_pos] in _ANSI_START_CHARS:
                more_ansi = _ANSI_ISO_RE.match(text, esc_pos, n)
                if more_ansi is None or more_ansi.end() == esc_pos:
                    break
                esc_pos = more_ansi.end()
            esc_pos = _skip_ws_or_pct_sp(text, esc_pos, n)
            if esc_pos == prev_pos:
                break
        if text[esc_pos : min(n, esc_pos + 6)].lower().startswith(
            ("%253d", "%253a", "%3d", "%3a", "=", ":")
        ):
            return True
        if _is_esc_eq_ahead(text, esc_pos, n):
            return True
    return False


def _redact_ansi_smuggled_redacted_tails(text: str) -> str:
    if _REDACTED not in text:
        return text
    out: list[str] = []
    emit_from = 0
    scan = 0
    n = len(text)
    red_len = len(_REDACTED)
    while scan < n:
        red_start = text.find(_REDACTED, scan)
        if red_start == -1:
            break
        p = red_start + red_len
        if p >= n or text[p] not in _ANSI_START_CHARS:
            scan = p
            continue
        ansi_m = _ANSI_ISO_RE.match(text, p, n)
        if ansi_m is None or ansi_m.end() == p:
            scan = p
            continue
        q = ansi_m.end()
        while q < n and text[q] in _ANSI_START_CHARS:
            more_ansi = _ANSI_ISO_RE.match(text, q, n)
            if more_ansi is None or more_ansi.end() == q:
                break
            q = more_ansi.end()
        if q >= n or text[q] in " \t\r\n,;)]}&\"'<>\\=/?#":
            scan = q
            continue
        if text.startswith(_REDACTED, q):
            end = q + red_len
            while end < n:
                nxt = end
                saw_ansi = False
                while nxt < n and text[nxt] in _ANSI_START_CHARS:
                    more_ansi = _ANSI_ISO_RE.match(text, nxt, n)
                    if more_ansi is None or more_ansi.end() == nxt:
                        break
                    nxt = more_ansi.end()
                    saw_ansi = True
                sp_nxt = _skip_ws_or_pct_sp(text, nxt, n)
                had_sp = sp_nxt > nxt
                if had_sp:
                    nxt = sp_nxt
                    while nxt < n and text[nxt] in _ANSI_START_CHARS:
                        more_ansi = _ANSI_ISO_RE.match(text, nxt, n)
                        if more_ansi is None or more_ansi.end() == nxt:
                            break
                        nxt = more_ansi.end()
                if text.startswith(_REDACTED, nxt):
                    end = nxt + red_len
                    continue
                if (not had_sp and not saw_ansi) or nxt >= n:
                    break
                if not had_sp and (
                    text[nxt] in ",;)]}&<>\\=/?#:\r\n"
                    or _URI_NEXT_HDR_RE.match(text, nxt, n) is not None
                    or _URI_SCHEME_START_RE.match(text, nxt, n) is not None
                ):
                    break
                tok_probe_end = _consume_token_span(text, nxt, n)
                if tok_probe_end > nxt:
                    split_pos = _find_redact_kv_split(text, nxt, tok_probe_end, n)
                    if split_pos is not None:
                        if split_pos > nxt:
                            end = split_pos
                        break
                    tok_probe = _ANSI_ISO_RE.sub("", text[nxt:tok_probe_end])
                    probe_core = tok_probe.rstrip(".,;:")
                    if (
                        not probe_core
                        or probe_core == "-"
                        or _is_cli_flag_token(probe_core)
                        or _ends_with_header_colon(tok_probe)
                        or _has_kv_eq_sep(tok_probe)
                        or _is_kv_prefix_ahead(text, nxt, tok_probe_end, n)
                        or _is_nested_sensitive_kv_ahead(text, nxt, n)
                        or _is_prose_redact_ahead(text, nxt, tok_probe_end, allow_ansi_prev=True)
                        or probe_core.lower() in _RED_TAIL_STOP_WORDS
                    ):
                        break
                tail_end = _consume_redacted_smuggled_tail(
                    text,
                    nxt,
                    n,
                    after_chained_red=True,
                    allow_unspaced_first=True,
                )
                if tail_end > nxt:
                    end = tail_end
                    continue
                break
            out.append(text[emit_from:p])
            emit_from = end
            scan = end
            continue
        if _URI_NEXT_HDR_RE.match(text, q, n) is not None:
            scan = q
            continue
        parts: list[str] = []
        pos = q
        seg_start = q
        last_tok_end = q
        while pos < n:
            if text.startswith(_REDACTED, pos):
                break
            ch = text[pos]
            if ch in _ANSI_START_CHARS:
                emb_m = _ANSI_ISO_RE.match(text, pos, n)
                if emb_m is not None and emb_m.end() > pos:
                    if pos > seg_start:
                        parts.append(text[seg_start:pos])
                        last_tok_end = pos
                    pos = emb_m.end()
                    seg_start = pos
                    if pos < n and _URI_NEXT_HDR_RE.match(text, pos, n) is not None:
                        break
                    continue
            if ch in " \t\r\n,;)]}&\"'<>\\?#":
                break
            if ch == "%":
                low_pct = text[pos:pos + 5].lower()
                if low_pct.startswith(("%20", "%26")) or low_pct in ("%2520", "%2526"):
                    break
            pos += 1
        if pos > seg_start:
            parts.append(text[seg_start:pos])
            last_tok_end = pos
        while last_tok_end > q and text[last_tok_end - 1] == ".":
            last_tok_end -= 1
        tok = "".join(parts).rstrip(".")
        if (
            tok
            and _looks_like_smuggled_redact_val(tok)
            and not _is_prose_redact_ahead(text, q, last_tok_end, allow_ansi_prev=True)
            and not _is_ansi_kv_prefix_ahead(text, q, tok, last_tok_end)
        ):
            out.append(text[emit_from:p])
            emit_from = last_tok_end
            scan = last_tok_end
        else:
            scan = pos if pos > q else q + 1
    if emit_from == 0:
        return text
    out.append(text[emit_from:])
    return "".join(out)


def _consume_redacted_smuggled_tail(
    text: str,
    pos: int,
    limit: int | None = None,
    *,
    after_chained_red: bool = False,
    allow_unspaced_first: bool = False,
) -> int:
    end_lim = len(text) if limit is None else limit
    commit_p = pos
    p = pos
    saw_chain = after_chained_red
    first = True
    prev_was_quote = False
    prev_was_red = False
    prev_was_enc_sep = False
    cached_nl = -1
    while p < end_lim:
        q = _skip_ws_or_pct_sp(text, p, end_lim)
        if q == p and not (
            (first and allow_unspaced_first)
            or (q < end_lim and text.startswith(_REDACTED, q))
            or (prev_was_red and q < end_lim)
            or (prev_was_enc_sep and q < end_lim)
            or (
                prev_was_quote
                and q < end_lim
                and (
                    text[q] in ('"', "'")
                    or (text[q] == "\\" and q + 1 < end_lim and text[q + 1] in ('"', "'"))
                )
            )
        ):
            break
        if q >= end_lim:
            break
        first = False
        prev_was_quote = False
        prev_was_red = False
        prev_was_enc_sep = False
        if text.startswith(_REDACTED, q):
            saw_chain = True
            p = q + len(_REDACTED)
            commit_p = p
            prev_was_red = True
            continue
        if text[q] in ('"', "'") or (
            text[q] == "\\" and q + 1 < end_lim and text[q + 1] in ('"', "'")
        ):
            if q > cached_nl:
                nl = text.find("\n", q, end_lim)
                cached_nl = end_lim if nl == -1 else nl
            quoted = _consume_quoted_span(text, q, cached_nl)
            if quoted is None:
                break
            q_end, c_start, c_end = quoted
            after_q = _skip_ws_or_pct_sp(text, q_end, end_lim)
            if after_q < end_lim:
                low_after = text[after_q:after_q + 5].lower()
                if text[after_q] == ":" or low_after.startswith("%3a") or low_after == "%253a":
                    break
            content = text[c_start:c_end]
            if _is_quoted_kv_key_ahead(text, q_end, content, end_lim):
                break
            if content == _REDACTED or _is_scheme_redacted(content):
                saw_chain = True
                p = q_end
                commit_p = p
                prev_was_quote = True
                continue
            if _is_quoted_stop_content(content):
                break
            if not saw_chain and not _looks_like_smuggled_redact_val(content):
                break
            p = q_end
            commit_p = p
            prev_was_quote = True
            continue
        if text[q] in ",;)]}&\"'<>\\=/?#:\r\n":
            break
        if _URI_NEXT_HDR_RE.match(text, q, end_lim) is not None:
            break
        if _URI_SCHEME_START_RE.match(text, q) is not None:
            break
        if text[q] == "%":
            if _is_nested_sensitive_kv_ahead(text, q, end_lim):
                break
            enc_sep_m = _PURE_ENC_SEP_RE.match(text, q, end_lim)
            if enc_sep_m is not None:
                sep_end = enc_sep_m.end()
                is_amp_sep = text[q:q + 3].lower() == "%26" or text[q:q + 5].lower() == "%2526"
                if not is_amp_sep or (
                    sep_end < end_lim
                    and (
                        _skip_ws_or_pct_sp(text, sep_end, end_lim) > sep_end
                        or text[sep_end] in ('"', "'", "\\")
                        or text.startswith(_REDACTED, sep_end)
                    )
                ):
                    p = sep_end
                    prev_was_enc_sep = True
                    continue
        tok_end = _consume_token_span(text, q, end_lim)
        if tok_end <= q:
            break
        tok = text[q:tok_end]
        split_pos = _find_redact_kv_split(text, q, tok_end, end_lim)
        prose_split = _find_prose_redact_split(text, q, tok_end)
        if prose_split is not None and (split_pos is None or prose_split < split_pos):
            split_pos = prose_split
        if split_pos is not None:
            if split_pos > q:
                commit_p = split_pos
            break
        if _ends_with_header_colon(tok):
            break
        core = tok.rstrip(".,;:")
        if not core or core == "-" or _is_cli_flag_token(core):
            break
        if (
            _has_kv_eq_sep(tok)
            or _is_kv_prefix_ahead(text, q, tok_end, end_lim)
            or _is_nested_sensitive_kv_ahead(text, q, end_lim)
            or _is_prose_redact_ahead(text, q, tok_end)
        ):
            break
        if core.lower() in _RED_TAIL_STOP_WORDS:
            break
        if not saw_chain and not _looks_like_smuggled_redact_val(tok):
            break
        p = tok_end
        commit_p = p
    return commit_p


def _redact_eq_redacted_tails(text: str, lower: str) -> str:
    if _REDACTED not in text or ("=" not in text and "%3d" not in lower and "%253d" not in lower):
        return text
    out: list[str] = []
    emit_from = 0
    scan = 0
    n = len(text)
    red_len = len(_REDACTED)
    while scan < n:
        red_start = text.find(_REDACTED, scan)
        if red_start == -1:
            break
        red_end = red_start + red_len
        eq_check = red_start
        after_red = red_end
        closed_quote = False
        if (
            red_start > emit_from
            and red_end < n
            and text[red_start - 1] in ('"', "'")
            and text[red_end] == text[red_start - 1]
        ):
            eq_check = red_start - 1
            after_red = red_end + 1
            closed_quote = True
        elif (
            red_start >= emit_from + 2
            and red_end + 1 < n
            and text[red_start - 2] == "\\"
            and text[red_start - 1] in ('"', "'")
            and text[red_end] == "\\"
            and text[red_end + 1] == text[red_start - 1]
        ):
            eq_check = red_start - 2
            after_red = red_end + 2
            closed_quote = True
        q_back = _skip_ws_or_pct_sp_back(text, eq_check, emit_from)
        dbl_back = _match_dbl_slash_back(text, q_back, emit_from)
        if dbl_back < q_back:
            q_back = _skip_ws_or_pct_sp_back(text, dbl_back, emit_from)
        if not _ends_with_eq_sep(text, q_back, emit_from):
            scan = red_end
            continue

        p = after_red
        saw_dbl = False
        saw_chain = False
        while p < n:
            q = _skip_ws_or_pct_sp(text, p, n)
            if q >= n:
                break
            dbl_end = _match_dbl_slash(text, q, n)
            if dbl_end is not None:
                saw_dbl = True
                p = dbl_end
                continue
            if text.startswith(_REDACTED, q):
                saw_chain = True
                p = q + red_len
                continue
            break

        tail_end = after_red
        if saw_chain:
            tail_end = _consume_redacted_smuggled_tail(
                text,
                p,
                n,
                after_chained_red=True,
            )
        elif saw_dbl:
            q = _skip_ws_or_pct_sp(text, p, n)
            if (
                q < n
                and text[q] not in ",;)]}&\"'<>\\=/?#:\r\n"
                and _URI_NEXT_HDR_RE.match(text, q, n) is None
                and _URI_SCHEME_START_RE.match(text, q, n) is None
            ):
                tok_end = _consume_token_span(text, q, n)
                if tok_end > q:
                    tok = text[q:tok_end]
                    core = tok.rstrip(".,;:")
                    is_clean_host_path = (
                        "/" in tok
                        and _is_clean_host_strict(tok.split("/", 1)[0])
                        and not _looks_like_smuggled_redact_val(tok)
                    )
                    if (
                        core
                        and core != "-"
                        and not _is_cli_flag_token(core)
                        and not _ends_with_header_colon(tok)
                        and "=" not in tok.rstrip(".,;:=")
                        and not _is_kv_prefix_ahead(text, q, tok_end, n)
                        and not _is_prose_redact_ahead(text, q, tok_end)
                        and core.lower() not in _RED_TAIL_STOP_WORDS
                        and not is_clean_host_path
                    ):
                        tail_end = _consume_redacted_smuggled_tail(
                            text,
                            tok_end,
                            n,
                            after_chained_red=False,
                        )
        else:
            tail_end = _consume_redacted_smuggled_tail(
                text,
                after_red,
                n,
                after_chained_red=False,
                allow_unspaced_first=closed_quote,
            )

        if tail_end > after_red:
            out.append(text[emit_from:after_red])
            emit_from = tail_end
            scan = tail_end
        else:
            scan = after_red

    if emit_from == 0:
        return text
    out.append(text[emit_from:])
    return "".join(out)


def _consume_newline_smuggled_tail(text: str, pos: int, n: int) -> int:
    tail_end = pos
    peek = pos
    while peek < n:
        ws_skip = peek
        while ws_skip < n and text[ws_skip] in " \t":
            ws_skip += 1
        if ws_skip >= n or text[ws_skip] not in "\r\n":
            break
        nl_skip = ws_skip
        while nl_skip < n and text[nl_skip] in "\r\n":
            nl_skip += 1
        nxt_end = _consume_redacted_smuggled_tail(
            text,
            nl_skip,
            n,
            allow_unspaced_first=True,
        )
        if nxt_end <= nl_skip:
            break
        tail_end = nxt_end
        peek = nxt_end
    return tail_end


def _consume_smuggled_tail_with_newlines(
    text: str,
    tail_start: int,
    n: int,
    *,
    allow_unspaced_first: bool,
) -> int:
    tail_end = _consume_redacted_smuggled_tail(
        text,
        tail_start,
        n,
        allow_unspaced_first=allow_unspaced_first,
    )
    peek = tail_end
    while peek < n and text[peek] in " \t":
        peek += 1
    if peek < n and text[peek] in "\r\n":
        nl_end = _consume_newline_smuggled_tail(text, peek, n)
        if nl_end > peek:
            tail_end = nl_end
    return tail_end


def _scan_nested_key_token(text: str, pos: int, limit: int) -> tuple[int, int]:
    """Scan a candidate KV key token starting at pos in bounded O(1) time.

    Returns (key_end, sep_end); sep_end == -1 if no inline =/:/%3d/%253d/%3a/%253a/\\u003d/\\x3d follows.
    """
    cap = min(limit, pos + 72)
    i = pos
    while i < cap:
        ch = text[i]
        if ch in " \t\r\n,;)]}&\"'<>@/:=":
            if ch == "=" or ch == ":":
                return i, i + 1
            return i, -1
        if ch == "\\":
            low_esc = text[i:min(limit, i + 6)].lower()
            if low_esc == "\\u003d":
                return i, i + 6
            if low_esc.startswith("\\x3d"):
                return i, i + 4
            return i, -1
        if ch == "%":
            low_pct = text[i:min(limit, i + 5)].lower()
            if low_pct in ("%253d", "%253a"):
                return i, i + 5
            if low_pct.startswith(("%3d", "%3a")):
                return i, i + 3
            if low_pct in ("%2520", "%2526", "%2540", "%252f", "%253b") or low_pct.startswith(
                ("%20", "%26", "%40", "%2f", "%3b")
            ):
                return i, -1
        i += 1
    return i, -1


def _is_nested_sensitive_kv_ahead(
    text: str,
    val_start: int,
    limit: int,
    *,
    allow_non_sensitive: bool = False,
) -> bool:
    if val_start >= limit:
        return False
    for _ in range(4):
        if val_start >= limit:
            return False
        ch0 = text[val_start]
        if ch0 in "@/":
            val_start += 1
        elif ch0 == "%":
            low0 = text[val_start:min(limit, val_start + 5)].lower()
            if low0 in ("%2540", "%252f", "%253b"):
                val_start += 5
            elif low0.startswith(("%40", "%2f", "%3b")):
                val_start += 3
            else:
                break
        else:
            break
    key_end, sep_end = _scan_nested_key_token(text, val_start, limit)
    if key_end <= val_start:
        return False
    key_tok = text[val_start:key_end]
    is_exact = _EXACT_KV_KEY_RE.fullmatch(key_tok) is not None
    is_sens = is_exact or (
        _REDACT_KV_KEY_RE.fullmatch(key_tok) is not None
        and not _looks_like_smuggled_redact_val(key_tok)
    )
    if sep_end != -1:
        if not is_sens and not (
            allow_non_sensitive
            and _KV_IDENT_RE.fullmatch(key_tok) is not None
            and not _looks_like_smuggled_redact_val(key_tok)
        ):
            return False
        sep_tok = text[key_end:sep_end].lower()
        is_colon = sep_tok in (":", "%3a", "%253a")
        if is_colon and not is_sens:
            return False
        if sep_end < limit and text[sep_end] not in " \t\r\n,;)]}&<>":
            low_nxt = text[sep_end:min(limit, sep_end + 5)].lower()
            if not (low_nxt.startswith(("%20", "%26")) or low_nxt in ("%2520", "%2526")):
                return True
        after = _skip_ws_or_pct_sp(text, sep_end, limit)
        if _starts_with_kv_val_quote_or_red(text, after, limit):
            return True
        if is_colon and after < limit and text[after] not in "\r\n,;)]}&":
            return True
        return False
    if is_sens and _is_prose_redact_ahead(text, val_start, key_end):
        return True
    if _is_cli_flag_token(key_tok) and _CLI_FLAG_RE.match(text, val_start) is not None:
        return True
    if _is_kv_prefix_ahead(text, val_start, key_end, limit):
        return True if allow_non_sensitive else is_sens
    return False


def _scan_unquoted_kv_val(text: str, val_start: int, limit: int) -> tuple[int, str]:
    """Scan an unquoted KV value forward in linear time, stopping before nested KV/prose keys."""
    red_len = len(_REDACTED)
    if val_start < limit and text[val_start] == "%":
        for pq in ("%2522", "%2527", "%22", "%27"):
            pql = len(pq)
            if (
                val_start + pql + red_len <= limit
                and text[val_start:val_start + pql].lower() == pq
                and text.startswith(_REDACTED, val_start + pql, limit)
            ):
                end_pq = val_start + pql + red_len
                if end_pq + pql <= limit and text[end_pq:end_pq + pql].lower() == pq:
                    end_pq += pql
                return end_pq, text[val_start:end_pq]
    i = val_start
    if text.startswith(_REDACTED, val_start, limit):
        end0 = val_start + red_len
        if end0 >= limit:
            return end0, _REDACTED
        nxt_ch = text[end0]
        if nxt_ch in " \t\r\n,;)]}&\"'<>@/\\" or _is_nested_sensitive_kv_ahead(text, end0, limit):
            return end0, _REDACTED
        if _URI_SCHEME_START_RE.match(text, end0) is not None:
            return end0, _REDACTED
        if nxt_ch == "%":
            low_nxt = text[end0:min(limit, end0 + 5)].lower()
            if low_nxt.startswith(("%20", "%26", "%2f", "%40", "%3b")) or low_nxt in (
                "%2520", "%2526", "%252f", "%2540", "%253b"
            ):
                return end0, _REDACTED
        else:
            sw_end = _consume_token_span(text, end0, limit)
            if sw_end > end0 and text[end0:sw_end].lower().rstrip(".,;:") in _RED_TAIL_STOP_WORDS:
                return end0, _REDACTED
        i = end0
    while i < limit:
        ch = text[i]
        if ch in " \t\r\n,;)]}&\"'<>":
            break
        if ch == "[" and i > val_start and text.startswith(_REDACTED, i, limit):
            break
        sep_len = 0
        is_at_sep = False
        if ch == "@":
            sep_len = 1
            is_at_sep = True
        elif ch == "/":
            sep_len = 1
        elif ch == "%":
            low_pct = text[i:min(limit, i + 5)].lower()
            if low_pct.startswith(("%20", "%26")) or low_pct in ("%2520", "%2526"):
                break
            if low_pct == "%2540":
                sep_len = 5
                is_at_sep = True
            elif low_pct.startswith("%40"):
                sep_len = 3
                is_at_sep = True
            elif low_pct in ("%252f", "%253b"):
                sep_len = 5
            elif low_pct.startswith(("%2f", "%3b")):
                sep_len = 3
        if sep_len > 0:
            if i > val_start and _is_nested_sensitive_kv_ahead(
                text,
                i + sep_len,
                limit,
                allow_non_sensitive=is_at_sep,
            ):
                break
            i += sep_len
            continue
        i += 1
    if i < limit and text[i] in ('"', "'"):
        bs = i
        while bs > val_start and text[bs - 1] == "\\":
            bs -= 1
        if (i - bs) % 2 == 1 and i - 1 > val_start:
            i -= 1
    return i, text[val_start:i]


def _sub_redacted_tail(
    pattern: re.Pattern[str],
    repl: Callable[[re.Match[str]], str],
    text: str,
    *,
    red_group: int,
    consume_after_red: bool = False,
    allow_json_close: bool = False,
    split_unquoted_kv: bool = False,
    skip_nested_kv: bool = False,
    unquoted_stop_words: frozenset[str] = frozenset(),
) -> str:
    if not consume_after_red and _REDACTED not in text:
        return pattern.sub(repl, text)
    out: list[str] = []
    cursor = 0
    search_pos = 0
    changed = False
    n = len(text)
    no_close_until: dict[str, int] = {}
    while search_pos < n:
        match = pattern.search(text, search_pos)
        if match is None:
            break
        if match.start() < cursor:
            search_pos = cursor
            continue
        val_tok = match.group(red_group)
        val_start = match.start(red_group)
        if (
            skip_nested_kv
            and val_tok
            and val_tok[0] not in ('"', "'", "\\")
            and _is_nested_sensitive_kv_ahead(text, val_start, n)
        ):
            search_pos = val_start if val_start > match.start() else match.start() + 1
            continue
        out.append(text[cursor:match.start()])
        if (
            split_unquoted_kv
            and val_tok
            and val_tok[0] not in ('"', "'", "\\")
        ):
            val_low = val_tok.lower()
            if val_low in ("bearer", "basic", "digest"):
                after_sp = _skip_ws_or_pct_sp(text, match.end(), n)
                if after_sp > match.end() and text.startswith(_REDACTED, after_sp, n):
                    changed = True
                    out.append(f"{text[match.start():val_start]}{_REDACTED}")
                    tail_start = after_sp + len(_REDACTED)
                    cursor = _consume_smuggled_tail_with_newlines(
                        text,
                        tail_start,
                        n,
                        allow_unspaced_first=False,
                    )
                    search_pos = cursor
                    continue
            new_end, new_val = _scan_unquoted_kv_val(text, val_start, match.end())
            if new_end < match.end():
                body_s, trail_s = _split_esc_and_trailing_chars(new_val, ".")
                if not body_s or body_s == _REDACTED or body_s.lower().rstrip(".,;:") in unquoted_stop_words:
                    out.append(text[match.start():new_end])
                else:
                    changed = True
                    out.append(f"{text[match.start():val_start]}{_REDACTED}{trail_s}")
                cursor = new_end
                search_pos = cursor
                continue
        body, trail = _split_esc_and_trailing_chars(val_tok, ".")
        ended_quote = False
        if not trail and len(body) >= 2 and body[0] in ('"', "'") and body[-1] == body[0]:
            bs = 0
            k = len(body) - 2
            while k >= 1 and body[k] == "\\":
                bs += 1
                k -= 1
            if bs % 2 == 0:
                inner_body = body[1:-1]
                ended_quote = True
            else:
                inner_body = ""
        elif (
            not trail
            and len(body) >= 4
            and body[0] == "\\"
            and body[1] in ('"', "'")
            and body[-2] == "\\"
            and body[-1] == body[1]
        ):
            bs = 0
            k = len(body) - 2
            while k >= 2 and body[k] == "\\":
                bs += 1
                k -= 1
            if bs % 4 == 1:
                inner_body = body[2:-2]
                ended_quote = True
            else:
                inner_body = ""
        elif not trail:
            inner_body = body
        else:
            inner_body = ""
        is_red = inner_body == _REDACTED or _is_scheme_redacted(inner_body)
        if is_red:
            tail_start = match.end()
            skipped_brace = False
            if allow_json_close:
                while tail_start < n and text[tail_start] == "}":
                    tail_start += 1
                    skipped_brace = True
            allow_unsp = ended_quote
            tail_end = _consume_smuggled_tail_with_newlines(
                text,
                tail_start,
                n,
                allow_unspaced_first=allow_unsp,
            )
            if tail_end > tail_start:
                changed = True
                out.append(match.group(0) if inner_body == _REDACTED else repl(match))
                if skipped_brace:
                    out.append(text[match.end():tail_start])
                cursor = tail_end
                search_pos = cursor
                continue
        replaced = repl(match)
        if replaced != match.group(0):
            changed = True
        out.append(replaced)
        cursor = match.end()
        if consume_after_red and not is_red and replaced != match.group(0):
            if (
                val_tok
                and val_tok[0] in ('"', "'")
                and not ended_quote
                and match.end() < n
                and text[match.end()] in "\r\n"
            ):
                q_ch = val_tok[0]
                q_start = match.start(red_group)
                if no_close_until.get(q_ch, -1) > q_start:
                    close_end = -1
                else:
                    close_end, _uncl_end, stop_pos = _find_kv_quote_close(text, q_start, q_ch, n)
                    if close_end == -1:
                        no_close_until[q_ch] = stop_pos
                if close_end != -1:
                    cursor = close_end
                    tail_end = _consume_smuggled_tail_with_newlines(
                        text,
                        cursor,
                        n,
                        allow_unspaced_first=True,
                    )
                    if tail_end > cursor:
                        cursor = tail_end
                else:
                    cursor = _consume_newline_smuggled_tail(text, match.end(), n)
                search_pos = cursor
                continue
            tail_start = match.end()
            skipped_brace = False
            if allow_json_close:
                while tail_start < n and text[tail_start] == "}":
                    tail_start += 1
                    skipped_brace = True
            allow_unsp = ended_quote
            tail_end = _consume_smuggled_tail_with_newlines(
                text,
                tail_start,
                n,
                allow_unspaced_first=allow_unsp,
            )
            if tail_end > tail_start:
                if skipped_brace:
                    out.append(text[match.end():tail_start])
                cursor = tail_end
        search_pos = cursor
    if not changed:
        return text
    out.append(text[cursor:])
    return "".join(out)


def _is_json_key_at_quote(text: str, quote_start: int, qtok: str, n: int) -> bool:
    pos = quote_start + len(qtok)
    k = pos
    while k < n and (
        ("a" <= text[k] <= "z")
        or ("A" <= text[k] <= "Z")
        or ("0" <= text[k] <= "9")
        or text[k] in "_.-"
    ):
        k += 1
    if k == pos or not text.startswith(qtok, k):
        return False
    after = k + len(qtok)
    while after < n and text[after] in " \t":
        after += 1
    return after < n and text[after] == ":"


_LINE_KV_EQ_PREFIX_RE = re.compile(
    rf"(?i)[ \t]*(?:[A-Za-z0-9_.-]+(?:[ \t]*=[ \t]*|%3[dD]|%253[dD]|\\u003[dD]|\\x3[dD])"
    rf"|--?(?:{_CLI_FLAG_NAMES})[ \t]+"
    rf"|(?:{_REDACT_KV_KEYS})[ \t]*:(?:[ \t]+(?:is|was)[ \t]+|[ \t]*)"
    rf"|(?:{_PROSE_STRONG_PROSE_KEYS})[ \t]+(?:(?:is|was)[ \t]+)?"
    rf"|(?:{_PROSE_IS_WAS_KEYS})[ \t]+(?:is|was)[ \t]+)"
)


def _is_kv_opener_at_quote(
    text: str,
    line_start: int,
    cand_start: int,
    cand_end: int,
    qtok: str,
    n: int,
) -> bool:
    if _is_json_key_at_quote(text, cand_start, qtok, n):
        return True
    if (
        cand_start > line_start
        and cand_end < n
        and text[cand_end] not in " \t\r\n,}]):;"
        and text[cand_start - 1] in "= \tdD:"
        and _LINE_KV_EQ_PREFIX_RE.fullmatch(text, line_start, cand_start) is not None
    ):
        return True
    return False


def _find_kv_quote_close(text: str, val_start: int, qtok: str, n: int) -> tuple[int, int, int]:
    """Scan forward for a closing quote token matching qtok across newlines.

    Returns (close_end, unclosed_end, stop_cache_pos); close_end == -1 if unclosed.
    """
    qlen = len(qtok)
    open_bs = qlen - 1
    step = 2 * (open_bs + 1)
    quote_ch = qtok[-1]
    inner_start = val_start + qlen
    i = inner_start
    line_start = inner_start
    first_nl = -1
    crossed_nl = False
    while i < n:
        c = text[i]
        if c == "\n" or c == "\r":
            if first_nl == -1:
                first_nl = i
            crossed_nl = True
            i += 1
            line_start = i
            continue
        if c == "\\":
            j = i
            while j < n and text[j] == "\\":
                j += 1
            bs_count = j - i
            if j < n and text[j] == quote_ch:
                if qlen >= 2:
                    if bs_count < open_bs:
                        return -1, (j - bs_count if first_nl == -1 else first_nl), j - bs_count
                    if (bs_count - open_bs) % step == 0:
                        cand_start = j - open_bs
                        if crossed_nl and _is_kv_opener_at_quote(
                            text, line_start, cand_start, j + 1, qtok, n
                        ):
                            return -1, first_nl, cand_start
                        return j + 1, -1, -1
                elif bs_count % 2 == 0:
                    if crossed_nl and _is_kv_opener_at_quote(
                        text, line_start, j, j + 1, qtok, n
                    ):
                        return -1, first_nl, j
                    return j + 1, -1, -1
                i = j + 1
                continue
            i = j
            continue
        if c == quote_ch:
            if qlen >= 2:
                return -1, (i if first_nl == -1 else first_nl), i
            if crossed_nl and _is_kv_opener_at_quote(
                text, line_start, i, i + 1, qtok, n
            ):
                return -1, first_nl, i
            return i + 1, -1, -1
        i += 1
    return -1, (n if first_nl == -1 else first_nl), n


def _find_unclosed_kv_line_end(text: str, inner_start: int, qtok: str, limit: int) -> int:
    nl_lf = text.find("\n", inner_start, limit)
    nl_cr = text.find("\r", inner_start, limit)
    if nl_lf == -1:
        line_end = limit if nl_cr == -1 else nl_cr
    elif nl_cr == -1:
        line_end = nl_lf
    else:
        line_end = nl_lf if nl_lf < nl_cr else nl_cr
    if len(qtok) >= 2:
        open_bs = len(qtok) - 1
        quote_ch = qtok[-1]
        p = inner_start
        while p < line_end:
            qpos = text.find(quote_ch, p, line_end)
            if qpos == -1:
                break
            b = qpos - 1
            while b >= inner_start and text[b] == "\\":
                b -= 1
            bs_count = qpos - 1 - b
            if bs_count < open_bs:
                return qpos - bs_count
            p = qpos + 1
    return line_end


def _redact_kv_with_quoted_values(
    head_re: re.Pattern[str],
    text: str,
    *,
    allow_unquoted: bool = False,
    allow_json_close: bool = False,
    sep_group: int = 2,
) -> str:
    out: list[str] = []
    cursor = 0
    changed = False
    n = len(text)
    no_close_until: dict[str, int] = {}
    for match in head_re.finditer(text):
        if match.start() < cursor:
            continue
        val_start = match.end()
        if val_start >= n:
            continue
        ch = text[val_start]
        if ch == "\\":
            bs_end = val_start
            while bs_end < n and text[bs_end] == "\\":
                bs_end += 1
            if (bs_end - val_start) % 2 == 1 and bs_end < n and text[bs_end] in ('"', "'"):
                qtok = text[val_start:bs_end + 1]
            else:
                qtok = ""
        elif ch in ('"', "'"):
            qtok = ch
        else:
            qtok = ""
        if qtok:
            inner_start = val_start + len(qtok)
            cached_stop = no_close_until.get(qtok, -1)
            if cached_stop > val_start:
                close_end = -1
                unclosed_end = _find_unclosed_kv_line_end(text, inner_start, qtok, cached_stop)
            else:
                close_end, unclosed_end, stop_cache_pos = _find_kv_quote_close(text, val_start, qtok, n)
                if close_end == -1:
                    no_close_until[qtok] = stop_cache_pos
            if close_end != -1:
                inner = text[inner_start:close_end - len(qtok)]
                tail_start = close_end
                skipped_brace = False
                if allow_json_close:
                    while tail_start < n and text[tail_start] == "}":
                        tail_start += 1
                        skipped_brace = True
                tail_end = _consume_smuggled_tail_with_newlines(
                    text,
                    tail_start,
                    n,
                    allow_unspaced_first=True,
                )
                needs_replace = inner != _REDACTED
                if needs_replace or tail_end > tail_start:
                    changed = True
                    out.append(text[cursor:match.start()])
                    if needs_replace:
                        out.append(f"{match.group(1)}{match.group(sep_group)}{qtok}{_REDACTED}{qtok}")
                    else:
                        out.append(text[match.start():close_end])
                    if tail_end > tail_start:
                        if skipped_brace:
                            out.append(text[close_end:tail_start])
                        cursor = tail_end
                    else:
                        cursor = close_end
            elif unclosed_end > inner_start:
                changed = True
                out.append(text[cursor:match.start()])
                out.append(f"{match.group(1)}{match.group(sep_group)}{qtok}{_REDACTED}{qtok}")
                cursor = _consume_newline_smuggled_tail(text, unclosed_end, n)
            continue
        if not allow_unquoted:
            continue
        if _is_nested_sensitive_kv_ahead(text, val_start, n):
            continue
        orig_end, val_tok = _scan_unquoted_kv_val(text, val_start, n)
        if orig_end <= val_start:
            continue
        body, trail = _split_esc_and_trailing_chars(val_tok, ".")
        needs_replace = body != _REDACTED
        is_red = (not trail) and (body == _REDACTED or _is_scheme_redacted(body))
        tail_end = (
            _consume_smuggled_tail_with_newlines(text, orig_end, n, allow_unspaced_first=False)
            if (is_red or needs_replace)
            else orig_end
        )
        if needs_replace or tail_end > orig_end:
            changed = True
            out.append(text[cursor:match.start()])
            if needs_replace:
                out.append(f"{match.group(1)}{match.group(sep_group)}{_REDACTED}{trail}")
            else:
                out.append(text[match.start():orig_end])
            cursor = tail_end
    if not changed:
        return text
    out.append(text[cursor:])
    return "".join(out)


def _is_prose_redact_ahead(
    text: str,
    tok_start: int,
    tok_end: int,
    *,
    allow_ansi_prev: bool = False,
) -> bool:
    if (
        _skip_ws_or_pct_sp(text, tok_end, len(text)) <= tok_end
        or _REDACT_KV_KEY_RE.fullmatch(text[tok_start:tok_end]) is None
    ):
        return False
    if _REDACT_PROSE_RE.match(text, tok_start) is not None:
        return True
    return allow_ansi_prev and _REDACT_PROSE_RE.match(text[tok_start:]) is not None


def _match_empty_host_slash_redact(
    text: str,
    at_end: int,
    limit: int,
    *,
    quote_limit: int | None = None,
) -> int | None:
    sp1 = _SP_SEP_RE.match(text, at_end, limit)
    p = sp1.end() if sp1 is not None else at_end
    sl = _SL_SEP_RE.match(text, p, limit)
    if sl is None:
        return None
    sl_end = sl.end()
    sp2 = _SP_SEP_RE.match(text, sl_end, limit)
    had_sp2 = sp2 is not None
    q = sp2.end() if sp2 is not None else sl_end
    q_lim = limit if quote_limit is None else quote_limit
    quoted = _consume_quoted_span(text, q, q_lim)
    if quoted is not None:
        q_end, c_start, c_end = quoted
        content = text[c_start:c_end]
        if _is_quoted_kv_key_ahead(text, q_end, content, limit):
            return sl_end
        if had_sp2 and content.lower().rstrip(".,;:") in _RED_TAIL_STOP_WORDS:
            return sl_end
        cur = q_end
        while cur < q_lim:
            sp_next = _SP_SEP_RE.match(text, cur, q_lim)
            nq = sp_next.end() if sp_next is not None else cur
            next_q = _consume_quoted_span(text, nq, q_lim)
            if next_q is None:
                if nq < q_lim:
                    low_nq = text[nq:nq + 5].lower()
                    if text[nq] == ":":
                        c_len = 1
                    elif low_nq.startswith("%3a"):
                        c_len = 3
                    elif low_nq == "%253a":
                        c_len = 5
                    else:
                        break
                    after_c = _skip_ws_or_pct_sp(text, nq + c_len, q_lim)
                    if (
                        after_c < q_lim
                        and not _starts_with_kv_val_quote_or_red(text, after_c, q_lim)
                        and text[after_c] not in ",;)]}&\"'<>\\?#:\r\n"
                    ):
                        tok_e = _consume_token_span(text, after_c, q_lim)
                        if tok_e > after_c:
                            had_c_sp = after_c > nq + c_len
                            tok_c = text[after_c:tok_e].lower().rstrip(".,;:")
                            if (
                                not _is_kv_prefix_ahead(text, after_c, tok_e, limit)
                                and not (had_c_sp and tok_c in _RED_TAIL_STOP_WORDS)
                                and not (
                                    not had_c_sp
                                    and text[after_c:tok_e].isdigit()
                                    and tok_e - after_c <= 5
                                )
                            ):
                                cur = _consume_redacted_smuggled_tail(
                                    text,
                                    tok_e,
                                    q_lim,
                                    after_chained_red=False,
                                )
                break
            nq_end, nc_start, nc_end = next_q
            next_content = text[nc_start:nc_end]
            if _is_quoted_stop_content(next_content) or _is_quoted_kv_key_ahead(text, nq_end, next_content, limit):
                break
            cur = nq_end
        return cur
    txt_len = len(text)
    if q < q_lim and q_lim < txt_len and text[q_lim] == "\n":
        if text[q] in ('"', "'"):
            ml_start = q + 1
        elif text[q] == "\\" and q + 1 < q_lim and text[q + 1] in ('"', "'"):
            ml_start = q + 2
        else:
            ml_start = -1
        if ml_start != -1 and ml_start < q_lim:
            ml_content = text[ml_start:q_lim]
            if _looks_like_smuggled_redact_val(ml_content):
                tail_end = q_lim
                peek = q_lim
                while peek < txt_len and text[peek] in "\r\n":
                    nl_skip = peek
                    while nl_skip < txt_len and text[nl_skip] in "\r\n":
                        nl_skip += 1
                    nxt_end = _consume_redacted_smuggled_tail(
                        text,
                        nl_skip,
                        txt_len,
                        allow_unspaced_first=True,
                    )
                    if nxt_end <= nl_skip:
                        break
                    tail_end = nxt_end
                    peek = nxt_end
                return tail_end
    if q >= limit:
        return sl_end
    if had_sp2:
        if text[q] in ",;)]}&\"'<>\\?#:\r\n":
            return sl_end
        if _URI_NEXT_HDR_RE.match(text, q, limit) is not None:
            return sl_end
        if _URI_SCHEME_START_RE.match(text, q) is not None:
            return sl_end
    if text.startswith(_REDACTED, q):
        return _consume_redacted_smuggled_tail(text, q + len(_REDACTED), limit, after_chained_red=True)
    tok_end = _consume_token_span(text, q, limit)
    if tok_end <= q:
        return sl_end
    tok = text[q:tok_end]
    core = tok.rstrip(".,;:")
    if (
        _is_cli_flag_token(core)
        or _is_kv_prefix_ahead(text, q, tok_end, limit)
        or _is_nested_sensitive_kv_ahead(text, q, limit)
        or _is_prose_redact_ahead(text, q, tok_end)
    ):
        return sl_end
    split_pos = _find_redact_kv_split(text, q, tok_end, limit)
    prose_split = _find_prose_redact_split(text, q, tok_end)
    if prose_split is not None and (split_pos is None or prose_split < split_pos):
        split_pos = prose_split
    if split_pos is not None:
        return sl_end if split_pos == q else split_pos
    if had_sp2 and (
        not core
        or core == "-"
        or core.lower() in _RED_TAIL_STOP_WORDS
    ):
        return sl_end
    return tok_end


def _match_bare_tok_after_red_at(
    text: str,
    at_start: int,
    at_end: int,
    limit: int,
    *,
    in_uri: bool,
) -> int | None:
    tok_start = _skip_ws_or_pct_sp(text, at_end, limit)
    if tok_start >= limit:
        return None
    had_sp = tok_start > at_end
    if text[tok_start] in "\r\n/?#\",;)]}&'<>\\":
        return None
    if had_sp and (
        text[tok_start] == "-"
        or _URI_NEXT_HDR_RE.match(text, tok_start, limit) is not None
        or _URI_SCHEME_START_RE.match(text, tok_start) is not None
    ):
        return None
    if text.startswith(_REDACTED, tok_start):
        return _consume_redacted_smuggled_tail(
            text,
            tok_start + len(_REDACTED),
            limit,
            after_chained_red=True,
        )
    tok_end = tok_start
    if text[tok_start] == "[":
        rb = text.find("]", tok_start + 1, min(limit, tok_start + 65))
        if rb != -1 and rb - tok_start <= 64 and not any(c in " \t\r\n/?#\"'<>\\" for c in text[tok_start + 1:rb]):
            tok_end = rb + 1
    while tok_end < limit:
        ch = text[tok_end]
        if ch in " \t\r\n/?#\",;)]}&'<>\\":
            break
        if ch == "[" and tok_end > tok_start and text.startswith(_REDACTED, tok_end, limit):
            break
        if ch == "%":
            low_pct = text[tok_end:min(limit, tok_end + 5)].lower()
            if (
                low_pct.startswith(("%20", "%26", "%2f"))
                or low_pct in ("%2520", "%2526", "%252f")
            ):
                break
            if (
                tok_end > tok_start
                and (low_pct.startswith(("%22", "%27")) or low_pct in ("%2522", "%2527"))
                and _ends_with_eq_sep(text, tok_end, tok_start)
            ):
                break
        tok_end += 1
    tok_end = _strip_trailing_dots(text, tok_start, tok_end)
    if tok_end <= tok_start:
        return None
    host_cand = text[tok_start:tok_end]
    core_cand = host_cand.rstrip(".,;:")
    if (
        _is_cli_flag_token(core_cand)
        or _is_kv_prefix_ahead(text, tok_start, tok_end, limit)
        or _is_nested_sensitive_kv_ahead(text, tok_start, limit)
        or _is_prose_redact_ahead(text, tok_start, tok_end)
    ):
        return None
    split_pos = _find_redact_kv_split(text, tok_start, tok_end, limit)
    prose_split = _find_prose_redact_split(text, tok_start, tok_end)
    if prose_split is not None and (split_pos is None or prose_split < split_pos):
        split_pos = prose_split
    if split_pos is not None:
        return None if split_pos == tok_start else split_pos
    if _ends_with_header_colon(host_cand) and (
        had_sp
        or (tok_end < limit and (text[tok_end] in " \t" or text[tok_end:tok_end + 3].lower() == "%20" or text[tok_end:tok_end + 5].lower() == "%2520"))
    ):
        return None
    host_check = host_cand.rstrip(":")
    if not had_sp:
        if _is_clean_host_strict(host_check):
            return None
        if text[at_start:at_end] == "@":
            if _is_clean_single_label_port(host_cand):
                return None
            if (
                in_uri
                and tok_end < limit
                and text[tok_end] == "/"
                and _is_clean_single_label_host(host_cand)
            ):
                return None
    elif "=" in host_cand.rstrip(".,;:="):
        return None
    if core_cand.lower() in _RED_TAIL_STOP_WORDS:
        return None
    return tok_end


def _match_red_no_at(text: str, start: int, seg_end: int) -> int | None:
    prefix_m = _URI_RED_PREFIX_RE.match(text, start, seg_end)
    if prefix_m is None:
        return None
    p = prefix_m.end()
    last_end = p
    saw_red_pair = False
    saw_extra = False
    while p < seg_end:
        sep_m = _URI_RED_SEP_RE.match(text, p, seg_end)
        if sep_m is None:
            break
        sep = sep_m.group(0)
        q = sep_m.end()
        if q >= seg_end:
            break
        if text.startswith(_REDACTED, q):
            saw_red_pair = True
            p = q + len(_REDACTED)
            last_end = p
            continue
        sep_low = sep.lower()
        has_sp = " " in sep or "\t" in sep or "%20" in sep_low or "%2520" in sep_low
        has_colon = ":" in sep or "%3a" in sep_low or "%253a" in sep_low
        has_eq = "=" in sep or "%3d" in sep_low or "%253d" in sep_low
        if not has_sp and not has_colon and not has_eq:
            break
        if text[q] in "-,;)]}&\"'<>\\\r\n":
            break
        if _URI_NEXT_HDR_RE.match(text, q, seg_end) is not None:
            break
        if has_sp and _URI_SCHEME_START_RE.match(text, q) is not None:
            break
        if has_sp and text[q] == "%":
            low_q = text[q:min(seg_end, q + 5)].lower()
            amp_len = 5 if low_q == "%2526" else (3 if low_q.startswith("%26") else 0)
            if amp_len > 0:
                after_amp = q + amp_len
                if after_amp < seg_end and _skip_ws_or_pct_sp(text, after_amp, seg_end) > after_amp:
                    p = after_amp
                    continue
        tok_end = q
        while tok_end < seg_end:
            ch = text[tok_end]
            if ch in " \t\r\n,;)]}&\"'<>\\":
                break
            if ch == "[" and tok_end > q and text.startswith(_REDACTED, tok_end, seg_end):
                break
            if not has_sp and ch in "/?#":
                break
            if ch == "%":
                low_pct = text[tok_end:min(seg_end, tok_end + 5)].lower()
                if low_pct.startswith(("%20", "%26")) or low_pct in ("%2520", "%2526"):
                    break
                if (
                    tok_end > q
                    and (low_pct.startswith(("%22", "%27")) or low_pct in ("%2522", "%2527"))
                    and _ends_with_eq_sep(text, tok_end, q)
                ):
                    break
            tok_end += 1
        tok_end = _strip_trailing_dots(text, q, tok_end)
        if tok_end <= q:
            break
        tok = text[q:tok_end]
        core = tok.rstrip(".,;:")
        if (
            not core
            or core == "-"
            or _is_cli_flag_token(core)
            or _ends_with_header_colon(tok)
            or _is_kv_prefix_ahead(text, q, tok_end, seg_end)
            or _is_nested_sensitive_kv_ahead(text, q, seg_end)
            or _is_prose_redact_ahead(text, q, tok_end)
        ):
            break
        split_pos = _find_redact_kv_split(text, q, tok_end, seg_end)
        prose_split = _find_prose_redact_split(text, q, tok_end)
        if prose_split is not None and (split_pos is None or prose_split < split_pos):
            split_pos = prose_split
        if split_pos is not None:
            if split_pos > q:
                saw_extra = True
                last_end = split_pos
            break
        if not has_sp and tok.isdigit() and tok_end - q <= 5:
            break
        if has_sp:
            eq_idx = text.find("=", q, tok_end)
            if eq_idx != -1 and eq_idx + 1 < tok_end and text[eq_idx + 1] != "=":
                break
            if core.lower() in _RED_TAIL_STOP_WORDS:
                break
        saw_extra = True
        p = tok_end
        last_end = tok_end
    if saw_extra or saw_red_pair:
        return last_end
    return None


def _redact_raw_at_userinfo(chunk: str) -> str:
    if not chunk:
        return chunk
    low = chunk.lower()
    has_pct_at = "%40" in low or "%2540" in low
    if "@" not in chunk and not has_pct_at:
        return chunk
    if (
        "/" not in chunk
        and "%2f" not in low
        and "%252f" not in low
        and ":" not in chunk
        and _REDACTED not in chunk
        and not has_pct_at
    ):
        return chunk

    out: list[str] = []
    emit_from = 0
    scan = 0
    n = len(chunk)
    red_len = len(_REDACTED)
    quoted_reds = (
        f'"{_REDACTED}"',
        f"'{_REDACTED}'",
        f'\\"{_REDACTED}\\"',
        f"\\'{_REDACTED}\\'",
    )
    cached_nl = -1
    hard_stop_chars = "\r\n\"'`<>=;,(){}"

    while scan < n:
        if has_pct_at:
            at_m = _AT_SEP_RE.search(chunk, scan)
            if at_m is None:
                break
            c_start = at_m.start()
            c_end = at_m.end()
        else:
            idx = chunk.find("@", scan)
            if idx == -1:
                break
            c_start = idx
            c_end = idx + 1

        left_start = c_start
        while left_start > emit_from:
            ch = chunk[left_start - 1]
            if ch in hard_stop_chars:
                break
            if ch in " \t":
                if left_start >= emit_from + red_len and chunk[left_start - red_len:left_start] == _REDACTED:
                    left_start -= red_len
                    continue
                sp_start = left_start - 1
                while sp_start > emit_from and chunk[sp_start - 1] in " \t":
                    sp_start -= 1
                if sp_start >= emit_from + red_len and chunk[sp_start - red_len:sp_start] == _REDACTED:
                    after_sp = chunk[left_start:c_start]
                    if (
                        after_sp
                        and " " not in after_sp
                        and "\t" not in after_sp
                        and after_sp.lower() not in _URI_PROSE_WORDS
                    ):
                        left_start = sp_start - red_len
                        continue
                break
            left_start -= 1

        red_sp_start = -1
        quoted_red_end = -1
        sp_s_init = _skip_ws_or_pct_sp_back(chunk, c_start, emit_from)
        if left_start == c_start or sp_s_init <= left_start:
            sp_s = sp_s_init
            while True:
                if (
                    sp_s < c_start
                    and sp_s >= emit_from + red_len
                    and chunk[sp_s - red_len:sp_s] == _REDACTED
                ):
                    red_sp_start = sp_s - red_len
                    sp_s = _skip_ws_or_pct_sp_back(chunk, red_sp_start, emit_from)
                    continue
                if sp_s == emit_from and sp_s < c_start and out and out[-1] == _REDACTED:
                    red_sp_start = emit_from
                elif red_sp_start == -1 and sp_s < c_start and chunk[emit_from:sp_s].endswith(quoted_reds):
                    quoted_red_end = sp_s
                    red_sp_start = sp_s
                break

        last_at_start = c_start
        last_at_end = c_end
        saw_multi_at = False
        has_red_in_span = False
        red_checked_to = left_start
        peek = c_end
        while peek < n:
            if has_pct_at:
                nxt_m = _AT_SEP_RE.search(chunk, peek)
                if nxt_m is None:
                    break
                n_start = nxt_m.start()
                n_end = nxt_m.end()
            else:
                n_idx = chunk.find("@", peek)
                if n_idx == -1:
                    break
                n_start = n_idx
                n_end = n_idx + 1
            between = chunk[peek:n_start]
            if any(ch in hard_stop_chars for ch in between):
                break
            if " " in between or "\t" in between:
                if not has_red_in_span:
                    search_from = max(left_start, red_checked_to - (red_len - 1))
                    if chunk.find(_REDACTED, search_from, n_start) != -1:
                        has_red_in_span = True
                    red_checked_to = n_start
                if not has_red_in_span:
                    break
            saw_multi_at = True
            last_at_start = n_start
            last_at_end = n_end
            peek = n_end

        left = chunk[left_start:last_at_start]
        left_low = left.lower()
        if has_red_in_span:
            has_red = True
        else:
            search_from = max(left_start, red_checked_to - (red_len - 1))
            has_red = chunk.find(_REDACTED, search_from, last_at_start) != -1
        has_slash = "/" in left or "%2f" in left_low or "%252f" in left_low
        has_colon = ":" in left
        has_pct_slash = "%2f" in left_low or "%252f" in left_low
        host_ok = _RAW_HOST_AFTER_AT_RE.match(chunk, last_at_end) is not None
        should_redact = False
        if has_red and left != _REDACTED:
            should_redact = True
        elif saw_multi_at and (host_ok or has_slash or has_colon or has_pct_at):
            # Avoid matching '@scope/pkg@1.2.3' where leading left part is empty and rhs is numeric.
            if chunk[left_start:c_start] != "" or host_ok:
                should_redact = True
        elif has_slash:
            is_abs_unix_multi = left.startswith("/") and left.count("/") >= 2 and not has_colon and not has_pct_slash
            if not is_abs_unix_multi and (host_ok or has_colon or has_pct_slash or chunk[last_at_start:last_at_end] != "@"):
                should_redact = True

        if should_redact or left == _REDACTED or red_sp_start != -1:
            if has_red or red_sp_start != -1:
                if last_at_end > cached_nl:
                    nl = chunk.find("\n", last_at_end)
                    cached_nl = n if nl == -1 else nl
                sl_end = _match_empty_host_slash_redact(
                    chunk,
                    last_at_end,
                    n,
                    quote_limit=cached_nl,
                )
            else:
                sl_end = None
            if sl_end is not None:
                if quoted_red_end != -1 and not has_red:
                    out.append(chunk[emit_from:quoted_red_end])
                else:
                    rep_start = red_sp_start if red_sp_start != -1 and not has_red else left_start
                    if not (rep_start == emit_from and out and out[-1] == _REDACTED):
                        out.append(chunk[emit_from:rep_start])
                        out.append(_REDACTED)
                emit_from = sl_end
                scan = sl_end
                continue
            if should_redact or left == _REDACTED or quoted_red_end != -1:
                bare_end = _match_bare_tok_after_red_at(
                    chunk,
                    last_at_start,
                    last_at_end,
                    n,
                    in_uri=False,
                )
                if bare_end is not None:
                    if quoted_red_end != -1 and not has_red:
                        out.append(chunk[emit_from:quoted_red_end])
                    else:
                        out.append(chunk[emit_from:left_start])
                        out.append(_REDACTED)
                    emit_from = bare_end
                    scan = bare_end
                    continue
        if should_redact:
            prefix_chunk = chunk[emit_from:left_start]
            trimmed_ws = prefix_chunk.rstrip(" \t")
            trimmed_prefix = prefix_chunk.rstrip("}")
            if (
                trimmed_prefix.endswith(quoted_reds)
                or (not prefix_chunk and out and out[-1] == _REDACTED)
            ):
                out.append(prefix_chunk)
            elif trimmed_ws.endswith(_REDACTED):
                out.append(trimmed_ws)
            else:
                out.append(prefix_chunk)
                out.append(_REDACTED)
            out.append("@")
            emit_from = last_at_end
            scan = last_at_end
        else:
            scan = last_at_end

    if emit_from == 0:
        return chunk
    out.append(chunk[emit_from:])
    return "".join(out)


def _redact_uri_userinfo(text: str, lower: str) -> str:
    has_pct_scheme = "%3a%2f%2f" in lower or "%253a%252f%252f" in lower
    has_pct_at = "%40" in lower or "%2540" in lower
    has_any_at = "@" in text or has_pct_at
    if not has_any_at and _REDACTED not in text and ":/" not in text:
        return text
    if (
        "://" not in lower
        and not has_pct_scheme
        and "//" not in lower
        and "%2f%2f" not in lower
        and "%252f%252f" not in lower
    ):
        return _redact_raw_at_userinfo(text) if has_any_at else text

    out: list[str] = []
    cursor = 0
    n = len(text)
    line_end_cache = -1
    next_at_pos = -1
    next_hard_end_pos = -1
    red_len = len(_REDACTED)

    anchor = _URI_ANCHOR_RE.search(text, 0)
    while anchor is not None:
        start = anchor.end()
        if start > line_end_cache:
            nl = text.find("\n", start)
            line_end_cache = n if nl == -1 else nl
            next_at_pos = -1
            next_hard_end_pos = -1

        if next_hard_end_pos < start:
            hard_end_m = _URI_HARD_END_RE.search(text, start, line_end_cache)
            next_hard_end_pos = line_end_cache if hard_end_m is None else hard_end_m.start()
        seg_end = next_hard_end_pos

        next_anchor = _URI_ANCHOR_RE.search(text, start, line_end_cache)
        while (
            next_anchor is not None
            and next_anchor.start() < seg_end
            and next_anchor.group(0).lower() in ("//", "%2f%2f", "%252f%252f")
            and next_anchor.start() == start + red_len
            and text.startswith(_REDACTED, start)
        ):
            next_anchor = _URI_ANCHOR_RE.search(text, next_anchor.end(), line_end_cache)
        if next_anchor is not None and next_anchor.start() < seg_end:
            seg_end = next_anchor.start()

        at_in_seg = False
        if has_any_at:
            if next_at_pos < start:
                if has_pct_at:
                    at_m = _AT_SEP_RE.search(text, start, line_end_cache)
                    next_at_pos = -1 if at_m is None else at_m.start()
                else:
                    next_at_pos = text.find("@", start, line_end_cache)
            at_in_seg = next_at_pos != -1 and next_at_pos < seg_end

        if not at_in_seg:
            red_end = _match_red_no_at(text, start, seg_end)
            if red_end is not None:
                out.append(_redact_raw_at_userinfo(text[cursor:anchor.start()]))
                out.append(text[anchor.start():start])
                out.append(_REDACTED)
                cursor = red_end
                while next_anchor is not None and next_anchor.start() < cursor:
                    next_anchor = _URI_ANCHOR_RE.search(text, cursor, line_end_cache)
                anchor = next_anchor if next_anchor is not None else _URI_ANCHOR_RE.search(text, line_end_cache)
                continue
            empty_port_m = _URI_EMPTY_PORT_SLASH_RE.match(text, start, seg_end)
            if empty_port_m is not None:
                ep_end = _strip_trailing_dots(text, start, empty_port_m.end())
                if ep_end > start:
                    out.append(_redact_raw_at_userinfo(text[cursor:anchor.start()]))
                    out.append(text[anchor.start():start])
                    out.append(_REDACTED)
                    cursor = ep_end
                    while next_anchor is not None and next_anchor.start() < cursor:
                        next_anchor = _URI_ANCHOR_RE.search(text, cursor, line_end_cache)
                    anchor = next_anchor if next_anchor is not None else _URI_ANCHOR_RE.search(text, line_end_cache)
                    continue
        else:
            scan = start
            last_at_start = -1
            last_at_end = -1
            covered_end = -1
            while scan < seg_end:
                if has_pct_at:
                    at_m = _AT_SEP_RE.search(text, scan, seg_end)
                    if at_m is None:
                        break
                    candidate_start = at_m.start()
                    candidate_end = at_m.end()
                else:
                    idx = text.find("@", scan, seg_end)
                    if idx == -1:
                        break
                    candidate_start = idx
                    candidate_end = idx + 1
                segment = text[scan:candidate_start]

                stop_m = _URI_HOST_STOP_RE.search(segment)
                if stop_m is not None:
                    host_part = segment[:stop_m.start()]
                    sep_ch = stop_m.group(0)
                    is_pct_slash = sep_ch.startswith("%")
                    is_space = sep_ch.isspace()
                    if not is_space:
                        if (
                            not is_pct_slash
                            and last_at_start == -1
                            and _CLEAN_HOST_RE.match(host_part)
                            and _REDACTED not in segment
                        ):
                            after_sep = segment[stop_m.end():]
                            if (sep_ch == "/" and "/" in after_sep) or (
                                sep_ch in ("?", "#") and " " in after_sep
                            ):
                                covered_end = candidate_end
                                break
                    else:
                        if _REDACTED not in segment:
                            if _CLEAN_HOST_RE.match(host_part):
                                break
                            if not (
                                ":" in host_part
                                or _URI_PCT_SEP_RE.search(host_part) is not None
                                or host_part == ""
                            ):
                                words = segment.split()
                                if len(words) >= 3 or (
                                    len(words) == 2
                                    and last_at_start == -1
                                    and words[1].lower() in _URI_PROSE_WORDS
                                ):
                                    break
                last_at_start = candidate_start
                last_at_end = candidate_end
                scan = candidate_end

            if last_at_start != -1:
                out.append(_redact_raw_at_userinfo(text[cursor:anchor.start()]))
                out.append(text[anchor.start():start])
                out.append(_REDACTED)
                sl_end = _match_empty_host_slash_redact(
                    text,
                    last_at_end,
                    seg_end,
                    quote_limit=line_end_cache,
                )
                if sl_end is not None:
                    cursor = sl_end
                else:
                    bare_end = _match_bare_tok_after_red_at(
                        text,
                        last_at_start,
                        last_at_end,
                        seg_end,
                        in_uri=True,
                    )
                    if bare_end is not None:
                        cursor = bare_end
                    else:
                        out.append("@")
                        cursor = last_at_end
                while next_anchor is not None and next_anchor.start() < cursor:
                    next_anchor = _URI_ANCHOR_RE.search(text, cursor, line_end_cache)
                anchor = next_anchor if next_anchor is not None else _URI_ANCHOR_RE.search(text, max(cursor, line_end_cache))
                continue
            if covered_end != -1:
                out.append(_redact_raw_at_userinfo(text[cursor:anchor.start()]))
                out.append(text[anchor.start():covered_end])
                cursor = covered_end
                while next_anchor is not None and next_anchor.start() < cursor:
                    next_anchor = _URI_ANCHOR_RE.search(text, cursor, line_end_cache)
                anchor = next_anchor if next_anchor is not None else _URI_ANCHOR_RE.search(text, line_end_cache)
                continue

        out.append(_redact_raw_at_userinfo(text[cursor:anchor.start()]))
        out.append(text[anchor.start():start])
        cursor = start
        anchor = next_anchor if next_anchor is not None else _URI_ANCHOR_RE.search(text, line_end_cache)

    out.append(_redact_raw_at_userinfo(text[cursor:]))
    return "".join(out)


def _split_esc_and_trailing_chars(val: str, chars: str) -> tuple[str, str]:
    esc_m = _ESC_CRLF_RE.search(val)
    if esc_m is not None:
        head = val[:esc_m.start()]
        tail = val[esc_m.start():]
    else:
        head = val
        tail = ""
    end = len(head)
    while end > 0 and head[end - 1] in chars:
        end -= 1
    return head[:end], head[end:] + tail


def _auth_header_repl(match: re.Match[str]) -> str:
    text = match.string
    start = match.start()
    name = match.group(1)
    sep = match.group(2)
    raw_val = match.group(3)
    cut = len(raw_val)

    esc_m = _ESC_CRLF_RE.search(raw_val)
    if esc_m is not None and esc_m.start() < cut:
        cut = esc_m.start()

    low_val = raw_val.lower()
    already_red = raw_val.startswith(_REDACTED)
    if not already_red:
        for scheme in ("bearer", "basic", "digest"):
            if low_val.startswith(scheme):
                after_scheme = _skip_ws_or_pct_sp(raw_val, len(scheme), len(raw_val))
                if after_scheme > len(scheme) and raw_val.startswith(_REDACTED, after_scheme):
                    already_red = True
                    break
    if already_red:
        hdr_m = _NEXT_HTTP_HDR_BOUNDARY_RE.search(raw_val, 0, cut)
        if hdr_m is not None:
            ws_start = hdr_m.start()
            while ws_start > 0 and raw_val[ws_start - 1] in " \t":
                ws_start -= 1
            if ws_start < cut:
                cut = ws_start

    if start > 0 and text[start - 1] in ('"', "'"):
        quote = text[start - 1]
        i = 0
        while i < cut:
            ch = raw_val[i]
            if ch == "\\" and i + 1 < len(raw_val):
                i += 2
                continue
            if ch == quote:
                cut = i
                break
            i += 1

    if cut < len(raw_val):
        return f"{name}{sep}{_REDACTED}{raw_val[cut:]}"
    return f"{name}{sep}{_REDACTED}"


def _bearer_repl(match: re.Match[str]) -> str:
    prefix = match.group(1)
    sep = match.group(2)
    val = match.group(3)
    body, trail = _split_esc_and_trailing_chars(val, ".")
    if not body or body == _REDACTED:
        return match.group(0)
    return f"{prefix}{sep}{_REDACTED}{trail}"


def _cli_trail_punct_repl(match: re.Match[str]) -> str:
    prefix = match.group(1)
    val = match.group(2)
    body, trail = _split_esc_and_trailing_chars(val, ",;.)")
    if not body:
        return match.group(0)
    return f"{prefix}{_REDACTED}{trail}"


def _cli_user_pass_repl(match: re.Match[str]) -> str:
    prefix = match.group(1)
    val = match.group(2)
    if val.startswith('"'):
        return f'{prefix}"{_REDACTED}"'
    if val.startswith("'"):
        return f"{prefix}'{_REDACTED}'"
    body, trail = _split_esc_and_trailing_chars(val, ",;.)")
    if ":" not in body:
        return match.group(0)
    return f"{prefix}{_REDACTED}{trail}"


def _unquoted_colon_kv_repl(match: re.Match[str]) -> str:
    key_tok = match.group(1)
    sep = match.group(2)
    val_tok = match.group(3)
    if val_tok in ('"', "'", '\\"', "\\'"):
        return match.group(0)
    if val_tok.startswith('\\"'):
        inner = val_tok[2:-2] if len(val_tok) >= 4 and val_tok.endswith('\\"') else val_tok[2:]
        if inner == _REDACTED:
            return match.group(0)
        return f'{key_tok}{sep}\\"{_REDACTED}\\"'
    if val_tok.startswith("\\'"):
        inner = val_tok[2:-2] if len(val_tok) >= 4 and val_tok.endswith("\\'") else val_tok[2:]
        if inner == _REDACTED:
            return match.group(0)
        return f"{key_tok}{sep}\\'{_REDACTED}\\'"
    if val_tok.startswith('"'):
        return f'{key_tok}{sep}"{_REDACTED}"'
    if val_tok.startswith("'"):
        return f"{key_tok}{sep}'{_REDACTED}'"
    body, trail = _split_esc_and_trailing_chars(val_tok, ".")
    if not body or body == _REDACTED or body.lower().rstrip(".,;:") in _PROSE_KV_VALUES:
        return match.group(0)
    return f"{key_tok}{sep}{_REDACTED}{trail}"


def _redact_prose_repl(match: re.Match[str]) -> str:
    key_tok = match.group(1) or match.group(3)
    sep = match.group(2) or match.group(4)
    val_tok = match.group(5)
    if val_tok in ('"', "'", '\\"', "\\'"):
        return match.group(0)
    if val_tok.startswith('\\"'):
        inner = val_tok[2:-2] if len(val_tok) >= 4 and val_tok.endswith('\\"') else val_tok[2:]
        if inner == _REDACTED:
            return match.group(0)
        return f'{key_tok}{sep}\\"{_REDACTED}\\"'
    if val_tok.startswith("\\'"):
        inner = val_tok[2:-2] if len(val_tok) >= 4 and val_tok.endswith("\\'") else val_tok[2:]
        if inner == _REDACTED:
            return match.group(0)
        return f"{key_tok}{sep}\\'{_REDACTED}\\'"
    if val_tok.startswith('"'):
        inner = val_tok[1:-1] if len(val_tok) >= 2 and val_tok.endswith('"') else val_tok[1:]
        if inner == _REDACTED:
            return match.group(0)
        return f'{key_tok}{sep}"{_REDACTED}"'
    if val_tok.startswith("'"):
        inner = val_tok[1:-1] if len(val_tok) >= 2 and val_tok.endswith("'") else val_tok[1:]
        if inner == _REDACTED:
            return match.group(0)
        return f"{key_tok}{sep}'{_REDACTED}'"
    if (
        val_tok
        and len(val_tok) % 2 == 1
        and all(ch == "\\" for ch in val_tok)
        and match.end() < len(match.string)
        and match.string[match.end()] in ('"', "'")
        and sep.strip().lower() in ("=", "%3d", "%253d", "\\u003d", "\\x3d")
    ):
        return match.group(0)
    body, trail = _split_esc_and_trailing_chars(val_tok, ".")
    if not body or body == _REDACTED or body.lower().rstrip(".,;:") in _REDACT_PROSE_STOP_WORDS:
        return match.group(0)
    return f"{key_tok}{sep}{_REDACTED}{trail}"


def _redact_uri_and_eq_tails(text: str, lower: str, *, max_passes: int = 3) -> tuple[str, str]:
    for _ in range(max_passes):
        pass_prev = text
        next_text = _redact_uri_userinfo(text, lower)
        if next_text is not text:
            text = next_text
            lower = text.lower()
        next_text = _redact_eq_redacted_tails(text, lower)
        if next_text is not text:
            text = next_text
            lower = text.lower()
        if text is pass_prev:
            break
    return text, lower


def _cli_flag_repl(match: re.Match[str]) -> str:
    flag = match.group(1)
    sep = match.group(2)
    val_tok = match.group(3)
    if val_tok in ('"', "'"):
        return match.group(0)
    if val_tok.startswith('"'):
        return f'{flag}{sep}"{_REDACTED}"'
    if val_tok.startswith("'"):
        return f"{flag}{sep}'{_REDACTED}'"
    body, trail = _split_esc_and_trailing_chars(val_tok, ".")
    if body == _REDACTED:
        return match.group(0)
    return f"{flag}{sep}{_REDACTED}{trail}"


def _redact_steps_4_to_6(text: str, lower: str) -> tuple[str, str, bool]:
    # 4. Redact URI userinfo including percent-encoded, multi-'@', '/' and '[REDACTED]' smuggling.
    text, lower = _redact_uri_and_eq_tails(text, lower)
    prev = text
    changed_5_6 = False

    # 5. Redact HTTP credential headers, Digest, Basic, Bearer, provider tokens, age keys, JWTs, CLI helpers.
    has_kv_hint = _KV_HINT_RE.search(text) is not None
    has_colon = ":" in text or "%3a" in lower or "%253a" in lower
    if has_kv_hint and has_colon:
        text = _AUTH_HEADER_RE.sub(_auth_header_repl, text)
        if text is not prev and text != prev:
            lower = text.lower()
            prev = text
            changed_5_6 = True
    if "digest" in lower:
        text = _DIGEST_STANDALONE_RE.sub(r"\1\2[REDACTED]", text)
    if "basic" in lower:
        text = _sub_redacted_tail(
            _BASIC_STANDALONE_RE,
            _bearer_repl,
            text,
            red_group=3,
            consume_after_red=True,
        )
    if "bearer" in lower:
        text = _sub_redacted_tail(
            _BEARER_STANDALONE_RE,
            _bearer_repl,
            text,
            red_group=3,
            consume_after_red=True,
        )
    text = _COMBINED_TOKEN_RE.sub(_REDACTED, text)
    if "age-secret-key-" in lower:
        text = _REDACT_AGE_RE.sub(_REDACTED, text)
    if "ey" in text:
        text = _JWT_RE.sub(_REDACTED, text)
    if "passin" in lower or "passout" in lower:
        text = _CLI_PASSIN_RE.sub(_cli_trail_punct_repl, text)
    if "sshpass" in lower:
        text = _CLI_SSHPASS_RE.sub(_cli_trail_punct_repl, text)
    if "mysql" in lower or "mariadb" in lower:
        text = _CLI_MYSQL_RE.sub(_cli_trail_punct_repl, text)
    if "redis-cli" in lower:
        text = _CLI_REDIS_RE.sub(_cli_trail_punct_repl, text)
    if has_colon and ("-u" in lower or "--user" in lower or "--proxy-user" in lower):
        text = _CLI_USER_PASS_RE.sub(_cli_user_pass_repl, text)
    if text is not prev and text != prev:
        changed_5_6 = True
        lower = text.lower()
        if _REDACTED in text:
            text, lower = _redact_uri_and_eq_tails(text, lower, max_passes=2)
        prev = text

    # 6. Redact structured JSON/escaped-JSON, '=' / percent-encoded '=', unquoted YAML ':', prose passwords, and CLI flags.
    if has_kv_hint:
        has_colon = ":" in text or "%3a" in lower or "%253a" in lower
        step6_prev = text
        if has_colon and ('"' in text or "'" in text):
            text = _redact_kv_with_quoted_values(
                _JSON_ESC_KV_HEAD_RE,
                text,
                allow_unquoted=False,
                allow_json_close=True,
            )
        if "=" in text or "%3d" in lower or "%253d" in lower or "\\u003d" in lower or "\\x3d" in lower:
            text = _redact_kv_with_quoted_values(
                _EQ_KV_HEAD_RE,
                text,
                allow_unquoted=True,
                allow_json_close=False,
                sep_group=3,
            )
        if has_colon:
            text = _sub_redacted_tail(
                _UNQUOTED_COLON_KV_RE,
                _unquoted_colon_kv_repl,
                text,
                red_group=3,
                consume_after_red=True,
                split_unquoted_kv=True,
                unquoted_stop_words=_PROSE_KV_VALUES,
            )
        text = _sub_redacted_tail(
            _REDACT_PROSE_RE,
            _redact_prose_repl,
            text,
            red_group=5,
            consume_after_red=True,
            split_unquoted_kv=True,
            skip_nested_kv=True,
            unquoted_stop_words=_REDACT_PROSE_STOP_WORDS,
        )
        if "-" in text:
            text = _sub_redacted_tail(
                _CLI_FLAG_RE,
                _cli_flag_repl,
                text,
                red_group=3,
                consume_after_red=True,
                split_unquoted_kv=True,
            )
        if text is not step6_prev and text != step6_prev:
            changed_5_6 = True
            if _REDACTED in text:
                lower = text.lower()
                text, lower = _redact_uri_and_eq_tails(text, lower, max_passes=2)
    return text, lower, changed_5_6


def sanitize_diagnostic(value: object, *, max_len: int | None = None) -> str:
    """Strip ANSI/ISO-2022/bidi/invisible/control chars and redact secrets in linear O(N) time."""
    if isinstance(value, bytes):
        text = value.decode("utf-8", errors="replace")
    elif isinstance(value, str):
        text = value
    else:
        text = str(value)
    if not text:
        return ""

    # 1. Strip invisible/bidi/Cf/variation-selector/lone-surrogate and ISO-2022 SO/SI first
    #    so obfuscation cannot split secret tokens across patterns.
    text = _INVISIBLE_BIDI_RE.sub("", text)
    if "\x0e" in text or "\x0f" in text:
        text = _ISO_SHIFT_RE.sub("", text)
    if (
        "\x1b" in text
        or "\x9b" in text
        or "\x9d" in text
        or "\x90" in text
        or "\x98" in text
        or "\x9e" in text
        or "\x9f" in text
        or "\x9c" in text
    ):
        if _REDACTED in text:
            text = _redact_ansi_smuggled_redacted_tails(text)
        text = _ANSI_ISO_RE.sub("", text)
    if "\r" in text:
        text = text.replace("\r\n", "\n").replace("\r", "\n")

    # 2. Redact PEM, PPK (header, headerless, escaped newlines, MAC/Hash/Salt), and DER PKCS#8.
    lower = text.lower()
    prev = text
    text = _redact_pem_blocks(text, lower)
    if text is not prev:
        lower = text.lower()
        prev = text
    text = _redact_ppk_blocks(text, lower)
    if text is not prev:
        lower = text.lower()
        prev = text
    if "M" in text:
        text = _DER_PRIVATE_KEY_RE.sub(_der_repl, text)
        if text is not prev:
            lower = text.lower()
            prev = text

    # 3. Redact webhook URLs (Discord, Slack standard/short/gov, Teams, Zapier, Mattermost, Telegram).
    if (
        "discord" in lower
        or "slack" in lower
        or "webhook" in lower
        or "zapier" in lower
        or "/hooks/" in lower
        or "telegram" in lower
        or "bot" in lower
    ):
        for pat, repl in _WEBHOOK_PATTERNS:
            text = pat.sub(repl, text)
        if text is not prev:
            lower = text.lower()
            prev = text

    # 4-6. Redact URI userinfo, headers/tokens/CLI helpers, and structured/prose/flag KV pairs.
    text, lower, changed_5_6 = _redact_steps_4_to_6(text, lower)

    # 7. Eliminate remaining C0/C1/line-separator control chars and trim outer whitespace.
    pre_7 = text
    text = _CTRL_FINAL_RE.sub(" ", text).strip()
    changed_7 = text != pre_7

    # Converge across Step 5/6 emissions and Step 7 newline flattening (bounded O(N)).
    if (changed_5_6 or changed_7) and text:
        lower = text.lower()
        for _ in range(3):
            pass_prev = text
            text, lower, _ = _redact_steps_4_to_6(text, lower)
            if text == pass_prev:
                break
            text = text.strip()
            lower = text.lower()

    if max_len is not None and max_len >= 0 and len(text) > max_len:
        if max_len >= 3:
            return text[: max_len - 3] + "..."
        return text[:max_len]
    return text


def _has_unsafe_text(value: str) -> bool:
    return (
        _UNSAFE_PATH_RE.search(value) is not None
        or _INVISIBLE_BIDI_RE.search(value) is not None
    )


def _validate_timeout(timeout: object) -> float:
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise StepError(EXIT_USAGE, "timeout must be a positive number")
    val = float(timeout)
    if not math.isfinite(val) or val <= 0 or val > MAX_TIMEOUT_SEC:
        raise StepError(EXIT_USAGE, f"timeout must be in (0, {MAX_TIMEOUT_SEC}] seconds")
    return val


def _validate_reason(reason: str) -> str:
    if not isinstance(reason, str) or not reason.strip() or reason.startswith("-") or _has_unsafe_text(reason):
        raise StepError(EXIT_USAGE, "invalid --reason string (empty, option-like, or contains control/bidi chars)")
    return reason


def _validate_positive_int(value: object, *, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise StepError(EXIT_USAGE, f"{label} must be a positive integer")
    return value


def validate_path(
    raw: str | os.PathLike[str],
    *,
    label: str = "path",
    allowed_root: str | os.PathLike[str] | None = None,
    reject_dotdot: bool = False,
) -> Path:
    """Validate a filesystem path against control/bidi chars, bad tilde/HOME, and optional root."""
    if not isinstance(raw, (str, os.PathLike)):
        raise StepError(EXIT_USAGE, f"invalid {label}: expected path string")
    raw_str = os.fspath(raw)
    if not isinstance(raw_str, str) or not raw_str:
        raise StepError(EXIT_USAGE, f"invalid {label}: path must be non-empty")
    if _has_unsafe_text(raw_str):
        raise StepError(EXIT_USAGE, f"invalid {label}: path contains control, bidi, or surrogate characters")
    if raw_str.startswith("-"):
        raise StepError(EXIT_USAGE, f"invalid {label}: path must not start with '-'")
    if raw_str == "~" or raw_str.startswith("~/"):
        home = os.environ.get("HOME", "")
        if not home or not os.path.isabs(home) or _has_unsafe_text(home) or not os.path.isdir(home):
            raise StepError(EXIT_USAGE, f"invalid {label}: HOME is unset, invalid, or not an existing directory")
        expanded = home if raw_str == "~" else os.path.join(home, raw_str[2:])
    elif raw_str.startswith("~"):
        raise StepError(EXIT_USAGE, f"invalid {label}: refusing foreign-user tilde expansion")
    else:
        expanded = raw_str
    path = Path(expanded)
    if reject_dotdot and ".." in path.parts:
        raise StepError(EXIT_USAGE, f"invalid {label}: parent traversal ('..') is not allowed")
    if allowed_root is not None:
        root_path = validate_path(allowed_root, label="allowed_root", reject_dotdot=False)
        resolved_root = root_path.resolve(strict=False)
        resolved_target = path.resolve(strict=False)
        if not resolved_target.is_relative_to(resolved_root):
            raise StepError(EXIT_USAGE, f"invalid {label}: path escapes allowed root directory")
    return path


def read_bounded_bytes(
    path: str | os.PathLike[str],
    *,
    max_bytes: int = MAX_READ_BYTES,
    require_private: bool = False,
    allowed_root: str | os.PathLike[str] | None = None,
) -> bytes:
    """Read a regular file safely via O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC with strict size bounds."""
    limit = _validate_positive_int(max_bytes, label="max_bytes")
    target = validate_path(path, label="input path", allowed_root=allowed_root, reject_dotdot=False)
    safe_target = sanitize_diagnostic(str(target))
    fd = -1
    err_msg: str | None = None
    data = b""
    try:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        fd = os.open(target, flags)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            err_msg = f"refusing non-regular file: {safe_target}"
        elif require_private and (stat.S_IMODE(st.st_mode) & 0o077) != 0:
            err_msg = f"refusing file with non-private permissions ({oct(stat.S_IMODE(st.st_mode))}): {safe_target}"
        elif require_private and st.st_uid != os.geteuid():
            err_msg = f"refusing file not owned by current user: {safe_target}"
        elif st.st_size > limit:
            err_msg = f"file exceeds {limit} byte limit: {safe_target}"
        else:
            chunks: list[bytes] = []
            total = 0
            while True:
                to_read = min(_READ_CHUNK_BYTES, limit - total + 1)
                chunk = os.read(fd, to_read)
                if not chunk:
                    break
                total += len(chunk)
                if total > limit:
                    err_msg = f"file exceeds {limit} byte limit while reading: {safe_target}"
                    break
                chunks.append(chunk)
            if err_msg is None:
                data = b"".join(chunks)
    except OSError as exc:
        err_msg = f"failed to read {safe_target} ({type(exc).__name__})"
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
    if err_msg is not None:
        raise StepError(EXIT_PREFLIGHT, err_msg)
    return data


def read_bounded_text(
    path: str | os.PathLike[str],
    *,
    max_bytes: int = MAX_READ_BYTES,
    require_private: bool = False,
    allowed_root: str | os.PathLike[str] | None = None,
) -> str:
    """Read a UTF-8 regular file safely with O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC and size bounds."""
    raw = read_bounded_bytes(
        path,
        max_bytes=max_bytes,
        require_private=require_private,
        allowed_root=allowed_root,
    )
    decode_failed = False
    text = ""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        decode_failed = True
    if decode_failed:
        raise StepError(EXIT_PREFLIGHT, f"input file is not valid UTF-8: {sanitize_diagnostic(str(path))}")
    return text


def _reject_json_constant(token: str) -> NoReturn:
    raise ValueError(f"non-standard JSON constant rejected: {token}")


def _validate_json_shape(obj: Any, *, max_depth: int, max_nodes: int) -> None:
    stack: list[tuple[Any, int]] = [(obj, 0)]
    nodes = 0
    while stack:
        current, depth = stack.pop()
        nodes += 1
        if nodes > max_nodes:
            raise ValueError("JSON node count limit exceeded")
        if depth > max_depth:
            raise ValueError("JSON nesting depth limit exceeded")
        if isinstance(current, dict):
            for k, v in current.items():
                if not isinstance(k, str):
                    raise ValueError("JSON object keys must be strings")
                stack.append((v, depth + 1))
        elif isinstance(current, list):
            for item in current:
                stack.append((item, depth + 1))


def parse_json_strict(
    raw_text: str,
    *,
    max_bytes: int = MAX_READ_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
    max_nodes: int = MAX_JSON_NODES,
) -> Any:
    """Parse JSON strictly: reject NaN/Infinity, enforce byte/depth/node limits, detach errors."""
    limit = _validate_positive_int(max_bytes, label="max_bytes")
    depth_limit = _validate_positive_int(max_depth, label="max_depth")
    node_limit = _validate_positive_int(max_nodes, label="max_nodes")
    if not isinstance(raw_text, str):
        raise StepError(EXIT_USAGE, "JSON input must be text")
    enc_err: str | None = None
    byte_len = 0
    try:
        byte_len = len(raw_text.encode("utf-8"))
    except UnicodeEncodeError as exc:
        enc_err = type(exc).__name__
    if enc_err is not None:
        raise StepError(EXIT_USAGE, f"JSON input is not valid UTF-8 ({enc_err})")
    if byte_len > limit:
        raise StepError(EXIT_USAGE, f"JSON input exceeds {limit} byte limit")

    err_kind: str | None = None
    parsed: Any = None
    try:
        parsed = json.loads(raw_text, parse_constant=_reject_json_constant)
        _validate_json_shape(parsed, max_depth=depth_limit, max_nodes=node_limit)
    except (json.JSONDecodeError, ValueError, RecursionError, TypeError) as exc:
        err_kind = type(exc).__name__
    if err_kind is not None:
        raise StepError(EXIT_USAGE, f"invalid JSON payload ({err_kind})")
    return parsed


def load_json_private(
    path: str | os.PathLike[str],
    *,
    max_bytes: int = MAX_READ_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
    max_nodes: int = MAX_JSON_NODES,
    require_private: bool = True,
    expected_type: type[Any] | tuple[type[Any], ...] | None = dict,
    allowed_root: str | os.PathLike[str] | None = None,
) -> Any:
    """Safely read and strictly parse a private JSON file with root-type validation."""
    text = read_bounded_text(
        path,
        max_bytes=max_bytes,
        require_private=require_private,
        allowed_root=allowed_root,
    )
    doc = parse_json_strict(text, max_bytes=max_bytes, max_depth=max_depth, max_nodes=max_nodes)
    if expected_type is not None and not isinstance(doc, expected_type):
        raise StepError(EXIT_USAGE, f"JSON root has unexpected type ({type(doc).__name__})")
    return doc


def _run_bounded(
    argv: Sequence[str],
    *,
    input_bytes: bytes | None = None,
    timeout: float = DEFAULT_TIMEOUT_SEC,
    max_stdout_bytes: int = MAX_BROKER_STDOUT_BYTES,
    capture_stdout: bool = True,
) -> tuple[int, bytes, str | None]:
    """Run subprocess with DEVNULL stdin (when non-interactive), bounded timeout and stdout cap.

    Returns (returncode, stdout_bytes, err_kind). Never raises with captured bytes attached.
    """
    deadline_sec = _validate_timeout(timeout)
    stdout_limit = _validate_positive_int(max_stdout_bytes, label="max_stdout_bytes")
    if input_bytes is not None and capture_stdout:
        raise StepError(EXIT_USAGE, "internal error: _run_bounded does not mix stdin payload and captured stdout")

    proc: subprocess.Popen[bytes] | None = None
    sel: selectors.BaseSelector | None = None
    stdout_chunks: list[bytes] = []
    stdout_total = 0
    err_kind: str | None = None
    rc = -1

    try:
        proc = subprocess.Popen(
            list(argv),
            stdin=subprocess.DEVNULL if input_bytes is None else subprocess.PIPE,
            stdout=subprocess.PIPE if capture_stdout else subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        if not capture_stdout:
            proc.communicate(input=input_bytes, timeout=deadline_sec)
            rc = proc.returncode
        else:
            stdout_pipe = proc.stdout
            if stdout_pipe is None:
                err_kind = "MissingStdoutPipe"
            else:
                out_fd = stdout_pipe.fileno()
                os.set_blocking(out_fd, False)
                sel = selectors.DefaultSelector()
                sel.register(out_fd, selectors.EVENT_READ)
                deadline = time.monotonic() + deadline_sec
                eof = False
                while not eof:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        err_kind = "TimeoutExpired"
                        break
                    events = sel.select(timeout=remaining)
                    if not events:
                        err_kind = "TimeoutExpired"
                        break
                    try:
                        to_read = min(_READ_CHUNK_BYTES, stdout_limit - stdout_total + 1)
                        chunk = os.read(out_fd, to_read)
                    except BlockingIOError:
                        continue
                    if not chunk:
                        eof = True
                        break
                    stdout_total += len(chunk)
                    if stdout_total > stdout_limit:
                        err_kind = "OutputTooLarge"
                        break
                    stdout_chunks.append(chunk)
                if err_kind is None:
                    remaining = max(0.001, deadline - time.monotonic())
                    rc = proc.wait(timeout=remaining)
    except subprocess.TimeoutExpired:
        err_kind = "TimeoutExpired"
    except OSError as exc:
        err_kind = type(exc).__name__
    finally:
        if sel is not None:
            try:
                sel.close()
            except OSError:
                pass
        if proc is not None:
            if err_kind is not None or proc.poll() is None:
                try:
                    proc.kill()
                except OSError:
                    pass
                try:
                    proc.wait(timeout=5)
                except (OSError, subprocess.TimeoutExpired):
                    pass
            if proc.stdout is not None:
                try:
                    proc.stdout.close()
                except OSError:
                    pass
            if proc.stdin is not None:
                try:
                    proc.stdin.close()
                except OSError:
                    pass

    if err_kind is not None:
        return -1, b"", err_kind
    return rc, b"".join(stdout_chunks), None


def say(msg: str) -> None:
    print(msg, flush=True)


def die(code: int, msg: str, *, fix: str | None = None) -> NoReturn:
    print(f"{SCRIPT_NAME}: {sanitize_diagnostic(msg)}", file=sys.stderr, flush=True)
    if fix:
        print(f"  fix: {sanitize_diagnostic(fix)}", file=sys.stderr, flush=True)
    sys.exit(code)


def sha8(value: str) -> str:
    """Return a short non-secret SHA-256 fingerprint prefix (8 lowercase hex chars)."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:8]


def _validate_vault_key_name(name: str) -> str:
    if not isinstance(name, str) or not _VAULT_KEY_NAME_RE.fullmatch(name):
        got = f"len={len(name)}" if isinstance(name, str) else "non-str"
        raise StepError(EXIT_USAGE, f"invalid secret name (expected [A-Z][A-Z0-9_]{{1,127}}, got {got})")
    return name


def validate_agent_id(agent_id: str) -> str:
    """Accept only canonical lowercase/standard UUID strings; reject options and whitespace."""
    if not isinstance(agent_id, str) or agent_id != agent_id.strip() or agent_id.startswith("-"):
        raise StepError(EXIT_USAGE, f"invalid Paseo agent id: {sanitize_diagnostic(repr(agent_id))}")
    invalid_uuid = False
    parsed: uuid.UUID | None = None
    try:
        parsed = uuid.UUID(agent_id)
    except ValueError:
        invalid_uuid = True
    if invalid_uuid or parsed is None:
        raise StepError(EXIT_USAGE, f"invalid Paseo agent id (not a UUID): {sanitize_diagnostic(repr(agent_id))}")
    if str(parsed) != agent_id.lower():
        raise StepError(EXIT_USAGE, f"non-canonical Paseo agent id: {sanitize_diagnostic(repr(agent_id))}")
    return str(parsed)


def _is_executable_regular_file(candidate: str) -> bool:
    if not candidate or candidate.startswith("-") or _has_unsafe_text(candidate):
        return False
    try:
        st = os.stat(candidate)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode) and os.access(candidate, os.X_OK)


def ss_cmd(override: str | None = None) -> str:
    """Resolve the trusted sudo-secretspec binary (caller PATH / override is trusted input)."""
    if override is not None:
        override_path = str(validate_path(override, label="secretspec binary"))
        candidates: list[str | None] = [override_path]
    else:
        candidates = [
            shutil.which("sudo-secretspec"),
            "/usr/local/bin/sudo-secretspec",
            "/opt/homebrew/bin/sudo-secretspec",
            "/run/current-system/sw/bin/sudo-secretspec",
        ]
    for candidate in candidates:
        if candidate and _is_executable_regular_file(candidate):
            return candidate
    raise StepError(
        EXIT_PREFLIGHT,
        "sudo-secretspec executable not found",
        fix="install sudo-secretspec or pass --secretspec-bin PATH",
    )


def _strip_single_trailing_newline(raw: bytes) -> bytes:
    """Strip at most one broker framing LF, preserving payload CR and whitespace."""
    if raw.endswith(b"\n"):
        return raw[:-1]
    return raw


def ss_get(
    name: str,
    reason: str,
    *,
    secretspec_bin: str | None = None,
    timeout: int = DEFAULT_TIMEOUT_SEC,
    max_bytes: int = MAX_BROKER_STDOUT_BYTES,
) -> str:
    """Read one declared UTF-8 secret into memory (stdin /dev/null, stderr discarded, never echoed).

    `reason` and `secretspec_bin` are trusted non-secret inputs. Raises detached categorical
    StepError (no chained exception) so captured broker bytes never leak through __cause__/__context__.
    """
    _validate_vault_key_name(name)
    _validate_reason(reason)
    exe = ss_cmd(secretspec_bin)
    rc, stdout_raw, err_kind = _run_bounded(
        [exe, "get", name, "--reason", reason],
        timeout=timeout,
        max_stdout_bytes=max_bytes,
        capture_stdout=True,
    )
    if err_kind is not None:
        raise StepError(
            EXIT_PREFLIGHT,
            f"failed to read {name} via sudo-secretspec ({err_kind})",
            fix=f"verify sudo-secretspec health and that {name} is declared/set",
        )
    if rc != 0:
        raise StepError(
            EXIT_PREFLIGHT,
            f"sudo-secretspec get {name} exited {rc}",
            fix=f"declare and set {name} via sudo-secretspec add/set before re-running",
        )
    raw = _strip_single_trailing_newline(stdout_raw)
    decode_failed = False
    val = ""
    try:
        val = raw.decode("utf-8")
    except UnicodeDecodeError:
        decode_failed = True
    if decode_failed:
        raise StepError(
            EXIT_PREFLIGHT,
            f"{name} returned non-UTF-8 bytes from sudo-secretspec",
            fix=f"verify {name} is stored as valid UTF-8 text",
        )
    if not val:
        raise StepError(
            EXIT_PREFLIGHT,
            f"{name} is declared but empty in sudo-secretspec",
            fix=f"populate {name} via sudo-secretspec set {name} --reason ...",
        )
    return val


def _parse_declared_names(toml_text: str, profile: str) -> frozenset[str]:
    """Extract exact declared secret names for `profile` using a real TOML parser (fail-closed)."""
    if tomllib is None:
        raise StepError(
            EXIT_PREFLIGHT,
            "cannot parse sudo-secretspec declarations without a real TOML parser (Python 3.11+ tomllib or tomli)",
            fix="run under Python 3.11+ or install tomli (`uv run --with tomli ...`)",
        )
    if not isinstance(toml_text, str):
        raise ValueError("declarations payload must be text")
    if len(toml_text.encode("utf-8")) > MAX_BROKER_STDOUT_BYTES:
        raise ValueError("declarations payload exceeds size limit")
    doc = tomllib.loads(toml_text)
    if not isinstance(doc, dict):
        raise ValueError("declarations root must be a table")
    profiles = doc.get("profiles")
    if profiles is None:
        return frozenset()
    if not isinstance(profiles, dict):
        raise ValueError("declarations 'profiles' must be a table")
    prof_table = profiles.get(profile)
    if prof_table is None:
        return frozenset()
    if not isinstance(prof_table, dict):
        raise ValueError("declarations profile entry must be a table")
    return frozenset(k for k in prof_table.keys() if isinstance(k, str) and _VAULT_KEY_NAME_RE.fullmatch(k))


def ss_declared_names(
    reason: str,
    *,
    profile: str = "default",
    secretspec_bin: str | None = None,
    timeout: int = DEFAULT_TIMEOUT_SEC,
    max_bytes: int = MAX_BROKER_STDOUT_BYTES,
) -> frozenset[str]:
    """Return the exact set of declared secret names for `profile` via `export-declarations` (names only).

    Match a declaration, never an error-message phrase: friendly prose changes across CLI
    versions, whereas `export-declarations` is structured data.
    """
    if not isinstance(profile, str) or not _PROFILE_NAME_RE.fullmatch(profile):
        raise StepError(EXIT_USAGE, "invalid sudo-secretspec profile name")
    _validate_reason(reason)
    exe = ss_cmd(secretspec_bin)
    rc, stdout_raw, err_kind = _run_bounded(
        [exe, "export-declarations", "--reason", reason],
        timeout=timeout,
        max_stdout_bytes=max_bytes,
        capture_stdout=True,
    )
    if err_kind is not None:
        raise StepError(
            EXIT_PREFLIGHT,
            f"failed to read vault declarations via sudo-secretspec ({err_kind})",
            fix="verify sudo-secretspec health and broker connectivity",
        )
    if rc != 0:
        raise StepError(
            EXIT_PREFLIGHT,
            f"sudo-secretspec export-declarations exited {rc}",
            fix="verify sudo-secretspec health and declarations store",
        )
    parse_err: str | None = None
    names: frozenset[str] = frozenset()
    try:
        text = stdout_raw.decode("utf-8")
        names = _parse_declared_names(text, profile)
    except (UnicodeDecodeError, ValueError, TypeError, RecursionError) as exc:
        parse_err = type(exc).__name__
    if parse_err is not None:
        raise StepError(
            EXIT_PREFLIGHT,
            f"sudo-secretspec export-declarations returned unreadable TOML ({parse_err})",
            fix="verify sudo-secretspec declarations manifest syntax",
        )
    return names


def ss_assert_declared(
    name: str,
    reason: str,
    *,
    profile: str = "default",
    secretspec_bin: str | None = None,
    timeout: int = DEFAULT_TIMEOUT_SEC,
) -> None:
    """Fail preflight (EXIT_PREFLIGHT) if `name` is not an exact declared entry in `profile`.

    Call this for every write target BEFORE spending any one-shot human interaction (e.g. an
    OAuth consent code). Exact set membership avoids both error-phrase drift and substring
    false positives (`MY_NAME` vs `MY_NAME_SUFFIX`).
    """
    _validate_vault_key_name(name)
    declared = ss_declared_names(reason, profile=profile, secretspec_bin=secretspec_bin, timeout=timeout)
    if name not in declared:
        raise StepError(
            EXIT_PREFLIGHT,
            f"{name} is not declared in sudo-secretspec profile {profile!r}",
            fix=f'sudo-secretspec add {name} --optional --description "..." --reason "..."',
        )


def ss_set(
    name: str,
    value: str,
    reason: str,
    *,
    secretspec_bin: str | None = None,
    dry_run: bool = False,
    timeout: int = DEFAULT_TIMEOUT_SEC,
) -> None:
    """Store one UTF-8 secret via stdin only (never argv, never temp file, never echoed).

    Rejects values with leading/trailing whitespace or embedded NULs because sudo-secretspec's
    piped `set` trims outer whitespace and would otherwise store an altered credential.
    """
    _validate_vault_key_name(name)
    _validate_reason(reason)
    if not isinstance(value, str) or not value:
        raise StepError(EXIT_STORE, f"refusing to store empty value for {name}")
    if value != value.strip() or "\x00" in value:
        raise StepError(
            EXIT_USAGE,
            f"refusing to store {name}: leading/trailing whitespace or NUL would not round-trip via piped sudo-secretspec set",
        )
    enc_failed = False
    payload = b""
    try:
        payload = value.encode("utf-8")
    except UnicodeEncodeError:
        enc_failed = True
    if enc_failed:
        raise StepError(EXIT_USAGE, f"refusing to store {name}: value is not valid UTF-8")
    if dry_run:
        say(f"  [dry-run] vault: would store {name} ({len(value)} chars, sha8 {sha8(value)})")
        return
    exe = ss_cmd(secretspec_bin)
    rc, _, err_kind = _run_bounded(
        [exe, "set", name, "--reason", reason],
        input_bytes=payload,
        timeout=timeout,
        capture_stdout=False,
    )
    if err_kind is not None:
        raise StepError(
            EXIT_STORE,
            f"storing {name} via sudo-secretspec failed ({err_kind})",
        )
    if rc != 0:
        raise StepError(
            EXIT_STORE,
            f"sudo-secretspec set {name} exited {rc}",
            fix=f"ensure {name} is declared (`sudo-secretspec add {name} --optional ...`) and retry",
        )
    say(f"  vault: stored {name} ({len(value)} chars, sha8 {sha8(value)})")


def atomic_write_private(
    target: Path,
    content: str,
    *,
    mode: int = 0o600,
    dry_run: bool = False,
    allowed_root: str | os.PathLike[str] | None = None,
) -> None:
    """Atomically stage (O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC 0o600), fsync, replace, and fsync parent."""
    if isinstance(mode, bool) or not isinstance(mode, int) or mode <= 0 or (mode & ~0o700) != 0:
        shown = oct(mode) if isinstance(mode, int) and not isinstance(mode, bool) else repr(mode)
        raise StepError(
            EXIT_USAGE,
            f"atomic_write_private requires an owner-only mode (<=0o700), got {shown}",
        )
    validated_target = validate_path(target, label="target path", allowed_root=allowed_root, reject_dotdot=False)
    target_name = validated_target.name
    if not target_name or target_name in (".", ".."):
        raise StepError(EXIT_USAGE, "atomic_write_private target must name a file")
    enc_err: str | None = None
    encoded = b""
    try:
        encoded = content.encode("utf-8")
    except UnicodeEncodeError as exc:
        enc_err = type(exc).__name__
    if enc_err is not None:
        raise StepError(EXIT_STORE, f"atomic write to {sanitize_diagnostic(str(validated_target))} failed ({enc_err})")
    if dry_run:
        say(f"  [dry-run] would write {sanitize_diagnostic(str(validated_target))} ({len(encoded)} bytes, mode {oct(mode)})")
        return

    parent = validated_target.parent
    dir_fd = -1
    fd = -1
    tmp_name: str | None = None
    replaced = False
    err_msg: str | None = None
    safe_target = sanitize_diagnostic(str(validated_target))
    try:
        os.makedirs(parent, mode=0o700, exist_ok=True)
        dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        dir_fd = os.open(parent, dir_flags)
        try:
            existing_st = os.lstat(target_name, dir_fd=dir_fd)
            if stat.S_ISLNK(existing_st.st_mode):
                err_msg = f"refusing to overwrite symlink target {safe_target}"
        except FileNotFoundError:
            pass
        if err_msg is None:
            open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
            for _ in range(16):
                candidate_name = f".{target_name}.{secrets.token_hex(12)}.tmp"
                try:
                    fd = os.open(candidate_name, open_flags, 0o600, dir_fd=dir_fd)
                    tmp_name = candidate_name
                    break
                except FileExistsError:
                    continue
            if tmp_name is None or fd < 0:
                err_msg = f"atomic write to {safe_target} failed (unable to allocate unique temp file)"
            else:
                os.fchmod(fd, mode)
                with os.fdopen(fd, "wb") as fh:
                    fd = -1
                    fh.write(encoded)
                    fh.flush()
                    os.fsync(fh.fileno())
                os.replace(tmp_name, target_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
                replaced = True
                os.fsync(dir_fd)
    except OSError as exc:
        err_msg = f"atomic write to {safe_target} failed ({type(exc).__name__})"
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_name is not None and not replaced and dir_fd >= 0:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
        if dir_fd >= 0:
            try:
                os.close(dir_fd)
            except OSError:
                pass
    if err_msg is not None:
        raise StepError(EXIT_STORE, err_msg)


def notify_agent(
    agent_id: str | None,
    message: str,
    *,
    paseo_bin: str | None = None,
    dry_run: bool = False,
    timeout: int = 15,
) -> bool:
    """Send a boring non-secret summary (state, lengths, sha8 only) to the owning Paseo agent."""
    if not agent_id:
        return False
    canonical_id = validate_agent_id(agent_id)
    clean_msg = sanitize_diagnostic(message)
    if not clean_msg or clean_msg.startswith("-"):
        clean_msg = f"{SCRIPT_NAME}: {clean_msg}"
    if dry_run:
        say(f"  [dry-run] notify {canonical_id}: {clean_msg}")
        return True
    if paseo_bin is not None:
        exe = str(validate_path(paseo_bin, label="paseo binary"))
    else:
        exe = shutil.which("paseo") or "/opt/homebrew/bin/paseo"
    if not _is_executable_regular_file(exe):
        say(f"  warning: paseo CLI not found ({sanitize_diagnostic(exe)}); skipped notification to {canonical_id}")
        return False
    rc, _, err_kind = _run_bounded(
        [exe, "send", "--json", "--no-wait", "--", canonical_id, clean_msg],
        timeout=timeout,
        capture_stdout=False,
    )
    if err_kind is not None:
        say(f"  warning: paseo send to {canonical_id} timed out or failed ({err_kind})")
        return False
    # Paseo returns 0 (delivered) or 5 (accepted and queued for delivery).
    if rc not in (0, 5):
        say(f"  warning: paseo send to {canonical_id} exited {rc}")
        return False
    say(f"  notify: queued summary to {canonical_id}")
    return True


def run_preflight(checks: Sequence[tuple[str, Callable[[], None]]]) -> None:
    """Run named preflight checks in order; fail closed with EXIT_PREFLIGHT on the first error."""
    say("[1/3] Preflight")
    if sys.version_info < (3, 9):
        raise StepError(EXIT_PREFLIGHT, f"requires Python 3.9+, found {sys.version.split()[0]}")
    for label, fn in checks:
        fn()
        say(f"  ok: {sanitize_diagnostic(label)}")


def report_measurements(measurements: Sequence[Measurement]) -> None:
    """Print every measured post-flight property and surface warnings loudly."""
    say("[3/3] Post-flight measurement")
    for item in measurements:
        say(f"  measured {sanitize_diagnostic(item.label)}: {sanitize_diagnostic(item.value)}")
        if item.warning:
            say(f"  WARNING ({sanitize_diagnostic(item.label)}): {sanitize_diagnostic(item.warning)}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=SCRIPT_NAME,
        description="Deterministic operator-runnable script template (skills/operator-script).",
    )
    parser.add_argument("--dry-run", action="store_true", help="Preview side effects without mutating state.")
    parser.add_argument(
        "--notify-agent",
        default=None,
        help="Optional Paseo agent UUID to notify with a non-secret summary on completion.",
    )
    parser.add_argument("--secretspec-bin", default=None, help="Override path to sudo-secretspec binary.")
    parser.add_argument("--paseo-bin", default=None, help="Override path to paseo CLI binary.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    try:
        args = build_parser().parse_args(argv)
        if args.notify_agent is not None:
            validate_agent_id(args.notify_agent)

        # 1. Preflight — replace with your script's concrete prerequisite checks.
        run_preflight(
            [
                ("python-version", lambda: None),
            ]
        )

        # 2. Execute — replace with your idempotent workflow steps.
        say("[2/3] Execute")
        if args.dry_run:
            say("  [dry-run] no-op template execution")
        else:
            say("  ok: template step complete")

        # 3. Measure — never assume exit 0 proves durability; report observed facts.
        measurements = [
            Measurement(label="mode", value="dry-run" if args.dry_run else "live"),
        ]
        report_measurements(measurements)

        summary = f"{SCRIPT_NAME}: ok ({', '.join(f'{m.label}={m.value}' for m in measurements)})"
        notify_agent(args.notify_agent, summary, paseo_bin=args.paseo_bin, dry_run=args.dry_run)
        say(f"VERDICT: {summary}")
        return EXIT_OK
    except StepError as exc:
        die(exc.code, str(exc), fix=exc.fix)
    except KeyboardInterrupt:
        die(EXIT_SIGINT, "cancelled by operator (SIGINT)")


if __name__ == "__main__":
    raise SystemExit(main())
