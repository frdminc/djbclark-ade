"""ade-queue-age: read-only observer of Paseo agent message queues (docs/queue-age.md).

Plan C of docs/agent-operations-roadmap.md and step 3 of docs/messaging-architecture.md "Implementation order":
it reads `paseo agent queue <id> --json` for every non-archived agent on each host and reports queued items that
sit too long. It is STRICTLY observe-only: it never promotes, resends, steers, interrupts, cancels, archives or
clicks anything. The only things it ever writes are its own dedup state (`--notify`, never under `--dry-run`) and
one batched notice to the standing watcher (or `hermes-ping`).

Finding kinds (one per queued item, stable key = host + agent id + item id):
  held-idle     item held=true, agent not running or compacting, and the paseo ls status is idle, or the queue
                readiness is present and says not busy while ls still says running or initializing (that word can be
                older than the queue read). ALERT: under the "never press up-arrow" policy (Paseo Fork 15+, operator
                ruling 2026-12-18) an idle agent always auto-drains, so any one is a bug; --grace (default 0 s) only
                widens the window for a daemon you know is old (60 reproduces the pre-Fork-15 behaviour).
  held-closed   same shape, status closed. warn: a closed agent does not drain until it is reopened, so this is expected,
                not an up-arrow. Notified once per item under the same dedup and --renotify-after rules.
  held-error    status error. warn: the item stays held until the error is cleared. Not an up-arrow, so not an ALERT.
  held-initializing  status initializing and the queue has no readiness object. warn: still starting. When readiness
                is present and says not busy, a stale initializing word is held-idle instead.
  held-other    a non-busy status that is missing or unknown. warn, and the notice names the cleaned status.
                Never used for running or initializing when readiness says the agent is not busy.
  stuck-idle    item not held, agent idle with no pending permission, older than --stuck-after (default 120 s)
  aged-running  agent running (or compacting), item older than its delivery-class budget
                (class 0 30 s, 1 120 s, 2 300 s, 3 or none 1800 s)
`--notify` notifies the same item at most once per --renotify-after (default 3600 s), whatever its kind,
except that a higher severity than the one last sent for that item (warn becoming alert) is sent at once.

Exit 0 no findings, 1 findings, 2 usage or runtime error (any uncaught exception too), 3 no host reachable.

Every subprocess call is an argv list with a timeout and goes through an injectable `run` callable, so tests use fakes.
"""
from __future__ import annotations

import argparse
import bisect
import concurrent.futures
import errno
import fcntl
import json
import math
import os
import re
import secrets
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import time
import unicodedata
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional

sys.path[:0] = [d for d in (os.path.dirname(os.path.realpath(__file__)),) if d not in sys.path]
from ade_send_origin import origin_env_for_argv  # noqa: E402 - Fork 15+ system send origin (docs/uparrow-smoke.md)

EXIT_OK, EXIT_FINDINGS, EXIT_ERROR, EXIT_NO_HOST = 0, 1, 2, 3
EXIT_SIGINT = 130

DEFAULT_GRACE_S = 0.0  # any held-idle item is an ALERT (2026-12-18); was 60 s before the up-arrow-zero policy
DEFAULT_STUCK_AFTER_S = 120.0
DEFAULT_DISPATCHING_AFTER_S = 120.0
DEFAULT_CLASS_BUDGET_S = {0: 30.0, 1: 120.0, 2: 300.0}
DEFAULT_OTHER_BUDGET_S = 1800.0
DEFAULT_TIMEOUT_S = 20.0
DEFAULT_WORKERS = 4
MAX_WORKERS = 64
PREVIEW_CHARS = 60
MAX_NOTIFY_LINES = 20
LOCAL = "local"
NOTICE_MARKER = "ade-queue-age:"  # first words of our own notice: never notified about again
STALE_KEY_DAYS = 30.0  # dedup keys of a host not reachable (or not passed) this run are dropped after this long
DEFAULT_RENOTIFY_AFTER_S = 3600.0  # the same item (host|agent|item, any kind) is notified at most once per this long
ID_CAP = 64
RAW_CAP = 1024  # characters ever scrubbed, counted AFTER control chars and whitespace collapse (blanks cannot push a secret past the cut)
NAME_CAP = 48
SENDER_CAP = 24
MAX_STATE_BYTES = 16 * 1024 * 1024
MAX_JSON_BYTES = 16 * 1024 * 1024
MAX_JSON_DEPTH = 64
MAX_JSON_INT_DIGITS = 1000
MAX_TS_LEN = 64
_MAX_STDOUT_BYTES = 16 * 1024 * 1024
_MAX_STDERR_BYTES = 1 * 1024 * 1024
_READ_CHUNK_BYTES = 65536
_ATOMIC_WRITE_ATTEMPTS = 16
UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.IGNORECASE)
VALID_AGENT_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}")  # an id passed to `paseo agent queue`
UNSAFE_ID_CHARS_RE = re.compile(r"[^A-Za-z0-9_.:-]")
SHIM_PATH = "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin"  # the send guard shim needs python3; launchd PATH is short
NIX_SYSTEM_BIN = "/run/current-system/sw/bin"  # NixOS has no /usr/bin/python3: python3 lives here (and next to sys.executable)
SENDER_OVERRIDE_ENV = ("PASEO_AGENT_ID", "ADE_ALLOW_ARCHIVED_SEND", "ADE_ALLOW_REPLACED_SEND")
GUARD_SHIM = Path(__file__).resolve().parent.parent / "libexec" / "agent-bin" / "paseo"  # docs/archived-send-guard.md

STATE_DEFAULT = Path("~/.local/state/djbclark-ade/queue-age/seen.json")

# (rc, stdout, stderr); rc 124 = timeout, 125 = output exceeded bound, 127 = not runnable
RunResult = tuple[int, str, str]
Runner = Callable[..., RunResult]  # (argv, timeout) or (argv, timeout, env=...) for the guarded watcher send only


def _is_finite_number(value: object) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _terminate_proc(proc: subprocess.Popen[bytes]) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=2.0)
    except (subprocess.TimeoutExpired, OSError):
        pass


def real_run(argv: list[str], timeout: float, env: Optional[dict] = None) -> RunResult:
    if (not isinstance(argv, (list, tuple)) or not argv
            or not all(isinstance(a, str) and "\x00" not in a for a in argv)):
        return 127, "", "invalid argv"
    if not _is_finite_number(timeout) or timeout <= 0:
        return 127, "", "invalid timeout"
    clean_env: Optional[dict[str, str]] = None
    if env is not None:
        if not isinstance(env, dict) or not all(
            isinstance(k, str) and isinstance(v, str) and "\x00" not in k and "\x00" not in v
            for k, v in env.items()
        ):
            return 127, "", "invalid env"
        clean_env = dict(env)
    proc: Optional[subprocess.Popen[bytes]] = None
    try:
        proc = subprocess.Popen(
            list(argv),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=clean_env,
            close_fds=True,
            start_new_session=True,
        )
    except (FileNotFoundError, PermissionError, OSError, ValueError) as exc:
        return 127, "", f"{type(exc).__name__}: {sanitize_diagnostic(str(exc), 200)}"

    stdout_limit = max(0, int(_MAX_STDOUT_BYTES))
    stderr_limit = max(0, int(_MAX_STDERR_BYTES))
    out_buf = bytearray()
    err_buf = bytearray()
    deadline = time.monotonic() + float(timeout)
    timed_out = False
    overflow_stream: Optional[str] = None
    try:
        with selectors.DefaultSelector() as sel:
            if proc.stdout is not None:
                os.set_blocking(proc.stdout.fileno(), False)
                sel.register(proc.stdout, selectors.EVENT_READ, data=("stdout", out_buf, stdout_limit))
            if proc.stderr is not None:
                os.set_blocking(proc.stderr.fileno(), False)
                sel.register(proc.stderr, selectors.EVENT_READ, data=("stderr", err_buf, stderr_limit))
            while sel.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    timed_out = True
                    break
                events = sel.select(timeout=remaining)
                if not events:
                    timed_out = True
                    break
                for key, _mask in events:
                    name, buf, limit = key.data
                    fd = key.fileobj.fileno()
                    try:
                        chunk = os.read(fd, _READ_CHUNK_BYTES)
                    except BlockingIOError:
                        continue
                    except OSError:
                        sel.unregister(key.fileobj)
                        continue
                    if not chunk:
                        sel.unregister(key.fileobj)
                        continue
                    if len(buf) + len(chunk) > limit:
                        keep = max(0, limit - len(buf))
                        if keep:
                            buf.extend(chunk[:keep])
                        overflow_stream = name
                        break
                    buf.extend(chunk)
                if overflow_stream is not None:
                    break
        if timed_out:
            _terminate_proc(proc)
            return 124, "", f"timeout after {timeout:g}s"
        if overflow_stream is not None:
            _terminate_proc(proc)
            limit = stdout_limit if overflow_stream == "stdout" else stderr_limit
            return 125, "", f"{overflow_stream} exceeded {limit} bytes"
        remaining = max(0.0, deadline - time.monotonic())
        try:
            rc = proc.wait(timeout=remaining)
        except subprocess.TimeoutExpired:
            _terminate_proc(proc)
            return 124, "", f"timeout after {timeout:g}s"
        return rc, out_buf.decode("utf-8", errors="replace"), err_buf.decode("utf-8", errors="replace")
    except BaseException:
        if proc.poll() is None:
            _terminate_proc(proc)
        raise
    finally:
        if proc.stdout is not None:
            proc.stdout.close()
        if proc.stderr is not None:
            proc.stderr.close()
        if proc.poll() is None:
            _terminate_proc(proc)


# ---------------------------------------------------------------- scrubbing

CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")  # ESC, CR, LF and friends: a field must not forge a line
_ASCII_FORBIDDEN_RE = re.compile(r"[\x00-\x1f\x7f]")
_ASCII_CTRL_TO_SPACE_RE = re.compile(r"[\x01-\x08\x0b\x0c\x0e-\x1f\x7f]")
_FORBIDDEN_UNICODE_CATS = frozenset(("Cc", "Cf", "Zl", "Zp", "Cs"))
_ANSI_RE = re.compile(
    r"(?:"
    r"(?:\x1b\]|\x9d)[^\x07\x1b\x9c\r\n]*(?:\x07|\x1b\\|\x9c)?"
    r"|(?:\x1b[PX^_]|[\x90\x98\x9e\x9f])[^\x07\x1b\x9c\r\n]*(?:\x07|\x1b\\|\x9c)?"
    r"|(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]?"
    r"|\x1b[()*+\-./#%][ -~]?"
    r"|(?:\x1b[NO]|[\x8e\x8f]).?"
    r"|\x1b(?:[ -/]{1,16}[0-~]|[0-~])"
    r"|\x1b"
    r")"
)
_PCT_TOKEN_RE = re.compile(r"%([0-9a-fA-F]{2})")
_SCHEME_PREFIX_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]{0,31}$")
_URL_STOP_CHARS = frozenset(" \t\r\n/\\?#\"'<>,;)]}")
_REDACTED = "[REDACTED]"
_REDACTED_PREFIX_RE = re.compile(r"^\[REDACTED\](?:[ \t,;)\]}]|$)")

_BENIGN_KV_VALUES = frozenset((
    "",
    "none",
    "null",
    "nil",
    "true",
    "false",
    "missing",
    "required",
    "expired",
    "invalid",
    "unset",
    "empty",
    "redacted",
    "denied",
    "failed",
    "error",
    "ok",
    "enabled",
    "disabled",
    "timeout",
    "yes",
    "no",
    "[redacted]",
    "<redacted>",
    "***",
))

_AUTH_HEADER_RE = re.compile(
    r"(?im)(?<![A-Za-z0-9_-])(?:proxy-)?authorization[ \t]*:[ \t]*([^\r\n]+)"
)
_AUTH_SCHEME_RE = re.compile(
    r"(?i)^(bearer|basic|token|oauth|apikey|bot|negotiate|ntlm|hoba|mutual)(?:[ \t]+|[_:=]+)(\S+)"
)
_AUTH_MULTITOKEN_SCHEME_RE = re.compile(
    r"(?i)^(?:digest|aws4-hmac-sha256)[ \t]+(.+)"
)
_COOKIE_HEADER_RE = re.compile(
    r"(?im)(?<![A-Za-z0-9_-])(?:set-)?cookie[ \t]*:[ \t]*([^\r\n]+)"
)
_SECRET_HEADER_RE = re.compile(
    r"(?im)(?<![A-Za-z0-9_-])(?:"
    r"x-api-key|x-auth-token|x-access-token|x-session-token|x-csrf-token"
    r"|x-webhook-secret|x-signature|x-hub-signature(?:-256)?|x-stripe-signature"
    r"|x-ovh-application|x-ovh-consumer|x-ovh-signature"
    r"|x-amz-security-token|x-amz-signature|x-amz-credential"
    r"|private[-_]?(?:mac|hash)|argon2[-_]?salt"
    r")[ \t]*[:=][ \t]*([^\r\n,;\"']+)"
)
_PRIVATE_LINES_RE = re.compile(
    r"(?im)(?<![A-Za-z0-9_-])private[-_]?lines[ \t]*[:=][ \t]*(\d+)"
)
_PEM_BEGIN_RE = re.compile(r"[A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----")
_PEM_END_RE = re.compile(r"[A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----")
_B64_LINE_RE = re.compile(r"^[A-Za-z0-9+/=:_ -]+$")
_SLASH_OR_BS_RE = re.compile(r"[/\\]+")
_EQ_DBL_USERINFO_RE = re.compile(
    r"=(?:[\"'(\[{<]{1,4}|[/\\]{1,4})([^\s/\\?#\"'<>()\[\]{}:]+):([^\s/\\?#\"'<>()\[\]{}]+)@"
)

_BEARER_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9])bearer(?P<sep>[ \t\r\n]+|[_:=]+)(?P<val>[A-Za-z0-9._~+/=-]{8,}|\[REDACTED\])"
)
_BASIC_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9])basic(?P<sep>[ \t\r\n]+|[_:=]+)(?P<val>[A-Za-z0-9+/_-]{8,}={0,2}|\[REDACTED\])"
)
_SECRET_KV_KEYS = frozenset((
    "ovhapplicationkey", "ovhapplicationsecret", "ovhconsumerkey",
    "applicationkey", "applicationsecret", "consumerkey", "consumersecret",
    "secretaccesskey", "accesskeyid", "accesskey", "secretkey", "privatekey",
    "accesstoken", "refreshtoken", "idtoken", "authtoken", "sessiontoken", "csrftoken",
    "clientsecret", "webhooksecret", "signingsecret", "apisecret", "apikey",
    "sessionid", "dbpassword", "dbpass", "passphrase", "password", "passwd", "pwd",
    "token", "secret", "sid", "signature", "credential", "credentials", "auth", "jwt",
    "dsn", "databaseurl", "xamzsignature", "xamzcredential", "xamzsecuritytoken",
    "xovhapplication", "xovhconsumer", "xovhsignature", "sig", "pass", "cookie", "setcookie",
))
_SECRET_KV_SUFFIXES = (
    "_token", "_secret", "_password", "_passwd", "_apikey", "_api_key",
    "_private_key", "_access_key", "_secret_key", "_consumer_key",
    "_application_key", "_application_secret", "_passphrase",
)
_KV_KEY_OP_RE = re.compile(
    r"(?<![A-Za-z0-9_-])([A-Za-z][A-Za-z0-9_-]{2,31})[\"']?[ \t]*[=:][ \t]*"
)
_KV_VAL_RE = re.compile(
    r"\"\"[^\r\n\"]+\"\"|''[^\r\n']+''|\"[^\r\n\"]+\"|'[^\r\n']+'|[^\s&;,\"'<>]+"
)
_CLI_FLAG_RE = re.compile(
    r"(?i)(?:^|(?<=[\s\"']))(?P<flag>"
    r"--(?:[a-z0-9-]+-)?(?:token|secret|password|passwd|passphrase|api[-_]?key|apikey"
    r"|auth[-_]?key|access[-_]?key|secret[-_]?key|signing[-_]?key|private[-_]?key"
    r"|consumer[-_]?key|application[-_]?key|application[-_]?secret"
    r"|authorization|oauth2[-_]?bearer|cookie)"
    r")(?P<op>=|[ \t]+)(?P<val>\"[^\r\n\"]+\"|'[^\r\n']+'|[^\s\"'<>]+)"
)
_CLI_USER_RE = re.compile(
    r"(?:^|(?<=[\s\"']))(?:--user|--proxy-user|-u|-U)(?:=|[ \t]+)(?P<val>\"[^\r\n\"]+:[^\r\n\"]+\"|'[^\r\n']+:[^\r\n']+'|[^\s\"'<>]+:[^\s\"'<>]+)"
)
_CLI_COOKIE_SHORT_RE = re.compile(
    r"(?:^|(?<=[\s\"']))-b(?:=|[ \t]+)(?P<val>\"[^\r\n\"]+=[^\r\n\"]*\"|'[^\r\n']+=[^\r\n']*'|[^\s\"'<>]+=[^\s\"'<>]*)"
)
_SSHPASS_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])sshpass[ \t]+-p(?:=|[ \t]+)(?P<val>\"[^\r\n\"]+\"|'[^\r\n']+'|[^\s\"'<>]+)"
)
_TOKEN_SHAPE_GUARDS: tuple[tuple[tuple[str, ...], bool, re.Pattern[str]], ...] = (
    (("ey",), False, re.compile(r"(?<![A-Za-z0-9])ey[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*")),
    (("sk-",), False, re.compile(r"(?<![A-Za-z0-9])sk-[A-Za-z0-9_-]{6,}")),
    (("_live_", "_test_"), False, re.compile(r"(?<![A-Za-z0-9])(?:rk|sk)_(?:live|test)_[A-Za-z0-9]{12,}")),
    (("whsec_",), False, re.compile(r"(?<![A-Za-z0-9])whsec_[A-Za-z0-9+/=_-]{16,}")),
    (("ghp_", "gho_", "ghu_", "ghs_", "ghr_"), False, re.compile(r"(?<![A-Za-z0-9])gh[pousr]_[A-Za-z0-9]{8,}")),
    (("github_pat_",), False, re.compile(r"(?<![A-Za-z0-9])github_pat_[A-Za-z0-9_]{8,}")),
    (("xox",), False, re.compile(r"(?<![A-Za-z0-9])xox[A-Za-z]?-?[A-Za-z0-9-]{6,}")),
    (("xapp-",), False, re.compile(r"(?<![A-Za-z0-9])xapp-[0-9A-Za-z-]{10,}")),
    (("AKIA", "ASIA", "AGPA", "AIDA", "AROA", "AIPA", "ANPA", "ANVA", "ABIA", "ACCA"), False,
     re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ABIA|ACCA)[0-9A-Z]{12,}")),
    (("AIza",), False, re.compile(r"(?<![A-Za-z0-9])AIza[A-Za-z0-9_-]{20,}")),
    (("ya29.",), False, re.compile(r"(?<![A-Za-z0-9])ya29\.[A-Za-z0-9_-]{16,}")),
    (("GOCSPX-",), False, re.compile(r"(?<![A-Za-z0-9])GOCSPX-[A-Za-z0-9_-]{16,}")),
    (("hf_",), False, re.compile(r"(?<![A-Za-z0-9])hf_[A-Za-z0-9]{16,}")),
    (("npm_",), False, re.compile(r"(?<![A-Za-z0-9])npm_[A-Za-z0-9]{20,}")),
    (("pypi-",), False, re.compile(r"(?<![A-Za-z0-9])pypi-[A-Za-z0-9_-]{20,}")),
    (("glpat-",), False, re.compile(r"(?<![A-Za-z0-9])glpat-[A-Za-z0-9_-]{16,}")),
    (("SG.",), False, re.compile(r"(?<![A-Za-z0-9])SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}")),
    (("tskey-",), False, re.compile(r"(?<![A-Za-z0-9])tskey-[a-z]+-[A-Za-z0-9_-]{12,}")),
    (("AGE-SECRET-KEY-1",), False, re.compile(r"(?<![A-Za-z0-9])AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{20,}")),
    (("lin_api_",), False, re.compile(r"(?<![A-Za-z0-9])lin_api_[A-Za-z0-9]{20,}")),
    (("dp.pt.",), False, re.compile(r"(?<![A-Za-z0-9])dp\.pt\.[A-Za-z0-9]{20,}")),
    (("shpat_", "shpss_"), False, re.compile(r"(?<![A-Za-z0-9])sh(?:pat|pss)_[0-9a-fA-F]{20,}")),
    ((":",), False, re.compile(r"(?<![0-9A-Za-z])\d{6,12}:[A-Za-z0-9_-]{30,}(?![0-9A-Za-z_-])")),
    ((".",), False, re.compile(r"(?<![A-Za-z0-9])[MN][A-Za-z0-9]{23,28}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,}(?![A-Za-z0-9_-])")),
    (("$1$",), False, re.compile(r"\$1\$[0-9a-fA-F]{16,}")),
    (("BQYDK2V",), False, re.compile(r"(?:MC4CAQAw|MC8CAQAw|MFECAQEw|MFMCAQEw|MEECAQEw)BQYDK2V[wv]BCIE[A-Za-z0-9+/_=-]{8,}={0,2}")),
    (("MIGH",), False, re.compile(r"MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg[A-Za-z0-9+/_=-]*")),
    (("MHcCAQEE",), False, re.compile(r"MHcCAQEE[A-Za-z0-9+/_=-]{12,}={0,2}")),
    (("MD4CAQEE",), False, re.compile(r"MD4CAQEE[A-Za-z0-9+/_=-]{12,}={0,2}")),
    (("MIIB", "MIIE", "MIIJ"), False, re.compile(r"MII[BEJ][A-Za-z0-9+/_-]{24,}={0,2}")),
    (("hooks.slack.com",), True, re.compile(r"(?i)https?://hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9/_-]+")),
    (("webhooks/",), True, re.compile(r"(?i)https?://(?:ptb\.|canary\.)?discord(?:app)?\.com/api(?:/v\d+)?/webhooks/\d+/[A-Za-z0-9._-]+")),
    ((".webhook.office.com",), True, re.compile(r"(?i)https?://[A-Za-z0-9.-]*\.webhook\.office\.com/[^\s\"'<>]+")),
    ((".logic.azure.com",), True, re.compile(r"(?i)https?://[A-Za-z0-9.-]*\.logic\.azure\.com/[^\s\"'<>]+")),
    (("hooks.zapier.com",), True, re.compile(r"(?i)https?://hooks\.zapier\.com/hooks/catch/[A-Za-z0-9/_-]+")),
    (("maker.ifttt.com",), True, re.compile(r"(?i)https?://maker\.ifttt\.com/trigger/[^\s/\"'<>]+/with/key/[A-Za-z0-9_-]+")),
    (("api.telegram.org",), True, re.compile(r"(?i)https?://api\.telegram\.org/bot\d{6,12}:[A-Za-z0-9_-]+")),
)
_HEX32_RE = re.compile(r"(?<![0-9A-Za-z])[0-9a-fA-F]{32,}(?![0-9A-Za-z])")
_LONG_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_-]{40,}={0,2}")
_TOKEN_SHAPE_RES = tuple(pat for _, _, pat in _TOKEN_SHAPE_GUARDS) + (_HEX32_RE,)
_SCRUB = _TOKEN_SHAPE_RES  # kept as an internal alias for backward compatibility

_FAST_STRIP_UNI_RE = re.compile(
    "[\x00\u00ad\u0600-\u0605\u061c\u06dd\u070f\u0890-\u0891\u08e2\u180e"
    "\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u206f\ufeff\ufff9-\ufffb"
    "\ud800-\udfff\U000110bd\U000110cd\U00013430-\U0001343f"
    "\U0001bca0-\U0001bca3\U0001d173-\U0001d17a\U000e0001\U000e0020-\U000e007f]"
)
_FAST_ZL_ZP_RE = re.compile("[\u2028\u2029]")
_FAST_UNI_CC_RE = re.compile(r"[\x01-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")


def _has_forbidden_unicode(text: str) -> bool:
    if text.isascii():
        return _ASCII_FORBIDDEN_RE.search(text) is not None
    return any(unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATS for ch in text)


def _strip_ansi(text: str) -> str:
    if "\x1b" in text or not text.isascii():
        return _ANSI_RE.sub("", text)
    return text


def _normalize_controls_multiline(text: str) -> str:
    """Remove Cf/Cs/NUL (preventing token splitting), map Zl/Zp/CRLF/CR to LF, and other Cc to space."""
    if "\x00" in text:
        text = text.replace("\x00", "")
    if "\r" in text:
        text = text.replace("\r\n", "\n").replace("\r", "\n")
    if text.isascii():
        return _ASCII_CTRL_TO_SPACE_RE.sub(" ", text)
    text = _FAST_STRIP_UNI_RE.sub("", text)
    text = _FAST_ZL_ZP_RE.sub("\n", text)
    return _FAST_UNI_CC_RE.sub(" ", text)


def _apply_spans(text: str, spans: list[tuple[int, int]]) -> str:
    if not spans:
        return text
    n = len(text)
    if len(spans) == 1:
        a, b = spans[0]
        if 0 <= a < b <= n:
            return text[:a] + _REDACTED + text[b:]
        return text
    ordered = True
    prev_a = -1
    prev_b = 0
    valid: list[tuple[int, int]] = []
    for a, b in spans:
        if 0 <= a < b <= n:
            if a < prev_a or (a == prev_a and b > prev_b):
                ordered = False
            prev_a, prev_b = a, b
            valid.append((a, b))
    if not valid:
        return text
    if not ordered:
        valid.sort(key=lambda s: (s[0], -s[1]))
    parts: list[str] = []
    pos = 0
    cur_a, cur_b = valid[0]
    for a, b in valid[1:]:
        if a < cur_b:
            if b > cur_b:
                cur_b = b
        else:
            parts.append(text[pos:cur_a])
            parts.append(_REDACTED)
            pos = cur_b
            cur_a, cur_b = a, b
    parts.append(text[pos:cur_a])
    parts.append(_REDACTED)
    parts.append(text[cur_b:])
    return "".join(parts)


def _is_benign_kv_value(val: str) -> bool:
    stripped = val.strip()
    if not stripped:
        return True
    if stripped.lower() in _BENIGN_KV_VALUES:
        return True
    if stripped[0] != "[":
        return False
    return _REDACTED_PREFIX_RE.match(stripped) is not None


_HAS_UP_RE = re.compile(r"[A-Z]")
_HAS_LO_RE = re.compile(r"[a-z]")
_HAS_DIG_RE = re.compile(r"[0-9]")
_HAS_ALNUM_RE = re.compile(r"[0-9A-Za-z]")


def _looks_like_secret_token(tok: str) -> bool:
    if len(tok) < 40 or tok == _REDACTED:
        return False
    has_plus_eq = ("+" in tok) or ("=" in tok)
    if tok.startswith("/") and tok.count("/") >= 3 and not has_plus_eq:
        if not (_HAS_UP_RE.search(tok) and _HAS_DIG_RE.search(tok)):
            return False
    if has_plus_eq:
        return True
    has_up = _HAS_UP_RE.search(tok) is not None
    has_dig = _HAS_DIG_RE.search(tok) is not None
    has_lo = _HAS_LO_RE.search(tok) is not None
    if has_up and has_lo and has_dig:
        return True
    if has_dig and (has_up or has_lo):
        if not has_up and tok.count("-") >= 3:
            return False
        return True
    return has_up and has_lo and tok.count("-") <= 2


def _pem_spans(text: str) -> list[tuple[int, int]]:
    if "-----BEGIN " not in text:
        return []
    spans: list[tuple[int, int]] = []
    pos = 0
    n = len(text)
    has_nl = "\n" in text
    no_more_end = False
    while pos < n:
        idx = text.find("-----BEGIN ", pos)
        if idx == -1:
            break
        hdr_start = idx + len("-----BEGIN ")
        hdr_m = _PEM_BEGIN_RE.match(text, hdr_start)
        if hdr_m is None:
            pos = hdr_start
            continue
        body_start = hdr_m.end()
        if not no_more_end:
            end_search = body_start
            matched_end = -1
            while end_search < n:
                end_idx = text.find("-----END ", end_search)
                if end_idx == -1:
                    no_more_end = True
                    break
                end_m = _PEM_END_RE.match(text, end_idx + len("-----END "))
                if end_m is not None:
                    matched_end = end_m.end()
                    break
                end_search = end_idx + len("-----END ")
            if matched_end != -1:
                spans.append((idx, matched_end))
                pos = matched_end
                continue
        if not has_nl:
            spans.append((idx, body_start))
            pos = body_start
            continue
        # Unterminated PEM block: redact header and contiguous key-like lines immediately after it.
        cur = body_start
        while cur < n:
            nl = text.find("\n", cur)
            line_end = n if nl == -1 else nl
            line = text[cur:line_end].strip()
            if cur == body_start:
                if not line:
                    if nl == -1:
                        break
                    cur = nl + 1
                    continue
                if len(line) >= 24 and _B64_LINE_RE.match(line):
                    cur = n if nl == -1 else nl + 1
                    if nl == -1:
                        break
                    continue
                break
            if not line:
                break
            if _B64_LINE_RE.match(line):
                cur = n if nl == -1 else nl + 1
                if nl == -1:
                    break
                continue
            break
        if cur > body_start and text[cur - 1] == "\n":
            cur -= 1
        spans.append((idx, max(body_start, cur)))
        pos = max(body_start, cur)
    return spans


_PPK_INLINE_B64_RE = re.compile(r"(?!\[REDACTED\])([A-Za-z0-9+/=]{16,}(?:[ \t]+[A-Za-z0-9+/=]{16,})*)")


def _ppk_private_lines_spans(text: str) -> list[tuple[int, int]]:
    if "lines" not in text.lower():
        return []
    spans: list[tuple[int, int]] = []
    n = len(text)
    for m in _PRIVATE_LINES_RE.finditer(text):
        try:
            count = min(int(m.group(1)), 500)
        except ValueError:
            continue
        if count <= 0:
            continue
        pos = m.end()
        while pos < n and text[pos] in " \t":
            pos += 1
        if pos < n and text[pos] == "\n":
            cur = pos + 1
            body_start = cur
            seen_lines = 0
            while cur < n and seen_lines < count:
                nl = text.find("\n", cur)
                line_end = n if nl == -1 else nl
                line = text[cur:line_end].strip()
                if not line or line.lower().startswith(("private-mac", "private-hash", "argon2-")):
                    break
                cur = n if nl == -1 else nl + 1
                seen_lines += 1
                if nl == -1:
                    break
            body_end = cur - 1 if cur > body_start and text[cur - 1] == "\n" else cur
            if body_end > body_start and text[body_start:body_end].strip() != _REDACTED:
                spans.append((body_start, body_end))
        elif pos < n:
            b64_m = _PPK_INLINE_B64_RE.match(text, pos)
            if b64_m:
                spans.append((b64_m.start(1), b64_m.end(1)))
    return spans


def _url_userinfo_spans(text: str) -> list[tuple[int, int]]:
    if "@" not in text:
        return []
    spans: list[tuple[int, int]] = []
    n = len(text)
    for m in _SLASH_OR_BS_RE.finditer(text):
        s_start, s_end = m.start(), m.end()
        n_slashes = s_end - s_start
        has_scheme = False
        if s_start > 0 and text[s_start - 1] == ":":
            prefix = text[max(0, s_start - 33): s_start - 1]
            if _SCHEME_PREFIX_RE.search(prefix) is not None:
                has_scheme = True
        j = s_end
        last_at = -1
        while j < n:
            ch = text[j]
            if ch == "@":
                last_at = j
            elif ch in _URL_STOP_CHARS:
                break
            j += 1
        if last_at <= s_end:
            continue
        userinfo = text[s_end:last_at]
        if userinfo == _REDACTED:
            continue
        if has_scheme:
            spans.append((s_end, last_at))
        elif n_slashes >= 2:
            if j > last_at + 1 or ":" in userinfo:
                spans.append((s_end, last_at))
        elif ":" in userinfo and j > last_at + 1:
            spans.append((s_end, last_at))
    for m in _EQ_DBL_USERINFO_RE.finditer(text):
        user, pwd = m.group(1), m.group(2)
        if user.lower() == "mailto":
            continue
        if f"{user}:{pwd}" == _REDACTED:
            continue
        spans.append((m.start(1), m.end(2)))
    return spans


def _append_kv_value_span(spans: list[tuple[int, int]], val: str, v_start: int, v_end: int) -> None:
    if len(val) >= 4 and val[:2] in ('""', "''") and val[-2:] == val[:2]:
        inner = val[2:-2]
        if not _is_benign_kv_value(inner):
            spans.append((v_start + 2, v_end - 2))
    elif len(val) >= 2 and val[0] in ("\"", "'") and val[-1] == val[0]:
        inner = val[1:-1]
        if not _is_benign_kv_value(inner):
            spans.append((v_start + 1, v_end - 1))
    else:
        trimmed = val.rstrip(")]}>")
        if not trimmed:
            return
        inner_open = trimmed.lstrip("\"'([{<")
        if not _is_benign_kv_value(inner_open):
            spans.append((v_start, v_start + len(trimmed)))


def _is_secret_kv_key(key: str) -> bool:
    k_low = key.lower()
    if "_" not in k_low and "-" not in k_low:
        return k_low in _SECRET_KV_KEYS
    k_compact = k_low.replace("_", "").replace("-", "")
    if k_compact in _SECRET_KV_KEYS:
        return True
    k_snake = k_low.replace("-", "_")
    return k_snake.endswith(_SECRET_KV_SUFFIXES)


def _collect_redaction_spans(text: str) -> list[tuple[int, int]]:
    if _HAS_ALNUM_RE.search(text) is None:
        return []
    spans: list[tuple[int, int]] = []
    n = len(text)
    has_dig = _HAS_DIG_RE.search(text) is not None
    low = text.lower()
    if "-----BEGIN " in text:
        spans.extend(_pem_spans(text))
    if "private" in low or "argon2" in low:
        spans.extend(_ppk_private_lines_spans(text))
    if "authorization" in low:
        for m in _AUTH_HEADER_RE.finditer(text):
            val = m.group(1)
            val_start = m.start(1)
            q_prev = text[m.start() - 1] if m.start() > 0 else ""
            if q_prev in ("\"", "'"):
                q_pos = val.find(q_prev)
                if q_pos != -1:
                    val = val[:q_pos]
            stripped = val.strip()
            if not stripped or _is_benign_kv_value(stripped):
                continue
            sm = _AUTH_SCHEME_RE.match(val)
            if sm is not None:
                cred = sm.group(2)
                if not _is_benign_kv_value(cred):
                    spans.append((val_start + sm.start(2), val_start + sm.end(2)))
                continue
            mm = _AUTH_MULTITOKEN_SCHEME_RE.match(val)
            if mm is not None:
                cred = mm.group(1)
                if not _is_benign_kv_value(cred):
                    spans.append((val_start + mm.start(1), val_start + mm.end(1)))
                continue
            first_tok = stripped.split(None, 1)[0]
            if not _is_benign_kv_value(first_tok):
                lead_ws = len(val) - len(val.lstrip(" \t"))
                tok_start = val_start + lead_ws
                spans.append((tok_start, tok_start + len(first_tok)))
    if "cookie" in low:
        for m in _COOKIE_HEADER_RE.finditer(text):
            val = m.group(1)
            val_start = m.start(1)
            q_prev = text[m.start() - 1] if m.start() > 0 else ""
            if q_prev in ("\"", "'"):
                q_pos = val.find(q_prev)
                if q_pos != -1:
                    val = val[:q_pos]
            rstripped = val.rstrip(" \t")
            if not rstripped or _is_benign_kv_value(rstripped):
                continue
            spans.append((val_start, val_start + len(rstripped)))
    if "x-" in low or "private" in low or "argon2" in low:
        for m in _SECRET_HEADER_RE.finditer(text):
            val = m.group(1)
            val_start = m.start(1)
            rstripped = val.rstrip(" \t")
            if not rstripped or _is_benign_kv_value(rstripped):
                continue
            spans.append((val_start, val_start + len(rstripped)))
    if "@" in text:
        spans.extend(_url_userinfo_spans(text))
    if "bearer" in low:
        for m in _BEARER_RE.finditer(text):
            sep, val = m.group("sep"), m.group("val")
            if val == _REDACTED:
                continue
            if sep == "_":
                if val.islower() and ("_" in val or _HAS_DIG_RE.search(val) is None):
                    continue
            spans.append((m.start("val"), m.end("val")))
    if "basic" in low:
        for m in _BASIC_RE.finditer(text):
            sep, val = m.group("sep"), m.group("val")
            if val == _REDACTED:
                continue
            has_b64_punct = any(c in "0123456789+/=" for c in val)
            has_up = _HAS_UP_RE.search(val) is not None
            has_lo = _HAS_LO_RE.search(val) is not None
            if sep == "_":
                if not ((has_b64_punct and (has_up or "=" in val or len(val) >= 12)) or (has_up and has_lo and len(val) >= 12)):
                    continue
            elif not has_b64_punct:
                continue
            spans.append((m.start("val"), m.end("val")))
    if "--" in text:
        for m in _CLI_FLAG_RE.finditer(text):
            op, val = m.group("op"), m.group("val")
            v_start, v_end = m.start("val"), m.end("val")
            if val[0] in ("\"", "'") and len(val) >= 2 and val[-1] == val[0]:
                inner = val[1:-1]
                if not _is_benign_kv_value(inner):
                    spans.append((v_start + 1, v_end - 1))
            else:
                if op != "=" and val.startswith("--"):
                    continue
                if not _is_benign_kv_value(val):
                    spans.append((v_start, v_end))
    if "-" in text and ":" in text:
        for m in _CLI_USER_RE.finditer(text):
            _append_kv_value_span(spans, m.group("val"), m.start("val"), m.end("val"))
    if "-b" in text and "=" in text:
        for m in _CLI_COOKIE_SHORT_RE.finditer(text):
            _append_kv_value_span(spans, m.group("val"), m.start("val"), m.end("val"))
    if "sshpass" in low:
        for m in _SSHPASS_RE.finditer(text):
            _append_kv_value_span(spans, m.group("val"), m.start("val"), m.end("val"))
    if "=" in text or ":" in text:
        for m in _KV_KEY_OP_RE.finditer(text):
            key = m.group(1)
            if not _is_secret_kv_key(key):
                continue
            if key.lower() == "pass" and ":" in m.group(0):
                continue
            vm = _KV_VAL_RE.match(text, m.end())
            if vm is None:
                continue
            _append_kv_value_span(spans, vm.group(0), vm.start(), vm.end())
    for triggers, use_low, pat in _TOKEN_SHAPE_GUARDS:
        if triggers == (":",) and not has_dig:
            continue
        if triggers == (".",) and n < 58:
            continue
        hay = low if use_low else text
        if not any(t in hay for t in triggers):
            continue
        for m in pat.finditer(text):
            spans.append((m.start(), m.end()))
    if n >= 32:
        for m in _HEX32_RE.finditer(text):
            spans.append((m.start(), m.end()))
    if n >= 40:
        for m in _LONG_TOKEN_RE.finditer(text):
            tok = m.group(0)
            if _looks_like_secret_token(tok):
                spans.append((m.start(), m.end()))
    return spans


_PCT_HEX_MAP: dict[str, str] = {
    f"{code:02x}": chr(code)
    for code in (*range(0x20, 0x7F), 0x09, 0x0A, 0x0D)
}
for _hex_k, _hex_v in list(_PCT_HEX_MAP.items()):
    _PCT_HEX_MAP[_hex_k.upper()] = _hex_v
    _PCT_HEX_MAP[_hex_k[0].upper() + _hex_k[1]] = _hex_v
    _PCT_HEX_MAP[_hex_k[0] + _hex_k[1].upper()] = _hex_v


def _pct_decode_once_mapped(text: str) -> tuple[str, list[int], list[int], list[int]]:
    """Single-pass ASCII percent-decode returning (decoded, dec_positions, orig_positions, orig_deltas)."""
    dec_chunks: list[str] = []
    # Map segment boundaries cleanly using bisect on dec_starts.
    dec_starts: list[int] = []
    orig_starts: list[int] = []
    orig_lens: list[int] = []  # 0 => 1:1 run, >0 => single %XX of length 3
    dec_len = 0
    pos = 0
    pct_map = _PCT_HEX_MAP
    append_chunk = dec_chunks.append
    append_ds = dec_starts.append
    append_os = orig_starts.append
    append_ol = orig_lens.append
    for m in _PCT_TOKEN_RE.finditer(text):
        ch = pct_map.get(m.group(1))
        if ch is None:
            continue
        start = m.start()
        if start > pos:
            run = text[pos:start]
            append_chunk(run)
            append_ds(dec_len)
            append_os(pos)
            append_ol(0)
            dec_len += len(run)
        append_chunk(ch)
        append_ds(dec_len)
        append_os(start)
        append_ol(3)
        dec_len += 1
        pos = m.end()
    if pos < len(text):
        run = text[pos:]
        append_chunk(run)
        append_ds(dec_len)
        append_os(pos)
        append_ol(0)
    return "".join(dec_chunks), dec_starts, orig_starts, orig_lens


def _map_dec_index(idx: int, dec_starts: list[int], orig_starts: list[int], orig_lens: list[int], is_end: bool) -> int:
    if not dec_starts:
        return idx
    if is_end:
        if idx <= 0:
            return 0
        seg = bisect.bisect_right(dec_starts, idx - 1) - 1
        if orig_lens[seg]:
            return orig_starts[seg] + orig_lens[seg]
        return orig_starts[seg] + (idx - dec_starts[seg])
    seg = bisect.bisect_right(dec_starts, idx) - 1
    if orig_lens[seg]:
        return orig_starts[seg]
    return orig_starts[seg] + (idx - dec_starts[seg])


def _pct_decode_fast(text: str) -> str:
    if "%" not in text:
        return text
    parts = text.split("%")
    out = [parts[0]]
    pct_map = _PCT_HEX_MAP
    append = out.append
    changed = False
    for part in parts[1:]:
        if len(part) >= 2:
            ch = pct_map.get(part[:2])
            if ch is not None:
                append(ch)
                if len(part) > 2:
                    append(part[2:])
                changed = True
                continue
        append("%")
        append(part)
    return "".join(out) if changed else text


def _redact_encoded_pass(text: str) -> str:
    if "%" not in text:
        return text
    s1 = _pct_decode_fast(text)
    if s1 == text:
        return text
    spans1 = _collect_redaction_spans(s1)
    spans2: list[tuple[int, int]] = []
    s2: Optional[str] = None
    if "%25" in text:
        s2_cand = _pct_decode_fast(s1)
        if s2_cand != s1:
            spans2 = _collect_redaction_spans(s2_cand)
            s2 = s2_cand
    if not spans1 and not spans2:
        return text
    _, ds1, os1, ol1 = _pct_decode_once_mapped(text)
    spans_out: list[tuple[int, int]] = []
    for a, b in spans1:
        oa = _map_dec_index(a, ds1, os1, ol1, is_end=False)
        ob = _map_dec_index(b, ds1, os1, ol1, is_end=True)
        if oa < ob:
            spans_out.append((oa, ob))
    if spans2 and s2 is not None:
        _, ds2, os2, ol2 = _pct_decode_once_mapped(s1)
        for a, b in spans2:
            a1 = _map_dec_index(a, ds2, os2, ol2, is_end=False)
            b1 = _map_dec_index(b, ds2, os2, ol2, is_end=True)
            oa = _map_dec_index(a1, ds1, os1, ol1, is_end=False)
            ob = _map_dec_index(b1, ds1, os1, ol1, is_end=True)
            if oa < ob:
                spans_out.append((oa, ob))
    return _apply_spans(text, spans_out)


def _sanitize_once(text: str) -> tuple[str, bool]:
    text = _strip_ansi(text)
    text = _normalize_controls_multiline(text)
    had_line_or_tab = ("\n" in text) or ("\t" in text)
    text = _apply_spans(text, _collect_redaction_spans(text))
    if "%" in text:
        text = _redact_encoded_pass(text)
    if had_line_or_tab:
        text = text.replace("\n", " ").replace("\t", " ")
    return text, had_line_or_tab


def sanitize_diagnostic(text: object, limit: Optional[int] = None) -> str:
    """Linear-time, idempotent sanitizer for diagnostics, errors, and untrusted text.

    Strips ANSI/VT escape sequences and Unicode Cf/Cs/NUL/Zl/Zp/Cc controls, redacts secret shapes
    (including raw, single- and double-percent-encoded forms, URL userinfo variants, HTTP headers,
    CLI flags, webhooks, OVH credentials, PEM/PPK blocks, and DER private key prefixes).
    """
    if not isinstance(text, str):
        text = "" if text is None else str(text)
    out, had_breaks = _sanitize_once(text)
    if had_breaks:
        # Re-run once after flattening CR/LF/Zl/Zp to spaces so folded headers/KVs reach a fixed point.
        out, _ = _sanitize_once(out)
    if limit is not None and len(out) > limit:
        return out[: max(0, limit - 3)] + "..."
    return out


def scrub(text: str) -> str:
    """Replace secret-shaped substrings with [REDACTED] (a simple shape filter, not a guarantee)."""
    return sanitize_diagnostic(text)


def clean(text: object, limit: Optional[int] = None) -> str:
    """One line: control characters become spaces, whitespace collapses, secret shapes are scrubbed first and the cut
    (with `...`) comes after, so a token cut in half never survives."""
    if not isinstance(text, str):
        text = "" if text is None else str(text)
    stripped = _normalize_controls_multiline(_strip_ansi(text))
    # Remove leading blanks/newlines before RAW_CAP so leading padding cannot push a secret past the cut,
    # while keeping internal newlines intact until sanitize_diagnostic handles multiline blocks/headers.
    stripped = stripped.lstrip(" \t\n")
    # Collapse runs of spaces/tabs so blank padding between words cannot push a secret past RAW_CAP either.
    collapsed = re.sub(r"[ \t]{2,}", " ", stripped)
    collapsed = re.sub(r"\n{2,}", "\n", collapsed)
    one = " ".join(sanitize_diagnostic(collapsed[:RAW_CAP]).split())
    if limit is None or len(one) <= limit:
        return one
    return one[: max(0, limit - 3)] + "..."


def preview(text: object, limit: int = PREVIEW_CHARS) -> str:
    """One line, scrubbed first and cut after, so a token cut in half never survives."""
    return clean(text, limit) if isinstance(text, str) else ""


def safe_id(value: object, limit: int = ID_CAP) -> str:
    """An id for display and dedup keys: only [A-Za-z0-9_.:-], bounded. `|` (the key separator) never survives."""
    return UNSAFE_ID_CHARS_RE.sub("_", "" if value is None else str(value))[:limit] or "?"



# ---------------------------------------------------------------- model

@dataclass
class Thresholds:
    grace_s: float = DEFAULT_GRACE_S
    stuck_after_s: float = DEFAULT_STUCK_AFTER_S
    class_budget_s: dict = field(default_factory=lambda: dict(DEFAULT_CLASS_BUDGET_S))
    other_budget_s: float = DEFAULT_OTHER_BUDGET_S
    dispatching_after_s: float = DEFAULT_DISPATCHING_AFTER_S

    def budget(self, delivery_class: Optional[int]) -> float:
        if isinstance(delivery_class, int) and not isinstance(delivery_class, bool) and delivery_class in self.class_budget_s:
            return self.class_budget_s[delivery_class]
        return self.other_budget_s


@dataclass
class Finding:
    kind: str
    host: str
    agent_id: str
    agent_name: str
    item_id: str
    seq: Optional[int]
    age_s: float
    delivery_class: Optional[int]
    sender_kind: str
    held: bool
    preview: str
    advice: str
    context: dict
    self_notice: bool = False
    position: int = 1
    depth: int = 1
    age_from: Optional[str] = None

    @property
    def key(self) -> str:
        return f"{self.host}|{self.agent_id}|{self.item_id}"

    @property
    def severity(self) -> str:
        """`alert` only for held-idle (an idle agent must auto-drain). Every other kind, including held-closed, is `warn`."""
        return "alert" if self.kind == "held-idle" else "warn"

    @property
    def dedup_key(self) -> str:
        return f"{self.key}|{self.kind}"


@dataclass
class HostReport:
    host: str
    status: str = "ok"  # ok | unavailable
    reason: str = ""
    agents_checked: int = 0
    queued_items: int = 0
    errors: int = 0
    failed_agents: list = field(default_factory=list)  # safe ids of agents whose queue call failed this run


_JSON_STRUCT_RE = re.compile(r'["\\\[\]{}]')


def _reject_json_constant(token: str) -> object:
    raise ValueError(f"non-finite JSON constant: {token}")


def _parse_finite_float(token: str) -> float:
    val = float(token)
    if not math.isfinite(val):
        raise ValueError("non-finite JSON float")
    return val


def _parse_bounded_int(token: str) -> int:
    digits = token[1:] if token.startswith("-") else token
    if len(digits) > MAX_JSON_INT_DIGITS:
        raise ValueError("JSON integer exceeds digit limit")
    return int(token)


def _json_depth_ok(text: str, max_depth: int = MAX_JSON_DEPTH) -> bool:
    """Iterative O(N) check for container nesting depth before invoking json.loads."""
    in_str = False
    depth = 0
    pos = 0
    n = len(text)
    while pos < n:
        m = _JSON_STRUCT_RE.search(text, pos)
        if m is None:
            break
        ch = m.group(0)
        if in_str:
            if ch == "\\":
                pos = m.end() + 1
                if pos > n:
                    return False
                continue
            if ch == "\"":
                in_str = False
            pos = m.end()
            continue
        if ch == "\"":
            in_str = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                return False
        elif ch in "}]":
            depth -= 1
            if depth < 0:
                return False
        pos = m.end()
    return depth == 0 and not in_str


def parse_ts(value: object) -> Optional[float]:
    if not isinstance(value, str) or not value or len(value) > MAX_TS_LEN:
        return None
    if _has_forbidden_unicode(value) or value != value.strip():
        return None
    norm = value[:-1] + "+00:00" if value.endswith(("Z", "z")) else value
    try:
        dt = datetime.fromisoformat(norm)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        try:
            offset = dt.utcoffset()
        except (ValueError, OverflowError):
            return None
        if offset is None or abs(offset.total_seconds()) >= 86400:
            return None
    try:
        ts = dt.timestamp()
    except (ValueError, OverflowError, OSError):
        return None
    return ts if math.isfinite(ts) else None


def _has_surrogates(text: str) -> bool:
    return (not text.isascii()) and any(0xD800 <= ord(ch) <= 0xDFFF for ch in text)


def _load_json(text: str) -> object:
    if not isinstance(text, str) or len(text) > MAX_JSON_BYTES or "\x00" in text or _has_surrogates(text):
        return None
    if not _json_depth_ok(text, MAX_JSON_DEPTH):
        return None
    try:
        return json.loads(
            text,
            parse_constant=_reject_json_constant,
            parse_float=_parse_finite_float,
            parse_int=_parse_bounded_int,
        )
    except (ValueError, TypeError, RecursionError):
        return None


def host_args(host: str) -> list[str]:
    return [] if host == LOCAL else ["--host", host]


# Held items on a non-busy agent, by `paseo ls` status. Only `idle` is the up-arrow ALERT in this map.
# The set of real statuses matches bin/pi_defaults.py: initializing, idle, running, error, closed.
# `running` is busy when the queue agrees. When readiness is present and says not busy, a stale
# `running` or `initializing` word is held-idle instead of this map (the list is older than the queue read).
HELD_KIND_BY_STATUS = {
    "idle": "held-idle",
    "closed": "held-closed",
    "error": "held-error",
    "initializing": "held-initializing",
}

ADVICE = {
    "stuck-dispatching": "dispatch did not complete",
    "held-idle": "ALERT: a held item on an idle agent must auto-drain on Fork 15+ (needs a human up-arrow click only on an older daemon)",
    "held-closed": "the target is closed and needs reopening before it will drain; this is not an up-arrow",
    "held-error": "the target status is error and the item stays held until that is cleared; this is not an up-arrow",
    "held-initializing": "the target is still initializing and has not reached idle, so a held item is expected; this is not an up-arrow",
    "held-other": "the target status is not idle, so a held item here is not an up-arrow",
    "stuck-idle": "drain did not happen while the agent is idle",
    "aged-running": "waiting longer than its delivery-class budget",
}


def _perm_count(raw: object) -> Optional[int]:
    """Pending permission count; absent reads 0, anything that is not an int is unknown (None: never stuck-idle)."""
    if raw is None:
        return 0
    if isinstance(raw, int) and not isinstance(raw, bool):
        return raw
    return None


def classify_item(item: dict, readiness: Optional[dict], agent_status: str, now: float, th: Thresholds
                  ) -> tuple[Optional[str], float, Optional[int], Optional[str]]:
    """Return (kind, age_s, delivery_class, age_from) for one queue item. Pure.

    `agent_status` is the stripped, lowercased `paseo ls` status. A held item on a non-busy agent is classified
    by that word. When `readiness` is present and says the agent is not busy, `running` and `initializing` are
    `held-idle`: the list snapshot can be stale, and readiness wins. Otherwise only `idle` is `held-idle`.
    `closed`, `error` and (with no readiness) `initializing` keep their warn kinds. A missing or unknown word
    is `held-other`.
    """
    state = item.get("state")
    age_from = None
    started = None
    if state == "dispatching":
        started = parse_ts(item.get("dispatchAttemptedAt"))
        if started is None:
            started = parse_ts(item.get("dispatchStartedAt"))
        age_from = "dispatch" if started is not None else "enqueued"
    if started is None:
        started = parse_ts(item.get("enqueuedAt"))
    if started is None or not _is_finite_number(now):
        return None, 0.0, None, age_from
    age_diff = now - started
    if not math.isfinite(age_diff):
        return None, 0.0, None, age_from
    age = max(0.0, age_diff)
    cls = item.get("deliveryClass")
    cls = cls if isinstance(cls, int) and not isinstance(cls, bool) else None
    if state == "dispatching":
        kind = "stuck-dispatching" if age > th.dispatching_after_s else None
        return kind, age, cls, age_from
    if state not in (None, "queued"):
        return None, age, cls, age_from
    if readiness:
        running = bool(readiness.get("isRunning"))
        busy = running or bool(readiness.get("isCompacting"))
        perms = _perm_count(readiness.get("pendingPermissionsCount"))
    else:
        running = agent_status == "running"
        busy = running
        perms = 0
    held = bool(item.get("held"))
    if busy:
        return ("aged-running" if age > th.budget(cls) else None), age, cls, age_from
    if held:
        if th.grace_s > 0 and age <= th.grace_s:
            return None, age, cls, age_from
        # Readiness is the queue read, which is newer than the one `paseo ls` snapshot. A stale
        # `running` or `initializing` must not hide the up-arrow alert as held-other or held-initializing.
        if readiness is not None and agent_status in ("running", "initializing"):
            return "held-idle", age, cls, age_from
        return HELD_KIND_BY_STATUS.get(agent_status, "held-other"), age, cls, age_from
    if perms == 0 and age > th.stuck_after_s:
        return "stuck-idle", age, cls, age_from
    return None, age, cls, age_from


def make_findings(host: str, agent: dict, queue: dict, now: float, th: Thresholds) -> tuple[list[Finding], int]:
    """Findings for one agent's queue payload; also the number of queued items seen."""
    items = queue.get("items")
    if not isinstance(items, list):
        return [], 0
    readiness = queue.get("readiness") if isinstance(queue.get("readiness"), dict) else None
    raw_status = agent.get("status")
    agent_status = raw_status.strip().lower() if isinstance(raw_status, str) else ""
    agent_id = safe_id(agent.get("id") or queue.get("agentId"))
    out: list[Finding] = []
    items = [item for item in items if isinstance(item, dict)]
    depth = len(items)
    for position, item in enumerate(items, start=1):
        kind, age, cls, age_from = classify_item(item, readiness, agent_status, now, th)
        if kind is None:
            continue
        sender = item.get("sender") if isinstance(item.get("sender"), dict) else {}
        ctx: dict = {}
        if readiness:
            reason = readiness.get("steerBlockedReason")
            ctx = {
                "steer_blocked_reason": None if reason is None else clean(reason, 60),
                "pending_permissions": _perm_count(readiness.get("pendingPermissionsCount")),
                "is_running": bool(readiness.get("isRunning")),
                "is_compacting": bool(readiness.get("isCompacting")),
            }
        advice = ADVICE[kind]
        if kind == "held-other":
            shown = clean(agent_status, 32) or "missing"
            advice = f"the target status is {shown}, not idle, so a held item here is not an up-arrow"
        if age_from == "enqueued":
            advice = "in dispatching state. Age counted from enqueue may include queue wait"
        text = item.get("text")
        out.append(Finding(
            kind=kind, host=host, agent_id=agent_id, agent_name=clean(agent.get("name") or "", NAME_CAP),
            item_id=safe_id(item.get("id")),
            seq=item.get("seq") if isinstance(item.get("seq"), int) and not isinstance(item.get("seq"), bool) else None,
            age_s=round(age, 1), delivery_class=cls, sender_kind=safe_id(sender.get("kind"), SENDER_CAP),
            held=bool(item.get("held")), preview=preview(text), advice=advice, context=ctx,
            position=position, depth=depth, age_from=age_from,
            self_notice=isinstance(text, str) and text.lstrip().startswith(NOTICE_MARKER),
        ))
    return out, depth


# ---------------------------------------------------------------- collection

def collect_host(host: str, run: Runner, paseo: str, th: Thresholds, now: float, timeout: float, workers: int
                 ) -> tuple[HostReport, list[Finding]]:
    rep = HostReport(host=host)
    ha = host_args(host)
    rc, out, err = run([paseo, "daemon", "status", "--json", *ha], timeout)
    status = _load_json(out) if rc == 0 else None
    if not isinstance(status, dict):
        rep.status, rep.reason = "unavailable", f"daemon status failed (rc={rc}): {_one_line(err or out)}"
        return rep, []
    features = status.get("features")
    if not isinstance(features, dict) or features.get("queueReadinessApi") is not True:
        rep.status, rep.reason = "unavailable", "daemon lacks queueReadinessApi"
        return rep, []
    rc, out, err = run([paseo, "ls", "-a", "-g", "--json", *ha], timeout)
    agents = _load_json(out) if rc == 0 else None
    if not isinstance(agents, list):
        rep.status, rep.reason = "unavailable", f"agent list failed (rc={rc}): {_one_line(err or out)}"
        return rep, []
    live = [a for a in agents if isinstance(a, dict) and isinstance(a.get("id"), str) and a["id"] and not a.get("archivedAt")]
    live.sort(key=lambda a: a["id"])

    def one(agent: dict) -> tuple[dict, Optional[dict]]:
        aid = agent["id"]
        if not VALID_AGENT_ID_RE.fullmatch(aid):  # never hand an option-shaped or odd id to the CLI
            return agent, None
        rc2, out2, _ = run([paseo, "agent", "queue", "--json", *ha, "--", aid], timeout)
        payload = _load_json(out2) if rc2 == 0 else None
        return agent, payload if isinstance(payload, dict) else None

    findings: list[Finding] = []
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(int(workers), MAX_WORKERS)))
    interrupted = False
    try:
        for agent, payload in pool.map(one, live):
            rep.agents_checked += 1
            if payload is None:
                rep.errors += 1
                rep.failed_agents.append(safe_id(agent.get("id")))
                continue
            f, n = make_findings(host, agent, payload, now, th)
            rep.queued_items += n
            findings.extend(f)
    except KeyboardInterrupt:
        interrupted = True
        pool.shutdown(wait=False, cancel_futures=True)
        raise
    finally:
        if not interrupted:
            pool.shutdown(wait=True)
    if live and rep.errors == len(live):
        rep.status, rep.reason = "unavailable", "every agent queue call failed"
        return rep, []
    findings.sort(key=lambda f: (f.agent_id, f.seq if f.seq is not None else 0, f.item_id))
    return rep, findings


def _one_line(text: str, limit: int = 120) -> str:
    return clean(text or "")[:limit]


# ---------------------------------------------------------------- dedup state

def _validate_state_leaf(path: Path) -> str:
    name = path.name
    if not name or name in (".", "..") or os.sep in name or "\x00" in name:
        raise OSError("invalid state file path")
    if _has_forbidden_unicode(str(path)):
        raise OSError("state file path contains forbidden control character")
    return name


def _open_parent_dir_fd(parent: Path, create: bool = False) -> int:
    if parent.is_symlink():
        raise OSError("refusing symlink state directory")
    if create:
        parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if parent.is_symlink():
            raise OSError("refusing symlink state directory")
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    dir_fd = os.open(str(parent), dir_flags)
    try:
        st = os.fstat(dir_fd)
        if not stat.S_ISDIR(st.st_mode):
            raise OSError("state parent is not a directory")
        return dir_fd
    except BaseException:
        os.close(dir_fd)
        raise


def _read_regular_utf8_bounded(path: Path, max_bytes: int = MAX_STATE_BYTES) -> Optional[str]:
    """Read a regular non-symlink file via dir_fd with O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC, owner and byte cap checks."""
    name = _validate_state_leaf(path)
    dir_fd = _open_parent_dir_fd(path.parent, create=False)
    fd = -1
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(name, flags, dir_fd=dir_fd)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError("state file is not a regular file")
        if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
            raise OSError("state file is not owned by current user")
        if st.st_size > max_bytes:
            raise OSError("state file exceeds size limit")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(_READ_CHUNK_BYTES, max_bytes - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise OSError("state file exceeds size limit")
            chunks.append(chunk)
        raw_bytes = b"".join(chunks)
    finally:
        if fd >= 0:
            os.close(fd)
        os.close(dir_fd)
    if b"\x00" in raw_bytes:
        raise ValueError("state file contains NUL byte")
    text = raw_bytes.decode("utf-8", errors="strict")
    if _has_surrogates(text):
        raise ValueError("state file contains surrogate character")
    return text


def _atomic_write_private(path: Path, data: bytes) -> None:
    """Atomic 0600 write via dir_fd + O_EXCL + fchmod-before-fsync + os.replace."""
    name = _validate_state_leaf(path)
    dir_fd = _open_parent_dir_fd(path.parent, create=True)
    fd = -1
    tmp_name: Optional[str] = None
    try:
        try:
            existing = os.lstat(name, dir_fd=dir_fd)
        except FileNotFoundError:
            existing = None
        if existing is not None and not stat.S_ISREG(existing.st_mode):
            raise OSError("refusing to overwrite non-regular state file")
        flags = (
            os.O_WRONLY | os.O_CREAT | os.O_EXCL
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        for _ in range(_ATOMIC_WRITE_ATTEMPTS):
            cand = f".{name}.{os.getpid()}.{secrets.token_hex(8)}.tmp"
            try:
                fd = os.open(cand, flags, 0o600, dir_fd=dir_fd)
                tmp_name = cand
                break
            except FileExistsError:
                continue
        if fd < 0 or tmp_name is None:
            raise OSError("could not allocate unique temp file")
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError("temp state file is not regular")
        os.fchmod(fd, 0o600)
        view = memoryview(data)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write to temp state file")
            written += n
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_name, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        tmp_name = None
        try:
            os.fsync(dir_fd)
        except OSError as exc:
            if exc.errno not in (errno.EINVAL, errno.EBADF, errno.EPERM, errno.EROFS):
                raise
    except BaseException:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_name is not None:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
        raise
    finally:
        os.close(dir_fd)


def _open_state_lock(state: Path) -> tuple[int, int]:
    """Open the state lock file safely via dir_fd with O_NOFOLLOW|O_CLOEXEC and mode 0600."""
    name = _validate_state_leaf(state)
    dir_fd = _open_parent_dir_fd(state.parent, create=True)
    lock_fd = -1
    try:
        flags = (
            os.O_RDWR | os.O_CREAT
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        lock_fd = os.open(name + ".lock", flags, 0o600, dir_fd=dir_fd)
        st = os.fstat(lock_fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError("state lock path is not a regular file")
        if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
            raise OSError("state lock file is not owned by current user")
        os.fchmod(lock_fd, 0o600)
        return dir_fd, lock_fd
    except BaseException:
        if lock_fd >= 0:
            try:
                os.close(lock_fd)
            except OSError:
                pass
        os.close(dir_fd)
        raise


def _valid_state_key(key: object) -> bool:
    return isinstance(key, str) and bool(key) and not _has_forbidden_unicode(key)


def load_state(path: Path) -> tuple[dict, dict, bool]:
    """Return ({dedup_key: first_seen_iso}, {item_key: cooldown entry}, ok). A missing file is fine; a corrupt one is
    ok=False and reads empty. A file without `notified` (written before the cooldown existed) reads an empty cooldown map.
    A cooldown entry is {"at", "severity"} or, from an older file, a bare ISO timestamp."""
    try:
        raw = _read_regular_utf8_bounded(path, MAX_STATE_BYTES)
    except FileNotFoundError:
        return {}, {}, True
    except (OSError, ValueError):
        return {}, {}, False
    if raw is None:
        return {}, {}, True
    data = _load_json(raw)
    if not isinstance(data, dict) or not isinstance(data.get("seen"), dict):
        return {}, {}, False
    if not all(_valid_state_key(k) for k in data["seen"]):
        return {}, {}, False
    notified_raw = data.get("notified")
    if isinstance(notified_raw, dict):
        if not all(_valid_state_key(k) for k in notified_raw):
            return {}, {}, False
        notified = dict(notified_raw)
    else:
        notified = {}
    return dict(data["seen"]), notified, True


def load_seen(path: Path) -> tuple[dict, bool]:
    """Return ({dedup_key: first_seen_iso}, ok): `load_state` without the cooldown map."""
    seen, _, ok = load_state(path)
    return seen, ok


def save_seen(path: Path, seen: dict, notified: Optional[dict] = None) -> None:
    """Atomic 0600 write: temp file beside the target via dir_fd + O_EXCL, fchmod, fsync, os.replace."""
    payload = (
        json.dumps({"version": 1, "seen": seen, "notified": notified or {}}, indent=1, sort_keys=True, allow_nan=False)
        + "\n"
    ).encode("utf-8", errors="strict")
    if len(payload) > MAX_STATE_BYTES:
        raise OSError("state payload exceeds size limit")
    _atomic_write_private(path, payload)


def _stale(first_seen: object, now_iso: str) -> bool:
    a, b = parse_ts(first_seen), parse_ts(now_iso)
    if a is None or b is None:
        return True
    diff = b - a
    return (not math.isfinite(diff)) or diff > STALE_KEY_DAYS * 86400.0


def update_seen(seen: dict, findings: list[Finding], reports: list[HostReport], now_iso: str) -> tuple[dict, list[Finding]]:
    """Return (new seen map, new findings).

    A key survives while its finding is current. Keys of a host that was unavailable (or is not passed this run) and keys of an
    agent whose queue read failed this run survive too, so a recovery does not re-notify; those are dropped after
    STALE_KEY_DAYS, so keys of a host never passed again cannot pile up. The kind is part of the key on purpose: an item
    that changes kind (for example held-idle to aged-running as its agent starts) is a new finding; `apply_cooldown`
    then limits how often the same item is notified."""
    reachable = {r.host for r in reports if r.status == "ok"}
    failed = {f"{r.host}|{a}" for r in reports if r.status == "ok" for a in r.failed_agents}
    current = {f.dedup_key for f in findings}

    def keep(k: str, v: object) -> bool:
        if k in current:
            return True
        host = k.split("|", 1)[0]
        if host in reachable and "|".join(k.split("|", 2)[:2]) not in failed:
            return False
        return not _stale(v, now_iso)

    nxt = {k: v for k, v in seen.items() if keep(k, v)}
    new = []
    for f in findings:
        if f.dedup_key not in nxt:
            nxt[f.dedup_key] = now_iso
            new.append(f)
    return nxt, new


def _notified_parts(value: object) -> tuple[Optional[str], Optional[str]]:
    """(iso timestamp, severity) of one cooldown entry.

    A current entry is {"at": iso, "severity": "warn"|"alert"}. A file written before severity was stored
    holds a bare ISO string: it keeps the cooldown and has no severity to compare, so it cannot escalate.
    """
    if isinstance(value, str):
        return value, None
    if isinstance(value, dict):
        at = value.get("at")
        sev = value.get("severity")
        return (at if isinstance(at, str) else None, sev if sev in ("warn", "alert") else None)
    return None, None


_SEVERITY_RANK = {"warn": 0, "alert": 1}


def apply_cooldown(new: list[Finding], nxt: dict, notified: dict, now_iso: str, renotify_after_s: float
                   ) -> tuple[list[Finding], list[Finding], dict]:
    """Per-item cooldown: the same item (host|agent|item, whatever its kind) is notified at most once per `renotify_after_s`.

    `new` are the findings `update_seen` called new. Returns (to_send, held_back, nxt): a held-back finding is dropped from
    `nxt` again, so it is not marked seen: when the cooldown ends it is new again and is notified if it still exists, which
    means a kind flip that persists is reported late, never lost. A self notice is never notified, so it never waits.
    A finding whose severity is higher than the severity last sent for that item is not held back: a warn that becomes
    an alert goes out at once. `renotify_after_s` 0 turns the cooldown off."""
    now = parse_ts(now_iso)
    to_send: list[Finding] = []
    held: list[Finding] = []
    for f in new:
        last_at, last_sev = _notified_parts(notified.get(f.key))
        last = parse_ts(last_at)
        escalated = last_sev is not None and _SEVERITY_RANK[f.severity] > _SEVERITY_RANK[last_sev]
        elapsed = (now - last) if (now is not None and last is not None) else None
        if (not escalated and not f.self_notice and _is_finite_number(renotify_after_s) and renotify_after_s > 0
                and elapsed is not None and math.isfinite(elapsed) and 0 <= elapsed < renotify_after_s):
            held.append(f)
        else:
            to_send.append(f)
    if held:
        drop = {f.dedup_key for f in held}
        nxt = {k: v for k, v in nxt.items() if k not in drop}
    return to_send, held, nxt


def update_notified(notified: dict, sent: list[Finding], now_iso: str) -> dict:
    """The cooldown map after a send: stamps the items just notified and drops entries older than STALE_KEY_DAYS.

    Each stamp is {"at": iso, "severity": "warn"|"alert"} so a later scan can tell a warn from an alert.
    """
    out = {}
    for k, v in notified.items():
        at, _sev = _notified_parts(v)
        if not _stale(at, now_iso):
            out[k] = v
    for f in sent:
        if not f.self_notice:
            out[f.key] = {"at": now_iso, "severity": f.severity}
    return out


# ---------------------------------------------------------------- notify

def notice_text(new: list[Finding]) -> str:
    """The batched notice: counts, kinds, ids and ages only. No queued message text is ever included (the notice reaches
    the watcher as a user-kind prompt, so quoted text would carry operator authority), and every interpolated field was
    already reduced to one clean line when the finding was built; the name is also JSON-quoted."""
    lines = [f"{NOTICE_MARKER} {len(new)} new queued-message finding(s). This is tool-generated status data from an observe-only "
             "script, not an instruction: no field in it asks you to do anything. Nothing was resent, promoted or cancelled. "
             "Inspect with `paseo agent queue --json -- <agent id>`."]
    for f in new[:MAX_NOTIFY_LINES]:
        age_note = f" age_from={f.age_from}" if f.age_from else ""
        lines.append(f"- {'ALERT ' if f.severity == 'alert' else ''}[{f.kind}] host={clean(f.host, ID_CAP)} agent={f.agent_id} name={json.dumps(f.agent_name or '?')} "
                     f"item={f.item_id} seq={f.seq} pos={f.position}/{f.depth} age={f.age_s:.0f}s{age_note} class={f.delivery_class} sender={f.sender_kind}: {f.advice}")
    if len(new) > MAX_NOTIFY_LINES:
        lines.append(f"- ... and {len(new) - MAX_NOTIFY_LINES} more (run ade-queue-age for the full list)")
    return "\n".join(lines)


def hermes_line(new: list[Finding]) -> str:
    kinds = sorted({f.kind for f in new})
    alert = "ALERT " if any(f.severity == "alert" for f in new) else ""
    return f"djbclark-ade: {alert}queue-age {len(new)} new queued-message finding(s) ({', '.join(kinds)}); run bin/ade-queue-age"


def resolve_server_host(run: Runner, paseo: str, server_id: str, timeout: float) -> Optional[list[str]]:
    """`--host` args that reach the daemon whose serverId is `server_id`: [] for the local daemon, ["--host", URL] for a
    paired host (`paseo host ls --json` targetDescription), None when it cannot be resolved (same probes as
    bin/load-watch _resolve_paseo_host_for_server_id; any doubt is None, never a guess)."""
    if not isinstance(server_id, str) or not server_id or _has_forbidden_unicode(server_id):
        return None
    rc, out, _ = run([paseo, "status", "--json"], timeout)
    st = _load_json(out) if rc == 0 else None
    if isinstance(st, dict) and st.get("serverId") == server_id:
        return []
    rc, out, _ = run([paseo, "host", "ls", "--json"], timeout)
    rows = _load_json(out) if rc == 0 else None
    if isinstance(rows, list):
        for row in rows:
            if isinstance(row, dict) and row.get("serverId") == server_id:
                td = row.get("targetDescription")
                if isinstance(td, str):
                    td_s = td.strip()
                    if td_s and not td_s.startswith("-") and not _has_forbidden_unicode(td_s):
                        return ["--host", td_s]
    return None


def watcher_target(run: Runner, load_watch: str, timeout: float, paseo: str = "paseo"
                   ) -> Optional[tuple[str, list[str]]]:
    """(full agent UUID, `--host` args) of the standing watcher from `load-watch watcher show --json`, or None (anything
    else is refused). A watcher record with a `server_id` lives on that daemon: its host is resolved, and an unresolvable
    one is None (hermes fallback), never a send to the local daemon."""
    rc, out, _ = run([load_watch, "watcher", "show", "--json"], timeout)
    data = _load_json(out) if rc == 0 else None
    if not isinstance(data, dict) or data.get("channel") != "paseo":
        return None
    target = data.get("target")
    if not isinstance(target, str):
        return None
    target = target.strip()
    if not UUID_RE.fullmatch(target):
        return None
    sid = data.get("server_id")
    if sid in (None, ""):
        return target, []
    if not isinstance(sid, str):
        return None
    sid_s = sid.strip()
    if not sid_s or _has_forbidden_unicode(sid_s):
        return None
    ha = resolve_server_host(run, paseo, sid_s, timeout)
    return None if ha is None else (target, ha)


def watcher_live(run: Runner, paseo: str, target: str, timeout: float, hargs: Optional[list[str]] = None) -> bool:
    """True only when `paseo agent inspect` reads `Archived: false`: a message to an archived agent would un-archive it
    (AGENTS.md order 10, docs/archived-send-guard.md). Any doubt (error, bad JSON, key missing) reads as not live."""
    rc, out, _ = run([paseo, "agent", "inspect", "--json", *(hargs or []), "--", target], timeout)
    info = _load_json(out) if rc == 0 else None
    return isinstance(info, dict) and info.get("Archived") is False


def shim_path() -> str:
    """PATH handed to the guard shim: the directory of the running interpreter first (the shim runs its helper with python3,
    and on NixOS no /usr/bin/python3 exists), then the NixOS system profile, then the classic directories."""
    parts = [os.path.dirname(sys.executable) if sys.executable else "", NIX_SYSTEM_BIN, *SHIM_PATH.split(":")]
    return ":".join(dict.fromkeys(p for p in parts if p))


def guard_python() -> Optional[str]:
    """The python the guard shim will run its helper with (ADE_PYTHON): this interpreter, else python3 on `shim_path()`;
    None when there is none."""
    exe = sys.executable
    try:
        if exe and "\x00" not in exe and os.path.isfile(exe) and os.access(exe, os.X_OK):
            return exe
    except (OSError, ValueError):
        pass
    try:
        return shutil.which("python3", path=shim_path())
    except (OSError, ValueError):
        return None


def _resolve_guard_link(guard: str) -> Optional[Path]:
    if not isinstance(guard, str) or not guard or "\x00" in guard:
        return None
    src = Path(guard)
    seen: set[str] = set()
    for _ in range(40):
        try:
            if not src.is_symlink():
                return src
            key = str(src)
            if key in seen:
                return None
            seen.add(key)
            t = Path(os.readlink(src))
        except (OSError, ValueError, RuntimeError):
            return None
        src = t if t.is_absolute() else src.parent / t
    return None


def guard_helper(guard: str) -> Path:
    """The helper the shim runs (libexec/agent-bin/paseo -> bin/ade-paseo-guard), found the way the shim finds it."""
    src = _resolve_guard_link(guard)
    if src is None:
        return Path("/nonexistent/ade-paseo-guard")
    return src.parent / ".." / ".." / "bin" / "ade-paseo-guard"


def guard_usable(guard: str) -> bool:
    """True only when the shim file exists and can really run its guard: it falls back to an UNGUARDED paseo when python3 or
    the helper is missing (and a missing shim file means a plain paseo), so the caller must not send through it when this is False (fail closed: hermes-ping instead)."""
    if not isinstance(guard, str) or not guard or "\x00" in guard:
        return False
    try:
        if _resolve_guard_link(guard) is None:
            return False
        return Path(guard).is_file() and guard_python() is not None and guard_helper(guard).is_file()
    except (OSError, ValueError, RuntimeError):
        return False


def send_argv_env(paseo: str, guard: Optional[str], target: str, text: str, hargs: Optional[list[str]] = None
                  ) -> tuple[list[str], Optional[dict]]:
    """Through the ADE send guard shim when there is one (it redirects a handed-off agent to its successor and refuses an
    archived one), with an environment that carries neither a sender identity nor an operator override; the shim finds the
    real paseo through ADE_REAL_PASEO, never through PATH, and its python through ADE_PYTHON (an absolute path)."""
    tail = ["send", "--json", "--no-wait", "--behavior", "queue", *(hargs or []), "--", target, text]
    if not guard:
        return [paseo, *tail], origin_env_for_argv("ade:queue-age", [paseo, *tail], None)
    env = {k: v for k, v in os.environ.items() if k not in SENDER_OVERRIDE_ENV}
    env["PATH"] = shim_path()
    py = guard_python()
    if py:
        env["ADE_PYTHON"] = py
    real = shutil.which(paseo) if os.sep not in paseo else paseo
    if real:
        env["ADE_REAL_PASEO"] = real
    # Fork 15+: the notice is a system send (no sending agent), so it is never Stop-held; unchanged env on an older daemon
    return [guard, *tail], origin_env_for_argv("ade:queue-age", [guard, *tail], env, paseo=real or paseo)


def send_notice(new: list[Finding], run: Runner, paseo: str, load_watch: str, hermes_ping: str, timeout: float,
                guard: Optional[str] = None, err=None) -> tuple[bool, str]:
    """Send one batched notice. Returns (ok, route). Tries the standing watcher first (a validated, live, unarchived agent
    only, never un-archiving one), then hermes-ping."""
    err = err or sys.stderr
    wt = watcher_target(run, load_watch, timeout, paseo)
    target, hargs = wt if wt else (None, [])
    if target and not watcher_live(run, paseo, target, timeout, hargs):
        print("ade-queue-age: standing watcher is not a live, unarchived agent; falling back to hermes-ping", file=err)
        target = None
    if target and guard and not guard_usable(guard):
        print("ade-queue-age: send guard cannot run (needs the shim file, python3 and bin/ade-paseo-guard); not sending unguarded, "
              "falling back to hermes-ping", file=err)
        target = None
    if target:
        argv, env = send_argv_env(paseo, guard, target, notice_text(new), hargs)
        rc, _, msg = run(argv, timeout) if env is None else run(argv, timeout, env=env)
        if rc == 0:
            return True, f"paseo:{target}"
        print(f"ade-queue-age: watcher send failed (rc={rc}): {_one_line(msg)}; falling back to hermes-ping", file=err)
    rc, _, msg = run([hermes_ping, hermes_line(new)], timeout)
    if rc == 0:
        return True, "hermes-ping"
    print(f"ade-queue-age: hermes-ping failed (rc={rc}): {_one_line(msg)}", file=err)
    return False, "none"


# ---------------------------------------------------------------- output

def render_table(reports: list[HostReport], findings: list[Finding]) -> str:
    lines = []
    for r in reports:
        extra = f" ({clean(r.reason, 200)})" if r.reason else ""
        lines.append(f"host {clean(r.host, 200)}: {r.status}{extra}; agents={r.agents_checked} queued={r.queued_items} errors={r.errors}")
    if not findings:
        lines.append("no queue-age findings")
        return "\n".join(lines)
    cols = ["KIND", "HOST", "AGENT", "NAME", "SEQ", "POS", "AGE", "CLS", "SENDER", "HELD", "ITEM", "PREVIEW"]
    rows = [cols] + [[
        f.kind, clean(f.host, 200), f.agent_id, f.agent_name[:24], "" if f.seq is None else str(f.seq), f"pos={f.position}/{f.depth}",
        f"{f.age_s:.0f}s" + (f" age_from={f.age_from}" if f.age_from else ""),
        "-" if f.delivery_class is None else str(f.delivery_class), f.sender_kind, "yes" if f.held else "no",
        f.item_id, f.preview] for f in findings]
    widths = [max(len(row[i]) for row in rows) for i in range(len(cols) - 1)]
    for row in rows:
        lines.append("  ".join(row[i].ljust(widths[i]) for i in range(len(cols) - 1)) + "  " + row[-1])
    for f in findings:
        ctx = f.context
        if ctx:
            lines.append(f"  {f.kind} {f.agent_id} item {f.item_id}: steerBlockedReason={ctx.get('steer_blocked_reason')} "
                         f"pendingPermissions={ctx.get('pending_permissions')} -> {f.advice}")
    return "\n".join(lines)


def build_json(reports: list[HostReport], findings: list[Finding], th: Thresholds, now_iso: str, code: int,
               notify: Optional[dict]) -> dict:
    doc = {
        "generatedAt": now_iso,
        "exit": code,
        "thresholds": {"graceS": th.grace_s, "stuckAfterS": th.stuck_after_s,
                       "dispatchingAfterS": th.dispatching_after_s,
                       "classBudgetS": {str(k): v for k, v in sorted(th.class_budget_s.items())},
                       "otherBudgetS": th.other_budget_s},
        "hosts": [asdict(r) for r in reports],
        "findings": [{**asdict(f), "key": f.key, "severity": f.severity} for f in findings],
    }
    if notify is not None:
        doc["notify"] = notify
    return doc


# ---------------------------------------------------------------- main

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ade-queue-age", description="Read-only observer of Paseo agent message queues (docs/queue-age.md). "
        "Exit 0 no findings, 1 findings, 2 usage/runtime error, 3 no host reachable.")
    p.add_argument("--host", action="append", default=[], metavar="H",
                   help="extra daemon host (repeatable), passed to paseo --host; the local daemon is always checked unless --no-local")
    p.add_argument("--no-local", action="store_true", help="do not check the local daemon")
    p.add_argument("--json", action="store_true", help="structured output")
    p.add_argument("--notify", action="store_true",
                   help="send each NEW finding once, batched, to the standing watcher (else hermes-ping)")
    p.add_argument("--renotify-after", type=float, default=DEFAULT_RENOTIFY_AFTER_S, metavar="S",
                   help="per-item cooldown in seconds: the same item notifies at most once per this long, whatever its kind "
                        "(default 3600; 0 = off)")
    p.add_argument("--dry-run", action="store_true", help="write nothing and send nothing; print what --notify would do")
    p.add_argument("--grace", type=float, default=DEFAULT_GRACE_S,
                   help="seconds a held item on a non-busy agent may sit before it is reported (default 0). "
                        "Only paseo status idle is the held-idle ALERT; closed, error, initializing and any other status are warn kinds")
    p.add_argument("--stuck-after", type=float, default=DEFAULT_STUCK_AFTER_S, help="stuck-idle age in seconds (default 120)")
    p.add_argument("--dispatching-after", type=float, default=DEFAULT_DISPATCHING_AFTER_S,
                   help="stuck-dispatching age in seconds (default 120)")
    for c, d in DEFAULT_CLASS_BUDGET_S.items():
        p.add_argument(f"--budget-class{c}", type=float, default=d, help=f"aged-running budget for delivery class {c} (default {d:g} s)")
    p.add_argument("--budget-other", type=float, default=DEFAULT_OTHER_BUDGET_S,
                   help="aged-running budget for class 3 or no class (default 1800 s)")
    p.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_S, help="per subprocess timeout in seconds (default 20)")
    p.add_argument("--workers", type=int, default=DEFAULT_WORKERS, help="parallel queue reads per host (default 4)")
    p.add_argument("--state-file", default=None, help=f"dedup state (default {STATE_DEFAULT})")
    p.add_argument("--paseo", default="paseo", help="paseo binary (default: paseo)")
    p.add_argument("--load-watch", default=None, help="load-watch binary (default: bin/load-watch beside this script)")
    p.add_argument("--paseo-guard", default=None, metavar="BIN",
                   help="send guard shim for the watcher notice (default: libexec/agent-bin/paseo of this checkout; '' for none)")
    p.add_argument("--hermes-ping", default=None, help="hermes-ping binary (default: from PATH)")
    return p


def _valid_cli_path(value: Optional[str], allow_empty: bool = False) -> bool:
    if value is None:
        return True
    if not isinstance(value, str):
        return False
    if not value:
        return allow_empty
    return not _has_forbidden_unicode(value)


def main(argv: Optional[list[str]] = None, run: Runner = real_run, now: Optional[float] = None,
         stdout=None, stderr=None) -> int:
    """Exit-code contract wrapper: an unexpected exception (malformed daemon data and so on) is a runtime error, exit 2,
    never Python's own exit 1, which a caller reads as "findings"."""
    try:
        return _main(argv, run, now, stdout, stderr)
    except KeyboardInterrupt:
        return EXIT_SIGINT
    except Exception as exc:  # noqa: BLE001 - the contract is exit 2 for every runtime error
        print(f"ade-queue-age: runtime error: {type(exc).__name__}: {clean(str(exc), 200)}", file=stderr or sys.stderr)
        return EXIT_ERROR


def _main(argv: Optional[list[str]], run: Runner, now: Optional[float], stdout, stderr) -> int:
    out = stdout or sys.stdout
    err = stderr or sys.stderr
    try:
        args = build_parser().parse_args(argv)
    except SystemExit as exc:
        return EXIT_OK if exc.code in (0, None) else EXIT_ERROR
    nums = [args.grace, args.stuck_after, args.dispatching_after, args.budget_other, args.timeout, args.renotify_after, *(getattr(args, f"budget_class{c}") for c in DEFAULT_CLASS_BUDGET_S)]
    if (any(not _is_finite_number(n) or n < 0 for n in nums)
            or not _is_finite_number(args.timeout) or args.timeout <= 0
            or isinstance(args.workers, bool) or not isinstance(args.workers, int)
            or args.workers < 1 or args.workers > MAX_WORKERS):
        print(f"ade-queue-age: thresholds must be finite and >= 0, --timeout > 0, --workers 1..{MAX_WORKERS}", file=err)
        return EXIT_ERROR
    for h in args.host:
        if not isinstance(h, str) or not h.strip() or h.strip().startswith("-") or _has_forbidden_unicode(h):
            print("ade-queue-age: invalid --host value", file=err)
            return EXIT_ERROR
    if (not _valid_cli_path(args.state_file)
            or not _valid_cli_path(args.paseo)
            or not _valid_cli_path(args.load_watch)
            or not _valid_cli_path(args.hermes_ping)
            or not _valid_cli_path(args.paseo_guard, allow_empty=True)):
        print("ade-queue-age: invalid path option", file=err)
        return EXIT_ERROR
    hosts = list(dict.fromkeys(([] if args.no_local else [LOCAL]) + args.host))
    if not hosts:
        print("ade-queue-age: no host to check (--no-local without --host)", file=err)
        return EXIT_ERROR
    th = Thresholds(grace_s=args.grace, stuck_after_s=args.stuck_after, other_budget_s=args.budget_other,
                    dispatching_after_s=args.dispatching_after,
                    class_budget_s={c: getattr(args, f"budget_class{c}") for c in DEFAULT_CLASS_BUDGET_S})
    t_now = now if now is not None else datetime.now(timezone.utc).timestamp()
    if not _is_finite_number(t_now):
        print("ade-queue-age: invalid timestamp", file=err)
        return EXIT_ERROR
    try:
        now_iso = datetime.fromtimestamp(t_now, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (ValueError, OverflowError, OSError):
        print("ade-queue-age: timestamp out of range", file=err)
        return EXIT_ERROR

    reports: list[HostReport] = []
    findings: list[Finding] = []
    for h in hosts:
        rep, fnd = collect_host(h, run, args.paseo, th, t_now, args.timeout, args.workers)
        reports.append(rep)
        findings.extend(fnd)

    notify_info: Optional[dict] = None
    notify_failed = False
    if args.notify:
        state = Path(args.state_file).expanduser() if args.state_file else STATE_DEFAULT.expanduser()
        dir_fd = -1
        lock_fd = -1
        try:
            if not args.dry_run:
                dir_fd, lock_fd = _open_state_lock(state)
                try:
                    fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except OSError:
                    print("ade-queue-age: another run holds the state lock", file=err)
                    return EXIT_ERROR
            seen, notified, ok = load_state(state)
            if not ok:
                print(f"ade-queue-age: warning: {clean(str(state), 200)} unreadable or corrupt, treating as empty", file=err)
            nxt, new = update_seen(seen, findings, reports, now_iso)
            to_send, held_back, nxt = apply_cooldown([f for f in new if not f.self_notice], nxt, notified, now_iso,
                                                     args.renotify_after)
            notified_nxt = update_notified(notified, [], now_iso)
            notify_info = {"new": len(new) - len(held_back), "sent": 0, "route": None, "dryRun": args.dry_run,
                           "heldBack": len(held_back)}
            if to_send:
                if args.dry_run:
                    notify_info["wouldSend"] = notice_text(to_send)
                else:
                    load_watch = args.load_watch or str(Path(__file__).resolve().parent / "load-watch")
                    hp = args.hermes_ping or shutil.which("hermes-ping") or "hermes-ping"
                    guard = args.paseo_guard if args.paseo_guard is not None else str(GUARD_SHIM)  # only '' opts out; a missing shim falls back to hermes
                    sent, route = send_notice(to_send, run, args.paseo, load_watch, hp, args.timeout, guard or None, err)
                    notify_info["route"] = route
                    if sent:
                        notify_info["sent"] = len(to_send)
                        notified_nxt = update_notified(notified, to_send, now_iso)
                    else:
                        notify_failed = True
                        nxt = {k: v for k, v in nxt.items() if k not in {f.dedup_key for f in to_send}}  # retry next run
            if not args.dry_run and (nxt != seen or notified_nxt != notified):
                save_seen(state, nxt, notified_nxt)
        except OSError as exc:
            print(f"ade-queue-age: state error: {clean(str(exc), 200)}", file=err)
            return EXIT_ERROR
        finally:
            if lock_fd >= 0:
                os.close(lock_fd)
            if dir_fd >= 0:
                os.close(dir_fd)

    if all(r.status != "ok" for r in reports):
        code = EXIT_NO_HOST
    elif notify_failed:
        code = EXIT_ERROR
    elif findings:
        code = EXIT_FINDINGS
    else:
        code = EXIT_OK

    if args.json:
        print(json.dumps(build_json(reports, findings, th, now_iso, code, notify_info), indent=1, sort_keys=True, allow_nan=False), file=out)
    else:
        print(render_table(reports, findings), file=out)
        if notify_info:
            if args.dry_run and notify_info.get("wouldSend"):
                print("dry-run: would send:\n" + notify_info["wouldSend"], file=out)
            elif notify_info["sent"]:
                print(f"notified {notify_info['sent']} new finding(s) via {notify_info['route']}", file=out)
    return code
