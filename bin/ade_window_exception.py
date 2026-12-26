"""Per-session context-window exception: request, operator approval, ledger (issue #1301 part 2, 2026-12-05).

The default Claude auto-compact window stays 300000 (docs/context-hygiene.md section 2). A session whose work
really needs more (a long migration, a whole-corpus read) asks for one exception, the operator approves it with a
fresh sudo-ask Allow dialog (a mouse click on Allow; sudo-ask's final step is a NOPASSWD `sudo -k /usr/bin/printf`
here, so no Touch ID is asked), and `bin/ade-self-session handoff --window-exception ID` launches the
successor with `CLAUDE_CODE_AUTO_COMPACT_WINDOW=<window>` (the env var beats every settings scope, `--autocompact`
and `/autocompact`: code.claude.com/docs/en/model-config). Nothing in `~/.claude` changes; the exception ends with
that one session. This module is the ledger and the checks; the launch is `ade_self_session.py`.

Ledger: `<state>/ledger.jsonl`, append-only, one JSON event per line, folded on read:

    requested  id, agent, window, reason, expires_epoch, digest      (first valid line for an id wins)
    approved   id, digest, approved_by                                (only after the dialog succeeds)
    reserved   id, digest, token                                      (a handoff is about to launch: single use is taken here)
    consumed   id, successor                                          (the handoff created the successor)

A `reserved` exception is not usable. It is written under the ledger lock BEFORE the successor launch, so a launch that
times out, returns a bad receipt or fails to write `consumed` can never be repeated with the same id. A reserved
exception whose launch failed stays spent (it never goes back to `approved`): the operator files and approves a new
request. That costs one more dialog and closes the reuse edge for good.

Fail closed: an id with no `approved` line whose digest matches its `requested` line, an expired or already
consumed or reserved one, a different agent, a window outside 300001..1000000, malformed or unreadable ledger lines: no
exception, the default window stays. The ledger is a record, not a lock against a same-user agent that edits it
(the same stated limit as `ade-merge-ready approve-post`); the dialog text shows the operator exactly what is
approved.
"""
from __future__ import annotations

import argparse
import contextlib
import datetime
import fcntl
import hashlib
import json
import math
import os
import pwd
import re
import stat
import subprocess
import sys
import time
import unicodedata
import uuid
from pathlib import Path

sys.dont_write_bytecode = True

DEFAULT_WINDOW = 300_000  # the ADE default (settings.json autoCompactWindow); an exception must exceed it
MAX_WINDOW = 1_000_000  # Claude Code's native 1M models; a larger value is refused, not clamped
APPROVAL_TTL_S = 24 * 3600  # an approved exception must be used by a handoff within this
MAX_TTL_S = 7 * 24 * 3600
REASON_MAX = 200
LEDGER_READ_MAX = 4 * 1024 * 1024
_READ_CHUNK_BYTES = 65536
_MAX_JSON_DEPTH = 64
_MAX_SUBPROCESS_TIMEOUT_S = 86400.0
_MAX_DIAG_CHARS = 300
STATE_ENV = "ADE_WINDOW_EXCEPTION_STATE"
ENV_VAR = "CLAUDE_CODE_AUTO_COMPACT_WINDOW"
LABEL = "ade.window_exception"
UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
ID_RE = re.compile(r"wx-[0-9a-f]{12}")

_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)

_UNSAFE_UNICODE_CATS = frozenset(("Cc", "Cf", "Cs", "Zl", "Zp"))
_ANSI_OSC_RE = re.compile(r"(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c|$)")
_ANSI_DCS_RE = re.compile(r"\x1b[P^_][^\x07\x1b]*(?:\x07|\x1b\\|$)")
_ANSI_CSI_RE = re.compile(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]")
_URL_RE = re.compile(r"(?i)([a-z][a-z0-9+.-]*://)([^\s'\"<>)]+)")


class WindowExceptionError(Exception):
    """A refused request, approval or use; the message says why. Always means: no exception."""


def _has_surrogate(text: str) -> bool:
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in text)


def _has_unsafe_chars(text: str) -> bool:
    return any(ch == "\x00" or unicodedata.category(ch) in _UNSAFE_UNICODE_CATS for ch in text)


def _redact_url_match(match: re.Match[str]) -> str:
    scheme, rest = match.group(1), match.group(2)
    sep_idx = len(rest)
    for ch in ("/", "?", "#"):
        idx = rest.find(ch)
        if idx != -1 and idx < sep_idx:
            sep_idx = idx
    authority = rest[:sep_idx]
    tail = rest[sep_idx:]
    if "@" in authority:
        authority = authority.rsplit("@", 1)[1]
    for ch in ("?", "#"):
        idx = tail.find(ch)
        if idx != -1:
            tail = tail[:idx]
    return f"{scheme}{authority}{tail}"


def _sanitize_text(text: object, limit: int = _MAX_DIAG_CHARS) -> str:
    raw = text if isinstance(text, str) else str(text)
    cleaned = _ANSI_OSC_RE.sub("", raw)
    cleaned = _ANSI_DCS_RE.sub("", cleaned)
    cleaned = _ANSI_CSI_RE.sub("", cleaned)
    cleaned = _URL_RE.sub(_redact_url_match, cleaned)
    out: list[str] = []
    for ch in cleaned:
        if ch in ("\r", "\n", "\t", "\u2028", "\u2029"):
            out.append(" ")
        elif ch == "\x00" or unicodedata.category(ch) in _UNSAFE_UNICODE_CATS:
            continue
        else:
            out.append(ch)
    collapsed = " ".join("".join(out).split())
    return collapsed[:limit]


def _validate_path_text(raw: object, label: str, *, allow_tilde: bool = False) -> str:
    if not isinstance(raw, str) or not raw:
        raise WindowExceptionError(f"{label} must be a non-empty path")
    if raw != raw.strip():
        raise WindowExceptionError(f"{label} must not have leading or trailing whitespace")
    if _has_unsafe_chars(raw):
        raise WindowExceptionError(f"{label} contains forbidden control, format, or surrogate characters")
    if raw.startswith("~"):
        if not allow_tilde:
            raise WindowExceptionError(f"{label} must be an absolute path")
        if raw != "~" and not raw.startswith("~/"):
            raise WindowExceptionError(f"{label} must not use ~user syntax")
        if raw.startswith("~//") or raw.startswith("~/\\"):
            raise WindowExceptionError(f"{label} must not start with ~// or ~/\\")
        return raw
    if not os.path.isabs(raw):
        raise WindowExceptionError(f"{label} must be an absolute path")
    return raw


def _safe_home() -> Path:
    """Strict `$HOME` lookup with no `pwd` fallback (used only for explicit `~/` expansion)."""
    raw = os.environ.get("HOME")
    if raw is None:
        raise WindowExceptionError("HOME is unset")
    return Path(_validate_path_text(raw, "HOME", allow_tilde=False))


def _expand_user_path(raw: object, *, label: str = STATE_ENV) -> Path:
    """Validate and expand a path override without `pwd` fallback; rejects `~user`, `~//`, `~/\\`, relative, and unsafe chars."""
    text = _validate_path_text(raw, label, allow_tilde=True)
    if text == "~":
        return _safe_home()
    if text.startswith("~/"):
        return _safe_home() / text[2:]
    return Path(text)


def _account_home() -> Path:
    """The account's home directory from the password database, never `$HOME` (an agent can repoint that), as
    `bin/ade-merge-ready` `_account_home()` does."""
    try:
        pw_dir = pwd.getpwuid(os.getuid()).pw_dir
    except (KeyError, OSError, AttributeError) as exc:
        raise WindowExceptionError(f"cannot resolve account home ({type(exc).__name__})") from None
    return Path(_validate_path_text(pw_dir, "account home", allow_tilde=False))


SUDO_ASK = _account_home() / ".local" / "bin" / "sudo-ask"
AUTH_TIMEOUT = 700  # sudo-ask waits up to 600 s for a click
DIALOG_COST_MAX = 620  # sudo-ask cuts its argv display at 700 characters; a cut dialog hides the reason


def state_dir() -> Path:
    if STATE_ENV in os.environ:
        return _expand_user_path(os.environ[STATE_ENV], label=STATE_ENV)
    return _account_home() / ".local/state/djbclark-ade/window-exceptions"


def _ledger_path() -> Path:
    return state_dir() / "ledger.jsonl"


def _now() -> float:
    return time.time()


def _check_finite_epoch(value: object, label: str = "timestamp") -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise WindowExceptionError(f"{label} must be a finite number")
    try:
        stamp = float(value)
    except (OverflowError, ValueError):
        raise WindowExceptionError(f"{label} must be a finite number") from None
    if not math.isfinite(stamp):
        raise WindowExceptionError(f"{label} must be a finite number")
    return stamp


def _check_epoch_int(value: object, label: str = "expires_epoch") -> int:
    if isinstance(value, bool) or type(value) is not int:
        raise WindowExceptionError(f"{label} must be a whole-number epoch")
    _iso(value)
    return value


def _check_eid(eid: object) -> str:
    if not isinstance(eid, str) or _has_unsafe_chars(eid) or not ID_RE.fullmatch(eid):
        raise WindowExceptionError("window exception id must look like wx-<12 hex>")
    return eid


def _check_agent_id(agent: object, msg: str) -> str:
    if not isinstance(agent, str) or _has_unsafe_chars(agent) or not UUID_RE.fullmatch(agent):
        raise WindowExceptionError(msg)
    return agent


def _check_token(token: object) -> str:
    if not isinstance(token, str) or not token or _has_unsafe_chars(token):
        raise WindowExceptionError("a handoff token is required and must be valid")
    return token


def _validate_timeout(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise WindowExceptionError("confirmation timeout must be a finite positive number")
    try:
        timeout = float(value)
    except (OverflowError, ValueError):
        raise WindowExceptionError("confirmation timeout must be a finite positive number") from None
    if not math.isfinite(timeout) or timeout <= 0.0 or timeout > _MAX_SUBPROCESS_TIMEOUT_S:
        raise WindowExceptionError(f"confirmation timeout must be > 0 and <= {_MAX_SUBPROCESS_TIMEOUT_S:g} seconds")
    return timeout


def _iso(epoch: float) -> str:
    stamp = _check_finite_epoch(epoch, "timestamp")
    try:
        dt = datetime.datetime.fromtimestamp(stamp, datetime.timezone.utc)
    except (OverflowError, OSError, ValueError):
        raise WindowExceptionError("timestamp is out of range") from None
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def clean_reason(text) -> str:
    """One printable line of at most REASON_MAX characters; empty or non-text is refused."""
    if not isinstance(text, str):
        raise WindowExceptionError("a reason is required")
    if any(ch == "\x00" or (unicodedata.category(ch) in _UNSAFE_UNICODE_CATS and ch != "\t") for ch in text):
        raise WindowExceptionError("reason contains forbidden control, format, or surrogate characters")
    one = " ".join("".join(c if c.isprintable() else " " for c in text).split())
    if not one:
        raise WindowExceptionError("a reason is required")
    if len(one) > REASON_MAX:
        raise WindowExceptionError(f"reason is longer than {REASON_MAX} characters")
    return one


def check_window(window) -> int:
    if isinstance(window, bool) or type(window) is not int or not DEFAULT_WINDOW < window <= MAX_WINDOW:
        raise WindowExceptionError(
            f"window must be a whole number of tokens above the default {DEFAULT_WINDOW} and at most {MAX_WINDOW}")
    return window


def _digest(agent: str, window: int, reason: str, expires_epoch: int) -> str:
    body = json.dumps([agent, window, reason, expires_epoch], separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False)
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def _reject_symlink_ancestors(path: Path) -> None:
    """Refuse any existing symlink or '..' component in `path` (from root down through `path` itself)."""
    if not path.is_absolute():
        raise WindowExceptionError("ledger directory must be absolute")
    if ".." in path.parts:
        raise WindowExceptionError("ledger path must not contain '..' components")
    cur = Path(path.anchor)
    for part in path.parts[1:]:
        if part == ".":
            continue
        cur = cur / part
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            break
        except OSError as exc:
            raise WindowExceptionError(f"ledger path unreadable ({type(exc).__name__}): no exception") from None
        if stat.S_ISLNK(st.st_mode):
            raise WindowExceptionError("ledger path must not traverse or target a symlink")


def _open_dir_fd(d: Path) -> int:
    _reject_symlink_ancestors(d)
    try:
        dir_fd = os.open(d, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise WindowExceptionError(f"ledger directory unreadable ({type(exc).__name__}): no exception") from None
    try:
        if not stat.S_ISDIR(os.fstat(dir_fd).st_mode):
            raise WindowExceptionError("ledger path is not a directory: no exception")
    except OSError as exc:
        with contextlib.suppress(OSError):
            os.close(dir_fd)
        raise WindowExceptionError(f"ledger directory unreadable ({type(exc).__name__}): no exception") from None
    except BaseException:
        with contextlib.suppress(OSError):
            os.close(dir_fd)
        raise
    return dir_fd


def _split_ledger_path() -> tuple[Path, str]:
    ledger = _ledger_path()
    name = ledger.name
    if not name or name in (".", "..") or "/" in name or _has_unsafe_chars(name):
        raise WindowExceptionError("ledger filename is invalid: no exception")
    return ledger.parent, name


def _reject_constant(token: str):
    raise ValueError(f"non-finite JSON constant rejected: {token}")


def _parse_finite_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise ValueError("non-finite JSON float rejected")
    return value


def _no_duplicate_keys_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj: dict[str, object] = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError("duplicate JSON key rejected")
        if _has_surrogate(k):
            raise ValueError("lone surrogate in JSON key rejected")
        obj[k] = v
    return obj


def _precheck_json_depth(text: str) -> None:
    depth = 0
    in_str = False
    escaped = False
    for ch in text:
        if in_str:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch in "{[":
            depth += 1
            if depth > _MAX_JSON_DEPTH:
                raise ValueError(f"JSON nesting exceeds depth {_MAX_JSON_DEPTH}")
        elif ch in "}]":
            if depth > 0:
                depth -= 1


def _check_json_depth_and_surrogates(value: object) -> None:
    stack: list[tuple[object, int]] = [(value, 0)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, dict):
            next_depth = depth + 1
            if next_depth > _MAX_JSON_DEPTH:
                raise ValueError(f"JSON nesting exceeds depth {_MAX_JSON_DEPTH}")
            for k, v in node.items():
                if not isinstance(k, str) or _has_surrogate(k):
                    raise ValueError("lone surrogate in JSON key rejected")
                stack.append((v, next_depth))
        elif isinstance(node, list):
            next_depth = depth + 1
            if next_depth > _MAX_JSON_DEPTH:
                raise ValueError(f"JSON nesting exceeds depth {_MAX_JSON_DEPTH}")
            for item in node:
                stack.append((item, next_depth))
        elif isinstance(node, str) and _has_surrogate(node):
            raise ValueError("lone surrogate in JSON string rejected")


def _loads_strict_json(text: str) -> dict:
    if not isinstance(text, str):
        raise ValueError("JSON input must be text")
    _precheck_json_depth(text)
    try:
        obj = json.loads(
            text,
            parse_constant=_reject_constant,
            parse_float=_parse_finite_float,
            object_pairs_hook=_no_duplicate_keys_object,
        )
    except RecursionError:
        raise ValueError("JSON nesting exceeded recursion limit") from None
    _check_json_depth_and_surrogates(obj)
    if not isinstance(obj, dict):
        raise ValueError("JSON value must be an object")
    return obj


@contextlib.contextmanager
def _locked():
    """The ledger lock (an exclusive flock on `ledger.lock`), held while a read-check-append is made."""
    d = state_dir()
    _reject_symlink_ancestors(d)
    try:
        d.mkdir(parents=True, mode=0o700, exist_ok=True)
    except OSError as exc:
        raise WindowExceptionError(f"ledger directory unavailable ({type(exc).__name__}): no exception") from None
    dir_fd = -1
    lock_fd = -1
    locked = False
    try:
        try:
            dir_fd = _open_dir_fd(d)
        except FileNotFoundError as exc:
            raise WindowExceptionError(f"ledger directory unavailable ({type(exc).__name__}): no exception") from None
        try:
            lock_fd = os.open(
                "ledger.lock",
                os.O_CREAT | os.O_RDWR | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC,
                0o600,
                dir_fd=dir_fd,
            )
            st = os.fstat(lock_fd)
            if not stat.S_ISREG(st.st_mode):
                raise WindowExceptionError("ledger lock is not a regular file: no exception")
            os.fchmod(lock_fd, 0o600)
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
            locked = True
        except OSError as exc:
            raise WindowExceptionError(f"ledger lock unavailable ({type(exc).__name__}): no exception") from None
        yield
    finally:
        if locked:
            with contextlib.suppress(OSError):
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
        if lock_fd >= 0:
            with contextlib.suppress(OSError):
                os.close(lock_fd)
        if dir_fd >= 0:
            with contextlib.suppress(OSError):
                os.close(dir_fd)


def _append_unlocked(event: dict) -> None:
    try:
        data = (json.dumps(event, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")
    except (TypeError, ValueError, OverflowError, RecursionError) as exc:
        raise WindowExceptionError(f"ledger event unserializable ({type(exc).__name__}): no exception") from None
    parent, name = _split_ledger_path()
    dir_fd = -1
    fd = -1
    try:
        try:
            dir_fd = _open_dir_fd(parent)
        except FileNotFoundError as exc:
            raise WindowExceptionError(f"ledger directory unavailable ({type(exc).__name__}): no exception") from None
        try:
            fd = os.open(
                name,
                os.O_WRONLY | os.O_CREAT | os.O_APPEND | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC,
                0o600,
                dir_fd=dir_fd,
            )
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise WindowExceptionError("ledger is not a regular file: no exception")
            os.fchmod(fd, 0o600)
            view = memoryview(data)
            written = 0
            while written < len(data):
                n = os.write(fd, view[written:])
                if n <= 0:
                    raise WindowExceptionError("ledger short write: no exception")
                written += n
            os.fsync(fd)
        except OSError as exc:
            raise WindowExceptionError(f"ledger write failed ({type(exc).__name__}): no exception") from None
    finally:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)
        if dir_fd >= 0:
            with contextlib.suppress(OSError):
                os.close(dir_fd)


def _append(event: dict) -> None:
    with _locked():
        _append_unlocked(event)


def _events() -> list[dict]:
    parent, name = _split_ledger_path()
    dir_fd = -1
    fd = -1
    try:
        try:
            dir_fd = _open_dir_fd(parent)
        except FileNotFoundError:
            return []
        try:
            fd = os.open(name, os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC, dir_fd=dir_fd)
        except FileNotFoundError:
            return []
        except OSError as exc:
            raise WindowExceptionError(f"ledger unreadable ({type(exc).__name__}): no exception") from None
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise WindowExceptionError("ledger is not a regular file: no exception")
            if st.st_size > LEDGER_READ_MAX:
                raise WindowExceptionError("ledger larger than its read limit: no exception")
            limit = LEDGER_READ_MAX + 1
            chunks: list[bytes] = []
            total = 0
            while total < limit:
                chunk = os.read(fd, min(_READ_CHUNK_BYTES, limit - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            raw = b"".join(chunks)
        except OSError as exc:
            raise WindowExceptionError(f"ledger unreadable ({type(exc).__name__}): no exception") from None
    finally:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)
        if dir_fd >= 0:
            with contextlib.suppress(OSError):
                os.close(dir_fd)
    if len(raw) > LEDGER_READ_MAX:
        raise WindowExceptionError("ledger larger than its read limit: no exception")
    out = []
    for line in raw.decode("utf-8", "replace").split("\n"):
        if not line:
            continue
        try:
            ev = _loads_strict_json(line)
        except (ValueError, RecursionError):
            continue  # a torn, foreign or absurdly nested line grants nothing (and never raises past here)
        eid = ev.get("id")
        if isinstance(eid, str) and not _has_unsafe_chars(eid) and ID_RE.fullmatch(eid):
            out.append(ev)
    return out


def fold(events: list[dict]) -> dict[str, dict]:
    """id -> {id, status requested|approved|reserved|consumed, agent, window, reason, expires_epoch, successor, ...}.

    The first valid `requested` line for an id wins (an invalid first line is skipped, so a later valid one counts);
    `approved` and `reserved` count only with the matching digest; `reserved` only after an approval; `consumed`
    only after a reservation."""
    states: dict[str, dict] = {}
    for ev in events:
        if not isinstance(ev, dict):
            continue
        eid = ev.get("id")
        if not isinstance(eid, str) or _has_unsafe_chars(eid) or not ID_RE.fullmatch(eid):
            continue
        kind = ev.get("event")
        cur = states.get(eid)
        if kind == "requested" and cur is None:
            try:
                agent, window, reason, exp = ev["agent"], ev["window"], ev["reason"], ev["expires_epoch"]
                cleaned_agent = _check_agent_id(agent, "invalid agent")
                cleaned_window = check_window(window)
                cleaned_reason = clean_reason(reason)
                cleaned_exp = _check_epoch_int(exp, "expires_epoch")
                if ev.get("digest") != _digest(cleaned_agent, cleaned_window, cleaned_reason, cleaned_exp):
                    continue
            except (KeyError, ValueError, OverflowError, OSError, WindowExceptionError):
                continue
            states[eid] = {"id": eid, "status": "requested", "agent": cleaned_agent, "window": cleaned_window,
                           "reason": cleaned_reason, "expires_epoch": cleaned_exp, "digest": ev["digest"],
                           "requested_at": ev.get("ts"), "successor": None}
        elif cur is None:
            continue
        elif kind == "approved" and cur["status"] == "requested" and ev.get("digest") == cur["digest"]:
            cur.update(status="approved", approved_by=_sanitize_text(str(ev.get("approved_by", "")), limit=80),
                       approved_at=ev.get("ts"))
        elif (kind == "reserved" and cur["status"] == "approved" and ev.get("digest") == cur["digest"]
              and isinstance(ev.get("token"), str) and ev["token"] and not _has_unsafe_chars(ev["token"])):
            cur.update(status="reserved", token=ev["token"][:120], reserved_at=ev.get("ts"))
        elif kind == "consumed" and cur["status"] == "reserved":
            succ = ev.get("successor")
            if isinstance(succ, str) and not _has_unsafe_chars(succ) and UUID_RE.fullmatch(succ):
                cur.update(status="consumed", successor=succ, consumed_at=ev.get("ts"))
    return states


def load() -> dict[str, dict]:
    return fold(_events())


def request(agent: str, window, reason, *, ttl_s: int = APPROVAL_TTL_S, now: float | None = None) -> dict:
    """Record a pending request for `agent` (a full Paseo agent UUID). Returns its state."""
    agent = _check_agent_id(agent, "agent must be a full agent UUID (PASEO_AGENT_ID)")
    window = check_window(window)
    reason = clean_reason(reason)
    if isinstance(ttl_s, bool) or type(ttl_s) is not int or not 60 <= ttl_s <= MAX_TTL_S:
        raise WindowExceptionError(f"ttl must be 60..{MAX_TTL_S} seconds")
    stamp = _now() if now is None else _check_finite_epoch(now, "now")
    ts = _iso(stamp)
    exp = _check_epoch_int(int(stamp) + ttl_s, "expires_epoch")
    eid = "wx-" + uuid.uuid4().hex[:12]
    event = {"event": "requested", "id": eid, "ts": ts, "agent": agent, "window": window,
             "reason": reason, "expires_epoch": exp, "digest": _digest(agent, window, reason, exp)}
    dialog_text(event)  # refuse at request time a request whose dialog could not show its reason
    _append(event)
    return load()[eid]


def dialog_text(state: dict) -> str:
    text = (f"ADE context-window exception {state['id']}: agent {state['agent']} may run one successor at "
            f"{state['window']} tokens (default {DEFAULT_WINDOW}) until handoff, valid to "
            f"{_iso(state['expires_epoch'])}. Reason: {state['reason']}")
    # sudo-ask's quote_arg wraps the whole argument in single quotes and turns each `'` into `'\''` (4 characters);
    # it cuts the displayed argv at 700. A cut dialog would hide the reason, so count the worst case here.
    cost = sum(1 if (c.isalnum() and c.isascii()) or c in "._-/" else 4 if c == "'" else 2 if c.isascii()
               else 4 * len(c.encode()) for c in text)
    if cost > DIALOG_COST_MAX:
        raise WindowExceptionError("request text is too long for one confirmation dialog; shorten the reason")
    return text


def _auth_env() -> dict[str, str]:
    """A scrubbed environment for sudo-ask (a bash script: an inherited BASH_ENV, ENV, SHELLOPTS or exported
    function can make it exit 0 before its dialog). Never copy the caller's env."""
    try:
        pw = pwd.getpwuid(os.getuid())
    except (KeyError, OSError, AttributeError) as exc:
        raise WindowExceptionError(f"cannot resolve account info ({type(exc).__name__})") from None
    pw_dir = _validate_path_text(pw.pw_dir, "account home", allow_tilde=False)
    pw_name = pw.pw_name
    if not isinstance(pw_name, str) or not pw_name or _has_unsafe_chars(pw_name):
        raise WindowExceptionError("account name is invalid")
    env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": pw_dir, "USER": pw_name, "LOGNAME": pw_name}
    lang = os.environ.get("LANG")
    if isinstance(lang, str) and lang and not _has_unsafe_chars(lang):
        env["LANG"] = lang
    return env


def confirm_with_operator(text: str) -> None:
    """The operator's fresh confirmation through `sudo-ask --no-window -k`: an Allow dialog showing `text` (a mouse
    click; the final `sudo -k /usr/bin/printf` is NOPASSWD on this machine, so Touch ID is not asked). Raises
    WindowExceptionError unless it exits 0. sudo-ask is found through the password database, never `$HOME`, and when
    it is missing this REFUSES: there is no fallback, because `sudo -k /usr/bin/true` is NOPASSWD here, shows no text
    and would record an approval nobody gave. Never skipped by a flag or env var."""
    if not isinstance(SUDO_ASK, (str, Path)):
        raise WindowExceptionError("sudo-ask path is invalid; nothing approved")
    sudo_ask_str = str(SUDO_ASK)
    if not sudo_ask_str or "\x00" in sudo_ask_str or _has_unsafe_chars(sudo_ask_str):
        raise WindowExceptionError("sudo-ask path is invalid; nothing approved")
    sudo_ask_path = Path(sudo_ask_str)
    try:
        available = sudo_ask_path.is_file() and os.access(sudo_ask_path, os.X_OK)
    except (OSError, ValueError) as exc:
        detail = _sanitize_text(str(exc))
        suffix = f": {detail}" if detail else ""
        raise WindowExceptionError(f"sudo-ask unavailable ({type(exc).__name__}){suffix}; nothing approved") from None
    if not available:
        raise WindowExceptionError(
            f"sudo-ask not found at {_sanitize_text(sudo_ask_str)}: no confirmation dialog possible, nothing approved"
        )
    if not isinstance(text, str) or "\x00" in text or _has_unsafe_chars(text):
        raise WindowExceptionError("confirmation text contains forbidden characters; nothing approved")
    timeout = _validate_timeout(AUTH_TIMEOUT)
    argv = [sudo_ask_str, "--no-window", "-k", "/usr/bin/printf", "%s\\n", text]
    if any(not isinstance(arg, str) or "\x00" in arg for arg in argv):
        raise WindowExceptionError("confirmation arguments contain NUL bytes; nothing approved")
    env = _auth_env()
    try:
        p = subprocess.run(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            timeout=timeout,
            env=env,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except (OSError, ValueError, OverflowError, subprocess.SubprocessError) as exc:
        detail = _sanitize_text(str(exc))
        suffix = f": {detail}" if detail else ""
        raise WindowExceptionError(f"confirmation failed ({type(exc).__name__}){suffix}; nothing approved") from None
    rc = p.returncode
    if type(rc) is not int:
        raise WindowExceptionError("confirmation returned an invalid exit status; nothing approved")
    if rc != 0:
        detail = _sanitize_text(p.stderr) if isinstance(getattr(p, "stderr", None), str) else ""
        suffix = f": {detail}" if detail else ""
        raise WindowExceptionError(
            f"the operator did not confirm (refused or authentication failed){suffix}; nothing approved"
        )


def approve(eid: str, *, confirm=confirm_with_operator, now: float | None = None) -> dict:
    """Ask the operator and, only on success, record the approval. `confirm` is the tests' seam."""
    eid = _check_eid(eid)
    stamp = _now() if now is None else _check_finite_epoch(now, "now")
    states = load()
    st = states.get(eid)
    if st is None:
        raise WindowExceptionError(f"no such exception request: {eid}")
    if st["status"] != "requested":
        raise WindowExceptionError(f"{eid} is already {st['status']}")
    exp = _check_epoch_int(st["expires_epoch"], "expires_epoch")
    if stamp >= exp:
        raise WindowExceptionError(f"{eid} request has expired; file a new one")
    confirm(dialog_text(st))
    _append({"event": "approved", "id": eid, "ts": _iso(_now() if now is None else stamp), "digest": st["digest"],
             "approved_by": "operator via sudo-ask"})
    return load()[eid]


def _check_usable(st, eid: str, predecessor: str, now: float | None) -> dict:
    stamp = _now() if now is None else _check_finite_epoch(now, "now")
    if st is None:
        raise WindowExceptionError(f"no such window exception: {eid}")
    if st["status"] != "approved":
        raise WindowExceptionError(f"{eid} is {st['status']}, not approved and unused: no exception")
    if st["agent"] != predecessor:
        raise WindowExceptionError(f"{eid} was approved for agent {st['agent']}, not the handing-off agent")
    exp = _check_epoch_int(st["expires_epoch"], "expires_epoch")
    if stamp >= exp:
        raise WindowExceptionError(f"{eid} approval has expired; file a new request")
    check_window(st["window"])
    return st


def resolve_for_handoff(eid, predecessor: str, *, now: float | None = None) -> dict:
    """The approved, unexpired, unreserved, unconsumed exception `eid` bound to `predecessor`, else WindowExceptionError."""
    eid = _check_eid(eid)
    if not isinstance(predecessor, str) or _has_unsafe_chars(predecessor):
        raise WindowExceptionError("predecessor must be a valid agent id")
    stamp = None if now is None else _check_finite_epoch(now, "now")
    return _check_usable(load().get(eid), eid, predecessor, stamp)


def reserve(eid, predecessor: str, token: str, *, now: float | None = None) -> dict:
    """Take the single use BEFORE the successor launch: under the ledger lock, re-check that `eid` is still approved,
    unexpired and for `predecessor`, then append `reserved` (bound to the handoff `token`). A reserved exception is
    not usable and is never released: a launch that fails afterwards leaves it spent and needs a new request."""
    eid = _check_eid(eid)
    if not isinstance(predecessor, str) or _has_unsafe_chars(predecessor):
        raise WindowExceptionError("predecessor must be a valid agent id")
    token = _check_token(token)
    stamp = None if now is None else _check_finite_epoch(now, "now")
    with _locked():
        st = _check_usable(fold(_events()).get(eid), eid, predecessor, stamp)
        _append_unlocked({"event": "reserved", "id": eid, "ts": _iso(_now() if stamp is None else stamp),
                          "digest": st["digest"], "token": token})
    return load()[eid]


def consume(eid: str, successor: str, token: str) -> dict:
    """Mark `eid` used by the successor the handoff created (single use). The ledger line is the reason/approval record.
    Only a `reserved` exception whose reservation carries this handoff `token` can be consumed: an `approved` one was
    never taken by any handoff, and another handoff's reservation is not ours to spend."""
    eid = _check_eid(eid)
    successor = _check_agent_id(successor, "successor must be a full agent UUID")
    token = _check_token(token)
    with _locked():
        st = fold(_events()).get(eid)
        if st is None or st["status"] != "reserved":
            raise WindowExceptionError(f"{eid} is not a reserved unused exception")
        if st.get("token") != token:
            raise WindowExceptionError(f"{eid} was reserved by another handoff token")
        _append_unlocked({"event": "consumed", "id": eid, "ts": _iso(_now()), "successor": successor})
    return load()[eid]


def exception_for_agent(agent_id) -> dict | None:
    """The consumed exception whose successor is `agent_id` (what that session really runs at), else None.

    Used by `bin/context-watch`. It is the window the session was LAUNCHED with; a Paseo resume or daemon restart
    may drop `--env` (docs/context-hygiene.md), after which Claude compacts at the default again and only the
    session's own hook (which reads its real environment) is exact. Any ledger problem: None."""
    if not isinstance(agent_id, str) or _has_unsafe_chars(agent_id) or not UUID_RE.fullmatch(agent_id):
        return None
    try:
        states = load()
    except (WindowExceptionError, ValueError, OverflowError, RecursionError):
        return None
    found = None
    for st in sorted(states.values(), key=lambda s: s.get("consumed_at") or ""):
        if st["status"] == "consumed" and st["successor"] == agent_id:
            found = st
    return found


def _show(st: dict) -> str:
    return (f"{st['id']} {st['status']} agent {st['agent']} window {st['window']} "
            f"expires {_iso(st['expires_epoch'])} successor {st.get('successor') or '-'} reason: {st['reason']}")


def _ttl_hours_to_seconds(hours: object) -> int:
    if isinstance(hours, bool) or not isinstance(hours, (int, float)):
        raise WindowExceptionError(f"ttl-hours must be a finite number for 60..{MAX_TTL_S} seconds")
    try:
        h = float(hours)
    except (OverflowError, ValueError):
        raise WindowExceptionError(f"ttl-hours must be a finite number for 60..{MAX_TTL_S} seconds") from None
    if not math.isfinite(h):
        raise WindowExceptionError(f"ttl-hours must be a finite number for 60..{MAX_TTL_S} seconds")
    seconds_f = h * 3600.0
    if not math.isfinite(seconds_f) or seconds_f < 60.0 or seconds_f > float(MAX_TTL_S):
        raise WindowExceptionError(f"ttl must be 60..{MAX_TTL_S} seconds")
    return int(seconds_f)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="ade-window-exception", description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("request", help="ask for one larger window for a coming handoff successor")
    r.add_argument("--window", required=True, type=int, help=f"tokens, {DEFAULT_WINDOW + 1}..{MAX_WINDOW}")
    r.add_argument("--reason", required=True)
    r.add_argument("--agent", default=os.environ.get("PASEO_AGENT_ID"), help="default: PASEO_AGENT_ID")
    r.add_argument("--ttl-hours", type=float, default=APPROVAL_TTL_S / 3600)
    a = sub.add_parser("approve", help="operator approval: opens the sudo-ask Allow dialog; records only on success")
    a.add_argument("id")
    s = sub.add_parser("show")
    s.add_argument("id")
    sub.add_parser("list")
    args = p.parse_args(argv)
    try:
        if args.cmd == "request":
            ttl_s = _ttl_hours_to_seconds(args.ttl_hours)
            st = request(args.agent or "", args.window, args.reason, ttl_s=ttl_s)
            print(json.dumps(st, sort_keys=True, allow_nan=False))
            print(f"requested {st['id']}: now run `ade-window-exception approve {st['id']}` "
                  "(the operator clicks Allow in the sudo-ask dialog), then `ade-self-session handoff --window-exception "
                  f"{st['id']} ...`", file=sys.stderr)
        elif args.cmd == "approve":
            print(json.dumps(approve(args.id), sort_keys=True, allow_nan=False))
        elif args.cmd == "show":
            eid = _check_eid(args.id)
            st = load().get(eid)
            if st is None:
                raise WindowExceptionError(f"no such exception: {eid}")
            print(json.dumps(st, sort_keys=True, allow_nan=False))
        else:
            for st in sorted(load().values(), key=lambda s: s["expires_epoch"]):
                print(_show(st))
    except KeyboardInterrupt:
        print("ade-window-exception: interrupted", file=sys.stderr)
        return 130
    except WindowExceptionError as exc:
        print(f"ade-window-exception: {_sanitize_text(str(exc))}", file=sys.stderr)
        return 1
    except (OverflowError, RecursionError) as exc:
        detail = _sanitize_text(str(exc))
        suffix = f": {detail}" if detail else ""
        print(f"ade-window-exception: invalid numeric or nested input ({type(exc).__name__}){suffix}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
