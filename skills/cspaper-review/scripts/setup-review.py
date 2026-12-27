#!/usr/bin/env python3
"""Collect the Scholar7 key without echoing it, then notify the requesting agent."""

from __future__ import annotations

import argparse
import errno
from functools import lru_cache
import json
import math
import os
from pathlib import Path
import re
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import time
from typing import Any, NoReturn
from uuid import UUID

def _candidate_lib_dirs() -> list[str]:
    dirs: list[str] = [_LIB_DIR]
    skill_dir = Path(__file__).resolve().parents[1]
    marker = skill_dir / ".skill-everywhere"
    try:
        if marker.is_file() and not marker.is_symlink():
            first_line = marker.read_text(encoding="utf-8", errors="ignore").splitlines()[0].strip()
            if first_line.startswith("source="):
                src_raw = first_line[len("source="):].strip()
                if src_raw:
                    src_lib = Path(src_raw).resolve().parents[1] / "lib"
                    dirs.append(str(src_lib))
    except (OSError, IndexError):
        pass
    ade_root = os.environ.get("ADE_ROOT", "").strip()
    if ade_root and os.path.isabs(ade_root):
        dirs.append(str(Path(ade_root) / "lib"))
    return dirs


def _fallback_sanitize_diagnostic(
    text: object,
    *,
    max_len: int | None = 512,
    single_line: bool = True,
) -> str:
    """Minimal fallback sanitizer when copied outside the repository without lib/ade_diag_redact.py."""
    if isinstance(max_len, bool) or (max_len is not None and not isinstance(max_len, int)):
        raise TypeError("max_len must be an int or None")
    s = text.decode("utf-8", errors="replace") if isinstance(text, (bytes, bytearray)) else str(text)
    s = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", s)
    s = s.replace("\r\n", "\n").replace("\r", "\n")
    s = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069\ud800-\udfff]", "", s)
    s = re.sub(r"(?i)([a-z][a-z0-9+.-]*://)[^/\s@]+@", r"\1[REDACTED]@", s)
    s = re.sub(r"(?i)(Bearer\s+)[^\s\"']+", r"\1[REDACTED]", s)
    s = re.sub(r"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{16,}|sk-[A-Za-z0-9_-]{16,})", "[REDACTED]", s)
    s = re.sub(r"(?i)((?:token|secret|password|api[-_]?key)\s*[:=]\s*)[^\s,;\"']+", r"\1[REDACTED]", s)
    if single_line:
        s = re.sub(r"\s+", " ", s).strip()
    if max_len is not None and len(s) > max_len:
        s = s[: max(0, max_len - 3)] + "..." if max_len >= 3 else s[:max_len]
    return s


_LIB_DIR = str(Path(__file__).resolve().parents[3] / "lib")
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)

try:
    from ade_diag_redact import (
        DEFAULT_MAX_LEN as MAX_DIAGNOSTIC_LEN,
        REDACTED as _REDACT,
        sanitize_diagnostic as _shared_sanitize_diagnostic,
    )
except ImportError:
    MAX_DIAGNOSTIC_LEN = 512
    _REDACT = "[REDACTED]"
    _shared_sanitize_diagnostic = _fallback_sanitize_diagnostic  # type: ignore[assignment]
    for _cand in _candidate_lib_dirs():
        if _cand != _LIB_DIR and Path(_cand, "ade_diag_redact.py").is_file():
            if _cand not in sys.path:
                sys.path.insert(0, _cand)
            try:
                from ade_diag_redact import (
                    DEFAULT_MAX_LEN as MAX_DIAGNOSTIC_LEN,
                    REDACTED as _REDACT,
                    sanitize_diagnostic as _shared_sanitize_diagnostic,
                )
                break
            except ImportError:
                pass

SECRET = "CSPAPER_API_KEY"
DESCRIPTION = "CSPaper Scholar7 personal API key for manuscript review"
REASON = "enroll the CSPaper manuscript review key"
COLLECTOR_RELPATH = Path("src/sudo-secretspec/skills/sudo-secretspec/scripts/secrets-collect.py")
URLS = (
    "CSPaper personal API key: https://cspaper.org/platform/settings",
    "arXiv author registration: https://arxiv.org/user/register",
    "arXiv author sign-in: https://arxiv.org/user",
    "arXiv endorsement: https://info.arxiv.org/help/endorsement.html",
)

MAX_HOME_LEN = 4096
MAX_PATH_LEN = 4096
MAX_UUID_LEN = 64
MAX_COLLECTOR_BYTES = 2 * 1024 * 1024
MAX_OUTPUT_BYTES = 1024 * 1024
MAX_JSON_BYTES = 1024 * 1024
MAX_JSON_INT_DIGITS = 1000
VERIFY_TIMEOUT_SECONDS = 30.0
COLLECTOR_TIMEOUT_SECONDS = 300.0
NOTIFY_TIMEOUT_SECONDS = 30.0
_REAP_WAIT_SECONDS = 2.0
_VALID_RECEIPT_STATUSES = ("queued", "sent", "completed")
_STRIPPED_PASEO_ENV = ("PASEO_AGENT_ID", "PASEO_AGENT_CWD", "PASEO_WORKSPACE_ID", SECRET)


def _join(*parts: str) -> str:
    return "".join(parts)


_BIDI_CODEPOINTS = frozenset(
    {
        0x061C,
        0x200E,
        0x200F,
        0x202A,
        0x202B,
        0x202C,
        0x202D,
        0x202E,
        0x2066,
        0x2067,
        0x2068,
        0x2069,
    }
)
_ZERO_WIDTH_CODEPOINTS = frozenset({0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF})

_SENSITIVE_SINGLE_TOKENS = frozenset(
    {
        _join("to", "ken"),
        _join("sec", "ret"),
        _join("pass", "word"),
        _join("pass", "wd"),
        _join("pass", "phrase"),
        _join("pa", "ss"),
        "pwd",
        _join("coo", "kie"),
        _join("api", "key"),
        _join("api", "token"),
        _join("auth", "token"),
        _join("access", "token"),
        _join("refresh", "token"),
        _join("id", "token"),
        _join("client", "secret"),
        _join("private", "key"),
        _join("secret", "key"),
        _join("signing", "key"),
        _join("creden", "tial"),
        _join("creden", "tials"),
        _join("bea", "rer"),
        _join("xauth", "token"),
        _join("xapi", "key"),
        _join("ovh", "application"),
        _join("ovh", "consumer"),
        _join("ovh", "signature"),
        _join("ovh", "token"),
        _join("ovh", "app", "key"),
        _join("ovh", "cons", "key"),
    }
)
_SENSITIVE_SUFFIX_PAIRS = frozenset(
    {
        ("api", "key"),
        ("access", "key"),
        ("auth", "key"),
        (_join("consu", "mer"), "key"),
        (_join("appli", "cation"), "key"),
        (_join("sec", "ret"), "key"),
        ("private", "key"),
        ("private", _join("m", "ac")),
        ("private", _join("ha", "sh")),
        ("signing", "key"),
        ("master", "key"),
        ("encryption", "key"),
        ("session", "key"),
        ("session", "id"),
        ("csrf", "token"),
        ("webhook", _join("sec", "ret")),
    }
)
_NON_SECRET_SUFFIXES = frozenset(
    {
        "count",
        "counts",
        "len",
        "length",
        "limit",
        "limits",
        "max",
        "min",
        "ttl",
        "timeout",
        "seconds",
        "ms",
        "type",
        "mode",
        "method",
        "name",
        "names",
        "path",
        "paths",
        "file",
        "files",
        "dir",
        "dirs",
        "policy",
        "budget",
        "window",
        "usage",
        "cost",
        "price",
        "error",
        "err",
        "msg",
        "message",
        "status",
        "code",
        "version",
        "format",
        "scheme",
        "enabled",
        "disabled",
        "required",
        "missing",
        "present",
        "found",
        "valid",
        "invalid",
        "expired",
        "rotated",
        "url",
        "uri",
        "endpoint",
        "header",
        "env",
        "var",
        "field",
        "column",
        "param",
        "index",
        "offset",
        "size",
        "bytes",
        "chars",
        "hint",
        "prefix",
        "suffix",
        "masked",
        "redacted",
        "timestamp",
    }
)
_CAMEL_BOUNDARY_RE = re.compile(r"([a-z0-9])([A-Z])")
_KEY_SPLIT_RE = re.compile(r"[_\-.]+")

_CSPAPER_KEY_RE = re.compile(r"(?<![A-Za-z0-9_])csp_live_[A-Za-z0-9_-]+")


def _has_unsafe_chars(text: str) -> bool:
    for ch in text:
        code = ord(ch)
        if code <= 0x1F or 0x7F <= code <= 0x9F or 0xD800 <= code <= 0xDFFF:
            return True
        if code in _BIDI_CODEPOINTS or code in _ZERO_WIDTH_CODEPOINTS:
            return True
    return False


def _has_path_unsafe_chars(text: str) -> bool:
    for ch in text:
        code = ord(ch)
        if code <= 0x1F or 0x7F <= code <= 0x9F or 0xD800 <= code <= 0xDFFF:
            return True
        if code in _BIDI_CODEPOINTS:
            return True
    return False


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


@lru_cache(maxsize=512)
def _is_sensitive_key(key: str) -> bool:
    if not key:
        return False
    norm = _CAMEL_BOUNDARY_RE.sub(r"\1_\2", key).lower()
    parts = [p for p in _KEY_SPLIT_RE.split(norm) if p]
    if not parts:
        return False
    last = parts[-1]
    if last in _NON_SECRET_SUFFIXES:
        return False
    if last in _SENSITIVE_SINGLE_TOKENS:
        return True
    if len(parts) >= 2 and (parts[-2], last) in _SENSITIVE_SUFFIX_PAIRS:
        return True
    if len(parts) >= 3 and parts[-3] == "ovh" and parts[-2] in ("app", "cons") and last == "key":
        return True
    return norm in _SENSITIVE_SINGLE_TOKENS


def sanitize_diagnostic(text: object, max_len: int | None = MAX_DIAGNOSTIC_LEN) -> str:
    """Delegate diagnostic redaction and sanitization to lib/ade_diag_redact.py."""
    cleaned = _shared_sanitize_diagnostic(text, max_len=max_len, single_line=True)
    return _CSPAPER_KEY_RE.sub(_REDACT, cleaned)


def _validate_path_str(raw: str, *, label: str, max_len: int = MAX_PATH_LEN, require_abs: bool = False) -> str:
    if not isinstance(raw, str) or not raw:
        raise ValueError(f"invalid {label}")
    if len(raw) > max_len or _has_path_unsafe_chars(raw):
        raise ValueError(f"invalid {label}")
    try:
        raw_bytes = raw.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ValueError(f"invalid {label}") from exc
    if len(raw_bytes) > max_len:
        raise ValueError(f"invalid {label}")
    if raw.startswith("-"):
        raise ValueError(f"invalid {label}")
    path = Path(raw)
    if ".." in path.parts:
        raise ValueError(f"invalid {label}")
    if require_abs and not path.is_absolute():
        raise ValueError(f"invalid {label}")
    return raw


def _safe_home() -> Path:
    env_home = os.environ.get("HOME")
    if env_home is None:
        raise ValueError("HOME is not set")
    validated = _validate_path_str(env_home, label="HOME", max_len=MAX_HOME_LEN, require_abs=True)
    return Path(validated)


def _read_regular_bytes(path: Path | str, max_bytes: int = MAX_COLLECTOR_BYTES) -> bytes:
    raw = _validate_path_str(os.fspath(path), label="path")
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(raw, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError("path must not be a symlink") from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("path must be a regular file")
        if st.st_size > max_bytes:
            raise ValueError(f"file exceeds {max_bytes} bytes")
        chunks: list[bytes] = []
        total = 0
        while total <= max_bytes:
            chunk = os.read(fd, min(65536, max_bytes + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > max_bytes:
            raise ValueError(f"file exceeds {max_bytes} bytes")
    finally:
        os.close(fd)
    return b"".join(chunks)


def _verify_regular_file(path: Path | str, max_bytes: int = MAX_COLLECTOR_BYTES) -> Path:
    raw = _validate_path_str(os.fspath(path), label="collector path", require_abs=True)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(raw, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError("collector must not be a symlink") from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("collector must be a regular file")
        if st.st_size > max_bytes:
            raise ValueError("collector exceeds maximum allowed size")
    finally:
        os.close(fd)
    return Path(raw)


def _resolve_executable(name: str) -> str | None:
    found = shutil.which(name)
    if not found:
        return None
    try:
        validated = _validate_path_str(found, label=name, require_abs=True)
        st = os.stat(validated)
    except (OSError, ValueError):
        return None
    if not stat.S_ISREG(st.st_mode) or not os.access(validated, os.X_OK):
        return None
    return validated


def _parse_int_strict(raw: str) -> int:
    digits = raw[1:] if raw.startswith(("-", "+")) else raw
    if len(digits) > MAX_JSON_INT_DIGITS:
        raise ValueError("JSON integer exceeds maximum digit count")
    return int(raw)


def _parse_float_strict(raw: str) -> float:
    if len(raw) > MAX_JSON_INT_DIGITS:
        raise ValueError("JSON number exceeds maximum length")
    val = float(raw)
    if not math.isfinite(val):
        raise ValueError("JSON number must be finite")
    return val


def _reject_json_constant(raw: str) -> Any:
    raise ValueError(f"non-standard JSON constant {sanitize_diagnostic(raw, max_len=32)!r} is not allowed")


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if _has_unsafe_chars(key):
            raise ValueError("JSON object key contains forbidden characters")
        if key in out:
            raise ValueError("duplicate key in JSON object")
        out[key] = value
    return out


MAX_JSON_DEPTH = 64


def _check_json_depth(text: str, max_depth: int = MAX_JSON_DEPTH) -> None:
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
            if depth > max_depth:
                raise ValueError("JSON nesting depth exceeded")
        elif ch in "}]":
            if depth > 0:
                depth -= 1


def _load_json_strict(text: str, max_bytes: int = MAX_JSON_BYTES) -> Any:
    if not isinstance(text, str):
        raise ValueError("JSON input must be text")
    if len(text) > max_bytes or len(text.encode("utf-8", errors="strict")) > max_bytes:
        raise ValueError(f"JSON input exceeds {max_bytes} bytes")
    _check_json_depth(text)
    try:
        return json.loads(
            text,
            object_pairs_hook=_no_duplicate_keys,
            parse_int=_parse_int_strict,
            parse_float=_parse_float_strict,
            parse_constant=_reject_json_constant,
        )
    except RecursionError as exc:
        raise ValueError("JSON nesting depth exceeded") from exc


def _parse_uuid_arg(raw: str) -> UUID:
    if not isinstance(raw, str) or not raw or len(raw) > MAX_UUID_LEN or _has_unsafe_chars(raw):
        raise argparse.ArgumentTypeError("invalid UUID")
    if raw.startswith("-"):
        raise argparse.ArgumentTypeError("invalid UUID")
    try:
        parsed = UUID(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("invalid UUID") from exc
    if str(parsed) != raw.lower():
        raise argparse.ArgumentTypeError("invalid UUID")
    return parsed


def _reap_process(proc: subprocess.Popen[bytes], *, start_new_session: bool) -> None:
    if proc.poll() is None:
        try:
            if start_new_session and hasattr(os, "killpg"):
                os.killpg(proc.pid, signal.SIGKILL)
            else:
                proc.kill()
        except (OSError, ProcessLookupError):
            pass
    try:
        proc.wait(timeout=_REAP_WAIT_SECONDS)
    except subprocess.TimeoutExpired:
        pass


def _run_subprocess(
    cmd: list[str],
    *,
    env: dict[str, str] | None = None,
    timeout: float,
    capture_stdout: bool = False,
    capture_stderr: bool = False,
    interactive: bool = False,
    max_output_bytes: int = MAX_OUTPUT_BYTES,
) -> tuple[int, str, str, bool]:
    """Run a command with explicit timeout, bounded pipe reads, and process-group reap."""
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout must be positive and finite")
    # Interactive collector keeps controlling terminal for hidden key entry.
    start_new_session = not interactive
    stdin_arg = None if interactive else subprocess.DEVNULL
    stdout_arg = subprocess.PIPE if capture_stdout else (None if interactive else subprocess.DEVNULL)
    stderr_arg = subprocess.PIPE if capture_stderr else (None if interactive else subprocess.DEVNULL)
    proc = subprocess.Popen(
        cmd,
        env=env,
        stdin=stdin_arg,
        stdout=stdout_arg,
        stderr=stderr_arg,
        start_new_session=start_new_session,
        close_fds=True,
    )
    deadline = time.monotonic() + timeout
    buffers: dict[str, list[bytes]] = {"stdout": [], "stderr": []}
    totals = {"stdout": 0, "stderr": 0}
    truncated = False
    selector: selectors.BaseSelector | None = None
    try:
        if capture_stdout or capture_stderr:
            selector = selectors.DefaultSelector()
            if capture_stdout and proc.stdout is not None:
                os.set_blocking(proc.stdout.fileno(), False)
                selector.register(proc.stdout, selectors.EVENT_READ, data="stdout")
            if capture_stderr and proc.stderr is not None:
                os.set_blocking(proc.stderr.fileno(), False)
                selector.register(proc.stderr, selectors.EVENT_READ, data="stderr")
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(cmd, timeout)
                events = selector.select(timeout=min(remaining, 0.25))
                for key, _mask in events:
                    stream = key.fileobj
                    name = key.data
                    fd = key.fd
                    try:
                        chunk = os.read(fd, 65536)
                    except BlockingIOError:
                        continue
                    if not chunk:
                        selector.unregister(stream)
                        continue
                    remaining_budget = max_output_bytes + 1 - totals[name]
                    if remaining_budget > 0:
                        if len(chunk) > remaining_budget:
                            buffers[name].append(chunk[:remaining_budget])
                            totals[name] += remaining_budget
                            truncated = True
                        else:
                            buffers[name].append(chunk)
                            totals[name] += len(chunk)
                            if totals[name] > max_output_bytes:
                                truncated = True
                    else:
                        truncated = True
        remaining = deadline - time.monotonic()
        if remaining <= 0 and proc.poll() is None:
            raise subprocess.TimeoutExpired(cmd, timeout)
        returncode = proc.wait(timeout=max(0.0, remaining))
    except BaseException:
        _reap_process(proc, start_new_session=start_new_session)
        raise
    finally:
        if selector is not None:
            selector.close()
        if proc.stdout is not None:
            proc.stdout.close()
        if proc.stderr is not None:
            proc.stderr.close()
    stdout_text = b"".join(buffers["stdout"]).decode("utf-8", errors="replace")
    stderr_text = b"".join(buffers["stderr"]).decode("utf-8", errors="replace")
    return returncode, stdout_text, stderr_text, truncated


def _child_env(*strip_names: str) -> dict[str, str]:
    env = os.environ.copy()
    for name in strip_names:
        env.pop(name, None)
    return env


def _sanitize_receipt_value(value: Any) -> Any:
    if isinstance(value, str):
        return sanitize_diagnostic(value, max_len=MAX_DIAGNOSTIC_LEN)
    if isinstance(value, list):
        return [_sanitize_receipt_value(item) for item in value]
    if isinstance(value, dict):
        return {
            sanitize_diagnostic(k, max_len=128): (
                _REDACT if isinstance(k, str) and _is_sensitive_key(k) else _sanitize_receipt_value(v)
            )
            for k, v in value.items()
        }
    return value


def _validate_receipt(raw_stdout: str, *, truncated: bool) -> tuple[bool, str]:
    if truncated:
        return False, "Paseo notification output exceeded size limit."
    try:
        receipt = _load_json_strict(raw_stdout, max_bytes=MAX_OUTPUT_BYTES)
    except ValueError:
        return False, sanitize_diagnostic(raw_stdout)
    if not isinstance(receipt, dict):
        return False, sanitize_diagnostic(raw_stdout)
    resolved = receipt.get("agentId")
    status = receipt.get("status")
    valid_recipient = False
    if isinstance(resolved, str) and not _has_unsafe_chars(resolved) and len(resolved) <= MAX_UUID_LEN:
        try:
            valid_recipient = str(UUID(resolved)) == resolved
        except ValueError:
            valid_recipient = False
    valid_status = isinstance(status, str) and status in _VALID_RECEIPT_STATUSES
    sanitized = json.dumps(_sanitize_receipt_value(receipt))
    return valid_recipient and valid_status, sanitized


class _SanitizingArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        safe = sanitize_diagnostic(message)
        self.print_usage(sys.stderr)
        self.exit(2, f"{self.prog}: error: {safe}\n")


def verified(broker: str) -> bool:
    broker_path = _validate_path_str(broker, label="broker path")
    python_path = _validate_path_str(sys.executable, label="python executable")
    env = _child_env(SECRET)
    try:
        returncode, _stdout, stderr, _truncated = _run_subprocess(
            [
                broker_path,
                "run",
                "--reason",
                "verify CSPaper key enrollment",
                "--",
                python_path,
                "-I",
                "-c",
                'import os, re, sys; sys.exit(not bool(re.fullmatch(r"csp_live_[A-Za-z0-9_-]+", '
                'os.environ.get("CSPAPER_API_KEY", ""))))',
            ],
            env=env,
            timeout=VERIFY_TIMEOUT_SECONDS,
            capture_stderr=True,
        )
    except subprocess.TimeoutExpired:
        print("Timed out while verifying CSPaper key enrollment.", file=sys.stderr)
        return False
    except OSError as exc:
        print(f"Failed to run broker verification: {sanitize_diagnostic(exc)}", file=sys.stderr)
        return False
    if returncode != 0 and stderr:
        print(sanitize_diagnostic(stderr), file=sys.stderr)
    return returncode == 0


def main(argv: list[str] | None = None) -> int:
    try:
        parser = _SanitizingArgumentParser(description=__doc__)
        parser.add_argument("--notify-agent", type=_parse_uuid_arg, help="Paseo agent that requested enrollment")
        parser.add_argument("--links", action="store_true", help="print account links and exit")
        args = parser.parse_args(argv)
        print("\n".join(URLS), flush=True)
        if args.links:
            return 0
        if not sys.stdin.isatty():
            parser.error("run in an interactive terminal for hidden key entry")

        broker = _resolve_executable("sudo-secretspec")
        try:
            home = _safe_home()
            collector = _verify_regular_file(home / COLLECTOR_RELPATH)
            python_path = _validate_path_str(sys.executable, label="python executable")
        except (OSError, ValueError):
            parser.error("the installed sudo-secretspec client and its secrets-collect.py are required")
        if not broker:
            parser.error("the installed sudo-secretspec client and its secrets-collect.py are required")

        if not verified(broker):
            try:
                returncode, _stdout, _stderr, _truncated = _run_subprocess(
                    [
                        python_path,
                        "-I",
                        str(collector),
                        "--declare",
                        "--reason",
                        REASON,
                        "--secret",
                        f"{SECRET}={DESCRIPTION}",
                    ],
                    env=_child_env(SECRET),
                    timeout=COLLECTOR_TIMEOUT_SECONDS,
                    interactive=True,
                )
            except subprocess.TimeoutExpired:
                print("Timed out waiting for CSPaper key collection.", file=sys.stderr)
                return 1
            except OSError as exc:
                print(f"Failed to launch key collector: {sanitize_diagnostic(exc)}", file=sys.stderr)
                return 1
            if returncode:
                return returncode
            if not verified(broker):
                print("The broker did not return a key with CSPaper's documented csp_live_ prefix.", file=sys.stderr)
                return 1
        print("CSPaper key is present. Sign in to arXiv separately in your browser.")

        if args.notify_agent:
            paseo = _resolve_executable("paseo")
            if not paseo:
                print("Key is stored. The Paseo CLI is unavailable for notification.", file=sys.stderr)
                return 1
            target = str(args.notify_agent)
            try:
                returncode, stdout, stderr, truncated = _run_subprocess(
                    [
                        paseo,
                        "send",
                        "--no-wait",
                        "--json",
                        "--behavior",
                        "queue",
                        target,
                        "CSPAPER_API_KEY is enrolled in sudo-secretspec and its format was verified. "
                        "Continue the CSPaper review when ready.",
                    ],
                    env=_child_env(*_STRIPPED_PASEO_ENV),
                    timeout=NOTIFY_TIMEOUT_SECONDS,
                    capture_stdout=True,
                    capture_stderr=True,
                )
            except subprocess.TimeoutExpired:
                print("Key is stored. Timed out notifying the Paseo agent.", file=sys.stderr)
                return 1
            except OSError as exc:
                print(f"Key is stored. Failed to invoke Paseo CLI: {sanitize_diagnostic(exc)}", file=sys.stderr)
                return 1
            if stderr:
                print(sanitize_diagnostic(stderr), file=sys.stderr)
            valid_receipt, display = _validate_receipt(stdout, truncated=truncated)
            if display:
                print(display)
            if returncode in (0, 5) and valid_receipt:
                return 0
            return returncode or 1
        return 0
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
