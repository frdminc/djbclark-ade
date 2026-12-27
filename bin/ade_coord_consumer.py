#!/usr/bin/env python3
"""Managed-consumer hop: retain only this consumer's credential and safe runtime env."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
import json
import os
from pathlib import Path
import re
import sys
from typing import NoReturn, TextIO
import unicodedata

_LIB_DIR = str(Path(__file__).resolve().parents[1] / "lib")
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)

from ade_diag_redact import (
    DEFAULT_MAX_LEN as DEFAULT_MAX_DIAG_CHARS,
    REDACTED as REDACTION,
    sanitize_diagnostic as _shared_sanitize_diagnostic,
)

ALLOWED_ENV: frozenset[str] = frozenset(
    {
        "PATH",
        "HOME",
        "XDG_CONFIG_HOME",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TMPDIR",
        "TMP",
        "TEMP",
        "ADE_NATS_URL",
        "ADE_NATS_TOKEN",
    }
)
TARGET_URL_ENV = "ADE_COORD_TARGET_URL"
NATS_URL_ENV = "ADE_NATS_URL"
NATS_TOKEN_ENV = "ADE_NATS_TOKEN"

_INVALID_ENV_CHAR_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\ud800-\udfff]")
_INVALID_UNICODE_CATS: frozenset[str] = frozenset({"Cf", "Zl", "Zp"})


def sanitize_diagnostic(raw: object, max_len: int | None = None) -> str:
    """Return a single-line, ANSI/BiDi/control-stripped, secret-redacted diagnostic string."""
    return _shared_sanitize_diagnostic(raw, max_len=max_len, single_line=True)


def _has_invalid_env_char(value: str) -> bool:
    if _INVALID_ENV_CHAR_RE.search(value) is not None:
        return True
    if value.isascii():
        return False
    return any(unicodedata.category(ch) in _INVALID_UNICODE_CATS for ch in value)


def _has_invalid_secret_or_url_char(value: str) -> bool:
    return _has_invalid_env_char(value)


def _is_valid_token(value: object) -> bool:
    return (
        isinstance(value, str)
        and bool(value.strip())
        and not _has_invalid_secret_or_url_char(value)
    )


def _validate_url(name: str, value: object) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a string")
    if _has_invalid_secret_or_url_char(value) or any(ch.isspace() for ch in value):
        raise ValueError(f"{name} must not contain NUL, control characters, or whitespace")
    return value


def build_env(environ: Mapping[str, str] | None = None) -> dict[str, str]:
    """Return the filtered, validated child environment for the managed consumer."""
    src: Mapping[str, object] = os.environ if environ is None else environ
    env: dict[str, str] = {}
    for key in ALLOWED_ENV:
        if key not in src or key in (NATS_TOKEN_ENV, NATS_URL_ENV):
            continue
        value = src[key]
        if isinstance(value, str) and not _has_invalid_env_char(value):
            env[key] = value

    token = src.get(NATS_TOKEN_ENV)
    if _is_valid_token(token) and isinstance(token, str):
        env[NATS_TOKEN_ENV] = token

    raw_url = src.get(NATS_URL_ENV)
    validated_url: str | None = None
    if raw_url is not None and raw_url != "":
        validated_url = _validate_url(NATS_URL_ENV, raw_url)

    raw_target = src.get(TARGET_URL_ENV)
    validated_target: str | None = None
    if raw_target is not None and raw_target != "":
        validated_target = _validate_url(TARGET_URL_ENV, raw_target)

    if validated_target is not None:
        env[NATS_URL_ENV] = validated_target
    elif validated_url is not None:
        env[NATS_URL_ENV] = validated_url

    return env


def _emit_json_error(
    stream: TextIO,
    code: str,
    message: str | None = None,
) -> None:
    error: dict[str, str] = {"code": code}
    if message is not None:
        error["message"] = message
    stream.write(json.dumps({"ok": False, "error": error}, allow_nan=False) + "\n")


def _validate_argv(argv: object) -> list[str] | None:
    if isinstance(argv, (str, bytes)) or not isinstance(argv, Sequence):
        return None
    cmd = list(argv)
    if not cmd:
        return None
    first = cmd[0]
    if not isinstance(first, str) or not first.strip() or _has_invalid_env_char(first):
        return None
    for arg in cmd:
        if not isinstance(arg, str) or "\x00" in arg or any(0xD800 <= ord(ch) <= 0xDFFF for ch in arg):
            return None
    return cmd


def _scrub_known_values(message: str, secrets: Sequence[str]) -> str:
    for secret in secrets:
        if len(secret) >= 4 and secret in message:
            message = message.replace(secret, REDACTION)
    return message


def main(
    argv: Sequence[str] | None = None,
    environ: Mapping[str, str] | None = None,
    exec_fn: Callable[[str, list[str], dict[str, str]], NoReturn] | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    """Validate inputs, build the minimal env, and exec the target command."""
    out = sys.stdout if stdout is None else stdout
    err = sys.stderr if stderr is None else stderr
    src_env = os.environ if environ is None else environ
    cmd_in = sys.argv[1:] if argv is None else argv
    runner = os.execvpe if exec_fn is None else exec_fn

    try:
        env = build_env(src_env)
    except ValueError as exc:
        _emit_json_error(out, "INVALID_NATS_URL", sanitize_diagnostic(str(exc), max_len=DEFAULT_MAX_DIAG_CHARS))
        return 1

    if not env.get(NATS_TOKEN_ENV):
        _emit_json_error(out, "MANAGED_CREDENTIAL_MISSING")
        return 1

    cmd = _validate_argv(cmd_in)
    if cmd is None:
        err.write("error: invalid command arguments\n")
        return 2

    known_secrets = [
        val
        for val in (
            env.get(NATS_TOKEN_ENV, ""),
            env.get(NATS_URL_ENV, ""),
            src_env.get(TARGET_URL_ENV, "") if isinstance(src_env.get(TARGET_URL_ENV), str) else "",
        )
        if val
    ]

    try:
        runner(cmd[0], cmd, env)
    except FileNotFoundError as exc:
        raw_msg = exc.strerror if exc.strerror else f"{type(exc).__name__}: {exc}"
        msg = sanitize_diagnostic(_scrub_known_values(raw_msg, known_secrets), max_len=DEFAULT_MAX_DIAG_CHARS)
        _emit_json_error(out, "EXEC_FAILED", msg)
        return 127
    except PermissionError as exc:
        raw_msg = exc.strerror if exc.strerror else f"{type(exc).__name__}: {exc}"
        msg = sanitize_diagnostic(_scrub_known_values(raw_msg, known_secrets), max_len=DEFAULT_MAX_DIAG_CHARS)
        _emit_json_error(out, "EXEC_FAILED", msg)
        return 126
    except (OSError, ValueError) as exc:
        raw_msg = exc.strerror if isinstance(exc, OSError) and exc.strerror else f"{type(exc).__name__}: {exc}"
        msg = sanitize_diagnostic(_scrub_known_values(raw_msg, known_secrets), max_len=DEFAULT_MAX_DIAG_CHARS)
        _emit_json_error(out, "EXEC_FAILED", msg)
        return 126
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        raise SystemExit(130) from None
