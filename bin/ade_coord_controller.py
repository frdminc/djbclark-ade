#!/usr/bin/env python3
"""One bounded machine inbox pass. Scheduling belongs to optional plugin/controller."""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import sys
from types import ModuleType
from typing import Any
import unicodedata

_LIB_DIR = str(Path(__file__).resolve().parents[1] / "lib")
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)

from ade_diag_redact import sanitize_diagnostic as _shared_sanitize_diagnostic

MAX_HOME_LEN = 4096
MAX_PATH_ENV_LEN = 4096
MAX_ROLE_LEN = 128
MAX_MODULE_BYTES = 1_048_576
MAX_OUTPUT_BYTES = 1_048_576
MAX_ERROR_BYTES = 512
_READ_CHUNK_BYTES = 65_536

_ROLE_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}\Z")
_ENV_PATH_VARS = (
    "ADE_COORD_CONFIG",
    "ADE_COORD_ENROLLMENT_MARKER",
    "ADE_COORD_BUNDLE_ROOT",
)
# Reject control (Cc), format/bidi (Cf), surrogate (Cs), and line/paragraph separator (Zl/Zp) code points.
_BAD_INPUT_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})

_COORD_CACHE: ModuleType | None = None


class _ControllerArgumentParser(argparse.ArgumentParser):
    """ArgumentParser that sanitizes stderr diagnostics before exiting."""

    def error(self, message: str) -> None:
        safe = sanitize_diagnostic(message, max_bytes=MAX_ERROR_BYTES, single_line=True)
        _write_stderr(f"{self.prog}: error: {safe}\n")
        self.exit(2)


def sanitize_diagnostic(
    text: str,
    *,
    max_bytes: int = MAX_ERROR_BYTES,
    single_line: bool = False,
) -> str:
    """Delegate diagnostic redaction to shared linear-time `lib/ade_diag_redact.py`."""
    return _shared_sanitize_diagnostic(text, max_len=None, max_bytes=max_bytes, single_line=single_line)


def _has_bad_input_char(value: str) -> bool:
    return any(unicodedata.category(ch) in _BAD_INPUT_CATEGORIES for ch in value)


def _validate_clean_str(value: str, *, max_len: int) -> bool:
    """Reject empty, oversized (chars or UTF-8 bytes), control, bidi, or surrogate strings."""
    if not value or len(value) > max_len:
        return False
    if _has_bad_input_char(value):
        return False
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return len(encoded) <= max_len


def validate_environment(env: dict[str, str] | None = None) -> None:
    """Validate HOME and ADE_COORD_* path env vars before importing or running controller logic."""
    source = os.environ if env is None else env
    if "HOME" in source:
        home = source["HOME"]
        if not _validate_clean_str(home, max_len=MAX_HOME_LEN):
            raise ValueError("INVALID_HOME")
    for name in _ENV_PATH_VARS:
        val = source.get(name)
        if val is None or val == "":
            continue
        if not _validate_clean_str(val, max_len=MAX_PATH_ENV_LEN):
            raise ValueError("INVALID_ENV")


def validate_role(role: str) -> str:
    """Validate a role identifier against length, control/bidi/surrogate, and token rules."""
    if not _validate_clean_str(role, max_len=MAX_ROLE_LEN) or not _ROLE_RE.fullmatch(role):
        raise ValueError("INVALID_ROLE")
    return role


def _safe_read_bytes(path: Path, *, max_bytes: int) -> bytes:
    """Read a regular, owned, non-world-writable, non-symlink file with bounded O_NONBLOCK I/O."""
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError("sibling module is not a regular file")
        if st.st_uid not in (0, os.geteuid()) or (st.st_mode & 0o002) != 0:
            raise OSError("sibling module permissions untrusted")
        if st.st_size > max_bytes:
            raise OSError("sibling module exceeds size bound")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, _READ_CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise OSError("sibling module exceeds size bound")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _coord() -> ModuleType:
    """Load only our trusted absolute sibling; valid after temporary -I paths restore."""
    global _COORD_CACHE
    path = Path(__file__).resolve().with_name("ade_coord.py")
    name = "ade_coord"
    found = sys.modules.get(name)
    if found is not None and getattr(found, "__file__", None):
        if Path(found.__file__).resolve() == path:
            _COORD_CACHE = found
            return found
    key = name if found is None else "_ade_coord_" + str(path)
    if key in sys.modules:
        _COORD_CACHE = sys.modules[key]
        return sys.modules[key]
    raw = _safe_read_bytes(path, max_bytes=MAX_MODULE_BYTES)
    spec = importlib.util.spec_from_file_location(key, path)
    if spec is None:
        raise ImportError("cannot construct spec for sibling ade_coord.py")
    module = importlib.util.module_from_spec(spec)
    module.__file__ = str(path)
    module.__package__ = ""
    module.__spec__ = spec
    sys.modules[key] = module
    try:
        code = compile(raw, str(path), "exec")
        exec(code, module.__dict__)
    except Exception:
        sys.modules.pop(key, None)
        raise
    _COORD_CACHE = module
    return module


def __getattr__(name: str) -> Any:
    if name in ("pump", "remember_enrollment", "CoordinationError"):
        return getattr(_coord(), name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def _write_json(payload: dict[str, Any]) -> bool:
    """Serialize payload strictly (no NaN, bounded bytes) and write one JSON line to stdout."""
    try:
        encoded = json.dumps(payload, allow_nan=False)
    except (TypeError, ValueError, RecursionError):
        encoded = json.dumps({"ok": False, "error": {"code": "INVALID_RESULT"}})
    if len(encoded.encode("utf-8")) > MAX_OUTPUT_BYTES:
        encoded = json.dumps({"ok": False, "error": {"code": "OUTPUT_TOO_LARGE"}})
    try:
        sys.stdout.write(encoded + "\n")
        sys.stdout.flush()
    except BrokenPipeError:
        return False
    return True


def _write_stderr(text: str) -> None:
    try:
        sys.stderr.write(text)
        sys.stderr.flush()
    except OSError:
        return


def _error_code_for(error: Exception, coord_error_cls: type[BaseException] | None) -> str:
    if coord_error_cls is not None and isinstance(error, coord_error_cls):
        cleaned = sanitize_diagnostic(str(error), max_bytes=MAX_ERROR_BYTES, single_line=True)
        return cleaned if cleaned else "UNKNOWN"
    return "UNKNOWN"


def main(argv: list[str] | None = None) -> int:
    parser = _ControllerArgumentParser(allow_abbrev=False)
    parser.add_argument("--role")
    parser.add_argument("--enroll", action="store_true")
    try:
        args = parser.parse_args(argv)
    except KeyboardInterrupt:
        return 130
    except SystemExit as exc:
        code = exc.code
        return code if isinstance(code, int) else 1

    coord_error_cls: type[BaseException] | None = None
    try:
        validate_environment()
        if args.enroll and args.role is not None:
            _write_json({"ok": False, "error": {"code": "CONFLICTING_ARGS"}})
            return 1
        role: str | None = None
        if not args.enroll:
            if args.role is None:
                _write_json({"ok": False, "error": {"code": "ROLE_REQUIRED"}})
                return 1
            role = validate_role(args.role)
        coord = _coord()
        coord_error_cls = coord.CoordinationError
        if args.enroll:
            result = coord.remember_enrollment()
        else:
            result = coord.pump(role)
        if not _write_json({"ok": True, "result": result}):
            return 0
        return 0
    except KeyboardInterrupt:
        return 130
    except ValueError as error:
        if coord_error_cls is not None and isinstance(error, coord_error_cls):
            code = _error_code_for(error, coord_error_cls)
        elif str(error) in ("INVALID_HOME", "INVALID_ENV", "INVALID_ROLE"):
            code = str(error)
        else:
            code = "UNKNOWN"
        _write_json({"ok": False, "error": {"code": code}})
        return 1
    except Exception as error:
        code = _error_code_for(error, coord_error_cls)
        _write_json({"ok": False, "error": {"code": code}})
        raise SystemExit(1) from error


if __name__ == "__main__":
    raise SystemExit(main())
