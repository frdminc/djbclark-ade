#!/usr/bin/env python3
"""Execute one bounded wake pass for a single role under admission.lock."""
from __future__ import annotations

import argparse
import errno
import importlib.util
import json
import math
import os
from pathlib import Path
import re
import stat
import sys
from typing import NoReturn
import unicodedata

_LIB_DIR = str(Path(__file__).resolve().parents[1] / "lib")
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)

from ade_diag_redact import sanitize_diagnostic as _shared_sanitize_diagnostic

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2
EXIT_INTERRUPTED = 130

MAX_PATH_LEN = 4096
MAX_HOME_LEN = 4096
MAX_ENV_LEN = 4096
MAX_DIAG_LEN = 1024
MAX_MODULE_BYTES = 2 * 1024 * 1024
MAX_JSON_BYTES = 1 * 1024 * 1024
MAX_JSON_DEPTH = 64
MAX_INT_DIGITS = 4300
MAX_OUTPUT_BYTES = 256 * 1024
MAX_READ_CHUNK = 65536

_ROLE_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}\Z")
_ERROR_CODE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}\Z")
_ASCII_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")
_TEXT_FORBIDDEN_CATS: frozenset[str] = frozenset({"Cc", "Cs", "Zl", "Zp"})
_PATH_FORBIDDEN_CATS: frozenset[str] = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})


class _WakeGuardError(ValueError):
    """Fail-closed guard error carrying an opaque diagnostic code."""

    def __init__(self, code: str) -> None:
        safe = code if _ERROR_CODE_RE.fullmatch(code) else "UNKNOWN"
        super().__init__(safe)
        self.code = safe


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _has_forbidden_chars(value: str, *, reject_cf: bool = True) -> bool:
    if value.isascii():
        return _ASCII_CTRL_RE.search(value) is not None
    cats = _PATH_FORBIDDEN_CATS if reject_cf else _TEXT_FORBIDDEN_CATS
    return any(unicodedata.category(ch) in cats for ch in value)


def _has_lone_surrogate(value: str) -> bool:
    if value.isascii():
        return False
    return any(unicodedata.category(ch) == "Cs" for ch in value)


def _sanitize_diag(raw: object, max_len: int | None = MAX_DIAG_LEN) -> str:
    """Sanitize diagnostic text via shared linear-time `ade_diag_redact`."""
    return _shared_sanitize_diagnostic(
        raw,
        max_len=max_len,
        max_bytes=max_len,
        single_line=True,
    )


class _SanitizingArgumentParser(argparse.ArgumentParser):
    """ArgumentParser that passes emitted diagnostics through `_sanitize_diag`."""

    def _print_message(self, message: str, file: object | None = None) -> None:
        if not message:
            return
        target = sys.stderr if file is None else file
        safe = _sanitize_diag(message)
        try:
            writer = getattr(target, "write", None)
            if callable(writer):
                writer(safe + ("\n" if not safe.endswith("\n") else ""))
            flush = getattr(target, "flush", None)
            if callable(flush):
                flush()
        except (BrokenPipeError, OSError):
            pass

    def error(self, message: str) -> NoReturn:
        self._print_message(f"{self.prog}: error: {message}", sys.stderr)
        raise SystemExit(EXIT_USAGE)


def _validate_bounded_str(
    value: object,
    *,
    max_len: int,
    code: str,
    require_abs: bool = False,
    reject_bidi: bool = True,
) -> str:
    if not isinstance(value, str) or not value:
        raise _WakeGuardError(code)
    if len(value) > max_len:
        raise _WakeGuardError(code)
    if _has_forbidden_chars(value, reject_cf=reject_bidi):
        raise _WakeGuardError(code)
    try:
        encoded = value.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        raise _WakeGuardError(code) from None
    if len(encoded) > max_len:
        raise _WakeGuardError(code)
    if require_abs and not os.path.isabs(value):
        raise _WakeGuardError(code)
    return value


def _validate_role(value: object) -> str:
    if not isinstance(value, str) or _has_forbidden_chars(value, reject_cf=True):
        raise _WakeGuardError("INVALID_ROLE")
    if _ROLE_RE.fullmatch(value) is None:
        raise _WakeGuardError("INVALID_ROLE")
    return value


def _validate_env() -> None:
    if "HOME" in os.environ:
        _validate_bounded_str(
            os.environ["HOME"],
            max_len=MAX_HOME_LEN,
            code="INVALID_HOME",
            require_abs=True,
        )
    for key, code in (
        ("ADE_COORD_CONFIG", "INVALID_CONFIG_PATH"),
        ("ADE_COORD_ENROLLMENT_MARKER", "INVALID_MARKER_PATH"),
        ("ADE_COORD_BUNDLE_ROOT", "INVALID_BUNDLE_PATH"),
        ("ADE_COORD_METRICS", "INVALID_METRICS_PATH"),
    ):
        val = os.environ.get(key)
        if val:
            _validate_bounded_str(val, max_len=MAX_PATH_LEN, code=code, require_abs=True)
    paseo_bin = os.environ.get("ADE_PASEO_BIN")
    if paseo_bin:
        _validate_bounded_str(
            paseo_bin, max_len=MAX_PATH_LEN, code="INVALID_PASEO_BIN", require_abs=False
        )
    agent_id = os.environ.get("PASEO_AGENT_ID")
    if agent_id:
        _validate_bounded_str(
            agent_id, max_len=MAX_ENV_LEN, code="INVALID_ENV", require_abs=False
        )


def _open_regular_nofollow_bytes(
    path: Path,
    *,
    max_bytes: int,
    error_code: str,
    check_trusted_mode: bool = True,
    anchor_dir: bool = True,
) -> bytes:
    """Open a regular file safely with O_NOFOLLOW | O_NONBLOCK, fstat checks, and bounded read."""
    path_str = str(path)
    _validate_bounded_str(path_str, max_len=MAX_PATH_LEN, code=error_code, require_abs=True)
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_nonblock = getattr(os, "O_NONBLOCK", 0)
    o_cloexec = getattr(os, "O_CLOEXEC", 0)
    o_directory = getattr(os, "O_DIRECTORY", 0)
    leaf_flags = os.O_RDONLY | o_nofollow | o_nonblock | o_cloexec
    euid = os.geteuid() if hasattr(os, "geteuid") else None

    dir_fd = -1
    fd = -1
    try:
        if anchor_dir:
            try:
                lst = os.lstat(path)
            except OSError:
                raise _WakeGuardError(error_code) from None
            if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode):
                raise _WakeGuardError(error_code)
            try:
                parent_real = path.parent.resolve(strict=True)
            except (OSError, RuntimeError):
                raise _WakeGuardError(error_code) from None
            dir_fd = os.open(parent_real, os.O_RDONLY | o_directory | o_nofollow | o_cloexec)
            dst = os.fstat(dir_fd)
            if not stat.S_ISDIR(dst.st_mode):
                raise _WakeGuardError(error_code)
            if check_trusted_mode and euid is not None:
                sticky = bool(dst.st_mode & stat.S_ISVTX)
                if not sticky and ((dst.st_mode & 0o022) != 0 or dst.st_uid not in (0, euid)):
                    raise _WakeGuardError(error_code)
            fd = os.open(path.name, leaf_flags, dir_fd=dir_fd)
        else:
            fd = os.open(path, leaf_flags)

        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise _WakeGuardError(error_code)
        if check_trusted_mode and euid is not None:
            if fst.st_uid not in (0, euid) or (fst.st_mode & 0o022) != 0:
                raise _WakeGuardError(error_code)
        if fst.st_size > max_bytes:
            raise _WakeGuardError(error_code)

        chunks: list[bytes] = []
        total = 0
        while True:
            try:
                chunk = os.read(fd, min(MAX_READ_CHUNK, max_bytes - total + 1))
            except InterruptedError:
                continue
            except OSError as exc:
                if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                    raise _WakeGuardError(error_code) from None
                raise _WakeGuardError(error_code) from None
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise _WakeGuardError(error_code)
            chunks.append(chunk)
        return b"".join(chunks)
    except _WakeGuardError:
        raise
    except OSError:
        raise _WakeGuardError(error_code) from None
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if dir_fd >= 0:
            try:
                os.close(dir_fd)
            except OSError:
                pass


def _check_json_depth(text: str, max_depth: int, error_code: str) -> None:
    """Iterative O(N) JSON nesting check to prevent RecursionError on Python 3.10+."""
    depth = 0
    in_str = False
    escape = False
    for ch in text:
        if in_str:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "{" or ch == "[":
            depth += 1
            if depth > max_depth:
                raise _WakeGuardError(error_code)
        elif ch == "}" or ch == "]":
            depth -= 1
            if depth < 0:
                raise _WakeGuardError(error_code)


def _parse_strict_json(
    raw: bytes,
    *,
    error_code: str,
    max_bytes: int = MAX_JSON_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
    max_int_digits: int = MAX_INT_DIGITS,
) -> object:
    """Strictly parse JSON with size, depth, digit-count, constant, and duplicate-key guards."""
    if len(raw) > max_bytes or b"\x00" in raw:
        raise _WakeGuardError(error_code)
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise _WakeGuardError(error_code) from None
    if text.startswith("\ufeff") or _has_lone_surrogate(text):
        raise _WakeGuardError(error_code)
    _check_json_depth(text, max_depth, error_code)

    def _parse_int(raw_num: str) -> int:
        digits = raw_num[1:] if raw_num.startswith("-") else raw_num
        if len(digits) > max_int_digits:
            raise ValueError("INT_TOO_LONG")
        return int(raw_num)

    def _parse_float(raw_num: str) -> float:
        if len(raw_num) > max_int_digits:
            raise ValueError("FLOAT_TOO_LONG")
        val = float(raw_num)
        if not math.isfinite(val):
            raise ValueError("NON_FINITE_FLOAT")
        return val

    def _reject_constant(_name: str) -> NoReturn:
        raise ValueError("INVALID_CONSTANT")

    def _no_dup_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
        obj: dict[str, object] = {}
        for key, value in pairs:
            if "\x00" in key or _has_lone_surrogate(key):
                raise ValueError("INVALID_KEY")
            if key in obj:
                raise ValueError("DUPLICATE_KEY")
            obj[key] = value
        return obj

    try:
        return json.loads(
            text,
            parse_int=_parse_int,
            parse_float=_parse_float,
            parse_constant=_reject_constant,
            object_pairs_hook=_no_dup_keys,
        )
    except (ValueError, RecursionError, TypeError):
        raise _WakeGuardError(error_code) from None


def _validate_roles_map(roles: object, error_code: str) -> None:
    if not isinstance(roles, dict):
        raise _WakeGuardError(error_code)
    for role_id, entry in roles.items():
        if not isinstance(role_id, str) or _ROLE_RE.fullmatch(role_id) is None:
            raise _WakeGuardError(error_code)
        if not isinstance(entry, dict):
            raise _WakeGuardError(error_code)
        if "wake" in entry and not isinstance(entry["wake"], bool):
            raise _WakeGuardError(error_code)
        if "ownership_epoch" in entry and not _is_strict_int(entry["ownership_epoch"]):
            raise _WakeGuardError(error_code)


def _prevalidate_coord_files() -> None:
    """Safely read and pre-validate enrollment marker, config, manifest, and registry JSON."""
    cfg_path_env = os.environ.get("ADE_COORD_CONFIG")
    marker_env = os.environ.get("ADE_COORD_ENROLLMENT_MARKER")
    cfg_path_str: str | None = cfg_path_env if cfg_path_env else None

    if not cfg_path_str:
        try:
            marker_path = Path(
                marker_env if marker_env else str(Path.home() / ".local/state/ade-coord/enrollment.json")
            )
        except (RuntimeError, KeyError, OSError):
            return
        try:
            os.lstat(marker_path)
        except FileNotFoundError:
            return
        except OSError:
            raise _WakeGuardError("ENROLLMENT_MARKER_INVALID") from None
        raw_marker = _open_regular_nofollow_bytes(
            marker_path,
            max_bytes=MAX_JSON_BYTES,
            error_code="ENROLLMENT_MARKER_INVALID",
            check_trusted_mode=True,
        )
        marker_obj = _parse_strict_json(raw_marker, error_code="ENROLLMENT_MARKER_INVALID")
        if not isinstance(marker_obj, dict):
            raise _WakeGuardError("ENROLLMENT_MARKER_INVALID")
        cfg_path_str = _validate_bounded_str(
            marker_obj.get("config"),
            max_len=MAX_PATH_LEN,
            code="ENROLLMENT_MARKER_INVALID",
            require_abs=True,
        )

    raw_cfg = _open_regular_nofollow_bytes(
        Path(cfg_path_str),
        max_bytes=MAX_JSON_BYTES,
        error_code="INVALID_ENROLLMENT_OR_GENERATION",
        check_trusted_mode=True,
    )
    cfg_obj = _parse_strict_json(raw_cfg, error_code="INVALID_ENROLLMENT_OR_GENERATION")
    if not isinstance(cfg_obj, dict):
        raise _WakeGuardError("INVALID_ENROLLMENT_OR_GENERATION")

    generation = _validate_bounded_str(
        cfg_obj.get("generation"),
        max_len=128,
        code="INVALID_ENROLLMENT_OR_GENERATION",
        reject_bidi=True,
    )
    manifest_str = _validate_bounded_str(
        cfg_obj.get("generation_manifest"),
        max_len=MAX_PATH_LEN,
        code="INVALID_ENROLLMENT_OR_GENERATION",
        require_abs=True,
    )
    state_dir_str = _validate_bounded_str(
        cfg_obj.get("state_dir"),
        max_len=MAX_PATH_LEN,
        code="INVALID_ENROLLMENT_OR_GENERATION",
        require_abs=True,
    )
    identity = cfg_obj.get("identity")
    if not isinstance(identity, dict) or set(identity.keys()) != {"host", "server"}:
        raise _WakeGuardError("INVALID_ENROLLMENT_OR_GENERATION")
    _validate_bounded_str(identity["host"], max_len=128, code="INVALID_ENROLLMENT_OR_GENERATION")
    _validate_bounded_str(identity["server"], max_len=128, code="INVALID_ENROLLMENT_OR_GENERATION")

    for section in ("roles", "claims", "aliases", "assignments"):
        if not isinstance(cfg_obj.get(section), dict):
            raise _WakeGuardError("INVALID_ENROLLMENT_OR_GENERATION")
    _validate_roles_map(cfg_obj["roles"], "INVALID_ENROLLMENT_OR_GENERATION")

    raw_manifest = _open_regular_nofollow_bytes(
        Path(manifest_str),
        max_bytes=MAX_JSON_BYTES,
        error_code="INVALID_ENROLLMENT_OR_GENERATION",
        check_trusted_mode=True,
    )
    manifest_obj = _parse_strict_json(raw_manifest, error_code="INVALID_ENROLLMENT_OR_GENERATION")
    if (
        not isinstance(manifest_obj, dict)
        or manifest_obj.get("generation") != generation
        or manifest_obj.get("reconciled") is not True
    ):
        raise _WakeGuardError("INVALID_ENROLLMENT_OR_GENERATION")

    reg_path = Path(state_dir_str) / "enrolled_registry.json"
    try:
        os.lstat(reg_path)
    except FileNotFoundError:
        return
    except OSError:
        raise _WakeGuardError("INVALID_ENROLLMENT_OR_GENERATION") from None
    raw_reg = _open_regular_nofollow_bytes(
        reg_path,
        max_bytes=MAX_JSON_BYTES,
        error_code="INVALID_ENROLLMENT_OR_GENERATION",
        check_trusted_mode=True,
    )
    reg_obj = _parse_strict_json(raw_reg, error_code="INVALID_ENROLLMENT_OR_GENERATION")
    if (
        not isinstance(reg_obj, dict)
        or not _is_strict_int(reg_obj.get("version"))
        or reg_obj.get("version") != 1
        or reg_obj.get("generation") != generation
        or not all(isinstance(reg_obj.get(k), dict) for k in ("roles", "aliases", "assignments", "claims"))
    ):
        raise _WakeGuardError("INVALID_ENROLLMENT_OR_GENERATION")
    _validate_roles_map(reg_obj["roles"], "INVALID_ENROLLMENT_OR_GENERATION")


def _coord():
    """Load sibling ade_coord.py safely via O_NOFOLLOW | O_NONBLOCK and bounded read."""
    try:
        path = Path(__file__).resolve(strict=True).with_name("ade_coord.py")
    except (OSError, RuntimeError):
        raise _WakeGuardError("COORD_LOAD_FAILED") from None
    name = "ade_coord"
    found = sys.modules.get(name)
    if found is not None:
        found_file = getattr(found, "__file__", None)
        if isinstance(found_file, str) and found_file and not _has_forbidden_chars(found_file, reject_cf=True):
            try:
                if Path(found_file).resolve(strict=False) == path:
                    return found
            except (OSError, RuntimeError, ValueError):
                pass
    raw = _open_regular_nofollow_bytes(
        path,
        max_bytes=MAX_MODULE_BYTES,
        error_code="COORD_LOAD_FAILED",
        check_trusted_mode=True,
    )
    if b"\x00" in raw:
        raise _WakeGuardError("COORD_LOAD_FAILED")
    try:
        source = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise _WakeGuardError("COORD_LOAD_FAILED") from None

    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None:
        raise _WakeGuardError("COORD_LOAD_FAILED")
    module = importlib.util.module_from_spec(spec)
    module.__file__ = str(path)
    sys.modules[name] = module
    try:
        code = compile(source, str(path), "exec")
        exec(code, module.__dict__)
    except (
        SyntaxError,
        ImportError,
        OSError,
        ValueError,
        TypeError,
        NameError,
        AttributeError,
        RuntimeError,
        LookupError,
        ArithmeticError,
        AssertionError,
        RecursionError,
        MemoryError,
    ):
        sys.modules.pop(name, None)
        raise _WakeGuardError("COORD_LOAD_FAILED") from None
    except BaseException:
        sys.modules.pop(name, None)
        raise
    return module


def _write_json_stdout(payload: dict[str, object]) -> bool:
    """Serialize bounded JSON line to stdout without leaking tracebacks."""
    try:
        line = json.dumps(payload, allow_nan=False, ensure_ascii=True)
    except (TypeError, ValueError):
        line = json.dumps({"ok": False, "error": {"code": "UNKNOWN"}}, ensure_ascii=True)
        try:
            sys.stdout.write(line + "\n")
            sys.stdout.flush()
        except (BrokenPipeError, OSError):
            pass
        return False
    if len(line.encode("utf-8")) > MAX_OUTPUT_BYTES:
        line = json.dumps({"ok": False, "error": {"code": "RESPONSE_TOO_LARGE"}}, ensure_ascii=True)
        try:
            sys.stdout.write(line + "\n")
            sys.stdout.flush()
        except (BrokenPipeError, OSError):
            pass
        return False
    try:
        sys.stdout.write(line + "\n")
        sys.stdout.flush()
        return True
    except (BrokenPipeError, OSError):
        return False


def main(argv: list[str] | None = None) -> int:
    parser = _SanitizingArgumentParser(description=__doc__)
    parser.add_argument("--role", required=True)
    coord = None
    try:
        args = parser.parse_args(argv)
        role = _validate_role(args.role)
        _validate_env()
        _prevalidate_coord_files()
        coord = _coord()
        cfg = coord.config()
        if not isinstance(cfg, dict) or not isinstance(cfg.get("roles"), dict) or role not in cfg["roles"]:
            raise coord.CoordinationError("ROLE_NOT_ENROLLED")
        wake_mod = coord._sibling("ade_coord_wake")
        res = wake_mod.wake(cfg, role)
        if not isinstance(res, dict):
            raise coord.CoordinationError("UNKNOWN")
        if res.get("status") == "deferred-busy":
            try:
                cur = coord.call("role get", {"role_id": role}, cfg=cfg)
                owner_agent = cur["record"]["owner"]["agent"]
                if (
                    isinstance(owner_agent, str)
                    and owner_agent
                    and len(owner_agent) <= MAX_ENV_LEN
                    and not _has_forbidden_chars(owner_agent, reject_cf=False)
                ):
                    res = {**res, "owner_agent": owner_agent}
            except Exception:  # noqa: BLE001 - the owner lookup is an optional annotation of the result
                pass
        return EXIT_OK if _write_json_stdout({"ok": True, "result": res}) else EXIT_ERROR
    except KeyboardInterrupt:
        _write_json_stdout({"ok": False, "error": {"code": "INTERRUPTED"}})
        return EXIT_INTERRUPTED
    except SystemExit as exc:
        if exc.code is None:
            return EXIT_OK
        if _is_strict_int(exc.code):
            return exc.code
        return EXIT_ERROR
    except _WakeGuardError as error:
        _write_json_stdout({"ok": False, "error": {"code": error.code}})
        return EXIT_ERROR
    except Exception as error:  # noqa: BLE001 - CLI boundary: every failure becomes an opaque JSON error code, never a traceback
        coord_err_cls = getattr(coord, "CoordinationError", None) if coord is not None else None
        raw_code = str(error) if coord_err_cls is not None and isinstance(error, coord_err_cls) else "UNKNOWN"
        code = raw_code if _ERROR_CODE_RE.fullmatch(raw_code) else "UNKNOWN"
        _write_json_stdout({"ok": False, "error": {"code": code}})
        return EXIT_ERROR


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        raise SystemExit(EXIT_INTERRUPTED) from None
