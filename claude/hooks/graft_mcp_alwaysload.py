#!/usr/bin/env python3
"""SessionStart: keep `alwaysLoad: true` on the graft entry in the project's
.mcp.json. graft's own SessionStart reconcile rewrites that entry to its stock
shape on every version upgrade (trailhq/Graft#118), which drops the flag and
puts the graft tools back behind ToolSearch. Only touches a file that already
has mcpServers.graft without the flag; silent otherwise."""
from __future__ import annotations

import errno
import io
import json
import os
import re
import secrets
import stat
import sys
import unicodedata
from collections.abc import Mapping
from typing import Any, NoReturn, TextIO

sys.dont_write_bytecode = True

MCP_FILENAME = ".mcp.json"
MAX_STDIN_BYTES = 1024 * 1024
MAX_MCP_JSON_BYTES = 4 * 1024 * 1024
MAX_JSON_DEPTH = 32
DEFAULT_FILE_MODE = 0o600
_MAX_TMP_ATTEMPTS = 16
_MAX_UPDATE_ATTEMPTS = 3

_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)

_ADDITIONAL_CONTEXT = (
    "[graft] restored alwaysLoad:true on mcpServers.graft in .mcp.json "
    "(a graft reconcile had dropped it); graft tools will load eagerly from the next session."
)


_JSON_OUT_RE = re.compile(r'["{}\[\]]')
_JSON_STR_RE = re.compile(r'["\\]')


def _check_json_depth(raw_text: str, max_depth: int = MAX_JSON_DEPTH) -> None:
    """Raise ValueError if JSON object/array nesting exceeds `max_depth`."""
    depth = 0
    pos = 0
    n = len(raw_text)
    in_str = False
    while pos < n:
        if in_str:
            m = _JSON_STR_RE.search(raw_text, pos)
            if m is None:
                return
            if m.group(0) == "\\":
                pos = m.end() + 1
            else:
                in_str = False
                pos = m.end()
            continue
        m = _JSON_OUT_RE.search(raw_text, pos)
        if m is None:
            return
        ch = m.group(0)
        pos = m.end()
        if ch == '"':
            in_str = True
        elif ch in ("{", "["):
            depth += 1
            if depth > max_depth:
                raise ValueError(f"JSON nesting exceeds max depth {max_depth}")
        elif depth > 0:
            depth -= 1


def _reject_json_constant(val: str) -> NoReturn:
    raise ValueError("invalid JSON constant")


def _strict_object_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key")
        obj[key] = value
    return obj


def _strict_json_loads(raw_text: str) -> Any:
    _check_json_depth(raw_text)
    return json.loads(
        raw_text,
        parse_constant=_reject_json_constant,
        object_pairs_hook=_strict_object_pairs_hook,
    )


def _read_bounded_stdin(stream: Any, max_bytes: int = MAX_STDIN_BYTES) -> str | None:
    if stream is None:
        return None
    try:
        buf = getattr(stream, "buffer", None) if isinstance(stream, io.TextIOWrapper) else None
        if buf is not None:
            raw: Any = buf.read(max_bytes + 1)
        else:
            raw = stream.read(max_bytes + 1)
    except (OSError, ValueError, TypeError):
        return None
    if isinstance(raw, (bytes, bytearray, memoryview)):
        raw_bytes = bytes(raw)
        if len(raw_bytes) > max_bytes:
            return None
        try:
            return raw_bytes.decode("utf-8")
        except UnicodeDecodeError:
            return None
    if isinstance(raw, str):
        if len(raw) > max_bytes:
            return None
        try:
            if len(raw.encode("utf-8")) > max_bytes:
                return None
        except UnicodeEncodeError:
            return None
        return raw
    return None


def _has_invalid_path_chars(path: str) -> bool:
    for ch in path:
        cp = ord(ch)
        if cp < 0x20 or cp == 0x7F:
            return True
        if unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Zl", "Zp"):
            return True
    return False


def _validate_root_path(raw: str, environ: Mapping[str, str], *, allow_tilde: bool = True) -> str | None:
    if not isinstance(raw, str) or not raw or not raw.strip():
        return None
    if _has_invalid_path_chars(raw):
        return None
    path = raw
    if path.startswith("~"):
        if not allow_tilde:
            return None
        if path != "~" and not path.startswith("~/"):
            return None
        home = environ.get("HOME")
        if (
            not isinstance(home, str)
            or not home
            or not home.strip()
            or _has_invalid_path_chars(home)
            or home.startswith("~")
            or not os.path.isabs(home)
        ):
            return None
        if path == "~":
            path = home
        else:
            rest = path[2:]
            if rest.startswith("/") or os.path.isabs(rest):
                return None
            norm_home = os.path.normpath(home)
            candidate = os.path.join(home, rest)
            norm_candidate = os.path.normpath(candidate)
            try:
                if os.path.commonpath([norm_home, norm_candidate]) != norm_home:
                    return None
            except ValueError:
                return None
            path = candidate
    try:
        os.fsencode(path)
    except (OSError, ValueError, UnicodeEncodeError):
        return None
    return path


def _resolve_project_root(data: dict[str, Any], environ: Mapping[str, str]) -> str | None:
    if "cwd" in data and data["cwd"] is not None:
        raw_cwd = data["cwd"]
        if not isinstance(raw_cwd, str):
            return None
        if raw_cwd != "":
            return _validate_root_path(raw_cwd, environ)

    raw_env = environ.get("CLAUDE_PROJECT_DIR")
    if raw_env is not None:
        if not isinstance(raw_env, str):
            return None
        if raw_env != "":
            return _validate_root_path(raw_env, environ)

    try:
        cwd = os.getcwd()
    except OSError:
        return None
    return _validate_root_path(cwd, environ, allow_tilde=False)


def _open_dir_pinned(root: str) -> int:
    dir_fd = os.open(root, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
    try:
        if not stat.S_ISDIR(os.fstat(dir_fd).st_mode):
            os.close(dir_fd)
            raise OSError(errno.ENOTDIR, "not a directory")
    except OSError:
        try:
            os.close(dir_fd)
        except OSError:
            pass
        raise
    return dir_fd


def _read_mcp_json_at(dir_fd: int) -> tuple[dict[str, Any], int, int, int] | None:
    """Read `.mcp.json` via pinned `dir_fd`, returning `(doc, dev, ino, mode)` or `None`."""
    fd = -1
    try:
        fd = os.open(
            MCP_FILENAME,
            os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC,
            dir_fd=dir_fd,
        )
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_MCP_JSON_BYTES:
            return None
        orig_dev = st.st_dev
        orig_ino = st.st_ino
        orig_mode = st.st_mode & 0o777
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw_bytes = fh.read(MAX_MCP_JSON_BYTES + 1)
        if len(raw_bytes) > MAX_MCP_JSON_BYTES:
            return None
        raw_text = raw_bytes.decode("utf-8")
        doc = _strict_json_loads(raw_text)
    except (OSError, ValueError, TypeError, RecursionError, UnicodeDecodeError):
        return None
    finally:
        if fd != -1:
            try:
                os.close(fd)
            except OSError:
                pass
    if not isinstance(doc, dict):
        return None
    return doc, orig_dev, orig_ino, orig_mode


def _verify_target_unchanged(dir_fd: int, orig_dev: int, orig_ino: int) -> bool:
    try:
        st = os.stat(MCP_FILENAME, dir_fd=dir_fd, follow_symlinks=False)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode) and st.st_dev == orig_dev and st.st_ino == orig_ino


def _is_regular_file_replaced(dir_fd: int, orig_dev: int, orig_ino: int) -> bool:
    """Return True only when `.mcp.json` is still a regular file with a new dev/ino."""
    try:
        st = os.stat(MCP_FILENAME, dir_fd=dir_fd, follow_symlinks=False)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode) and (st.st_dev != orig_dev or st.st_ino != orig_ino)


def _atomic_write_json_at(
    dir_fd: int,
    payload_bytes: bytes,
    orig_dev: int,
    orig_ino: int,
    mode: int | None,
) -> bool:
    if not _verify_target_unchanged(dir_fd, orig_dev, orig_ino):
        return False
    target_mode = (mode & 0o777) if mode is not None else DEFAULT_FILE_MODE
    tmp_name: str | None = None
    tmp_fd = -1
    for _ in range(_MAX_TMP_ATTEMPTS):
        candidate = f"{MCP_FILENAME}.{os.getpid()}.{secrets.token_hex(12)}.tmp"
        try:
            tmp_fd = os.open(
                candidate,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC,
                DEFAULT_FILE_MODE,
                dir_fd=dir_fd,
            )
            tmp_name = candidate
            break
        except FileExistsError:
            continue
    if tmp_fd == -1 or tmp_name is None:
        return False

    replaced = False
    try:
        with os.fdopen(tmp_fd, "wb") as fh:
            tmp_fd = -1
            fh.write(payload_bytes)
            fh.flush()
            os.fchmod(fh.fileno(), target_mode)
            os.fsync(fh.fileno())
        if not _verify_target_unchanged(dir_fd, orig_dev, orig_ino):
            return False
        os.replace(tmp_name, MCP_FILENAME, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        replaced = True
        try:
            os.fsync(dir_fd)
        except OSError:
            pass
        return True
    finally:
        if tmp_fd != -1:
            try:
                os.close(tmp_fd)
            except OSError:
                pass
        if not replaced:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass


def _run(stdin: Any, environ: Mapping[str, str], stdout: TextIO) -> int:
    raw_stdin = _read_bounded_stdin(stdin)
    if raw_stdin is None:
        return 0
    try:
        data = _strict_json_loads(raw_stdin)
    except (ValueError, TypeError, RecursionError):
        return 0
    if not isinstance(data, dict):
        return 0

    root = _resolve_project_root(data, environ)
    if root is None:
        return 0

    try:
        dir_fd = _open_dir_pinned(root)
    except OSError:
        return 0

    try:
        wrote = False
        for _ in range(_MAX_UPDATE_ATTEMPTS):
            loaded = _read_mcp_json_at(dir_fd)
            if loaded is None:
                return 0
            doc, orig_dev, orig_ino, orig_mode = loaded
            servers = doc.get("mcpServers")
            entry = servers.get("graft") if isinstance(servers, dict) else None
            if not isinstance(entry, dict) or entry.get("alwaysLoad") is True:
                return 0
            entry["alwaysLoad"] = True
            try:
                payload_bytes = (json.dumps(doc, indent=2, allow_nan=False) + "\n").encode("utf-8")
            except (ValueError, TypeError, RecursionError, UnicodeEncodeError):
                return 0
            if len(payload_bytes) > MAX_MCP_JSON_BYTES:
                return 0
            try:
                updated = _atomic_write_json_at(dir_fd, payload_bytes, orig_dev, orig_ino, orig_mode)
            except OSError:
                return 0
            if updated:
                wrote = True
                break
            if not _is_regular_file_replaced(dir_fd, orig_dev, orig_ino):
                return 0
        if not wrote:
            return 0
    finally:
        try:
            os.close(dir_fd)
        except OSError:
            pass

    output = json.dumps({
        "hookSpecificOutput": {
            "hookEventName": "SessionStart",
            "additionalContext": _ADDITIONAL_CONTEXT,
        }
    }) + "\n"
    try:
        stdout.write(output)
        stdout.flush()
    except (OSError, ValueError):
        return 0
    return 0


def main(
    stdin: Any = None,
    environ: Mapping[str, str] | None = None,
    stdout: TextIO | None = None,
) -> int:
    """SessionStart hook entry point (fail-open, exit 130 on KeyboardInterrupt)."""
    in_stream = sys.stdin if stdin is None else stdin
    env = os.environ if environ is None else environ
    out_stream = sys.stdout if stdout is None else stdout
    try:
        return _run(in_stream, env, out_stream)
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError, TypeError, RecursionError, UnicodeDecodeError):
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
