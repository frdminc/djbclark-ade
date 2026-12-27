"""Shared safe file-I/O and strict JSON helpers for djbclark-ade."""

from __future__ import annotations

import contextlib
import errno
import json
import math
import os
import re
import secrets
import stat
from collections.abc import Iterator
from typing import Any

DEFAULT_MAX_READ_BYTES = 4 * 1024 * 1024
DEFAULT_MAX_JSON_BYTES = 4 * 1024 * 1024
DEFAULT_MAX_JSON_DEPTH = 64
DEFAULT_MAX_JSON_INT_DIGITS = 4300
DEFAULT_PRIVATE_MODE = 0o600
DEFAULT_DIR_MODE = 0o700

__all__ = [
    "AdeSafeIOError",
    "DEFAULT_DIR_MODE",
    "DEFAULT_MAX_JSON_BYTES",
    "DEFAULT_MAX_JSON_DEPTH",
    "DEFAULT_MAX_JSON_INT_DIGITS",
    "DEFAULT_MAX_READ_BYTES",
    "DEFAULT_PRIVATE_MODE",
    "NotRegularFileError",
    "SafeFileNotFoundError",
    "SafeIOOSError",
    "SafePathError",
    "SizeLimitError",
    "StrictJSONError",
    "atomic_write_bytes",
    "atomic_write_json",
    "atomic_write_text",
    "load_json_strict",
    "loads_json_strict",
    "open_dir_nofollow",
    "read_regular_bytes",
    "read_regular_text",
]

_READ_CHUNK_SIZE = 65_536
_TEMP_CREATE_ATTEMPTS = 32
_LONE_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_SAFE_STEM_RE = re.compile(r"[^A-Za-z0-9._-]+")
_SYMLINK_ERRNOS = frozenset(
    code
    for code in (errno.ELOOP, getattr(errno, "EMLINK", None))
    if code is not None
)
_NON_REGULAR_OPEN_ERRNOS = frozenset(
    code
    for code in (
        errno.EISDIR,
        errno.ENXIO,
        getattr(errno, "EOPNOTSUPP", None),
        getattr(errno, "ENOTSUP", None),
    )
    if code is not None
)
_DIR_FSYNC_IGNORED_ERRNOS = frozenset(
    code
    for code in (
        errno.EINVAL,
        errno.EBADF,
        errno.EROFS,
        getattr(errno, "EOPNOTSUPP", None),
        getattr(errno, "ENOTSUP", None),
    )
    if code is not None
)


class AdeSafeIOError(Exception):
    """Base error raised by `lib/ade_safe_io.py` helpers."""


class SafePathError(AdeSafeIOError):
    """Raised when a path is invalid, traverses unsafe components, or hits a symlink."""


class NotRegularFileError(AdeSafeIOError):
    """Raised when a target is not a regular file or fails ownership/mode/link invariants."""


class SizeLimitError(AdeSafeIOError):
    """Raised when a file or payload exceeds its configured byte limit."""


class StrictJSONError(AdeSafeIOError):
    """Raised when strict JSON decoding or serialization fails."""


class SafeIOOSError(AdeSafeIOError):
    """Raised when an underlying OS I/O operation fails."""

    def __init__(self, message: str, *, errno_code: int | None = None) -> None:
        super().__init__(message)
        self.errno = errno_code


class SafeFileNotFoundError(SafeIOOSError):
    """Raised when a target file or directory does not exist (`ENOENT`)."""


def _require_strict_int(value: object, name: str, *, minimum: int | None = None, maximum: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an int, not {type(value).__name__}")
    if minimum is not None and value < minimum:
        raise ValueError(f"{name} must be >= {minimum}, got {value}")
    if maximum is not None and value > maximum:
        raise ValueError(f"{name} must be <= {maximum}, got {value}")
    return value


def _require_nofollow_flag() -> int:
    flag = getattr(os, "O_NOFOLLOW", 0)
    if not flag:
        raise SafeIOOSError("O_NOFOLLOW is not supported on this platform")
    return flag


def _supports_dir_fd(*names: str) -> bool:
    supported = {getattr(fn, "__name__", "") for fn in os.supports_dir_fd}
    aliases = {"replace": "rename", "lstat": "stat"}
    return all((name in supported) or (aliases.get(name) in supported) for name in names)


def _validate_path_text(path: str | os.PathLike[str], *, label: str = "path") -> str:
    raw = os.fspath(path)
    if not isinstance(raw, str):
        raise TypeError(f"{label} must be str or PathLike[str], not {type(raw).__name__}")
    if not raw:
        raise SafePathError(f"{label} must not be empty")
    if "\x00" in raw:
        raise SafePathError(f"{label} must not contain NUL bytes")
    if _LONE_SURROGATE_RE.search(raw) is not None:
        raise SafePathError(f"{label} must not contain lone surrogates")
    return raw


def _validate_single_component(name: str, *, label: str = "filename") -> str:
    if name in ("", ".", ".."):
        raise SafePathError(f"{label} must be a single non-empty filename component")
    if "/" in name or (os.sep and os.sep in name) or (os.altsep and os.altsep in name):
        raise SafePathError(f"{label} must not contain path separators when dir_fd is set")
    return name


def _split_parent_and_leaf(raw: str, *, label: str = "path") -> tuple[str, str]:
    if raw.endswith("/") or (os.sep and raw.endswith(os.sep)) or (os.altsep and raw.endswith(os.altsep)):
        raise SafePathError(f"{label} must name a file, not a directory")
    parent_str, leaf = os.path.split(raw)
    _validate_single_component(leaf, label=label)
    return (parent_str if parent_str else "."), leaf


def _normalize_nofollow_dir_path(raw: str, *, label: str = "directory path") -> str:
    """Strip trailing separators and `/.` segments while rejecting trailing `..` components."""
    seps = "/"
    if os.sep and os.sep not in seps:
        seps += os.sep
    if os.altsep and os.altsep not in seps:
        seps += os.altsep

    cur = raw
    while True:
        stripped = cur.rstrip(seps)
        if not stripped:
            return "/"
        cur = stripped
        head, tail = os.path.split(cur)
        if tail == ".":
            if not head:
                return "."
            cur = head
            continue
        if tail == "..":
            raise SafePathError(f"{label} must not end with '..': {raw}")
        return cur


def _validate_dir_fd(dir_fd: int | None) -> int | None:
    if dir_fd is None:
        return None
    return _require_strict_int(dir_fd, "dir_fd", minimum=0)


def _wrap_open_error(exc: OSError, display: str, *, expecting_dir: bool = False) -> AdeSafeIOError:
    code = exc.errno
    if code in _SYMLINK_ERRNOS:
        return SafePathError(f"symlink refused: {display}")
    if code == errno.ENOENT:
        return SafeFileNotFoundError(f"path not found: {display}", errno_code=code)
    if expecting_dir and code == errno.ENOTDIR:
        return SafePathError(f"not a directory (or symlink refused): {display}")
    if not expecting_dir and code in _NON_REGULAR_OPEN_ERRNOS:
        return NotRegularFileError(f"not a regular file: {display}")
    detail = exc.strerror or type(exc).__name__
    return SafeIOOSError(f"cannot open {display}: {detail}", errno_code=code)


def _temp_name_for(leaf: str) -> str:
    cleaned = _SAFE_STEM_RE.sub("_", leaf).lstrip(".")[:32] or "file"
    return f".{cleaned}.{os.getpid()}.{secrets.token_hex(8)}.tmp"


def _fsync_dir_best_effort(dir_fd: int, display: str) -> None:
    try:
        os.fsync(dir_fd)
    except OSError as exc:
        if exc.errno in _DIR_FSYNC_IGNORED_ERRNOS:
            return
        detail = exc.strerror or type(exc).__name__
        raise SafeIOOSError(f"failed to fsync parent directory of {display}: {detail}", errno_code=exc.errno) from exc


def _check_existing_target(
    target: str,
    *,
    dir_fd: int | None,
    display: str,
    refuse_existing_symlink: bool,
) -> None:
    try:
        st = os.lstat(target, dir_fd=dir_fd) if dir_fd is not None else os.lstat(target)
    except FileNotFoundError:
        return
    except OSError as exc:
        detail = exc.strerror or type(exc).__name__
        raise SafeIOOSError(f"cannot stat target {display}: {detail}", errno_code=exc.errno) from exc
    if stat.S_ISLNK(st.st_mode):
        if refuse_existing_symlink:
            raise SafePathError(f"refusing to overwrite symlink: {display}")
        return
    if stat.S_ISDIR(st.st_mode):
        raise NotRegularFileError(f"cannot overwrite directory with file: {display}")
    if not stat.S_ISREG(st.st_mode):
        raise NotRegularFileError(f"refusing to overwrite non-regular file: {display}")


def _find_missing_parent_components(parent: str) -> tuple[str, list[str]]:
    probe = parent.rstrip("/") or ("/" if parent.startswith("/") else ".")
    missing: list[str] = []
    while True:
        try:
            os.lstat(probe)
            break
        except FileNotFoundError:
            head, tail = os.path.split(probe)
            if not tail or head == probe:
                break
            missing.append(tail)
            if head:
                probe = head.rstrip("/") or ("/" if head.startswith("/") else ".")
            else:
                probe = "."
        except OSError as exc:
            raise _wrap_open_error(exc, probe, expecting_dir=True) from exc
    missing.reverse()
    return probe, missing


def _create_parents_no_dir_fd(parent: str, *, mode: int, display: str) -> None:
    probe, missing = _find_missing_parent_components(parent)
    cur = probe
    for part in missing:
        if part == ".":
            continue
        if part == "..":
            raise SafePathError(f"unsafe parent traversal component in {display}")
        cur = os.path.join(cur, part)
        created = False
        try:
            os.mkdir(cur, mode)
            created = True
        except FileExistsError:
            pass
        except OSError as exc:
            detail = exc.strerror or type(exc).__name__
            raise SafeIOOSError(f"cannot create parent directory for {display}: {detail}", errno_code=exc.errno) from exc
        if created:
            try:
                os.chmod(cur, mode)
            except OSError as exc:
                detail = exc.strerror or type(exc).__name__
                raise SafeIOOSError(
                    f"cannot set permissions on parent directory for {display}: {detail}",
                    errno_code=exc.errno,
                ) from exc


def _open_parent_dir_fd(
    parent: str,
    *,
    nofollow: bool,
    create: bool,
    mode: int,
    display: str,
) -> int:
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    nofollow_flag = _require_nofollow_flag()

    if not create:
        target_parent = _normalize_nofollow_dir_path(parent, label="parent directory") if nofollow else parent
        flags = dir_flags | (nofollow_flag if nofollow else 0)
        try:
            fd = os.open(target_parent, flags)
        except OSError as exc:
            raise _wrap_open_error(exc, parent, expecting_dir=True) from exc
        try:
            st = os.fstat(fd)
            if not stat.S_ISDIR(st.st_mode):
                raise SafePathError(f"not a directory: {parent}")
        except BaseException:
            with contextlib.suppress(OSError):
                os.close(fd)
            raise
        return fd

    target_parent = _normalize_nofollow_dir_path(parent, label="parent directory") if nofollow else parent
    base_dir, missing = _find_missing_parent_components(target_parent)
    open_base = _normalize_nofollow_dir_path(base_dir, label="parent directory") if nofollow else base_dir
    base_flags = dir_flags | (nofollow_flag if nofollow else 0)
    try:
        cur_fd = os.open(open_base, base_flags)
    except OSError as exc:
        raise _wrap_open_error(exc, base_dir, expecting_dir=True) from exc

    try:
        st = os.fstat(cur_fd)
        if not stat.S_ISDIR(st.st_mode):
            raise SafePathError(f"not a directory: {base_dir}")

        step_flags = dir_flags | nofollow_flag
        cur_display = base_dir
        for part in missing:
            if part == ".":
                continue
            if part == "..":
                raise SafePathError(f"unsafe parent traversal component in {display}")
            cur_display = os.path.join(cur_display, part)
            created = False
            try:
                os.mkdir(part, mode, dir_fd=cur_fd)
                created = True
            except FileExistsError:
                pass
            except OSError as exc:
                detail = exc.strerror or type(exc).__name__
                raise SafeIOOSError(
                    f"cannot create parent directory for {display}: {detail}",
                    errno_code=exc.errno,
                ) from exc

            try:
                next_fd = os.open(part, step_flags, dir_fd=cur_fd)
            except OSError as exc:
                raise _wrap_open_error(exc, cur_display, expecting_dir=True) from exc

            try:
                try:
                    st_child = os.fstat(next_fd)
                except OSError as exc:
                    detail = exc.strerror or type(exc).__name__
                    raise SafeIOOSError(
                        f"cannot stat parent directory {cur_display}: {detail}",
                        errno_code=exc.errno,
                    ) from exc
                if not stat.S_ISDIR(st_child.st_mode):
                    raise SafePathError(f"not a directory: {cur_display}")
                if created:
                    try:
                        os.fchmod(next_fd, mode)
                    except OSError as exc:
                        detail = exc.strerror or type(exc).__name__
                        raise SafeIOOSError(
                            f"cannot set permissions on parent directory {cur_display}: {detail}",
                            errno_code=exc.errno,
                        ) from exc
            except BaseException:
                with contextlib.suppress(OSError):
                    os.close(next_fd)
                raise

            prev_fd = cur_fd
            cur_fd = next_fd
            with contextlib.suppress(OSError):
                os.close(prev_fd)
        return cur_fd
    except BaseException:
        with contextlib.suppress(OSError):
            os.close(cur_fd)
        raise


@contextlib.contextmanager
def open_dir_nofollow(
    path: str | os.PathLike[str],
    *,
    dir_fd: int | None = None,
    create: bool = False,
    mode: int = DEFAULT_DIR_MODE,
    require_owner: bool = False,
) -> Iterator[int]:
    """Open a directory descriptor with `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` and close it on exit.

    When `dir_fd` is set, `path` must be a single directory name component (no separators, `.`, or
    `..`). When `dir_fd` is `None`, trailing separators and trailing `/.` segments are stripped so
    `O_NOFOLLOW` applies to the directory component itself, while trailing `..` components are
    rejected with `SafePathError` (never lexically normalized).
    """
    checked_dir_fd = _validate_dir_fd(dir_fd)
    checked_mode = _require_strict_int(mode, "mode", minimum=0, maximum=0o777)
    raw = _validate_path_text(path, label="directory path")
    if checked_dir_fd is not None:
        if not _supports_dir_fd("open"):
            raise SafeIOOSError("dir_fd is not supported on this platform")
        if create and not _supports_dir_fd("mkdir"):
            raise SafeIOOSError("mkdir with dir_fd is not supported on this platform")
        open_target = _validate_single_component(raw, label="directory name")
    else:
        open_target = _normalize_nofollow_dir_path(raw, label="directory path")

    if create:
        try:
            if checked_dir_fd is not None:
                os.mkdir(open_target, checked_mode, dir_fd=checked_dir_fd)
            else:
                os.mkdir(open_target, checked_mode)
        except FileExistsError:
            pass
        except OSError as exc:
            raise _wrap_open_error(exc, raw, expecting_dir=True) from exc

    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | _require_nofollow_flag() | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = (
            os.open(open_target, flags, dir_fd=checked_dir_fd)
            if checked_dir_fd is not None
            else os.open(open_target, flags)
        )
    except OSError as exc:
        raise _wrap_open_error(exc, raw, expecting_dir=True) from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):
            raise SafePathError(f"not a directory: {raw}")
        if require_owner and hasattr(os, "geteuid") and st.st_uid != os.geteuid():
            raise SafePathError(f"directory owner mismatch: {raw}")
        yield fd
    finally:
        with contextlib.suppress(OSError):
            os.close(fd)


def read_regular_bytes(
    path: str | os.PathLike[str],
    *,
    max_bytes: int = DEFAULT_MAX_READ_BYTES,
    dir_fd: int | None = None,
    nofollow_parent: bool = False,
    require_owner: bool = False,
    require_single_link: bool = False,
    require_private_mode: bool = False,
) -> bytes:
    """Read a regular file up to `max_bytes` using `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`."""
    limit = _require_strict_int(max_bytes, "max_bytes", minimum=0)
    checked_dir_fd = _validate_dir_fd(dir_fd)
    raw = _validate_path_text(path, label="path")
    flags = (
        os.O_RDONLY
        | _require_nofollow_flag()
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )

    owned_parent_fd: int | None = None
    open_target = raw
    effective_dir_fd = checked_dir_fd
    if checked_dir_fd is not None:
        if not _supports_dir_fd("open"):
            raise SafeIOOSError("dir_fd is not supported on this platform")
        open_target = _validate_single_component(raw, label="filename")
    elif nofollow_parent:
        if not _supports_dir_fd("open"):
            raise SafeIOOSError("nofollow_parent requires dir_fd support on this platform")
        parent_str, leaf = _split_parent_and_leaf(raw, label="path")
        owned_parent_fd = _open_parent_dir_fd(
            parent_str,
            nofollow=True,
            create=False,
            mode=DEFAULT_DIR_MODE,
            display=raw,
        )
        open_target = leaf
        effective_dir_fd = owned_parent_fd

    fd = -1
    try:
        try:
            fd = (
                os.open(open_target, flags, dir_fd=effective_dir_fd)
                if effective_dir_fd is not None
                else os.open(open_target, flags)
            )
        except OSError as exc:
            raise _wrap_open_error(exc, raw, expecting_dir=False) from exc
    finally:
        if owned_parent_fd is not None:
            with contextlib.suppress(OSError):
                os.close(owned_parent_fd)

    try:
        try:
            st = os.fstat(fd)
        except OSError as exc:
            detail = exc.strerror or type(exc).__name__
            raise SafeIOOSError(f"cannot stat {raw}: {detail}", errno_code=exc.errno) from exc
        if not stat.S_ISREG(st.st_mode):
            raise NotRegularFileError(f"not a regular file: {raw}")
        if require_owner and hasattr(os, "geteuid") and st.st_uid != os.geteuid():
            raise NotRegularFileError(f"file owner mismatch: {raw}")
        if require_single_link and st.st_nlink != 1:
            raise NotRegularFileError(f"hard-linked file refused (nlink={st.st_nlink}): {raw}")
        if require_private_mode and (stat.S_IMODE(st.st_mode) & 0o077) != 0:
            raise NotRegularFileError(f"file permissions too broad ({stat.S_IMODE(st.st_mode):04o}): {raw}")
        if st.st_size > limit:
            raise SizeLimitError(f"file exceeds {limit} byte limit: {raw}")

        chunks: list[bytes] = []
        total = 0
        while True:
            to_read = min(_READ_CHUNK_SIZE, limit + 1 - total)
            try:
                chunk = os.read(fd, to_read)
            except OSError as exc:
                detail = exc.strerror or type(exc).__name__
                raise SafeIOOSError(f"failed reading {raw}: {detail}", errno_code=exc.errno) from exc
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > limit:
                raise SizeLimitError(f"file exceeds {limit} byte limit: {raw}")
        return b"".join(chunks)
    finally:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)


def read_regular_text(
    path: str | os.PathLike[str],
    *,
    max_bytes: int = DEFAULT_MAX_READ_BYTES,
    encoding: str = "utf-8",
    errors: str = "strict",
    dir_fd: int | None = None,
    nofollow_parent: bool = False,
    require_owner: bool = False,
    require_single_link: bool = False,
    require_private_mode: bool = False,
) -> str:
    """Read a bounded regular file with `O_NOFOLLOW` and decode it as text."""
    data = read_regular_bytes(
        path,
        max_bytes=max_bytes,
        dir_fd=dir_fd,
        nofollow_parent=nofollow_parent,
        require_owner=require_owner,
        require_single_link=require_single_link,
        require_private_mode=require_private_mode,
    )
    try:
        return data.decode(encoding, errors=errors)
    except UnicodeDecodeError as exc:
        raise AdeSafeIOError(f"failed to decode {os.fspath(path)} as {encoding}: {exc.reason}") from exc


def atomic_write_bytes(
    path: str | os.PathLike[str],
    data: bytes | bytearray | memoryview,
    *,
    mode: int = DEFAULT_PRIVATE_MODE,
    dir_fd: int | None = None,
    create_parents: bool = False,
    parent_mode: int = DEFAULT_DIR_MODE,
    nofollow_parent: bool = False,
    refuse_existing_symlink: bool = True,
    fsync_dir: bool = True,
) -> None:
    """Atomically write `data` via an `O_CREAT | O_EXCL` temp file, `fchmod`, `fsync`, and `os.replace`."""
    if isinstance(data, memoryview):
        try:
            write_buf: bytes | bytearray | memoryview = data if data.c_contiguous else data.tobytes()
        except ValueError as exc:
            raise ValueError("data memoryview is released") from exc
    elif isinstance(data, (bytes, bytearray)):
        write_buf = data
    else:
        raise TypeError(f"data must be bytes-like, not {type(data).__name__}")
    checked_mode = _require_strict_int(mode, "mode", minimum=0, maximum=0o777)
    checked_parent_mode = _require_strict_int(parent_mode, "parent_mode", minimum=0, maximum=0o777)
    checked_dir_fd = _validate_dir_fd(dir_fd)
    raw = _validate_path_text(path, label="path")
    nofollow_flag = _require_nofollow_flag()

    dir_fd_supported = (
        _supports_dir_fd("open", "lstat", "replace", "unlink", "mkdir")
        if (create_parents and checked_dir_fd is None)
        else _supports_dir_fd("open", "lstat", "replace", "unlink")
    )
    owned_parent_fd: int | None = None
    active_dir_fd: int | None = None
    parent_str = ""
    leaf = ""

    if checked_dir_fd is not None:
        if not dir_fd_supported:
            raise SafeIOOSError("dir_fd atomic write is not supported on this platform")
        leaf = _validate_single_component(raw, label="filename")
        active_dir_fd = checked_dir_fd
    else:
        parent_str, leaf = _split_parent_and_leaf(raw, label="path")
        if dir_fd_supported:
            owned_parent_fd = _open_parent_dir_fd(
                parent_str,
                nofollow=nofollow_parent,
                create=create_parents,
                mode=checked_parent_mode,
                display=raw,
            )
            active_dir_fd = owned_parent_fd
        else:
            if nofollow_parent:
                raise SafeIOOSError("nofollow_parent requires dir_fd support on this platform")
            if create_parents:
                _create_parents_no_dir_fd(parent_str, mode=checked_parent_mode, display=raw)

    target_name = leaf if active_dir_fd is not None else raw
    fd = -1
    tmp_target: str | None = None
    replaced = False

    try:
        _check_existing_target(
            target_name,
            dir_fd=active_dir_fd,
            display=raw,
            refuse_existing_symlink=refuse_existing_symlink,
        )

        create_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow_flag | getattr(os, "O_CLOEXEC", 0)
        for _ in range(_TEMP_CREATE_ATTEMPTS):
            cand = _temp_name_for(leaf)
            cand_target = cand if active_dir_fd is not None else os.path.join(parent_str, cand)
            try:
                fd = (
                    os.open(cand_target, create_flags, checked_mode, dir_fd=active_dir_fd)
                    if active_dir_fd is not None
                    else os.open(cand_target, create_flags, checked_mode)
                )
                tmp_target = cand_target
                break
            except FileExistsError:
                continue
            except OSError as exc:
                if exc.errno == errno.ENOENT:
                    raise SafeFileNotFoundError(
                        f"parent directory not found for {raw}",
                        errno_code=exc.errno,
                    ) from exc
                detail = exc.strerror or type(exc).__name__
                raise SafeIOOSError(f"cannot create temp file for {raw}: {detail}", errno_code=exc.errno) from exc
        if fd < 0 or tmp_target is None:
            raise SafeIOOSError(f"unable to allocate unique temp file for {raw}")

        try:
            os.fchmod(fd, checked_mode)
            with memoryview(write_buf).cast("B") as view:
                written = 0
                while written < len(view):
                    n = os.write(fd, view[written:])
                    if n <= 0:
                        raise SafeIOOSError(f"short write while writing {raw}")
                    written += n
            os.fsync(fd)
        except OSError as exc:
            detail = exc.strerror or type(exc).__name__
            raise SafeIOOSError(f"failed writing temp file for {raw}: {detail}", errno_code=exc.errno) from exc

        close_fd = fd
        fd = -1
        try:
            os.close(close_fd)
        except OSError as exc:
            detail = exc.strerror or type(exc).__name__
            raise SafeIOOSError(f"failed closing temp file for {raw}: {detail}", errno_code=exc.errno) from exc

        _check_existing_target(
            target_name,
            dir_fd=active_dir_fd,
            display=raw,
            refuse_existing_symlink=refuse_existing_symlink,
        )

        try:
            if active_dir_fd is not None:
                os.replace(tmp_target, target_name, src_dir_fd=active_dir_fd, dst_dir_fd=active_dir_fd)
            else:
                os.replace(tmp_target, target_name)
        except OSError as exc:
            detail = exc.strerror or type(exc).__name__
            raise SafeIOOSError(f"failed replacing {raw}: {detail}", errno_code=exc.errno) from exc
        replaced = True

        if fsync_dir and active_dir_fd is not None:
            _fsync_dir_best_effort(active_dir_fd, raw)
    finally:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)
        if tmp_target is not None and not replaced:
            with contextlib.suppress(OSError):
                if active_dir_fd is not None:
                    os.unlink(tmp_target, dir_fd=active_dir_fd)
                else:
                    os.unlink(tmp_target)
        if owned_parent_fd is not None:
            with contextlib.suppress(OSError):
                os.close(owned_parent_fd)


def atomic_write_text(
    path: str | os.PathLike[str],
    text: str,
    *,
    mode: int = DEFAULT_PRIVATE_MODE,
    encoding: str = "utf-8",
    errors: str = "strict",
    dir_fd: int | None = None,
    create_parents: bool = False,
    parent_mode: int = DEFAULT_DIR_MODE,
    nofollow_parent: bool = False,
    refuse_existing_symlink: bool = True,
    fsync_dir: bool = True,
) -> None:
    """Encode `text` and atomically write it using `atomic_write_bytes`."""
    if not isinstance(text, str):
        raise TypeError(f"text must be str, not {type(text).__name__}")
    try:
        encoded = text.encode(encoding, errors=errors)
    except UnicodeEncodeError as exc:
        raise AdeSafeIOError(f"failed to encode text as {encoding}: {exc.reason}") from exc
    atomic_write_bytes(
        path,
        encoded,
        mode=mode,
        dir_fd=dir_fd,
        create_parents=create_parents,
        parent_mode=parent_mode,
        nofollow_parent=nofollow_parent,
        refuse_existing_symlink=refuse_existing_symlink,
        fsync_dir=fsync_dir,
    )


def atomic_write_json(
    path: str | os.PathLike[str],
    payload: Any,
    *,
    mode: int = DEFAULT_PRIVATE_MODE,
    indent: int | None = 2,
    sort_keys: bool = True,
    ensure_ascii: bool = True,
    trailing_newline: bool = True,
    max_bytes: int | None = None,
    dir_fd: int | None = None,
    create_parents: bool = False,
    parent_mode: int = DEFAULT_DIR_MODE,
    nofollow_parent: bool = False,
    refuse_existing_symlink: bool = True,
    fsync_dir: bool = True,
) -> None:
    """Serialize `payload` as strict JSON (`allow_nan=False`, rejecting colliding keys) and write atomically."""
    limit = _require_strict_int(max_bytes, "max_bytes", minimum=0) if max_bytes is not None else None
    try:
        rendered = json.dumps(
            payload,
            indent=indent,
            sort_keys=sort_keys,
            ensure_ascii=ensure_ascii,
            allow_nan=False,
        )
    except (TypeError, ValueError, OverflowError, RecursionError) as exc:
        raise StrictJSONError(f"cannot serialize strict JSON: {type(exc).__name__}") from exc
    _validate_strict_json_payload(payload, check_key_collisions=True)
    if trailing_newline:
        rendered += "\n"
    try:
        encoded = rendered.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise StrictJSONError(f"cannot UTF-8 encode JSON: {exc.reason}") from exc
    if limit is not None and len(encoded) > limit:
        raise SizeLimitError(f"serialized JSON exceeds {limit} byte limit")
    atomic_write_bytes(
        path,
        encoded,
        mode=mode,
        dir_fd=dir_fd,
        create_parents=create_parents,
        parent_mode=parent_mode,
        nofollow_parent=nofollow_parent,
        refuse_existing_symlink=refuse_existing_symlink,
        fsync_dir=fsync_dir,
    )


def _check_json_depth(text: str, max_depth: int) -> None:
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
        elif ch == "{" or ch == "[":
            depth += 1
            if depth > max_depth:
                raise StrictJSONError(f"JSON nesting depth exceeds {max_depth}")
        elif (ch == "}" or ch == "]") and depth > 0:
            depth -= 1


def _serialize_json_key(key: Any) -> str:
    if type(key) is str:
        return key
    if isinstance(key, str):
        return str.__getitem__(key, slice(None))
    if key is True:
        return "true"
    if key is False:
        return "false"
    if key is None:
        return "null"
    if isinstance(key, float):
        return float.__repr__(key)
    if isinstance(key, int):
        return int.__repr__(key)
    raise StrictJSONError(f"cannot serialize strict JSON key: {type(key).__name__}")


def _validate_strict_json_payload(obj: Any, *, check_key_collisions: bool = False) -> None:
    stack: list[Any] = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            if _LONE_SURROGATE_RE.search(cur) is not None:
                raise StrictJSONError("lone UTF-16 surrogate rejected in JSON string")
        elif isinstance(cur, dict):
            check_dups = check_key_collisions and any(type(key) is not str for key in cur)
            seen_keys: set[str] | None = set() if check_dups else None
            for key, value in cur.items():
                if seen_keys is not None:
                    serialized_key = _serialize_json_key(key)
                    if serialized_key in seen_keys:
                        raise StrictJSONError("duplicate JSON object key rejected after serialization")
                    seen_keys.add(serialized_key)
                    if isinstance(key, str) and _LONE_SURROGATE_RE.search(serialized_key) is not None:
                        raise StrictJSONError("lone UTF-16 surrogate rejected in JSON key")
                elif isinstance(key, str) and _LONE_SURROGATE_RE.search(key) is not None:
                    raise StrictJSONError("lone UTF-16 surrogate rejected in JSON key")
                stack.append(value)
        elif isinstance(cur, (list, tuple)):
            stack.extend(cur)


def loads_json_strict(
    raw: str | bytes | bytearray | memoryview,
    *,
    max_bytes: int = DEFAULT_MAX_JSON_BYTES,
    max_depth: int = DEFAULT_MAX_JSON_DEPTH,
    max_int_digits: int = DEFAULT_MAX_JSON_INT_DIGITS,
    reject_duplicate_keys: bool = True,
    reject_lone_surrogates: bool = True,
    reject_bom: bool = True,
    expect_object: bool = False,
) -> Any:
    """Parse JSON strictly, rejecting NaN/Infinity, duplicate keys, oversized inputs, and deep nesting."""
    limit = _require_strict_int(max_bytes, "max_bytes", minimum=0)
    depth_limit = _require_strict_int(max_depth, "max_depth", minimum=1)
    digit_limit = _require_strict_int(max_int_digits, "max_int_digits", minimum=1)

    if isinstance(raw, (bytes, bytearray, memoryview)):
        try:
            byte_len = raw.nbytes if isinstance(raw, memoryview) else len(raw)
        except ValueError as exc:
            raise StrictJSONError("invalid bytes buffer in JSON input") from exc
        if byte_len > limit:
            raise SizeLimitError(f"JSON input exceeds {limit} byte limit")
        raw_bytes = raw.tobytes() if isinstance(raw, memoryview) else bytes(raw)
        try:
            text = raw_bytes.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise StrictJSONError(f"invalid UTF-8 in JSON input: {exc.reason}") from exc
    elif isinstance(raw, str):
        if len(raw) > limit:
            raise SizeLimitError(f"JSON input exceeds {limit} byte limit")
        try:
            encoded_len = len(raw.encode("utf-8", errors="strict"))
        except UnicodeEncodeError as exc:
            raise StrictJSONError(f"invalid UTF-8 in JSON input: {exc.reason}") from exc
        if encoded_len > limit:
            raise SizeLimitError(f"JSON input exceeds {limit} byte limit")
        text = raw
    else:
        raise TypeError(f"raw must be str or bytes-like, not {type(raw).__name__}")

    if text.startswith("\ufeff"):
        if reject_bom:
            raise StrictJSONError("UTF-8 BOM rejected in strict JSON")
        text = text[1:]

    _check_json_depth(text, depth_limit)

    def _reject_constant(token: str) -> Any:
        raise StrictJSONError(f"non-standard JSON constant rejected: {token!r}")

    def _parse_int(token: str) -> int:
        digits = token[1:] if token.startswith(("-", "+")) else token
        if len(digits) > digit_limit:
            raise StrictJSONError(f"JSON integer exceeds {digit_limit} digit limit")
        return int(token)

    def _parse_float(token: str) -> float:
        if len(token) > digit_limit:
            raise StrictJSONError(f"JSON number exceeds {digit_limit} character limit")
        value = float(token)
        if not math.isfinite(value):
            raise StrictJSONError("non-finite JSON number rejected")
        return value

    def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key, value in pairs:
            if key in out:
                raise StrictJSONError("duplicate JSON object key rejected")
            out[key] = value
        return out

    try:
        parsed = json.loads(
            text,
            parse_constant=_reject_constant,
            parse_int=_parse_int,
            parse_float=_parse_float,
            object_pairs_hook=_no_duplicate_keys if reject_duplicate_keys else None,
        )
    except StrictJSONError:
        raise
    except json.JSONDecodeError as exc:
        raise StrictJSONError(f"invalid JSON: {exc.msg} (line {exc.lineno} column {exc.colno})") from exc
    except (ValueError, RecursionError) as exc:
        raise StrictJSONError(f"invalid JSON: {type(exc).__name__}") from exc

    if reject_lone_surrogates:
        _validate_strict_json_payload(parsed, check_key_collisions=False)
    if expect_object and not isinstance(parsed, dict):
        raise StrictJSONError(f"expected top-level JSON object, got {type(parsed).__name__}")
    return parsed


def load_json_strict(
    path: str | os.PathLike[str],
    *,
    max_bytes: int = DEFAULT_MAX_JSON_BYTES,
    max_depth: int = DEFAULT_MAX_JSON_DEPTH,
    max_int_digits: int = DEFAULT_MAX_JSON_INT_DIGITS,
    reject_duplicate_keys: bool = True,
    reject_lone_surrogates: bool = True,
    reject_bom: bool = True,
    expect_object: bool = False,
    dir_fd: int | None = None,
    nofollow_parent: bool = False,
    require_owner: bool = False,
    require_single_link: bool = False,
    require_private_mode: bool = False,
) -> Any:
    """Read a bounded regular file with `O_NOFOLLOW` and parse it with `loads_json_strict`."""
    data = read_regular_bytes(
        path,
        max_bytes=max_bytes,
        dir_fd=dir_fd,
        nofollow_parent=nofollow_parent,
        require_owner=require_owner,
        require_single_link=require_single_link,
        require_private_mode=require_private_mode,
    )
    return loads_json_strict(
        data,
        max_bytes=max_bytes,
        max_depth=max_depth,
        max_int_digits=max_int_digits,
        reject_duplicate_keys=reject_duplicate_keys,
        reject_lone_surrogates=reject_lone_surrogates,
        reject_bom=reject_bom,
        expect_object=expect_object,
    )
