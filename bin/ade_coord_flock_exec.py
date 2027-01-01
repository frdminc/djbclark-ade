#!/usr/bin/env python3
"""Acquire an exclusive non-blocking flock on <state_dir>/daemon.lock and exec target daemon."""
from __future__ import annotations

import argparse
import errno
import fcntl
import os
from pathlib import Path
import stat
import sys
from typing import NoReturn
import unicodedata

EXIT_LOCKED = 75
MAX_PATH_LEN = 4096
MAX_HOME_LEN = 4096
LOCK_FILENAME = "daemon.lock"
MAX_LOCK_OPEN_ATTEMPTS = 3

def _write_stderr(message: str) -> None:
    try:
        sys.stderr.write(message + "\n")
    except OSError:
        pass


def _has_control_char(value: str) -> bool:
    for ch in value:
        code = ord(ch)
        if code < 0x20 or (0x7F <= code <= 0x9F) or (0xD800 <= code <= 0xDFFF):
            return True
        if unicodedata.category(ch) in ("Cf", "Zl", "Zp"):
            return True
    return False


class _ArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        _write_stderr("ade_coord_flock_exec: invalid arguments")
        raise SystemExit(2)


def _validate_home_env() -> bool:
    home = os.environ.get("HOME")
    if home is None:
        return True
    if _has_control_char(home) or len(home) > MAX_HOME_LEN:
        _write_stderr("ade_coord_flock_exec: invalid HOME environment value")
        return False
    try:
        home_bytes = home.encode("utf-8")
    except UnicodeEncodeError:
        _write_stderr("ade_coord_flock_exec: invalid HOME environment value")
        return False
    if len(home_bytes) > MAX_HOME_LEN:
        _write_stderr("ade_coord_flock_exec: invalid HOME environment value")
        return False
    return True


def _repair_unreadable_state_dir(state_dir: Path, dir_flags: int) -> int:
    """Restore owner permissions using a pinned Linux procfs descriptor only."""
    if sys.platform != "linux" or not hasattr(os, "O_PATH"):
        raise OSError(errno.ENOTSUP, "pinned directory repair unavailable")
    pin = os.open(state_dir, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        original = os.fstat(pin)
        if not stat.S_ISDIR(original.st_mode) or original.st_uid != os.geteuid():
            raise OSError(errno.ENOTDIR, "untrusted directory")
        # Linux O_PATH does not support fchmod(); use the pinned descriptor.
        os.chmod(f"/proc/self/fd/{pin}", 0o700)
        return _reopen_same_state_dir(state_dir, dir_flags, original)
    finally:
        os.close(pin)

def _reopen_same_state_dir(state_dir: Path, dir_flags: int, original: os.stat_result) -> int:
    dir_fd = os.open(state_dir, dir_flags)
    try:
        if not os.path.samestat(original, os.fstat(dir_fd)):
            raise OSError(errno.ENOTDIR, "directory identity changed")
    except BaseException:
        os.close(dir_fd)
        raise
    return dir_fd


def _open_state_dir_readable(state_dir: Path, dir_flags: int) -> int:
    try:
        return os.open(state_dir, dir_flags)
    except PermissionError:
        return _repair_unreadable_state_dir(state_dir, dir_flags)


def _open_trusted_state_dir(state_dir: Path) -> tuple[int, int]:
    """Return (dir_fd, exit_code). dir_fd >= 0 iff exit_code == 0."""
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        dir_fd = _open_state_dir_readable(state_dir, dir_flags)
    except FileNotFoundError:
        try:
            state_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
        except FileExistsError:
            pass
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                _write_stderr("ade_coord_flock_exec: state_dir untrusted")
                return -1, 2
            _write_stderr("ade_coord_flock_exec: state_dir error")
            return -1, 1
        try:
            dir_fd = _open_state_dir_readable(state_dir, dir_flags)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                _write_stderr("ade_coord_flock_exec: state_dir untrusted")
                return -1, 2
            _write_stderr("ade_coord_flock_exec: state_dir error")
            return -1, 1
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            _write_stderr("ade_coord_flock_exec: state_dir untrusted")
            return -1, 2
        _write_stderr("ade_coord_flock_exec: state_dir error")
        return -1, 1

    try:
        st = os.fstat(dir_fd)
    except OSError:
        os.close(dir_fd)
        _write_stderr("ade_coord_flock_exec: state_dir stat error")
        return -1, 1

    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid():
        os.close(dir_fd)
        _write_stderr("ade_coord_flock_exec: state_dir untrusted")
        return -1, 2

    try:
        os.fchmod(dir_fd, 0o700)
    except OSError:
        os.close(dir_fd)
        _write_stderr("ade_coord_flock_exec: state_dir chmod error")
        return -1, 1

    return dir_fd, 0


def _acquire_lock_fd(dir_fd: int) -> tuple[int, int]:
    """Open, validate, lock, and verify daemon.lock inside dir_fd.

    Returns (lock_fd, exit_code). lock_fd >= 0 iff exit_code == 0.
    """
    flags = os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    euid = os.geteuid()

    for _ in range(MAX_LOCK_OPEN_ATTEMPTS):
        try:
            lock_fd = os.open(LOCK_FILENAME, flags, 0o600, dir_fd=dir_fd)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR, errno.EISDIR):
                _write_stderr("ade_coord_flock_exec: lockfile untrusted")
                return -1, 2
            _write_stderr("ade_coord_flock_exec: lockfile open error")
            return -1, 1

        try:
            lst = os.fstat(lock_fd)
        except OSError:
            os.close(lock_fd)
            _write_stderr("ade_coord_flock_exec: lockfile stat error")
            return -1, 1

        if (
            not stat.S_ISREG(lst.st_mode)
            or lst.st_uid != euid
            or lst.st_nlink != 1
        ):
            os.close(lock_fd)
            _write_stderr("ade_coord_flock_exec: lockfile untrusted")
            return -1, 2

        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(lock_fd)
            return -1, EXIT_LOCKED
        except TimeoutError:
            os.close(lock_fd)
            _write_stderr("ade_coord_flock_exec: flock timeout")
            return -1, 1
        except OSError as exc:
            os.close(lock_fd)
            if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                return -1, EXIT_LOCKED
            _write_stderr("ade_coord_flock_exec: flock error")
            return -1, 1

        try:
            path_st = os.stat(LOCK_FILENAME, dir_fd=dir_fd, follow_symlinks=False)
        except FileNotFoundError:
            os.close(lock_fd)
            continue
        except OSError:
            os.close(lock_fd)
            _write_stderr("ade_coord_flock_exec: lockfile re-stat error")
            return -1, 1

        if (
            not stat.S_ISREG(path_st.st_mode)
            or path_st.st_uid != euid
            or path_st.st_nlink != 1
        ):
            os.close(lock_fd)
            _write_stderr("ade_coord_flock_exec: lockfile untrusted")
            return -1, 2

        if path_st.st_dev != lst.st_dev or path_st.st_ino != lst.st_ino:
            os.close(lock_fd)
            continue

        return lock_fd, 0

    _write_stderr("ade_coord_flock_exec: lockfile changed repeatedly while locking")
    return -1, 1


def _write_pid_to_lock(lock_fd: int) -> None:
    cur_flags = fcntl.fcntl(lock_fd, fcntl.F_GETFL)
    if cur_flags & os.O_NONBLOCK:
        fcntl.fcntl(lock_fd, fcntl.F_SETFL, cur_flags & ~os.O_NONBLOCK)
    os.fchmod(lock_fd, 0o600)
    os.ftruncate(lock_fd, 0)
    os.lseek(lock_fd, 0, os.SEEK_SET)
    payload = f"{os.getpid()}\n".encode("ascii")
    view = memoryview(payload)
    written = 0
    while written < len(view):
        n = os.write(lock_fd, view[written:])
        if n <= 0:
            raise OSError(errno.EIO, "short write to lockfile")
        written += n


def main(argv: list[str] | None = None) -> int:
    parser = _ArgumentParser(prog="ade_coord_flock_exec", description=__doc__)
    parser.add_argument("--state-dir", required=True)
    parser.add_argument("argv", nargs=argparse.REMAINDER)
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else 2

    if not _validate_home_env():
        return 2

    cmd = list(args.argv)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        _write_stderr("ade_coord_flock_exec: absolute command path required")
        return 2
    for item in cmd:
        if not isinstance(item, str) or "\x00" in item:
            _write_stderr("ade_coord_flock_exec: invalid command argument")
            return 2
    if (
        not cmd[0]
        or len(cmd[0]) > MAX_PATH_LEN
        or _has_control_char(cmd[0])
        or not os.path.isabs(cmd[0])
    ):
        _write_stderr("ade_coord_flock_exec: absolute command path required")
        return 2

    raw_state_dir = args.state_dir
    if (
        not isinstance(raw_state_dir, str)
        or not raw_state_dir
        or len(raw_state_dir) > MAX_PATH_LEN
        or _has_control_char(raw_state_dir)
        or not os.path.isabs(raw_state_dir)
    ):
        _write_stderr("ade_coord_flock_exec: absolute state_dir required")
        return 2

    state_dir = Path(raw_state_dir)
    if ".." in state_dir.parts or state_dir.parent == state_dir:
        _write_stderr("ade_coord_flock_exec: state_dir untrusted")
        return 2

    dir_fd = -1
    lock_fd = -1
    try:
        dir_fd, rc = _open_trusted_state_dir(state_dir)
        if rc != 0:
            return rc

        lock_fd, rc = _acquire_lock_fd(dir_fd)
        if rc != 0:
            return rc

        try:
            _write_pid_to_lock(lock_fd)
        except OSError:
            _write_stderr("ade_coord_flock_exec: lockfile write error")
            return 1

        os.close(dir_fd)
        dir_fd = -1
        try:
            os.set_inheritable(lock_fd, True)
            os.execv(cmd[0], cmd)
        except (OSError, ValueError):
            _write_stderr("ade_coord_flock_exec: exec failed")
            return 1
        return 1
    finally:
        if lock_fd >= 0:
            try:
                os.close(lock_fd)
            except OSError:
                pass
        if dir_fd >= 0:
            try:
                os.close(dir_fd)
            except OSError:
                pass


if __name__ == "__main__":
    raise SystemExit(main())
