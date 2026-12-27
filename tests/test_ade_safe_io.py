"""Unit tests for lib/ade_safe_io.py."""

from __future__ import annotations

import errno
import os
import socket
import stat
import sys
from pathlib import Path
from typing import Any

import pytest

_LIB_DIR = str(Path(__file__).resolve().parents[1] / "lib")
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)

import ade_safe_io
from ade_safe_io import (
    DEFAULT_DIR_MODE,
    DEFAULT_MAX_JSON_BYTES,
    DEFAULT_MAX_JSON_DEPTH,
    DEFAULT_MAX_JSON_INT_DIGITS,
    DEFAULT_MAX_READ_BYTES,
    DEFAULT_PRIVATE_MODE,
    AdeSafeIOError,
    NotRegularFileError,
    SafeFileNotFoundError,
    SafeIOOSError,
    SafePathError,
    SizeLimitError,
    StrictJSONError,
    atomic_write_bytes,
    atomic_write_json,
    atomic_write_text,
    load_json_strict,
    loads_json_strict,
    open_dir_nofollow,
    read_regular_bytes,
    read_regular_text,
)


def test_public_exports_constants_and_exception_hierarchy() -> None:
    assert set(ade_safe_io.__all__) == {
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
    }
    assert DEFAULT_MAX_READ_BYTES == 4 * 1024 * 1024
    assert DEFAULT_MAX_JSON_BYTES == 4 * 1024 * 1024
    assert DEFAULT_MAX_JSON_DEPTH == 64
    assert DEFAULT_MAX_JSON_INT_DIGITS == 4300
    assert DEFAULT_PRIVATE_MODE == 0o600
    assert DEFAULT_DIR_MODE == 0o700

    for exc_cls in (
        SafePathError,
        NotRegularFileError,
        SizeLimitError,
        StrictJSONError,
        SafeIOOSError,
        SafeFileNotFoundError,
    ):
        assert issubclass(exc_cls, AdeSafeIOError)
    assert issubclass(SafeFileNotFoundError, SafeIOOSError)


def test_read_regular_bytes_boundaries_and_chunks(tmp_path: Path) -> None:
    empty = tmp_path / "empty.txt"
    empty.write_bytes(b"")
    assert read_regular_bytes(empty, max_bytes=0) == b""

    one = tmp_path / "one.txt"
    one.write_bytes(b"a")
    with pytest.raises(SizeLimitError):
        read_regular_bytes(one, max_bytes=0)
    assert read_regular_bytes(one, max_bytes=1) == b"a"

    exact = tmp_path / "exact.bin"
    payload = b"alpha-line\n" * 10_000
    exact.write_bytes(payload)
    assert read_regular_bytes(exact, max_bytes=len(payload)) == payload
    with pytest.raises(SizeLimitError):
        read_regular_bytes(exact, max_bytes=len(payload) - 1)


def test_read_regular_bytes_rejects_growing_file_past_limit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / "growing.txt"
    target.write_bytes(b"abcdefghij")

    real_fstat = os.fstat

    def _stale_zero_size(fd: int) -> os.stat_result:
        st = real_fstat(fd)
        values = list(st)
        values[stat.ST_SIZE] = 0
        return os.stat_result(values)

    monkeypatch.setattr(os, "fstat", _stale_zero_size)
    with pytest.raises(SizeLimitError):
        read_regular_bytes(target, max_bytes=5)


def test_read_regular_bytes_rejects_symlinks_dirs_fifos_devices_sockets(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_file = tmp_path / "real.txt"
    real_file.write_text("hello", encoding="utf-8")

    sym = tmp_path / "link.txt"
    sym.symlink_to(real_file)
    with pytest.raises(SafePathError):
        read_regular_bytes(sym)

    dangling = tmp_path / "dangling.txt"
    dangling.symlink_to(tmp_path / "missing.txt")
    with pytest.raises(SafePathError):
        read_regular_bytes(dangling)

    subdir = tmp_path / "subdir"
    subdir.mkdir()
    with pytest.raises(NotRegularFileError):
        read_regular_bytes(subdir)

    fifo = tmp_path / "pipe.fifo"
    os.mkfifo(fifo)
    with pytest.raises(NotRegularFileError):
        read_regular_bytes(fifo, max_bytes=1024)

    dev_null = Path("/dev/null")
    if dev_null.exists():
        with pytest.raises(NotRegularFileError):
            read_regular_bytes(dev_null, max_bytes=1024)

    sock_path = tmp_path / "local.sock"
    monkeypatch.chdir(tmp_path)
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.bind("local.sock")
        with pytest.raises(NotRegularFileError):
            read_regular_bytes(sock_path, max_bytes=1024)
    finally:
        sock.close()


def test_read_regular_bytes_missing_and_errnos(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(SafeFileNotFoundError) as exc_info:
        read_regular_bytes(tmp_path / "absent.txt")
    assert exc_info.value.errno == errno.ENOENT
    assert isinstance(exc_info.value.__cause__, FileNotFoundError)

    # Deterministically verify symlink errno mapping (Linux/macOS ELOOP and BSD EMLINK).
    emlink = getattr(errno, "EMLINK", errno.ELOOP)
    for err_code in (errno.ELOOP, emlink):
        monkeypatch.setattr(
            os,
            "open",
            lambda *_a, _c=err_code, **_k: (_ for _ in ()).throw(OSError(_c, "loop")),
        )
        with pytest.raises(SafePathError):
            read_regular_bytes(tmp_path / "any.txt")

    # Deterministically verify socket-like ENXIO/EOPNOTSUPP open errors map to NotRegularFileError.
    for err_code in (errno.ENXIO, getattr(errno, "EOPNOTSUPP", errno.ENXIO)):
        monkeypatch.setattr(
            os,
            "open",
            lambda *_a, _c=err_code, **_k: (_ for _ in ()).throw(OSError(_c, "non-regular")),
        )
        with pytest.raises(NotRegularFileError):
            read_regular_bytes(tmp_path / "any.sock")


def test_read_regular_bytes_invariants_and_dir_fd(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    private_file = tmp_path / "private.txt"
    private_file.write_text("alpha", encoding="utf-8")
    os.chmod(private_file, 0o600)

    assert read_regular_bytes(
        private_file,
        require_owner=True,
        require_single_link=True,
        require_private_mode=True,
    ) == b"alpha"

    os.chmod(private_file, 0o644)
    with pytest.raises(NotRegularFileError, match="permissions"):
        read_regular_bytes(private_file, require_private_mode=True)
    os.chmod(private_file, 0o600)

    hardlink = tmp_path / "hardlink.txt"
    os.link(private_file, hardlink)
    with pytest.raises(NotRegularFileError, match="hard-linked"):
        read_regular_bytes(private_file, require_single_link=True)
    hardlink.unlink()

    with open_dir_nofollow(tmp_path) as dfd:
        assert read_regular_bytes("private.txt", dir_fd=dfd) == b"alpha"
        with pytest.raises(SafePathError):
            read_regular_bytes("sub/private.txt", dir_fd=dfd)
        with pytest.raises(SafePathError):
            read_regular_bytes("..", dir_fd=dfd)
        with pytest.raises(SafePathError):
            read_regular_bytes(".", dir_fd=dfd)

    # Verify symlinked parent behavior with nofollow_parent=True vs False.
    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    (real_dir / "note.txt").write_text("beta", encoding="utf-8")
    link_dir = tmp_path / "link_dir"
    link_dir.symlink_to(real_dir)
    assert read_regular_bytes(link_dir / "note.txt", nofollow_parent=False) == b"beta"
    with pytest.raises(SafePathError):
        read_regular_bytes(link_dir / "note.txt", nofollow_parent=True)

    # Verify foreign owner rejection deterministically.
    real_fstat = os.fstat

    def _foreign_uid(fd: int) -> os.stat_result:
        st = real_fstat(fd)
        values = list(st)
        values[stat.ST_UID] = os.geteuid() + 1
        return os.stat_result(values)

    monkeypatch.setattr(os, "fstat", _foreign_uid)
    with pytest.raises(NotRegularFileError, match="owner"):
        read_regular_bytes(private_file, require_owner=True)


def test_read_regular_text_and_validation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    utf8_file = tmp_path / "text.txt"
    utf8_file.write_text("hello world\n", encoding="utf-8")
    assert read_regular_text(utf8_file) == "hello world\n"

    bad_utf8 = tmp_path / "bad.bin"
    bad_utf8.write_bytes(b"ok\xffbad")
    with pytest.raises(AdeSafeIOError):
        read_regular_text(bad_utf8)
    assert read_regular_text(bad_utf8, errors="replace") == "ok\ufffdbad"

    with pytest.raises(SafePathError):
        read_regular_bytes("")
    with pytest.raises(SafePathError):
        read_regular_bytes("bad\x00name")
    with pytest.raises(SafePathError):
        read_regular_bytes("bad\ud800name")
    with pytest.raises(TypeError):
        read_regular_bytes(b"bytes-path")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        read_regular_bytes(utf8_file, max_bytes=True)
    with pytest.raises(ValueError):
        read_regular_bytes(utf8_file, max_bytes=-1)
    with pytest.raises(TypeError):
        read_regular_bytes("text.txt", dir_fd=False)
    with pytest.raises(ValueError):
        read_regular_bytes("text.txt", dir_fd=-1)

    # Fail closed if O_NOFOLLOW is unavailable.
    monkeypatch.setattr(os, "O_NOFOLLOW", 0, raising=False)
    with pytest.raises(SafeIOOSError, match="O_NOFOLLOW"):
        read_regular_bytes(utf8_file)


def test_open_dir_nofollow_lifecycle_and_errors(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / "box"
    with pytest.raises(SafeFileNotFoundError):
        with open_dir_nofollow(target):
            pass

    captured_fd: int
    with open_dir_nofollow(target, create=True, mode=0o700, require_owner=True) as dfd:
        captured_fd = dfd
        assert stat.S_ISDIR(os.fstat(dfd).st_mode)
        with open_dir_nofollow("nested", dir_fd=dfd, create=True) as nested_fd:
            atomic_write_text("item.txt", "gamma", dir_fd=nested_fd)
            assert read_regular_text("item.txt", dir_fd=nested_fd) == "gamma"

    # Descriptor must be closed after exiting context manager.
    with pytest.raises(OSError) as closed_err:
        os.fstat(captured_fd)
    assert closed_err.value.errno == errno.EBADF

    sym_dir = tmp_path / "sym_box"
    sym_dir.symlink_to(target)
    with pytest.raises(SafePathError):
        with open_dir_nofollow(sym_dir):
            pass
    with pytest.raises(SafePathError):
        with open_dir_nofollow(sym_dir, create=True):
            pass

    plain = tmp_path / "plain.txt"
    plain.write_text("delta", encoding="utf-8")
    with pytest.raises(SafePathError):
        with open_dir_nofollow(plain):
            pass

    # Verify dir_fd unsupported fails closed.
    monkeypatch.setattr(os, "supports_dir_fd", set())
    with pytest.raises(SafeIOOSError, match="dir_fd"):
        with open_dir_nofollow("nested", dir_fd=0):
            pass


def test_open_dir_nofollow_trailing_components_and_nofollow_parent(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_parent = tmp_path / "outside"
    real_parent.mkdir()
    real_dir = real_parent / "real_dir"
    real_dir.mkdir()
    (real_dir / "note.txt").write_text("ok", encoding="utf-8")

    sym_dir = tmp_path / "sym_dir"
    sym_dir.symlink_to(real_dir)
    sym_str = str(sym_dir)

    # Every trailing slash / dot / dot-dot variant on a symlink to a directory must fail closed.
    trailing_sym_forms = (
        f"{sym_str}/",
        f"{sym_str}//",
        f"{sym_str}/.",
        f"{sym_str}/./",
        f"{sym_str}/./.",
        f"{sym_str}/..",
        f"{sym_str}/../",
        f"{sym_str}/../.",
    )
    for bad_path in trailing_sym_forms:
        with pytest.raises(SafePathError):
            with open_dir_nofollow(bad_path):
                pass
        with pytest.raises(SafePathError):
            with open_dir_nofollow(bad_path, create=True):
                pass

    # Real directory with trailing slashes or `/.` resolves to the real directory itself.
    real_ino = os.lstat(real_dir).st_ino
    real_str = str(real_dir)
    for ok_path in (f"{real_str}/", f"{real_str}//", f"{real_str}/.", f"{real_str}/./"):
        with open_dir_nofollow(ok_path) as dfd:
            assert os.fstat(dfd).st_ino == real_ino

    # Trailing `..` is rejected even on real directories (never lexically normalized).
    for bad_dotdot in (f"{real_str}/..", f"{real_str}/../", "..", "../"):
        with pytest.raises(SafePathError):
            with open_dir_nofollow(bad_dotdot):
                pass

    # Bare `.`, `./`, and `/` remain valid directory descriptors.
    monkeypatch.chdir(real_dir)
    for cwd_form in (".", "./", "./."):
        with open_dir_nofollow(cwd_form) as dfd:
            assert os.fstat(dfd).st_ino == real_ino
    with open_dir_nofollow("/") as root_fd:
        assert stat.S_ISDIR(os.fstat(root_fd).st_mode)

    # dir_fd calls preserve strict single-component semantics.
    (real_dir / "child").mkdir()
    with open_dir_nofollow(real_dir) as dfd:
        for bad_child in ("child/", "child/.", "child/..", ".", ".."):
            with pytest.raises(SafePathError):
                with open_dir_nofollow(bad_child, dir_fd=dfd):
                    pass

    # nofollow_parent also refuses trailing `/.` and `/..` on symlinked parents.
    with pytest.raises(SafePathError):
        read_regular_bytes(f"{sym_str}/./note.txt", nofollow_parent=True)
    with pytest.raises(SafePathError):
        read_regular_bytes(f"{sym_str}/../note.txt", nofollow_parent=True)
    with pytest.raises(SafePathError):
        atomic_write_bytes(f"{sym_str}/./new_sub/out.txt", b"x", create_parents=True, nofollow_parent=True)
    with pytest.raises(SafePathError):
        atomic_write_bytes(f"{sym_str}/../new_sub/out.txt", b"x", create_parents=True, nofollow_parent=True)
    assert not (real_dir / "new_sub").exists()
    assert not (real_parent / "new_sub").exists()


def test_atomic_write_bytes_modes_types_and_replacement(tmp_path: Path) -> None:
    dest = tmp_path / "state.bin"
    old_umask = os.umask(0o022)
    try:
        atomic_write_bytes(dest, b"first-version")
    finally:
        os.umask(old_umask)

    st1 = os.lstat(dest)
    assert stat.S_IMODE(st1.st_mode) == 0o600
    assert dest.read_bytes() == b"first-version"
    assert [p.name for p in tmp_path.iterdir()] == ["state.bin"]

    atomic_write_bytes(dest, bytearray(b"second-version"), mode=0o640)
    st2 = os.lstat(dest)
    assert st2.st_ino != st1.st_ino
    assert stat.S_IMODE(st2.st_mode) == 0o640
    assert dest.read_bytes() == b"second-version"

    # Contiguous and strided memoryviews both work.
    atomic_write_bytes(dest, memoryview(b"third-version"))
    assert dest.read_bytes() == b"third-version"
    strided = memoryview(b"aXbXcXdX")[::2]
    atomic_write_bytes(dest, strided)
    assert dest.read_bytes() == b"abcd"

    # Released memoryview fails upfront without creating temp files.
    released = memoryview(bytearray(b"temp"))
    released.release()
    with pytest.raises(ValueError, match="released"):
        atomic_write_bytes(dest, released)
    assert [p.name for p in tmp_path.iterdir()] == ["state.bin"]

    # Very long leaf filename stays under NAME_MAX for its temp file.
    long_dest = tmp_path / ("f" * 240)
    atomic_write_bytes(long_dest, b"long-ok")
    assert long_dest.read_bytes() == b"long-ok"

    # Argument type/range checks.
    with pytest.raises(TypeError):
        atomic_write_bytes(dest, "not-bytes")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        atomic_write_bytes(dest, b"x", mode=True)
    with pytest.raises(ValueError):
        atomic_write_bytes(dest, b"x", mode=0o1777)
    with pytest.raises(ValueError):
        atomic_write_bytes(dest, b"x", mode=-1)
    with pytest.raises(SafePathError):
        atomic_write_bytes(str(tmp_path) + "/", b"x")


def test_atomic_write_bytes_refuses_symlinks_dirs_fifos_and_missing_parent(tmp_path: Path) -> None:
    real = tmp_path / "real.txt"
    real.write_text("original", encoding="utf-8")
    sym = tmp_path / "link.txt"
    sym.symlink_to(real)

    with pytest.raises(SafePathError):
        atomic_write_bytes(sym, b"overwrite")
    assert real.read_text(encoding="utf-8") == "original"
    assert sym.is_symlink()

    # With refuse_existing_symlink=False, replaces the symlink entry itself, never the target.
    atomic_write_bytes(sym, b"replaced-entry", refuse_existing_symlink=False)
    assert not sym.is_symlink()
    assert sym.read_bytes() == b"replaced-entry"
    assert real.read_text(encoding="utf-8") == "original"

    subdir = tmp_path / "dir_target"
    subdir.mkdir()
    with pytest.raises(NotRegularFileError):
        atomic_write_bytes(subdir, b"data")

    fifo = tmp_path / "fifo_target"
    os.mkfifo(fifo)
    with pytest.raises(NotRegularFileError):
        atomic_write_bytes(fifo, b"data")

    nested = tmp_path / "new_a" / "new_b" / "out.txt"
    with pytest.raises(SafeFileNotFoundError):
        atomic_write_bytes(nested, b"hello", create_parents=False)
    old_umask = os.umask(0o022)
    try:
        atomic_write_bytes(nested, b"hello", create_parents=True)
    finally:
        os.umask(old_umask)
    assert nested.read_bytes() == b"hello"
    assert stat.S_IMODE(os.lstat(nested).st_mode) == 0o600
    assert stat.S_IMODE(os.lstat(tmp_path / "new_a").st_mode) == 0o700
    assert stat.S_IMODE(os.lstat(tmp_path / "new_a" / "new_b").st_mode) == 0o700

    # create_parents + nofollow_parent succeeds cleanly on a real directory chain.
    nested_nf = tmp_path / "nf_a" / "nf_b" / "out.txt"
    old_umask = os.umask(0o022)
    try:
        atomic_write_bytes(nested_nf, b"strict", create_parents=True, nofollow_parent=True)
    finally:
        os.umask(old_umask)
    assert nested_nf.read_bytes() == b"strict"
    assert stat.S_IMODE(os.lstat(tmp_path / "nf_a").st_mode) == 0o700
    assert stat.S_IMODE(os.lstat(tmp_path / "nf_a" / "nf_b").st_mode) == 0o700

    # nofollow_parent refuses symlinked parent directory and symlinked existing ancestors.
    link_parent = tmp_path / "link_parent"
    link_parent.symlink_to(subdir)
    with pytest.raises(SafePathError):
        atomic_write_bytes(link_parent / "file.txt", b"hello", nofollow_parent=True)
    with pytest.raises(SafePathError):
        atomic_write_bytes(
            link_parent / "new_sub" / "file.txt",
            b"hello",
            create_parents=True,
            nofollow_parent=True,
        )
    assert not (subdir / "new_sub").exists()


def test_atomic_write_bytes_call_order_partial_writes_and_cleanup(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target = tmp_path / "ordered.txt"
    target.write_bytes(b"stable")

    events: list[str] = []
    real_open = os.open
    real_fchmod = os.fchmod
    real_write = os.write
    real_fsync = os.fsync
    real_close = os.close
    real_replace = os.replace
    tmp_fd_seen: list[int] = []

    def _spy_open(path: Any, flags: int, mode: int = 0o777, **kwargs: Any) -> int:
        fd = real_open(path, flags, mode, **kwargs)
        if flags & os.O_CREAT:
            assert flags & os.O_EXCL
            assert flags & os.O_NOFOLLOW
            events.append("open_tmp")
            tmp_fd_seen.append(fd)
        return fd

    def _spy_fchmod(fd: int, mode: int) -> None:
        events.append(f"fchmod:{oct(mode)}")
        real_fchmod(fd, mode)

    def _spy_write(fd: int, buf: Any) -> int:
        events.append("write")
        # Simulate short partial writes (3 bytes at a time).
        chunk = bytes(buf)[:3]
        return real_write(fd, chunk)

    def _spy_fsync(fd: int) -> None:
        events.append("fsync_file" if fd in tmp_fd_seen else "fsync_dir")
        real_fsync(fd)

    def _spy_close(fd: int) -> None:
        if fd in tmp_fd_seen:
            events.append("close_file")
        real_close(fd)

    def _spy_replace(src: Any, dst: Any, **kwargs: Any) -> None:
        events.append("replace")
        real_replace(src, dst, **kwargs)

    monkeypatch.setattr(os, "open", _spy_open)
    monkeypatch.setattr(os, "fchmod", _spy_fchmod)
    monkeypatch.setattr(os, "write", _spy_write)
    monkeypatch.setattr(os, "fsync", _spy_fsync)
    monkeypatch.setattr(os, "close", _spy_close)
    monkeypatch.setattr(os, "replace", _spy_replace)

    atomic_write_bytes(target, b"12345678")
    assert target.read_bytes() == b"12345678"
    assert events == [
        "open_tmp",
        "fchmod:0o600",
        "write",
        "write",
        "write",
        "fsync_file",
        "close_file",
        "replace",
        "fsync_dir",
    ]


@pytest.mark.parametrize(
    ("fail_hook", "exc_to_raise", "expected_exc"),
    [
        ("write", OSError(errno.ENOSPC, "no space"), SafeIOOSError),
        ("fsync", OSError(errno.EIO, "disk io"), SafeIOOSError),
        ("close", OSError(errno.EIO, "close io"), SafeIOOSError),
        ("replace", OSError(errno.EACCES, "denied"), SafeIOOSError),
        ("write", KeyboardInterrupt(), KeyboardInterrupt),
        ("replace", KeyboardInterrupt(), KeyboardInterrupt),
    ],
)
def test_atomic_write_bytes_cleans_up_temp_on_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    fail_hook: str,
    exc_to_raise: BaseException,
    expected_exc: type[BaseException],
) -> None:
    target = tmp_path / "keep.txt"
    target.write_bytes(b"original-content")

    real_open = os.open
    real_close = os.close
    tmp_fds: set[int] = set()
    close_counts: dict[int, int] = {}

    def _track_open(path: Any, flags: int, mode: int = 0o777, **kwargs: Any) -> int:
        fd = real_open(path, flags, mode, **kwargs)
        if flags & os.O_CREAT:
            tmp_fds.add(fd)
        return fd

    def _track_close(fd: int) -> None:
        if fd in tmp_fds:
            close_counts[fd] = close_counts.get(fd, 0) + 1
            if fail_hook == "close":
                real_close(fd)
                raise exc_to_raise
        real_close(fd)

    monkeypatch.setattr(os, "open", _track_open)
    monkeypatch.setattr(os, "close", _track_close)
    if fail_hook == "write":
        monkeypatch.setattr(os, "write", lambda *_a, **_k: (_ for _ in ()).throw(exc_to_raise))
    elif fail_hook == "fsync":
        monkeypatch.setattr(os, "fsync", lambda *_a, **_k: (_ for _ in ()).throw(exc_to_raise))
    elif fail_hook == "replace":
        monkeypatch.setattr(os, "replace", lambda *_a, **_k: (_ for _ in ()).throw(exc_to_raise))

    with pytest.raises(expected_exc):
        atomic_write_bytes(target, b"replacement-content")

    assert target.read_bytes() == b"original-content"
    assert [p.name for p in tmp_path.iterdir()] == ["keep.txt"]
    for fd in tmp_fds:
        assert close_counts.get(fd, 0) == 1


def test_atomic_write_bytes_short_write_collision_dir_fsync_and_no_dir_fd_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target = tmp_path / "target.txt"

    # Zero-byte write fails closed and cleans up temp file.
    monkeypatch.setattr(os, "write", lambda *_a, **_k: 0)
    with pytest.raises(SafeIOOSError, match="short write"):
        atomic_write_bytes(target, b"hello")
    assert list(tmp_path.iterdir()) == []
    monkeypatch.undo()

    # Temp-file EEXIST collision retries cleanly.
    real_open = os.open
    attempts = {"n": 0}

    def _collide_once(path: Any, flags: int, mode: int = 0o777, **kwargs: Any) -> int:
        if flags & os.O_CREAT and attempts["n"] == 0:
            attempts["n"] += 1
            raise FileExistsError(errno.EEXIST, "exists")
        return real_open(path, flags, mode, **kwargs)

    monkeypatch.setattr(os, "open", _collide_once)
    atomic_write_bytes(target, b"after-retry")
    assert target.read_bytes() == b"after-retry"
    monkeypatch.undo()

    # Dir fsync EINVAL is ignored; EIO propagates.
    real_fsync = os.fsync
    fsync_calls = {"n": 0}

    def _dir_fsync_einval(fd: int) -> None:
        fsync_calls["n"] += 1
        if fsync_calls["n"] == 2:
            raise OSError(errno.EINVAL, "not supported")
        real_fsync(fd)

    monkeypatch.setattr(os, "fsync", _dir_fsync_einval)
    atomic_write_bytes(target, b"einval-ok")
    assert target.read_bytes() == b"einval-ok"
    monkeypatch.undo()

    fsync_calls["n"] = 0

    def _dir_fsync_eio(fd: int) -> None:
        fsync_calls["n"] += 1
        if fsync_calls["n"] == 2:
            raise OSError(errno.EIO, "io error")
        real_fsync(fd)

    monkeypatch.setattr(os, "fsync", _dir_fsync_eio)
    with pytest.raises(SafeIOOSError) as eio_info:
        atomic_write_bytes(target, b"eio-fail")
    assert eio_info.value.errno == errno.EIO
    monkeypatch.undo()

    # Fallback path when os.supports_dir_fd is empty.
    monkeypatch.setattr(os, "supports_dir_fd", set())
    fallback_file = tmp_path / "fallback.txt"
    atomic_write_bytes(fallback_file, b"fallback-ok")
    assert fallback_file.read_bytes() == b"fallback-ok"
    assert stat.S_IMODE(os.lstat(fallback_file).st_mode) == 0o600
    fallback_nested = tmp_path / "fb_a" / "fb_b" / "f.txt"
    old_umask = os.umask(0o022)
    try:
        atomic_write_bytes(fallback_nested, b"fb-nested", create_parents=True)
    finally:
        os.umask(old_umask)
    assert fallback_nested.read_bytes() == b"fb-nested"
    assert stat.S_IMODE(os.lstat(tmp_path / "fb_a").st_mode) == 0o700
    assert stat.S_IMODE(os.lstat(tmp_path / "fb_a" / "fb_b").st_mode) == 0o700
    with pytest.raises(SafeFileNotFoundError):
        atomic_write_bytes(tmp_path / "no_parent" / "f.txt", b"x")
    with pytest.raises(SafeIOOSError, match="nofollow_parent"):
        atomic_write_bytes(fallback_file, b"x", nofollow_parent=True)
    with pytest.raises(SafeIOOSError, match="dir_fd"):
        atomic_write_bytes("fallback.txt", b"x", dir_fd=0)


def test_atomic_write_text_and_json(tmp_path: Path) -> None:
    text_path = tmp_path / "note.txt"
    atomic_write_text(text_path, "line one\n")
    assert read_regular_text(text_path) == "line one\n"
    with pytest.raises(TypeError):
        atomic_write_text(text_path, b"not-str")  # type: ignore[arg-type]
    with pytest.raises(AdeSafeIOError):
        atomic_write_text(text_path, "lone-\ud800")

    json_path = tmp_path / "state.json"
    atomic_write_json(json_path, {"b": 2, "a": 1})
    raw_text = read_regular_text(json_path)
    assert raw_text.endswith("\n")
    assert raw_text.index('"a"') < raw_text.index('"b"')
    assert load_json_strict(json_path, expect_object=True, require_private_mode=True) == {"a": 1, "b": 2}

    with pytest.raises(StrictJSONError):
        atomic_write_json(json_path, {"val": float("nan")})
    with pytest.raises(StrictJSONError):
        atomic_write_json(json_path, {"val": float("inf")})
    with pytest.raises(StrictJSONError):
        atomic_write_json(json_path, {"val": object()})
    with pytest.raises(StrictJSONError):
        atomic_write_json(json_path, {"val": "bad-\ud800"})
    with pytest.raises(SizeLimitError):
        atomic_write_json(json_path, {"val": "a" * 50}, max_bytes=10)


def test_atomic_write_json_rejects_colliding_serialized_keys_and_roundtrips(tmp_path: Path) -> None:
    json_path = tmp_path / "strict.json"
    atomic_write_json(json_path, {"keep": "original"})
    original_bytes = json_path.read_bytes()

    class _IdentityStr(str):
        def __eq__(self, other: object) -> bool:
            return self is other

        def __hash__(self) -> int:
            return id(self)

    colliding_payloads: list[Any] = [
        {1: "first", "1": "second"},
        {True: "yes", "true": "dup"},
        {False: "no", "false": "dup"},
        {None: "empty", "null": "dup"},
        {1.5: "num", "1.5": "dup"},
        {-0.0: "neg", "-0.0": "dup"},
        {"nested": [{1: "a", "1": "b"}]},
        ("tuple-wrapped", {"inner": {None: 1, "null": 2}}),
        {_IdentityStr("dup"): 1, _IdentityStr("dup"): 2},
    ]
    for payload in colliding_payloads:
        with pytest.raises(StrictJSONError, match="duplicate"):
            atomic_write_json(json_path, payload, sort_keys=False)

    # Custom str subclass collision is also rejected when sort_keys=True.
    with pytest.raises(StrictJSONError, match="duplicate"):
        atomic_write_json(json_path, {_IdentityStr("dup"): 1, _IdentityStr("dup"): 2}, sort_keys=True)

    # Error message does not echo the colliding key text.
    with pytest.raises(StrictJSONError, match="duplicate") as exc_info:
        atomic_write_json(json_path, {9876543: "a", "9876543": "b"}, sort_keys=False)
    assert "9876543" not in str(exc_info.value)

    # Rejected writes must leave the existing destination untouched with no temp files left behind.
    assert json_path.read_bytes() == original_bytes
    assert [p.name for p in tmp_path.iterdir()] == ["strict.json"]

    # Non-colliding mixed keys and ordinary string keys write and round-trip cleanly via load_json_strict.
    atomic_write_json(
        json_path,
        {2: "two", "3": "three", True: "yes", None: "none", "nested": {"k": [1, 2]}},
        sort_keys=False,
    )
    assert load_json_strict(json_path, expect_object=True) == {
        "2": "two",
        "3": "three",
        "true": "yes",
        "null": "none",
        "nested": {"k": [1, 2]},
    }


def test_loads_json_strict_valid_and_rejections() -> None:
    assert loads_json_strict('{"alpha": 1, "beta": [true, null, "ok"]}') == {
        "alpha": 1,
        "beta": [True, None, "ok"],
    }
    assert loads_json_strict(b'{"k": 2}') == {"k": 2}
    assert loads_json_strict(bytearray(b"[1, 2]")) == [1, 2]
    assert loads_json_strict(memoryview(b'"plain"')) == "plain"
    # Valid UTF-16 surrogate pair decodes cleanly to a non-surrogate Unicode scalar.
    assert loads_json_strict(r'{"emoji": "\uD83D\uDE00"}') == {"emoji": "\U0001f600"}

    # Non-standard constants rejected.
    for bad_const in ("NaN", "Infinity", "-Infinity", '{"x": NaN}', "[Infinity]"):
        with pytest.raises(StrictJSONError, match="constant"):
            loads_json_strict(bad_const)

    # Overflowing float rejected (classic parse_constant bypass).
    for overflow in ("1e500", "-1e500", '{"x": 1e309}'):
        with pytest.raises(StrictJSONError, match="non-finite"):
            loads_json_strict(overflow)

    # Duplicate keys rejected at root and nested levels without leaking key text.
    with pytest.raises(StrictJSONError, match="duplicate") as dup_err:
        loads_json_strict('{"unique_label_one": 1, "unique_label_one": 2}')
    assert "unique_label_one" not in str(dup_err.value)
    with pytest.raises(StrictJSONError, match="duplicate"):
        loads_json_strict('{"outer": {"inner": 1, "inner": 2}}')
    assert loads_json_strict('{"k": 1, "k": 2}', reject_duplicate_keys=False) == {"k": 2}

    # Size bounds on bytes, memoryview, and multi-byte UTF-8 str.
    with pytest.raises(SizeLimitError):
        loads_json_strict(b'{"a": "123456"}', max_bytes=8)
    with pytest.raises(SizeLimitError):
        loads_json_strict(memoryview(b'{"a": "123456"}'), max_bytes=8)
    # 3 chars ("\u00e9" is 2 UTF-8 bytes) inside quotes = 5 chars, 8 UTF-8 bytes.
    utf8_text = '"\u00e9\u00e9\u00e9"'
    assert len(utf8_text) == 5
    assert len(utf8_text.encode("utf-8")) == 8
    with pytest.raises(SizeLimitError):
        loads_json_strict(utf8_text, max_bytes=7)
    assert loads_json_strict(utf8_text, max_bytes=8) == "\u00e9\u00e9\u00e9"

    # Nesting depth cap (and strings containing braces/escaped quotes do not trip depth).
    assert loads_json_strict('{"s": "[[[[\\\"{\\\""}', max_depth=1) == {"s": '[[[["{"'}
    assert loads_json_strict("[[1]]", max_depth=2) == [[1]]
    with pytest.raises(StrictJSONError, match="depth"):
        loads_json_strict("[[[1]]]", max_depth=2)
    with pytest.raises(StrictJSONError, match="depth"):
        loads_json_strict('{"a": {"b": {}}}', max_depth=2)

    # Integer and float digit caps (Python 3.10-safe).
    assert loads_json_strict("12345", max_int_digits=5) == 12345
    assert loads_json_strict("-12345", max_int_digits=5) == -12345
    with pytest.raises(StrictJSONError, match="digit"):
        loads_json_strict("123456", max_int_digits=5)
    with pytest.raises(StrictJSONError, match="digit"):
        loads_json_strict("-123456", max_int_digits=5)
    with pytest.raises(StrictJSONError, match="character limit"):
        loads_json_strict("1.00000", max_int_digits=5)

    # BOM handling.
    with pytest.raises(StrictJSONError, match="BOM"):
        loads_json_strict('\ufeff{"a": 1}')
    with pytest.raises(StrictJSONError, match="BOM"):
        loads_json_strict(b'\xef\xbb\xbf{"a": 1}')
    assert loads_json_strict('\ufeff{"a": 1}', reject_bom=False) == {"a": 1}
    assert loads_json_strict(b'\xef\xbb\xbf{"a": 1}', reject_bom=False) == {"a": 1}

    # Lone UTF-16 surrogates rejected in values and keys.
    with pytest.raises(StrictJSONError, match="surrogate"):
        loads_json_strict(r'{"v": "\uD800"}')
    with pytest.raises(StrictJSONError, match="surrogate"):
        loads_json_strict(r'{"\uDC00": 1}')
    assert loads_json_strict(r'{"v": "\uD800"}', reject_lone_surrogates=False) == {"v": "\ud800"}

    # Invalid UTF-8, syntax error (no doc echo), released memoryview, and expect_object.
    with pytest.raises(StrictJSONError, match="UTF-8"):
        loads_json_strict(b"\xff\xfe")
    with pytest.raises(StrictJSONError, match="UTF-8"):
        loads_json_strict('{"a": "\ud800"}')
    with pytest.raises(StrictJSONError) as syntax_err:
        loads_json_strict('{"marker_payload_alpha": ')
    assert "marker_payload_alpha" not in str(syntax_err.value)

    released = memoryview(bytearray(b"{}"))
    released.release()
    with pytest.raises(StrictJSONError):
        loads_json_strict(released)

    with pytest.raises(StrictJSONError, match="top-level JSON object"):
        loads_json_strict("[1, 2, 3]", expect_object=True)
    with pytest.raises(TypeError):
        loads_json_strict(123)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        loads_json_strict("{}", max_depth=True)
    with pytest.raises(ValueError):
        loads_json_strict("{}", max_depth=0)

    # Very deep nesting (5000 levels) is rejected iteratively without RecursionError.
    with pytest.raises(StrictJSONError, match="depth"):
        loads_json_strict("[" * 5000 + "]" * 5000)


def test_load_json_strict_file_end_to_end(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "config.json"
    atomic_write_json(path, {"mode": "strict", "count": 3})

    assert load_json_strict(path, expect_object=True, require_private_mode=True) == {
        "mode": "strict",
        "count": 3,
    }

    sym = tmp_path / "config_link.json"
    sym.symlink_to(path)
    with pytest.raises(SafePathError):
        load_json_strict(sym)

    with open_dir_nofollow(tmp_path) as dfd:
        assert load_json_strict("config.json", dir_fd=dfd, expect_object=True) == {
            "mode": "strict",
            "count": 3,
        }
        with pytest.raises(SafePathError):
            read_regular_bytes("config_link.json", dir_fd=dfd)

    bad = tmp_path / "dup.json"
    atomic_write_text(bad, '{"k": 1, "k": 2}\n')
    with pytest.raises(StrictJSONError, match="duplicate"):
        load_json_strict(bad)

    # Cyclic container cannot be serialized as strict JSON.
    cyclic: list[Any] = []
    cyclic.append(cyclic)
    with pytest.raises(StrictJSONError):
        atomic_write_json(tmp_path / "cyclic.json", cyclic)

    # Exhausting all temp-file O_EXCL attempts raises SafeIOOSError.
    real_open = os.open

    def _always_exists(target: Any, flags: int, mode: int = 0o777, **kwargs: Any) -> int:
        if flags & os.O_CREAT:
            raise FileExistsError(errno.EEXIST, "exists")
        return real_open(target, flags, mode, **kwargs)

    monkeypatch.setattr(os, "open", _always_exists)
    with pytest.raises(SafeIOOSError, match="unique temp file"):
        atomic_write_bytes(tmp_path / "exhausted.txt", b"data")
    monkeypatch.undo()

    # Read with dir_fd or nofollow_parent fails closed when dir_fd is unsupported.
    monkeypatch.setattr(os, "supports_dir_fd", set())
    with pytest.raises(SafeIOOSError, match="dir_fd"):
        read_regular_bytes("config.json", dir_fd=0)
    with pytest.raises(SafeIOOSError, match="nofollow_parent"):
        read_regular_bytes(path, nofollow_parent=True)

