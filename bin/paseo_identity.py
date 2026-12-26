"""Recover only Paseo identity from same-UID Codex app-server ancestors."""

from __future__ import annotations

import ctypes
import os
import re
import struct
import subprocess
import sys
from pathlib import Path

_AGENT = "PASEO_AGENT_ID"
_WORKSPACE = "PASEO_WORKSPACE_ID"
_CWD = "PASEO_AGENT_CWD"
_KEYS = (_AGENT, _WORKSPACE, _CWD)
_ENV_KEYS = {os.fsencode(key): key for key in _KEYS}
_UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.ASCII | re.IGNORECASE)
_MAX_HOPS = 64
_MAX_PROCARGS = 1024 * 1024


class PaseoIdentityAmbiguousError(RuntimeError):
    """The Codex ancestors disagree on a Paseo identity field."""


def _is_pos_int(v: object) -> bool:
    return type(v) is int and v > 0


def _has_control_chars(s: str) -> bool:
    return any(ord(c) < 32 or ord(c) == 127 for c in s)


def _read_proc_bytes(path: Path) -> bytes | None:
    try:
        with path.open("rb") as handle:
            raw = handle.read(_MAX_PROCARGS + 1)
    except OSError:
        return None
    return None if len(raw) > _MAX_PROCARGS else raw


def _process_table():
    for executable in ("/bin/ps", "ps"):
        try:
            result = subprocess.run(
                [executable, "-A", "-o", "pid=,ppid=,uid=,comm="],
                capture_output=True, check=True, text=True,
                encoding="utf-8", errors="replace", timeout=2,
            )
            break
        except (OSError, subprocess.SubprocessError):
            continue
    else:
        return {}
    if result.stdout is None:
        return {}
    table = {}
    for line in result.stdout.splitlines():
        try:
            pid_text, parent_text, uid_text, executable = line.split(maxsplit=3)
        except ValueError:
            continue
        uid_digits = uid_text[1:] if uid_text.startswith("-") else uid_text
        if (
            len(pid_text) > 12 or not pid_text.isascii() or not pid_text.isdigit()
            or len(parent_text) > 12 or not parent_text.isascii() or not parent_text.isdigit()
            or len(uid_text) > 12 or not uid_digits or not uid_digits.isascii() or not uid_digits.isdigit()
        ):
            continue
        pid, parent, uid = map(int, (pid_text, parent_text, uid_text))
        if pid <= 0 or parent < 0:
            continue
        table[pid] = (parent, uid) if os.path.basename(executable.strip()) == "codex" else (parent, -1)
    return table


def _is_app_server(argv):
    return (isinstance(argv, (list, tuple)) and len(argv) >= 2
            and isinstance(argv[0], bytes) and isinstance(argv[1], bytes)
            and os.path.basename(argv[0]) == b"codex"
            and argv[1] == b"app-server")


def _selected_env(entries):
    result = {}
    for entry in entries:
        key, separator, value = entry.partition(b"=")
        if separator and key in _ENV_KEYS:
            name = _ENV_KEYS[key]
            decoded = os.fsdecode(value)
            if name in result and result[name] != decoded:
                raise PaseoIdentityAmbiguousError(f"conflicting {name} in Codex app-server environment")
            result[name] = decoded
    return result


def _darwin_procargs(pid):
    # ps eww flattens argv and env with spaces. A cwd can contain spaces or
    # even assignment-shaped text, so use the same kernel data before ps
    # renders it. KERN_PROCARGS2 stores argc, executable, padding, argv, env.
    try:
        sysctl = ctypes.CDLL(None).sysctl
        sysctl.argtypes = (ctypes.POINTER(ctypes.c_int), ctypes.c_uint, ctypes.c_void_p,
                           ctypes.POINTER(ctypes.c_size_t), ctypes.c_void_p, ctypes.c_size_t)
        sysctl.restype = ctypes.c_int
        mib = (ctypes.c_int * 3)(1, 49, pid)  # CTL_KERN, KERN_PROCARGS2, pid
        size = ctypes.c_size_t()
        if sysctl(mib, 3, None, ctypes.byref(size), None, 0) != 0:
            return {}
        if not 4 <= size.value <= _MAX_PROCARGS:
            return {}
        buf = ctypes.create_string_buffer(size.value)
        if sysctl(mib, 3, buf, ctypes.byref(size), None, 0) != 0:
            return {}
    except (OSError, AttributeError):
        return {}
    return _parse_darwin_procargs(buf.raw[:size.value])


def _parse_darwin_procargs(raw):
    if len(raw) < 4:
        return {}
    argc = struct.unpack_from("=i", raw)[0]
    executable, separator, rest = raw[4:].partition(b"\0")
    if (argc < 2 or not separator or os.path.basename(executable) != b"codex"):
        return {}
    padding = -(len(executable) + 1) % 8
    if rest[:padding] != b"\0" * padding:
        return {}
    fields = rest[padding:].split(b"\0", argc)
    if len(fields) != argc + 1 or not _is_app_server(fields[:argc]):
        return {}
    return _selected_env(fields[argc].split(b"\0"))


def _read_pid_env(pid):
    if not _is_pos_int(pid):
        return {}
    if sys.platform == "darwin":
        return _darwin_procargs(pid)
    if sys.platform.startswith("linux"):
        proc = Path("/proc") / str(pid)
        try:
            if os.path.basename(os.readlink(proc / "exe").removesuffix(" (deleted)")) != "codex":
                return {}
        except OSError:
            return {}
        cmdline = _read_proc_bytes(proc / "cmdline")
        if cmdline is None or not _is_app_server(cmdline.split(b"\0")):
            return {}
        environ = _read_proc_bytes(proc / "environ")
        if environ is None:
            return {}
        return _selected_env(environ.split(b"\0"))
    return {}


def recover_paseo_env(env=None, *, own_env=None, process_table=None, read_pid_env=None) -> dict[str, str]:
    """Prefer explicit shell identity. Synthetic mappings never probe live PIDs.

    Injected process tables map pid to (ppid, uid, argv), with argv as bytes.
    The reader returns a mapping of env keys for the given PID. Synthetic
    callers must supply both doubles to exercise recovery.
    """
    env = os.environ if env is None else env
    if _AGENT in env:
        raw_agent = env[_AGENT]
        if not isinstance(raw_agent, str) or not raw_agent.strip():
            return {}
        return {key: env[key] for key in _KEYS if key in env and isinstance(env[key], str)}
    if own_env is None:
        own_env = env is os.environ
    if not own_env and (process_table is None or read_pid_env is None):
        return {}

    table = _process_table() if process_table is None else process_table
    reader = _read_pid_env if read_pid_env is None else read_pid_env
    pid = os.getpid()
    seen = {pid}
    found = {}
    for _ in range(_MAX_HOPS):
        entry = table.get(pid)
        if not isinstance(entry, (tuple, list)) or len(entry) < 2:
            break
        pid = entry[0]
        if not _is_pos_int(pid) or pid <= 1 or pid in seen or pid not in table:
            break
        seen.add(pid)
        row = table[pid]
        if not isinstance(row, (tuple, list)) or len(row) < 2:
            break
        _, uid, *argv = row
        if uid != os.getuid() or (argv and not _is_app_server(argv[0])):
            continue
        values = reader(pid)
        if not isinstance(values, dict):
            continue
        agent = values.get(_AGENT, "")
        if not isinstance(agent, str) or not _UUID.fullmatch(agent):
            continue
        workspace = values.get(_WORKSPACE, "")
        cwd = values.get(_CWD, "")
        candidate = {_AGENT: agent.lower()}
        if isinstance(workspace, str) and re.fullmatch(r"wks_[0-9a-f]{16}", workspace):
            candidate[_WORKSPACE] = workspace
        if isinstance(cwd, str) and os.path.isabs(cwd) and not _has_control_chars(cwd):
            candidate[_CWD] = cwd
        for key, value in candidate.items():
            if key in found and found[key] != value:
                raise PaseoIdentityAmbiguousError(f"Codex app-server ancestors disagree on {key}")
            found[key] = value
    return found


def resolve_paseo_agent_id(env=None, **kwargs) -> str | None:
    val = recover_paseo_env(env, **kwargs).get(_AGENT)
    return val.strip() or None if isinstance(val, str) else None
