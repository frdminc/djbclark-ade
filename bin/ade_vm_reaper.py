"""Host-local inventory and leases. See docs/vm-reaper.md."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass
import errno
import fcntl
import json
import math
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import sys
import time
import unicodedata
from urllib.parse import urlsplit, urlunsplit

OVERDUE = {"idle-overdue", "unleased-overdue"}
REAP_CADENCE = 300
STALE_RELEASE_HOLD = "stale release; verify"
ABANDONED_LEASE_AGE = 24 * 60 * 60
LOCK_TIMEOUT = 5

_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)

_STATE_MAX_BYTES = 4 * 1024 * 1024
_SUBPROCESS_JSON_MAX_BYTES = 16 * 1024 * 1024
_MAX_JSON_DEPTH = 64
_MAX_COMMAND_TIMEOUT = 86400.0
_MAX_GRACE_SECONDS = 86400 * 365
_UNSAFE_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_ANSI_OSC_RE = re.compile(r"(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c|$)")
_ANSI_DCS_RE = re.compile(r"\x1b[P^_X][^\x07\x1b]*(?:\x07|\x1b\\|$)")
_ANSI_CSI_RE = re.compile(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]")
_ANSI_ESC_RE = re.compile(r"\x1b[@-Z\\-_]")
_URL_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://[^\s<>'\"`]+")
_URL_USERINFO_FALLBACK_RE = re.compile(r"(://)[^/@\s]*@")
_URL_QF_FALLBACK_RE = re.compile(r"[?#][^\s]*")
_CONTROL_ERRORS = (OSError, ValueError, OverflowError, RecursionError, subprocess.SubprocessError)


class ProbeError(Exception):
    pass


def _has_unsafe_unicode(value):
    return any(ch == "\x00" or unicodedata.category(ch) in _UNSAFE_UNICODE_CATEGORIES for ch in value)


def _strip_url_secrets(match):
    raw = match.group(0)
    trimmed = raw.rstrip("),.;:")
    suffix = raw[len(trimmed):]
    try:
        parsed = urlsplit(trimmed)
        netloc = parsed.netloc.rsplit("@", 1)[-1]
        cleaned = urlunsplit((parsed.scheme, netloc, parsed.path, "", ""))
    except ValueError:
        cleaned = _URL_QF_FALLBACK_RE.sub("", _URL_USERINFO_FALLBACK_RE.sub(r"\1", trimmed))
    return cleaned + suffix


def _sanitize_text(value):
    text = value if isinstance(value, str) else str(value)
    text = _ANSI_OSC_RE.sub("", text)
    text = _ANSI_DCS_RE.sub("", text)
    text = _ANSI_CSI_RE.sub("", text)
    text = _ANSI_ESC_RE.sub("", text)
    text = "".join(ch for ch in text if unicodedata.category(ch) not in _UNSAFE_UNICODE_CATEGORIES)
    return _URL_RE.sub(_strip_url_secrets, text)


def _safe_home():
    home = os.environ.get("HOME")
    if (
        not isinstance(home, str)
        or not home
        or not home.strip()
        or home != home.strip()
        or _has_unsafe_unicode(home)
        or not os.path.isabs(home)
    ):
        raise ValueError("HOME must be an absolute path without unsafe characters")
    return Path(home)


def _expand_user_path(raw):
    if (
        not isinstance(raw, str)
        or not raw
        or not raw.strip()
        or raw != raw.strip()
        or _has_unsafe_unicode(raw)
    ):
        raise ValueError("path must be a non-empty string without unsafe characters")
    if raw == "~":
        return _safe_home()
    if raw.startswith("~"):
        if not raw.startswith("~/") or raw.startswith("~//") or raw.startswith("~/\\"):
            raise ValueError("unsupported tilde path")
        suffix = raw[2:]
        return _safe_home() / suffix if suffix else _safe_home()
    if not os.path.isabs(raw):
        raise ValueError("path must be absolute")
    return Path(raw)


def _close_fd(fd):
    if fd is None:
        return
    try:
        os.close(fd)
    except OSError:
        pass


def _refuse_symlink_ancestors(directory):
    abs_path = Path(os.path.abspath(directory))
    current = Path(abs_path.anchor)
    for part in abs_path.parts[1:]:
        current = current / part
        try:
            st = os.lstat(current)
        except FileNotFoundError:
            return
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"refusing symlink path component: {_sanitize_text(part)}")


def _open_dir_fd(directory, *, create):
    directory = Path(directory)
    _refuse_symlink_ancestors(directory)
    if create:
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        _refuse_symlink_ancestors(directory)
    try:
        return os.open(directory, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"refusing symlink directory: {_sanitize_text(directory.name)}") from exc
        raise


def _write_all(fd, payload):
    view = memoryview(payload)
    written = 0
    while written < len(view):
        count = os.write(fd, view[written:])
        if count <= 0:
            raise OSError("short write")
        written += count


def _loads_strict_json(raw, *, max_bytes=_STATE_MAX_BYTES):
    if isinstance(max_bytes, bool) or type(max_bytes) is not int or max_bytes <= 0:
        raise ValueError("max_bytes must be a positive integer")
    if isinstance(raw, (bytes, bytearray)):
        if len(raw) > max_bytes:
            raise ValueError("JSON input exceeds size limit")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("invalid UTF-8 JSON") from exc
    elif isinstance(raw, str):
        if len(raw) > max_bytes:
            raise ValueError("JSON input exceeds size limit")
        try:
            encoded = raw.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValueError("JSON contains lone surrogate") from exc
        if len(encoded) > max_bytes:
            raise ValueError("JSON input exceeds size limit")
        text = raw
    else:
        raise ValueError("JSON input must be str or bytes")

    def reject_constant(token):
        raise ValueError(f"non-standard JSON constant: {token}")

    def parse_float(token):
        value = float(token)
        if not math.isfinite(value):
            raise ValueError("non-finite JSON number")
        return value

    def no_duplicate_keys(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError("duplicate JSON key")
            obj[key] = value
        return obj

    try:
        data = json.loads(
            text,
            strict=True,
            parse_constant=reject_constant,
            parse_float=parse_float,
            object_pairs_hook=no_duplicate_keys,
        )
    except RecursionError as exc:
        raise ValueError("JSON nesting too deep") from exc

    stack = [(data, 1 if isinstance(data, (dict, list)) else 0)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, str):
            if any(0xD800 <= ord(ch) <= 0xDFFF for ch in node):
                raise ValueError("JSON contains lone surrogate")
        elif isinstance(node, dict):
            if depth > _MAX_JSON_DEPTH:
                raise ValueError("JSON nesting depth exceeds limit")
            for key, value in node.items():
                if any(0xD800 <= ord(ch) <= 0xDFFF for ch in key):
                    raise ValueError("JSON contains lone surrogate")
                if isinstance(value, (dict, list)):
                    stack.append((value, depth + 1))
                elif isinstance(value, str) and any(0xD800 <= ord(ch) <= 0xDFFF for ch in value):
                    raise ValueError("JSON contains lone surrogate")
        elif isinstance(node, list):
            if depth > _MAX_JSON_DEPTH:
                raise ValueError("JSON nesting depth exceeds limit")
            for item in node:
                if isinstance(item, (dict, list)):
                    stack.append((item, depth + 1))
                elif isinstance(item, str) and any(0xD800 <= ord(ch) <= 0xDFFF for ch in item):
                    raise ValueError("JSON contains lone surrogate")
    return data


def _validate_timeout(timeout):
    if isinstance(timeout, bool) or type(timeout) not in (int, float):
        raise ProbeError("invalid command timeout")
    try:
        value = float(timeout)
    except OverflowError as exc:
        raise ProbeError("invalid command timeout") from exc
    if not math.isfinite(value) or value <= 0 or value > _MAX_COMMAND_TIMEOUT:
        raise ProbeError("invalid command timeout")
    return value


def tool_path(name):
    if not isinstance(name, str) or not name or _has_unsafe_unicode(name):
        return None
    directory = os.environ.get("ADE_VM_REAPER_TOOL_DIR")
    if directory is None:
        return shutil.which(name)
    if not directory or _has_unsafe_unicode(directory) or Path(name).name != name:
        return None
    candidate = Path(directory).absolute() / name
    return str(candidate) if candidate.is_file() and os.access(candidate, os.X_OK) else None


def command(*argv, accepted=(0,), timeout=3):
    if not argv or not all(isinstance(arg, str) and "\x00" not in arg for arg in argv):
        raise ProbeError("invalid command arguments")
    label = " ".join(_sanitize_text(arg) for arg in argv[:2])
    validated_timeout = _validate_timeout(timeout)
    executable = tool_path(argv[0])
    if not executable or "\x00" in executable:
        raise ProbeError(f"{label}: executable unavailable")
    try:
        result = subprocess.run(
            [executable, *argv[1:]],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=validated_timeout,
            env={**os.environ, "LC_ALL": "C"},
        )
    except _CONTROL_ERRORS as exc:
        raise ProbeError(f"{label}: {type(exc).__name__}") from exc
    if type(result.returncode) is not int:
        raise ProbeError(f"{label}: invalid exit status")
    if result.returncode not in accepted:
        raise ProbeError(f"{label}: exit {result.returncode}")
    return result


def decode(raw):
    try:
        return _loads_strict_json(raw, max_bytes=_SUBPROCESS_JSON_MAX_BYTES)
    except (ValueError, OverflowError, RecursionError) as exc:
        raise ProbeError("invalid JSON") from exc


def rows(raw, *, lines=False):
    if not isinstance(raw, str):
        raise ProbeError("invalid JSON")
    try:
        if len(raw) > _SUBPROCESS_JSON_MAX_BYTES or len(raw.encode("utf-8")) > _SUBPROCESS_JSON_MAX_BYTES:
            raise ProbeError("invalid JSON")
    except UnicodeEncodeError as exc:
        raise ProbeError("invalid JSON") from exc
    if lines and not raw.lstrip().startswith("["):
        records = [decode(line) for line in raw.splitlines() if line.strip()]
    else:
        records = decode(raw)
    if not isinstance(records, list) or not all(isinstance(row, dict) for row in records):
        raise ProbeError("expected an array of objects")
    return records


def identifier(value):
    if (
        not isinstance(value, str)
        or not value
        or value != value.strip()
        or _has_unsafe_unicode(value)
        or not value.isprintable()
        or value.startswith("-")
        or "/" in value
        or "\\" in value
        or value in {".", ".."}
    ):
        raise ValueError("invalid name or owner")
    return value


def field(record, key, kind):
    value = record.get(key) if isinstance(record, dict) else None
    if not isinstance(value, kind) or (kind is int and isinstance(value, bool)):
        raise ProbeError(f"missing or invalid {key}")
    return value


@dataclass
class VM:
    backend: str
    name: str
    stop: tuple = ()
    # None means workload is opaque. Explicit release is required in that case.
    busy: bool | None = None
    started: str | None = None
    uptime: str | None = None
    hold: str | None = None
    last_up: str | None = None

    @property
    def lifecycle(self):
        return self.started or self.last_up

    @property
    def key(self):
        return f"{self.backend}/{self.name}"


def tart():
    result = []
    for row in rows(command("tart", "list", "--format", "json").stdout):
        if field(row, "Running", bool):
            name = identifier(field(row, "Name", str))
            result.append(VM("tart", name, ("tart", "stop", name)))
    return result


def apple():
    status = command("container", "system", "status", accepted=(0, 1))
    output = f"{status.stdout or ''}\n{status.stderr or ''}"
    if status.returncode == 1 and re.search(r"apiserver.*(?:not running|unregistered)", output, re.I):
        return []
    if status.returncode:
        raise ProbeError("container system status failed")
    containers = rows(command("container", "list", "--all", "--format", "json").stdout)
    active = []
    for row in containers:
        state = field(field(row, "status", dict), "state", str).lower()
        if state in {"stopped", "exited", "created"}:
            continue
        name = identifier(field(field(row, "configuration", dict), "id", str))
        active.append(VM("container", name, ("container", "stop", name),
                         busy=None if state == "running" else True))
    return active + [VM("container-system", "apiserver", ("container", "system", "stop"),
                        busy=bool(active))]


def kiri():
    status = command("kiri", "engine", "status", "--json", accepted=(0, 1))
    engine = decode(status.stdout)
    state = field(engine, "state", str)
    if state in {"asleep", "stopped", "not_running"}:
        return []
    if state != "running" or status.returncode:
        raise ProbeError("unrecognized Kiri engine state")
    count = engine.get("containers_running")
    result = [VM("kiri-engine", "engine", busy=type(count) is not int or count != 0,
                 hold="Kiri manages engine sleep")]
    # The machine and cluster queries can wake the engine. Avoid them when
    # status (which never wakes it) already shows that no containers are running.
    if type(count) is int and count == 0:
        return result
    for row in rows(command("kiri", "machine", "list", "--json").stdout):
        if field(row, "state", str) == "running":
            name = identifier(field(row, "name", str))
            result.append(VM("kiri-machine", name, ("kiri", "machine", "stop", name),
                             uptime=field(row, "status", str)))
    cluster = decode(command("kiri", "k8s", "status", "--json").stdout)
    if not isinstance(cluster, dict) or "state" not in cluster:
        raise ProbeError("unrecognized Kiri cluster status")
    if cluster["state"] == "running":
        result.append(VM("kiri-k8s", "kiri", ("kiri", "k8s", "stop")))
    return result


def podman():
    result = []
    for row in rows(command("podman", "machine", "list", "--format", "json").stdout):
        if not field(row, "Running", bool):
            continue
        name = identifier(field(row, "Name", str))
        # Inspect both stores on this specific local VM, independent of the
        # active Podman connection and its rootful setting.
        guest = ("podman", "machine", "ssh", name)
        ps = ("podman", "ps", "-a", "--external", "--format", "json")
        user = rows(command(*guest, *ps).stdout)
        root = rows(command(*guest, "sudo", "-n", *ps).stdout)
        # External/Buildah containers have State "storage", regardless of
        # their process state. Treat their presence as a workload.
        states = {field(container, "State", str).lower() for container in user + root}
        busy = bool(states - {"configured", "created", "exited", "stopped"})
        result.append(VM("podman", name, ("podman", "machine", "stop", name),
                         busy=busy, last_up=field(row, "LastUp", str)))
    return result


def lima():
    result = []
    for row in rows(command("limactl", "list", "--json").stdout, lines=True):
        if field(row, "status", str).lower() == "running":
            name = identifier(field(row, "name", str))
            result.append(VM("lima", name, ("limactl", "stop", name)))
    return result


PROBES = {"tart": tart, "container": apple, "kiri": kiri, "podman": podman, "limactl": lima}
BACKENDS = ("tart", "container", "container-system", "kiri-machine", "kiri-k8s",
            "kiri-engine", "podman", "lima", "try-omarchy")


def probe(tool):
    try:
        return PROBES[tool](), None
    except (ProbeError, KeyError, *_CONTROL_ERRORS) as exc:
        return [], f"{_sanitize_text(tool)}: {_sanitize_text(str(exc))}"


def omarchy(ps_bin=None):
    try:
        from ade_try_omarchy import detect_vm_processes

        info = detect_vm_processes(ps_bin=ps_bin)
    except (KeyError, TypeError, ImportError, *_CONTROL_ERRORS) as exc:
        return [], f"try-omarchy: {type(exc).__name__}"
    if not isinstance(info, dict) or info.get("note"):
        return [], "try-omarchy: process inventory unavailable"
    if not info.get("vm_running"):
        return [], None
    return [VM("try-omarchy", "Try Omarchy", hold="GUI VM requires operator shutdown")], None


def inventory():
    installed = [tool for tool in PROBES if tool_path(tool)]
    results = {}
    if installed:
        with ThreadPoolExecutor(max_workers=len(installed)) as pool:
            results = dict(zip(installed, pool.map(probe, installed), strict=True))
    # Try Omarchy ships as a macOS app and has no backend executable on PATH.
    if sys.platform == "darwin":
        if "ADE_VM_REAPER_TOOL_DIR" not in os.environ:
            results["try-omarchy"] = omarchy()
        elif ps_bin := tool_path("ps"):
            results["try-omarchy"] = omarchy(ps_bin)
    return results


def state_root():
    raw_xdg = os.environ.get("XDG_STATE_HOME")
    if raw_xdg is None or raw_xdg == "":
        return _safe_home() / ".local" / "state" / "djbclark-ade"
    return _expand_user_path(raw_xdg) / "djbclark-ade"


@contextmanager
def lock(directory):
    directory = Path(directory)
    dir_fd = None
    fd = None
    locked = False
    try:
        dir_fd = _open_dir_fd(directory, create=True)
        try:
            fd = os.open(
                ".lock",
                os.O_CREAT | os.O_RDWR | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC,
                0o600,
                dir_fd=dir_fd,
            )
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise ValueError("refusing symlink lock file") from exc
            raise
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("VM lease lock file is not a regular file")
        os.fchmod(fd, 0o600)
        until = time.monotonic() + LOCK_TIMEOUT
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                locked = True
                break
            except BlockingIOError:
                left = until - time.monotonic()
                if left <= 0:
                    raise ValueError(f"VM lease lock busy after {LOCK_TIMEOUT:g}s; retry shortly") from None
                time.sleep(min(0.1, left))
        yield
    finally:
        if locked and fd is not None:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        _close_fd(fd)
        _close_fd(dir_fd)


def numeric_timestamp(value):
    if isinstance(value, bool) or type(value) not in (int, float):
        return False
    try:
        return math.isfinite(value)
    except OverflowError:
        return False


def _validate_grace(value):
    if not numeric_timestamp(value) or value < 0 or value > _MAX_GRACE_SECONDS:
        raise ValueError("grace must be a finite duration up to 1 year")
    return value


def read_state(path, *, observations=False):
    path = Path(path)
    label = _sanitize_text(path.name)
    if not path.name or path.name in {".", ".."} or "/" in path.name or "\x00" in path.name:
        raise ValueError("invalid state filename")
    dir_fd = None
    fd = None
    try:
        try:
            dir_fd = _open_dir_fd(path.parent, create=False)
        except FileNotFoundError:
            return {}
        try:
            fd = os.open(
                path.name,
                os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC,
                dir_fd=dir_fd,
            )
        except FileNotFoundError:
            return {}
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise ValueError(f"refusing symlink state file: {label}") from exc
            raise
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"invalid VM state in {label}")
        if st.st_size > _STATE_MAX_BYTES:
            raise ValueError(f"VM state too large in {label}")
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, _STATE_MAX_BYTES - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > _STATE_MAX_BYTES:
                raise ValueError(f"VM state too large in {label}")
            chunks.append(chunk)
        raw = b"".join(chunks)
    finally:
        _close_fd(fd)
        _close_fd(dir_fd)
    try:
        data = _loads_strict_json(raw, max_bytes=_STATE_MAX_BYTES)
    except (ValueError, OverflowError, RecursionError) as exc:
        raise ValueError(f"invalid VM state in {label}") from exc
    if not isinstance(data, dict) or not all(isinstance(k, str) and isinstance(row, dict) for k, row in data.items()):
        raise ValueError(f"invalid VM state in {label}")
    for row in data.values():
        if observations:
            valid = all(numeric_timestamp(row.get(key)) for key in ("since", "seen", "activity"))
        else:
            valid = all(isinstance(owner, str) and isinstance(holder, dict)
                        and numeric_timestamp(holder.get("touched_at"))
                        and ("released_at" not in holder or numeric_timestamp(holder["released_at"]))
                        for owner, holder in row.items())
        if not valid:
            raise ValueError(f"invalid VM state in {label}")
    return data


def write_state(path, data):
    path = Path(path)
    if not path.name or path.name in {".", ".."} or "/" in path.name or "\x00" in path.name:
        raise ValueError("invalid state filename")
    payload = json.dumps(data, allow_nan=False).encode("utf-8")
    dir_fd = None
    tmp_fd = None
    tmp_name = None
    replaced = False
    try:
        dir_fd = _open_dir_fd(path.parent, create=True)
        for _ in range(16):
            candidate = f".{path.name}.{os.getpid()}.{secrets.token_hex(8)}.tmp"
            try:
                tmp_fd = os.open(
                    candidate,
                    os.O_CREAT | os.O_EXCL | os.O_WRONLY | _O_NOFOLLOW | _O_CLOEXEC,
                    0o600,
                    dir_fd=dir_fd,
                )
                tmp_name = candidate
                break
            except FileExistsError:
                continue
        if tmp_fd is None or tmp_name is None:
            raise OSError("unable to allocate temporary state file")
        os.fchmod(tmp_fd, 0o600)
        _write_all(tmp_fd, payload)
        os.fsync(tmp_fd)
        fd_to_close = tmp_fd
        tmp_fd = None
        os.close(fd_to_close)
        os.replace(tmp_name, path.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        replaced = True
        os.fsync(dir_fd)
    except BaseException:
        if tmp_name is not None and not replaced and dir_fd is not None:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
        raise
    finally:
        _close_fd(tmp_fd)
        _close_fd(dir_fd)


def change_lease(leases, args, now):
    if not numeric_timestamp(now):
        raise ValueError("invalid timestamp")
    if args.backend not in BACKENDS:
        raise ValueError("invalid backend")
    if args.action not in ("acquire", "touch", "release"):
        raise ValueError("invalid lease action")
    key = f"{args.backend}/{identifier(args.name)}"
    owner = identifier(args.owner)
    if args.reason is not None and (not isinstance(args.reason, str) or _has_unsafe_unicode(args.reason)):
        raise ValueError("invalid lease reason")
    holders = leases.setdefault(key, {})
    old = holders.get(owner)
    if args.action == "acquire":
        if old and "released_at" not in old:
            raise ValueError("lease already acquired by this owner; use touch or a distinct owner")
        holders[owner] = {"touched_at": now, "reason": args.reason}
    elif not old or "released_at" in old:
        raise ValueError("no open lease for this owner")
    elif args.action == "touch":
        old["touched_at"] = now
    else:
        old["released_at"] = now


def live_lease(holder, now, grace):
    if not numeric_timestamp(now):
        raise ValueError("invalid timestamp")
    grace = _validate_grace(grace)
    return "released_at" not in holder and now - holder["touched_at"] < grace


def stale_release(holders, now, grace):
    if not numeric_timestamp(now):
        raise ValueError("invalid timestamp")
    grace = _validate_grace(grace)
    # A release for an opaque guest has no verified boot token. Bound how
    # long it can authorize stopping another VM under the same name.
    return (bool(holders) and all("released_at" in h for h in holders.values())
            and now - max(h["released_at"] for h in holders.values()) > grace + 3 * REAP_CADENCE)


def classify(vm, holders, observation, now, grace):
    if not numeric_timestamp(now):
        raise ValueError("invalid timestamp")
    grace = _validate_grace(grace)
    latest = max((h.get("released_at", h["touched_at"]) for h in holders.values()), default=0)
    live = any(live_lease(holder, now, grace) for holder in holders.values())
    released = bool(holders) and all("released_at" in h for h in holders.values())
    if live or vm.busy is True:
        return "in-use", None, None
    if vm.busy is None and (not released or stale_release(holders, now, grace)):
        return "in-use", None, None
    if vm.busy is False:
        # Trust a continuous sequence of apply observations. A failed/missed
        # sample, lifecycle change or intervening lease activity restarts it.
        since = now
        if (observation and observation.get("lifecycle") == vm.lifecycle
                and observation["activity"] == latest
                and 0 <= now - observation["seen"] <= REAP_CADENCE + 60):
            since = observation["since"]
    else:
        since = latest
    since = min(now, max(since, latest))
    idle = now - since
    if not math.isfinite(idle):
        raise ValueError("non-finite idle duration")
    verdict = "idle-grace"
    if idle >= grace:
        verdict = "idle-overdue" if holders else "unleased-overdue"
    return verdict, int(idle), {"since": since, "seen": now, "lifecycle": vm.lifecycle, "activity": latest}


def kiri_peers_clear():
    # The skill requires asking any peer who might be using the shared
    # cluster. The unattended job can proceed only when there are no peers
    # to ask. An unavailable or malformed fleet listing is a hold.
    try:
        agents = rows(command("paseo", "ls", "-g", "--json").stdout)
    except (ProbeError, *_CONTROL_ERRORS):
        return False
    return not agents


def audit(root, backend, name, action, result):
    path = Path(root) / "vm-reaper"
    at = time.time()
    if not numeric_timestamp(at):
        raise ValueError("invalid audit timestamp")
    payload = (
        json.dumps(
            {
                "at": at,
                "backend": _sanitize_text(backend),
                "name": _sanitize_text(name),
                "action": _sanitize_text(action),
                "result": _sanitize_text(result),
            },
            allow_nan=False,
        )
        + "\n"
    ).encode("utf-8")
    dir_fd = None
    fd = None
    try:
        dir_fd = _open_dir_fd(path, create=True)
        try:
            fd = os.open(
                "actions.jsonl",
                os.O_WRONLY | os.O_CREAT | os.O_APPEND | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC,
                0o600,
                dir_fd=dir_fd,
            )
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise ValueError("refusing symlink audit log") from exc
            if exc.errno == errno.ENXIO:
                raise ValueError("audit log is not a regular file") from exc
            raise
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("audit log is not a regular file")
        os.fchmod(fd, 0o600)
        _write_all(fd, payload)
        os.fsync(fd)
    finally:
        _close_fd(fd)
        _close_fd(dir_fd)


def inspect(root, grace, *, apply=False):
    grace = _validate_grace(grace)
    probes = inventory() if not apply else None
    if probes == {} or (apply and sys.platform != "darwin"
                        and not any(tool_path(tool) for tool in PROBES)):
        return [], [], 0
    directory = Path(root) / "vm-leases"
    with lock(directory) if apply else nullcontext():
        leases_path = directory / "leases.json"
        observations_path = directory / "idle.json"
        leases = read_state(leases_path)
        previous = read_state(observations_path, observations=True)
        if apply:
            probes = inventory()
        now = time.time()
        if not numeric_timestamp(now):
            raise ValueError("invalid timestamp")
        errors = [_sanitize_text(error) for _, error in probes.values() if error]
        output, observations = [], {}
        stopped = False
        for tool, (vms, _) in probes.items():
            for vm in vms:
                holders = leases.get(vm.key, {})
                verdict, idle, observation = classify(vm, holders, previous.get(vm.key), now, grace)
                if observation:
                    observations[vm.key] = observation
                row = {"backend": vm.backend, "name": vm.name, "state": "running",
                       "started": vm.started, "uptime": vm.uptime, "last_up": vm.last_up, "lease": holders,
                       "live_lease": any(live_lease(h, now, grace) for h in holders.values()),
                       "stale_open_lease": any("released_at" not in h and not live_lease(h, now, grace)
                                               for h in holders.values()),
                       "idle_seconds": idle, "verdict": verdict, "busy": vm.busy, "hold": vm.hold}
                if vm.busy is None and stale_release(holders, now, grace):
                    row["hold"] = STALE_RELEASE_HOLD
                elif verdict == "in-use" and vm.busy is None and not vm.hold:
                    row["hold"] = "workload status unavailable without a completed lease"
                if vm.backend == "kiri-k8s" and verdict in OVERDUE and not kiri_peers_clear():
                    row["hold"] = "Kiri peer check required"
                output.append(row)
                if not apply or not vm.stop or row["hold"] or verdict not in OVERDUE:
                    continue
                try:
                    # Recheck dependencies and workload immediately before stopping.
                    fresh = next((candidate for candidate in PROBES[tool]()
                                  if candidate.key == vm.key), None)
                    if fresh is None or fresh.lifecycle != vm.lifecycle:
                        observations.pop(vm.key, None)
                        continue
                    recheck_now = time.time()
                    if not numeric_timestamp(recheck_now):
                        raise ValueError("invalid timestamp")
                    check, _, _ = classify(fresh, holders, observation, recheck_now, grace)
                    if check not in OVERDUE:
                        observations.pop(vm.key, None)
                        continue
                    if vm.backend == "kiri-k8s" and not kiri_peers_clear():
                        row["hold"] = "Kiri peer check required"
                        continue
                except (ProbeError, KeyError, *_CONTROL_ERRORS) as exc:
                    errors.append(f"{_sanitize_text(vm.key)}: {_sanitize_text(str(exc))}")
                    audit(root, vm.backend, vm.name, "stop", "probe-failed")
                    observations.pop(vm.key, None)
                    continue
                try:
                    command(*vm.stop, timeout=60)
                except (ProbeError, KeyError, *_CONTROL_ERRORS) as exc:
                    errors.append(f"{_sanitize_text(vm.key)}: {_sanitize_text(str(exc))}")
                    audit(root, vm.backend, vm.name, "stop", "failed")
                else:
                    audit(root, vm.backend, vm.name, "stop", "stopped")
                    row["stopped"] = True
                    observations.pop(vm.key, None)
                    leases.pop(vm.key, None)
                    write_state(leases_path, leases)
                    stopped = True
        if apply:
            # Successful inventory must confirm absence. An open lease can
            # belong to a job that has acquired it but has yet to boot.
            backend_tool = {"container-system": "container", "lima": "limactl",
                            "kiri-machine": "kiri", "kiri-engine": "kiri",
                            "kiri-k8s": "kiri"}
            seen = {vm.key for vms, _ in probes.values() for vm in vms}
            dropped = []
            for key, holders in list(leases.items()):
                backend, _, name = key.partition("/")
                tool = backend_tool.get(backend, backend)
                if tool not in probes or probes[tool][1] is not None or key in seen or not holders:
                    continue
                open_holders = [h for h in holders.values() if "released_at" not in h]
                if any(now - h["touched_at"] <= ABANDONED_LEASE_AGE for h in open_holders):
                    continue
                del leases[key]
                dropped.append((backend, name, "abandoned" if open_holders else "released"))
            if dropped:
                write_state(leases_path, leases)
                for backend, name, result in dropped:
                    audit(root, backend, name, "lease-drop", result)
        if apply and observations != previous:
            write_state(observations_path, observations)
    overdue = any(row["verdict"] in OVERDUE for row in output)
    return output, errors, 3 if errors else int(stopped if apply else overdue)


def grace_seconds(override=None):
    value = 900 if override is None else override
    if isinstance(value, bool) or type(value) is not int:
        raise ValueError("grace must be an integer from 600 to 900 seconds")
    if not (600 <= value <= 900 and value <= _MAX_GRACE_SECONDS):
        raise ValueError("grace must be an integer from 600 to 900 seconds")
    return value


def main():
    try:
        parser = argparse.ArgumentParser(description=__doc__)
        sub = parser.add_subparsers(dest="mode", required=True)
        scan = sub.add_parser("scan")
        scan.add_argument("--json", action="store_true")
        reap = sub.add_parser("reap")
        reap.add_argument("--grace", type=int)
        reap.add_argument("--apply", action="store_true")
        lease = sub.add_parser("lease")
        lease.add_argument("action", choices=("acquire", "touch", "release"))
        lease.add_argument("--backend", choices=BACKENDS, required=True)
        lease.add_argument("--name", required=True)
        lease.add_argument("--owner", default=os.environ.get("PASEO_AGENT_ID") or "local")
        lease.add_argument("--reason")
        args = parser.parse_args()
        root = state_root()
        if args.mode == "lease":
            directory = root / "vm-leases"
            path = directory / "leases.json"
            with lock(directory):
                leases = read_state(path)
                change_lease(leases, args, time.time())
                write_state(path, leases)
            return 0
        apply = getattr(args, "apply", False)
        output, errors, code = inspect(root, grace_seconds(getattr(args, "grace", None)), apply=apply)
        if getattr(args, "json", False):
            print(json.dumps({"vms": output, "errors": errors}, allow_nan=False))
        else:
            for row in output:
                if args.mode == "reap" and row["verdict"] not in OVERDUE:
                    continue
                action = row["verdict"]
                if row.get("stopped"):
                    action = "stopped"
                elif row["hold"]:
                    action = f"{action} ({_sanitize_text(row['hold'])})"
                elif args.mode == "reap" and not apply:
                    action = "would stop"
                print(f"{_sanitize_text(row['backend'])} {_sanitize_text(row['name'])} {_sanitize_text(action)}")
            for error in errors:
                print(f"ade-vm-reaper: {_sanitize_text(error)}", file=sys.stderr)
        return code
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError, OverflowError, RecursionError, KeyError, TypeError) as exc:
        print(f"ade-vm-reaper: {_sanitize_text(str(exc))}", file=sys.stderr)
        return 2
