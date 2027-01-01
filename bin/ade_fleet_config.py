"""ade_fleet_config: strict loader and validator for config/fleet.toml, local site overlay, and .ade/fleet.toml.

Reads tracked generic defaults from ``config/fleet.toml`` and merges an optional
local site overlay (``~/.config/djbclark-ade/fleet.toml`` or ``ADE_FLEET_OVERLAY``)
opened with ``O_NOFOLLOW``, same-UID, and non-group/world-writable checks. Never
reads or mutates ``config/ade.toml``. Unknown keys fail closed with
``FleetConfigError``.

Also provides ``load_repo_fleet_config(repo_dir)`` to strictly validate optional
per-repo ``.ade/fleet.toml`` files.
"""
from __future__ import annotations

import copy
import difflib
import errno
import math
import os
import re
import socket
import stat
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - Python < 3.11 fallback
    import tomli as tomllib  # type: ignore[no-redef]


SCHEMA_VERSION = 1
REPO_SCHEMA_VERSION = 1

TOP_LEVEL_KEYS: frozenset[str] = frozenset({"schema_version", "fleet"})

FLEET_KEYS: frozenset[str] = frozenset({
    "enabled",
    "default_interactive",
    "nats_prefix",
    "beacon_stale_seconds",
    "beacon_future_skew_seconds",
    "probe_cache_seconds",
    "ssh_connect_timeout_s",
    "build_shadow_ttl_days",
    "max_host_rank_tradeoff",
    "default_build_os",
    "headless_mac_min_battery_pct",
    "headless_mac_require_ac_for_builds",
    "frontier_nats_ledger",
    "profiles",
    "sync_deny",
    "memory",
    "host",
})

PROFILE_NAMES: frozenset[str] = frozenset({"interactive", "headless"})

PROFILE_KEYS: frozenset[str] = frozenset({
    "admit_per_core",
    "boost_per_core",
    "load_per_core",
    "max_compressor_s",
    "max_swapins_s",
    "gui_hog",
    "bg_cpus",
    "bg_test_slots",
    "bg_gradle_slots",
    "bg_max_load_per_core",
})

SYNC_DENY_KEYS: frozenset[str] = frozenset({"patterns"})

HOST_KEYS: frozenset[str] = frozenset({
    "name",
    "server_id",
    "ssh_alias",
    "os",
    "arch",
    "enrolled_expected",
    "eligible_workers",
    "eligible_builds",
    "interactive_candidate",
    "allow_private_repos",
    "max_agents_interactive",
    "max_agents_headless",
    "memory_cap_gb",
    "memory_preferred",
    "cgroup_slice",
    "exec_path",
    "capabilities",
    "repo_roots",
    "min_free_mb_interactive",
    "min_free_mb_headless",
    "admit_per_core_headless",
    "boost_per_core_headless",
    "bg_cpus_headless",
    "bg_test_slots_headless",
})

HOST_REQUIRED_KEYS: tuple[str, ...] = ("name", "server_id", "os", "arch")
HOST_OS_CHOICES: tuple[str, ...] = ("macos", "linux")
HOST_ARCH_CHOICES: tuple[str, ...] = ("arm64", "x86_64")

REPO_FLEET_KEYS: frozenset[str] = frozenset({
    "schema",
    "worker_os",
    "memory_class",
    "heavy_commands",
    "build_os",
    "lead_host",
    "required_capabilities",
    "local_only_paths",
    "macos_only_paths",
    "extra_sync_excludes",
    "max_untracked_file_mib",
})

MEMORY_CLASSES = ("normal", "heavy")

WORKER_OS_CHOICES: tuple[str, ...] = ("any", "macos", "linux")
BUILD_OS_CHOICES: tuple[str, ...] = ("same", "any", "macos", "linux")
LEAD_HOST_CHOICES: tuple[str, ...] = ("auto", "local")

_HOST_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
_SERVER_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z")
_SSH_ALIAS_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@:-]{0,127}\Z")
_NATS_PREFIX_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")

_BAD_CHAR_CATEGORIES: frozenset[str] = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)

MAX_CONFIG_BYTES = 1 * 1024 * 1024
MAX_TOML_BYTES = MAX_CONFIG_BYTES
MAX_SSH_CONNECT_TIMEOUT_S = 86400.0


class FleetConfigError(ValueError):
    """Raised when tracked fleet config, site overlay, or repo .ade/fleet.toml is invalid or unsafe."""


@dataclass(frozen=True)
class HostConfig:
    name: str
    server_id: str
    os: str
    arch: str
    ssh_alias: str | None = None
    eligible_workers: bool = False
    eligible_builds: bool = False
    interactive_candidate: bool = False
    allow_private_repos: bool = False
    max_agents_interactive: int | None = None
    max_agents_headless: int | None = None
    memory_cap_gb: float | None = None
    cgroup_slice: str | None = None
    exec_path: str | None = None
    capabilities: tuple[str, ...] = ()
    repo_roots: tuple[str, ...] = ()
    min_free_mb_interactive: float | None = None
    min_free_mb_headless: float | None = None
    admit_per_core_headless: float | None = None
    boost_per_core_headless: float | None = None
    bg_cpus_headless: int | None = None
    bg_test_slots_headless: int | None = None
    enrolled_expected: bool = True
    memory_preferred: bool = False

    @property
    def excluded(self) -> bool:
        return not (self.eligible_workers or self.eligible_builds or self.interactive_candidate)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "name": self.name,
            "server_id": self.server_id,
            "os": self.os,
            "arch": self.arch,
            "enrolled_expected": self.enrolled_expected,
            "eligible_workers": self.eligible_workers,
            "memory_preferred": self.memory_preferred,
            "eligible_builds": self.eligible_builds,
            "interactive_candidate": self.interactive_candidate,
            "allow_private_repos": self.allow_private_repos,
            "capabilities": list(self.capabilities),
            "repo_roots": list(self.repo_roots),
        }
        for key in (
            "ssh_alias",
            "max_agents_interactive",
            "max_agents_headless",
            "memory_cap_gb",
            "cgroup_slice",
            "exec_path",
            "min_free_mb_interactive",
            "min_free_mb_headless",
            "admit_per_core_headless",
            "boost_per_core_headless",
            "bg_cpus_headless",
            "bg_test_slots_headless",
        ):
            val = getattr(self, key)
            if val is not None:
                out[key] = val
        return out


@dataclass(frozen=True)
class FleetConfig:
    schema_version: int
    enabled: bool
    default_interactive: str | None
    nats_prefix: str
    beacon_stale_seconds: float
    beacon_future_skew_seconds: float
    probe_cache_seconds: float
    ssh_connect_timeout_s: float
    build_shadow_ttl_days: int
    max_host_rank_tradeoff: int
    default_build_os: str
    headless_mac_min_battery_pct: float
    headless_mac_require_ac_for_builds: bool
    profiles: dict[str, dict[str, Any]]
    sync_deny_patterns: tuple[str, ...]
    frontier_nats_ledger: bool = False
    hosts: tuple[HostConfig, ...] = ()
    base_path: str = ""
    overlay_path: str | None = None
    heavy_commands: tuple[str, ...] = ()
    _by_name: dict[str, HostConfig] = field(init=False, repr=False, compare=False)
    _by_server_id: dict[str, HostConfig] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "_by_name", {h.name: h for h in self.hosts})
        object.__setattr__(self, "_by_server_id", {h.server_id: h for h in self.hosts})

    def host_by_name(self, name: str) -> HostConfig | None:
        return self._by_name.get(name)

    def host_by_server_id(self, server_id: str) -> HostConfig | None:
        return self._by_server_id.get(server_id)

    def interactive_candidates(self) -> tuple[str, ...]:
        return tuple(h.name for h in self.hosts if h.interactive_candidate)

    def all_capabilities(self) -> frozenset[str]:
        caps: set[str] = set()
        for h in self.hosts:
            caps.update(h.capabilities)
        return frozenset(caps)

    def detect_local_host(self, environ: dict[str, str] | None = None) -> str:
        env = environ if environ is not None else os.environ
        override = (env.get("ADE_FLEET_LOCAL_HOST") or "").strip()
        if override:
            return override
        raw_host = socket.gethostname().strip()
        short = raw_host.split(".", 1)[0]
        for candidate in (raw_host, short, raw_host.lower(), short.lower()):
            if candidate in self._by_name:
                return candidate
        return short or raw_host or "localhost"

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "fleet": {
                "enabled": self.enabled,
                "default_interactive": self.default_interactive,
                "nats_prefix": self.nats_prefix,
                "beacon_stale_seconds": self.beacon_stale_seconds,
                "beacon_future_skew_seconds": self.beacon_future_skew_seconds,
                "probe_cache_seconds": self.probe_cache_seconds,
                "ssh_connect_timeout_s": self.ssh_connect_timeout_s,
                "build_shadow_ttl_days": self.build_shadow_ttl_days,
                "max_host_rank_tradeoff": self.max_host_rank_tradeoff,
                "default_build_os": self.default_build_os,
                "headless_mac_min_battery_pct": self.headless_mac_min_battery_pct,
                "headless_mac_require_ac_for_builds": self.headless_mac_require_ac_for_builds,
                "frontier_nats_ledger": self.frontier_nats_ledger,
                "profiles": copy.deepcopy(self.profiles),
                "sync_deny": {"patterns": list(self.sync_deny_patterns)},
                "memory": {"heavy_commands": list(self.heavy_commands)},
                "host": [h.to_dict() for h in self.hosts],
            },
            "provenance": {
                "base_path": self.base_path,
                "overlay_path": self.overlay_path,
            },
        }


def repo_root_from_here() -> Path:
    return Path(__file__).resolve().parent.parent


def default_base_path(root: Path | None = None) -> Path:
    return (root or repo_root_from_here()) / "config" / "fleet.toml"


def _has_forbidden_chars(text: str) -> bool:
    return any(unicodedata.category(ch) in _BAD_CHAR_CATEGORIES for ch in text)


def _validate_fs_path(path: Any, where: str = "path") -> Path:
    try:
        raw = os.fspath(path)
    except TypeError as exc:
        raise FleetConfigError(f"{where}: invalid path ({exc})") from exc
    if isinstance(raw, bytes):
        raise FleetConfigError(f"{where}: bytes path is not supported")
    if not isinstance(raw, str):
        raise FleetConfigError(f"{where}: invalid path type {type(raw).__name__}")
    if not raw:
        raise FleetConfigError(f"{where}: path must not be empty")
    if _has_forbidden_chars(raw):
        raise FleetConfigError(
            f"{where}: path contains forbidden control, bidi, or surrogate characters"
        )
    return Path(raw)


def _safe_home(environ: Mapping[str, str] | None = None) -> Path:
    env = environ if environ is not None else os.environ
    raw = env.get("HOME")
    if not isinstance(raw, str) or not raw or not raw.strip():
        raise FleetConfigError("HOME environment variable must be set and non-empty")
    if raw != raw.strip():
        raise FleetConfigError(
            "HOME environment variable must not have leading or trailing whitespace"
        )
    if _has_forbidden_chars(raw):
        raise FleetConfigError(
            "HOME environment variable contains forbidden control, bidi, or surrogate characters"
        )
    home_path = Path(raw)
    if not home_path.is_absolute():
        raise FleetConfigError(f"HOME environment variable must be an absolute path: {raw!r}")
    return home_path


def _expand_user_path(
    raw: str,
    *,
    home: Path | None = None,
    environ: Mapping[str, str] | None = None,
    where: str = "path",
) -> Path:
    if not isinstance(raw, str) or not raw:
        raise FleetConfigError(f"{where}: path must be a non-empty string")
    if raw != raw.strip():
        raise FleetConfigError(f"{where}: path must not have leading or trailing whitespace")
    if _has_forbidden_chars(raw):
        raise FleetConfigError(
            f"{where}: path contains forbidden control, bidi, or surrogate characters"
        )
    if not raw.startswith("~"):
        return Path(raw)
    if raw == "~":
        return _validate_fs_path(home, "home") if home is not None else _safe_home(environ)
    if not raw.startswith("~/"):
        raise FleetConfigError(
            f"{where}: refusing unsupported tilde expansion {raw!r} (only '~/...' is allowed)"
        )
    rest = raw[2:]
    if rest.startswith(("/", "\\")):
        raise FleetConfigError(f"{where}: refusing ambiguous tilde path {raw!r}")
    base_home = _validate_fs_path(home, "home") if home is not None else _safe_home(environ)
    return base_home / rest if rest else base_home


def default_overlay_path(
    home: Path | None = None,
    environ: Mapping[str, str] | None = None,
) -> Path:
    env = environ if environ is not None else os.environ
    explicit = env.get("ADE_FLEET_OVERLAY")
    if explicit is not None and explicit != "":
        if not isinstance(explicit, str):
            raise FleetConfigError("ADE_FLEET_OVERLAY must be a string")
        return _expand_user_path(explicit, home=home, environ=env, where="ADE_FLEET_OVERLAY")
    base_home = _validate_fs_path(home, "home") if home is not None else _safe_home(env)
    return base_home / ".config" / "djbclark-ade" / "fleet.toml"


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _is_num(v: Any) -> bool:
    if not isinstance(v, (int, float)) or isinstance(v, bool):
        return False
    try:
        return math.isfinite(float(v))
    except (OverflowError, TypeError, ValueError):
        return False


def _close_fd(fd: int) -> None:
    try:
        os.close(fd)
    except OSError:
        pass


def _check_unknown_keys(table: dict[str, Any], allowed: frozenset[str], where: str) -> None:
    unknown = sorted(set(table) - allowed)
    if not unknown:
        return
    hints = []
    for key in unknown:
        close = difflib.get_close_matches(key, sorted(allowed), n=1)
        hints.append(f"{key!r} (did you mean {close[0]!r}?)" if close else repr(key))
    raise FleetConfigError(f"{where}: unknown key(s): {', '.join(hints)}")


def _read_toml_bytes(fd: int, path: Path) -> dict[str, Any]:
    try:
        fh = os.fdopen(fd, "rb")
    except OSError as exc:
        _close_fd(fd)
        raise FleetConfigError(f"{path}: read failed: {exc.strerror or exc}") from exc
    except BaseException:
        _close_fd(fd)
        raise
    try:
        with fh:
            chunks: list[bytes] = []
            total = 0
            limit = MAX_CONFIG_BYTES + 1
            while total < limit:
                chunk = fh.read(min(65536, limit - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            raw = b"".join(chunks)
    except OSError as exc:
        raise FleetConfigError(f"{path}: read failed: {exc.strerror or exc}") from exc
    if len(raw) > MAX_CONFIG_BYTES:
        raise FleetConfigError(f"{path}: exceeds maximum size ({MAX_CONFIG_BYTES} bytes)")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise FleetConfigError(f"{path}: invalid TOML ({exc})") from exc
    try:
        data = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, ValueError, RecursionError) as exc:
        raise FleetConfigError(f"{path}: invalid TOML ({exc})") from exc
    if not isinstance(data, dict):
        raise FleetConfigError(f"{path}: root must be a TOML table")
    return data


def _verify_and_read_toml_fd(fd: int, path: Path, *, check_uid_and_mode: bool) -> dict[str, Any]:
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise FleetConfigError(f"{path}: not a regular file")
        if check_uid_and_mode:
            uid = os.geteuid()
            if st.st_uid != uid:
                raise FleetConfigError(
                    f"{path}: unsafe owner uid {st.st_uid} (expected current uid {uid})"
                )
            if st.st_mode & 0o022:
                raise FleetConfigError(
                    f"{path}: unsafe permissions {stat.S_IMODE(st.st_mode):04o} "
                    "(must not be group- or world-writable)"
                )
        if st.st_size > MAX_CONFIG_BYTES:
            raise FleetConfigError(f"{path}: exceeds maximum size ({MAX_CONFIG_BYTES} bytes)")
    except FleetConfigError:
        _close_fd(fd)
        raise
    except OSError as exc:
        _close_fd(fd)
        raise FleetConfigError(f"{path}: {exc.strerror or exc}") from exc
    except BaseException:
        _close_fd(fd)
        raise
    return _read_toml_bytes(fd, path)


def read_base_toml(path: Path) -> dict[str, Any]:
    """Read the tracked base config/fleet.toml safely."""
    safe_path = _validate_fs_path(path, "base config")
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    try:
        fd = os.open(safe_path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise FleetConfigError(f"{safe_path}: refusing symlink (ELOOP)") from exc
        raise FleetConfigError(f"{safe_path}: {exc.strerror or exc}") from exc
    return _verify_and_read_toml_fd(fd, safe_path, check_uid_and_mode=False)


def _read_safe_toml_entry(
    open_name: str,
    display_path: Path,
    *,
    check_uid_and_mode: bool,
    dir_fd: int | None = None,
) -> dict[str, Any] | None:
    try:
        lst = os.lstat(open_name, dir_fd=dir_fd) if dir_fd is not None else os.lstat(open_name)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise FleetConfigError(f"{display_path}: {exc.strerror or exc}") from exc

    if stat.S_ISLNK(lst.st_mode):
        raise FleetConfigError(f"{display_path}: refusing symlink")
    if not stat.S_ISREG(lst.st_mode):
        raise FleetConfigError(f"{display_path}: not a regular file")

    flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    try:
        fd = (
            os.open(open_name, flags, dir_fd=dir_fd)
            if dir_fd is not None
            else os.open(open_name, flags)
        )
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise FleetConfigError(f"{display_path}: refusing symlink (ELOOP)") from exc
        raise FleetConfigError(f"{display_path}: {exc.strerror or exc}") from exc

    return _verify_and_read_toml_fd(fd, display_path, check_uid_and_mode=check_uid_and_mode)


def read_safe_toml(path: Path, *, check_uid_and_mode: bool) -> dict[str, Any] | None:
    """Open an optional TOML file with O_NOFOLLOW; return None only when genuinely absent.

    Rejects symlinks (including dangling symlinks), non-regular files, and (when
    ``check_uid_and_mode=True``) files not owned by ``os.geteuid()`` or with
    group/world write bits (``0o022``) set.
    """
    safe_path = _validate_fs_path(path, "config path")
    return _read_safe_toml_entry(
        str(safe_path), safe_path, check_uid_and_mode=check_uid_and_mode
    )


def _require_nonempty_str(table: dict[str, Any], key: str, where: str) -> str:
    val = table.get(key)
    if not isinstance(val, str) or not val.strip():
        raise FleetConfigError(f"{where}: `{key}` must be a non-empty string")
    if "\x00" in val:
        raise FleetConfigError(f"{where}: `{key}` contains NUL byte")
    if _has_forbidden_chars(val):
        raise FleetConfigError(
            f"{where}: `{key}` contains forbidden control, bidi, or surrogate characters"
        )
    return val


def _validate_str_list(val: Any, where: str) -> list[str]:
    if not isinstance(val, list) or not all(isinstance(x, str) and x.strip() for x in val):
        raise FleetConfigError(f"{where} must be a list of non-empty strings")
    if any("\x00" in x for x in val):
        raise FleetConfigError(f"{where} contains NUL byte")
    if any(_has_forbidden_chars(x) for x in val):
        raise FleetConfigError(
            f"{where} contains forbidden control, bidi, or surrogate characters"
        )
    return list(val)


def _validate_heavy_commands(value: Any, where: str) -> list[str]:
    patterns = _validate_str_list(value, f"{where}: heavy_commands")
    if any("\x00" in pattern for pattern in patterns):
        raise FleetConfigError(f"{where}: heavy_commands contains NUL byte")
    return patterns


def validate_repo_memory(raw: dict[str, Any], where: str) -> dict[str, Any]:
    memory_class = raw.get("memory_class", "normal")
    if memory_class not in MEMORY_CLASSES:
        raise FleetConfigError(f"{where}: memory_class must be one of {MEMORY_CLASSES}")
    return {
        "memory_class": memory_class,
        "heavy_commands": _validate_heavy_commands(raw.get("heavy_commands", []), where),
    }


def _validate_profile(table: Any, where: str, *, require_all: bool) -> dict[str, Any]:
    if not isinstance(table, dict):
        raise FleetConfigError(f"{where}: must be a table")
    _check_unknown_keys(table, PROFILE_KEYS, where)
    if require_all:
        missing = sorted(PROFILE_KEYS - set(table))
        if missing:
            raise FleetConfigError(f"{where}: missing required key(s): {missing}")
    out: dict[str, Any] = {}
    for key in ("admit_per_core", "boost_per_core", "load_per_core", "bg_max_load_per_core"):
        if key in table:
            v = table[key]
            if not _is_num(v) or float(v) <= 0:
                raise FleetConfigError(f"{where}.{key}: must be a positive number")
            out[key] = float(v)
    for key in ("max_compressor_s", "max_swapins_s"):
        if key in table:
            v = table[key]
            if not _is_num(v) or float(v) < 0:
                raise FleetConfigError(f"{where}.{key}: must be a non-negative number")
            out[key] = int(v) if _is_int(v) else float(v)
    if "gui_hog" in table:
        if not isinstance(table["gui_hog"], bool):
            raise FleetConfigError(f"{where}.gui_hog: must be a boolean")
        out["gui_hog"] = table["gui_hog"]
    for key in ("bg_cpus", "bg_test_slots", "bg_gradle_slots"):
        if key in table:
            v = table[key]
            if not _is_int(v) or v < 1:
                raise FleetConfigError(f"{where}.{key}: must be an integer >= 1")
            out[key] = v
    return out


def valid_host_name(name: str) -> bool:
    if not isinstance(name, str) or _has_forbidden_chars(name):
        return False
    return _HOST_NAME_RE.fullmatch(name) is not None


def _validate_host(entry: Any, index: int, source: str) -> HostConfig:
    where = f"{source}: [[fleet.host]][{index}]"
    if not isinstance(entry, dict):
        raise FleetConfigError(f"{where}: must be a table")
    _check_unknown_keys(entry, HOST_KEYS, where)
    missing = [k for k in HOST_REQUIRED_KEYS if k not in entry]
    if missing:
        raise FleetConfigError(f"{where}: missing required key(s): {missing}")

    name = _require_nonempty_str(entry, "name", where)
    if not valid_host_name(name):
        raise FleetConfigError(f"{where}: invalid host name {name!r}")
    if name == "none":
        raise FleetConfigError(f"{where}: host name 'none' is reserved")

    server_id = _require_nonempty_str(entry, "server_id", where)
    if not _SERVER_ID_RE.fullmatch(server_id):
        raise FleetConfigError(f"{where}: invalid server_id {server_id!r}")

    os_val = entry["os"]
    if os_val not in HOST_OS_CHOICES:
        raise FleetConfigError(f"{where}: `os` must be one of {HOST_OS_CHOICES}, got {os_val!r}")

    arch_val = entry["arch"]
    if arch_val not in HOST_ARCH_CHOICES:
        raise FleetConfigError(f"{where}: `arch` must be one of {HOST_ARCH_CHOICES}, got {arch_val!r}")

    ssh_alias: str | None = None
    if "ssh_alias" in entry:
        ssh_alias = _require_nonempty_str(entry, "ssh_alias", where)
        if not _SSH_ALIAS_RE.fullmatch(ssh_alias):
            raise FleetConfigError(f"{where}: invalid ssh_alias {ssh_alias!r}")

    bools: dict[str, bool] = {}
    for bkey in ("eligible_workers", "eligible_builds", "interactive_candidate", "allow_private_repos", "memory_preferred"):
        if bkey in entry:
            if not isinstance(entry[bkey], bool):
                raise FleetConfigError(f"{where}: `{bkey}` must be a boolean")
            bools[bkey] = entry[bkey]
        else:
            bools[bkey] = False

    enrolled = entry.get("enrolled_expected", any(bools[k] for k in
                         ("eligible_workers", "eligible_builds", "interactive_candidate")))
    if not isinstance(enrolled, bool):
        raise FleetConfigError(f"{where}: enrolled_expected must be a boolean")

    nonneg_ints: dict[str, int | None] = {}
    for ikey in ("max_agents_interactive", "max_agents_headless"):
        if ikey in entry:
            v = entry[ikey]
            if not _is_int(v) or v < 0:
                raise FleetConfigError(f"{where}: `{ikey}` must be an integer >= 0")
            nonneg_ints[ikey] = v
        else:
            nonneg_ints[ikey] = None

    pos_ints: dict[str, int | None] = {}
    for ikey in ("bg_cpus_headless", "bg_test_slots_headless"):
        if ikey in entry:
            v = entry[ikey]
            if not _is_int(v) or v < 1:
                raise FleetConfigError(f"{where}: `{ikey}` must be an integer >= 1")
            pos_ints[ikey] = v
        else:
            pos_ints[ikey] = None

    pos_nums: dict[str, float | None] = {}
    for nkey in ("memory_cap_gb", "admit_per_core_headless", "boost_per_core_headless"):
        if nkey in entry:
            v = entry[nkey]
            if not _is_num(v) or float(v) <= 0:
                raise FleetConfigError(f"{where}: `{nkey}` must be a positive number")
            pos_nums[nkey] = float(v)
        else:
            pos_nums[nkey] = None

    nonneg_nums: dict[str, float | None] = {}
    for nkey in ("min_free_mb_interactive", "min_free_mb_headless"):
        if nkey in entry:
            v = entry[nkey]
            if not _is_num(v) or float(v) < 0:
                raise FleetConfigError(f"{where}: `{nkey}` must be a non-negative number")
            nonneg_nums[nkey] = float(v)
        else:
            nonneg_nums[nkey] = None

    opt_strs: dict[str, str | None] = {}
    for skey in ("cgroup_slice", "exec_path"):
        if skey in entry:
            opt_strs[skey] = _require_nonempty_str(entry, skey, where)
        else:
            opt_strs[skey] = None

    capabilities = tuple(
        _validate_str_list(entry["capabilities"], f"{where}.capabilities")
        if "capabilities" in entry
        else []
    )
    repo_roots = tuple(
        _validate_str_list(entry["repo_roots"], f"{where}.repo_roots")
        if "repo_roots" in entry
        else []
    )

    return HostConfig(
        name=name,
        server_id=server_id,
        os=os_val,
        arch=arch_val,
        ssh_alias=ssh_alias,
        enrolled_expected=enrolled,
        eligible_workers=bools["eligible_workers"],
        memory_preferred=bools["memory_preferred"],
        eligible_builds=bools["eligible_builds"],
        interactive_candidate=bools["interactive_candidate"],
        allow_private_repos=bools["allow_private_repos"],
        max_agents_interactive=nonneg_ints["max_agents_interactive"],
        max_agents_headless=nonneg_ints["max_agents_headless"],
        memory_cap_gb=pos_nums["memory_cap_gb"],
        cgroup_slice=opt_strs["cgroup_slice"],
        exec_path=opt_strs["exec_path"],
        capabilities=capabilities,
        repo_roots=repo_roots,
        min_free_mb_interactive=nonneg_nums["min_free_mb_interactive"],
        min_free_mb_headless=nonneg_nums["min_free_mb_headless"],
        admit_per_core_headless=pos_nums["admit_per_core_headless"],
        boost_per_core_headless=pos_nums["boost_per_core_headless"],
        bg_cpus_headless=pos_ints["bg_cpus_headless"],
        bg_test_slots_headless=pos_ints["bg_test_slots_headless"],
    )


def _validate_fleet_document(
    data: dict[str, Any],
    source: str,
    *,
    require_schema: bool,
    require_base_defaults: bool,
) -> dict[str, Any]:
    _check_unknown_keys(data, TOP_LEVEL_KEYS, source)
    if "schema_version" in data:
        ver = data["schema_version"]
        if not _is_int(ver) or ver != SCHEMA_VERSION:
            raise FleetConfigError(
                f"{source}: unsupported schema_version {ver!r} (expected {SCHEMA_VERSION})"
            )
    elif require_schema:
        raise FleetConfigError(f"{source}: missing schema_version (expected {SCHEMA_VERSION})")

    fleet = data.get("fleet")
    if fleet is None:
        if require_base_defaults:
            raise FleetConfigError(f"{source}: missing [fleet] table")
        return {}
    if not isinstance(fleet, dict):
        raise FleetConfigError(f"{source}: [fleet] must be a table")
    _check_unknown_keys(fleet, FLEET_KEYS, f"{source}: [fleet]")

    out: dict[str, Any] = {}
    if "enabled" in fleet:
        if not isinstance(fleet["enabled"], bool):
            raise FleetConfigError(f"{source}: [fleet].enabled must be a boolean")
        out["enabled"] = fleet["enabled"]
    elif require_base_defaults:
        raise FleetConfigError(f"{source}: [fleet].enabled is required")

    if "default_interactive" in fleet:
        di = _require_nonempty_str(fleet, "default_interactive", f"{source}: [fleet]")
        if di != "none" and not _HOST_NAME_RE.fullmatch(di):
            raise FleetConfigError(f"{source}: [fleet].default_interactive invalid: {di!r}")
        out["default_interactive"] = di

    if "nats_prefix" in fleet:
        np = _require_nonempty_str(fleet, "nats_prefix", f"{source}: [fleet]")
        if not _NATS_PREFIX_RE.fullmatch(np):
            raise FleetConfigError(f"{source}: [fleet].nats_prefix invalid: {np!r}")
        out["nats_prefix"] = np
    elif require_base_defaults:
        raise FleetConfigError(f"{source}: [fleet].nats_prefix is required")

    if "beacon_stale_seconds" in fleet:
        v = fleet["beacon_stale_seconds"]
        if not _is_num(v) or float(v) <= 0:
            raise FleetConfigError(f"{source}: [fleet].beacon_stale_seconds must be a positive number")
        out["beacon_stale_seconds"] = float(v)
    elif require_base_defaults:
        raise FleetConfigError(f"{source}: [fleet].beacon_stale_seconds is required")

    if "ssh_connect_timeout_s" in fleet:
        v = fleet["ssh_connect_timeout_s"]
        if not _is_num(v) or not (0.0 < float(v) <= MAX_SSH_CONNECT_TIMEOUT_S):
            raise FleetConfigError(
                f"{source}: [fleet].ssh_connect_timeout_s must be a positive number "
                f"<= {MAX_SSH_CONNECT_TIMEOUT_S:g}"
            )
        out["ssh_connect_timeout_s"] = float(v)
    elif require_base_defaults:
        raise FleetConfigError(f"{source}: [fleet].ssh_connect_timeout_s is required")

    for key in ("beacon_future_skew_seconds", "probe_cache_seconds"):
        if key in fleet:
            v = fleet[key]
            if not _is_num(v) or float(v) < 0:
                raise FleetConfigError(f"{source}: [fleet].{key} must be a non-negative number")
            out[key] = float(v)
        elif require_base_defaults:
            raise FleetConfigError(f"{source}: [fleet].{key} is required")

    if "build_shadow_ttl_days" in fleet:
        v = fleet["build_shadow_ttl_days"]
        if not _is_int(v) or v < 1:
            raise FleetConfigError(f"{source}: [fleet].build_shadow_ttl_days must be an integer >= 1")
        out["build_shadow_ttl_days"] = v
    elif require_base_defaults:
        raise FleetConfigError(f"{source}: [fleet].build_shadow_ttl_days is required")

    if "max_host_rank_tradeoff" in fleet:
        v = fleet["max_host_rank_tradeoff"]
        if not _is_int(v) or v < 0:
            raise FleetConfigError(f"{source}: [fleet].max_host_rank_tradeoff must be an integer >= 0")
        out["max_host_rank_tradeoff"] = v
    elif require_base_defaults:
        raise FleetConfigError(f"{source}: [fleet].max_host_rank_tradeoff is required")

    if "default_build_os" in fleet:
        v = fleet["default_build_os"]
        if v not in BUILD_OS_CHOICES:
            raise FleetConfigError(
                f"{source}: [fleet].default_build_os must be one of {BUILD_OS_CHOICES}, got {v!r}"
            )
        out["default_build_os"] = v
    elif require_base_defaults:
        raise FleetConfigError(f"{source}: [fleet].default_build_os is required")

    if "headless_mac_min_battery_pct" in fleet:
        v = fleet["headless_mac_min_battery_pct"]
        if not _is_num(v) or not (0.0 <= float(v) <= 100.0):
            raise FleetConfigError(
                f"{source}: [fleet].headless_mac_min_battery_pct must be between 0 and 100"
            )
        out["headless_mac_min_battery_pct"] = float(v)
    elif require_base_defaults:
        raise FleetConfigError(f"{source}: [fleet].headless_mac_min_battery_pct is required")

    if "headless_mac_require_ac_for_builds" in fleet:
        v = fleet["headless_mac_require_ac_for_builds"]
        if not isinstance(v, bool):
            raise FleetConfigError(
                f"{source}: [fleet].headless_mac_require_ac_for_builds must be a boolean"
            )
        out["headless_mac_require_ac_for_builds"] = v
    elif require_base_defaults:
        raise FleetConfigError(f"{source}: [fleet].headless_mac_require_ac_for_builds is required")

    if "frontier_nats_ledger" in fleet:
        v = fleet["frontier_nats_ledger"]
        if not isinstance(v, bool):
            raise FleetConfigError(
                f"{source}: [fleet].frontier_nats_ledger must be a boolean"
            )
        out["frontier_nats_ledger"] = v

    if "profiles" in fleet:
        profiles = fleet["profiles"]
        if not isinstance(profiles, dict):
            raise FleetConfigError(f"{source}: [fleet.profiles] must be a table")
        _check_unknown_keys(profiles, PROFILE_NAMES, f"{source}: [fleet.profiles]")
        if require_base_defaults:
            missing = sorted(PROFILE_NAMES - set(profiles))
            if missing:
                raise FleetConfigError(f"{source}: [fleet.profiles] missing profile(s): {missing}")
        out["profiles"] = {
            pname: _validate_profile(
                profiles[pname],
                f"{source}: [fleet.profiles.{pname}]",
                require_all=require_base_defaults,
            )
            for pname in profiles
        }
    elif require_base_defaults:
        raise FleetConfigError(f"{source}: [fleet.profiles] is required")

    if "memory" in fleet:
        memory = fleet["memory"]
        where = f"{source}: [fleet.memory]"
        if not isinstance(memory, dict):
            raise FleetConfigError(f"{where} must be a table")
        _check_unknown_keys(memory, {"heavy_commands"}, where)
        if "heavy_commands" in memory:
            out["heavy_commands"] = _validate_heavy_commands(memory["heavy_commands"], where)

    if "sync_deny" in fleet:
        sd = fleet["sync_deny"]
        if not isinstance(sd, dict):
            raise FleetConfigError(f"{source}: [fleet.sync_deny] must be a table")
        _check_unknown_keys(sd, SYNC_DENY_KEYS, f"{source}: [fleet.sync_deny]")
        if "patterns" in sd:
            out["sync_deny_patterns"] = _validate_str_list(
                sd["patterns"], f"{source}: [fleet.sync_deny].patterns"
            )
        elif require_base_defaults:
            raise FleetConfigError(f"{source}: [fleet.sync_deny].patterns is required")
    elif require_base_defaults:
        raise FleetConfigError(f"{source}: [fleet.sync_deny] is required")

    if "host" in fleet:
        raw_hosts = fleet["host"]
        if not isinstance(raw_hosts, list):
            raise FleetConfigError(f"{source}: [[fleet.host]] must be an array of tables")
        hosts = [_validate_host(item, idx, source) for idx, item in enumerate(raw_hosts)]
        _check_unique_hosts(hosts, source)
        out["hosts"] = hosts

    return out


def _check_unique_hosts(hosts: list[HostConfig], source: str) -> None:
    seen_names: dict[str, int] = {}
    seen_ids: dict[str, int] = {}
    for idx, host in enumerate(hosts):
        if host.name in seen_names:
            raise FleetConfigError(
                f"{source}: duplicate host name {host.name!r} "
                f"(entries {seen_names[host.name]} and {idx})"
            )
        seen_names[host.name] = idx
        if host.server_id in seen_ids:
            raise FleetConfigError(
                f"{source}: duplicate host server_id {host.server_id!r} "
                f"(entries {seen_ids[host.server_id]} and {idx})"
            )
        seen_ids[host.server_id] = idx


def load_fleet_config(
    *,
    root: Path | None = None,
    base_path: Path | None = None,
    overlay_path: Path | None = None,
    include_overlay: bool = True,
    home: Path | None = None,
    environ: dict[str, str] | None = None,
) -> FleetConfig:
    """Load tracked ``config/fleet.toml`` merged with optional local site overlay."""
    bpath = base_path if base_path is not None else default_base_path(root)
    base_raw = read_base_toml(bpath)
    base = _validate_fleet_document(
        base_raw, str(bpath), require_schema=True, require_base_defaults=True
    )

    ov_path: Path | None = None
    overlay: dict[str, Any] = {}
    if include_overlay:
        candidate = (
            overlay_path
            if overlay_path is not None
            else default_overlay_path(home=home, environ=environ)
        )
        ov_raw = read_safe_toml(candidate, check_uid_and_mode=True)
        if ov_raw is not None:
            ov_path = candidate
            overlay = _validate_fleet_document(
                ov_raw, str(candidate), require_schema=False, require_base_defaults=False
            )

    merged_profiles = copy.deepcopy(base["profiles"])
    for pname, pvals in overlay.get("profiles", {}).items():
        merged_profiles.setdefault(pname, {}).update(pvals)

    # Preserve mandatory base sync_deny patterns while allowing overlay additions.
    merged_patterns = list(base["sync_deny_patterns"])
    for pat in overlay.get("sync_deny_patterns", []):
        if pat not in merged_patterns:
            merged_patterns.append(pat)

    hosts: list[HostConfig] = list(base.get("hosts", []))
    if "hosts" in overlay:
        # Merge overlay hosts by name if base ever contained any; validate uniqueness across all.
        by_name: dict[str, HostConfig] = {h.name: h for h in hosts}
        for h in overlay["hosts"]:
            by_name[h.name] = h
        hosts = list(by_name.values())
        _check_unique_hosts(hosts, "effective fleet config")

    def pick(key: str) -> Any:
        return overlay[key] if key in overlay else base.get(key)

    def pick_float(key: str) -> float:
        raw = pick(key)
        try:
            val = float(raw)
        except (OverflowError, TypeError, ValueError) as exc:
            raise FleetConfigError(
                f"effective fleet config: [fleet].{key} invalid number ({exc})"
            ) from exc
        if not math.isfinite(val):
            raise FleetConfigError(
                f"effective fleet config: [fleet].{key} must be a finite number"
            )
        return val

    def pick_int(key: str) -> int:
        raw = pick(key)
        if not _is_int(raw):
            raise FleetConfigError(f"effective fleet config: [fleet].{key} must be an integer")
        try:
            return int(raw)
        except (OverflowError, TypeError, ValueError) as exc:
            raise FleetConfigError(
                f"effective fleet config: [fleet].{key} invalid integer ({exc})"
            ) from exc

    default_interactive = pick("default_interactive")
    if default_interactive is not None and default_interactive != "none":
        candidates = {h.name for h in hosts if h.interactive_candidate}
        if default_interactive not in candidates:
            raise FleetConfigError(
                f"effective fleet config: default_interactive {default_interactive!r} must be "
                f"'none' or a host with interactive_candidate = true (found: {sorted(candidates)})"
            )

    return FleetConfig(
        schema_version=SCHEMA_VERSION,
        enabled=bool(pick("enabled")),
        default_interactive=default_interactive,
        nats_prefix=str(pick("nats_prefix")),
        beacon_stale_seconds=pick_float("beacon_stale_seconds"),
        beacon_future_skew_seconds=pick_float("beacon_future_skew_seconds"),
        probe_cache_seconds=pick_float("probe_cache_seconds"),
        ssh_connect_timeout_s=pick_float("ssh_connect_timeout_s"),
        build_shadow_ttl_days=pick_int("build_shadow_ttl_days"),
        max_host_rank_tradeoff=pick_int("max_host_rank_tradeoff"),
        default_build_os=str(pick("default_build_os")),
        headless_mac_min_battery_pct=pick_float("headless_mac_min_battery_pct"),
        headless_mac_require_ac_for_builds=bool(pick("headless_mac_require_ac_for_builds")),
        frontier_nats_ledger=bool(pick("frontier_nats_ledger") or False),
        profiles=merged_profiles,
        sync_deny_patterns=tuple(merged_patterns),
        heavy_commands=tuple(pick("heavy_commands") or ()),
        hosts=tuple(hosts),
        base_path=str(bpath),
        overlay_path=str(ov_path) if ov_path is not None else None,
    )


def _validate_repo_rel_globs(val: Any, where: str) -> list[str]:
    items = _validate_str_list(val, where)
    for item in items:
        if "\x00" in item:
            raise FleetConfigError(f"{where}: NUL byte not allowed in {item!r}")
        if item.startswith(("/", "~")):
            raise FleetConfigError(f"{where}: must be repo-relative, got {item!r}")
        parts = Path(item).parts
        if ".." in parts:
            raise FleetConfigError(f"{where}: path traversal '..' not allowed in {item!r}")
    return items


def load_repo_fleet_config(
    repo_dir: Path | str,
    *,
    known_capabilities: frozenset[str] | set[str] | None = None,
) -> dict[str, Any]:
    """Strictly load and validate optional ``<repo_dir>/.ade/fleet.toml``.

    Returns a normalized dict with ``present: False`` and defaults when the file is
    absent. Raises ``FleetConfigError`` on invalid TOML, symlink, unknown keys, or
    schema violations.
    """
    repo_path = _validate_fs_path(repo_dir, "repo_dir")
    if not repo_path.is_dir():
        raise FleetConfigError(f"{repo_path}: not a directory")
    ade_dir = repo_path / ".ade"
    cfg_path = ade_dir / "fleet.toml"

    defaults: dict[str, Any] = {
        "present": False,
        "path": str(cfg_path),
        "schema": REPO_SCHEMA_VERSION,
        "worker_os": "any",
        "memory_class": "normal",
        "heavy_commands": [],
        "build_os": "same",
        "lead_host": "auto",
        "required_capabilities": [],
        "local_only_paths": [],
        "macos_only_paths": [],
        "extra_sync_excludes": [],
        "max_untracked_file_mib": 10,
    }

    raw: dict[str, Any] | None
    if _O_DIRECTORY and os.open in os.supports_dir_fd and os.lstat in os.supports_dir_fd:
        dir_flags = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
        try:
            ade_fd = os.open(ade_dir, dir_flags)
        except FileNotFoundError:
            return defaults
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise FleetConfigError(f"{ade_dir}: refusing symlinked .ade directory") from exc
            if exc.errno == errno.ENOTDIR:
                try:
                    ade_st = os.lstat(ade_dir)
                except OSError:
                    ade_st = None
                if ade_st is not None and stat.S_ISLNK(ade_st.st_mode):
                    raise FleetConfigError(f"{ade_dir}: refusing symlinked .ade directory") from exc
                raise FleetConfigError(f"{ade_dir}: not a directory") from exc
            raise FleetConfigError(f"{ade_dir}: {exc.strerror or exc}") from exc
        try:
            ade_st = os.fstat(ade_fd)
            if not stat.S_ISDIR(ade_st.st_mode):
                raise FleetConfigError(f"{ade_dir}: not a directory")
            raw = _read_safe_toml_entry(
                "fleet.toml", cfg_path, check_uid_and_mode=False, dir_fd=ade_fd
            )
        except FleetConfigError:
            raise
        except OSError as exc:
            raise FleetConfigError(f"{ade_dir}: {exc.strerror or exc}") from exc
        finally:
            _close_fd(ade_fd)
    else:
        try:
            ade_st = os.lstat(ade_dir)
        except FileNotFoundError:
            return defaults
        except OSError as exc:
            raise FleetConfigError(f"{ade_dir}: {exc.strerror or exc}") from exc
        if stat.S_ISLNK(ade_st.st_mode):
            raise FleetConfigError(f"{ade_dir}: refusing symlinked .ade directory")
        if not stat.S_ISDIR(ade_st.st_mode):
            raise FleetConfigError(f"{ade_dir}: not a directory")
        raw = read_safe_toml(cfg_path, check_uid_and_mode=False)

    if raw is None:
        return defaults

    where = str(cfg_path)
    _check_unknown_keys(raw, REPO_FLEET_KEYS, where)

    if "schema" not in raw:
        raise FleetConfigError(f"{where}: missing required `schema` (expected {REPO_SCHEMA_VERSION})")
    schema = raw["schema"]
    if not _is_int(schema) or schema != REPO_SCHEMA_VERSION:
        raise FleetConfigError(
            f"{where}: unsupported `schema` {schema!r} (expected {REPO_SCHEMA_VERSION})"
        )

    memory = validate_repo_memory(raw, where)

    worker_os = raw.get("worker_os", "any")
    if worker_os not in WORKER_OS_CHOICES:
        raise FleetConfigError(
            f"{where}: `worker_os` must be one of {WORKER_OS_CHOICES}, got {worker_os!r}"
        )

    build_os = raw.get("build_os", "same")
    if build_os not in BUILD_OS_CHOICES:
        raise FleetConfigError(
            f"{where}: `build_os` must be one of {BUILD_OS_CHOICES}, got {build_os!r}"
        )

    lead_host = raw.get("lead_host", "auto")
    if lead_host not in LEAD_HOST_CHOICES:
        raise FleetConfigError(
            f"{where}: `lead_host` must be one of {LEAD_HOST_CHOICES}, got {lead_host!r}"
        )

    required_caps = (
        _validate_str_list(raw["required_capabilities"], f"{where}: `required_capabilities`")
        if "required_capabilities" in raw
        else []
    )
    if known_capabilities:
        unknown_caps = sorted(set(required_caps) - set(known_capabilities))
        if unknown_caps:
            raise FleetConfigError(
                f"{where}: unknown `required_capabilities`: {unknown_caps} "
                f"(declared fleet capabilities: {sorted(known_capabilities)})"
            )

    local_only = (
        _validate_repo_rel_globs(raw["local_only_paths"], f"{where}: `local_only_paths`")
        if "local_only_paths" in raw
        else []
    )
    macos_only = (
        _validate_repo_rel_globs(raw["macos_only_paths"], f"{where}: `macos_only_paths`")
        if "macos_only_paths" in raw
        else []
    )

    extra_excludes = (
        _validate_str_list(raw["extra_sync_excludes"], f"{where}: `extra_sync_excludes`")
        if "extra_sync_excludes" in raw
        else []
    )
    for item in extra_excludes:
        if "\x00" in item:
            raise FleetConfigError(f"{where}: `extra_sync_excludes` contains NUL byte")

    max_mib = raw.get("max_untracked_file_mib", 10)
    if not _is_int(max_mib) or not (1 <= max_mib <= 25):
        raise FleetConfigError(
            f"{where}: `max_untracked_file_mib` must be an integer between 1 and 25, got {max_mib!r}"
        )

    return {
        "present": True,
        "path": str(cfg_path),
        "schema": schema,
        "worker_os": worker_os,
        **memory,
        "build_os": build_os,
        "lead_host": lead_host,
        "required_capabilities": required_caps,
        "local_only_paths": local_only,
        "macos_only_paths": macos_only,
        "extra_sync_excludes": extra_excludes,
        "max_untracked_file_mib": max_mib,
    }
