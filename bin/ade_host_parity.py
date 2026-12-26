"""Checks for the user environment and read-only Paseo config invariants on a destination host.

Audits shared instructions, PATH tools, Claude/Codex/Pi hook & extension parity, and (when
present) non-secret invariants of ``~/.paseo/config.json`` strictly read-only without ever
mutating Paseo configuration or emitting auth tokens, pairing keys, or credentials.
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import time
from typing import Any
import urllib.parse

import ade_parity_install as installer

try:
    import ade_fleet_config
except ImportError:  # pragma: no cover - optional when TOML parser unavailable on Python < 3.11
    ade_fleet_config = None  # type: ignore[assignment]

PROVIDERS = ("claude", "codex", "pi")
# GNU sed is not a which-only name: gsed, or sed when it is GNU sed. See _gnu_sed_gap.
TOOLS = ("git-commit-own", "bgrun", "ade-self-session", "python3", "rg")
PI_EXTENSIONS = ("dynamic-defaults", "service-context", "context-handoff", "wait-guard")
SCHEMA = 1
MAX_REPORT_AGE = 15 * 60
MAX_PASEO_CONFIG_BYTES = 2 * 1024 * 1024

_TAILSCALE_V4 = ipaddress.ip_network("100.64.0.0/10")
_TAILSCALE_V6 = ipaddress.ip_network("fd7a:115c:a1e0::/48")
_LAN_V4 = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
)
_LAN_V6 = (
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z")
_SAFE_PLUGIN_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}\Z")
_SAFE_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}\Z")
_SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,127}\Z")
_SAFE_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}\Z")
_HEX_DIGEST_RE = re.compile(r"^[0-9a-fA-F]{16,128}\Z")
_ALLOWED_SCHEMES = frozenset({"http", "https", "ws", "wss", "unix"})
_POSTURE_RANK = {
    "default": 0,
    "unix": 1,
    "loopback": 2,
    "tailscale": 3,
    "non_loopback": 4,
    "public": 5,
    "wildcard": 6,
    "invalid": 7,
}


def instructions_path(home: Path) -> Path:
    return home / "ops/site-public-djbclark/home-agents.md"


def default_paseo_config_path(home: Path | None = None) -> Path:
    return (home or Path.home()) / ".paseo" / "config.json"


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _valid_port(value: Any) -> bool:
    return _is_int(value) and 1 <= value <= 65535


def _add_finding(findings: list[dict[str, str]], code: str, severity: str, section: str, message: str) -> None:
    findings.append({"code": code, "severity": severity, "section": section, "message": message})


def _reject_json_constant(token: str) -> None:
    raise ValueError(f"unsupported JSON constant: {token}")


def _read_safe_json_file(path: Path) -> tuple[dict[str, Any] | None, str | None, str | None]:
    """Read a regular non-symlink JSON object file with O_NOFOLLOW and a strict size cap.

    Returns ``(data, error_code, error_message)``. When the file is genuinely absent
    (``FileNotFoundError`` on ``lstat``), returns ``(None, None, None)``.
    """
    try:
        lst = os.lstat(path)
    except FileNotFoundError:
        return None, None, None
    except OSError:
        return None, "paseo-config:unreadable", "Cannot stat Paseo config file"

    if stat.S_ISLNK(lst.st_mode):
        return None, "paseo-config:symlink-refused", "Refusing symlink for Paseo config file"
    if not stat.S_ISREG(lst.st_mode):
        return None, "paseo-config:not-regular-file", "Paseo config path is not a regular file"

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            return None, "paseo-config:symlink-refused", "Refusing symlink for Paseo config file"
        return None, "paseo-config:unreadable", "Cannot open Paseo config file"

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or (st.st_dev, st.st_ino) != (lst.st_dev, lst.st_ino):
            return None, "paseo-config:not-regular-file", "Paseo config path changed or is not a regular file"
        if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
            return None, "paseo-config:wrong-owner", "Paseo config file is owned by another user"
        if st.st_mode & 0o002:
            return None, "paseo-config:world-writable", "Paseo config file is world-writable"
        if st.st_size > MAX_PASEO_CONFIG_BYTES:
            return None, "paseo-config:too-large", "Paseo config file exceeds size limit"
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, MAX_PASEO_CONFIG_BYTES + 1 - total)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > MAX_PASEO_CONFIG_BYTES:
                return None, "paseo-config:too-large", "Paseo config file exceeds size limit"
        raw = b"".join(chunks)
    except OSError:
        return None, "paseo-config:unreadable", "Cannot read Paseo config file"
    finally:
        os.close(fd)

    try:
        parsed = json.loads(raw.decode("utf-8"), parse_constant=_reject_json_constant)
    except (UnicodeDecodeError, ValueError, TypeError, RecursionError):
        return None, "paseo-config:malformed-json", "Paseo config file is not valid JSON"
    if not isinstance(parsed, dict):
        return None, "paseo-config:invalid-root", "Paseo config root must be a JSON object"
    return parsed, None, None


def _classify_host(host: str) -> tuple[str, str]:
    """Return ``(normalized_host, posture)`` for a listener host string."""
    cleaned = host.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    lowered = cleaned.lower()
    if lowered in ("", "*", "0.0.0.0", "::", "0"):
        return lowered or "*", "wildcard"
    if lowered == "localhost":
        return "localhost", "loopback"
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        if _SAFE_HOST_RE.fullmatch(cleaned):
            if lowered.endswith(".ts.net"):
                return lowered, "tailscale"
            return lowered, "non_loopback"
        return "", "invalid"

    effective: Any = addr.ipv4_mapped if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None else addr
    if effective.is_unspecified:
        return str(addr), "wildcard"
    if effective.is_loopback:
        return str(addr), "loopback"
    if isinstance(effective, ipaddress.IPv4Address) and effective in _TAILSCALE_V4:
        return str(addr), "tailscale"
    if isinstance(effective, ipaddress.IPv6Address) and effective in _TAILSCALE_V6:
        return str(addr), "tailscale"
    if isinstance(effective, ipaddress.IPv4Address) and any(effective in net for net in _LAN_V4):
        return str(addr), "non_loopback"
    if isinstance(effective, ipaddress.IPv6Address) and any(effective in net for net in _LAN_V6):
        return str(addr), "non_loopback"
    return str(addr), "public"


def _parse_single_listener(raw: Any, findings: list[dict[str, str]]) -> dict[str, Any]:
    if not isinstance(raw, str) or not raw.strip():
        _add_finding(findings, "paseo-config:listen-invalid", "fail", "listener",
                     "Paseo daemon listener must be a non-empty string")
        return {"kind": "invalid", "posture": "invalid"}

    text = raw.strip()
    if text.startswith("unix://") or text.startswith("/"):
        sock = text[len("unix://"):] if text.startswith("unix://") else text
        sock = sock.strip()
        if not sock.startswith("/") or "\x00" in sock or ".." in Path(sock).parts:
            _add_finding(findings, "paseo-config:listen-invalid", "fail", "listener",
                         "Paseo daemon unix socket listener path is invalid")
            return {"kind": "unix", "posture": "invalid"}
        return {"kind": "unix", "posture": "unix"}

    if text.isdigit():
        port = int(text)
        if not _valid_port(port):
            _add_finding(findings, "paseo-config:listen-invalid-port", "fail", "listener",
                         "Paseo daemon listener port is out of range (expected 1-65535)")
            return {"kind": "tcp", "host": "127.0.0.1", "port": None, "posture": "invalid"}
        return {"kind": "tcp", "host": "127.0.0.1", "port": port, "posture": "loopback"}

    if text.startswith(":") and not text.startswith("::"):
        port_part = text[1:]
        if not port_part.isdigit() or not _valid_port(int(port_part)):
            _add_finding(findings, "paseo-config:listen-invalid-port", "fail", "listener",
                         "Paseo daemon listener port is invalid")
            return {"kind": "tcp", "host": "*", "port": None, "posture": "invalid"}
        port = int(port_part)
        _add_finding(findings, "paseo-config:listen-wildcard", "fail", "listener",
                     f"Paseo daemon listener binds wildcard address (:{port}); use loopback or Tailscale")
        return {"kind": "tcp", "host": "*", "port": port, "posture": "wildcard"}

    candidate = text if "://" in text else f"http://{text}"
    try:
        parsed = urllib.parse.urlsplit(candidate)
    except ValueError:
        _add_finding(findings, "paseo-config:listen-invalid", "fail", "listener",
                     "Paseo daemon listener address is malformed")
        return {"kind": "tcp", "posture": "invalid"}

    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        _add_finding(findings, "paseo-config:listen-embedded-credentials", "fail", "listener",
                     "Paseo daemon listener must not embed credentials")
        return {"kind": "tcp", "posture": "invalid"}

    if parsed.query or parsed.fragment:
        _add_finding(findings, "paseo-config:listen-invalid", "fail", "listener",
                     "Paseo daemon listener must not include query or fragment")
        return {"kind": "tcp", "posture": "invalid"}

    try:
        port = parsed.port
    except ValueError:
        _add_finding(findings, "paseo-config:listen-invalid-port", "fail", "listener",
                     "Paseo daemon listener port is invalid")
        return {"kind": "tcp", "posture": "invalid"}

    if port is None or not _valid_port(port):
        _add_finding(findings, "paseo-config:listen-invalid-port", "fail", "listener",
                     "Paseo daemon listener must specify a valid port (1-65535)")
        return {"kind": "tcp", "posture": "invalid"}

    host_raw = parsed.hostname or ""
    norm_host, posture = _classify_host(host_raw)
    if posture == "wildcard":
        _add_finding(findings, "paseo-config:listen-wildcard", "fail", "listener",
                     f"Paseo daemon listener binds wildcard address ({norm_host}:{port}); use loopback or Tailscale")
    elif posture == "public":
        _add_finding(findings, "paseo-config:listen-public", "fail", "listener",
                     f"Paseo daemon listener binds non-private address ({norm_host}:{port}); use loopback or Tailscale")
    elif posture == "non_loopback":
        _add_finding(findings, "paseo-config:listen-non-loopback", "warn", "listener",
                     f"Paseo daemon listener binds non-loopback/non-Tailscale host ({norm_host}:{port})")
    elif posture == "invalid":
        _add_finding(findings, "paseo-config:listen-invalid", "fail", "listener",
                     "Paseo daemon listener host is invalid")
    entry: dict[str, Any] = {"kind": "tcp", "port": port, "posture": posture}
    if norm_host:
        entry["host"] = norm_host
    return entry


def _audit_listeners(config: dict[str, Any], findings: list[dict[str, str]]) -> dict[str, Any]:
    daemon = config.get("daemon")
    if daemon is not None and not isinstance(daemon, dict):
        _add_finding(findings, "paseo-config:daemon-invalid", "fail", "listener",
                     "Paseo config 'daemon' section must be a JSON object")
        return {"configured": True, "posture": "invalid", "listeners": []}

    daemon_dict = daemon if isinstance(daemon, dict) else {}
    raw_items: list[Any] = []
    if "listen" in daemon_dict and daemon_dict["listen"] is not None:
        val = daemon_dict["listen"]
        raw_items = list(val) if isinstance(val, list) else [val]
    elif "listeners" in daemon_dict and daemon_dict["listeners"] is not None:
        val = daemon_dict["listeners"]
        raw_items = list(val) if isinstance(val, list) else [val]
    elif "host" in daemon_dict or "port" in daemon_dict:
        host = daemon_dict.get("host", "127.0.0.1")
        port = daemon_dict.get("port", 7263)
        if not isinstance(host, str) or not _valid_port(port):
            _add_finding(findings, "paseo-config:listen-invalid", "fail", "listener",
                         "Paseo daemon host/port configuration is invalid")
            return {"configured": True, "posture": "invalid", "listeners": []}
        host_fmt = f"[{host}]" if ":" in host and not host.startswith("[") else host
        raw_items = [f"{host_fmt}:{port}"]

    if not raw_items:
        return {"configured": False, "posture": "default", "listeners": []}

    parsed_listeners = [_parse_single_listener(item, findings) for item in raw_items]
    worst = max((row["posture"] for row in parsed_listeners), key=lambda p: _POSTURE_RANK.get(p, 99))
    return {"configured": True, "posture": worst, "listeners": parsed_listeners}


_PORT_RANGE_STR_RE = re.compile(r"^([0-9]+)-([0-9]+)\Z")


def _parse_port_range(raw: Any) -> tuple[int, int] | None:
    """Parse a port range from ``"start-end"``, ``[start, end]``, or ``{min/max | start/end | base/count}``."""
    if isinstance(raw, str):
        match = _PORT_RANGE_STR_RE.fullmatch(raw.strip())
        if not match:
            return None
        lo, hi = int(match.group(1)), int(match.group(2))
        return (lo, hi) if _valid_port(lo) and _valid_port(hi) and lo <= hi else None
    if isinstance(raw, list) and len(raw) == 2:
        lo, hi = raw[0], raw[1]
        return (lo, hi) if _valid_port(lo) and _valid_port(hi) and lo <= hi else None
    if isinstance(raw, dict):
        keys = set(raw)
        if keys in ({"min", "max"}, {"start", "end"}):
            lo_k, hi_k = ("min", "max") if "min" in raw else ("start", "end")
            lo, hi = raw.get(lo_k), raw.get(hi_k)
            return (lo, hi) if _valid_port(lo) and _valid_port(hi) and lo <= hi else None
        if keys == {"base", "count"}:
            base, count = raw.get("base"), raw.get("count")
            if _valid_port(base) and _is_int(count) and count >= 1 and base + count - 1 <= 65535:
                return (base, base + count - 1)
    return None


def _valid_port_script(raw: Any) -> bool:
    """Return True for a non-empty script path/command string free of ASCII control chars/NUL."""
    if not isinstance(raw, str) or not raw.strip():
        return False
    return not any(ord(ch) < 32 or ord(ch) == 127 for ch in raw)


def _audit_worktrees(config: dict[str, Any], findings: list[dict[str, str]]) -> dict[str, Any]:
    worktrees = config.get("worktrees")
    if worktrees is None and isinstance(config.get("daemon"), dict):
        worktrees = config["daemon"].get("worktrees")
    if worktrees is None:
        return {"configured": False, "kind": "unset", "port_range": None, "count": 0, "services": []}
    if not isinstance(worktrees, dict):
        _add_finding(findings, "paseo-config:worktrees-invalid", "fail", "worktrees",
                     "Paseo config 'worktrees' section must be a JSON object")
        return {"configured": True, "kind": "invalid", "port_range": None, "count": 0, "services": []}
    if "servicePorts" not in worktrees or worktrees["servicePorts"] is None:
        return {"configured": False, "kind": "unset", "port_range": None, "count": 0, "services": []}

    sp = worktrees["servicePorts"]
    if isinstance(sp, dict):
        if not sp:
            _add_finding(findings, "paseo-config:service-ports-empty", "warn", "worktrees",
                         "worktrees.servicePorts is configured but empty")
            return {"configured": True, "kind": "map", "port_range": None, "count": 0, "services": []}

        # Paseo documented forms: {range: "START-END" | [start, end] | {start, end}} and/or {portScript}
        range_keys = set(sp) - {"enabled"}
        if range_keys and range_keys <= {"range", "portScript"}:
            if "enabled" in sp and not isinstance(sp["enabled"], bool):
                _add_finding(findings, "paseo-config:service-ports-invalid", "fail", "worktrees",
                             "worktrees.servicePorts.enabled must be a boolean")
                return {"configured": True, "kind": "invalid", "port_range": None, "count": 0, "services": []}
            parsed_range: tuple[int, int] | None = None
            if "range" in sp:
                parsed_range = _parse_port_range(sp["range"])
                if parsed_range is None:
                    _add_finding(findings, "paseo-config:service-ports-invalid", "fail", "worktrees",
                                 "worktrees.servicePorts.range must be a valid port range (1-65535 with start <= end)")
                    return {"configured": True, "kind": "invalid", "port_range": None, "count": 0, "services": []}
            has_script = "portScript" in sp
            if has_script and not _valid_port_script(sp["portScript"]):
                _add_finding(findings, "paseo-config:service-ports-invalid", "fail", "worktrees",
                             "worktrees.servicePorts.portScript must be a non-empty string without control characters")
                return {"configured": True, "kind": "invalid", "port_range": None, "count": 0, "services": []}
            if parsed_range is not None and parsed_range[0] < 1024:
                _add_finding(findings, "paseo-config:service-ports-privileged", "warn", "worktrees",
                             f"worktrees.servicePorts range starts at privileged port {parsed_range[0]}")
            return {
                "configured": True,
                "kind": "port_script" if has_script else "range",
                "port_range": [parsed_range[0], parsed_range[1]] if parsed_range is not None else None,
                "count": (parsed_range[1] - parsed_range[0] + 1) if parsed_range is not None else 0,
                "services": [],
            }

        # Range object form: {min, max} or {start, end} or {base, count}
        if range_keys in ({"min", "max"}, {"start", "end"}):
            lo_key, hi_key = ("min", "max") if "min" in sp else ("start", "end")
            lo, hi = sp.get(lo_key), sp.get(hi_key)
            if "enabled" in sp and not isinstance(sp["enabled"], bool):
                _add_finding(findings, "paseo-config:service-ports-invalid", "fail", "worktrees",
                             "worktrees.servicePorts.enabled must be a boolean")
                return {"configured": True, "kind": "invalid", "port_range": None, "count": 0, "services": []}
            if not _valid_port(lo) or not _valid_port(hi) or lo > hi:
                _add_finding(findings, "paseo-config:service-ports-invalid", "fail", "worktrees",
                             "worktrees.servicePorts range must have valid ports with min <= max")
                return {"configured": True, "kind": "invalid", "port_range": None, "count": 0, "services": []}
            if lo < 1024:
                _add_finding(findings, "paseo-config:service-ports-privileged", "warn", "worktrees",
                             f"worktrees.servicePorts range starts at privileged port {lo}")
            return {
                "configured": True, "kind": "range", "port_range": [lo, hi],
                "count": hi - lo + 1, "services": [],
            }
        if range_keys == {"base", "count"}:
            if "enabled" in sp and not isinstance(sp["enabled"], bool):
                _add_finding(findings, "paseo-config:service-ports-invalid", "fail", "worktrees",
                             "worktrees.servicePorts.enabled must be a boolean")
                return {"configured": True, "kind": "invalid", "port_range": None, "count": 0, "services": []}
            base, count = sp.get("base"), sp.get("count")
            if not _valid_port(base) or not _is_int(count) or count < 1 or base + count - 1 > 65535:
                _add_finding(findings, "paseo-config:service-ports-invalid", "fail", "worktrees",
                             "worktrees.servicePorts base/count range is invalid")
                return {"configured": True, "kind": "invalid", "port_range": None, "count": 0, "services": []}
            hi = base + count - 1
            if base < 1024:
                _add_finding(findings, "paseo-config:service-ports-privileged", "warn", "worktrees",
                             f"worktrees.servicePorts base port {base} is privileged")
            return {
                "configured": True, "kind": "range", "port_range": [base, hi],
                "count": count, "services": [],
            }

        # Named service map form: {service_name: port | [ports] | {min, max}}
        ports: list[int] = []
        services: list[str] = []
        invalid = False
        for svc_name, val in sorted(sp.items()):
            if not isinstance(svc_name, str) or not _SAFE_NAME_RE.fullmatch(svc_name):
                invalid = True
                continue
            services.append(svc_name)
            if _valid_port(val):
                ports.append(val)
            elif isinstance(val, list) and val and all(_valid_port(p) for p in val):
                ports.extend(val)
            elif isinstance(val, dict) and set(val) in ({"min", "max"}, {"start", "end"}):
                lo_k, hi_k = ("min", "max") if "min" in val else ("start", "end")
                lo_v, hi_v = val[lo_k], val[hi_k]
                if _valid_port(lo_v) and _valid_port(hi_v) and lo_v <= hi_v:
                    ports.extend([lo_v, hi_v])
                else:
                    invalid = True
            else:
                invalid = True

        if invalid:
            _add_finding(findings, "paseo-config:service-ports-invalid", "fail", "worktrees",
                         "worktrees.servicePorts contains invalid service name or port value")
            return {"configured": True, "kind": "invalid", "port_range": None, "count": 0, "services": services}
        if len(set(ports)) != len(ports):
            _add_finding(findings, "paseo-config:service-ports-duplicate", "warn", "worktrees",
                         "worktrees.servicePorts maps multiple services to the same port")
        if any(p < 1024 for p in ports):
            _add_finding(findings, "paseo-config:service-ports-privileged", "warn", "worktrees",
                         "worktrees.servicePorts includes a privileged port (< 1024)")
        port_range = [min(ports), max(ports)] if ports else None
        return {
            "configured": True, "kind": "map", "port_range": port_range,
            "count": len(ports), "services": services,
        }

    if isinstance(sp, list):
        if not sp:
            _add_finding(findings, "paseo-config:service-ports-empty", "warn", "worktrees",
                         "worktrees.servicePorts list is empty")
            return {"configured": True, "kind": "list", "port_range": None, "count": 0, "services": []}
        ports = []
        services = []
        invalid = False
        for item in sp:
            if _valid_port(item):
                ports.append(item)
            elif isinstance(item, dict) and _valid_port(item.get("port")):
                ports.append(item["port"])
                svc = item.get("name")
                if isinstance(svc, str) and _SAFE_NAME_RE.fullmatch(svc):
                    services.append(svc)
            else:
                invalid = True
        if invalid:
            _add_finding(findings, "paseo-config:service-ports-invalid", "fail", "worktrees",
                         "worktrees.servicePorts list contains invalid port entry")
            return {"configured": True, "kind": "invalid", "port_range": None, "count": 0, "services": sorted(services)}
        if len(set(ports)) != len(ports):
            _add_finding(findings, "paseo-config:service-ports-duplicate", "warn", "worktrees",
                         "worktrees.servicePorts list contains duplicate ports")
        if any(p < 1024 for p in ports):
            _add_finding(findings, "paseo-config:service-ports-privileged", "warn", "worktrees",
                         "worktrees.servicePorts list includes a privileged port (< 1024)")
        return {
            "configured": True, "kind": "list", "port_range": [min(ports), max(ports)],
            "count": len(ports), "services": sorted(services),
        }

    _add_finding(findings, "paseo-config:service-ports-invalid", "fail", "worktrees",
                 "worktrees.servicePorts must be an object or list")
    return {"configured": True, "kind": "invalid", "port_range": None, "count": 0, "services": []}


def _load_fleet_hosts(
    fleet_overlay: Path | None,
    home: Path | None,
    findings: list[dict[str, str]],
) -> tuple[bool, dict[str, str], dict[str, str]]:
    """Read optional fleet.toml overlay safely and return ``(checked, by_server_id, by_name)``."""
    candidate = Path(fleet_overlay) if fleet_overlay is not None else None
    if candidate is None and home is not None:
        candidate = Path(home) / ".config" / "djbclark-ade" / "fleet.toml"
    if candidate is None:
        return False, {}, {}

    if ade_fleet_config is None:
        if candidate.exists() or candidate.is_symlink():
            _add_finding(findings, "paseo-config:fleet-overlay-toml-unavailable", "warn", "server_id",
                         "TOML parser unavailable; cannot cross-check fleet.toml overlay")
        return False, {}, {}

    try:
        raw = ade_fleet_config.read_safe_toml(candidate, check_uid_and_mode=True)
    except (ade_fleet_config.FleetConfigError, OSError, ValueError):
        _add_finding(findings, "paseo-config:fleet-overlay-invalid", "fail", "server_id",
                     "fleet.toml overlay is invalid, unreadable, or unsafe")
        return True, {}, {}

    if raw is None:
        return False, {}, {}

    fleet = raw.get("fleet")
    if fleet is None:
        return True, {}, {}
    if not isinstance(fleet, dict):
        _add_finding(findings, "paseo-config:fleet-overlay-invalid", "fail", "server_id",
                     "fleet.toml overlay [fleet] section must be a table")
        return True, {}, {}

    raw_hosts = fleet.get("host", [])
    if not isinstance(raw_hosts, list):
        _add_finding(findings, "paseo-config:fleet-overlay-invalid", "fail", "server_id",
                     "fleet.toml overlay [[fleet.host]] must be an array of tables")
        return True, {}, {}

    by_id: dict[str, str] = {}
    by_name: dict[str, str] = {}
    for row in raw_hosts:
        if not isinstance(row, dict):
            continue
        name = row.get("name")
        sid = row.get("server_id")
        if (isinstance(name, str) and _SAFE_NAME_RE.fullmatch(name)
                and isinstance(sid, str) and _SAFE_ID_RE.fullmatch(sid)):
            by_id[sid] = name
            by_name[name] = sid
    return True, by_id, by_name


def _audit_server_id(
    config: dict[str, Any],
    expect_server: str | None,
    fleet_overlay: Path | None,
    home: Path | None,
    local_host: str | None,
    findings: list[dict[str, str]],
) -> dict[str, Any]:
    top_raw = config.get("serverId")
    daemon = config.get("daemon")
    daemon_raw = daemon.get("serverId") if isinstance(daemon, dict) else None

    values: list[str] = []
    for raw in (top_raw, daemon_raw):
        if raw is None:
            continue
        if not isinstance(raw, str) or not _SAFE_ID_RE.fullmatch(raw.strip()):
            _add_finding(findings, "paseo-config:server-id-invalid", "fail", "server_id",
                         "Paseo config serverId must be a valid non-empty identifier")
            return {
                "configured": True, "value": None, "expected": expect_server,
                "matches_expected": False if expect_server else None,
                "fleet_checked": False, "fleet_host": None, "matches_fleet": None,
            }
        values.append(raw.strip())

    if len(values) == 2 and values[0] != values[1]:
        _add_finding(findings, "paseo-config:server-id-conflict", "fail", "server_id",
                     "Top-level serverId and daemon.serverId disagree in Paseo config")
        return {
            "configured": True, "value": None, "expected": expect_server,
            "matches_expected": False if expect_server else None,
            "fleet_checked": False, "fleet_host": None, "matches_fleet": None,
        }

    config_sid = values[0] if values else None
    matches_expected: bool | None = None
    if config_sid is not None and expect_server is not None:
        matches_expected = (config_sid == expect_server)
        if not matches_expected:
            _add_finding(findings, "paseo-config:server-id-mismatch", "fail", "server_id",
                         f"Paseo config serverId ({config_sid}) does not match expected server ({expect_server})")

    fleet_checked, by_id, by_name = _load_fleet_hosts(fleet_overlay, home, findings)
    fleet_host: str | None = None
    matches_fleet: bool | None = None
    if fleet_checked and by_id:
        if local_host and local_host in by_name:
            expected_fleet_sid = by_name[local_host]
            fleet_host = local_host
            target_sid = config_sid or expect_server
            if target_sid is not None:
                matches_fleet = (target_sid == expected_fleet_sid)
                if not matches_fleet:
                    _add_finding(
                        findings, "paseo-config:fleet-server-id-mismatch", "fail", "server_id",
                        f"Paseo serverId ({target_sid}) does not match fleet.toml host '{local_host}' ({expected_fleet_sid})",
                    )
        else:
            lookup_sid = config_sid or expect_server
            if lookup_sid is not None:
                if lookup_sid in by_id:
                    fleet_host = by_id[lookup_sid]
                    matches_fleet = True if matches_expected is not False else False
                else:
                    matches_fleet = False
                    _add_finding(findings, "paseo-config:server-id-not-in-fleet", "warn", "server_id",
                                 f"Paseo serverId ({lookup_sid}) is not registered in fleet.toml overlay")

    return {
        "configured": config_sid is not None,
        "value": config_sid,
        "expected": expect_server,
        "matches_expected": matches_expected,
        "fleet_checked": fleet_checked,
        "fleet_host": fleet_host,
        "matches_fleet": matches_fleet,
    }


def _scrub_url_metadata(raw_url: str, label: str, findings: list[dict[str, str]]) -> tuple[str | None, str | None, int | None]:
    """Extract only ``(scheme, host, port)`` from a URL; never return credentials or query params."""
    text = raw_url.strip()
    if not text:
        return None, None, None
    if text.startswith("unix://") or text.startswith("/"):
        return "unix", None, None
    candidate = text if "://" in text else f"https://{text}"
    try:
        parsed = urllib.parse.urlsplit(candidate)
    except ValueError:
        return None, None, None
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc or parsed.query or parsed.fragment:
        _add_finding(findings, "paseo-config:paired-host-url-has-credentials", "warn", "paired_hosts",
                     f"Paired host '{label}' URL embeds credentials or query parameters")
    scheme = parsed.scheme.lower() if "://" in text and parsed.scheme.lower() in _ALLOWED_SCHEMES else None
    host_raw = parsed.hostname or ""
    norm_host, posture = _classify_host(host_raw)
    safe_host = norm_host if posture != "invalid" and norm_host else None
    try:
        port = parsed.port if parsed.port is not None and _valid_port(parsed.port) else None
    except ValueError:
        port = None
    return scheme, safe_host, port


def _audit_paired_hosts(config: dict[str, Any], findings: list[dict[str, str]]) -> list[dict[str, Any]]:
    containers: list[Any] = []
    for key in ("pairedHosts", "hosts", "remoteHosts"):
        if key in config and config[key] is not None:
            containers.append(config[key])
    for parent_key in ("daemon", "app", "relay"):
        parent = config.get(parent_key)
        if isinstance(parent, dict):
            for key in ("pairedHosts", "hosts"):
                if key in parent and parent[key] is not None:
                    containers.append(parent[key])

    rows: list[tuple[str | None, Any]] = []
    for container in containers:
        if isinstance(container, list):
            for item in container:
                rows.append((None, item))
        elif isinstance(container, dict):
            for k, item in sorted(container.items()):
                rows.append((k if isinstance(k, str) else None, item))
        else:
            _add_finding(findings, "paseo-config:paired-hosts-invalid", "fail", "paired_hosts",
                         "Paseo paired hosts configuration must be a list or object")

    result: list[dict[str, Any]] = []
    seen_server_ids: set[str] = set()
    for idx, (key_name, item) in enumerate(rows):
        if not isinstance(item, dict):
            _add_finding(findings, "paseo-config:paired-host-invalid", "warn", "paired_hosts",
                         f"Paired host entry #{idx} is not a JSON object")
            continue

        raw_name = item.get("name") or item.get("label") or key_name
        safe_name = raw_name.strip() if isinstance(raw_name, str) and _SAFE_NAME_RE.fullmatch(raw_name.strip()) else None
        raw_sid = item.get("serverId") or item.get("server_id") or item.get("id")
        safe_sid = raw_sid.strip() if isinstance(raw_sid, str) and _SAFE_ID_RE.fullmatch(raw_sid.strip()) else None
        label = safe_name or safe_sid or f"entry-{idx}"

        scheme: str | None = None
        host: str | None = None
        port: int | None = None
        for url_key in ("url", "endpoint", "address", "host"):
            val = item.get(url_key)
            if isinstance(val, str) and val.strip():
                scheme, host, port = _scrub_url_metadata(val, label, findings)
                break
        if port is None and _valid_port(item.get("port")):
            port = item["port"]

        if safe_sid:
            if safe_sid in seen_server_ids:
                _add_finding(findings, "paseo-config:paired-host-duplicate-server-id", "warn", "paired_hosts",
                             f"Duplicate paired host serverId ({safe_sid})")
            seen_server_ids.add(safe_sid)

        # Strict allowlist: never copy auth/token/pairing/header/secret keys.
        summary: dict[str, Any] = {
            "name": safe_name,
            "server_id": safe_sid,
            "scheme": scheme,
            "host": host,
            "port": port,
        }
        if isinstance(item.get("enabled"), bool):
            summary["enabled"] = item["enabled"]
        result.append(summary)
    return result


def _audit_providers(config: dict[str, Any], findings: list[dict[str, str]]) -> dict[str, Any]:
    agents = config.get("agents")
    providers_raw: Any = None
    if isinstance(agents, dict) and "providers" in agents:
        providers_raw = agents.get("providers")
    elif "providers" in config:
        providers_raw = config.get("providers")

    daemon = config.get("daemon")
    profiles_raw = daemon.get("agentProfiles") if isinstance(daemon, dict) else None
    profile_ids: list[str] = []
    if isinstance(profiles_raw, list):
        for row in profiles_raw:
            if isinstance(row, dict):
                pid = row.get("id")
                if isinstance(pid, str) and _SAFE_ID_RE.fullmatch(pid.strip()):
                    profile_ids.append(pid.strip())
    profile_ids = sorted(set(profile_ids))

    if providers_raw is None:
        return {
            "configured": bool(profile_ids),
            "ids": [],
            "entries": [],
            "agent_profile_ids": profile_ids,
        }

    if not isinstance(providers_raw, dict):
        _add_finding(findings, "paseo-config:providers-invalid", "fail", "providers",
                     "Paseo agents.providers must be a JSON object")
        return {
            "configured": True,
            "ids": [],
            "entries": [],
            "agent_profile_ids": profile_ids,
        }

    entries: list[dict[str, Any]] = []
    ids: list[str] = []
    for pid, spec in sorted(providers_raw.items()):
        if not isinstance(pid, str) or not _SAFE_ID_RE.fullmatch(pid.strip()):
            _add_finding(findings, "paseo-config:provider-invalid", "warn", "providers",
                         "Paseo agents.providers contains an invalid provider identifier")
            continue
        clean_id = pid.strip()
        ids.append(clean_id)
        if not isinstance(spec, dict):
            _add_finding(findings, "paseo-config:provider-invalid", "warn", "providers",
                         f"Paseo provider '{clean_id}' configuration is not a JSON object")
            continue
        row: dict[str, Any] = {"id": clean_id}
        extends = spec.get("extends")
        if isinstance(extends, str) and _SAFE_ID_RE.fullmatch(extends.strip()):
            row["extends"] = extends.strip()
        if isinstance(spec.get("enabled"), bool):
            row["enabled"] = spec["enabled"]
        env = spec.get("env")
        if isinstance(env, dict):
            # Never read or emit env values (may hold API keys).
            row["has_claude_config_dir"] = "CLAUDE_CONFIG_DIR" in env
            row["env_key_count"] = len(env)
        else:
            row["has_claude_config_dir"] = False
            row["env_key_count"] = 0
        entries.append(row)

    return {
        "configured": True,
        "ids": ids,
        "entries": entries,
        "agent_profile_ids": profile_ids,
    }


def _scrub_plugin_source(raw: Any) -> str | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    text = raw.strip()
    if text in ("directory", "git", "registry", "local", "npm"):
        return text
    if "://" in text:
        try:
            parsed = urllib.parse.urlsplit(text)
        except ValueError:
            return None
        scheme = parsed.scheme.lower()
        if scheme not in ("http", "https", "ssh", "git") or not parsed.hostname:
            return None
        host = parsed.hostname.lower()
        if not _SAFE_HOST_RE.fullmatch(host):
            return None
        path = parsed.path or ""
        if any(ch in path for ch in ("\r", "\n", "\x00")) or len(path) > 160:
            return f"{scheme}://{host}"
        return f"{scheme}://{host}{path}"
    if text.startswith(("/", "~/", "./", "../")):
        return "directory"
    return None


def _audit_plugins(config: dict[str, Any], findings: list[dict[str, str]]) -> dict[str, Any]:
    plugins_enabled: bool | None = None
    for container in (config, config.get("features"), config.get("daemon")):
        if isinstance(container, dict) and isinstance(container.get("pluginsEnabled"), bool):
            plugins_enabled = container["pluginsEnabled"]
            break

    raw_plugins = config.get("plugins")
    if raw_plugins is None and isinstance(config.get("daemon"), dict):
        raw_plugins = config["daemon"].get("plugins")

    if raw_plugins is None:
        return {
            "configured": plugins_enabled is not None,
            "plugins_enabled": plugins_enabled,
            "count": 0,
            "ids": [],
            "ade_ids": [],
            "ade_fingerprint": None,
            "entries": [],
        }

    # Unwrap container object like {enabled: true, entries: [...]} if present.
    if isinstance(raw_plugins, dict) and any(k in raw_plugins for k in ("entries", "installed", "items")):
        if isinstance(raw_plugins.get("enabled"), bool) and plugins_enabled is None:
            plugins_enabled = raw_plugins["enabled"]
        raw_plugins = (
            raw_plugins.get("entries")
            if raw_plugins.get("entries") is not None
            else raw_plugins.get("installed")
            if raw_plugins.get("installed") is not None
            else raw_plugins.get("items")
        )

    pairs: list[tuple[str | None, Any]] = []
    if isinstance(raw_plugins, dict):
        for k, v in sorted(raw_plugins.items()):
            pairs.append((k if isinstance(k, str) else None, v))
    elif isinstance(raw_plugins, list):
        for item in raw_plugins:
            if isinstance(item, str):
                pairs.append((item, {"id": item}))
            else:
                pairs.append((None, item))
    else:
        _add_finding(findings, "paseo-config:plugins-invalid", "fail", "plugins",
                     "Paseo plugins configuration must be an object or list")
        return {
            "configured": True,
            "plugins_enabled": plugins_enabled,
            "count": 0,
            "ids": [],
            "ade_ids": [],
            "ade_fingerprint": None,
            "entries": [],
        }

    entries: list[dict[str, Any]] = []
    for idx, (key_id, item) in enumerate(pairs):
        if not isinstance(item, dict):
            _add_finding(findings, "paseo-config:plugin-invalid", "warn", "plugins",
                         f"Paseo plugin entry #{idx} is not a JSON object")
            continue
        raw_id = item.get("id") or item.get("name") or key_id
        if not isinstance(raw_id, str) or not _SAFE_ID_RE.fullmatch(raw_id.strip()):
            _add_finding(findings, "paseo-config:plugin-invalid", "warn", "plugins",
                         f"Paseo plugin entry #{idx} has an invalid identifier")
            continue
        pid = raw_id.strip()
        row: dict[str, Any] = {"id": pid}
        enabled = item.get("enabled")
        if isinstance(enabled, bool):
            row["enabled"] = enabled
        source = _scrub_plugin_source(item.get("source"))
        if source is not None:
            row["source"] = source
        version = item.get("version")
        if isinstance(version, str) and _SAFE_VERSION_RE.fullmatch(version.strip()):
            row["version"] = version.strip()
        fp = item.get("fingerprint") if "fingerprint" in item else item.get("digest")
        if fp is not None:
            if isinstance(fp, str) and _HEX_DIGEST_RE.fullmatch(fp.strip()):
                row["fingerprint"] = fp.strip().lower()
            else:
                _add_finding(findings, "paseo-config:plugin-fingerprint-invalid", "warn", "plugins",
                             f"Paseo plugin '{pid}' has a malformed fingerprint")
        if pid.startswith("ade-") and enabled is False:
            code = f"paseo-config:ade-plugin-disabled:{pid}" if _SAFE_PLUGIN_ID_RE.fullmatch(pid) else "paseo-config:ade-plugin-disabled"
            _add_finding(findings, code, "warn", "plugins",
                         f"ADE plugin '{pid}' is disabled in Paseo config")
        entries.append(row)

    entries.sort(key=lambda r: r["id"])
    ids = [r["id"] for r in entries]
    ade_entries = [r for r in entries if r["id"].startswith("ade-")]
    ade_ids = [r["id"] for r in ade_entries]
    ade_fingerprint: str | None = None
    if ade_entries:
        canonical = [
            [
                r["id"],
                r.get("enabled"),
                r.get("source"),
                r.get("version"),
                r.get("fingerprint"),
            ]
            for r in ade_entries
        ]
        ade_fingerprint = hashlib.sha256(
            json.dumps(canonical, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()

    return {
        "configured": True,
        "plugins_enabled": plugins_enabled,
        "count": len(entries),
        "ids": ids,
        "ade_ids": ade_ids,
        "ade_fingerprint": ade_fingerprint,
        "entries": entries,
    }


def audit_paseo_config(
    config_path: Path | None = None,
    *,
    home: Path | None = None,
    expect_server: str | None = None,
    fleet_overlay: Path | None = None,
    local_host: str | None = None,
) -> dict[str, Any]:
    """Strictly read-only audit of non-secret invariants in ``~/.paseo/config.json``.

    Never writes to disk and never emits auth tokens, pairing keys, passwords, or raw
    credential-bearing URLs. Returns ``status: "skipped"`` when the config file is absent,
    and fails closed (``status: "fail"``) on symlinks, malformed JSON, or invariant breaches.
    """
    target = Path(config_path) if config_path is not None else default_paseo_config_path(home)
    data, err_code, err_msg = _read_safe_json_file(target)
    if err_code is not None:
        findings = [{"code": err_code, "severity": "fail", "section": "file", "message": err_msg or err_code}]
        return {
            "status": "fail",
            "present": True,
            "findings": findings,
            "listener": None,
            "worktrees": None,
            "server_id": None,
            "paired_hosts": [],
            "providers": None,
            "plugins": None,
        }
    if data is None:
        return {
            "status": "skipped",
            "present": False,
            "reason": "config_not_found",
            "findings": [],
            "listener": None,
            "worktrees": None,
            "server_id": None,
            "paired_hosts": [],
            "providers": None,
            "plugins": None,
        }

    findings: list[dict[str, str]] = []
    listener = _audit_listeners(data, findings)
    worktrees = _audit_worktrees(data, findings)
    server_id_info = _audit_server_id(data, expect_server, fleet_overlay, home, local_host, findings)
    paired_hosts = _audit_paired_hosts(data, findings)
    providers = _audit_providers(data, findings)
    plugins = _audit_plugins(data, findings)

    if any(f["severity"] == "fail" for f in findings):
        status = "fail"
    elif any(f["severity"] == "warn" for f in findings):
        status = "warn"
    else:
        status = "ok"

    return {
        "status": status,
        "present": True,
        "findings": findings,
        "listener": listener,
        "worktrees": worktrees,
        "server_id": server_id_info,
        "paired_hosts": paired_hosts,
        "providers": providers,
        "plugins": plugins,
    }


def _load(path: Path):
    try:
        with path.open("rb") as stream:
            return json.load(stream)
    except (OSError, ValueError, TypeError):
        return {}


def _targets(path: Path, source: Path) -> bool:
    try:
        return source.is_file() and path.is_file() and path.samefile(source)
    except OSError:
        return False


def _pi_extensions(home: Path, repo: Path, pi_home: Path) -> set[str]:
    settings = _load(pi_home / "settings.json")
    paths = settings.get("extensions", []) if isinstance(settings, dict) else []
    available = set()
    for name in PI_EXTENSIONS:
        source = repo / "pi-extensions" / name / "index.mjs"
        candidates = [pi_home / "extensions" / name, pi_home / "extensions" / f"{name}.mjs"]
        for value in paths if isinstance(paths, list) else ():
            if isinstance(value, str) and value:
                path = home / value[2:] if value.startswith("~/") else pi_home / value
                candidates.append(path)
        if any(_targets(path / "index.mjs" if path.is_dir() else path, source) for path in candidates):
            available.add(name)
    return available


def _is_gnu_sed(program: str) -> bool:
    """True when ``program --version`` exits 0 and its first line says GNU sed."""
    try:
        version = subprocess.run(
            [program, "--version"], check=False, capture_output=True, text=True, timeout=3,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return version.returncode == 0 and "GNU sed" in version.stdout.partition("\n")[0]


def _gnu_sed_gap(path: str | None) -> str | None:
    """Missing key when GNU sed is not reachable on ``path``, else None.

    ``gsed`` that is GNU sed passes. Otherwise ``sed`` that reports GNU sed passes.
    A ``gsed`` that exists but is not GNU sed is ``path:gsed-not-gnu``. No GNU sed
    at all keeps ``path:gsed``, the key transfer checks already match on.
    """
    gsed = shutil.which("gsed", path=path)
    if gsed and _is_gnu_sed(gsed):
        return None
    sed = shutil.which("sed", path=path)
    if sed and _is_gnu_sed(sed):
        return None
    if gsed:
        return "path:gsed-not-gnu"
    return "path:gsed"


def check(server_id: str, providers, *, home: Path | None = None,
          repo: Path | None = None, instructions: Path | None = None,
          claude_dirs=(), pi_home: Path | None = None, path: str | None = None,
          paseo_config: Path | None = None, fleet_overlay: Path | None = None,
          local_host: str | None = None, clock=time.time) -> dict:
    """Check the destination user, PATH, and read-only Paseo config invariants."""
    home = home or Path.home()
    repo = repo or Path(__file__).resolve().parents[1]
    instructions = instructions or instructions_path(home)
    providers = sorted(set(providers) & set(PROVIDERS))
    missing = {f"instructions:{name}" for name in ("AGENTS.md", "CLAUDE.md")
               if not _targets(home / name, instructions)}
    missing.update(f"path:{name}" for name in TOOLS if not shutil.which(name, path=path))
    gap = _gnu_sed_gap(path)
    if gap:
        missing.add(gap)
    if "claude" in providers:
        default_dir = home / ".claude"
        try:
            desired = installer._selected_claude_hooks(repo, home)
            files = installer._claude_hook_files(desired, home, repo)
        except (OSError, ValueError):
            desired = {}
            files = {}
        # Named profiles use the same shared hook files as the default profile.
        for dest, source in files.items():
            if not _targets(dest, source):
                missing.add(f"claude:hook-file:{dest.name}")
        # Named accounts can have their own settings and instruction discovery.
        for directory in dict.fromkeys([default_dir, *(p.expanduser() for p in claude_dirs)]):
            label = directory.name.lstrip(".") if directory != default_dir else "claude"
            if not _targets(directory / "CLAUDE.md", instructions):
                missing.add(f"{label}:instructions")
            settings = _load(directory / "settings.json")
            hooks = settings.get("hooks", {}) if isinstance(settings, dict) else {}
            disabled = isinstance(settings, dict) and settings.get("disableAllHooks") is True
            try:
                registered = (not disabled and bool(desired) and isinstance(hooks, dict)
                              and installer._hooks_present(hooks, desired, home))
            except ValueError:
                registered = False
            if not registered:
                missing.add(f"{label}:hook-registrations")
            if not _targets(directory / "agents/adversary.md", repo / "claude/agents/adversary.md"):
                missing.add(f"{label}:agent:adversary")
    if "codex" in providers:
        codex = home / ".codex"
        try:
            desired = installer._codex_groups(repo, home)
            for dest, source in installer._codex_hook_files(desired, home, repo).items():
                if not _targets(dest, source):
                    missing.add(f"codex:hook-file:{dest.name}")
            _, _, pending_hooks = installer._codex_update(repo, home, desired=desired)
            registered = pending_hooks is None
        except (OSError, ValueError):
            registered = False
        if not registered:
            missing.add("codex:hook-registrations")
        if not (codex / "AGENTS.md").is_file():
            missing.add("codex:instructions")
    if "pi" in providers:
        available = _pi_extensions(home, repo, pi_home or installer._pi_home(home))
        missing.update(f"pi:extension:{name}" for name in set(PI_EXTENSIONS) - available)

    paseo_audit = audit_paseo_config(
        paseo_config,
        home=home,
        expect_server=server_id,
        fleet_overlay=fleet_overlay,
        local_host=local_host,
    )
    warnings: list[str] = []
    for finding in paseo_audit["findings"]:
        if finding["severity"] == "fail":
            missing.add(finding["code"])
        elif finding["severity"] == "warn":
            warnings.append(finding["code"])

    return {
        "schema": SCHEMA,
        "server_id": server_id,
        "observed_at": int(clock()),
        "providers": providers,
        "ok": not missing,
        "missing": sorted(missing),
        "warnings": sorted(set(warnings)),
        "paseo_config": paseo_audit,
    }


def format_human(report: dict[str, Any]) -> str:
    """Format a parity report for human operators using only scrubbed report fields."""
    status_word = "OK" if report.get("ok") else "FAIL"
    warnings = report.get("warnings") or []
    if report.get("ok") and warnings:
        status_word = "WARN"
    providers = ",".join(report.get("providers") or ())
    lines = [f"ade-host-parity: {status_word} (server={report.get('server_id')}, providers={providers})"]

    missing = report.get("missing") or []
    if missing:
        lines.append(f"  missing ({len(missing)}):")
        for code in missing:
            lines.append(f"    - [FAIL] {code}")
    else:
        lines.append("  host checks: ok (0 missing)")

    pc = report.get("paseo_config")
    if isinstance(pc, dict):
        pc_status = pc.get("status", "unknown")
        reason = f" ({pc['reason']})" if pc.get("reason") else ""
        lines.append(f"  paseo config: {pc_status}{reason}")
        listener = pc.get("listener")
        if isinstance(listener, dict):
            addrs = []
            for row in listener.get("listeners") or ():
                if row.get("kind") == "unix":
                    addrs.append("unix-socket")
                elif row.get("host") and row.get("port"):
                    addrs.append(f"{row['host']}:{row['port']}")
            addr_text = f" ({', '.join(addrs)})" if addrs else ""
            lines.append(f"    listener: {listener.get('posture', 'unknown')}{addr_text}")
        sid = pc.get("server_id")
        if isinstance(sid, dict) and (sid.get("configured") or sid.get("fleet_host")):
            parts = []
            if sid.get("value"):
                parts.append(sid["value"])
            if sid.get("matches_expected") is True:
                parts.append("matches expected")
            elif sid.get("matches_expected") is False:
                parts.append("MISMATCH")
            if sid.get("fleet_host"):
                parts.append(f"fleet host={sid['fleet_host']}")
            lines.append(f"    server_id: {', '.join(parts)}")
        wt = pc.get("worktrees")
        if isinstance(wt, dict) and wt.get("configured"):
            pr = wt.get("port_range")
            pr_text = f" {pr[0]}-{pr[1]}" if isinstance(pr, list) and len(pr) == 2 else ""
            lines.append(f"    worktrees.servicePorts: {wt.get('kind')}{pr_text} (count={wt.get('count', 0)})")
        paired = pc.get("paired_hosts") or []
        if paired:
            labels = [p.get("name") or p.get("server_id") or "unnamed" for p in paired]
            lines.append(f"    paired_hosts: {len(paired)} ({', '.join(labels)})")
        prov = pc.get("providers")
        if isinstance(prov, dict) and prov.get("configured"):
            lines.append(f"    providers: {len(prov.get('ids') or ())} ({', '.join(prov.get('ids') or ())})")
        plugs = pc.get("plugins")
        if isinstance(plugs, dict) and plugs.get("configured"):
            fp = plugs.get("ade_fingerprint")
            fp_text = f", ade_fingerprint={fp[:12]}" if isinstance(fp, str) else ""
            lines.append(
                f"    plugins: {plugs.get('count', 0)} (ade={len(plugs.get('ade_ids') or ())}{fp_text})"
            )
        for finding in pc.get("findings") or ():
            sev = str(finding.get("severity", "info")).upper()
            lines.append(
                f"    [{sev}] {finding.get('section', 'config')} ({finding.get('code')}): {finding.get('message')}"
            )
    return "\n".join(lines)


def validate_report(report, destination, providers, *, clock=time.time) -> str | None:
    """Return a transfer blocker for absent, stale, mismatched, or failed parity evidence."""
    if (not isinstance(report, dict) or type(report.get("schema")) is not int or report["schema"] != SCHEMA
            or report.get("server_id") != destination):
        return "missing_or_mismatched_destination_parity_report"
    observed = report.get("observed_at")
    if type(observed) is not int or not -30 <= clock() - observed <= MAX_REPORT_AGE:
        return "stale_destination_parity_report"
    covered = report.get("providers")
    if (not isinstance(covered, list) or any(p not in PROVIDERS for p in covered)
            or not set(providers) <= set(covered)):
        return "destination_parity_report_missing_providers"
    if report.get("ok") is not True or report.get("missing") != []:
        return "destination_parity_failed"
    return None


def check_destination(expected: str, providers, **kwargs) -> dict:
    """Bind evidence to the local daemon and its execution PATH on Linux."""
    env = {k: v for k, v in os.environ.items() if k != "PASEO_HOST"}
    status = subprocess.run(["paseo", "status", "--json"], check=False, env=env,
                            capture_output=True, text=True, timeout=8)
    if status.returncode:
        raise ValueError("local Paseo status failed")
    daemon = json.loads(status.stdout)
    if not isinstance(daemon, dict) or daemon.get("serverId") != expected:
        raise ValueError("local Paseo daemon does not match the expected server")
    path = None
    if sys.platform.startswith("linux"):
        pid = daemon.get("workerPid") or daemon.get("pid")
        if type(pid) is not int or pid < 2:
            raise ValueError("cannot verify the Linux Paseo daemon's process")
        process = Path("/proc") / str(pid)
        if process.stat().st_uid != os.getuid():
            raise ValueError("local Paseo daemon runs as a different user")
        entries = (process / "environ").read_bytes().split(b"\0")
        path = next((os.fsdecode(entry[5:]) for entry in entries if entry.startswith(b"PATH=")), "")
        if not path:
            raise ValueError("local Paseo daemon PATH is unavailable")
    return check(expected, providers, path=path, **kwargs)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--expect-server", required=True, help="Expected local Paseo daemon serverId.")
    parser.add_argument("--provider", action="append", choices=PROVIDERS, help="Provider(s) to check (repeatable).")
    parser.add_argument("--instructions", type=Path, help="Shared instructions file path.")
    parser.add_argument("--claude-config-dir", action="append", type=Path, default=[],
                        help="Additional named Claude account config dir (repeatable).")
    parser.add_argument("--paseo-config", type=Path, default=None,
                        help="Optional path to Paseo config.json for read-only invariant audit (default: ~/.paseo/config.json).")
    parser.add_argument("--fleet-overlay", type=Path, default=None,
                        help="Optional path to fleet.toml overlay for serverId cross-check.")
    fmt = parser.add_mutually_exclusive_group()
    fmt.add_argument("--json", action="store_true", help="Emit JSON report (default).")
    fmt.add_argument("--human", action="store_true", help="Emit human-readable report instead of JSON.")
    args = parser.parse_args(argv)
    try:
        report = check_destination(
            args.expect_server,
            args.provider or PROVIDERS,
            instructions=args.instructions,
            claude_dirs=args.claude_config_dir,
            paseo_config=args.paseo_config,
            fleet_overlay=args.fleet_overlay,
        )
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        print(f"ade-host-parity: destination check failed ({type(exc).__name__})", file=sys.stderr)
        return 2
    if args.human:
        print(format_human(report))
    else:
        print(json.dumps(report))
    return 0 if report["ok"] else 2

