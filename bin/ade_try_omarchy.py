"""ade_try_omarchy: read-only readiness probe for the Try Omarchy Apple Silicon Linux VM."""
from __future__ import annotations

import argparse
import errno
import ipaddress
import json
import math
import os
import re
import shutil
import socket
import stat
import subprocess
import sys
import unicodedata
from pathlib import Path
from typing import Any, Callable, Sequence

DEFAULT_APP_PATH = Path("/Applications/Try Omarchy.app")
DEFAULT_SUPPORT_DIR = Path.home() / "Library" / "Application Support" / "Try Omarchy"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 2222
DEFAULT_TIMEOUT_S = 2.0
MAX_TIMEOUT_S = 30.0
MAX_SETTINGS_BYTES = 65_536

_SAFE_TARGET_RE = re.compile(r"^[A-Za-z0-9._@:\[\]-]+$")
_SAFE_HOST_RE = re.compile(r"^[A-Za-z0-9.:\[\]-]+$")

ProcRunner = Callable[..., subprocess.CompletedProcess[str]]


def _strip_controls(text: str) -> str:
    """Replace C0/C1 control and Unicode Cf (bidi/format) characters with spaces."""
    return "".join(
        " " if unicodedata.category(ch) in ("Cc", "Cf") else ch
        for ch in text
    ).strip()


def _sanitize(text: str, limit: int = 160) -> str:
    cleaned = _strip_controls(text)
    if len(cleaned) > limit:
        return cleaned[: limit - 3] + "..."
    return cleaned


def _unbracket_host(host: str) -> str:
    if host.startswith("[") and host.endswith("]"):
        return host[1:-1]
    return host


def is_loopback_host(host: str) -> bool:
    """True for localhost or a loopback IPv4/IPv6 literal."""
    stripped = _unbracket_host(host.strip())
    if not stripped:
        return False
    if stripped.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(stripped).is_loopback
    except ValueError:
        return False


def validate_host(host: str) -> str:
    stripped = host.strip()
    if (
        not stripped
        or stripped.startswith("-")
        or "://" in stripped
        or not _SAFE_HOST_RE.match(stripped)
    ):
        raise ValueError(f"unsafe host {host!r}")
    return stripped


def validate_port(port: Any) -> int:
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise ValueError(f"port must be an integer between 1 and 65535, got {port!r}")
    return port


def validate_timeout(timeout: Any) -> float:
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise ValueError(f"timeout must be a number, got {timeout!r}")
    val = float(timeout)
    if not math.isfinite(val) or val <= 0.0 or val > MAX_TIMEOUT_S:
        raise ValueError(f"timeout must be in (0, {MAX_TIMEOUT_S}], got {timeout!r}")
    return val


def validate_ssh_target(target: str) -> str:
    stripped = target.strip()
    if (
        not stripped
        or stripped.startswith("-")
        or "://" in stripped
        or not _SAFE_TARGET_RE.match(stripped)
    ):
        raise ValueError(f"unsafe ssh target {target!r}")
    return stripped


def _is_non_symlink_dir(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode)


def _read_regular_json(path: Path) -> tuple[dict[str, Any] | None, str | None]:
    """Open with O_NOFOLLOW|O_NONBLOCK, fstat regular+size, and read bounded bytes."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return None, None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            return None, "refused symlink"
        return None, f"unreadable ({exc.strerror or type(exc).__name__})"

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, "refused non-regular file"
        if st.st_size > MAX_SETTINGS_BYTES:
            return None, f"exceeds {MAX_SETTINGS_BYTES} byte limit"
        with os.fdopen(fd, "rb") as fh:
            fd = -1  # ownership transferred to fh
            raw = fh.read(MAX_SETTINGS_BYTES + 1)
    except OSError as exc:
        return None, f"unreadable ({exc.strerror or type(exc).__name__})"
    finally:
        if fd >= 0:
            os.close(fd)

    if len(raw) > MAX_SETTINGS_BYTES:
        return None, f"exceeds {MAX_SETTINGS_BYTES} byte limit"
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return None, f"invalid JSON ({type(exc).__name__})"
    if not isinstance(data, dict):
        return None, "expected JSON object"
    return data, None


def _extract_ssh_forward_port(settings_obj: dict[str, Any]) -> int | None:
    """Read a TCP SSH port forward (guest 22) from Try Omarchy settings.json.

    Supports Try Omarchy's persisted `portForwardingPreferences` v1 payload
    (`{"schemaVersion": 1, "mappings": [{"hostPort": ..., "guestPort": 22, "protocol": "tcp"}]}`)
    as well as legacy/synthetic direct-array keys (`portForwards`, `port_forwards`, `forwards`).
    """
    body = settings_obj.get("settings")
    if not isinstance(body, dict):
        body = settings_obj

    mapping_lists: list[list[Any]] = []
    pf_prefs = body.get("portForwardingPreferences")
    if isinstance(pf_prefs, dict) and pf_prefs.get("schemaVersion") == 1:
        mappings = pf_prefs.get("mappings")
        if isinstance(mappings, list):
            mapping_lists.append(mappings)

    for key in ("portForwards", "port_forwards", "forwards"):
        items = body.get(key)
        if isinstance(items, list):
            mapping_lists.append(items)

    for items in mapping_lists:
        for entry in items:
            if not isinstance(entry, dict):
                continue
            proto = entry.get("protocol", entry.get("proto"))
            if isinstance(proto, str) and proto.strip() and proto.strip().lower() != "tcp":
                continue
            guest = entry.get("guestPort", entry.get("guest_port", entry.get("guest")))
            host = entry.get("hostPort", entry.get("host_port", entry.get("host")))
            enabled = entry.get("enabled", True)
            if enabled is False:
                continue
            if guest == 22 and isinstance(host, int) and not isinstance(host, bool) and 1 <= host <= 65535:
                return host
    return None


def _extract_network_mode(settings_obj: dict[str, Any]) -> str | None:
    """Read network mode from `networkPreferences` (v1) or direct `networkMode`/`network`."""
    body = settings_obj.get("settings")
    if not isinstance(body, dict):
        body = settings_obj
    net_prefs = body.get("networkPreferences")
    if isinstance(net_prefs, dict) and net_prefs.get("version") == 1:
        prefs = net_prefs.get("preferences")
        if isinstance(prefs, dict):
            mode = prefs.get("mode")
            if isinstance(mode, str) and mode.strip():
                return _sanitize(mode, 32)
    net = body.get("networkMode", body.get("network"))
    if isinstance(net, str) and net.strip():
        return _sanitize(net, 32)
    return None


def inspect_settings(support_dir: Path = DEFAULT_SUPPORT_DIR) -> dict[str, Any]:
    """Read-only inspection of Try Omarchy's storage-location.json and settings.json."""
    notes: list[str] = []
    present = _is_non_symlink_dir(support_dir)
    info: dict[str, Any] = {
        "support_dir_present": present,
        "storage_dir": None,
        "ssh_forward_port": None,
        "network_mode": None,
        "note": None,
    }
    if not present:
        if support_dir.is_symlink():
            info["note"] = "support_dir: refused symlink"
        return info

    storage_dir: Path | None = None
    loc_data, loc_err = _read_regular_json(support_dir / "storage-location.json")
    if loc_err:
        notes.append(f"storage-location.json: {loc_err}")
    elif isinstance(loc_data, dict):
        inner = loc_data.get("settings") if isinstance(loc_data.get("settings"), dict) else loc_data
        prefs = inner.get("storageLocationPreferences")
        if isinstance(prefs, dict) and prefs.get("schemaVersion") == 1:
            val = prefs.get("containerPath")
            if isinstance(val, str) and val.strip():
                candidate = Path(val).expanduser()
                if candidate.is_absolute():
                    storage_dir = candidate
        if storage_dir is None:
            for key in ("containerPath", "storageRoot", "storage_root", "path", "folder"):
                val = inner.get(key)
                if isinstance(val, str) and val.strip():
                    candidate = Path(val).expanduser()
                    if candidate.is_absolute():
                        storage_dir = candidate
                    break

    if storage_dir is None:
        for sub in ("VM", "vm"):
            candidate = support_dir / sub
            if _is_non_symlink_dir(candidate):
                storage_dir = candidate
                break
        if storage_dir is None:
            storage_dir = support_dir

    if storage_dir.is_symlink():
        notes.append("storage_dir: refused symlink")
        info["note"] = "; ".join(notes)
        return info

    # Try Omarchy stores settings.json in <storage>/v1/settings.json (v1.5+),
    # <storage>/VM/v1/settings.json, <storage>/VM/settings.json, or <storage>/settings.json.
    settings_path = storage_dir / "settings.json"
    if not settings_path.exists() and not settings_path.is_symlink():
        for rel_parts in (("v1",), ("VM", "v1"), ("VM",)):
            cur = storage_dir
            ok = True
            for part in rel_parts:
                cur = cur / part
                if not _is_non_symlink_dir(cur):
                    ok = False
                    break
            if ok:
                cand = cur / "settings.json"
                if cand.exists() or cand.is_symlink():
                    storage_dir = cur
                    settings_path = cand
                    break

    info["storage_dir"] = _sanitize(str(storage_dir), 256)
    settings_data, settings_err = _read_regular_json(settings_path)
    if settings_err:
        notes.append(f"settings.json: {settings_err}")
    elif isinstance(settings_data, dict):
        info["ssh_forward_port"] = _extract_ssh_forward_port(settings_data)
        info["network_mode"] = _extract_network_mode(settings_data)
    info["note"] = "; ".join(notes) if notes else None
    return info


def parse_ps_output(stdout: str, app_name: str = "Try Omarchy.app") -> dict[str, Any]:
    """Classify Try Omarchy launcher vs running QEMU VM processes from `ps -axo pid=,comm=` (macOS).

    Try Omarchy bundles its patched QEMU runtime at `Contents/Resources/runtime/bin/Try Omarchy`
    (also matches `qemu-system*` under the app bundle) and its launcher at `Contents/MacOS/omarchy-vm-helper`.
    """
    vm_pids: list[int] = []
    helper_pids: list[int] = []
    app_marker = f"/{app_name}/Contents/"
    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) < 2 or not parts[0].isdigit():
            continue
        pid = int(parts[0])
        comm_path = parts[1].strip()
        if not comm_path.startswith("/") or app_marker not in comm_path:
            continue
        idx = comm_path.find(app_marker)
        tail = comm_path[idx + len(app_marker) :].strip()
        if not tail:
            continue
        exe_name = Path(tail).name
        if tail == "Resources/runtime/bin/Try Omarchy" or "qemu-system" in exe_name:
            vm_pids.append(pid)
        elif exe_name == "omarchy-vm-helper":
            helper_pids.append(pid)
    return {
        "vm_running": bool(vm_pids),
        "launcher_running": bool(helper_pids),
        "vm_pids": vm_pids,
        "helper_pids": helper_pids,
        "note": None,
    }


def detect_vm_processes(
    *,
    app_name: str = "Try Omarchy.app",
    platform_name: str | None = None,
    runner: ProcRunner = subprocess.run,
    ps_bin: str | None = None,
    timeout: float = 3.0,
) -> dict[str, Any]:
    """Inspect local process table on macOS via `ps -axo pid=,comm=` (full exec path, no args)."""
    plat = (platform_name or sys.platform).lower()
    if plat != "darwin":
        return {
            "vm_running": False,
            "launcher_running": False,
            "vm_pids": [],
            "helper_pids": [],
            "note": f"not macOS ({plat})",
        }
    exe = ps_bin or shutil.which("ps") or "/bin/ps"
    try:
        res = runner(
            [exe, "-axo", "pid=,comm="],
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
            stdin=subprocess.DEVNULL,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {
            "vm_running": False,
            "launcher_running": False,
            "vm_pids": [],
            "helper_pids": [],
            "note": f"ps failed: {_sanitize(str(exc))}",
        }
    if res.returncode != 0:
        return {
            "vm_running": False,
            "launcher_running": False,
            "vm_pids": [],
            "helper_pids": [],
            "note": f"ps exited {res.returncode}",
        }
    return parse_ps_output(res.stdout, app_name=app_name)


def resolve_ssh_target_config(
    target: str,
    *,
    timeout: float = DEFAULT_TIMEOUT_S,
    runner: ProcRunner = subprocess.run,
    ssh_bin: str | None = None,
) -> tuple[str | None, int | None, str | None]:
    """Resolve effective `(hostname, port, err)` for an SSH target via read-only `ssh -G`."""
    safe_target = validate_ssh_target(target)
    exe = ssh_bin or shutil.which("ssh")
    if not exe:
        return None, None, "ssh not found on PATH"
    try:
        res = runner(
            [exe, "-G", "--", safe_target],
            capture_output=True,
            text=True,
            check=False,
            timeout=max(timeout, 3.0),
            stdin=subprocess.DEVNULL,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, None, f"ssh -G failed: {_sanitize(str(exc))}"
    if res.returncode != 0:
        return None, None, f"ssh -G exited {res.returncode}"
    resolved_host: str | None = None
    resolved_port: int | None = None
    for line in res.stdout.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) != 2:
            continue
        key, val = parts[0].lower(), parts[1].strip()
        if key == "hostname" and resolved_host is None:
            resolved_host = val
        elif key == "port" and resolved_port is None and val.isdigit():
            p = int(val)
            if 1 <= p <= 65535:
                resolved_port = p
    return resolved_host, resolved_port, None


def probe_tcp(host: str, port: int, timeout: float = DEFAULT_TIMEOUT_S) -> tuple[bool, str]:
    """Attempt a bounded TCP connect to verify the forwarded SSH port is listening."""
    connect_host = _unbracket_host(host)
    try:
        with socket.create_connection((connect_host, port), timeout=timeout):
            return True, "ok"
    except OSError as exc:
        return False, _sanitize(exc.strerror or type(exc).__name__)


def probe_ssh(
    *,
    host: str,
    port: int,
    target: str | None = None,
    timeout: float = DEFAULT_TIMEOUT_S,
    runner: ProcRunner = subprocess.run,
    ssh_bin: str | None = None,
) -> dict[str, Any]:
    """Run hardened read-only SSH readiness check (`BatchMode=yes`, `StrictHostKeyChecking=yes`, no forwarding/mux)."""
    safe_host = _unbracket_host(validate_host(host))
    safe_port = validate_port(port)
    exe = ssh_bin or shutil.which("ssh")
    if not exe:
        return {"checked": True, "ok": False, "status": "ssh-missing", "detail": "ssh not found on PATH"}
    connect_timeout = max(1, int(math.ceil(timeout)))
    argv = [
        exe,
        "-T",
        "-o",
        "BatchMode=yes",
        "-o",
        f"ConnectTimeout={connect_timeout}",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "NumberOfPasswordPrompts=0",
        "-o",
        "ClearAllForwardings=yes",
        "-o",
        "ForwardAgent=no",
        "-o",
        "ForwardX11=no",
        "-o",
        "PermitLocalCommand=no",
        "-o",
        "ControlMaster=no",
        "-o",
        "ControlPath=none",
        "-p",
        str(safe_port),
    ]
    if target is not None:
        safe_target = validate_ssh_target(target)
        argv.extend(["--", safe_target, "true"])
    else:
        argv.extend(["--", safe_host, "true"])
    try:
        res = runner(
            argv,
            capture_output=True,
            text=True,
            check=False,
            timeout=connect_timeout + 3.0,
            stdin=subprocess.DEVNULL,
        )
    except subprocess.TimeoutExpired:
        return {"checked": True, "ok": False, "status": "timeout", "detail": "ssh timed out"}
    except OSError as exc:
        return {"checked": True, "ok": False, "status": "exec-error", "detail": _sanitize(str(exc))}

    if res.returncode == 0:
        return {"checked": True, "ok": True, "status": "ok", "detail": "ssh ready"}
    full_err = _strip_controls(res.stderr or res.stdout)
    low = full_err.lower()
    if "host key verification failed" in low or "remote host identification has changed" in low:
        status = "host-key-unknown"
    elif "permission denied" in low:
        status = "auth-failed"
    else:
        status = "ssh-failed"
    return {
        "checked": True,
        "ok": False,
        "status": status,
        "detail": _sanitize(full_err) or f"ssh exited {res.returncode}",
    }


def probe_status(
    *,
    app_path: Path = DEFAULT_APP_PATH,
    support_dir: Path = DEFAULT_SUPPORT_DIR,
    host: str | None = None,
    port: int | None = None,
    timeout: float = DEFAULT_TIMEOUT_S,
    allow_non_loopback: bool = False,
    ssh_check: bool = False,
    ssh_target: str | None = None,
    platform_name: str | None = None,
    runner: ProcRunner = subprocess.run,
    ps_bin: str | None = None,
    ssh_bin: str | None = None,
    tcp_probe: Callable[[str, int, float], tuple[bool, str]] = probe_tcp,
) -> dict[str, Any]:
    """Return a structured read-only readiness snapshot for Try Omarchy."""
    timeout = validate_timeout(timeout)

    resolved_target_host: str | None = None
    resolved_target_port: int | None = None
    if ssh_target is not None:
        ssh_target = validate_ssh_target(ssh_target)
        r_host, r_port, r_err = resolve_ssh_target_config(
            ssh_target, timeout=timeout, runner=runner, ssh_bin=ssh_bin
        )
        if r_err or not r_host:
            raise ValueError(f"cannot resolve ssh target {ssh_target!r} ({r_err or 'no hostname'})")
        resolved_target_host = validate_host(r_host)
        if not allow_non_loopback and not is_loopback_host(resolved_target_host):
            raise ValueError(
                f"refusing ssh target {ssh_target!r} resolving to non-loopback host "
                f"{resolved_target_host!r} without --allow-non-loopback"
            )
        resolved_target_port = r_port

    if host is not None:
        effective_host = validate_host(host)
    elif resolved_target_host is not None:
        effective_host = resolved_target_host
    else:
        effective_host = DEFAULT_HOST

    if not allow_non_loopback and not is_loopback_host(effective_host):
        raise ValueError(f"refusing non-loopback host {effective_host!r} without --allow-non-loopback")

    plat = (platform_name or sys.platform).lower()
    installed = plat == "darwin" and app_path.is_dir()
    settings = inspect_settings(support_dir) if plat == "darwin" else {
        "support_dir_present": False,
        "storage_dir": None,
        "ssh_forward_port": None,
        "network_mode": None,
        "note": None,
    }
    effective_port = validate_port(
        port
        if port is not None
        else (resolved_target_port or settings["ssh_forward_port"] or DEFAULT_PORT)
    )
    procs = detect_vm_processes(
        app_name=app_path.name,
        platform_name=plat,
        runner=runner,
        ps_bin=ps_bin,
        timeout=max(timeout, 3.0),
    )

    tcp_ok = False
    tcp_detail = "vm not running"
    if procs["vm_running"]:
        tcp_ok, tcp_detail = tcp_probe(effective_host, effective_port, timeout)

    ssh_result: dict[str, Any] = {"checked": False, "ok": None, "status": "skipped", "detail": ""}
    if ssh_check:
        if procs["vm_running"] and tcp_ok:
            ssh_result = probe_ssh(
                host=effective_host,
                port=effective_port,
                target=ssh_target,
                timeout=timeout,
                runner=runner,
                ssh_bin=ssh_bin,
            )
        else:
            ssh_result = {
                "checked": False,
                "ok": False,
                "status": "skipped",
                "detail": "vm or tcp port not ready",
            }

    ready = bool(procs["vm_running"] and tcp_ok and (ssh_result["ok"] is True if ssh_check else True))
    proc_note = procs.get("note")
    if ready:
        reason = f"Try Omarchy VM running and reachable on {effective_host}:{effective_port}"
    elif proc_note:
        reason = f"process check failed ({proc_note})"
    elif not procs["vm_running"]:
        if procs["launcher_running"]:
            reason = "launcher open, VM not running"
        elif not installed:
            reason = "Try Omarchy.app not installed"
        else:
            reason = "Try Omarchy VM not running"
    elif not tcp_ok:
        reason = f"VM running, SSH port {effective_host}:{effective_port} not reachable ({tcp_detail})"
    elif ssh_check and not ssh_result["ok"]:
        reason = f"SSH check failed ({ssh_result['status']}: {ssh_result['detail']})"
    else:
        reason = f"Try Omarchy VM not ready on {effective_host}:{effective_port}"

    return {
        "ready": ready,
        "reason": reason,
        "platform": plat,
        "installed": installed,
        "app_path": str(app_path),
        "vm_running": procs["vm_running"],
        "launcher_running": procs["launcher_running"],
        "vm_pids": procs["vm_pids"],
        "process_note": proc_note,
        "host": effective_host,
        "port": effective_port,
        "tcp_reachable": tcp_ok,
        "tcp_detail": tcp_detail,
        "ssh": ssh_result,
        "settings": settings,
    }


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ade-try-omarchy-status",
        description=(
            "Read-only readiness probe for the Try Omarchy Linux VM (opportunistic testing). "
            "Exits 0 when running and reachable, 1 when not ready, 2 on invalid arguments."
        ),
    )
    p.add_argument("--json", action="store_true", help="Emit JSON output.")
    p.add_argument(
        "--host",
        default=None,
        help=f"Host to probe (default: resolved --ssh-target hostname or {DEFAULT_HOST}).",
    )
    p.add_argument("--port", type=int, default=None, help=f"SSH forward port (default: --ssh-target/settings.json or {DEFAULT_PORT}).")
    p.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT_S,
        help=f"Probe timeout in seconds (default: {DEFAULT_TIMEOUT_S}, max: {MAX_TIMEOUT_S}).",
    )
    p.add_argument(
        "--allow-non-loopback",
        action="store_true",
        help="Allow probing a non-loopback host or SSH target (e.g., bridged VM IP).",
    )
    p.add_argument(
        "--ssh-check",
        action="store_true",
        help="Also run non-interactive hardened `ssh -o BatchMode=yes -o StrictHostKeyChecking=yes ... true`.",
    )
    p.add_argument(
        "--ssh-target",
        default=None,
        help="SSH host alias or user@host for --ssh-check (e.g. `omarchy`; host/port resolved via `ssh -G`).",
    )
    return p


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        result = probe_status(
            host=args.host,
            port=args.port,
            timeout=args.timeout,
            allow_non_loopback=args.allow_non_loopback,
            ssh_check=args.ssh_check,
            ssh_target=args.ssh_target,
        )
    except ValueError as exc:
        print(f"ade-try-omarchy-status: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        state = "READY" if result["ready"] else "NOT-READY"
        print(f"{state}: {result['reason']}")
    return 0 if result["ready"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
