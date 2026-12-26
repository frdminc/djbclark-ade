"""Host-local inventory and leases. See docs/vm-reaper.md."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass
import fcntl
import json
import math
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time

OVERDUE = {"idle-overdue", "unleased-overdue"}
REAP_CADENCE = 300
STALE_RELEASE_HOLD = "stale release; verify"
ABANDONED_LEASE_AGE = 24 * 60 * 60
LOCK_TIMEOUT = 5


class ProbeError(Exception):
    pass


def tool_path(name):
    directory = os.environ.get("ADE_VM_REAPER_TOOL_DIR")
    if directory is None:
        return shutil.which(name)
    if not directory or Path(name).name != name:
        return None
    candidate = Path(directory).absolute() / name
    return str(candidate) if candidate.is_file() and os.access(candidate, os.X_OK) else None


def command(*argv, accepted=(0,), timeout=3):
    executable = tool_path(argv[0])
    if not executable:
        raise ProbeError(f"{argv[0]} {argv[1]}: executable unavailable")
    try:
        result = subprocess.run(
            [executable, *argv[1:]], stdin=subprocess.DEVNULL, capture_output=True, text=True,
            errors="replace", check=False, timeout=timeout, env={**os.environ, "LC_ALL": "C"},
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ProbeError(f"{argv[0]} {argv[1]}: {type(exc).__name__}") from exc
    if result.returncode not in accepted:
        raise ProbeError(f"{argv[0]} {argv[1]}: exit {result.returncode}")
    return result


def decode(raw):
    try:
        return json.loads(raw)
    except ValueError as exc:
        raise ProbeError("invalid JSON") from exc


def rows(raw, *, lines=False):
    if lines and not raw.lstrip().startswith("["):
        records = [decode(line) for line in raw.splitlines() if line.strip()]
    else:
        records = decode(raw)
    if not isinstance(records, list) or not all(isinstance(row, dict) for row in records):
        raise ProbeError("expected an array of objects")
    return records


def identifier(value):
    if not isinstance(value, str) or not value.isprintable() or value.startswith("-"):
        raise ValueError("invalid name or owner")
    return value


def field(record, key, kind):
    value = record.get(key) if isinstance(record, dict) else None
    if not isinstance(value, kind):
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
    return [
        VM("tart", identifier(row["Name"]), ("tart", "stop", row["Name"]))
        for row in rows(command("tart", "list", "--format", "json").stdout)
        if field(row, "Running", bool)
    ]


def apple():
    status = command("container", "system", "status", accepted=(0, 1))
    output = status.stdout + "\n" + status.stderr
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
    result = command("kiri", "engine", "status", "--json", accepted=(0, 1))
    engine = decode(result.stdout)
    state = field(engine, "state", str)
    if state in {"asleep", "stopped", "not_running"}:
        return []
    if state != "running" or result.returncode:
        raise ProbeError("unrecognized Kiri engine state")
    count = engine.get("containers_running")
    result = [VM("kiri-engine", "engine", busy=type(count) is not int or count != 0,
                 hold="Kiri manages engine sleep")]
    # The machine and cluster queries can wake the engine. Avoid them when
    # status (which never wakes it) already shows that no containers are running.
    if count == 0:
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
    return [
        VM("lima", identifier(row["name"]), ("limactl", "stop", row["name"]))
        for row in rows(command("limactl", "list", "--json").stdout, lines=True)
        if field(row, "status", str).lower() == "running"
    ]


PROBES = {"tart": tart, "container": apple, "kiri": kiri, "podman": podman, "limactl": lima}
BACKENDS = ("tart", "container", "container-system", "kiri-machine", "kiri-k8s",
            "kiri-engine", "podman", "lima", "try-omarchy")


def probe(tool):
    try:
        return PROBES[tool](), None
    except (ProbeError, ValueError, KeyError) as exc:
        return [], f"{tool}: {exc}"


def omarchy(ps_bin=None):
    from ade_try_omarchy import detect_vm_processes

    info = detect_vm_processes(ps_bin=ps_bin)
    if info["note"]:
        return [], "try-omarchy: process inventory unavailable"
    if not info["vm_running"]:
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
    return Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local/state") / "djbclark-ade"


@contextmanager
def lock(directory):
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    with os.fdopen(os.open(directory / ".lock", os.O_CREAT | os.O_RDWR, 0o600), "a") as stream:
        until = time.monotonic() + LOCK_TIMEOUT
        while True:
            try:
                fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                left = until - time.monotonic()
                if left <= 0:
                    raise ValueError(f"VM lease lock busy after {LOCK_TIMEOUT:g}s; retry shortly") from None
                time.sleep(min(0.1, left))
        yield


def numeric_timestamp(value):
    try:
        return type(value) in (int, float) and math.isfinite(value)
    except OverflowError:
        return False


def read_state(path, *, observations=False):
    try:
        data = json.loads(path.read_text())
    except FileNotFoundError:
        return {}
    if not isinstance(data, dict) or not all(isinstance(row, dict) for row in data.values()):
        raise ValueError(f"invalid VM state in {path.name}")
    for row in data.values():
        if observations:
            valid = all(numeric_timestamp(row.get(field)) for field in ("since", "seen", "activity"))
        else:
            valid = all(isinstance(holder, dict) and numeric_timestamp(holder.get("touched_at"))
                        and ("released_at" not in holder or numeric_timestamp(holder["released_at"]))
                        for holder in row.values())
        if not valid:
            raise ValueError(f"invalid VM state in {path.name}")
    return data


def write_state(path, data):
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as stream:
        tmp = Path(stream.name)
        try:
            json.dump(data, stream, allow_nan=False)
            stream.flush()
            os.fsync(stream.fileno())
            tmp.replace(path)
        finally:
            tmp.unlink(missing_ok=True)


def change_lease(leases, args, now):
    key = f"{args.backend}/{identifier(args.name)}"
    owner = identifier(args.owner)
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
    return "released_at" not in holder and now - holder["touched_at"] < grace


def stale_release(holders, now, grace):
    # A release for an opaque guest has no verified boot token. Bound how
    # long it can authorize stopping another VM under the same name.
    return (bool(holders) and all("released_at" in h for h in holders.values())
            and now - max(h["released_at"] for h in holders.values()) > grace + 3 * REAP_CADENCE)


def classify(vm, holders, observation, now, grace):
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
    except ProbeError:
        return False
    return not agents


def audit(root, backend, name, action, result):
    path = root / "vm-reaper"
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    with os.fdopen(os.open(path / "actions.jsonl", os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600), "a") as stream:
        print(json.dumps({"at": time.time(), "backend": backend, "name": name,
                          "action": action, "result": result}), file=stream)


def inspect(root, grace, *, apply=False):
    probes = inventory() if not apply else None
    if probes == {} or (apply and sys.platform != "darwin"
                        and not any(tool_path(tool) for tool in PROBES)):
        return [], [], 0
    directory = root / "vm-leases"
    with lock(directory) if apply else nullcontext():
        leases_path = directory / "leases.json"
        observations_path = directory / "idle.json"
        leases = read_state(leases_path)
        previous = read_state(observations_path, observations=True)
        if apply:
            probes = inventory()
        now = time.time()
        errors = [error for _, error in probes.values() if error]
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
                    check, _, _ = classify(fresh, holders, observation, time.time(), grace)
                    if check not in OVERDUE:
                        observations.pop(vm.key, None)
                        continue
                    if vm.backend == "kiri-k8s" and not kiri_peers_clear():
                        row["hold"] = "Kiri peer check required"
                        continue
                except (ProbeError, ValueError, KeyError) as exc:
                    errors.append(f"{vm.key}: {exc}")
                    audit(root, vm.backend, vm.name, "stop", "probe-failed")
                    observations.pop(vm.key, None)
                    continue
                try:
                    command(*vm.stop, timeout=60)
                except (ProbeError, ValueError, KeyError) as exc:
                    errors.append(f"{vm.key}: {exc}")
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
    if type(value) is not int or not 600 <= value <= 900:
        raise ValueError("grace must be an integer from 600 to 900 seconds")
    return value


def _runtime_error(exc):
    """One line on stderr and exit 2. Python's own exit 1 would look like a successful stop."""
    text = " ".join(str(exc).split())
    if len(text) > 200:
        text = text[:197] + "..."
    print(f"ade-vm-reaper: runtime error: {type(exc).__name__}: {text}", file=sys.stderr)
    return 2


def main():
    """Exit 2 for an unexpected exception, never Python's exit 1 (a scheduled success code)."""
    try:
        return _main()
    except Exception as exc:  # noqa: BLE001 - exit 1 would look like a successful stop under SuccessExitStatus
        return _runtime_error(exc)


def _main():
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
    try:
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
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"ade-vm-reaper: {exc}", file=sys.stderr)
        return 2
    if getattr(args, "json", False):
        print(json.dumps({"vms": output, "errors": errors}))
    else:
        for row in output:
            if args.mode == "reap" and row["verdict"] not in OVERDUE:
                continue
            action = row["verdict"]
            if row.get("stopped"):
                action = "stopped"
            elif row["hold"]:
                action = f"{action} ({row['hold']})"
            elif args.mode == "reap" and not apply:
                action = "would stop"
            print(f"{row['backend']} {row['name']} {action}")
        for error in errors:
            print(f"ade-vm-reaper: {error}", file=sys.stderr)
    return code
