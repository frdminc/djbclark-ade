"""Read-only fleet drift checks and explicitly requested local repairs."""
from __future__ import annotations

import json
import os
import platform
import re
import stat
import subprocess
import sys
import time
from collections.abc import Mapping
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable
from urllib.parse import unquote
from urllib.request import urlopen

import ade_claims
import ade_fleet_config as fleet
import ade_fleet_state as state
import ade_queue_age as notifications
import ade_sched
from ade_selfeval import FLEET_MAX_GAP, FLEET_STATE_FILE, atomic_write, load_fleet_causes, locked

BIN = Path(__file__).resolve().parent
LABEL = "com.djbclark.load-watch"
ISSUE = "https://github.com/frdminc/djbclark-ade/issues/1412"
RELEASE = "https://api.github.com/repos/frdminc/sudo-secretspec/releases/latest"
# claude-mit retired 2026-12-31 (PR #2012); omit from core fleet parity checks.
CORE_PROVIDERS = {"antigravity", "claude", "codex", "pi"}
COORD_REQUIRED_PACKAGES = (
    "@nats-io/jetstream",
    "@nats-io/nats-core",
    "@nats-io/obj",
    "@nats-io/transport-node",
)
REQUIRED_COMMITS = {
    1410: "5642f233b22542fd5e1afd4fa85fb19d1a23b7c1",
    1420: "d80d8db66cab1e22a327ff50e2b158a1bab3d50a",
    1374: "4f7b5ef97d05200bc8f70b287663d61ee57fd789",
}
TIMEOUT_RC = 124
SECRETSPEC_RETRY_TIMEOUT_S = 15


@dataclass(frozen=True)
class Finding:
    cause: str
    severity: str
    fix_class: str
    detail: str
    step: str
    magnitude: int = 1
    issue: str = ISSUE  # tracking-link hook for future issue integration


@dataclass(frozen=True)
class Repair:
    cause: str
    apply: Callable[[], bool]


def run(argv, *, discard=False, timeout=10, **kwargs):
    try:
        return subprocess.run(argv, stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL if discard else subprocess.PIPE,
                              stderr=subprocess.DEVNULL, text=True, errors="replace",
                              timeout=timeout, check=False, **kwargs)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(argv, TIMEOUT_RC, "")
    except OSError:
        return subprocess.CompletedProcess(argv, 125, "")


def _run_secretspec(argv, *, discard=False, **kwargs):
    result = run(argv, discard=discard, **kwargs)
    if result.returncode == TIMEOUT_RC:
        return run(argv, discard=discard, timeout=SECRETSPEC_RETRY_TIMEOUT_S, **kwargs)
    return result


def read_json(path):
    try:
        with path.open() as stream:
            value = json.loads(stream.read(1024 * 1024))
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


def version(text):
    match = re.search(r"\bv?(\d+)\.(\d+)\.(\d+)-sudo\.(\d+)\b", text)
    return tuple(map(int, match.groups())) if match else None


def latest_release():
    try:
        with urlopen(RELEASE, timeout=8) as response:
            return version(json.loads(response.read(256 * 1024))["tag_name"])
    except (OSError, ValueError, KeyError, TypeError):
        return None


def coord_config(home):
    marker = Path(os.environ.get("ADE_COORD_ENROLLMENT_MARKER", home / ".local/state/ade-coord/enrollment.json"))
    enrollment = read_json(marker)
    enrolled_config = enrollment.get("config")
    enrolled = isinstance(enrolled_config, str) and Path(enrolled_config).is_absolute()
    config = os.environ.get("ADE_COORD_CONFIG") or enrolled_config
    return enrolled, read_json(Path(config)) if isinstance(config, str) and Path(config).is_absolute() else {}


def paseo_home_dir(home):
    raw = os.environ.get("PASEO_HOME")
    if not raw:
        return home / ".paseo"
    if raw == "~":
        return home
    if raw.startswith("~/"):
        return home / raw[2:]
    path = Path(raw)
    return path if path.is_absolute() else None


def configured_coord_runtime_root(home):
    """Resolve the runtime root for the configured ade-coord Paseo plugin without reading secrets."""
    paseo_home = paseo_home_dir(home)
    if paseo_home is None:
        return None
    config_file = paseo_home / "config.json"
    try:
        meta = config_file.lstat()
        if (stat.S_ISLNK(meta.st_mode) or not stat.S_ISREG(meta.st_mode)
                or meta.st_size > 1024 * 1024 or meta.st_mode & 0o022
                or meta.st_uid not in (0, os.geteuid())):
            return None
    except OSError:
        return None
    data = read_json(config_file)
    if data.get("pluginsEnabled") is False:
        return None
    plugins = data.get("plugins")
    if not isinstance(plugins, dict):
        return None
    entry = plugins.get("ade-coord")
    if not isinstance(entry, dict) or entry.get("enabled", True) is False:
        return None
    raw_path = entry.get("path")
    if not isinstance(raw_path, str) or not Path(raw_path).is_absolute():
        return None
    try:
        plugin = Path(raw_path).resolve(strict=True)
        root = plugin.parent.parent.resolve(strict=True)
    except (OSError, RuntimeError):
        return None
    if plugin != root / "plugins" / "ade-coord":
        return None
    return root


def missing_coord_packages(root):
    node_modules = root / "lib" / "ade-coord" / "node_modules"
    return [
        pkg for pkg in COORD_REQUIRED_PACKAGES
        if not (node_modules / pkg / "package.json").is_file()
    ]


def check_coord_deps(add, home, repo=None):
    root = configured_coord_runtime_root(home)
    if root is None:
        return False
    missing = missing_coord_packages(root)
    if missing:
        node_modules = root / "lib" / "ade-coord" / "node_modules"
        if not node_modules.is_dir():
            detail = f"Configured ade-coord runtime ({root}) lacks lib/ade-coord/node_modules"
        else:
            detail = f"Configured ade-coord runtime ({root}) is missing runtime packages: {', '.join(missing)}"
        add(
            "coord_deps_missing",
            "operator",
            detail,
            "Install the ade-coord-runtime CI artifact with bin/ade-coord-install, reconcile the ade-coord "
            "plugin to ~/.local/share/djbclark-ade/coord/current/plugins/ade-coord with "
            "bin/ade-paseo-plugins reconcile, and reload ade-coord; do not run npm install in a shared checkout",
            len(missing),
        )
        return True
    canonical = home / "src/djbclark-ade" if repo is None else repo
    try:
        from_checkout = root == canonical.resolve(strict=True)
    except (OSError, RuntimeError):
        from_checkout = False
    if from_checkout:
        add(
            "coord_runtime_from_checkout",
            "operator",
            f"Configured ade-coord runtime ({root}) points at the canonical checkout instead of "
            "~/.local/share/djbclark-ade/coord/current",
            "Install the ade-coord-runtime CI artifact with bin/ade-coord-install, reconcile the ade-coord "
            "plugin to ~/.local/share/djbclark-ade/coord/current/plugins/ade-coord with "
            "bin/ade-paseo-plugins reconcile, reload ade-coord, and remove lib/ade-coord/node_modules and "
            "lib/ade-coord/package-lock.json from the shared checkout",
        )
    return False


def credential_boundary(config):
    # Match CoordDaemon's pinned locations and trusted executable checks.
    override = config.get("credential_boundary")
    if override is not None and not isinstance(override, str):
        return None
    candidates = [override] if override else [
        "/usr/local/bin/sudo-secretspec", "/run/current-system/sw/bin/sudo-secretspec",
        "/usr/bin/sudo-secretspec",
    ]
    for candidate in candidates:
        try:
            path = Path(candidate)
            if not path.is_absolute():
                continue
            resolved = path.resolve(strict=True)
            file = resolved.stat()
            owners = {0, os.geteuid()} if override else {0}
            parent = resolved.parent.stat()
            if not (override and parent.st_mode & stat.S_ISVTX):
                if parent.st_uid not in owners or parent.st_mode & 0o022:
                    continue
            if (stat.S_ISREG(file.st_mode) and file.st_uid in owners
                    and not file.st_mode & 0o022 and os.access(resolved, os.X_OK)):
                return str(resolved)
        except (OSError, RuntimeError):
            continue
    return None


def check_secrets(add, config):
    publish = "Install the approved latest sudo-secretspec release using the host provisioning workflow"
    executable = credential_boundary(config)
    latest = latest_release()
    if latest is None:
        add("secretspec_release_unknown", "info", "Latest release could not be verified",
            "Check GitHub connectivity and rerun doctor")
    if executable is None:
        add("secretspec_missing", "operator", "CoordDaemon has no trusted sudo-secretspec executable", publish)
        return
    timeout_checks = []

    def emit_timeouts():
        if timeout_checks:
            add("secretspec_check_timeout", "operator",
                f"sudo-secretspec checks timed out (exit {TIMEOUT_RC}) for {', '.join(timeout_checks)}",
                "Check host load/swap pressure and sudo-secretspec broker responsiveness, then rerun doctor",
                len(timeout_checks))

    version_proc = _run_secretspec([executable, "--version"])
    if version_proc.returncode == TIMEOUT_RC:
        timeout_checks.append("--version")
    else:
        installed = version(version_proc.stdout)
        if installed is None:
            add("secretspec_version_unknown", "operator", "Installed version could not be parsed", publish)
        elif latest and installed < latest:
            current_tag = "%d.%d.%d-sudo.%d" % installed
            latest_tag = "%d.%d.%d-sudo.%d" % latest
            add("secretspec_old", "operator", f"Installed {current_tag}, latest {latest_tag}", publish)
    pool = config.get("secretspec_pool")
    if pool is not None and (not isinstance(pool, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", pool)):
        emit_timeouts()
        add("secretspec_pool_invalid", "operator", "CoordDaemon secret pool is invalid",
            "Correct secretspec_pool in the host's CoordDaemon configuration")
        return
    machine_failures = {}
    key_failures = {}
    for key in ("ADE_NATS_URL", "ADE_NATS_TOKEN"):
        argv = [executable, *(["--pool", pool] if pool else []), "get", key,
                "--reason=ade-fleet doctor credential presence check"]
        safe_env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin:/run/current-system/sw/bin"}
        machine = _run_secretspec([*argv, "--machine"], discard=True, cwd="/", env=safe_env)
        if machine.returncode == TIMEOUT_RC:
            timeout_checks.append(key)
            continue
        if machine.returncode:
            machine_failures[key] = machine.returncode
            key_failures[key] = machine.returncode
            continue
        # sudo.17 returns 0 for both M (declared but unset) and V frames.
        # Plain source-get distinguishes absence through its exit code. Neither
        # call's stdout or stderr is captured, interpreted, or inherited.
        presence = _run_secretspec(argv, discard=True, cwd="/", env=safe_env)
        if presence.returncode == TIMEOUT_RC:
            timeout_checks.append(key)
            continue
        if presence.returncode:
            key_failures[key] = presence.returncode
    emit_timeouts()
    if machine_failures:
        add("secretspec_machine_unverified", "operator",
            f"Daemon machine-mode reads failed for {', '.join(machine_failures)}",
            f"{publish} if machine mode is unavailable, then retest the failed machine-mode reads",
            len(machine_failures))
    for key, code in key_failures.items():
        add(f"{key.lower()}_unavailable", "operator", f"{key} presence could not be verified (exit {code})",
            f"Provision or authorize {key} in the host's machine credential pool, then rerun doctor")


def git(repo, *args, timeout=10):
    return run(["git", "--no-optional-locks", "-C", str(repo), *args], timeout=timeout,
               env={**{key: value for key, value in os.environ.items() if not key.startswith("GIT_")},
                    "GIT_TERMINAL_PROMPT": "0"})


def checkout_snapshot(repo):
    root = git(repo, "rev-parse", "--show-toplevel")
    if root.returncode or Path(root.stdout.strip()).resolve() != repo.resolve():
        return None
    branch = git(repo, "symbolic-ref", "--quiet", "--short", "HEAD").stdout.strip()
    origin = git(repo, "remote", "get-url", "origin").stdout.strip()
    dirty = git(repo, "status", "--porcelain=v1", "--untracked-files=all", "--ignore-submodules=none")
    gitdir = git(repo, "rev-parse", "--absolute-git-dir")
    if dirty.returncode or gitdir.returncode:
        return None
    local = Path(gitdir.stdout.strip())
    busy = any((local / marker).exists() for marker in
               ("MERGE_HEAD", "CHERRY_PICK_HEAD", "REVERT_HEAD", "rebase-merge", "rebase-apply", "sequencer"))
    return branch, origin, len(dirty.stdout.splitlines()), busy


def promotable(repo, snapshot):
    if snapshot is None or repo.is_symlink():
        return False
    branch, origin, dirty, busy = snapshot
    origins = {f"{prefix}{owner}/djbclark-ade{suffix}" for prefix in
               ("https://github.com/", "git@github.com:") for owner in ("frdminc", "djbclark")
               for suffix in ("", ".git")}
    try:
        # A maintainer's live claim takes precedence over scheduled promotion.
        claimed = any(ade_claims.same_path(c.get("path"), repo) and ade_claims.claim_state_active(c)
                      for c in ade_claims.list_claims(strict=True))
    except (OSError, ValueError, RuntimeError):
        return False
    return branch == "master" and origin in origins and dirty == 0 and not busy and not claimed


def fast_forward(repo, target):
    if not promotable(repo, checkout_snapshot(repo)):
        return False
    if git(repo, "cat-file", "-e", f"{target}^{{commit}}").returncode:
        if git(repo, "fetch", "--no-tags", "--no-write-fetch-head", "origin", target, timeout=30).returncode:
            return False
    return (promotable(repo, checkout_snapshot(repo))
            and git(repo, "merge-base", "--is-ancestor", "HEAD", target).returncode == 0
            and git(repo, "merge", "--ff-only", "--no-autostash", target).returncode == 0)


def check_checkout(add, repairs, repo):
    snapshot = checkout_snapshot(repo)
    if snapshot is None:
        add("checkout_unavailable", "operator", "Canonical ADE checkout is unreadable",
            "Inspect ~/src/djbclark-ade and restore the primary checkout")
        return
    branch, _, dirty, busy = snapshot
    if dirty:
        add("checkout_dirty", "operator", f"{dirty} dirty paths",
            "Have the owning session move its changes to a claimed worktree", dirty)
    if branch != "master" or busy:
        add("checkout_in_use", "operator", "Checkout is off master or has an in-progress Git operation",
            "Have the owning session finish its Git operation and restore the primary master checkout")
    for pr, commit in REQUIRED_COMMITS.items():
        if git(repo, "merge-base", "--is-ancestor", commit, "HEAD").returncode:
            add(f"checkout_missing_{pr}", "operator", f"Required PR #{pr} is absent from checkout ancestry",
                f"Bring the canonical checkout forward to a published revision containing PR #{pr}")
    remote = git(repo, "ls-remote", "--exit-code", "origin", "refs/heads/master")
    match = re.fullmatch(r"([a-f0-9]{40})\s+refs/heads/master", remote.stdout.strip())
    if remote.returncode or not match:
        add("checkout_remote_unknown", "info", "Could not verify published origin/master",
            "Check origin and GitHub connectivity")
        return
    target = match[1]
    comparison = git(repo, "rev-list", "--left-right", "--count", f"HEAD...{target}")
    counts = comparison.stdout.split()
    if comparison.returncode or len(counts) != 2 or not all(n.isdecimal() for n in counts):
        # The published object can be absent in read-only mode. Fetch only during repair.
        auto = promotable(repo, snapshot)
        finding = add("checkout_behind", "auto" if auto else "operator",
                      "Published master object is missing locally; exact ahead/behind requires a fetch",
                      "Fetch published master and fast-forward only after verifying ancestry and a clean, unclaimed checkout")
        if auto:
            repairs.append(Repair(finding.cause, lambda: fast_forward(repo, target)))
        return
    ahead, behind = map(int, counts)
    if ahead:
        add("checkout_ahead", "operator", f"Checkout is {ahead} commits ahead",
            "Have the owning session reconcile its commits with published master", ahead)
    if behind:
        auto = not ahead and promotable(repo, snapshot)
        finding = add("checkout_behind", "auto" if auto else "operator", f"Checkout is {behind} commits behind",
                      "On clean master, run git fetch origin and git merge --ff-only origin/master", behind)
        if auto:
            repairs.append(Repair(finding.cause, lambda: fast_forward(repo, target)))


def fresh(beacon, host, config, now):
    valid, _ = state.validate_beacon(beacon, datetime.fromtimestamp(now, timezone.utc),
                                     config.beacon_stale_seconds, config.beacon_future_skew_seconds)
    return valid and beacon.get("host") == host


def _dbus_address_socket_exists(address: str) -> bool:
    for entry in address.split(";"):
        entry = entry.strip()
        if not entry.startswith("unix:"):
            continue
        for param in entry[len("unix:"):].split(","):
            key, sep, value = param.partition("=")
            if sep and key == "path" and value:
                try:
                    sock = Path(unquote(value))
                    if sock.is_absolute() and sock.is_socket():
                        return True
                except (OSError, ValueError):
                    continue
    return False


def systemd_user_env(
    env: Mapping[str, str] | None = None,
    *,
    uid: int | None = None,
    run_user_dir: str | Path = "/run/user",
) -> dict[str, str]:
    """Build an env dict for `systemctl --user`, repairing only missing or broken values."""
    out = dict(os.environ if env is None else env)
    uid = os.getuid() if uid is None else uid
    rt = Path(run_user_dir) / str(uid)
    xdg = out.get("XDG_RUNTIME_DIR", "")
    xdg_repaired = False
    try:
        xdg_path = Path(xdg)
        xdg_ok = bool(xdg) and xdg_path.is_absolute() and xdg_path.is_dir()
    except (OSError, ValueError):
        xdg_ok = False
    if not xdg_ok:
        out["XDG_RUNTIME_DIR"] = str(rt)
        xdg_repaired = True
    bus = rt / "bus"
    try:
        bus_ok = bus.is_socket()
    except (OSError, ValueError):
        bus_ok = False
    dbus = out.get("DBUS_SESSION_BUS_ADDRESS", "")
    if bus_ok and (xdg_repaired or not _dbus_address_socket_exists(dbus)):
        out["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={bus}"
    return out


def systemd_properties(unit, *keys):
    proc = run(
        ["systemctl", "--user", "show", "--all", unit, *[f"--property={key}" for key in keys]],
        env=systemd_user_env(),
    )
    return ade_sched.parse_systemd_show(proc.stdout) if proc.returncode == 0 else {}


def sampler_state(is_mac, local_fresh):
    if is_mac:
        domain = f"gui/{os.getuid()}"
        result = run(["launchctl", "print", f"{domain}/{LABEL}"])
        if result.returncode:
            missing = result.returncode == ade_sched.LAUNCHD_NOT_LOADED_RC
            domain_ok = missing and run(["launchctl", "print", domain], discard=True).returncode == 0
            return ("inactive" if domain_ok else "unknown"), False
        return "active", local_fresh and bool(re.search(r"(?m)^\s*last exit code = 0\s*$", result.stdout))
    timer = systemd_properties(f"{LABEL}.timer", "LoadState", "ActiveState")
    service = systemd_properties(
        f"{LABEL}.service", "ActiveState", "SubState", "Result",
        "ExecMainCode", "ExecMainStatus", "ExecMainExitTimestampMonotonic",
    )
    active = service.get("ActiveState", "")
    sub = service.get("SubState", "")
    result = service.get("Result", "")
    status = service.get("ExecMainStatus", "")
    failed = active == "failed" or result not in ("", "success") or status not in ("", "0")
    in_progress = active == "activating" or sub == "start"
    last_exit = service.get("ExecMainExitTimestampMonotonic", "")
    recent = last_exit.isdecimal() and int(last_exit) > 0 and 0 <= time.monotonic() - int(last_exit) / 1e6 <= 90
    finished_ok = recent and result == "success" and service.get("ExecMainCode") == "1" and status == "0"
    success = not failed and (in_progress or finished_ok)
    return timer.get("ActiveState", "unknown"), local_fresh and success


def sampler_start_argv(repo, is_mac):
    # A missing launchd job looks the same after bootout and after a load failure.
    if is_mac:
        return None
    timer = f"{LABEL}.timer"
    try:
        if not promotable(repo, checkout_snapshot(repo)):
            return None
        job = ade_sched.Job.from_plist(repo / "launchd" / f"{LABEL}.plist", ade=str(repo))
        rendered = ade_sched.render(job, "systemd")
        if not rendered.files:
            return None
        for path, body in rendered.files.items():
            meta = path.lstat()
            if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.getuid()
                    or meta.st_mode & 0o022 or path.read_text() != body):
                return None
        for unit in (f"{LABEL}.service", timer):
            props = systemd_properties(unit, "FragmentPath", "DropInPaths", "NeedDaemonReload",
                                       "ActiveState", "UnitFileState", "ActiveEnterTimestampMonotonic")
            fragment = Path(props.get("FragmentPath", ""))
            if (fragment.name != unit or fragment not in rendered.files
                    or props.get("DropInPaths") != "" or props.get("NeedDaemonReload") != "no"):
                return None
        # A previously active timer may have been stopped without disabling it.
        if (props.get("ActiveState") != "inactive"
                or props.get("UnitFileState") not in ("enabled", "enabled-runtime")
                or props.get("ActiveEnterTimestampMonotonic") != "0"):
            return None
        return ["systemctl", "--user", "--job-mode=fail", "start", timer]
    except (OSError, ValueError, ade_sched.SchedError):
        return None


def start_sampler(repo, is_mac):
    try:
        with ade_sched.writer_lock(LABEL, None, None):
            argv = sampler_start_argv(repo, is_mac)
            return bool(argv and run(argv, env=systemd_user_env()).returncode == 0)
    except ade_sched.SchedError:
        return False


def check_sampler(add, repairs, repo, is_mac, local_fresh):
    status, successful = sampler_state(is_mac, local_fresh)
    if status != "active":
        auto = status == "inactive" and sampler_start_argv(repo, is_mac) is not None
        finding = add("load_watch_unloaded", "auto" if auto else "operator",
                      f"Sampler job state is {status}",
                      "Start the enabled ADE timer" if auto else
                      "Check whether the sampler was stopped deliberately before restoring it with load-watch install")
        if auto:
            repairs.append(Repair(finding.cause, lambda: start_sampler(repo, is_mac)))
    elif not successful:
        add("load_watch_unsuccessful", "operator", "Sampler lacks a recent successful run",
            "Inspect the load-watch job's logs and last exit status, then repair or restart with approval")


def scan(config, hosts, local, home, now):
    findings, repairs, observed = [], [], set()
    client = state.CoordFleetClient(home=home)
    beacons, error = client.list_beacons(nats_prefix=config.nats_prefix)
    repo = home / "src/djbclark-ade"
    local_beacon = state.read_local_beacon(home=home) if local in hosts else None
    for host in hosts:
        entry = config.host_by_name(host)
        if entry is None and host != local:
            continue

        def add(kind, fix_class, detail, step, magnitude=1, *, _host=host):
            cause = f"fleet.{kind}.{_host}"
            finding = Finding(cause, "info" if fix_class == "info" else "warning",
                              fix_class, detail, step, magnitude)
            findings.append(finding)
            return finding

        if entry and entry.enrolled_expected and error is None:
            observed.add((host, "nats"))
            remote_beacon = (beacons or {}).get(host)
            if not fresh(remote_beacon, host, config, now):
                age = state.beacon_age_seconds(remote_beacon, datetime.fromtimestamp(now, timezone.utc))
                detail = "NATS has no fresh beacon" if age is None else f"NATS beacon rejected (age {age:g}s)"
                add("no_beacon", "operator", detail,
                    f"Run ade-fleet doctor --host {host} on that host and restore enrollment and publishing")
        if host != local and error is not None and entry and entry.enrolled_expected:
            add("nats_unobserved", "info", "This observer could not determine remote beacon health",
                f"Run ade-fleet doctor on {host} or rerun from an enrolled observer")
        if host == local:
            observed.add((host, "local"))
            if error is not None and entry and entry.enrolled_expected:
                add("nats_unreachable", "operator", "This host cannot read fleet beacons from NATS",
                    "Restore the local CoordDaemon connection and check the broker")
            local_fresh = fresh(local_beacon, local, config, now)
            if not local_fresh:
                add("local_beacon_stale", "operator", "Local beacon.json is missing, invalid or stale",
                    "Inspect the load-watch sampler's last exit and logs")
            if entry and entry.enrolled_expected:
                enrolled, coord = coord_config(home)
                if not enrolled:
                    add("coord_unenrolled", "operator", "CoordDaemon enrollment marker is missing or invalid",
                        "Enroll this host using the approved ade-coord provisioning workflow")
                deps_missing = check_coord_deps(add, home, repo)
                sock = state.resolve_coord_sock(home=home)
                if sock is None or not sock.is_socket():
                    if not deps_missing:
                        add("coord_sock_absent", "operator", "CoordDaemon Unix socket is missing",
                            "Verify ade-coord enrollment and enable its Paseo plugin with operator approval")
                elif not client.daemon_available():
                    add("coord_daemon_unresponsive", "operator", "CoordDaemon failed its local socket probe",
                        "Inspect CoordDaemon logs and restart the daemon with operator approval")
                check_secrets(add, coord)
            checkout_start = len(findings)
            check_checkout(add, repairs, repo)
            if not any(item.cause in {f"fleet.checkout_remote_unknown.{host}", f"fleet.checkout_unavailable.{host}"}
                       for item in findings[checkout_start:]):
                observed.add((host, "checkout_remote"))
            check_sampler(add, repairs, repo, platform.system() == "Darwin", local_fresh)
        beacon = local_beacon if host == local else (beacons or {}).get(host)
        if entry and not entry.excluded and fresh(beacon, host, config, now):
            observed.add((host, "catalog"))
            providers = beacon.get("providers_available", [])
            available = {provider for provider in providers if isinstance(provider, str)} if isinstance(providers, list) else set()
            missing = sorted(CORE_PROVIDERS - available)
            if missing:
                add("provider_parity", "operator", f"Catalog missing {', '.join(missing)}",
                    "Provision the missing Paseo providers per fleet-load-distribution.md section XII.D", len(missing))
    return findings, repairs, observed


def cause_scope(cause):
    kind, host = cause.removeprefix("fleet.").split(".", 1)
    return host, {"no_beacon": "nats", "provider_parity": "catalog",
                  "checkout_behind": "checkout_remote", "checkout_ahead": "checkout_remote"}.get(kind, "local")


def record_causes(previous, findings, observed, now):
    current = {item.cause: item for item in findings if item.fix_class != "info"}
    updated = {key: value for key, value in previous.items()
               if key not in current and cause_scope(key) not in observed}
    pending = []
    for key, item in current.items():
        prior = previous.get(key, {})
        if not 0 <= now - prior.get("last_seen", -FLEET_MAX_GAP) <= FLEET_MAX_GAP:
            prior = {}
        row = {**prior, "first_seen": prior.get("first_seen", now), "last_seen": now}
        peak = prior.get("notified_magnitude", 0)
        if not peak or (item.magnitude > peak and now - prior.get("notified_at", now) >= 86400):
            pending.append(item)
        updated[key] = row
    return updated, pending


def notify(item):
    message = f"Fleet doctor {item.cause} — {item.detail}. {item.step}. Tracking issue {item.issue}"
    run_notice = notifications.real_run
    target = notifications.watcher_target(run_notice, str(BIN / "load-watch"), 8)
    guard = str(notifications.GUARD_SHIM)
    if target and notifications.guard_usable(guard):
        watcher, host_args = target
        if notifications.watcher_live(run_notice, "paseo", watcher, 8, host_args):
            argv, env = notifications.send_argv_env("paseo", guard, watcher, message, host_args)
            if run(argv, env=env).returncode == 0:
                return True
    return run(["hermes-ping", message]).returncode == 0


def process(args, config, hosts, local, home):
    path = home / FLEET_STATE_FILE
    prior = load_fleet_causes(path) if args.notify or args.fix else {}
    now = time.time()
    findings, repairs, observed = scan(config, hosts, local, home, now)
    outcomes = {}
    if args.fix:
        auto = {item.cause for item in findings if item.fix_class == "auto"}
        outcomes = {repair.cause: repair.apply() for repair in repairs if repair.cause in auto}
        if any(outcomes.values()):
            findings, _, observed = scan(config, hosts, local, home, time.time())
    failed = []
    if args.notify or args.fix:
        causes, pending = record_causes(prior, findings, observed, time.time())
        for item in pending if args.notify else ():
            if notify(item):
                causes[item.cause].update(notified_magnitude=item.magnitude, notified_at=time.time())
            else:
                failed.append(item.cause)
        atomic_write(path, {"version": 1, "causes": causes})
    return findings, outcomes, failed


def _runtime_error(prefix: str, exc: BaseException) -> int:
    """One line on stderr and exit 2. Python's own exit 1 would look like findings."""
    text = " ".join(str(exc).split())
    if len(text) > 200:
        text = text[:197] + "..."
    print(f"{prefix}: runtime error: {type(exc).__name__}: {text}", file=sys.stderr)
    return 2


def command(args):
    """Exit 2 for an unexpected exception, never Python's exit 1 (a scheduled findings code)."""
    try:
        return _command(args)
    except Exception as exc:  # noqa: BLE001 - exit 1 would look like findings under SuccessExitStatus
        return _runtime_error("ade-fleet doctor", exc)


def _command(args):
    try:
        config = fleet.load_fleet_config(overlay_path=args.overlay)
        home = Path.home()
        local = config.detect_local_host()
        if not fleet.valid_host_name(local):
            raise ValueError("Invalid local fleet host name")
        hosts = sorted({local, *(host.name for host in config.hosts)}) if args.all else [args.host or local]
        if args.host and args.host != local and config.host_by_name(args.host) is None:
            raise ValueError("Unknown fleet host")
        if args.fix or args.notify:
            path = home / FLEET_STATE_FILE
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with locked(path):
                findings, outcomes, failed = process(args, config, hosts, local, home)
        else:
            findings, outcomes, failed = process(args, config, hosts, local, home)
    except (ValueError, OSError) as exc:
        print(f"ade-fleet doctor: {exc}", file=sys.stderr)
        return 2
    coverage = {host: "local and NATS" if host == local else "NATS only" for host in hosts}
    if args.json:
        print(json.dumps({"observer": local, "coverage": coverage, "findings": [asdict(item) for item in findings],
                          "repairs": outcomes, "notification_failures": failed}, sort_keys=True))
    else:
        for host, scope in coverage.items():
            print(f"{host} ({scope})")
        for item in findings:
            print(f"{item.cause} [{item.severity}/{item.fix_class}] {item.detail}. {item.step}.")
        for cause, success in outcomes.items():
            print(f"{cause} repair {'completed' if success else 'failed'}")
        for cause in failed:
            print(f"{cause} notification failed")
    if failed or not all(outcomes.values()):
        return 2
    return int(any(item.fix_class != "info" for item in findings))
