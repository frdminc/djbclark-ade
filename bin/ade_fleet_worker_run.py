"""Phase 1B remote worker launch & archive orchestration for bin/ade-worker-run.

Implements docs/fleet-load-distribution.md §V.B and §VIII:
- Brief local-path preflight (auto-pins to local when brief references existing local-only
  files/dirs outside the clean repo checkout, unless --force-remote is passed).
- Git clean-tree + remote push verification (`origin` + `branch.<name>.pushRemote` /
  `remote.pushDefault` / `bgoffload.remote`, checked via `git ls-remote`).
- Shared frontier ledger remote claim handshake (`origin_server_id`, `target_server_id`,
  `--remote-frontier-claim-token` verified on target).
- Target-side `load-watch admit --wait 0 --max-agents --json` reservation with `finally` release.
- Target-side `ade-remote-worktree` provisioning + target-side `ade-worker-run --brief-file -`
  (so target owns `Footer values:`, `STATUS: working`, and `NO-REPORT` receipt).
- Local `<localDonePath>.remote.json` sidecar write (mode 0600) + detached `ade-remote-sync`
  watcher for non-enrolled leads.
- Remote `archive-window --target-host` delegation with `shlex.join` SSH quoting.
"""
from __future__ import annotations

import json
import os
import platform
import re
import shlex
import socket
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path
from typing import Any, Callable

_PATH_TOKEN_RE = re.compile(r"(?P<p>(?:/|~/|\$HOME/)[\w.@+~/-]+)")
_HOST_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}$")
_SAFE_REMOTE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,80}$")

# Standard system / toolchain prefixes that are NOT local-only user inputs.
_SYSTEM_PREFIXES = (
    "/usr/",
    "/bin/",
    "/sbin/",
    "/opt/homebrew/",
    "/nix/",
    "/etc/",
    "/dev/",
    "/System/",
    "/Library/",
)


def _ssh_bin() -> str:
    return (os.environ.get("ADE_FLEET_SSH_BIN") or "").strip() or "ssh"


def _remote_ade_bin() -> str:
    return (os.environ.get("ADE_FLEET_REMOTE_ADE_BIN") or "").strip() or "~/src/djbclark-ade/bin"


def _local_host_name() -> str:
    env_h = (os.environ.get("ADE_FLEET_LOCAL_HOST") or os.environ.get("LW_HOST_NAME") or "").strip()
    if env_h:
        return env_h
    return socket.gethostname().split(".", 1)[0]


def _local_os() -> str:
    s = platform.system().lower()
    return "macos" if s == "darwin" else s


def _expand_token(raw: str, home: Path) -> str:
    if raw.startswith("$HOME/"):
        return str(home / raw[len("$HOME/"):])
    if raw.startswith("~/"):
        return str(home / raw[2:])
    return raw


def _is_under(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except (OSError, ValueError):
        return False


def scan_brief_local_paths(
    brief: str,
    *,
    allowed_roots: list[Path],
    labelled_paths: set[str] | None = None,
    home: Path | None = None,
) -> list[str]:
    """Return existing local-only paths referenced in `brief` outside the clean repo checkout.

    Paths that are:
    - explicitly labelled as the brief's own Report/Done target (those map to local mirror),
    - inside any `allowed_roots` (the repo checkout / worktree / ADE repo bin+docs),
    - under standard system/toolchain prefixes (`/usr/`, `/opt/homebrew/`, etc.), or
    - do NOT exist on the local filesystem (e.g. illustrative paths or remote paths)
    are ignored. Any other existing local file/directory (e.g. sibling `*-wt`, `/tmp/*`,
    `~/.local/state/*` input files) triggers auto-pinning to local.
    """
    hm = Path.home() if home is None else home
    lbl = {os.path.realpath(p) for p in (labelled_paths or set()) if p}
    ade_root = Path(__file__).resolve().parents[1]
    safe_roots = [r for r in allowed_roots if r is not None] + [ade_root / "bin", ade_root / "docs", ade_root / "skills"]

    found: list[str] = []
    seen: set[str] = set()
    for m in _PATH_TOKEN_RE.finditer(brief):
        raw = m.group("p").rstrip(".,:;)")
        if not raw or raw in ("/", "~/", "$HOME/"):
            continue
        expanded = _expand_token(raw, hm)
        if any(expanded.startswith(pref) for pref in _SYSTEM_PREFIXES):
            continue
        if expanded in seen:
            continue
        seen.add(expanded)
        p = Path(expanded)
        try:
            if not p.exists():
                continue
        except OSError:
            continue
        rp = os.path.realpath(expanded)
        if rp in lbl:
            continue
        if any(_is_under(p, root) for root in safe_roots):
            continue
        found.append(expanded)
    return found


def strip_report_and_done_labels(brief: str, report_patterns: list[re.Pattern[str]], done_patterns: list[re.Pattern[str]]) -> str:
    """Remove caller-local Report/Done label lines from `brief` before streaming to target host.

    Ensures target-side `ade-worker-run` generates its own `remoteReportPath` + `STATUS: working`
    + `Footer values:` cleanly without tripping double-label refusal (docs/fleet-load-distribution.md HIGH-2).
    """
    out = brief
    for rx in [*report_patterns, *done_patterns]:
        out = rx.sub("", out)
    # Collapse excessive blank lines left by stripped labels.
    out = re.sub(r"\n{3,}", "\n\n", out).strip()
    return out


def rewrite_brief_for_remote(
    brief: str,
    *,
    local_paths_to_replace: list[str],
    remote_worktree: str,
    caller_os: str,
    target_os: str,
    remote_repo: str | None = None,
) -> str:
    """Rewrite caller-local worktree paths to `remote_worktree` and note cross-OS root if needed."""
    out = brief
    # Longest paths first so a worktree path is replaced before a shorter primary checkout prefix.
    unique = sorted({p.rstrip("/") for p in local_paths_to_replace if p and p != "/"}, key=len, reverse=True)
    for lp in unique:
        if lp and lp in out:
            pat = re.compile(rf"(?<![A-Za-z0-9._/-]){re.escape(lp)}(?=/|\s|$|[`'\"(),:;\]}}])")
            out = pat.sub(lambda _m, rep=remote_worktree: rep, out)
    notes: list[str] = []
    if remote_worktree not in out:
        notes.append(f"Remote worktree on target host: {remote_worktree}")
    if caller_os and target_os and caller_os.lower() != target_os.lower():
        notes.append(
            f"Cross-OS execution note: dispatched from {caller_os} to {target_os}; "
            f"use target paths ({remote_worktree}"
            + (f", primary checkout {remote_repo}" if remote_repo else "")
            + ") rather than caller macOS/Linux paths."
        )
    if notes:
        out = out.rstrip() + "\n\n" + "\n".join(notes)
    return out


def _git(repo_dir: str, args: list[str], *, timeout: float = 30.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", repo_dir, *args],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def verify_git_remote_ready(repo_dir: str) -> dict[str, Any]:
    """Verify clean tracked tree, resolve origin + push/fork remotes, and verify HEAD is pushed.

    Raises RuntimeError with an actionable message if the working tree has uncommitted tracked
    changes or if `HEAD` is not reachable on `origin` or the configured push remote.
    """
    top_r = _git(repo_dir, ["rev-parse", "--show-toplevel"])
    if top_r.returncode != 0 or not top_r.stdout.strip():
        raise RuntimeError(f"{repo_dir} is not inside a git repository; pass --host local")
    top = os.path.realpath(top_r.stdout.strip())

    # 1. Tracked modifications (staged or unstaged) block remote launch (untracked files alone don't).
    st_r = _git(top, ["status", "--porcelain", "--untracked-files=no"])
    if st_r.returncode != 0:
        raise RuntimeError(f"git status failed in {top}: {(st_r.stderr or st_r.stdout).strip()}")
    if st_r.stdout.strip():
        raise RuntimeError(
            f"uncommitted tracked edits in {top}; commit and push your branch first, or pass --host local"
        )

    head_r = _git(top, ["rev-parse", "HEAD"])
    if head_r.returncode != 0 or not head_r.stdout.strip():
        raise RuntimeError(f"cannot resolve HEAD in {top}")
    head_sha = head_r.stdout.strip()

    br_r = _git(top, ["symbolic-ref", "--short", "HEAD"])
    branch = br_r.stdout.strip() if br_r.returncode == 0 else None

    origin_r = _git(top, ["remote", "get-url", "origin"])
    if origin_r.returncode != 0 or not origin_r.stdout.strip():
        raise RuntimeError(f"no 'origin' remote configured in {top}; pass --host local")
    origin_url = origin_r.stdout.strip()

    # 2. Resolve optional push/fork remote: branch.<name>.pushRemote -> remote.pushDefault -> bgoffload.remote.
    push_remote_name: str | None = None
    push_remote_url: str | None = None
    candidates: list[str] = []
    if branch:
        pr_r = _git(top, ["config", "--get", f"branch.{branch}.pushRemote"])
        if pr_r.returncode == 0 and pr_r.stdout.strip():
            candidates.append(pr_r.stdout.strip())
    for key in ("remote.pushDefault", "bgoffload.remote"):
        r = _git(top, ["config", "--get", key])
        if r.returncode == 0 and r.stdout.strip():
            candidates.append(r.stdout.strip())
    for cname in candidates:
        if cname == "origin" or not _SAFE_REMOTE_NAME_RE.fullmatch(cname):
            continue
        url_r = _git(top, ["remote", "get-url", cname])
        if url_r.returncode == 0 and url_r.stdout.strip():
            push_remote_name = cname
            push_remote_url = url_r.stdout.strip()
            break

    # 3. Verify HEAD is reachable on origin or push_remote via `git ls-remote` (fail closed!).
    check_remotes = ["origin"] + ([push_remote_name] if push_remote_name else [])
    reachable_on: str | None = None
    ls_errors: list[str] = []
    for rname in check_remotes:
        lr = _git(top, ["ls-remote", "--heads", "--tags", "--", rname], timeout=30.0)
        if lr.returncode != 0:
            ls_errors.append(f"{rname}: {(lr.stderr or lr.stdout).strip()}")
            continue
        remote_tips: set[str] = set()
        for line in lr.stdout.splitlines():
            parts = line.split()
            if parts and len(parts[0]) == 40:
                remote_tips.add(parts[0])
        if head_sha in remote_tips:
            reachable_on = rname
            break
        # Also accept when HEAD is an ancestor of a remote tip already known locally.
        for tip in remote_tips:
            anc = _git(top, ["merge-base", "--is-ancestor", head_sha, tip], timeout=10.0)
            if anc.returncode == 0:
                reachable_on = rname
                break
        if reachable_on:
            break

    if reachable_on is None:
        detail = f" ({'; '.join(ls_errors)})" if ls_errors else ""
        raise RuntimeError(
            f"HEAD {head_sha[:12]} in {top} is not reachable on {check_remotes}{detail}; "
            "push your branch first, or pass --host local"
        )

    return {
        "repo_top": top,
        "head_sha": head_sha,
        "branch": branch,
        "origin_url": origin_url,
        "push_remote_name": push_remote_name,
        "push_remote_url": push_remote_url,
        "reachable_on": reachable_on,
    }


def _format_remote_cmd(remote_argv: list[str]) -> str:
    """Safely shell-quote `remote_argv` for SSH, expanding a leading `~/` on argv[0] via `"$HOME"/`."""
    if not remote_argv:
        raise ValueError("remote_argv must be non-empty")
    exe = remote_argv[0]
    if exe.startswith("~/"):
        rel = exe[2:]
        if not rel or "\n" in rel or "\r" in rel:
            raise ValueError(f"invalid remote executable path: {exe!r}")
        head = f'"$HOME"/{shlex.quote(rel)}'
        return head if len(remote_argv) == 1 else f"{head} {shlex.join(remote_argv[1:])}"
    return shlex.join(remote_argv)


def _ssh_run(
    ssh_target: str,
    remote_argv: list[str],
    *,
    input_bytes: bytes | None = None,
    timeout: float = 120.0,
) -> subprocess.CompletedProcess[bytes]:
    """Run `remote_argv` over SSH with BatchMode=yes and strict shell quoting."""
    if not ssh_target or ssh_target.startswith("-"):
        raise ValueError(f"invalid ssh_target: {ssh_target!r}")
    remote_cmd = _format_remote_cmd(remote_argv)
    return subprocess.run(
        [
            _ssh_bin(),
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=5",
            "--",
            ssh_target,
            remote_cmd,
        ],
        input=input_bytes,
        capture_output=True,
        timeout=timeout,
        check=False,
    )


def _atomic_write_json(path: Path, data: dict[str, Any], mode: int = 0o600) -> None:
    if path.is_symlink():
        raise RuntimeError(f"refusing to overwrite symlink: {path}")
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except Exception:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise


def _load_fleet_toml_fallback() -> dict[str, Any]:
    """Minimal safe TOML overlay reader when ade_fleet_config is not yet installed."""
    import stat as _stat  # noqa: PLC0415
    import tomllib  # noqa: PLC0415

    env_p = (os.environ.get("ADE_FLEET_OVERLAY") or "").strip()
    path = Path(env_p).expanduser() if env_p else (Path.home() / ".config" / "djbclark-ade" / "fleet.toml")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError:
        return {"hosts": {}}
    with os.fdopen(fd, "rb") as fh:
        st = os.fstat(fh.fileno())
        if not _stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or (st.st_mode & 0o022):
            return {"hosts": {}}
        raw = tomllib.loads(fh.read().decode("utf-8"))
    fleet = raw.get("fleet") if isinstance(raw, dict) else {}
    hosts: dict[str, Any] = {}
    if isinstance(fleet, dict) and isinstance(fleet.get("host"), list):
        for row in fleet["host"]:
            if isinstance(row, dict) and isinstance(row.get("name"), str):
                hosts[row["name"]] = dict(row)
    return {"hosts": hosts}


def _normalize_fleet_cfg(raw_cfg: Any) -> dict[str, Any]:
    """Normalize either an `ade_fleet_config.FleetConfig` dataclass or a dict fallback into `{"hosts": {name: dict}}`."""
    hosts_out: dict[str, dict[str, Any]] = {}
    if isinstance(raw_cfg, dict):
        raw_hosts = raw_cfg.get("hosts") or {}
        if isinstance(raw_hosts, dict):
            for name, row in raw_hosts.items():
                if isinstance(row, dict):
                    d = dict(row)
                    d.setdefault("name", name)
                    d["ssh_target"] = d.get("ssh_alias") or d.get("ssh_target") or d.get("name")
                    hosts_out[str(name)] = d
        elif isinstance(raw_hosts, (list, tuple)):
            for row in raw_hosts:
                d = row.to_dict() if hasattr(row, "to_dict") else (dict(row) if isinstance(row, dict) else None)
                if isinstance(d, dict) and isinstance(d.get("name"), str):
                    d["ssh_target"] = d.get("ssh_alias") or d.get("ssh_target") or d.get("name")
                    hosts_out[d["name"]] = d
    elif hasattr(raw_cfg, "hosts"):
        for row in getattr(raw_cfg, "hosts", ()) or ():
            d = row.to_dict() if hasattr(row, "to_dict") else (dict(row) if isinstance(row, dict) else None)
            if isinstance(d, dict) and isinstance(d.get("name"), str):
                d["ssh_target"] = d.get("ssh_alias") or d.get("ssh_target") or d.get("name")
                hosts_out[d["name"]] = d
    return {"hosts": hosts_out}


def _resolve_target_host_cfg(target_host: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Return `(target_host_cfg, full_fleet_cfg)` or raise ValueError."""
    if not _HOST_RE.fullmatch(target_host):
        raise ValueError(f"invalid --target-host {target_host!r}")
    bdir = str(Path(__file__).resolve().parent)
    if bdir not in sys.path:
        sys.path.insert(0, bdir)
    try:
        import ade_fleet_config as afc  # noqa: PLC0415

        raw_cfg = afc.load_fleet_config()
    except ModuleNotFoundError:
        raw_cfg = _load_fleet_toml_fallback()
    cfg = _normalize_fleet_cfg(raw_cfg)
    hosts = cfg.get("hosts") or {}
    hcfg = hosts.get(target_host)
    if not isinstance(hcfg, dict):
        raise ValueError(f"unknown --target-host {target_host!r} (not in fleet.toml overlay)")
    if not hcfg.get("eligible_workers", False):
        raise ValueError(f"host {target_host!r} has eligible_workers=false")
    if not hcfg.get("ssh_target"):
        raise ValueError(f"host {target_host!r} has no ssh_alias/ssh_target configured")
    return hcfg, cfg


def _resolve_local_server_id(
    fleet_cfg: dict[str, Any],
    paseo_json_fn: Callable[[list[str]], Any] | None,
    *,
    prefer_live_paseo: bool = False,
) -> str:
    if prefer_live_paseo and paseo_json_fn is not None:
        try:
            st = paseo_json_fn(["status", "--json"])
            if isinstance(st, dict) and isinstance(st.get("serverId"), str) and st["serverId"]:
                return st["serverId"]
        except Exception:  # noqa: BLE001
            pass
    env_srv = (os.environ.get("ADE_FLEET_LOCAL_SERVER_ID") or "").strip()
    if env_srv:
        return env_srv
    local_h = _local_host_name()
    hcfg = (fleet_cfg.get("hosts") or {}).get(local_h)
    if isinstance(hcfg, dict) and isinstance(hcfg.get("server_id"), str) and hcfg["server_id"]:
        return hcfg["server_id"]
    if not prefer_live_paseo and paseo_json_fn is not None:
        try:
            st = paseo_json_fn(["status", "--json"])
            if isinstance(st, dict) and isinstance(st.get("serverId"), str) and st["serverId"]:
                return st["serverId"]
        except Exception:  # noqa: BLE001
            pass
    return ""


def _remote_bin_path(tool_name: str) -> str:
    base = _remote_ade_bin().rstrip("/")
    return f"{base}/{tool_name}"


def _admit_remote(ssh_target: str) -> tuple[int, str | None, str]:
    """Acquire target-side `load-watch admit --wait 0 --max-agents --json`. Returns (rc, reservation_id, err_detail)."""
    r = _ssh_run(ssh_target, [_remote_bin_path("load-watch"), "admit", "--wait", "0", "--max-agents", "--json"], timeout=30.0)
    out = (r.stdout or b"").decode("utf-8", errors="replace").strip()
    err = (r.stderr or b"").decode("utf-8", errors="replace").strip()
    if r.returncode == 75:
        return 75, None, out or err or "target host load-watch refused admission (rc 75)"
    if r.returncode != 0:
        return r.returncode, None, err or out or f"target load-watch admit failed (rc {r.returncode})"
    try:
        doc = json.loads(out)
    except ValueError:
        return 1, None, f"target load-watch admit returned unparseable JSON: {out[:200]}"
    if not isinstance(doc, dict):
        return 1, None, f"target load-watch admit returned non-object JSON: {out[:200]}"
    res_id: str | None = None
    raw_res = doc.get("reservation") or doc.get("reservation_id")
    if isinstance(raw_res, str) and raw_res:
        res_id = raw_res
    return 0, res_id, ""


def _release_remote_admit(ssh_target: str, res_id: str | None) -> None:
    if not res_id:
        return
    try:
        _ssh_run(ssh_target, [_remote_bin_path("load-watch"), "release", res_id], timeout=15.0)
    except Exception:  # noqa: BLE001 - best-effort release in finally
        pass


def launch_remote(
    *,
    target_host: str,
    lead: str,
    slice_name: str,
    repo: str,
    cwd: str,
    primary_checkout: str,
    worktree: str | None,
    placement: str,
    window_middle: str | None,
    no_footer: bool,
    force_remote: bool,
    mcp_list: list[str],
    operator_override: str | None = None,
    reservation_id: str | None,
    frontier_plan: Any,
    paseo_flags: list[str],
    brief: str,
    labelled_paths: set[str],
    local_report_info: dict[str, str] | None,
    report_generated: bool,
    reserve_local_stub_fn: Callable[[dict[str, str]], tuple[int, int]],
    report_patterns: list[re.Pattern[str]],
    done_patterns: list[re.Pattern[str]],
    is_nats_enrolled: bool,
    paseo_json_fn: Callable[[list[str]], Any] | None = None,
    frontier_modules_fn: Callable[[], tuple[Any, Any]] | None = None,
    frontier_recover_hint_fn: Callable[[str, str], str] | None = None,
) -> tuple[int, dict[str, Any] | None]:
    """Execute Phase 1B-3b remote worker launch.

    Returns:
      - `(-1, None)` when auto-pinned to local (caller should continue normal local launch).
      - `(75, None)` when target host load-watch refused admission (rc 75).
      - `(0, result_dict)` on successful remote launch.
    Raises RuntimeError on fail-closed refusal (dirty git, unpushed HEAD, SSH failure, etc.).
    """
    local_host = _local_host_name()
    if target_host in ("local", local_host):
        return -1, None

    hcfg, fleet_cfg = _resolve_target_host_cfg(target_host)
    ssh_target = str(hcfg["ssh_target"])
    target_server_id = str(hcfg.get("server_id") or "")
    target_os = str(hcfg.get("os") or "")
    caller_os = _local_os()

    # 1. Brief local-path preflight (auto-pin to local unless --force-remote).
    allowed_roots = [Path(p) for p in (cwd, primary_checkout, worktree) if p]
    if not force_remote:
        local_only = scan_brief_local_paths(brief, allowed_roots=allowed_roots, labelled_paths=labelled_paths)
        if local_only:
            sys.stderr.write(
                f"ade-worker-run: brief references local-only path {local_only[0]}; running locally\n"
            )
            return -1, None

    # 2. Verify clean git tree & pushed HEAD on origin/push remote.
    git_dir = worktree or cwd
    git_meta = verify_git_remote_ready(git_dir)

    sync_bin = Path(__file__).resolve().with_name("ade-remote-sync")
    need_sync_watcher = (
        bool(local_report_info)
        and os.environ.get("ADE_FLEET_NO_SPAWN_SYNC", "").strip() != "1"
    )
    if need_sync_watcher and not sync_bin.exists():
        raise RuntimeError(
            f"remote launch requires {sync_bin} to sync report/done back before waking lead; refusing to launch"
        )
    raw_sync_to = os.environ.get("ADE_FLEET_SYNC_TIMEOUT_S", "86400").strip()
    try:
        sync_timeout_s = float(raw_sync_to) if raw_sync_to else 86400.0
    except ValueError:
        sync_timeout_s = 86400.0
    if not (sync_timeout_s > 0):
        sync_timeout_s = 86400.0

    local_server_id = _resolve_local_server_id(fleet_cfg, paseo_json_fn)
    if frontier_plan is not None and (not local_server_id or not target_server_id):
        raise RuntimeError(
            "remote frontier launch requires both local and target server_id in fleet config (failing closed)"
        )

    # 3. Publish two-phase anti-herd `launching` lease onto disjoint ADE_FLEET_LEASES_V1 before provisioning.
    launch_lease: Any = None
    try:
        import ade_fleet_state as _fs  # noqa: PLC0415

        launch_lease = _fs.ActiveLaunchLease(
            host=target_host,
            caller_host=local_host,
            slice_name=slice_name,
        )
        launch_lease.start()
    except Exception:  # noqa: BLE001 - anti-herd leases are best-effort
        launch_lease = None

    # 3b. For frontier slices: claim launch_claim atomically on shared NATS ledger BEFORE SSHing!
    frontier_claim_token: str | None = None
    frontier_holder = lead
    led = None
    if frontier_plan is not None:
        if frontier_modules_fn is None:
            if launch_lease is not None:
                launch_lease.release_pre_spawn()
            raise RuntimeError("frontier_modules_fn required for remote frontier launch")
        led, _ = frontier_modules_fn()
        if (
            hasattr(led, "is_isolated_ledger")
            and not led.is_isolated_ledger()
            and hasattr(led, "_resolve_nats_backend")
            and led._resolve_nats_backend(None, None) is None
        ):
            if launch_lease is not None:
                launch_lease.release_pre_spawn()
            raise RuntimeError(
                "remote frontier launch requires shared NATS frontier ledger (set ADE_FLEET_FRONTIER_NATS=1); failing closed"
            )
        token = str(uuid.uuid4())
        try:
            claimed = led.claim_launch(
                frontier_plan.reservation_id,
                claim_token=token,
                holder=None,
                allowed_holders=frontier_plan.allowed_holders,
                peers=frontier_plan.peers,
                origin_server_id=local_server_id,
                target_server_id=target_server_id,
            )
        except Exception as exc:  # noqa: BLE001 - turn Refused/LedgerError into clean Refused via RuntimeError
            if launch_lease is not None:
                launch_lease.release_pre_spawn()
            raise RuntimeError(f"could not claim frontier reservation {frontier_plan.reservation_id!r}: {exc}") from exc
        frontier_claim_token = token
        frontier_holder = str(claimed["holder"])

    def _release_pre_spawn_claim() -> None:
        if launch_lease is not None:
            launch_lease.release_pre_spawn()
        if frontier_claim_token and frontier_plan is not None and led is not None:
            try:
                led.unclaim_launch(frontier_plan.reservation_id, claim_token=frontier_claim_token)
            except Exception as exc:  # noqa: BLE001
                sys.stderr.write(f"ade-worker-run: warning: could not release frontier launch claim: {exc}\n")

    # 4. Target-side admission + slot reservation (released in finally).
    try:
        admit_rc, admit_res_id, admit_err = _admit_remote(ssh_target)
    except (subprocess.TimeoutExpired, OSError) as exc:
        _release_pre_spawn_claim()
        raise RuntimeError(f"target host {target_host} admission SSH error: {exc}") from exc
    if admit_rc != 0:
        _release_pre_spawn_claim()
        if admit_rc == 75:
            sys.stderr.write(f"ade-worker-run: target host {target_host} busy (rc 75): {admit_err}\n")
            return 75, None
        raise RuntimeError(f"target host {target_host} admission failed: {admit_err}")
    if launch_lease is not None and admit_res_id:
        launch_lease.bind_admit_reservation(admit_res_id)

    try:
        # 5. Provision clean repo + collision-free worktree + --ownerless claim on target host.
        wt_argv = [
            _remote_bin_path("ade-remote-worktree"),
            "--repo-name",
            repo,
            "--origin-url",
            git_meta["origin_url"],
            "--slice",
            slice_name,
            "--base-sha",
            git_meta["head_sha"],
            "--json",
        ]
        if git_meta.get("push_remote_name") and git_meta.get("push_remote_url"):
            wt_argv += [
                "--push-remote-name",
                git_meta["push_remote_name"],
                "--push-remote-url",
                git_meta["push_remote_url"],
            ]
        try:
            wt_r = _ssh_run(ssh_target, wt_argv, timeout=120.0)
        except (subprocess.TimeoutExpired, OSError) as exc:
            _release_pre_spawn_claim()
            raise RuntimeError(f"remote worktree provisioning SSH error on {target_host}: {exc}") from exc
        wt_out = (wt_r.stdout or b"").decode("utf-8", errors="replace").strip()
        wt_err = (wt_r.stderr or b"").decode("utf-8", errors="replace").strip()
        if wt_r.returncode != 0:
            _release_pre_spawn_claim()
            raise RuntimeError(f"remote worktree provisioning on {target_host} failed: {wt_err or wt_out}")
        try:
            wt_doc = json.loads(wt_out)
        except ValueError as exc:
            _release_pre_spawn_claim()
            raise RuntimeError(f"remote worktree provisioning returned non-JSON: {wt_out[:200]}") from exc
        if not wt_doc.get("ok") or not wt_doc.get("worktree_path") or not wt_doc.get("repo_path"):
            _release_pre_spawn_claim()
            raise RuntimeError(f"remote worktree provisioning error: {wt_doc.get('error') or wt_out[:200]}")

        remote_repo = str(wt_doc["repo_path"])
        remote_wt = str(wt_doc["worktree_path"])

        # 6. Strip caller-local Report/Done labels (unless --no-footer) and rewrite local repo/worktree roots -> remote_wt.
        stripped = brief if no_footer else strip_report_and_done_labels(brief, report_patterns, done_patterns)
        rewrite_roots = [p for p in (worktree, primary_checkout, git_meta["repo_top"]) if p]
        if cwd and os.path.realpath(cwd) == os.path.realpath(git_meta["repo_top"]):
            rewrite_roots.append(cwd)
        remote_brief = rewrite_brief_for_remote(
            stripped,
            local_paths_to_replace=rewrite_roots,
            remote_worktree=remote_wt,
            caller_os=caller_os,
            target_os=target_os,
            remote_repo=remote_repo,
        )

        # 7. Invoke target-side ade-worker-run streaming remote_brief over stdin (--brief-file -).
        # Target owns Footer values:, STATUS: working stub, NO-REPORT receipt, and claim bind!
        remote_argv = [
            _remote_bin_path("ade-worker-run"),
            "--lead",
            lead,
            "--on-behalf-of-lead",
            "--lead-host",
            local_host,
            "--slice",
            slice_name,
            "--repo",
            repo,
            "--cwd",
            remote_repo,
            "--worktree",
            remote_wt,
            "--placement",
            placement,
            "--brief-file",
            "-",
        ]
        if local_server_id:
            remote_argv += ["--lead-server-id", local_server_id]
        if window_middle:
            remote_argv += ["--window-middle", window_middle]
        if no_footer:
            remote_argv.append("--no-footer")
        if need_sync_watcher:
            remote_argv.append("--defer-wake-to-sync")
        for m in mcp_list:
            remote_argv += ["--mcp", m]
        if reservation_id:
            remote_argv += ["--reservation", reservation_id]
        if operator_override is not None:
            remote_argv += ["--operator-override", operator_override]
        if frontier_claim_token:
            remote_argv += ["--remote-frontier-claim-token", frontier_claim_token]
        clean_paseo_flags = list(paseo_flags)
        while clean_paseo_flags and clean_paseo_flags[-1] == "--":
            clean_paseo_flags.pop()
        remote_argv += ["--", *clean_paseo_flags]

        # Once target ade-worker-run is invoked, do NOT auto-unclaim on uncertain error (PR #1350 invariant).
        recover_suffix = ""
        if frontier_plan is not None and frontier_recover_hint_fn is not None:
            recover_suffix = f" ({frontier_recover_hint_fn(frontier_plan.reservation_id, frontier_holder)})"
        try:
            run_r = _ssh_run(ssh_target, remote_argv, input_bytes=remote_brief.encode("utf-8"), timeout=330.0)
        except subprocess.TimeoutExpired as exc:
            if launch_lease is not None:
                launch_lease.stop_uncertain()
            partial_out = (exc.output or b"").decode("utf-8", errors="replace").strip() if isinstance(exc.output, bytes) else str(exc.output or "").strip()
            partial_err = (exc.stderr or b"").decode("utf-8", errors="replace").strip() if isinstance(exc.stderr, bytes) else str(exc.stderr or "").strip()
            detail = (partial_out or partial_err)[:300]
            raise RuntimeError(
                f"remote ade-worker-run on {target_host} timed out after 330s (worker may already have launched; "
                f"check `paseo ls` on {target_host})"
                + (f": {detail}" if detail else "")
                + recover_suffix
            ) from exc
        except OSError as exc:
            if launch_lease is not None:
                launch_lease.stop_uncertain()
            raise RuntimeError(
                f"remote ade-worker-run SSH error on {target_host} (worker launch state uncertain): {exc}{recover_suffix}"
            ) from exc
        run_out = (run_r.stdout or b"").decode("utf-8", errors="replace").strip()
        run_err = (run_r.stderr or b"").decode("utf-8", errors="replace").strip()
        if run_err:
            sys.stderr.write(run_err + ("\n" if not run_err.endswith("\n") else ""))
        if run_r.returncode != 0:
            if launch_lease is not None:
                launch_lease.stop_uncertain()
            raise RuntimeError(
                f"remote ade-worker-run on {target_host} failed (rc {run_r.returncode}): {(run_out or run_err)[:300]}{recover_suffix}"
            )
        try:
            # Target stdout is one JSON line (possibly preceded by harmless ssh banner; take last JSON line).
            lines = [ln for ln in run_out.splitlines() if ln.strip()]
            res = json.loads(lines[-1])
        except (IndexError, ValueError) as exc:
            if launch_lease is not None:
                launch_lease.stop_uncertain()
            raise RuntimeError(f"remote ade-worker-run on {target_host} printed non-JSON: {run_out[:200]}") from exc
        if launch_lease is not None:
            if isinstance(res, dict) and isinstance(res.get("agentId"), str) and res["agentId"].strip():
                raw_ts = res.get("spawnedAtMs")
                spawned_ms = int(raw_ts) if isinstance(raw_ts, (int, float)) and not isinstance(raw_ts, bool) else None
                launch_lease.mark_spawned(res["agentId"].strip(), spawned_at_ms=spawned_ms)
            else:
                launch_lease.stop_uncertain()
    finally:
        if launch_lease is not None:
            launch_lease.stop_uncertain()
        _release_remote_admit(ssh_target, admit_res_id)

    # 8. Materialize local mirror sidecar `<localDonePath>.remote.json` + local stub + detached sync watcher.
    out: dict[str, Any] = dict(res)
    out["host"] = target_host
    out["serverId"] = target_server_id
    out["remoteWorktree"] = remote_wt
    out["remoteBranch"] = wt_doc.get("branch")
    remote_rep = res.get("reportPath")
    remote_done = res.get("donePath")
    if remote_rep:
        out["remoteReportPath"] = remote_rep
    if remote_done:
        out["remoteDonePath"] = remote_done

    if local_report_info and remote_rep and remote_done:
        local_rep = local_report_info["report"]
        local_done = local_report_info["done"]
        sidecar_path = Path(f"{local_done}.remote.json")
        sidecar_ok = False
        try:
            if report_generated:
                reserve_local_stub_fn(local_report_info)
            sidecar_data = {
                "host": target_host,
                "ssh_target": ssh_target,
                "server_id": target_server_id,
                "agent_id": res.get("agentId"),
                "workspace_id": res.get("workspaceId"),
                "lead_id": lead,
                "slice": slice_name,
                "remote_worktree": remote_wt,
                "remote_report_path": remote_rep,
                "remote_done_path": remote_done,
                "local_report_path": local_rep,
                "local_done_path": local_done,
            }
            _atomic_write_json(sidecar_path, sidecar_data, mode=0o600)
            sidecar_ok = True
            out["reportPath"] = local_rep
            out["donePath"] = local_done
            out["remoteSidecar"] = str(sidecar_path)
            sys.stderr.write(
                f"ade-worker-run: remote worker on {target_host}; local report mirror {local_rep} "
                f"(sidecar {sidecar_path})\n"
            )
        except Exception as exc:  # noqa: BLE001 - never hide a launched remote worker on local mirror failure
            out["localMirrorWarning"] = str(exc)
            sys.stderr.write(
                f"ade-worker-run: warning: remote worker {res.get('agentId')} launched on {target_host}, "
                f"but local mirror/sidecar setup failed: {exc}\n"
            )
        # Always spawn detached ade-remote-sync watcher (for both enrolled and non-enrolled leads) with 24 h timeout
        # so remote report & done marker materialize locally before waking the lead.
        if need_sync_watcher and sidecar_ok:
            watcher_argv = [
                sys.executable,
                str(sync_bin),
                "--sidecar",
                str(sidecar_path),
                "--expect-local-done",
                local_done,
                "--watch",
                "--timeout",
                f"{sync_timeout_s:g}",
                "--notify-lead",
            ]
            try:
                _spawn_sync_watcher(watcher_argv)
            except OSError as exc:
                out["syncWatcherError"] = str(exc)
                out["syncWatcherRestartCmd"] = shlex.join(watcher_argv)
                sys.stderr.write(
                    f"ade-worker-run: warning: could not spawn ade-remote-sync watcher ({exc}); "
                    f"restart manually: {shlex.join(watcher_argv)}\n"
                )
    return 0, out


def _spawn_sync_watcher(argv: list[str]) -> Any:
    return subprocess.Popen(
        argv,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
        close_fds=True,
    )


def archive_window_remote(
    *,
    target_host: str,
    lead: str,
    window_middle: str | None,
    repo: str | None,
    placement: str,
    idle_handled: bool,
    dry_run: bool,
) -> tuple[int, str, str]:
    """Delegate `ade-worker-run archive-window` to `target_host` over SSH with shlex quoting."""
    hcfg, _ = _resolve_target_host_cfg(target_host)
    ssh_target = str(hcfg["ssh_target"])
    argv = [
        _remote_bin_path("ade-worker-run"),
        "archive-window",
        "--lead",
        lead,
        "--on-behalf-of-lead",
        "--placement",
        placement,
    ]
    if window_middle:
        argv += ["--window-middle", window_middle]
    if repo:
        argv += ["--repo", repo]
    if idle_handled:
        argv.append("--idle-handled")
    if dry_run:
        argv.append("--dry-run")
    try:
        r = _ssh_run(ssh_target, argv, timeout=60.0)
    except (subprocess.TimeoutExpired, OSError) as exc:
        raise RuntimeError(f"remote archive-window SSH error on {target_host}: {exc}") from exc
    return (
        r.returncode,
        (r.stdout or b"").decode("utf-8", errors="replace"),
        (r.stderr or b"").decode("utf-8", errors="replace"),
    )
