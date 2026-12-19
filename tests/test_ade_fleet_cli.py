"""Unit tests for bin/ade-fleet CLI.

All external tool fakes (ssh, gui-hog, paseo, git) are injected via explicit
env vars (ADE_FLEET_*_BIN), NEVER by reordering PATH.
"""
from __future__ import annotations

import fcntl
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
CLI = REPO / "bin" / "ade-fleet"


OVERLAY_TEXT = """
schema_version = 1

[fleet]
default_interactive = "bigmac"

[[fleet.host]]
name = "bigmac"
server_id = "srv_BIGMAC"
ssh_alias = "bigmac"
os = "macos"
arch = "arm64"
eligible_workers = true
eligible_builds = true
interactive_candidate = true
allow_private_repos = true
max_agents_interactive = 6
max_agents_headless = 20
memory_cap_gb = 64

[[fleet.host]]
name = "mac"
server_id = "srv_MAC"
ssh_alias = "mac"
os = "macos"
arch = "arm64"
eligible_workers = true
eligible_builds = true
interactive_candidate = true
allow_private_repos = true
max_agents_interactive = 4
max_agents_headless = 10
memory_cap_gb = 16

[[fleet.host]]
name = "vps-hub"
server_id = "srv_VPS"
ssh_alias = "vps-hub"
os = "linux"
arch = "x86_64"
eligible_workers = true
eligible_builds = true
interactive_candidate = false
allow_private_repos = true
max_agents_headless = 14
memory_cap_gb = 18
cgroup_slice = "agents.slice"

[[fleet.host]]
name = "dann"
server_id = "srv_DANN"
os = "linux"
arch = "x86_64"
eligible_workers = false
eligible_builds = false
interactive_candidate = false
allow_private_repos = false
"""


def _write_exec(path: Path, body: str) -> Path:
    path.write_text(body, encoding="utf-8")
    os.chmod(path, 0o700)
    return path


def _make_env(tmp_path: Path, **extra: str) -> dict[str, str]:
    ov = tmp_path / "fleet.toml"
    if not ov.exists():
        ov.write_text(OVERLAY_TEXT, encoding="utf-8")
        os.chmod(ov, 0o600)
    env = dict(os.environ)
    env.update({
        "ADE_FLEET_OVERLAY": str(ov),
        "ADE_FLEET_STATE_DIR": str(tmp_path / "fleet-state"),
        "LW_STATE_DIR": str(tmp_path / "lw-state"),
        "ADE_FLEET_BUILD_CACHE_DIR": str(tmp_path / "build-cache"),
        "ADE_REPORTS_DIR": str(tmp_path / "reports"),
        "ADE_STATE_DIR": str(tmp_path / "ade-state"),
        "ADE_FLEET_LOCAL_HOST": "bigmac",
        "ADE_FLEET_COORD_SOCK": str(tmp_path / "no-coord.sock"),
    })
    env.update(extra)
    return env


def _run_cli(args: list[str], *, env: dict[str, str], stdin_text: str | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(CLI), *args],
        input=stdin_text,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def test_interactive_set_sync_thaw_warning_and_apply_mirror(tmp_path: Path):
    log_file = tmp_path / "calls.jsonl"
    fake_ssh = _write_exec(
        tmp_path / "fake-ssh",
        f"""#!{sys.executable}
import json, sys
from pathlib import Path
rec = {{"bin": "ssh", "argv": sys.argv[1:], "stdin": sys.stdin.read()}}
with open({str(log_file)!r}, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(rec) + "\\n")
print('{{"applied": true, "status": "applied"}}')
""",
    )
    fake_gui_hog = _write_exec(
        tmp_path / "fake-gui-hog",
        f"""#!{sys.executable}
import json, sys
with open({str(log_file)!r}, "a", encoding="utf-8") as fh:
    fh.write(json.dumps({{"bin": "gui-hog", "argv": sys.argv[1:]}}) + "\\n")
print("thawed 0")
""",
    )

    # Seed a cached beacon for "mac" reporting running work so set emits a read-only warning.
    beacons_dir = tmp_path / "fleet-state" / "beacons"
    beacons_dir.mkdir(parents=True, mode=0o700)
    mac_beacon = beacons_dir / "mac.json"
    mac_beacon.write_text(
        json.dumps({
            "host": "mac",
            "ts": _now_iso(),
            "running_agents": 2,
            "test_slots_used": 1,
            "gradle_slots_used": 0,
            "admit_workers_ok": True,
            "admit_builds_ok": True,
        }),
        encoding="utf-8",
    )
    os.chmod(mac_beacon, 0o600)

    env = _make_env(
        tmp_path,
        ADE_FLEET_SSH_BIN=str(fake_ssh),
        ADE_FLEET_GUI_HOG_BIN=str(fake_gui_hog),
    )

    # Invalid target -> exit 2
    bad = _run_cli(["interactive", "set", "vps-hub"], env=env)
    assert bad.returncode == 2

    # Valid switch bigmac -> mac
    res = _run_cli(["interactive", "set", "mac", "--reason", "on laptop", "--json"], env=env)
    assert res.returncode == 0, res.stderr
    data = json.loads(res.stdout)
    assert data["record"]["interactive_host"] == "mac"
    assert data["record"]["previous_host"] == "bigmac"
    assert data["record"]["reason"] == "on laptop"
    assert data["local"]["applied"] is True
    assert data["thaw"]["host"] == "bigmac"
    assert data["thaw"]["ok"] is True
    assert len(data["warnings"]) == 1
    assert "running_agents=2" in data["warnings"][0]

    # Verify SSH was called for mac and vps-hub only (not bigmac self, not excluded dann)
    calls = [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines()]
    ssh_hosts = {c["argv"][4] for c in calls if c["bin"] == "ssh"}
    assert ssh_hosts == {"mac", "vps-hub"}
    gui_calls = [c for c in calls if c["bin"] == "gui-hog"]
    assert len(gui_calls) == 1 and gui_calls[0]["argv"] == ["thaw", "--all"]

    # interactive show reads back the local mirror
    show = _run_cli(["interactive", "show", "--json"], env=env)
    assert show.returncode == 0
    show_data = json.loads(show.stdout)
    assert show_data["interactive_host"] == "mac"
    assert show_data["source"] == "local"

    # _apply-mirror: same record exits 0 with applied=False (already_current)
    rec_json = json.dumps(data["record"])
    same = _run_cli(["interactive", "_apply-mirror"], env=env, stdin_text=rec_json)
    assert same.returncode == 0
    assert json.loads(same.stdout)["status"] == "already_current"

    # _apply-mirror: invalid JSON exits 2
    bad_json = _run_cli(["interactive", "_apply-mirror"], env=env, stdin_text="{not json")
    assert bad_json.returncode == 2

    # _apply-mirror: non-candidate host exits 2
    bad_host_rec = dict(data["record"], interactive_host="vps-hub", hlc_ms=data["record"]["hlc_ms"] + 10)
    bad_host = _run_cli(["interactive", "_apply-mirror"], env=env, stdin_text=json.dumps(bad_host_rec))
    assert bad_host.returncode == 2


def test_status_and_probe_no_ssh_unless_refresh(tmp_path: Path):
    ssh_calls = tmp_path / "ssh-probe.log"
    vps_beacon = {
        "host": "vps-hub",
        "ts": _now_iso(),
        "load1_per_core": 0.4,
        "mem_avail_mb": 14000,
        "slice_mem_max_mb": 18432,
        "slice_non_reclaimable_mb": 4096,
        "running_agents": 1,
        "max_agents": 14,
        "admit_workers_ok": True,
        "admit_builds_ok": True,
    }
    fake_ssh = _write_exec(
        tmp_path / "fake-ssh",
        f"""#!{sys.executable}
import json, sys
host = sys.argv[5]
with open({str(ssh_calls)!r}, "a", encoding="utf-8") as fh:
    fh.write(host + "\\n")
if host == "vps-hub":
    print(json.dumps({vps_beacon!r}))
    sys.exit(0)
sys.exit(255)
""",
    )
    lw_dir = tmp_path / "lw-state"
    lw_dir.mkdir(parents=True, mode=0o700)
    (lw_dir / "beacon.json").write_text(
        json.dumps({
            "host": "bigmac",
            "ts": _now_iso(),
            "on_ac_power": True,
            "load1_per_core": 1.1,
            "mem_avail_mb": 32000,
            "running_agents": 2,
            "max_agents": 6,
            "admit_workers_ok": True,
            "admit_builds_ok": True,
        }),
        encoding="utf-8",
    )

    env = _make_env(tmp_path, ADE_FLEET_SSH_BIN=str(fake_ssh))

    # probe without --refresh NEVER calls ssh
    p1 = _run_cli(["probe", "--json"], env=env)
    assert p1.returncode == 0
    assert not ssh_calls.exists()
    p1_data = json.loads(p1.stdout)
    by_host = {h["host"]: h for h in p1_data["hosts"]}
    assert by_host["bigmac"]["valid"] is True
    assert by_host["vps-hub"]["reason"] == "no_beacon"

    # probe --refresh invokes ssh and caches vps-hub beacon
    p2 = _run_cli(["probe", "--refresh", "--json"], env=env)
    assert p2.returncode == 0
    assert ssh_calls.exists()
    p2_data = json.loads(p2.stdout)
    by_host2 = {h["host"]: h for h in p2_data["hosts"]}
    assert by_host2["vps-hub"]["valid"] is True
    assert by_host2["vps-hub"]["source"] == "ssh"

    # status reads cached vps-hub + local bigmac
    st = _run_cli(["status", "--json"], env=env)
    assert st.returncode == 0
    st_data = json.loads(st.stdout)
    st_by = {h["host"]: h for h in st_data["hosts"]}
    assert st_by["bigmac"]["role"] == "INTERACTIVE"
    assert st_by["bigmac"]["admit"] == "ok"
    assert st_by["vps-hub"]["role"] == "HEADLESS"
    assert st_by["vps-hub"]["slice_avail_mb"] == 14336.0
    assert st_by["dann"]["role"] == "EXCLUDED"


def test_gc_build_shadows_ttl_flock_and_dry_run(tmp_path: Path):
    cache = tmp_path / "build-cache"
    origin = cache / "bigmac"
    origin.mkdir(parents=True)
    mirrors = cache / "_mirrors"
    mirrors.mkdir()
    (mirrors / "repo.git").mkdir()

    old_ts = time.time() - 10 * 86400
    expired = origin / "repo-aaaa"
    expired.mkdir()
    (expired / "file.txt").write_text("x", encoding="utf-8")
    os.utime(expired, (old_ts, old_ts))

    locked = origin / "repo-bbbb"
    locked.mkdir()
    os.utime(locked, (old_ts, old_ts))
    lock_file = origin / "repo-bbbb.lock"
    lock_fd = os.open(lock_file, os.O_CREAT | os.O_RDWR, 0o600)
    os.utime(lock_file, (old_ts, old_ts))
    fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)

    fresh = origin / "repo-cccc"
    fresh.mkdir()

    env = _make_env(tmp_path)
    try:
        # --dry-run deletes nothing
        dry = _run_cli(["gc", "--days", "7", "--dry-run", "--json"], env=env)
        assert dry.returncode == 0, dry.stderr
        dry_by = {Path(x["path"]).name: x for x in json.loads(dry.stdout)["build_shadows"]}
        assert dry_by["repo-aaaa"]["action"] == "would_prune"
        assert dry_by["repo-bbbb"]["action"] == "skipped"
        assert dry_by["repo-bbbb"]["reason"] == "locked"
        assert dry_by["repo-cccc"]["action"] == "kept"
        assert expired.exists()

        # Real gc prunes expired only, leaves locked, fresh, and _mirrors
        real = _run_cli(["gc", "--days", "7", "--json"], env=env)
        assert real.returncode == 0, real.stderr
        real_by = {Path(x["path"]).name: x for x in json.loads(real.stdout)["build_shadows"]}
        assert real_by["repo-aaaa"]["action"] == "pruned"
        assert real_by["repo-bbbb"]["reason"] == "locked"
        assert not expired.exists()
        assert locked.exists()
        assert fresh.exists()
        assert (mirrors / "repo.git").exists()
    finally:
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
        os.close(lock_fd)


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(cwd), *args],
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def test_gc_worker_worktrees_enforces_all_safety_gates(tmp_path: Path):
    # Create a bare remote, main repo, and a linked *-wt worktree
    remote_bare = tmp_path / "remote.git"
    subprocess.run(["git", "init", "--bare", str(remote_bare)], check=True, capture_output=True)

    wt_root = tmp_path / "src"
    wt_root.mkdir()
    main_repo = wt_root / "demo"
    subprocess.run(["git", "init", str(main_repo)], check=True, capture_output=True)
    _git(main_repo, "config", "user.email", "test@example.com")
    _git(main_repo, "config", "user.name", "Test User")
    (main_repo / "README.md").write_text("hello\n", encoding="utf-8")
    _git(main_repo, "add", "README.md")
    _git(main_repo, "commit", "-m", "init")
    _git(main_repo, "remote", "add", "origin", str(remote_bare))
    _git(main_repo, "push", "-u", "origin", "HEAD")

    wt = wt_root / "demo-slice1-wt"
    _git(main_repo, "worktree", "add", "-b", "slice1", str(wt))
    # Age the worktree 30 days to prove age alone NEVER prunes it!
    old_ts = time.time() - 30 * 86400
    os.utime(wt, (old_ts, old_ts))

    paseo_agents_file = tmp_path / "paseo-agents.json"
    paseo_agents_file.write_text("[]", encoding="utf-8")
    fake_paseo = _write_exec(
        tmp_path / "fake-paseo",
        f"""#!{sys.executable}
from pathlib import Path
print(Path({str(paseo_agents_file)!r}).read_text(encoding="utf-8"))
""",
    )
    env = _make_env(tmp_path, ADE_FLEET_PASEO_BIN=str(fake_paseo))

    # 1. Missing .done.ack -> skipped (even though 30 days old!)
    r1 = _run_cli(["gc", "--worktree-root", str(wt_root), "--json"], env=env)
    assert r1.returncode == 0
    assert json.loads(r1.stdout)["worktrees"][0]["reason"] == "missing_done_ack"
    assert wt.exists()

    # 2. Add valid report + .done + .done.ack referencing wt realpath
    rep_dir = tmp_path / "reports" / "lead1"
    rep_dir.mkdir(parents=True)
    rep = rep_dir / "slice1-report.md"
    rep.write_text(f"Worktree: {os.path.realpath(wt)}\n\nDONE\n", encoding="utf-8")
    (rep_dir / "slice1-report.md.done").write_text("", encoding="utf-8")
    (rep_dir / "slice1-report.md.done.ack").write_text("", encoding="utf-8")

    # 3. Unpushed commit on slice1 -> head_not_on_remote
    (wt / "new.txt").write_text("work\n", encoding="utf-8")
    _git(wt, "add", "new.txt")
    _git(wt, "commit", "-m", "slice work")
    r2 = _run_cli(["gc", "--worktree-root", str(wt_root), "--json"], env=env)
    assert json.loads(r2.stdout)["worktrees"][0]["reason"] == "head_not_on_remote"

    # Push slice1 to remote
    _git(wt, "push", "-u", "origin", "slice1")

    # 4. Dirty worktree -> dirty_worktree
    (wt / "untracked.tmp").write_text("dirty\n", encoding="utf-8")
    r3 = _run_cli(["gc", "--worktree-root", str(wt_root), "--json"], env=env)
    assert json.loads(r3.stdout)["worktrees"][0]["reason"] == "dirty_worktree"
    (wt / "untracked.tmp").unlink()

    # 4b. Non-cache ignored local artifact (e.g. .env) -> ignored_local_artifacts (must preserve!)
    (wt / ".gitignore").write_text(".env\nnode_modules/\n", encoding="utf-8")
    _git(wt, "add", ".gitignore")
    _git(wt, "commit", "-m", "add gitignore")
    _git(wt, "push", "-u", "origin", "slice1")
    (wt / ".env").write_text("SECRET=1\n", encoding="utf-8")
    r_ign = _run_cli(["gc", "--worktree-root", str(wt_root), "--json"], env=env)
    assert json.loads(r_ign.stdout)["worktrees"][0]["reason"] == "ignored_local_artifacts"
    assert (wt / ".env").exists()
    (wt / ".env").unlink()
    # Disposable cache ignored directory (node_modules/) does NOT block gc once other gates clear.
    (wt / "node_modules").mkdir()
    (wt / "node_modules" / "pkg.js").write_text("// cache\n", encoding="utf-8")

    # 5. Live unarchived Paseo agent -> live_agent
    paseo_agents_file.write_text(
        json.dumps([{"id": "a1", "cwd": str(wt), "archived": False}]),
        encoding="utf-8",
    )
    r4 = _run_cli(["gc", "--worktree-root", str(wt_root), "--json"], env=env)
    assert json.loads(r4.stdout)["worktrees"][0]["reason"] == "live_agent"
    paseo_agents_file.write_text(
        json.dumps([{"id": "a1", "cwd": str(wt), "archived": True}]),
        encoding="utf-8",
    )

    # 6. Active ade_claim -> active_claim
    claims_dir = tmp_path / "ade-state" / "claims"
    claims_dir.mkdir(parents=True)
    claim_file = claims_dir / "claim1.json"
    claim_file.write_text(
        json.dumps({
            "v": 1,
            "id": "claim1",
            "path": os.path.realpath(wt),
            "branch": "slice1",
            "state": "active",
            "owner": {"agent": "a1"},
        }),
        encoding="utf-8",
    )
    r5 = _run_cli(["gc", "--worktree-root", str(wt_root), "--json"], env=env)
    assert json.loads(r5.stdout)["worktrees"][0]["reason"] == "active_claim"
    claim_file.unlink()

    # 7. All 5 gates pass -> dry-run reports would_prune, real gc prunes!
    r6 = _run_cli(["gc", "--worktree-root", str(wt_root), "--dry-run", "--json"], env=env)
    assert json.loads(r6.stdout)["worktrees"][0]["action"] == "would_prune"
    assert wt.exists()

    r7 = _run_cli(["gc", "--worktree-root", str(wt_root), "--json"], env=env)
    assert json.loads(r7.stdout)["worktrees"][0]["action"] == "pruned"
    assert not wt.exists()


def test_check_repo_exit_codes(tmp_path: Path):
    env = _make_env(tmp_path)

    # Missing dir -> exit 2
    r_miss = _run_cli(["check-repo", "--repo", str(tmp_path / "nope")], env=env)
    assert r_miss.returncode == 2

    # Dir without .ade/fleet.toml -> exit 0 with note
    repo = tmp_path / "proj"
    repo.mkdir()
    r_abs = _run_cli(["check-repo", "--repo", str(repo), "--json"], env=env)
    assert r_abs.returncode == 0
    assert json.loads(r_abs.stdout)["present"] is False

    # Valid .ade/fleet.toml -> exit 0
    (repo / ".ade").mkdir()
    (repo / ".ade" / "fleet.toml").write_text('schema = 1\nbuild_os = "any"\n', encoding="utf-8")
    r_ok = _run_cli(["check-repo", "--repo", str(repo), "--json"], env=env)
    assert r_ok.returncode == 0
    assert json.loads(r_ok.stdout)["present"] is True

    # Invalid .ade/fleet.toml -> exit 1
    (repo / ".ade" / "fleet.toml").write_text('schema = 1\nunknown_key = 42\n', encoding="utf-8")
    r_bad = _run_cli(["check-repo", "--repo", str(repo), "--json"], env=env)
    assert r_bad.returncode == 1
    assert json.loads(r_bad.stdout)["ok"] is False


def test_interactive_set_aborts_on_double_cas_conflict_without_local_or_ssh_write(tmp_path: Path):
    import socket
    import tempfile
    import threading

    env = _make_env(tmp_path)
    state_dir = Path(env["ADE_FLEET_STATE_DIR"])
    with tempfile.TemporaryDirectory(prefix="af-", dir="/tmp") as sdir:
        sock_path = Path(sdir) / "c.sock"
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(sock_path))
        srv.listen(8)
        stop = threading.Event()

        def _serve() -> None:
            srv.settimeout(0.2)
            while not stop.is_set():
                try:
                    conn, _ = srv.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                with conn:
                    data = conn.recv(65536).decode("utf-8").strip()
                    if not data:
                        continue
                    req = json.loads(data)
                    if req.get("command") == "fleet state get":
                        resp = {
                            "ok": True,
                            "result": {
                                "seq": 5,
                                "record": {
                                    "schema_version": 1,
                                    "interactive_host": "bigmac",
                                    "previous_host": "none",
                                    "nats_seq": 5,
                                    "hlc_ms": 1000,
                                    "writer_host": "bigmac",
                                    "updated_at": "2026-12-06T14:00:00Z",
                                    "updated_by": "djbclark@bigmac",
                                    "reason": "init",
                                },
                            },
                        }
                    else:
                        resp = {"ok": False, "error": {"code": "CAS_CONFLICT"}}
                    conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
            srv.close()

        t = threading.Thread(target=_serve, daemon=True)
        t.start()
        try:
            env["ADE_FLEET_COORD_SOCK"] = str(sock_path)
            r = _run_cli(["interactive", "set", "mac", "--no-thaw", "--json"], env=env)
        finally:
            stop.set()
            t.join(timeout=2)
    assert r.returncode == 1
    out = json.loads(r.stdout)
    assert out["ok"] is False and out["error"] == "cas_conflict"
    assert not (state_dir / "interactive-host.json").exists()


def test_frontier_migrate_cli_refuses_held_and_migrates_via_coord_sock(tmp_path: Path):
    import socket
    import tempfile
    import threading

    env = _make_env(tmp_path)
    ledger = tmp_path / "frontier-reservations.json"

    # 1. Missing local ledger -> exit 0 already_clean
    r0 = _run_cli(["frontier", "migrate", "--ledger", str(ledger), "--json"], env=env)
    assert r0.returncode == 0, r0.stderr
    assert json.loads(r0.stdout)["status"] == "already_clean"

    # 2. Local ledger with active held row -> exit 75 refused fail-closed
    ledger.write_text(
        json.dumps({
            "schema": 1,
            "r": [{
                "id": "fr-held-1",
                "kind": "frontier",
                "pool": "claude",
                "holder": "11111111-1111-4111-8111-111111111111",
                "state": "held",
                "repo": "djbclark-ade",
                "slice": "s1",
                "estimate_pct": 8.0,
                "created": 1_700_000_000.0,
                "until": 1_700_003_600.0,
                "consumers": [],
            }],
        }),
        encoding="utf-8",
    )
    os.chmod(ledger, 0o600)
    r_held = _run_cli(["frontier", "migrate", "--ledger", str(ledger), "--json"], env=env)
    assert r_held.returncode == 75
    assert json.loads(r_held.stdout)["status"] == "refused"
    assert ledger.exists()

    # 3. Local ledger with only reconciled_at watermarks -> migrates cleanly via coord.sock CAS
    ledger.write_text(
        json.dumps({"schema": 1, "r": [], "reconciled_at": {"claude": 1_700_000_500.0}}),
        encoding="utf-8",
    )
    stored: dict[str, object] = {"seq": 1, "record": {"schema": 1, "r": [], "reconciled_at": {"claude": 1_700_000_100.0}}}
    with tempfile.TemporaryDirectory(prefix="afm-", dir="/tmp") as sdir:
        os.chmod(sdir, 0o700)
        manifest = tmp_path / "generation.json"
        manifest.write_text(json.dumps({"generation": "g1", "reconciled": True}), encoding="utf-8")
        cfg_file = tmp_path / "coord-config.json"
        cfg_file.write_text(
            json.dumps({
                "state_dir": sdir,
                "generation_manifest": str(manifest),
                "generation": "g1",
                "identity": {"host": "bigmac", "server": "srv_BIGMAC"},
                "roles": {},
                "claims": {},
                "aliases": {},
                "assignments": {},
            }),
            encoding="utf-8",
        )
        marker = tmp_path / "coord-marker.json"
        marker.write_text(json.dumps({"config": str(cfg_file)}), encoding="utf-8")

        sock_path = Path(sdir) / "coord.sock"
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(sock_path))
        srv.listen(8)
        stop = threading.Event()

        def _serve() -> None:
            srv.settimeout(0.2)
            while not stop.is_set():
                try:
                    conn, _ = srv.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                with conn:
                    data = conn.recv(65536).decode("utf-8").strip()
                    if not data:
                        continue
                    req = json.loads(data)
                    if req.get("command") == "fleet state get":
                        resp = {"ok": True, "result": {"seq": stored["seq"], "record": stored["record"]}}
                    elif req.get("command") == "fleet state cas":
                        stored["seq"] = int(stored["seq"]) + 1  # type: ignore[arg-type]
                        stored["record"] = req["input"]["record"]
                        resp = {"ok": True, "result": {"seq": stored["seq"]}}
                    else:
                        resp = {"ok": False, "error": {"code": "UNKNOWN"}}
                    conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
            srv.close()

        t = threading.Thread(target=_serve, daemon=True)
        t.start()
        try:
            env["ADE_COORD_CONFIG"] = str(cfg_file)
            env["ADE_COORD_ENROLLMENT_MARKER"] = str(marker)
            r_dry = _run_cli(["frontier", "migrate", "--ledger", str(ledger), "--dry-run", "--json"], env=env)
            assert r_dry.returncode == 0, r_dry.stderr
            assert json.loads(r_dry.stdout)["status"] == "dry_run"
            assert ledger.exists()

            r_mig = _run_cli(["frontier", "migrate", "--ledger", str(ledger), "--json"], env=env)
            assert r_mig.returncode == 0, r_mig.stderr
            mig = json.loads(r_mig.stdout)
            assert mig["status"] == "migrated"
            assert mig["nats_seq"] == 2
            assert mig["merged_watermarks"] == {"claude": 1_700_000_500.0}
            assert not ledger.exists()
            assert Path(mig["archived_local_path"]).is_file()
        finally:
            stop.set()
            t.join(timeout=2)


def test_status_versions_view_json_and_table_with_legacy_beacons(tmp_path: Path):
    lw_dir = tmp_path / "lw-state"
    lw_dir.mkdir(parents=True, mode=0o700)
    (lw_dir / "beacon.json").write_text(
        json.dumps({
            "host": "bigmac",
            "ts": _now_iso(),
            "admit_workers_ok": True,
            "admit_builds_ok": True,
            "ade_update": {
                "ade_head": "97835eda1234567890abcdef1234567890abcdef",
                "ops_heads": {
                    "site-public-djbclark": "6b0c8801234567890abcdef1234567890abcdef0",
                    "stayturgid": "1111222233334444555566667777888899990000",
                },
                "paseo": {
                    "version": "0.21.1",
                    "fork_build": "djbclark fork 13",
                    "running_store_path_matches": None,
                },
                "tools": {"claude": "2.1.345", "codex": "0.176.0", "aiuse": "5.11.0"},
                "privileged": {
                    "sudo-secretspec": {"version": "0.21.1-sudo.15", "pin_ok": True},
                    "sudo-ask": {"version": "1.2.0", "pin_ok": None},
                },
                "last_run": {
                    "ts": "2026-12-18T05:15:00Z",
                    "outcome": "applied",
                    "target_commit": "97835eda1234567890abcdef1234567890abcdef",
                },
                "hold": None,
            },
        }),
        encoding="utf-8",
    )

    beacons_dir = tmp_path / "fleet-state" / "beacons"
    beacons_dir.mkdir(parents=True, mode=0o700)
    vps_beacon = beacons_dir / "vps-hub.json"
    vps_beacon.write_text(
        json.dumps({
            "host": "vps-hub",
            "ts": _now_iso(),
            "admit_workers_ok": True,
            "admit_builds_ok": True,
            "ade_update": {
                "ade_head": "deadbeef1234567890abcdef1234567890abcdef",
                "ops_heads": {"site-public-djbclark": "6b0c8801234567890abcdef1234567890abcdef0"},
                "paseo": {
                    "version": "0.21.1",
                    "fork_build": "djbclark fork 13",
                    "running_store_path_matches": False,
                },
                "tools": {"claude": "2.1.345", "aiuse": "5.10.0"},
                "privileged": {
                    "sudo-secretspec": {"version": "0.21.1-sudo.14", "pin_ok": False},
                },
                "last_run": {
                    "ts": "2026-12-18T04:30:00Z",
                    "outcome": "deferred",
                    "target_commit": None,
                },
                "hold": "rollback: broken hook",
            },
        }),
        encoding="utf-8",
    )
    os.chmod(vps_beacon, 0o600)

    # Legacy beacon for mac: has no ade_update key at all
    mac_beacon = beacons_dir / "mac.json"
    mac_beacon.write_text(
        json.dumps({
            "host": "mac",
            "ts": _now_iso(),
            "admit_workers_ok": True,
            "admit_builds_ok": True,
        }),
        encoding="utf-8",
    )
    os.chmod(mac_beacon, 0o600)

    env = _make_env(tmp_path)

    # Both `status versions --json` and `status --versions --json` work identically
    for argv in (["status", "versions", "--json"], ["status", "--versions", "--json"]):
        res = _run_cli(argv, env=env)
        assert res.returncode == 0, res.stderr
        data = json.loads(res.stdout)
        assert data["view"] == "versions"
        by_host = {h["host"]: h for h in data["hosts"]}
        assert by_host["bigmac"]["ade_head"] == "97835eda1234567890abcdef1234567890abcdef"
        assert by_host["bigmac"]["tools"]["claude"] == "2.1.345"
        assert by_host["bigmac"]["privileged"]["sudo-secretspec"] == {"version": "0.21.1-sudo.15", "pin_ok": True}
        assert by_host["vps-hub"]["paseo"]["running_store_path_matches"] is False
        assert by_host["vps-hub"]["hold"] == "rollback: broken hook"
        assert by_host["vps-hub"]["privileged"]["sudo-secretspec"]["pin_ok"] is False
        assert by_host["mac"]["ade_update"] is None
        assert by_host["mac"]["ade_head"] is None
        assert by_host["mac"]["tools"] == {}
        assert by_host["dann"]["role"] == "EXCLUDED"
        assert by_host["dann"]["ade_update"] is None

    # Human-readable table for both invocations
    for argv in (["status", "versions"], ["status", "--versions"]):
        tbl = _run_cli(argv, env=env)
        assert tbl.returncode == 0, tbl.stderr
        out = tbl.stdout
        assert "HOST" in out and "ADE_HEAD" in out and "PASEO" in out and "PRIVILEGED" in out and "HOLD" in out
        assert "97835eda" in out
        assert "site-public:6b0c880" in out
        assert "!store" in out
        assert "sudo-secretspec=0.21.1-sudo.14(drift)" in out
        assert "rollback: broken hook" in out

    # Regular status --json stays backward-compatible and includes ade_update
    reg = _run_cli(["status", "--json"], env=env)
    assert reg.returncode == 0, reg.stderr
    reg_by = {h["host"]: h for h in json.loads(reg.stdout)["hosts"]}
    assert reg_by["bigmac"]["admit"] == "ok"
    assert reg_by["bigmac"]["ade_update"]["ade_head"] == "97835eda1234567890abcdef1234567890abcdef"
    assert reg_by["mac"]["ade_update"] is None



def test_status_versions_sanitizes_hostile_remote_ade_update(tmp_path: Path):
    """A remote `ade_update` block is untrusted display data (review of #1566, 2026-12-18)."""
    beacons_dir = tmp_path / "fleet-state" / "beacons"
    beacons_dir.mkdir(parents=True, mode=0o700)
    evil = "\x1b[2J\x1b]0;pwned\x07\x9b31m\u202e\u200b\u2028"
    hostile = beacons_dir / "vps-hub.json"
    hostile.write_text(
        json.dumps({
            "host": "vps-hub",
            "ts": _now_iso(),
            "admit_workers_ok": True,
            "admit_builds_ok": True,
            "ade_update": {
                "ade_head": "a" * 3_000,
                "ops_heads": {"site-public-djbclark": "b" * 40, "bad\x1b[2Jkey": "c" * 40},
                "paseo": {"version": "0.21.1" + evil, "fork_build": "fork" + evil * 20, "running_store_path_matches": True},
                "tools": {"claude": "2.1.345" + evil, "x" * 500: "1", "evil\x1b": "1"},
                "privileged": {"sudo-ask": {"version": "unknown" + evil, "pin_ok": None}},
                "last_run": {"ts": "2026-12-18T04:30:00Z" + evil, "outcome": "ok" + evil, "target_commit": "d" * 40},
                "hold": "hold" + evil + "z" * 5000,
                "unexpected": "x" * 3_000,
            },
        }),
        encoding="utf-8",
    )
    os.chmod(hostile, 0o600)
    # A second hostile host whose block is only oversize: refused, shown as `-`
    big = beacons_dir / "mac.json"
    big.write_text(
        json.dumps({
            "host": "mac", "ts": _now_iso(), "admit_workers_ok": True, "admit_builds_ok": True,
            "ade_update": {"hold": "y" * 200_000, "ade_head": "e" * 40},
        }),
        encoding="utf-8",
    )
    os.chmod(big, 0o600)

    env = _make_env(tmp_path)
    tbl = _run_cli(["status", "versions"], env=env)
    assert tbl.returncode == 0, tbl.stderr
    out = tbl.stdout
    for bad in ("\x1b", "\x07", "\x9b", "\u202e", "\u200b", "\u2028"):
        assert bad not in out
    assert max(len(line) for line in out.splitlines()) < 400
    assert "unexpected" not in out

    res = _run_cli(["status", "versions", "--json"], env=env)
    assert res.returncode == 0, res.stderr
    data = {h["host"]: h for h in json.loads(res.stdout)["hosts"]}
    upd = data["vps-hub"]["ade_update"]
    assert set(upd) == {"ade_head", "ops_heads", "paseo", "tools", "privileged", "last_run", "hold"}
    assert upd["ade_head"] is None  # not a 7-40 hex sha
    assert upd["ops_heads"] == {"site-public-djbclark": "b" * 40}
    assert len(upd["hold"]) <= 120
    assert len(json.dumps(upd).encode("utf-8")) < 2048
    assert all(len(k) <= 32 for k in upd["tools"])
    assert not any(c in json.dumps(upd, ensure_ascii=False) for c in ("\x1b", "\u202e", "\u200b"))
    assert data["mac"]["ade_update"] is None
