"""Tests for Phase 1B-3b remote worker launch & archive orchestration in ade-worker-run."""
from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
BIN = ROOT / "bin"
if str(BIN) not in sys.path:
    sys.path.insert(0, str(BIN))

import ade_fleet_worker_run as fwr  # noqa: E402


def _git(cwd: Path, *args: str) -> str:
    r = subprocess.run(["git", "-C", str(cwd), *args], capture_output=True, text=True, check=True)
    return r.stdout.strip()


def _init_repo_with_remotes(tmp_path: Path) -> tuple[Path, Path, Path, str]:
    origin = tmp_path / "origin.git"
    fork = tmp_path / "fork.git"
    _git(tmp_path, "init", "--bare", str(origin))
    _git(tmp_path, "init", "--bare", str(fork))
    repo = tmp_path / "demo-repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "user.name", "Test")
    (repo / "README.md").write_text("hello\n", encoding="utf-8")
    _git(repo, "add", "README.md")
    _git(repo, "commit", "-m", "init")
    _git(repo, "remote", "add", "origin", str(origin))
    _git(repo, "remote", "add", "myfork", str(fork))
    _git(repo, "push", "origin", "main")
    sha = _git(repo, "rev-parse", "HEAD")
    return repo, origin, fork, sha


def _write_fleet_overlay(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        """[fleet]
enabled = true
default_interactive = "bigmac"

[[fleet.host]]
name = "bigmac"
server_id = "srv_bigmac"
os = "macos"
arch = "arm64"
ssh_alias = "bigmac"
eligible_workers = true
interactive_candidate = true

[[fleet.host]]
name = "vps-hub"
server_id = "srv_vps"
os = "linux"
arch = "x86_64"
ssh_alias = "vps-hub"
eligible_workers = true
interactive_candidate = false
""",
        encoding="utf-8",
    )


def test_scan_brief_local_paths_detects_external_files_and_ignores_repo_and_labels(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    in_repo = repo / "src.py"
    in_repo.write_text("x = 1\n", encoding="utf-8")

    sibling = tmp_path / "repo-other-wt"
    sibling.mkdir()
    sib_file = sibling / "notes.md"
    sib_file.write_text("draft\n", encoding="utf-8")

    rep_file = tmp_path / "reports" / "s-report.md"
    rep_file.parent.mkdir()
    rep_file.write_text("STATUS: working\n", encoding="utf-8")

    # 1. Only repo file + labelled report + non-existent path -> empty (safe for remote!).
    brief_clean = f"Edit {in_repo}. Do not touch /nonexistent/example/file.txt. Report: {rep_file}"
    assert fwr.scan_brief_local_paths(brief_clean, allowed_roots=[repo], labelled_paths={str(rep_file)}) == []

    # 2. References existing sibling worktree file -> detected for auto-pinning to local!
    brief_local = f"Compare {in_repo} against {sib_file}."
    hits = fwr.scan_brief_local_paths(brief_local, allowed_roots=[repo], labelled_paths={str(rep_file)})
    assert hits == [str(sib_file)]


def test_verify_git_remote_ready_refuses_dirty_and_unpushed_and_accepts_fork_push_remote(tmp_path: Path) -> None:
    repo, _origin, fork, _sha = _init_repo_with_remotes(tmp_path)

    # Clean + pushed to origin -> passes.
    meta = fwr.verify_git_remote_ready(str(repo))
    assert meta["reachable_on"] == "origin"

    # Dirty tracked file -> refused.
    (repo / "README.md").write_text("dirty\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="uncommitted tracked edits"):
        fwr.verify_git_remote_ready(str(repo))

    # Commit locally without pushing -> refused!
    _git(repo, "add", "README.md")
    _git(repo, "commit", "-m", "local-only")
    with pytest.raises(RuntimeError, match="not reachable"):
        fwr.verify_git_remote_ready(str(repo))

    # Push ONLY to fork configured via branch.main.pushRemote -> passes!
    _git(repo, "config", "branch.main.pushRemote", "myfork")
    _git(repo, "push", "myfork", "main")
    meta2 = fwr.verify_git_remote_ready(str(repo))
    assert meta2["reachable_on"] == "myfork"
    assert meta2["push_remote_name"] == "myfork"
    assert meta2["push_remote_url"] == str(fork)


def test_remote_launch_and_archive_end_to_end_via_sh_c_ssh_stub(tmp_path: Path) -> None:
    repo, _origin, _fork, sha = _init_repo_with_remotes(tmp_path)
    overlay = tmp_path / "fleet.toml"
    _write_fleet_overlay(overlay)

    fake_remote_bin = tmp_path / "remote-bin"
    fake_remote_bin.mkdir()
    log_file = tmp_path / "remote-calls.jsonl"
    brief_capture = tmp_path / "captured-remote-brief.txt"

    # Stub target load-watch (admit + release)
    lw_stub = fake_remote_bin / "load-watch"
    lw_stub.write_text(
        f"""#!/usr/bin/env python3
import json, sys
with open({str(log_file)!r}, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(["load-watch", *sys.argv[1:]]) + "\\n")
if sys.argv[1] == "admit":
    print(json.dumps({{"ok": True, "reservation": "res-remote-42"}}))
elif sys.argv[1] == "release":
    print(json.dumps({{"ok": True}}))
""",
        encoding="utf-8",
    )
    os.chmod(lw_stub, 0o755)

    # Stub target ade-remote-worktree
    rwt_stub = fake_remote_bin / "ade-remote-worktree"
    rwt_stub.write_text(
        f"""#!/usr/bin/env python3
import json, sys
with open({str(log_file)!r}, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(["ade-remote-worktree", *sys.argv[1:]]) + "\\n")
print(json.dumps({{
    "ok": True,
    "repo_path": "/home/djbclark/src/demo-repo",
    "worktree_path": "/home/djbclark/src/demo-repo-slice-a-wt",
    "branch": "slice-a",
    "base_sha": {sha!r},
    "claim_id": "clm-remote-1",
}}))
""",
        encoding="utf-8",
    )
    os.chmod(rwt_stub, 0o755)

    # Stub target ade-worker-run (handles both launch with stdin brief AND archive-window)
    awr_stub = fake_remote_bin / "ade-worker-run"
    awr_stub.write_text(
        f"""#!/usr/bin/env python3
import json, sys
with open({str(log_file)!r}, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(["ade-worker-run", *sys.argv[1:]]) + "\\n")
if sys.argv[1:2] == ["archive-window"]:
    print(json.dumps({{"archived": True, "workspaceId": "wks_rem1", "windowName": "WORKERS demo-repo", "blockers": []}}))
    sys.exit(0)
stdin_brief = sys.stdin.read()
with open({str(brief_capture)!r}, "w", encoding="utf-8") as fh:
    fh.write(stdin_brief)
print(json.dumps({{
    "agentId": "22222222-2222-4222-8222-222222222222",
    "workspaceId": "wks_rem1",
    "windowName": "WORKERS demo-repo",
    "tabName": "worker slice-a [wt: demo-repo-slice-a-wt]",
    "reportPath": "/home/djbclark/.local/state/agent-reports/11111111-1111-4111-8111-111111111111/slice-a-report.md",
    "donePath": "/home/djbclark/.local/state/agent-reports/11111111-1111-4111-8111-111111111111/slice-a-report.md.done",
}}))
""",
        encoding="utf-8",
    )
    os.chmod(awr_stub, 0o755)

    # Faithful SSH simulator executing remote args through `/bin/sh -c`!
    fake_ssh = tmp_path / "fake-ssh"
    fake_ssh.write_text(
        """#!/usr/bin/env python3
import subprocess, sys
args = sys.argv[1:]
idx = args.index("--")
remote_cmd = " ".join(args[idx + 2:])
r = subprocess.run(["/bin/sh", "-c", remote_cmd])
sys.exit(r.returncode)
""",
        encoding="utf-8",
    )
    os.chmod(fake_ssh, 0o755)

    report_dir = tmp_path / "local-reports"
    lead_id = "11111111-1111-4111-8111-111111111111"
    env = {
        **os.environ,
        "PASEO_AGENT_ID": lead_id,
        "AGENT_FOOTER_REPORT_DIR": str(report_dir),
        "ADE_FLEET_OVERLAY": str(overlay),
        "ADE_FLEET_LOCAL_HOST": "bigmac",
        "ADE_FLEET_LOCAL_SERVER_ID": "srv_bigmac",
        "ADE_FLEET_SSH_BIN": str(fake_ssh),
        "ADE_FLEET_REMOTE_ADE_BIN": str(fake_remote_bin),
        "ADE_FLEET_NO_SPAWN_SYNC": "1",
    }

    r = subprocess.run(
        [
            sys.executable,
            str(BIN / "ade-worker-run"),
            "--lead",
            lead_id,
            "--slice",
            "slice-a",
            "--repo",
            "demo-repo",
            "--cwd",
            str(repo),
            "--target-host",
            "vps-hub",
            "--",
            "--provider",
            "codex/gpt-6.2-sol",
            "--no-wait",
            f"Work in {repo} and fix bug.\nReport: {report_dir}/{lead_id}/custom-report.md",
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert r.returncode == 0, f"stdout={r.stdout} stderr={r.stderr}"
    res = json.loads(r.stdout)
    assert res["host"] == "vps-hub"
    assert res["serverId"] == "srv_vps"
    assert res["agentId"] == "22222222-2222-4222-8222-222222222222"
    assert res["remoteWorktree"] == "/home/djbclark/src/demo-repo-slice-a-wt"
    assert res["reportPath"] == f"{report_dir}/{lead_id}/custom-report.md"

    # Sidecar must exist with mode 0600 and exact local/remote mapping!
    sidecar = Path(res["remoteSidecar"])
    assert sidecar.exists()
    assert (stat.S_IMODE(sidecar.stat().st_mode) & 0o077) == 0
    sc = json.loads(sidecar.read_text(encoding="utf-8"))
    assert sc["remote_report_path"].endswith("/slice-a-report.md")
    assert sc["local_report_path"] == res["reportPath"]

    # Remote brief must NOT carry lead-side Footer values or caller Report: label, and MUST rewrite repo path!
    sent_brief = brief_capture.read_text(encoding="utf-8")
    assert "Footer values:" not in sent_brief
    assert "custom-report.md" not in sent_brief
    assert "/home/djbclark/src/demo-repo-slice-a-wt" in sent_brief

    # Verify load-watch admit AND release both ran!
    calls = [json.loads(ln) for ln in log_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert any(c[0] == "load-watch" and c[1] == "admit" for c in calls)
    assert any(c[0] == "load-watch" and c[1] == "release" and c[2] == "res-remote-42" for c in calls)
    assert any(c[0] == "ade-worker-run" and "--on-behalf-of-lead" in c and "--lead-server-id" in c for c in calls)

    # Also test archive-window --target-host!
    ar = subprocess.run(
        [
            sys.executable,
            str(BIN / "ade-worker-run"),
            "archive-window",
            "--lead",
            lead_id,
            "--repo",
            "demo-repo",
            "--target-host",
            "vps-hub",
            "--idle-handled",
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert ar.returncode == 0, f"stderr={ar.stderr}"
    ares = json.loads(ar.stdout)
    assert ares["archived"] is True


def test_remote_frontier_claim_token_refused_without_on_behalf_and_lead_server_id(tmp_path: Path) -> None:
    lead_id = "11111111-1111-4111-8111-111111111111"
    r = subprocess.run(
        [
            sys.executable,
            str(BIN / "ade-worker-run"),
            "--lead",
            lead_id,
            "--slice",
            "f-slice",
            "--reservation",
            "res-1",
            "--remote-frontier-claim-token",
            "tok-abc",
            "--",
            "--provider",
            "claude",
            "--no-wait",
            "Review X",
        ],
        env={**os.environ, "PASEO_AGENT_ID": lead_id},
        capture_output=True,
        text=True,
        check=False,
    )
    assert r.returncode == 1
    assert "--on-behalf-of-lead" in r.stderr


def test_remote_launch_target_busy_returns_exit_75(tmp_path: Path) -> None:
    repo, _origin, _fork, _sha = _init_repo_with_remotes(tmp_path)
    overlay = tmp_path / "fleet.toml"
    _write_fleet_overlay(overlay)
    fake_remote_bin = tmp_path / "remote-bin"
    fake_remote_bin.mkdir()
    lw_stub = fake_remote_bin / "load-watch"
    lw_stub.write_text("#!/usr/bin/env python3\nimport sys\nprint('{\"ok\": false, \"refused\": [\"load\"]}')\nsys.exit(75)\n", encoding="utf-8")
    os.chmod(lw_stub, 0o755)
    fake_ssh = tmp_path / "fake-ssh"
    fake_ssh.write_text(
        "#!/usr/bin/env python3\nimport subprocess, sys\na = sys.argv[1:]\ni = a.index('--')\nsys.exit(subprocess.run(['/bin/sh', '-c', ' '.join(a[i+2:])]).returncode)\n",
        encoding="utf-8",
    )
    os.chmod(fake_ssh, 0o755)
    lead_id = "11111111-1111-4111-8111-111111111111"
    r = subprocess.run(
        [
            sys.executable,
            str(BIN / "ade-worker-run"),
            "--lead",
            lead_id,
            "--slice",
            "busy-slice",
            "--repo",
            "demo-repo",
            "--cwd",
            str(repo),
            "--target-host",
            "vps-hub",
            "--",
            "--provider",
            "codex/gpt-6.2-sol",
            "--no-wait",
            f"Check {repo}",
        ],
        env={
            **os.environ,
            "PASEO_AGENT_ID": lead_id,
            "AGENT_FOOTER_REPORT_DIR": str(tmp_path / "rep"),
            "ADE_FLEET_OVERLAY": str(overlay),
            "ADE_FLEET_LOCAL_HOST": "bigmac",
            "ADE_FLEET_SSH_BIN": str(fake_ssh),
            "ADE_FLEET_REMOTE_ADE_BIN": str(fake_remote_bin),
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert r.returncode == 75


def test_default_tilde_remote_bin_expands_remote_home_safely_in_sh_c(tmp_path: Path, monkeypatch) -> None:
    """Default '~/src/djbclark-ade/bin/...' must expand $HOME on the remote shell without unquoting args."""
    fake_home = tmp_path / "remote home"
    tool = fake_home / "src" / "djbclark-ade" / "bin" / "echo-arg"
    tool.parent.mkdir(parents=True)
    tool.write_text("#!/usr/bin/env python3\nimport json, sys\nprint(json.dumps(sys.argv[1:]))\n", encoding="utf-8")
    os.chmod(tool, 0o755)

    pwn = tmp_path / "pwned"
    cmd = fwr._format_remote_cmd(["~/src/djbclark-ade/bin/echo-arg", f"a; touch {pwn}", "--flag"])
    r = subprocess.run(["/bin/sh", "-c", cmd], env={**os.environ, "HOME": str(fake_home)}, capture_output=True, text=True, check=False)
    assert r.returncode == 0, f"cmd={cmd} stderr={r.stderr}"
    assert json.loads(r.stdout) == [f"a; touch {pwn}", "--flag"]
    assert not pwn.exists()


def test_remote_frontier_claim_verify_and_attach_integration(tmp_path: Path) -> None:
    """Exercise the exact ade_frontier_reservations kwargs used by ade_fleet_worker_run and ade-worker-run."""
    import ade_frontier_reservations as afr  # noqa: PLC0415

    ledger = tmp_path / "frontier.json"
    lead = "11111111-1111-4111-8111-111111111111"
    worker = "22222222-2222-4222-8222-222222222222"
    now = 1_700_000_000.0
    row = afr.reserve(
        pool="claude",
        holder=lead,
        peers=set(),
        cap=1,
        estimate_pct=15.0,
        origin_server_id="srv_bigmac",
        target_server_id="srv_vps",
        now=now,
        path=ledger,
    )
    claimed = afr.claim_launch(
        row["id"],
        claim_token="tok-remote-42",
        holder=None,
        allowed_holders={lead},
        peers={"claude"},
        origin_server_id="srv_bigmac",
        target_server_id="srv_vps",
        now=now + 1,
        path=ledger,
    )
    assert claimed["launch_claim"] == "tok-remote-42"
    verified = afr.verify_remote_claim(
        row["id"],
        claim_token="tok-remote-42",
        target_server_id="srv_vps",
        now=now + 2,
        path=ledger,
    )
    assert verified["id"] == row["id"]
    attached = afr.attach(
        row["id"],
        [f"srv_vps:{worker}"],
        claim_token="tok-remote-42",
        expected_target_server_id="srv_vps",
        now=now + 3,
        path=ledger,
    )
    assert attached is not None
    assert attached["consumers"] == [f"srv_vps:{worker}"]


def test_non_enrolled_remote_launch_fails_closed_when_sync_watcher_missing(
    tmp_path: Path, monkeypatch
) -> None:
    """Non-enrolled remote launch must refuse before SSH if ade-remote-sync is missing."""
    import pytest  # noqa: PLC0415

    repo, _origin, _fork, _sha = _init_repo_with_remotes(tmp_path)
    overlay = tmp_path / "fleet.toml"
    _write_fleet_overlay(overlay)
    monkeypatch.setenv("ADE_FLEET_OVERLAY", str(overlay))
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "bigmac")
    monkeypatch.delenv("ADE_FLEET_NO_SPAWN_SYNC", raising=False)
    fake_bin_dir = tmp_path / "empty-bin"
    fake_bin_dir.mkdir()
    monkeypatch.setattr(fwr, "__file__", str(fake_bin_dir / "ade_fleet_worker_run.py"))
    ssh_called = {"n": 0}

    def fail_ssh(*_a, **_kw):
        ssh_called["n"] += 1
        raise AssertionError("SSH must not be called when ade-remote-sync is missing")

    monkeypatch.setattr(fwr, "_ssh_run", fail_ssh)
    with pytest.raises(RuntimeError, match="ade-remote-sync"):
        fwr.launch_remote(
            target_host="vps-hub",
            force_remote=False,
            lead="11111111-1111-4111-8111-111111111111",
            slice_name="s1",
            repo="demo-repo",
            cwd=str(repo),
            worktree=None,
            primary_checkout=str(repo),
            placement="worker",
            window_middle=None,
            no_footer=False,
            mcp_list=[],
            paseo_flags=["--provider", "codex", "--no-wait"],
            brief=f"Check {repo}",
            labelled_paths=set(),
            report_patterns=(),
            done_patterns=(),
            local_report_info={"report": str(tmp_path / "r.md"), "done": str(tmp_path / "r.done")},
            report_generated=True,
            reserve_local_stub_fn=lambda _info: None,
            is_nats_enrolled=True,
            reservation_id=None,
            frontier_plan=None,
            frontier_modules_fn=None,
            frontier_recover_hint_fn=None,
            paseo_json_fn=None,
        )
    assert ssh_called["n"] == 0


def test_invalid_lead_host_and_server_id_rejected(tmp_path: Path) -> None:
    lead_id = "11111111-1111-4111-8111-111111111111"
    r = subprocess.run(
        [
            sys.executable,
            str(BIN / "ade-worker-run"),
            "--lead",
            lead_id,
            "--on-behalf-of-lead",
            "--lead-host",
            "bad host\ninjected",
            "--slice",
            "s1",
            "--",
            "--provider",
            "codex",
            "--no-wait",
            "Check repo",
        ],
        env={**os.environ, "PASEO_AGENT_ID": lead_id},
        capture_output=True,
        text=True,
        check=False,
    )
    assert r.returncode == 1
    assert "--lead-host" in r.stderr


def test_enrolled_remote_launch_spawns_sync_watcher_with_24h_timeout_and_preserves_mcp(
    tmp_path: Path, monkeypatch
) -> None:
    """Enrolled remote launches still spawn ade-remote-sync with --timeout 86400 and never double-apply --mcp."""
    repo, _origin, _fork, _sha = _init_repo_with_remotes(tmp_path)
    overlay = tmp_path / "fleet.toml"
    _write_fleet_overlay(overlay)
    monkeypatch.setenv("ADE_FLEET_OVERLAY", str(overlay))
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "bigmac")
    monkeypatch.delenv("ADE_FLEET_NO_SPAWN_SYNC", raising=False)

    ssh_calls: list[list[str]] = []

    def fake_ssh(_target: str, argv: list[str], **_kw):
        ssh_calls.append(list(argv))
        prog = Path(argv[0]).name
        if prog == "load-watch" and "admit" in argv:
            return subprocess.CompletedProcess(argv, 0, stdout=b'{"ok": true, "reservation": "lw-1"}\n', stderr=b"")
        if prog == "load-watch" and "release" in argv:
            return subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")
        if prog == "ade-remote-worktree":
            return subprocess.CompletedProcess(
                argv, 0,
                stdout=json.dumps({"ok": True, "repo_path": "/r/demo", "worktree_path": "/r/demo-wt", "branch": "b1"}).encode(),
                stderr=b"",
            )
        if prog == "ade-worker-run":
            return subprocess.CompletedProcess(
                argv, 0,
                stdout=json.dumps({
                    "agentId": "22222222-2222-4222-8222-222222222222",
                    "workspaceId": "wks_rem",
                    "reportPath": "/r/rep.md",
                    "donePath": "/r/rep.done",
                }).encode(),
                stderr=b"",
            )
        raise AssertionError(f"unexpected ssh argv: {argv}")

    spawned: list[list[str]] = []

    def fake_spawn(argv):
        spawned.append(list(argv))
        return None

    monkeypatch.setattr(fwr, "_ssh_run", fake_ssh)
    monkeypatch.setattr(fwr, "_spawn_sync_watcher", fake_spawn)
    local_rep = tmp_path / "local-rep.md"
    local_done = tmp_path / "local-rep.done"
    rc, out = fwr.launch_remote(
        target_host="vps-hub",
        force_remote=False,
        lead="11111111-1111-4111-8111-111111111111",
        slice_name="s1",
        repo="demo-repo",
        cwd=str(repo),
        worktree=None,
        primary_checkout=str(repo),
        placement="worker",
        window_middle=None,
        no_footer=False,
        mcp_list=["firecrawl"],
        paseo_flags=["--provider", "claude", "--no-wait"],
        brief=f"Check {repo}",
        labelled_paths=set(),
        report_patterns=(),
        done_patterns=(),
        local_report_info={"report": str(local_rep), "done": str(local_done)},
        report_generated=True,
        reserve_local_stub_fn=lambda _info: None,
        is_nats_enrolled=True,
        reservation_id=None,
        frontier_plan=None,
        frontier_modules_fn=None,
        frontier_recover_hint_fn=None,
        paseo_json_fn=None,
    )
    assert rc == 0 and out is not None
    remote_run_argv = next(a for a in ssh_calls if Path(a[0]).name == "ade-worker-run")
    assert "--defer-wake-to-sync" in remote_run_argv
    assert "--mcp" in remote_run_argv and "firecrawl" in remote_run_argv
    assert "--provider" in remote_run_argv and "claude" in remote_run_argv
    assert len(spawned) == 1
    assert "--timeout" in spawned[0] and "86400" in spawned[0]
    assert "--notify-lead" in spawned[0]


def test_remote_ssh_timeout_unclaims_pre_spawn_and_preserves_post_spawn(tmp_path: Path, monkeypatch) -> None:
    """Pre-spawn SSH TimeoutExpired releases launch_claim; post-spawn TimeoutExpired keeps it with recovery hint."""
    import types  # noqa: PLC0415
    import pytest  # noqa: PLC0415

    repo, _origin, _fork, _sha = _init_repo_with_remotes(tmp_path)
    overlay = tmp_path / "fleet.toml"
    _write_fleet_overlay(overlay)
    monkeypatch.setenv("ADE_FLEET_OVERLAY", str(overlay))
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "bigmac")
    monkeypatch.setenv("ADE_FLEET_NO_SPAWN_SYNC", "1")

    events: list[str] = []

    class FakeLed:
        def claim_launch(self, rid, **kw):
            events.append(f"claim:{rid}")
            return {"id": rid, "holder": "11111111-1111-4111-8111-111111111111"}

        def unclaim_launch(self, rid, **kw):
            events.append(f"unclaim:{rid}")
            return True

    plan = types.SimpleNamespace(
        reservation_id="fr-99",
        allowed_holders={"11111111-1111-4111-8111-111111111111"},
        peers=set(),
    )

    # Case 1: Pre-spawn worktree provisioning timeout -> MUST unclaim!
    def ssh_pre_timeout(_target: str, argv: list[str], **_kw):
        prog = Path(argv[0]).name
        if prog == "load-watch" and "admit" in argv:
            return subprocess.CompletedProcess(argv, 0, stdout=b'{"ok": true, "reservation": "lw-1"}\n', stderr=b"")
        if prog == "load-watch" and "release" in argv:
            return subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")
        if prog == "ade-remote-worktree":
            raise subprocess.TimeoutExpired(argv, 120.0)
        raise AssertionError(argv)

    monkeypatch.setattr(fwr, "_ssh_run", ssh_pre_timeout)
    with pytest.raises(RuntimeError, match="SSH error"):
        fwr.launch_remote(
            target_host="vps-hub",
            force_remote=False,
            lead="11111111-1111-4111-8111-111111111111",
            slice_name="s1",
            repo="demo-repo",
            cwd=str(repo),
            worktree=None,
            primary_checkout=str(repo),
            placement="worker",
            window_middle=None,
            no_footer=False,
            mcp_list=[],
            paseo_flags=["--provider", "claude", "--no-wait"],
            brief=f"Check {repo}",
            labelled_paths=set(),
            report_patterns=(),
            done_patterns=(),
            local_report_info=None,
            report_generated=False,
            reserve_local_stub_fn=lambda _info: None,
            is_nats_enrolled=False,
            reservation_id="fr-99",
            frontier_plan=plan,
            frontier_modules_fn=lambda: (FakeLed(), None),
            frontier_recover_hint_fn=lambda rid, h: f"recover {rid} --holder {h}",
            paseo_json_fn=lambda _a: {"serverId": "srv_bigmac"},
        )
    assert events == ["claim:fr-99", "unclaim:fr-99"]

    # Case 2: Post-spawn ade-worker-run timeout -> MUST NOT unclaim, MUST include recovery hint!
    events.clear()

    def ssh_post_timeout(_target: str, argv: list[str], **_kw):
        prog = Path(argv[0]).name
        if prog == "load-watch" and "admit" in argv:
            return subprocess.CompletedProcess(argv, 0, stdout=b'{"ok": true, "reservation": "lw-2"}\n', stderr=b"")
        if prog == "load-watch" and "release" in argv:
            return subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")
        if prog == "ade-remote-worktree":
            return subprocess.CompletedProcess(
                argv, 0,
                stdout=json.dumps({"ok": True, "repo_path": "/r/demo", "worktree_path": "/r/demo-wt", "branch": "b1"}).encode(),
                stderr=b"",
            )
        if prog == "ade-worker-run":
            raise subprocess.TimeoutExpired(argv, 330.0)
        raise AssertionError(argv)

    monkeypatch.setattr(fwr, "_ssh_run", ssh_post_timeout)
    with pytest.raises(RuntimeError, match="recover fr-99 --holder"):
        fwr.launch_remote(
            target_host="vps-hub",
            force_remote=False,
            lead="11111111-1111-4111-8111-111111111111",
            slice_name="s1",
            repo="demo-repo",
            cwd=str(repo),
            worktree=None,
            primary_checkout=str(repo),
            placement="worker",
            window_middle=None,
            no_footer=False,
            mcp_list=[],
            paseo_flags=["--provider", "claude", "--no-wait"],
            brief=f"Check {repo}",
            labelled_paths=set(),
            report_patterns=(),
            done_patterns=(),
            local_report_info=None,
            report_generated=False,
            reserve_local_stub_fn=lambda _info: None,
            is_nats_enrolled=False,
            reservation_id="fr-99",
            frontier_plan=plan,
            frontier_modules_fn=lambda: (FakeLed(), None),
            frontier_recover_hint_fn=lambda rid, h: f"recover {rid} --holder {h}",
            paseo_json_fn=lambda _a: {"serverId": "srv_bigmac"},
        )
    assert events == ["claim:fr-99"]

    # Boundary-safe path rewrite must not corrupt sibling directories like /x/repo-other-wt.
    rewritten = fwr.rewrite_brief_for_remote(
        "Edit /x/repo/a.py and do not touch /x/repo-other-wt/b.py",
        local_paths_to_replace=["/x/repo"],
        remote_worktree="/remote/wt",
        caller_os="macos",
        target_os="macos",
    )
    assert "/remote/wt/a.py" in rewritten
    assert "/x/repo-other-wt/b.py" in rewritten




