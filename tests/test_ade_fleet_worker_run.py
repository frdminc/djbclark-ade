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


def test_validated_home_absent_fallback_and_fail_closed_invalid_values(tmp_path: Path, monkeypatch) -> None:
    valid_dir = tmp_path / "my home"
    valid_dir.mkdir()

    # Valid absolute path with interior space is accepted when HOME is present.
    assert fwr._validated_home({"HOME": str(valid_dir)}) == valid_dir

    # Strictly when "HOME" is absent, fall back to validated Path.home().
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: valid_dir))
    assert fwr._validated_home({}) == valid_dir

    # Invalid Path.home() fallback still fails closed when "HOME" is absent.
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: Path("relative/home")))
    with pytest.raises(ValueError, match="HOME"):
        fwr._validated_home({})

    # Present-but-invalid HOME must never fall back to Path.home().
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: valid_dir))
    bad_homes: list[object] = [
        "",
        None,
        "   ",
        f" {valid_dir}",
        f"{valid_dir} ",
        "relative/path",
        "~",
        "~/sub",
        f"{valid_dir}\x00x",
        f"{valid_dir}\nx",
        f"{valid_dir}\rx",
        f"{valid_dir}\tx",
        f"{valid_dir}\u200bx",
        f"{valid_dir}\ud800x",
        f"{valid_dir}\u2028x",
        f"{valid_dir}\u2029x",
        f"{valid_dir}/../escape",
    ]
    for bad in bad_homes:
        with pytest.raises(ValueError, match="HOME"):
            fwr._validated_home({"HOME": bad})

    # scan_brief_local_paths uses _validated_home() when home=None.
    monkeypatch.setenv("HOME", "relative/bad")
    with pytest.raises(ValueError, match="HOME"):
        fwr.scan_brief_local_paths("check ~/foo", allowed_roots=[])


def test_open_dir_nofollow_traversal_symlink_and_macos_alias_checks(tmp_path: Path, monkeypatch) -> None:
    real_dir = tmp_path / "real"
    real_dir.mkdir()
    link_dir = tmp_path / "link"
    link_dir.symlink_to(real_dir)

    with pytest.raises(RuntimeError, match=r"\.\."):
        fwr._open_dir_nofollow(real_dir / ".." / "real")

    with pytest.raises(RuntimeError, match="invalid"):
        fwr._open_dir_nofollow(Path(f"{real_dir}\x00bad"))

    with pytest.raises(RuntimeError, match="symlink"):
        fwr._open_dir_nofollow(link_dir / "sub", create=True)

    # Simulate macOS root-owned /var -> private/var alias verification via dir_fd.
    opened: list[tuple[str, int | None, int]] = []
    closed: list[int] = []
    fd_roles = {10: "root", 11: "private", 12: "var", 13: "sub"}
    next_fd = {"v": 10}

    def fake_open(name: str, flags: int, dir_fd: int | None = None):
        if name == "/" and dir_fd is None:
            opened.append((name, dir_fd, 10))
            return 10
        if dir_fd == 10 and name == "var":
            raise OSError(40, "Too many levels of symbolic links")
        if dir_fd == 10 and name == "private":
            opened.append((name, dir_fd, 11))
            return 11
        if dir_fd == 11 and name == "var":
            opened.append((name, dir_fd, 12))
            return 12
        if dir_fd == 12 and name == "sub":
            next_fd["v"] = 13
            opened.append((name, dir_fd, 13))
            return 13
        raise AssertionError((name, dir_fd))

    st_state = {"priv_uid": 0, "priv_mode": stat.S_IFDIR | 0o755, "var_uid": 0, "var_mode": stat.S_IFDIR | 0o755, "lnk_uid": 0, "lnk_target": "private/var"}

    def fake_lstat(name: str, dir_fd: int | None = None):
        assert (name, dir_fd) == ("var", 10)
        return os.stat_result((stat.S_IFLNK | 0o777, 1, 1, 1, st_state["lnk_uid"], 0, 0, 0, 0, 0))

    def fake_readlink(name: str, dir_fd: int | None = None):
        assert (name, dir_fd) == ("var", 10)
        return st_state["lnk_target"]

    real_fstat = os.fstat
    real_close = os.close

    def fake_fstat(fd: int):
        if fd not in fd_roles:
            return real_fstat(fd)
        role = fd_roles[fd]
        if role == "private":
            return os.stat_result((st_state["priv_mode"], 2, 1, 1, st_state["priv_uid"], 0, 0, 0, 0, 0))
        if role == "var":
            return os.stat_result((st_state["var_mode"], 3, 1, 1, st_state["var_uid"], 0, 0, 0, 0, 0))
        return os.stat_result((stat.S_IFDIR | 0o755, 4, 1, 1, 0, 0, 0, 0, 0, 0))

    def fake_close(fd: int):
        if fd not in fd_roles:
            real_close(fd)
            return
        closed.append(fd)

    monkeypatch.setattr(fwr.sys, "platform", "darwin")
    monkeypatch.setattr(fwr.os, "open", fake_open)
    monkeypatch.setattr(fwr.os, "lstat", fake_lstat)
    monkeypatch.setattr(fwr.os, "readlink", fake_readlink)
    monkeypatch.setattr(fwr.os, "fstat", fake_fstat)
    monkeypatch.setattr(fwr.os, "close", fake_close)

    # Valid macOS /var -> private/var succeeds and closes intermediate fds.
    res_fd = fwr._open_dir_nofollow(Path("/var/sub"))
    assert res_fd == 13
    assert set(closed) == {10, 11, 12}

    # Non-root /private fails closed and closes opened fds.
    closed.clear()
    st_state["priv_uid"] = 501
    with pytest.raises(RuntimeError, match="/private"):
        fwr._open_dir_nofollow(Path("/var/sub"))
    assert 11 in closed and 10 in closed

    # Non-dir or non-root /private/var fails closed and closes both fds.
    closed.clear()
    st_state["priv_uid"] = 0
    st_state["var_uid"] = 501
    with pytest.raises(RuntimeError, match="/private/var"):
        fwr._open_dir_nofollow(Path("/var/sub"))
    assert 12 in closed and 11 in closed and 10 in closed

    # Wrong symlink target fails closed.
    closed.clear()
    st_state["var_uid"] = 0
    st_state["lnk_target"] = "other/var"
    with pytest.raises(RuntimeError, match="symlinked"):
        fwr._open_dir_nofollow(Path("/var/sub"))
    assert 10 in closed

    # On non-darwin platforms, even root-owned /var -> private/var is refused.
    closed.clear()
    st_state["lnk_target"] = "private/var"
    monkeypatch.setattr(fwr.sys, "platform", "linux")
    with pytest.raises(RuntimeError, match="symlink"):
        fwr._open_dir_nofollow(Path("/var/sub"))
    assert 10 in closed


def test_atomic_write_json_safety_and_cleanup(tmp_path: Path, monkeypatch) -> None:
    target = tmp_path / "nested" / "sidecar.json"
    fwr._atomic_write_json(target, {"ok": True}, mode=0o600)
    assert json.loads(target.read_text(encoding="utf-8")) == {"ok": True}
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert stat.S_IMODE(target.parent.stat().st_mode) == 0o700

    # Refuses symlink target and symlinked parent.
    sym = tmp_path / "sym.json"
    sym.symlink_to(target)
    with pytest.raises(RuntimeError, match="symlink"):
        fwr._atomic_write_json(sym, {"x": 1})

    sym_dir = tmp_path / "symdir"
    sym_dir.symlink_to(target.parent)
    with pytest.raises(RuntimeError, match="symlink"):
        fwr._atomic_write_json(sym_dir / "x.json", {"x": 1})

    # Refuses traversal, invalid mode (including bool), non-finite float, lone surrogate.
    with pytest.raises(RuntimeError, match=r"\.\."):
        fwr._atomic_write_json(tmp_path / "a" / ".." / "b.json", {"x": 1})
    with pytest.raises(ValueError, match="mode"):
        fwr._atomic_write_json(target, {"x": 1}, mode=True)
    with pytest.raises(RuntimeError, match="serialize"):
        fwr._atomic_write_json(target, {"bad": float("nan")})
    with pytest.raises(RuntimeError, match="serialize"):
        fwr._atomic_write_json(target, {"bad": "\ud800"})

    # Cleans up temporary file if os.replace fails.
    def boom_replace(*_a, **_kw):
        raise OSError("replace failed")

    monkeypatch.setattr(fwr.os, "replace", boom_replace)
    out_dir = tmp_path / "cleanup"
    with pytest.raises(OSError, match="replace failed"):
        fwr._atomic_write_json(out_dir / "state.json", {"k": "v"})
    assert list(out_dir.iterdir()) == []


def test_load_fleet_toml_fallback_safety(tmp_path: Path, monkeypatch) -> None:
    overlay = tmp_path / "fleet.toml"
    _write_fleet_overlay(overlay)
    monkeypatch.setenv("ADE_FLEET_OVERLAY", str(overlay))
    assert "vps-hub" in fwr._load_fleet_toml_fallback()["hosts"]

    # Reject group-writable overlay.
    os.chmod(overlay, 0o660)
    assert fwr._load_fleet_toml_fallback() == {"hosts": {}}
    os.chmod(overlay, 0o600)

    # Reject oversized overlay (> 2 MiB).
    big = tmp_path / "big.toml"
    big.write_bytes(b"#" * (fwr._MAX_TOML_BYTES + 10))
    os.chmod(big, 0o600)
    monkeypatch.setenv("ADE_FLEET_OVERLAY", str(big))
    assert fwr._load_fleet_toml_fallback() == {"hosts": {}}

    # Reject symlinked overlay and symlinked parent.
    sym = tmp_path / "sym.toml"
    sym.symlink_to(overlay)
    monkeypatch.setenv("ADE_FLEET_OVERLAY", str(sym))
    assert fwr._load_fleet_toml_fallback() == {"hosts": {}}

    sym_dir = tmp_path / "symdir"
    sym_dir.symlink_to(tmp_path)
    monkeypatch.setenv("ADE_FLEET_OVERLAY", str(sym_dir / "fleet.toml"))
    with pytest.raises(RuntimeError, match="symlink"):
        fwr._load_fleet_toml_fallback()

    # Reject traversal and ~user syntax.
    monkeypatch.setenv("ADE_FLEET_OVERLAY", f"{tmp_path}/../fleet.toml")
    with pytest.raises(ValueError, match=r"\.\."):
        fwr._load_fleet_toml_fallback()
    monkeypatch.setenv("ADE_FLEET_OVERLAY", "~other/fleet.toml")
    with pytest.raises(ValueError, match="unsupported"):
        fwr._load_fleet_toml_fallback()


def test_ssh_target_format_cmd_and_subprocess_guards(monkeypatch) -> None:
    valid_targets = [
        "vps-hub",
        "node.example.test",
        "alice@vps-hub",
        "192.0.2.10",
        "alice@192.0.2.10",
        "::1",
        "2001:db8::1",
        "fe80::1%eth0",
        "[2001:db8::1]",
        "alice@[2001:db8::1]",
        "[fe80::1%eth0]",
    ]
    for tgt in valid_targets:
        assert fwr._validate_ssh_target(tgt) == tgt

    bad_targets = [
        "",
        "-oProxyCommand=id",
        "alice@-vps",
        "-alice@vps",
        "vps hub",
        "vps\nhub",
        "vps\x00hub",
        "vps\u200bhub",
        "vps;id",
        "a@b@c",
        "[::1",
        "[invalid]",
        "[127.0.0.1]",
        "[::1]extra",
        "alice@vps:22",
        "ssh://vps.example.test",
    ]
    for bad in bad_targets:
        with pytest.raises(ValueError, match="ssh_target|IPv6"):
            fwr._validate_ssh_target(bad)

    for bad_argv in [
        [],
        ["-flag"],
        ["~"],
        ["~user/bin/tool"],
        ["~//etc/tool"],
        ["~/../bin/tool"],
        ["/a/../bin/tool"],
        ["ok", "bad\x00arg"],
        ["ok", "bad\ud800arg"],
    ]:
        with pytest.raises(ValueError):
            fwr._format_remote_cmd(bad_argv)

    seen_kwargs: list[dict[str, object]] = []

    def fake_run(cmd, **kw):
        seen_kwargs.append({"cmd": cmd, **kw})
        return subprocess.CompletedProcess(cmd, 0, stdout=b"", stderr=b"")

    monkeypatch.setattr(fwr.subprocess, "run", fake_run)
    monkeypatch.setenv("ADE_FLEET_SSH_BIN", "ssh")
    fwr._ssh_run("alice@[2001:db8::1]", ["~/bin/tool", "--ok"], timeout=10.0)
    assert seen_kwargs[-1]["stdin"] is subprocess.DEVNULL
    assert seen_kwargs[-1]["close_fds"] is True
    assert seen_kwargs[-1]["timeout"] == 10.0
    assert "--" in seen_kwargs[-1]["cmd"]

    fwr._ssh_run("vps-hub", ["~/bin/tool"], input_bytes=b"hi", timeout=15.0)
    assert "stdin" not in seen_kwargs[-1]
    assert seen_kwargs[-1]["input"] == b"hi"
    assert seen_kwargs[-1]["close_fds"] is True

    for bad_to in (True, False, 0, -1.0, float("inf"), float("nan")):
        with pytest.raises(ValueError, match="timeout"):
            fwr._ssh_run("vps-hub", ["~/bin/tool"], timeout=bad_to)

    for bad_bin in ("-x", "/a/../ssh", "ssh\n", "   "):
        monkeypatch.setenv("ADE_FLEET_SSH_BIN", bad_bin)
        with pytest.raises(ValueError, match="ADE_FLEET_SSH_BIN"):
            fwr._ssh_bin()
    monkeypatch.delenv("ADE_FLEET_SSH_BIN", raising=False)

    for bad_rbin in ("-x", "relative/bin", "~user/bin", "/a/../bin", "/a\nb"):
        monkeypatch.setenv("ADE_FLEET_REMOTE_ADE_BIN", bad_rbin)
        with pytest.raises(ValueError, match="ADE_FLEET_REMOTE_ADE_BIN"):
            fwr._remote_ade_bin()
    monkeypatch.delenv("ADE_FLEET_REMOTE_ADE_BIN", raising=False)

    with pytest.raises(ValueError):
        fwr._spawn_sync_watcher(["-bad"])
    with pytest.raises(ValueError):
        fwr._spawn_sync_watcher(["python3", "ok\x00bad"])

    for bad_git_dir in ("", "-C", "/a\x00b"):
        with pytest.raises(ValueError):
            fwr._git(bad_git_dir, ["status"])


def test_parse_json_strict_guards() -> None:
    assert fwr._parse_json_strict('{"a": 1, "b": "ok"}', label="t") == {"a": 1, "b": "ok"}

    # Byte cap (including multi-byte UTF-8).
    with pytest.raises(ValueError, match="bytes"):
        fwr._parse_json_strict('{"a": "' + "x" * 100 + '"}', label="t", max_bytes=64)
    with pytest.raises(ValueError, match="bytes"):
        fwr._parse_json_strict('"' + ("\u2603" * 25) + '"', label="t", max_bytes=64)

    # Pre-parse nesting depth cap.
    with pytest.raises(ValueError, match="depth"):
        fwr._parse_json_strict("[" * 40 + "]" * 40, label="t", max_depth=32)

    # Node count cap.
    with pytest.raises(ValueError, match="nodes"):
        fwr._parse_json_strict("[" + ",".join("1" for _ in range(50)) + "]", label="t", max_nodes=20)

    # Duplicate keys, non-standard constants, surrogates, invalid UTF-8, >4300-digit ints, float overflow.
    for payload in [
        '{"a": 1, "a": 2}',
        '{"x": NaN}',
        '{"x": Infinity}',
        '{"x": -Infinity}',
        '{"x": "\ud800"}',
        '{"x": "\\ud800"}',
        '{"n": ' + ("9" * 4301) + "}",
        '{"f": 1e999999}',
        b'{"x": "\xff"}',
    ]:
        with pytest.raises(ValueError):
            fwr._parse_json_strict(payload, label="t")


def test_scrub_text_redacts_ansi_urls_secrets_and_is_linear_time() -> None:
    import time

    # Dynamic RFC 2606 fixtures (no literal real-domain Basic-Auth URLs or real tokens).
    auth_url = "https://" + "alice" + ":" + "s3cr" + "et@example.com/repo.git?token=abc123&mode=1#access_token=xyz"
    ipv6_url = "ssh://" + "bob" + ":" + "pw" + "val@[2001:db8::1]:2222/path?sig=999."
    pem_blk = "-----" + "BEGIN " + "PRIVATE KEY-----\nline1\n-----" + "END " + "PRIVATE KEY-----"
    fake_tok = "ghp_" + ("A" * 24)

    raw = (
        "\x1b[31merr\x1b[0m "
        "\x1b]8;;https://example.test\x07link\x1b]8;;\x07 "
        "\x1b]0;multi\nline\x1b\\ "
        "\x1bP1$q\ndcs\nbody\x1b\\ "
        "\x9b1mbold\x9b0m "
        f"{auth_url} {ipv6_url}\n"
        "Authorization: Bearer tok_val_123\n"
        f"api_key=val456 {fake_tok} {pem_blk} "
        "ok\u202e\u200b\u2028end"
    )
    cleaned = fwr._scrub_text(raw)
    for forbidden in (
        "\x1b",
        "\x9b",
        "\u202e",
        "\u200b",
        "\u2028",
        "s3cr" + "et",
        "abc123",
        "xyz",
        "pw" + "val",
        "999",
        "tok_val_123",
        "val456",
        fake_tok,
        "line1",
        "multi",
        "dcs",
    ):
        assert forbidden not in cleaned
    assert "https://[REDACTED]@example.com/repo.git?[REDACTED]#[REDACTED]" in cleaned
    assert "ssh://[REDACTED]@[2001:db8::1]:2222/path?[REDACTED]." in cleaned
    assert "[REDACTED:private-key]" in cleaned
    assert "[REDACTED:token]" in cleaned

    # Bounded input cap.
    capped = fwr._scrub_text("a" * (fwr._MAX_SCRUB_INPUT_CHARS + 500))
    assert capped.endswith("...[truncated]")

    # Linear-time benchmark: 50k plain 'a's, 50k ESC+space, and repeated OSC terminators (< 0.1s each).
    for sample in ("a" * 50_000, "\x1b " * 25_000, ("\x1b]a\x07" * 10_000)):
        t0 = time.perf_counter()
        _ = fwr._scrub_text(sample)
        assert (time.perf_counter() - t0) < 0.1


def test_admit_remote_launch_remote_and_archive_validation_and_scrubbing(tmp_path: Path, monkeypatch) -> None:
    repo, _origin, _fork, _sha = _init_repo_with_remotes(tmp_path)
    overlay = tmp_path / "fleet.toml"
    _write_fleet_overlay(overlay)
    monkeypatch.setenv("ADE_FLEET_OVERLAY", str(overlay))
    monkeypatch.setenv("ADE_FLEET_LOCAL_HOST", "bigmac")
    monkeypatch.setenv("ADE_FLEET_NO_SPAWN_SYNC", "1")
    monkeypatch.setenv("ADE_FLEET_SYNC_TIMEOUT_S", "inf")

    # _admit_remote rejects option-injecting or non-string reservation id.
    monkeypatch.setattr(
        fwr,
        "_ssh_run",
        lambda *_a, **_kw: subprocess.CompletedProcess([], 0, stdout=b'{"ok": true, "reservation": "--all"}', stderr=b""),
    )
    rc, res_id, err = fwr._admit_remote("vps-hub")
    assert rc == 1 and res_id is None and "invalid reservation" in err

    # _admit_remote scrubs secrets/ANSI in error details.
    secret_url = "https://" + "u" + ":" + "p" + "w@a.test/x?k=v"
    monkeypatch.setattr(
        fwr,
        "_ssh_run",
        lambda *_a, **_kw: subprocess.CompletedProcess([], 1, stdout=b"", stderr=f"\x1b[31m{secret_url}\x1b[0m".encode()),
    )
    rc2, _res2, err2 = fwr._admit_remote("vps-hub")
    assert rc2 == 1 and "pw" not in err2 and "\x1b" not in err2 and "[REDACTED]@a.test" in err2

    # _release_remote_admit refuses option-injecting reservation ids without calling SSH.
    monkeypatch.setattr(fwr, "_ssh_run", lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("should not ssh")))
    fwr._release_remote_admit("vps-hub", "--delete-all")

    # _resolve_target_host_cfg uses exact bool check for eligible_workers.
    import types as _types

    orig_afc = sys.modules.get("ade_fleet_config")
    monkeypatch.setitem(
        sys.modules,
        "ade_fleet_config",
        _types.SimpleNamespace(
            load_fleet_config=lambda: {
                "hosts": {"vps-hub": {"name": "vps-hub", "ssh_target": "vps-hub", "eligible_workers": "true"}}
            }
        ),
    )
    with pytest.raises(ValueError, match="eligible_workers=false"):
        fwr._resolve_target_host_cfg("vps-hub")
    if orig_afc is not None:
        monkeypatch.setitem(sys.modules, "ade_fleet_config", orig_afc)
    else:
        monkeypatch.delitem(sys.modules, "ade_fleet_config", raising=False)
    monkeypatch.setenv("ADE_FLEET_OVERLAY", str(overlay))

    # archive_window_remote rejects option-injecting arguments and scrubs stderr.
    with pytest.raises(ValueError, match="lead"):
        fwr.archive_window_remote(
            target_host="vps-hub",
            lead="-bad",
            window_middle=None,
            repo="demo-repo",
            placement="worker",
            idle_handled=False,
            dry_run=True,
        )
    monkeypatch.setattr(
        fwr,
        "_ssh_run",
        lambda *_a, **_kw: subprocess.CompletedProcess([], 0, stdout=b'{"archived": true}\n', stderr=f"\x1b[32m{secret_url}\x1b[0m\n".encode()),
    )
    arc, aout, aerr = fwr.archive_window_remote(
        target_host="vps-hub",
        lead="11111111-1111-4111-8111-111111111111",
        window_middle=None,
        repo="demo-repo",
        placement="worker",
        idle_handled=False,
        dry_run=True,
    )
    assert arc == 0 and json.loads(aout)["archived"] is True
    assert "\x1b" not in aerr and "pw" not in aerr and "[REDACTED]@a.test" in aerr

    # launch_remote refuses ok != True (e.g. ok: 1) from ade-remote-worktree.
    def fake_ssh_bad_wt(_target: str, argv: list[str], **_kw):
        prog = Path(argv[0]).name
        if prog == "load-watch" and "admit" in argv:
            return subprocess.CompletedProcess(argv, 0, stdout=b'{"ok": true, "reservation": "lw-1"}', stderr=b"")
        if prog == "load-watch" and "release" in argv:
            return subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")
        if prog == "ade-remote-worktree":
            return subprocess.CompletedProcess(
                argv, 0, stdout=json.dumps({"ok": 1, "repo_path": "/r/demo", "worktree_path": "/r/wt"}).encode(), stderr=b""
            )
        raise AssertionError(argv)

    monkeypatch.setattr(fwr, "_ssh_run", fake_ssh_bad_wt)
    with pytest.raises(RuntimeError, match="provisioning error"):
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
            report_patterns=[],
            done_patterns=[],
            local_report_info=None,
            report_generated=False,
            reserve_local_stub_fn=lambda _info: (0, 0),
            is_nats_enrolled=False,
            reservation_id=None,
            frontier_plan=None,
        )

    # launch_remote guards spawnedAtMs against bool/non-finite values and scrubs run_err.
    lease_events: list[tuple[str, object]] = []

    class FakeLease:
        def __init__(self, **_kw):
            pass

        def start(self):
            pass

        def bind_admit_reservation(self, rid):
            lease_events.append(("bind", rid))

        def mark_spawned(self, aid, spawned_at_ms=None):
            lease_events.append(("spawned", (aid, spawned_at_ms)))

        def stop_uncertain(self):
            raise RuntimeError("lease cleanup boom")

        def release_pre_spawn(self):
            pass

    import types

    monkeypatch.setitem(sys.modules, "ade_fleet_state", types.SimpleNamespace(ActiveLaunchLease=FakeLease))

    def fake_ssh_ok(_target: str, argv: list[str], **_kw):
        prog = Path(argv[0]).name
        if prog == "load-watch" and "admit" in argv:
            return subprocess.CompletedProcess(argv, 0, stdout=b'{"ok": true, "reservation": "lw-9"}', stderr=b"")
        if prog == "load-watch" and "release" in argv:
            lease_events.append(("released", argv[2]))
            return subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")
        if prog == "ade-remote-worktree":
            return subprocess.CompletedProcess(
                argv, 0, stdout=json.dumps({"ok": True, "repo_path": "/r/demo", "worktree_path": "/r/wt"}).encode(), stderr=b""
            )
        if prog == "ade-worker-run":
            return subprocess.CompletedProcess(
                argv, 0,
                stdout=json.dumps({"agentId": "22222222-2222-4222-8222-222222222222", "spawnedAtMs": True}).encode(),
                stderr=b"",
            )
        raise AssertionError(argv)

    monkeypatch.setattr(fwr, "_ssh_run", fake_ssh_ok)
    lrc, lout = fwr.launch_remote(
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
        report_patterns=[],
        done_patterns=[],
        local_report_info=None,
        report_generated=False,
        reserve_local_stub_fn=lambda _info: (0, 0),
        is_nats_enrolled=False,
        reservation_id=None,
        frontier_plan=None,
    )
    assert lrc == 0 and lout is not None
    assert ("spawned", ("22222222-2222-4222-8222-222222222222", None)) in lease_events
    assert ("released", "lw-9") in lease_events


def test_wave2_url_query_fragment_ansi_and_perf_guards() -> None:
    import time

    scheme_h = "https://"
    scheme_p = "http://"
    sec1 = "SEC" + "1_val"
    sec2 = "SEC" + "2_val"

    # Comma- and semicolon-adjacent cred+cred and clean+cred pairs.
    for sep in (",", ";"):
        pair = f"{scheme_h}u1:{sec1}@example.com/a{sep}{scheme_h}u2:{sec2}@example.org/b"
        cleaned_pair = fwr._scrub_text(pair)
        assert sec1 not in cleaned_pair and sec2 not in cleaned_pair
        assert f"[REDACTED]@example.com/a{sep}{scheme_h}[REDACTED]@example.org/b" in cleaned_pair

        clean_then_cred = f"{scheme_h}example.com/clean{sep}{scheme_p}u2:{sec2}@example.org/b"
        cleaned_cc = fwr._scrub_text(clean_then_cred)
        assert sec2 not in cleaned_cc
        assert f"{scheme_h}example.com/clean{sep}{scheme_p}[REDACTED]@example.org/b" in cleaned_cc

    # @+/ passwords, dotted+port, leading-zero port, slash-only password, nested path URLs, go_ nested URLs.
    cases = [
        (f"{scheme_h}alice:s/w@example.com/repo", ("s/w",)),
        (f"{scheme_h}alice:s.com/w@example.com/repo", ("s.com/w",)),
        (f"{scheme_h}alice.smith:1234/@example.com/repo", ("alice.smith", "1234")),
        (f"{scheme_h}alice:080/@example.com/repo", ("080",)),
        (f"{scheme_h}alice/{sec1}@example.com/repo", (sec1,)),
        (f"{scheme_h}proxy.example.test/{scheme_h}u:{sec1}/w@target.example.com/p", (sec1,)),
        (f"{scheme_h}outer:{sec1}@proxy.example.test/go_{scheme_h}inner:{sec2}@dest.example.com/p", (sec1, sec2)),
        (f"{scheme_h}example.com/cb?access_token={sec1}", (sec1,)),
        (f"{scheme_h}example.com/cb?token={sec1}", (sec1,)),
        (f"{scheme_h}example.com/cb?access%5Ftoken={sec1}", (sec1,)),
        (f"{scheme_h}example.com/cb?access%255Ftoken={sec1}", (sec1,)),
        (f"{scheme_h}example.com/cb#id_token={sec1}", (sec1,)),
        (f"{scheme_h}example.com/cb#access%255Ftoken={sec1}", (sec1,)),
        (f"{scheme_h}example.com/cb#/oauth?id_token={sec1}", (sec1,)),
        (f"{scheme_h}example.com/login?next={scheme_h}u:{sec1}@dest.example.com/p&access%255Ftoken={sec2}", (sec1, sec2)),
    ]
    for raw, secrets in cases:
        out = fwr._scrub_text(raw)
        for sec in secrets:
            assert sec not in out, f"{sec!r} leaked from {raw!r} -> {out!r}"

    # Truncated tail URL without @/?/# is redacted defensively.
    trunc_raw = f"{scheme_h}alice:" + ("x" * (fwr._MAX_SCRUB_INPUT_CHARS + 50))
    trunc_out = fwr._scrub_text(trunc_raw)
    assert trunc_out.startswith(f"{scheme_h}[REDACTED]") and trunc_out.endswith("...[truncated]")

    # Preservation checks (IPv6/@user, intranet:port/@user, bare @user/repo, clean fragment).
    for preserved in (
        f"{scheme_h}[::1]:8080/@alice/repo",
        f"{scheme_p}intranet:8080/@alice/repo",
        "@alice/repo",
        f"{scheme_h}example.com/docs#section-2",
    ):
        assert fwr._scrub_text(preserved) == preserved

    # ANSI edge cases including ESC /def -> '/def' and multiline OSC/DCS/SOS/PM/APC + C1.
    assert fwr._strip_ansi_linear("\x1b/def") == "/def"
    assert fwr._strip_ansi_linear("\x1b7") == ""
    assert fwr._strip_ansi_linear("\x1b !b") == ""
    assert fwr._strip_ansi_linear("\x1b[123") == ""
    assert fwr._strip_ansi_linear("\x9b123") == ""
    assert fwr._strip_ansi_linear("\x1b[31 \x1b]0;title\x07ok") == "ok"
    for opener in ("\x1b]", "\x1bP", "\x1bX", "\x1b^", "\x1b_"):
        assert fwr._strip_ansi_linear(f"{opener}l1\nl2\x1b\\ok") == "ok"
    for opener in ("\x90", "\x98", "\x9d", "\x9e", "\x9f"):
        assert fwr._strip_ansi_linear(f"{opener}l1\nl2\x9cok") == "ok"
        assert "l2" not in fwr._strip_ansi_linear(f"{opener}l1\nl2\x1b\\ok")

    # Benchmark matrix (< 0.1s each).
    for sample in (
        "a" * 50_000,
        "a" * 66_000,
        "\x1b " * 25_000,
        scheme_h + ("/" * 30_000) + "@" + ("a" * 10_000),
    ):
        t0 = time.perf_counter()
        _ = fwr._scrub_text(sample)
        assert (time.perf_counter() - t0) < 0.1


def test_wave2_timeout_overflow_and_exact_type_and_rc_checks(tmp_path: Path, monkeypatch) -> None:
    class IntSub(int):
        pass

    class FloatSub(float):
        pass

    class StrSub(str):
        pass

    # Huge int timeout raises ValueError (not OverflowError) directly and via _git.
    with pytest.raises(ValueError, match="timeout"):
        fwr._validate_timeout(10**400)
    with pytest.raises(ValueError, match="timeout"):
        fwr._git(".", ["status"], timeout=10**400)

    # Exact type(...) is rejects subclasses of int, float, str, dict, list.
    for bad_to in (IntSub(5), FloatSub(5.0)):
        with pytest.raises(ValueError, match="timeout"):
            fwr._validate_timeout(bad_to)
    with pytest.raises(ValueError, match="mode"):
        fwr._atomic_write_json(tmp_path / "m.json", {"ok": True}, mode=IntSub(0o600))
    with pytest.raises(RuntimeError, match="unsupported value type"):
        fwr._atomic_write_json(tmp_path / "s.json", {"n": IntSub(1)})
    with pytest.raises(ValueError, match="HOME"):
        fwr._validated_home({"HOME": StrSub(str(tmp_path))})
    with pytest.raises(ValueError, match="limit"):
        fwr._scrub_text("hello", limit=IntSub(3))
    with pytest.raises(ValueError, match="limit"):
        fwr._scrub_text("hello", limit=True)

    # _admit_remote rejects bool False and float 0.0 returncodes.
    for bad_rc in (False, 0.0):
        monkeypatch.setattr(
            fwr,
            "_ssh_run",
            lambda *_a, _rc=bad_rc, **_kw: subprocess.CompletedProcess([], _rc, stdout=b'{"ok": true, "reservation": "r1"}', stderr=b""),
        )
        rc, res_id, err = fwr._admit_remote("vps-hub")
        assert rc == 1 and res_id is None and "non-integer" in err

    # archive_window_remote rejects bool False and float 0.0 returncodes.
    overlay = tmp_path / "fleet.toml"
    _write_fleet_overlay(overlay)
    monkeypatch.setenv("ADE_FLEET_OVERLAY", str(overlay))
    for bad_rc in (False, 0.0):
        monkeypatch.setattr(
            fwr,
            "_ssh_run",
            lambda *_a, _rc=bad_rc, **_kw: subprocess.CompletedProcess([], _rc, stdout=b"{}", stderr=b""),
        )
        with pytest.raises(RuntimeError, match="non-integer"):
            fwr.archive_window_remote(
                target_host="vps-hub",
                lead="11111111-1111-4111-8111-111111111111",
                window_middle=None,
                repo="demo-repo",
                placement="worker",
                idle_handled=False,
                dry_run=True,
            )


def test_wave2_prescan_json_toml_and_push_time_stack_guard(tmp_path: Path, monkeypatch) -> None:
    # Pre-parse JSON bounds block [], * 100,005, excess depth, and >4300-digit ints BEFORE json.loads().
    def fail_json_loads(*_a, **_kw):
        raise AssertionError("json.loads must not be called when prescan rejects payload")

    monkeypatch.setattr(fwr.json, "loads", fail_json_loads)
    for payload in (
        "[]," * 100_005,
        "[" * 40 + "]" * 40,
        '{"n": ' + ("9" * 4301) + "}",
    ):
        with pytest.raises(ValueError):
            fwr._parse_json_strict(payload, label="pre", max_bytes=1_000_000)

    # Push-time stack guard in _validate_parsed_tree rejects before appending past max_nodes.
    with pytest.raises(ValueError, match="nodes"):
        fwr._validate_parsed_tree([1, 2, 3, 4], max_depth=4, max_nodes=4, label="tree")
    fwr._validate_parsed_tree([1, 2, 3], max_depth=4, max_nodes=4, label="tree")

    # Pre-parse TOML bounds block excessive nodes, depth, and integer digits BEFORE tomllib.loads().
    try:
        import tomllib
    except ModuleNotFoundError:  # pragma: no cover - Python 3.10 fallback
        import tomli as tomllib

    def fail_toml_loads(*_a, **_kw):
        raise AssertionError("tomllib.loads must not be called when TOML prescan rejects payload")

    monkeypatch.setattr(tomllib, "loads", fail_toml_loads)
    for bad_toml in (
        "arr = [" + ",".join("1" for _ in range(10_005)) + "]\n",
        "x = " + ("[" * 40) + ("]" * 40) + "\n",
        ".".join("a" for _ in range(40)) + " = 1\n",
        "n = " + ("9" * 4301) + "\n",
    ):
        bad_path = tmp_path / "bad.toml"
        bad_path.write_text(bad_toml, encoding="utf-8")
        os.chmod(bad_path, 0o600)
        monkeypatch.setenv("ADE_FLEET_OVERLAY", str(bad_path))
        assert fwr._load_fleet_toml_fallback() == {"hosts": {}}


def test_wave2_open_dir_fstat_guard_mkdir_fsync_and_fchmod_before_fsync(tmp_path: Path, monkeypatch) -> None:
    # _open_dir_nofollow closes nxt if os.fstat(nxt) fails and calls os.fsync(cur_fd) after os.mkdir.
    events: list[tuple[str, int]] = []
    real_open = os.open
    real_mkdir = os.mkdir
    real_fstat = os.fstat
    real_fsync = os.fsync
    real_close = os.close

    target_dir = tmp_path / "created_sub"

    def spy_mkdir(path, mode=0o777, *, dir_fd=None):
        events.append(("mkdir", 0 if dir_fd is None else dir_fd))
        return real_mkdir(path, mode, dir_fd=dir_fd)

    def spy_fsync(fd: int):
        events.append(("fsync", fd))
        return real_fsync(fd)

    monkeypatch.setattr(fwr.os, "mkdir", spy_mkdir)
    monkeypatch.setattr(fwr.os, "fsync", spy_fsync)
    opened_fd = fwr._open_dir_nofollow(target_dir, create=True, mode=0o700)
    assert opened_fd is not None
    real_close(opened_fd)
    assert [e[0] for e in events] == ["mkdir", "fsync"]

    closed_fds: list[int] = []
    victim_fd_box: list[int] = []

    def spy_open(path, flags, mode=0o777, *, dir_fd=None):
        fd = real_open(path, flags, mode, dir_fd=dir_fd)
        if path == "created_sub":
            victim_fd_box.append(fd)
        return fd

    def boom_fstat(fd: int):
        if victim_fd_box and fd == victim_fd_box[0]:
            raise OSError("fstat boom")
        return real_fstat(fd)

    def spy_close(fd: int):
        closed_fds.append(fd)
        return real_close(fd)

    monkeypatch.setattr(fwr.os, "open", spy_open)
    monkeypatch.setattr(fwr.os, "fstat", boom_fstat)
    monkeypatch.setattr(fwr.os, "close", spy_close)
    with pytest.raises(OSError, match="fstat boom"):
        fwr._open_dir_nofollow(target_dir, create=False)
    assert victim_fd_box and victim_fd_box[0] in closed_fds

    # _atomic_write_json calls os.fchmod BEFORE os.fsync.
    monkeypatch.setattr(fwr.os, "open", real_open)
    monkeypatch.setattr(fwr.os, "fstat", real_fstat)
    monkeypatch.setattr(fwr.os, "close", real_close)
    order: list[str] = []
    real_fchmod = os.fchmod

    def track_fchmod(fd: int, mode: int):
        order.append("fchmod")
        return real_fchmod(fd, mode)

    def track_fsync(fd: int):
        order.append("fsync")
        return real_fsync(fd)

    monkeypatch.setattr(fwr.os, "fchmod", track_fchmod)
    monkeypatch.setattr(fwr.os, "fsync", track_fsync)
    out_file = tmp_path / "ordered.json"
    fwr._atomic_write_json(out_file, {"ok": True}, mode=0o600)
    assert order.index("fchmod") < order.index("fsync")
