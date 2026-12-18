"""Tests for Phase 1B-3a remote guards, ade-remote-worktree, ade-remote-sync, wait-file, and remote --lead-ack."""
from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
BIN = ROOT / "bin"
if str(BIN) not in sys.path:
    sys.path.insert(0, str(BIN))

import ade_send_guard as sg  # noqa: E402


def _load_script(name: str):
    path = BIN / name
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), str(path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def test_remote_send_guard_refuses_archived_and_fail_closes_on_error(tmp_path: Path) -> None:
    aid = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    fake_paseo = tmp_path / "paseo"
    fake_paseo.write_text(
        f"""#!/usr/bin/env python3
import json, sys
args = sys.argv[1:]
if "--host" in args and "down:7263" in args:
    sys.exit(1)
if "--host" in args and "live:7263" in args and "inspect" in args:
    print(json.dumps({{"Id": "{aid}", "Archived": False, "Status": "idle"}}))
    sys.exit(0)
if "--host" in args and "arch:7263" in args and "inspect" in args:
    print(json.dumps({{"Id": "{aid}", "Archived": True, "Status": "idle"}}))
    sys.exit(0)
sys.exit(1)
""",
        encoding="utf-8",
    )
    os.chmod(fake_paseo, 0o755)
    env = {"PATH": f"{tmp_path}:{os.environ.get('PATH', '')}"}

    # Live remote agent passes
    d_live = sg.guard(aid, paseo=str(fake_paseo), env=env, remote_host="live:7263")
    assert d_live.action == sg.PASS

    # Archived remote agent is REFUSED fail-closed
    d_arch = sg.guard(aid, paseo=str(fake_paseo), env=env, remote_host="arch:7263")
    assert d_arch.action == sg.REFUSE
    assert "archived" in d_arch.reason.lower()

    # Unreachable remote daemon is REFUSED fail-closed (ls-02)
    d_down = sg.guard(aid, paseo=str(fake_paseo), env=env, remote_host="down:7263")
    assert d_down.action == sg.REFUSE
    assert "fail-closed" in d_down.reason.lower()

    # Explicit operator override allows the archived remote target
    d_allow = sg.guard(aid, paseo=str(fake_paseo), env={**env, sg.ALLOW_ENV: aid}, remote_host="arch:7263")
    assert d_allow.action == sg.PASS


def test_ade_remote_worktree_provisions_and_disambiguates_branch_collision(tmp_path: Path) -> None:
    rw = _load_script("ade-remote-worktree")
    # Create a local bare origin repo with one commit + an existing branch "slice-a"
    bare = tmp_path / "origin.git"
    subprocess.run(["git", "init", "--bare", "-q", str(bare)], check=True)
    seed = tmp_path / "seed"
    subprocess.run(["git", "clone", "-q", str(bare), str(seed)], check=True)
    subprocess.run(["git", "-C", str(seed), "config", "user.email", "t@example.com"], check=True)
    subprocess.run(["git", "-C", str(seed), "config", "user.name", "Test"], check=True)
    (seed / "README.md").write_text("hi\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(seed), "add", "README.md"], check=True)
    subprocess.run(["git", "-C", str(seed), "commit", "-q", "-m", "init"], check=True)
    base_sha = subprocess.check_output(["git", "-C", str(seed), "rev-parse", "HEAD"], text=True).strip()
    subprocess.run(["git", "-C", str(seed), "push", "-q", "origin", "HEAD:refs/heads/master"], check=True)
    subprocess.run(["git", "-C", str(seed), "push", "-q", "origin", "HEAD:refs/heads/slice-a"], check=True)

    # Reject untrusted remote URL by default
    assert rw.is_trusted_remote_url("https://github.com/djbclark/djbclark-ade.git") is True
    assert rw.is_trusted_remote_url("https://github.com/frdminc/handqa.git") is True
    assert rw.is_trusted_remote_url("https://forgejo.mit.edu/djbclark/sipb-tool.git") is True
    assert rw.is_trusted_remote_url("https://github.com/evil/repo.git") is False

    src_dir = tmp_path / "remote-src"
    res = rw.provision_remote_worktree(
        repo_name="demo",
        origin_url=str(bare),
        slice_name="slice-a",
        base_sha=base_sha,
        src_dir=src_dir,
        allow_any_origin=True,
        register_claim=False,
        host_tag="vps-hub",
    )
    # Because origin already has refs/heads/slice-a, branch MUST be disambiguated!
    assert res["branch"].startswith("slice-a-vps-hub-")
    assert Path(res["worktree_path"]).is_dir()
    got_sha = subprocess.check_output(["git", "-C", res["worktree_path"], "rev-parse", "HEAD"], text=True).strip()
    assert got_sha == base_sha


@pytest.mark.parametrize("registered_hosts", [False, True])
def test_ade_remote_sync_and_wait_file_and_remote_lead_ack(tmp_path: Path, registered_hosts: bool) -> None:
    remote_dir = tmp_path / "remote"
    local_dir = tmp_path / "local"
    remote_dir.mkdir()
    local_dir.mkdir()

    r_rep = remote_dir / "slice-report.md"
    r_done = remote_dir / "slice-report.md.done"
    l_rep = local_dir / "slice-report.md"
    l_done = local_dir / "slice-report.md.done"
    l_rep.write_text("STATUS: working\n", encoding="utf-8")

    worker_id = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
    sidecar = local_dir / "slice-report.md.done.remote.json"
    sidecar.write_text(
        json.dumps({
            "schema_version": 1,
            "transport": "local",
            "host": "vps-hub",
            "server_id": "srv_remote",
            "agent_id": worker_id,
            "remote_report_path": str(r_rep),
            "remote_done_path": str(r_done),
            "local_report_path": str(l_rep),
            "local_done_path": str(l_done),
        }),
        encoding="utf-8",
    )

    # Without ADE_REMOTE_SYNC_ALLOW_LOCAL=1, transport='local' is refused (exit 2) for security!
    r_denied = subprocess.run(
        [sys.executable, str(BIN / "ade-remote-sync"), "--sidecar", str(sidecar), "--once"],
        capture_output=True, text=True, check=False,
    )
    assert r_denied.returncode == 2

    local_env = {**os.environ, "ADE_REMOTE_SYNC_ALLOW_LOCAL": "1"}
    # Not done yet -> --once returns 3
    r_pend = subprocess.run(
        [sys.executable, str(BIN / "ade-remote-sync"), "--sidecar", str(sidecar), "--once"],
        env=local_env, capture_output=True, text=True, check=False,
    )
    assert r_pend.returncode == 3

    # If done marker exists WITHOUT remote report, must NOT publish local done marker (exit 3)!
    r_done.write_text("DONE\n", encoding="utf-8")
    r_no_rep = subprocess.run(
        [sys.executable, str(BIN / "ade-remote-sync"), "--sidecar", str(sidecar), "--once"],
        env=local_env, capture_output=True, text=True, check=False,
    )
    assert r_no_rep.returncode == 3
    assert not l_done.exists()

    # Remote worker writes full report and done marker -> wait-file syncs via .remote.json!
    r_rep.write_text("# Report\n\nDONE\n", encoding="utf-8")
    wf = subprocess.run(
        [str(BIN / "wait-file"), "--timeout", "10", str(l_done)],
        env=local_env, capture_output=True, text=True, check=False,
    )
    assert wf.returncode == 0, wf.stderr
    assert l_rep.read_text(encoding="utf-8") == "# Report\n\nDONE\n"
    assert l_done.exists()

    # Now test completion-notice --lead-ack against the remote sidecar:
    # must resolve srv_remote via `paseo host ls --json`, send ack with --host, and mirror <remote_done>.ack!
    route_args = ["--registered-hosts"] if registered_hosts else []
    calls_log = tmp_path / "paseo-calls.jsonl"
    fake_paseo = tmp_path / "fake-paseo"
    fake_paseo.write_text(
        f"""#!/usr/bin/env python3
import json, sys
args = sys.argv[1:]
with open({str(calls_log)!r}, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(args) + "\\n")
if args[:2] == ["status", "--json"]:
    print(json.dumps({{"serverId": "srv_local"}}))
elif args[:3] == ["host", "ls", "--json"]:
    print(json.dumps([{{"serverId": "srv_remote", "targetDescription": "wss://vps-hub.ts.net:7263"}}]))
elif "inspect" in args:
    print(json.dumps({{"Id": {worker_id!r}, "Status": "idle", "Archived": False}}))
elif "send" in args:
    print(json.dumps({{"status": "completed"}}))
""",
        encoding="utf-8",
    )
    os.chmod(fake_paseo, 0o755)

    cn = subprocess.run(
        [
            sys.executable,
            str(BIN / "completion-notice"),
            "--lead-ack",
            "--worker",
            worker_id,
            "--msg-id",
            "m-remote-1",
            "--done",
            str(l_done),
            "--paseo",
            str(fake_paseo),
            "--no-wait-post-ack",
            *route_args,
        ],
        env=local_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert cn.returncode == 0, f"stdout={cn.stdout} stderr={cn.stderr}"
    res = json.loads(cn.stdout)
    assert res["status"] == "acked"
    assert "disk" in res["routes"]
    assert "remote_disk" in res["routes"]
    assert "prompt" in res["routes"]
    assert res["remote_host"] == "wss://vps-hub.ts.net:7263"
    assert Path(f"{l_done}.ack").exists()
    assert Path(f"{r_done}.ack").exists()
    logged = [json.loads(ln) for ln in calls_log.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert any("--host" in c and "wss://vps-hub.ts.net:7263" in c and "send" in c for c in logged)

    # Even when Paseo daemon is unreachable, legacy --lead-ack MUST still write local + remote disk ack!
    Path(f"{l_done}.ack").unlink()
    Path(f"{r_done}.ack").unlink()
    down_paseo = tmp_path / "down-paseo"
    down_paseo.write_text("#!/usr/bin/env python3\nimport sys\nsys.exit(1)\n", encoding="utf-8")
    os.chmod(down_paseo, 0o755)
    cn_down = subprocess.run(
        [
            sys.executable,
            str(BIN / "completion-notice"),
            "--lead-ack",
            "--worker",
            worker_id,
            "--msg-id",
            "m-remote-down",
            "--done",
            str(l_done),
            "--paseo",
            str(down_paseo),
            "--no-wait-post-ack",
            *route_args,
        ],
        env=local_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert cn_down.returncode == 0, f"stdout={cn_down.stdout} stderr={cn_down.stderr}"
    res_down = json.loads(cn_down.stdout)
    assert res_down["status"] == "acked"
    assert "disk" in res_down["routes"]
    assert "remote_disk" in res_down["routes"]
    assert Path(f"{l_done}.ack").exists()
    assert Path(f"{r_done}.ack").exists()


def test_remote_sync_ssh_transport_quotes_remote_shell_and_blocks_injection(tmp_path: Path) -> None:
    """Stub ssh joining remote args through `sh -c` proves fetch and mirror-ack quote safely."""
    pwn = tmp_path / "pwned"
    # Directory containing shell metacharacters (semicolon, spaces, quotes) that would execute if unquoted!
    tricky_dir = tmp_path / f"dir; touch {pwn}; x"
    tricky_dir.mkdir(parents=True)
    r_rep = tricky_dir / "slice-report.md"
    r_done = tricky_dir / "slice-report.md.done"
    r_rep.write_text("# Remote SSH Report\n\nDONE\n", encoding="utf-8")
    r_done.write_text("DONE\n", encoding="utf-8")

    local_dir = tmp_path / "local"
    local_dir.mkdir()
    l_rep = local_dir / "slice-report.md"
    l_done = local_dir / "slice-report.md.done"
    l_ack = local_dir / "slice-report.md.done.ack"
    l_ack.write_text("acked-over-ssh\n", encoding="utf-8")

    sidecar = local_dir / "slice-report.md.done.remote.json"
    sidecar.write_text(
        json.dumps(
            {
                "host": "fake-remote",
                "ssh_target": "fake-remote",
                "remote_report_path": str(r_rep),
                "remote_done_path": str(r_done),
                "local_report_path": str(l_rep),
                "local_done_path": str(l_done),
            }
        ),
        encoding="utf-8",
    )

    # Faithful ssh simulator: joins all args after `-- <host>` with spaces and passes to `/bin/sh -c`!
    fake_ssh = tmp_path / "fake-ssh"
    fake_ssh.write_text(
        """#!/usr/bin/env python3
import subprocess, sys
args = sys.argv[1:]
idx = args.index("--")
# args[idx+1] is host; args[idx+2:] are joined with spaces by real ssh and handed to remote shell!
remote_cmd = " ".join(args[idx + 2:])
r = subprocess.run(["/bin/sh", "-c", remote_cmd])
sys.exit(r.returncode)
""",
        encoding="utf-8",
    )
    os.chmod(fake_ssh, 0o755)

    env = {**os.environ, "ADE_REMOTE_SYNC_SSH_BIN": str(fake_ssh)}
    sync_r = subprocess.run(
        [sys.executable, str(BIN / "ade-remote-sync"), "--sidecar", str(sidecar), "--once", "--expect-local-done", str(l_done)],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert sync_r.returncode == 0, f"stderr={sync_r.stderr}"
    assert l_rep.read_text(encoding="utf-8") == "# Remote SSH Report\n\nDONE\n"
    assert l_done.read_text(encoding="utf-8") == "DONE\n"
    assert not pwn.exists(), "shell metacharacters in remote path executed!"

    ack_r = subprocess.run(
        [sys.executable, str(BIN / "ade-remote-sync"), "--sidecar", str(sidecar), "--mirror-ack", str(l_ack)],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert ack_r.returncode == 0, f"stderr={ack_r.stderr}"
    assert Path(f"{r_done}.ack").read_text(encoding="utf-8") == "acked-over-ssh\n"
    assert not pwn.exists(), "shell metacharacters in mirror-ack path executed!"

    # Also verify mismatched --expect-local-done fails with exit 2.
    bad = subprocess.run(
        [sys.executable, str(BIN / "ade-remote-sync"), "--sidecar", str(sidecar), "--once", "--expect-local-done", str(local_dir / "other.done")],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad.returncode == 2

    # Sidecar pointing local_report_path outside sidecar's own directory must be refused (exit 2).
    outside_sidecar = local_dir / "escape.done.remote.json"
    outside_sidecar.write_text(
        json.dumps(
            {
                "transport": "local",
                "remote_report_path": str(r_rep),
                "remote_done_path": str(r_done),
                "local_report_path": str(tmp_path / "outside.md"),
                "local_done_path": str(local_dir / "escape.done"),
            }
        ),
        encoding="utf-8",
    )
    esc = subprocess.run(
        [sys.executable, str(BIN / "ade-remote-sync"), "--sidecar", str(outside_sidecar), "--once"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert esc.returncode == 2
    assert not (tmp_path / "outside.md").exists()


def test_ade_remote_worktree_refuses_untrusted_origin_even_with_trusted_push_remote(tmp_path: Path) -> None:
    """CRITICAL-1 hardening: trusted push_remote_url must NOT authorize cloning an arbitrary untrusted origin_url."""
    import pytest

    rw = _load_script("ade-remote-worktree")
    src_dir = tmp_path / "src"
    sha = "a" * 40

    # 1. Fresh clone with untrusted origin + trusted push_remote_url MUST be refused!
    with pytest.raises(ValueError, match="origin_url does not belong to a trusted namespace"):
        rw.provision_remote_worktree(
            repo_name="evil-repo",
            origin_url="https://github.com/attacker/evil.git",
            push_remote_name="fork",
            push_remote_url="https://github.com/djbclark/djbclark-ade.git",
            slice_name="s1",
            base_sha=sha,
            src_dir=src_dir,
            register_claim=False,
        )

    # 2. Untrusted push_remote_url MUST be refused even with a trusted origin_url!
    with pytest.raises(ValueError, match="untrusted push_remote_url"):
        rw.provision_remote_worktree(
            repo_name="djbclark-ade",
            origin_url="https://github.com/djbclark/djbclark-ade.git",
            push_remote_name="evil",
            push_remote_url="https://github.com/attacker/evil.git",
            slice_name="s1",
            base_sha=sha,
            src_dir=src_dir,
            register_claim=False,
        )

    # 3. Symlinked repo_path MUST be refused!
    src_dir.mkdir(parents=True, exist_ok=True)
    outside = tmp_path / "outside"
    outside.mkdir()
    os.symlink(str(outside), src_dir / "sym-repo")
    with pytest.raises(ValueError, match="symlinked repo_path"):
        rw.provision_remote_worktree(
            repo_name="sym-repo",
            origin_url="https://github.com/djbclark/djbclark-ade.git",
            slice_name="s1",
            base_sha=sha,
            src_dir=src_dir,
            register_claim=False,
        )


