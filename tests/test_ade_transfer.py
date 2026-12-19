"""Unit and integration tests for bin/ade_transfer.py and bin/ade-transfer."""
from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List

import pytest

ROOT = Path(__file__).resolve().parent.parent
BIN_DIR = ROOT / "bin"
if str(BIN_DIR) not in sys.path:
    sys.path.insert(0, str(BIN_DIR))

import ade_tell_all_local  # noqa: E402
import ade_transfer  # noqa: E402


OLD_LEAD_ID = "11111111-1111-4111-8111-111111111111"
NEW_LEAD_ID = "22222222-2222-4222-8222-222222222222"
SESSION_ID = "33333333-3333-4333-8333-333333333333"


def _write_exec(path: Path, body: str) -> Path:
    path.write_text(f"#!{sys.executable}\n{body}\n", encoding="utf-8")
    path.chmod(0o755)
    return path


def _make_git_repo_with_worktree(src_root: Path) -> Dict[str, Path]:
    """Create a real temp git repo + linked worktree + bash hook + symlink + secret/cache fixtures."""
    src_root.mkdir(parents=True, exist_ok=True)
    main_repo = src_root / "demo-repo"
    main_repo.mkdir()
    git_env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test Author",
        "GIT_AUTHOR_EMAIL": "test@example.invalid",
        "GIT_COMMITTER_NAME": "Test Author",
        "GIT_COMMITTER_EMAIL": "test@example.invalid",
    }
    subprocess.run(["git", "-C", str(main_repo), "init", "-b", "main"], check=True, capture_output=True, env=git_env)
    (main_repo / "README.md").write_text("# Demo Repo\n", encoding="utf-8")
    (main_repo / ".env").write_text("API_KEY=not-for-sync\n", encoding="utf-8")
    (main_repo / ".env.example").write_text("API_KEY=placeholder\n", encoding="utf-8")
    (main_repo / "app_credentials.json").write_text('{"token":"nope"}\n', encoding="utf-8")
    (main_repo / ".venv").mkdir()
    (main_repo / ".venv" / "marker.py").write_text("x = 1\n", encoding="utf-8")
    (main_repo / "node_modules").mkdir()
    (main_repo / "node_modules" / "pkg.js").write_text("module.exports = 1;\n", encoding="utf-8")
    subprocess.run(
        ["git", "-C", str(main_repo), "add", "README.md", ".env.example"],
        check=True,
        capture_output=True,
        env=git_env,
    )
    subprocess.run(
        ["git", "-C", str(main_repo), "commit", "-m", "init"],
        check=True,
        capture_output=True,
        env=git_env,
    )

    wt_dir = src_root / "demo-repo-wt"
    subprocess.run(
        ["git", "-C", str(main_repo), "worktree", "add", "-b", "feat-x", str(wt_dir)],
        check=True,
        capture_output=True,
        env=git_env,
    )

    # Hardcoded Homebrew bash hook with 0755 mode.
    hook = main_repo / ".git" / "hooks" / "pre-commit"
    hook.write_text("#!/opt/homebrew/bin/bash\nset -euo pipefail\nexit 0\n", encoding="utf-8")
    hook.chmod(0o755)

    # Absolute symlink under src_root pointing to README.md.
    os.symlink(str(main_repo / "README.md"), str(wt_dir / "README-link.md"))

    return {"main": main_repo, "wt": wt_dir, "hook": hook}


def _make_fake_tools(
    tmp_path: Path,
    *,
    src_root: Path,
    dst_root: Path,
    call_log: Path,
    state_cfg_path: Path,
    src_server: str = "srv-src",
    dst_server: str = "srv-dst",
    dst_host: str = "host-dst",
) -> Dict[str, Path]:
    """Build explicit executable fake ADE CLIs (injected via flags, never via PATH)."""
    fdir = tmp_path / "fake-tools"
    fdir.mkdir(exist_ok=True)
    retire_marker = tmp_path / "retired.marker"
    model_state_file = tmp_path / "model-state.json"
    model_state_file.write_text(json.dumps({NEW_LEAD_ID: {"model": "default-model", "permission_mode": "bypassPermissions"}}), encoding="utf-8")

    state_cfg_path.write_text(
        json.dumps({
            "parity_ok": True,
            "transfer_plan_eligible": True,
            "quiet_active": [],
            "model_set_fail": False,
            "model_readback_stale": False,
            "permission_mode": "bypassPermissions",
            "rebind_blockers": [],
            "coord_resource_free": True,
            "coord_claims": [],
            "bad_transferred_to": False,
            "bad_transferred_from": False,
            "lead_of_host": dst_host,
            "lead_of_server": dst_server,
            "lead_of_verified": True,
            "lead_of_id": NEW_LEAD_ID,
            "send_guard_exit": 3,
            "send_guard_action": "redirect",
            "send_guard_target": NEW_LEAD_ID,
            "send_guard_server": dst_server,
        }),
        encoding="utf-8",
    )

    parity = _write_exec(
        fdir / "fake-host-parity",
        f"""
import json, sys
from pathlib import Path
cfg = json.loads(Path({str(state_cfg_path)!r}).read_text())
with open({str(call_log)!r}, "a") as fh:
    fh.write(json.dumps({{"tool": "ade-host-parity", "argv": sys.argv[1:]}}) + "\\n")
srv = sys.argv[sys.argv.index("--expect-server") + 1]
ok = bool(cfg.get("parity_ok", True))
print(json.dumps({{"schema": "ade-host-parity-v1", "server_id": srv, "ok": ok, "missing": [] if ok else ["hook"]}}))
sys.exit(0 if ok else 2)
""",
    )

    tell_all = _write_exec(
        fdir / "fake-tell-all-local",
        f"""
import json, os, sys
from pathlib import Path
cfg = json.loads(Path({str(state_cfg_path)!r}).read_text())
sub = sys.argv[1]
with open({str(call_log)!r}, "a") as fh:
    fh.write(json.dumps({{"tool": "ade-tell-all-local", "sub": sub, "argv": sys.argv[1:]}}) + "\\n")

if sub == "transfer-plan":
    out_idx = sys.argv.index("--output") + 1
    out_path = Path(sys.argv[out_idx])
    eligible = bool(cfg.get("transfer_plan_eligible", True))
    manifest = {{
        "version": 1,
        "source_server_id": {src_server!r},
        "dest_server_id": {dst_server!r},
        "dest_root": {str(dst_root)!r},
        "leads": [{OLD_LEAD_ID!r}],
        "eligible_for_native_set": eligible,
        "workspaces": [
            {{
                "source_workspace_id": "wks_main",
                "repo": "demo-repo",
                "box": "LEAD",
                "cwd": {str(src_root / 'demo-repo')!r},
                "destination_cwd": {str(dst_root / 'demo-repo-wks_main')!r},
                "agents": [
                    {{
                        "old_agent_id": {OLD_LEAD_ID!r},
                        "session_id": {SESSION_ID!r},
                        "provider": "claude",
                        "model": "claude-opus-4-6",
                        "permission_mode": "bypassPermissions",
                    }}
                ],
            }},
            {{
                "source_workspace_id": "wks_wt",
                "repo": "demo-repo",
                "box": "WORKTREE",
                "cwd": {str(src_root / 'demo-repo-wt')!r},
                "destination_cwd": {str(dst_root / 'demo-repo-wt-wks_wt')!r},
                "agents": [],
            }},
        ],
        "coordination_roles": [],
    }}
    out_path.write_text(json.dumps(manifest), encoding="utf-8")
    os.chmod(out_path, 0o600)
    print(json.dumps(manifest))
    sys.exit(0 if eligible else 2)

if sub == "quiet":
    active = cfg.get("quiet_active", [])
    print(json.dumps({{"status": "quiet" if not active else "active", "active": active, "idle_count": 1}}))
    sys.exit(0)

if sub == "transfer-rebind":
    blockers = cfg.get("rebind_blockers", [])
    tfrom = "wrong:id" if cfg.get("bad_transferred_from") else f"{src_server}:{OLD_LEAD_ID}"
    tto = "wrong:id" if cfg.get("bad_transferred_to") else f"{dst_server}:{NEW_LEAD_ID}"
    res = {{
        "mode": "apply" if "--apply" in sys.argv else "dry-run",
        "dest_server_id": {dst_server!r},
        "blockers": blockers,
        "workspace_ids": {{"wks_main": "wks_dst_main"}},
        "lead_ids": {{{OLD_LEAD_ID!r}: {NEW_LEAD_ID!r}}},
        "label_updates": [
            {{
                "old_agent_id": {OLD_LEAD_ID!r},
                "new_agent_id": {NEW_LEAD_ID!r},
                "labels": {{"ade.transferred_from": tfrom}},
            }}
        ],
        "source_labels": {{
            {OLD_LEAD_ID!r}: {{
                "ade.transferred_to": tto,
                "ade.retired_to": {NEW_LEAD_ID!r},
            }}
        }},
        "coordination_actions": [
            {{
                "role_id": "role-demo-lead",
                "resource_free": bool(cfg.get("coord_resource_free", True)),
                "source_claim_ids": list(cfg.get("coord_claims", [])),
                "next_owner": {{"server": {dst_server!r}, "agent": {NEW_LEAD_ID!r}}},
            }}
        ],
    }}
    print(json.dumps(res))
    sys.exit(0 if not blockers else 2)

sys.exit(2)
""",
    )

    import_cmd = _write_exec(
        fdir / "fake-import",
        f"""
import json, sys
from pathlib import Path
with open({str(call_log)!r}, "a") as fh:
    fh.write(json.dumps({{"tool": "import-cmd", "argv": sys.argv[1:]}}) + "\\n")
print(json.dumps({{"ok": True, "agent_map": {{{OLD_LEAD_ID!r}: {NEW_LEAD_ID!r}}}}}))
""",
    )

    set_model = _write_exec(
        fdir / "fake-paseo-set-model",
        f"""
import json, sys
from pathlib import Path
cfg = json.loads(Path({str(state_cfg_path)!r}).read_text())
mfile = Path({str(model_state_file)!r})
mstate = json.loads(mfile.read_text())
with open({str(call_log)!r}, "a") as fh:
    fh.write(json.dumps({{"tool": "paseo-set-model", "argv": sys.argv[1:]}}) + "\\n")
cmd = sys.argv[1]
agent = sys.argv[2]
if cmd == "get":
    entry = mstate.get(agent, {{"model": "unknown"}})
    print(json.dumps({{"id": agent, "model": entry["model"], "permission_mode": cfg.get("permission_mode", "bypassPermissions")}}))
    sys.exit(0)
if cmd == "set":
    if cfg.get("model_set_fail"):
        print("failed to switch model", file=sys.stderr)
        sys.exit(4)
    new_model = sys.argv[3]
    if not cfg.get("model_readback_stale"):
        mstate[agent] = {{"model": new_model, "permission_mode": cfg.get("permission_mode", "bypassPermissions")}}
        mfile.write_text(json.dumps(mstate))
    print(json.dumps({{"ok": True, "id": agent, "model": new_model}}))
    sys.exit(0)
sys.exit(2)
""",
    )

    coord = _write_exec(
        fdir / "fake-ade-coord",
        f"""
import json, os, sys
req = json.load(sys.stdin)
with open({str(call_log)!r}, "a") as fh:
    fh.write(json.dumps({{"tool": "ade-coord", "argv": sys.argv[1:], "req": req, "paseo_agent_id": os.environ.get("PASEO_AGENT_ID")}}) + "\\n")
print(json.dumps({{"ok": True, "result": {{"role_id": req["role_id"], "status": "transferred"}}}}))
""",
    )

    lead_of = _write_exec(
        fdir / "fake-ade-lead-of",
        f"""
import json, sys
from pathlib import Path
cfg = json.loads(Path({str(state_cfg_path)!r}).read_text())
with open({str(call_log)!r}, "a") as fh:
    fh.write(json.dumps({{"tool": "ade-lead-of", "argv": sys.argv[1:]}}) + "\\n")
print(json.dumps({{
    "lead": cfg.get("lead_of_id"),
    "host": cfg.get("lead_of_host"),
    "server_id": cfg.get("lead_of_server"),
    "verified": cfg.get("lead_of_verified", True),
}}))
sys.exit(0)
""",
    )

    send_guard = _write_exec(
        fdir / "fake-ade-send-guard",
        f"""
import json, sys
from pathlib import Path
cfg = json.loads(Path({str(state_cfg_path)!r}).read_text())
with open({str(call_log)!r}, "a") as fh:
    fh.write(json.dumps({{"tool": "ade-send-guard", "argv": sys.argv[1:]}}) + "\\n")
print(json.dumps({{
    "action": cfg.get("send_guard_action", "redirect"),
    "target": cfg.get("send_guard_target"),
    "target_server_id": cfg.get("send_guard_server"),
    "reason": "transferred",
}}))
sys.exit(int(cfg.get("send_guard_exit", 3)))
""",
    )

    retire_cmd = _write_exec(
        fdir / "fake-retire",
        f"""
import json, sys
from pathlib import Path
req = json.load(sys.stdin)
Path({str(retire_marker)!r}).write_text(json.dumps(req), encoding="utf-8")
with open({str(call_log)!r}, "a") as fh:
    fh.write(json.dumps({{"tool": "retire-cmd", "req": req}}) + "\\n")
print(json.dumps({{"ok": True, "retired": sorted(req.get("agent_map", {{}}).keys())}}))
""",
    )

    dest_runner = _make_dest_runner(fdir / "fake-dest-runner", call_log)

    return {
        "parity": parity,
        "tell_all": tell_all,
        "import_cmd": import_cmd,
        "set_model": set_model,
        "coord": coord,
        "lead_of": lead_of,
        "send_guard": send_guard,
        "retire_cmd": retire_cmd,
        "retire_marker": retire_marker,
        "dest_runner": dest_runner,
    }


def _read_calls(call_log: Path) -> List[Dict[str, Any]]:
    if not call_log.exists():
        return []
    return [json.loads(line) for line in call_log.read_text(encoding="utf-8").splitlines() if line.strip()]


def _base_cli_args(
    *,
    state_dir: Path,
    src_root: Path,
    dst_root: Path,
    src_claude: Path,
    dst_claude: Path,
    tools: Dict[str, Path],
    transfer_id: str = "xfer-test-001",
    include_dest_cmd: bool = True,
) -> List[str]:
    args = [
        "--state-dir", str(state_dir),
        "--transfer-id", transfer_id,
        "--repo", "demo-repo",
        "--source-host", "host-src",
        "--dest-host", "host-dst",
        "--dest-server-id", "srv-dst",
        "--source-root", str(src_root),
        "--dest-root", str(dst_root),
        "--src-claude-dir", str(src_claude),
        "--dest-claude-dir", str(dst_claude),
        "--ade-host-parity", str(tools["parity"]),
        "--ade-tell-all-local", str(tools["tell_all"]),
        "--import-cmd", str(tools["import_cmd"]),
        "--paseo-set-model", str(tools["set_model"]),
        "--ade-coord", str(tools["coord"]),
        "--ade-lead-of", str(tools["lead_of"]),
        "--ade-send-guard", str(tools["send_guard"]),
        "--retire-cmd", str(tools["retire_cmd"]),
        "--json",
    ]
    if include_dest_cmd and "dest_runner" in tools:
        args.extend(["--dest-cmd", str(tools["dest_runner"])])
    return args


def _seed_claude_transcript(src_claude: Path, old_cwd: Path) -> Path:
    slug = ade_transfer.claude_project_slug(str(old_cwd))
    tdir = src_claude / "projects" / slug
    tdir.mkdir(parents=True, exist_ok=True)
    tfile = tdir / f"{SESSION_ID}.jsonl"
    lines = [
        json.dumps({"type": "user", "cwd": str(old_cwd), "text": "hello"}),
        json.dumps({"type": "tool", "meta": {"cwd": f"{old_cwd}/subdir"}, "other": "keep"}),
    ]
    tfile.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return tfile


# ---------------------------------------------------------------------------
# End-to-end tests: plan, dry-run, apply, status, and resumability
# ---------------------------------------------------------------------------


def test_end_to_end_plan_dry_run_apply_and_status(tmp_path: Path) -> None:
    src_root = tmp_path / "src-root"
    dst_root = tmp_path / "dst-root"
    state_dir = tmp_path / "state"
    src_claude = tmp_path / "src-claude"
    dst_claude = tmp_path / "dst-claude"
    call_log = tmp_path / "calls.jsonl"
    cfg_file = tmp_path / "fake-cfg.json"

    repos = _make_git_repo_with_worktree(src_root)
    _seed_claude_transcript(src_claude, repos["main"])
    tools = _make_fake_tools(tmp_path, src_root=src_root, dst_root=dst_root, call_log=call_log, state_cfg_path=cfg_file)
    base = _base_cli_args(
        state_dir=state_dir,
        src_root=src_root,
        dst_root=dst_root,
        src_claude=src_claude,
        dst_claude=dst_claude,
        tools=tools,
    )

    # 1. `plan` prints 6-stage deterministic plan without mutating destination or calling external CLIs.
    plan_proc = subprocess.run(
        [str(BIN_DIR / "ade-transfer"), "plan", *base],
        capture_output=True,
        text=True,
        check=False,
    )
    assert plan_proc.returncode == 0, plan_proc.stderr
    plan_json = json.loads(plan_proc.stdout)
    assert plan_json["schema"] == ade_transfer.PLAN_SCHEMA
    assert [s["stage"] for s in plan_json["stages"]] == list(ade_transfer.STAGES)
    assert not dst_root.exists()
    assert not tools["retire_marker"].exists()

    # 2. `run` (default `--dry-run`) performs zero mutations on destination and marks stages skipped_dry_run.
    dry_proc = subprocess.run(
        [str(BIN_DIR / "ade-transfer"), "run", *base],
        capture_output=True,
        text=True,
        check=False,
    )
    assert dry_proc.returncode == 0, dry_proc.stderr
    dry_ledger = json.loads(dry_proc.stdout)
    assert dry_ledger["mode"] == "dry-run"
    for stage in ade_transfer.STAGES:
        assert dry_ledger["stages"][stage]["status"] == ade_transfer.STAGE_STATUS_SKIPPED_DRY_RUN
    assert not dst_root.exists()
    assert not tools["retire_marker"].exists()
    dry_calls = _read_calls(call_log)
    assert all(c["tool"] not in ("ade-coord", "retire-cmd", "ade-lead-of", "ade-send-guard") for c in dry_calls)

    # 3. `run --apply --resume` executes all 6 mutating stages (since dry-run stages are not `done`).
    call_log.unlink()
    apply_env = {**os.environ, "PASEO_AGENT_ID": OLD_LEAD_ID}
    apply_proc = subprocess.run(
        [str(BIN_DIR / "ade-transfer"), "run", "--apply", "--resume", "xfer-test-001", *base],
        capture_output=True,
        text=True,
        check=False,
        env=apply_env,
    )
    assert apply_proc.returncode == 0, apply_proc.stderr
    apply_ledger = json.loads(apply_proc.stdout)
    assert apply_ledger["schema"] == ade_transfer.LEDGER_SCHEMA
    assert apply_ledger["mode"] == "apply"
    for stage in ade_transfer.STAGES:
        assert apply_ledger["stages"][stage]["status"] == ade_transfer.STAGE_STATUS_DONE

    # Verify secret/cache exclusions and worktree/hook/symlink rewrites on destination (<slug>-<wid> layout).
    dst_main = dst_root / "demo-repo-wks_main"
    dst_wt = dst_root / "demo-repo-wt-wks_wt"
    assert (dst_main / "README.md").is_file()
    assert (dst_main / ".env.example").is_file()
    assert not (dst_main / ".env").exists()
    assert not (dst_main / "app_credentials.json").exists()
    assert not (dst_main / ".venv").exists()
    assert not (dst_main / "node_modules").exists()

    dst_wt_git = (dst_wt / ".git").read_text(encoding="utf-8")
    assert str(dst_main) in dst_wt_git
    assert str(src_root) not in dst_wt_git
    dst_hook = dst_main / ".git" / "hooks" / "pre-commit"
    assert dst_hook.read_text(encoding="utf-8").startswith("#!/usr/bin/env bash\n")
    assert stat.S_IMODE(dst_hook.stat().st_mode) & stat.S_IXUSR
    assert os.readlink(dst_wt / "README-link.md") == str(dst_main / "README.md")

    # Verify rewritten Claude transcript exists under sanitized destination slug with mode 0600.
    dst_slug = ade_transfer.claude_project_slug(str(dst_main))
    dst_transcript = dst_claude / "projects" / dst_slug / f"{SESSION_ID}.jsonl"
    assert dst_transcript.is_file()
    assert stat.S_IMODE(dst_transcript.stat().st_mode) == 0o600
    tlines = [json.loads(ln) for ln in dst_transcript.read_text(encoding="utf-8").splitlines()]
    assert tlines[0]["cwd"] == str(dst_main)
    assert tlines[1]["meta"]["cwd"] == f"{dst_main}/subdir"

    # Verify explicit model restoration happened via paseo-set-model set + readback.
    calls = _read_calls(call_log)
    set_calls = [c for c in calls if c["tool"] == "paseo-set-model" and c["argv"][0] == "set"]
    assert len(set_calls) == 1
    assert set_calls[0]["argv"] == ["set", NEW_LEAD_ID, "claude-opus-4-6", "--host", "host-dst"]

    # Verify ade-coord ran with PASEO_AGENT_ID unset and resource_free=True.
    coord_calls = [c for c in calls if c["tool"] == "ade-coord"]
    assert len(coord_calls) == 1
    assert coord_calls[0]["paseo_agent_id"] is None
    assert coord_calls[0]["req"]["resource_free"] is True
    assert coord_calls[0]["req"]["next_owner"]["agent"] == NEW_LEAD_ID

    # Verify source retirement ran AFTER destination verification.
    assert tools["retire_marker"].is_file()

    # 4. `status` subcommand returns accurate ledger state.
    st_proc = subprocess.run(
        [str(BIN_DIR / "ade-transfer"), "status", "--state-dir", str(state_dir), "--transfer-id", "xfer-test-001", "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert st_proc.returncode == 0, st_proc.stderr
    assert json.loads(st_proc.stdout)["stages"]["verify_retire_source"]["artifacts"]["source_retired"] is True


def test_resumability_skips_completed_stages_after_stage4_failure(tmp_path: Path) -> None:
    src_root = tmp_path / "src-root"
    dst_root = tmp_path / "dst-root"
    state_dir = tmp_path / "state"
    src_claude = tmp_path / "src-claude"
    dst_claude = tmp_path / "dst-claude"
    call_log = tmp_path / "calls.jsonl"
    cfg_file = tmp_path / "fake-cfg.json"

    repos = _make_git_repo_with_worktree(src_root)
    _seed_claude_transcript(src_claude, repos["main"])
    tools = _make_fake_tools(tmp_path, src_root=src_root, dst_root=dst_root, call_log=call_log, state_cfg_path=cfg_file)

    # Inject Stage 4 failure (`paseo-set-model set` exits 4).
    cfg = json.loads(cfg_file.read_text(encoding="utf-8"))
    cfg["model_set_fail"] = True
    cfg_file.write_text(json.dumps(cfg), encoding="utf-8")

    base = _base_cli_args(
        state_dir=state_dir,
        src_root=src_root,
        dst_root=dst_root,
        src_claude=src_claude,
        dst_claude=dst_claude,
        tools=tools,
        transfer_id="xfer-resume-01",
    )
    first = subprocess.run([str(BIN_DIR / "ade-transfer"), "run", "--apply", *base], capture_output=True, text=True, check=False)
    assert first.returncode == ade_transfer.EXIT_ERROR
    assert "paseo-set-model set failed" in first.stderr

    ledger = ade_transfer.load_ledger(state_dir / "xfer-resume-01.json")
    assert ledger["stages"]["preflight_parity"]["status"] == ade_transfer.STAGE_STATUS_DONE
    assert ledger["stages"]["quiesce_fence"]["status"] == ade_transfer.STAGE_STATUS_DONE
    assert ledger["stages"]["sync_repo_worktrees"]["status"] == ade_transfer.STAGE_STATUS_DONE
    assert ledger["stages"]["stage_transcripts_import"]["status"] == ade_transfer.STAGE_STATUS_FAILED
    assert ledger["stages"]["rebind_labels_coord"]["status"] == ade_transfer.STAGE_STATUS_PENDING
    assert ledger["stages"]["verify_retire_source"]["status"] == ade_transfer.STAGE_STATUS_PENDING
    assert not tools["retire_marker"].exists()

    # Clear the fault and resume via `--resume` — stages 1..3 must NOT be re-executed.
    cfg["model_set_fail"] = False
    cfg_file.write_text(json.dumps(cfg), encoding="utf-8")
    call_log.unlink()

    resumed = subprocess.run(
        [
            str(BIN_DIR / "ade-transfer"),
            "run",
            "--apply",
            "--resume",
            "xfer-resume-01",
            "--state-dir", str(state_dir),
            "--src-claude-dir", str(src_claude),
            "--dest-claude-dir", str(dst_claude),
            "--dest-cmd", str(tools["dest_runner"]),
            "--ade-host-parity", str(tools["parity"]),
            "--ade-tell-all-local", str(tools["tell_all"]),
            "--import-cmd", str(tools["import_cmd"]),
            "--paseo-set-model", str(tools["set_model"]),
            "--ade-coord", str(tools["coord"]),
            "--ade-lead-of", str(tools["lead_of"]),
            "--ade-send-guard", str(tools["send_guard"]),
            "--retire-cmd", str(tools["retire_cmd"]),
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert resumed.returncode == 0, resumed.stderr
    resumed_calls = _read_calls(call_log)
    assert not any(c["tool"] == "ade-host-parity" for c in resumed_calls)
    assert not any(c["tool"] == "ade-tell-all-local" and c.get("sub") in ("transfer-plan", "quiet") for c in resumed_calls)
    assert any(c["tool"] == "paseo-set-model" and c["argv"][0] == "set" for c in resumed_calls)
    assert any(c["tool"] == "ade-tell-all-local" and c.get("sub") == "transfer-rebind" for c in resumed_calls)
    assert tools["retire_marker"].is_file()


# ---------------------------------------------------------------------------
# Direct unit tests: git worktree rewrites, sync_deny, HEAD parity, rsync
# ---------------------------------------------------------------------------


def test_git_worktree_rewrite_idempotent_and_head_parity_mismatch_fails(tmp_path: Path) -> None:
    src_root = tmp_path / "src"
    dst_root = tmp_path / "dst"
    repos = _make_git_repo_with_worktree(src_root)
    policy = ade_transfer.load_sync_deny_policy()

    copy_res = ade_transfer.copy_safe_tree(src_root, dst_root, policy)
    assert copy_res["copied"] > 0
    excluded_secret_paths = {item["path"] for item in copy_res["excluded_secret"]}
    assert "demo-repo/.env" in excluded_secret_paths
    assert "demo-repo/app_credentials.json" in excluded_secret_paths
    assert "demo-repo/.venv" in copy_res["excluded_cache"]
    assert "demo-repo/node_modules" in copy_res["excluded_cache"]

    ptr1 = ade_transfer.rewrite_git_pointers(dst_root, str(src_root), str(dst_root))
    assert len(ptr1["rewritten"]) == 2
    ptr2 = ade_transfer.rewrite_git_pointers(dst_root, str(src_root), str(dst_root))
    assert ptr2["rewritten"] == []

    hk1 = ade_transfer.rewrite_hook_shebangs(dst_root, str(src_root), str(dst_root))
    assert len(hk1["rewritten"]) == 1
    assert hk1["rewritten"][0]["after"] == "#!/usr/bin/env bash"
    hk2 = ade_transfer.rewrite_hook_shebangs(dst_root, str(src_root), str(dst_root))
    assert hk2["rewritten"] == []

    sym1 = ade_transfer.rewrite_symlinks(dst_root, str(src_root), str(dst_root))
    assert len(sym1["rewritten"]) == 1

    # Verify HEAD parity passes for both main repo and linked worktree.
    parity = ade_transfer.verify_head_parity(
        {"main": repos["main"], "wt": repos["wt"]},
        {"main": dst_root / "demo-repo", "wt": dst_root / "demo-repo-wt"},
    )
    assert parity["ok"] is True

    # Introduce a divergent commit on destination and verify fail-closed HEAD mismatch.
    git_env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test Author",
        "GIT_AUTHOR_EMAIL": "test@example.invalid",
        "GIT_COMMITTER_NAME": "Test Author",
        "GIT_COMMITTER_EMAIL": "test@example.invalid",
    }
    (dst_root / "demo-repo" / "diverge.txt").write_text("drift\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(dst_root / "demo-repo"), "add", "diverge.txt"], check=True, capture_output=True, env=git_env)
    subprocess.run(["git", "-C", str(dst_root / "demo-repo"), "commit", "-m", "drift"], check=True, capture_output=True, env=git_env)
    with pytest.raises(ade_transfer.TransferError, match="HEAD parity mismatch"):
        ade_transfer.verify_head_parity(
            {"main": repos["main"]},
            {"main": dst_root / "demo-repo"},
        )


def test_sync_refuses_escaping_and_secret_symlinks_and_builds_rsync_args(tmp_path: Path) -> None:
    policy = ade_transfer.load_sync_deny_policy()

    # Pure-stdlib TOML fallback matches real config/fleet.toml patterns.
    fallback = ade_transfer._parse_fleet_sync_deny_fallback((ROOT / "config" / "fleet.toml").read_text(encoding="utf-8"))
    assert tuple(fallback) == policy.fleet_deny_patterns

    # Escaping relative symlink refused.
    src_a = tmp_path / "src-escape"
    src_a.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("hi\n", encoding="utf-8")
    os.symlink("../outside.txt", str(src_a / "escape-link"))
    with pytest.raises(ade_transfer.TransferError, match="escapes source root"):
        ade_transfer.copy_safe_tree(src_a, tmp_path / "dst-a", policy)

    # Symlink targeting secret-denied file refused.
    src_b = tmp_path / "src-secret-link"
    src_b.mkdir()
    secret = tmp_path / "private.key"
    secret.write_text("SECRET\n", encoding="utf-8")
    os.symlink(str(secret), str(src_b / "innocent.txt"))
    with pytest.raises(ade_transfer.TransferError, match="secret-denied"):
        ade_transfer.copy_safe_tree(src_b, tmp_path / "dst-b", policy)

    # Deterministic rsync argv includes -rltDz --executability --no-perms and --exclude rules.
    rsync_argv = ade_transfer.build_rsync_args(src_a, "host-dst:/srv/dst/", policy, rsync_bin="/usr/bin/rsync", dry_run=True)
    assert rsync_argv[:5] == ["/usr/bin/rsync", "-rltDz", "--executability", "--no-perms", "--dry-run"]
    assert ".venv" in rsync_argv
    assert ".env" in rsync_argv
    assert "*credentials*" in rsync_argv


# ---------------------------------------------------------------------------
# Transcript cwd & Claude project slug tests
# ---------------------------------------------------------------------------


def test_claude_project_slug_matches_ade_tell_all_local_including_long_paths() -> None:
    samples = [
        "/srv/work/my_repo",
        "/opt/projects/a.b-c_d/sub dir",
        "/very/long/" + "/".join(f"segment_{i:02d}" for i in range(40)),
    ]
    for path in samples:
        assert ade_transfer.claude_project_slug(path) == ade_tell_all_local.claude_project(path)


def test_transcript_rewrite_malformed_json_and_symlink_fail_closed(tmp_path: Path) -> None:
    bad_src = tmp_path / "bad.jsonl"
    bad_src.write_text('{"cwd":"/old/a"}\n{not-valid-json\n', encoding="utf-8")
    dst = tmp_path / "out.jsonl"
    with pytest.raises(ade_transfer.TransferError, match="malformed JSON"):
        ade_transfer.rewrite_transcript_jsonl(bad_src, dst, "/old/a", "/new/a")
    assert not dst.exists()

    good_src = tmp_path / "good.jsonl"
    good_src.write_text('{"cwd":"/old/a"}\n', encoding="utf-8")
    sym_src = tmp_path / "sym.jsonl"
    os.symlink(str(good_src), str(sym_src))
    with pytest.raises(ade_transfer.TransferValidationError, match="refusing symlink"):
        ade_transfer.rewrite_transcript_jsonl(sym_src, dst, "/old/a", "/new/a")


# ---------------------------------------------------------------------------
# Fail-closed Stage 4, Stage 5, Stage 6 safety gates
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("cfg_override", "expected_err"),
    [
        ({"parity_ok": False}, "ade-host-parity failed"),
        ({"transfer_plan_eligible": False}, "transfer-plan refused"),
        ({"quiet_active": ["agent-busy"]}, "quiesce incomplete"),
        ({"model_readback_stale": True}, "model restore readback mismatch"),
        ({"permission_mode": "default"}, "permission mode mismatch"),
        ({"rebind_blockers": [{"reason": "missing_dest"}]}, "transfer-rebind failed"),
        ({"coord_claims": ["claim-1"]}, "non-resource-free role"),
        ({"coord_resource_free": False}, "non-resource-free role"),
        ({"bad_transferred_from": True}, "ade.transferred_from mismatch"),
        ({"bad_transferred_to": True}, "ade.transferred_to mismatch"),
        ({"lead_of_host": "host-src"}, "refusing source retirement"),
        ({"lead_of_server": "srv-wrong"}, "refusing source retirement"),
        ({"lead_of_verified": False}, "refusing source retirement"),
        ({"send_guard_exit": 4, "send_guard_action": "refuse"}, "refusing source retirement"),
        ({"send_guard_target": OLD_LEAD_ID}, "refusing source retirement"),
        ({"send_guard_server": "srv-wrong"}, "refusing source retirement"),
    ],
)
def test_fail_closed_gates_prevent_source_retirement(
    tmp_path: Path,
    cfg_override: Dict[str, Any],
    expected_err: str,
) -> None:
    src_root = tmp_path / "src-root"
    dst_root = tmp_path / "dst-root"
    state_dir = tmp_path / "state"
    src_claude = tmp_path / "src-claude"
    dst_claude = tmp_path / "dst-claude"
    call_log = tmp_path / "calls.jsonl"
    cfg_file = tmp_path / "fake-cfg.json"

    repos = _make_git_repo_with_worktree(src_root)
    _seed_claude_transcript(src_claude, repos["main"])
    tools = _make_fake_tools(tmp_path, src_root=src_root, dst_root=dst_root, call_log=call_log, state_cfg_path=cfg_file)

    cfg = json.loads(cfg_file.read_text(encoding="utf-8"))
    cfg.update(cfg_override)
    cfg_file.write_text(json.dumps(cfg), encoding="utf-8")

    base = _base_cli_args(
        state_dir=state_dir,
        src_root=src_root,
        dst_root=dst_root,
        src_claude=src_claude,
        dst_claude=dst_claude,
        tools=tools,
        transfer_id="xfer-gate-test",
    )
    proc = subprocess.run([str(BIN_DIR / "ade-transfer"), "run", "--apply", *base], capture_output=True, text=True, check=False)
    assert proc.returncode == ade_transfer.EXIT_ERROR
    assert expected_err in proc.stderr
    assert not tools["retire_marker"].exists()


def test_resumability_via_explicit_ledger_after_stage3_failure_and_human_outputs(tmp_path: Path) -> None:
    src_root = tmp_path / "src-root"
    dst_root = tmp_path / "dst-root"
    state_dir = tmp_path / "state"
    src_claude = tmp_path / "src-claude"
    dst_claude = tmp_path / "dst-claude"
    call_log = tmp_path / "calls.jsonl"
    cfg_file = tmp_path / "fake-cfg.json"

    repos = _make_git_repo_with_worktree(src_root)
    _seed_claude_transcript(src_claude, repos["main"])
    tools = _make_fake_tools(tmp_path, src_root=src_root, dst_root=dst_root, call_log=call_log, state_cfg_path=cfg_file)

    # Plant an escaping relative symlink in src_root to force Stage 3 failure.
    outside = tmp_path / "outside-file.txt"
    outside.write_text("escape\n", encoding="utf-8")
    bad_link = src_root / "demo-repo" / "bad-escape-link"
    os.symlink("../../outside-file.txt", str(bad_link))

    base = _base_cli_args(
        state_dir=state_dir,
        src_root=src_root,
        dst_root=dst_root,
        src_claude=src_claude,
        dst_claude=dst_claude,
        tools=tools,
        transfer_id="xfer-stage3-resume",
    )
    first = subprocess.run([str(BIN_DIR / "ade-transfer"), "run", "--apply", *base], capture_output=True, text=True, check=False)
    assert first.returncode == ade_transfer.EXIT_ERROR
    assert "escapes source root" in first.stderr

    ledger_path = state_dir / "xfer-stage3-resume.json"
    ledger = ade_transfer.load_ledger(ledger_path)
    assert ledger["stages"]["preflight_parity"]["status"] == ade_transfer.STAGE_STATUS_DONE
    assert ledger["stages"]["quiesce_fence"]["status"] == ade_transfer.STAGE_STATUS_DONE
    assert ledger["stages"]["sync_repo_worktrees"]["status"] == ade_transfer.STAGE_STATUS_FAILED

    # Remove bad symlink and resume via `--ledger <path>`.
    bad_link.unlink()
    call_log.unlink()
    resumed = subprocess.run(
        [
            str(BIN_DIR / "ade-transfer"),
            "run",
            "--apply",
            "--ledger", str(ledger_path),
            "--src-claude-dir", str(src_claude),
            "--dest-claude-dir", str(dst_claude),
            "--dest-cmd", str(tools["dest_runner"]),
            "--ade-host-parity", str(tools["parity"]),
            "--ade-tell-all-local", str(tools["tell_all"]),
            "--import-cmd", str(tools["import_cmd"]),
            "--paseo-set-model", str(tools["set_model"]),
            "--ade-coord", str(tools["coord"]),
            "--ade-lead-of", str(tools["lead_of"]),
            "--ade-send-guard", str(tools["send_guard"]),
            "--retire-cmd", str(tools["retire_cmd"]),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert resumed.returncode == 0, resumed.stderr
    assert "verify_retire_source: done" in resumed.stdout
    resumed_calls = _read_calls(call_log)
    assert not any(c["tool"] == "ade-host-parity" for c in resumed_calls)
    assert not any(c["tool"] == "ade-tell-all-local" and c.get("sub") in ("transfer-plan", "quiet") for c in resumed_calls)
    assert tools["retire_marker"].is_file()

    # Human-readable `status` and `run --plan` output.
    st_human = subprocess.run(
        [str(BIN_DIR / "ade-transfer"), "status", "--ledger", str(ledger_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert st_human.returncode == 0
    assert "transfer: xfer-stage3-resume" in st_human.stdout

    plan_human = subprocess.run(
        [
            str(BIN_DIR / "ade-transfer"),
            "run",
            "--plan",
            "--repo", "demo-repo",
            "--source-host", "host-src",
            "--dest-host", "host-dst",
            "--dest-server-id", "srv-dst",
            "--source-root", str(src_root),
            "--dest-root", str(dst_root),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert plan_human.returncode == 0
    assert "1. preflight_parity" in plan_human.stdout
    assert "6. verify_retire_source" in plan_human.stdout


# ---------------------------------------------------------------------------
# Ledger security: 0700 dir, 0600 file, symlink refusal, bad IDs, flock
# ---------------------------------------------------------------------------


def test_ledger_security_permissions_symlinks_bad_ids_and_concurrent_flock(tmp_path: Path) -> None:
    state_dir = tmp_path / "secure-state"
    lpath = ade_transfer.ledger_path_for(state_dir, "xfer-sec-01")
    ledger = ade_transfer.init_ledger(
        transfer_id="xfer-sec-01",
        repo="demo-repo",
        source_host="host-a",
        dest_host="host-b",
        dest_server_id="srv-b",
        source_root="/srv/src",
        dest_root="/srv/dst",
        mode="plan",
    )
    ade_transfer.save_ledger(lpath, ledger)
    assert stat.S_IMODE(state_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE(lpath.stat().st_mode) == 0o600

    # Permissive ledger file (0644) refused.
    lpath.chmod(0o644)
    with pytest.raises(ade_transfer.TransferValidationError, match="too permissive"):
        ade_transfer.load_ledger(lpath)
    lpath.chmod(0o600)

    # Permissive state dir (0755) refused.
    state_dir.chmod(0o755)
    with pytest.raises(ade_transfer.TransferValidationError, match="too permissive"):
        ade_transfer.ensure_state_dir(state_dir)
    state_dir.chmod(0o700)

    # Symlink state dir refused.
    sym_dir = tmp_path / "sym-state"
    os.symlink(str(state_dir), str(sym_dir))
    with pytest.raises(ade_transfer.TransferValidationError, match="refusing symlink"):
        ade_transfer.ensure_state_dir(sym_dir)

    # Symlink ledger file refused.
    sym_ledger = state_dir / "xfer-sym.json"
    os.symlink(str(lpath), str(sym_ledger))
    with pytest.raises(ade_transfer.TransferValidationError, match="refusing symlink"):
        ade_transfer.load_ledger(sym_ledger)

    # Invalid transfer_id refused fail-closed.
    for bad_id in ("../escape", "a/b", "bad\nid", "-leading-dash", ""):
        with pytest.raises(ade_transfer.TransferValidationError):
            ade_transfer.validate_transfer_id(bad_id)

    # Concurrent flock contention returns EXIT_LOCKED (3) immediately.
    with ade_transfer.transfer_lock(state_dir, "xfer-locked"):
        proc = subprocess.run(
            [
                str(BIN_DIR / "ade-transfer"),
                "plan",
                "--write-ledger",
                "--state-dir", str(state_dir),
                "--transfer-id", "xfer-locked",
                "--repo", "demo-repo",
                "--source-host", "host-a",
                "--dest-host", "host-b",
                "--dest-server-id", "srv-b",
                "--source-root", "/srv/src",
                "--dest-root", "/srv/dst",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == ade_transfer.EXIT_LOCKED
        assert "concurrent transfer run already holds lock" in proc.stderr


# ---------------------------------------------------------------------------
# Regression tests for Codex P1 findings #1-#5
# ---------------------------------------------------------------------------


def _make_dest_runner(path: Path, call_log: Path) -> Path:
    """Create an injectable --dest-cmd runner that logs routed calls and executes remote argv."""
    return _write_exec(
        path,
        f"""
import json, subprocess, sys
from pathlib import Path
argv = sys.argv[1:]
dest_host = None
if "--dest-host" in argv:
    idx = argv.index("--dest-host")
    dest_host = argv[idx + 1]
if "--" in argv:
    sep = argv.index("--")
    remote_argv = argv[sep + 1:]
else:
    remote_argv = argv
with open({str(call_log)!r}, "a", encoding="utf-8") as fh:
    fh.write(json.dumps({{"tool": "dest-cmd", "dest_host": dest_host, "remote_argv": remote_argv}}) + "\\n")
proc = subprocess.run(remote_argv, stdin=sys.stdin, stdout=sys.stdout, stderr=sys.stderr, check=False)
sys.exit(proc.returncode)
""",
    )


def _make_fake_paseo(
    path: Path,
    call_log: Path,
    paseo_state_path: Path,
) -> Path:
    """Create a fake `paseo` CLI supporting `agent inspect <id> --json` and `agent archive <id>`."""
    return _write_exec(
        path,
        f"""
import json, sys
from pathlib import Path
state_path = Path({str(paseo_state_path)!r})
state = json.loads(state_path.read_text(encoding="utf-8"))
argv = sys.argv[1:]
host = None
rest = []
i = 0
while i < len(argv):
    if argv[i] == "--host" and i + 1 < len(argv):
        host = argv[i + 1]
        i += 2
    else:
        rest.append(argv[i])
        i += 1
with open({str(call_log)!r}, "a", encoding="utf-8") as fh:
    fh.write(json.dumps({{"tool": "paseo", "host": host, "argv": rest}}) + "\\n")
if len(rest) >= 3 and rest[0] == "agent" and rest[1] == "inspect":
    agent_id = rest[2]
    if state.get("inspect_fail"):
        print("inspect error", file=sys.stderr)
        sys.exit(1)
    agents = state.get("agents", {{}})
    if agent_id not in agents:
        print(f"Agent not found: {{agent_id}}", file=sys.stderr)
        sys.exit(1)
    print(json.dumps(agents[agent_id]))
    sys.exit(0)
if len(rest) >= 3 and rest[0] == "agent" and rest[1] == "archive":
    agent_id = rest[2]
    agents = state.get("agents", {{}})
    if agent_id not in agents:
        print(f"Agent not found: {{agent_id}}", file=sys.stderr)
        sys.exit(1)
    if state.get("archive_fail"):
        print("archive failed", file=sys.stderr)
        sys.exit(1)
    if not state.get("archive_noop"):
        agents[agent_id]["Archived"] = True
        agents[agent_id]["ArchivedAt"] = "2026-12-19T00:00:00Z"
        agents[agent_id]["Status"] = "closed"
        state_path.write_text(json.dumps(state), encoding="utf-8")
    print(json.dumps({{"ok": True, "id": agent_id}}))
    sys.exit(0)
sys.exit(2)
""",
    )


def test_p1_1_remote_destination_routing_fails_closed_without_transport_and_routes_through_dest_cmd(
    tmp_path: Path,
) -> None:
    src_root = tmp_path / "src-root"
    dst_root = tmp_path / "dst-root"
    state_dir = tmp_path / "state"
    src_claude = tmp_path / "src-claude"
    dst_claude = tmp_path / "dst-claude"
    call_log = tmp_path / "calls.jsonl"
    cfg_file = tmp_path / "fake-cfg.json"

    repos = _make_git_repo_with_worktree(src_root)
    _seed_claude_transcript(src_claude, repos["main"])
    tools = _make_fake_tools(tmp_path, src_root=src_root, dst_root=dst_root, call_log=call_log, state_cfg_path=cfg_file)
    base = _base_cli_args(
        state_dir=state_dir,
        src_root=src_root,
        dst_root=dst_root,
        src_claude=src_claude,
        dst_claude=dst_claude,
        tools=tools,
        transfer_id="xfer-p1-1-fail",
        include_dest_cmd=False,
    )

    # Without --dest-cmd / --dest-ssh / --local-dest (and host-src != host-dst), Stage 1 must fail closed
    # instead of running destination-local ade-host-parity locally on the source host.
    no_transport = subprocess.run(
        [str(BIN_DIR / "ade-transfer"), "run", "--apply", *base],
        capture_output=True,
        text=True,
        check=False,
    )
    assert no_transport.returncode == ade_transfer.EXIT_ERROR
    assert "destination transport" in no_transport.stderr.lower() or "--dest-ssh" in no_transport.stderr
    assert not any(c["tool"] == "ade-host-parity" for c in _read_calls(call_log))

    # Even with a pre-collected --dest-parity-report, remote destination stages must fail closed without
    # a destination transport (never running destination-local transfer-rebind on source).
    parity_file = tmp_path / "pre-parity.json"
    parity_file.write_text(
        json.dumps({"schema": 1, "server_id": "srv-dst", "ok": True, "missing": []}),
        encoding="utf-8",
    )
    parity_file.chmod(0o600)
    call_log.unlink(missing_ok=True)
    with_report_only = subprocess.run(
        [
            str(BIN_DIR / "ade-transfer"),
            "run",
            "--apply",
            "--dest-parity-report", str(parity_file),
            *_base_cli_args(
                state_dir=state_dir,
                src_root=src_root,
                dst_root=dst_root,
                src_claude=src_claude,
                dst_claude=dst_claude,
                tools=tools,
                transfer_id="xfer-p1-1-report-only",
                include_dest_cmd=False,
            ),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert with_report_only.returncode == ade_transfer.EXIT_ERROR
    assert not any(c["tool"] == "ade-tell-all-local" and c.get("sub") == "transfer-rebind" for c in _read_calls(call_log))

    # With explicit --dest-cmd, destination-local primitives route through dest-cmd while source primitives run locally.
    call_log.unlink(missing_ok=True)
    dest_runner = _make_dest_runner(tmp_path / "dest-runner", call_log)
    routed = subprocess.run(
        [
            str(BIN_DIR / "ade-transfer"),
            "run",
            "--apply",
            "--dest-cmd", str(dest_runner),
            *_base_cli_args(
                state_dir=state_dir,
                src_root=src_root,
                dst_root=dst_root,
                src_claude=src_claude,
                dst_claude=dst_claude,
                tools=tools,
                transfer_id="xfer-p1-1-routed",
                include_dest_cmd=False,
            ),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert routed.returncode == 0, routed.stderr
    calls = _read_calls(call_log)
    dest_calls = [c for c in calls if c["tool"] == "dest-cmd"]
    assert dest_calls, "expected destination-local commands to route through --dest-cmd"
    assert all(c["dest_host"] == "host-dst" for c in dest_calls)
    assert any(str(tools["parity"]) in c["remote_argv"] for c in dest_calls)
    assert any("transfer-rebind" in c["remote_argv"] for c in dest_calls)
    assert not any("transfer-plan" in c["remote_argv"] for c in dest_calls)
    assert not any("quiet" in c["remote_argv"] for c in dest_calls)


def test_p1_2_manifest_destination_cwd_slug_workspace_id_mapping(tmp_path: Path) -> None:
    src_root = tmp_path / "src-root"
    dst_root = tmp_path / "dst-root"
    state_dir = tmp_path / "state"
    src_claude = tmp_path / "src-claude"
    dst_claude = tmp_path / "dst-claude"
    call_log = tmp_path / "calls.jsonl"
    cfg_file = tmp_path / "fake-cfg.json"

    repos = _make_git_repo_with_worktree(src_root)
    _seed_claude_transcript(src_claude, repos["main"])
    tools = _make_fake_tools(tmp_path, src_root=src_root, dst_root=dst_root, call_log=call_log, state_cfg_path=cfg_file)

    dst_main = dst_root / "demo-repo-wks_main1234"
    dst_wt = dst_root / "demo-repo-wt-wks_wt5678"

    # Override fake-tell-all-local to emit REAL ade_tell_all_local.transfer_plan() shape:
    # `cwd` (not `source_cwd`) and `destination_cwd = <dest-root>/<slug>-<wid>`.
    real_plan_tell_all = _write_exec(
        tmp_path / "real-shape-tell-all",
        f"""
import json, os, sys
from pathlib import Path
sub = sys.argv[1]
if sub == "transfer-plan":
    out_path = Path(sys.argv[sys.argv.index("--output") + 1])
    manifest = {{
        "version": 1,
        "source_server_id": "srv-src",
        "dest_server_id": "srv-dst",
        "dest_root": {str(dst_root)!r},
        "leads": [{OLD_LEAD_ID!r}],
        "eligible_for_native_set": True,
        "workspaces": [
            {{
                "source_workspace_id": "wks_main1234",
                "repo": "demo-repo",
                "box": "LEAD",
                "cwd": {str(repos['main'])!r},
                "destination_cwd": {str(dst_main)!r},
                "agents": [
                    {{
                        "old_agent_id": {OLD_LEAD_ID!r},
                        "session_id": {SESSION_ID!r},
                        "provider": "claude",
                        "model": "claude-opus-4-6",
                        "permission_mode": "bypassPermissions",
                    }}
                ],
            }},
            {{
                "source_workspace_id": "wks_wt5678",
                "repo": "demo-repo",
                "box": "WORKTREE",
                "cwd": {str(repos['wt'])!r},
                "destination_cwd": {str(dst_wt)!r},
                "agents": [],
            }},
        ],
        "coordination_roles": [],
    }}
    out_path.write_text(json.dumps(manifest), encoding="utf-8")
    os.chmod(out_path, 0o600)
    print(json.dumps(manifest))
    sys.exit(0)
if sub == "quiet":
    print(json.dumps({{"status": "quiet", "active": [], "idle_count": 1}}))
    sys.exit(0)
if sub == "transfer-rebind":
    print(json.dumps({{
        "mode": "apply" if "--apply" in sys.argv else "dry-run",
        "dest_server_id": "srv-dst",
        "blockers": [],
        "workspace_ids": {{"wks_main1234": "wks_dst_1", "wks_wt5678": "wks_dst_2"}},
        "lead_ids": {{{OLD_LEAD_ID!r}: {NEW_LEAD_ID!r}}},
        "label_updates": [{{
            "old_agent_id": {OLD_LEAD_ID!r},
            "new_agent_id": {NEW_LEAD_ID!r},
            "labels": {{"ade.transferred_from": f"srv-src:{OLD_LEAD_ID}"}},
        }}],
        "source_labels": {{{OLD_LEAD_ID!r}: {{"ade.transferred_to": f"srv-dst:{NEW_LEAD_ID}"}}}},
        "coordination_actions": [],
    }}))
    sys.exit(0)
sys.exit(2)
""",
    )
    tools["tell_all"] = real_plan_tell_all
    dest_runner = _make_dest_runner(tmp_path / "dest-runner", call_log)

    proc = subprocess.run(
        [
            str(BIN_DIR / "ade-transfer"),
            "run",
            "--apply",
            "--dest-cmd", str(dest_runner),
            *_base_cli_args(
                state_dir=state_dir,
                src_root=src_root,
                dst_root=dst_root,
                src_claude=src_claude,
                dst_claude=dst_claude,
                tools=tools,
                transfer_id="xfer-p1-2-manifest-paths",
            ),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr

    # Workspaces MUST be populated at manifest destination_cwd paths (NOT blind src_root->dst_root).
    assert (dst_main / "README.md").is_file()
    assert not (dst_root / "demo-repo").exists()
    assert (dst_wt / ".git").is_file()
    assert not (dst_root / "demo-repo-wt").exists()

    # Worktree pointers and symlinks MUST reference exact mapped destination_cwd paths.
    wt_git_text = (dst_wt / ".git").read_text(encoding="utf-8").strip()
    assert wt_git_text == f"gitdir: {dst_main}/.git/worktrees/demo-repo-wt"
    backlink_text = (dst_main / ".git" / "worktrees" / "demo-repo-wt" / "gitdir").read_text(encoding="utf-8").strip()
    assert backlink_text == f"{dst_wt}/.git"
    assert os.readlink(dst_wt / "README-link.md") == str(dst_main / "README.md")
    assert (dst_main / ".git" / "hooks" / "pre-commit").read_text(encoding="utf-8").startswith("#!/usr/bin/env bash\n")

    # Git HEAD on both mapped destination workspaces must work cleanly and match source.
    assert ade_transfer.read_git_head(dst_main) == ade_transfer.read_git_head(repos["main"])
    assert ade_transfer.read_git_head(dst_wt) == ade_transfer.read_git_head(repos["wt"])

    # Rewritten Claude transcript must use the mapped destination_cwd slug.
    dst_slug = ade_transfer.claude_project_slug(str(dst_main))
    assert (dst_claude / "projects" / dst_slug / f"{SESSION_ID}.jsonl").is_file()


def test_p1_3_rsync_mode_runs_destination_rewrites_before_head_verification(tmp_path: Path) -> None:
    src_root = tmp_path / "src-root"
    dst_root = tmp_path / "dst-root"
    state_dir = tmp_path / "state"
    src_claude = tmp_path / "src-claude"
    dst_claude = tmp_path / "dst-claude"
    call_log = tmp_path / "calls.jsonl"
    cfg_file = tmp_path / "fake-cfg.json"

    repos = _make_git_repo_with_worktree(src_root)
    _seed_claude_transcript(src_claude, repos["main"])
    tools = _make_fake_tools(tmp_path, src_root=src_root, dst_root=dst_root, call_log=call_log, state_cfg_path=cfg_file)

    dst_main = dst_root / "demo-repo-wks_main1234"
    dst_wt = dst_root / "demo-repo-wt-wks_wt5678"

    # Fake tell-all with real destination_cwd layout.
    tools["tell_all"] = _write_exec(
        tmp_path / "rsync-tell-all",
        f"""
import json, os, sys
from pathlib import Path
sub = sys.argv[1]
if sub == "transfer-plan":
    out_path = Path(sys.argv[sys.argv.index("--output") + 1])
    manifest = {{
        "version": 1,
        "source_server_id": "srv-src",
        "dest_server_id": "srv-dst",
        "dest_root": {str(dst_root)!r},
        "leads": [{OLD_LEAD_ID!r}],
        "eligible_for_native_set": True,
        "workspaces": [
            {{
                "source_workspace_id": "wks_main1234",
                "repo": "demo-repo",
                "box": "LEAD",
                "cwd": {str(repos['main'])!r},
                "destination_cwd": {str(dst_main)!r},
                "agents": [{{
                    "old_agent_id": {OLD_LEAD_ID!r},
                    "session_id": {SESSION_ID!r},
                    "provider": "claude",
                    "model": "claude-opus-4-6",
                    "permission_mode": "bypassPermissions",
                }}],
            }},
            {{
                "source_workspace_id": "wks_wt5678",
                "repo": "demo-repo",
                "box": "WORKTREE",
                "cwd": {str(repos['wt'])!r},
                "destination_cwd": {str(dst_wt)!r},
                "agents": [],
            }},
        ],
        "coordination_roles": [],
    }}
    out_path.write_text(json.dumps(manifest), encoding="utf-8")
    os.chmod(out_path, 0o600)
    print(json.dumps(manifest))
    sys.exit(0)
if sub == "quiet":
    print(json.dumps({{"status": "quiet", "active": [], "idle_count": 1}}))
    sys.exit(0)
if sub == "transfer-rebind":
    print(json.dumps({{
        "mode": "apply" if "--apply" in sys.argv else "dry-run",
        "dest_server_id": "srv-dst",
        "blockers": [],
        "workspace_ids": {{"wks_main1234": "wks_dst_1", "wks_wt5678": "wks_dst_2"}},
        "lead_ids": {{{OLD_LEAD_ID!r}: {NEW_LEAD_ID!r}}},
        "label_updates": [{{
            "old_agent_id": {OLD_LEAD_ID!r},
            "new_agent_id": {NEW_LEAD_ID!r},
            "labels": {{"ade.transferred_from": f"srv-src:{OLD_LEAD_ID}"}},
        }}],
        "source_labels": {{{OLD_LEAD_ID!r}: {{"ade.transferred_to": f"srv-dst:{NEW_LEAD_ID}"}}}},
        "coordination_actions": [],
    }}))
    sys.exit(0)
sys.exit(2)
""",
    )

    # Fake rsync that copies src -> dest_path (stripping host: prefix) without rewriting git pointers/hooks/symlinks.
    fake_rsync = _write_exec(
        tmp_path / "fake-rsync",
        f"""
import json, os, shutil, sys
from pathlib import Path
argv = sys.argv[1:]
with open({str(call_log)!r}, "a", encoding="utf-8") as fh:
    fh.write(json.dumps({{"tool": "rsync", "argv": argv}}) + "\\n")
if "--dry-run" in argv:
    sys.exit(0)
src_spec, dst_spec = argv[-2], argv[-1]
src = Path(src_spec.rstrip("/"))
dst_raw = dst_spec.split(":", 1)[1] if ":" in dst_spec else dst_spec
dst = Path(dst_raw.rstrip("/"))
dst.mkdir(parents=True, exist_ok=True)
for dirpath, dirnames, filenames in os.walk(src, followlinks=False):
    rel = Path(dirpath).relative_to(src)
    dirnames[:] = [d for d in dirnames if d not in (".venv", "node_modules")]
    for d in dirnames:
        (dst / rel / d).mkdir(parents=True, exist_ok=True)
    for f in filenames:
        if f in (".env", "app_credentials.json"):
            continue
        sp = Path(dirpath) / f
        dp = dst / rel / f
        dp.parent.mkdir(parents=True, exist_ok=True)
        if sp.is_symlink():
            if dp.exists() or dp.is_symlink():
                dp.unlink()
            os.symlink(os.readlink(sp), dp)
        else:
            shutil.copy2(sp, dp)
sys.exit(0)
""",
    )
    dest_runner = _make_dest_runner(tmp_path / "dest-runner", call_log)

    proc = subprocess.run(
        [
            str(BIN_DIR / "ade-transfer"),
            "run",
            "--apply",
            "--sync-mode", "rsync",
            "--rsync-bin", str(fake_rsync),
            "--dest-cmd", str(dest_runner),
            *_base_cli_args(
                state_dir=state_dir,
                src_root=src_root,
                dst_root=dst_root,
                src_claude=src_claude,
                dst_claude=dst_claude,
                tools=tools,
                transfer_id="xfer-p1-3-rsync",
            ),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    ledger = json.loads(proc.stdout)
    stage3 = ledger["stages"]["sync_repo_worktrees"]["artifacts"]
    assert len(stage3["pointers"]["rewritten"]) == 2
    assert len(stage3["hooks"]["rewritten"]) == 1
    assert len(stage3["symlinks"]["rewritten"]) == 1

    # Verify destination rewrite ran AFTER rsync and BEFORE remote HEAD verification!
    calls = _read_calls(call_log)
    rsync_indices = [i for i, c in enumerate(calls) if c["tool"] == "rsync"]
    rewrite_indices = [
        i for i, c in enumerate(calls)
        if c["tool"] == "dest-cmd" and "rewrite-dest" in c["remote_argv"]
    ]
    head_indices = [
        i for i, c in enumerate(calls)
        if c["tool"] == "dest-cmd" and "rev-parse" in c["remote_argv"]
    ]
    assert len(rsync_indices) == 2
    assert len(rewrite_indices) == 1
    assert len(head_indices) == 2
    assert max(rsync_indices) < rewrite_indices[0] < min(head_indices)

    # Destination linked worktree pointer, hook, and symlink must all be rewritten on disk.
    assert (dst_wt / ".git").read_text(encoding="utf-8").strip() == f"gitdir: {dst_main}/.git/worktrees/demo-repo-wt"
    assert (dst_main / ".git" / "hooks" / "pre-commit").read_text(encoding="utf-8").startswith("#!/usr/bin/env bash\n")
    assert os.readlink(dst_wt / "README-link.md") == str(dst_main / "README.md")


def test_p1_4_captures_source_model_and_permission_mode_without_manifest_fields(tmp_path: Path) -> None:
    src_root = tmp_path / "src-root"
    dst_root = tmp_path / "dst-root"
    state_dir = tmp_path / "state"
    src_claude = tmp_path / "src-claude"
    dst_claude = tmp_path / "dst-claude"
    call_log = tmp_path / "calls.jsonl"
    cfg_file = tmp_path / "fake-cfg.json"
    paseo_state_file = tmp_path / "paseo-state.json"

    repos = _make_git_repo_with_worktree(src_root)
    _seed_claude_transcript(src_claude, repos["main"])
    tools = _make_fake_tools(tmp_path, src_root=src_root, dst_root=dst_root, call_log=call_log, state_cfg_path=cfg_file)

    # Real ade_tell_all_local.preflight_workspace() emits NO model and NO permission_mode!
    tools["tell_all"] = _write_exec(
        tmp_path / "no-model-tell-all",
        f"""
import json, os, sys
from pathlib import Path
sub = sys.argv[1]
if sub == "transfer-plan":
    out_path = Path(sys.argv[sys.argv.index("--output") + 1])
    manifest = {{
        "version": 1,
        "source_server_id": "srv-src",
        "dest_server_id": "srv-dst",
        "dest_root": {str(dst_root)!r},
        "leads": [{OLD_LEAD_ID!r}],
        "eligible_for_native_set": True,
        "workspaces": [
            {{
                "source_workspace_id": "wks_main1234",
                "repo": "demo-repo",
                "box": "LEAD",
                "cwd": {str(repos['main'])!r},
                "destination_cwd": {str(dst_root / 'demo-repo-wks_main1234')!r},
                "agents": [{{
                    "old_agent_id": {OLD_LEAD_ID!r},
                    "session_id": {SESSION_ID!r},
                    "provider": "claude",
                    "title": "Demo Lead",
                    "labels": {{}},
                    "archived": False,
                    "status": "idle",
                }}],
            }},
        ],
        "coordination_roles": [],
    }}
    out_path.write_text(json.dumps(manifest), encoding="utf-8")
    os.chmod(out_path, 0o600)
    print(json.dumps(manifest))
    sys.exit(0)
if sub == "quiet":
    print(json.dumps({{"status": "quiet", "active": [], "idle_count": 1}}))
    sys.exit(0)
if sub == "transfer-rebind":
    print(json.dumps({{
        "mode": "apply" if "--apply" in sys.argv else "dry-run",
        "dest_server_id": "srv-dst",
        "blockers": [],
        "workspace_ids": {{"wks_main1234": "wks_dst_1"}},
        "lead_ids": {{{OLD_LEAD_ID!r}: {NEW_LEAD_ID!r}}},
        "label_updates": [{{
            "old_agent_id": {OLD_LEAD_ID!r},
            "new_agent_id": {NEW_LEAD_ID!r},
            "labels": {{"ade.transferred_from": f"srv-src:{OLD_LEAD_ID}"}},
        }}],
        "source_labels": {{{OLD_LEAD_ID!r}: {{"ade.transferred_to": f"srv-dst:{NEW_LEAD_ID}"}}}},
        "coordination_actions": [],
    }}))
    sys.exit(0)
sys.exit(2)
""",
    )

    # Real paseo-set-model get omits permission_mode!
    model_state_file = tmp_path / "p14-model-state.json"
    model_state_file.write_text(json.dumps({NEW_LEAD_ID: {"model": "default-model"}}), encoding="utf-8")
    tools["set_model"] = _write_exec(
        tmp_path / "real-shape-set-model",
        f"""
import json, sys
from pathlib import Path
mfile = Path({str(model_state_file)!r})
mstate = json.loads(mfile.read_text(encoding="utf-8"))
with open({str(call_log)!r}, "a", encoding="utf-8") as fh:
    fh.write(json.dumps({{"tool": "paseo-set-model", "argv": sys.argv[1:]}}) + "\\n")
cmd = sys.argv[1]
agent = sys.argv[2]
if cmd == "get":
    entry = mstate.get(agent, {{"model": "unknown"}})
    print(json.dumps({{"id": agent, "provider": "claude", "model": entry["model"], "status": "idle", "archived": False}}))
    sys.exit(0)
if cmd == "set":
    new_model = sys.argv[3]
    mstate[agent] = {{"model": new_model}}
    mfile.write_text(json.dumps(mstate), encoding="utf-8")
    print(json.dumps({{"ok": True, "id": agent, "model": new_model}}))
    sys.exit(0)
sys.exit(2)
""",
    )

    paseo_state_file.write_text(
        json.dumps({
            "agents": {
                OLD_LEAD_ID: {
                    "Id": OLD_LEAD_ID,
                    "Provider": "claude",
                    "Model": "claude-opus-4-6",
                    "Mode": "bypassPermissions",
                    "Status": "idle",
                    "Archived": False,
                },
                NEW_LEAD_ID: {
                    "Id": NEW_LEAD_ID,
                    "Provider": "claude",
                    "Model": "default-model",
                    "Mode": "bypassPermissions",
                    "Status": "idle",
                    "Archived": False,
                },
            }
        }),
        encoding="utf-8",
    )
    fake_paseo = _make_fake_paseo(tmp_path / "fake-paseo", call_log, paseo_state_file)
    # Fake retire marks source agent archived in paseo_state_file too.
    tools["retire_cmd"] = _write_exec(
        tmp_path / "p14-retire",
        f"""
import json, sys
from pathlib import Path
req = json.load(sys.stdin)
sp = Path({str(paseo_state_file)!r})
st = json.loads(sp.read_text(encoding="utf-8"))
for old_id in req.get("agent_map", {{}}):
    if old_id in st["agents"]:
        st["agents"][old_id]["Archived"] = True
        st["agents"][old_id]["Status"] = "closed"
sp.write_text(json.dumps(st), encoding="utf-8")
print(json.dumps({{"ok": True, "retired": sorted(req.get("agent_map", {{}}).keys())}}))
""",
    )
    dest_runner = _make_dest_runner(tmp_path / "dest-runner", call_log)

    # A) Happy path: source model + Mode captured before import, restored on destination via paseo-set-model set.
    ok_proc = subprocess.run(
        [
            str(BIN_DIR / "ade-transfer"),
            "run",
            "--apply",
            "--dest-cmd", str(dest_runner),
            "--paseo-bin", str(fake_paseo),
            *_base_cli_args(
                state_dir=state_dir,
                src_root=src_root,
                dst_root=dst_root,
                src_claude=src_claude,
                dst_claude=dst_claude,
                tools=tools,
                transfer_id="xfer-p1-4-ok",
            ),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert ok_proc.returncode == 0, ok_proc.stderr
    ok_ledger = json.loads(ok_proc.stdout)
    checks = ok_ledger["stages"]["stage_transcripts_import"]["artifacts"]["model_checks"]
    assert len(checks) == 1
    assert checks[0]["expected_model"] == "claude-opus-4-6"
    assert checks[0]["verified_model"] == "claude-opus-4-6"
    assert checks[0]["restored"] is True
    assert checks[0]["expected_mode"] == "bypassPermissions"
    assert checks[0]["verified_mode"] == "bypassPermissions"

    # B) Destination permission mode mismatch must fail closed even though manifest lacked permission_mode!
    pstate = json.loads(paseo_state_file.read_text(encoding="utf-8"))
    pstate["agents"][OLD_LEAD_ID]["Archived"] = False
    pstate["agents"][NEW_LEAD_ID]["Mode"] = "default"
    paseo_state_file.write_text(json.dumps(pstate), encoding="utf-8")
    model_state_file.write_text(json.dumps({NEW_LEAD_ID: {"model": "default-model"}}), encoding="utf-8")

    mismatch_proc = subprocess.run(
        [
            str(BIN_DIR / "ade-transfer"),
            "run",
            "--apply",
            "--dest-cmd", str(dest_runner),
            "--paseo-bin", str(fake_paseo),
            *_base_cli_args(
                state_dir=state_dir,
                src_root=src_root,
                dst_root=dst_root,
                src_claude=src_claude,
                dst_claude=dst_claude,
                tools=tools,
                transfer_id="xfer-p1-4-mismatch",
            ),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert mismatch_proc.returncode == ade_transfer.EXIT_ERROR
    assert "permission mode mismatch" in mismatch_proc.stderr.lower()

    # C) When source model/permission mode cannot be captured at all, fail closed (never silently skip!).
    pstate["inspect_fail"] = True
    paseo_state_file.write_text(json.dumps(pstate), encoding="utf-8")
    missing_capture = subprocess.run(
        [
            str(BIN_DIR / "ade-transfer"),
            "run",
            "--apply",
            "--dest-cmd", str(dest_runner),
            "--paseo-bin", str(fake_paseo),
            *_base_cli_args(
                state_dir=state_dir,
                src_root=src_root,
                dst_root=dst_root,
                src_claude=src_claude,
                dst_claude=dst_claude,
                tools=tools,
                transfer_id="xfer-p1-4-no-capture",
                include_dest_cmd=False,
            ),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert missing_capture.returncode == ade_transfer.EXIT_ERROR
    assert "paseo agent inspect failed" in missing_capture.stderr.lower()


def test_p1_5_omitted_retire_cmd_fails_closed_against_live_source_agents(tmp_path: Path) -> None:
    src_root = tmp_path / "src-root"
    dst_root = tmp_path / "dst-root"
    state_dir = tmp_path / "state"
    src_claude = tmp_path / "src-claude"
    dst_claude = tmp_path / "dst-claude"
    call_log = tmp_path / "calls.jsonl"
    cfg_file = tmp_path / "fake-cfg.json"
    paseo_state_file = tmp_path / "paseo-state.json"

    repos = _make_git_repo_with_worktree(src_root)
    _seed_claude_transcript(src_claude, repos["main"])
    tools = _make_fake_tools(tmp_path, src_root=src_root, dst_root=dst_root, call_log=call_log, state_cfg_path=cfg_file)
    paseo_state_file.write_text(
        json.dumps({
            "agents": {
                OLD_LEAD_ID: {
                    "Id": OLD_LEAD_ID,
                    "Provider": "claude",
                    "Model": "claude-opus-4-6",
                    "Mode": "bypassPermissions",
                    "Status": "idle",
                    "Archived": False,
                },
                NEW_LEAD_ID: {
                    "Id": NEW_LEAD_ID,
                    "Provider": "claude",
                    "Model": "claude-opus-4-6",
                    "Mode": "bypassPermissions",
                    "Status": "idle",
                    "Archived": False,
                },
            }
        }),
        encoding="utf-8",
    )
    fake_paseo = _make_fake_paseo(tmp_path / "fake-paseo", call_log, paseo_state_file)
    dest_runner = _make_dest_runner(tmp_path / "dest-runner", call_log)

    # Strip --retire-cmd from CLI args to test default omitted --retire-cmd!
    cli_no_retire = [
        "--state-dir", str(state_dir),
        "--transfer-id", "xfer-p1-5-live",
        "--repo", "demo-repo",
        "--source-host", "host-src",
        "--dest-host", "host-dst",
        "--dest-server-id", "srv-dst",
        "--source-root", str(src_root),
        "--dest-root", str(dst_root),
        "--src-claude-dir", str(src_claude),
        "--dest-claude-dir", str(dst_claude),
        "--dest-cmd", str(dest_runner),
        "--paseo-bin", str(fake_paseo),
        "--ade-host-parity", str(tools["parity"]),
        "--ade-tell-all-local", str(tools["tell_all"]),
        "--import-cmd", str(tools["import_cmd"]),
        "--paseo-set-model", str(tools["set_model"]),
        "--ade-coord", str(tools["coord"]),
        "--ade-lead-of", str(tools["lead_of"]),
        "--ade-send-guard", str(tools["send_guard"]),
        "--json",
    ]

    # A) Source agent is STILL LIVE and --retire-cmd is omitted -> MUST FAIL CLOSED!
    live_proc = subprocess.run(
        [str(BIN_DIR / "ade-transfer"), "run", "--apply", *cli_no_retire],
        capture_output=True,
        text=True,
        check=False,
    )
    assert live_proc.returncode == ade_transfer.EXIT_ERROR
    ledger_live = ade_transfer.load_ledger(state_dir / "xfer-p1-5-live.json")
    st6_live = ledger_live["stages"]["verify_retire_source"]
    assert st6_live["status"] == ade_transfer.STAGE_STATUS_FAILED
    assert st6_live["artifacts"].get("source_retired") is not True

    # B) Once source agent is actually archived, resuming succeeds and records source_retired=True.
    pstate = json.loads(paseo_state_file.read_text(encoding="utf-8"))
    pstate["agents"][OLD_LEAD_ID]["Archived"] = True
    pstate["agents"][OLD_LEAD_ID]["Status"] = "closed"
    paseo_state_file.write_text(json.dumps(pstate), encoding="utf-8")

    resumed_ok = subprocess.run(
        [str(BIN_DIR / "ade-transfer"), "run", "--apply", "--resume", "xfer-p1-5-live", *cli_no_retire],
        capture_output=True,
        text=True,
        check=False,
    )
    assert resumed_ok.returncode == 0, resumed_ok.stderr
    ledger_done = json.loads(resumed_ok.stdout)
    assert ledger_done["stages"]["verify_retire_source"]["status"] == ade_transfer.STAGE_STATUS_DONE
    assert ledger_done["stages"]["verify_retire_source"]["artifacts"]["source_retired"] is True

    # C) Built-in --retire-via-paseo-archive archives a live source agent and verifies archival before completing.
    pstate["agents"][OLD_LEAD_ID]["Archived"] = False
    pstate["agents"][OLD_LEAD_ID]["Status"] = "idle"
    paseo_state_file.write_text(json.dumps(pstate), encoding="utf-8")
    cli_archive = [
        x if x != "xfer-p1-5-live" else "xfer-p1-5-archive"
        for x in cli_no_retire
    ]
    archive_proc = subprocess.run(
        [str(BIN_DIR / "ade-transfer"), "run", "--apply", "--retire-via-paseo-archive", *cli_archive],
        capture_output=True,
        text=True,
        check=False,
    )
    assert archive_proc.returncode == 0, archive_proc.stderr
    ledger_arch = json.loads(archive_proc.stdout)
    assert ledger_arch["stages"]["verify_retire_source"]["status"] == ade_transfer.STAGE_STATUS_DONE
    assert ledger_arch["stages"]["verify_retire_source"]["artifacts"]["source_retired"] is True
    assert json.loads(paseo_state_file.read_text(encoding="utf-8"))["agents"][OLD_LEAD_ID]["Archived"] is True


def test_p1_ssh_transport_and_stage_manifest_routing(tmp_path: Path) -> None:
    """Verify --dest-ssh + --dest-ade-root routes parity, rewrite-dest, stage-manifest, and transfer-rebind over SSH."""
    src_root = tmp_path / "src-root"
    dst_root = tmp_path / "dst-root"
    state_dir = tmp_path / "state"
    dest_state_dir = tmp_path / "dest-state"
    src_claude = tmp_path / "src-claude"
    dst_claude = tmp_path / "dst-claude"
    call_log = tmp_path / "calls.jsonl"
    cfg_file = tmp_path / "fake-cfg.json"

    repos = _make_git_repo_with_worktree(src_root)
    _seed_claude_transcript(src_claude, repos["main"])
    tools = _make_fake_tools(tmp_path, src_root=src_root, dst_root=dst_root, call_log=call_log, state_cfg_path=cfg_file)

    # Create a fake destination ADE root with symlinks to our fake tools + real ade-transfer!
    dest_ade_root = tmp_path / "remote-ade"
    (dest_ade_root / "bin").mkdir(parents=True)
    os.symlink(str(tools["parity"]), str(dest_ade_root / "bin" / "ade-host-parity"))
    os.symlink(str(tools["tell_all"]), str(dest_ade_root / "bin" / "ade-tell-all-local"))
    os.symlink(str(BIN_DIR / "ade-transfer"), str(dest_ade_root / "bin" / "ade-transfer"))

    # Fake ssh parses shlex-quoted remote command and runs it with destination ADE_TRANSFER_STATE_DIR.
    fake_ssh = _write_exec(
        tmp_path / "fake-ssh",
        f"""
import json, os, shlex, subprocess, sys
argv = sys.argv[1:]
sep = argv.index("--")
target = argv[sep + 1]
remote_cmd = argv[sep + 2]
parsed = shlex.split(remote_cmd)
with open({str(call_log)!r}, "a", encoding="utf-8") as fh:
    fh.write(json.dumps({{"tool": "ssh", "target": target, "parsed": parsed}}) + "\\n")
env = dict(os.environ)
env["ADE_TRANSFER_STATE_DIR"] = {str(dest_state_dir)!r}
proc = subprocess.run(parsed, stdin=sys.stdin, stdout=sys.stdout, stderr=sys.stderr, env=env, check=False)
sys.exit(proc.returncode)
""",
    )

    proc = subprocess.run(
        [
            str(BIN_DIR / "ade-transfer"),
            "run",
            "--apply",
            "--dest-ssh", "ops@host-dst",
            "--dest-ade-root", str(dest_ade_root),
            "--ssh-bin", str(fake_ssh),
            *_base_cli_args(
                state_dir=state_dir,
                src_root=src_root,
                dst_root=dst_root,
                src_claude=src_claude,
                dst_claude=dst_claude,
                tools=tools,
                transfer_id="xfer-p1-ssh",
                include_dest_cmd=False,
            ),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    calls = _read_calls(call_log)
    ssh_calls = [c for c in calls if c["tool"] == "ssh"]
    assert all(c["target"] == "ops@host-dst" for c in ssh_calls)
    assert any(c["parsed"][0] == str(dest_ade_root / "bin" / "ade-host-parity") for c in ssh_calls)
    assert any("rewrite-dest" in c["parsed"] for c in ssh_calls)
    assert any("stage-manifest" in c["parsed"] for c in ssh_calls)
    assert any("transfer-rebind" in c["parsed"] for c in ssh_calls)
    # Staged manifest on destination must exist with mode 0600!
    staged_manifest = dest_state_dir / "xfer-p1-ssh.staged-manifest.json"
    assert staged_manifest.is_file()
    assert stat.S_IMODE(staged_manifest.stat().st_mode) == 0o600


def test_copy_safe_tree_rejects_symlinked_dest_dir_component(tmp_path: Path) -> None:
    src = tmp_path / "src"
    dst = tmp_path / "dst"
    outside = tmp_path / "outside"
    (src / "pivot" / "sub").mkdir(parents=True)
    (src / "pivot" / "sub" / "payload.txt").write_text("pwn\n", encoding="utf-8")
    outside.mkdir()
    (outside / "sub").mkdir()
    dst.mkdir()
    # Pre-existing intermediate symlink inside destination pointing outside dst.
    os.symlink(str(outside), dst / "pivot")

    policy = ade_transfer.SyncPolicy((), (), ())
    with pytest.raises(ade_transfer.TransferError, match="symlink"):
        ade_transfer.copy_safe_tree(src, dst, policy)
    assert not (outside / "sub" / "payload.txt").exists()



