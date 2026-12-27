"""Unit and integration tests for bin/ade_transfer.py and bin/ade-transfer."""
from __future__ import annotations

import argparse
import json
import os
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Mapping, Sequence, Tuple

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

    paseo_state_file = tmp_path / "fake-paseo-state.json"
    paseo_state_file.write_text(
        json.dumps({
            "local_server_id": src_server,
            "agents": {
                OLD_LEAD_ID: {
                    "ServerId": src_server,
                    "Id": OLD_LEAD_ID,
                    "Provider": "claude",
                    "Model": "claude-opus-4-6",
                    "Mode": "bypassPermissions",
                    "Status": "idle",
                    "Archived": False,
                    "Labels": {},
                },
                NEW_LEAD_ID: {
                    "ServerId": dst_server,
                    "Id": NEW_LEAD_ID,
                    "Provider": "claude",
                    "Model": "default-model",
                    "Mode": "bypassPermissions",
                    "Status": "idle",
                    "Archived": False,
                    "Labels": {},
                },
            },
        }),
        encoding="utf-8",
    )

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
    if "--apply" in sys.argv and not blockers:
        pfile = Path({str(paseo_state_file)!r})
        pstate = json.loads(pfile.read_text(encoding="utf-8"))
        pstate["agents"][{NEW_LEAD_ID!r}]["Labels"]["ade.transferred_from"] = tfrom
        if cfg.get("bad_transferred_to"):
            pstate["agents"][{OLD_LEAD_ID!r}]["Labels"]["ade.transferred_to"] = "wrong:id"
        pfile.write_text(json.dumps(pstate), encoding="utf-8")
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
    fh.write(json.dumps({{
        "tool": "ade-coord",
        "argv": sys.argv[1:],
        "req": req,
        "paseo_agent_id": os.environ.get("PASEO_AGENT_ID"),
        "paseo_agent_cwd": os.environ.get("PASEO_AGENT_CWD"),
        "paseo_workspace_id": os.environ.get("PASEO_WORKSPACE_ID"),
    }}) + "\\n")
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
pfile = Path({str(paseo_state_file)!r})
if pfile.exists():
    pstate = json.loads(pfile.read_text(encoding="utf-8"))
    labels_map = req.get("retirement_labels") or {{}}
    for old_id, new_id in (req.get("agent_map") or {{}}).items():
        if old_id in pstate.get("agents", {{}}):
            pstate["agents"][old_id]["Archived"] = True
            pstate["agents"][old_id]["ArchivedAt"] = "2026-12-19T00:00:00Z"
            pstate["agents"][old_id]["Status"] = "closed"
            cur = dict(pstate["agents"][old_id].get("Labels") or {{}})
            cur.update(labels_map.get(old_id) or {{
                "ade.transferred_to": f"{{req.get('dest_server_id')}}:{{new_id}}",
                "ade.retired_to": new_id,
                "ade.retired": "1",
            }})
            pstate["agents"][old_id]["Labels"] = cur
    pfile.write_text(json.dumps(pstate), encoding="utf-8")
with open({str(call_log)!r}, "a") as fh:
    fh.write(json.dumps({{"tool": "retire-cmd", "req": req}}) + "\\n")
print(json.dumps({{"ok": True, "retired": sorted(req.get("agent_map", {{}}).keys())}}))
""",
    )

    dest_runner = _make_dest_runner(fdir / "fake-dest-runner", call_log)
    fake_paseo = _make_stateful_paseo(fdir / "fake-paseo", call_log, paseo_state_file, local_server_id=src_server)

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
        "paseo": fake_paseo,
        "paseo_state": paseo_state_file,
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
    include_paseo_bin: bool = True,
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
    if include_paseo_bin and "paseo" in tools:
        args.extend(["--paseo-bin", str(tools["paseo"])])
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

    # 3. `run --apply --resume` executes all 6 mutating stages (running from outside controller session).
    call_log.unlink()
    apply_env = {
        **os.environ,
        "PASEO_AGENT_ID": OUTSIDE_CONTROLLER_ID,
        "PASEO_AGENT_CWD": "/tmp/controller-cwd",
        "PASEO_WORKSPACE_ID": "wks_controller",
    }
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

    # Verify ade-coord ran with PASEO_AGENT_ID, PASEO_AGENT_CWD, PASEO_WORKSPACE_ID unset and resource_free=True.
    coord_calls = [c for c in calls if c["tool"] == "ade-coord"]
    assert len(coord_calls) == 1
    assert coord_calls[0]["paseo_agent_id"] is None
    assert coord_calls[0]["paseo_agent_cwd"] is None
    assert coord_calls[0]["paseo_workspace_id"] is None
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

    # Clear the fault and resume via `--resume` — stages 1..3 (and Stage 4 import-cmd!) must NOT be re-executed.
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
            "--paseo-bin", str(tools["paseo"]),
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
    assert not any(c["tool"] == "ade-tell-all-local" and c.get("sub") == "transfer-plan" for c in resumed_calls)
    # Stage 2 quiet was NOT re-run; only Stage 6 pre-retire quiet re-check ran (H3).
    quiet_calls = [c for c in resumed_calls if c["tool"] == "ade-tell-all-local" and c.get("sub") == "quiet"]
    assert len(quiet_calls) == 1 and "pre-retire" in " ".join(quiet_calls[0]["argv"])
    # M1: import-cmd was NOT re-invoked on resume.
    assert not any(c["tool"] == "import-cmd" for c in resumed_calls)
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

    # Deterministic rsync argv includes -rltDz --executability --no-perms, -s, -e BatchMode, and --exclude rules.
    rsync_argv = ade_transfer.build_rsync_args(src_a, "host-dst:/srv/dst/", policy, rsync_bin="/usr/bin/rsync", dry_run=True)
    assert rsync_argv[:5] == ["/usr/bin/rsync", "-rltDz", "--executability", "--no-perms", "--dry-run"]
    assert "-s" in rsync_argv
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
    ("cfg_override", "expected_err", "pre_retire"),
    [
        ({"parity_ok": False}, "ade-host-parity failed", True),
        ({"transfer_plan_eligible": False}, "transfer-plan refused", True),
        ({"quiet_active": ["agent-busy"]}, "quiesce incomplete", True),
        ({"model_readback_stale": True}, "model restore readback mismatch", True),
        ({"permission_mode": "default"}, "permission mode mismatch", True),
        ({"rebind_blockers": [{"reason": "missing_dest"}]}, "transfer-rebind failed", True),
        ({"coord_claims": ["claim-1"]}, "non-resource-free role", True),
        ({"coord_resource_free": False}, "non-resource-free role", True),
        ({"bad_transferred_from": True}, "ade.transferred_from mismatch", True),
        ({"bad_transferred_to": True}, "ade.transferred_to mismatch", True),
        ({"lead_of_host": "host-src"}, "refusing source retirement", True),
        ({"lead_of_server": "srv-wrong"}, "refusing source retirement", True),
        ({"lead_of_verified": False}, "refusing source retirement", True),
        ({"send_guard_exit": 4, "send_guard_action": "refuse"}, "ade-send-guard", False),
        ({"send_guard_target": OLD_LEAD_ID}, "ade-send-guard target mismatch", False),
        ({"send_guard_server": "srv-wrong"}, "ade-send-guard server mismatch", False),
    ],
)
def test_fail_closed_gates_prevent_source_retirement(
    tmp_path: Path,
    cfg_override: Dict[str, Any],
    expected_err: str,
    pre_retire: bool,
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
    if pre_retire:
        assert not tools["retire_marker"].exists()
    else:
        ledger = ade_transfer.load_ledger(state_dir / "xfer-gate-test.json")
        assert ledger["stages"]["verify_retire_source"]["status"] == ade_transfer.STAGE_STATUS_FAILED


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
            "--paseo-bin", str(tools["paseo"]),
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
    assert not any(c["tool"] == "ade-tell-all-local" and c.get("sub") == "transfer-plan" for c in resumed_calls)
    quiet_calls = [c for c in resumed_calls if c["tool"] == "ade-tell-all-local" and c.get("sub") == "quiet"]
    assert len(quiet_calls) == 1 and "pre-retire" in " ".join(quiet_calls[0]["argv"])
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
    dest_state_dir = path.parent / "dest-state"
    return _write_exec(
        path,
        f"""
import json, os, subprocess, sys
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
env = dict(os.environ)
env["ADE_TRANSFER_STATE_DIR"] = {str(dest_state_dir)!r}
proc = subprocess.run(remote_argv, stdin=sys.stdin, stdout=sys.stdout, stderr=sys.stderr, env=env, check=False)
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
    if "--apply" in sys.argv:
        pfile = Path({str(tools['paseo_state'])!r})
        pstate = json.loads(pfile.read_text(encoding="utf-8"))
        pstate["agents"][{NEW_LEAD_ID!r}]["Labels"]["ade.transferred_from"] = f"srv-src:{OLD_LEAD_ID}"
        pfile.write_text(json.dumps(pstate), encoding="utf-8")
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
                include_dest_cmd=False,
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
    if "--apply" in sys.argv:
        pfile = Path({str(tools['paseo_state'])!r})
        pstate = json.loads(pfile.read_text(encoding="utf-8"))
        pstate["agents"][{NEW_LEAD_ID!r}]["Labels"]["ade.transferred_from"] = f"srv-src:{OLD_LEAD_ID}"
        pfile.write_text(json.dumps(pstate), encoding="utf-8")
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
                include_dest_cmd=False,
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
    assert len(head_indices) == 4  # 2 in Stage 3 parity + 2 in Stage 6 pre-retire ref parity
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
    if "--apply" in sys.argv:
        sp = Path({str(paseo_state_file)!r})
        st = json.loads(sp.read_text(encoding="utf-8"))
        st["agents"][{NEW_LEAD_ID!r}].setdefault("Labels", {{}})["ade.transferred_from"] = f"srv-src:{OLD_LEAD_ID}"
        sp.write_text(json.dumps(st), encoding="utf-8")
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
                    "Labels": {},
                },
                NEW_LEAD_ID: {
                    "Id": NEW_LEAD_ID,
                    "Provider": "claude",
                    "Model": "default-model",
                    "Mode": "bypassPermissions",
                    "Status": "idle",
                    "Archived": False,
                    "Labels": {},
                },
            }
        }),
        encoding="utf-8",
    )
    fake_paseo = _make_stateful_paseo(tmp_path / "fake-paseo", call_log, paseo_state_file)
    # Fake retire stamps retirement labels and marks source agent archived in paseo_state_file.
    tools["retire_cmd"] = _write_exec(
        tmp_path / "p14-retire",
        f"""
import json, sys
from pathlib import Path
req = json.load(sys.stdin)
sp = Path({str(paseo_state_file)!r})
st = json.loads(sp.read_text(encoding="utf-8"))
for old_id, new_id in (req.get("agent_map") or {{}}).items():
    if old_id in st["agents"]:
        st["agents"][old_id]["Archived"] = True
        st["agents"][old_id]["Status"] = "closed"
        cur = dict(st["agents"][old_id].get("Labels") or {{}})
        cur.update({{
            "ade.transferred_to": f"{{req.get('dest_server_id')}}:{{new_id}}",
            "ade.retired_to": new_id,
            "ade.retired": "1",
        }})
        st["agents"][old_id]["Labels"] = cur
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
                include_dest_cmd=False,
                include_paseo_bin=False,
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
    pstate["agents"][OLD_LEAD_ID]["Labels"] = {}
    pstate["agents"][NEW_LEAD_ID]["Mode"] = "default"
    paseo_state_file.write_text(json.dumps(pstate), encoding="utf-8")
    model_state_file.write_text(json.dumps({NEW_LEAD_ID: {"model": "default-model"}}), encoding="utf-8")

    mismatch_proc = subprocess.run(
        [
            str(BIN_DIR / "ade-transfer"),
            "run",
            "--apply",
            "--allow-nonempty-dest",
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
                include_dest_cmd=False,
                include_paseo_bin=False,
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
                include_paseo_bin=False,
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

    repos = _make_git_repo_with_worktree(src_root)
    _seed_claude_transcript(src_claude, repos["main"])
    tools = _make_fake_tools(tmp_path, src_root=src_root, dst_root=dst_root, call_log=call_log, state_cfg_path=cfg_file)
    paseo_state_file = tools["paseo_state"]
    fake_paseo = tools["paseo"]
    dest_runner = tools["dest_runner"]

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

    # B) Once source agent is actually labeled & archived, resuming succeeds and records source_retired=True.
    pstate = json.loads(paseo_state_file.read_text(encoding="utf-8"))
    pstate["agents"][OLD_LEAD_ID]["Archived"] = True
    pstate["agents"][OLD_LEAD_ID]["Status"] = "closed"
    pstate["agents"][OLD_LEAD_ID]["Labels"] = {
        "ade.retired": "1",
        "ade.retired_to": NEW_LEAD_ID,
        "ade.transferred_to": f"srv-dst:{NEW_LEAD_ID}",
    }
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

    # C) Built-in --retire-via-paseo-archive stamps labels + archives a live source agent and verifies readback!
    pstate["agents"][OLD_LEAD_ID]["Archived"] = False
    pstate["agents"][OLD_LEAD_ID]["Status"] = "idle"
    pstate["agents"][OLD_LEAD_ID]["Labels"] = {}
    pstate["agents"][NEW_LEAD_ID]["Labels"] = {}
    paseo_state_file.write_text(json.dumps(pstate), encoding="utf-8")
    cli_archive = [
        x if x != "xfer-p1-5-live" else "xfer-p1-5-archive"
        for x in cli_no_retire
    ]
    archive_proc = subprocess.run(
        [str(BIN_DIR / "ade-transfer"), "run", "--apply", "--allow-nonempty-dest", "--retire-via-paseo-archive", *cli_archive],
        capture_output=True,
        text=True,
        check=False,
    )
    assert archive_proc.returncode == 0, archive_proc.stderr
    ledger_arch = json.loads(archive_proc.stdout)
    assert ledger_arch["stages"]["verify_retire_source"]["status"] == ade_transfer.STAGE_STATUS_DONE
    assert ledger_arch["stages"]["verify_retire_source"]["artifacts"]["source_retired"] is True
    final_old = json.loads(paseo_state_file.read_text(encoding="utf-8"))["agents"][OLD_LEAD_ID]
    assert final_old["Archived"] is True
    assert final_old["Labels"]["ade.retired"] == "1"
    assert final_old["Labels"]["ade.retired_to"] == NEW_LEAD_ID
    assert final_old["Labels"]["ade.transferred_to"] == f"srv-dst:{NEW_LEAD_ID}"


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
        ade_transfer.copy_safe_tree(src, dst, policy, allow_nonempty_dest=True)
    assert not (outside / "sub" / "payload.txt").exists()


# ---------------------------------------------------------------------------
# Regression tests for lead adversary BLOCK findings (H1-H4, M1-M8, L1-L4)
# ---------------------------------------------------------------------------

OUTSIDE_CONTROLLER_ID = "99999999-9999-4999-8999-999999999999"


def _make_stateful_paseo(
    path: Path,
    call_log: Path,
    paseo_state_path: Path,
    *,
    local_server_id: str = "srv-src",
) -> Path:
    """Create a stateful fake `paseo` CLI compatible with real `bin/ade_send_guard.py` and `bin/ade_transfer.py`."""
    return _write_exec(
        path,
        f"""
import json, sys
from pathlib import Path

state_path = Path({str(paseo_state_path)!r})
state = json.loads(state_path.read_text(encoding="utf-8"))
argv = sys.argv[1:]
host = None
server = None
rest = []
i = 0
while i < len(argv):
    if argv[i] == "--host" and i + 1 < len(argv):
        host = argv[i + 1]
        i += 2
    elif argv[i] == "--server" and i + 1 < len(argv):
        server = argv[i + 1]
        i += 2
    else:
        rest.append(argv[i])
        i += 1

with open({str(call_log)!r}, "a", encoding="utf-8") as fh:
    fh.write(json.dumps({{"tool": "paseo", "host": host, "server": server, "argv": rest}}) + "\\n")

if rest[:2] == ["daemon", "status"]:
    srv = server or state.get("local_server_id", {local_server_id!r})
    print(json.dumps({{"connectedDaemon": "reachable", "serverId": srv}}))
    sys.exit(0)

if rest[:2] == ["host", "ls"]:
    print(json.dumps(state.get("hosts", [])))
    sys.exit(0)

if rest[:2] == ["agent", "inspect"] and len(rest) >= 3:
    agent_id = rest[2]
    if state.get("inspect_fail"):
        print("inspect error", file=sys.stderr)
        sys.exit(1)
    agents = state.get("agents", {{}})
    if agent_id not in agents:
        print(json.dumps({{"error": {{"code": "AGENT_NOT_FOUND"}}}}))
        sys.exit(1)
    rec = dict(agents[agent_id])
    if server and rec.get("ServerId") and rec["ServerId"] != server:
        print(json.dumps({{"error": {{"code": "AGENT_NOT_FOUND"}}}}))
        sys.exit(1)
    print(json.dumps(rec))
    sys.exit(0)

if rest[:2] == ["agent", "update"] and len(rest) >= 3:
    agent_id = rest[2]
    agents = state.get("agents", {{}})
    if agent_id not in agents:
        print(f"Agent not found: {{agent_id}}", file=sys.stderr)
        sys.exit(1)
    if state.get("update_fail"):
        print("update failed", file=sys.stderr)
        sys.exit(1)
    labels = dict(agents[agent_id].get("Labels") or {{}})
    j = 3
    while j < len(rest):
        if rest[j] == "--label" and j + 1 < len(rest):
            k, _, v = rest[j + 1].partition("=")
            labels[k] = v
            j += 2
        else:
            j += 1
    if not state.get("update_noop"):
        agents[agent_id]["Labels"] = labels
        state_path.write_text(json.dumps(state), encoding="utf-8")
    print(json.dumps({{"ok": True, "id": agent_id, "Labels": labels}}))
    sys.exit(0)

if rest[:2] == ["agent", "archive"] and len(rest) >= 3:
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

if rest and rest[0] == "ls":
    rows = []
    for aid, rec in state.get("agents", {{}}).items():
        rows.append({{
            "id": aid,
            "archivedAt": rec.get("ArchivedAt") if rec.get("Archived") else None,
            "labels": rec.get("Labels") or {{}},
            "status": rec.get("Status", "idle"),
        }})
    print(json.dumps(rows))
    sys.exit(0)

sys.exit(2)
""",
    )


def test_h1_real_ade_send_guard_stage6_order_label_archive_then_redirect(tmp_path: Path) -> None:
    """H1: Real bin/ade_send_guard.py does NOT redirect before Stage 6 stamps labels + archives source,
    and DOES redirect cleanly (exit 3) after Stage 6 labels + archives source."""
    src_root = tmp_path / "src-root"
    dst_root = tmp_path / "dst-root"
    state_dir = tmp_path / "state"
    src_claude = tmp_path / "src-claude"
    dst_claude = tmp_path / "dst-claude"
    call_log = tmp_path / "calls.jsonl"
    cfg_file = tmp_path / "fake-cfg.json"
    paseo_state_file = tmp_path / "paseo-state.json"
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    paseo_bin_dir = tmp_path / "paseo-bin"
    paseo_bin_dir.mkdir()

    repos = _make_git_repo_with_worktree(src_root)
    _seed_claude_transcript(src_claude, repos["main"])
    tools = _make_fake_tools(tmp_path, src_root=src_root, dst_root=dst_root, call_log=call_log, state_cfg_path=cfg_file)

    paseo_state_file.write_text(
        json.dumps({
            "local_server_id": "srv-src",
            "agents": {
                OLD_LEAD_ID: {
                    "ServerId": "srv-src",
                    "Id": OLD_LEAD_ID,
                    "Provider": "claude",
                    "Model": "claude-opus-4-6",
                    "Mode": "bypassPermissions",
                    "Status": "idle",
                    "Archived": False,
                    "Labels": {},
                },
                NEW_LEAD_ID: {
                    "ServerId": "srv-dst",
                    "Id": NEW_LEAD_ID,
                    "Provider": "claude",
                    "Model": "default-model",
                    "Mode": "bypassPermissions",
                    "Status": "idle",
                    "Archived": False,
                    "Labels": {},
                },
            },
        }),
        encoding="utf-8",
    )
    fake_paseo = _make_stateful_paseo(paseo_bin_dir / "paseo", call_log, paseo_state_file)

    # Override tell_all so transfer-rebind --apply actually stamps destination ade.transferred_from in live Paseo state.
    tools["tell_all"] = _write_exec(
        tmp_path / "h1-tell-all",
        f"""
import json, os, sys
from pathlib import Path
sub = sys.argv[1]
with open({str(call_log)!r}, "a", encoding="utf-8") as fh:
    fh.write(json.dumps({{"tool": "ade-tell-all-local", "sub": sub, "argv": sys.argv[1:]}}) + "\\n")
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
                "source_workspace_id": "wks_main",
                "repo": "demo-repo",
                "box": "LEAD",
                "cwd": {str(repos['main'])!r},
                "destination_cwd": {str(dst_root / 'demo-repo-wks_main')!r},
                "agents": [{{
                    "old_agent_id": {OLD_LEAD_ID!r},
                    "session_id": {SESSION_ID!r},
                    "provider": "claude",
                    "model": "claude-opus-4-6",
                    "permission_mode": "bypassPermissions",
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
    if "--apply" in sys.argv:
        sp = Path({str(paseo_state_file)!r})
        st = json.loads(sp.read_text(encoding="utf-8"))
        st["agents"][{NEW_LEAD_ID!r}]["Labels"]["ade.transferred_from"] = f"srv-src:{OLD_LEAD_ID}"
        sp.write_text(json.dumps(st), encoding="utf-8")
    print(json.dumps({{
        "mode": "apply" if "--apply" in sys.argv else "dry-run",
        "dest_server_id": "srv-dst",
        "blockers": [],
        "workspace_ids": {{"wks_main": "wks_dst_main"}},
        "lead_ids": {{{OLD_LEAD_ID!r}: {NEW_LEAD_ID!r}}},
        "label_updates": [{{
            "old_agent_id": {OLD_LEAD_ID!r},
            "new_agent_id": {NEW_LEAD_ID!r},
            "labels": {{"ade.transferred_from": f"srv-src:{OLD_LEAD_ID}"}},
        }}],
        "coordination_actions": [],
    }}))
    sys.exit(0)
sys.exit(2)
""",
    )

    guard_env = {
        **os.environ,
        "PATH": f"{paseo_bin_dir}:{os.environ.get('PATH', '')}",
        "HOME": str(fake_home),
        "ADE_PASEO_TRANSPORT": "cli",
        "ADE_FLEET_DISABLE_LEADS": "1",
        "ADE_COORD_ENROLLMENT_MARKER": str(fake_home / "no-enrollment.json"),
        "PASEO_AGENT_ID": OUTSIDE_CONTROLLER_ID,
    }

    # BEFORE Stage 6 stamps labels + archives source: REAL bin/ade_send_guard.py must NOT redirect!
    pre_guard = subprocess.run(
        [sys.executable, str(BIN_DIR / "ade_send_guard.py"), OLD_LEAD_ID],
        capture_output=True,
        text=True,
        check=False,
        env=guard_env,
    )
    assert pre_guard.returncode == 0, pre_guard.stderr
    assert json.loads(pre_guard.stdout)["action"] == "pass"

    # Run full apply using the REAL bin/ade_send_guard.py (NOT a fake send-guard!) and --retire-via-paseo-archive.
    proc = subprocess.run(
        [
            str(BIN_DIR / "ade-transfer"),
            "run",
            "--apply",
            "--retire-via-paseo-archive",
            "--state-dir", str(state_dir),
            "--transfer-id", "xfer-h1-real-guard",
            "--repo", "demo-repo",
            "--source-host", "host-src",
            "--dest-host", "host-dst",
            "--dest-server-id", "srv-dst",
            "--source-root", str(src_root),
            "--dest-root", str(dst_root),
            "--src-claude-dir", str(src_claude),
            "--dest-claude-dir", str(dst_claude),
            "--dest-cmd", str(tools["dest_runner"]),
            "--paseo-bin", str(fake_paseo),
            "--ade-host-parity", str(tools["parity"]),
            "--ade-tell-all-local", str(tools["tell_all"]),
            "--import-cmd", str(tools["import_cmd"]),
            "--paseo-set-model", str(tools["set_model"]),
            "--ade-coord", str(tools["coord"]),
            "--ade-lead-of", str(tools["lead_of"]),
            "--ade-send-guard", str(BIN_DIR / "ade_send_guard.py"),
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
        env=guard_env,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
    ledger = json.loads(proc.stdout)
    st6 = ledger["stages"]["verify_retire_source"]
    assert st6["status"] == ade_transfer.STAGE_STATUS_DONE
    assert st6["artifacts"]["source_retired"] is True
    assert st6["artifacts"]["send_guard"][0]["action"] == "redirect"
    assert st6["artifacts"]["send_guard"][0]["target"] == NEW_LEAD_ID
    assert st6["artifacts"]["send_guard"][0]["target_server_id"] == "srv-dst"

    # Verify source agent was actually labeled AND archived in Paseo state.
    final_src = json.loads(paseo_state_file.read_text(encoding="utf-8"))["agents"][OLD_LEAD_ID]
    assert final_src["Archived"] is True
    assert final_src["Labels"]["ade.retired"] == "1"
    assert final_src["Labels"]["ade.retired_to"] == NEW_LEAD_ID
    assert final_src["Labels"]["ade.transferred_to"] == f"srv-dst:{NEW_LEAD_ID}"

    # Verify REAL bin/ade_send_guard.py now returns exit 3 redirect!
    post_guard = subprocess.run(
        [sys.executable, str(BIN_DIR / "ade_send_guard.py"), OLD_LEAD_ID],
        capture_output=True,
        text=True,
        check=False,
        env=guard_env,
    )
    assert post_guard.returncode == 3, post_guard.stderr
    post_dec = json.loads(post_guard.stdout)
    assert post_dec["action"] == "redirect"
    assert post_dec["target"] == NEW_LEAD_ID
    assert post_dec["target_server_id"] == "srv-dst"


def test_h2_preserves_git_tracked_build_and_dist_files_in_local_and_rsync_and_checks_tracked_parity(
    tmp_path: Path,
) -> None:
    """H2: Git-tracked files under build/ or dist/ are preserved in local and rsync modes,
    untracked caches are still excluded, and Stage 3 parity fails closed if a tracked file is missing."""
    src_repo = tmp_path / "repo"
    src_repo.mkdir()
    git_env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.invalid",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.invalid",
    }
    subprocess.run(["git", "-C", str(src_repo), "init", "-b", "main"], check=True, capture_output=True, env=git_env)
    (src_repo / "keep.py").write_text("x = 1\n", encoding="utf-8")
    (src_repo / "pkg" / "build").mkdir(parents=True)
    (src_repo / "pkg" / "build" / "gen.py").write_text("GEN = True\n", encoding="utf-8")
    (src_repo / "docs" / "dist").mkdir(parents=True)
    (src_repo / "docs" / "dist" / "a.md").write_text("# Dist Doc\n", encoding="utf-8")
    subprocess.run(
        ["git", "-C", str(src_repo), "add", "keep.py", "pkg/build/gen.py", "docs/dist/a.md"],
        check=True,
        capture_output=True,
        env=git_env,
    )
    subprocess.run(["git", "-C", str(src_repo), "commit", "-m", "tracked build/dist"], check=True, capture_output=True, env=git_env)

    # Untracked caches that MUST still be excluded.
    (src_repo / "build").mkdir()
    (src_repo / "build" / "tmp.o").write_text("obj\n", encoding="utf-8")
    (src_repo / "pkg" / "build" / "untracked.o").write_text("obj2\n", encoding="utf-8")
    (src_repo / "node_modules").mkdir()
    (src_repo / "node_modules" / "junk.js").write_text("1\n", encoding="utf-8")

    policy = ade_transfer.load_sync_deny_policy()

    # 1. Local copy mode preserves tracked pkg/build/gen.py and docs/dist/a.md while excluding untracked caches.
    dst_local = tmp_path / "dst-local"
    ade_transfer.copy_safe_tree(src_repo, dst_local, policy)
    assert (dst_local / "keep.py").is_file()
    assert (dst_local / "pkg" / "build" / "gen.py").is_file()
    assert (dst_local / "docs" / "dist" / "a.md").is_file()
    assert not (dst_local / "build" / "tmp.o").exists()
    assert not (dst_local / "pkg" / "build" / "untracked.o").exists()
    assert not (dst_local / "node_modules").exists()

    # 2. Real rsync mode preserves tracked pkg/build/gen.py and docs/dist/a.md while excluding untracked caches.
    dst_rsync = tmp_path / "dst-rsync"
    dst_rsync.mkdir()
    rsync_argv = ade_transfer.build_rsync_args(src_repo, str(dst_rsync) + "/", policy, dry_run=False)
    rproc = subprocess.run(rsync_argv, capture_output=True, text=True, check=False)
    assert rproc.returncode == 0, rproc.stderr
    assert (dst_rsync / "keep.py").is_file()
    assert (dst_rsync / "pkg" / "build" / "gen.py").is_file()
    assert (dst_rsync / "docs" / "dist" / "a.md").is_file()
    assert not (dst_rsync / "build" / "tmp.o").exists()
    assert not (dst_rsync / "pkg" / "build" / "untracked.o").exists()
    assert not (dst_rsync / "node_modules").exists()

    # 3. Missing tracked file on destination MUST fail parity even though HEAD SHA matches!
    (dst_local / "pkg" / "build" / "gen.py").unlink()
    assert ade_transfer.read_git_head(src_repo) == ade_transfer.read_git_head(dst_local)
    with pytest.raises(ade_transfer.TransferError, match="tracked|parity|porcelain|missing"):
        ade_transfer.verify_head_parity({"main": src_repo}, {"main": dst_local})


def test_h3_resume_refuses_source_retirement_when_repo_or_transcript_advanced_after_copy(tmp_path: Path) -> None:
    """H3: Advancing source repo or transcript between Stage 3/4 and resumed Stage 6 MUST refuse retirement."""
    for drift_kind in ("repo_commit", "transcript_append"):
        sub = tmp_path / drift_kind
        sub.mkdir()
        src_root = sub / "src-root"
        dst_root = sub / "dst-root"
        state_dir = sub / "state"
        src_claude = sub / "src-claude"
        dst_claude = sub / "dst-claude"
        call_log = sub / "calls.jsonl"
        cfg_file = sub / "fake-cfg.json"

        repos = _make_git_repo_with_worktree(src_root)
        tfile = _seed_claude_transcript(src_claude, repos["main"])
        tools = _make_fake_tools(sub, src_root=src_root, dst_root=dst_root, call_log=call_log, state_cfg_path=cfg_file)

        # Force Stage 5 failure first so Stages 1..4 complete.
        cfg = json.loads(cfg_file.read_text(encoding="utf-8"))
        cfg["rebind_blockers"] = [{"reason": "temporary_blocker"}]
        cfg_file.write_text(json.dumps(cfg), encoding="utf-8")

        base = _base_cli_args(
            state_dir=state_dir,
            src_root=src_root,
            dst_root=dst_root,
            src_claude=src_claude,
            dst_claude=dst_claude,
            tools=tools,
            transfer_id=f"xfer-h3-{drift_kind}",
        )
        run1 = subprocess.run([str(BIN_DIR / "ade-transfer"), "run", "--apply", *base], capture_output=True, text=True, check=False)
        assert run1.returncode == ade_transfer.EXIT_ERROR
        assert not tools["retire_marker"].exists()

        # Advance source AFTER Stage 3/4!
        if drift_kind == "repo_commit":
            git_env = {
                **os.environ,
                "GIT_AUTHOR_NAME": "Test",
                "GIT_AUTHOR_EMAIL": "test@example.invalid",
                "GIT_COMMITTER_NAME": "Test",
                "GIT_COMMITTER_EMAIL": "test@example.invalid",
            }
            (repos["main"] / "later_work.txt").write_text("new commit after copy\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repos["main"]), "add", "later_work.txt"], check=True, capture_output=True, env=git_env)
            subprocess.run(["git", "-C", str(repos["main"]), "commit", "--no-verify", "-m", "post-copy work"], check=True, capture_output=True, env=git_env)
        else:
            with open(tfile, "a", encoding="utf-8") as fh:
                fh.write(json.dumps({"type": "user", "cwd": str(repos["main"]), "text": "post-copy turn"}) + "\n")

        # Clear Stage 5 blocker and resume: Stage 6 MUST refuse to retire drifted source!
        cfg["rebind_blockers"] = []
        cfg_file.write_text(json.dumps(cfg), encoding="utf-8")
        run2 = subprocess.run(
            [str(BIN_DIR / "ade-transfer"), "run", "--apply", "--resume", f"xfer-h3-{drift_kind}", *base],
            capture_output=True,
            text=True,
            check=False,
        )
        assert run2.returncode == ade_transfer.EXIT_ERROR, f"{drift_kind}: expected Stage 6 refusal, got rc=0"
        assert "changed" in run2.stderr.lower() or "drift" in run2.stderr.lower() or "stale" in run2.stderr.lower()
        assert not tools["retire_marker"].exists()


def test_h4_plan_write_ledger_refuses_overwrite_without_force_and_backs_up_with_force(tmp_path: Path) -> None:
    """H4: Second `plan --write-ledger` on an existing transfer_id refuses overwrite without --force,
    and creates a 0600 timestamped backup when --force is passed."""
    state_dir = tmp_path / "state"
    lpath = ade_transfer.ledger_path_for(state_dir, "xfer-h4-01")
    existing = ade_transfer.init_ledger(
        transfer_id="xfer-h4-01",
        repo="demo-repo",
        source_host="host-a",
        dest_host="host-b",
        dest_server_id="srv-b",
        source_root="/srv/src",
        dest_root="/srv/dst",
        mode="apply",
    )
    existing["stages"]["verify_retire_source"]["status"] = ade_transfer.STAGE_STATUS_DONE
    existing["stages"]["verify_retire_source"]["artifacts"] = {"source_retired": True}
    ade_transfer.save_ledger(lpath, existing)

    common = [
        str(BIN_DIR / "ade-transfer"),
        "plan",
        "--write-ledger",
        "--state-dir", str(state_dir),
        "--transfer-id", "xfer-h4-01",
        "--repo", "demo-repo",
        "--source-host", "host-a",
        "--dest-host", "host-b",
        "--dest-server-id", "srv-b",
        "--source-root", "/srv/src",
        "--dest-root", "/srv/dst",
        "--json",
    ]
    denied = subprocess.run(common, capture_output=True, text=True, check=False)
    assert denied.returncode == ade_transfer.EXIT_USAGE
    assert "already exists" in denied.stderr.lower()
    # Existing receipt MUST remain untouched!
    still = ade_transfer.load_ledger(lpath)
    assert still["stages"]["verify_retire_source"]["status"] == ade_transfer.STAGE_STATUS_DONE
    assert still["stages"]["verify_retire_source"]["artifacts"]["source_retired"] is True

    # With --force, a 0600 backup is created preserving the original receipt.
    forced = subprocess.run([*common, "--force"], capture_output=True, text=True, check=False)
    assert forced.returncode == 0, forced.stderr
    baks = list(state_dir.glob("xfer-h4-01.json.bak.*"))
    assert len(baks) == 1
    assert stat.S_IMODE(baks[0].stat().st_mode) == 0o600
    bak_data = json.loads(baks[0].read_text(encoding="utf-8"))
    assert bak_data["stages"]["verify_retire_source"]["artifacts"]["source_retired"] is True


def test_m1_stage4_import_resumable_without_duplicate_import_invocation(tmp_path: Path) -> None:
    """M1: Stage 4 persists agent_map immediately after import and passes --transfer-id;
    resume skips re-invoking --import-cmd."""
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
    cfg["model_set_fail"] = True
    cfg_file.write_text(json.dumps(cfg), encoding="utf-8")

    base = _base_cli_args(
        state_dir=state_dir,
        src_root=src_root,
        dst_root=dst_root,
        src_claude=src_claude,
        dst_claude=dst_claude,
        tools=tools,
        transfer_id="xfer-m1-01",
    )
    first = subprocess.run([str(BIN_DIR / "ade-transfer"), "run", "--apply", *base], capture_output=True, text=True, check=False)
    assert first.returncode == ade_transfer.EXIT_ERROR

    first_imports = [c for c in _read_calls(call_log) if c["tool"] == "import-cmd"]
    assert len(first_imports) == 1
    assert "--transfer-id" in first_imports[0]["argv"]
    assert "xfer-m1-01" in first_imports[0]["argv"]

    # agent_map must already be persisted in the failed Stage 4 ledger entry!
    ledger_mid = ade_transfer.load_ledger(state_dir / "xfer-m1-01.json")
    assert ledger_mid["stages"]["stage_transcripts_import"]["artifacts"].get("agent_map") == {OLD_LEAD_ID: NEW_LEAD_ID}

    cfg["model_set_fail"] = False
    cfg_file.write_text(json.dumps(cfg), encoding="utf-8")
    call_log.unlink()
    second = subprocess.run([str(BIN_DIR / "ade-transfer"), "run", "--apply", "--resume", "xfer-m1-01", *base], capture_output=True, text=True, check=False)
    assert second.returncode == 0, second.stderr
    second_imports = [c for c in _read_calls(call_log) if c["tool"] == "import-cmd"]
    assert second_imports == [], f"expected --import-cmd NOT to be re-invoked on resume, got {second_imports}"


def test_m2_m3_live_daemon_label_proof_before_coord_handoff_and_per_role_resume(tmp_path: Path) -> None:
    """M2 & M3: Stale/fake label_updates fail when live destination inspect disagrees (without calling ade-coord),
    and per-role coord handoffs persist incrementally so resume skips completed roles."""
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
            "local_server_id": "srv-src",
            "agents": {
                OLD_LEAD_ID: {
                    "ServerId": "srv-src",
                    "Id": OLD_LEAD_ID,
                    "Model": "claude-opus-4-6",
                    "Mode": "bypassPermissions",
                    "Status": "idle",
                    "Archived": False,
                    "Labels": {},
                },
                NEW_LEAD_ID: {
                    "ServerId": "srv-dst",
                    "Id": NEW_LEAD_ID,
                    "Model": "claude-opus-4-6",
                    "Mode": "bypassPermissions",
                    "Status": "idle",
                    "Archived": False,
                    # Intentionally MISSING ade.transferred_from even though transfer-rebind claims it!
                    "Labels": {},
                },
            },
        }),
        encoding="utf-8",
    )
    fake_paseo = _make_stateful_paseo(tmp_path / "fake-paseo", call_log, paseo_state_file)
    forged_proof = tmp_path / "forged-proof.json"
    forged_proof.write_text(
        json.dumps({
            "source_labels": {OLD_LEAD_ID: {"ade.transferred_to": f"srv-dst:{NEW_LEAD_ID}"}},
            "dest_labels": {NEW_LEAD_ID: {"ade.transferred_from": f"srv-src:{OLD_LEAD_ID}"}},
        }),
        encoding="utf-8",
    )
    forged_proof.chmod(0o600)

    # A) Even with forged --source-proof AND valid transfer-rebind label_updates, live daemon inspect disagrees ->
    # MUST fail closed AND NEVER call ade-coord!
    base = _base_cli_args(
        state_dir=state_dir,
        src_root=src_root,
        dst_root=dst_root,
        src_claude=src_claude,
        dst_claude=dst_claude,
        tools=tools,
        transfer_id="xfer-m2-m3-01",
        include_paseo_bin=False,
    )
    bad = subprocess.run(
        [
            str(BIN_DIR / "ade-transfer"),
            "run",
            "--apply",
            "--paseo-bin", str(fake_paseo),
            "--source-proof", str(forged_proof),
            *base,
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad.returncode == ade_transfer.EXIT_ERROR
    assert "ade.transferred_from" in bad.stderr
    assert not any(c["tool"] == "ade-coord" for c in _read_calls(call_log))

    # B) M3 per-role incremental persistence: 2 roles, role-b fails on run 1 -> role-a persisted;
    # on resume, role-a is NOT re-sent to ade-coord while role-b completes!
    sub_b = tmp_path / "part-b"
    sub_b.mkdir()
    src_b = sub_b / "src-root"
    dst_b = sub_b / "dst-root"
    state_b = sub_b / "state"
    sc_b = sub_b / "src-claude"
    dc_b = sub_b / "dst-claude"
    log_b = sub_b / "calls.jsonl"
    cfg_b = sub_b / "fake-cfg.json"
    repos_b = _make_git_repo_with_worktree(src_b)
    _seed_claude_transcript(sc_b, repos_b["main"])
    tools_b = _make_fake_tools(sub_b, src_root=src_b, dst_root=dst_b, call_log=log_b, state_cfg_path=cfg_b)

    coord_flag = sub_b / "fail-role-b.flag"
    coord_flag.write_text("1", encoding="utf-8")
    tools_b["tell_all"] = _write_exec(
        sub_b / "two-role-tell-all",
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
        "dest_root": {str(dst_b)!r},
        "leads": [{OLD_LEAD_ID!r}],
        "eligible_for_native_set": True,
        "workspaces": [{{
            "source_workspace_id": "wks_main",
            "repo": "demo-repo",
            "box": "LEAD",
            "cwd": {str(repos_b['main'])!r},
            "destination_cwd": {str(dst_b / 'demo-repo-wks_main')!r},
            "agents": [{{
                "old_agent_id": {OLD_LEAD_ID!r},
                "session_id": {SESSION_ID!r},
                "provider": "claude",
                "model": "claude-opus-4-6",
                "permission_mode": "bypassPermissions",
            }}],
        }}],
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
    if "--apply" in sys.argv:
        pf = Path({str(tools_b['paseo_state'])!r})
        ps = json.loads(pf.read_text(encoding="utf-8"))
        ps["agents"][{NEW_LEAD_ID!r}]["Labels"]["ade.transferred_from"] = f"srv-src:{OLD_LEAD_ID}"
        pf.write_text(json.dumps(ps), encoding="utf-8")
    print(json.dumps({{
        "mode": "apply" if "--apply" in sys.argv else "dry-run",
        "dest_server_id": "srv-dst",
        "blockers": [],
        "workspace_ids": {{"wks_main": "wks_dst"}},
        "lead_ids": {{{OLD_LEAD_ID!r}: {NEW_LEAD_ID!r}}},
        "label_updates": [{{
            "old_agent_id": {OLD_LEAD_ID!r},
            "new_agent_id": {NEW_LEAD_ID!r},
            "labels": {{"ade.transferred_from": f"srv-src:{OLD_LEAD_ID}"}},
        }}],
        "coordination_actions": [
            {{"role_id": "role-alpha", "resource_free": True, "source_claim_ids": [], "next_owner": {{"server": "srv-dst", "agent": {NEW_LEAD_ID!r}}}}},
            {{"role_id": "role-beta", "resource_free": True, "source_claim_ids": [], "next_owner": {{"server": "srv-dst", "agent": {NEW_LEAD_ID!r}}}}},
        ],
    }}))
    sys.exit(0)
sys.exit(2)
""",
    )
    tools_b["coord"] = _write_exec(
        sub_b / "flaky-coord",
        f"""
import json, sys
from pathlib import Path
req = json.load(sys.stdin)
with open({str(log_b)!r}, "a", encoding="utf-8") as fh:
    fh.write(json.dumps({{"tool": "ade-coord", "role_id": req["role_id"]}}) + "\\n")
if req["role_id"] == "role-beta" and Path({str(coord_flag)!r}).exists():
    print("transient NATS timeout", file=sys.stderr)
    sys.exit(1)
print(json.dumps({{"ok": True, "result": {{"role_id": req["role_id"], "status": "transferred"}}}}))
""",
    )
    base_b = _base_cli_args(
        state_dir=state_b,
        src_root=src_b,
        dst_root=dst_b,
        src_claude=sc_b,
        dst_claude=dc_b,
        tools=tools_b,
        transfer_id="xfer-m3-roles",
    )
    r1 = subprocess.run([str(BIN_DIR / "ade-transfer"), "run", "--apply", *base_b], capture_output=True, text=True, check=False)
    assert r1.returncode == ade_transfer.EXIT_ERROR
    mid_b = ade_transfer.load_ledger(state_b / "xfer-m3-roles.json")
    assert [r["role_id"] for r in mid_b["stages"]["rebind_labels_coord"]["artifacts"]["coord_results"]] == ["role-alpha"]

    coord_flag.unlink()
    log_b.unlink()
    r2 = subprocess.run([str(BIN_DIR / "ade-transfer"), "run", "--apply", "--resume", "xfer-m3-roles", *base_b], capture_output=True, text=True, check=False)
    assert r2.returncode == 0, r2.stderr
    coord_calls_r2 = [c["role_id"] for c in _read_calls(log_b) if c["tool"] == "ade-coord"]
    assert coord_calls_r2 == ["role-beta"], f"expected resume to skip role-alpha, got {coord_calls_r2}"


def test_m4_retire_cmd_requires_retired_list_and_always_reads_back_via_paseo_inspect(tmp_path: Path) -> None:
    """M4: --retire-cmd without explicit retired list fails closed, and readback via source paseo inspect always runs."""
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
    paseo_state_file = tools["paseo_state"]

    paseo_bin_dir = tmp_path / "bin"
    paseo_bin_dir.mkdir()
    _make_stateful_paseo(paseo_bin_dir / "paseo", call_log, paseo_state_file)
    path_env = {**os.environ, "PATH": f"{paseo_bin_dir}:{os.environ.get('PATH', '')}"}

    # Helper returns {"ok": true} WITHOUT "retired" list -> MUST fail closed!
    tools["retire_cmd"] = _write_exec(
        tmp_path / "bad-retire-no-list",
        'import json; print(json.dumps({"ok": True}))',
    )
    base = _base_cli_args(
        state_dir=state_dir,
        src_root=src_root,
        dst_root=dst_root,
        src_claude=src_claude,
        dst_claude=dst_claude,
        tools=tools,
        transfer_id="xfer-m4-nolist",
        include_paseo_bin=False,
    )
    p1 = subprocess.run([str(BIN_DIR / "ade-transfer"), "run", "--apply", *base], capture_output=True, text=True, check=False, env=path_env)
    assert p1.returncode == ade_transfer.EXIT_ERROR
    assert "retired" in p1.stderr.lower()

    # Helper returns {"ok": true, "retired": [OLD_LEAD_ID]} WITHOUT archiving source (and NO --paseo-bin passed) ->
    # readback via PATH paseo MUST still run and fail closed!
    tools["retire_cmd"] = _write_exec(
        tmp_path / "lying-retire",
        f'import json; print(json.dumps({{"ok": True, "retired": [{OLD_LEAD_ID!r}]}}))',
    )
    base2 = _base_cli_args(
        state_dir=state_dir,
        src_root=src_root,
        dst_root=dst_root,
        src_claude=src_claude,
        dst_claude=dst_claude,
        tools=tools,
        transfer_id="xfer-m4-lying",
        include_paseo_bin=False,
    )
    p2 = subprocess.run([str(BIN_DIR / "ade-transfer"), "run", "--apply", "--allow-nonempty-dest", *base2], capture_output=True, text=True, check=False, env=path_env)
    assert p2.returncode == ade_transfer.EXIT_ERROR
    assert "archived=false" in p2.stderr.lower() or "readback failed" in p2.stderr.lower()


def test_m5_self_archive_guard_and_full_paseo_env_scrub(tmp_path: Path) -> None:
    """M5: Controller refuses if caller's PASEO_AGENT_ID is inside source_agent_ids, and scrubs all 3 PASEO_* vars."""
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
        transfer_id="xfer-m5-self",
    )

    self_env = {**os.environ, "PASEO_AGENT_ID": OLD_LEAD_ID}
    res = subprocess.run(
        [str(BIN_DIR / "ade-transfer"), "run", "--apply", *base],
        capture_output=True,
        text=True,
        check=False,
        env=self_env,
    )
    assert res.returncode == ade_transfer.EXIT_ERROR
    assert "self" in res.stderr.lower()
    assert not any(c["tool"] == "ade-tell-all-local" and c.get("sub") == "quiet" for c in _read_calls(call_log))
    assert not tools["retire_marker"].exists()

    # Verify _clean_controller_env scrubs all 3 PASEO_* variables.
    cleaned = ade_transfer._clean_controller_env({
        "PASEO_AGENT_ID": OUTSIDE_CONTROLLER_ID,
        "PASEO_AGENT_CWD": "/tmp/cwd",
        "PASEO_WORKSPACE_ID": "wks_1",
        "KEEP_ME": "1",
    })
    assert "PASEO_AGENT_ID" not in cleaned
    assert "PASEO_AGENT_CWD" not in cleaned
    assert "PASEO_WORKSPACE_ID" not in cleaned
    assert cleaned["KEEP_ME"] == "1"


def test_m6_rejects_symlinked_dest_root_ancestor(tmp_path: Path) -> None:
    """M6: copy_safe_tree and rewriters reject symlinked ancestors of dest_root (e.g. linkparent/sub/ws)."""
    src = tmp_path / "src"
    src.mkdir()
    (src / "keep.py").write_text("ok = 1\n", encoding="utf-8")
    outside = tmp_path / "outside"
    outside.mkdir()
    linkparent = tmp_path / "linkparent"
    os.symlink(str(outside), str(linkparent))
    dst = linkparent / "sub" / "ws"

    policy = ade_transfer.SyncPolicy((), (), ())
    with pytest.raises(ade_transfer.TransferError, match="symlink"):
        ade_transfer.copy_safe_tree(src, dst, policy)
    assert not (outside / "sub" / "ws" / "keep.py").exists()

    # Rewriters must also refuse symlinked ancestors.
    (outside / "sub" / "ws").mkdir(parents=True)
    with pytest.raises(ade_transfer.TransferError, match="symlink"):
        ade_transfer.rewrite_git_pointers(dst, str(src), str(dst))


def test_m7_claude_transcript_required_in_apply_and_remote_staged_via_transport(tmp_path: Path) -> None:
    """M7: Omitting --src-claude-dir in --apply fails closed unless --importer-handles-transcripts + attestation,
    and remote destinations ship transcripts through stage-transcript over dest_transport."""
    src_root = tmp_path / "src-root"
    dst_root = tmp_path / "dst-root"
    state_dir = tmp_path / "state"
    call_log = tmp_path / "calls.jsonl"
    cfg_file = tmp_path / "fake-cfg.json"

    repos = _make_git_repo_with_worktree(src_root)
    tools = _make_fake_tools(tmp_path, src_root=src_root, dst_root=dst_root, call_log=call_log, state_cfg_path=cfg_file)
    cli_no_claude = [
        "--state-dir", str(state_dir),
        "--transfer-id", "xfer-m7-01",
        "--repo", "demo-repo",
        "--source-host", "host-src",
        "--dest-host", "host-dst",
        "--dest-server-id", "srv-dst",
        "--source-root", str(src_root),
        "--dest-root", str(dst_root),
        "--dest-cmd", str(tools["dest_runner"]),
        "--paseo-bin", str(tools["paseo"]),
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
    proc = subprocess.run([str(BIN_DIR / "ade-transfer"), "run", "--apply", *cli_no_claude], capture_output=True, text=True, check=False)
    assert proc.returncode == ade_transfer.EXIT_ERROR
    assert "transcript" in proc.stderr.lower() or "claude-dir" in proc.stderr.lower()

    # With --importer-handles-transcripts, importer WITHOUT transcripts_handled=true still fails closed!
    cli_opt_in = [x if x != "xfer-m7-01" else "xfer-m7-02" for x in cli_no_claude]
    proc_no_att = subprocess.run(
        [str(BIN_DIR / "ade-transfer"), "run", "--apply", "--allow-nonempty-dest", "--importer-handles-transcripts", *cli_opt_in],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_no_att.returncode == ade_transfer.EXIT_ERROR
    assert "transcripts_handled" in proc_no_att.stderr

    # With --src-claude-dir + --dest-claude-dir + --dest-cmd, transcript is routed via stage-transcript!
    src_claude = tmp_path / "src-claude"
    dst_claude = tmp_path / "dst-claude"
    _seed_claude_transcript(src_claude, repos["main"])
    call_log.unlink(missing_ok=True)
    cli_staged = [x if x != "xfer-m7-01" else "xfer-m7-03" for x in cli_no_claude] + [
        "--src-claude-dir", str(src_claude),
        "--dest-claude-dir", str(dst_claude),
    ]
    proc_ok = subprocess.run([str(BIN_DIR / "ade-transfer"), "run", "--apply", "--allow-nonempty-dest", *cli_staged], capture_output=True, text=True, check=False)
    assert proc_ok.returncode == 0, proc_ok.stderr
    assert any(c["tool"] == "dest-cmd" and "stage-transcript" in c["remote_argv"] for c in _read_calls(call_log))


def test_m8_refuses_directory_symlink_escape_and_home_secret_targets(tmp_path: Path) -> None:
    """M8: Directory symlinks escaping root, ~/ secret-deny targets, and /etc/passwd symlinks are all refused."""
    policy = ade_transfer.load_sync_deny_policy()

    # 1. Relative directory symlink escaping source root.
    outside_dir = tmp_path / "outside-dir"
    outside_dir.mkdir()
    src_dir_esc = tmp_path / "src-dir-esc"
    src_dir_esc.mkdir()
    os.symlink("../outside-dir", str(src_dir_esc / "escape-dir"))
    with pytest.raises(ade_transfer.TransferError, match="escapes source root|symlink"):
        ade_transfer.copy_safe_tree(src_dir_esc, tmp_path / "dst-dir-esc", policy)

    # 2. Symlink targeting ~/.aws (directory) or ~/.ssh/id_rsa using home-relative expansion.
    fake_home = tmp_path / "fake-home"
    (fake_home / ".aws").mkdir(parents=True)
    (fake_home / ".aws" / "credentials").write_text("aws_secret=x\n", encoding="utf-8")
    src_home_sec = tmp_path / "src-home-sec"
    src_home_sec.mkdir()
    os.symlink(str(fake_home / ".aws"), str(src_home_sec / "cloud-dir"))
    res = ade_transfer.filter_sync_tree(src_home_sec, policy, home=fake_home)
    assert res["refused"], f"expected symlink to ~/.aws to be refused, got {res}"

    # 3. Absolute symlink to /etc/passwd refused!
    src_etc = tmp_path / "src-etc"
    src_etc.mkdir()
    os.symlink("/etc/passwd", str(src_etc / "pw"))
    with pytest.raises(ade_transfer.TransferError, match="escapes|refused"):
        ade_transfer.copy_safe_tree(src_etc, tmp_path / "dst-etc", policy)


def test_l1_l2_l4_rsync_hardening_ledger_validation_and_dry_run_no_remote_stage(tmp_path: Path) -> None:
    """L1, L2, L4: rsync -e BatchMode & -s & metachar check, --dest-cmd rsync refusal,
    ledger UUID/manifest hash checks, and dry-run skips remote stage-manifest."""
    policy = ade_transfer.load_sync_deny_policy()
    src = tmp_path / "src"
    src.mkdir()

    # L1: remote rsync argv uses -s and -e "<ssh> -o BatchMode=yes" and rejects shell metacharacters.
    argv = ade_transfer.build_rsync_args(src, "ops@host-dst:/srv/dst/", policy, rsync_bin="/usr/bin/rsync", ssh_bin="/usr/bin/ssh")
    assert "-s" in argv or "--protect-args" in argv
    assert "-e" in argv
    e_val = argv[argv.index("-e") + 1]
    assert "/usr/bin/ssh" in e_val and "BatchMode=yes" in e_val
    with pytest.raises(ade_transfer.TransferValidationError):
        ade_transfer.build_rsync_args(src, "ops@host-dst:/srv/dst;id/", policy)

    # L2a: load_ledger rejects flag-like agent IDs in artifacts.
    state_dir = tmp_path / "state"
    lpath = ade_transfer.ledger_path_for(state_dir, "xfer-l2-01")
    bad_ledger = ade_transfer.init_ledger(
        transfer_id="xfer-l2-01",
        repo="demo-repo",
        source_host="host-a",
        dest_host="host-b",
        dest_server_id="srv-b",
        source_root="/srv/src",
        dest_root="/srv/dst",
        mode="apply",
    )
    bad_ledger["stages"]["rebind_labels_coord"]["artifacts"] = {"agent_map": {"--all": NEW_LEAD_ID}}
    ade_transfer.atomic_write_json(lpath, bad_ledger, mode=0o600)
    with pytest.raises(ade_transfer.TransferValidationError, match="invalid"):
        ade_transfer.load_ledger(lpath)

    # L1b & L4: --sync-mode rsync with --dest-cmd without explicit --rsync-bin fails closed;
    # and --dry-run with --dest-ssh does NOT invoke stage-manifest on destination!
    src_root = tmp_path / "src-root"
    dst_root = tmp_path / "dst-root"
    src_claude = tmp_path / "src-claude"
    dst_claude = tmp_path / "dst-claude"
    call_log = tmp_path / "calls.jsonl"
    cfg_file = tmp_path / "fake-cfg.json"
    repos = _make_git_repo_with_worktree(src_root)
    _seed_claude_transcript(src_claude, repos["main"])
    tools = _make_fake_tools(tmp_path, src_root=src_root, dst_root=dst_root, call_log=call_log, state_cfg_path=cfg_file)

    # L1b: --sync-mode rsync + --dest-cmd without explicit --rsync-bin
    l1_bad = subprocess.run(
        [
            str(BIN_DIR / "ade-transfer"),
            "run",
            "--apply",
            "--sync-mode", "rsync",
            *_base_cli_args(
                state_dir=state_dir,
                src_root=src_root,
                dst_root=dst_root,
                src_claude=src_claude,
                dst_claude=dst_claude,
                tools=tools,
                transfer_id="xfer-l1-destcmd",
            ),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert l1_bad.returncode == ade_transfer.EXIT_ERROR
    assert "dest-cmd" in l1_bad.stderr.lower() and "rsync" in l1_bad.stderr.lower()

    # L2b: ledger manifest_path pointing outside state_dir is refused on resume!
    outside_manifest = tmp_path / "outside.manifest.json"
    outside_manifest.write_text("{}", encoding="utf-8")
    outside_manifest.chmod(0o600)
    l1_lpath = state_dir / "xfer-l1-destcmd.json"
    orig_l1 = ade_transfer.load_ledger(l1_lpath)
    orig_manifest_path = orig_l1["stages"]["preflight_parity"]["artifacts"]["manifest_path"]
    orig_l1["stages"]["preflight_parity"]["artifacts"]["manifest_path"] = str(outside_manifest)
    ade_transfer.save_ledger(l1_lpath, orig_l1)
    esc_res = subprocess.run(
        [
            str(BIN_DIR / "ade-transfer"),
            "run",
            "--apply",
            "--resume", "xfer-l1-destcmd",
            *_base_cli_args(
                state_dir=state_dir,
                src_root=src_root,
                dst_root=dst_root,
                src_claude=src_claude,
                dst_claude=dst_claude,
                tools=tools,
                transfer_id="xfer-l1-destcmd",
            ),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert esc_res.returncode == ade_transfer.EXIT_USAGE
    assert "state_dir" in esc_res.stderr or "outside" in esc_res.stderr.lower() or "direct child" in esc_res.stderr.lower()
    # Restore manifest_path before testing L2c hash tamper.
    orig_l1["stages"]["preflight_parity"]["artifacts"]["manifest_path"] = orig_manifest_path
    ade_transfer.save_ledger(l1_lpath, orig_l1)

    # L4: --dry-run with --dest-ssh does NOT call stage-manifest!
    dest_ade_root = tmp_path / "remote-ade"
    (dest_ade_root / "bin").mkdir(parents=True)
    os.symlink(str(tools["parity"]), str(dest_ade_root / "bin" / "ade-host-parity"))
    os.symlink(str(tools["tell_all"]), str(dest_ade_root / "bin" / "ade-tell-all-local"))
    os.symlink(str(BIN_DIR / "ade-transfer"), str(dest_ade_root / "bin" / "ade-transfer"))
    dest_state_dir = tmp_path / "dest-state-dry"
    fake_ssh = _write_exec(
        tmp_path / "fake-ssh-dry",
        f"""
import json, os, shlex, subprocess, sys
argv = sys.argv[1:]
sep = argv.index("--")
parsed = shlex.split(argv[sep + 2])
with open({str(call_log)!r}, "a", encoding="utf-8") as fh:
    fh.write(json.dumps({{"tool": "ssh", "parsed": parsed}}) + "\\n")
env = dict(os.environ)
env["ADE_TRANSFER_STATE_DIR"] = {str(dest_state_dir)!r}
proc = subprocess.run(parsed, stdin=sys.stdin, stdout=sys.stdout, stderr=sys.stderr, env=env, check=False)
sys.exit(proc.returncode)
""",
    )
    call_log.unlink(missing_ok=True)
    dry_ssh = subprocess.run(
        [
            str(BIN_DIR / "ade-transfer"),
            "run",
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
                transfer_id="xfer-l4-dry-ssh",
                include_dest_cmd=False,
            ),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert dry_ssh.returncode == 0, dry_ssh.stderr
    ssh_calls = [c for c in _read_calls(call_log) if c["tool"] == "ssh"]
    assert not any("stage-manifest" in c["parsed"] for c in ssh_calls)
    assert not dest_state_dir.exists()

    # L2c: tampering with manifest.json after Stage 1 fails SHA-256 verification on resume!
    mpath = state_dir / "xfer-l1-destcmd.manifest.json"
    assert mpath.is_file()
    mdata = json.loads(mpath.read_text(encoding="utf-8"))
    mdata["dest_root"] = "/tampered/root"
    mpath.write_text(json.dumps(mdata), encoding="utf-8")
    tamper_res = subprocess.run(
        [
            str(BIN_DIR / "ade-transfer"),
            "run",
            "--apply",
            "--resume", "xfer-l1-destcmd",
            *_base_cli_args(
                state_dir=state_dir,
                src_root=src_root,
                dst_root=dst_root,
                src_claude=src_claude,
                dst_claude=dst_claude,
                tools=tools,
                transfer_id="xfer-l1-destcmd",
            ),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert tamper_res.returncode == ade_transfer.EXIT_USAGE
    assert "sha-256 mismatch" in tamper_res.stderr.lower()


# ---------------------------------------------------------------------------
# Round-2 Adversary BLOCK Regression Tests (HIGH #1, MEDIUM #2-#5, LOW L1-L8)
# ---------------------------------------------------------------------------


def _git_env() -> Dict[str, str]:
    return {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test Author",
        "GIT_AUTHOR_EMAIL": "test@example.invalid",
        "GIT_COMMITTER_NAME": "Test Author",
        "GIT_COMMITTER_EMAIL": "test@example.invalid",
    }


def test_r2_high1_dry_run_then_transcript_growth_apply_resume_reaches_stage6_success(tmp_path: Path) -> None:
    """HIGH #1: Dry-run artifacts/fingerprints MUST NOT leak into --apply; growing source transcript between
    --dry-run and --apply --resume MUST reach Stage 6 success cleanly without duplicate fingerprint entries."""
    src_root = tmp_path / "src-root"
    dst_root = tmp_path / "dst-root"
    state_dir = tmp_path / "state"
    src_claude = tmp_path / "src-claude"
    dst_claude = tmp_path / "dst-claude"
    call_log = tmp_path / "calls.jsonl"
    cfg_file = tmp_path / "fake-cfg.json"

    repos = _make_git_repo_with_worktree(src_root)
    tfile = _seed_claude_transcript(src_claude, repos["main"])
    tools = _make_fake_tools(tmp_path, src_root=src_root, dst_root=dst_root, call_log=call_log, state_cfg_path=cfg_file)
    base = _base_cli_args(
        state_dir=state_dir,
        src_root=src_root,
        dst_root=dst_root,
        src_claude=src_claude,
        dst_claude=dst_claude,
        tools=tools,
        transfer_id="xfer-r2-h1",
    )

    # 1. Dry-run records skipped_dry_run stages.
    dry = subprocess.run([str(BIN_DIR / "ade-transfer"), "run", *base], capture_output=True, text=True, check=False)
    assert dry.returncode == 0, dry.stderr

    # 2. Simulate agent activity between dry-run and apply by appending new JSONL line to source transcript.
    with tfile.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({"type": "assistant", "cwd": str(repos["main"]), "text": "post-dry-run turn"}) + "\n")

    # 3. Promote to --apply --resume -> MUST reach Stage 6 cleanly!
    apply_res = subprocess.run(
        [str(BIN_DIR / "ade-transfer"), "run", "--apply", "--resume", "xfer-r2-h1", *base],
        capture_output=True,
        text=True,
        check=False,
    )
    assert apply_res.returncode == 0, apply_res.stderr
    ledger = json.loads(apply_res.stdout)
    for stage in ade_transfer.STAGES:
        assert ledger["stages"][stage]["status"] == ade_transfer.STAGE_STATUS_DONE
    tx_fps = ledger["stages"]["stage_transcripts_import"]["artifacts"]["source_transcript_fingerprints"]
    assert len(tx_fps) == 1, f"expected 1 deduplicated transcript fingerprint, got {tx_fps}"
    assert tx_fps[0]["size"] == tfile.stat().st_size


def test_r2_med2_h3_content_parity_already_modified_and_copied_gitignored_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """MEDIUM #2: (a) edit during Stage 3 copy fails closed, (b) different content edit to an already-modified
    tracked file fails parity, (c) edit to a copied gitignored non-cache file is detected by fingerprint."""
    genv = _git_env()
    policy = ade_transfer.load_sync_deny_policy()

    # (b) Already-modified tracked file with different content on source vs dest MUST fail verify_head_parity!
    src_repo = tmp_path / "src-mod"
    src_repo.mkdir()
    subprocess.run(["git", "-C", str(src_repo), "init", "-b", "main"], check=True, capture_output=True, env=genv)
    (src_repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    (src_repo / ".gitignore").write_text("local_notes.txt\nbuild/\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(src_repo), "add", "app.py", ".gitignore"], check=True, capture_output=True, env=genv)
    subprocess.run(["git", "-C", str(src_repo), "commit", "-m", "init"], check=True, capture_output=True, env=genv)

    # Modify tracked file on source AND add a copied gitignored non-cache file.
    (src_repo / "app.py").write_text("x = 2  # source edit\n", encoding="utf-8")
    (src_repo / "local_notes.txt").write_text("copied gitignored v1\n", encoding="utf-8")

    dst_repo = tmp_path / "dst-mod"
    ade_transfer.copy_safe_tree(src_repo, dst_repo, policy)
    assert (dst_repo / "local_notes.txt").is_file()

    # Parity passes when content matches.
    ade_transfer.verify_head_parity({"main": src_repo}, {"main": dst_repo})

    # Make a SECOND different edit to already-modified app.py on dest (same ` M app.py` porcelain status!).
    (dst_repo / "app.py").write_text("x = 999  # different dest edit\n", encoding="utf-8")
    with pytest.raises(ade_transfer.TransferError, match="diff|content|tracked|parity"):
        ade_transfer.verify_head_parity({"main": src_repo}, {"main": dst_repo})

    # (c) compute_workspace_fingerprint MUST detect edits to copied gitignored non-cache files!
    fp_before = ade_transfer.compute_workspace_fingerprint(src_repo, policy)
    (src_repo / "local_notes.txt").write_text("copied gitignored v2 MODIFIED\n", encoding="utf-8")
    fp_after = ade_transfer.compute_workspace_fingerprint(src_repo, policy)
    assert fp_after != fp_before, "expected compute_workspace_fingerprint to detect edit to copied gitignored file"

    # (a) Concurrent edit DURING Stage 3 copy fails closed immediately in Stage 3!
    sub_a = tmp_path / "part-a"
    sub_a.mkdir()
    src_root = sub_a / "src-root"
    dst_root = sub_a / "dst-root"
    state_dir = sub_a / "state"
    call_log = sub_a / "calls.jsonl"
    cfg_file = sub_a / "fake-cfg.json"
    repos_a = _make_git_repo_with_worktree(src_root)
    tools_a = _make_fake_tools(sub_a, src_root=src_root, dst_root=dst_root, call_log=call_log, state_cfg_path=cfg_file)
    orig_copy = ade_transfer.copy_safe_tree

    def _mutating_copy(src_p: Path, dst_p: Path, pol: ade_transfer.SyncPolicy, **kw: Any) -> Dict[str, Any]:
        res = orig_copy(src_p, dst_p, pol, **kw)
        if src_p == repos_a["main"] and not kw.get("dry_run"):
            (repos_a["main"] / "README.md").write_text("# Mutated during copy!\n", encoding="utf-8")
        return res

    monkeypatch.setattr(ade_transfer, "copy_safe_tree", _mutating_copy)
    tpaths = ade_transfer.ToolPaths(
        ade_host_parity=str(tools_a["parity"]),
        ade_tell_all_local=str(tools_a["tell_all"]),
        paseo_set_model=str(tools_a["set_model"]),
        ade_coord=str(tools_a["coord"]),
        ade_lead_of=str(tools_a["lead_of"]),
        ade_send_guard=str(tools_a["send_guard"]),
        ade_transfer=str(BIN_DIR / "ade-transfer"),
        paseo_bin=str(tools_a["paseo"]),
        git_bin="git",
        rsync_bin="rsync",
        ssh_bin="ssh",
        dest_cmd=str(tools_a["dest_runner"]),
    )
    cfg_obj = ade_transfer.TransferConfig(
        transfer_id="xfer-r2-midcopy",
        repo="demo-repo",
        source_host="host-src",
        dest_host="host-dst",
        dest_server_id="srv-dst",
        source_root=str(src_root),
        dest_root=str(dst_root),
        state_dir=state_dir,
        tools=tpaths,
        apply=True,
        dest_cmd=str(tools_a["dest_runner"]),
    )
    lpath = ade_transfer.ledger_path_for(state_dir, "xfer-r2-midcopy")
    ledger = ade_transfer.init_ledger(
        transfer_id="xfer-r2-midcopy",
        repo="demo-repo",
        source_host="host-src",
        dest_host="host-dst",
        dest_server_id="srv-dst",
        source_root=str(src_root),
        dest_root=str(dst_root),
        mode="apply",
    )
    ade_transfer.create_new_ledger(lpath, ledger)
    ctrl = ade_transfer.TransferController(cfg_obj, lpath, ledger)
    s1_sum, s1_art = ctrl.stage_preflight_parity()
    ledger["stages"]["preflight_parity"].update({"status": ade_transfer.STAGE_STATUS_DONE, "summary": s1_sum, "artifacts": s1_art})
    with pytest.raises(ade_transfer.TransferError, match="changed during|concurrent|modified|parity|diff"):
        ctrl.stage_sync_repo_worktrees()


def test_r2_med3_git_refs_build_target_dist_secret_survive_and_missing_ref_fails_closed(tmp_path: Path) -> None:
    """MEDIUM #3: Local branches named build, fix/target, release/dist, feat/secret-note (and reflogs) MUST
    survive copy_safe_tree and real rsync intact; missing destination ref MUST fail parity closed."""
    genv = _git_env()
    src_repo = tmp_path / "src-refs"
    src_repo.mkdir()
    subprocess.run(["git", "-C", str(src_repo), "init", "-b", "main"], check=True, capture_output=True, env=genv)
    (src_repo / "base.txt").write_text("base\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(src_repo), "add", "base.txt"], check=True, capture_output=True, env=genv)
    subprocess.run(["git", "-C", str(src_repo), "commit", "-m", "base"], check=True, capture_output=True, env=genv)

    branch_names = ("build", "fix/target", "release/dist", "feat/secret-note")
    expected_refs: Dict[str, str] = {}
    for idx, bname in enumerate(branch_names):
        subprocess.run(["git", "-C", str(src_repo), "checkout", "-b", bname, "main"], check=True, capture_output=True, env=genv)
        (src_repo / f"f{idx}.txt").write_text(f"branch {bname}\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(src_repo), "add", f"f{idx}.txt"], check=True, capture_output=True, env=genv)
        subprocess.run(["git", "-C", str(src_repo), "commit", "-m", f"commit {bname}"], check=True, capture_output=True, env=genv)
        sha = subprocess.run(["git", "-C", str(src_repo), "rev-parse", f"refs/heads/{bname}"], check=True, capture_output=True, text=True).stdout.strip()
        expected_refs[f"refs/heads/{bname}"] = sha
    subprocess.run(["git", "-C", str(src_repo), "checkout", "main"], check=True, capture_output=True, env=genv)

    policy = ade_transfer.load_sync_deny_policy()

    # 1. Local copy_safe_tree preserves ALL branches and reflogs.
    dst_local = tmp_path / "dst-local"
    ade_transfer.copy_safe_tree(src_repo, dst_local, policy)
    for refname, expected_sha in expected_refs.items():
        actual = subprocess.run(["git", "-C", str(dst_local), "rev-parse", "--verify", refname], capture_output=True, text=True, check=False)
        assert actual.returncode == 0, f"local copy dropped ref {refname}: {actual.stderr}"
        assert actual.stdout.strip() == expected_sha
        # Reflog file should also survive under .git/logs/
        assert (dst_local / ".git" / "logs" / refname).is_file(), f"local copy dropped reflog for {refname}"

    # 2. Real rsync preserves ALL branches and reflogs.
    dst_rsync = tmp_path / "dst-rsync"
    dst_rsync.mkdir()
    rsync_argv = ade_transfer.build_rsync_args(src_repo, str(dst_rsync) + "/", policy, dry_run=False)
    rproc = subprocess.run(rsync_argv, capture_output=True, text=True, check=False)
    assert rproc.returncode == 0, rproc.stderr
    for refname, expected_sha in expected_refs.items():
        actual = subprocess.run(["git", "-C", str(dst_rsync), "rev-parse", "--verify", refname], capture_output=True, text=True, check=False)
        assert actual.returncode == 0, f"rsync dropped ref {refname}: {actual.stderr}"
        assert actual.stdout.strip() == expected_sha

    # 3. Parity passes when all refs match, and FAILS CLOSED if a ref is missing on destination!
    ade_transfer.verify_head_parity({"main": src_repo}, {"main": dst_local})
    subprocess.run(["git", "-C", str(dst_local), "branch", "-D", "fix/target"], check=True, capture_output=True, env=genv)
    with pytest.raises(ade_transfer.TransferError, match="ref|branch|parity"):
        ade_transfer.verify_head_parity({"main": src_repo}, {"main": dst_local})


def test_r2_med4_tracked_secret_doc_files_transfer_while_real_tracked_secrets_refused(tmp_path: Path) -> None:
    """MEDIUM #4: Tracked docs/secret-deny.md, config/secret_deny_policy.json, secrets/secretspec.toml transfer
    cleanly (both local copy and real rsync) while untracked *secret* files are excluded and real tracked
    secrets (.env, id_rsa) remain refused fail-closed."""
    genv = _git_env()
    policy = ade_transfer.load_sync_deny_policy()

    repo = tmp_path / "ade-like-repo"
    repo.mkdir()
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True, env=genv)
    (repo / "docs").mkdir()
    (repo / "config").mkdir()
    (repo / "secrets").mkdir()
    (repo / "bin").mkdir()
    (repo / "docs" / "secret-deny.md").write_text("# Secret Deny Docs\n", encoding="utf-8")
    (repo / "config" / "secret_deny_policy.json").write_text('{"deny": [".env"]}\n', encoding="utf-8")
    (repo / "secrets" / "secretspec.toml").write_text("[profiles.default]\n", encoding="utf-8")
    (repo / "bin" / "ade-nats-credential").write_text("#!/usr/bin/env bash\n", encoding="utf-8")
    subprocess.run(
        [
            "git", "-C", str(repo), "add",
            "docs/secret-deny.md",
            "config/secret_deny_policy.json",
            "secrets/secretspec.toml",
            "bin/ade-nats-credential",
        ],
        check=True,
        capture_output=True,
        env=genv,
    )
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "tracked docs and policy"], check=True, capture_output=True, env=genv)

    # Untracked secret files MUST still be excluded!
    (repo / "docs" / "untracked_secret.txt").write_text("nope\n", encoding="utf-8")
    (repo / "secrets" / "untracked_token.txt").write_text("nope2\n", encoding="utf-8")

    # 1. Local copy succeeds and preserves tracked docs/policy while excluding untracked secrets.
    dst_local = tmp_path / "dst-local"
    ade_transfer.copy_safe_tree(repo, dst_local, policy)
    assert (dst_local / "docs" / "secret-deny.md").is_file()
    assert (dst_local / "config" / "secret_deny_policy.json").is_file()
    assert (dst_local / "secrets" / "secretspec.toml").is_file()
    assert (dst_local / "bin" / "ade-nats-credential").is_file()
    assert not (dst_local / "docs" / "untracked_secret.txt").exists()
    assert not (dst_local / "secrets" / "untracked_token.txt").exists()

    # 2. Real rsync succeeds and preserves all 4 tracked files while excluding untracked secrets.
    dst_rsync = tmp_path / "dst-rsync"
    dst_rsync.mkdir()
    rsync_argv = ade_transfer.build_rsync_args(repo, str(dst_rsync) + "/", policy, dry_run=False)
    rproc = subprocess.run(rsync_argv, capture_output=True, text=True, check=False)
    assert rproc.returncode == 0, rproc.stderr
    assert (dst_rsync / "docs" / "secret-deny.md").is_file()
    assert (dst_rsync / "config" / "secret_deny_policy.json").is_file()
    assert (dst_rsync / "secrets" / "secretspec.toml").is_file()
    assert (dst_rsync / "bin" / "ade-nats-credential").is_file()
    assert not (dst_rsync / "docs" / "untracked_secret.txt").exists()
    assert not (dst_rsync / "secrets" / "untracked_token.txt").exists()

    # 3. Real tracked secrets (.env and id_rsa) MUST STILL be refused fail-closed!
    for secret_name in (".env", "id_rsa"):
        bad_repo = tmp_path / f"bad-{secret_name.lstrip('.')}"
        bad_repo.mkdir()
        subprocess.run(["git", "-C", str(bad_repo), "init", "-b", "main"], check=True, capture_output=True, env=genv)
        (bad_repo / secret_name).write_text("SECRET_MATERIAL\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(bad_repo), "add", secret_name], check=True, capture_output=True, env=genv)
        subprocess.run(["git", "-C", str(bad_repo), "commit", "-m", "bad"], check=True, capture_output=True, env=genv)
        with pytest.raises(ade_transfer.TransferError, match="refused|secret-deny"):
            ade_transfer.copy_safe_tree(bad_repo, tmp_path / f"dst-bad-{secret_name.lstrip('.')}", policy)


def test_r2_med5_managed_worktree_with_excluded_files_refused_and_deleted_source_cwd_fails(tmp_path: Path) -> None:
    """MEDIUM #5: source_isolation=worktree holding excluded files refuses archival unless opted in,
    and unexpected deletion of source_cwd during archival fails closed."""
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

    # Patch tell_all to emit source_isolation="worktree" on wks_main (which holds excluded .env).
    orig_tell_all = tools["tell_all"].read_text(encoding="utf-8")
    patched_tell_all = orig_tell_all.replace(
        '"box": "LEAD",',
        '"box": "LEAD", "source_isolation": "worktree",',
    )
    tools["tell_all"].write_text(patched_tell_all, encoding="utf-8")

    cli_args = [
        x for x in _base_cli_args(
            state_dir=state_dir,
            src_root=src_root,
            dst_root=dst_root,
            src_claude=src_claude,
            dst_claude=dst_claude,
            tools=tools,
            transfer_id="xfer-r2-m5-01",
        )
    ]
    # Remove --retire-cmd <path> to use --retire-via-paseo-archive.
    idx = cli_args.index("--retire-cmd")
    del cli_args[idx : idx + 2]

    # 1. Without --allow-archive-worktree-with-excluded -> MUST refuse BEFORE archiving!
    refused = subprocess.run(
        [str(BIN_DIR / "ade-transfer"), "run", "--apply", "--retire-via-paseo-archive", *cli_args],
        capture_output=True,
        text=True,
        check=False,
    )
    assert refused.returncode == ade_transfer.EXIT_ERROR
    assert "worktree" in refused.stderr.lower() and "excluded" in refused.stderr.lower()
    paseo_state = json.loads(tools["paseo_state"].read_text(encoding="utf-8"))
    assert paseo_state["agents"][OLD_LEAD_ID]["Archived"] is False

    # 2. With --allow-archive-worktree-with-excluded -> resumes and succeeds!
    allowed = subprocess.run(
        [
            str(BIN_DIR / "ade-transfer"),
            "run",
            "--apply",
            "--resume", "xfer-r2-m5-01",
            "--retire-via-paseo-archive",
            "--allow-archive-worktree-with-excluded",
            *cli_args,
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert allowed.returncode == 0, allowed.stderr

    # 3. Non-worktree source whose source_cwd disappears on archive MUST fail closed!
    sub_b = tmp_path / "part-b"
    sub_b.mkdir()
    src_b = sub_b / "src-root"
    dst_b = sub_b / "dst-root"
    state_b = sub_b / "state"
    sc_b = sub_b / "src-claude"
    dc_b = sub_b / "dst-claude"
    log_b = sub_b / "calls.jsonl"
    cfg_b = sub_b / "fake-cfg.json"
    repos_b = _make_git_repo_with_worktree(src_b)
    _seed_claude_transcript(sc_b, repos_b["main"])
    tools_b = _make_fake_tools(sub_b, src_root=src_b, dst_root=dst_b, call_log=log_b, state_cfg_path=cfg_b)
    # Wrap fake paseo so `agent archive` deletes repos_b["main"]!
    orig_paseo = tools_b["paseo"].read_text(encoding="utf-8")
    deleting_paseo = orig_paseo.replace(
        'state_path.write_text(json.dumps(state), encoding="utf-8")',
        f'state_path.write_text(json.dumps(state), encoding="utf-8")\n    import shutil\n    if rest[:2] == ["agent", "archive"] and Path({str(repos_b["main"])!r}).exists():\n        shutil.rmtree({str(repos_b["main"])!r})',
    )
    tools_b["paseo"].write_text(deleting_paseo, encoding="utf-8")
    cli_b = _base_cli_args(
        state_dir=state_b,
        src_root=src_b,
        dst_root=dst_b,
        src_claude=sc_b,
        dst_claude=dc_b,
        tools=tools_b,
        transfer_id="xfer-r2-m5-del",
    )
    idx_b = cli_b.index("--retire-cmd")
    del cli_b[idx_b : idx_b + 2]
    del_res = subprocess.run(
        [str(BIN_DIR / "ade-transfer"), "run", "--apply", "--retire-via-paseo-archive", *cli_b],
        capture_output=True,
        text=True,
        check=False,
    )
    assert del_res.returncode == ade_transfer.EXIT_ERROR
    assert "disappeared" in del_res.stderr.lower() or "no longer exists" in del_res.stderr.lower() or "source_cwd" in del_res.stderr.lower()


def test_r2_l1_dest_head_cmd_refused_in_apply_and_verify_head_parity(tmp_path: Path) -> None:
    """L1: --dest-head-cmd MUST NOT silently downgrade parity to HEAD-only in --apply or verify_head_parity."""
    genv = _git_env()
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True, env=genv)
    (repo / "a.txt").write_text("a\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "a.txt"], check=True, capture_output=True, env=genv)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True, env=genv)
    head = ade_transfer.read_git_head(repo)

    # Direct verify_head_parity with check_tracked=True + HEAD-only dest_head_reader MUST refuse!
    with pytest.raises(ade_transfer.TransferValidationError, match="dest_head_reader|HEAD-only|tracked"):
        ade_transfer.verify_head_parity(
            {"main": repo},
            {"main": repo},
            dest_head_reader=lambda _n, _p: head,
            check_tracked=True,
        )

    # CLI run --apply --dest-head-cmd MUST refuse fail-closed!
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
    fake_head = _write_exec(tmp_path / "fake-dest-head", f"print({head!r})")
    proc = subprocess.run(
        [
            str(BIN_DIR / "ade-transfer"),
            "run",
            "--apply",
            "--dest-head-cmd", str(fake_head),
            *_base_cli_args(
                state_dir=state_dir,
                src_root=src_root,
                dst_root=dst_root,
                src_claude=src_claude,
                dst_claude=dst_claude,
                tools=tools,
                transfer_id="xfer-r2-l1",
            ),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode in (ade_transfer.EXIT_ERROR, ade_transfer.EXIT_USAGE)
    assert "dest-head-cmd" in proc.stderr.lower()


def test_r2_l2_quiet_uses_generous_timeout_and_configurable_flag(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """L2: quiet uses generous QUIET_TIMEOUT_S (>= 600s) configurable via --quiet-timeout, not DEFAULT_TIMEOUT_S=120."""
    assert hasattr(ade_transfer, "QUIET_TIMEOUT_S")
    assert ade_transfer.QUIET_TIMEOUT_S >= 600

    seen_timeouts: List[int] = []

    def _fake_run_tool(argv: Any, *, stdin_text: Any = None, timeout_s: int = ade_transfer.DEFAULT_TIMEOUT_S, env: Any = None) -> Any:
        seen_timeouts.append(timeout_s)
        return subprocess.CompletedProcess(
            args=list(argv),
            returncode=0,
            stdout=json.dumps({"status": "quiet", "active": [], "idle_count": 1}),
            stderr="",
        )

    monkeypatch.setattr(ade_transfer, "run_tool", _fake_run_tool)
    parser = ade_transfer.build_parser()
    args = parser.parse_args([
        "run",
        "--repo", "demo-repo",
        "--source-host", "host-a",
        "--dest-host", "host-b",
        "--dest-server-id", "srv-b",
        "--source-root", str(tmp_path / "src"),
        "--dest-root", str(tmp_path / "dst"),
        "--state-dir", str(tmp_path / "state"),
        "--local-dest",
        "--quiet-timeout", "720",
    ])
    cfg = ade_transfer._resolve_config_from_args(args, apply=False)
    assert cfg.quiet_timeout_s == 720
    lpath = ade_transfer.ledger_path_for(cfg.state_dir, cfg.transfer_id)
    ledger = ade_transfer.init_ledger(
        transfer_id=cfg.transfer_id,
        repo=cfg.repo,
        source_host=cfg.source_host,
        dest_host=cfg.dest_host,
        dest_server_id=cfg.dest_server_id,
        source_root=cfg.source_root,
        dest_root=cfg.dest_root,
        mode="dry-run",
    )
    ctrl = ade_transfer.TransferController(cfg, lpath, ledger)
    ctrl._run_source_quiet({"leads": []}, reason="test", dry_run=True)
    assert seen_timeouts == [720]

    # Invalid --quiet-timeout 0 rejected with EXIT_USAGE.
    bad = subprocess.run(
        [
            str(BIN_DIR / "ade-transfer"),
            "plan",
            "--repo", "demo-repo",
            "--source-host", "host-a",
            "--dest-host", "host-b",
            "--dest-server-id", "srv-b",
            "--source-root", str(tmp_path / "src"),
            "--dest-root", str(tmp_path / "dst"),
            "--state-dir", str(tmp_path / "state"),
            "--quiet-timeout", "0",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad.returncode == ade_transfer.EXIT_USAGE


def test_r2_l3_lock_before_load_and_derived_from_ledger_path(tmp_path: Path) -> None:
    """L3: Flock is acquired BEFORE load_ledger and derived from resolved ledger path (<ledger_path>.lock)
    so --ledger with a different --state-dir collides on the exact same lock."""
    dir_a = tmp_path / "state-a"
    dir_b = tmp_path / "state-b"
    lpath = ade_transfer.ledger_path_for(dir_a, "xfer-l3-lock")
    # Write intentionally invalid JSON to prove lock acquisition happens BEFORE load_ledger!
    ade_transfer.atomic_write_bytes(lpath, b"{not-valid-json-while-locked", mode=0o600)

    with ade_transfer.transfer_lock_for_ledger(lpath) as lock_path:
        assert lock_path.parent == dir_a
        assert lock_path.name == f"{lpath.name}.lock"
        proc = subprocess.run(
            [
                str(BIN_DIR / "ade-transfer"),
                "run",
                "--ledger", str(lpath),
                "--state-dir", str(dir_b),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == ade_transfer.EXIT_LOCKED, f"expected EXIT_LOCKED (3), got {proc.returncode}: {proc.stderr}"


def test_r2_l4_dest_cmd_stages_manifest_on_destination(tmp_path: Path) -> None:
    """L4: --dest-cmd stages the manifest via destination `stage-manifest` and passes the destination staged
    manifest path (NOT controller-local state_dir manifest path) to transfer-rebind."""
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
        transfer_id="xfer-r2-l4",
    )
    res = subprocess.run([str(BIN_DIR / "ade-transfer"), "run", "--apply", *base], capture_output=True, text=True, check=False)
    assert res.returncode == 0, res.stderr
    dest_calls = [c for c in _read_calls(call_log) if c["tool"] == "dest-cmd"]
    assert any("stage-manifest" in c["remote_argv"] for c in dest_calls), f"expected stage-manifest via dest-cmd: {dest_calls}"
    rebind_calls = [c for c in dest_calls if "transfer-rebind" in c["remote_argv"]]
    assert rebind_calls
    m_idx = rebind_calls[0]["remote_argv"].index("--source-manifest") + 1
    passed_manifest = rebind_calls[0]["remote_argv"][m_idx]
    assert passed_manifest != str(state_dir / "xfer-r2-l4.manifest.json")
    assert passed_manifest.endswith("xfer-r2-l4.staged-manifest.json")


def test_r2_l5_stage6_per_agent_archive_progress_resumes_remaining_only(tmp_path: Path) -> None:
    """L5: Stage 6 persists each archived source agent_id immediately so if archive fails mid-loop,
    --resume finishes ONLY the remaining unarchived agents."""
    old_worker = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    new_worker = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
    src_root = tmp_path / "src-root"
    dst_root = tmp_path / "dst-root"
    state_dir = tmp_path / "state"
    src_claude = tmp_path / "src-claude"
    dst_claude = tmp_path / "dst-claude"
    call_log = tmp_path / "calls.jsonl"
    cfg_file = tmp_path / "fake-cfg.json"
    fail_worker_flag = tmp_path / "fail-worker.flag"
    fail_worker_flag.write_text("1", encoding="utf-8")

    repos = _make_git_repo_with_worktree(src_root)
    _seed_claude_transcript(src_claude, repos["main"])
    tools = _make_fake_tools(tmp_path, src_root=src_root, dst_root=dst_root, call_log=call_log, state_cfg_path=cfg_file)

    # Add second agent to paseo state & model state.
    pstate = json.loads(tools["paseo_state"].read_text(encoding="utf-8"))
    pstate["agents"][old_worker] = {
        "ServerId": "srv-src",
        "Id": old_worker,
        "Provider": "codex",
        "Model": "gpt-5.4",
        "Mode": "bypassPermissions",
        "Status": "idle",
        "Archived": False,
        "Labels": {},
    }
    pstate["agents"][new_worker] = {
        "ServerId": "srv-dst",
        "Id": new_worker,
        "Provider": "codex",
        "Model": "gpt-5.4",
        "Mode": "bypassPermissions",
        "Status": "idle",
        "Archived": False,
        "Labels": {},
    }
    tools["paseo_state"].write_text(json.dumps(pstate), encoding="utf-8")
    mfile = tmp_path / "model-state.json"
    mdata = json.loads(mfile.read_text(encoding="utf-8"))
    mdata[new_worker] = {"model": "gpt-5.4", "permission_mode": "bypassPermissions"}
    mfile.write_text(json.dumps(mdata), encoding="utf-8")

    # Patch tell_all + import_cmd to include both OLD_LEAD_ID and old_worker.
    ta_src = tools["tell_all"].read_text(encoding="utf-8")
    ta_src = ta_src.replace(
        '"agents": [],',
        f'"agents": [{{"old_agent_id": {old_worker!r}, "session_id": "sess-w", "provider": "codex", "model": "gpt-5.4", "permission_mode": "bypassPermissions"}}],',
    )
    ta_src = ta_src.replace(
        f'pstate["agents"][{NEW_LEAD_ID!r}]["Labels"]["ade.transferred_from"] = tfrom',
        f'pstate["agents"][{NEW_LEAD_ID!r}]["Labels"]["ade.transferred_from"] = tfrom\n        pstate["agents"][{new_worker!r}]["Labels"]["ade.transferred_from"] = f"srv-src:{old_worker}"',
    )
    tools["tell_all"].write_text(ta_src, encoding="utf-8")
    tools["import_cmd"] = _write_exec(
        tmp_path / "import-two",
        f'import json; print(json.dumps({{"ok": True, "imported": {{{OLD_LEAD_ID!r}: {NEW_LEAD_ID!r}, {old_worker!r}: {new_worker!r}}}}}))',
    )

    # Make paseo fail archive for old_worker while fail_worker_flag exists.
    ps_src = tools["paseo"].read_text(encoding="utf-8")
    ps_src = ps_src.replace(
        'if rest[:2] == ["agent", "archive"] and len(rest) >= 3:',
        f'if rest[:2] == ["agent", "archive"] and len(rest) >= 3:\n    if rest[2].lower() == {old_worker!r} and Path({str(fail_worker_flag)!r}).exists():\n        print("transient archive error", file=sys.stderr)\n        sys.exit(1)',
    )
    tools["paseo"].write_text(ps_src, encoding="utf-8")

    cli = _base_cli_args(
        state_dir=state_dir,
        src_root=src_root,
        dst_root=dst_root,
        src_claude=src_claude,
        dst_claude=dst_claude,
        tools=tools,
        transfer_id="xfer-r2-l5",
    )
    idx = cli.index("--retire-cmd")
    del cli[idx : idx + 2]

    # Run 1: OLD_LEAD_ID archives, old_worker fails -> OLD_LEAD_ID persisted in Stage 6 artifacts!
    r1 = subprocess.run([str(BIN_DIR / "ade-transfer"), "run", "--apply", "--retire-via-paseo-archive", *cli], capture_output=True, text=True, check=False)
    assert r1.returncode == ade_transfer.EXIT_ERROR
    mid_ledger = ade_transfer.load_ledger(state_dir / "xfer-r2-l5.json")
    assert OLD_LEAD_ID in (mid_ledger["stages"]["verify_retire_source"]["artifacts"].get("archived_agents") or [])
    assert old_worker not in (mid_ledger["stages"]["verify_retire_source"]["artifacts"].get("archived_agents") or [])

    # Run 2: clear fault & resume -> archive ONLY old_worker, NOT OLD_LEAD_ID!
    fail_worker_flag.unlink()
    call_log.unlink()
    r2 = subprocess.run(
        [str(BIN_DIR / "ade-transfer"), "run", "--apply", "--resume", "xfer-r2-l5", "--retire-via-paseo-archive", *cli],
        capture_output=True,
        text=True,
        check=False,
    )
    assert r2.returncode == 0, r2.stderr
    archive_calls = [
        c["argv"][2].lower()
        for c in _read_calls(call_log)
        if c["tool"] == "paseo" and c["argv"][:2] == ["agent", "archive"]
    ]
    assert archive_calls == [old_worker], f"expected resume to archive only {old_worker}, got {archive_calls}"


def test_r2_l6_copy_safe_tree_refuses_toctou_regular_file_becoming_symlink(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """L6: If a source entry classified as a regular file becomes a symlink before copy_safe_tree copies it,
    copy_safe_tree MUST refuse fail-closed rather than copying its symlink text."""
    src = tmp_path / "src"
    src.mkdir()
    target_file = src / "swapme.txt"
    target_file.write_text("regular content\n", encoding="utf-8")
    dst = tmp_path / "dst"
    policy = ade_transfer.load_sync_deny_policy()

    orig_filter = ade_transfer.filter_sync_tree

    def _racy_filter(src_root: Path, pol: ade_transfer.SyncPolicy, **kw: Any) -> Dict[str, Any]:
        classified = orig_filter(src_root, pol, **kw)
        # Simulate TOCTOU race: regular file swapped to symlink after classification!
        target_file.unlink()
        os.symlink("/etc/passwd", str(target_file))
        return classified

    monkeypatch.setattr(ade_transfer, "filter_sync_tree", _racy_filter)
    with pytest.raises(ade_transfer.TransferError, match="changed type to symlink|symlink"):
        ade_transfer.copy_safe_tree(src, dst, policy)
    assert not os.path.lexists(dst / "swapme.txt")


def test_r2_l7_nonempty_dest_refused_unless_opt_in_and_rsync_delete(tmp_path: Path) -> None:
    """L7: Pre-populated destination_cwd fails closed unless --allow-nonempty-dest is passed,
    and rsync mode includes --delete so stale destination files do not survive."""
    policy = ade_transfer.load_sync_deny_policy()
    src = tmp_path / "src"
    src.mkdir()
    (src / "good.txt").write_text("fresh\n", encoding="utf-8")
    dst = tmp_path / "dst"
    dst.mkdir()
    (dst / "stale.txt").write_text("stale\n", encoding="utf-8")

    # 1. copy_safe_tree refuses non-empty destination by default.
    with pytest.raises(ade_transfer.TransferError, match="non-empty|stale|empty"):
        ade_transfer.copy_safe_tree(src, dst, policy)

    # 2. build_rsync_args includes --delete and real rsync removes stale.txt when allowed.
    rsync_argv = ade_transfer.build_rsync_args(src, str(dst) + "/", policy, dry_run=False)
    assert "--delete" in rsync_argv
    rproc = subprocess.run(rsync_argv, capture_output=True, text=True, check=False)
    assert rproc.returncode == 0, rproc.stderr
    assert (dst / "good.txt").is_file()
    assert not (dst / "stale.txt").exists()

    # 3. Full controller run --apply refuses non-empty destination_cwd unless --allow-nonempty-dest is passed.
    sub = tmp_path / "e2e"
    sub.mkdir()
    src_root = sub / "src-root"
    dst_root = sub / "dst-root"
    state_dir = sub / "state"
    src_claude = sub / "src-claude"
    dst_claude = sub / "dst-claude"
    call_log = sub / "calls.jsonl"
    cfg_file = sub / "fake-cfg.json"
    repos = _make_git_repo_with_worktree(src_root)
    _seed_claude_transcript(src_claude, repos["main"])
    tools = _make_fake_tools(sub, src_root=src_root, dst_root=dst_root, call_log=call_log, state_cfg_path=cfg_file)
    stale_dir = dst_root / "demo-repo-wks_main"
    stale_dir.mkdir(parents=True)
    (stale_dir / "stale.txt").write_text("old\n", encoding="utf-8")

    base = _base_cli_args(
        state_dir=state_dir,
        src_root=src_root,
        dst_root=dst_root,
        src_claude=src_claude,
        dst_claude=dst_claude,
        tools=tools,
        transfer_id="xfer-r2-l7",
    )
    bad = subprocess.run([str(BIN_DIR / "ade-transfer"), "run", "--apply", *base], capture_output=True, text=True, check=False)
    assert bad.returncode == ade_transfer.EXIT_ERROR
    assert "non-empty" in bad.stderr.lower() or "empty" in bad.stderr.lower()

    # With --allow-nonempty-dest, resume proceeds cleanly.
    ok = subprocess.run(
        [str(BIN_DIR / "ade-transfer"), "run", "--apply", "--resume", "xfer-r2-l7", "--allow-nonempty-dest", *base],
        capture_output=True,
        text=True,
        check=False,
    )
    assert ok.returncode == 0, ok.stderr


def test_r2_l8_trusted_system_root_symlink_alias_allowed_while_user_symlink_rejected(tmp_path: Path) -> None:
    """L8: Trusted macOS root aliases (/tmp->/private/tmp, /var->/private/var, /etc->/private/etc) canonicalize
    cleanly while enforcing component-wise O_NOFOLLOW below them and rejecting user-controlled symlink ancestors."""
    real_root = tmp_path / "private_tmp"
    real_root.mkdir()
    alias_root = tmp_path / "tmp_alias"
    os.symlink(str(real_root), str(alias_root))

    # 1. Canonicalizing a trusted root alias opens/creates subdirectories via O_NOFOLLOW on the real prefix!
    fd, created = ade_transfer._open_or_create_dir_fd_from_root(
        alias_root / "sub" / "ws",
        create=True,
        _trusted_root_aliases={str(alias_root): str(real_root)},
    )
    os.close(fd)
    assert created is True
    assert (real_root / "sub" / "ws").is_dir()

    # 2. A user-controlled symlink BELOW the trusted root alias is STILL rejected!
    outside = tmp_path / "outside"
    outside.mkdir()
    os.symlink(str(outside), str(real_root / "linkparent"))
    with pytest.raises(ade_transfer.TransferError, match="symlink"):
        ade_transfer._open_or_create_dir_fd_from_root(
            alias_root / "linkparent" / "sub" / "ws",
            create=True,
            _trusted_root_aliases={str(alias_root): str(real_root)},
        )


def test_low1_docs_and_code_document_tracked_secret_check_as_best_effort_guardrail() -> None:
    """LOW #1: Docs and code clearly explain tracked-file secret checks are a best-effort guardrail,
    not a cryptographic barrier, because committed content already travels inside .git/objects."""
    doc_text = (ROOT / "docs" / "ade-transfer.md").read_text(encoding="utf-8")
    doc_lower = doc_text.lower()
    assert "best-effort" in doc_lower
    assert ".git/objects" in doc_text
    assert "cryptographic" in doc_lower or "security barrier" in doc_lower
    assert "config/secrets.yaml" in doc_text

    # Policy docstring and CLI help text should also reflect best-effort guardrail semantics.
    method_doc = (ade_transfer.SyncPolicy.is_secret_denied.__doc__ or "").lower()
    assert "best-effort" in method_doc
    assert ".git/objects" in method_doc

    help_text = ade_transfer.build_parser().format_help()
    # Check subcommand help for run where --secret-deny-policy lives.
    run_parser = None
    for action in ade_transfer.build_parser()._actions:
        if isinstance(action, argparse._SubParsersAction):
            run_parser = action.choices.get("run")
            break
    assert run_parser is not None
    run_help = run_parser.format_help().lower()
    assert "best-effort" in run_help or ".git/objects" in run_help
    assert help_text  # non-empty sanity check


def test_low2_git_metadata_exemption_scoped_strictly_to_top_level_dot_git(tmp_path: Path) -> None:
    """LOW #2: .git exemption applies ONLY to top-level .git; nested sub/.git/... stays subject
    to build-cache and secret-deny filtering in both local copy and real rsync modes."""
    genv = _git_env()
    policy = ade_transfer.load_sync_deny_policy()

    # 1. Unit checks on _is_git_metadata_path and SyncPolicy.
    assert ade_transfer._is_git_metadata_path(".git") is True
    assert ade_transfer._is_git_metadata_path(".git/refs/heads/build") is True
    assert ade_transfer._is_git_metadata_path(".git/refs/heads/feat/secret-note") is True
    assert ade_transfer._is_git_metadata_path("sub/.git") is False
    assert ade_transfer._is_git_metadata_path("sub/.git/.env") is False
    assert ade_transfer._is_git_metadata_path("vendor/.git/secret") is False
    assert ade_transfer._is_git_metadata_path("tests/fixtures/.git/build") is False

    assert policy.is_build_cache(".git/refs/heads/build") is False
    assert policy.is_secret_denied(".git/refs/heads/feat/secret-note")[0] is False
    assert policy.is_build_cache("sub/.git/node_modules/x.js") is True
    assert policy.is_build_cache("tests/fixtures/.git/build/out.o") is True
    assert policy.is_secret_denied("sub/.git/.env")[0] is True
    assert policy.is_secret_denied("vendor/.git/secret")[0] is True

    # 2. build_rsync_args must anchor .git exemption strictly to root (/.git, /.git/***).
    src_repo = tmp_path / "src-repo"
    src_repo.mkdir()
    subprocess.run(["git", "-C", str(src_repo), "init", "-b", "main"], check=True, capture_output=True, env=genv)
    (src_repo / "base.txt").write_text("base\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(src_repo), "add", "base.txt"], check=True, capture_output=True, env=genv)
    subprocess.run(["git", "-C", str(src_repo), "commit", "-m", "base"], check=True, capture_output=True, env=genv)

    expected_refs: Dict[str, str] = {}
    for idx, bname in enumerate(("build", "feat/secret-note")):
        subprocess.run(["git", "-C", str(src_repo), "checkout", "-b", bname, "main"], check=True, capture_output=True, env=genv)
        (src_repo / f"b{idx}.txt").write_text(f"{bname}\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(src_repo), "add", f"b{idx}.txt"], check=True, capture_output=True, env=genv)
        subprocess.run(["git", "-C", str(src_repo), "commit", "-m", bname], check=True, capture_output=True, env=genv)
        sha = subprocess.run(["git", "-C", str(src_repo), "rev-parse", f"refs/heads/{bname}"], check=True, capture_output=True, text=True).stdout.strip()
        expected_refs[f"refs/heads/{bname}"] = sha
    subprocess.run(["git", "-C", str(src_repo), "checkout", "main"], check=True, capture_output=True, env=genv)

    # Plant nested .git directories with secret and build-cache files.
    (src_repo / "sub" / ".git" / "node_modules").mkdir(parents=True)
    (src_repo / "sub" / ".git" / ".env").write_text("SECRET=1\n", encoding="utf-8")
    (src_repo / "sub" / ".git" / "node_modules" / "x.js").write_text("module.exports = 1;\n", encoding="utf-8")
    (src_repo / "vendor" / ".git").mkdir(parents=True)
    (src_repo / "vendor" / ".git" / "secret.txt").write_text("nope\n", encoding="utf-8")
    (src_repo / "tests" / "fixtures" / ".git" / "build").mkdir(parents=True)
    (src_repo / "tests" / "fixtures" / ".git" / "build" / "out.o").write_text("obj\n", encoding="utf-8")

    # Local copy_safe_tree check.
    dst_local = tmp_path / "dst-local"
    ade_transfer.copy_safe_tree(src_repo, dst_local, policy)
    for refname, expected_sha in expected_refs.items():
        actual = subprocess.run(["git", "-C", str(dst_local), "rev-parse", "--verify", refname], capture_output=True, text=True, check=False)
        assert actual.returncode == 0, f"local copy dropped top-level ref {refname}: {actual.stderr}"
        assert actual.stdout.strip() == expected_sha
        assert (dst_local / ".git" / "logs" / refname).is_file()
    assert not (dst_local / "sub" / ".git" / ".env").exists()
    assert not (dst_local / "sub" / ".git" / "node_modules" / "x.js").exists()
    assert not (dst_local / "vendor" / ".git" / "secret.txt").exists()
    assert not (dst_local / "tests" / "fixtures" / ".git" / "build" / "out.o").exists()

    # Real rsync check.
    dst_rsync = tmp_path / "dst-rsync"
    dst_rsync.mkdir()
    rsync_argv = ade_transfer.build_rsync_args(src_repo, str(dst_rsync) + "/", policy, dry_run=False)
    assert "/.git" in rsync_argv
    assert "/.git/***" in rsync_argv
    assert "**/.git" not in rsync_argv
    assert "**/.git/***" not in rsync_argv

    rproc = subprocess.run(rsync_argv, capture_output=True, text=True, check=False)
    assert rproc.returncode == 0, rproc.stderr
    for refname, expected_sha in expected_refs.items():
        actual = subprocess.run(["git", "-C", str(dst_rsync), "rev-parse", "--verify", refname], capture_output=True, text=True, check=False)
        assert actual.returncode == 0, f"rsync dropped top-level ref {refname}: {actual.stderr}"
        assert actual.stdout.strip() == expected_sha
    assert not (dst_rsync / "sub" / ".git" / ".env").exists()
    assert not (dst_rsync / "sub" / ".git" / "node_modules" / "x.js").exists()
    assert not (dst_rsync / "vendor" / ".git" / "secret.txt").exists()
    assert not (dst_rsync / "tests" / "fixtures" / ".git" / "build" / "out.o").exists()


def test_low3_resume_after_stage3_partial_failure_accepts_own_partial_dest(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """LOW #3: When Stage 3 fails partway through after writing to destination_cwd, --resume succeeds
    WITHOUT --allow-nonempty-dest because the ledger recorded ownership before copy started, while
    unrelated pre-populated destinations still fail closed."""
    sub = tmp_path / "partial"
    sub.mkdir()
    src_root = sub / "src-root"
    dst_root = sub / "dst-root"
    state_dir = sub / "state"
    src_claude = sub / "src-claude"
    dst_claude = sub / "dst-claude"
    call_log = sub / "calls.jsonl"
    cfg_file = sub / "fake-cfg.json"

    repos = _make_git_repo_with_worktree(src_root)
    _seed_claude_transcript(src_claude, repos["main"])
    tools = _make_fake_tools(sub, src_root=src_root, dst_root=dst_root, call_log=call_log, state_cfg_path=cfg_file)

    tid = "xfer-low3-partial"
    base = _base_cli_args(
        state_dir=state_dir,
        src_root=src_root,
        dst_root=dst_root,
        src_claude=src_claude,
        dst_claude=dst_claude,
        tools=tools,
        transfer_id=tid,
    )

    # 1. Inject a Stage 3 failure AFTER destination_cwd has been populated (during _run_dest_rewrites).
    orig_rewrites = ade_transfer.TransferController._run_dest_rewrites

    def _fail_after_copy(self: ade_transfer.TransferController, workspace_mappings: Sequence[Mapping[str, str]], *, dry_run: bool = False):
        if not dry_run:
            raise ade_transfer.TransferError("injected Stage 3 rewrite failure after partial copy")
        return orig_rewrites(self, workspace_mappings, dry_run=dry_run)

    monkeypatch.setattr(ade_transfer.TransferController, "_run_dest_rewrites", _fail_after_copy)
    rc1 = ade_transfer.main(["run", "--apply", *base])
    assert rc1 == ade_transfer.EXIT_ERROR

    dest_main = dst_root / "demo-repo-wks_main"
    assert dest_main.is_dir() and any(dest_main.iterdir()), "Stage 3 should have populated destination_cwd before failing"

    ledger_path = ade_transfer.ledger_path_for(state_dir, tid)
    ledger1 = ade_transfer.load_ledger(ledger_path)
    assert ledger1["stages"]["sync_repo_worktrees"]["status"] == ade_transfer.STAGE_STATUS_FAILED
    st3_arts = ledger1["stages"]["sync_repo_worktrees"]["artifacts"]
    assert st3_arts.get("owned_dest_transfer_id") == tid
    assert str(dest_main) in (st3_arts.get("owned_dest_cwds") or [])

    # 2. A DIFFERENT fresh transfer ID targeting the same partially-populated destination MUST still fail closed!
    other_base = _base_cli_args(
        state_dir=state_dir,
        src_root=src_root,
        dst_root=dst_root,
        src_claude=src_claude,
        dst_claude=dst_claude,
        tools=tools,
        transfer_id="xfer-low3-other",
    )
    monkeypatch.setattr(ade_transfer.TransferController, "_run_dest_rewrites", orig_rewrites)
    rc_other = ade_transfer.main(["run", "--apply", *other_base])
    assert rc_other == ade_transfer.EXIT_ERROR
    other_ledger = ade_transfer.load_ledger(ade_transfer.ledger_path_for(state_dir, "xfer-low3-other"))
    assert "non-empty" in (other_ledger["stages"]["sync_repo_worktrees"].get("error") or "").lower()
    assert not other_ledger["stages"]["sync_repo_worktrees"]["artifacts"].get("owned_dest_cwds")

    # Resuming xfer-low3-other WITHOUT --allow-nonempty-dest MUST STILL fail closed!
    rc_other_resume = ade_transfer.main(["run", "--apply", "--resume", "xfer-low3-other", *other_base])
    assert rc_other_resume == ade_transfer.EXIT_ERROR

    # 3. Resuming the ORIGINAL transfer ID (xfer-low3-partial) WITHOUT --allow-nonempty-dest MUST SUCCEED cleanly!
    rc2 = ade_transfer.main(["run", "--apply", "--resume", tid, *base])
    assert rc2 == ade_transfer.EXIT_OK
    ledger2 = ade_transfer.load_ledger(ledger_path)
    assert ledger2["stages"]["sync_repo_worktrees"]["status"] == ade_transfer.STAGE_STATUS_DONE
    assert ledger2["stages"]["verify_retire_source"]["status"] == ade_transfer.STAGE_STATUS_DONE

    # 4. Also verify resuming from STAGE_STATUS_IN_PROGRESS (simulated hard crash mid-Stage 3) works cleanly!
    sub_crash = tmp_path / "crash"
    sub_crash.mkdir()
    src_c = sub_crash / "src-root"
    dst_c = sub_crash / "dst-root"
    state_c = sub_crash / "state"
    sc_c = sub_crash / "src-claude"
    dc_c = sub_crash / "dst-claude"
    repos_c = _make_git_repo_with_worktree(src_c)
    _seed_claude_transcript(sc_c, repos_c["main"])
    tools_c = _make_fake_tools(sub_crash, src_root=src_c, dst_root=dst_c, call_log=sub_crash / "calls.jsonl", state_cfg_path=sub_crash / "cfg.json")
    tid_c = "xfer-low3-crash"
    base_c = _base_cli_args(
        state_dir=state_c,
        src_root=src_c,
        dst_root=dst_c,
        src_claude=sc_c,
        dst_claude=dc_c,
        tools=tools_c,
        transfer_id=tid_c,
    )
    monkeypatch.setattr(ade_transfer.TransferController, "_run_dest_rewrites", _fail_after_copy)
    assert ade_transfer.main(["run", "--apply", *base_c]) == ade_transfer.EXIT_ERROR
    lp_c = ade_transfer.ledger_path_for(state_c, tid_c)
    led_c = ade_transfer.load_ledger(lp_c)
    led_c["stages"]["sync_repo_worktrees"]["status"] = ade_transfer.STAGE_STATUS_IN_PROGRESS
    ade_transfer.save_ledger(lp_c, led_c)

    monkeypatch.setattr(ade_transfer.TransferController, "_run_dest_rewrites", orig_rewrites)
    assert ade_transfer.main(["run", "--apply", "--resume", tid_c, *base_c]) == ade_transfer.EXIT_OK

    # 5. Verify rsync-mode Stage 3 partial failure also resumes cleanly WITHOUT --allow-nonempty-dest!
    sub_rs = tmp_path / "rsync_partial"
    sub_rs.mkdir()
    src_r = sub_rs / "src-root"
    dst_r = sub_rs / "dst-root"
    state_r = sub_rs / "state"
    sc_r = sub_rs / "src-claude"
    dc_r = sub_rs / "dst-claude"
    repos_r = _make_git_repo_with_worktree(src_r)
    _seed_claude_transcript(sc_r, repos_r["main"])
    tools_r = _make_fake_tools(sub_rs, src_root=src_r, dst_root=dst_r, call_log=sub_rs / "calls.jsonl", state_cfg_path=sub_rs / "cfg.json")
    tid_r = "xfer-low3-rsync"
    base_r = _base_cli_args(
        state_dir=state_r,
        src_root=src_r,
        dst_root=dst_r,
        src_claude=sc_r,
        dst_claude=dc_r,
        tools=tools_r,
        transfer_id=tid_r,
        include_dest_cmd=False,
    )
    monkeypatch.setattr(ade_transfer.TransferController, "_run_dest_rewrites", _fail_after_copy)
    assert ade_transfer.main(["run", "--apply", "--local-dest", "--sync-mode", "rsync", *base_r]) == ade_transfer.EXIT_ERROR
    assert (dst_r / "demo-repo-wks_main").is_dir() and any((dst_r / "demo-repo-wks_main").iterdir())
    monkeypatch.setattr(ade_transfer.TransferController, "_run_dest_rewrites", orig_rewrites)
    assert ade_transfer.main(["run", "--apply", "--local-dest", "--sync-mode", "rsync", "--resume", tid_r, *base_r]) == ade_transfer.EXIT_OK


def test_low4_post_stage5_drift_error_gives_safe_recovery_without_nonexistent_command(tmp_path: Path) -> None:
    """LOW #4: Stage 6 drift refusal must NOT point at a nonexistent 'invalidate' command and must give
    accurate, safe post-Stage-5 recovery guidance (and docs/ade-transfer.md must match)."""
    sub = tmp_path / "drift"
    sub.mkdir()
    src_root = sub / "src-root"
    dst_root = sub / "dst-root"
    state_dir = sub / "state"
    src_claude = sub / "src-claude"
    dst_claude = sub / "dst-claude"
    call_log = sub / "calls.jsonl"
    cfg_file = sub / "fake-cfg.json"

    repos = _make_git_repo_with_worktree(src_root)
    _seed_claude_transcript(src_claude, repos["main"])
    tools = _make_fake_tools(sub, src_root=src_root, dst_root=dst_root, call_log=call_log, state_cfg_path=cfg_file)

    # Pause at Stage 5 first so Stages 1..4 succeed.
    cfg = json.loads(cfg_file.read_text(encoding="utf-8"))
    cfg["rebind_blockers"] = [{"reason": "pause_before_stage6"}]
    cfg_file.write_text(json.dumps(cfg), encoding="utf-8")

    tid = "xfer-low4-drift"
    base = _base_cli_args(
        state_dir=state_dir,
        src_root=src_root,
        dst_root=dst_root,
        src_claude=src_claude,
        dst_claude=dst_claude,
        tools=tools,
        transfer_id=tid,
    )
    run1 = subprocess.run([str(BIN_DIR / "ade-transfer"), "run", "--apply", *base], capture_output=True, text=True, check=False)
    assert run1.returncode == ade_transfer.EXIT_ERROR

    # Mutate source repo after Stage 3.
    genv = _git_env()
    (repos["main"] / "post_copy_drift.txt").write_text("drift\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repos["main"]), "add", "post_copy_drift.txt"], check=True, capture_output=True, env=genv)
    subprocess.run(["git", "-C", str(repos["main"]), "commit", "--no-verify", "-m", "drift"], check=True, capture_output=True, env=genv)

    # Clear Stage 5 blocker so Stage 5 completes and Stage 6 refuses due to drift.
    cfg["rebind_blockers"] = []
    cfg_file.write_text(json.dumps(cfg), encoding="utf-8")
    run2 = subprocess.run(
        [str(BIN_DIR / "ade-transfer"), "run", "--apply", "--resume", tid, *base],
        capture_output=True,
        text=True,
        check=False,
    )
    assert run2.returncode == ade_transfer.EXIT_ERROR
    err_lower = run2.stderr.lower()
    assert "invalidate" not in err_lower, f"error must not suggest nonexistent invalidate command: {run2.stderr}"
    assert "stage 5" in err_lower
    assert "reconcile" in err_lower
    assert not tools["retire_marker"].exists()

    # Unit check: pre-Stage-5 guidance must also avoid nonexistent 'invalidate' and suggest valid CLI commands.
    lpath = ade_transfer.ledger_path_for(state_dir, tid)
    led = ade_transfer.load_ledger(lpath)
    led["stages"]["rebind_labels_coord"]["status"] = ade_transfer.STAGE_STATUS_PENDING
    dummy_cfg = ade_transfer.TransferConfig(
        transfer_id=tid,
        repo="demo-repo",
        source_host="host-a",
        dest_host="host-b",
        dest_server_id="srv-b",
        source_root=str(src_root),
        dest_root=str(dst_root),
        state_dir=state_dir,
        tools=ade_transfer.resolve_tool_paths(argparse.Namespace()),
        apply=True,
        local_dest=True,
    )
    ctrl = ade_transfer.TransferController(dummy_cfg, lpath, led)
    pre_msg = ctrl._post_drift_recovery_guidance()
    assert "invalidate" not in pre_msg.lower()
    assert "plan --write-ledger --force" in pre_msg

    # Check docs/ade-transfer.md matches and never mentions a nonexistent invalidate command.
    doc_text = (ROOT / "docs" / "ade-transfer.md").read_text(encoding="utf-8").lower()
    assert "invalidate stages" not in doc_text
    assert "reconcile" in doc_text




def test_plan_threads_dest_parity_report_into_the_planner(tmp_path: Path) -> None:
    """Runner parity #1839 follow-up: the stage-2 planner call threads a pre-supplied
    --dest-parity-report; the plan-stage call must thread the same report."""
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
    parity_file = tmp_path / "pre-parity.json"
    parity_file.write_text(json.dumps({"schema": 1, "server_id": "srv-dst", "ok": True, "missing": []}))
    parity_file.chmod(0o600)
    plan_proc = subprocess.run(
        [
            str(BIN_DIR / "ade-transfer"),
            "plan",
            "--dest-parity-report", str(parity_file),
            *_base_cli_args(
                state_dir=state_dir,
                src_root=src_root,
                dst_root=dst_root,
                src_claude=src_claude,
                dst_claude=dst_claude,
                tools=tools,
            ),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert plan_proc.returncode == 0, plan_proc.stderr
    plan_json = json.loads(plan_proc.stdout)
    recorded = [cmd for stage in plan_json.get("stages", [])
                for cmd in (stage.get("commands") or []) if isinstance(cmd, list)]
    planner_cmds = [cmd for cmd in recorded if "transfer-plan" in cmd]
    assert planner_cmds, "the plan records no transfer-plan command"
    for cmd in planner_cmds:
        assert "--dest-parity-report" in cmd
        assert str(parity_file) in cmd


def test_low3_local_resume_prunes_stale_dest_entries_without_following_symlinks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PR #1875 lead BLOCK regression: In default sync_mode='local', --resume into its own owned partial
    destination MUST prune stale destination-only files, nested dirs, empty dirs, and symlinks without
    following symlinks outside destination_cwd (and still refuse a symlink at an expected dir)."""
    sub = tmp_path / "prune_resume"
    sub.mkdir()
    src_root = sub / "src-root"
    dst_root = sub / "dst-root"
    state_dir = sub / "state"
    src_claude = sub / "src-claude"
    dst_claude = sub / "dst-claude"
    outside_dir = sub / "outside-target"
    outside_dir.mkdir()
    outside_file = outside_dir / "keep.txt"
    outside_file.write_text("must-survive\n", encoding="utf-8")

    repos = _make_git_repo_with_worktree(src_root)
    _seed_claude_transcript(src_claude, repos["main"])
    tools = _make_fake_tools(
        sub,
        src_root=src_root,
        dst_root=dst_root,
        call_log=sub / "calls.jsonl",
        state_cfg_path=sub / "fake-cfg.json",
    )

    tid = "xfer-low3-local-prune"
    base = _base_cli_args(
        state_dir=state_dir,
        src_root=src_root,
        dst_root=dst_root,
        src_claude=src_claude,
        dst_claude=dst_claude,
        tools=tools,
        transfer_id=tid,
    )

    # 1. Fail Stage 3 after copy has populated destination_cwd so owned_dest_cwds is recorded.
    orig_rewrites = ade_transfer.TransferController._run_dest_rewrites

    def _fail_after_copy(
        self: ade_transfer.TransferController,
        workspace_mappings: Sequence[Mapping[str, str]],
        *,
        dry_run: bool = False,
    ):
        if not dry_run:
            raise ade_transfer.TransferError("injected Stage 3 failure after partial copy")
        return orig_rewrites(self, workspace_mappings, dry_run=dry_run)

    monkeypatch.setattr(ade_transfer.TransferController, "_run_dest_rewrites", _fail_after_copy)
    rc1 = ade_transfer.main(["run", "--apply", *base])
    assert rc1 == ade_transfer.EXIT_ERROR

    dest_main = dst_root / "demo-repo-wks_main"
    assert dest_main.is_dir()

    # Plant stale destination-only entries: top-level file, nested dir + file + external dir symlink,
    # empty stale dir, and top-level stale symlink pointing outside destination_cwd.
    (dest_main / "stale.txt").write_text("stale-top\n", encoding="utf-8")
    (dest_main / "stale_dir" / "sub").mkdir(parents=True)
    (dest_main / "stale_dir" / "old.txt").write_text("stale-nested\n", encoding="utf-8")
    os.symlink(str(outside_dir), str(dest_main / "stale_dir" / "nested_link"))
    (dest_main / "stale_empty_dir").mkdir()
    os.symlink(str(outside_dir), str(dest_main / "stale_link"))

    # 2. Resume WITHOUT --allow-nonempty-dest in default sync_mode='local'.
    monkeypatch.setattr(ade_transfer.TransferController, "_run_dest_rewrites", orig_rewrites)
    rc2 = ade_transfer.main(["run", "--apply", "--resume", tid, *base])
    assert rc2 == ade_transfer.EXIT_OK

    ledger = ade_transfer.load_ledger(ade_transfer.ledger_path_for(state_dir, tid))
    assert ledger["stages"]["sync_repo_worktrees"]["status"] == ade_transfer.STAGE_STATUS_DONE
    assert ledger["stages"]["verify_retire_source"]["status"] == ade_transfer.STAGE_STATUS_DONE

    # Every stale destination-only entry MUST be deleted, while outside target stays untouched!
    assert not os.path.lexists(dest_main / "stale.txt"), "top-level stale.txt survived --resume"
    assert not os.path.lexists(dest_main / "stale_dir"), "nested stale_dir survived --resume"
    assert not os.path.lexists(dest_main / "stale_empty_dir"), "stale_empty_dir survived --resume"
    assert not os.path.lexists(dest_main / "stale_link"), "stale_link survived --resume"
    assert outside_dir.is_dir(), "external symlink target directory was touched!"
    assert outside_file.read_text(encoding="utf-8") == "must-survive\n"

    # 3. Direct unit check: copy_safe_tree with prune_extra=True MUST still refuse a symlink at an expected dir.
    src_u = tmp_path / "src_pivot"
    dst_u = tmp_path / "dst_pivot"
    (src_u / "pivot").mkdir(parents=True)
    (src_u / "pivot" / "ok.txt").write_text("ok\n", encoding="utf-8")
    dst_u.mkdir()
    os.symlink(str(outside_dir), str(dst_u / "pivot"))
    policy = ade_transfer.SyncPolicy((), (), ())
    with pytest.raises(ade_transfer.TransferError, match="symlink"):
        ade_transfer.copy_safe_tree(src_u, dst_u, policy, allow_nonempty_dest=True, prune_extra=True)
    assert outside_file.read_text(encoding="utf-8") == "must-survive\n"


def test_low3_stage3_local_parity_refuses_unexpected_destination_only_extra_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PR #1875 lead BLOCK regression: If an unexpected destination-only file appears after copy
    before parity in local mode (without --allow-nonempty-dest), Stage 3 parity MUST fail closed
    and refuse retirement."""
    sub = tmp_path / "parity_extra"
    sub.mkdir()
    src_root = sub / "src-root"
    dst_root = sub / "dst-root"
    state_dir = sub / "state"
    src_claude = sub / "src-claude"
    dst_claude = sub / "dst-claude"

    repos = _make_git_repo_with_worktree(src_root)
    _seed_claude_transcript(src_claude, repos["main"])
    tools = _make_fake_tools(
        sub,
        src_root=src_root,
        dst_root=dst_root,
        call_log=sub / "calls.jsonl",
        state_cfg_path=sub / "fake-cfg.json",
    )

    tid = "xfer-low3-parity-extra"
    base = _base_cli_args(
        state_dir=state_dir,
        src_root=src_root,
        dst_root=dst_root,
        src_claude=src_claude,
        dst_claude=dst_claude,
        tools=tools,
        transfer_id=tid,
    )

    orig_rewrites = ade_transfer.TransferController._run_dest_rewrites

    def _inject_post_copy_extra(
        self: ade_transfer.TransferController,
        workspace_mappings: Sequence[Mapping[str, str]],
        *,
        dry_run: bool = False,
    ):
        result = orig_rewrites(self, workspace_mappings, dry_run=dry_run)
        if not dry_run:
            dest_main = dst_root / "demo-repo-wks_main"
            (dest_main / "post_copy_stale.txt").write_text("rogue-extra\n", encoding="utf-8")
        return result

    monkeypatch.setattr(ade_transfer.TransferController, "_run_dest_rewrites", _inject_post_copy_extra)
    rc = ade_transfer.main(["run", "--apply", *base])
    assert rc == ade_transfer.EXIT_ERROR

    ledger = ade_transfer.load_ledger(ade_transfer.ledger_path_for(state_dir, tid))
    st3 = ledger["stages"]["sync_repo_worktrees"]
    assert st3["status"] == ade_transfer.STAGE_STATUS_FAILED
    assert "post_copy_stale.txt" in (st3.get("error") or "")
    assert "unexpected" in (st3.get("error") or "").lower()
    assert not tools["retire_marker"].exists(), "source must NOT be retired when destination has unexpected extra files"





@pytest.mark.parametrize("scenario", ["nested-pointer", "nested-index", "failed-recheck"])
def test_bugbot_stage3_copy_parity_and_ownership(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, scenario: str
) -> None:
    src_root = tmp_path / "source"
    dst_root = tmp_path / "destination"
    state_dir = tmp_path / "state"
    src_claude = tmp_path / "src-claude"
    repos = _make_git_repo_with_worktree(src_root)
    _seed_claude_transcript(src_claude, repos["main"])
    tools = _make_fake_tools(
        tmp_path, src_root=src_root, dst_root=dst_root,
        call_log=tmp_path / "calls.jsonl", state_cfg_path=tmp_path / "fake-cfg.json",
    )
    tid = "xfer-bugbot"
    base = _base_cli_args(
        state_dir=state_dir, src_root=src_root, dst_root=dst_root,
        src_claude=src_claude, dst_claude=tmp_path / "dst-claude",
        tools=tools, transfer_id=tid,
    )
    dest_main = dst_root / "demo-repo-wks_main"
    if scenario == "nested-pointer":
        nested = repos["main"] / "nested"
        nested.mkdir()
        (nested / ".git").write_text(f"gitdir: {repos['main']}/.git\n", encoding="utf-8")
    elif scenario == "nested-index":
        nested = repos["main"] / "nested"
        subprocess.run(["git", "init", str(nested)], check=True, capture_output=True)
        (nested / "tracked").write_text("nested contents\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(nested), "add", "tracked"], check=True)
        subprocess.run(
            ["git", "-C", str(nested), "-c", "user.name=Test",
             "-c", "user.email=test@example.invalid", "commit", "-m", "nested"],
            check=True, capture_output=True,
        )
        head = subprocess.check_output(["git", "-C", str(nested), "rev-parse", "HEAD"], text=True).strip()
        subprocess.run(
            ["git", "-C", str(repos["main"]), "update-index", "--add", "--cacheinfo",
             f"160000,{head},nested"], check=True,
        )
        index_before = (nested / ".git/index").read_bytes()
        monkeypatch.setenv("GIT_OPTIONAL_LOCKS", "1")
    else:
        original_copy = ade_transfer.copy_safe_tree
        foreign_file = dest_main / "unrelated.txt"

        def populate_before_copy(src, dst, *args, **kwargs):
            if dst == dest_main:
                dest_main.mkdir(parents=True, exist_ok=True)
                foreign_file.write_text("must survive\n", encoding="utf-8")
            return original_copy(src, dst, *args, **kwargs)

        monkeypatch.setattr(ade_transfer, "copy_safe_tree", populate_before_copy)
        assert ade_transfer.main(["run", "--apply", *base]) == ade_transfer.EXIT_ERROR
        assert foreign_file.exists()
        monkeypatch.setattr(ade_transfer, "copy_safe_tree", original_copy)
        rc = ade_transfer.main(["run", "--apply", "--resume", tid, *base])
        assert foreign_file.exists(), "resume pruned a workspace it never copied"
        assert foreign_file.read_text(encoding="utf-8") == "must survive\n"
        assert rc == ade_transfer.EXIT_ERROR
        return

    rc = ade_transfer.main(["run", "--apply", *base])
    stage = ade_transfer.load_ledger(ade_transfer.ledger_path_for(state_dir, tid))["stages"]["sync_repo_worktrees"]
    assert stage["status"] == ade_transfer.STAGE_STATUS_DONE, stage.get("error")
    assert rc == ade_transfer.EXIT_OK
    if scenario == "nested-pointer":
        assert (dest_main / "nested/.git").read_text(encoding="utf-8") == f"gitdir: {dest_main}/.git\n"
    else:
        assert (nested / ".git/index").read_bytes() == index_before
        assert (dest_main / "nested/.git/index").read_bytes() == index_before


def test_adv_r2_legacy_receipt_and_sync_mode_change_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PR #1875 Round 2 adversary #1: untyped legacy receipts and sync-mode changes on resume
    must NOT bypass the empty-destination check or authorize rsync --delete / local pruning."""
    orig_rewrites = ade_transfer.TransferController._run_dest_rewrites

    def _fail_after_copy(
        self: ade_transfer.TransferController,
        workspace_mappings: Sequence[Mapping[str, str]],
        *,
        dry_run: bool = False,
    ):
        if not dry_run:
            raise ade_transfer.TransferError("injected Stage 3 rewrite failure")
        return orig_rewrites(self, workspace_mappings, dry_run=dry_run)

    # Sub-case A: untyped legacy receipt (no owned_dest_sync_mode, no owned_dest_dir_ids)
    sub_a = tmp_path / "legacy_receipt"
    sub_a.mkdir()
    src_a, dst_a, state_a = sub_a / "src-root", sub_a / "dst-root", sub_a / "state"
    sc_a, dc_a = sub_a / "src-claude", sub_a / "dst-claude"
    repos_a = _make_git_repo_with_worktree(src_a)
    _seed_claude_transcript(sc_a, repos_a["main"])
    tools_a = _make_fake_tools(
        sub_a, src_root=src_a, dst_root=dst_a,
        call_log=sub_a / "calls.jsonl", state_cfg_path=sub_a / "fake-cfg.json",
    )
    tid_a = "xfer-adv-r2-legacy"
    base_a = _base_cli_args(
        state_dir=state_a, src_root=src_a, dst_root=dst_a,
        src_claude=sc_a, dst_claude=dc_a, tools=tools_a,
        transfer_id=tid_a, include_dest_cmd=False,
    )
    monkeypatch.setattr(ade_transfer.TransferController, "_run_dest_rewrites", _fail_after_copy)
    assert ade_transfer.main(["run", "--apply", "--local-dest", *base_a]) == ade_transfer.EXIT_ERROR
    dest_main_a = dst_a / "demo-repo-wks_main"
    keep_a = dest_main_a / "keep.txt"
    keep_a.write_text("must survive\n", encoding="utf-8")

    lp_a = ade_transfer.ledger_path_for(state_a, tid_a)
    led_a = ade_transfer.load_ledger(lp_a)
    arts_a = led_a["stages"]["sync_repo_worktrees"]["artifacts"]
    arts_a.pop("owned_dest_sync_mode", None)
    arts_a.pop("owned_dest_dir_ids", None)
    arts_a["owned_dest_transfer_id"] = tid_a
    assert str(dest_main_a) in (arts_a.get("owned_dest_cwds") or [])
    ade_transfer.save_ledger(lp_a, led_a)

    monkeypatch.setattr(ade_transfer.TransferController, "_run_dest_rewrites", orig_rewrites)
    rc_legacy_rsync = ade_transfer.main(["run", "--apply", "--local-dest", "--sync-mode", "rsync", "--resume", tid_a, *base_a])
    assert keep_a.exists() and keep_a.read_text(encoding="utf-8") == "must survive\n", "legacy receipt authorized rsync --delete"
    assert rc_legacy_rsync == ade_transfer.EXIT_ERROR

    rc_legacy_local = ade_transfer.main(["run", "--apply", "--local-dest", "--resume", tid_a, *base_a])
    assert keep_a.exists() and keep_a.read_text(encoding="utf-8") == "must survive\n", "legacy receipt authorized local prune"
    assert rc_legacy_local == ade_transfer.EXIT_ERROR

    # Sub-case B: typed local -> rsync mode change on resume
    sub_b = tmp_path / "local_to_rsync"
    sub_b.mkdir()
    src_b, dst_b, state_b = sub_b / "src-root", sub_b / "dst-root", sub_b / "state"
    sc_b, dc_b = sub_b / "src-claude", sub_b / "dst-claude"
    repos_b = _make_git_repo_with_worktree(src_b)
    _seed_claude_transcript(sc_b, repos_b["main"])
    tools_b = _make_fake_tools(
        sub_b, src_root=src_b, dst_root=dst_b,
        call_log=sub_b / "calls.jsonl", state_cfg_path=sub_b / "fake-cfg.json",
    )
    tid_b = "xfer-adv-r2-l2r"
    base_b = _base_cli_args(
        state_dir=state_b, src_root=src_b, dst_root=dst_b,
        src_claude=sc_b, dst_claude=dc_b, tools=tools_b,
        transfer_id=tid_b, include_dest_cmd=False,
    )
    monkeypatch.setattr(ade_transfer.TransferController, "_run_dest_rewrites", _fail_after_copy)
    assert ade_transfer.main(["run", "--apply", "--local-dest", *base_b]) == ade_transfer.EXIT_ERROR
    keep_b = dst_b / "demo-repo-wks_main" / "keep.txt"
    keep_b.write_text("must survive\n", encoding="utf-8")
    monkeypatch.setattr(ade_transfer.TransferController, "_run_dest_rewrites", orig_rewrites)
    rc_b = ade_transfer.main(["run", "--apply", "--local-dest", "--sync-mode", "rsync", "--resume", tid_b, *base_b])
    assert keep_b.exists() and keep_b.read_text(encoding="utf-8") == "must survive\n", "local->rsync mode change deleted file"
    assert rc_b == ade_transfer.EXIT_ERROR

    # Sub-case C: typed rsync -> local mode change on resume
    sub_c = tmp_path / "rsync_to_local"
    sub_c.mkdir()
    src_c, dst_c, state_c = sub_c / "src-root", sub_c / "dst-root", sub_c / "state"
    sc_c, dc_c = sub_c / "src-claude", sub_c / "dst-claude"
    repos_c = _make_git_repo_with_worktree(src_c)
    _seed_claude_transcript(sc_c, repos_c["main"])
    tools_c = _make_fake_tools(
        sub_c, src_root=src_c, dst_root=dst_c,
        call_log=sub_c / "calls.jsonl", state_cfg_path=sub_c / "fake-cfg.json",
    )
    tid_c = "xfer-adv-r2-r2l"
    base_c = _base_cli_args(
        state_dir=state_c, src_root=src_c, dst_root=dst_c,
        src_claude=sc_c, dst_claude=dc_c, tools=tools_c,
        transfer_id=tid_c, include_dest_cmd=False,
    )
    monkeypatch.setattr(ade_transfer.TransferController, "_run_dest_rewrites", _fail_after_copy)
    assert ade_transfer.main(["run", "--apply", "--local-dest", "--sync-mode", "rsync", *base_c]) == ade_transfer.EXIT_ERROR
    keep_c = dst_c / "demo-repo-wks_main" / "keep.txt"
    keep_c.write_text("must survive\n", encoding="utf-8")
    monkeypatch.setattr(ade_transfer.TransferController, "_run_dest_rewrites", orig_rewrites)
    rc_c = ade_transfer.main(["run", "--apply", "--local-dest", "--resume", tid_c, *base_c])
    assert keep_c.exists() and keep_c.read_text(encoding="utf-8") == "must survive\n", "rsync->local mode change deleted file"
    assert rc_c == ade_transfer.EXIT_ERROR


def test_adv_r2_local_resume_refuses_replacement_dir_and_missing_dir_id(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PR #1875 Round 2 adversary #2: local resume ownership must be bound to the exact open
    directory identity (st_dev, st_ino) and fail closed on replacement directory or missing identity."""
    orig_rewrites = ade_transfer.TransferController._run_dest_rewrites

    def _fail_after_copy(
        self: ade_transfer.TransferController,
        workspace_mappings: Sequence[Mapping[str, str]],
        *,
        dry_run: bool = False,
    ):
        if not dry_run:
            raise ade_transfer.TransferError("injected Stage 3 rewrite failure")
        return orig_rewrites(self, workspace_mappings, dry_run=dry_run)

    # Sub-case A: replacement ordinary directory in local mode
    sub_a = tmp_path / "replace_local"
    sub_a.mkdir()
    src_a, dst_a, state_a = sub_a / "src-root", sub_a / "dst-root", sub_a / "state"
    sc_a, dc_a = sub_a / "src-claude", sub_a / "dst-claude"
    repos_a = _make_git_repo_with_worktree(src_a)
    _seed_claude_transcript(sc_a, repos_a["main"])
    tools_a = _make_fake_tools(
        sub_a, src_root=src_a, dst_root=dst_a,
        call_log=sub_a / "calls.jsonl", state_cfg_path=sub_a / "fake-cfg.json",
    )
    tid_a = "xfer-adv-r2-rep-local"
    base_a = _base_cli_args(
        state_dir=state_a, src_root=src_a, dst_root=dst_a,
        src_claude=sc_a, dst_claude=dc_a, tools=tools_a,
        transfer_id=tid_a, include_dest_cmd=False,
    )
    monkeypatch.setattr(ade_transfer.TransferController, "_run_dest_rewrites", _fail_after_copy)
    assert ade_transfer.main(["run", "--apply", "--local-dest", *base_a]) == ade_transfer.EXIT_ERROR
    dest_main_a = dst_a / "demo-repo-wks_main"
    dest_main_a.rename(sub_a / "old-dest-main")
    dest_main_a.mkdir()
    rep_a = dest_main_a / "replacement.txt"
    rep_a.write_text("must survive\n", encoding="utf-8")

    monkeypatch.setattr(ade_transfer.TransferController, "_run_dest_rewrites", orig_rewrites)
    rc_a = ade_transfer.main(["run", "--apply", "--local-dest", "--resume", tid_a, *base_a])
    assert rep_a.exists() and rep_a.read_text(encoding="utf-8") == "must survive\n", "local resume pruned replacement directory"
    assert rc_a == ade_transfer.EXIT_ERROR
    led_a = ade_transfer.load_ledger(ade_transfer.ledger_path_for(state_a, tid_a))
    assert "identity" in (led_a["stages"]["sync_repo_worktrees"].get("error") or "").lower()
    assert isinstance(led_a["stages"]["sync_repo_worktrees"]["artifacts"].get("owned_dest_dir_ids"), dict)

    # Sub-case B: missing owned_dest_dir_ids in ledger (local mode)
    sub_b = tmp_path / "missing_dir_id"
    sub_b.mkdir()
    src_b, dst_b, state_b = sub_b / "src-root", sub_b / "dst-root", sub_b / "state"
    sc_b, dc_b = sub_b / "src-claude", sub_b / "dst-claude"
    repos_b = _make_git_repo_with_worktree(src_b)
    _seed_claude_transcript(sc_b, repos_b["main"])
    tools_b = _make_fake_tools(
        sub_b, src_root=src_b, dst_root=dst_b,
        call_log=sub_b / "calls.jsonl", state_cfg_path=sub_b / "fake-cfg.json",
    )
    tid_b = "xfer-adv-r2-nodirid"
    base_b = _base_cli_args(
        state_dir=state_b, src_root=src_b, dst_root=dst_b,
        src_claude=sc_b, dst_claude=dc_b, tools=tools_b,
        transfer_id=tid_b, include_dest_cmd=False,
    )
    monkeypatch.setattr(ade_transfer.TransferController, "_run_dest_rewrites", _fail_after_copy)
    assert ade_transfer.main(["run", "--apply", "--local-dest", *base_b]) == ade_transfer.EXIT_ERROR
    keep_b = dst_b / "demo-repo-wks_main" / "keep.txt"
    keep_b.write_text("must survive\n", encoding="utf-8")
    lp_b = ade_transfer.ledger_path_for(state_b, tid_b)
    led_b = ade_transfer.load_ledger(lp_b)
    led_b["stages"]["sync_repo_worktrees"]["artifacts"].pop("owned_dest_dir_ids", None)
    ade_transfer.save_ledger(lp_b, led_b)

    monkeypatch.setattr(ade_transfer.TransferController, "_run_dest_rewrites", orig_rewrites)
    rc_b = ade_transfer.main(["run", "--apply", "--local-dest", "--resume", tid_b, *base_b])
    assert keep_b.exists() and keep_b.read_text(encoding="utf-8") == "must survive\n", "missing owned_dest_dir_ids authorized prune"
    assert rc_b == ade_transfer.EXIT_ERROR

    # Sub-case C: replacement ordinary directory in --local-dest --sync-mode rsync
    sub_c = tmp_path / "replace_rsync"
    sub_c.mkdir()
    src_c, dst_c, state_c = sub_c / "src-root", sub_c / "dst-root", sub_c / "state"
    sc_c, dc_c = sub_c / "src-claude", sub_c / "dst-claude"
    repos_c = _make_git_repo_with_worktree(src_c)
    _seed_claude_transcript(sc_c, repos_c["main"])
    tools_c = _make_fake_tools(
        sub_c, src_root=src_c, dst_root=dst_c,
        call_log=sub_c / "calls.jsonl", state_cfg_path=sub_c / "fake-cfg.json",
    )
    tid_c = "xfer-adv-r2-rep-rsync"
    base_c = _base_cli_args(
        state_dir=state_c, src_root=src_c, dst_root=dst_c,
        src_claude=sc_c, dst_claude=dc_c, tools=tools_c,
        transfer_id=tid_c, include_dest_cmd=False,
    )
    monkeypatch.setattr(ade_transfer.TransferController, "_run_dest_rewrites", _fail_after_copy)
    assert ade_transfer.main(["run", "--apply", "--local-dest", "--sync-mode", "rsync", *base_c]) == ade_transfer.EXIT_ERROR
    dest_main_c = dst_c / "demo-repo-wks_main"
    dest_main_c.rename(sub_c / "old-dest-main")
    dest_main_c.mkdir()
    rep_c = dest_main_c / "replacement.txt"
    rep_c.write_text("must survive\n", encoding="utf-8")

    monkeypatch.setattr(ade_transfer.TransferController, "_run_dest_rewrites", orig_rewrites)
    rc_c = ade_transfer.main(["run", "--apply", "--local-dest", "--sync-mode", "rsync", "--resume", tid_c, *base_c])
    assert rep_c.exists() and rep_c.read_text(encoding="utf-8") == "must survive\n", "rsync resume deleted from replacement directory"
    assert rc_c == ade_transfer.EXIT_ERROR


def test_adv_r2_post_rewrite_extras_parity_catches_regular_file_and_bad_pointer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PR #1875 Round 2 adversary #3: post-rewrite extras parity must verify regular files AND
    expected rewritten .git pointer contents, not drop regular files from verification."""
    orig_rewrites = ade_transfer.TransferController._run_dest_rewrites

    def _setup(name: str):
        sub = tmp_path / name
        sub.mkdir()
        src_root, dst_root, state_dir = sub / "src-root", sub / "dst-root", sub / "state"
        src_claude, dst_claude = sub / "src-claude", sub / "dst-claude"
        repos = _make_git_repo_with_worktree(src_root)
        (repos["main"] / "notes.txt").write_text("original notes\n", encoding="utf-8")
        nested = repos["main"] / "nested"
        nested.mkdir()
        (nested / ".git").write_text(f"gitdir: {repos['main']}/.git\n", encoding="utf-8")
        _seed_claude_transcript(src_claude, repos["main"])
        tools = _make_fake_tools(
            sub, src_root=src_root, dst_root=dst_root,
            call_log=sub / "calls.jsonl", state_cfg_path=sub / "fake-cfg.json",
        )
        tid = f"xfer-adv-r2-{name}"
        base = _base_cli_args(
            state_dir=state_dir, src_root=src_root, dst_root=dst_root,
            src_claude=src_claude, dst_claude=dst_claude, tools=tools,
            transfer_id=tid,
        )
        return state_dir, dst_root / "demo-repo-wks_main", tools, tid, base

    # Sub-case A: modified untracked regular file at rewrite completion
    state_a, dest_main_a, tools_a, tid_a, base_a = _setup("tamper_notes")

    def _tamper_notes(self: ade_transfer.TransferController, workspace_mappings: Sequence[Mapping[str, str]], *, dry_run: bool = False):
        res = orig_rewrites(self, workspace_mappings, dry_run=dry_run)
        if not dry_run:
            (dest_main_a / "notes.txt").write_text("tampered notes\n", encoding="utf-8")
        return res

    monkeypatch.setattr(ade_transfer.TransferController, "_run_dest_rewrites", _tamper_notes)
    rc_a = ade_transfer.main(["run", "--apply", *base_a])
    assert rc_a == ade_transfer.EXIT_ERROR, "Stage 3 accepted tampered notes.txt after rewrite completion"
    st3_a = ade_transfer.load_ledger(ade_transfer.ledger_path_for(state_a, tid_a))["stages"]["sync_repo_worktrees"]
    assert st3_a["status"] == ade_transfer.STAGE_STATUS_FAILED
    assert "notes.txt" in (st3_a.get("error") or "")
    assert "parity mismatch" in (st3_a.get("error") or "").lower()
    assert not tools_a["retire_marker"].exists()

    # Sub-case B: corrupted nested .git pointer at rewrite completion
    state_b, dest_main_b, tools_b, tid_b, base_b = _setup("bad_ptr")

    def _corrupt_pointer(self: ade_transfer.TransferController, workspace_mappings: Sequence[Mapping[str, str]], *, dry_run: bool = False):
        res = orig_rewrites(self, workspace_mappings, dry_run=dry_run)
        if not dry_run:
            (dest_main_b / "nested" / ".git").write_text("gitdir: /wrong/target/.git\n", encoding="utf-8")
        return res

    monkeypatch.setattr(ade_transfer.TransferController, "_run_dest_rewrites", _corrupt_pointer)
    rc_b = ade_transfer.main(["run", "--apply", *base_b])
    assert rc_b == ade_transfer.EXIT_ERROR, "Stage 3 accepted corrupted nested/.git pointer after rewrite completion"
    st3_b = ade_transfer.load_ledger(ade_transfer.ledger_path_for(state_b, tid_b))["stages"]["sync_repo_worktrees"]
    assert st3_b["status"] == ade_transfer.STAGE_STATUS_FAILED
    assert "nested/.git" in (st3_b.get("error") or "")
    assert "parity mismatch" in (st3_b.get("error") or "").lower()
    assert not tools_b["retire_marker"].exists()

    # Sub-case C: positive control
    _state_c, dest_main_c, _tools_c, _tid_c, base_c = _setup("pos_ctrl")
    monkeypatch.setattr(ade_transfer.TransferController, "_run_dest_rewrites", orig_rewrites)
    assert ade_transfer.main(["run", "--apply", *base_c]) == ade_transfer.EXIT_OK
    assert (dest_main_c / "notes.txt").read_text(encoding="utf-8") == "original notes\n"
    assert (dest_main_c / "nested" / ".git").read_text(encoding="utf-8") == f"gitdir: {dest_main_c}/.git\n"


def _make_fake_ssh_and_rsync_for_r3(
    sub: Path,
    *,
    dst_root: Path,
    host_a_dst: Path,
    host_b_dst: Path,
    tools: Mapping[str, Path],
    call_log: Path,
) -> Tuple[Path, Path, Path]:
    dest_ade_root = sub / "remote-ade"
    (dest_ade_root / "bin").mkdir(parents=True)
    os.symlink(str(tools["parity"]), str(dest_ade_root / "bin" / "ade-host-parity"))
    os.symlink(str(tools["tell_all"]), str(dest_ade_root / "bin" / "ade-tell-all-local"))
    os.symlink(str(BIN_DIR / "ade-transfer"), str(dest_ade_root / "bin" / "ade-transfer"))
    host_a_state = sub / "state-host-a"
    host_b_state = sub / "state-host-b"
    host_roots = {"ops@host-a": str(host_a_dst), "ops@host-b": str(host_b_dst)}
    host_states = {"ops@host-a": str(host_a_state), "ops@host-b": str(host_b_state)}

    fake_ssh = _write_exec(
        sub / "fake-ssh-r3",
        f"""
import json, os, shlex, subprocess, sys
dst_root = {str(dst_root)!r}.rstrip("/")
host_roots = {host_roots!r}
host_states = {host_states!r}
argv = sys.argv[1:]
sep = argv.index("--")
target = argv[sep + 1]
parsed = shlex.split(argv[sep + 2])
with open({str(call_log)!r}, "a", encoding="utf-8") as fh:
    fh.write(json.dumps({{"tool": "ssh", "target": target, "parsed": parsed}}) + "\\n")
env = dict(os.environ)
env["ADE_TRANSFER_STATE_DIR"] = host_states[target]
real_root = host_roots[target].rstrip("/")

def _to_real(p):
    if p == dst_root:
        return real_root
    if p.startswith(dst_root + "/"):
        return real_root + p[len(dst_root):]
    return p

def _to_logical(p):
    if p == real_root:
        return dst_root
    if p.startswith(real_root + "/"):
        return dst_root + p[len(real_root):]
    return p

if parsed and parsed[0] == "mkdir":
    parsed = [_to_real(a) for a in parsed]
    proc = subprocess.run(parsed, capture_output=True, text=True, env=env, check=False)
    sys.stdout.write(proc.stdout)
    sys.stderr.write(proc.stderr)
    sys.exit(proc.returncode)

if "check-dest-empty" in parsed and "--paths-stdin" in parsed:
    doc = json.loads(sys.stdin.read())
    mapped = {{"paths": [_to_real(p) for p in doc["paths"]]}}
    proc = subprocess.run(parsed, input=json.dumps(mapped), capture_output=True, text=True, env=env, check=False)
    if proc.returncode == 0 and "--json" in parsed:
        out = json.loads(proc.stdout)
        for item in out.get("results") or []:
            if isinstance(item, dict) and isinstance(item.get("path"), str):
                item["path"] = _to_logical(item["path"])
        sys.stdout.write(json.dumps(out))
    else:
        sys.stdout.write(proc.stdout)
    sys.stderr.write(proc.stderr)
    sys.exit(proc.returncode)

proc = subprocess.run(parsed, stdin=sys.stdin, stdout=sys.stdout, stderr=sys.stderr, env=env, check=False)
sys.exit(proc.returncode)
""",
    )

    fake_rsync = _write_exec(
        sub / "fake-rsync-r3",
        f"""
import json, shutil, sys
from pathlib import Path
dst_root = {str(dst_root)!r}.rstrip("/")
host_roots = {host_roots!r}
argv = sys.argv[1:]
with open({str(call_log)!r}, "a", encoding="utf-8") as fh:
    fh.write(json.dumps({{"tool": "rsync", "argv": argv}}) + "\\n")
dest_spec = argv[-1]
if ":" in dest_spec:
    target, remote_path = dest_spec.split(":", 1)
    real_root = host_roots[target].rstrip("/")
    remote_norm = remote_path.rstrip("/")
    if remote_norm == dst_root:
        local_dest = Path(real_root)
    elif remote_norm.startswith(dst_root + "/"):
        local_dest = Path(real_root + remote_norm[len(dst_root):])
    else:
        raise SystemExit(f"unexpected remote path: {{dest_spec}}")
else:
    local_dest = Path(dest_spec)
if "--delete" in argv and "--dry-run" not in argv and "-n" not in argv:
    if local_dest.exists():
        for entry in list(local_dest.iterdir()):
            if entry.is_dir() and not entry.is_symlink():
                shutil.rmtree(entry)
            else:
                entry.unlink()
    local_dest.mkdir(parents=True, exist_ok=True)
    (local_dest / ".synced-marker").write_text("ok\\n", encoding="utf-8")
sys.exit(0)
""",
    )
    return dest_ade_root, fake_ssh, fake_rsync


def test_adv_r3_rsync_resume_refuses_transport_and_ssh_target_changes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PR #1875 Round 3 adversary: rsync resume must bind owned_dest_transport (local vs ssh:<target>)
    so local->ssh, ssh host-a->host-b, and omitted owned_dest_transport all fail closed."""
    orig_rewrites = ade_transfer.TransferController._run_dest_rewrites

    def _fail_after_rsync(
        self: ade_transfer.TransferController,
        workspace_mappings: Sequence[Mapping[str, str]],
        *,
        dry_run: bool = False,
    ):
        if not dry_run:
            raise ade_transfer.TransferError("injected Stage 3 rewrite failure")
        return orig_rewrites(self, workspace_mappings, dry_run=dry_run)

    def _setup(name: str):
        sub = tmp_path / name
        sub.mkdir()
        src_root, dst_root, state_dir = sub / "src-root", sub / "dst-root", sub / "state"
        src_claude, dst_claude = sub / "src-claude", sub / "dst-claude"
        host_a_dst, host_b_dst = sub / "host-a-dst", sub / "host-b-dst"
        call_log = sub / "calls.jsonl"
        repos = _make_git_repo_with_worktree(src_root)
        _seed_claude_transcript(src_claude, repos["main"])
        tools = _make_fake_tools(
            sub, src_root=src_root, dst_root=dst_root,
            call_log=call_log, state_cfg_path=sub / "fake-cfg.json",
        )
        dest_ade_root, fake_ssh, fake_rsync = _make_fake_ssh_and_rsync_for_r3(
            sub, dst_root=dst_root, host_a_dst=host_a_dst, host_b_dst=host_b_dst,
            tools=tools, call_log=call_log,
        )
        tid = f"xfer-adv-r3-{name}"
        base = _base_cli_args(
            state_dir=state_dir, src_root=src_root, dst_root=dst_root,
            src_claude=src_claude, dst_claude=dst_claude, tools=tools,
            transfer_id=tid, include_dest_cmd=False,
        )
        return state_dir, host_a_dst, host_b_dst, dest_ade_root, fake_ssh, fake_rsync, call_log, tid, base

    monkeypatch.setattr(ade_transfer.TransferController, "_run_dest_rewrites", _fail_after_rsync)

    # Sub-case A: local -> ssh ops@host-a rsync resume
    _state_a, host_a_dst_a, _host_b_dst_a, ade_a, ssh_a, rsync_a, log_a, tid_a, base_a = _setup("l2s")
    assert ade_transfer.main([
        "run", "--apply", "--local-dest", "--sync-mode", "rsync",
        "--rsync-bin", str(rsync_a), *base_a,
    ]) == ade_transfer.EXIT_ERROR
    remote_keep = host_a_dst_a / "demo-repo-wks_main" / "remote_keep.txt"
    remote_keep.parent.mkdir(parents=True, exist_ok=True)
    remote_keep.write_text("must survive\n", encoding="utf-8")
    log_a.unlink(missing_ok=True)
    rc_a = ade_transfer.main([
        "run", "--apply", "--dest-ssh", "ops@host-a", "--dest-ade-root", str(ade_a),
        "--ssh-bin", str(ssh_a), "--rsync-bin", str(rsync_a),
        "--sync-mode", "rsync", "--resume", tid_a, *base_a,
    ])
    calls_a = _read_calls(log_a)
    assert remote_keep.exists() and remote_keep.read_text(encoding="utf-8") == "must survive\n", "local->ssh resume ran rsync --delete"
    assert rc_a == ade_transfer.EXIT_ERROR
    assert any(c["tool"] == "ssh" and c["target"] == "ops@host-a" and "check-dest-empty" in c["parsed"] for c in calls_a)
    assert not any(c["tool"] == "rsync" for c in calls_a)

    # Sub-case B: ssh ops@host-a -> ssh ops@host-b rsync resume
    _state_b, _host_a_dst_b, host_b_dst_b, ade_b, ssh_b, rsync_b, log_b, tid_b, base_b = _setup("a2b")
    assert ade_transfer.main([
        "run", "--apply", "--dest-ssh", "ops@host-a", "--dest-ade-root", str(ade_b),
        "--ssh-bin", str(ssh_b), "--rsync-bin", str(rsync_b),
        "--sync-mode", "rsync", *base_b,
    ]) == ade_transfer.EXIT_ERROR
    host_b_keep = host_b_dst_b / "demo-repo-wks_main" / "host_b_keep.txt"
    host_b_keep.parent.mkdir(parents=True, exist_ok=True)
    host_b_keep.write_text("must survive\n", encoding="utf-8")
    log_b.unlink(missing_ok=True)
    rc_b = ade_transfer.main([
        "run", "--apply", "--dest-ssh", "ops@host-b", "--dest-ade-root", str(ade_b),
        "--ssh-bin", str(ssh_b), "--rsync-bin", str(rsync_b),
        "--sync-mode", "rsync", "--resume", tid_b, *base_b,
    ])
    calls_b = _read_calls(log_b)
    assert host_b_keep.exists() and host_b_keep.read_text(encoding="utf-8") == "must survive\n", "ssh host-a->host-b resume ran rsync --delete"
    assert rc_b == ade_transfer.EXIT_ERROR
    assert any(c["tool"] == "ssh" and c["target"] == "ops@host-b" and "check-dest-empty" in c["parsed"] for c in calls_b)
    assert not any(c["tool"] == "rsync" for c in calls_b)

    # Sub-case C: omitted owned_dest_transport fails closed; exact ssh:ops@host-a resumes cleanly
    state_c, host_a_dst_c, _host_b_dst_c, ade_c, ssh_c, rsync_c, log_c, tid_c, base_c = _setup("omit_ctrl")
    assert ade_transfer.main([
        "run", "--apply", "--dest-ssh", "ops@host-a", "--dest-ade-root", str(ade_c),
        "--ssh-bin", str(ssh_c), "--rsync-bin", str(rsync_c),
        "--sync-mode", "rsync", *base_c,
    ]) == ade_transfer.EXIT_ERROR
    lp_c = ade_transfer.ledger_path_for(state_c, tid_c)
    led_c = ade_transfer.load_ledger(lp_c)
    orig_arts_c = dict(led_c["stages"]["sync_repo_worktrees"]["artifacts"])
    assert orig_arts_c.get("owned_dest_transport") == "ssh:ops@host-a"
    led_c["stages"]["sync_repo_worktrees"]["artifacts"].pop("owned_dest_transport", None)
    ade_transfer.save_ledger(lp_c, led_c)

    host_a_keep = host_a_dst_c / "demo-repo-wks_main" / "host_a_keep.txt"
    host_a_keep.parent.mkdir(parents=True, exist_ok=True)
    host_a_keep.write_text("must survive\n", encoding="utf-8")
    log_c.unlink(missing_ok=True)
    rc_c_omit = ade_transfer.main([
        "run", "--apply", "--dest-ssh", "ops@host-a", "--dest-ade-root", str(ade_c),
        "--ssh-bin", str(ssh_c), "--rsync-bin", str(rsync_c),
        "--sync-mode", "rsync", "--resume", tid_c, *base_c,
    ])
    calls_c_omit = _read_calls(log_c)
    assert host_a_keep.exists() and host_a_keep.read_text(encoding="utf-8") == "must survive\n"
    assert rc_c_omit == ade_transfer.EXIT_ERROR
    assert any(c["tool"] == "ssh" and c["target"] == "ops@host-a" and "check-dest-empty" in c["parsed"] for c in calls_c_omit)
    assert not any(c["tool"] == "rsync" for c in calls_c_omit)

    led_c["stages"]["sync_repo_worktrees"]["artifacts"] = orig_arts_c
    ade_transfer.save_ledger(lp_c, led_c)
    log_c.unlink(missing_ok=True)
    rc_c_same = ade_transfer.main([
        "run", "--apply", "--dest-ssh", "ops@host-a", "--dest-ade-root", str(ade_c),
        "--ssh-bin", str(ssh_c), "--rsync-bin", str(rsync_c),
        "--sync-mode", "rsync", "--resume", tid_c, *base_c,
    ])
    calls_c_same = _read_calls(log_c)
    assert rc_c_same == ade_transfer.EXIT_ERROR
    assert not any(c["tool"] == "ssh" and "check-dest-empty" in c["parsed"] for c in calls_c_same)
    assert len([c for c in calls_c_same if c["tool"] == "rsync"]) == 2


def test_adv_r3_validate_ledger_owned_dest_transport_and_in_prog_strip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PR #1875 Round 3: validate_ledger validates owned_dest_transport and in_prog_arts strips it."""
    def _mk_ledger(val, *, include: bool = True):
        led = ade_transfer.init_ledger(
            transfer_id="xfer-adv-r3-val",
            repo="demo-repo",
            source_host="host-src",
            dest_host="host-dst",
            dest_server_id="srv-dst",
            source_root=str(tmp_path / "src"),
            dest_root=str(tmp_path / "dst"),
            mode="apply",
        )
        if include:
            led["stages"]["sync_repo_worktrees"]["artifacts"]["owned_dest_transport"] = val
        return led

    ade_transfer.validate_ledger(_mk_ledger(None, include=False))
    for good in (None, "local", "ssh:ops@host-a", "dest_cmd:/usr/local/bin/runner"):
        ade_transfer.validate_ledger(_mk_ledger(good))
    for bad in ("", "none", "ssh:", "ssh:-bad", "ssh:ops@host a", "dest_cmd:", "dest_cmd: /bin/x", "other:foo", 123):
        with pytest.raises(ade_transfer.TransferValidationError):
            ade_transfer.validate_ledger(_mk_ledger(bad))

    # Verify persistence for local and ssh rsync runs, and stripping on mismatched resume before filter_sync_tree failure.
    orig_rewrites = ade_transfer.TransferController._run_dest_rewrites

    def _fail_after_rsync(
        self: ade_transfer.TransferController,
        workspace_mappings: Sequence[Mapping[str, str]],
        *,
        dry_run: bool = False,
    ):
        if not dry_run:
            raise ade_transfer.TransferError("injected Stage 3 rewrite failure")
        return orig_rewrites(self, workspace_mappings, dry_run=dry_run)

    sub = tmp_path / "strip"
    sub.mkdir()
    src_root, dst_root, state_dir = sub / "src-root", sub / "dst-root", sub / "state"
    src_claude, dst_claude = sub / "src-claude", sub / "dst-claude"
    host_a_dst, host_b_dst = sub / "host-a-dst", sub / "host-b-dst"
    call_log = sub / "calls.jsonl"
    repos = _make_git_repo_with_worktree(src_root)
    _seed_claude_transcript(src_claude, repos["main"])
    tools = _make_fake_tools(
        sub, src_root=src_root, dst_root=dst_root,
        call_log=call_log, state_cfg_path=sub / "fake-cfg.json",
    )
    dest_ade_root, fake_ssh, fake_rsync = _make_fake_ssh_and_rsync_for_r3(
        sub, dst_root=dst_root, host_a_dst=host_a_dst, host_b_dst=host_b_dst,
        tools=tools, call_log=call_log,
    )

    tid_local = "xfer-adv-r3-local"
    base_local = _base_cli_args(
        state_dir=state_dir, src_root=src_root, dst_root=dst_root,
        src_claude=src_claude, dst_claude=dst_claude, tools=tools,
        transfer_id=tid_local, include_dest_cmd=False,
    )
    monkeypatch.setattr(ade_transfer.TransferController, "_run_dest_rewrites", _fail_after_rsync)
    assert ade_transfer.main([
        "run", "--apply", "--local-dest", "--sync-mode", "rsync",
        "--rsync-bin", str(fake_rsync), *base_local,
    ]) == ade_transfer.EXIT_ERROR
    assert ade_transfer.load_ledger(ade_transfer.ledger_path_for(state_dir, tid_local))["stages"]["sync_repo_worktrees"]["artifacts"].get("owned_dest_transport") == "local"

    tid_ssh = "xfer-adv-r3-ssh"
    base_ssh = _base_cli_args(
        state_dir=state_dir, src_root=src_root, dst_root=dst_root,
        src_claude=src_claude, dst_claude=dst_claude, tools=tools,
        transfer_id=tid_ssh, include_dest_cmd=False,
    )
    assert ade_transfer.main([
        "run", "--apply", "--dest-ssh", "ops@host-a", "--dest-ade-root", str(dest_ade_root),
        "--ssh-bin", str(fake_ssh), "--rsync-bin", str(fake_rsync),
        "--sync-mode", "rsync", *base_ssh,
    ]) == ade_transfer.EXIT_ERROR
    lp_ssh = ade_transfer.ledger_path_for(state_dir, tid_ssh)
    assert ade_transfer.load_ledger(lp_ssh)["stages"]["sync_repo_worktrees"]["artifacts"].get("owned_dest_transport") == "ssh:ops@host-a"

    # Plant an escaping symlink in src_root so filter_sync_tree fails right after _persist_dest_ownership() on resume to empty host-b.
    os.symlink("/etc/passwd", str(repos["main"] / "escape_link"))
    assert ade_transfer.main([
        "run", "--apply", "--dest-ssh", "ops@host-b", "--dest-ade-root", str(dest_ade_root),
        "--ssh-bin", str(fake_ssh), "--rsync-bin", str(fake_rsync),
        "--sync-mode", "rsync", "--resume", tid_ssh, *base_ssh,
    ]) == ade_transfer.EXIT_ERROR
    arts_after = ade_transfer.load_ledger(lp_ssh)["stages"]["sync_repo_worktrees"]["artifacts"]
    for k in ("owned_dest_transfer_id", "owned_dest_sync_mode", "owned_dest_transport", "owned_dest_cwds", "owned_dest_dir_ids"):
        assert k not in arts_after, f"{k} was not stripped in in_prog_arts"
