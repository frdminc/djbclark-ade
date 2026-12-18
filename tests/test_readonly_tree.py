"""Read-only tree tolerance checks for fiefd/tendcf generation trees (docs/tendcf-module-readiness.md §3.3 R6 & §6.1 P3)."""
from __future__ import annotations

import ast
import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
HOOKS_DIR = REPO / "claude" / "hooks"


def _chmod_tree(root: Path, writable: bool) -> None:
    """Toggle owner/group/other write bits across a directory tree cleanly (dirs last when locking, dirs first when unlocking)."""
    entries = list(root.rglob("*"))
    if writable:
        order = [root, *[e for e in entries if e.is_dir()], *[e for e in entries if not e.is_dir()]]
    else:
        order = [*[e for e in entries if not e.is_dir()], *reversed([e for e in entries if e.is_dir()]), root]
    for path in order:
        if path.is_symlink():
            continue
        mode = path.stat().st_mode
        if writable:
            os.chmod(path, mode | stat.S_IWUSR)
        else:
            os.chmod(path, mode & ~(stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH))


def test_every_claude_hook_disables_bytecode_writes():
    """Every hook under claude/hooks/*.py must set `sys.dont_write_bytecode = True` at module top level (R6)."""
    hooks = sorted(HOOKS_DIR.glob("*.py"))
    assert hooks, "expected claude/hooks/*.py files"
    missing = []
    for hook in hooks:
        tree = ast.parse(hook.read_text(encoding="utf-8"), filename=str(hook))
        found = False
        for node in tree.body:
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if (
                        isinstance(target, ast.Attribute)
                        and isinstance(target.value, ast.Name)
                        and target.value.id == "sys"
                        and target.attr == "dont_write_bytecode"
                        and isinstance(node.value, ast.Constant)
                        and node.value.value is True
                    ):
                        found = True
        if not found:
            missing.append(hook.name)
    assert not missing, f"hooks missing top-level `sys.dont_write_bytecode = True`: {missing}"


def test_hooks_and_ade_update_run_cleanly_from_readonly_non_git_copy(tmp_path):
    """Running hooks (including ones that import bin/*) from a `chmod -R a-w` non-git copy succeeds with zero writes."""
    ro = tmp_path / "ade-ro"
    ro.mkdir()
    ignore = shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo", ".git")
    for sub in ("bin", "claude/hooks", "config"):
        shutil.copytree(REPO / sub, ro / sub, ignore=ignore, symlinks=True)
    # Minimal skills/ anchor for ade-update --check
    sample_skill = ro / "skills" / "sample-ro"
    sample_skill.mkdir(parents=True)
    (sample_skill / "SKILL.md").write_text("---\nname: sample-ro\ndescription: ro test\n---\n", encoding="utf-8")

    # Sanity: zero __pycache__ before locking
    assert not list(ro.rglob("__pycache__"))

    _chmod_tree(ro, writable=False)
    try:
        env = {
            k: v
            for k, v in os.environ.items()
            if k not in ("PYTHONDONTWRITEBYTECODE", "PYTHONPYCACHEPREFIX")
        }
        env["HOME"] = str(tmp_path / "fake-home")
        (tmp_path / "fake-home").mkdir(exist_ok=True)
        env["XDG_STATE_HOME"] = str(tmp_path / "xdg-state")

        # 1. Hooks that import sibling bin/*.py modules (bg_test_gate -> ade_ops_paths,
        #    approval_window_permit -> ade_approval_window, frontier_agent_gate -> ade_gates,
        #    secret_read_gate -> standalone) must all exit 0 and create zero files inside `ro`.
        hook_cases = [
            ("bg_test_gate.py", {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "echo hi"}}),
            ("approval_window_permit.py", {"hook_event_name": "PermissionRequest", "tool_name": "Bash", "tool_input": {"command": "echo hi"}}),
            ("frontier_agent_gate.py", {"hook_event_name": "PreToolUse", "tool_name": "Agent", "tool_input": {"prompt": "hi", "model": "sonnet"}}),
            ("secret_read_gate.py", {"hook_event_name": "PreToolUse", "tool_name": "Read", "tool_input": {"file_path": "/tmp/nonexistent.txt"}}),
            ("bash_habits_gate.py", {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "echo hi"}}),
        ]
        for hook_name, payload in hook_cases:
            res = subprocess.run(
                [sys.executable, str(ro / "claude" / "hooks" / hook_name)],
                input=json.dumps(payload),
                text=True,
                capture_output=True,
                env=env,
                timeout=30,
                check=False,
            )
            assert res.returncode == 0, f"{hook_name} failed rc={res.returncode}: {res.stderr}"

        # 2. ade-update --help runs cleanly from a read-only non-git copy.
        upd = subprocess.run(
            [sys.executable, "-B", str(ro / "bin" / "ade-update"), "--help"],
            capture_output=True,
            text=True,
            env=env,
            timeout=30,
            check=False,
        )
        assert upd.returncode == 0, upd.stderr

        assert not list(ro.rglob("__pycache__")), "bytecode cache leaked into read-only tree"
        assert not list(ro.rglob("*.pyc")), ".pyc leaked into read-only tree"
    finally:
        _chmod_tree(ro, writable=True)


def _copy_minimal_ade_tree(dest: Path) -> Path:
    """Create a self-contained non-git ADE copy with bin/, claude/hooks/, config/, and skills/."""
    dest.mkdir(parents=True, exist_ok=True)
    ignore = shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo", ".git")
    for sub in ("bin", "claude/hooks", "config"):
        shutil.copytree(REPO / sub, dest / sub, ignore=ignore, symlinks=True)
    sample_skill = dest / "skills" / "sample-ro"
    sample_skill.mkdir(parents=True)
    (sample_skill / "SKILL.md").write_text(
        "---\nname: sample-ro\ndescription: Read-only ADE_ROOT sample skill.\n---\n",
        encoding="utf-8",
    )
    return dest


def test_core_readonly_tools_honor_readonly_ade_root_with_zero_writes(tmp_path):
    """With ADE_ROOT pointing at a `chmod -R a-w` copy, core read-only helpers run cleanly and write nothing."""
    ro = _copy_minimal_ade_tree(tmp_path / "ade-ro")
    assert not list(ro.rglob("__pycache__"))

    _chmod_tree(ro, writable=False)
    try:
        fake_home = tmp_path / "fake-home"
        fake_home.mkdir(exist_ok=True)
        env = {
            k: v
            for k, v in os.environ.items()
            if k not in ("PYTHONDONTWRITEBYTECODE", "PYTHONPYCACHEPREFIX", "ADE_DEV_CHECKOUT", "SKILL_EVERYWHERE_ADE")
        }
        env["HOME"] = str(fake_home)
        env["XDG_STATE_HOME"] = str(tmp_path / "xdg-state")
        env["ADE_ROOT"] = str(ro)

        # 1. ade_ops_paths CLI resolves ADE_ROOT and ade-dev-checkout from the read-only copy.
        for subcmd in ("ade-root", "ade-dev-checkout"):
            res = subprocess.run(
                [sys.executable, str(ro / "bin" / "ade_ops_paths.py"), subcmd],
                capture_output=True, text=True, env=env, timeout=30, check=False,
            )
            assert res.returncode == 0, f"{subcmd} failed: {res.stderr}"
            assert Path(res.stdout.strip()) == ro.resolve()

        # 2. ade-config check & get honor ADE_ROOT (even when invoked from the live checkout) without writing.
        for argv in (
            [sys.executable, str(REPO / "bin" / "ade-config"), "check", "--json", "--home", str(fake_home)],
            [sys.executable, str(ro / "bin" / "ade-config"), "get", "schema_version", "--home", str(fake_home)],
        ):
            res = subprocess.run(argv, capture_output=True, text=True, env=env, timeout=30, check=False)
            assert res.returncode == 0, f"{argv} failed: {res.stdout}\n{res.stderr}"
            if "check" in argv:
                payload = json.loads(res.stdout)
                assert payload["ok"] is True
                assert str(ro.resolve()) in str(payload["provenance"])

        # 3. ade-roster honors ADE_ROOT (even when invoked from the live checkout) and lists the sample skill.
        roster = subprocess.run(
            [sys.executable, str(REPO / "bin" / "ade-roster")],
            capture_output=True, text=True, env=env, timeout=30, check=False,
        )
        assert roster.returncode == 0, roster.stderr
        assert "sample-ro" in roster.stdout

        # 4. ade-approval-window status runs cleanly from the read-only copy (0=open, 1=closed; never crashes).
        aw = subprocess.run(
            [sys.executable, str(ro / "bin" / "ade-approval-window"), "status", "--json"],
            capture_output=True, text=True, env=env, timeout=30, check=False,
        )
        assert aw.returncode in (0, 1), aw.stderr
        assert "open" in json.loads(aw.stdout)

        assert not list(ro.rglob("__pycache__")), "bytecode cache leaked into read-only ADE_ROOT"
        assert not list(ro.rglob("*.pyc")), ".pyc leaked into read-only ADE_ROOT"
    finally:
        _chmod_tree(ro, writable=True)


def test_core_readonly_tools_suppress_bytecode_even_on_writable_ade_root(tmp_path):
    """Even on a writable ADE_ROOT copy (without -B / PYTHONDONTWRITEBYTECODE), core tools create no __pycache__."""
    tree = _copy_minimal_ade_tree(tmp_path / "ade-rw")
    fake_home = tmp_path / "fake-home"
    fake_home.mkdir(exist_ok=True)
    env = {
        k: v
        for k, v in os.environ.items()
        if k not in ("PYTHONDONTWRITEBYTECODE", "PYTHONPYCACHEPREFIX", "ADE_DEV_CHECKOUT", "SKILL_EVERYWHERE_ADE")
    }
    env["HOME"] = str(fake_home)
    env["XDG_STATE_HOME"] = str(tmp_path / "xdg-state")
    env["ADE_ROOT"] = str(tree)

    for argv in (
        [sys.executable, str(tree / "bin" / "ade_ops_paths.py"), "ade-root"],
        [sys.executable, str(tree / "bin" / "ade-config"), "check", "--home", str(fake_home)],
        [sys.executable, str(tree / "bin" / "ade-roster")],
        [sys.executable, str(tree / "bin" / "ade-approval-window"), "status", "--json"],
    ):
        res = subprocess.run(argv, capture_output=True, text=True, env=env, timeout=30, check=False)
        ok_codes = (0, 1) if "ade-approval-window" in argv[1] else (0,)
        assert res.returncode in ok_codes, f"{argv} failed rc={res.returncode}: {res.stderr}"

    assert not list(tree.rglob("__pycache__")), f"__pycache__ created in writable ADE_ROOT: {list(tree.rglob('__pycache__'))}"
    assert not list(tree.rglob("*.pyc")), f".pyc created in writable ADE_ROOT: {list(tree.rglob('*.pyc'))}"

