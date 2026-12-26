"""Tests for claude/hooks/rtk_hook.py fail-open stdin, JSON, event shape, and subprocess guards."""
from __future__ import annotations

import copy
import importlib.util
import io
import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

HOOK = Path(__file__).resolve().parent.parent / "claude" / "hooks" / "rtk_hook.py"


def _load_hook():
    spec = importlib.util.spec_from_file_location("rtk_hook_test_mod", HOOK)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _fake_gsed_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    g_dir = tmp_path / "g-tools"
    g_dir.mkdir(exist_ok=True)
    gsed = g_dir / "gsed"
    gsed.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    gsed.chmod(0o755)
    monkeypatch.setenv("BASH_HABITS_PLATFORM", "darwin")
    monkeypatch.setenv("BASH_HABITS_GATE_G_TOOLS_DIR", str(g_dir))
    monkeypatch.delenv("BASH_HABITS_GATE_OFF", raising=False)
    return g_dir


def _run_hook_subprocess(
    raw_input: str | bytes,
    *,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess:
    text_mode = isinstance(raw_input, str)
    return subprocess.run(
        [sys.executable, str(HOOK)],
        input=raw_input,
        capture_output=True,
        text=text_mode,
        timeout=15,
        env=env,
        check=False,
    )


def _install_fake_rtk(tmp_path: Path, script_body: str) -> dict[str, str]:
    bin_dir = tmp_path / "fake-bin"
    bin_dir.mkdir(exist_ok=True)
    rtk = bin_dir / "rtk"
    rtk.write_text(f"#!/usr/bin/env python3\n{script_body}\n", encoding="utf-8")
    rtk.chmod(0o755)
    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '')}"
    return env


@pytest.mark.parametrize(
    "bad_input",
    [
        "",
        "   \n",
        "not json",
        "{unclosed",
        "[]",
        "[1, 2, 3]",
        "null",
        '"str"',
        "123",
        "true",
    ],
)
def test_main_fails_open_on_empty_invalid_or_non_dict_json(
    bad_input: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod = _load_hook()
    called = False

    def fail_if_called(*args, **kwargs):
        nonlocal called
        called = True
        raise AssertionError("rtk subprocess must not run on bad input")

    monkeypatch.setattr(mod.sys, "stdin", io.StringIO(bad_input))
    monkeypatch.setattr(mod.subprocess, "run", fail_if_called)
    assert mod.main() == 0
    assert not called


def test_main_fails_open_on_deeply_nested_json_recursion_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod = _load_hook()
    deep = "[" * 2000 + "]" * 2000
    called = False

    def fail_if_called(*args, **kwargs):
        nonlocal called
        called = True
        raise AssertionError("rtk subprocess must not run on deeply nested JSON")

    monkeypatch.setattr(mod.sys, "stdin", io.StringIO(deep))
    monkeypatch.setattr(mod.subprocess, "run", fail_if_called)
    assert mod.main() == 0
    assert not called


def test_main_fails_open_on_non_utf8_stdin_bytes_subprocess(tmp_path: Path) -> None:
    marker = tmp_path / "rtk-called"
    env = _install_fake_rtk(
        tmp_path,
        f"from pathlib import Path\nPath({str(marker)!r}).write_text('called')\n",
    )
    res = _run_hook_subprocess(b"\xff\xfe\x80{\"tool_name\":\"Bash\"}\n", env=env)
    assert res.returncode == 0
    assert res.stdout == b""
    assert res.stderr == b""
    assert not marker.exists()


def test_main_fails_open_on_stdin_oserror(monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _load_hook()

    class BrokenStdin:
        def read(self) -> str:
            raise OSError("stdin failed")

    monkeypatch.setattr(mod.sys, "stdin", BrokenStdin())
    assert mod.main() == 0


def test_main_fails_open_on_closed_stdin(monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _load_hook()
    closed = io.StringIO('{"tool_name": "Bash", "tool_input": {"command": "git status"}}')
    closed.close()
    monkeypatch.setattr(mod.sys, "stdin", closed)
    assert mod.main() == 0


def test_main_bypasses_rtk_inside_claude_worktree(tmp_path: Path) -> None:
    marker = tmp_path / "rtk-called"
    env = _install_fake_rtk(
        tmp_path,
        f"from pathlib import Path\nPath({str(marker)!r}).write_text('called')\n",
    )
    for worktree_cwd in (
        str(tmp_path / "repo" / ".claude" / "worktrees" / "agent-1"),
        str(tmp_path / "repo" / ".claude" / "worktrees"),
    ):
        payload = json.dumps(
            {
                "tool_name": "Bash",
                "tool_input": {"command": "git status"},
                "cwd": worktree_cwd,
            }
        )
        res = _run_hook_subprocess(payload, env=env)
        assert res.returncode == 0
        assert res.stdout == ""
        assert res.stderr == ""
        assert not marker.exists()


@pytest.mark.parametrize("cwd_value", [123, [], None, {"path": "x"}])
def test_main_handles_non_string_cwd_without_crashing(
    cwd_value,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod = _load_hook()
    seen: list[list[str]] = []

    def fake_run(cmd, **kwargs):
        seen.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

    payload = json.dumps(
        {"tool_name": "Bash", "tool_input": {"command": "git status"}, "cwd": cwd_value}
    )
    monkeypatch.setattr(mod.sys, "stdin", io.StringIO(payload))
    monkeypatch.setattr(mod.subprocess, "run", fake_run)
    assert mod.main() == 0
    assert seen == [["rtk", "hook", "claude"]]


@pytest.mark.parametrize("bad_tool_input", [[], "str", 123, None])
def test_with_gate_fixes_passes_through_non_dict_tool_input(bad_tool_input) -> None:
    mod = _load_hook()
    event = {"tool_name": "Bash", "tool_input": bad_tool_input}
    raw = json.dumps(event)
    assert mod._with_gate_fixes(event, raw) == raw


@pytest.mark.parametrize("bad_event", [[], "str", 123, None])
def test_with_gate_fixes_passes_through_non_dict_event(bad_event) -> None:
    mod = _load_hook()
    raw = json.dumps(bad_event)
    assert mod._with_gate_fixes(bad_event, raw) == raw


@pytest.mark.parametrize("bad_command", [123, [], {}, None])
def test_with_gate_fixes_passes_through_non_string_command(bad_command) -> None:
    mod = _load_hook()
    event = {"tool_name": "Bash", "tool_input": {"command": bad_command}}
    raw = json.dumps(event)
    assert mod._with_gate_fixes(event, raw) == raw


def test_with_gate_fixes_does_not_mutate_input_dict(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod = _load_hook()
    _fake_gsed_env(tmp_path, monkeypatch)
    event = {
        "tool_name": "Bash",
        "tool_input": {"command": "git status; sed -n 1p file", "timeout": 5},
    }
    before = copy.deepcopy(event)
    raw = json.dumps(event)
    out = mod._with_gate_fixes(event, raw)
    assert event == before
    parsed = json.loads(out)
    assert parsed["tool_input"] == {
        "command": "git status; gsed -n 1p file",
        "timeout": 5,
    }


def test_with_gate_fixes_passes_through_when_disabled_or_non_bash(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod = _load_hook()
    _fake_gsed_env(tmp_path, monkeypatch)

    non_bash = {"tool_name": "Read", "tool_input": {"command": "sed -n 1p file"}}
    non_bash_raw = json.dumps(non_bash)
    assert mod._with_gate_fixes(non_bash, non_bash_raw) == non_bash_raw

    monkeypatch.setenv("BASH_HABITS_GATE_OFF", "1")
    bash_event = {"tool_name": "Bash", "tool_input": {"command": "sed -n 1p file"}}
    bash_raw = json.dumps(bash_event)
    assert mod._with_gate_fixes(bash_event, bash_raw) == bash_raw


def test_with_gate_fixes_passes_through_when_spec_or_loader_is_none(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod = _load_hook()
    monkeypatch.delenv("BASH_HABITS_GATE_OFF", raising=False)
    event = {"tool_name": "Bash", "tool_input": {"command": "sed -n 1p file"}}
    raw = json.dumps(event)

    monkeypatch.setattr(importlib.util, "spec_from_file_location", lambda *a, **kw: None)
    assert mod._with_gate_fixes(event, raw) == raw

    monkeypatch.setattr(
        importlib.util,
        "spec_from_file_location",
        lambda *a, **kw: SimpleNamespace(loader=None),
    )
    assert mod._with_gate_fixes(event, raw) == raw


@pytest.mark.parametrize(
    "exc",
    [
        subprocess.TimeoutExpired(cmd=["rtk", "hook", "claude"], timeout=10),
        FileNotFoundError("rtk not found"),
        UnicodeDecodeError("utf-8", b"\xff\xfe", 0, 1, "invalid start byte"),
        UnicodeEncodeError("utf-8", "\ud800", 0, 1, "surrogates not allowed"),
        ValueError("subprocess value error"),
    ],
)
def test_main_fails_open_on_rtk_subprocess_errors(
    exc: Exception,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod = _load_hook()
    payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": "git status"}})

    def raise_err(*args, **kwargs):
        raise exc

    monkeypatch.setattr(mod.sys, "stdin", io.StringIO(payload))
    monkeypatch.setattr(mod.subprocess, "run", raise_err)
    assert mod.main() == 0


def test_main_replaces_non_utf8_rtk_stdout(tmp_path: Path) -> None:
    env = _install_fake_rtk(
        tmp_path,
        "import sys\nsys.stdout.buffer.write(b'\\xff\\xfe')\nsys.exit(0)\n",
    )
    payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": "git status"}})
    res = _run_hook_subprocess(payload, env=env)
    assert res.returncode == 0
    assert res.stdout == "\ufffd\ufffd"
    assert res.stderr == ""


def test_main_fails_open_on_lone_surrogate_input(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod = _load_hook()
    seen = tmp_path / "rtk-stdin"
    env = _install_fake_rtk(
        tmp_path,
        "\n".join(
            [
                "import sys",
                "from pathlib import Path",
                f"Path({str(seen)!r}).write_bytes(sys.stdin.buffer.read())",
                "sys.exit(0)",
            ]
        ),
    )
    raw = '{"tool_name": "Bash", "tool_input": {"command": "echo \ud800"}}'
    monkeypatch.setenv("PATH", env["PATH"])
    monkeypatch.setattr(mod.sys, "stdin", io.StringIO(raw))
    assert mod.main() == 0
    assert seen.read_bytes() == b'{"tool_name": "Bash", "tool_input": {"command": "echo ?"}}'


@pytest.mark.parametrize("returncode", [0, 2, 7])
def test_main_passes_through_rtk_stdout_stderr_and_returncode(
    tmp_path: Path,
    returncode: int,
) -> None:
    env = _install_fake_rtk(
        tmp_path,
        "\n".join(
            [
                "import sys",
                "data = sys.stdin.read()",
                "sys.stdout.write('OUT:' + data)",
                "sys.stderr.write('ERR:note')",
                f"sys.exit({returncode})",
            ]
        ),
    )
    payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": "git status"}})
    res = _run_hook_subprocess(payload, env=env)
    assert res.returncode == returncode
    assert res.stdout == f"OUT:{payload}"
    assert res.stderr == "ERR:note"
