"""Unit tests for claude/hooks/handed_off_predecessor_guard.py."""
from __future__ import annotations

import importlib.util
import io
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
HOOK = ROOT / "claude" / "hooks" / "handed_off_predecessor_guard.py"
SETTINGS_TMPL = ROOT / "agents" / "claude" / "settings.json.tmpl"

PRED = "11111111-1111-4111-8111-111111111111"
SUCC = "22222222-2222-4222-8222-222222222222"


def _load_hook():
    spec = importlib.util.spec_from_file_location("handed_off_predecessor_guard_test", HOOK)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _run_hook(env_extra: dict[str, str], stdin: str = "{}") -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if k not in ("PASEO_AGENT_ID", "ADE_SELF_SESSION_STATE", "PASEO_HOME")}
    env.update(env_extra)
    return subprocess.run([sys.executable, str(HOOK)], input=stdin, capture_output=True, text=True, env=env, timeout=10)


def _write_record(state_dir: Path, home: Path, status: str = "acknowledged", **extra) -> Path:
    state_dir.mkdir(parents=True, exist_ok=True)
    rec = {
        "kind": "handoff",
        "home": str(home.resolve()),
        "predecessor": PRED,
        "successor": SUCC,
        "status": status,
        "token": "tok-abc123",
    }
    rec.update(extra)
    p = state_dir / f"handoff-{PRED}.json"
    p.write_text(json.dumps(rec))
    return p


def test_warns_for_all_active_handoff_statuses(tmp_path: Path) -> None:
    home = tmp_path / "paseo"
    home.mkdir()
    state = tmp_path / "self-session"
    for status in ("awaiting-ack", "ack-pending-turn", "acknowledged", "archive-unknown", "archived"):
        _write_record(state, home, status=status)
        r = _run_hook({"PASEO_AGENT_ID": PRED, "ADE_SELF_SESSION_STATE": str(state), "PASEO_HOME": str(home)})
        assert r.returncode == 0
        assert "[handed-off-predecessor-guard]" in r.stdout
        assert f"{SUCC[:7]} ({SUCC})" in r.stdout
        assert f"status={status}" in r.stdout


def test_silent_for_failed_or_aborted_handoff_statuses(tmp_path: Path) -> None:
    home = tmp_path / "paseo"
    home.mkdir()
    state = tmp_path / "self-session"
    for status in ("creation-refused", "creation-unknown", "aborted", "first-turn-failed", "retry-ready"):
        _write_record(state, home, status=status)
        r = _run_hook({"PASEO_AGENT_ID": PRED, "ADE_SELF_SESSION_STATE": str(state), "PASEO_HOME": str(home)})
        assert r.returncode == 0
        assert r.stdout == ""


def test_silent_for_successor_or_different_home_or_unset_agent(tmp_path: Path) -> None:
    home = tmp_path / "paseo"
    other_home = tmp_path / "paseo-other"
    home.mkdir()
    other_home.mkdir()
    state = tmp_path / "self-session"
    _write_record(state, home, status="acknowledged")

    # Successor is not a handed-off predecessor.
    r_succ = _run_hook({"PASEO_AGENT_ID": SUCC, "ADE_SELF_SESSION_STATE": str(state), "PASEO_HOME": str(home)})
    assert r_succ.returncode == 0 and r_succ.stdout == ""

    # Different daemon home is ignored.
    r_home = _run_hook({"PASEO_AGENT_ID": PRED, "ADE_SELF_SESSION_STATE": str(state), "PASEO_HOME": str(other_home)})
    assert r_home.returncode == 0 and r_home.stdout == ""

    # Unset or non-UUID PASEO_AGENT_ID is ignored.
    r_unset = _run_hook({"ADE_SELF_SESSION_STATE": str(state), "PASEO_HOME": str(home)})
    assert r_unset.returncode == 0 and r_unset.stdout == ""
    r_bad = _run_hook({"PASEO_AGENT_ID": "../etc/passwd", "ADE_SELF_SESSION_STATE": str(state), "PASEO_HOME": str(home)})
    assert r_bad.returncode == 0 and r_bad.stdout == ""


def test_refuses_symlink_and_fails_open_on_corrupt_json(tmp_path: Path) -> None:
    home = tmp_path / "paseo"
    home.mkdir()
    state = tmp_path / "self-session"
    state.mkdir()
    real = tmp_path / "real.json"
    real.write_text(json.dumps({
        "kind": "handoff", "home": str(home.resolve()), "predecessor": PRED,
        "successor": SUCC, "status": "acknowledged", "token": "t",
    }))
    link = state / f"handoff-{PRED}.json"
    link.symlink_to(real)
    r_sym = _run_hook({"PASEO_AGENT_ID": PRED, "ADE_SELF_SESSION_STATE": str(state), "PASEO_HOME": str(home)})
    assert r_sym.returncode == 0 and r_sym.stdout == ""

    link.unlink()
    link.write_text("{not json")
    r_bad = _run_hook({"PASEO_AGENT_ID": PRED, "ADE_SELF_SESSION_STATE": str(state), "PASEO_HOME": str(home)})
    assert r_bad.returncode == 0 and r_bad.stdout == ""


def test_hook_is_wired_in_claude_settings_template() -> None:
    tmpl = json.loads(SETTINGS_TMPL.read_text())
    ups = tmpl["hooks"]["UserPromptSubmit"]
    cmds = [h["command"] for g in ups for h in g.get("hooks", [])]
    assert any("handed_off_predecessor_guard.py" in c for c in cmds)


def test_non_utf8_stdin_subprocess_still_warns(tmp_path: Path) -> None:
    home = tmp_path / "paseo"
    home.mkdir()
    state = tmp_path / "self-session"
    _write_record(state, home, status="acknowledged")
    env = {k: v for k, v in os.environ.items() if k not in ("PASEO_AGENT_ID", "ADE_SELF_SESSION_STATE", "PASEO_HOME")}
    env.update({"PASEO_AGENT_ID": PRED, "ADE_SELF_SESSION_STATE": str(state), "PASEO_HOME": str(home)})
    r = subprocess.run([sys.executable, str(HOOK)], input=b"\xff\xfe", capture_output=True, env=env, timeout=10)
    assert r.returncode == 0
    assert b"[handed-off-predecessor-guard]" in r.stdout
    assert b"token=tok-abc123" in r.stdout


def test_closed_stdin_in_main_still_warns(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    mod = _load_hook()
    home = tmp_path / "paseo"
    home.mkdir()
    state = tmp_path / "self-session"
    _write_record(state, home, status="acknowledged")
    monkeypatch.setenv("PASEO_AGENT_ID", PRED)
    monkeypatch.setenv("ADE_SELF_SESSION_STATE", str(state))
    monkeypatch.setenv("PASEO_HOME", str(home))
    closed = io.StringIO("{}")
    closed.close()
    monkeypatch.setattr(sys, "stdin", closed)
    assert mod.main() == 0
    out = capsys.readouterr().out
    assert "[handed-off-predecessor-guard]" in out
    assert "token=tok-abc123" in out


def test_refuses_symlinked_state_dir_but_allows_symlinked_ancestor(tmp_path: Path) -> None:
    home = tmp_path / "paseo"
    home.mkdir()
    real_parent = tmp_path / "real-parent"
    real_state = real_parent / "self-session"
    _write_record(real_state, home, status="acknowledged")

    leaf_link = tmp_path / "state-link"
    leaf_link.symlink_to(real_state)
    r_leaf = _run_hook({"PASEO_AGENT_ID": PRED, "ADE_SELF_SESSION_STATE": str(leaf_link), "PASEO_HOME": str(home)})
    assert r_leaf.returncode == 0 and r_leaf.stdout == ""

    parent_link = tmp_path / "parent-link"
    parent_link.symlink_to(real_parent)
    r_anc = _run_hook({
        "PASEO_AGENT_ID": PRED,
        "ADE_SELF_SESSION_STATE": str(parent_link / "self-session"),
        "PASEO_HOME": str(home),
    })
    assert r_anc.returncode == 0
    assert "[handed-off-predecessor-guard]" in r_anc.stdout


def test_nul_byte_in_state_or_paseo_home_fails_open(tmp_path: Path) -> None:
    mod = _load_hook()
    home = tmp_path / "paseo"
    home.mkdir()
    state = tmp_path / "self-session"
    _write_record(state, home, status="acknowledged")
    assert mod.build_warning({
        "PASEO_AGENT_ID": PRED,
        "ADE_SELF_SESSION_STATE": f"{state}\x00extra",
        "PASEO_HOME": str(home),
    }) is None
    assert mod.build_warning({
        "PASEO_AGENT_ID": PRED,
        "ADE_SELF_SESSION_STATE": str(state),
        "PASEO_HOME": f"{home}\x00extra",
    }) is None


def test_missing_home_runtime_error_fails_open(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _load_hook()
    home = tmp_path / "paseo"
    home.mkdir()
    state = tmp_path / "self-session"
    _write_record(state, home, status="acknowledged")

    def _boom() -> Path:
        raise RuntimeError("Could not determine home directory.")

    monkeypatch.setattr(Path, "home", staticmethod(_boom))
    # Unset ADE_SELF_SESSION_STATE triggers Path.home().
    assert mod.build_warning({"PASEO_AGENT_ID": PRED, "PASEO_HOME": str(home)}) is None
    # Unset PASEO_HOME triggers Path.home() when record carries home.
    assert mod.build_warning({"PASEO_AGENT_ID": PRED, "ADE_SELF_SESSION_STATE": str(state)}) is None


def test_non_string_record_fields_handled_safely(tmp_path: Path) -> None:
    mod = _load_hook()
    home = tmp_path / "paseo"
    home.mkdir()
    state = tmp_path / "self-session"
    state.mkdir()
    rec_path = state / f"handoff-{PRED}.json"
    base_env = {"PASEO_AGENT_ID": PRED, "ADE_SELF_SESSION_STATE": str(state), "PASEO_HOME": str(home)}
    base_rec = {
        "kind": "handoff",
        "home": str(home.resolve()),
        "predecessor": PRED,
        "successor": SUCC,
        "status": "acknowledged",
        "token": "tok-abc123",
    }

    for field in ("status", "successor", "home"):
        for bad_val in (["acknowledged"], {"k": "v"}, True, False, 123, 0):
            rec = dict(base_rec)
            rec[field] = bad_val
            rec_path.write_text(json.dumps(rec), encoding="utf-8")
            assert mod.build_warning(base_env) is None

    for bad_token in (["tok"], {"k": "v"}, True, False, 123, 0, None, "", "   \t\r\n  "):
        rec = dict(base_rec)
        rec["token"] = bad_token
        rec_path.write_text(json.dumps(rec), encoding="utf-8")
        msg = mod.build_warning(base_env)
        assert msg is not None
        assert "token=?," in msg


def test_token_sanitized_and_bounded_to_single_line(tmp_path: Path) -> None:
    mod = _load_hook()
    home = tmp_path / "paseo"
    home.mkdir()
    state = tmp_path / "self-session"
    base_env = {"PASEO_AGENT_ID": PRED, "ADE_SELF_SESSION_STATE": str(state), "PASEO_HOME": str(home)}

    dirty = "tok\r\nINJECTED\x1b[31m\x00\x07\x7f\u0085LS\u2028PS\u2029END"
    _write_record(state, home, token=dirty)
    msg = mod.build_warning(base_env)
    assert msg is not None
    lines = msg.splitlines()
    assert len(lines) == 2
    assert not re.search(r"[\x00-\x1f\x7f\u0085\u2028\u2029]", lines[0])
    assert "token=tok INJECTED [31m LS PS END," in lines[0]

    _write_record(state, home, token="x" * 200)
    msg_long = mod.build_warning(base_env)
    assert msg_long is not None
    assert f"token={'x' * 128}," in msg_long

    _write_record(state, home, token="tok-abc123")
    msg_clean = mod.build_warning(base_env)
    assert msg_clean is not None
    assert "token=tok-abc123," in msg_clean


def test_deeply_nested_and_oversized_json_return_none(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _load_hook()
    deep = tmp_path / "deep.json"
    deep.write_text("[" * 5000 + "]" * 5000, encoding="utf-8")
    assert mod._read_regular_json(deep) is None

    big = tmp_path / "big.json"
    pad = "a" * (mod.MAX_RECORD_BYTES + 1)
    big.write_text(json.dumps({"kind": "handoff", "pad": pad}), encoding="utf-8")
    assert mod._read_regular_json(big) is None

    # Modern CPython _json parsers may handle 5000 levels iteratively, so also verify explicit RecursionError handling.
    valid = tmp_path / "valid.json"
    valid.write_text('{"kind": "handoff"}', encoding="utf-8")

    def _recurse(_text: str):
        raise RecursionError("maximum recursion depth exceeded")

    monkeypatch.setattr(mod.json, "loads", _recurse)
    assert mod._read_regular_json(valid) is None


def test_control_chars_in_state_dir_cannot_inject_newlines(tmp_path: Path) -> None:
    home = tmp_path / "paseo"
    home.mkdir()
    state = tmp_path / "state\r\nINJECTED\x1b[31m"
    _write_record(state, home, status="acknowledged")
    r = _run_hook({"PASEO_AGENT_ID": PRED, "ADE_SELF_SESSION_STATE": str(state), "PASEO_HOME": str(home)})
    assert r.returncode == 0
    lines = r.stdout.rstrip("\n").splitlines()
    assert len(lines) == 2
    assert "[handed-off-predecessor-guard]" in lines[0]
    assert not re.search(r"[\x00-\x1f\x7f\u0085\u2028\u2029]", lines[0])


def test_lone_surrogates_and_c1_controls_sanitized() -> None:
    mod = _load_hook()
    assert mod._sanitize_token("tok\ud800end") == "tok end"
    assert mod._sanitize_token("tok\udfffend") == "tok end"
    assert mod._sanitize_token("tok\x80\x9bend") == "tok end"
    assert mod._sanitize_token("\ud800\udfff\x80\x9b") == "?"
    assert mod._sanitize_token("tok-abc123") == "tok-abc123"

    cleaned_path = mod._sanitize_display_path(Path("state/dir\ud800a\udfffb\x80c\x9bd/handoff.json"))
    assert not re.search(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\ud800-\udfff]", cleaned_path)
    assert cleaned_path == "state/dir a b c d/handoff.json"


def test_lone_surrogate_token_subprocess_still_warns(tmp_path: Path) -> None:
    home = tmp_path / "paseo"
    home.mkdir()
    state = tmp_path / "self-session"
    state.mkdir()
    raw_json = (
        f'{{"kind": "handoff", "home": {json.dumps(str(home.resolve()))}, '
        f'"predecessor": "{PRED}", "successor": "{SUCC}", '
        f'"status": "acknowledged", "token": "tok\\ud800end"}}'
    )
    assert '"token": "tok\\ud800end"' in raw_json
    (state / f"handoff-{PRED}.json").write_text(raw_json, encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if k not in ("PASEO_AGENT_ID", "ADE_SELF_SESSION_STATE", "PASEO_HOME")}
    env.update({
        "PASEO_AGENT_ID": PRED,
        "ADE_SELF_SESSION_STATE": str(state),
        "PASEO_HOME": str(home),
        "PYTHONIOENCODING": "utf-8",
    })
    r = subprocess.run([sys.executable, str(HOOK)], input=b"{}", capture_output=True, env=env, timeout=10)
    assert r.returncode == 0
    out = r.stdout.decode("utf-8")
    assert "[handed-off-predecessor-guard]" in out
    assert "token=tok end," in out
    assert not re.search(r"[\x80-\x9f\ud800-\udfff]", out)


def test_write_warning_replaces_unencodable_stdout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    mod = _load_hook()
    monkeypatch.setattr(mod, "build_warning", lambda _env: "[handed-off-predecessor-guard] tok\ud800end")
    monkeypatch.setattr(sys, "stdin", io.StringIO("{}"))
    assert mod.main() == 0
    out = capsys.readouterr().out
    assert "[handed-off-predecessor-guard]" in out
    assert "tok?end" in out
    assert "\ud800" not in out

    class _BufferlessAscii:
        encoding = "ascii"

        def __init__(self) -> None:
            self.parts: list[str] = []

        def write(self, s: str) -> int:
            s.encode("ascii")
            self.parts.append(s)
            return len(s)

        def flush(self) -> None:
            pass

    sink = _BufferlessAscii()
    monkeypatch.setattr(sys, "stdout", sink)
    monkeypatch.setattr(mod, "build_warning", lambda _env: "[handed-off-predecessor-guard] STOP \u2014 tok\ud800end")
    assert mod.main() == 0
    assert "".join(sink.parts) == "[handed-off-predecessor-guard] STOP ? tok?end\n"

    home = tmp_path / "paseo"
    home.mkdir()
    state = tmp_path / "self-session"
    _write_record(state, home, status="acknowledged")
    env = {k: v for k, v in os.environ.items() if k not in ("PASEO_AGENT_ID", "ADE_SELF_SESSION_STATE", "PASEO_HOME")}
    env.update({
        "PASEO_AGENT_ID": PRED,
        "ADE_SELF_SESSION_STATE": str(state),
        "PASEO_HOME": str(home),
        "PYTHONIOENCODING": "ascii",
    })
    r = subprocess.run([sys.executable, str(HOOK)], input=b"{}", capture_output=True, env=env, timeout=10)
    assert r.returncode == 0
    assert b"[handed-off-predecessor-guard]" in r.stdout
