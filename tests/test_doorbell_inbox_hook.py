"""Unit tests for fail-closed hardening in claude/hooks/doorbell_inbox_hook.py."""
from __future__ import annotations

import builtins
import io
import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

HOOK_PATH = Path(__file__).resolve().parents[1] / "claude" / "hooks" / "doorbell_inbox_hook.py"
sys.path.insert(0, str(HOOK_PATH.parent))
import doorbell_inbox_hook as hook

AGENT_ID = "cf5e24ba-1610-45d5-ad94-4dc2b2263722"
REQUEST_ID = "591881dc-a3ce-45df-a538-e3a21d715232"


class _FakeWs:
    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False


def _make_unacked_dir(base: Path, req_id: str = REQUEST_ID) -> Path:
    req_dir = base / req_id
    req_dir.mkdir(parents=True, mode=0o700)
    return req_dir


def _fake_bell(*, result=None, context="{inbox} 1 aged item", check_exc=None, fmt_exc=None):
    calls = []

    def check_inbox(base, ws, caller, *, mark_surfaced, only_non_steerable):
        calls.append(
            {
                "base": base,
                "caller": caller,
                "mark_surfaced": mark_surfaced,
                "only_non_steerable": only_non_steerable,
            }
        )
        if check_exc is not None:
            raise check_exc
        return result if result is not None else {"items": [{"id": REQUEST_ID}]}

    def format_inbox_context(res):
        if fmt_exc is not None:
            raise fmt_exc
        return context

    mod = SimpleNamespace(
        local_ws=_FakeWs,
        check_inbox=check_inbox,
        format_inbox_context=format_inbox_context,
    )
    return mod, calls


@pytest.mark.parametrize(
    "bad",
    [
        None,
        123,
        b"cf5e24ba-1610-45d5-ad94-4dc2b2263722",
        [AGENT_ID],
        {"id": AGENT_ID},
        "",
        "not-a-uuid",
        f" {AGENT_ID}",
        f"{AGENT_ID} ",
        f"{AGENT_ID}\n",
        AGENT_ID[:-1] + "\n",
        AGENT_ID[:-1] + "\r",
        AGENT_ID[:-1] + "\t",
        AGENT_ID[:-1] + "\x00",
        AGENT_ID[:-1] + "\x7f",
        AGENT_ID[:-1] + "\x85",
        AGENT_ID[:-1] + "\u00e9",
        AGENT_ID[:-1] + "\ud800",
    ],
)
def test_canonical_uuid_rejects_invalid_non_ascii_and_control_chars(bad, monkeypatch):
    def boom(_raw):
        raise AssertionError("uuid.UUID must not be called for rejected input")

    monkeypatch.setattr(hook.uuid, "UUID", boom)
    assert hook._canonical_uuid(bad) is None


@pytest.mark.parametrize("bad", [AGENT_ID.upper(), "z" + AGENT_ID[1:]])
def test_canonical_uuid_rejects_non_canonical_ascii_uuids(bad):
    assert hook._canonical_uuid(bad) is None


def test_canonical_uuid_accepts_canonical_lowercase_uuid():
    assert hook._canonical_uuid(AGENT_ID) == AGENT_ID


@pytest.mark.parametrize(
    "bad",
    [None, 42, b"state", ["state"], "", "   ", "\t\n\r", "\x00", "state\x00dir", "  \x00  "],
)
def test_resolve_state_dir_rejects_invalid_inputs(bad):
    assert hook._resolve_state_dir(bad) is None


def test_resolve_state_dir_strips_whitespace_and_preserves_leaf_symlink(tmp_path):
    real_dir = tmp_path / "real"
    real_dir.mkdir()
    link_dir = tmp_path / "link"
    link_dir.symlink_to(real_dir)

    resolved = hook._resolve_state_dir(f"  {link_dir}  ")
    assert resolved == link_dir.parent.resolve() / "link"
    assert resolved.is_symlink()


def test_resolve_state_dir_handles_root_and_dot_names():
    assert hook._resolve_state_dir(os.sep) == Path(os.sep).resolve()
    assert hook._resolve_state_dir(".") == Path(".").resolve()


@pytest.mark.parametrize("exc", [OSError("eloop"), RuntimeError("loop"), ValueError("nul")])
def test_resolve_state_dir_catches_expanduser_and_resolve_errors(monkeypatch, exc):
    with monkeypatch.context() as mp:
        mp.setattr(Path, "expanduser", lambda self: (_ for _ in ()).throw(exc))
        assert hook._resolve_state_dir("~/doorbell") is None

    with monkeypatch.context() as mp:
        mp.setattr(Path, "resolve", lambda self: (_ for _ in ()).throw(exc))
        assert hook._resolve_state_dir("some/doorbell") is None


def test_has_unacked_candidate_handles_none_and_fs_errors(tmp_path, monkeypatch):
    assert hook._has_unacked_candidate(None) is False

    target = tmp_path / "state"
    _make_unacked_dir(target)
    assert hook._has_unacked_candidate(target) is True

    # Acked, non-UUID, regular file, and symlinked child directories are ignored.
    (_make_unacked_dir(target, "1c232db7-1200-44ba-8227-f95ce32bc026") / "ack.json").write_text("{}")
    (target / "not-a-uuid").mkdir()
    (target / "691881dc-a3ce-45df-a538-e3a21d715232").write_text("file")
    other = tmp_path / "outside"
    other.mkdir()
    (target / "791881dc-a3ce-45df-a538-e3a21d715232").symlink_to(other)
    (target / REQUEST_ID / "ack.json").write_text("{}")
    assert hook._has_unacked_candidate(target) is False

    # Symlinked base dir returns False without calling scandir.
    link = tmp_path / "link-state"
    link.symlink_to(target)
    with monkeypatch.context() as mp:
        mp.setattr(os, "scandir", lambda _p: (_ for _ in ()).throw(AssertionError("must not scan symlink")))
        assert hook._has_unacked_candidate(link) is False

    # OSError / ValueError from is_symlink, is_dir, and scandir all fail closed.
    for exc in (OSError("perm"), ValueError("nul")):
        with monkeypatch.context() as mp:
            mp.setattr(Path, "is_symlink", lambda self, e=exc: (_ for _ in ()).throw(e))
            assert hook._has_unacked_candidate(target) is False

        with monkeypatch.context() as mp:
            mp.setattr(Path, "is_dir", lambda self, e=exc: (_ for _ in ()).throw(e))
            assert hook._has_unacked_candidate(target) is False

        with monkeypatch.context() as mp:
            mp.setattr(os, "scandir", lambda _p, e=exc: (_ for _ in ()).throw(e))
            assert hook._has_unacked_candidate(target) is False


def test_run_hook_invalid_env_state_dir_fails_closed_without_home_fallback(tmp_path, monkeypatch):
    fake_home = tmp_path / "home"
    default_dir = fake_home / ".local" / "state" / "djbclark-ade" / "doorbell"
    _make_unacked_dir(default_dir)
    bell, calls = _fake_bell()
    monkeypatch.setitem(sys.modules, "ade_doorbell", bell)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))
    monkeypatch.setenv("PASEO_AGENT_ID", AGENT_ID)

    for bad_dir in ("", "   ", "\t\n"):
        monkeypatch.setenv("ADE_DOORBELL_STATE_DIR", bad_dir)
        assert hook.run_hook(json.dumps({"hook_event_name": "PostToolUse"})) is None

    with monkeypatch.context() as mp:
        mp.setattr(hook.os, "environ", {"PASEO_AGENT_ID": AGENT_ID, "ADE_DOORBELL_STATE_DIR": f"{default_dir}\x00bad"})
        assert hook.run_hook(json.dumps({"hook_event_name": "PostToolUse"})) is None
    assert calls == []

    # When ADE_DOORBELL_STATE_DIR is unset and Path.home() raises, fail closed.
    monkeypatch.delenv("ADE_DOORBELL_STATE_DIR", raising=False)
    for exc in (OSError("no home"), RuntimeError("no home"), ValueError("bad home")):
        monkeypatch.setattr(Path, "home", classmethod(lambda cls, e=exc: (_ for _ in ()).throw(e)))
        assert hook.run_hook(json.dumps({"hook_event_name": "PostToolUse"})) is None
    assert calls == []


def test_run_hook_happy_path_and_whitespace_trimmed_env(tmp_path, monkeypatch):
    state_dir = tmp_path / "doorbell"
    _make_unacked_dir(state_dir)
    bell, calls = _fake_bell(context="{inbox} ready")
    monkeypatch.setitem(sys.modules, "ade_doorbell", bell)
    monkeypatch.setenv("PASEO_AGENT_ID", AGENT_ID)
    monkeypatch.setenv("ADE_DOORBELL_STATE_DIR", f"  {state_dir}  ")
    monkeypatch.delenv("ADE_DOORBELL_HOOK_ALL", raising=False)

    out = hook.run_hook(json.dumps({"hook_event_name": "PostToolUse"}))
    assert out == {
        "hookSpecificOutput": {
            "hookEventName": "PostToolUse",
            "additionalContext": "{inbox} ready",
        }
    }
    assert len(calls) == 1
    assert calls[0]["caller"] == AGENT_ID
    assert calls[0]["mark_surfaced"] is True
    assert calls[0]["only_non_steerable"] is True

    monkeypatch.setenv("ADE_DOORBELL_HOOK_ALL", "1")
    out2 = hook.run_hook(json.dumps({"hook_event_name": "PostToolUse"}))
    assert out2 == out
    assert calls[1]["only_non_steerable"] is False


def test_run_hook_lazy_import_failure_fails_closed(tmp_path, monkeypatch):
    state_dir = tmp_path / "doorbell"
    _make_unacked_dir(state_dir)
    monkeypatch.setenv("PASEO_AGENT_ID", AGENT_ID)
    monkeypatch.setenv("ADE_DOORBELL_STATE_DIR", str(state_dir))

    monkeypatch.setitem(sys.modules, "ade_doorbell", None)
    assert hook.run_hook("{}") is None

    monkeypatch.delitem(sys.modules, "ade_doorbell", raising=False)
    real_import = builtins.__import__

    def fail_import(name, *args, **kwargs):
        if name == "ade_doorbell":
            raise RuntimeError("broken dependency")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fail_import)
    assert hook.run_hook("{}") is None


def test_run_hook_format_and_check_errors_fail_closed(tmp_path, monkeypatch):
    state_dir = tmp_path / "doorbell"
    _make_unacked_dir(state_dir)
    monkeypatch.setenv("PASEO_AGENT_ID", AGENT_ID)
    monkeypatch.setenv("ADE_DOORBELL_STATE_DIR", str(state_dir))

    bell_check_err, _ = _fake_bell(check_exc=RuntimeError("daemon down"))
    monkeypatch.setitem(sys.modules, "ade_doorbell", bell_check_err)
    assert hook.run_hook("{}") is None

    bell_fmt_err, _ = _fake_bell(fmt_exc=KeyError("delivery_class"))
    monkeypatch.setitem(sys.modules, "ade_doorbell", bell_fmt_err)
    assert hook.run_hook("{}") is None

    for bad_ctx in (None, "", 123, ["x"]):
        bell_bad_ctx, _ = _fake_bell(context=bad_ctx)
        monkeypatch.setitem(sys.modules, "ade_doorbell", bell_bad_ctx)
        assert hook.run_hook("{}") is None


def test_main_guards_stdin_run_hook_and_stdout_failures(monkeypatch):
    class _BrokenStream:
        def __init__(self, *, read_exc=None, write_exc=None, flush_exc=None):
            self.read_exc = read_exc
            self.write_exc = write_exc
            self.flush_exc = flush_exc

        def read(self):
            if self.read_exc is not None:
                raise self.read_exc
            return "{}"

        def write(self, _text):
            if self.write_exc is not None:
                raise self.write_exc
            return len(_text)

        def flush(self):
            if self.flush_exc is not None:
                raise self.flush_exc

    # Closed / unreadable / None stdin exits 0.
    for stream in (None, _BrokenStream(read_exc=ValueError("closed")), _BrokenStream(read_exc=OSError("io"))):
        monkeypatch.setattr(sys, "stdin", stream)
        assert hook.main() == 0

    # run_hook raising exits 0.
    monkeypatch.setattr(sys, "stdin", io.StringIO("{}"))
    monkeypatch.setattr(hook, "run_hook", lambda _s: (_ for _ in ()).throw(RuntimeError("boom")))
    assert hook.main() == 0

    # stdout BrokenPipeError / OSError / UnicodeEncodeError / ValueError / None exits 0.
    payload = {"hookSpecificOutput": {"hookEventName": "PostToolUse", "additionalContext": "ok"}}
    monkeypatch.setattr(hook, "run_hook", lambda _s: payload)
    for out in (
        None,
        _BrokenStream(write_exc=BrokenPipeError(32, "pipe")),
        _BrokenStream(flush_exc=BrokenPipeError(32, "pipe")),
        _BrokenStream(write_exc=OSError("disk full")),
        _BrokenStream(write_exc=UnicodeEncodeError("ascii", "é", 0, 1, "bad")),
        _BrokenStream(write_exc=ValueError("I/O operation on closed file")),
    ):
        monkeypatch.setattr(sys, "stdout", out)
        assert hook.main() == 0

    # Unserializable payload exits 0.
    monkeypatch.setattr(hook, "run_hook", lambda _s: {"bad": object()})
    monkeypatch.setattr(sys, "stdout", io.StringIO())
    assert hook.main() == 0


def test_main_uses_ensure_ascii_for_non_ascii_and_lone_surrogates(monkeypatch):
    payload = {
        "hookSpecificOutput": {
            "hookEventName": "PostToolUse",
            "additionalContext": "caf\u00e9 \ud800 ok",
        }
    }
    raw_buf = io.BytesIO()
    ascii_stdout = io.TextIOWrapper(raw_buf, encoding="ascii", errors="strict")
    monkeypatch.setattr(sys, "stdin", io.StringIO("{}"))
    monkeypatch.setattr(sys, "stdout", ascii_stdout)
    monkeypatch.setattr(hook, "run_hook", lambda _s: payload)

    assert hook.main() == 0
    ascii_stdout.flush()
    line = raw_buf.getvalue().decode("ascii")
    assert line.endswith("\n")
    assert "\\u00e9" in line and "\\ud800" in line
    assert json.loads(line) == payload


def test_subprocess_ascii_locale_invalid_env_exits_zero_cleanly():
    env = dict(
        os.environ,
        PYTHONIOENCODING="ascii:strict",
        PASEO_AGENT_ID=AGENT_ID + "\n",
        ADE_DOORBELL_STATE_DIR="   ",
    )
    proc = subprocess.run(
        [sys.executable, str(HOOK_PATH)],
        input="{}",
        text=True,
        capture_output=True,
        env=env,
    )
    assert proc.returncode == 0
    assert proc.stdout == ""
    assert proc.stderr == ""
