"""Tests for hardened Claude session-finder adapter and shared diagnostic redaction."""
from __future__ import annotations

from contextlib import closing
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from unittest.mock import patch

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
ADAPTER_DIR = REPO_ROOT / "skills/session-finder"
JSONL_HELPER = ADAPTER_DIR / "jsonl_session.py"
CLAUDE_ADAPTER = ADAPTER_DIR / "adapters/claude.py"


def _join(*parts: str) -> str:
    return "".join(parts)


def _load_claude(module_name: str = "test_claude_adapter_mod"):
    if "jsonl_session" not in sys.modules:
        spec_j = importlib.util.spec_from_file_location("jsonl_session", JSONL_HELPER)
        mod_j = importlib.util.module_from_spec(spec_j)
        sys.modules["jsonl_session"] = mod_j
        spec_j.loader.exec_module(mod_j)
    spec = importlib.util.spec_from_file_location(module_name, CLAUDE_ADAPTER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _count_open_fds() -> int:
    fd_dir = Path("/proc/self/fd")
    if fd_dir.is_dir():
        return len(list(fd_dir.iterdir()))
    return -1


@pytest.fixture
def claude():
    return _load_claude()


def test_default_root_fallback_when_home_raises(monkeypatch):
    def boom():
        raise RuntimeError("no home")

    with patch.object(Path, "home", staticmethod(boom)):
        mod = _load_claude("test_claude_no_home")
    assert mod.ROOT is None
    assert mod.PASEO_ROOT is None
    with patch.dict(os.environ, {}, clear=False):
        os.environ.pop("CLAUDE_PROJECTS_DIR", None)
        os.environ.pop("PASEO_AGENTS_DIR", None)
        assert list(mod.sessions()) == []


def test_directory_rejects_nul_and_uses_cloexec(claude, tmp_path):
    with pytest.raises(ValueError, match="NUL"):
        with claude._directory(str(tmp_path) + "\x00bad"):
            pass

    captured_flags = []
    real_open = os.open

    def spy_open(path, flags, *args, **kwargs):
        captured_flags.append(flags)
        return real_open(path, flags, *args, **kwargs)

    with patch.object(os, "open", side_effect=spy_open):
        with claude._directory(tmp_path) as fd:
            assert fd >= 0
    if hasattr(os, "O_CLOEXEC"):
        assert captured_flags and (captured_flags[0] & os.O_CLOEXEC)


def test_directory_safe_close_on_oserror(claude, tmp_path):
    real_close = os.close
    fd_box = []

    def bad_close(fd):
        real_close(fd)
        fd_box.append(fd)
        raise OSError("already closed")

    with patch.object(os, "close", side_effect=bad_close):
        with claude._directory(tmp_path) as fd:
            assert fd >= 0
    assert fd_box


def test_source_files_handles_errors_budgets_and_early_close(claude, tmp_path, monkeypatch):
    # Missing, non-directory, NUL, and symlink roots return cleanly.
    assert list(claude._source_files(tmp_path / "missing", ".jsonl")) == []
    reg = tmp_path / "plain.txt"
    reg.write_text("hi", encoding="utf-8")
    assert list(claude._source_files(reg, ".jsonl")) == []
    assert list(claude._source_files(str(tmp_path) + "\x00x", ".jsonl")) == []
    target_dir = tmp_path / "target"
    target_dir.mkdir()
    link_root = tmp_path / "link_root"
    link_root.symlink_to(target_dir, target_is_directory=True)
    assert list(claude._source_files(link_root, ".jsonl")) == []

    # PermissionError on root is swallowed cleanly.
    def deny(*args, **kwargs):
        raise PermissionError("denied")

    with patch.object(os, "open", side_effect=deny):
        assert list(claude._source_files(tmp_path, ".jsonl")) == []

    # Bucket and file budgets bound scanning.
    root = tmp_path / "projects"
    b1 = root / "b1"
    b2 = root / "b2"
    b1.mkdir(parents=True)
    b2.mkdir(parents=True)
    (b1 / "one.jsonl").write_text("{}\n", encoding="utf-8")
    (b1 / "two.jsonl").write_text("{}\n", encoding="utf-8")
    (b2 / "three.jsonl").write_text("{}\n", encoding="utf-8")

    with monkeypatch.context() as mc:
        mc.setattr(claude, "MAX_BUCKETS", 1)
        with pytest.raises(ValueError, match="bucket scan budget"):
            list(claude._source_files(root, ".jsonl"))

    with monkeypatch.context() as mc:
        mc.setattr(claude, "MAX_SCAN_FILES", 1)
        with pytest.raises(ValueError, match="file scan budget"):
            list(claude._source_files(root, ".jsonl"))

    # Early generator close leaks zero file descriptors.
    before = _count_open_fds()
    for _ in range(10):
        with closing(claude._source_files(root, ".jsonl")) as gen:
            item = next(gen)
            assert item[0].suffix == ".jsonl"
    after = _count_open_fds()
    if before >= 0:
        assert after == before


def test_agents_strict_json_and_ranking(claude, tmp_path):
    project = tmp_path / "p"
    project.mkdir()
    sid = "11111111-1111-4111-8111-111111111111"
    low_id = "22222222-2222-4222-8222-222222222222"
    high_id = "33333333-3333-4333-8333-333333333333"
    (project / "nan.json").write_text(
        '{"id":"' + high_id + '","provider":"claude","updatedAt":"2026-12-99",'
        '"runtimeInfo":{"sessionId":"' + sid + '"},"extra":NaN}',
        encoding="utf-8",
    )
    (project / "inf.json").write_text(
        '{"id":"' + high_id + '","provider":"claude","updatedAt":"2026-12-99",'
        '"runtimeInfo":{"sessionId":"' + sid + '"},"extra":Infinity}',
        encoding="utf-8",
    )
    (project / "bad_utf8.json").write_bytes(b"\xff\xfe\x00")
    (project / "deep.json").write_text("[" * 5000 + "]" * 5000, encoding="utf-8")
    (project / "big.json").write_text(" " * (claude.METADATA_BYTES + 5), encoding="utf-8")
    (project / "falsy_title.json").write_text(
        json.dumps(
            {
                "id": high_id,
                "provider": "claude",
                "updatedAt": "2026-12-20",
                "title": False,
                "runtimeInfo": {"sessionId": sid},
            }
        ),
        encoding="utf-8",
    )
    (project / "low.json").write_text(
        json.dumps(
            {
                "id": low_id,
                "provider": "claude",
                "updatedAt": "2026-11-01",
                "title": "Low",
                "cwd": "/low",
                "runtimeInfo": {"sessionId": sid},
            }
        ),
        encoding="utf-8",
    )
    (project / "high.json").write_text(
        json.dumps(
            {
                "id": high_id,
                "provider": "claude",
                "updatedAt": "2026-11-02",
                "title": "High",
                "cwd": "/high",
                "persistence": {"sessionId": sid},
            }
        ),
        encoding="utf-8",
    )
    assert claude._agents(tmp_path) == {sid: ("2026-11-02", high_id, "High", "/high")}


def test_read_strict_json_recursion_redaction_and_missing_stat(claude, tmp_path):
    root = tmp_path / "projects"
    bucket = root / "b"
    bucket.mkdir(parents=True)
    sid = "11111111-1111-4111-8111-111111111111"
    log = bucket / f"{sid}.jsonl"

    # Reject NaN and Infinity.
    for const in ("NaN", "Infinity", "-Infinity"):
        log.write_text('{"type":"user","x":' + const + "}\n", encoding="utf-8")
        snap = log.stat()
        with log.open("rb") as fh:
            with pytest.raises(ValueError, match="invalid JSON"):
                claude._read(log, fh, ("", "", "", ""), snap)

    # RecursionError converts to ValueError cleanly across Python versions.
    log.write_text('{"a": 1}\n', encoding="utf-8")
    snap = log.stat()
    with log.open("rb") as fh:
        with patch.object(json, "loads", side_effect=RecursionError("max depth")):
            with pytest.raises(ValueError, match="nesting limit"):
                claude._read(log, fh, ("", "", "", ""), snap)

    # Invalid JSON containing a synthetic secret redacts it in the raised error message.
    fake_tok = _join("gh", "p_", "a" * 24)
    log.write_text('{"bad": ' + fake_tok + "}\n", encoding="utf-8")
    snap = log.stat()
    with log.open("rb") as fh:
        with patch.object(json, "loads", side_effect=ValueError(f"bad near {fake_tok}")):
            with pytest.raises(ValueError) as exc_info:
                claude._read(log, fh, ("", "", "", ""), snap)
    assert "a" * 16 not in str(exc_info.value)

    # Non-UTF-8 record raises ValueError.
    log.write_bytes(b"\xff\xfe\n")
    snap = log.stat()
    with log.open("rb") as fh:
        with pytest.raises(ValueError, match="valid UTF-8"):
            claude._read(log, fh, ("", "", "", ""), snap)

    # Unlinked transcript during refresh triggers OSError -> ValueError("moved during refresh").
    log.write_text(json.dumps({"type": "user", "message": {"content": "hello"}}) + "\n", encoding="utf-8")
    snap = log.stat()
    with log.open("rb") as fh:
        log.unlink()
        with pytest.raises(ValueError, match="moved during refresh"):
            claude._read(log, fh, ("", "", "", ""), snap)

    # Control text inside indexed messages is preserved verbatim for downstream escaping.
    ctrl_msg = "needle \u009b31m"
    log.write_text(json.dumps({"type": "user", "message": {"content": ctrl_msg}}) + "\n", encoding="utf-8")
    snap = log.stat()
    with log.open("rb") as fh:
        _, _, messages = claude._read(log, fh, ("", "", "", ""), snap)
    assert messages == [("user", ctrl_msg)]


def test_sessions_env_validation_fallback_and_schema(claude, tmp_path):
    root = tmp_path / "projects"
    bucket = root / "b"
    bucket.mkdir(parents=True)
    sid = "11111111-1111-4111-8111-111111111111"
    (bucket / f"{sid}.jsonl").write_text(
        json.dumps({"type": "user", "message": {"content": "ok"}}) + "\n",
        encoding="utf-8",
    )
    # Empty env vars fall back to module ROOT / PASEO_ROOT.
    with patch.object(claude, "ROOT", root), patch.object(claude, "PASEO_ROOT", tmp_path / "absent"):
        with patch.dict(os.environ, {"CLAUDE_PROJECTS_DIR": "", "PASEO_AGENTS_DIR": ""}, clear=False):
            with closing(claude.sessions()) as gen:
                entry = next(gen)
    assert set(entry.keys()) == {"key", "sid", "fp", "mtime", "paseo_id", "paseo_updated", "load"}
    assert entry["sid"] == sid

    # Reject NUL (simulated via plain dict since POSIX environ forbids NUL), control chars, and blank HOME ~.
    for env_key in ("CLAUDE_PROJECTS_DIR", "PASEO_AGENTS_DIR"):
        fake_env = dict(os.environ)
        fake_env[env_key] = "/tmp/a\x00b"
        with patch.object(claude.os, "environ", fake_env):
            with pytest.raises(ValueError, match="control character"):
                list(claude.sessions())
        for bad_val in ("/tmp/a\nb", "/tmp/a\x1b[31mb", "/tmp/a\x9bb"):
            with patch.dict(os.environ, {env_key: bad_val}, clear=False):
                with pytest.raises(ValueError, match="control character"):
                    list(claude.sessions())
        with patch.dict(os.environ, {env_key: "~/projects", "HOME": ""}, clear=False):
            with pytest.raises(ValueError, match="empty HOME"):
                list(claude.sessions())
        secret_tok = _join("gh", "p_", "b" * 24)
        with patch.dict(os.environ, {env_key: f"~no_such_user_ade_xyz/{secret_tok}"}, clear=False):
            with pytest.raises(ValueError, match="could not expand") as exc_info:
                list(claude.sessions())
            assert "b" * 16 not in str(exc_info.value)

    # Fingerprint rejects non-finite values via allow_nan=False.
    with patch.object(claude, "ROOT", root), patch.object(claude, "PASEO_ROOT", tmp_path / "absent"):
        with patch.dict(os.environ, {"CLAUDE_PROJECTS_DIR": str(root), "PASEO_AGENTS_DIR": ""}, clear=False):
            real_dumps = json.dumps
            seen_kwargs = []

            def spy_dumps(obj, **kwargs):
                seen_kwargs.append(kwargs)
                return real_dumps(obj, **kwargs)

            with patch.object(json, "dumps", side_effect=spy_dumps):
                with closing(claude.sessions()) as gen:
                    next(gen)
    assert seen_kwargs and seen_kwargs[0].get("allow_nan") is False


def test_read_join_content_blocks_incremental_budget(claude, tmp_path):
    join = claude._join_content_blocks
    assert join(
        [{"type": "text", "text": "  hi "}, {"type": "text", "text": "  "}, {"type": "text", "text": " there  "}],
        max_chars=100,
    ) == "hi \n  \n there"
    assert join(
        [{"type": "text", "text": "   "}, {"type": "text", "text": "hi"}, {"type": "text", "text": "   "}],
        max_chars=100,
    ) == "hi"
    assert join(
        [{"type": "text", "text": "a"}, {"type": "text", "text": ""}, {"type": "text", "text": "b"}],
        max_chars=4,
    ) == "a\n\nb"
    assert join([{"type": "text", "text": " " * 50}], max_chars=10) == ""
    assert join([{"type": "text", "text": "a" * 5}, {"type": "text", "text": " " * 50}], max_chars=10) == "a" * 5

    # Exceeding budget across blocks raises before joining all blocks.
    with pytest.raises(ValueError, match="indexed text budget"):
        join([{"type": "text", "text": "a" * 6}, {"type": "text", "text": "b" * 6}], max_chars=10)
    with pytest.raises(ValueError, match="indexed text budget"):
        join(
            [{"type": "text", "text": "a" * 5}, {"type": "text", "text": " " * 50}, {"type": "text", "text": "x"}],
            max_chars=10,
        )

    # _read enforces MESSAGE_CHARS and remaining TRANSCRIPT_CHARS across content blocks.
    log = tmp_path / "11111111-1111-4111-8111-111111111111.jsonl"
    rec = {
        "type": "user",
        "message": {
            "content": [
                {"type": "text", "text": "a" * 200_000},
                {"type": "text", "text": "b" * 100_000},
            ]
        },
    }
    log.write_text(json.dumps(rec) + "\n", encoding="utf-8")
    snap = log.stat()
    with log.open("rb") as fh:
        with pytest.raises(ValueError, match="indexed text budget"):
            claude._read(log, fh, ("", "", "", ""), snap)
    rec_ok = {
        "type": "user",
        "message": {
            "content": [
                {"type": "text", "text": "  hello "},
                {"type": "image", "source": "ignored"},
                {"type": "text", "text": "world  "},
            ]
        },
    }
    log.write_text(json.dumps(rec_ok) + "\n", encoding="utf-8")
    snap = log.stat()
    with log.open("rb") as fh:
        _, _, messages = claude._read(log, fh, ("", "", "", ""), snap)
    assert messages == [("user", "hello \nworld")]


def test_sanitize_diagnostic_delegates_to_shared_redactor(claude, monkeypatch):
    import ade_diag_redact

    assert claude._shared_sanitize_diagnostic is ade_diag_redact.sanitize_diagnostic
    calls = []

    def fake_shared(value, **kwargs):
        calls.append((value, kwargs))
        return "delegated"

    monkeypatch.setattr(claude, "_shared_sanitize_diagnostic", fake_shared)
    assert claude.sanitize_diagnostic("probe") == "delegated"
    assert claude.sanitize_diagnostic("probe2", max_len=64) == "delegated"
    assert calls == [
        ("probe", {"max_len": None, "single_line": True}),
        ("probe2", {"max_len": 64, "single_line": True}),
    ]


def test_sanitize_diagnostic_redacts_and_preserves_contract(claude):
    import ade_diag_redact

    san = claude.sanitize_diagnostic
    sec = _join("test", "_val_", "0000", "1111")
    mac_hex = "0" * 32
    sk_proj = _join("s", "k-", "proj-", "a" * 20)
    sk_plain = _join("s", "k-", "B" * 24)
    hook_tok = "a" * 16

    ansi_out = san("\x1b[31merr\x1b[0m\u200b\u202e\ud800\r\nline2\tline3")
    assert "\x1b" not in ansi_out
    assert "\u200b" not in ansi_out
    assert "\u202e" not in ansi_out
    assert "\ud800" not in ansi_out
    assert "\n" not in ansi_out and "\r" not in ansi_out
    assert san(ansi_out) == ansi_out

    leak_cases = [
        (_join("cmd ", sk_proj, " tail"), "a" * 16),
        (_join("cu", "rl ", "-u ", "al", "ice:", sec), sec),
        (_join("cu", "rl ", "--us", "er=", "al", "ice:", sec), sec),
        (_join("cu", "rl ", "-H ", '"Author', "ization: ", "Bea", "rer ", sec, '"'), sec),
        (_join("Private-", "MAC: ", mac_hex), mac_hex),
        (_join("https://", "al", "ice:", sec, "@example.invalid/x"), sec),
        (_join("https://hooks.sl", "ack.com/", "services/", "T123", "/B456/", hook_tok), hook_tok),
        (_join("api_", "key=", sec), sec),
    ]
    for inp, marker in leak_cases:
        out = san(inp)
        assert marker not in out, (inp, out)
        assert out == ade_diag_redact.sanitize_diagnostic(inp, max_len=None, single_line=True)
        assert san(out) == out

    for safe in (
        "Invalid bearer token provided; bearer authentication required",
        "git push -u origin main",
        "https://example.com/@alice/post",
    ):
        assert san(safe) == safe

    # Coercion, unbounded default max_len=None, non-splitting truncation, and bool rejection.
    assert san(None) == ""
    assert san(b"ok\x1b[31m\xff") == "ok\ufffd"
    assert san(12345) == "12345"
    long_msg = "x" * (ade_diag_redact.DEFAULT_MAX_LEN + 200)
    assert san(long_msg) == long_msg
    trunc = san(_join("prefix ", "gh", "p_", "a" * 24), max_len=12)
    assert "[RED" not in trunc and len(trunc) <= 12
    assert san(_join("gh", "p_", "a" * 24), max_len=0) == ""
    with pytest.raises(TypeError):
        san("hello", max_len=True)

    # Dynamic error call site sanitizes ANSI and secrets.
    with pytest.raises(ValueError) as nonfinite_exc:
        claude._reject_json_constant(_join("\x1b[31m", sk_plain))
    assert "\x1b" not in str(nonfinite_exc.value)
    assert "B" * 16 not in str(nonfinite_exc.value)


def test_idempotent_sys_path_and_direct_isolated_import(claude, tmp_path, monkeypatch):
    before_lib = sys.path.count(claude._LIB_DIR)
    before_shared = sys.path.count(claude._SHARED_DIR)
    assert before_lib >= 1
    assert before_shared >= 1
    try:
        _load_claude("test_claude_reload_check")
        assert sys.path.count(claude._LIB_DIR) == before_lib
        assert sys.path.count(claude._SHARED_DIR) == before_shared
    finally:
        sys.modules.pop("test_claude_reload_check", None)

    monkeypatch.setattr(
        sys,
        "path",
        [p for p in sys.path if p not in (claude._LIB_DIR, claude._SHARED_DIR)],
    )
    assert sys.path.count(claude._LIB_DIR) == 0
    try:
        _load_claude("test_claude_isolated_check_1")
        assert sys.path.count(claude._LIB_DIR) == 1
        assert sys.path.count(claude._SHARED_DIR) == 1
        _load_claude("test_claude_isolated_check_2")
        assert sys.path.count(claude._LIB_DIR) == 1
        assert sys.path.count(claude._SHARED_DIR) == 1
    finally:
        sys.modules.pop("test_claude_isolated_check_1", None)
        sys.modules.pop("test_claude_isolated_check_2", None)

    probe = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            (
                "import importlib.util; "
                f"sp = importlib.util.spec_from_file_location('cl_iso', {str(CLAUDE_ADAPTER)!r}); "
                "m = importlib.util.module_from_spec(sp); sp.loader.exec_module(m); "
                "assert m._shared_sanitize_diagnostic is not m._fallback_sanitize_diagnostic; "
                "print('CHECKOUT_OK')"
            ),
        ],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert probe.returncode == 0, probe.stderr
    assert "CHECKOUT_OK" in probe.stdout


def test_copied_skill_install_runs_standalone_and_with_skill_everywhere_marker(tmp_path: Path):
    base_env = {k: v for k, v in os.environ.items() if k != "ADE_ROOT"}

    # 1. Completely isolated copy without repo lib/, .skill-everywhere, or ADE_ROOT.
    iso_skill = tmp_path / "workflows" / "ade-session-finder"
    shutil.copytree(ADAPTER_DIR, iso_skill)
    projects = tmp_path / "projects"
    bucket = projects / "b"
    bucket.mkdir(parents=True)
    sid = "11111111-1111-4111-8111-111111111111"
    (bucket / f"{sid}.jsonl").write_text(
        json.dumps({"type": "user", "message": {"content": "hello standalone"}}) + "\n",
        encoding="utf-8",
    )
    iso_adapter = iso_skill / "adapters" / "claude.py"
    iso_env = {
        **base_env,
        "CLAUDE_PROJECTS_DIR": str(projects),
        "PASEO_AGENTS_DIR": str(tmp_path / "no-paseo"),
    }
    iso_probe = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            (
                "from contextlib import closing\n"
                "import importlib.util\n"
                "import os\n"
                f"sp = importlib.util.spec_from_file_location('cl_fb', {str(iso_adapter)!r})\n"
                "m = importlib.util.module_from_spec(sp)\n"
                "sp.loader.exec_module(m)\n"
                "assert m._shared_sanitize_diagnostic is m._fallback_sanitize_diagnostic\n"
                "assert 'aaaa0000' not in m.sanitize_diagnostic('https://' + 'alice:' + 'aaaa0000' + '@example.invalid')\n"
                "assert 'bbbb0000' not in m.sanitize_diagnostic('to' + 'ken=' + 'bbbb0000')\n"
                "assert 'cccc0000' not in m.sanitize_diagnostic('api_' + 'key=\"' + 'cccc0000' + '\"')\n"
                "assert 'dddd0000' not in m.sanitize_diagnostic('pass' + \"word='\" + 'dddd0000' + \"'\")\n"
                "assert 'eeee0000' not in m.sanitize_diagnostic('api_' + 'key=\\\"' + 'eeee0000' + '\\\"')\n"
                "assert 'ffff0000' not in m.sanitize_diagnostic('{\"api_' + 'key\": \"' + 'ffff0000' + '\"}')\n"
                "assert '\\x1b' not in m.sanitize_diagnostic('\\x1b[31mok\\x1b[0m')\n"
                "assert m.sanitize_diagnostic(None) == '' and m.sanitize_diagnostic('x', max_len=0) == ''\n"
                "for qval in ('api_' + 'key=\"' + 'qval0001' + '\"', 'pass' + \"word='\" + 'qval0002' + \"'\"):\n"
                "    os.environ['CLAUDE_PROJECTS_DIR'] = '~no_such_user_ade_xyz/' + qval\n"
                "    try:\n"
                "        list(m.sessions())\n"
                "    except ValueError as exc:\n"
                "        assert 'qval0001' not in str(exc) and 'qval0002' not in str(exc)\n"
                "        assert '[REDACTED]' in str(exc)\n"
                "    else:\n"
                "        raise AssertionError('expected ValueError for unknown user tilde path')\n"
                f"os.environ['CLAUDE_PROJECTS_DIR'] = {str(projects)!r}\n"
                "with closing(m.sessions()) as gen:\n"
                "    row = next(gen)\n"
                f"    assert row['sid'] == {sid!r}\n"
                "    assert row['load']()[2] == [('user', 'hello standalone')]\n"
                "print('FALLBACK_OK')\n"
            ),
        ],
        cwd=tmp_path,
        env=iso_env,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert iso_probe.returncode == 0, iso_probe.stderr
    assert "ModuleNotFoundError" not in iso_probe.stderr
    assert "FALLBACK_OK" in iso_probe.stdout

    # 1b. Relative .skill-everywhere marker (as written by bin/skill-everywhere) falls back safely.
    rel_skill = tmp_path / "workflows" / "ade-session-finder-rel"
    shutil.copytree(ADAPTER_DIR, rel_skill)
    (rel_skill / ".skill-everywhere").write_text(
        "source=djbclark-ade/skills/session-finder\nmanaged-by=bin/skill-everywhere (grokbot target)\n",
        encoding="utf-8",
    )
    rel_adapter = rel_skill / "adapters" / "claude.py"
    rel_probe = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            (
                "import importlib.util, os\n"
                f"sp = importlib.util.spec_from_file_location('cl_rel', {str(rel_adapter)!r})\n"
                "m = importlib.util.module_from_spec(sp)\n"
                "sp.loader.exec_module(m)\n"
                "assert m._shared_sanitize_diagnostic is m._fallback_sanitize_diagnostic\n"
                "os.environ['CLAUDE_PROJECTS_DIR'] = '~no_such_user_ade_xyz/' + 'api_' + 'key=\"' + 'rval0001' + '\"'\n"
                "try:\n"
                "    list(m.sessions())\n"
                "except ValueError as exc:\n"
                "    assert 'rval0001' not in str(exc) and '[REDACTED]' in str(exc)\n"
                "else:\n"
                "    raise AssertionError('expected ValueError')\n"
                "print('REL_MARKER_FALLBACK_OK')\n"
            ),
        ],
        cwd=tmp_path,
        env=base_env,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert rel_probe.returncode == 0, rel_probe.stderr
    assert "REL_MARKER_FALLBACK_OK" in rel_probe.stdout

    # 2. Copied install with .skill-everywhere pointing to source skill dir loads shared ade_diag_redact.
    marked_skill = tmp_path / "workflows" / "ade-session-finder-marked"
    shutil.copytree(ADAPTER_DIR, marked_skill)
    (marked_skill / ".skill-everywhere").write_text(f"source={ADAPTER_DIR}\n", encoding="utf-8")
    marked_adapter = marked_skill / "adapters" / "claude.py"
    marked_probe = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            (
                "import importlib.util; "
                f"sp = importlib.util.spec_from_file_location('cl_mk', {str(marked_adapter)!r}); "
                "m = importlib.util.module_from_spec(sp); sp.loader.exec_module(m); "
                "assert m._shared_sanitize_diagnostic is not m._fallback_sanitize_diagnostic; "
                "mac = '0' * 32; "
                "assert mac not in m.sanitize_diagnostic('Private-' + 'MAC: ' + mac); "
                "print('MARKER_SHARED_OK')"
            ),
        ],
        cwd=tmp_path,
        env=base_env,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert marked_probe.returncode == 0, marked_probe.stderr
    assert "MARKER_SHARED_OK" in marked_probe.stdout

    # 3. Copied install without .skill-everywhere resolves shared ade_diag_redact via ADE_ROOT.
    env_skill = tmp_path / "workflows" / "ade-session-finder-env"
    shutil.copytree(ADAPTER_DIR, env_skill)
    env_adapter = env_skill / "adapters" / "claude.py"
    ade_root_env = {**base_env, "ADE_ROOT": str(REPO_ROOT)}
    env_probe = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            (
                "import importlib.util; "
                f"sp = importlib.util.spec_from_file_location('cl_env', {str(env_adapter)!r}); "
                "m = importlib.util.module_from_spec(sp); sp.loader.exec_module(m); "
                "assert m._shared_sanitize_diagnostic is not m._fallback_sanitize_diagnostic; "
                "print('ADE_ROOT_SHARED_OK')"
            ),
        ],
        cwd=tmp_path,
        env=ade_root_env,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert env_probe.returncode == 0, env_probe.stderr
    assert "ADE_ROOT_SHARED_OK" in env_probe.stdout


def test_fallback_sanitize_diagnostic_quoted_secrets_parity(claude):
    import ade_diag_redact

    fb = claude._fallback_sanitize_diagnostic
    shared = ade_diag_redact.sanitize_diagnostic

    v1 = _join("val_", "0001")
    v2 = _join("val_", "0002")
    cases = [
        (_join("api_", "key=", '"', v1, '"'), v1),
        (_join("pass", "word=", "'", v1, "'"), v1),
        (_join("to", "ken=", '"', v1, " ", v2, '"'), v1),
        (_join("sec", "ret=", '"', v1, '\\"', v2, '"'), v2),
        (_join("pass", "word=", "'", v1, "\\'", v2, "'"), v2),
        (_join("api_", "key=", '"', v1, "\\\\", '" next=ok'), v1),
        (_join("api_", "key=", '\\"', v1, '\\"'), v1),
        (_join("api_", "key=", '\\"', v1, '\\\\\\"', v2, '\\"'), v2),
        (_join("to", "ken=", '"', v1), v1),
        (_join("api_", "key=", "'", v1, "\n", "tail"), v1),
        (_join('{"api_', 'key": "', v1, '", "pass', 'word": "', v2, '"}'), v1),
        (_join("api_", "key=", v1, ", other=ok"), v1),
        (_join("api_", "key=", '"', v1, '" ', "pass", "word=", "'", v2, "'"), v2),
        (_join("api_", "key=", '"', "to", "ken=", v1, '"'), v1),
        (_join("auth_", "token=", '"', v1, '"'), v1),
    ]
    for inp, marker in cases:
        out = fb(inp, max_len=None, single_line=True)
        expected = shared(inp, max_len=None, single_line=True)
        assert marker not in out, (inp, out)
        assert out == expected, (inp, out, expected)
        assert fb(out, max_len=None, single_line=True) == out

    # Empty quotes and redacted placeholders remain unchanged and idempotent.
    for safe in (
        _join("api_", 'key=""'),
        _join("pass", "word=''"),
        _join("api_", 'key="[REDACTED]"'),
        _join("token_", "count=42"),
    ):
        assert fb(safe, max_len=None, single_line=True) == safe
        assert shared(safe, max_len=None, single_line=True) == safe

    # Multi-line mode does not synthesize a closing quote on unterminated input.
    unterm = _join("api_", 'key="', v1)
    assert fb(unterm, max_len=None, single_line=False) == shared(unterm, max_len=None, single_line=False)

    # Linear-time behavior on long unterminated quoted input with backslashes.
    big = _join("api_", 'key="', "a\\" * 10_000, "z")
    assert "z" not in fb(big, max_len=None, single_line=True)
    assert fb(big, max_len=None, single_line=True) == _join("api_", 'key="[REDACTED]"')
