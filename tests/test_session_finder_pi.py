"""Security hardening and regression tests for skills/session-finder/adapters/pi.py."""
from __future__ import annotations

import errno
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from unittest.mock import patch

import pytest

ADAPTER_PATH = Path(__file__).resolve().parents[1] / "skills" / "session-finder" / "adapters" / "pi.py"
REPO_ROOT = Path(__file__).resolve().parents[1]


def _join(*parts: str) -> str:
    return "".join(parts)


def _load_adapter(name: str = "pi_adapter_test"):
    spec = importlib.util.spec_from_file_location(name, ADAPTER_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


pi = _load_adapter()


def _write_session(path: Path, sid: str, records: list[dict]) -> None:
    path.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")


def test_import_sys_path_idempotent_and_root_fallback(monkeypatch):
    parent = str(ADAPTER_PATH.resolve().parent.parent)
    lib_dir = str(ADAPTER_PATH.resolve().parents[3] / "lib")
    before_parent = sys.path.count(parent)
    before_lib = sys.path.count(lib_dir)
    _load_adapter("pi_adapter_reload_1")
    _load_adapter("pi_adapter_reload_2")
    assert sys.path.count(parent) == max(before_parent, 1)
    assert sys.path.count(lib_dir) == max(before_lib, 1)

    monkeypatch.setattr(sys, "path", [p for p in sys.path if p not in (parent, lib_dir)])
    _load_adapter("pi_adapter_isolated_1")
    _load_adapter("pi_adapter_isolated_2")
    assert sys.path.count(parent) == 1
    assert sys.path.count(lib_dir) == 1

    for exc_type in (RuntimeError, KeyError, OSError):
        with patch.object(Path, "home", side_effect=exc_type("no home")):
            mod = _load_adapter(f"pi_adapter_nohome_{exc_type.__name__}")
            assert hasattr(mod, "ROOT")
            assert mod.ROOT is None
            with patch.dict(os.environ, {}, clear=False):
                os.environ.pop("PI_CODING_AGENT_DIR", None)
                os.environ.pop("PI_CODING_AGENT_SESSION_DIR", None)
                assert list(mod.sessions()) == []


@pytest.mark.parametrize(
    "bad_key",
    [
        None,
        123,
        b"pi:/tmp/s.jsonl",
        "",
        "pi:relative.jsonl",
        "omp:/tmp/s.jsonl",
        "pi:/tmp/a\x00b.jsonl",
        "pi:/tmp/a\nb.jsonl",
        "pi:/tmp/a\rb.jsonl",
        "pi:/tmp/a\x1b[31mb.jsonl",
        "pi:/tmp/a\x7fb.jsonl",
        "pi:/tmp/a\x9bb.jsonl",
        "pi:/tmp/a\u202eb.jsonl",
        "pi:/tmp/a\u200bb.jsonl",
        "pi:/tmp/a\ud800b.jsonl",
    ],
)
def test_resume_rejects_invalid_keys(bad_key):
    assert pi.RESUME(bad_key, "/ignored") == ""


def test_resume_valid_key():
    assert pi.RESUME("pi:/tmp/my dir/s.jsonl", "/other") == "pi --session '/tmp/my dir/s.jsonl'"


@pytest.mark.parametrize(
    "bad_path",
    [None, 42, b"/tmp/x.jsonl", "", "/tmp/bad\x00.jsonl", Path("/tmp/bad\x00.jsonl")],
)
def test_read_rejects_invalid_paths(bad_path):
    with pytest.raises(ValueError, match="invalid Pi session path"):
        pi._read(bad_path)


def test_read_preserves_transcript_and_handles_edge_types(tmp_path):
    secret_like = _join("gh", "p_", "a" * 24)
    log = tmp_path / "s.jsonl"
    raw_lines = [
        "",
        json.dumps({"type": "session", "id": "abc", "cwd": "/work"}),
        json.dumps({"type": "session", "cwd": 123}),
        json.dumps({"type": "session_info", "name": "First Title"}),
        json.dumps({"type": "session_info", "name": 99}),
        json.dumps({"type": "session_info", "name": "   "}),
        json.dumps({"type": "message", "message": "not-a-dict"}),
        json.dumps({"type": "message", "message": {"role": 5, "content": "skip"}}),
        json.dumps({"type": "message", "message": {"role": "tool", "content": "skip"}}),
        json.dumps({"type": "message", "message": {"role": "user", "content": 77}}),
        json.dumps({
            "type": "message",
            "message": {
                "role": "user",
                "content": [
                    "not-a-block",
                    {"type": "thinking", "text": "hidden"},
                    {"type": "text", "text": 123},
                    {"type": "text", "text": f"kept verbatim {secret_like}"},
                ],
            },
        }),
        json.dumps({"type": "message", "message": {"role": "assistant", "content": "reply ok"}}),
        json.dumps({"type": 123, "extra": "ignored"}),
    ]
    log.write_text("\n".join(raw_lines) + "\n", encoding="utf-8")
    cwd, title, messages = pi._read(log)
    assert cwd == "/work"
    assert title.startswith("kept verbatim ")
    assert messages == [
        ("user", f"kept verbatim {secret_like}"),
        ("assistant", "reply ok"),
    ]


def test_read_handles_recursion_non_dict_and_sanitizes_errors(tmp_path):
    deep = tmp_path / "deep.jsonl"
    deep.write_text("[" * 5000 + "]" * 5000 + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="invalid Pi session record|not a JSON object"):
        pi._read(deep)

    rec = tmp_path / "rec.jsonl"
    rec.write_text('{"type":"session"}\n', encoding="utf-8")
    with patch.object(pi.json, "loads", side_effect=RecursionError("max depth")):
        with pytest.raises(ValueError, match="invalid Pi session record"):
            pi._read(rec)

    nondict = tmp_path / "nondict.jsonl"
    nondict.write_text("42\n", encoding="utf-8")
    with pytest.raises(ValueError, match="not a JSON object"):
        pi._read(nondict)

    tok = _join("gh", "p_", "b" * 24)
    bad_dir = tmp_path / f"dir_{tok}"
    bad_dir.mkdir()
    bad_file = bad_dir / "bad.jsonl"
    bad_file.write_text("{unfinished\n", encoding="utf-8")
    with pytest.raises(ValueError) as exc_info:
        pi._read(bad_file)
    assert tok not in str(exc_info.value)
    assert "[REDACTED]" in str(exc_info.value)


def test_read_enforces_transcript_bounds(tmp_path, monkeypatch):
    log = tmp_path / "bounded.jsonl"

    monkeypatch.setattr(pi, "TRANSCRIPT_RECORDS", 2)
    _write_session(log, "s1", [
        {"type": "session", "id": "s1"},
        {"type": "message", "message": {"role": "user", "content": "one"}},
        {"type": "message", "message": {"role": "user", "content": "two"}},
    ])
    with pytest.raises(ValueError, match="record or byte budget"):
        pi._read(log)

    monkeypatch.setattr(pi, "TRANSCRIPT_RECORDS", 100_000)
    monkeypatch.setattr(pi, "MESSAGE_CHARS", 10)
    _write_session(log, "s2", [
        {"type": "message", "message": {"role": "user", "content": "a" * 11}},
    ])
    with pytest.raises(ValueError, match="message character budget"):
        pi._read(log)

    monkeypatch.setattr(pi, "MESSAGE_CHARS", 256 * 1024)
    monkeypatch.setattr(pi, "TRANSCRIPT_CHARS", 15)
    _write_session(log, "s3", [
        {"type": "message", "message": {"role": "user", "content": "a" * 10}},
        {"type": "message", "message": {"role": "assistant", "content": "b" * 10}},
    ])
    with pytest.raises(ValueError, match="total character budget"):
        pi._read(log)


def test_sessions_env_validation(tmp_path, monkeypatch):
    monkeypatch.setattr(pi, "ROOT", tmp_path / "absent")
    for var in ("PI_CODING_AGENT_DIR", "PI_CODING_AGENT_SESSION_DIR"):
        with patch.object(os, "environ", {var: "/tmp/bad\x00dir"}):
            with pytest.raises(ValueError, match=var):
                list(pi.sessions())
        with patch.dict(os.environ, {var: "/tmp/bad\x1bdir"}, clear=False):
            with pytest.raises(ValueError, match=var):
                list(pi.sessions())
        with patch.dict(os.environ, {var: "~/custom", "HOME": "   "}, clear=False):
            with pytest.raises(ValueError, match=var):
                list(pi.sessions())
        with patch.dict(os.environ, {var: "~", "HOME": ""}, clear=False):
            with pytest.raises(ValueError, match=var):
                list(pi.sessions())
        with patch.dict(os.environ, {var: "~definitely_no_such_user_9f8e7d/pi"}, clear=False):
            with pytest.raises(ValueError, match=var):
                list(pi.sessions())

    # Unset and empty env vars fall back to ROOT.
    sid = "11111111-1111-4111-8111-111111111111"
    root = tmp_path / "fallback"
    root.mkdir()
    _write_session(root / f"2026-11-08T00-00-00Z_{sid}.jsonl", sid, [
        {"type": "session", "id": sid, "cwd": "/fallback"},
        {"type": "message", "message": {"role": "user", "content": "hello"}},
    ])
    monkeypatch.setattr(pi, "ROOT", root)
    with patch.dict(os.environ, {"PI_CODING_AGENT_DIR": "", "PI_CODING_AGENT_SESSION_DIR": ""}, clear=False):
        got = list(pi.sessions())
        assert len(got) == 1
        assert set(got[0].keys()) == {"key", "sid", "supersedes", "fp", "mtime", "load"}
        assert got[0]["sid"] == sid
        assert got[0]["supersedes"] == [f"pi:{sid}"]


def test_sessions_symlinks_loops_fifo_caps_and_toctou(tmp_path, monkeypatch):
    root = tmp_path / "sessions"
    outside = tmp_path / "outside"
    bucket = root / "proj"
    bucket.mkdir(parents=True)
    outside.mkdir()

    sid_ok = "11111111-1111-4111-8111-111111111111"
    sid_out = "22222222-2222-4222-8222-222222222222"
    sid_top = "33333333-3333-4333-8333-333333333333"
    ok_file = bucket / f"2026-11-08T00-00-00Z_{sid_ok}.jsonl"
    top_file = root / "daily.jsonl"
    out_file = outside / f"2026-11-08T00-00-00Z_{sid_out}.jsonl"
    for target, sid in ((ok_file, sid_ok), (top_file, sid_top), (out_file, sid_out)):
        _write_session(target, sid, [
            {"type": "session", "id": sid, "cwd": "/proj"},
            {"type": "message", "message": {"role": "user", "content": f"msg {sid}"}},
        ])

    # Symlink file and symlink bucket are rejected without creating real symlink loops.
    (bucket / f"2026-11-08T00-00-01Z_{sid_out}.jsonl").symlink_to(out_file)
    (root / "linked_bucket").symlink_to(outside, target_is_directory=True)
    if hasattr(os, "mkfifo"):
        os.mkfifo(bucket / "pipe.jsonl")
        os.mkfifo(bucket / "2026-11-08T00-00-02Z_44444444-4444-4444-8444-444444444444.jsonl")

    monkeypatch.setattr(pi, "ROOT", root)
    with patch.dict(os.environ, {}, clear=False):
        os.environ.pop("PI_CODING_AGENT_DIR", None)
        os.environ.pop("PI_CODING_AGENT_SESSION_DIR", None)
        entries = list(pi.sessions())
        assert {e["sid"] for e in entries} == {sid_ok, sid_top}

        # Deterministic directory-loop guard (seen_dirs) and Python 3.14 ELOOP handling.
        loop_bucket = root / "loop_sim"
        loop_bucket.mkdir()
        _write_session(loop_bucket / f"2026-11-08T00-00-03Z_{sid_out}.jsonl", sid_out, [
            {"type": "session", "id": sid_out, "cwd": "/loop"},
            {"type": "message", "message": {"role": "user", "content": "loop"}},
        ])
        root_st = os.stat(root)
        real_fstat = os.fstat
        loop_st = os.stat(loop_bucket)

        def fake_fstat(fd: int):
            st = real_fstat(fd)
            if (st.st_dev, st.st_ino) == (loop_st.st_dev, loop_st.st_ino):
                return root_st
            return st

        with patch.object(pi.os, "fstat", side_effect=fake_fstat):
            assert {e["sid"] for e in pi.sessions()} == {sid_ok, sid_top}

        # Path.resolve raising ELOOP (Python 3.14) or RuntimeError (<=3.13) is isolated per entry.
        real_resolve = Path.resolve
        for loop_err in (OSError(errno.ELOOP, "Too many levels of symbolic links"), RuntimeError("Symlink loop")):
            def fake_resolve(self: Path, strict: bool = False, _err=loop_err):
                if self.parent == loop_bucket:
                    raise _err
                return real_resolve(self, strict=strict)

            with patch.object(Path, "resolve", fake_resolve):
                assert {e["sid"] for e in pi.sessions()} == {sid_ok, sid_top}

        shutil.rmtree(loop_bucket)

        # Non-dir files must not crowd out real buckets.
        for idx in range(5):
            (root / f"note_{idx}.txt").write_text("x", encoding="utf-8")
        monkeypatch.setattr(pi, "MAX_SCAN_BUCKETS", 1)
        assert {e["sid"] for e in pi.sessions()} == {sid_ok, sid_top}

        # MAX_SCAN_FILES caps scanned JSONL entries cleanly.
        monkeypatch.setattr(pi, "MAX_SCAN_FILES", 1)
        assert len(list(pi.sessions())) == 1
        monkeypatch.setattr(pi, "MAX_SCAN_FILES", 30_000)
        monkeypatch.setattr(pi, "MAX_SCAN_BUCKETS", 4_096)

        # Symlinked root itself is rejected cleanly.
        sym_root = tmp_path / "sym_root"
        sym_root.symlink_to(root, target_is_directory=True)
        monkeypatch.setattr(pi, "ROOT", sym_root)
        assert list(pi.sessions()) == []

        # TOCTOU: swapping bucket with symlink after sessions() raises OSError/ValueError.
        monkeypatch.setattr(pi, "ROOT", root)
        bucket_entry = next(e for e in pi.sessions() if e["sid"] == sid_ok)
        backup = root / "proj_real"
        bucket.rename(backup)
        bucket.symlink_to(outside, target_is_directory=True)
        with pytest.raises((OSError, ValueError)):
            bucket_entry["load"]()
        bucket.unlink()
        backup.rename(bucket)


def test_sanitize_diagnostic_delegates_to_shared_redactor(monkeypatch):
    import ade_diag_redact

    assert pi._shared_sanitize_diagnostic is ade_diag_redact.sanitize_diagnostic
    calls = []

    def fake_shared(value, **kwargs):
        calls.append((value, kwargs))
        return "delegated"

    monkeypatch.setattr(pi, "_shared_sanitize_diagnostic", fake_shared)
    assert pi.sanitize_diagnostic("probe") == "delegated"
    assert calls == [("probe", {"max_len": None, "single_line": True})]


def test_sanitize_diagnostic_integration_and_coercion():
    import ade_diag_redact

    san = pi.sanitize_diagnostic
    sec = _join("aaaa", "1111", "bbbb", "2222")
    sk_proj = _join("s", "k-", "proj-", "a" * 20)
    gh_tok = _join("gh", "p_", "c" * 24)

    ansi_out = san("\x1b[31merr\x1b[0m\u200b\u202e\r\nline2\tline3")
    assert "\x1b" not in ansi_out
    assert "\u200b" not in ansi_out
    assert "\u202e" not in ansi_out
    assert "\n" not in ansi_out and "\r" not in ansi_out
    assert san(ansi_out) == ansi_out

    leak_cases = [
        (_join("cmd ", sk_proj, " tail"), "a" * 16),
        (_join("cmd ", gh_tok, " tail"), "c" * 16),
        (_join("cu", "rl", " -", "u ", "al", "ice:", sec), sec),
        (_join("cu", "rl", " --us", "er=", "al", "ice:", sec), sec),
        (_join("cu", "rl", " -H ", '"Author', "ization: ", "Bea", "rer ", sec, '"'), sec),
        (_join("https://", "al", "ice:", sec, "@example.invalid/x"), sec),
    ]
    for raw, secret in leak_cases:
        out = san(raw)
        assert secret not in out, (raw, out)
        assert out == ade_diag_redact.sanitize_diagnostic(raw, max_len=None, single_line=True)
        assert san(out) == out

    # Coercion and max_len=None (no silent truncation beyond DEFAULT_MAX_LEN).
    assert san(None) == ""
    assert san(b"ok\x1b[31m\xff") == "ok\ufffd"
    assert san(12345) == "12345"
    long_msg = "x" * (ade_diag_redact.DEFAULT_MAX_LEN + 200)
    assert san(long_msg) == long_msg

    # Dynamic error call sites sanitize ANSI and secrets.
    bad_env = _join("~no_such_user/tok", "en=", sec)
    with patch.dict(os.environ, {"PI_CODING_AGENT_DIR": bad_env}, clear=False):
        with pytest.raises(ValueError) as env_exc:
            pi._resolve_env_path("PI_CODING_AGENT_DIR")
    assert "PI_CODING_AGENT_DIR" in str(env_exc.value)
    assert sec not in str(env_exc.value)
    assert "[REDACTED]" in str(env_exc.value)

    class _BadPath:
        def __fspath__(self):
            raise TypeError(_join("\x1b[31m", "tok", "en=", sec))

    with pytest.raises(ValueError) as path_exc:
        pi._read(_BadPath())
    assert "\x1b" not in str(path_exc.value)
    assert sec not in str(path_exc.value)


def test_copied_skill_install_runs_standalone_and_with_skill_everywhere_marker(tmp_path: Path):
    sid = "11111111-1111-4111-8111-111111111111"
    sess_root = tmp_path / "pi_sessions"
    sess_root.mkdir()
    _write_session(sess_root / f"2026-11-08T00-00-00Z_{sid}.jsonl", sid, [
        {"type": "session", "id": sid, "cwd": "/standalone"},
        {"type": "message", "message": {"role": "user", "content": "standalone ok"}},
    ])

    # 1. Completely isolated copy without repo lib/, .skill-everywhere marker, or ADE_ROOT.
    iso_skill = tmp_path / "workflows" / "ade-session-finder"
    shutil.copytree(ADAPTER_PATH.parents[1], iso_skill)
    iso_mod = iso_skill / "adapters" / "pi.py"
    clean_env = {k: v for k, v in os.environ.items() if k != "ADE_ROOT"}
    clean_env["PI_CODING_AGENT_SESSION_DIR"] = str(sess_root)
    iso_probe = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            (
                "import importlib.util; "
                f"sp = importlib.util.spec_from_file_location('pi_iso', {str(iso_mod)!r}); "
                "m = importlib.util.module_from_spec(sp); sp.loader.exec_module(m); "
                "assert m._shared_sanitize_diagnostic is m._fallback_sanitize_diagnostic; "
                "assert m.sanitize_diagnostic(None) == ''; "
                "assert 'pppp9999' not in m.sanitize_diagnostic('https://alice:pppp9999@example.com'); "
                "assert '\\x1b' not in m.sanitize_diagnostic('\\x1b[31merr\\x1b[0m'); "
                "items = list(m.sessions()); "
                "assert len(items) == 1 and items[0]['load']()[0] == '/standalone'; "
                "print('FALLBACK_OK')"
            ),
        ],
        cwd=tmp_path,
        env=clean_env,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert iso_probe.returncode == 0, iso_probe.stderr
    assert "ModuleNotFoundError" not in iso_probe.stderr
    assert "FALLBACK_OK" in iso_probe.stdout

    # 2. Copied install with .skill-everywhere pointing to source skill dir loads shared ade_diag_redact.
    marked_skill = tmp_path / "workflows" / "ade-session-finder-marked"
    shutil.copytree(ADAPTER_PATH.parents[1], marked_skill)
    (marked_skill / ".skill-everywhere").write_text(f"source={ADAPTER_PATH.parents[1]}\n", encoding="utf-8")
    marked_mod = marked_skill / "adapters" / "pi.py"
    marked_probe = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            (
                "import importlib.util; "
                f"sp = importlib.util.spec_from_file_location('pi_m', {str(marked_mod)!r}); "
                "m = importlib.util.module_from_spec(sp); sp.loader.exec_module(m); "
                "assert m._shared_sanitize_diagnostic is not m._fallback_sanitize_diagnostic; "
                "assert 'pppp9999' not in m.sanitize_diagnostic('https://alice:pppp9999@example.com'); "
                "print('SHARED_MARKER_OK')"
            ),
        ],
        cwd=tmp_path,
        env=clean_env,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert marked_probe.returncode == 0, marked_probe.stderr
    assert "SHARED_MARKER_OK" in marked_probe.stdout

    # 3. Copied install without marker but with ADE_ROOT set loads shared ade_diag_redact from ADE_ROOT/lib.
    env_with_root = dict(clean_env)
    env_with_root["ADE_ROOT"] = str(REPO_ROOT)
    ade_root_probe = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            (
                "import importlib.util; "
                f"sp = importlib.util.spec_from_file_location('pi_env', {str(iso_mod)!r}); "
                "m = importlib.util.module_from_spec(sp); sp.loader.exec_module(m); "
                "assert m._shared_sanitize_diagnostic is not m._fallback_sanitize_diagnostic; "
                "assert 'pppp9999' not in m.sanitize_diagnostic('https://alice:pppp9999@example.com'); "
                "print('SHARED_ENV_OK')"
            ),
        ],
        cwd=tmp_path,
        env=env_with_root,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert ade_root_probe.returncode == 0, ade_root_probe.stderr
    assert "SHARED_ENV_OK" in ade_root_probe.stdout

    # 4. Symlink to in-repo adapter resolves checkout lib/ade_diag_redact.py cleanly under -I.
    link_path = tmp_path / "pi_link.py"
    link_path.symlink_to(ADAPTER_PATH)
    link_probe = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            (
                "import importlib.util; "
                f"sp = importlib.util.spec_from_file_location('pi_lnk', {str(link_path)!r}); "
                "m = importlib.util.module_from_spec(sp); sp.loader.exec_module(m); "
                "assert m._shared_sanitize_diagnostic is not m._fallback_sanitize_diagnostic; "
                "print('SYMLINK_OK')"
            ),
        ],
        cwd=tmp_path,
        env=clean_env,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert link_probe.returncode == 0, link_probe.stderr
    assert "SYMLINK_OK" in link_probe.stdout
