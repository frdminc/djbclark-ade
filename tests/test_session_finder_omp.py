"""Unit and security-hardening tests for skills/session-finder/adapters/omp.py."""
from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
from types import SimpleNamespace

import pytest

ADAPTER_PATH = Path(__file__).resolve().parents[1] / "skills/session-finder/adapters/omp.py"


def _join(*parts: str) -> str:
    return "".join(parts)


def _load_omp(module_name: str = "omp_adapter_under_test"):
    spec = importlib.util.spec_from_file_location(module_name, ADAPTER_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


omp = _load_omp()


def _write_jsonl(path: Path, records: list[dict | bytes]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    chunks = []
    for rec in records:
        if isinstance(rec, bytes):
            chunks.append(rec)
        else:
            chunks.append((json.dumps(rec) + "\n").encode("utf-8"))
    path.write_bytes(b"".join(chunks))
    return path


def test_sys_path_insertion_is_idempotent():
    shared = str(ADAPTER_PATH.resolve().parent.parent)
    lib_dir = str(ADAPTER_PATH.resolve().parents[3] / "lib")
    before_shared = sys.path.count(shared)
    before_lib = sys.path.count(lib_dir)
    _load_omp("omp_reload_check_1")
    _load_omp("omp_reload_check_2")
    assert sys.path.count(shared) == before_shared
    assert sys.path.count(lib_dir) == before_lib


def test_default_config_fallback_when_home_fails(monkeypatch):
    def boom():
        raise RuntimeError("home unavailable")

    monkeypatch.setattr(Path, "home", staticmethod(boom))
    fallback = omp._default_config()
    assert fallback.is_absolute()
    assert fallback.name == ".omp"
    assert isinstance(omp.CONFIG, Path)
    assert isinstance(omp.ROOT, Path)


def test_resume_contract_and_validation(tmp_path, monkeypatch):
    root = tmp_path / "agent" / "sessions"
    root.mkdir(parents=True)
    monkeypatch.setattr(omp, "ROOT", root)
    sid = "11111111-1111-4111-8111-111111111111"
    canonical = root / "proj" / f"2026-11-03T15-25-31-559Z_{sid}.jsonl"
    assert omp.RESUME(f"omp:{canonical}", "/unused") == f"omp --resume={sid}"

    profile_file = tmp_path / "profiles" / "work" / "agent" / "sessions" / "proj" / f"2026-11-03T15-25-31-559Z_{sid}.jsonl"
    assert omp.RESUME(f"omp:{profile_file}", "/unused") == f"omp --resume={profile_file}"

    noncanonical = root / "proj" / "daily.jsonl"
    assert omp.RESUME(f"omp:{noncanonical}", "/unused") == f"omp --resume={noncanonical}"

    for bad in (
        None,
        123,
        b"omp:/a",
        "",
        "pi:/a",
        f"omp:{canonical}\x00",
        f"omp:{canonical}\n",
        f"omp:{canonical}\ud800",
        f"omp:{canonical}\x9b",
        f"omp:{canonical}\u200b",
        f"omp:{canonical}\u202e",
        f"omp:{canonical}\u2066",
        f"omp:{canonical}\u061c",
        f"omp:{canonical}\u2028",
        f"omp:{canonical}\u2029",
    ):
        assert omp.RESUME(bad, "/unused") == ""

    def bad_resolve(self):
        raise OSError("resolve failed")

    monkeypatch.setattr(Path, "resolve", bad_resolve)
    assert omp.RESUME(f"omp:{canonical}", "/unused") == f"omp --resume={canonical}"


def test_read_preserves_content_and_validates_bounds_and_structure(tmp_path, monkeypatch):
    fake_tok = _join("gh", "p_", "a" * 24)
    log = _write_jsonl(
        tmp_path / "proj" / "s.jsonl",
        [
            {"type": "title", "title": "  My Title  "},
            {"type": "session", "id": "sid-1", "cwd": "/work"},
            {"type": "message", "message": {"role": "user", "content": [{"type": "text", "text": f"keep {fake_tok}"}, {"type": "thinking", "text": "skip"}]}},
            {"type": "message", "message": {"role": "assistant", "content": "ok"}},
            {"type": "message", "message": {"role": "assistant", "content": "assistant reply"}},
        ],
    )
    cwd, title, msgs = omp._read(log)
    assert cwd == "/work"
    assert title == "My Title"
    assert msgs == [("user", f"keep {fake_tok}"), ("assistant", "assistant reply")]

    # Fallback title from first user message when no title record.
    no_title = _write_jsonl(
        tmp_path / "proj" / "notitle.jsonl",
        [{"type": "message", "message": {"role": "user", "content": "hello   world from user"}}],
    )
    assert omp._read(no_title)[1] == "hello world from user"

    # Invalid paths.
    for bad_path in (None, 123, b"/tmp/x", "", "/tmp/bad\x00.jsonl", ".", ".."):
        with pytest.raises(ValueError):
            omp._read(bad_path)

    # Non-dict, non-str type, non-finite constant, invalid UTF-8, recursion error.
    for payload in (
        b"7\n",
        b'{"type": 123}\n',
        b'{"type": "message", "val": NaN}\n',
        b'{"type": "message", "val": Infinity}\n',
        b'{"type": "message", "text": "bad\xff"}\n',
        b"[" * 2500 + b"]" * 2500 + b"\n",
    ):
        bad = tmp_path / "proj" / "bad.jsonl"
        bad.write_bytes(payload)
        with pytest.raises(ValueError):
            omp._read(bad)

    # Diagnostic sanitization inside error message (no raw ANSI or secret leak).
    err_tok = _join("ZQXERR", "1234567890abcdef")
    bad_diag = tmp_path / "proj" / "bad_diag.jsonl"
    bad_diag.write_bytes(b'{"unfinished":\x1b[31m' + err_tok.encode() + b"\n")
    with pytest.raises(ValueError) as exc_info:
        omp._read(bad_diag)
    assert "\x1b" not in str(exc_info.value)

    # Bounds enforcement.
    with monkeypatch.context() as mp:
        mp.setattr(omp, "TRANSCRIPT_RECORDS", 2)
        with pytest.raises(ValueError, match="record or byte budget"):
            omp._read(log)
    with monkeypatch.context() as mp:
        mp.setattr(omp, "MESSAGE_CHARS", 8)
        with pytest.raises(ValueError, match="character budget"):
            omp._read(log)
    with monkeypatch.context() as mp:
        mp.setattr(omp, "TRANSCRIPT_CHARS", 10)
        with pytest.raises(ValueError, match="indexed text budget"):
            omp._read(log)
    with monkeypatch.context() as mp:
        mp.setattr(omp, "RECORD_BYTES", 20)
        with pytest.raises(ValueError, match="record or byte budget"):
            omp._read(log)
    with monkeypatch.context() as mp:
        mp.setattr(omp, "TRANSCRIPT_BYTES", 20)
        with pytest.raises(ValueError, match="byte budget"):
            omp._read(log)

    # Symlink file and symlink parent rejected.
    sym_file = tmp_path / "proj" / "sym.jsonl"
    sym_file.symlink_to(log)
    with pytest.raises(OSError):
        omp._read(sym_file)
    sym_dir = tmp_path / "sym_proj"
    sym_dir.symlink_to(tmp_path / "proj", target_is_directory=True)
    with pytest.raises(OSError):
        omp._read(sym_dir / "s.jsonl")

    if hasattr(os, "mkfifo"):
        fifo = tmp_path / "proj" / "pipe.jsonl"
        os.mkfifo(fifo)
        assert not stat.S_ISREG(fifo.lstat().st_mode)
        with pytest.raises(OSError):
            omp._read(fifo)


def test_stores_and_sessions_security_schema_caps_and_dedup(tmp_path, monkeypatch):
    config = tmp_path / ".omp"
    default_root = config / "agent" / "sessions"
    prof_a = config / "profiles" / "alpha" / "agent" / "sessions"
    prof_b = config / "profiles" / "beta" / "agent" / "sessions"
    outside = tmp_path / "outside"
    outside.mkdir()
    outside_log = _write_jsonl(outside / "2026-11-03T15-25-31-559Z_out.jsonl", [{"type": "session", "id": "out"}])

    monkeypatch.setattr(omp, "CONFIG", config)
    monkeypatch.setattr(omp, "ROOT", default_root)

    sid1 = "11111111-1111-4111-8111-111111111111"
    sid2 = "22222222-2222-4222-8222-222222222222"
    canon = _write_jsonl(
        default_root / "proj1" / f"2026-11-03T15-25-31-559Z_{sid1}.jsonl",
        [{"type": "message", "message": {"role": "user", "content": "default session message"}}],
    )
    noncanon = _write_jsonl(
        prof_a / "proj2" / "daily.jsonl",
        [
            {"type": "title", "title": "Daily"},
            {"type": "session", "id": sid2, "cwd": "/daily"},
            {"type": "message", "message": {"role": "user", "content": "daily profile message"}},
        ],
    )
    _write_jsonl(
        prof_b / "proj3" / f"2026-11-03T15-25-31-559Z_{sid1}.jsonl",
        [{"type": "message", "message": {"role": "user", "content": "beta session message"}}],
    )

    # Symlinked profile, symlinked agent, symlinked sessions, symlinked bucket, symlinked file, dir named .jsonl, FIFO.
    (config / "profiles" / "symprof").symlink_to(outside, target_is_directory=True)
    (config / "profiles" / "symagent").mkdir(parents=True)
    (config / "profiles" / "symagent" / "agent").symlink_to(outside, target_is_directory=True)
    (config / "profiles" / "symsess" / "agent").mkdir(parents=True)
    (config / "profiles" / "symsess" / "agent" / "sessions").symlink_to(outside, target_is_directory=True)
    (default_root / "symbucket").symlink_to(outside, target_is_directory=True)
    (default_root / "proj1" / "2026-11-03T15-25-31-559Z_symfile.jsonl").symlink_to(outside_log)
    (default_root / "proj1" / "2026-11-03T15-25-31-559Z_dirfile.jsonl").mkdir()
    if hasattr(os, "mkfifo"):
        os.mkfifo(default_root / "proj1" / "2026-11-03T15-25-31-559Z_fifo.jsonl")

    stores = omp._stores()
    assert stores == [default_root, prof_a, prof_b]

    rows = list(omp.sessions())
    assert len(rows) == 3
    for row in rows:
        assert set(row.keys()) == {"key", "sid", "supersedes", "fp", "mtime", "load"}
        assert callable(row["load"])

    by_key = {row["key"]: row for row in rows}
    canon_row = by_key[f"omp:{canon.resolve()}"]
    assert canon_row["sid"] == sid1
    assert canon_row["supersedes"] == [f"omp:{sid1}"]
    assert canon_row["load"]()[2] == [("user", "default session message")]

    noncanon_row = by_key[f"omp:{noncanon.resolve()}"]
    assert noncanon_row["sid"] == sid2
    assert noncanon_row["supersedes"] == [f"omp:{sid2}", ("omp:daily", "daily")]

    # Deduplication across overlapping stores.
    monkeypatch.setattr(omp, "_stores", lambda: [default_root, default_root])
    assert len(list(omp.sessions())) == 1

    # Caps enforcement.
    monkeypatch.undo()
    monkeypatch.setattr(omp, "CONFIG", config)
    monkeypatch.setattr(omp, "ROOT", default_root)
    with monkeypatch.context() as mp:
        mp.setattr(omp, "MAX_PROFILES", 1)
        assert len(omp._stores()) <= 2
    with monkeypatch.context() as mp:
        mp.setattr(omp, "MAX_TOTAL_FILES", 1)
        assert len(list(omp.sessions())) <= 1
    with monkeypatch.context() as mp:
        mp.setattr(omp, "MAX_FILES_PER_BUCKET", 0)
        assert list(omp.sessions()) == []
    with monkeypatch.context() as mp:
        mp.setattr(omp, "MAX_BUCKETS_PER_STORE", 0)
        assert list(omp.sessions()) == []


def test_live_among_validation_isolation_and_strict_json(monkeypatch):
    calls = []

    def fail_if_called(*args, **kwargs):
        calls.append((args, kwargs))
        raise AssertionError("subprocess.run should not be called")

    monkeypatch.setattr(subprocess, "run", fail_if_called)
    for bad_input in ("sid1", b"sid1", bytearray(b"sid1"), memoryview(b"sid1"), {"sid1": 1}, None, 42):
        assert omp.live_among(bad_input) == (set(), set())
    assert calls == []

    # Invalid IDs with NUL/control/lone surrogate are isolated as unknown so valid batch succeeds.
    seen_calls = []

    def fake_ok(cmd, **kwargs):
        seen_calls.append((cmd, kwargs))
        ids = cmd[cmd.index("--") + 1:]
        return SimpleNamespace(returncode=0, stdout=json.dumps({"held": [ids[0]], "unknown": [ids[-1], "unsolicited"]}))

    monkeypatch.setattr(subprocess, "run", fake_ok)
    valid_ids = [f"s{i}" for i in range(199)]
    bad_ids = [
        "bad\x00id",
        "bad\nid",
        "bad\x1bid",
        "bad\ud800id",
        "bad\u200bid",
        "bad\u202eid",
        "bad\u2066id",
        "bad\u061cid",
        "bad\u2028id",
        "bad\u2029id",
    ]
    held, unknown = omp.live_among([*valid_ids, *bad_ids, {"unhashable": 1}, "", 99, valid_ids[0]])
    assert len(seen_calls) == 1
    cmd, kwargs = seen_calls[0]
    assert cmd[cmd.index("--") + 1:] == valid_ids
    assert kwargs["encoding"] == "utf-8"
    assert kwargs["errors"] == "replace"
    assert kwargs["check"] is False
    assert kwargs["stdin"] is subprocess.DEVNULL
    assert held == {"s0"}
    assert unknown == {"s198", *bad_ids}

    # Fail-closed on nonzero exit, oversized stdout, non-str stdout, non-finite JSON, non-dict, bad lists, errors.
    bad_responses = [
        SimpleNamespace(returncode=1, stdout='{"held":["a"],"unknown":[]}'),
        SimpleNamespace(returncode=0, stdout="x" * (omp.MAX_LEASE_STDOUT_BYTES + 1)),
        SimpleNamespace(returncode=0, stdout=None),
        SimpleNamespace(returncode=0, stdout='{"held":[NaN],"unknown":[]}'),
        SimpleNamespace(returncode=0, stdout='{"held":[Infinity],"unknown":[]}'),
        SimpleNamespace(returncode=0, stdout="[]"),
        SimpleNamespace(returncode=0, stdout='"text"'),
        SimpleNamespace(returncode=0, stdout="null"),
        SimpleNamespace(returncode=0, stdout='{"held":"a","unknown":[]}'),
        SimpleNamespace(returncode=0, stdout='{"held":[1],"unknown":[]}'),
        SimpleNamespace(returncode=0, stdout='{"held":[]}'),
    ]
    for resp in bad_responses:
        monkeypatch.setattr(subprocess, "run", lambda *a, r=resp, **kw: r)
        assert omp.live_among(["a", "b"]) == (set(), {"a", "b"})

    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **kw: (_ for _ in ()).throw(subprocess.TimeoutExpired(["omp"], 10)),
    )
    assert omp.live_among(["a"]) == (set(), {"a"})

    # Held takes precedence over unknown if both appear.
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **kw: SimpleNamespace(returncode=0, stdout='{"held":["a"],"unknown":["a","b"]}'),
    )
    assert omp.live_among(["a", "b"]) == ({"a"}, {"b"})


def test_text_incremental_message_char_bounding():
    cases = [
        [{"type": "text", "text": "  hello  "}],
        [{"type": "text", "text": "   "}, {"type": "text", "text": "  abc  "}, {"type": "text", "text": "   "}],
        [{"type": "text", "text": "a"}, {"type": "text", "text": ""}, {"type": "text", "text": "b"}],
        [{"type": "text", "text": "a"}, {"type": "text", "text": " "}, {"type": "text", "text": "b"}],
        [{"type": "text", "text": "  a  "}, {"type": "text", "text": "  b  "}],
        [{"type": "text", "text": "  "}, {"type": "text", "text": ""}],
    ]
    for blocks in cases:
        expected = "\n".join(b["text"] for b in blocks).strip()
        assert omp._text(blocks, 100) == expected

    # Leading/trailing whitespace blocks must not falsely trip the stripped budget.
    padded = [{"type": "text", "text": " " * 40}, {"type": "text", "text": "ok"}, {"type": "text", "text": " " * 40}]
    assert omp._text(padded, 2) == "ok"
    assert omp._text([{"type": "text", "text": "abc"}, {"type": "text", "text": "def"}], 7) == "abc\ndef"
    with pytest.raises(ValueError, match="character budget"):
        omp._text([{"type": "text", "text": "abc"}, {"type": "text", "text": "def"}], 6)
    with pytest.raises(ValueError, match="character budget"):
        omp._text("x" * 9, 8)
    # Must stop on early budget overflow rather than accepting oversized block lists.
    with pytest.raises(ValueError, match="character budget"):
        omp._text([{"type": "text", "text": "a" * 50} for _ in range(100)], 200)


def test_sanitize_diagnostic_delegates_to_shared_redactor(monkeypatch):
    import ade_diag_redact

    assert omp._shared_sanitize_diagnostic is ade_diag_redact.sanitize_diagnostic
    calls = []

    def fake_shared(value, **kwargs):
        calls.append((value, kwargs))
        return "delegated"

    monkeypatch.setattr(omp, "_shared_sanitize_diagnostic", fake_shared)
    assert omp.sanitize_diagnostic("probe") == "delegated"
    assert calls == [("probe", {"max_len": None, "single_line": True})]


def test_sanitize_diagnostic_redacts_and_preserves_contract():
    import ade_diag_redact

    san = omp.sanitize_diagnostic
    sec = _join("s3cr", "3tZ9", "xQ7m", "K2p")
    mac_hex = _join("0123", "4567", "89ab", "cdef") * 3
    sk_proj = _join("s", "k-", "proj-", "a" * 20)
    sk_plain = _join("s", "k-", "B" * 24)
    hook_tok = _join("x9y8", "z7w6")

    ansi_out = san("\x1b[31merr\x1b[0m\u200b\r\nline2\tline3")
    assert "\x1b" not in ansi_out
    assert "\u200b" not in ansi_out
    assert "\n" not in ansi_out and "\r" not in ansi_out
    assert san(ansi_out) == ansi_out

    leak_cases = [
        (_join("cmd ", sk_proj, " tail"), "a" * 16),
        (_join("curl", " -u ", "al", "ice:", sec), sec),
        (_join("curl", " -H ", '"Author', "ization: ", "Bearer ", sec, '"'), sec),
        (_join("Private-", "MAC: ", mac_hex), mac_hex),
        (_join("https://", "al", "ice:", sec, "@example.invalid/x"), sec),
        (_join("https://hooks.sl", "ack.com/", "services/", "T123", "/B456/", hook_tok), hook_tok),
    ]
    for inp, marker in leak_cases:
        out = san(inp)
        assert marker not in out, (inp, out)
        assert out == ade_diag_redact.sanitize_diagnostic(inp, max_len=None, single_line=True)
        assert san(out) == out

    # Coercion and max_len=None (no silent truncation beyond DEFAULT_MAX_LEN).
    assert san(None) == ""
    assert san(b"ok\x1b[31m\xff") == "ok\ufffd"
    assert san(12345) == "12345"
    long_msg = "x" * (ade_diag_redact.DEFAULT_MAX_LEN + 200)
    assert san(long_msg) == long_msg

    # Dynamic error call sites sanitize ANSI and secrets.
    with pytest.raises(ValueError) as nonfinite_exc:
        omp._reject_nonfinite(_join("\x1b[31m", sk_plain))
    assert "\x1b" not in str(nonfinite_exc.value)
    assert "B" * 16 not in str(nonfinite_exc.value)

    class _BadPath:
        def __fspath__(self):
            raise TypeError(_join("\x1b[31m", "tok", "en=", sec))

    with pytest.raises(ValueError) as path_exc:
        omp._validate_path(_BadPath())
    assert "\x1b" not in str(path_exc.value)
    assert sec not in str(path_exc.value)
