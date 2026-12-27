"""Unit, security, idempotency, and standalone-fallback tests for skills/session-finder/jsonl_session.py."""
from __future__ import annotations

import ast
import builtins
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

import pytest

MODULE_PATH = Path(__file__).resolve().parents[1] / "skills/session-finder/jsonl_session.py"
REPO_ROOT = Path(__file__).resolve().parents[1]
REPO_LIB = (REPO_ROOT / "lib").resolve()

_SPEC = importlib.util.spec_from_file_location("jsonl_session_under_test", MODULE_PATH)
assert _SPEC is not None and _SPEC.loader is not None
js = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(js)


def _join(*parts: str) -> str:
    return "".join(parts)


_RED = _join("[", "REDACT", "ED]")
_HTTPS = _join("ht", "tps", "://")
_PW_WORD = _join("pass", "word")
_TOK_WORD = _join("tok", "en")
_API_KEY_WORD = _join("api", "_key")
_AUTH_HDR = _join("Authori", "zation")
_BEARER = _join("Bea", "rer")
_PPK_HDR = _join("Pu", "TTY-User-", "Key-File-2:")
_PPK_PRIV = _join("Private-", "Lines:")
_PPK_MAC = _join("Private-", "MAC:")
_PEM_BEG = _join("-" * 5, "BEG", "IN RSA ", "PRIV", "ATE K", "EY", "-" * 5)
_PEM_END = _join("-" * 5, "E", "ND RSA ", "PRIV", "ATE K", "EY", "-" * 5)
_TOOL = _join("cu", "rl")
_FL_U = _join("-", "u")
_FL_USER = _join("--", "us", "er")


def _check_idem(func, raw: str) -> str:
    once = func(raw)
    twice = func(once)
    assert twice == once, f"non-idempotent:\n  raw={raw!r}\n  1st={once!r}\n  2nd={twice!r}"
    return once


def _load_isolated(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    marker_source: str | Path | None = None,
    symlink_marker: bool = False,
    ade_root: str | Path | None = None,
):
    skill_dir = tmp_path / "skills" / "session-finder"
    skill_dir.mkdir(parents=True, exist_ok=True)
    copy_path = skill_dir / "jsonl_session.py"
    shutil.copy2(MODULE_PATH, copy_path)
    if marker_source is not None:
        marker = skill_dir / ".skill-everywhere"
        if symlink_marker:
            real_marker = tmp_path / "real-marker"
            real_marker.write_text(f"source={marker_source}\n", encoding="utf-8")
            marker.symlink_to(real_marker)
        else:
            marker.write_text(f"source={marker_source}\n", encoding="utf-8")
    with monkeypatch.context() as mp:
        if ade_root is None:
            mp.delenv("ADE_ROOT", raising=False)
        else:
            mp.setenv("ADE_ROOT", str(ade_root))

        mp.setattr(sys, "path", [p for p in sys.path if Path(p or ".").resolve() != REPO_LIB])
        mp.delitem(sys.modules, "ade_diag_redact", raising=False)
        real_import = builtins.__import__
        if marker_source is None and ade_root is None:
            def _block_shared(name, globals=None, locals=None, fromlist=(), level=0):
                if name == "ade_diag_redact":
                    raise ImportError("blocked for isolated fallback test")
                return real_import(name, globals, locals, fromlist, level)

            mp.setattr(builtins, "__import__", _block_shared)

        mod_name = f"jsonl_session_isolated_{abs(hash(str(copy_path)))}"
        spec = importlib.util.spec_from_file_location(mod_name, copy_path)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod


def test_python310_ast_and_public_api():
    src = MODULE_PATH.read_text(encoding="utf-8")
    tree = ast.parse(src, feature_version=(3, 10))
    assert any(
        isinstance(node, ast.ImportFrom) and node.module == "__future__"
        for node in tree.body
    )
    assert hasattr(js, "STAMP") and hasattr(js, "SID") and hasattr(js, "HEADER_MAX")
    assert callable(js.open_regular)
    assert callable(js.records)
    assert callable(js.header_id)
    assert callable(js.native_sid)


def test_open_regular_flags_and_rejections(tmp_path):
    regular = tmp_path / "ok.jsonl"
    regular.write_text("{}\n", encoding="utf-8")
    with js.open_regular(regular) as fh:
        assert fh.read() == b"{}\n"
        if hasattr(os, "O_CLOEXEC"):
            assert os.get_inheritable(fh.fileno()) is False

    dir_fd = os.open(tmp_path, os.O_RDONLY)
    try:
        with js.open_regular("ok.jsonl", dir_fd=dir_fd) as fh:
            assert fh.read() == b"{}\n"
    finally:
        os.close(dir_fd)

    link = tmp_path / "link.jsonl"
    link.symlink_to(regular)
    with pytest.raises(OSError):
        with js.open_regular(link):
            pass

    fifo = tmp_path / "pipe.jsonl"
    os.mkfifo(fifo)
    start = time.perf_counter()
    with pytest.raises(OSError):
        with js.open_regular(fifo):
            pass
    assert time.perf_counter() - start < 1.0

    with pytest.raises(OSError):
        with js.open_regular(tmp_path):
            pass

    with pytest.raises(TypeError):
        with js.open_regular(regular, dir_fd=True):
            pass
    with pytest.raises(ValueError):
        with js.open_regular(regular, dir_fd=-1):
            pass


def test_records_strict_jsonl_guards(tmp_path):
    good = tmp_path / "good.jsonl"
    good.write_text('\n{"type":"session","id":"s1"}\n   \n{"n":1,"f":1.5}\n', encoding="utf-8")
    assert list(js.records(good)) == [{"type": "session", "id": "s1"}, {"n": 1, "f": 1.5}]

    non_obj = tmp_path / "arr.jsonl"
    non_obj.write_text("[1,2,3]\n", encoding="utf-8")
    with pytest.raises(ValueError, match="not a JSON object"):
        list(js.records(non_obj))

    bad_utf8 = tmp_path / "utf8.jsonl"
    bad_utf8.write_bytes(b'{"a":"\xff"}\n')
    with pytest.raises(UnicodeDecodeError):
        list(js.records(bad_utf8))

    big_line = tmp_path / "big_line.jsonl"
    big_line.write_text(json.dumps({"k": "x" * 200}) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="record exceeds byte limit"):
        list(js.records(big_line, max_line_bytes=64))

    big_file = tmp_path / "big_file.jsonl"
    big_file.write_text('{"a":1}\n{"b":2}\n{"c":3}\n', encoding="utf-8")
    with pytest.raises(ValueError, match="file exceeds byte limit"):
        list(js.records(big_file, max_file_bytes=16))

    many = tmp_path / "many.jsonl"
    many.write_text('{"a":1}\n{"a":2}\n{"a":3}\n', encoding="utf-8")
    with pytest.raises(ValueError, match="record limit"):
        list(js.records(many, max_records=2))

    # parse_int digit cap (works on Python 3.10+ without set_int_max_str_digits)
    ok_int = tmp_path / "ok_int.jsonl"
    ok_int.write_text('{"n":' + "9" * js.INT_DIGITS_MAX + "}\n", encoding="utf-8")
    assert len(list(js.records(ok_int))) == 1

    bad_int = tmp_path / "bad_int.jsonl"
    bad_int.write_text('{"n":' + "9" * (js.INT_DIGITS_MAX + 1) + "}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="digit limit"):
        list(js.records(bad_int))

    bad_neg_int = tmp_path / "bad_neg_int.jsonl"
    bad_neg_int.write_text('{"n":-' + "9" * (js.INT_DIGITS_MAX + 1) + "}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="digit limit"):
        list(js.records(bad_neg_int))

    huge_int = tmp_path / "huge_int.jsonl"
    huge_int.write_text('{"n":' + "1" * 10000 + "}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="digit limit"):
        list(js.records(huge_int))

    # Non-finite floats and non-standard JSON constants
    inf_float = tmp_path / "inf.jsonl"
    inf_float.write_text('{"n":1e999}\n', encoding="utf-8")
    with pytest.raises(ValueError, match="not finite"):
        list(js.records(inf_float))

    for const in ("NaN", "Infinity", "-Infinity"):
        cf = tmp_path / f"{const}.jsonl"
        cf.write_text('{"n":' + const + "}\n", encoding="utf-8")
        with pytest.raises(ValueError, match="non-standard JSON constant"):
            list(js.records(cf))

    # Duplicate keys rejected by default, optional opt-out works
    dup = tmp_path / "dup.jsonl"
    dup.write_text('{"a":1,"a":2}\n', encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate JSON object key"):
        list(js.records(dup))
    assert list(js.records(dup, reject_duplicate_keys=False)) == [{"a": 2}]

    # Deep nesting -> ValueError (never leaks RecursionError)
    deep = tmp_path / "deep.jsonl"
    deep.write_text("[" * 5000 + "]" * 5000 + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="nesting depth"):
        list(js.records(deep))

    # Reject bool for int parameters and non-bool for reject_duplicate_keys
    with pytest.raises(TypeError):
        list(js.records(good, max_line_bytes=True))
    with pytest.raises(TypeError):
        list(js.records(good, max_file_bytes=False))
    with pytest.raises(TypeError):
        list(js.records(good, max_records=True))
    with pytest.raises(TypeError):
        list(js.records(good, reject_duplicate_keys=1))


def test_records_and_header_id_universal_newlines_preserve_unicode_seps(tmp_path):
    payload = (
        '{"type":"title","text":"a\u2028b\u2029c\u0085d"}\r'
        '{"type":"session","id":"uni-1"}\r\n'
        '{"type":"msg","text":"end"}\n'
    )
    mixed = tmp_path / "mixed.jsonl"
    mixed.write_bytes(payload.encode("utf-8"))
    assert list(js.records(mixed)) == [
        {"type": "title", "text": "a\u2028b\u2029c\u0085d"},
        {"type": "session", "id": "uni-1"},
        {"type": "msg", "text": "end"},
    ]
    assert js.header_id(mixed, lines=1) == ""
    assert js.header_id(mixed, lines=2) == "uni-1"

    # CR-only records respect per-record byte limits cleanly
    cr_only = tmp_path / "cr_only.jsonl"
    cr_only.write_bytes(b'{"a":1}\r{"b":2}\r')
    assert list(js.records(cr_only, max_line_bytes=10)) == [{"a": 1}, {"b": 2}]
    with pytest.raises(ValueError, match="record exceeds byte limit"):
        list(js.records(cr_only, max_line_bytes=7))

    # CRLF straddling the 65536-byte internal read chunk keeps exact line boundaries
    prefix = len('{"type":"title","pad":"') + len('"}')
    straddle = tmp_path / "straddle.jsonl"
    straddle.write_bytes(
        (
            '{"type":"title","pad":"' + ("a" * (65_535 - prefix)) + '"}\r\n'
            '{"type":"session","id":"chunk-ok"}\r\n'
        ).encode("utf-8")
    )
    rows = list(js.records(straddle))
    assert len(rows) == 2 and rows[1] == {"type": "session", "id": "chunk-ok"}
    # Line 1 is 65537 bytes (> HEADER_MAX=65536), so header_id must reject it
    assert js.header_id(straddle, lines=2) == ""

    exact_hdr = tmp_path / "exact_hdr.jsonl"
    exact_hdr.write_bytes(
        (
            '{"type":"title","pad":"' + ("a" * (65_534 - prefix)) + '"}\r\n'
            '{"type":"session","id":"exact-ok"}\r\n'
        ).encode("utf-8")
    )
    assert len(list(js.records(exact_hdr))) == 2
    assert js.header_id(exact_hdr, lines=2) == "exact-ok"


def test_header_id_and_native_sid_guards(tmp_path):
    canonical = tmp_path / "2026-11-03T15-25-31-559Z_abc-123.jsonl"
    assert js.native_sid(canonical) == "abc-123"

    # Arabic-Indic digits must not satisfy ASCII STAMP regex
    unicode_stamp = tmp_path / "\u0662\u0660\u0662\u0666-11-03T15-25-31Z_abc.jsonl"
    assert js.native_sid(unicode_stamp) == ""

    # Oversized canonical SID falls back to header_id (absent -> "")
    long_sid = tmp_path / ("2026-11-03T15-25-31Z_" + "a" * (js.SID_MAX + 1) + ".jsonl")
    assert js.native_sid(long_sid) == ""

    # Line-2 header (omp layout)
    noncanon = tmp_path / "daily.jsonl"
    noncanon.write_text(
        json.dumps({"type": "title", "title": "hi"}) + "\n"
        + json.dumps({"type": "session", "id": "sess-42"}) + "\n",
        encoding="utf-8",
    )
    assert js.header_id(noncanon, lines=1) == ""
    assert js.header_id(noncanon, lines=4) == "sess-42"
    assert js.native_sid(noncanon, header_lines=4) == "sess-42"
    assert js.header_id(noncanon, lines=0) == ""

    # Duplicate key header rejected
    dup_hdr = tmp_path / "dup_hdr.jsonl"
    dup_hdr.write_text('{"type":"other","type":"session","id":"evil"}\n', encoding="utf-8")
    assert js.header_id(dup_hdr) == ""

    # Huge int header rejected
    int_hdr = tmp_path / "int_hdr.jsonl"
    int_hdr.write_text('{"type":"session","id":"ok","n":' + "9" * 600 + "}\n", encoding="utf-8")
    assert js.header_id(int_hdr) == ""

    # Oversized header line rejected
    big_hdr = tmp_path / "big_hdr.jsonl"
    big_hdr.write_text('{"type":"session","id":"ok","pad":"' + "x" * js.HEADER_MAX + '"}\n', encoding="utf-8")
    assert js.header_id(big_hdr) == ""

    # Oversized total bytes across multiple header lines rejected
    multi_big = tmp_path / "multi_big.jsonl"
    pad_line = '{"type":"title","pad":"' + "x" * (js.HEADER_MAX - 64) + '"}\n'
    multi_big.write_text(pad_line * 20 + '{"type":"session","id":"late"}\n', encoding="utf-8")
    assert js.header_id(multi_big, lines=25) == ""

    # Reject bool / negative / huge lines
    with pytest.raises(TypeError):
        js.header_id(noncanon, lines=True)
    with pytest.raises(ValueError):
        js.header_id(noncanon, lines=-1)
    with pytest.raises(ValueError):
        js.header_id(noncanon, lines=js.HEADER_LINES_MAX + 1)
    with pytest.raises(TypeError):
        js.native_sid(canonical, header_lines=False)

    # Missing file and symlink return ""
    assert js.header_id(tmp_path / "absent.jsonl") == ""
    link = tmp_path / "hdr_link.jsonl"
    link.symlink_to(noncanon)
    assert js.header_id(link, lines=4) == ""


def test_input_path_env_validation_and_truncation():
    assert js.validate_path("dir/file name-é.jsonl") == "dir/file name-é.jsonl"
    assert js.validate_path(b"dir/file.jsonl") == "dir/file.jsonl"

    with pytest.raises(ValueError):
        js.validate_path("")
    with pytest.raises(ValueError):
        js.validate_path(b"dir/\x00file")
    with pytest.raises(ValueError):
        js.validate_path(b"dir/\xfffile")
    for bad in ("a\x00b", "a\nb", "a\rb", "a\x1bb", "a\x7fb", "a\x9bb", "a\u202eb", "a\u2066b", "a\u200eb", "a\u061cb", "a\u2028b", "a\u2029b", "a\ud800b", "a\udfffb"):
        with pytest.raises(ValueError):
            js.validate_path(bad)
        with pytest.raises(ValueError):
            js.validate_env_value(bad, name="TEST_VAR")

    assert js.validate_env_value("plain-value-é", name="TEST_VAR", max_bytes=32) == "plain-value-é"
    with pytest.raises(TypeError):
        js.validate_env_value(123, name="TEST_VAR")
    with pytest.raises(ValueError):
        js.validate_env_value("x" * 10, name="TEST_VAR", max_bytes=9)
    with pytest.raises(TypeError):
        js.validate_env_value("ok", name="TEST_VAR", max_bytes=True)

    # Non-splitting UTF-8 truncation
    assert js.truncate_utf8("éa", 1) == ""
    assert js.truncate_utf8("éa", 2) == "é"
    assert js.truncate_utf8("é€", 3) == "é"
    assert js.truncate_utf8("a😀b", 4) == "a"
    assert js.truncate_utf8("a😀b", 5) == "a😀"
    assert js.truncate_utf8("ok\ud800end", 32) == "ok?end"
    assert js.truncate_utf8("err " + _RED, 8) == "err "
    with pytest.raises(TypeError):
        js.truncate_utf8("abc", True)
    with pytest.raises(ValueError):
        js.truncate_utf8("abc", -1)


def test_main_cli_and_keyboard_interrupt(tmp_path, monkeypatch, capsys):
    canon = tmp_path / "2026-11-03T15-25-31Z_my-sid.jsonl"
    assert js.main([str(canon)]) == 0
    assert capsys.readouterr().out.strip() == "my-sid"

    assert js.main([str(tmp_path / "missing.jsonl")]) == 1
    assert js.main([]) == 2
    assert js.main([str(canon), "9" * 5000]) == 2
    err = capsys.readouterr().err
    assert "header_lines" in err

    tok = _join("gh", "p_", "aaaa1111bbbb2222cccc3333")

    def boom_err(*_args, **_kwargs):
        raise ValueError(f"bad {tok}")

    monkeypatch.setattr(js, "native_sid", boom_err)
    assert js.main([str(canon)]) == 2
    err = capsys.readouterr().err
    assert tok not in err and _RED in err

    def boom_int(*_args, **_kwargs):
        raise KeyboardInterrupt()

    monkeypatch.setattr(js, "native_sid", boom_int)
    assert js.main([str(canon)]) == 130


def test_sanitize_diagnostic_delegates_to_shared_ade_diag_redact(monkeypatch):
    assert Path(js._shared_sanitize_diagnostic.__code__.co_filename).resolve() == (
        REPO_LIB / "ade_diag_redact.py"
    ).resolve()

    calls = []
    real_shared = js._shared_sanitize_diagnostic

    def _spy(value, *, max_len=None, max_bytes=None, single_line=True):
        calls.append((value, max_len, max_bytes, single_line))
        return real_shared(value, max_len=max_len, max_bytes=max_bytes, single_line=single_line)

    monkeypatch.setattr(js, "_shared_sanitize_diagnostic", _spy)
    assert js.sanitize_diagnostic("plain\nmsg", max_bytes=200) == "plain msg"
    assert calls == [("plain\nmsg", None, 200, True)]

    with pytest.raises(TypeError):
        js.sanitize_diagnostic("ok", max_bytes=True)
    with pytest.raises(ValueError):
        js.sanitize_diagnostic("ok", max_bytes=-1)

    sec = _join("demo", "_val_", "0011")
    gh_val = _join("gh", "p_", "aaaa1111bbbb2222cccc3333")
    sk_val = _join("sk", "-", "aaaa1111bbbb2222cccc3333")
    pem_body = _join("body", "0011", "demo")
    pem = _join(_PEM_BEG, "\n", pem_body, "\n", _PEM_END, "\nafter")
    ppk = _join(_PPK_HDR, " ssh-rsa\r", _PPK_PRIV, " 1\r", "priv0011body\r", _PPK_MAC, " mac0011\r", "after")
    samples = [
        (_join("\x1b[31m", gh_val[:4], "\x1b[0m\u200b", gh_val[4:], "\u202e\ud800"), (gh_val, "\x1b", "\u202e", "\ud800")),
        (pem, (pem_body, _PEM_BEG)),
        (ppk, ("priv0011body", "mac0011")),
        (sk_val, (sk_val,)),
        (_join(_AUTH_HDR, ": ", _BEARER, " ", sec), (sec,)),
        (_join(_TOOL, " ", _FL_U, " user:", sec), (sec,)),
        (_join(_TOOL, " ", _FL_USER, "=user:", sec), (sec,)),
        (_join('{"', _TOK_WORD, '":"', sec, '"}'), (sec,)),
        (_join('{\\"', _API_KEY_WORD, '\\":\\"', sec, '\\"}'), (sec,)),
        (_join(_HTTPS, "user:", sec, "@example.com/p"), (sec,)),
    ]
    for sample, secrets in samples:
        out = _check_idem(js.sanitize_diagnostic, sample)
        for item in secrets:
            assert item not in out, f"leaked {item!r} in {out!r}"
        assert _RED in out

    # Benign prose and URLs stay intact
    assert _check_idem(js.sanitize_diagnostic, "git push -u origin main") == "git push -u origin main"
    assert _check_idem(js.sanitize_diagnostic, "mailto:bob@example.com") == "mailto:bob@example.com"
    assert _check_idem(js.sanitize_diagnostic, "git@github.com:org/repo.git") == "git@github.com:org/repo.git"


def test_standalone_fallback_candidate_resolution_and_isolation(tmp_path, monkeypatch):
    # 1. Isolated copy runs cleanly without lib/ade_diag_redact.py
    iso = _load_isolated(tmp_path / "iso", monkeypatch)
    assert iso._shared_sanitize_diagnostic is iso._fallback_sanitize_diagnostic
    iso_script = tmp_path / "iso" / "skills" / "session-finder" / "jsonl_session.py"
    env = {k: v for k, v in os.environ.items() if k not in ("ADE_ROOT", "PYTHONPATH")}
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import importlib.util; "
                f"s = importlib.util.spec_from_file_location('js', {str(iso_script)!r}); "
                "m = importlib.util.module_from_spec(s); s.loader.exec_module(m); "
                "assert m._shared_sanitize_diagnostic is m._fallback_sanitize_diagnostic; "
                "print('FALLBACK_OK')"
            ),
        ],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    assert "ModuleNotFoundError" not in proc.stderr
    assert "FALLBACK_OK" in proc.stdout

    # 2. Absolute .skill-everywhere marker resolves repo lib/ade_diag_redact.py
    via_marker = _load_isolated(
        tmp_path / "marker_ok", monkeypatch, marker_source=REPO_ROOT / "skills" / "session-finder"
    )
    assert str(REPO_LIB) in [str(Path(p).resolve()) for p in via_marker._candidate_lib_dirs()]
    assert Path(via_marker._shared_sanitize_diagnostic.__code__.co_filename).resolve() == (
        REPO_LIB / "ade_diag_redact.py"
    ).resolve()

    # 3. Relative .skill-everywhere marker is ignored even when a decoy lib/ exists under CWD
    decoy_lib = tmp_path / "decoy-repo" / "lib"
    decoy_lib.mkdir(parents=True)
    (decoy_lib / "ade_diag_redact.py").write_text(
        "def sanitize_diagnostic(value, **_kw): return 'DECOY'\n",
        encoding="utf-8",
    )
    rel_dir = tmp_path / "marker_rel" / "skills" / "session-finder"
    rel_dir.mkdir(parents=True)
    shutil.copy2(MODULE_PATH, rel_dir / "jsonl_session.py")
    (rel_dir / ".skill-everywhere").write_text("source=decoy-repo/skills/session-finder\n", encoding="utf-8")
    rel_proc = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import importlib.util; "
                f"s = importlib.util.spec_from_file_location('js', {str(rel_dir / 'jsonl_session.py')!r}); "
                "m = importlib.util.module_from_spec(s); s.loader.exec_module(m); "
                "assert m._shared_sanitize_diagnostic is m._fallback_sanitize_diagnostic; "
                "assert m.sanitize_diagnostic('ok') != 'DECOY'; "
                "print('REL_SAFE')"
            ),
        ],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    assert "REL_SAFE" in rel_proc.stdout

    # 4. Symlink .skill-everywhere marker is ignored safely
    via_symlink = _load_isolated(
        tmp_path / "marker_sym",
        monkeypatch,
        marker_source=REPO_ROOT / "skills" / "session-finder",
        symlink_marker=True,
    )
    assert via_symlink._shared_sanitize_diagnostic is via_symlink._fallback_sanitize_diagnostic

    # 5. Absolute ADE_ROOT resolves shared redactor; relative ADE_ROOT is ignored
    via_env = _load_isolated(tmp_path / "env_ok", monkeypatch, ade_root=REPO_ROOT)
    assert Path(via_env._shared_sanitize_diagnostic.__code__.co_filename).resolve() == (
        REPO_LIB / "ade_diag_redact.py"
    ).resolve()
    via_rel_env = _load_isolated(tmp_path / "env_rel", monkeypatch, ade_root="decoy-repo")
    assert via_rel_env._shared_sanitize_diagnostic is via_rel_env._fallback_sanitize_diagnostic


def test_standalone_fallback_quoted_unclosed_newline_and_linear_time(tmp_path, monkeypatch):
    iso = _load_isolated(tmp_path / "fb", monkeypatch)
    fb = iso._fallback_sanitize_diagnostic
    assert iso._shared_sanitize_diagnostic is fb

    sec = _join("demo", "_sec_", "0011")
    gh_val = _join("gh", "p_", "aaaa1111bbbb2222cccc3333")
    sk_val = _join("sk", "-", "aaaa1111bbbb2222cccc3333")

    cases = [
        (_join(_BEARER, " '", sec, " part2'"), (sec, "part2"), f"{_BEARER} '{_RED}'"),
        (_join(_BEARER, ' "', sec, ' part2"'), (sec, "part2"), f'{_BEARER} "{_RED}"'),
        (_join(_BEARER, ' \\"', sec, ' part2\\"'), (sec, "part2"), f'{_BEARER} \\"{_RED}\\"'),
        (_join(_BEARER, ' "', sec, " unclosed"), (sec, "unclosed"), f'{_BEARER} "{_RED}"'),
        (_join(_BEARER, " '", sec, " unclosed"), (sec, "unclosed"), f"{_BEARER} '{_RED}'"),
        (_join(_BEARER, ' "', sec, "\nnext"), (sec,), f'{_BEARER} "{_RED}" next'),
        (_join(_BEARER, "\n", sec), (sec,), f"{_BEARER} {_RED}"),
        (_join(_BEARER, " \n", sec), (sec,), f"{_BEARER} {_RED}"),
        (_join(_TOK_WORD, "='", sec, " part2'"), (sec, "part2"), f"{_TOK_WORD}='{_RED}'"),
        (_join('{"', _TOK_WORD, '": "', sec, ' part2"}'), (sec, "part2"), f'{{"{_TOK_WORD}": "{_RED}"}}'),
        (_join('{"', _TOK_WORD, '":\n"', sec, '"}'), (sec,), f'{{"{_TOK_WORD}": "{_RED}"}}'),
        (_join('{"', _TOK_WORD, '"\n:\n"', sec, '"}'), (sec,), f'{{"{_TOK_WORD}" : "{_RED}"}}'),
        (_join(_TOK_WORD, "=\n", sec), (sec,), f"{_TOK_WORD}= {_RED}"),
        (_join('{\\"', _API_KEY_WORD, '\\":\\"', sec, ' part2\\"}'), (sec, "part2"), f'{{\\"{_API_KEY_WORD}\\":\\"{_RED}\\"}}'),
        (_join('{\\"', _TOK_WORD, '\\":\\"', sec, '\\\\\\"', sec, '\\"}'), (sec,), f'{{\\"{_TOK_WORD}\\":\\"{_RED}\\"}}'),
        (_join(_TOK_WORD, '="', sec, " unclosed"), (sec, "unclosed"), f'{_TOK_WORD}="{_RED}"'),
        (_join(_TOK_WORD, "='", sec, " unclosed"), (sec, "unclosed"), f"{_TOK_WORD}='{_RED}'"),
        (_join('\\"', _TOK_WORD, '\\":\\"', sec, " unclosed"), (sec, "unclosed"), f'\\"{_TOK_WORD}\\":\\"{_RED}\\"'),
        (_join(_TOK_WORD, "=", sec), (sec,), f"{_TOK_WORD}={_RED}"),
        (gh_val, (gh_val,), _RED),
        (sk_val, (sk_val,), _RED),
        (_join(_HTTPS, "user:", sec, "@example.com/p"), (sec,), f"{_HTTPS}{_RED}@example.com/p"),
        (_join(_HTTPS, "user:a,b;c(d)@example.com/p"), ("a,b;c(d)",), f"{_HTTPS}{_RED}@example.com/p"),
        ("\x1b]0;t\x07\x1b[31mok\x1b[0m\u202e\x00\ud800", ("\x1b", "\u202e", "\ud800"), "ok"),
    ]
    for sample, secrets, expected in cases:
        out = _check_idem(fb, sample)
        assert out == expected, f"sample={sample!r} -> {out!r} (expected {expected!r})"
        for item in secrets:
            assert item not in out

    # Scheme longer than 16 chars is bounded out and not matched as URL userinfo
    long_scheme = _join("a" * 20, "://user@", "example.com")
    assert fb(long_scheme) == long_scheme

    # Non-splitting max_len / max_bytes truncation and invalid args
    assert fb(f"err {_RED}", max_len=8, single_line=True) == "err ..."
    assert fb(f"err {_RED}", max_bytes=12, single_line=True) == "err ..."
    assert fb("ok", max_len=0) == ""
    assert fb("ok", max_bytes=0) == ""
    with pytest.raises(TypeError):
        fb("ok", max_len=True)
    with pytest.raises(TypeError):
        fb("ok", max_bytes=False)

    # Strictly linear O(N) timings on 50k adversarial payloads
    for label, payload in (
        ("kv_unclosed_many", _join(_API_KEY_WORD, '="') * 2_000),
        ("bearer_unclosed_many", _join(_BEARER, ' "') * 2_000),
        ("alpha_50k", "a" * 50_000),
        ("url_long_host_50k", _join(_HTTPS, "a" * 50_000)),
        ("url_no_at_50k", _join("a" * 25_000, "://", "b" * 25_000)),
        ("url_at_far_50k", _join("a" * 25_000, "://", "b" * 25_000, "@h")),
        ("bs_json_50k", "\\" * 50_000 + _join('"', _PW_WORD, '":"x"')),
        ("json_esc_rep_50k", _join('\\"', _TOK_WORD, '\\":\\"a\\"') * 3_500),
        ("newline_kv_spam", _join(_TOK_WORD, ":\n", "x ") * 5_000),
        ("hdr_crlf_spam", _join("\r\n", _AUTH_HDR, ": a") * 2_500),
    ):
        t0 = time.perf_counter()
        out = fb(payload, max_len=None, single_line=True)
        elapsed = time.perf_counter() - t0
        if elapsed >= 0.2:
            trials = [elapsed]
            for _ in range(2):
                s0 = time.perf_counter()
                out = fb(payload, max_len=None, single_line=True)
                trials.append(time.perf_counter() - s0)
            elapsed = sorted(trials)[1]
        assert elapsed < 0.2, f"fallback {label} took {elapsed:.4f}s (>= 0.2s)"
        assert fb(out, max_len=None, single_line=True) == out
