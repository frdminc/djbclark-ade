"""Unit and hardening tests for skills/dialogue/scripts/cite_transcript.py."""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import stat
import subprocess
import sys
from pathlib import Path
from unittest import mock

import pytest

SCRIPT_PATH = Path(__file__).resolve().parents[1] / "skills" / "dialogue" / "scripts" / "cite_transcript.py"


def _join(*parts: str) -> str:
    return "".join(parts)


def _load_module(name: str = "cite_transcript_mod"):
    spec = importlib.util.spec_from_file_location(name, SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


CT = _load_module()

RED = "[REDACTED]"
SCH = _join("ht", "tps://")
FAKE_USER = _join("alice", "acct")
FAKE_HOST = _join("example", ".invalid")
FAKE_SECRET = _join("synth", "Val_", "987654", "xyz")
PW_KEY = _join("pass", "word")
DB_PW_KEY = _join("data", "base_", PW_KEY)
PEM_START = _join("-----", "BEG", "IN ", "PRI", "VATE ", "KEY-----")
PEM_END = _join("-----", "E", "ND ", "PRI", "VATE ", "KEY-----")
PPK_HDR_3 = _join("PuTTY-User-", "Key-File-3: ", "ssh-ed25519")
PPK_PRIV_LINES = _join("Private-", "Lines")
PPK_PRIV_MAC = _join("Private-", "MAC")
PPK_PRIV_HASH = _join("Private-", "Hash")
HDR_AUTH = _join("Author", "ization")
BEARER_WORD = _join("Bea", "rer")
SYNTH_SLACK_WH = _join("/ser", "vices/", "T12345678", "/", "B87654321", "/", "tokVal9988")
SYNTH_GHP = _join("gh", "p_", "A1b2C3d4E5f6G7h8I9j0K1")
SYNTH_SK = _join("s", "k-", "proj-", "AbCdEfGhIjKlMnOpQrStUv12")
CLI_TOOL = _join("cu", "rl ")
CLI_U = _join("-", "u")
CLI_BEARER_FLAG = _join("--oauth2-", "bearer")


def _write_evidence(path: Path, rows: list[dict]) -> None:
    content = "\n".join(json.dumps(r) for r in rows) + "\n"
    path.write_text(content, encoding="utf-8")


def test_python_310_ast_and_stdlib_only():
    source = SCRIPT_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(SCRIPT_PATH), feature_version=(3, 10))
    assert tree is not None
    # Guard against production assert statements.
    assert not any(isinstance(node, ast.Assert) for node in ast.walk(tree))


def test_convert_report_and_idempotency(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    evidence = tmp_path / "evidence.jsonl"
    transcript = tmp_path / "transcript.md"
    _write_evidence(
        evidence,
        [
            {"id": "E0001", "claim": "First claim", "title": "Paper A", "locator": "p.1", "url": SCH + FAKE_HOST + "/1"},
            {"id": "E0002", "claim": "Second claim", "title": "Paper B", "locator": "p.2", "url": SCH + FAKE_HOST + "/2"},
            {"id": "E0003", "claim": "Third claim", "title": "Paper C", "locator": "p.3", "url": SCH + FAKE_HOST + "/3"},
        ],
    )
    transcript.write_text(
        "Intro [E0002] [E0001] middle <sup>[9](#E0003)</sup> tail [E0002][E0003].\n\n"
        "## Citation footnotes\n\n"
        '1. <a id="E0003"></a>E0003 — stale\n',
        encoding="utf-8",
    )

    with pytest.raises(SystemExit) as exc1:
        CT.main([str(transcript), str(evidence)])
    assert exc1.value.code == 0
    out1 = capsys.readouterr().out
    assert "token_check=PASS" in out1
    assert "wrote=" in out1
    assert "targets=5 (acceptance: targets > 0)" in out1

    mode = stat.S_IMODE(transcript.stat().st_mode)
    assert mode == 0o600
    assert not list(tmp_path.glob(".cite_transcript.*.tmp"))

    after = transcript.read_text(encoding="utf-8")
    assert "<sup>[1](#E0002) [2](#E0001)</sup>" in after
    assert "<sup>[3](#E0003)</sup>" in after
    assert "<sup>[1](#E0002) [3](#E0003)</sup>" in after
    assert after.count("## Citation footnotes") == 1

    # Also verify comma+space run conversion preserves existing convert() behavior.
    cs_out, cs_stats = CT.convert("A [E0001], [E0002].\n", CT.load_rows(evidence))
    assert cs_stats["markers_converted"] == 2
    assert "<sup>[1](#E0001) [2](#E0002)</sup>" in cs_out

    # Second run is idempotent and leaves file unchanged.
    with pytest.raises(SystemExit) as exc2:
        CT.main([str(transcript), str(evidence)])
    assert exc2.value.code == 0
    out2 = capsys.readouterr().out
    assert "unchanged" in out2
    assert transcript.read_text(encoding="utf-8") == after


def test_allow_empty_and_unknown_marker(tmp_path: Path):
    evidence = tmp_path / "evidence.jsonl"
    transcript = tmp_path / "transcript.md"
    _write_evidence(evidence, [{"id": "E0001", "claim": "One"}])
    transcript.write_text("Nothing cited here.\n", encoding="utf-8")

    with pytest.raises(SystemExit) as exc_fail:
        CT.main([str(transcript), str(evidence)])
    assert exc_fail.value.code == 2

    with pytest.raises(SystemExit) as exc_ok:
        CT.main([str(transcript), str(evidence), "--allow-empty"])
    assert exc_ok.value.code == 0

    transcript.write_text("Missing [E9999] marker.\n", encoding="utf-8")
    after, stats = CT.convert(transcript.read_text(encoding="utf-8"), CT.load_rows(evidence))
    assert stats["unknown_ids"] == ["E9999"]
    assert stats["markers_left"] == 1
    assert "[E9999]" in after


def test_subprocess_isolated_mode_zero_resource_warning(tmp_path: Path):
    evidence = tmp_path / "evidence.jsonl"
    transcript = tmp_path / "transcript.md"
    _write_evidence(evidence, [{"id": "E0010", "claim": "Ok"}])
    transcript.write_text("Check [E0010].\n", encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, "-I", "-W", "error::ResourceWarning", str(SCRIPT_PATH), str(transcript), str(evidence)],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert proc.returncode == 0
    assert "ResourceWarning" not in proc.stderr
    assert "targets=1" in proc.stdout


def test_safe_io_rejects_symlinks_dirs_fifos_and_bounds(tmp_path: Path):
    real_file = tmp_path / "real.jsonl"
    _write_evidence(real_file, [{"id": "E0001"}])
    sym = tmp_path / "sym.jsonl"
    sym.symlink_to(real_file)

    with pytest.raises(OSError):
        CT.load_rows(sym)

    with pytest.raises(OSError):
        CT._safe_read_bytes(tmp_path, max_bytes=1024, label="dir")

    fifo = tmp_path / "pipe.jsonl"
    os.mkfifo(fifo)
    with pytest.raises(OSError):
        CT.load_rows(fifo)

    with pytest.raises(OSError):
        CT._safe_read_bytes(real_file, max_bytes=2, label="tiny")

    target = tmp_path / "out.md"
    with pytest.raises(OSError):
        CT._atomic_write_text(target, "x" * 20, max_bytes=5)
    assert not target.exists()
    assert not list(tmp_path.glob(".cite_transcript.*.tmp"))

    # Atomic write refuses to replace an existing symlink target.
    sym_out = tmp_path / "sym_out.md"
    sym_out.symlink_to(real_file)
    with pytest.raises(OSError):
        CT._atomic_write_text(sym_out, "hello", max_bytes=1024)
    assert not list(tmp_path.glob(".cite_transcript.*.tmp"))


def test_strict_json_guards(tmp_path: Path):
    bad_cases = [
        '{"id": "E0001", "id": "E0002"}',
        '{"id": "E0001", "nested": {"a": 1, "a": 2}}',
        '{"id": "E0001", "n": ' + ("9" * (CT.MAX_JSON_INT_DIGITS + 1)) + "}",
        '{"id": "E0001", "f": 1e500}',
        '{"id": "E0001", "f": NaN}',
        '{"id": "E0001", "f": Infinity}',
        '{"id": "E0001", "deep": ' + ("[" * (CT.MAX_JSON_DEPTH + 2)) + ("]" * (CT.MAX_JSON_DEPTH + 2)) + "}",
        '{"id": "E0001", "\\ud800": 1}',
        '{"id": true}',
        '{"id": 123}',
        '{"id": "E0001\\u0000"}',
        '{"id": "E0001\\u202e"}',
        '["not-an-object"]',
    ]
    for idx, line in enumerate(bad_cases):
        ev = tmp_path / f"bad_{idx}.jsonl"
        ev.write_text(line + "\n", encoding="utf-8")
        with pytest.raises(CT.InputValidationError):
            CT.load_rows(ev)

    # Oversized line cap and line count cap.
    big_line = tmp_path / "big_line.jsonl"
    big_line.write_text('{"id":"E0001","claim":"' + ("a" * (CT.MAX_JSON_LINE_BYTES + 10)) + '"}\n', encoding="utf-8")
    with pytest.raises(CT.InputValidationError):
        CT.load_rows(big_line)

    many_lines = tmp_path / "many.jsonl"
    many_lines.write_text("\n" * (CT.MAX_EVIDENCE_LINES + 1), encoding="utf-8")
    with pytest.raises(CT.InputValidationError):
        CT.load_rows(many_lines)

    # U+2028 inside a JSON string must not split the JSONL line.
    u2028 = tmp_path / "u2028.jsonl"
    u2028.write_text('{"id": "E0001", "claim": "a\u2028b"}\n', encoding="utf-8")
    loaded = CT.load_rows(u2028)
    assert loaded["E0001"]["claim"] == "a\u2028b"

    # RecursionError from json.loads is converted cleanly to InputValidationError.
    with mock.patch.object(CT.json, "loads", side_effect=RecursionError("too deep")):
        with pytest.raises(CT.InputValidationError):
            CT._parse_json_object('{"id": "E0001"}', line_no=1)

    # Reject bool for strict int in footnote() and guard huge cite numbers.
    with pytest.raises(CT.InputValidationError):
        CT.footnote(True, "E0001", {"claim": "c"})
    huge = "9" * (CT.MAX_CITE_NUM_DIGITS + 5)
    assert CT._cite_num_str(huge) == huge
    with pytest.raises(CT.InputValidationError):
        CT.report(f"<sup>[{huge}](#E0001)</sup>\n\n## Citation footnotes\n\n", {})


def test_input_path_home_truncation_and_interrupt(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    # validate_home checks chars, UTF-8 byte length, controls, bidi, and surrogates.
    assert CT.validate_home("/valid/path") == "/valid/path"
    for bad in ("", "a" * (CT.MAX_HOME_LEN + 1), "é" * 2049, "/a\x00b", "/a\x1bb", "/a\x9bb", "/a\u202eb", "/a\ud800b", "/a\udfffb"):
        with pytest.raises(CT.InputValidationError):
            CT.validate_home(bad)

    for bad_path in ("", ".", "..", "a\x00b", "a\u2066b", "a\ud800b", "é" * 2049):
        with pytest.raises(CT.InputValidationError):
            CT.validate_path_arg(bad_path, label="transcript")

    with pytest.raises(CT.InputValidationError):
        CT.convert("bad\x00text", {})
    with pytest.raises(CT.InputValidationError):
        CT.convert("bad\ud800text", {})

    # Non-splitting UTF-8 truncation and avoiding clipped [REDACTED prefix via shared sanitizer.
    assert CT.sanitize_diagnostic("abécd", max_bytes=2) == "ab"
    assert CT.sanitize_diagnostic("abécd", max_bytes=3) == "..."
    assert CT.sanitize_diagnostic("abécd", max_bytes=5) == "ab..."
    truncated = CT.sanitize_diagnostic("abécdx", max_bytes=6)
    assert truncated == "ab..."
    assert len(truncated.encode("utf-8")) <= 6
    assert CT.sanitize_diagnostic("err " + RED, max_bytes=10) == "err ..."

    # KeyboardInterrupt exits 130.
    with mock.patch.object(CT, "load_rows", side_effect=KeyboardInterrupt):
        with pytest.raises(SystemExit) as exc_kb:
            CT.main([str(tmp_path / "t.md"), str(tmp_path / "e.jsonl")])
        assert exc_kb.value.code == 130

    # Diagnostics on invalid JSON / paths scrub ANSI and secrets.
    bad_ev = tmp_path / "bad.jsonl"
    bad_ev.write_text('{"id": "E0001", "k": ' + SYNTH_GHP + "\n", encoding="utf-8")
    with pytest.raises(SystemExit) as exc_bad:
        CT.main([str(tmp_path / "t.md"), str(bad_ev)])
    assert exc_bad.value.code == 1
    err = capsys.readouterr().err
    assert "\x1b" not in err
    assert SYNTH_GHP not in err

    bad_arg = _join("bad\x1b[31m", SYNTH_GHP, ".md")
    with pytest.raises(SystemExit) as exc_arg:
        CT.main([bad_arg, str(bad_ev)])
    assert exc_arg.value.code == 1
    err_arg = capsys.readouterr().err
    assert "\x1b" not in err_arg
    assert SYNTH_GHP not in err_arg


def test_sanitize_diagnostic_delegates_to_shared_redactor(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    assert CT.MAX_ERROR_BYTES == 512

    with mock.patch.object(CT, "_shared_sanitize_diagnostic", wraps=CT._shared_sanitize_diagnostic) as spy:
        sample = _join("err ", SYNTH_GHP)
        assert RED in CT.sanitize_diagnostic(sample)
        spy.assert_called_once_with(sample, max_len=None, max_bytes=CT.MAX_ERROR_BYTES, single_line=False)

    with mock.patch.object(CT, "_shared_sanitize_diagnostic", wraps=CT._shared_sanitize_diagnostic) as spy:
        long_text = "x" * 600
        assert CT.sanitize_diagnostic(long_text, max_bytes=None, single_line=True) == long_text
        spy.assert_called_once_with(long_text, max_len=None, max_bytes=None, single_line=True)

    with mock.patch.object(CT, "_shared_sanitize_diagnostic", wraps=CT._shared_sanitize_diagnostic) as spy:
        raw_bytes = _join("to", "ken=", FAKE_SECRET).encode("utf-8")
        out_bytes = CT.sanitize_diagnostic(raw_bytes)
        assert FAKE_SECRET not in out_bytes
        assert RED in out_bytes
        spy.assert_called_once_with(raw_bytes, max_len=None, max_bytes=CT.MAX_ERROR_BYTES, single_line=False)

    with mock.patch.object(CT, "sanitize_diagnostic", wraps=CT.sanitize_diagnostic) as spy:
        with pytest.raises(SystemExit) as exc_err:
            CT.main([str(tmp_path / "missing.md"), str(tmp_path / "missing.jsonl")])
        assert exc_err.value.code == 1
        assert spy.call_count == 1
        assert spy.call_args.kwargs == {"max_bytes": CT.MAX_ERROR_BYTES, "single_line": True}
        assert "cite_transcript: error:" in capsys.readouterr().err


def test_sanitize_diagnostic_integration_and_idempotency():
    cases: list[tuple[str, list[str]]] = [
        (_join("a\x1b[31m\x1b]0;title\x07\u202e\x00\ud800", "b"), ["\x1b", "\u202e", "\x00", "\ud800"]),
        (_join(PEM_START, "\nMIIB_FAKE_BODY\n", PEM_END), ["MIIB_FAKE_BODY", PEM_START]),
        (
            _join(PPK_HDR_3, "\n", PPK_PRIV_LINES, ": 1\nFAKE_PPK_DATA\n", PPK_PRIV_MAC, ": ", "ab" * 16),
            ["FAKE_PPK_DATA", "ab" * 16],
        ),
        (
            _join(PPK_PRIV_HASH, ": ", "cd" * 16),
            ["cd" * 16],
        ),
        (_join(SCH, FAKE_USER, ":", FAKE_SECRET, "@", FAKE_HOST, "/p"), [FAKE_USER, FAKE_SECRET]),
        (_join(HDR_AUTH, ": ", BEARER_WORD, " ", FAKE_SECRET), [FAKE_SECRET]),
        (_join(CLI_TOOL, CLI_U, " ", FAKE_USER, ":", FAKE_SECRET, " ", SCH, FAKE_HOST), [FAKE_SECRET]),
        (_join(CLI_TOOL, CLI_BEARER_FLAG, " ", FAKE_SECRET), [FAKE_SECRET]),
        (_join("hook ", SYNTH_SLACK_WH), ["tokVal9988"]),
        (_join("tok ", SYNTH_GHP, " ", SYNTH_SK), [SYNTH_GHP, SYNTH_SK]),
        (_join(DB_PW_KEY, "=", FAKE_SECRET), [FAKE_SECRET]),
    ]
    for raw, forbidden in cases:
        cleaned = CT.sanitize_diagnostic(raw, single_line=True)
        for item in forbidden:
            assert item not in cleaned
        assert CT.sanitize_diagnostic(cleaned, single_line=True) == cleaned


def test_isolated_symlink_and_idempotent_sys_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    before_count = sys.path.count(CT._LIB_DIR)
    assert before_count >= 1
    try:
        _load_module("cite_transcript_reload_check")
        assert sys.path.count(CT._LIB_DIR) == before_count
    finally:
        sys.modules.pop("cite_transcript_reload_check", None)

    monkeypatch.setattr(sys, "path", [p for p in sys.path if p != CT._LIB_DIR])
    assert sys.path.count(CT._LIB_DIR) == 0
    try:
        _load_module("cite_transcript_isolated_check_1")
        assert sys.path.count(CT._LIB_DIR) == 1
        _load_module("cite_transcript_isolated_check_2")
        assert sys.path.count(CT._LIB_DIR) == 1
    finally:
        sys.modules.pop("cite_transcript_isolated_check_1", None)
        sys.modules.pop("cite_transcript_isolated_check_2", None)

    link_path = tmp_path / "cite_link.py"
    link_path.symlink_to(SCRIPT_PATH)
    proc = subprocess.run(
        [sys.executable, "-I", "-W", "error::ResourceWarning", str(link_path)],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert proc.returncode != 0
    assert "ModuleNotFoundError" not in proc.stderr
    assert "ade_diag_redact" not in proc.stderr
    assert "ResourceWarning" not in proc.stderr
    assert "cite_transcript.py" in proc.stderr


def test_crlf_transcript_recognizes_existing_footnotes_without_duplicating(tmp_path: Path):
    ev = tmp_path / "ev.jsonl"
    ev.write_text(
        json.dumps({"id": "E0001", "claim": "c", "title": "t", "locator": "l", "url": "https://example.com"}) + "\n",
        encoding="utf-8",
    )
    doc = tmp_path / "t.md"
    initial = "Body [E0001].\n"
    doc.write_text(initial, encoding="utf-8")
    with pytest.raises(SystemExit) as exc1:
        CT.main([str(doc), str(ev)])
    assert exc1.value.code == 0
    converted = doc.read_text(encoding="utf-8")
    assert converted.count("## Citation footnotes") == 1

    # Rewrite with CRLF line endings and rerun: must stay idempotent with exactly one footnote section.
    doc.write_bytes(converted.replace("\n", "\r\n").encode("utf-8"))
    with pytest.raises(SystemExit) as exc2:
        CT.main([str(doc), str(ev)])
    assert exc2.value.code == 0
    after = doc.read_text(encoding="utf-8")
    assert "\r" not in after
    assert after.count("## Citation footnotes") == 1


def test_copied_skill_install_runs_standalone_and_with_skill_everywhere_marker(tmp_path: Path):
    import shutil

    # 1. Completely isolated copy without repo lib/ or .skill-everywhere marker.
    iso_skill = tmp_path / "workflows" / "ade-dialogue"
    shutil.copytree(SCRIPT_PATH.parents[1], iso_skill)
    ev = tmp_path / "ev.jsonl"
    ev.write_text(
        json.dumps({"id": "E0001", "claim": "c", "title": "t", "locator": "l", "url": "https://example.com"}) + "\n",
        encoding="utf-8",
    )
    doc = tmp_path / "doc.md"
    doc.write_text("Hello [E0001].\n", encoding="utf-8")
    iso_script = iso_skill / "scripts" / "cite_transcript.py"
    proc = subprocess.run(
        [sys.executable, "-I", str(iso_script), str(doc), str(ev)],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "ModuleNotFoundError" not in proc.stderr
    assert "## Citation footnotes" in doc.read_text(encoding="utf-8")

    # 2. Copied install with .skill-everywhere pointing to source skill dir loads shared ade_diag_redact.
    marked_skill = tmp_path / "workflows" / "ade-dialogue-marked"
    shutil.copytree(SCRIPT_PATH.parents[1], marked_skill)
    (marked_skill / ".skill-everywhere").write_text(f"source={SCRIPT_PATH.parents[1]}\n", encoding="utf-8")
    marked_mod = marked_skill / "scripts" / "cite_transcript.py"
    probe = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            (
                "import importlib.util, sys; "
                f"sp = importlib.util.spec_from_file_location('ct_m', {str(marked_mod)!r}); "
                "m = importlib.util.module_from_spec(sp); sp.loader.exec_module(m); "
                "assert m._shared_sanitize_diagnostic is not m._fallback_sanitize_diagnostic; "
                "assert 'pppp9999' not in m.sanitize_diagnostic('https://alice:pppp9999@example.com'); "
                "print('SHARED_OK')"
            ),
        ],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert probe.returncode == 0, probe.stderr
    assert "SHARED_OK" in probe.stdout
