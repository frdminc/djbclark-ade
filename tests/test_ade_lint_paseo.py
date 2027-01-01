"""The opt-in Paseo check identifies literal sends without evaluating scripts."""
import ast
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
from ade_lint import core, lang_paseo

_CRAFTED_NAMES = [
    "::error title=spoof::a.py",
    "  ::warning::b.sh",
    "##[error]c.py",
    "bad\x1b[31m\x07\u202ed.py",
    "  ::notice\x1b\x07\u202e##[error]e.sh",
]


def _assert_sanitized_line(out: str) -> str:
    lines = out.splitlines()
    assert len(lines) == 1
    line = lines[0]
    assert not line.lstrip().startswith("::")
    assert "##[" not in out
    for ch in ("\x1b", "\x07", "\u202e"):
        assert ch not in out
    return line


@pytest.mark.parametrize("source,kind,expected", [
    ('subprocess.run(["paseo", "send", target, prompt])', "python", core.FINDINGS),
    ('paseo(["send", "--prompt", "--behavior=steer", target])', "python", core.FINDINGS),
    ('argv = paseo + ["agent", "send", "--behavior", "queue", target]', "python", core.CLEAN),
    ('argv = paseo_cmd("send", target, "--behavior=queue")', "python", core.CLEAN),
    ('print("paseo send target message")', "python", core.CLEAN),
    ('paseo send --prompt "mentions --behavior queue" target', "shell", core.FINDINGS),
    ("printf '%s' '$(paseo send target hi)'", "shell", core.CLEAN),
    ('''paseo send --prompt '; please read' target --behavior queue''', "shell", core.CLEAN),
    ('paseo send -- target "--behavior=queue"', "shell", core.FINDINGS),
])
def test_paseo_send_requires_explicit_behavior(tmp_path, source, kind, expected):
    name = "command.py" if kind == "python" else "command.sh"
    (tmp_path / name).write_text(source + "\n", encoding="utf-8")
    assert lang_paseo.check(tmp_path, [name]) == expected


@pytest.mark.parametrize("name", _CRAFTED_NAMES)
def test_paseo_finding_line_sanitizes_filename(tmp_path, capsys, name):
    source = (
        'subprocess.run(["paseo", "send", target, prompt])\n'
        if name.endswith(".py")
        else "paseo send target hi\n"
    )
    (tmp_path / name).write_text(source, encoding="utf-8")
    assert lang_paseo.check(tmp_path, [name]) == core.FINDINGS
    line = _assert_sanitized_line(capsys.readouterr().out)
    assert "Paseo send needs an explicit --behavior" in line
    if name.lstrip().startswith("::"):
        assert line.lstrip().startswith(":?:")
    if "##[" in name:
        assert "#?[" in line


@pytest.mark.parametrize("name", _CRAFTED_NAMES)
def test_paseo_error_line_sanitizes_filename(tmp_path, capsys, name):
    if name.endswith(".py"):
        (tmp_path / name).write_text("def broken(\n", encoding="utf-8")
        expected_error = "SyntaxError"
    else:
        (tmp_path / name).write_bytes(b"\xff\xfe")
        expected_error = "UnicodeDecodeError"
    assert lang_paseo.check(tmp_path, [name]) == core.FAILED
    line = _assert_sanitized_line(capsys.readouterr().out)
    assert f"cannot check Paseo sends ({expected_error})" in line
    if name.lstrip().startswith("::"):
        assert line.lstrip().startswith(":?:")
    if "##[" in name:
        assert "#?[" in line


@pytest.mark.parametrize("source,expected,expected_lineno", [
    ("paseo send target hi \\\n", core.FINDINGS, 1),
    ("echo ok\npaseo send \\\ntarget hi \\", core.FINDINGS, 2),
    ("paseo send target hi --behavior queue \\\n", core.CLEAN, None),
    ("\\\n", core.CLEAN, None),
])
def test_paseo_shell_trailing_continuation_flushed(tmp_path, capsys, source, expected, expected_lineno):
    (tmp_path / "command.sh").write_text(source, encoding="utf-8")
    assert lang_paseo.check(tmp_path, ["command.sh"]) == expected
    out = capsys.readouterr().out
    if expected_lineno is not None:
        assert f"command.sh:{expected_lineno}:" in out
    else:
        assert out == ""


def test_paseo_syntax_error_returns_failed(tmp_path, capsys):
    name = "::error title=syntax::bad.py"
    (tmp_path / name).write_text("def broken(\n", encoding="utf-8")
    assert lang_paseo.check(tmp_path, [name]) == core.FAILED
    line = _assert_sanitized_line(capsys.readouterr().out)
    assert "cannot check Paseo sends (SyntaxError)" in line


def test_paseo_unreadable_file_returns_failed(tmp_path, capsys):
    name = "  ::warning::missing.py"
    assert lang_paseo.check(tmp_path, [name]) == core.FAILED
    line = _assert_sanitized_line(capsys.readouterr().out)
    assert "cannot check Paseo sends (FileNotFoundError)" in line


@pytest.mark.parametrize("exc_type", [RecursionError, ValueError])
def test_paseo_parse_exception_returns_failed(tmp_path, capsys, monkeypatch, exc_type):
    name = "##[error]\x1b\x07\u202e::deep.py"
    (tmp_path / name).write_text("x = 1\n", encoding="utf-8")

    def boom(_source):
        raise exc_type("boom")

    monkeypatch.setattr(ast, "parse", boom)
    assert lang_paseo.check(tmp_path, [name]) == core.FAILED
    line = _assert_sanitized_line(capsys.readouterr().out)
    assert f"cannot check Paseo sends ({exc_type.__name__})" in line
    assert "#?[" in line
