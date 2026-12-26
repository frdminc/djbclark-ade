"""bin/ade-lint, language python (lib/ade_lint/lang_python.py): workflow command sanitization on ruff output.

No network. ruff is a stand-in script handed to `core.find_tool` by its path.
The process's PATH is never changed (docs/code-review.md rule 2).
"""
from __future__ import annotations

import importlib.machinery
import importlib.util
import io
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

from ade_lint import core, lang_python  # noqa: E402 - needs the sys.path line above

GIT = shutil.which("git")
FIND_TOOL = core.find_tool
FAKE_NAMES = ("ruff", "uvx")


def _load():
    loader = importlib.machinery.SourceFileLoader("ade_lint_cli", str(ROOT / "bin" / "ade-lint"))
    spec = importlib.util.spec_from_loader("ade_lint_cli", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def _lint(argv: list[str]) -> int:
    return _load().main(["--lang", "python", *argv])


def _git(repo: Path, *args: str) -> None:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    subprocess.run([GIT, "-C", str(repo), *args], check=True, capture_output=True, env=env)


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    (repo / "app.py").write_text("import os\n")
    _git(repo, "add", "-A")
    return repo


def _script(path: Path, body: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\n" + body)
    path.chmod(0o755)
    return path


@pytest.fixture
def tools(tmp_path, monkeypatch):
    for name in core.GIT_LOCATION_VARS:
        monkeypatch.delenv(name, raising=False)
    d = tmp_path / "tools"
    log = tmp_path / "ruff.log"
    d.mkdir()

    def find(name: str, avoid: Path) -> str | None:
        if name not in FAKE_NAMES:
            return FIND_TOOL(name, avoid)
        return str(d / name) if (d / name).is_file() else None

    monkeypatch.setattr(core, "find_tool", find)
    monkeypatch.setenv("FAKE_LOG", str(log))

    class Tools:
        directory = d

        @staticmethod
        def calls() -> list[str]:
            if not log.exists():
                return []
            return log.read_text().splitlines()

    return Tools


def test_clean_helpers_neutralize_controls_legacy_and_leading_commands():
    assert lang_python._clean_line("::error::forged") == ":?:error::forged"
    assert lang_python._clean_line("  ::add-mask::secret") == "  :?:add-mask::secret"
    assert lang_python._clean_line("\t::error::tab") == "?::error::tab"
    assert lang_python._clean_line("##[error]forged") == "#?[error]forged"
    assert lang_python._clean_line("\x1b[31mred\x1b[0m") == "?[31mred?[0m"
    assert lang_python._clean_line("Foo::bar") == "Foo::bar"
    assert lang_python._clean_line("") == ""
    assert lang_python._clean_multiline(
        "::error::a\r::set-env::X=1\n\n  ::add-mask::s\n##[error]c\nFoo::bar"
    ) == ":?:error::a\n:?:set-env::X=1\n\n  :?:add-mask::s\n#?[error]c\nFoo::bar"
    assert lang_python._clean_multiline("") == ""


def test_emit_cleaned_preserves_blank_lines_and_replaces_invalid_utf8():
    buf = io.StringIO()
    lang_python._emit_cleaned(b"app.py:1:1: F401\n\n::error::bad\n\xff\n", buf)
    assert buf.getvalue() == "app.py:1:1: F401\n\n:?:error::bad\n\ufffd\n"


@pytest.mark.parametrize(("rc", "want"), [(0, core.CLEAN), (1, core.FINDINGS), (2, core.FAILED)])
def test_ruff_output_neutralizes_workflow_commands(tmp_path, tools, capsys, rc, want):
    repo = _repo(tmp_path)
    payload = (
        "app.py:1:1: F401 `os` imported but unused\\n"
        "\\n"
        "::error::forged\\n"
        "  ::add-mask::secret\\n"
        "##[error]boom\\n"
        "\\033[31mred\\033[0m\\n"
        "a\\r::set-env::FOO=bar\\n"
        "Foo::bar\\n"
    )
    _script(
        tools.directory / "ruff",
        'case "$*" in *--version) exit 0;; esac\n'
        f"printf '{payload}'\n"
        f"printf '{payload}' >&2\n"
        f"exit {rc}\n",
    )
    assert _lint(["--repo", str(repo)]) == want
    captured = capsys.readouterr()
    for text in (captured.out, captured.err):
        lines = text.splitlines()
        assert "app.py:1:1: F401 `os` imported but unused" in lines
        assert "" in lines
        assert ":?:error::forged" in lines
        assert "  :?:add-mask::secret" in lines
        assert "#?[error]boom" in lines
        assert "?[31mred?[0m" in lines
        assert "a" in lines
        assert ":?:set-env::FOO=bar" in lines
        assert "Foo::bar" in lines
        assert "\r" not in text and "\x1b" not in text and "##[" not in text
        assert all(not line.lstrip().startswith("::") for line in lines)
    if rc == 2:
        assert "ruff could not check (exit 2)" in captured.err


def test_ruff_version_stderr_neutralizes_workflow_commands(tmp_path, tools, capsys):
    repo = _repo(tmp_path)
    _script(
        tools.directory / "ruff",
        'case "$*" in *--version) '
        'printf "::error::probe\\r::set-env::X=1\\n  ::add-mask::s\\n##[error]bad\\n\\033[31mred\\n" >&2; '
        'exit 1;; esac\n'
        'printf "check-ran\\n" >> "$FAKE_LOG"\n'
        "exit 0\n",
    )
    assert _lint(["--repo", str(repo)]) == core.NO_TOOL
    assert tools.calls() == []
    err = capsys.readouterr().err
    lines = err.splitlines()
    assert ":?:error::probe" in lines
    assert ":?:set-env::X=1" in lines
    assert "  :?:add-mask::s" in lines
    assert "#?[error]bad" in lines
    assert "?[31mred" in lines
    assert "\r" not in err and "\x1b" not in err and "##[" not in err
    assert all(not line.lstrip().startswith("::") for line in lines)
