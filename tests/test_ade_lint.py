"""bin/ade-lint: the dispatcher and its python check: target repo, discovery, config selection, result codes, and
that nothing from the target repo runs. Another language gets its own tests/test_ade_lint_<name>.py.

No network. ruff is a stand-in script handed to `core.find_tool` by its path, except in the tests marked real-ruff.
The process's PATH is never changed (docs/code-review.md rule 2).
"""
from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import os
import select
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

from ade_lint import core, lang_python  # noqa: E402 - needs the sys.path line above

GIT = shutil.which("git")
REAL_RUFF = shutil.which("ruff")
DEFAULT = str(lang_python.DEFAULT_CONFIG)
UNUSED = "import os\n"  # F401
MARKER = "ADE_LINT_MARKER_4711"  # stands for the content of a file ade-lint must never show
ORIGINAL_PATH = os.environ.get("PATH", os.defpath)
FIND_TOOL = core.find_tool  # the real lookup, whatever a fixture puts in its place
FAKE_NAMES = ("ruff", "uvx")
CONFIG_FILES = (".ruff.toml", "ruff.toml", "pyproject.toml")  # every file name ruff reads settings from
# Logs `cwd|arg|arg...`; answers `--version`; a `--verbose` run says it checked $FAKE_CHECKED files (default: all it was
# given); any other run exits $FAKE_RC.
FAKE_RUFF = r"""{ printf "%s" "$PWD"; for a in "$@"; do printf "|%s" "$a"; done; printf "\n"; } >> "$FAKE_LOG"
n=0; files=; verbose=
for a in "$@"; do
    [ "$a" = --version ] && exit 0
    [ -n "$files" ] && n=$((n + 1))
    [ "$a" = -- ] && files=1
    [ "$a" = --verbose ] && verbose=1
done
if [ -n "$verbose" ]; then
    echo "[2026-01-01][00:00:00][ruff::commands::check][DEBUG] Checked ${FAKE_CHECKED:-$n} files in: 1ms" >&2
    exit 0
fi
exit "${FAKE_RC:-0}"
"""


def _load():
    loader = importlib.machinery.SourceFileLoader("ade_lint_cli", str(ROOT / "bin" / "ade-lint"))
    spec = importlib.util.spec_from_loader("ade_lint_cli", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def _lint(argv: list[str]) -> int:
    """The command, python only: another language's module must not change what these tests see."""
    return _load().main(["--lang", "python", *argv])


def _git(repo: Path, *args: str) -> None:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}  # no GIT_DIR, GIT_CONFIG_* of the caller
    subprocess.run([GIT, "-C", str(repo), *args], check=True, capture_output=True, env=env)


def test_the_git_helper_ignores_the_git_variables_of_the_caller(tmp_path, monkeypatch):
    monkeypatch.setenv("GIT_DIR", str(tmp_path / "elsewhere"))
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    repo = make_repo(tmp_path / "repo", {"a.py": ""})
    assert (repo / ".git").is_dir() and not (tmp_path / "elsewhere").exists()


def make_repo(path: Path, files: dict[str, str]) -> Path:
    path.mkdir(parents=True)
    _git(path, "init", "-q")
    for rel, text in files.items():
        f = path / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text)
    _git(path, "add", "-A")
    return path


def _script(path: Path, body: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\n" + body)
    path.chmod(0o755)
    return path


def _stand_in(path: Path, body: str) -> Path:
    """A fake ruff that answers `--version` and then does `body`."""
    return _script(path, 'case "$*" in *--version) exit 0;; esac\n' + body)


def _real_lookup(monkeypatch, *entries: str) -> None:
    """The real tool lookup over `entries` followed by the process's own PATH, which itself stays untouched."""
    monkeypatch.setattr(core, "find_tool", FIND_TOOL)
    monkeypatch.setattr(core, "search_path", lambda: os.pathsep.join([*entries, ORIGINAL_PATH]))


@pytest.fixture
def tools(tmp_path, monkeypatch):
    """A directory with a fake ruff that `core.find_tool` hands out by its path (`ruff` and `uvx` come from nowhere
    else); git is looked up for real."""
    for name in core.GIT_LOCATION_VARS:
        monkeypatch.delenv(name, raising=False)
    d = tmp_path / "tools"
    log = tmp_path / "ruff.log"
    _script(d / "ruff", FAKE_RUFF)

    def find(name: str, avoid: Path) -> str | None:
        if name not in FAKE_NAMES:
            return FIND_TOOL(name, avoid)
        return str(d / name) if (d / name).is_file() else None

    monkeypatch.setattr(core, "find_tool", find)
    monkeypatch.setenv("FAKE_LOG", str(log))

    class Tools:
        directory = d

        @staticmethod
        def all_calls() -> list[tuple[str, list[str]]]:
            if not log.exists():
                return []
            rows = [line.split("|") for line in log.read_text().splitlines()]
            return [(row[0], row[1:]) for row in rows]

        @classmethod
        def calls(cls) -> list[tuple[str, list[str]]]:
            """The check runs: without the `--version` question and the `--verbose` count run."""
            return [c for c in cls.all_calls() if not {"--version", "--verbose"} & set(c[1])]

    return Tools


def test_the_tests_leave_the_process_path_alone(tools):
    assert os.environ["PATH"] == ORIGINAL_PATH
    assert "setenv(" + '"PATH"' not in Path(__file__).read_text()


def _files(argv: list[str]) -> list[str]:
    return argv[argv.index("--") + 1:]


# --- target repo -----------------------------------------------------------------------------------

def test_non_repo_target_could_not_run(tmp_path, tools, capsys):
    plain = tmp_path / "plain"
    plain.mkdir()
    (plain / "a.py").write_text(UNUSED)
    assert _lint(["--repo", str(plain)]) == core.FAILED
    assert "git rev-parse" in capsys.readouterr().err
    assert tools.all_calls() == []


@pytest.mark.parametrize("value", ["", "/nonexistent/ade-lint-target"])
def test_empty_or_missing_repo_argument_could_not_run(tools, value):
    assert _lint(["--repo", value]) == core.FAILED
    assert tools.all_calls() == []


def test_default_target_is_the_repo_holding_the_cwd(tmp_path, tools, monkeypatch):
    repo = make_repo(tmp_path / "repo", {"a.py": "x = 1\n", "sub/b.py": "y = 2\n"})
    monkeypatch.chdir(repo / "sub")
    assert _lint([]) == core.CLEAN
    [(cwd, argv)] = tools.calls()
    assert Path(cwd).resolve() == repo.resolve()
    assert _files(argv) == ["a.py", "sub/b.py"]


def test_repo_argument_naming_a_subdirectory_checks_the_whole_repo(tmp_path, tools):
    repo = make_repo(tmp_path / "repo", {"a.py": "x = 1\n", "sub/b.py": "y = 2\n"})
    assert _lint(["--repo", str(repo / "sub")]) == core.CLEAN
    assert _files(tools.calls()[0][1]) == ["a.py", "sub/b.py"]


def test_git_location_variables_do_not_redirect_the_target(tmp_path, tools, monkeypatch):
    repo = make_repo(tmp_path / "repo", {"a.py": "x = 1\n"})
    other = make_repo(tmp_path / "other", {"b.py": "y = 2\n"})
    monkeypatch.setenv("GIT_DIR", str(other / ".git"))
    monkeypatch.setenv("GIT_INDEX_FILE", str(other / ".git" / "index"))
    assert _lint(["--repo", str(repo)]) == core.CLEAN
    assert _files(tools.calls()[0][1]) == ["a.py"]


def test_failing_git_listing_is_not_an_empty_repo(tmp_path, tools):
    repo = make_repo(tmp_path / "repo", {"a.py": "x = 1\n"})
    (repo / ".git" / "index").write_bytes(b"not an index")
    assert _lint(["--repo", str(repo)]) == core.FAILED
    assert tools.all_calls() == []


# --- discovery -------------------------------------------------------------------------------------

def test_list_prints_language_and_file_and_runs_nothing(tmp_path, tools, capsys):
    repo = make_repo(tmp_path / "repo", {
        "a.py": "", "bin/tool": "#!/usr/bin/env python3\n", "bin/shell": "#!/bin/sh\necho python\n", "notes.txt": "x\n",
    })
    (repo / "untracked.py").write_text(UNUSED)
    (repo / "link.py").symlink_to("a.py")
    _git(repo, "add", "link.py")
    assert _lint(["--repo", str(repo), "--list"]) == core.CLEAN
    assert capsys.readouterr().out.splitlines() == ["python\ta.py", "python\tbin/tool"]
    assert tools.all_calls() == []


def test_list_null_ends_each_line_with_nul_so_a_newline_in_a_name_is_safe(tmp_path, tools, capsys):
    repo = make_repo(tmp_path / "repo", {"a.py": "", "odd\nname.py": ""})
    assert _lint(["--repo", str(repo), "--list", "--null"]) == core.CLEAN
    assert capsys.readouterr().out == "python\ta.py\0python\todd\nname.py\0"
    assert tools.all_calls() == []


def test_null_without_list_is_a_usage_error(tmp_path, tools):
    repo = make_repo(tmp_path / "repo", {"a.py": ""})
    with pytest.raises(SystemExit) as exited:
        _lint(["--repo", str(repo), "--null"])
    assert exited.value.code == core.FAILED
    assert tools.all_calls() == []


@pytest.mark.parametrize("weird", ["odd\nname.py", "odd\n::error::spoof.py", "bad\x1b[31m.py", "cr\rname.py"])
def test_list_without_null_refuses_newline_and_control_characters(tmp_path, tools, capsys, weird):
    repo = make_repo(tmp_path / "repo", {"a.py": "", weird: ""})
    assert _lint(["--repo", str(repo), "--list"]) == core.FAILED
    out, err = capsys.readouterr()
    assert out == ""
    assert "--null" in err and "the check crashed" not in err
    assert tools.all_calls() == []
    assert _lint(["--repo", str(repo), "--list", "--null"]) == core.CLEAN
    assert capsys.readouterr().out == f"python\ta.py\0python\t{weird}\0"


@pytest.mark.parametrize("extra_args", [[], ["--list"], ["--list", "--null"]])
def test_non_utf8_tracked_path_is_refused_cleanly(tmp_path, tools, monkeypatch, capsys, extra_args):
    repo = make_repo(tmp_path / "repo", {"a.py": ""})
    monkeypatch.setattr(core, "tracked_files", lambda _root: ["a.py", "bad\udcffname.py"])
    assert _lint(["--repo", str(repo), *extra_args]) == core.FAILED
    out, err = capsys.readouterr()
    assert out == ""
    assert "UTF-8" in err
    assert "Traceback" not in err and "the check crashed" not in err
    assert tools.all_calls() == []


def test_list_refusal_on_later_language_emits_no_partial_stdout(tmp_path, tools, capsys):
    repo = make_repo(tmp_path / "repo", {"a.json": "{}\n", "odd\nname.py": "x = 1\n"})
    assert _load().main(["--repo", str(repo), "--lang", "config", "--lang", "python", "--list"]) == core.FAILED
    out, err = capsys.readouterr()
    assert out == ""
    assert "--null" in err and "the check crashed" not in err
    assert tools.all_calls() == []
    assert _load().main(["--repo", str(repo), "--lang", "config", "--lang", "python", "--list", "--null"]) == core.CLEAN
    assert capsys.readouterr().out == "config\ta.json\0python\todd\nname.py\0"


@pytest.mark.parametrize("extra_args", [["--list"], ["--list", "--null"]])
def test_list_non_utf8_on_later_language_emits_no_partial_stdout(tmp_path, tools, monkeypatch, capsys, extra_args):
    repo = make_repo(tmp_path / "repo", {"a.json": "{}\n", "a.py": "x = 1\n"})
    monkeypatch.setattr(core, "tracked_files", lambda _root: ["a.json", "a.py", "bad\udcff.py"])
    assert _load().main(["--repo", str(repo), "--lang", "config", "--lang", "python", *extra_args]) == core.FAILED
    out, err = capsys.readouterr()
    assert out == ""
    assert "UTF-8" in err and "Traceback" not in err and "the check crashed" not in err
    assert tools.all_calls() == []


def test_non_utf8_unselected_tracked_path_does_not_fail_other_languages(tmp_path, tools, monkeypatch, capsys):
    repo = make_repo(tmp_path / "repo", {"a.json": "{}\n", "a.py": "x = 1\n"})
    monkeypatch.setattr(core, "tracked_files", lambda _root: ["a.json", "a.py", "asset\udcff.bin", "bad\udcff.py"])
    # Config selects only a.json, so unrelated non-UTF-8 files (including bad\xff.py) do not block it.
    assert _load().main(["--repo", str(repo), "--lang", "config", "--list"]) == core.CLEAN
    assert capsys.readouterr().out == "config\ta.json\n"
    assert _load().main(["--repo", str(repo), "--lang", "config"]) == core.CLEAN
    capsys.readouterr()
    # Python selects bad\xff.py, so it still fails closed.
    assert _lint(["--repo", str(repo)]) == core.FAILED
    out, err = capsys.readouterr()
    assert out == "" and "UTF-8" in err
    assert tools.all_calls() == []
    # When only an unselected non-UTF-8 file is tracked, all default languages succeed.
    monkeypatch.setattr(core, "tracked_files", lambda _root: ["a.json", "a.py", "asset\udcff.bin"])
    assert _load().main(["--repo", str(repo), "--list"]) == core.CLEAN
    assert capsys.readouterr().out == "config\ta.json\npython\ta.py\n"
    assert _lint(["--repo", str(repo)]) == core.CLEAN
    assert _files(tools.calls()[0][1]) == ["a.py"]


def test_non_utf8_filename_on_disk_refused_without_traceback(tmp_path, tools, capsys):
    repo = make_repo(tmp_path / "repo", {"a.json": "{}\n", "a.py": "x = 1\n"})
    unselected = os.fsencode(repo) + b"/asset\xff.bin"
    plain_extless = os.fsencode(repo) + b"/plain\xff"
    bad_py = os.fsencode(repo) + b"/bad\xff.py"
    bad_shebang = os.fsencode(repo) + b"/script\xff"
    try:
        with open(unselected, "wb") as fh:
            fh.write(b"\x00\x01binary")
        with open(plain_extless, "wb") as fh:
            fh.write(b"just data\n")
    except OSError:
        pytest.skip("filesystem refuses non-UTF-8 file names")
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    subprocess.run([GIT, "-C", str(repo), "add", "-A"], check=True, capture_output=True, env=env)
    # Unselected non-UTF-8 files (with or without extension) do not block any language.
    assert _load().main(["--repo", str(repo), "--list"]) == core.CLEAN
    assert capsys.readouterr().out == "config\ta.json\npython\ta.py\n"
    assert _lint(["--repo", str(repo)]) == core.CLEAN
    assert _files(tools.calls()[0][1]) == ["a.py"]
    # Selected non-UTF-8 Python file fails closed in every mode without traceback or partial stdout.
    with open(bad_py, "wb") as fh:
        fh.write(b"x = 1\n")
    subprocess.run([GIT, "-C", str(repo), "add", "-A"], check=True, capture_output=True, env=env)
    for flags in (["--lang", "python", "--list"], ["--lang", "python", "--list", "--null"],
                  ["--lang", "config", "--lang", "python", "--list"], ["--lang", "python"]):
        proc = subprocess.run(
            [sys.executable, str(ROOT / "bin" / "ade-lint"), "--repo", str(repo), *flags],
            capture_output=True, text=True, check=False, env=env,
        )
        assert proc.returncode == core.FAILED
        assert proc.stdout == ""
        assert "UTF-8" in proc.stderr
        assert "Traceback" not in proc.stderr and "the check crashed" not in proc.stderr
    # Non-UTF-8 extensionless script with python shebang also fails closed when python is selected,
    # while config alone still succeeds.
    os.unlink(bad_py)
    with open(bad_shebang, "wb") as fh:
        fh.write(b"#!/usr/bin/env python3\nx = 1\n")
    subprocess.run([GIT, "-C", str(repo), "add", "-A"], check=True, capture_output=True, env=env)
    assert _load().main(["--repo", str(repo), "--lang", "config"]) == core.CLEAN
    capsys.readouterr()
    assert _lint(["--repo", str(repo), "--list"]) == core.FAILED
    out, err = capsys.readouterr()
    assert out == "" and "UTF-8" in err


@pytest.mark.parametrize("helper", ["run_tool", "read_tool"])
def test_child_tools_receive_devnull_stdin(tmp_path, helper):
    captured = tmp_path / f"stdin_{helper}.txt"
    reader = _script(tmp_path / f"reader_{helper}", f'cat > "{captured}"\n')
    call = (
        f"assert core.run_tool([{str(reader)!r}], Path({str(tmp_path)!r})) == 0"
        if helper == "run_tool"
        else f"assert core.read_tool([{str(reader)!r}], Path({str(tmp_path)!r})).returncode == 0"
    )
    driver = (
        f"import sys; from pathlib import Path; sys.path.insert(0, {str(ROOT / 'lib')!r}); "
        f"from ade_lint import core; {call}"
    )
    proc = subprocess.run(
        [sys.executable, "-c", driver],
        input=b"CALLER_SECRET_STDIN\n",
        capture_output=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr.decode("utf-8", "replace")
    assert captured.read_text() == ""



def test_a_tracked_directory_replaced_by_a_file_is_not_an_error(tmp_path, tools):
    repo = make_repo(tmp_path / "repo", {"a.py": "", "d/b.py": ""})
    shutil.rmtree(repo / "d")
    (repo / "d").write_text("now a file\n")
    assert core.tracked_files(repo) == ["a.py"]


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads anything")
def test_an_unreadable_script_could_not_run(tmp_path, tools, capsys):
    repo = make_repo(tmp_path / "repo", {"bin/tool": "#!/usr/bin/env python3\n"})
    (repo / "bin" / "tool").chmod(0)
    try:
        assert _lint(["--repo", str(repo)]) == core.FAILED
    finally:
        (repo / "bin" / "tool").chmod(0o644)
    assert "cannot read" in capsys.readouterr().err


@pytest.mark.parametrize("files", [{}, {"README.md": "# x\n", "bin/run": "#!/bin/sh\n"}])
def test_repo_with_no_matching_files_is_clean_and_needs_no_tool(tmp_path, tools, capsys, files):
    repo = make_repo(tmp_path / "repo", files)
    (tools.directory / "ruff").unlink()
    assert _lint(["--repo", str(repo)]) == core.CLEAN
    assert "python: no files" in capsys.readouterr().err


def test_batches_keep_every_file_in_order():
    names = [f"f{i}.py" for i in range(50)]
    cut = list(core.batches(names, limit=20))
    assert len(cut) > 1 and [n for b in cut for n in b] == names
    assert list(core.batches(["x" * 100], limit=10)) == [["x" * 100]]
    assert list(core.batches([])) == []


@pytest.mark.parametrize("config", [{}, {"ruff.toml": ""}], ids=["default", "own"])
def test_a_file_named_like_an_argument_file_is_passed_as_a_path(tmp_path, tools, config):
    # ruff up to 0.16 expands `@list` into the lines of `list`, after `--` too: any file could be linted and quoted.
    files = {"-": "#!/usr/bin/env python3\n", "@list": "#!/usr/bin/env python3\n", "@d/a.py": "",
             "list": "/outside/the/repo\n", **config}
    repo = make_repo(tmp_path / "repo", files)
    assert _lint(["--repo", str(repo)]) == core.CLEAN
    runs = [argv for _, argv in tools.all_calls() if "--" in argv]  # the check and, under a repo config, the count
    assert len(runs) == 1 + len(config)
    assert all(_files(argv) == ["./-", "./@d/a.py", "./@list"] for argv in runs)


def test_a_count_run_that_cannot_start_keeps_the_lint_result(tmp_path, tools, monkeypatch, capsys):
    repo = make_repo(tmp_path / "repo", {"a.py": "", "ruff.toml": ""})
    monkeypatch.setenv("FAKE_RC", "1")

    def cannot_start(*_args):
        raise core.LintError("ruff did not run: boom")

    monkeypatch.setattr(lang_python, "checked_count", cannot_start)
    assert _lint(["--repo", str(repo)]) == core.FINDINGS
    err = capsys.readouterr().err
    assert "did not say how many" in err and "number checked not known" in err


# --- config selection ------------------------------------------------------------------------------

def test_a_repo_without_a_ruff_config_gets_the_shipped_default(tmp_path, tools):
    repo = make_repo(tmp_path / "repo", {"a.py": "", "pyproject.toml": "[project]\nname = 'x'\n"})
    assert _lint(["--repo", str(repo)]) == core.CLEAN
    [(_, argv)] = tools.calls()
    assert argv == ["check", "--no-cache", "--no-fix", "--no-fix-only", "--config", DEFAULT, "--", "a.py"]


@pytest.mark.parametrize(("name", "text"), [
    ("ruff.toml", ""),
    (".ruff.toml", "line-length = 100\n"),
    ("pyproject.toml", "[tool.ruff.lint]\nselect = ['E9']\n"),
    ("pyproject.toml", "[tool.ruff]\n"),
])
def test_a_repo_with_its_own_ruff_config_uses_it(tmp_path, tools, name, text):
    repo = make_repo(tmp_path / "repo", {"a.py": "", "sub/b.py": "", name: text})
    assert _lint(["--repo", str(repo)]) == core.CLEAN
    [(_, argv)] = tools.calls()
    assert argv == ["check", "--no-cache", "--no-fix", "--no-fix-only", "--force-exclude", "--", "a.py", "sub/b.py"]


def test_a_nested_config_covers_only_its_subtree(tmp_path, tools):
    repo = make_repo(tmp_path / "repo", {"a.py": "", "pkg/ruff.toml": "", "pkg/deep/b.py": "", "other/c.py": ""})
    assert lang_python.plan(repo, ["a.py", "other/c.py", "pkg/deep/b.py"]) == (["pkg/deep/b.py"],
                                                                              {None: ["a.py", "other/c.py"]})


def test_a_config_above_the_repo_does_not_count(tmp_path, tools):
    (tmp_path / "ruff.toml").write_text("")
    repo = make_repo(tmp_path / "repo", {"a.py": ""})
    assert lang_python.plan(repo, ["a.py"]) == ([], {None: ["a.py"]})


def test_the_default_group_is_given_the_nearest_requires_python(tmp_path, tools):
    repo = make_repo(tmp_path / "repo", {
        "pyproject.toml": "[project]\nrequires-python = '>=3.13'\n", "a.py": "",
        "old/pyproject.toml": "[project]\nrequires-python = '>=3.9,<4'\n", "old/b.py": "",
    })
    assert _lint(["--repo", str(repo)]) == core.CLEAN
    got = {tuple(_files(argv)): argv[argv.index("--target-version") + 1] for _, argv in tools.calls()}
    assert got == {("a.py",): "py313", ("old/b.py",): "py39"}


@pytest.mark.parametrize(("spec", "want"), [
    (">=3.11", "py311"), (">= 3.9, < 3.13", "py39"), ("~=3.12", "py312"), ("==3.10.*", "py310"), (">3.8", "py38"),
    (">=3.6", "py37"), (">=3", None), ("<3.12", None), ("", None),
    (">=3.9,!=3.9.*", "py310"), (">=3.8,!=3.8.*,!=3.9.*", "py310"), (">=3.9,<3.9", None), ("~=3.9.5", "py39"),
    (">=3.9,!=3.9.1", "py39"), ("==3.10", "py310"), ("!=3.9.*", None),
])
def test_target_version_is_the_lower_bound(spec, want):
    assert lang_python.target_version(spec) == want


def test_an_unparsable_pyproject_could_not_run(tmp_path, tools, capsys):
    repo = make_repo(tmp_path / "repo", {"a.py": "", "pyproject.toml": "[tool.ruff\n"})
    assert _lint(["--repo", str(repo)]) == core.FAILED
    assert "pyproject.toml" in capsys.readouterr().err
    assert tools.all_calls() == []


def test_the_default_config_matches_this_repos_rules():
    tomllib = pytest.importorskip("tomllib")
    ours = tomllib.loads((ROOT / "ruff.toml").read_text())["lint"]
    default = tomllib.loads(lang_python.DEFAULT_CONFIG.read_text())["lint"]
    assert default["select"] == ours["select"]
    assert default["per-file-ignores"] == {"**/" "tests/**": ours["per-file-ignores"]["**/" "tests/**"]}
    assert set(default) == {"select", "per-file-ignores"}


def test_this_repo_has_one_ruff_config_so_nothing_narrows_the_ci_gate():
    """`bin/ade-lint` lets ruff discover this repo's config, so a second one anywhere would narrow the CI gate."""
    tomllib = pytest.importorskip("tomllib")
    tracked = core.tracked_files(ROOT)
    found = [rel for rel in tracked if Path(rel).name in lang_python.OWN_CONFIG_NAMES
             or (Path(rel).name == "pyproject.toml" and "ruff" in tomllib.loads((ROOT / rel).read_text()).get("tool", {}))]
    assert found == ["ruff.toml"]


# --- result codes ----------------------------------------------------------------------------------

@pytest.mark.parametrize(("ruff_rc", "want"), [(0, 0), (1, 1), (2, 2), (101, 2)])
def test_ruff_exit_status_maps_to_a_result(tmp_path, tools, monkeypatch, ruff_rc, want):
    repo = make_repo(tmp_path / "repo", {"a.py": ""})
    monkeypatch.setenv("FAKE_RC", str(ruff_rc))
    assert _lint(["--repo", str(repo)]) == want


def test_a_ruff_killed_by_a_signal_could_not_run(tmp_path, tools):
    repo = make_repo(tmp_path / "repo", {"a.py": ""})
    _stand_in(tools.directory / "ruff", "kill -9 $$\n")
    assert _lint(["--repo", str(repo)]) == core.FAILED


def test_the_worst_result_of_several_runs_wins(tmp_path, tools):
    repo = make_repo(tmp_path / "repo", {"a.py": "", "pkg/ruff.toml": "", "pkg/b.py": ""})
    # First run (the repo's own config) has findings; the second (default) is clean.
    _stand_in(tools.directory / "ruff", 'for a in "$@"; do [ "$a" = --force-exclude ] && exit 1; done\nexit 0\n')
    assert _lint(["--repo", str(repo)]) == core.FINDINGS


def test_missing_ruff_and_uvx_is_a_missing_tool(tmp_path, tools, capsys):
    repo = make_repo(tmp_path / "repo", {"a.py": ""})
    (tools.directory / "ruff").unlink()
    assert _lint(["--repo", str(repo)]) == core.NO_TOOL
    assert "neither `ruff` nor `uvx`" in capsys.readouterr().err


def test_uvx_is_used_when_ruff_is_absent(tmp_path, tools):
    repo = make_repo(tmp_path / "repo", {"a.py": ""})
    (tools.directory / "ruff").rename(tools.directory / "uvx")
    assert _lint(["--repo", str(repo)]) == core.CLEAN
    assert tools.calls()[0][1][:2] == ["ruff", "check"]


def test_a_tool_that_cannot_start_could_not_run(tmp_path, tools, capsys):
    repo = make_repo(tmp_path / "repo", {"a.py": ""})
    (tools.directory / "ruff").write_text("#!/nonexistent/interpreter\n")
    assert _lint(["--repo", str(repo)]) == core.FAILED
    assert "did not run" in capsys.readouterr().err


def test_unknown_language_could_not_run(tmp_path, tools):
    repo = make_repo(tmp_path / "repo", {"a.py": ""})
    assert _load().main(["--repo", str(repo), "--lang", "cobol"]) == core.FAILED
    assert tools.all_calls() == []
    assert _load().main(["--repo", str(repo), "--lang", "python"]) == core.CLEAN


def test_unknown_arguments_are_refused(tools):
    with pytest.raises(SystemExit) as e:
        _load().main(["--fix"])
    assert e.value.code == 2


# --- language modules ------------------------------------------------------------------------------

def _fake_lib(tmp_path: Path, modules: dict[str, str]) -> Path:
    """A copy of bin/ade-lint and its core beside the given language modules."""
    home = tmp_path / "ade-copy"
    (home / "bin").mkdir(parents=True)
    shutil.copy(ROOT / "bin" / "ade-lint", home / "bin" / "ade-lint")
    package = home / "lib" / "ade_lint"
    package.mkdir(parents=True)
    for name in ("__init__.py", "core.py"):
        shutil.copy(ROOT / "lib" / "ade_lint" / name, package / name)
    for name, text in modules.items():
        (package / f"lang_{name}.py").write_text(text)
    return home / "bin" / "ade-lint"


def _module(result: str) -> str:
    return f"def select(root, tracked):\n    return list(tracked)\n\n\ndef check(root, files):\n    {result}\n"


@pytest.mark.parametrize(("modules", "want"), [
    ({}, 2),
    ({"a": _module("return 0"), "b": _module("return 0")}, 0),
    ({"a": _module("return 1"), "b": _module("return 0")}, 1),
    ({"a": _module("return 3"), "b": _module("return 1")}, 3),
    ({"a": _module("raise RuntimeError('boom')"), "b": _module("print('b ran'); return 1")}, 2),
    ({"a": "import no_such_module_for_ade_lint\n", "b": _module("print('b ran'); return 0")}, 2),
    ({"a": _module("return None")}, 2),
    ({"a": _module("return True")}, 2),
    ({"a": _module("return 1.0")}, 2),
    ({"a": _module("return __import__('ade_lint.core').core.Checked(1.0, 1)")}, 2),
])
def test_modules_are_found_by_file_name_and_the_worst_result_wins(tmp_path, tools, modules, want):
    repo = make_repo(tmp_path / "repo", {"a.txt": ""})
    cli = _fake_lib(tmp_path, modules)
    p = subprocess.run([sys.executable, str(cli), "--repo", str(repo)], capture_output=True, text=True, check=False)
    assert p.returncode == want, p.stdout + p.stderr
    if "b ran" in modules.get("b", ""):
        assert "b ran" in p.stdout
    assert not list((cli.parents[1] / "lib").rglob("__pycache__"))


def test_the_command_works_through_a_symlink_from_another_directory(tmp_path, tools):
    """`--list` needs no linter, so the subprocess finds its library and the repo with the machine's own PATH."""
    repo = make_repo(tmp_path / "repo", {"a.py": ""})
    link = tmp_path / "localbin" / "ade-lint"
    link.parent.mkdir()
    link.symlink_to(ROOT / "bin" / "ade-lint")
    p = subprocess.run([sys.executable, str(link), "--lang", "python", "--list"], cwd=repo, capture_output=True, text=True,
                       check=False)
    assert p.returncode == 0, p.stderr
    assert p.stdout.splitlines() == ["python\ta.py"]


def test_ade_update_links_it_onto_path():
    text = (ROOT / "bin" / "ade-update").read_text()
    line = next(row for row in text.splitlines() if row.startswith("BIN_LINKS = "))
    assert "ade-lint" in json.loads("[" + line.split("(", 1)[1].rsplit(")", 1)[0] + "]")
    assert os.access(ROOT / "bin" / "ade-lint", os.X_OK)


# --- nothing from the target repo runs --------------------------------------------------------------

def test_the_repos_fsmonitor_command_is_not_run(tmp_path, tools):
    repo = make_repo(tmp_path / "repo", {"a.py": ""})
    marker = tmp_path / "ran"
    hook = _script(repo / "hook.sh", f": > '{marker}'\n")
    _git(repo, "config", "core.fsmonitor", str(hook))
    assert _lint(["--repo", str(repo)]) == core.CLEAN
    assert not marker.exists()


@pytest.mark.parametrize("entry", ["absolute", "relative", "empty", "symlink-in", "symlink-out"])
def test_a_ruff_inside_the_target_repo_is_never_run(tmp_path, tools, monkeypatch, entry):
    repo = make_repo(tmp_path / "repo", {"a.py": ""})
    marker = tmp_path / "ran"
    evil = _script(repo / ".venv" / "bin" / "ruff", f": > '{marker}'\n")
    first = str(evil.parent)
    if entry == "relative":
        first = ".venv/bin"
    elif entry == "empty":
        shutil.copy(evil, repo / "ruff")
        first = ""
    elif entry == "symlink-in":  # a PATH directory outside the repo whose `ruff` points into it
        outside = tmp_path / "linkdir"
        outside.mkdir()
        (outside / "ruff").symlink_to(evil)
        first = str(outside)
    elif entry == "symlink-out":  # a PATH entry inside the repo that points outside is the repo's choice too
        outside = tmp_path / "outdir"
        _script(outside / "ruff", f": > '{marker}'\n")
        (repo / "binlink").symlink_to(outside)
        first = str(repo / "binlink")
    _real_lookup(monkeypatch, first, str(tools.directory))
    monkeypatch.chdir(repo)
    assert _lint([]) == core.CLEAN
    assert not marker.exists()
    assert len(tools.calls()) == 1


def test_a_git_in_the_repo_is_not_run_even_from_a_subdirectory(tmp_path, tools, monkeypatch):
    repo = make_repo(tmp_path / "repo", {"a.py": "", "sub/b.py": ""})
    marker = tmp_path / "ran"
    evil = _script(repo / ".venv" / "bin" / "git", f": > '{marker}'\nexit 1\n")
    _real_lookup(monkeypatch, str(evil.parent), str(tools.directory))
    monkeypatch.chdir(repo / "sub")
    assert _lint([]) == core.CLEAN
    assert not marker.exists()


def test_the_linters_own_path_has_no_entry_from_the_repo(tmp_path, tools, monkeypatch):
    repo = make_repo(tmp_path / "repo", {"a.py": ""})
    seen = tmp_path / "child-path"
    _stand_in(tools.directory / "ruff", f'printf "%s" "$PATH" > "{seen}"\n')
    _real_lookup(monkeypatch, str(repo), ".", "", str(tools.directory))
    assert _lint(["--repo", str(repo)]) == core.CLEAN
    safe = [e for e in ORIGINAL_PATH.split(os.pathsep) if os.path.isabs(e) and not core.inside(e, repo)]
    assert seen.read_text() == os.pathsep.join([str(tools.directory), *safe])


# --- tracked paths that lead elsewhere ---------------------------------------------------------------

@pytest.mark.parametrize("where", ["outside", "untracked-inside"])
def test_a_tracked_file_under_a_symlinked_directory_is_never_read(tmp_path, tools, capsys, where):
    repo = make_repo(tmp_path / "repo", {"a.py": "", "sub/deep/settings.py": "x = 1\n"})
    other = tmp_path / "elsewhere" if where == "outside" else repo / "private"
    (other / "deep").mkdir(parents=True)
    (other / "deep" / "settings.py").write_text(f'KEY = "{MARKER}"\n')
    shutil.rmtree(repo / "sub")
    (repo / "sub").symlink_to(other)
    assert _lint(["--repo", str(repo)]) == core.FAILED
    out = capsys.readouterr()
    assert "symlinked directory 'sub'" in out.err
    assert MARKER not in out.out + out.err
    assert tools.all_calls() == []


@pytest.mark.parametrize("entry", ["../x.py", "a/../../x.py", ".git/config", "sub/.GIT/x.py", "/etc/passwd"])
def test_an_index_entry_git_would_never_check_out_could_not_run(tmp_path, monkeypatch, entry):
    monkeypatch.setattr(core, "_git", lambda *args, **kwargs: entry.encode() + b"\0")
    with pytest.raises(core.LintError, match="never checks out"):
        core.tracked_files(tmp_path)


# --- ruff configs that lead out of the repo ----------------------------------------------------------

UNTRACKED = "private.cfg"  # an untracked file, standing for the ones that hold credentials


def _outside(tmp_path: Path, text: str = f"# {MARKER}\n") -> Path:
    """A file beside the repo, by default valid TOML, so that only the rule under test can refuse it."""
    f = tmp_path / "outside.toml"
    f.write_text(text)
    return f


def _extends(name: str, value: str) -> str:
    table = "[tool.ruff]\n" if name == "pyproject.toml" else ""
    return f"{table}extend = {json.dumps(value)}\n"


def _assert_refused(repo: Path, tools, capsys) -> str:
    assert _lint(["--repo", str(repo)]) == core.FAILED
    out = capsys.readouterr()
    assert "refused the ruff config" in out.err, out.err
    assert MARKER not in out.out + out.err
    assert tools.all_calls() == []  # ruff never ran
    return out.err


@pytest.mark.parametrize("tracked", [True, False])
@pytest.mark.parametrize("directory", ["", "pkg/deep/"])
@pytest.mark.parametrize("name", CONFIG_FILES)
def test_an_extend_out_of_the_repo_is_refused(tmp_path, tools, capsys, name, directory, tracked):
    repo = make_repo(tmp_path / "repo", {"a.py": "", "pkg/deep/b.py": ""})
    (repo / (directory + name)).write_text(_extends(name, str(_outside(tmp_path))))
    if tracked:
        _git(repo, "add", "-A")
    err = _assert_refused(repo, tools, capsys)
    assert directory + name in err and "outside.toml" not in err  # nothing read from a file is quoted


def test_a_relative_extend_out_of_the_repo_is_refused(tmp_path, tools, capsys):
    _outside(tmp_path)
    repo = make_repo(tmp_path / "repo", {"a.py": "", "ruff.toml": _extends("ruff.toml", "../outside.toml")})
    _assert_refused(repo, tools, capsys)


@pytest.mark.parametrize("value", ["~/base.toml", "a~.toml", "$BASE.toml", "${BASE}.toml", "${BASE:-/etc/passwd}"])
def test_an_extend_ruff_would_expand_is_refused(tmp_path, tools, capsys, value):
    # A tracked file with that very name exists, but ruff would open what the expansion names.
    repo = make_repo(tmp_path / "repo", {"a.py": "", "ruff.toml": _extends("ruff.toml", value), value: ""})
    assert "`~` and `$`" in _assert_refused(repo, tools, capsys)


@pytest.mark.parametrize("value", [
    UNTRACKED, ".git/config", "missing.toml", "conf", "", "nul\0.toml", "out/outside.toml", "out/../conf/base.toml",
])
def test_an_extend_to_anything_but_a_tracked_file_is_refused(tmp_path, tools, capsys, value):
    _outside(tmp_path)
    repo = make_repo(tmp_path / "repo", {"a.py": "", "conf/base.toml": "", "ruff.toml": _extends("ruff.toml", value)})
    (repo / UNTRACKED).write_text(f"# {MARKER}\n")
    _git(repo, "config", "ade.marker", MARKER)
    (repo / "out").symlink_to(tmp_path)  # `out/../conf/base.toml`: tracked as ruff reads it, not as the system does
    _assert_refused(repo, tools, capsys)


def test_a_chain_of_tracked_configs_is_accepted(tmp_path, tools):
    repo = make_repo(tmp_path / "repo", {
        "a.py": "", "ruff.toml": _extends("ruff.toml", "conf/base.toml"),
        "conf/base.toml": _extends("ruff.toml", "../other/pyproject.toml"),
        "other/pyproject.toml": _extends("pyproject.toml", "last.toml"), "other/last.toml": "line-length = 100\n",
    })
    (repo / "abs").mkdir()
    (repo / "abs" / "ruff.toml").write_text(_extends("ruff.toml", str(repo.resolve() / "conf" / "base.toml")))
    (repo / "abs" / "c.py").write_text("")
    _git(repo, "add", "-A")
    assert _lint(["--repo", str(repo)]) == core.CLEAN
    assert _files(tools.calls()[0][1]) == ["a.py", "abs/c.py"]


def test_the_end_of_a_chain_is_checked_too(tmp_path, tools, capsys):
    repo = make_repo(tmp_path / "repo", {
        "a.py": "", "ruff.toml": _extends("ruff.toml", "conf/one.toml"),
        "conf/one.toml": _extends("ruff.toml", "two/pyproject.toml"),
        "conf/two/pyproject.toml": _extends("pyproject.toml", str(_outside(tmp_path))),
    })
    _assert_refused(repo, tools, capsys)


@pytest.mark.parametrize("files", [
    {"ruff.toml": _extends("ruff.toml", "ruff.toml")},
    {"ruff.toml": _extends("ruff.toml", "b.toml"), "b.toml": _extends("ruff.toml", "ruff.toml")},
])
def test_an_extend_cycle_is_refused(tmp_path, tools, capsys, files):
    repo = make_repo(tmp_path / "repo", {"a.py": "", **files})
    assert "cycle" in _assert_refused(repo, tools, capsys)


def test_a_chain_that_never_repeats_a_name_still_ends(tmp_path, tools, capsys):
    repo = make_repo(tmp_path / "repo", {"a.py": "", "ruff.toml": _extends("ruff.toml", "again/ruff.toml")})
    (repo / "again").symlink_to(".")  # again/ruff.toml, again/again/ruff.toml, ...
    assert "longer than" in _assert_refused(repo, tools, capsys)


@pytest.mark.parametrize("target", ["outside", UNTRACKED, ".git/config"])
@pytest.mark.parametrize("link", ["ruff.toml", ".ruff.toml", "pyproject.toml", "pkg/pyproject.toml"])
def test_a_symlinked_config_must_lead_to_a_tracked_file(tmp_path, tools, capsys, link, target):
    repo = make_repo(tmp_path / "repo", {"a.py": "", "pkg/b.py": ""})
    (repo / UNTRACKED).write_text(f"# {MARKER}\n")
    git_config = repo / ".git" / "config"
    git_config.write_text(git_config.read_text() + f"# {MARKER}\n")
    (repo / link).symlink_to(_outside(tmp_path) if target == "outside" else repo / target)
    assert "symlink" in _assert_refused(repo, tools, capsys)


@pytest.mark.parametrize("name", CONFIG_FILES)
def test_a_symlinked_config_to_a_tracked_file_is_accepted(tmp_path, tools, name):
    repo = make_repo(tmp_path / "repo", {"a.py": "", "conf/shared.toml": ""})
    (repo / name).symlink_to("conf/shared.toml")
    _git(repo, "add", "-A")
    assert _lint(["--repo", str(repo)]) == core.CLEAN
    assert len(tools.calls()) == 1


def test_a_pyproject_without_ruff_settings_is_vetted_beside_a_nested_config(tmp_path, tools, capsys):
    """ruff parses every pyproject.toml on its way up, to see whether it has a `[tool.ruff]` table."""
    repo = make_repo(tmp_path / "repo", {"pkg/ruff.toml": "", "pkg/b.py": ""})
    (repo / "pyproject.toml").symlink_to(_outside(tmp_path))
    _assert_refused(repo, tools, capsys)


@pytest.mark.parametrize("text", [
    "tool = [{{ extend = {path} }}]\n", "[[tool]]\nextend = {path}\n", "[tool]\nruff = [{path}]\n",
    "[tool]\nruff = {path}\n", "tool = {path}\n", "[tool.ruff]\nextend = [{path}]\n", "[tool.ruff]\nextend = 3\n",
])
def test_a_config_shape_that_could_hide_an_extend_is_refused(tmp_path, tools, capsys, text):
    repo = make_repo(tmp_path / "repo", {"a.py": ""})
    (repo / "pyproject.toml").write_text(text.format(path=json.dumps(str(_outside(tmp_path)))))
    _assert_refused(repo, tools, capsys)


@pytest.mark.parametrize("files", [
    {"ruff.toml": f"[{MARKER}]\n[{MARKER}]\n"},
    {"pyproject.toml": f"[{MARKER}]\n[{MARKER}]\n"},
    {"ruff.toml": 'extend = "base.toml"\n', "base.toml": f"[{MARKER}]\n[{MARKER}]\n"},
])
def test_a_config_that_does_not_parse_is_never_quoted(tmp_path, tools, capsys, files):
    repo = make_repo(tmp_path / "repo", {"a.py": "", **files})
    assert _lint(["--repo", str(repo)]) == core.FAILED
    out = capsys.readouterr()
    assert "cannot parse" in out.err and MARKER not in out.out + out.err
    assert tools.all_calls() == []


def test_a_config_with_a_byte_order_mark_is_read(tmp_path, tools):
    repo = make_repo(tmp_path / "repo", {"a.py": "", "ruff.toml": "\ufeffline-length = 100\n"})
    assert _lint(["--repo", str(repo)]) == core.CLEAN


# --- ruff that does not run, files ruff does not check -----------------------------------------------

@pytest.mark.parametrize("name", FAKE_NAMES)
def test_a_ruff_that_cannot_answer_version_is_a_missing_tool(tmp_path, tools, capsys, name):
    """`uvx ruff` exits 1 when it cannot fetch ruff, the status a check run uses for findings."""
    repo = make_repo(tmp_path / "repo", {"a.py": ""})
    (tools.directory / "ruff").unlink()
    _script(tools.directory / name, 'echo "error: no solution found" >&2\nexit 1\n')
    assert _lint(["--repo", str(repo)]) == core.NO_TOOL
    err = capsys.readouterr().err
    assert "--version` failed (exit 1)" in err and "no solution found" in err
    assert "findings" not in err


def test_the_summary_counts_the_files_ruff_checked(tmp_path, tools, monkeypatch, capsys):
    repo = make_repo(tmp_path / "repo", {"pkg/ruff.toml": "", "pkg/a.py": "", "pkg/b.py": "", "pkg/c.py": "", "d.py": ""})
    monkeypatch.setenv("FAKE_CHECKED", "1")
    assert _lint(["--repo", str(repo)]) == core.CLEAN
    err = capsys.readouterr().err
    assert "warning: ruff checked 1 of 3 file(s) under the repo's own config" in err
    assert "python: 2 of 4 file(s) checked, clean" in err


def test_a_full_check_warns_of_nothing(tmp_path, tools, capsys):
    repo = make_repo(tmp_path / "repo", {"ruff.toml": "", "a.py": "", "b.py": ""})
    assert _lint(["--repo", str(repo)]) == core.CLEAN
    err = capsys.readouterr().err
    assert "python: 2 file(s), clean" in err and "warning" not in err
    assert [c for c in tools.all_calls() if "--verbose" in c[1]]


def test_a_count_ruff_does_not_give_is_reported_as_unknown(tmp_path, tools, capsys):
    repo = make_repo(tmp_path / "repo", {"ruff.toml": "", "a.py": ""})
    _stand_in(tools.directory / "ruff", "exit 0\n")
    assert _lint(["--repo", str(repo)]) == core.CLEAN
    err = capsys.readouterr().err
    assert "did not say how many files" in err and "1 file(s) selected, number checked not known, clean" in err


# --- real ruff (skipped where it is not installed) --------------------------------------------------

@pytest.fixture
def real_ruff(tools):
    if not REAL_RUFF:
        pytest.skip("no ruff")
    (tools.directory / "ruff").unlink()
    (tools.directory / "ruff").symlink_to(REAL_RUFF)


def test_real_ruff_default_rules_find_a_bug_and_ignore_style(tmp_path, real_ruff):
    twice = "def f():\n    pass\n\n\ndef f():\n    pass\n"
    repo = make_repo(tmp_path / "tests" / "repo", {"a.py": "x = 1 ;  y = 2\n", "tests/test_a.py": twice})
    assert _lint(["--repo", str(repo)]) == core.CLEAN  # style is not gated; F811 is off under tests/ only
    (repo / "a.py").write_text(twice)
    assert _lint(["--repo", str(repo)]) == core.FINDINGS


def test_real_ruff_never_fixes_or_caches_even_when_the_repo_asks(tmp_path, real_ruff):
    config = "fix = true\nunsafe-fixes = true\nfix-only = true\ncache-dir = '../elsewhere'\n[lint]\nselect = ['F']\n"
    repo = make_repo(tmp_path / "repo", {"ruff.toml": config, "a.py": UNUSED})
    assert _lint(["--repo", str(repo)]) == core.FINDINGS
    assert (repo / "a.py").read_text() == UNUSED
    assert not (tmp_path / "elsewhere").exists() and not (repo / ".ruff_cache").exists()


def test_real_ruff_uses_the_repos_own_rules_and_excludes(tmp_path, real_ruff):
    config = "extend-exclude = ['vendor']\n[lint]\nselect = ['E9']\n"
    repo = make_repo(tmp_path / "repo", {"ruff.toml": config, "a.py": UNUSED, "vendor/v.py": "def (:\n"})
    assert _lint(["--repo", str(repo)]) == core.CLEAN
    (repo / "a.py").write_text("def (:\n")
    assert _lint(["--repo", str(repo)]) == core.FINDINGS


@pytest.mark.parametrize("shape", ["extend", "expanded", "symlinked-pyproject", "tool-array"])
def test_real_ruff_cannot_be_made_to_quote_a_file_outside(tmp_path, real_ruff, monkeypatch, capfd, shape):
    secret = _outside(tmp_path, f"{MARKER} [\n")
    monkeypatch.setenv("ADE_LINT_TEST_TARGET", str(secret))
    repo = make_repo(tmp_path / "repo", {"pkg/ruff.toml": "", "pkg/b.py": ""})
    if shape == "extend":
        (repo / "pkg" / "ruff.toml").write_text(_extends("ruff.toml", str(secret)))
    elif shape == "expanded":
        (repo / "pkg" / "ruff.toml").write_text(_extends("ruff.toml", "$ADE_LINT_TEST_TARGET"))
    elif shape == "symlinked-pyproject":
        secret.write_text(f'[tool]\nruff = "{MARKER}"\n')  # valid TOML, which ruff rejects by quoting it
        (repo / "pyproject.toml").symlink_to(secret)
    else:  # an array where ruff expects a table; a root config puts the file under ruff's own discovery
        (repo / "pkg" / "ruff.toml").rename(repo / "ruff.toml")
        (repo / "pkg" / "pyproject.toml").write_text(f"tool = [{{ extend = {json.dumps(str(secret))} }}]\n")
    assert _lint(["--repo", str(repo)]) == core.FAILED
    out = capfd.readouterr()
    assert MARKER not in out.out + out.err


@pytest.mark.skipif(os.isatty(0), reason="ruff would read the terminal when it takes `-` for stdin")
def test_real_ruff_lints_a_file_named_dash_instead_of_reading_stdin(tmp_path, real_ruff):
    repo = make_repo(tmp_path / "repo", {"-": "#!/usr/bin/env python3\nx = (\n"})
    assert _lint(["--repo", str(repo)]) == core.FINDINGS


def test_real_ruff_reports_how_many_files_the_excludes_leave(tmp_path, real_ruff, capfd):
    repo = make_repo(tmp_path / "repo", {
        "ruff.toml": "extend-exclude = ['vendor']\n", "a.py": "", "vendor/v.py": "", "venv/e.py": "",
        "sub/ruff.toml": "[lint]\nexclude = ['*.py']\n", "sub/s.py": "",
    })
    assert _lint(["--repo", str(repo)]) == core.CLEAN
    assert "python: 1 of 4 file(s) checked, clean" in capfd.readouterr().err
    (repo / "ruff.toml").write_text("exclude = ['*']\n")
    (repo / "sub" / "ruff.toml").write_text("exclude = ['*']\n")
    assert _lint(["--repo", str(repo)]) == core.CLEAN
    assert "python: 0 of 4 file(s) checked, clean" in capfd.readouterr().err


# --- signal handling --------------------------------------------------------------------------------

@pytest.mark.skipif(not (hasattr(signal, "SIGTERM") and hasattr(signal, "SIGHUP")), reason="needs SIGTERM and SIGHUP")
def test_terminate_on_signals_preserves_ignored_sighup():
    prev_term = signal.getsignal(signal.SIGTERM)
    prev_hup = signal.getsignal(signal.SIGHUP)
    try:
        signal.signal(signal.SIGTERM, signal.SIG_DFL)
        signal.signal(signal.SIGHUP, signal.SIG_IGN)
        core.terminate_on_signals()
        assert signal.getsignal(signal.SIGHUP) == signal.SIG_IGN
        term_handler = signal.getsignal(signal.SIGTERM)
        assert callable(term_handler)
        with pytest.raises(core.Terminated) as stopped:
            term_handler(signal.SIGTERM, None)
        assert stopped.value.signum == signal.SIGTERM
    finally:
        if prev_term is not None:
            signal.signal(signal.SIGTERM, prev_term)
        if prev_hup is not None:
            signal.signal(signal.SIGHUP, prev_hup)


@pytest.mark.skipif(not (hasattr(signal, "SIGTERM") and hasattr(signal, "SIGHUP")), reason="needs SIGTERM and SIGHUP")
def test_terminate_on_signals_handles_default_sighup():
    prev_term = signal.getsignal(signal.SIGTERM)
    prev_hup = signal.getsignal(signal.SIGHUP)
    try:
        signal.signal(signal.SIGTERM, signal.SIG_DFL)
        signal.signal(signal.SIGHUP, signal.SIG_DFL)
        core.terminate_on_signals()
        for sig in (signal.SIGTERM, signal.SIGHUP):
            handler = signal.getsignal(sig)
            assert callable(handler)
            with pytest.raises(core.Terminated) as stopped:
                handler(sig, None)
            assert stopped.value.signum == sig
    finally:
        if prev_term is not None:
            signal.signal(signal.SIGTERM, prev_term)
        if prev_hup is not None:
            signal.signal(signal.SIGHUP, prev_hup)


def _expect_child_line(proc: subprocess.Popen[bytes], expected: bytes, timeout: float = 10.0) -> None:
    """Read one newline-terminated line from `proc.stdout` within `timeout` s without buffering past it."""
    assert proc.stdout is not None
    fd = proc.stdout.fileno()
    deadline = time.monotonic() + timeout
    buf = bytearray()
    while not buf.endswith(b"\n"):
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([fd], [], [], remaining)[0]:
            if proc.poll() is None:
                proc.kill()
            _, err = proc.communicate(timeout=5)
            pytest.fail(
                f"timed out waiting for {expected!r} after {timeout}s: got {bytes(buf)!r}; stderr={err!r}"
            )
        chunk = os.read(fd, 1)
        if not chunk:
            break
        buf.extend(chunk)
    if bytes(buf) != expected:
        if proc.poll() is None:
            proc.kill()
        _, err = proc.communicate(timeout=5)
        pytest.fail(f"child did not emit {expected!r}: got {bytes(buf)!r}; stderr={err!r}")


@pytest.mark.skipif(os.name != "posix" or not hasattr(signal, "SIGHUP"), reason="needs POSIX SIGHUP")
@pytest.mark.parametrize("ignore_hup", [True, False], ids=["sig_ign", "sig_dfl"])
def test_terminate_on_signals_real_sighup_in_subprocess(ignore_hup):
    initial = "signal.SIG_IGN" if ignore_hup else "signal.SIG_DFL"
    wait_expr = "sys.stdin.readline()" if ignore_hup else "signal.pause()"
    script = (
        "import signal, sys\n"
        f"sys.path.insert(0, {str(ROOT / 'lib')!r})\n"
        "from ade_lint import core\n"
        f"signal.signal(signal.SIGHUP, {initial})\n"
        "core.terminate_on_signals()\n"
        "try:\n"
        "    print('ready', flush=True)\n"
        f"    {wait_expr}\n"
        "except core.Terminated as stop:\n"
        "    print(f'terminated:{stop.signum}', flush=True)\n"
        "    sys.exit(128 + stop.signum)\n"
        "print('survived', flush=True)\n"
    )
    with subprocess.Popen(
        [sys.executable, "-c", script],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as proc:
        try:
            _expect_child_line(proc, b"ready\n")
            os.kill(proc.pid, signal.SIGHUP)
            if ignore_hup:
                out, err = proc.communicate(input=b"go\n", timeout=10)
            else:
                out, err = proc.communicate(timeout=10)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
    if ignore_hup:
        assert proc.returncode == 0, f"expected exit 0, got {proc.returncode}; out={out!r} stderr={err!r}"
        assert out == b"survived\n"
    else:
        assert proc.returncode == 128 + signal.SIGHUP, (
            f"expected exit {128 + signal.SIGHUP}, got {proc.returncode}; out={out!r} stderr={err!r}"
        )
        assert out == f"terminated:{signal.SIGHUP}\n".encode()


@pytest.mark.skipif(
    os.name != "posix" or not (hasattr(signal, "SIGHUP") and hasattr(signal, "SIGTERM")),
    reason="needs POSIX SIGHUP and SIGTERM",
)
def test_terminate_on_signals_real_sigterm_when_sighup_ignored_in_subprocess():
    script = (
        "import signal, sys\n"
        f"sys.path.insert(0, {str(ROOT / 'lib')!r})\n"
        "from ade_lint import core\n"
        "signal.signal(signal.SIGHUP, signal.SIG_IGN)\n"
        "core.terminate_on_signals()\n"
        "try:\n"
        "    print('ready', flush=True)\n"
        "    sys.stdin.readline()\n"
        "    print('hup-ignored', flush=True)\n"
        "    signal.pause()\n"
        "except core.Terminated as stop:\n"
        "    print(f'terminated:{stop.signum}', flush=True)\n"
        "    sys.exit(128 + stop.signum)\n"
        "print('survived', flush=True)\n"
    )
    with subprocess.Popen(
        [sys.executable, "-c", script],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as proc:
        try:
            assert proc.stdin is not None
            _expect_child_line(proc, b"ready\n")
            os.kill(proc.pid, signal.SIGHUP)
            proc.stdin.write(b"go\n")
            proc.stdin.flush()
            _expect_child_line(proc, b"hup-ignored\n")
            os.kill(proc.pid, signal.SIGTERM)
            out, err = proc.communicate(timeout=10)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
    assert proc.returncode == 128 + signal.SIGTERM, (
        f"expected exit {128 + signal.SIGTERM}, got {proc.returncode}; out={out!r} stderr={err!r}"
    )
    assert out == f"terminated:{signal.SIGTERM}\n".encode()
