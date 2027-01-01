"""bin/ade-lint, language actionlint (lib/ade_lint/lang_actionlint.py): which files, where and how the tool runs, the
repo's own config, and that the target repo cannot run a program, make the tool read a host file into the output, or
have a file skipped without a word. The dispatcher itself is tested in tests/test_ade_lint.py.

No network. actionlint is a stand-in script handed to `core.find_tool` by its path, except in the tests that use the
real program (skipped when it is not on PATH). The process's PATH is never changed (docs/code-review.md rule 2).
"""
from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

from ade_lint import core, lang_actionlint  # noqa: E402 - needs the sys.path line above

GIT = shutil.which("git")
BASH = shutil.which("bash")
SLEEP = shutil.which("sleep")
REAL_ACTIONLINT = shutil.which("actionlint")
REAL_SHELLCHECK = shutil.which("shellcheck")
MARKER = "ADE_LINT_MARKER_4711"  # stands for the content of a file ade-lint must never show
ORIGINAL_PATH = os.environ.get("PATH", os.defpath)
FIND_TOOL = core.find_tool  # the real lookup, whatever a fixture puts in its place
FAKE_NAMES = ("actionlint", "uvx", "shellcheck", "pyflakes", "zizmor")
WORKFLOW = "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n"
A = ".github/workflows/a.yml"
# Logs `VERSION|cwd` for the version question, else `CALL|cwd|arg|arg...` plus the files under the cwd, the content of
# each file named after `--`, of the `-config-file` and of the `-shellcheck` wrapper. Exits $FAKE_RC.
FAKE = r"""for a in "$@"; do last=$a; done
if [ "$last" = -version ]; then printf 'VERSION|%s\n' "$PWD" >> "$FAKE_LOG"; exit "${FAKE_VERSION_RC:-0}"; fi
{ printf 'CALL|%s' "$PWD"; for a in "$@"; do printf '|%s' "$a"; done; printf '\n'
  printf 'TREE|%s\n' "$(find . | sort | tr '\n' ' ')"
  files=
  for a in "$@"; do
    case "$a" in
      -config-file=?*) printf 'CONFIG|%s\n' "$(tr '\n' ' ' < "${a#-config-file=}")";;
      -shellcheck=?*) printf 'WRAPPER|%s\n' "$(tr '\n' ';' < "${a#-shellcheck=}")";;
    esac
    [ -n "$files" ] && printf 'FILE|%s|%s\n' "$a" "$(tr '\n' ' ' < "$a")"
    [ "$a" = -- ] && files=1
  done; } >> "$FAKE_LOG"
exit "${FAKE_RC:-0}"
"""


def _load():
    loader = importlib.machinery.SourceFileLoader("ade_lint_cli", str(ROOT / "bin" / "ade-lint"))
    spec = importlib.util.spec_from_loader("ade_lint_cli", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def _lint(argv: list[str]) -> int:
    """The command, actionlint only: another language's module must not change what these tests see."""
    return _load().main(["--lang", "actionlint", *argv])


def _git(repo: Path, *args: str) -> None:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    subprocess.run([GIT, "-C", str(repo), *args], check=True, capture_output=True, env=env)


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


@pytest.fixture
def tools(tmp_path, monkeypatch):
    """A directory with fake actionlint and shellcheck that `core.find_tool` hands out by their paths (`uvx` and
    `pyflakes` start missing); git is looked up for real."""
    for name in core.GIT_LOCATION_VARS:
        monkeypatch.delenv(name, raising=False)
    d = tmp_path / "tools"
    log = tmp_path / "actionlint.log"
    _script(d / "actionlint", FAKE)
    _script(d / "shellcheck", ": real shellcheck is not run\n")

    def find(name: str, avoid: Path) -> str | None:
        if name not in FAKE_NAMES:
            return FIND_TOOL(name, avoid)
        return str(d / name) if (d / name).is_file() else None

    monkeypatch.setattr(core, "find_tool", find)
    monkeypatch.setenv("FAKE_LOG", str(log))

    class Tools:
        directory = d

        @staticmethod
        def rows(kind: str) -> list[list[str]]:
            if not log.exists():
                return []
            return [line.split("|")[1:] for line in log.read_text().splitlines() if line.startswith(kind + "|")]

        @classmethod
        def calls(cls) -> list[list[str]]:
            return cls.rows("CALL")

    return Tools


def _repo(tmp_path: Path, files: dict[str, str] | None = None) -> Path:
    return make_repo(tmp_path / "repo", files if files is not None else {A: WORKFLOW})


# --- which files ------------------------------------------------------------------------------------

def test_only_workflow_files_directly_in_the_github_workflows_directory_are_selected(tmp_path, tools, capsys):
    repo = _repo(tmp_path, {
        ".github/workflows/a.yml": WORKFLOW, ".github/workflows/b.yaml": WORKFLOW,
        ".github/workflows/nested/c.yml": WORKFLOW, ".github/workflows/README.md": "x",
        ".github/workflows/d.yml.disabled": WORKFLOW, ".github/actionlint.yaml": "",
        ".forgejo/workflows/e.yml": WORKFLOW, ".gitea/workflows/f.yaml": WORKFLOW, "docs/.github/workflows/g.yml": "",
        "other.yml": WORKFLOW})
    assert _lint(["--repo", str(repo), "--list"]) == core.CLEAN
    assert capsys.readouterr().out.splitlines() == ["actionlint\t.github/workflows/a.yml",
                                                    "actionlint\t.github/workflows/b.yaml"]


def test_untracked_files_and_symlinks_are_not_selected(tmp_path, tools, capsys):
    repo = _repo(tmp_path)
    (repo / ".github/workflows/new.yml").write_text(WORKFLOW)  # untracked
    (repo / ".github/workflows/link.yml").symlink_to(repo / A)
    _git(repo, "add", ".github/workflows/link.yml")
    assert _lint(["--repo", str(repo), "--list"]) == core.CLEAN
    assert capsys.readouterr().out.splitlines() == ["actionlint\t" + A]


def test_a_repo_without_workflows_is_clean_and_needs_no_tool(tmp_path, tools, capsys):
    repo = _repo(tmp_path, {"a.txt": ""})
    (tools.directory / "actionlint").unlink()
    assert _lint(["--repo", str(repo)]) == core.CLEAN
    assert "actionlint: no files" in capsys.readouterr().err


# --- how the tool runs -------------------------------------------------------------------------------

def test_the_tool_runs_on_a_copy_that_is_not_the_repo_and_has_no_git_dir(tmp_path, tools):
    repo = _repo(tmp_path, {A: WORKFLOW, ".github/workflows/b.yaml": WORKFLOW + "# b\n", "src/x.sh": "echo 1\n"})
    assert _lint(["--repo", str(repo)]) == core.CLEAN
    (cwd, *args), = tools.calls()
    assert not core.inside(cwd, repo) and not os.path.exists(cwd)  # the copy is gone afterwards
    assert os.path.basename(cwd) == lang_actionlint.PROJECT
    assert args[:3] == ["-no-color", f"-shellcheck={args[1].split('=', 1)[1]}", "-pyflakes="]
    assert args[3:] == ["--", A, ".github/workflows/b.yaml"]
    (tree,), = tools.rows("TREE")
    assert sorted(tree.split()) == sorted([".", "./.github", "./.github/workflows", "./" + A, "./.github/workflows/b.yaml"])
    assert {row[0]: row[1] for row in tools.rows("FILE")} == {A: WORKFLOW.replace("\n", " "),
                                                               ".github/workflows/b.yaml": (WORKFLOW + "# b\n").replace("\n", " ")}


def test_the_version_question_is_asked_in_the_copy_too(tmp_path, tools):
    assert _lint(["--repo", str(_repo(tmp_path))]) == core.CLEAN
    (cwd,), = tools.rows("VERSION")
    assert tools.calls()[0][0] == cwd


@pytest.mark.parametrize(("rc", "want"), [(0, core.CLEAN), (1, core.FINDINGS), (2, core.FAILED), (3, core.FAILED),
                                          (4, core.FAILED), (-9, core.FAILED), (127, core.FAILED)])
def test_the_tool_exit_status_maps_to_a_result(tmp_path, tools, monkeypatch, rc, want):
    monkeypatch.setenv("FAKE_RC", str(rc))
    assert _lint(["--repo", str(_repo(tmp_path))]) == want


def test_missing_actionlint_and_uvx_is_a_missing_tool(tmp_path, tools, capsys):
    repo = _repo(tmp_path)
    (tools.directory / "actionlint").unlink()
    assert _lint(["--repo", str(repo)]) == core.NO_TOOL
    assert "install actionlint" in capsys.readouterr().err


def test_uvx_is_used_when_actionlint_is_absent(tmp_path, tools):
    repo = _repo(tmp_path)
    shutil.move(tools.directory / "actionlint", tools.directory / "uvx")
    assert _lint(["--repo", str(repo)]) == core.CLEAN
    (_, *args), = tools.calls()
    assert args[:3] == ["--from", "actionlint-py", "actionlint"]


def test_a_tool_that_cannot_answer_the_version_question_is_a_missing_tool(tmp_path, tools, monkeypatch, capsys):
    monkeypatch.setenv("FAKE_VERSION_RC", "1")
    assert _lint(["--repo", str(_repo(tmp_path))]) == core.NO_TOOL
    assert tools.calls() == []
    assert "is not available" in capsys.readouterr().err


def test_a_tool_that_cannot_start_could_not_run(tmp_path, tools, capsys):
    (tools.directory / "actionlint").write_text("not a program\n")  # executable, but no interpreter line
    assert _lint(["--repo", str(_repo(tmp_path))]) == core.FAILED
    assert "did not run" in capsys.readouterr().err


def _short_batches(monkeypatch, limit: int) -> None:
    """`core.batches` binds its default limit when it is defined, so the limit is passed on every call instead."""
    original = core.batches
    monkeypatch.setattr(core, "batches", lambda files, limit=limit: original(files, limit))


def test_a_long_list_of_files_is_cut_into_several_runs(tmp_path, tools, monkeypatch):
    repo = _repo(tmp_path, {f".github/workflows/w{i}.yml": WORKFLOW for i in range(4)})
    _short_batches(monkeypatch, 60)
    assert _lint(["--repo", str(repo)]) == core.CLEAN
    runs = [args[args.index("--") + 1:] for _, *args in tools.calls()]
    assert len(runs) > 1
    assert [f for run in runs for f in run] == [f".github/workflows/w{i}.yml" for i in range(4)]


def test_the_worst_result_of_several_runs_wins(tmp_path, tools, monkeypatch):
    repo = _repo(tmp_path, {f".github/workflows/w{i}.yml": WORKFLOW for i in range(3)})
    _short_batches(monkeypatch, 40)
    _script(tools.directory / "actionlint", 'case "$*" in *-version) exit 0;; *w1.yml*) exit 3;; *w2.yml*) exit 1;; esac\n')
    assert _lint(["--repo", str(repo)]) == core.FAILED


@pytest.mark.parametrize("name", ["-x.yml", "@x.yml"])
def test_a_workflow_named_like_an_option_is_still_checked_as_a_file(tmp_path, tools, name):
    """The path in the copy starts with `.github/`, so no name can be read as an option or an argument file."""
    repo = _repo(tmp_path, {f".github/workflows/{name}": WORKFLOW})
    assert core.file_argument(f".github/workflows/{name}") == f".github/workflows/{name}"
    assert _lint(["--repo", str(repo)]) == core.CLEAN
    assert [row[0] for row in tools.rows("FILE")] == [f".github/workflows/{name}"]


# --- shellcheck and pyflakes ---------------------------------------------------------------------------

def test_shellcheck_on_path_runs_through_a_wrapper_that_ignores_rc_files_and_style(tmp_path, tools):
    """`--norc` is belt and braces: actionlint pipes each script to shellcheck on stdin, and shellcheck 0.11 reads no
    `.shellcheckrc` for stdin (checked by hand), so no real-tool test can tell it from its absence."""
    assert _lint(["--repo", str(_repo(tmp_path))]) == core.CLEAN
    (_, *args), = tools.calls()
    wrapper = args[1].removeprefix("-shellcheck=")
    assert os.path.isabs(wrapper) and not os.path.exists(wrapper)  # it lived in the temporary directory
    (parts,) = tools.rows("WRAPPER")
    text = "|".join(parts)  # the log's separator is also in the wrapper's `case` pattern
    assert text == ("#!/bin/sh;unset SHELLCHECK_OPTS;"
                    "for a do shift; case $a in -x|--external-sources) ;; *) set -- \"$@\" \"$a\";; esac; done;"
                    f"exec {tools.directory}/shellcheck --norc --severity=warning \"$@\";")


def test_without_shellcheck_the_integration_is_off_and_the_summary_says_so(tmp_path, tools, capsys):
    (tools.directory / "shellcheck").unlink()
    assert _lint(["--repo", str(_repo(tmp_path))]) == core.CLEAN
    (_, *args), = tools.calls()
    assert args[1] == "-shellcheck=" and not tools.rows("WRAPPER")
    assert "`run:` scripts are not checked" in capsys.readouterr().err


def test_pyflakes_on_path_is_named_by_its_absolute_path(tmp_path, tools):
    _script(tools.directory / "pyflakes", "exit 0\n")
    assert _lint(["--repo", str(_repo(tmp_path))]) == core.CLEAN
    (_, *args), = tools.calls()
    assert args[2] == f"-pyflakes={tools.directory}/pyflakes"


# --- the repo's own config ---------------------------------------------------------------------------

def test_without_a_config_no_config_file_is_named_and_none_is_in_the_copy(tmp_path, tools, capsys):
    assert _lint(["--repo", str(_repo(tmp_path))]) == core.CLEAN
    (_, *args), = tools.calls()
    assert not any(a.startswith("-config-file") for a in args)
    assert "config: none" in capsys.readouterr().err


@pytest.mark.parametrize("name", [".github/actionlint.yaml", ".github/actionlint.yml"])
def test_the_repos_own_config_is_copied_and_named(tmp_path, tools, name):
    repo = _repo(tmp_path, {A: WORKFLOW, name: "self-hosted-runner:\n  labels: [mine]\n"})
    assert _lint(["--repo", str(repo)]) == core.CLEAN
    (_, *args), = tools.calls()
    assert f"-config-file={name}" in args
    (text,), = tools.rows("CONFIG")
    assert "labels: [mine]" in text


def test_the_yaml_config_wins_over_the_yml_one(tmp_path, tools):
    repo = _repo(tmp_path, {A: WORKFLOW, ".github/actionlint.yaml": "a: 1\n", ".github/actionlint.yml": "b: 2\n"})
    assert _lint(["--repo", str(repo)]) == core.CLEAN
    (_, *args), = tools.calls()
    assert "-config-file=.github/actionlint.yaml" in args
    (tree,), = tools.rows("TREE")
    assert "actionlint.yml" not in tree


def test_an_untracked_config_does_not_apply(tmp_path, tools):
    repo = _repo(tmp_path)
    (repo / ".github/actionlint.yaml").write_text("self-hosted-runner:\n  labels: [mine]\n")
    assert _lint(["--repo", str(repo)]) == core.CLEAN
    (_, *args), = tools.calls()
    assert not any(a.startswith("-config-file") for a in args)


@pytest.mark.parametrize("target", ["host-file", "dangling", "in-repo"])
def test_a_symlinked_config_stops_the_check_and_nothing_is_read_or_run(tmp_path, tools, capsys, target):
    host = tmp_path / "host.txt"
    host.write_text(f"{MARKER}: [unclosed\n")
    repo = _repo(tmp_path, {A: WORKFLOW, "real.yaml": "a: 1\n"})
    destination = {"host-file": host, "dangling": tmp_path / "nowhere", "in-repo": repo / "real.yaml"}[target]
    (repo / ".github/actionlint.yaml").symlink_to(destination)
    _git(repo, "add", "-A")
    assert _lint(["--repo", str(repo)]) == core.FAILED
    out = capsys.readouterr()
    assert "is a symlink" in out.err and MARKER not in out.out + out.err
    assert tools.calls() == [] and tools.rows("VERSION") == []


def test_a_symlinked_yml_config_beside_a_real_yaml_one_still_stops_the_check(tmp_path, tools):
    repo = _repo(tmp_path, {A: WORKFLOW, ".github/actionlint.yaml": "a: 1\n"})
    (repo / ".github/actionlint.yml").symlink_to(tmp_path / "x")
    _git(repo, "add", "-A")
    assert _lint(["--repo", str(repo)]) == core.FAILED


def test_a_workflow_directory_that_is_a_symlink_is_never_read(tmp_path, tools):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "a.yml").write_text(WORKFLOW)
    repo = make_repo(tmp_path / "repo", {"x.txt": ""})
    (repo / ".github").mkdir()
    (repo / ".github/workflows").symlink_to(outside)
    _git(repo, "add", "-A")
    assert _lint(["--repo", str(repo)]) == core.CLEAN  # nothing selected: the link itself is not a regular file
    assert tools.calls() == []


# --- nothing from the target repo runs, and the copy lives away from it ------------------------------------------

@pytest.mark.parametrize("entry", ["absolute", "relative"])
@pytest.mark.parametrize("tool", ["actionlint", "shellcheck", "pyflakes"])
def test_a_tool_inside_the_target_repo_is_never_run(tmp_path, tools, monkeypatch, entry, tool):
    repo = _repo(tmp_path)
    marker = tmp_path / "ran"
    evil = _script(repo / ".venv" / "bin" / tool, f": > '{marker}'\n")
    monkeypatch.setattr(core, "find_tool", FIND_TOOL)
    first = str(evil.parent) if entry == "absolute" else ".venv/bin"
    monkeypatch.setattr(core, "search_path", lambda: os.pathsep.join([first, str(tools.directory), ORIGINAL_PATH]))
    monkeypatch.chdir(repo)
    assert _lint([]) in (core.CLEAN, core.NO_TOOL, core.FAILED)
    assert not marker.exists()


def test_the_tools_own_path_has_no_entry_from_the_repo(tmp_path, tools, monkeypatch):
    repo = _repo(tmp_path)
    seen = tmp_path / "child-path"
    _script(tools.directory / "actionlint", f'case "$*" in *-version) exit 0;; esac\nprintf "%s" "$PATH" > "{seen}"\n')
    monkeypatch.setattr(core, "find_tool", FIND_TOOL)
    monkeypatch.setattr(core, "search_path",
                        lambda: os.pathsep.join([str(repo), ".", "", str(tools.directory), ORIGINAL_PATH]))
    assert _lint(["--repo", str(repo)]) == core.CLEAN
    safe = [e for e in ORIGINAL_PATH.split(os.pathsep) if os.path.isabs(e) and not core.inside(e, repo)]
    assert seen.read_text() == os.pathsep.join([str(tools.directory), *safe])


def test_the_run_cwd_option_keeps_the_path_filter_of_the_repo(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    (repo / "bin").mkdir(parents=True)
    work = tmp_path / "work"
    work.mkdir()
    seen = _script(tmp_path / "t" / "show", 'printf "%s|%s" "$PWD" "$PATH"\n')
    monkeypatch.setattr(core, "search_path", lambda: os.pathsep.join([str(repo / "bin"), "/usr/bin"]))
    p = core.read_tool([str(seen)], repo, cwd=work)
    assert p.stdout.decode() == f"{os.path.realpath(work)}|/usr/bin"
    assert core.read_tool([str(seen)], repo).stdout.decode().startswith(os.path.realpath(repo))


def test_a_temporary_directory_inside_a_git_repo_stops_the_check(tmp_path, tools, monkeypatch, capsys):
    repo = _repo(tmp_path)
    monkeypatch.setattr(tempfile, "tempdir", None)
    monkeypatch.setenv("TMPDIR", str(repo))
    assert _lint(["--repo", str(repo)]) == core.FAILED
    assert "inside a git repository" in capsys.readouterr().err
    assert tools.calls() == [] and tools.rows("VERSION") == []
    assert sorted(p.name for p in repo.iterdir()) == [".git", ".github"]  # nothing left behind in the repo


def test_nothing_is_written_to_the_target_repo(tmp_path, tools):
    repo = _repo(tmp_path)
    before = sorted(str(p.relative_to(repo)) for p in repo.rglob("*") if ".git/" not in str(p) + "/")
    assert _lint(["--repo", str(repo)]) == core.CLEAN
    after = sorted(str(p.relative_to(repo)) for p in repo.rglob("*") if ".git/" not in str(p) + "/")
    assert before == after


def test_a_tracked_workflow_replaced_by_a_symlink_after_listing_is_never_followed(tmp_path, tools, monkeypatch):
    """The copy opens without following a link, so a swap after `git ls-files` cannot read a host file."""
    host = tmp_path / "host.txt"
    host.write_text(MARKER)
    repo = _repo(tmp_path)
    original = lang_actionlint.repo_config

    def swap(root):
        (root / A).unlink()
        (root / A).symlink_to(host)
        return original(root)

    monkeypatch.setattr(lang_actionlint, "repo_config", swap)
    assert _lint(["--repo", str(repo)]) == core.FAILED
    assert tools.rows("FILE") == []


def test_the_shellcheck_wrapper_drops_the_follow_option_and_the_hosts_options(tmp_path, monkeypatch):
    """actionlint always passes `-x`; with it `source /dev/zero` grows shellcheck without end (adversary, PR 1228)."""
    fake = _script(tmp_path / "sc", 'printf "[%s]" "$@"; printf "|%s|" "$SHELLCHECK_OPTS"\n')
    wrapper = lang_actionlint._shellcheck_wrapper(str(fake), tmp_path)
    monkeypatch.setenv("SHELLCHECK_OPTS", "-x")
    args = ["--format=json", "-x", "--shell", "bash", "--external-sources", "-e", "SC1091", "-"]
    p = subprocess.run([wrapper, *args], capture_output=True, text=True, check=True)
    assert p.stdout == "[--norc][--severity=warning][--format=json][--shell][bash][-e][SC1091][-]||"


def test_a_workflow_name_with_a_control_character_stops_the_check(tmp_path, tools, capsys):
    repo = _repo(tmp_path, {".github/workflows/b\n::error file=x::spoof.yml": WORKFLOW})
    assert _lint(["--repo", str(repo)]) == core.FAILED
    assert "control character" in capsys.readouterr().err and tools.calls() == []


def test_a_tool_that_outlives_the_timeout_is_killed_with_its_helpers(tmp_path, monkeypatch):
    assert SLEEP is not None
    pidfile = tmp_path / "helper.pid"
    tool = _script(tmp_path / "tool", f'{shlex.quote(SLEEP)} 300 &\necho $! > "{pidfile}"\nwait\n')
    monkeypatch.setattr(core, "TOOL_TIMEOUT", 1)
    started = time.monotonic()
    with pytest.raises(core.LintError, match="did not run"):
        core.run_tool([str(tool)], tmp_path)
    assert time.monotonic() - started < 10  # not after the tool's own 300 s
    pid = int(pidfile.read_text())
    for _ in range(50):
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            break
        time.sleep(0.1)
    else:
        os.kill(pid, 9)
        pytest.fail("the helper of a timed-out tool is still running")


@pytest.mark.parametrize("name", ["SIGTERM", "SIGHUP"])
def test_a_signal_sent_to_ade_lint_kills_the_tool_and_its_helper(tmp_path, name):
    """GNU `timeout` and `bin/deadline` send SIGTERM to ade-lint only; the tool is in a session of its own."""
    import signal

    assert SLEEP is not None
    pidfile, ready = tmp_path / "helper.pid", tmp_path / "ready"
    tools = tmp_path / "tools"
    _script(tools / "actionlint", f'[ "$1" = -version ] && exit 0\n{shlex.quote(SLEEP)} 300 &\n'
                                  f'echo $! > "{pidfile}"\n: > "{ready}"\nwait\n')
    git_dir = tmp_path / "gitbin"
    git_dir.mkdir()
    (git_dir / "git").symlink_to(GIT)
    repo = make_repo(tmp_path / "repo", {A: WORKFLOW})
    tmpdir = tmp_path / "tmp"
    tmpdir.mkdir()
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    # Minimal PATH without /usr/bin or /bin (as on NixOS) so the test does not rely on ambient sleep/touch.
    env.update(PATH=os.pathsep.join([str(tools), str(git_dir)]), TMPDIR=str(tmpdir))
    cmd = [sys.executable, str(ROOT / "bin" / "ade-lint"), "--lang", "actionlint", "--repo", str(repo)]
    with subprocess.Popen(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
        try:
            for _ in range(100):
                if ready.exists():
                    break
                time.sleep(0.1)
            else:
                pytest.fail("the fake actionlint never started")
            pid = int(pidfile.read_text())
            proc.send_signal(getattr(signal, name))
            _, err = proc.communicate(timeout=10)
        finally:
            proc.kill()
    assert proc.returncode == 128 + getattr(signal, name) and b"stopped by signal" in err
    for _ in range(50):
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            break
        time.sleep(0.1)
    else:
        os.kill(pid, 9)
        pytest.fail("the helper of the tool is still running after ade-lint was signalled")
    assert list(tmpdir.iterdir()) == []  # the temporary copy is removed too


def test_a_tool_runs_in_a_session_of_its_own(tmp_path):
    """No controlling terminal either: `source /dev/tty` in a script cannot reach the operator's."""
    out = tmp_path / "sid"
    code = "import os,sys; open(sys.argv[1], 'w').write(str(os.getsid(0)))"
    tool = _script(tmp_path / "tool", f'{shlex.quote(sys.executable)} -c {shlex.quote(code)} "$1"\n')
    assert core.run_tool([str(tool), str(out)], tmp_path) == 0
    assert int(out.read_text()) != os.getsid(0)

# --- the real program --------------------------------------------------------------------------------------

real = pytest.mark.skipif(REAL_ACTIONLINT is None, reason="actionlint is not on PATH")


@pytest.fixture
def clean_env(monkeypatch):
    for name in core.GIT_LOCATION_VARS:
        monkeypatch.delenv(name, raising=False)


def _real(repo: Path, capfd) -> tuple[int, str]:
    rc = _lint(["--repo", str(repo)])
    out = capfd.readouterr()
    return rc, out.out + out.err


@real
def test_real_actionlint_passes_a_clean_workflow_and_flags_a_broken_one(tmp_path, clean_env, capfd):
    rc, _ = _real(_repo(tmp_path), capfd)
    assert rc == core.CLEAN
    bad = WORKFLOW.replace("echo hi", "echo ${{ nope }}")
    rc, text = _real(make_repo(tmp_path / "bad", {A: bad}), capfd)
    assert rc == core.FINDINGS and 'undefined variable "nope"' in text


@real
def test_real_actionlint_applies_the_repos_labels_and_ignore_rules(tmp_path, clean_env, capfd):
    odd = WORKFLOW.replace("ubuntu-latest", "mine")
    assert _real(make_repo(tmp_path / "plain", {A: odd}), capfd)[0] == core.FINDINGS
    labels = {A: odd, ".github/actionlint.yaml": "self-hosted-runner:\n  labels: [mine]\n"}
    assert _real(make_repo(tmp_path / "labels", labels), capfd)[0] == core.CLEAN
    broken = WORKFLOW.replace("echo hi", "echo ${{ nope }}")
    ignore = {A: broken, ".github/actionlint.yaml": "paths:\n  .github/workflows/*.yml:\n    ignore:\n      - 'undefined variable'\n"}
    assert _real(make_repo(tmp_path / "ignore", ignore), capfd)[0] == core.CLEAN


@real
def test_real_actionlint_could_not_run_on_a_config_it_cannot_read(tmp_path, clean_env, capfd):
    rc, _ = _real(make_repo(tmp_path / "bad", {A: WORKFLOW, ".github/actionlint.yaml": "self-hosted-runner: [unclosed\n"}), capfd)
    assert rc == core.FAILED


@real
def test_real_actionlint_never_reads_a_local_action_by_a_path_that_leaves_the_repo(tmp_path, clean_env, capfd):
    """Run with a project root, actionlint reads `<root>/<path>/action.yml` and quotes what is wrong in it (verified with
    actionlint 1.7.12): so the copy has no `.git`, and a `uses:` path out of the repo finds nothing."""
    outside = tmp_path / "outside" / "x"
    outside.mkdir(parents=True)
    (outside / "action.yml").write_text(f"name: [{MARKER}\n")
    up = "../" * 40
    uses = f"./{up}{str(outside).lstrip('/')}"
    wf = WORKFLOW.replace("run: echo hi", f"uses: {uses}")
    rc, text = _real(make_repo(tmp_path / "repo", {A: wf}), capfd)
    assert rc == core.CLEAN and MARKER not in text


@real
def test_real_actionlint_never_reads_a_symlinked_local_action(tmp_path, clean_env, capfd):
    host = tmp_path / "host.txt"
    host.write_text(f"name: [{MARKER}\n")
    repo = make_repo(tmp_path / "repo", {A: WORKFLOW.replace("run: echo hi", "uses: ./act")})
    (repo / "act").mkdir()
    (repo / "act/action.yml").symlink_to(host)
    _git(repo, "add", "-A")
    rc, text = _real(repo, capfd)
    assert rc == core.CLEAN and MARKER not in text


@real
def test_real_actionlint_checks_a_workflow_named_like_an_option(tmp_path, clean_env, capfd):
    bad = WORKFLOW.replace("echo hi", "echo ${{ nope }}")
    for name in ("-x.yml", "@x.yml"):
        rc, text = _real(make_repo(tmp_path / name[0].replace("-", "dash").replace("@", "at"), {f".github/workflows/{name}": bad}), capfd)
        assert rc == core.FINDINGS and "nope" in text


@real
@pytest.mark.skipif(REAL_SHELLCHECK is None, reason="shellcheck is not on PATH")
def test_real_shellcheck_findings_are_warnings_and_errors_only(tmp_path, clean_env, capfd):
    style = WORKFLOW.replace("echo hi", "echo $HOME")  # SC2086: an info, a style matter
    assert _real(make_repo(tmp_path / "style", {A: style}), capfd)[0] == core.CLEAN
    warn = WORKFLOW.replace("echo hi", "rm $(ls)")  # SC2046: a warning
    rc, text = _real(make_repo(tmp_path / "warn", {A: warn}), capfd)
    assert rc == core.FINDINGS and "SC2046" in text


@real
@pytest.mark.skipif(REAL_SHELLCHECK is None, reason="shellcheck is not on PATH")
@pytest.mark.parametrize("script", ["source /dev/zero", "# shellcheck source=/dev/zero\n          source /dev/null"])
def test_real_shellcheck_follows_no_source_so_an_endless_file_is_harmless(tmp_path, clean_env, capfd, monkeypatch, script):
    monkeypatch.setattr(core, "TOOL_TIMEOUT", 5)  # a followed /dev/zero would hit this limit and fail the run
    started = time.monotonic()
    rc, _ = _real(make_repo(tmp_path / "zero", {A: WORKFLOW.replace("echo hi", script)}), capfd)
    assert rc == core.CLEAN and time.monotonic() - started < 4


def _audit_finding(rule: str, severity: str, confidence: str, desc: str = "example") -> dict:
    return {
        "ident": rule,
        "desc": desc,
        "determinations": {"severity": severity, "confidence": confidence},
        "locations": [{
            "symbolic": {"kind": "Primary", "key": {"Local": {"verbatim_path": A}}},
            "concrete": {"location": {"start_point": {"row": 5}}},
        }],
    }


@pytest.mark.parametrize(("strict", "expected"), [(False, core.CLEAN), (True, core.FINDINGS)])
def test_zizmor_threshold_and_safe_execution(tmp_path, tools, monkeypatch, capsys, strict, expected):
    repo = _repo(tmp_path, {A: WORKFLOW, ".github/zizmor.yml": "unsafe config"})
    (repo / ".gitignore").write_text("*\n")
    monkeypatch.setenv("GH_TOKEN", "token")
    monkeypatch.setenv("ZIZMOR_CONFIG", "host-config")
    monkeypatch.setenv("ZIZMOR_OFFLINE", "false")
    monkeypatch.setenv("ZIZMOR_NO_ONLINE_AUDITS", "false")
    monkeypatch.setenv("ZIZMOR_REPORT", json.dumps([
        _audit_finding("unpinned-uses", "Low", "Low"),
        _audit_finding("at-threshold", "Medium", "Medium", "extra\n::error::fake\x1b"),
        _audit_finding("severity-too-low", "Low", "High"),
        _audit_finding("confidence-too-low", "High", "Low"),
    ]))
    _script(tools.directory / "zizmor", """\
test "$#" = 8 &&
test "$1 $2 $3 $4 $5 $6 $7" = "--offline --no-config --no-ignores --strict-collection --format=json-v1 --no-exit-codes --" &&
test "$8" = ".github/workflows/a.yml" &&
test -f "$8" && test ! -e .git && test ! -e .github/zizmor.yml &&
test "${GH_TOKEN+x}${ZIZMOR_CONFIG+x}${ZIZMOR_OFFLINE+x}${ZIZMOR_NO_ONLINE_AUDITS+x}" = "" || exit 2
printf '%s' "$ZIZMOR_REPORT"
""")
    flags = ["--strict-workflows"] if strict else []
    assert _lint(["--repo", str(repo), *flags]) == expected
    shown = capsys.readouterr()
    assert f"advisory: {A}:6: unpinned-uses" in shown.out
    label = "finding" if strict else "advisory"
    assert f"{label}: {A}:6: at-threshold (medium severity, medium confidence): extra?::error::fake?" in shown.out
    assert "too-low" not in shown.out
    assert "1 medium-or-higher finding(s)" in shown.err


def test_zizmor_pins_alone_do_not_fail_strict_mode(tmp_path, tools, capsys):
    report = json.dumps([_audit_finding("unpinned-uses", "High", "High")])
    _script(tools.directory / "zizmor", f"printf '%s' {shlex.quote(report)}\n")
    assert _lint(["--repo", str(_repo(tmp_path)), "--strict-workflows"]) == core.CLEAN
    assert "unpinned-uses advisory finding(s)" in capsys.readouterr().err


@pytest.mark.parametrize("body", ["exit 2\n", "printf '{}'\n", "printf '[{}]'\n"])
def test_zizmor_invalid_run_is_a_tool_failure(tmp_path, tools, capsys, body):
    _script(tools.directory / "zizmor", body)
    assert _lint(["--repo", str(_repo(tmp_path))]) == core.FAILED
    assert "zizmor" in capsys.readouterr().err


def test_strict_mode_requires_zizmor_outside_the_target(tmp_path, tools, capsys):
    repo = _repo(tmp_path)
    _script(repo / "zizmor", "exit 99\n")
    assert _lint(["--repo", str(repo), "--strict-workflows"]) == core.NO_TOOL
    assert "zizmor is not on PATH outside the target repo" in capsys.readouterr().err


@real
@pytest.mark.skipif(shutil.which("zizmor") is None, reason="zizmor is not on PATH")
def test_real_zizmor_json_controls_strict_mode(tmp_path, clean_env, capfd):
    unpinned = WORKFLOW.replace("run: echo hi", "uses: actions/checkout@v7")
    restricted = unpinned.replace("on: push\n", "on: push\npermissions: {}\n")
    restricted = restricted.replace("uses: actions/checkout@v7",
                                    "uses: actions/checkout@v7\n        with:\n          persist-credentials: false")
    repo = _repo(tmp_path, {A: restricted})
    args = ["--repo", str(repo), "--strict-workflows"]
    assert _lint(args) == core.CLEAN
    assert "unpinned-uses" in capfd.readouterr().out
    (repo / A).write_text(restricted.replace("permissions: {}\n", ""))
    assert _lint(args) == core.FINDINGS
    assert "excessive-permissions" in capfd.readouterr().out


@pytest.mark.parametrize(("flags", "expected"), [([], core.FINDINGS), (["--strict-workflows"], core.FAILED)])
def test_actionlint_findings_survive_zizmor_failure_in_advisory_mode(tmp_path, tools, monkeypatch, capsys,
                                                                  flags, expected):
    monkeypatch.setenv("FAKE_RC", "1")
    _script(tools.directory / "zizmor", "exit 1\n")
    assert _lint(["--repo", str(_repo(tmp_path)), *flags]) == expected
    err = capsys.readouterr().err
    assert "zizmor could not audit" in err
    if not flags:
        assert "advisory audit incomplete" in err
        assert "1 file(s), findings" in err


@pytest.mark.skipif(BASH is None, reason="bash is not on PATH")
@pytest.mark.parametrize(("strict", "languages", "want"), [
    ("false", (), ["python3"]),
    ("false", ("CONFIG",), ["uv", "run", "--no-project", "--no-config", "--with", "pyyaml", "python"]),
    ("true", ("ACTIONLINT",), ["uv", "run", "--no-project", "--no-config", "--with", "actionlint-py",
                              "--with", "zizmor", "python"]),
    ("false", ("PYTHON", "ACTIONLINT", "CONFIG"), [
        "uv", "run", "--no-project", "--no-config", "--with", "ruff", "--with", "actionlint-py", "--with",
        "zizmor", "--with", "pyyaml", "python",
    ]),
    ("yes", ("ACTIONLINT",), None),
    ("True", (), None),
])
def test_composite_action_validates_workflow_mode_and_installs_selected_tools(tmp_path, strict, languages, want):
    action_dir = ROOT / ".github" / "actions" / "ade-lint"
    action = yaml.safe_load((action_dir / "action.yml").read_text())
    script = next(step["run"] for step in action["runs"]["steps"] if step["name"] == "Run bin/ade-lint")
    tools = tmp_path / "bin"
    for tool in ("python3", "uv"):
        _script(tools / tool, f"printf '%s\\n' {tool} \"$@\"\n")
    env = {"PATH": str(tools), "ADE_ACTION_PATH": str(action_dir), "ADE_LINT_REPO": str(tmp_path),
           "ADE_LINT_STRICT_WORKFLOWS": strict, "ADE_LINT_SWIFT": "false"}
    env.update({f"ADE_LINT_{lang}": "true" if lang in languages else "false"
                for lang in ("PYTHON", "ACTIONLINT", "CONFIG")})
    run = subprocess.run([BASH, "-c", script], env=env, capture_output=True, text=True, check=False)
    if want is None:
        assert run.returncode == core.FAILED
        assert "strict-workflows must be true or false" in run.stdout
    else:
        want = [*want, "bin/ade-lint", "--repo", str(tmp_path)]
        if strict == "true":
            want.append("--strict-workflows")
        assert run.returncode == core.CLEAN, run.stderr
        assert run.stdout.splitlines() == want


def test_actionlint_tests_do_not_hardcode_bin_bash():
    assert '"/bin/' + 'bash"' not in Path(__file__).read_text()


# --- workflow command sanitization -----------------------------------------------------------------

def test_clean_helpers_neutralize_controls_legacy_and_leading_commands():
    assert lang_actionlint._clean_line("::error::forged") == ":?:error::forged"
    assert lang_actionlint._clean_line("  ::add-mask::secret") == "  :?:add-mask::secret"
    assert lang_actionlint._clean_line("\t::error::tab") == "?::error::tab"
    assert lang_actionlint._clean_line("##[error]forged") == "#?[error]forged"
    assert lang_actionlint._clean_line("\x1b[31mred\x1b[0m") == "?[31mred?[0m"
    assert lang_actionlint._clean_line("use Foo::bar") == "use Foo::bar"
    assert lang_actionlint._clean_multiline(
        "::error::a\r::set-env::X=1\n  ::add-mask::s\n##[error]c\nuse Foo::bar"
    ) == ":?:error::a\n:?:set-env::X=1\n  :?:add-mask::s\n#?[error]c\nuse Foo::bar"


@pytest.mark.parametrize(("rc", "want"), [(0, core.CLEAN), (1, core.FINDINGS), (2, core.FAILED)])
def test_actionlint_output_neutralizes_workflow_commands(tmp_path, tools, capsys, rc, want):
    repo = _repo(tmp_path)
    payload = (
        ".github/workflows/ci.yml:1:1: unexpected key \"foo\" [syntax-check]\\n"
        "\\n"
        "::error::forged\\n"
        "  ::add-mask::secret\\n"
        "##[error]boom\\n"
        "\\033[31mred\\033[0m\\n"
        "a\\r::set-env::FOO=bar\\n"
        "use Foo::bar\\n"
    )
    _script(
        tools.directory / "actionlint",
        'case "$*" in *-version) exit 0;; esac\n'
        f"printf '{payload}'\n"
        f"printf '{payload}' >&2\n"
        f"exit {rc}\n",
    )
    assert _lint(["--repo", str(repo)]) == want
    captured = capsys.readouterr()
    for text in (captured.out, captured.err):
        lines = text.splitlines()
        assert '.github/workflows/ci.yml:1:1: unexpected key "foo" [syntax-check]' in lines
        assert "" in lines
        assert ":?:error::forged" in lines
        assert "  :?:add-mask::secret" in lines
        assert "#?[error]boom" in lines
        assert "?[31mred?[0m" in lines
        assert "a" in lines
        assert ":?:set-env::FOO=bar" in lines
        assert "use Foo::bar" in lines
        assert "\r" not in text and "\x1b" not in text and "##[" not in text
        assert all(not line.lstrip().startswith("::") for line in lines)
    if rc == 2:
        assert "actionlint could not check (exit 2)" in captured.err


def test_actionlint_version_stderr_neutralizes_workflow_commands(tmp_path, tools, capsys):
    repo = _repo(tmp_path)
    _script(
        tools.directory / "actionlint",
        'printf "::error::probe\\r::set-env::X=1\\n  ::add-mask::s\\n##[error]bad\\n\\033[31mred\\n" >&2\n'
        "exit 1\n",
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


def test_zizmor_finding_neutralizes_legacy_and_leading_commands(tmp_path, tools, capsys):
    repo = _repo(tmp_path)
    report = json.dumps([
        _audit_finding("cmd-lead", "Medium", "Medium", "::error::lead ##[error]boom\r::set-env::X=1\x1b[31m"),
        _audit_finding("cmd-mid", "High", "High", "##[warning]mid use Foo::bar"),
    ])
    _script(tools.directory / "zizmor", f"printf '%s' {shlex.quote(report)}\n")
    assert _lint(["--repo", str(repo), "--strict-workflows"]) == core.FINDINGS
    out = capsys.readouterr().out
    lines = out.splitlines()
    assert f"ade-lint: zizmor: finding: {A}:6: cmd-lead (medium severity, medium confidence): " \
        ":?:error::lead #?[error]boom?::set-env::X=1?[31m" in lines
    assert f"ade-lint: zizmor: finding: {A}:6: cmd-mid (high severity, high confidence): " \
        "#?[warning]mid use Foo::bar" in lines
    assert "\r" not in out and "\x1b" not in out and "##[" not in out
    assert all(not line.lstrip().startswith("::") for line in lines)

    bad_file = "::error::wf.yml"
    direct_finding = _audit_finding("cmd-file", "High", "High", "##[error]bad\x1b")
    direct_finding["locations"][0]["symbolic"]["key"]["Local"]["verbatim_path"] = bad_file
    direct_report = json.dumps([direct_finding])
    _script(tools.directory / "zizmor", f"printf '%s' {shlex.quote(direct_report)}\n")
    diagnostics = lang_actionlint._audit_batch(str(tools.directory / "zizmor"), repo, tmp_path, [bad_file])
    assert diagnostics == [
        (":?:error::wf.yml:6: cmd-file (high severity, high confidence): #?[error]bad?", True),
    ]


def test_zizmor_failure_stderr_neutralizes_workflow_commands(tmp_path, tools, capsys):
    repo = _repo(tmp_path)
    _script(
        tools.directory / "zizmor",
        'printf "::error::forged\\r::set-env::X=1\\n##[error]boom\\033[31m\\n" >&2\nexit 2\n',
    )
    assert _lint(["--repo", str(repo)]) == core.FAILED
    err = capsys.readouterr().err
    assert "zizmor could not audit (exit 2): :?:error::forged?::set-env::X=1?#?[error]boom?[31m" in err
    assert "\r" not in err and "\x1b" not in err and "##[" not in err
    assert all(not line.lstrip().startswith("::") for line in err.splitlines())
