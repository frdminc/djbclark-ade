"""bin/ade-lint, Swift module (`lib/ade_lint/lang_swift.py`): file selection, `swiftc -parse`, SwiftLint under the shipped
default config, result codes, and that nothing from the target repo runs or is read as a config.

swiftc and swiftlint are stand-in scripts handed to `core.find_tool` by their path, except in the tests marked real-tool,
which skip when the tool is not installed (a Linux CI job may have no Swift). The process's PATH is never changed
(docs/code-review.md rule 2).
"""
from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

from ade_lint import core, lang_swift  # noqa: E402 - needs the sys.path line above

GIT = shutil.which("git")
REAL_SWIFTC = shutil.which("swiftc")
REAL_SWIFTLINT = shutil.which("swiftlint")
ORIGINAL_PATH = os.environ.get("PATH", os.defpath)
FIND_TOOL = core.find_tool  # the real lookup, whatever a fixture puts in its place
FAKE_NAMES = ("swiftc", "swiftlint")
GOOD = "let answer = 1\n"
DUPLICATED = 'let d = ["a": 1, "a": 2]\n'  # duplicated_key_in_dictionary_literal
SYNTAX_ERROR = "func broken( {\n"
# Both stand-ins log `cwd|arg|arg...`, answer `--version` with $FAKE_<NAME>_VERSION_RC (default 0) and otherwise exit
# $FAKE_<NAME>_RC (default 0). The SwiftLint one also prints $FAKE_LINT_OUT on stdout and $FAKE_LINT_ERR on stderr.
LOGGING = r"""{ printf "%s" "$PWD"; for a in "$@"; do printf "|%s" "$a"; done; printf "\n"; } >> "$FAKE_LOG"
"""
FAKE_SWIFTC = LOGGING + r"""case "$*" in *--version) exit "${FAKE_SWIFTC_VERSION_RC:-0}";; esac
printf '%s' "$FAKE_SWIFTC_OUT" >&2
exit "${FAKE_SWIFTC_RC:-0}"
"""
FAKE_SWIFTLINT = LOGGING + r"""case "$*" in *--version) exit "${FAKE_SWIFTLINT_VERSION_RC:-0}";; esac
printf '%s' "${FAKE_LINT_OUT-[]}"
printf '%s' "$FAKE_LINT_ERR" >&2
exit "${FAKE_SWIFTLINT_RC:-0}"
"""


def _load():
    loader = importlib.machinery.SourceFileLoader("ade_lint_cli", str(ROOT / "bin" / "ade-lint"))
    spec = importlib.util.spec_from_loader("ade_lint_cli", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def _lint(argv: list[str]) -> int:
    """The command, Swift only: another language's module must not change what these tests see."""
    return _load().main(["--lang", "swift", *argv])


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


def _real_lookup(monkeypatch, *entries: str) -> None:
    """The real tool lookup over `entries` followed by the process's own PATH, which itself stays untouched."""
    monkeypatch.setattr(core, "find_tool", FIND_TOOL)
    monkeypatch.setattr(core, "search_path", lambda: os.pathsep.join([*entries, ORIGINAL_PATH]))


@pytest.fixture
def tools(tmp_path, monkeypatch):
    """A directory with stand-in swiftc and swiftlint that `core.find_tool` hands out by path (nothing else supplies
    those two names); git is looked up for real. `Tools.remove(name)` makes a tool not installed."""
    for name in core.GIT_LOCATION_VARS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)  # keep stdout checks hermetic in CI unless a test opts in
    d = tmp_path / "tools"
    log = tmp_path / "tools.log"
    _script(d / "swiftc", FAKE_SWIFTC)
    _script(d / "swiftlint", FAKE_SWIFTLINT)

    def find(name: str, avoid: Path) -> str | None:
        if name not in FAKE_NAMES:
            return FIND_TOOL(name, avoid)
        return str(d / name) if (d / name).is_file() else None

    monkeypatch.setattr(core, "find_tool", find)
    monkeypatch.setenv("FAKE_LOG", str(log))

    class Tools:
        directory = d

        @staticmethod
        def remove(name: str) -> None:
            (d / name).unlink()

        @staticmethod
        def runs(name: str) -> list[tuple[str, list[str]]]:
            """The calls of tool `name` other than its `--version` question, as (cwd, args)."""
            if not log.exists():
                return []
            rows = [line.split("|") for line in log.read_text().splitlines()]
            return [(r[0], r[1:]) for r in rows if (name == "swiftc") == ("-parse" in r) and "--version" not in r]

        @staticmethod
        def questions() -> int:
            return log.read_text().count("--version") if log.exists() else 0

    return Tools


def test_the_tests_leave_the_process_path_alone(tools):
    assert os.environ["PATH"] == ORIGINAL_PATH
    assert "setenv(" + '"PATH"' not in Path(__file__).read_text()


# --- selection -------------------------------------------------------------------------------------

def test_select_takes_the_swift_files_only(tmp_path):
    repo = make_repo(tmp_path / "repo", {"a.swift": GOOD, "sub/b.swift": GOOD, "Package.swift": GOOD, "c.py": "",
                                         "d.swift.txt": "", "e.swiftinterface": "", "f.swiftmodule": ""})
    tracked = core.tracked_files(repo)
    assert lang_swift.select(repo, tracked) == ["Package.swift", "a.swift", "sub/b.swift"]


def test_the_dispatcher_lists_swift_files(tmp_path, tools, capsys):
    repo = make_repo(tmp_path / "repo", {"a.swift": GOOD, "b.py": ""})
    assert _lint(["--repo", str(repo), "--list"]) == core.CLEAN
    assert capsys.readouterr().out.splitlines() == ["swift\ta.swift"]
    assert tools.questions() == 0


def test_a_repo_without_swift_files_is_clean_and_asks_no_tool(tmp_path, tools):
    repo = make_repo(tmp_path / "repo", {"b.py": ""})
    assert _lint(["--repo", str(repo)]) == core.CLEAN
    assert tools.questions() == 0


# --- no tool ----------------------------------------------------------------------------------------

def test_neither_tool_is_exit_3_with_a_message(tmp_path, tools, capsys):
    repo = make_repo(tmp_path / "repo", {"a.swift": GOOD})
    tools.remove("swiftc")
    tools.remove("swiftlint")
    assert _lint(["--repo", str(repo)]) == core.NO_TOOL
    err = capsys.readouterr().err
    assert "neither `swiftc` nor `swiftlint`" in err and "where a Swift toolchain is installed" in err


def test_tools_that_cannot_answer_version_count_as_missing(tmp_path, tools, monkeypatch, capsys):
    repo = make_repo(tmp_path / "repo", {"a.swift": GOOD})
    monkeypatch.setenv("FAKE_SWIFTC_VERSION_RC", "1")  # an Xcode shim without developer tools
    monkeypatch.setenv("FAKE_SWIFTLINT_VERSION_RC", "2")
    assert _lint(["--repo", str(repo)]) == core.NO_TOOL
    assert "failed (exit 1)" in capsys.readouterr().err
    assert tools.runs("swiftc") == [] and tools.runs("swiftlint") == []


@pytest.mark.parametrize("entry", ["absolute", "relative", "empty", "symlink-in", "symlink-out"])
@pytest.mark.parametrize("name", ["swiftc", "swiftlint"])
def test_a_tool_inside_the_target_repo_is_never_run(tmp_path, monkeypatch, entry, name):
    repo = make_repo(tmp_path / "repo", {"a.swift": GOOD})
    marker = tmp_path / "ran"
    evil = _script(repo / ".build" / "bin" / name, f": > '{marker}'\n")
    first = str(evil.parent)
    if entry == "relative":
        first = ".build/bin"
    elif entry == "empty":
        shutil.copy(evil, repo / name)
        first = ""
    elif entry == "symlink-in":
        outside = tmp_path / "linkdir"
        outside.mkdir()
        (outside / name).symlink_to(evil)
        first = str(outside)
    elif entry == "symlink-out":
        outside = tmp_path / "outdir"
        _script(outside / name, f": > '{marker}'\n")
        (repo / "binlink").symlink_to(outside)
        first = str(repo / "binlink")
    empty = tmp_path / "empty-path-dir"
    empty.mkdir()
    monkeypatch.setattr(core, "find_tool", FIND_TOOL)
    monkeypatch.setattr(core, "search_path", lambda: os.pathsep.join([first, str(empty)]))
    monkeypatch.chdir(repo)
    assert _lint([]) == core.NO_TOOL  # nothing else is installed on that PATH
    assert not marker.exists()


# --- swiftc -parse ----------------------------------------------------------------------------------

def test_each_file_is_parsed_on_its_own_at_the_repo_root(tmp_path, tools):
    repo = make_repo(tmp_path / "repo", {"a.swift": GOOD, "sub/b.swift": GOOD})
    tools.remove("swiftlint")
    assert _lint(["--repo", str(repo)]) == core.CLEAN
    runs = tools.runs("swiftc")
    assert [argv for _, argv in runs] == [["-parse", "a.swift"], ["-parse", "sub/b.swift"]]
    assert all(Path(cwd).resolve() == repo.resolve() for cwd, _ in runs)


@pytest.mark.parametrize("name", ["-x.swift", "@list.swift"])
def test_a_file_named_like_an_option_or_response_file_gets_a_path(tmp_path, tools, name):
    repo = make_repo(tmp_path / "repo", {name: GOOD})
    assert _lint(["--repo", str(repo)]) == core.CLEAN
    assert tools.runs("swiftc")[0][1] == ["-parse", f"./{name}"]
    assert f"./{name}" in tools.runs("swiftlint")[0][1]


@pytest.mark.parametrize(("rc", "expected"), [(0, core.CLEAN), (1, core.FINDINGS), (2, core.FAILED), (-11, core.FAILED),
                                               (139, core.FAILED)])
def test_swiftc_exit_status_maps_to_the_result(tmp_path, tools, monkeypatch, rc, expected):
    repo = make_repo(tmp_path / "repo", {"a.swift": GOOD})
    tools.remove("swiftlint")
    monkeypatch.setenv("FAKE_SWIFTC_RC", str(rc % 256))
    assert _lint(["--repo", str(repo)]) == expected


def test_a_failing_swiftc_never_hides_behind_a_clean_swiftlint(tmp_path, tools, monkeypatch):
    repo = make_repo(tmp_path / "repo", {"a.swift": GOOD})
    monkeypatch.setenv("FAKE_SWIFTC_RC", "7")
    assert _lint(["--repo", str(repo)]) == core.FAILED
    assert len(tools.runs("swiftlint")) == 1  # the other tool still ran


def test_swiftc_alone_warns_that_swiftlint_rules_did_not_run(tmp_path, tools, capsys):
    repo = make_repo(tmp_path / "repo", {"a.swift": GOOD})
    tools.remove("swiftlint")
    assert _lint(["--repo", str(repo)]) == core.CLEAN
    assert "`swiftlint` is not available, so its rules were not run" in capsys.readouterr().err


def test_swiftlint_alone_warns_that_syntax_was_not_checked(tmp_path, tools, capsys):
    repo = make_repo(tmp_path / "repo", {"a.swift": GOOD})
    tools.remove("swiftc")
    assert _lint(["--repo", str(repo)]) == core.CLEAN
    assert "`swiftc` is not available, so syntax was not checked" in capsys.readouterr().err


# --- swiftlint --------------------------------------------------------------------------------------

def _finding(repo: Path, rel: str = "a.swift", **extra: object) -> str:
    row = {"character": 18, "file": str(repo / rel), "line": 2, "reason": "Dictionary literals with duplicated keys "
           "will crash at runtime", "rule_id": "duplicated_key_in_dictionary_literal", "severity": "Error",
           "type": "Duplicated Key in Dictionary Literal", **extra}
    return json.dumps([row])


def test_swiftlint_runs_under_the_shipped_default_config_only(tmp_path, tools):
    repo = make_repo(tmp_path / "repo", {"a.swift": GOOD, "sub/.swiftlint.yml": "disabled_rules: [x]\n",
                                         ".swiftlint.yml": "parent_config: https://example.invalid/c.yml\n"})
    tools.remove("swiftc")
    assert _lint(["--repo", str(repo)]) == core.CLEAN
    [(cwd, argv)] = tools.runs("swiftlint")
    assert Path(cwd).resolve() == repo.resolve()
    assert argv.count("--config") == 1 and argv[argv.index("--config") + 1] == str(lang_swift.DEFAULT_CONFIG)
    assert {"lint", "--no-cache", "--quiet", "--strict"} <= set(argv)
    assert not {"--fix", "--autocorrect", "--format", "--use-script-input-files"} & set(argv)
    assert argv[argv.index("--") + 1:] == ["a.swift"]
    assert "--reporter" in argv and argv[argv.index("--reporter") + 1] == "json"
    assert str(repo) not in " ".join(argv)  # the repo's own config is never named


def test_a_finding_is_printed_relative_to_the_repo_and_is_exit_1(tmp_path, tools, monkeypatch, capsys):
    repo = make_repo(tmp_path / "repo", {"sub/a.swift": GOOD})
    tools.remove("swiftc")
    monkeypatch.setenv("FAKE_LINT_OUT", _finding(repo, "sub/a.swift"))
    monkeypatch.setenv("FAKE_SWIFTLINT_RC", "2")
    assert _lint(["--repo", str(repo)]) == core.FINDINGS
    out = capsys.readouterr().out
    assert out == ("sub/a.swift:2:18: error: Dictionary literals with duplicated keys will crash at runtime "
                   "(duplicated_key_in_dictionary_literal)\n")


def test_a_finding_text_cannot_drive_the_terminal(tmp_path, tools, monkeypatch, capsys):
    repo = make_repo(tmp_path / "repo", {"a.swift": GOOD})
    tools.remove("swiftc")
    monkeypatch.setenv("FAKE_LINT_OUT", _finding(repo, reason="\x1b]0;owned\x07 key \x1b[2J"))
    monkeypatch.setenv("FAKE_SWIFTLINT_RC", "2")
    assert _lint(["--repo", str(repo)]) == core.FINDINGS
    out = capsys.readouterr().out
    assert "\x1b" not in out and "\x07" not in out


def test_findings_in_a_clean_looking_exit_are_still_findings(tmp_path, tools, monkeypatch):
    repo = make_repo(tmp_path / "repo", {"a.swift": GOOD})
    tools.remove("swiftc")
    monkeypatch.setenv("FAKE_LINT_OUT", _finding(repo))
    assert _lint(["--repo", str(repo)]) == core.FINDINGS  # exit 0 with a finding list: believe the list


@pytest.mark.parametrize(("out", "rc", "err"), [
    ("[]", 1, "Error: No lintable files found"),   # swiftlint's own failure
    ("", 134, "Could not read configuration"),      # a crash
    ("not json", 0, ""),
    ("{}", 0, ""),
    ("[1]", 0, ""),
    ("[]", 2, ""),                                  # exit 2 means violations: an empty list contradicts it
    ("[]", 0, "warning: 'x' is not a valid rule identifier"),  # a rule the default config names is gone
    ("[]", 127, ""),
])
def test_a_swiftlint_run_that_did_not_work_is_never_clean(tmp_path, tools, monkeypatch, capsys, out, rc, err):
    repo = make_repo(tmp_path / "repo", {"a.swift": GOOD})
    tools.remove("swiftc")
    monkeypatch.setenv("FAKE_LINT_OUT", out)
    monkeypatch.setenv("FAKE_SWIFTLINT_RC", str(rc))
    monkeypatch.setenv("FAKE_LINT_ERR", err)
    assert _lint(["--repo", str(repo)]) == core.FAILED
    assert "swiftlint" in capsys.readouterr().err


def test_a_long_file_list_is_cut_into_batches(tmp_path, tools, monkeypatch):
    names = {f"File{i:03}.swift": GOOD for i in range(20)}
    repo = make_repo(tmp_path / "repo", names)
    tools.remove("swiftc")
    cut = core.batches
    monkeypatch.setattr(core, "batches", lambda files: cut(files, 60))
    assert _lint(["--repo", str(repo)]) == core.CLEAN
    seen = [f for _, argv in tools.runs("swiftlint") for f in argv[argv.index("--") + 1:]]
    assert seen == sorted(names) and len(tools.runs("swiftlint")) > 1


# --- the shipped default config -----------------------------------------------------------------------

def _rules() -> list[str]:
    return re.findall(r"^  - ([a-z_]+)", lang_swift.DEFAULT_CONFIG.read_text(), re.MULTILINE)


def test_the_default_config_lists_rules_and_is_not_a_name_swiftlint_picks_up():
    text = lang_swift.DEFAULT_CONFIG.read_text()
    assert lang_swift.DEFAULT_CONFIG.name != ".swiftlint.yml" and lang_swift.DEFAULT_CONFIG.is_file()
    assert text.count("only_rules:") == 1
    assert not re.search(r"^(opt_in_rules|disabled_rules|excluded|included|custom_rules|parent_config|child_config|"
                         r"swiftlint_version|reporter):", text, re.MULTILINE)
    assert len(_rules()) >= 10 and len(set(_rules())) == len(_rules())


def test_the_default_config_has_no_style_rule():
    style = {"line_length", "trailing_whitespace", "trailing_comma", "identifier_name", "type_name", "force_cast",
             "force_try", "force_unwrapping", "todo", "function_body_length", "file_length", "colon", "comma", "mark",
             "opening_brace", "vertical_whitespace", "unused_import", "unused_declaration"}
    assert not style & set(_rules())


@pytest.mark.skipif(REAL_SWIFTLINT is None, reason="swiftlint is not installed")
def test_real_swiftlint_knows_every_rule_of_the_default_config():
    p = subprocess.run([REAL_SWIFTLINT, "rules"], capture_output=True, text=True, check=False)
    assert p.returncode == 0, p.stderr
    known = set(re.findall(r"^\| ([a-z_]+)\s", p.stdout, re.MULTILINE))
    assert set(_rules()) <= known, sorted(set(_rules()) - known)


# --- real tools -------------------------------------------------------------------------------------

@pytest.fixture
def real(tmp_path, monkeypatch):
    for name in core.GIT_LOCATION_VARS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    tool_dir = tmp_path / "realtools"
    tool_dir.mkdir()
    for name, found in (("swiftc", REAL_SWIFTC), ("swiftlint", REAL_SWIFTLINT)):
        if found:
            (tool_dir / name).symlink_to(found)
    _real_lookup(monkeypatch, str(tool_dir))


@pytest.mark.skipif(REAL_SWIFTC is None or REAL_SWIFTLINT is None, reason="swiftc and swiftlint are not both installed")
def test_real_tools_clean_file(tmp_path, real, capsys):
    repo = make_repo(tmp_path / "repo", {"a.swift": GOOD})
    assert _lint(["--repo", str(repo)]) == core.CLEAN, capsys.readouterr().err


@pytest.mark.skipif(REAL_SWIFTC is None, reason="swiftc is not installed")
def test_real_swiftc_finds_a_syntax_error(tmp_path, real, capfd):
    repo = make_repo(tmp_path / "repo", {"a.swift": GOOD, "bad.swift": SYNTAX_ERROR})
    assert _lint(["--repo", str(repo)]) == core.FINDINGS
    assert "bad.swift:1" in capfd.readouterr().err  # swiftc writes to the real stderr, not to Python's


@pytest.mark.skipif(REAL_SWIFTLINT is None, reason="swiftlint is not installed")
def test_real_swiftlint_finds_a_duplicated_key_and_ignores_the_repos_config(tmp_path, real, capsys):
    repo = make_repo(tmp_path / "repo", {"a.swift": DUPLICATED, "sub/b.swift": DUPLICATED,
                                         ".swiftlint.yml": "only_rules: [todo]\nexcluded: [a.swift]\n",
                                         "sub/.swiftlint.yml": "disabled_rules: [duplicated_key_in_dictionary_literal]\n"})
    assert _lint(["--repo", str(repo)]) == core.FINDINGS
    out = capsys.readouterr().out
    assert "a.swift:1:" in out and "sub/b.swift:1:" in out and "duplicated_key_in_dictionary_literal" in out


@pytest.mark.skipif(REAL_SWIFTLINT is None, reason="swiftlint is not installed")
def test_real_swiftlint_reads_no_config_named_by_the_repo(tmp_path, real, capsys):
    repo = make_repo(tmp_path / "repo", {"a.swift": GOOD, ".swiftlint.yml": "parent_config: https://example.invalid/x\n"
                                                                            "child_config: /etc/passwd\n"})
    assert _lint(["--repo", str(repo)]) in (core.CLEAN, core.NO_TOOL)
    assert "passwd" not in capsys.readouterr().err


@pytest.mark.skipif(REAL_SWIFTC is None or REAL_SWIFTLINT is None, reason="swiftc and swiftlint are not both installed")
def test_this_repos_swift_files_are_clean(real, capsys):
    assert _lint(["--repo", str(ROOT)]) == core.CLEAN, capsys.readouterr()


# --- review fixes (PR 1226): swiftc output, unreadable files, --skip, the CI warning --------------------

def test_swiftc_diagnostics_are_cleaned_before_they_are_shown(tmp_path, tools, monkeypatch, capfd):
    repo = make_repo(tmp_path / "repo", {"a.swift": GOOD})
    tools.remove("swiftlint")
    monkeypatch.setenv("FAKE_SWIFTC_OUT", "a.swift:1:1: error: x\n1 | \x1b]0;owned\x07let \x1b[2J = 1\n")
    monkeypatch.setenv("FAKE_SWIFTC_RC", "1")
    assert _lint(["--repo", str(repo)]) == core.FINDINGS
    err = capfd.readouterr().err
    assert "\x1b" not in err and "\x07" not in err
    assert "a.swift:1:1: error: x" in err and "let" in err  # the text itself is still shown, line by line


def test_real_swiftc_output_with_an_escape_in_a_source_line_is_cleaned(tmp_path, real, capfd):
    if REAL_SWIFTC is None:
        pytest.skip("swiftc is not installed")
    repo = make_repo(tmp_path / "repo", {"a.swift": 'let s = "\x1b]0;owned\x07" +\n'})
    assert _lint(["--repo", str(repo)]) == core.FINDINGS
    assert "\x1b" not in capfd.readouterr().err


def test_a_file_swiftlint_could_not_read_is_never_clean(tmp_path, tools, monkeypatch, capsys):
    repo = make_repo(tmp_path / "repo", {"a.swift": GOOD})
    tools.remove("swiftc")
    monkeypatch.setenv("FAKE_LINT_ERR", "error: Could not read contents of 'a.swift'")  # SwiftLint still exits 0
    assert _lint(["--repo", str(repo)]) == core.FAILED
    assert "could not read a file" in capsys.readouterr().err


@pytest.mark.parametrize(("env", "shown"), [("true", True), ("", False)])
def test_a_missing_swiftlint_is_a_github_warning_only_under_actions(tmp_path, tools, monkeypatch, capsys, env, shown):
    repo = make_repo(tmp_path / "repo", {"a.swift": GOOD})
    tools.remove("swiftlint")
    monkeypatch.setenv("GITHUB_ACTIONS", env)
    assert _lint(["--repo", str(repo)]) == core.CLEAN
    assert ("::warning title=ade-lint swift::" in capsys.readouterr().out) is shown


def test_skip_leaves_one_language_out_and_the_others_run(tmp_path, tools, capsys):
    repo = make_repo(tmp_path / "repo", {"a.swift": GOOD, "b.py": "x = 1\n"})
    tools.remove("swiftc")
    tools.remove("swiftlint")
    cli = _load()
    assert cli.main(["--repo", str(repo)]) == core.NO_TOOL  # swift is checked by default
    assert cli.main(["--repo", str(repo), "--lang", "swift", "--skip", "swift"]) == core.CLEAN  # nothing left to run
    capsys.readouterr()
    cli.main(["--repo", str(repo), "--skip", "swift"])
    err = capsys.readouterr().err
    assert "skipped (--skip): swift" in err and "ade-lint: swift:" not in err and "ade-lint: python:" in err
    assert cli.main(["--repo", str(repo), "--skip", "nosuchlang"]) == core.FAILED
    assert cli.main(["--repo", str(repo), "--list", "--skip", "swift"]) == core.CLEAN
    assert "swift\t" not in capsys.readouterr().out


def test_ci_shares_the_lint_step_and_only_skips_swift():
    workflows = ROOT / ".github" / "workflows"
    assert "uses: ./.github/actions/ade-lint" in (workflows / "test.yml").read_text()
    assert "uses: ./ade/.github/actions/ade-lint" in (workflows / "ade-lint.yml").read_text()
    action = (ROOT / ".github" / "actions" / "ade-lint" / "action.yml").read_text()
    assert "--skip swift" in action and "--lang" not in action


# --- carried 146(e): workflow-command sanitization and symmetric missing-swiftc CI warning ----------

@pytest.mark.parametrize(
    ("payload", "expected"),
    [
        ("::error::forged", ":?:error::forged"),
        ("  ::add-mask::secret", "  :?:add-mask::secret"),
        ("##[error]forged", "#?[error]forged"),
        ("a.swift:1:1: error: use Foo::bar", "a.swift:1:1: error: use Foo::bar"),
    ],
)
def test_swiftc_workflow_commands_are_neutralized(tmp_path, tools, monkeypatch, capsys, payload, expected):
    repo = make_repo(tmp_path / "repo", {"a.swift": GOOD})
    tools.remove("swiftlint")
    monkeypatch.setenv("FAKE_SWIFTC_OUT", f"a.swift:1:1: error: bad\n{payload}\n")
    monkeypatch.setenv("FAKE_SWIFTC_RC", "1")
    assert _lint(["--repo", str(repo)]) == core.FINDINGS
    lines = capsys.readouterr().err.splitlines()
    assert expected in lines
    assert all(not line.lstrip().startswith("::") and "##[" not in line for line in lines)


@pytest.mark.parametrize(
    ("rel", "extra", "expected_prefix"),
    [
        ("::error::forged.swift", {}, "./::error::forged.swift:2:18: "),
        ("  ::error::forged.swift", {}, "./  ::error::forged.swift:2:18: "),
        ("dir/##[error]x.swift", {}, "dir/#?[error]x.swift:2:18: "),
        ("a\n::error::forged.swift", {}, "a?::error::forged.swift:2:18: "),
        ("::error::\n##[warn]x.swift", {}, "./::error::?#?[warn]x.swift:2:18: "),
        (
            "a.swift",
            {"severity": "##[Error]", "reason": "bad ##[warn]\n::error::x", "rule_id": "r##[1]",
             "line": "2\n::warning::x", "character": "18\n##[z]"},
            "a.swift:2?::warning::x:18?#?[z]: #?[error]: bad #?[warn]?::error::x (r#?[1])",
        ),
    ],
)
def test_swiftlint_finding_workflow_commands_are_neutralized(
    tmp_path, tools, monkeypatch, capsys, rel, extra, expected_prefix,
):
    repo = make_repo(tmp_path / "repo", {"a.swift": GOOD})
    tools.remove("swiftc")
    monkeypatch.setenv("FAKE_LINT_OUT", _finding(repo, rel, **extra))
    monkeypatch.setenv("FAKE_SWIFTLINT_RC", "2")
    assert _lint(["--repo", str(repo)]) == core.FINDINGS
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 1
    assert lines[0].startswith(expected_prefix)
    assert not lines[0].lstrip().startswith("::")
    assert "##[" not in lines[0]


@pytest.mark.parametrize(
    ("tool", "rc", "err"),
    [
        ("swiftc", "2", "::warning::forged\n##[error]boom\n"),
        ("swiftlint", "1", "::warning::forged\n##[error]boom\n"),
        ("swiftlint", "0", "warning: 'x' is not a valid rule identifier\n  ::warning::forged\n##[error]boom\n"),
        ("swiftlint", "0", "error: Could not read contents of 'a.swift'\n::warning::forged\n##[error]boom\n"),
    ],
)
def test_tool_stderr_tails_neutralize_workflow_commands(tmp_path, tools, monkeypatch, capsys, tool, rc, err):
    repo = make_repo(tmp_path / "repo", {"a.swift": GOOD})
    other = "swiftlint" if tool == "swiftc" else "swiftc"
    tools.remove(other)
    if tool == "swiftc":
        monkeypatch.setenv("FAKE_SWIFTC_OUT", err)
        monkeypatch.setenv("FAKE_SWIFTC_RC", rc)
    else:
        monkeypatch.setenv("FAKE_LINT_OUT", "[]")
        monkeypatch.setenv("FAKE_LINT_ERR", err)
        monkeypatch.setenv("FAKE_SWIFTLINT_RC", rc)
    assert _lint(["--repo", str(repo)]) == core.FAILED
    stderr = capsys.readouterr().err
    assert "#?[error]boom" in stderr
    assert ":?:warning::forged" in stderr
    assert all(not line.lstrip().startswith("::") and "##[" not in line for line in stderr.splitlines())


@pytest.mark.parametrize("tool", ["swiftc", "swiftlint"])
def test_tool_probe_stderr_neutralizes_workflow_commands(tmp_path, tools, capsys, tool):
    repo = make_repo(tmp_path / "repo", {"a.swift": GOOD})
    other = "swiftlint" if tool == "swiftc" else "swiftc"
    tools.remove(other)
    _script(tools.directory / tool, "printf '::warning::forged\\n##[error]probe\\n' >&2\nexit 1\n")
    assert _lint(["--repo", str(repo)]) == core.NO_TOOL
    stderr = capsys.readouterr().err
    assert ":?:warning::forged" in stderr
    assert "#?[error]probe" in stderr
    assert all(not line.lstrip().startswith("::") and "##[" not in line for line in stderr.splitlines())


@pytest.mark.parametrize(("env", "shown"), [("true", True), ("", False)])
def test_a_missing_swiftc_is_a_github_warning_only_under_actions(tmp_path, tools, monkeypatch, capsys, env, shown):
    repo = make_repo(tmp_path / "repo", {"a.swift": GOOD})
    tools.remove("swiftc")
    monkeypatch.setenv("GITHUB_ACTIONS", env)
    assert _lint(["--repo", str(repo)]) == core.CLEAN
    out = capsys.readouterr().out
    expected = ("::warning title=ade-lint swift::swiftc is not available on this runner, so only SwiftLint ran "
                "(Swift syntax check skipped)")
    assert (expected in out.splitlines()) is shown
    assert len(tools.runs("swiftlint")) == 1
