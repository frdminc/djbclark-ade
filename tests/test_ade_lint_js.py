"""bin/ade-lint, the js module (`lib/ade_lint/lang_js.py`): which files, which oxlint config, what is refused, result
codes, `node --check`, and that nothing from the target repo runs.

No network. oxlint and node are stand-in scripts handed to `core.find_tool` by their path, except in the tests marked
real-tool, which skip when the tool is missing. The process's PATH is never changed (docs/code-review.md rule 2).
"""
from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

from ade_lint import core, lang_js  # noqa: E402 - needs the sys.path line above

GIT = shutil.which("git")
REAL_OXLINT = shutil.which("oxlint")
REAL_NODE = shutil.which("node")
DEFAULT = str(lang_js.DEFAULT_CONFIG)
MARKER = "ADE_LINT_MARKER_4711"  # stands for the content of a file ade-lint must never show
ORIGINAL_PATH = os.environ.get("PATH", os.defpath)
FIND_TOOL = core.find_tool  # the real lookup, whatever a fixture puts in its place
FAKE_NAMES = ("oxlint", "node")
ERROR = {"message": "boom", "code": "eslint(no-debugger)", "severity": "error", "filename": "a.js",
         "labels": [{"span": {"line": 3, "column": 4}}]}
WARNING = {**ERROR, "severity": "warning"}
# Logs `cwd|arg|arg...`; answers `--version`; then prints an oxlint JSON report with $FAKE_FILES files (default: all it
# was given after `--`) and $FAKE_DIAGNOSTICS, and exits $FAKE_RC. $FAKE_STDOUT replaces the whole report.
FAKE_OXLINT = r"""{ printf "%s" "$PWD"; for a in "$@"; do printf "|%s" "$a"; done; printf "\n"; } >> "$FAKE_LOG"
n=0; files=
for a in "$@"; do
    [ "$a" = --version ] && { echo "Version: 0.0.0"; exit "${FAKE_VERSION_RC:-0}"; }
    [ -n "$files" ] && n=$((n + 1))
    [ "$a" = -- ] && files=1
done
if [ -n "${FAKE_STDOUT+x}" ]; then printf '%s' "$FAKE_STDOUT"
else printf '{"diagnostics": %s, "number_of_files": %s, "number_of_rules": 1}' "${FAKE_DIAGNOSTICS:-[]}" "${FAKE_FILES:-$n}"
fi
exit "${FAKE_RC:-0}"
"""
FAKE_NODE = r"""{ printf "%s" "$PWD"; for a in "$@"; do printf "|%s" "$a"; done; printf "\n"; } >> "$FAKE_LOG"
for a in "$@"; do [ "$a" = --version ] && { echo v0.0.0; exit 0; }; done
exit "${FAKE_NODE_RC:-0}"
"""


def _load():
    loader = importlib.machinery.SourceFileLoader("ade_lint_cli", str(ROOT / "bin" / "ade-lint"))
    spec = importlib.util.spec_from_loader("ade_lint_cli", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def _lint(repo: Path, *argv: str) -> int:
    """The command, js only: another language's module must not change what these tests see."""
    return _load().main(["--lang", "js", "--repo", str(repo), *argv])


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
    """Fake oxlint and node that `core.find_tool` hands out by their path; git is looked up for real."""
    for name in core.GIT_LOCATION_VARS:
        monkeypatch.delenv(name, raising=False)
    d = tmp_path / "tools"
    log = tmp_path / "tools.log"
    _script(d / "oxlint", FAKE_OXLINT)
    _script(d / "node", FAKE_NODE)

    def find(name: str, avoid: Path) -> str | None:
        if name not in FAKE_NAMES:
            return FIND_TOOL(name, avoid)
        return str(d / name) if (d / name).is_file() else None

    monkeypatch.setattr(core, "find_tool", find)
    monkeypatch.setenv("FAKE_LOG", str(log))

    class Tools:
        directory = d

        @staticmethod
        def reset() -> None:
            log.unlink(missing_ok=True)

        @staticmethod
        def all_calls() -> list[tuple[str, list[str]]]:
            if not log.exists():
                return []
            rows = [line.split("|") for line in log.read_text().splitlines()]
            return [(row[0], row[1:]) for row in rows]

        @classmethod
        def oxlint(cls) -> list[list[str]]:
            """Argument lists of the oxlint check runs (not the `--version` question)."""
            return [a for _, a in cls.all_calls() if "--" in a and "--check" not in a]

        @classmethod
        def node(cls) -> list[list[str]]:
            return [a for _, a in cls.all_calls() if "--check" in a]

    return Tools


def _files(argv: list[str]) -> list[str]:
    return argv[argv.index("--") + 1:]


def _config(argv: list[str]) -> str:
    return argv[argv.index("-c") + 1]


# --- selection -------------------------------------------------------------------------------------

def test_select_takes_js_and_ts_files_only(tmp_path):
    names = ["a.js", "b.mjs", "c.cjs", "d.jsx", "e.ts", "f.mts", "g.cts", "h.tsx", "i.d.ts", "j.json", "k.py", "js"]
    repo = make_repo(tmp_path / "repo", {n: "" for n in names})
    assert lang_js.select(repo, core.tracked_files(repo)) == sorted(n for n in names if n[0] in "abcdefghi")


# --- configs ---------------------------------------------------------------------------------------

def test_files_without_a_repo_config_use_the_shipped_default(tmp_path, tools):
    repo = make_repo(tmp_path / "repo", {"a.js": "", "sub/b.ts": ""})
    assert _lint(repo) == core.CLEAN
    [argv] = tools.oxlint()
    assert _config(argv) == DEFAULT and _files(argv) == ["a.js", "sub/b.ts"]
    assert "--no-ignore" in argv and "--disable-nested-config" in argv and "--fix" not in argv
    assert {c for c, _ in tools.all_calls()} == {str(repo.resolve())}
    assert json.loads(lang_js.DEFAULT_CONFIG.read_text()) == {
        "categories": {"correctness": "error"},
        "rules": {
            "eslint/no-constructor-return": "error",
            "eslint/no-self-compare": "error",
            "eslint/no-unreachable-loop": "error",
        },
    }


def test_the_nearest_repo_config_decides_per_file(tmp_path, tools):
    repo = make_repo(tmp_path / "repo", {
        ".oxlintrc.json": "{}", "a.js": "", "pkg/.oxlintrc.jsonc": "{} // x", "pkg/b.js": "", "pkg/deep/c.ts": "",
        "other/d.js": ""})
    assert _lint(repo) == core.CLEAN
    runs = {_config(a): _files(a) for a in tools.oxlint()}
    assert runs == {".oxlintrc.json": ["a.js", "other/d.js"], "pkg/.oxlintrc.jsonc": ["pkg/b.js", "pkg/deep/c.ts"]}
    assert all("--no-ignore" not in a for a in tools.oxlint())


def test_a_subdirectory_config_leaves_the_rest_to_the_default(tmp_path, tools):
    repo = make_repo(tmp_path / "repo", {"a.js": "", "pkg/.oxlintrc.json": "{}", "pkg/b.js": ""})
    assert _lint(repo) == core.CLEAN
    assert {_config(a): _files(a) for a in tools.oxlint()} == {DEFAULT: ["a.js"], "pkg/.oxlintrc.json": ["pkg/b.js"]}


def test_jsonc_comments_and_trailing_commas_are_accepted(tmp_path, tools):
    text = '// c\n{ /* c */ "rules": {"no-debugger": "error", "x//y": "off",}, "ignorePatterns": ["a/*.js",], }\n'
    repo = make_repo(tmp_path / "repo", {".oxlintrc.json": text, "a.js": ""})
    assert _lint(repo) == core.CLEAN
    assert len(tools.oxlint()) == 1


def test_a_config_of_your_own_may_be_untracked_but_what_it_extends_must_not_be(tmp_path, tools, capsys):
    repo = make_repo(tmp_path / "repo", {"a.js": "", "base.json": "{}"})
    (repo / ".oxlintrc.json").write_text("{}")
    assert _lint(repo) == core.CLEAN
    (repo / ".oxlintrc.json").write_text('{"extends": ["./own.json"]}')
    (repo / "own.json").write_text("{}")
    tools.reset()
    _refused(repo, tools, capsys, "extends")


def test_a_config_may_extend_a_tracked_json_file(tmp_path, tools):
    repo = make_repo(tmp_path / "repo", {".oxlintrc.json": '{"extends": ["./cfg/base.json"]}',
                                         "cfg/base.json": '{"extends": ["../cfg/more.jsonc"]}', "cfg/more.jsonc": "{}",
                                         "a.js": ""})
    assert _lint(repo) == core.CLEAN


def _refused(repo, tools, capsys, why: str = "") -> None:
    assert _lint(repo) == core.FAILED
    err = capsys.readouterr().err
    assert "oxlint was not run" in err and why in err and MARKER not in err
    assert tools.all_calls() == []  # not even `--version`: nothing from the repo runs after a refusal


@pytest.mark.parametrize("name", ["oxlint.config.ts", "oxlint.config.mts", "oxlint.config.js", ".oxlintrc.js",
                                  ".oxlintrc"])
def test_a_config_written_in_code_is_refused(tmp_path, tools, capsys, name):
    repo = make_repo(tmp_path / "repo", {name: f"// {MARKER}\nexport default {{}}\n", "a.js": ""})
    _refused(repo, tools, capsys, "written in code")


def test_a_nearer_code_config_is_refused_but_a_farther_one_is_not_loaded(tmp_path, tools, capsys):
    # `.oxlintrc` (no extension) is no source file, so only its directory decides; a file `oxlint.config.ts` is
    # itself a TypeScript file of its directory, and so always the nearest one for itself
    repo = make_repo(tmp_path / "repo", {".oxlintrc": "x", "pkg/.oxlintrc.json": "{}", "pkg/a.js": ""})
    assert _lint(repo) == core.CLEAN
    assert _config(tools.oxlint()[0]) == "pkg/.oxlintrc.json"
    tools.reset()
    (repo / "pkg" / ".oxlintrc").write_text("x")
    _refused(repo, tools, capsys, "pkg")


def test_two_configs_in_one_directory_are_refused(tmp_path, tools, capsys):
    repo = make_repo(tmp_path / "repo", {".oxlintrc.json": "{}", ".oxlintrc.jsonc": "{}", "a.js": ""})
    _refused(repo, tools, capsys)


@pytest.mark.parametrize("text, why", [
    ('{"jsPlugins": ["./p.cjs"]}', "jsPlugins"),
    ('{"overrides": [{"files": ["*.js"], "jsPlugins": ["./p.cjs"]}]}', "jsPlugins"),
    ('{"options": {"typeAware": true}}', "type-aware"),
    ('{"options": {"typeCheck": 1}}', "type-aware"),
    ('{"someNewKey": 1}', "not known to be safe"),
    ('{"overrides": [{"files": [], "someNewKey": 1}]}', "overrides"),
    ('{"options": "x"}', "options"),
    ('{"extends": "./a.json"}', "extends"),
    ('{"rules": {"a": 1}, "rules": {}}', "cannot parse"),
    (f'{{"rules": {MARKER}}}', "cannot parse"),
    ('["x"]', "not a JSON object"),
    ("", "cannot parse"),
])
def test_unsafe_or_unreadable_config_content_is_refused(tmp_path, tools, capsys, text, why):
    repo = make_repo(tmp_path / "repo", {".oxlintrc.json": text, "a.js": ""})
    _refused(repo, tools, capsys, why)


@pytest.mark.parametrize("extend", ["~/x.json", "$HOME/x.json", "some-package", "./plug.cjs", "./missing.json",
                                    "../outside.json", "/etc/hosts", "./untracked.json", "./.git/config.json",
                                    "./link.json"])
def test_an_extends_that_is_not_a_tracked_json_file_of_the_repo_is_refused(tmp_path, tools, capsys, extend):
    repo = make_repo(tmp_path / "repo", {".oxlintrc.json": json.dumps({"extends": [extend]}), "plug.cjs": "{}",
                                         "a.js": ""})
    (tmp_path / "outside.json").write_text(MARKER)
    (repo / "untracked.json").write_text("{}")
    (repo / "link.json").symlink_to(tmp_path / "outside.json")
    _refused(repo, tools, capsys, "extends")


def test_a_refused_file_deep_in_the_extends_tree_refuses_the_run(tmp_path, tools, capsys):
    repo = make_repo(tmp_path / "repo", {".oxlintrc.json": '{"extends": ["a.json"]}',
                                         "a.json": '{"extends": ["b.json"]}', "b.json": '{"jsPlugins": ["x"]}',
                                         "x.js": ""})
    _refused(repo, tools, capsys, "jsPlugins")


def test_an_extends_cycle_is_refused(tmp_path, tools, capsys):
    repo = make_repo(tmp_path / "repo", {".oxlintrc.json": '{"extends": ["a.json"]}', "a.json": '{"extends": ["a.json"]}',
                                         "x.js": ""})
    _refused(repo, tools, capsys, "cycle")


def test_a_symlinked_config_must_lead_to_a_tracked_file_of_the_repo(tmp_path, tools, capsys):
    (tmp_path / "outside.json").write_text(MARKER)
    repo = make_repo(tmp_path / "repo", {"real.json": "{}", "a.js": ""})
    (repo / ".oxlintrc.json").symlink_to("real.json")
    assert _lint(repo) == core.CLEAN  # untracked link, tracked target: allowed, like an own untracked config
    (repo / ".oxlintrc.json").unlink()
    (repo / ".oxlintrc.json").symlink_to(tmp_path / "outside.json")
    tools.reset()
    _refused(repo, tools, capsys, "git-tracked")


# --- tools and result codes ------------------------------------------------------------------------

def test_a_clean_run_says_how_many_files_it_checked(tmp_path, tools, capsys):
    repo = make_repo(tmp_path / "repo", {"a.js": "", "b.ts": ""})
    assert _lint(repo) == core.CLEAN
    assert "2 file(s), clean" in capsys.readouterr().err


def test_an_error_diagnostic_is_a_finding_and_is_shown(tmp_path, tools, capsys, monkeypatch):
    repo = make_repo(tmp_path / "repo", {"a.js": ""})
    monkeypatch.setenv("FAKE_DIAGNOSTICS", json.dumps([ERROR]))
    monkeypatch.setenv("FAKE_RC", "1")
    assert _lint(repo) == core.FINDINGS
    out = capsys.readouterr()
    assert "a.js:3:4: error eslint(no-debugger): boom" in out.out


def test_a_warning_alone_is_shown_and_does_not_fail(tmp_path, tools, capsys, monkeypatch):
    repo = make_repo(tmp_path / "repo", {".oxlintrc.json": "{}", "a.js": ""})
    monkeypatch.setenv("FAKE_DIAGNOSTICS", json.dumps([WARNING]))
    assert _lint(repo) == core.CLEAN
    out = capsys.readouterr()
    assert "warning" in out.out and "1 warning(s)" in out.err


def test_exit_1_without_an_error_diagnostic_is_a_finding(tmp_path, tools, monkeypatch):
    repo = make_repo(tmp_path / "repo", {"a.js": ""})
    monkeypatch.setenv("FAKE_RC", "1")
    assert _lint(repo) == core.FINDINGS


@pytest.mark.parametrize("env", [{"FAKE_RC": "2"}, {"FAKE_RC": "1", "FAKE_STDOUT": "Failed to parse"},
                                 {"FAKE_STDOUT": "not json"}, {"FAKE_STDOUT": "[]"}, {"FAKE_STDOUT": ""},
                                 {"FAKE_STDOUT": '{"diagnostics": 1, "number_of_files": 1}'}, {"FAKE_RC": "139"}])
def test_a_failed_or_unreadable_oxlint_run_is_not_clean_and_not_findings(tmp_path, tools, monkeypatch, env):
    repo = make_repo(tmp_path / "repo", {"a.js": ""})
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    assert _lint(repo) == core.FAILED


def test_control_characters_from_a_tool_or_a_file_name_never_reach_the_terminal(tmp_path, tools, capsys, monkeypatch):
    repo = make_repo(tmp_path / "repo", {"a.js": ""})
    bad = {**ERROR, "message": "x\x1b[31mred", "filename": "a\x1b]0;t\x07.js"}
    monkeypatch.setenv("FAKE_DIAGNOSTICS", json.dumps([bad]))
    monkeypatch.setenv("FAKE_RC", "1")
    assert _lint(repo) == core.FINDINGS
    out = capsys.readouterr().out
    assert "\x1b" not in out and "\x07" not in out and "x?[31mred" in out


def test_files_the_repos_ignores_skip_are_counted(tmp_path, tools, capsys, monkeypatch):
    repo = make_repo(tmp_path / "repo", {".oxlintrc.json": '{"ignorePatterns": ["b.js"]}', "a.js": "", "b.js": ""})
    monkeypatch.setenv("FAKE_FILES", "1")
    assert _lint(repo) == core.CLEAN
    err = capsys.readouterr().err
    assert "1 of 2 file(s) checked" in err and "skip the rest" in err


def test_missing_oxlint_is_not_clean(tmp_path, tools, capsys):
    repo = make_repo(tmp_path / "repo", {"a.ts": ""})
    (tools.directory / "oxlint").unlink()
    assert _lint(repo) == core.NO_TOOL
    err = capsys.readouterr().err
    assert "oxlint" in err and "npx" in err and tools.all_calls() == []


def test_an_oxlint_that_does_not_answer_version_is_not_clean(tmp_path, tools, monkeypatch):
    repo = make_repo(tmp_path / "repo", {"a.ts": ""})
    monkeypatch.setenv("FAKE_VERSION_RC", "1")
    assert _lint(repo) == core.NO_TOOL
    assert tools.oxlint() == []


def test_node_is_needed_only_for_files_it_checks(tmp_path, tools):
    ts = make_repo(tmp_path / "ts", {"a.ts": "", "b.js": ""})
    (tools.directory / "node").unlink()
    assert _lint(ts) == core.CLEAN  # b.js has no package.json "type": oxlint only
    mjs = make_repo(tmp_path / "mjs", {"a.mjs": ""})
    assert _lint(mjs) == core.NO_TOOL


def test_a_tool_inside_the_target_repo_is_never_used(tmp_path, monkeypatch, capsys):
    repo = make_repo(tmp_path / "repo", {"bin/oxlint": "x", "a.ts": ""})
    for name in ("oxlint", "node"):
        _script(repo / "bin" / name, f"touch {tmp_path}/ran\n")
    monkeypatch.setattr(core, "find_tool", FIND_TOOL)
    monkeypatch.setattr(core, "search_path", lambda: os.pathsep.join([str(repo / "bin"), "bin", ""]))
    assert _lint(repo) == core.NO_TOOL
    assert not (tmp_path / "ran").exists()


# --- node --check ----------------------------------------------------------------------------------

def test_node_checks_mjs_cjs_and_js_files_whose_package_json_names_a_type(tmp_path, tools):
    repo = make_repo(tmp_path / "repo", {
        "a.mjs": "", "b.cjs": "", "c.js": "", "d.ts": "", "e.jsx": "",
        "esm/package.json": '{"type": "module"}', "esm/f.js": "", "esm/deep/g.js": "",
        "cjs/package.json": '{"type": "commonjs"}', "cjs/h.js": "",
        "none/package.json": "{}", "none/i.js": "", "none/sub/j.js": "",
        "broken/package.json": "{", "broken/k.js": ""})
    assert _lint(repo) == core.CLEAN
    assert sorted(a[-1] for a in tools.node()) == ["a.mjs", "b.cjs", "cjs/h.js", "esm/deep/g.js", "esm/f.js"]
    assert all(a[:2] == ["--check", "--"] for a in tools.node())


def test_a_node_syntax_error_is_a_finding_and_other_codes_are_failures(tmp_path, tools, monkeypatch):
    repo = make_repo(tmp_path / "repo", {"a.mjs": ""})
    monkeypatch.setenv("FAKE_NODE_RC", "1")
    assert _lint(repo) == core.FINDINGS
    monkeypatch.setenv("FAKE_NODE_RC", "9")
    assert _lint(repo) == core.FAILED


def test_node_output_never_sends_control_characters_to_the_terminal(tmp_path, tools, capfd, monkeypatch):
    repo = make_repo(tmp_path / "repo", {"a.mjs": ""})
    _script(tools.directory / "node", 'case "$*" in *--version*) echo v0; exit 0;; esac\n'
            'printf "a.mjs:1\\nlet x = \\033]0;title\\007\\033[31m;\\n" >&2\nexit 1\n')
    assert _lint(repo) == core.FINDINGS
    err = capfd.readouterr().err
    assert "\x1b" not in err and "\x07" not in err and "let x = ?]0;title?" in err


def test_a_failed_oxlint_run_does_not_stop_node(tmp_path, tools, monkeypatch):
    repo = make_repo(tmp_path / "repo", {"a.mjs": ""})
    monkeypatch.setenv("FAKE_RC", "2")
    assert _lint(repo) == core.FAILED
    assert len(tools.node()) == 1


def test_a_package_json_symlink_decides_nothing(tmp_path, tools):
    (tmp_path / "pkg.json").write_text('{"type": "module"}')
    repo = make_repo(tmp_path / "repo", {"a.js": ""})
    (repo / "package.json").symlink_to(tmp_path / "pkg.json")
    assert _lint(repo) == core.CLEAN
    assert tools.node() == []


@pytest.mark.parametrize("name", ["-x.js", "@y.js", "sub/-z.mjs"])
def test_file_names_that_look_like_options_are_passed_as_paths(tmp_path, tools, name):
    repo = make_repo(tmp_path / "repo", {name: ""})
    assert _lint(repo) == core.CLEAN
    [argv] = tools.oxlint()
    expected = name if "/" in name else f"./{name}"
    assert _files(argv) == [expected]
    if name.endswith(".mjs"):
        assert tools.node()[0][-1] == expected


def test_a_config_directory_that_starts_with_a_dash_is_passed_as_a_path(tmp_path, tools):
    repo = make_repo(tmp_path / "repo", {"-d/.oxlintrc.json": "{}", "-d/a.js": ""})
    assert _lint(repo) == core.CLEAN
    assert _config(tools.oxlint()[0]) == "./-d/.oxlintrc.json"


def test_list_names_the_selected_files(tmp_path, capsys):
    repo = make_repo(tmp_path / "repo", {"a.js": "", "b.py": "", "c.tsx": ""})
    assert _lint(repo, "--list") == core.CLEAN
    assert capsys.readouterr().out.splitlines() == ["js\ta.js", "js\tc.tsx"]


# --- real tools ------------------------------------------------------------------------------------

@pytest.fixture
def real(tools):
    if not (REAL_OXLINT and REAL_NODE):
        pytest.skip("oxlint and node are not both on PATH")
    for name, path in (("oxlint", REAL_OXLINT), ("node", REAL_NODE)):
        (tools.directory / name).unlink()
        (tools.directory / name).symlink_to(path)
    return tools


def test_real_oxlint_and_node_find_a_bug_and_ignore_style(tmp_path, real, capfd):
    repo = make_repo(tmp_path / "repo", {"ok.mjs": "const  a=1\nexport {a}\n", "bad.js": "debugger;\n"})
    assert _lint(repo) == core.FINDINGS
    assert "bad.js:1:1: error eslint(no-debugger)" in capfd.readouterr().out
    (repo / "bad.js").write_text("export const a = 1;\n")
    assert _lint(repo) == core.CLEAN


def test_real_node_check_finds_a_syntax_error_oxlint_may_accept(tmp_path, real, capfd):
    repo = make_repo(tmp_path / "repo", {"a.cjs": "let x = 1;\nlet x = 2;\n"})
    assert _lint(repo) == core.FINDINGS


def test_real_oxlint_uses_the_repos_own_rules_and_ignores(tmp_path, real, capfd):
    repo = make_repo(tmp_path / "repo", {".oxlintrc.json": '{"rules": {"no-debugger": "off"}, "ignorePatterns": ["x.js"]}',
                                         "a.js": "debugger;\n", "x.js": "const = ;\n"})
    assert _lint(repo) == core.CLEAN
    assert "1 of 2 file(s) checked" in capfd.readouterr().err


def test_real_oxlint_never_runs_code_from_the_repo(tmp_path, real, capfd):
    marker = tmp_path / "RAN"
    plugin = f'require("fs").writeFileSync({json.dumps(str(marker))}, "x"); module.exports = {{}};\n'
    code_config = f'import {{writeFileSync}} from "node:fs";\nwriteFileSync({json.dumps(str(marker))}, "x");\nexport default {{}};\n'
    plugin_repo = make_repo(tmp_path / "plugin", {".oxlintrc.json": '{"jsPlugins": ["./p.cjs"]}', "p.cjs": plugin,
                                                  "a.js": ""})
    config_repo = make_repo(tmp_path / "config", {"oxlint.config.ts": code_config, "a.js": ""})
    nested_repo = make_repo(tmp_path / "nested", {"sub/oxlint.config.ts": code_config, "a.js": "", "sub/b.js": ""})
    assert _lint(plugin_repo) == core.FAILED
    assert _lint(config_repo) == core.FAILED
    assert _lint(nested_repo) == core.FAILED
    assert not marker.exists()


def test_real_oxlint_writes_nothing_in_the_repo(tmp_path, real):
    repo = make_repo(tmp_path / "repo", {"a.js": "var a = 1;\nexport {a};\n", ".oxlintrc.json": '{"rules": {"no-var": "error"}}'})
    before = {p: p.read_bytes() for p in repo.rglob("*") if p.is_file() and ".git" not in p.parts}
    assert _lint(repo) == core.FINDINGS
    assert {p: p.read_bytes() for p in repo.rglob("*") if p.is_file() and ".git" not in p.parts} == before


def test_real_oxlint_gates_extra_correctness_rules_under_the_shipped_config(tmp_path, real, capfd):
    source = "export function choose(x) { return x === x ? 1 : 0; }\n"
    repo = make_repo(tmp_path / "repo", {"a.js": source})
    assert _lint(repo) == core.FINDINGS
    assert "eslint(no-self-compare)" in capfd.readouterr().out
    (repo / ".oxlintrc.json").write_text('{"rules": {"no-self-compare": "off"}}')
    assert _lint(repo) == core.CLEAN


# --- workflow command sanitization -----------------------------------------------------------------

def test_clean_helpers_neutralize_controls_legacy_and_leading_commands():
    assert lang_js._clean is lang_js._clean_line
    assert lang_js._clean_line("::error::forged") == ":?:error::forged"
    assert lang_js._clean_line("  ::add-mask::secret") == "  :?:add-mask::secret"
    assert lang_js._clean_line("\t::error::tab") == "?::error::tab"
    assert lang_js._clean_line("##[error]forged") == "#?[error]forged"
    assert lang_js._clean_line("a\n::error::forged\r::warning::cr") == "a?::error::forged?::warning::cr"
    assert lang_js._clean_line("use Foo::bar") == "use Foo::bar"
    assert lang_js._clean_multiline("::error::a\r::error::b\n  ::add-mask::s\n##[error]c\nuse Foo::bar") == (
        ":?:error::a?::error::b\n  :?:add-mask::s\n#?[error]c\nuse Foo::bar"
    )


@pytest.mark.parametrize(
    ("override", "expected_line", "expected_code"),
    [
        (
            {"filename": "::error::forged.js"},
            "./::error::forged.js:3:4: error eslint(no-debugger): boom",
            core.FINDINGS,
        ),
        (
            {"filename": "  ::add-mask::secret.js"},
            "./  ::add-mask::secret.js:3:4: error eslint(no-debugger): boom",
            core.FINDINGS,
        ),
        (
            {"filename": "\t::error::tab.js"},
            "?::error::tab.js:3:4: error eslint(no-debugger): boom",
            core.FINDINGS,
        ),
        (
            {"filename": "dir/##[error]x.js"},
            "dir/#?[error]x.js:3:4: error eslint(no-debugger): boom",
            core.FINDINGS,
        ),
        (
            {"filename": "a\n::error::forged.js"},
            "a?::error::forged.js:3:4: error eslint(no-debugger): boom",
            core.FINDINGS,
        ),
        (
            {"filename": "a\r::error::forged.js"},
            "a?::error::forged.js:3:4: error eslint(no-debugger): boom",
            core.FINDINGS,
        ),
        (
            {"filename": "::error::\n##[warn]x.js"},
            "./::error::?#?[warn]x.js:3:4: error eslint(no-debugger): boom",
            core.FINDINGS,
        ),
        (
            {
                "filename": "a.js",
                "labels": [{"span": {"line": "3\n::warning::x", "column": "4\r##[z]"}}],
                "severity": "##[Error]",
                "code": "eslint(x)##[1]",
                "message": "bad ##[error]\n::error::forged\r::warning::cr",
                "help": "fix ##[warn]\n::error::h\r::set-env::X=1",
            },
            "a.js:3?::warning::x:4?#?[z]: #?[Error] eslint(x)#?[1]: bad #?[error]?::error::forged?::warning::cr "
            "(help: fix #?[warn]?::error::h?::set-env::X=1)",
            core.FINDINGS,
        ),
        (
            {"message": "::error::forged", "help": "  ::set-env::FOO=bar"},
            "a.js:3:4: error eslint(no-debugger): :?:error::forged (help:   :?:set-env::FOO=bar)",
            core.FINDINGS,
        ),
        (
            {"severity": "warning", "message": "use Foo::bar ##[warn]", "help": "keep Baz::qux"},
            "a.js:3:4: warning eslint(no-debugger): use Foo::bar #?[warn] (help: keep Baz::qux)",
            core.CLEAN,
        ),
        (
            {"severity": "##[warning]"},
            "a.js:3:4: #?[warning] eslint(no-debugger): boom",
            core.FINDINGS,
        ),
    ],
)
def test_oxlint_diagnostic_workflow_commands_are_neutralized(
    tmp_path, tools, capsys, monkeypatch, override, expected_line, expected_code,
):
    repo = make_repo(tmp_path / "repo", {"a.js": ""})
    diag = {**ERROR, **override}
    monkeypatch.setenv("FAKE_DIAGNOSTICS", json.dumps([diag]))
    monkeypatch.setenv("FAKE_RC", "1" if expected_code == core.FINDINGS else "0")
    assert _lint(repo) == expected_code
    out = capsys.readouterr().out
    lines = out.splitlines()
    assert lines == [expected_line]
    assert not lines[0].lstrip().startswith("::")
    assert "##[" not in out and "\r" not in out and "\t" not in out


def test_show_empty_filename_cannot_forge_leading_command():
    line, is_error = lang_js._show({
        "filename": "",
        "labels": [{"span": {"line": ":error::x", "column": 1}}],
        "severity": "error",
        "message": "m",
    })
    assert line == ":?:error::x:1: error: m"
    assert is_error is True


def test_node_check_syntax_error_neutralizes_workflow_commands(tmp_path, tools, capsys):
    repo = make_repo(tmp_path / "repo", {"a.mjs": ""})
    _script(
        tools.directory / "node",
        'case "$*" in *--version*) echo v0; exit 0;; esac\n'
        'printf "a.mjs:1\\n::error::forged\\n  ::set-env::FOO=bar\\n\\t::add-mask::secret\\n'
        '##[error]boom\\nx\\r::error::cr\\nuse Foo::bar\\n" >&2\nexit 1\n',
    )
    assert _lint(repo) == core.FINDINGS
    err = capsys.readouterr().err
    lines = err.splitlines()
    assert ":?:error::forged" in lines
    assert "  :?:set-env::FOO=bar" in lines
    assert "?::add-mask::secret" in lines
    assert "#?[error]boom" in lines
    assert "x?::error::cr" in lines
    assert "use Foo::bar" in lines
    assert "\r" not in err and "\t" not in err
    assert all(not line.lstrip().startswith("::") and "##[" not in line for line in lines)


def test_node_check_failure_sanitizes_control_and_newline_filename(tmp_path, tools, capsys):
    repo = make_repo(tmp_path / "repo", {"a.mjs": ""})
    _script(
        tools.directory / "node",
        'case "$*" in *--version*) echo v0; exit 0;; esac\nexit 9\n',
    )
    bad_rel = "a\x1b[31m\n::error::forged\r##[error].mjs"
    assert lang_js._node_check(repo, str(tools.directory / "node"), [bad_rel]) == core.FAILED
    err = capsys.readouterr().err
    lines = err.splitlines()
    assert lines == ["ade-lint: js: node could not check a?[31m?::error::forged?#?[error].mjs (exit 9)"]
    assert "\x1b" not in err and "\r" not in err and "##[" not in err


@pytest.mark.parametrize("tool", ["oxlint", "node"])
def test_tool_version_stderr_neutralizes_workflow_commands(tmp_path, tools, capsys, tool):
    repo = make_repo(tmp_path / "repo", {"a.mjs": ""})
    _script(
        tools.directory / tool,
        'printf "::warning::forged\\r::error::cr\\n  ::add-mask::secret\\n##[error]probe\\n" >&2\nexit 1\n',
    )
    assert _lint(repo) == core.NO_TOOL
    err = capsys.readouterr().err
    lines = err.splitlines()
    assert ":?:warning::forged?::error::cr" in lines
    assert "  :?:add-mask::secret" in lines
    assert "#?[error]probe" in lines
    assert "\r" not in err
    assert all(not line.lstrip().startswith("::") and "##[" not in line for line in lines)


@pytest.mark.parametrize("source", ["stderr", "stdout"])
def test_oxlint_failure_detail_neutralizes_workflow_commands(tmp_path, tools, capsys, monkeypatch, source):
    repo = make_repo(tmp_path / "repo", {"a.js": ""})
    payload = "::warning::forged\r::error::cr\n  ::add-mask::secret\n##[error]boom\n"
    if source == "stderr":
        _script(
            tools.directory / "oxlint",
            'case "$*" in *--version*) echo "Version: 0.0.0"; exit 0;; esac\n'
            'printf "::warning::forged\\r::error::cr\\n  ::add-mask::secret\\n##[error]boom\\n" >&2\nexit 2\n',
        )
    else:
        monkeypatch.setenv("FAKE_STDOUT", payload)
        monkeypatch.setenv("FAKE_RC", "0")
    assert _lint(repo) == core.FAILED
    err = capsys.readouterr().err
    lines = err.splitlines()
    assert ":?:warning::forged?::error::cr" in lines
    assert "  :?:add-mask::secret" in lines
    assert "#?[error]boom" in lines
    assert "\r" not in err
    assert all(not line.lstrip().startswith("::") and "##[" not in line for line in lines)
