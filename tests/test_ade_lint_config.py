"""bin/ade-lint, the config module (`lib/ade_lint/lang_config.py`): file selection, JSON/JSONC/TOML/YAML syntax,
missing-parser handling, and hostile inputs (bombs, deep nesting, unsafe YAML tags, control chars, FIFOs, symlinks).

No network. Uses only temporary git repos and in-process parsers (plus an optional check under Apple Python 3.9
when present).
"""
from __future__ import annotations

import importlib.machinery
import importlib.util
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

from ade_lint import core, lang_config  # noqa: E402 - needs the sys.path line above

GIT = shutil.which("git")


def _load():
    loader = importlib.machinery.SourceFileLoader("ade_lint_cli", str(ROOT / "bin" / "ade-lint"))
    spec = importlib.util.spec_from_loader("ade_lint_cli", loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def _lint(repo: Path, *argv: str) -> int:
    return _load().main(["--lang", "config", "--repo", str(repo), *argv])


def _git(repo: Path, *args: str) -> None:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    subprocess.run([GIT, "-C", str(repo), *args], check=True, capture_output=True, env=env)


def make_repo(path: Path, files: dict[str, str | bytes]) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    _git(path, "init", "-q")
    for rel, content in files.items():
        f = path / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            f.write_bytes(content)
        else:
            f.write_text(content, encoding="utf-8")
    _git(path, "add", "-A")
    return path


# ── Selection and explicit exclusions ──────────────────────────────────────────────────────────


def test_select_config_files_and_explicit_lockfile_exclusions(tmp_path):
    tracked = [
        "a.json",
        "b.jsonc",
        "c.toml",
        "d.yml",
        "e.yaml",
        ".github/workflows/ci.yml",
        "sub/UPPER.YAML",
        "skills-lock.json",  # not in EXCLUDED_LOCKFILES: must NOT be excluded by guess
        "my-lock.toml",
        "package-lock.json",
        "web/package-lock.json",
        "npm-shrinkwrap.json",
        "pnpm-lock.yaml",
        "notes.txt",
        "script.py",
        "a.json.bak",
    ]
    selected = lang_config.select(tmp_path, tracked)
    assert selected == [
        "a.json",
        "b.jsonc",
        "c.toml",
        "d.yml",
        "e.yaml",
        ".github/workflows/ci.yml",
        "sub/UPPER.YAML",
        "skills-lock.json",
        "my-lock.toml",
    ]


@pytest.mark.parametrize(
    ("rel", "want"),
    [
        ("data.json", "json"),
        ("sub/my-tsconfig.json", "json"),
        (".vscode/nested/settings.json", "json"),
        ("settings.jsonc", "jsonc"),
        ("tsconfig.json", "jsonc"),
        ("packages/app/tsconfig.build.json", "jsonc"),
        ("jsconfig.json", "jsonc"),
        ("jsconfig.test.json", "jsonc"),
        ("devcontainer.json", "jsonc"),
        (".devcontainer/devcontainer.json", "jsonc"),
        (".oxlintrc.json", "jsonc"),
        (".vscode/settings.json", "jsonc"),
        ("sub/.vscode/launch.json", "jsonc"),
        ("pyproject.toml", "toml"),
        (".github/workflows/test.yml", "yaml"),
        ("config.YAML", "yaml"),
        ("package-lock.json", None),
        ("sub/pnpm-lock.yaml", None),
        ("readme.md", None),
    ],
)
def test_file_kind_classification(rel, want):
    assert lang_config.file_kind(rel) == want


def test_list_and_null_list_only_tracked_regular_files(tmp_path, capsys):
    repo = make_repo(
        tmp_path / "repo",
        {
            "ok.json": '{"a": 1}\n',
            "package-lock.json": "{not valid json",
            ".github/workflows/ci.yml": "on: push\n",
            "pyproject.toml": "[project]\nname = 'x'\n",
        },
    )
    (repo / "untracked.json").write_text("{broken", encoding="utf-8")
    os.symlink(repo / "ok.json", repo / "link.json")
    _git(repo, "add", "link.json")

    assert _lint(repo, "--list") == core.CLEAN
    assert capsys.readouterr().out.splitlines() == [
        "config\t.github/workflows/ci.yml",
        "config\tok.json",
        "config\tpyproject.toml",
    ]

    assert _lint(repo, "--list", "--null") == core.CLEAN
    assert capsys.readouterr().out == (
        "config\t.github/workflows/ci.yml\0"
        "config\tok.json\0"
        "config\tpyproject.toml\0"
    )


# ── JSON and JSONC ─────────────────────────────────────────────────────────────────────────────


def test_valid_json_and_jsonc_pass(tmp_path, capsys):
    repo = make_repo(
        tmp_path / "repo",
        {
            "plain.json": '{"a": [1, true, null, "/* not comment */", "// also string"]}\n',
            "bom.json": b'\xef\xbb\xbf{"ok": true}\n',
            "ext.jsonc": (
                "// line comment\n"
                "{\n"
                "  /* multi-line\n"
                "     block comment */\n"
                '  "url": "https://example.com/*x*/",\n'
                '  "esc": "quote \\" // still string",\n'
                '  "slash": "end\\\\", // real comment\n'
                '  "items": [1, 2, /* trailing */],\n'
                "}\n"
            ),
            "tsconfig.json": '{\n  // ts comment\n  "compilerOptions": { "strict": true, },\n}\n',
            ".devcontainer/devcontainer.json": '{\n  /* devcontainer */\n  "name": "box",\n}\n',
            ".vscode/settings.json": '{\n  "editor.tabSize": 2,\n}\n',
            ".oxlintrc.json": '{\n  // oxlint\n  "categories": {},\n}\n',
        },
    )
    assert _lint(repo) == core.CLEAN
    out, err = capsys.readouterr()
    assert out == ""
    assert "7 file(s), clean" in err


@pytest.mark.parametrize(
    ("name", "content", "want_loc"),
    [
        ("trailing.json", '{"a": 1,}\n', "trailing.json:1:8:" if sys.version_info >= (3, 13) else "trailing.json:1:9:"),
        ("comment.json", "// no comments in strict json\n{}\n", "comment.json:1:1:"),
        ("empty.json", "   \n", "empty.json:2:1:"),
        ("bad_token.json", '{\n  "a": broken\n}\n', "bad_token.json:2:8:"),
        ("dup.json", '{"a": 1, "a": 2}\n', "dup.json:0:0:"),
        ("nan.json", '{"a": NaN}\n', "nan.json:0:0:"),
        ("inf.json", '{"a": Infinity}\n', "inf.json:0:0:"),
        ("neg_inf.json", '{"a": -Infinity}\n', "neg_inf.json:0:0:"),
        ("unterm.jsonc", '{\n  /* unclosed\n  "a": 1\n}\n', "unterm.jsonc:2:3:"),
        ("leading_comma.jsonc", "[,]\n", "leading_comma.jsonc:1:2:"),
        ("obj_comma.jsonc", "{,}\n", "obj_comma.jsonc:1:2:"),
        ("double_comma.jsonc", "[1,,]\n", "double_comma.jsonc:1:4:"),
        ("colon_comma.jsonc", '{"a":,}\n', "colon_comma.jsonc:1:6:"),
        ("dup.jsonc", '{"a": 1, /* c */ "a": 2,}\n', "dup.jsonc:0:0:"),
        ("nan.jsonc", '{"a": NaN,}\n', "nan.jsonc:0:0:"),
    ],
)
def test_invalid_json_and_jsonc_findings(tmp_path, capsys, name, content, want_loc):
    repo = make_repo(tmp_path / "repo", {name: content})
    assert _lint(repo) == core.FINDINGS
    out = capsys.readouterr().out
    assert want_loc in out


def test_jsonc_preserves_line_and_col_after_multiline_comment(tmp_path, capsys):
    content = (
        "{\n"
        "  /* line 2\n"
        "     line 3\n"
        "     line 4 */\n"
        '  "ok": 1,\n'
        '  "bad": nope\n'
        "}\n"
    )
    repo = make_repo(tmp_path / "repo", {"tsconfig.json": content})
    assert _lint(repo) == core.FINDINGS
    out = capsys.readouterr().out.strip()
    assert out.startswith("tsconfig.json:6:10:")


def test_invalid_utf8_is_a_finding(tmp_path, capsys):
    repo = make_repo(tmp_path / "repo", {"bad.json": b'{"a": "\xff\xfe"}\n'})
    assert _lint(repo) == core.FINDINGS
    assert "bad.json:1:1: invalid UTF-8" in capsys.readouterr().out


# ── TOML ───────────────────────────────────────────────────────────────────────────────────────


def test_valid_toml_including_tricky_strings(tmp_path, capsys):
    content = (
        "# comment with [[[[[[[[[[[[[[[[[[[[[[[\n"
        'title = "brackets [[[[ in string \\" still string"\n'
        "literal = 'brackets {{{{ in literal string'\n"
        'multi_basic = """\n'
        '[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[\n'
        'escaped \\""" still inside\n'
        'trailing quotes """""\n'
        "multi_lit = '''\n"
        "{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{\n"
        "'''''\n"
        "\n"
        "[[items]]\n"
        'name = "one"\n'
    )
    repo = make_repo(tmp_path / "repo", {"ok.toml": content, "empty.toml": ""})
    assert _lint(repo) == core.CLEAN
    assert capsys.readouterr().out == ""


def test_invalid_toml_reports_location(tmp_path, capsys):
    repo = make_repo(tmp_path / "repo", {"bad.toml": "a = 1\nb = [\n"})
    assert _lint(repo) == core.FINDINGS
    out = capsys.readouterr().out.strip()
    assert out.startswith("bad.toml:")
    assert ": " in out


def test_toml_duplicate_key_is_finding(tmp_path, capsys):
    repo = make_repo(tmp_path / "repo", {"dup.toml": "a = 1\na = 2\n"})
    assert _lint(repo) == core.FINDINGS
    assert "dup.toml:2:" in capsys.readouterr().out


def test_toml_error_location_handles_py311_style_message():
    class FakeOldTOMLDecodeError(ValueError):
        pass

    err = FakeOldTOMLDecodeError("Expected '=' after a key in a key/value pair (at line 4, column 7)")
    assert lang_config._toml_error_location(err, "a\nb\nc\nd\n") == (
        4,
        7,
        "Expected '=' after a key in a key/value pair",
    )
    eof_err = FakeOldTOMLDecodeError("Invalid value (at end of document)")
    assert lang_config._toml_error_location(eof_err, "a = 1\nb = [\n") == (
        2,
        1,
        "Invalid value (at end of document)",
    )


def test_missing_tomllib_returns_no_tool_and_still_checks_json(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(lang_config, "_load_tomllib", lambda: None)
    repo = make_repo(
        tmp_path / "repo",
        {
            "bad.json": "{broken",
            "cfg.toml": "a = 1\n",
        },
    )
    assert _lint(repo) == core.NO_TOOL
    out, err = capsys.readouterr()
    assert "bad.json:1:2:" in out
    assert "Python 3.11" in err
    assert "1 of 2 file(s) checked" in err


def test_missing_tomllib_does_not_affect_json_only_repo(tmp_path, monkeypatch):
    monkeypatch.setattr(lang_config, "_load_tomllib", lambda: None)
    monkeypatch.setattr(lang_config, "_load_pyyaml", lambda: None)
    repo = make_repo(tmp_path / "repo", {"ok.json": '{"a": 1}\n'})
    assert _lint(repo) == core.CLEAN


# ── YAML ───────────────────────────────────────────────────────────────────────────────────────


def test_valid_yaml_single_multi_anchors_merge_and_distinct_key_types(tmp_path, capsys):
    repo = make_repo(
        tmp_path / "repo",
        {
            "empty.yml": "# only a comment\n",
            "workflow.yml": "name: CI\non: [push, pull_request]\njobs:\n  test:\n    runs-on: ubuntu-latest\n",
            "multidoc.yaml": "---\na: 1\n---\nb: 2\n",
            "merge.yml": "base: &base\n  a: 1\n  b: 2\nchild:\n  <<: *base\n  a: 3\n",
            "merge_in_seq.yml": "x: &x {k: 1}\nseq:\n  - &i {k: 2, <<: *x}\nother: {<<: *i, k: 3}\n",
            "value_key.yml": "=: foo\nouter:\n  =: bar\n  other: 1\n",
            "time_base60.yml": "duration: 12:34:56\n",
            "types.yml": "1: int_key\ntrue: bool_key\n",
            "multidoc_anchors.yml": "---\na: &a [1, 2]\nb: *a\n---\nc: &a [3, 4]\nd: *a\n",
        },
    )
    assert _lint(repo) == core.CLEAN
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize(
    ("name", "content", "want_prefix"),
    [
        ("syntax.yml", "a: [1, 2\n", "syntax.yml:2:1:"),
        ("tabs.yml", "a:\n\tb: 1\n", "tabs.yml:2:1:"),
        ("dup.yml", "a: 1\nb: 2\na: 3\n", "dup.yml:3:1:"),
        ("dup_merge.yml", "b: &b\n  x: 1\nc:\n  <<: *b\n  <<: *b\n", "dup_merge.yml:5:3:"),
        ("dup_in_seq_merge.yml", "x: &x {k: 1}\nseq:\n  - &i {k: 2, k: 3, <<: *x}\nother: {<<: *i}\n", "dup_in_seq_merge.yml:3:15:"),
        ("dup_in_tagged_map.yml", "cfg: !Custom {a: 1, a: 2}\n", "dup_in_tagged_map.yml:1:21:"),
        ("dup_value_key.yml", "=: 1\n=: 2\n", "dup_value_key.yml:2:1:"),
        ("dup_str_and_value_key.yml", "'=': 1\n=: 2\n", "dup_str_and_value_key.yml:2:1:"),
        ("dup_value_and_str_key.yml", '=: 1\n"=": 2\n', "dup_value_and_str_key.yml:2:1:"),
        ("value_tag_as_val.yml", "a: =\n", "value_tag_as_val.yml:1:4:"),
        ("undef_alias.yml", "a: *missing\n", "undef_alias.yml:1:4:"),
    ],
)
def test_invalid_yaml_findings(tmp_path, capsys, name, content, want_prefix):
    repo = make_repo(tmp_path / "repo", {name: content})
    assert _lint(repo) == core.FINDINGS
    out = capsys.readouterr().out
    assert want_prefix in out


def test_missing_pyyaml_returns_no_tool_and_still_checks_json_and_toml(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(lang_config, "_load_pyyaml", lambda: None)
    repo = make_repo(
        tmp_path / "repo",
        {
            "ok.json": '{"a": 1}\n',
            "bad.toml": "a = [\n",
            "ci.yml": "on: push\n",
        },
    )
    assert _lint(repo) == core.NO_TOOL
    out, err = capsys.readouterr()
    assert "bad.toml:" in out
    assert "PyYAML is not installed" in err
    assert "2 of 3 file(s) checked" in err


# ── Hostile inputs & security ──────────────────────────────────────────────────────────────────


def test_yaml_value_key_parity_with_safe_load_and_unsafe_key_still_refused(tmp_path, capsys):
    import yaml

    valid_cases = {
        "top_eq.yml": "=: foo\n",
        "nested_eq.yml": "base: &base\n  =: default\nchild:\n  <<: *base\n  =: override\n",
        "seq_eq.yml": "items:\n  - =: one\n",
    }
    for name, doc in valid_cases.items():
        assert yaml.safe_load(doc) is not None, f"yaml.safe_load rejected {name}"
    repo = make_repo(tmp_path / "valid", valid_cases)
    assert _lint(repo) == core.CLEAN
    assert capsys.readouterr().out == ""

    # `=` as a value (not a mapping key) is rejected by yaml.safe_load and by lang_config alike.
    with pytest.raises(yaml.YAMLError):
        yaml.safe_load("a: =\n")
    bad_val_repo = make_repo(tmp_path / "bad_val", {"v.yml": "a: =\n"})
    assert _lint(bad_val_repo) == core.FINDINGS
    assert "v.yml:1:4:" in capsys.readouterr().out

    # An unsafe !!python tag in a mapping key reports the true python-tag refusal (never "recursive node").
    py_key_repo = make_repo(tmp_path / "py_key", {"k.yml": "!!python/name:os.system : 1\n"})
    assert _lint(py_key_repo) == core.FINDINGS
    py_out = capsys.readouterr().out
    assert "k.yml:1:1: refused unsafe Python YAML tag 'tag:yaml.org,2002:python/name:os.system'" in py_out
    assert "recursive node" not in py_out

    # An unknown non-python tag in a mapping key restores loader state so construct_document reports the true error.
    unk_key_repo = make_repo(tmp_path / "unk_key", {"u.yml": "!!foo a: 1\n"})
    assert _lint(unk_key_repo) == core.FINDINGS
    unk_out = capsys.readouterr().out
    assert "u.yml:1:1: could not determine a constructor for the tag 'tag:yaml.org,2002:foo'" in unk_out
    assert "recursive node" not in unk_out


def test_hostile_yaml_python_tags_inside_scalar_value_mapping_refused(tmp_path, capsys):
    # SafeConstructor.construct_scalar short-circuits `{=: ...}` mappings without constructing sibling entries;
    # the stream pre-pass must still refuse every python tag regardless of whether it is constructed.
    repo = make_repo(
        tmp_path / "repo",
        {
            "str_val.yml": "a: !!str {=: hello, k: !!python/object/apply:os.getpid []}\n",
            "str_key.yml": "a: !!str {=: hello, !!python/name:os.getpid : 1}\n",
            "int_val.yml": "a: !!int {=: 5, k: !!python/object/apply:os.getpid []}\n",
            "root_str.yml": "!!str {=: hello, k: !!python/object/apply:os.getpid []}\n",
            "local_py.yml": "a: !!str {=: x, k: !python/x 1}\n",
            "local_colon_py.yml": "a: !!str {=: x, k: !python:x 1}\n",
            "pct_py.yml": "a: !!str {=: x, k: !%70ython/x 1}\n",
            "clean_eq.yml": "=: foo\n",
            "clean_str_eq.yml": "a: !!str {=: hello, k: 1}\n",
        },
    )
    assert _lint(repo) == core.FINDINGS
    out = capsys.readouterr().out
    for bad in ("str_val.yml", "str_key.yml", "int_val.yml", "root_str.yml", "local_py.yml", "local_colon_py.yml", "pct_py.yml"):
        assert f"{bad}:" in out
        assert "refused unsafe Python YAML tag" in out
    assert "clean_eq.yml" not in out
    assert "clean_str_eq.yml" not in out


def test_valid_yaml_local_application_tags_tolerated_as_opaque(tmp_path, capsys):
    repo = make_repo(
        tmp_path / "repo",
        {
            "cfn.yml": (
                "Resources:\n"
                "  Bucket:\n"
                "    Arn: !Sub 'arn:aws:s3:::${MyBucket}'\n"
                "    Ref: !Ref MyBucket\n"
                "    Attr: !GetAtt [MyRes, Arn]\n"
                "    Mapped: !FindInMap {a: 1, b: 2}\n"
            ),
            "gitlab.yml": "job:\n  script:\n    - !reference [.base, script]\n",
            "ansible_ha.yaml": (
                "pw: !vault |\n  $ANSIBLE_VAULT;1.1;AES256\n"
                "inc: !include /etc/passwd\n"
                "tok: !secret api_key\n"
            ),
        },
    )
    assert _lint(repo) == core.CLEAN
    assert capsys.readouterr().out == ""


def test_hostile_yaml_python_tags_never_execute(tmp_path, capsys):
    marker = tmp_path / "pwned_marker"
    payload = (
        f"!!python/object/apply:pathlib.Path ['{marker}']\n"
    )
    payload_os = (
        f"a: !!python/object/apply:os.system ['touch {marker}']\n"
    )
    payload_nested = (
        f"a: !Sub [!!python/object/apply:os.system ['touch {marker}']]\n"
    )
    payload_local_py = "a: !python/object/apply:os.system ['echo hi']\n"
    payload_mkdocs = "fn: !!python/name:material.extensions.emoji.twemoji\n"
    repo = make_repo(
        tmp_path / "repo",
        {
            "exec1.yml": payload,
            "exec2.yaml": payload_os,
            "exec3.yml": payload_nested,
            "exec4.yml": payload_local_py,
            "exec5.yml": payload_mkdocs,
        },
    )
    assert _lint(repo) == core.FINDINGS
    assert not marker.exists()
    out = capsys.readouterr().out
    assert "exec1.yml:1:1:" in out
    assert "exec2.yaml:1:4:" in out
    assert "exec3.yml:1:10:" in out
    assert "exec4.yml:1:4:" in out
    assert "exec5.yml:1:5:" in out


def test_hostile_yaml_sexagesimal_float_and_int_do_not_crash_or_stall(tmp_path, capsys):
    float_bomb = "n: 1" + (":00" * 180) + ".5\n"
    int_bomb = "n: 1" + (":00" * 100_000) + "\n"
    explicit_int = "n: !!int 1" + (":00" * 20) + "\n"
    explicit_float = "n: !!float 1" + (":00" * 20) + ".5\n"
    repo = make_repo(
        tmp_path / "repo",
        {
            "a_float.yml": float_bomb,
            "b_int.yml": int_bomb,
            "c_explicit_int.yml": explicit_int,
            "d_explicit_float.yml": explicit_float,
            "z_bad.json": "{broken\n",
        },
    )

    t0 = time.monotonic()
    rc = _lint(repo)
    elapsed = time.monotonic() - t0

    assert rc == core.FAILED
    assert elapsed < 2.0
    out, err = capsys.readouterr()
    assert "a_float.yml:1:4:" in out
    assert "base-60 float exceeds limit" in out
    assert "b_int.yml:1:4:" in out
    assert "base-60 integer exceeds limit" in out
    assert "c_explicit_int.yml:1:4:" in out
    assert "d_explicit_float.yml:1:4:" in out
    # Later files MUST still be checked and reported even after a FAILED YAML file.
    assert "z_bad.json:1:2:" in out
    assert "1 of 5 file(s) checked" in err
    assert "the check crashed" not in err


def test_unexpected_parser_exception_does_not_abort_remaining_files(tmp_path, monkeypatch, capsys):
    real_check_json = lang_config._check_json

    def boom_first(text, *, allow_comments, max_depth=None):
        if "TRIGGER_BOOM" in text:
            raise RuntimeError("simulated unexpected failure")
        return real_check_json(text, allow_comments=allow_comments, max_depth=max_depth)

    monkeypatch.setattr(lang_config, "_check_json", boom_first)
    repo = make_repo(
        tmp_path / "repo",
        {
            "a_boom.json": '{"k": "TRIGGER_BOOM"}\n',
            "z_bad.json": "{broken\n",
        },
    )
    assert _lint(repo) == core.FAILED
    out, err = capsys.readouterr()
    assert "a_boom.json:0:0: parser error (RuntimeError): simulated unexpected failure" in out
    assert "z_bad.json:1:2:" in out
    assert "1 of 2 file(s) checked" in err
    assert "the check crashed" not in err


def test_hostile_yaml_billion_laughs_stopped_fast(tmp_path, capsys):
    lines = ["a: &a [1, 1, 1, 1, 1, 1, 1, 1, 1, 1]"]
    for prev, cur in zip("abcdefgh", "bcdefghi", strict=True):
        refs = ", ".join(f"*{prev}" for _ in range(10))
        lines.append(f"{cur}: &{cur} [{refs}]")
    bomb = "\n".join(lines) + "\n"
    repo = make_repo(tmp_path / "repo", {"bomb.yml": bomb})

    t0 = time.monotonic()
    rc = _lint(repo)
    elapsed = time.monotonic() - t0

    assert rc == core.FAILED
    assert elapsed < 2.0
    out = capsys.readouterr().out
    assert "bomb.yml:" in out
    assert "alias expansion exceeds limit" in out


def test_hostile_yaml_cyclic_anchor_refused(tmp_path, capsys):
    repo = make_repo(tmp_path / "repo", {"cycle.yml": "a: &a\n  - 1\n  - *a\n"})
    assert _lint(repo) == core.FAILED
    out = capsys.readouterr().out
    assert "cycle.yml:3:5:" in out
    assert "cyclic YAML anchor" in out


def test_hostile_yaml_alias_nesting_bomb_refused(tmp_path, capsys):
    half = lang_config.MAX_NESTING // 2 + 5
    anchor_def = "deep: &deep " + "[" * half + "1" + "]" * half + "\n"
    alias_use = "outer: " + "[" * half + "*deep" + "]" * half + "\n"
    repo = make_repo(tmp_path / "repo", {"alias_deep.yml": anchor_def + alias_use})
    assert _lint(repo) == core.FAILED
    out = capsys.readouterr().out
    assert "alias_deep.yml:2:" in out
    assert "nesting depth via alias exceeds limit" in out


def test_hostile_deep_nesting_refused_in_all_formats(tmp_path, capsys):
    too_deep = lang_config.MAX_NESTING + 40
    deep_block_yaml = "".join(" " * (2 * i) + f"k{i}:\n" for i in range(too_deep)) + " " * (2 * too_deep) + "1\n"
    deep_dotted_toml = ".".join(f"k{i}" for i in range(too_deep)) + " = 1\n"
    repo = make_repo(
        tmp_path / "repo",
        {
            "deep.json": "[" * 500 + "]" * 500,
            "deep.jsonc": "/* c */\n" + "[" * 500 + "]" * 500,
            "deep_arr.toml": "a = " + "[" * 500 + "]" * 500 + "\n",
            "deep_dot.toml": deep_dotted_toml,
            "deep_flow.yml": "[" * 500 + "]" * 500 + "\n",
            "deep_block.yml": deep_block_yaml,
        },
    )
    assert _lint(repo) == core.FAILED
    out = capsys.readouterr().out
    for name in ("deep.json", "deep.jsonc", "deep_arr.toml", "deep_dot.toml", "deep_flow.yml", "deep_block.yml"):
        assert f"{name}:" in out
        assert "nesting depth exceeds limit" in out


def test_hostile_oversized_file_refused_without_stopping_others(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(lang_config, "MAX_FILE_BYTES", 256)
    repo = make_repo(
        tmp_path / "repo",
        {
            "huge.json": '{"pad": "' + ("x" * 1024) + '"}\n',
            "ok.json": '{"a": 1}\n',
        },
    )
    assert _lint(repo) == core.FAILED
    out, err = capsys.readouterr()
    assert "huge.json:0:0: file exceeds size limit (256 bytes)" in out
    assert "1 of 2 file(s) checked" in err


def test_memory_error_and_keyboard_interrupt_propagate_out_of_check(tmp_path, monkeypatch):
    work = tmp_path / "work"
    work.mkdir()
    (work / "a.json").write_text('{"a": 1}\n', encoding="utf-8")

    for exc_type in (MemoryError, KeyboardInterrupt):
        def _raise(*_args, _exc=exc_type, **_kwargs):
            raise _exc("simulated fatal error")

        monkeypatch.setattr(lang_config, "_check_json", _raise)
        with pytest.raises(exc_type):
            lang_config.check(work, ["a.json"])


def test_hostile_huge_integer_handled_cleanly_in_all_formats(tmp_path, capsys):
    big = "1" * 5000
    repo = make_repo(
        tmp_path / "repo",
        {
            "big.json": f'{{"n": {big}}}\n',
            "big.jsonc": f'/* c */ {{"n": {big},}}\n',
            "big.toml": f"n = {big}\n",
            "big.yml": f"n: {big}\n",
            "big_under.yml": "n: " + "_".join(["1000"] * 1200) + "\n",
            "big_sexag_part.yml": f"n: {big}:00\n",
            "ok.json": '{"a": 1}\n',
        },
    )
    assert _lint(repo) == core.FAILED
    out, err = capsys.readouterr()
    assert "big.json:0:0:" in out
    assert "big.jsonc:0:0:" in out
    assert "big.toml:0:0:" in out
    assert "big.yml:1:4:" in out
    assert "big_under.yml:1:4:" in out
    assert "big_sexag_part.yml:1:4:" in out
    assert "1 of 7 file(s) checked" in err
    assert "the check crashed" not in err


def test_legacy_github_workflow_commands_neutralized_in_paths_and_keys(tmp_path, capsys):
    repo = make_repo(
        tmp_path / "repo",
        {
            "a##[warning title=spoof]legacy.json": "{broken\n",
            "###[error]triple.json": "{broken\n",
            "dup_key.json": '{"##[warning]via json key": 1, "##[warning]via json key": 2}\n',
            "dup_key.yml": "'##[warning]via yaml key': 1\n'##[warning]via yaml key': 2\n",
        },
    )
    assert _lint(repo) == core.FINDINGS
    out = capsys.readouterr().out
    lines = out.splitlines()
    assert len(lines) == 4
    assert "##[" not in out
    assert all("#?[" in line for line in lines)


def test_control_characters_and_leading_workflow_commands_cleaned(tmp_path, capsys):
    # Duplicate key with ANSI ESC, BEL, bidi override, and injected GitHub workflow command newline.
    evil_key = "k\\u001b[31m\\u0007\\u202e\\n::error::spoof"
    content = f'{{"{evil_key}": 1, "{evil_key}": 2}}\n'
    weird_name = "bad\x1b[31m\x07\n::error::fake.json"
    workflow_cmd_name = "::warning title=spoof::fake annotation.json"
    spaced_cmd_name = "  ::error::spaced spoof.json"
    repo = make_repo(
        tmp_path / "repo",
        {
            weird_name: content,
            workflow_cmd_name: "{broken\n",
            spaced_cmd_name: "{broken\n",
        },
    )

    assert _lint(repo) == core.FINDINGS
    out = capsys.readouterr().out
    lines = out.splitlines()
    assert len(lines) == 3
    assert "\x1b" not in out
    assert "\x07" not in out
    assert "\u202e" not in out
    for line in lines:
        assert not line.lstrip().startswith("::"), f"workflow command prefix leaked: {line!r}"
    assert any(line.startswith("./::warning title=spoof::fake annotation.json:1:2:") for line in lines)
    assert any(line.startswith("./  ::error::spaced spoof.json:1:2:") for line in lines)
    assert any(line.startswith("bad?[31m??::error::fake.json:0:0:") for line in lines)


def test_direct_check_refuses_symlink_and_fifo_without_blocking(tmp_path, capsys):
    outside = tmp_path / "outside.json"
    outside.write_text('{"secret": true}\n', encoding="utf-8")
    work = tmp_path / "work"
    work.mkdir()
    os.symlink(outside, work / "link.json")
    os.mkfifo(work / "pipe.json")

    t0 = time.monotonic()
    rc = lang_config.check(work, ["link.json", "pipe.json"])
    elapsed = time.monotonic() - t0

    assert elapsed < 2.0
    assert isinstance(rc, core.Checked)
    assert rc == core.Checked(core.FAILED, 0)
    out = capsys.readouterr().out
    assert "link.json:0:0: refused symlink" in out
    assert "pipe.json:0:0: not a regular file" in out


def test_direct_check_unreadable_file_is_failed(tmp_path, capsys):
    if os.geteuid() == 0:
        pytest.skip("root ignores chmod 0o000")
    work = tmp_path / "work"
    work.mkdir()
    secret = work / "nope.json"
    secret.write_text('{"a": 1}\n', encoding="utf-8")
    secret.chmod(0o000)
    try:
        rc = lang_config.check(work, ["nope.json"])
    finally:
        secret.chmod(0o600)
    assert rc == core.Checked(core.FAILED, 0)
    assert "nope.json:0:0:" in capsys.readouterr().out


# ── Python 3.9 compatibility check ─────────────────────────────────────────────────────────────


def test_apple_python39_can_run_config_on_json_repo(tmp_path):
    py39 = Path("/usr/bin/python3")
    if not py39.exists():
        pytest.skip("/usr/bin/python3 not present")
    repo = make_repo(tmp_path / "repo", {"ok.json": '{"a": 1}\n', "tsconfig.json": '{/* c */ "x": 1,}\n'})
    proc = subprocess.run(
        [str(py39), str(ROOT / "bin" / "ade-lint"), "--lang", "config", "--repo", str(repo)],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert proc.returncode == core.CLEAN, proc.stderr


def test_hostile_yaml_whitespace_octal_and_key_int_variants_rejected(tmp_path, capsys):
    octal_100k = "1" * 100_000
    repo = make_repo(
        tmp_path / "repo",
        {
            "space_octal.yml": f'n: !!int " 0{octal_100k}"\n',
            "tab_sign_octal.yml": f'n: !!int "\\t+0{octal_100k}"\n',
            "key_octal.yml": f'? !!int " 0{octal_100k}"\n: 1\n',
            "ok_exact_4300.yml": f'n: {"1" * lang_config.MAX_INT_DIGITS}\n',
            "ok_bases.yml": "hex: 0xdeadbeef\noct: 0o755\nbin: 0b1010\n",
        },
    )
    assert _lint(repo) == core.FAILED
    out, err = capsys.readouterr()
    assert "space_octal.yml:1:4: YAML integer exceeds limit (4300 digits)" in out
    assert "tab_sign_octal.yml:1:4: YAML integer exceeds limit (4300 digits)" in out
    assert "key_octal.yml:1:3: YAML integer exceeds limit (4300 digits)" in out
    assert "ok_exact_4300.yml" not in out
    assert "ok_bases.yml" not in out
    assert "2 of 5 file(s) checked" in err


def test_apple_python39_bounds_huge_decimal_integers_fast(tmp_path):
    py39 = Path("/usr/bin/python3")
    if not py39.exists():
        pytest.skip("/usr/bin/python3 not present")
    probe = subprocess.run(
        [str(py39), "-c", "import sys; print(int(hasattr(sys, 'get_int_max_str_digits')))"],
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )
    if probe.returncode != 0 or probe.stdout.strip() != "0":
        pytest.skip("/usr/bin/python3 already enforces sys.get_int_max_str_digits")

    huge = "1" + ("0" * 100_000)
    octal_100k = "1" * 100_000
    repo = make_repo(
        tmp_path / "repo",
        {
            "huge.json": f"[{huge}]\n",
            "huge.yml": f"n: {huge}\n",
            "space_octal.yml": f'n: !!int " 0{octal_100k}"\n',
            "tab_sign_octal.yml": f'n: !!int "\\t+0{octal_100k}"\n',
            "key_octal.yml": f'? !!int " 0{octal_100k}"\n: 1\n',
        },
    )
    t0 = time.monotonic()
    proc = subprocess.run(
        [str(py39), str(ROOT / "bin" / "ade-lint"), "--lang", "config", "--repo", str(repo)],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    elapsed = time.monotonic() - t0
    assert elapsed < 10.0, f"took {elapsed:.2f}s on /usr/bin/python3"
    assert proc.returncode in (core.FAILED, core.NO_TOOL), proc.stderr
    assert "huge.json:0:0: integer literal exceeds limit (4300 digits)" in proc.stdout
    if proc.returncode == core.FAILED:
        assert "huge.yml:1:4: YAML integer exceeds limit (4300 digits)" in proc.stdout
        assert "space_octal.yml:1:4: YAML integer exceeds limit (4300 digits)" in proc.stdout
        assert "tab_sign_octal.yml:1:4: YAML integer exceeds limit (4300 digits)" in proc.stdout
        assert "key_octal.yml:1:3: YAML integer exceeds limit (4300 digits)" in proc.stdout


def test_hostile_yaml_long_directive_version_capped_in_pure_python_loader(tmp_path, monkeypatch, capsys):
    import yaml

    monkeypatch.delattr(yaml, "CSafeLoader", raising=False)
    repo = make_repo(
        tmp_path / "repo",
        {
            "long_minor.yml": "%YAML 1." + ("0" * 50_000) + "\n---\na: 1\n",
            "long_major.yml": "%YAML " + ("1" * 50_000) + ".1\n---\na: 1\n",
            "ten_digits.yml": "%YAML 1.0000000000\n---\na: 1\n",
            "multidoc_long.yml": "---\na: 1\n...\n%YAML 1." + ("0" * 50_000) + "\n---\nb: 2\n",
            "valid_directive.yml": "%YAML 1.2\n---\na: 1\n",
            "quoted_directive.yml": 'msg: "hello\n%YAML 1.' + ("0" * 20) + '\nworld"\n',
        },
    )

    t0 = time.monotonic()
    rc = _lint(repo)
    elapsed = time.monotonic() - t0

    assert rc == core.FINDINGS
    assert elapsed < 2.0
    out, err = capsys.readouterr()
    for bad in ("long_minor.yml", "long_major.yml", "ten_digits.yml", "multidoc_long.yml"):
        assert f"{bad}:" in out
        assert "extremely long version number" in out
    assert "parser error" not in out
    assert "valid_directive.yml" not in out
    assert "quoted_directive.yml" not in out
    assert "6 file(s), findings" in err


def test_yaml_huge_hex_duplicate_keys_report_findings_not_failed(tmp_path, capsys):
    hex_4000 = "f" * 4000
    hex_4301 = "f" * 4301

    for name, doc, want_substr in (
        ("dup_hex.yml", f"? 0x{hex_4000}\n: 1\n? 0x{hex_4000}\n: 2\n", "found duplicate key 0x"),
        # PyYAML's YAML 1.1 implicit int resolver only recognizes lowercase `0x` (`0X` parses as a plain str),
        # so test case-variant equivalence with lowercase vs uppercase hex digits under `0x`.
        ("dup_hex_case.yml", f"? 0x{hex_4000}\n: 1\n? 0x{hex_4000.upper()}\n: 2\n", "found duplicate key 0x"),
        ("dup_hex_neg.yml", f"? -0x{hex_4000}\n: 1\n? -0x{hex_4000}\n: 2\n", "found duplicate key -0x"),
    ):
        repo = make_repo(tmp_path / name.removesuffix(".yml"), {name: doc})
        assert _lint(repo) == core.FINDINGS
        out = capsys.readouterr().out
        lines = out.splitlines()
        assert len(lines) == 1
        line = lines[0]
        assert f"{name}:3:" in line
        assert "duplicate key" in line
        assert want_substr in line
        assert "Exceeds the limit" not in out
        assert len(line) <= len(f"{name}:3:999: ") + lang_config.MAX_MESSAGE_CHARS

    single_repo = make_repo(tmp_path / "single", {"single_hex.yml": f"? 0x{hex_4000}\n: 1\n"})
    assert _lint(single_repo) == core.CLEAN
    assert capsys.readouterr().out == ""

    over_repo = make_repo(tmp_path / "over", {"over_hex.yml": f"? 0x{hex_4301}\n: 1\n"})
    assert _lint(over_repo) == core.FAILED
    over_out = capsys.readouterr().out
    assert "over_hex.yml:1:3:" in over_out
    assert "YAML integer exceeds limit" in over_out


def test_format_yaml_key_fallback_for_non_int_value_error():
    class BadRepr:
        def __repr__(self) -> str:
            raise ValueError("cannot format")

    assert lang_config._format_yaml_key(BadRepr()) == "<BadRepr>"
    assert lang_config._format_yaml_key("abc") == "'abc'"
    assert lang_config._format_yaml_key(42) == "42"
