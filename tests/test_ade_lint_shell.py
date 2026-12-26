"""Shell discovery, ShellCheck's result codes, and the config and source boundaries."""
from __future__ import annotations

import errno
import io
import json
import os
import shutil
import stat
import subprocess
from pathlib import Path

import pytest
from test_ade_lint import _git, _load, _real_lookup, _script, make_repo

from ade_lint import core, lang_shell


def _lint(repo: Path, *args: str) -> int:
    return _load().main(["--lang", "shell", "--repo", str(repo), *args])


@pytest.fixture
def fake_shellcheck(tmp_path, monkeypatch):
    directory = tmp_path / "tools"
    log = tmp_path / "shellcheck.log"
    tool = _script(directory / "shellcheck", """if [ "${SHELLCHECK_OPTS+x}" ] || IFS= read -r ignored; then exit 99; fi
if [ "$1" = --version ]; then exit "${FAKE_VERSION_RC:-0}"; fi
printf '%s\n' "$@" >> "$FAKE_SHELLCHECK_LOG"
if [ "$3" = info ]; then
  printf '%s\n' "${FAKE_INFO_JSON:-[]}"
  exit "${FAKE_INFO_RC:-0}"
fi
exit "${FAKE_SHELLCHECK_RC:-0}"
""")
    monkeypatch.setenv("FAKE_SHELLCHECK_LOG", str(log))
    _real_lookup(monkeypatch, str(directory))
    return tool, log


def test_list_selects_only_explicit_extensions_and_shell_shebangs(tmp_path, capsys):
    files = {
        "explicit.sh": "",
        "explicit.bash": "",
        "posix": "#!/bin/sh -e\n",
        "space": "#! /usr/bin/bash\n",
        "nested/dash": "#!/usr/bin/env dash\n",
        "split": "#!/usr/bin/env -S X=FOO bash\n",
        "zsh": "#!/usr/bin/env -S zsh -f\n",
        "fish": "#!/usr/bin/fish\n",
        "similar": "#!/bin/bashful\n",
        "has.extension": "#!/bin/sh\n",
        "plain": "#!/usr/bin/env python3 # bash\n",
    }
    repo = make_repo(tmp_path / "repo", files)
    (repo / "untracked.sh").touch()
    assert _lint(repo, "--list") == core.CLEAN
    assert capsys.readouterr().out.splitlines() == [
        f"shell\t{rel}" for rel in ("explicit.bash", "explicit.sh", "nested/dash", "posix", "space", "split")
    ]


@pytest.mark.parametrize(("tool_rc", "gate_rc"), [(0, core.CLEAN), (1, core.FINDINGS), (2, core.FAILED),
                                                  (3, core.FAILED), (4, core.FAILED)])
def test_result_codes_and_safe_arguments(tmp_path, fake_shellcheck, monkeypatch, tool_rc, gate_rc):
    _, log = fake_shellcheck
    monkeypatch.setenv("SHELLCHECK_OPTS", "--version --external-sources")
    monkeypatch.setenv("FAKE_SHELLCHECK_RC", str(tool_rc))
    repo = make_repo(tmp_path / "repo", {"-": "#!/bin/sh\n", "-x.sh": "", "@args.bash": "", "regular.sh": ""})
    assert _lint(repo) == gate_rc
    files = ["--", "./-", "./-x.sh", "./@args.bash", "regular.sh"]
    expected = ["--norc", "-S", "warning", *files]
    if tool_rc in (0, 1):
        expected.extend(["--norc", "-S", "info", "-f", "json", *files])
    assert log.read_text().splitlines() == expected


def test_tool_from_target_is_ignored_and_unavailable_is_not_clean(tmp_path, monkeypatch):
    repo = make_repo(tmp_path / "repo", {"a.sh": ""})
    tool = _script(repo / "shellcheck", 'touch marker\nexit 0\n')
    git = shutil.which("git")
    assert git is not None
    tools = tmp_path / "outside-tools"
    tools.mkdir()
    (tools / "git").symlink_to(git)
    monkeypatch.setattr(core, "search_path", lambda: os.pathsep.join((str(tool.parent), str(tools), ".")))
    assert _lint(repo) == core.NO_TOOL
    assert not (repo / "marker").exists()


def test_version_failure_is_not_findings(tmp_path, fake_shellcheck, monkeypatch):
    _, log = fake_shellcheck
    monkeypatch.setenv("FAKE_VERSION_RC", "1")
    assert _lint(make_repo(tmp_path / "repo", {"a.sh": ""})) == core.NO_TOOL
    assert not log.exists()


def test_nearest_config_selected_and_discovery_disabled(tmp_path, fake_shellcheck):
    _, log = fake_shellcheck
    repo = make_repo(tmp_path / "repo", {
        ".shellcheckrc": 'disable=SC2154 # rationale\nenable=check-unassigned-uppercase\nsource-path="lib dir"\n',
        "a.sh": "", "sub/b.sh": "", "sub/.shellcheckrc": "external-sources=false shell=dash\n",
    })
    assert _lint(repo) == core.CLEAN
    root_args = ["--exclude=2154", "--enable=check-unassigned-uppercase", "--source-path=lib dir", "--", "a.sh"]
    assert log.read_text().splitlines() == [
        "--norc", "-S", "warning", *root_args,
        "--norc", "-S", "info", "-f", "json", *root_args,
        "--norc", "-S", "warning", "--shell=dash", "--", "sub/b.sh",
        "--norc", "-S", "info", "-f", "json", "--shell=dash", "--", "sub/b.sh",
    ]


@pytest.mark.parametrize("contents", [
    "external-sources=true", "external-sources='true'", "source=/host/private",
    "disable=all", "--severity=error", "source-path='private",
])
def test_unsafe_or_malformed_config_stops_the_run(tmp_path, fake_shellcheck, capsys, contents):
    _, log = fake_shellcheck
    repo = make_repo(tmp_path / "repo", {"a.sh": "", ".shellcheckrc": contents})
    assert _lint(repo) == core.FAILED
    err = capsys.readouterr().err
    assert ".shellcheckrc:1" in err and contents not in err
    assert not log.exists()


def test_symlinked_config_is_refused_without_reading_it(tmp_path, fake_shellcheck, capsys):
    _, log = fake_shellcheck
    host_config = tmp_path / "host"
    host_config.write_text("PRIVATE_CONFIG_MARKER\n")
    repo = make_repo(tmp_path / "repo", {"a.sh": ""})
    (repo / ".shellcheckrc").symlink_to(host_config)
    assert _lint(repo) == core.FAILED
    err = capsys.readouterr().err
    assert "expected a regular file" in err and "PRIVATE_CONFIG_MARKER" not in err
    assert not log.exists()


@pytest.mark.parametrize("directive", ["disable=all", "disable='SC1072,SC1073'", "disable=SC1000-SC1999"])
def test_parse_failures_cannot_be_masked(tmp_path, fake_shellcheck, directive):
    _, log = fake_shellcheck
    repo = make_repo(tmp_path / "repo", {"a.sh": f"#!/bin/sh\n# shellcheck {directive}\nif then\n"})
    assert _lint(repo) == core.FAILED
    assert not log.exists()


@pytest.mark.skipif(shutil.which("shellcheck") is None, reason="no ShellCheck")
def test_real_shellcheck_uses_config_but_never_opens_a_host_source(tmp_path, monkeypatch, capfd):
    host_file = tmp_path / "outside.sh"
    host_file.write_text("outside_value=populated\n")
    (tmp_path / ".shellcheckrc").write_text("external-sources=true disable=all\n")
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("SHELLCHECK_OPTS", f"--external-sources {host_file}")
    repo = make_repo(tmp_path / "repo", {
        "ok.sh": '#!/bin/sh\nprintf "%s\\n" "`date`"\n',  # SC2006 is below warning
        "sub/main.sh": f'#!/bin/sh\n. "{host_file}"\nprintf "%s\\n" "$outside_value"\n',
    })
    assert _lint(repo) == core.FINDINGS
    assert "SC2154" in capfd.readouterr().out

    (repo / "sub" / ".shellcheckrc").write_text("source-path=SCRIPTDIR\n")
    make_local = repo / "sub" / "lib.sh"
    make_local.write_text("#!/bin/sh\nexport outside_value=populated\n")
    _git(repo, "add", "sub/lib.sh")
    (repo / "sub" / "main.sh").write_text('#!/bin/sh\n. lib.sh\nprintf "%s\\n" "$outside_value"\n')
    assert _lint(repo) == core.CLEAN
    capfd.readouterr()

    (repo / "sub" / "main.sh").write_text(
        f'#!/bin/sh\n# shellcheck external-sources=true\n. "{host_file}"\nprintf "%s\\n" "$outside_value"\n'
    )
    assert _lint(repo) == core.FINDINGS
    out = capfd.readouterr().out
    assert "SC1144" in out and "SC2154" in out


def test_info_findings_are_advisory_and_sanitized(tmp_path, fake_shellcheck, monkeypatch, capsys):
    monkeypatch.setenv("FAKE_INFO_RC", "1")
    monkeypatch.setenv("FAKE_INFO_JSON", json.dumps([
        {"file": "a.sh", "line": 1, "column": 2, "level": "info", "code": 2086,
         "message": "quote this\n::error::fake\x1b"},
        {"level": "warning"},
    ]))
    assert _lint(make_repo(tmp_path / "repo", {"a.sh": ""})) == core.CLEAN
    shown = capsys.readouterr()
    assert shown.out.splitlines() == ["ade-lint: shell: a.sh:1:2: info SC2086: quote this?::error::fake?"]
    assert "1 advisory finding(s)" in shown.err


@pytest.mark.parametrize(("rc", "report"), [("2", "[]"), ("1", "[]"), ("0", "{}")])
def test_info_process_failures_remain_visible(tmp_path, fake_shellcheck, monkeypatch, capsys, rc, report):
    monkeypatch.setenv("FAKE_INFO_RC", rc)
    monkeypatch.setenv("FAKE_INFO_JSON", report)
    assert _lint(make_repo(tmp_path / "repo", {"a.sh": ""})) == core.FAILED
    assert "ShellCheck info pass could not check" in capsys.readouterr().err


def test_env_split_string_shebangs_with_operand_options(tmp_path, capsys):
    files = {
        "unset_short": "#!/usr/bin/env -S -u NAME bash\n",
        "unset_attached": "#!/usr/bin/env -S -uNAME bash\n",
        "unset_long": "#!/usr/bin/env -S --unset NAME bash\n",
        "unset_eq": "#!/usr/bin/env -S --unset=NAME bash\n",
        "chdir_combo": '#!/usr/bin/env -S -C /tmp -u FOO --chdir=/var -i BAR="a b" /bin/sh -eu\n',
        "bsd_path": "#!/usr/bin/env -S -P /usr/local/bin dash\n",
        "combined_is": "#!/usr/bin/env -iS -u NAME bash\n",
        "attached_s": "#!/usr/bin/env -S-u NAME bash\n",
        "end_opts": "#!/usr/bin/env -S -- bash\n",
        "end_opts_assign": "#!/usr/bin/env -- FOO=1 sh\n",
        "dash_ignore": "#!/usr/bin/env - bash\n",
        "no_cmd_after_unset": "#!/usr/bin/env -S -u bash\n",
        "zsh_after_unset": "#!/usr/bin/env -S -u bash zsh\n",
        "opt_after_end": "#!/usr/bin/env -S -- -u bash\n",
        "python_with_u": "#!/usr/bin/env -S python3 -u bash\n",
        "unknown_opt": "#!/usr/bin/env -S -Z bash\n",
    }
    repo = make_repo(tmp_path / "repo", files)
    assert _lint(repo, "--list") == core.CLEAN
    assert capsys.readouterr().out.splitlines() == [
        f"shell\t{rel}" for rel in (
            "attached_s", "bsd_path", "chdir_combo", "combined_is", "dash_ignore",
            "end_opts", "end_opts_assign", "unset_attached", "unset_eq", "unset_long", "unset_short",
        )
    ]


def test_env_argv0_shebangs(tmp_path, capsys):
    files = {
        "argv0_short": "#!/usr/bin/env -S -a mysh bash\n",
        "argv0_attached": "#!/usr/bin/env -S -amysh sh\n",
        "argv0_combined": "#!/usr/bin/env -S -ia mysh dash\n",
        "argv0_long": "#!/usr/bin/env -S --argv0 mysh bash\n",
        "argv0_eq": "#!/usr/bin/env -S --argv0=mysh /bin/sh -eu\n",
        "argv0_no_s": "#!/usr/bin/env -a mysh bash\n",
        "argv0_missing_cmd": "#!/usr/bin/env -S -a bash\n",
        "argv0_long_missing_cmd": "#!/usr/bin/env -S --argv0 bash\n",
        "argv0_non_shell": "#!/usr/bin/env -S -a bash zsh\n",
        "argv0_eq_non_shell": "#!/usr/bin/env -S --argv0=bash python3\n",
        "argv0_after_end": "#!/usr/bin/env -S -- -a bash\n",
    }
    repo = make_repo(tmp_path / "repo", files)
    assert _lint(repo, "--list") == core.CLEAN
    assert capsys.readouterr().out.splitlines() == [
        f"shell\t{rel}" for rel in (
            "argv0_attached", "argv0_combined", "argv0_eq", "argv0_long", "argv0_no_s", "argv0_short",
        )
    ]


def test_warning_pass_scrubs_workflow_commands_and_control_characters(tmp_path, monkeypatch, capfd):
    directory = tmp_path / "tools"
    _script(directory / "shellcheck", """if [ "$1" = --version ]; then exit 0; fi
if [ "$3" = info ]; then printf '[]\\n'; exit 0; fi
printf 'In a.sh line 2:\\n'
printf '::error title=spoof::injected; rm $(ls)\\n'
printf '  ::warning::indented spoof\\n'
printf '##[error]legacy spoof\\n'
printf '\\033[31mred\\007\\342\\200\\256bidi\\n'
printf '                                 ^---^ SC2046 (warning): Quote this.\\n'
exit 1
""")
    _real_lookup(monkeypatch, str(directory))
    repo = make_repo(tmp_path / "repo", {"a.sh": "#!/bin/sh\nrm $(ls)\n"})
    assert _lint(repo) == core.FINDINGS
    out = capfd.readouterr().out
    assert "SC2046" in out
    assert "\x1b" not in out
    assert "\x07" not in out
    assert "\u202e" not in out
    assert "##[" not in out
    for line in out.splitlines():
        assert not line.lstrip().startswith("::"), f"workflow command leaked at start of line: {line!r}"
        assert not line.lstrip().startswith("##["), f"legacy workflow command leaked: {line!r}"


def test_clean_line_and_emit_cleaned_neutralize_workflow_commands():
    assert lang_shell._clean_line("::error title=spoof::injected") == ":?:error title=spoof::injected"
    assert lang_shell._clean_line("  ::warning::indented") == "  :?:warning::indented"
    assert lang_shell._clean_line("##[error]legacy") == "#?[error]legacy"
    assert lang_shell._clean_line("\x1b[31mred\x07\u202ebidi\n") == "?[31mred??bidi?"

    empty = io.StringIO()
    lang_shell._emit_cleaned(b"", empty)
    assert empty.getvalue() == ""

    stream = io.StringIO()
    lang_shell._emit_cleaned(
        b"::error title=spoof::injected\n  ::warning::indented\n##[error]legacy\n\x1b[31mred\x07\xe2\x80\xaebidi\n\n",
        stream,
    )
    assert stream.getvalue().splitlines() == [
        "ade-lint: shell: :?:error title=spoof::injected",
        "ade-lint: shell:   :?:warning::indented",
        "ade-lint: shell: #?[error]legacy",
        "ade-lint: shell: ?[31mred??bidi",
        "",
    ]


def test_info_pass_neutralizes_leading_workflow_commands_and_legacy_markers(
    tmp_path, fake_shellcheck, monkeypatch, capsys
):
    monkeypatch.setenv("FAKE_INFO_RC", "1")
    monkeypatch.setenv("FAKE_INFO_JSON", json.dumps([
        {"file": "::error::spoof.sh", "line": 1, "column": 2, "level": "info", "code": 2086,
         "message": "##[warning]legacy\x1b"},
        {"file": "  ::notice::indented.sh", "line": 3, "column": 4, "level": "info", "code": 2086,
         "message": "ok\u202e"},
    ]))
    assert _lint(make_repo(tmp_path / "repo", {"a.sh": ""})) == core.CLEAN
    shown = capsys.readouterr()
    assert shown.out.splitlines() == [
        "ade-lint: shell: :?:error::spoof.sh:1:2: info SC2086: #?[warning]legacy?",
        "ade-lint: shell:   :?:notice::indented.sh:3:4: info SC2086: ok?",
    ]
    assert "##[" not in shown.out and "\x1b" not in shown.out and "\u202e" not in shown.out
    assert "2 advisory finding(s)" in shown.err


def test_info_pass_catches_recursion_error(tmp_path, fake_shellcheck, monkeypatch, capsys):
    def explode(_data):
        raise RecursionError("maximum recursion depth exceeded")

    repo = make_repo(tmp_path / "repo", {"a.sh": ""})
    monkeypatch.setattr(lang_shell.json, "loads", explode)
    assert _lint(repo) == core.FAILED
    assert "ShellCheck info pass could not check (exit 0)" in capsys.readouterr().err

    monkeypatch.setattr(
        core,
        "read_tool",
        lambda *_args, **_kwargs: subprocess.CompletedProcess([], 0, b"[[[]]]", b""),
    )
    with pytest.raises(core.LintError, match=r"ShellCheck info pass could not check \(exit 0\)"):
        lang_shell._info_pass("shellcheck", repo, (), ("a.sh",))


def test_config_args_refuses_fifo_directory_and_dangling_symlink(tmp_path, fake_shellcheck, capsys):
    _, log = fake_shellcheck
    repo = make_repo(tmp_path / "repo", {"a.sh": ""})
    config = repo / ".shellcheckrc"

    if hasattr(os, "mkfifo"):
        os.mkfifo(config)
        assert _lint(repo) == core.FAILED
        assert "expected a regular file" in capsys.readouterr().err
        assert not log.exists()
        config.unlink()

    config.mkdir()
    with pytest.raises(core.LintError, match="expected a regular file"):
        lang_shell._config_args(config)
    config.rmdir()

    config.symlink_to(tmp_path / "does-not-exist")
    with pytest.raises(core.LintError, match="expected a regular file"):
        lang_shell._config_args(config)


def test_config_args_size_limit_and_utf8_validation(tmp_path, fake_shellcheck, monkeypatch, capsys):
    _, log = fake_shellcheck
    repo = make_repo(tmp_path / "repo", {"a.sh": ""})
    config = repo / ".shellcheckrc"

    config.write_bytes(b"#" * lang_shell.MAX_CONFIG_BYTES)
    assert lang_shell._config_args(config) == ()

    config.write_bytes(b"#" * (lang_shell.MAX_CONFIG_BYTES + 1))
    assert _lint(repo) == core.FAILED
    err = capsys.readouterr().err
    assert "exceeds" in err and str(lang_shell.MAX_CONFIG_BYTES) in err
    assert not log.exists()

    # Simulate a growing file whose fstat st_size is 0 yet os.read yields past MAX_CONFIG_BYTES.
    config.write_bytes(b"")
    closed: list[int] = []
    real_open = os.open
    real_close = os.close
    with monkeypatch.context() as mp:
        mp.setattr(lang_shell.os, "open", lambda p, f: real_open(p, f))
        mp.setattr(
            lang_shell.os,
            "fstat",
            lambda _fd: os.stat_result((stat.S_IFREG | 0o600, 0, 0, 1, 0, 0, 0, 0, 0, 0)),
        )
        chunks = iter([b"#" * 1024, b"#" * lang_shell.MAX_CONFIG_BYTES])
        mp.setattr(lang_shell.os, "read", lambda _fd, _n: next(chunks, b""))
        mp.setattr(lang_shell.os, "close", lambda fd: (closed.append(fd), real_close(fd)))
        with pytest.raises(core.LintError, match=rf"exceeds {lang_shell.MAX_CONFIG_BYTES} bytes"):
            lang_shell._config_args(config)
    assert len(closed) == 1

    config.write_bytes(b"\xff\xfe\n")
    assert _lint(repo) == core.FAILED
    err = capsys.readouterr().err
    assert "cannot read ShellCheck config" in err and "as UTF-8" in err
    assert not log.exists()


def test_config_args_handles_open_fstat_and_read_oserrors_and_closes_fd(tmp_path, monkeypatch):
    config = tmp_path / ".shellcheckrc"
    assert lang_shell._config_args(config) is None

    config.write_text("shell=sh\n")

    def raise_eacces(_path, _flags):
        raise OSError(errno.EACCES, "Permission denied")

    with monkeypatch.context() as mp:
        mp.setattr(lang_shell.os, "open", raise_eacces)
        with pytest.raises(core.LintError, match="cannot read ShellCheck config"):
            lang_shell._config_args(config)

    closed: list[int] = []
    real_close = os.close

    def raise_fstat_eio(_fd):
        raise OSError(errno.EIO, "I/O error")

    with monkeypatch.context() as mp:
        mp.setattr(lang_shell.os, "close", lambda fd: (closed.append(fd), real_close(fd)))
        mp.setattr(lang_shell.os, "fstat", raise_fstat_eio)
        with pytest.raises(core.LintError, match="cannot stat"):
            lang_shell._config_args(config)
    assert len(closed) == 1

    closed.clear()

    def raise_read_eio(_fd, _n):
        raise OSError(errno.EIO, "I/O error")

    with monkeypatch.context() as mp:
        mp.setattr(lang_shell.os, "close", lambda fd: (closed.append(fd), real_close(fd)))
        mp.setattr(lang_shell.os, "read", raise_read_eio)
        with pytest.raises(core.LintError, match="cannot read ShellCheck config"):
            lang_shell._config_args(config)
    assert len(closed) == 1


def test_shell_shebang_bounds_expansion_steps():
    steps = lang_shell.MAX_SHEBANG_STEPS
    assert lang_shell._shell_shebang(b"#!/usr/bin/env --split-string=-i bash")
    assert lang_shell._shell_shebang(b"#!/usr/bin/env " + b"-i " * (steps - 1) + b"bash")
    assert not lang_shell._shell_shebang(b"#!/usr/bin/env " + b"-i " * steps + b"bash")
    assert not lang_shell._shell_shebang(b"#!/usr/bin/env " + b"--split-string=-i " * steps + b"bash")
    assert not lang_shell._shell_shebang(b"#!/usr/bin/env -S " + b"-S " * steps + b"bash")
    assert not lang_shell._shell_shebang(b"#!/usr/bin/env " + b"-S--split-string=-i " * steps + b"bash")
