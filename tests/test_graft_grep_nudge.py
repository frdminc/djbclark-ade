"""Tests for claude/hooks/graft_grep_nudge.py."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest

HOOK = Path(__file__).resolve().parent.parent / "claude" / "hooks" / "graft_grep_nudge.py"

EXPECTED_CONTEXT = (
    "This repo is indexed by graft. Before grepping/globbing for code, try "
    "`graft ask` (how/where), `graft grep` (every occurrence), "
    "`graft callers` (callers/blast radius) or `graft skeleton` (a file's API). "
    "Fall back to Grep/Glob for non-code text or when graft misses."
)


def _load_hook():
    spec = importlib.util.spec_from_file_location("graft_grep_nudge", HOOK)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _make_indexed_repo(root: Path) -> Path:
    index = root / "graft" / "INDEX.md"
    index.parent.mkdir(parents=True, exist_ok=True)
    index.write_text("# index\n", encoding="utf-8")
    return root


def _run_cli(raw_input: str, *, marker_dir: Path, extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if k != "CLAUDE_PROJECT_DIR"}
    env["TMPDIR"] = str(marker_dir)
    if extra_env:
        env.update(extra_env)
    return subprocess.run(
        [sys.executable, str(HOOK)],
        input=raw_input,
        text=True,
        capture_output=True,
        env=env,
        timeout=30,
        check=False,
    )


def _assert_nudge_payload(payload: object) -> None:
    assert payload == {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "additionalContext": EXPECTED_CONTEXT,
        }
    }


def test_unindexed_repo_is_silent(tmp_path: Path) -> None:
    mod = _load_hook()
    repo = tmp_path / "unindexed"
    repo.mkdir()
    markers = tmp_path / "markers"
    markers.mkdir()

    res = mod.run_hook(
        {"cwd": str(repo), "tool_name": "Grep", "session_id": "s1"},
        marker_dir=markers,
    )
    assert res is None
    assert list(markers.iterdir()) == []


@pytest.mark.parametrize(
    ("tool_name", "tool_input"),
    [
        ("Grep", {"pattern": "foo"}),
        ("Glob", {"pattern": "*.py"}),
        ("Bash", {"command": "grep foo bar.py"}),
        ("Bash", {"command": "rg foo"}),
        ("Bash", {"command": "find . -name '*.py'"}),
        ("Bash", {"command": "fd foo"}),
    ],
)
def test_indexed_repo_nudges_once_then_suppresses(tmp_path: Path, tool_name: str, tool_input: dict[str, str]) -> None:
    mod = _load_hook()
    repo = _make_indexed_repo(tmp_path / "repo")
    markers = tmp_path / "markers"
    markers.mkdir()
    event = {
        "cwd": str(repo),
        "tool_name": tool_name,
        "tool_input": tool_input,
        "session_id": "sess-1",
    }

    first = mod.run_hook(event, marker_dir=markers)
    _assert_nudge_payload(first)

    second = mod.run_hook(event, marker_dir=markers)
    assert second is None

    marker_file = markers / "graft-nudge-sess-1"
    assert marker_file.is_file()
    assert stat.S_IMODE(marker_file.stat().st_mode) == 0o600


@pytest.mark.parametrize(
    "cmd",
    [
        "echo hello world",
        "ls -la",
        "echo 'rg foo'",
        'echo "grep foo bar"',
        'echo "foo \\"rg bar\\" baz"',
        'echo "alpha \\"grep x\\" beta"',
        "cat <<EOF\ngrep foo\nrg bar\nEOF\necho done",
        "cat <<'EOF'\nfind . -name foo\nEOF",
        "cat <<-EOF\n\tfd foo\n\tEOF",
    ],
)
def test_bash_non_search_and_literals_are_silent(tmp_path: Path, cmd: str) -> None:
    mod = _load_hook()
    repo = _make_indexed_repo(tmp_path / "repo")
    markers = tmp_path / "markers"
    markers.mkdir()

    res = mod.run_hook(
        {
            "cwd": str(repo),
            "tool_name": "Bash",
            "tool_input": {"command": cmd},
            "session_id": "lit",
        },
        marker_dir=markers,
    )
    assert res is None
    assert list(markers.iterdir()) == []


def test_bash_herestring_still_nudges(tmp_path: Path) -> None:
    mod = _load_hook()
    repo = _make_indexed_repo(tmp_path / "repo")
    markers = tmp_path / "markers"
    markers.mkdir()

    res = mod.run_hook(
        {
            "cwd": str(repo),
            "tool_name": "Bash",
            "tool_input": {"command": 'cat <<< "hi" && rg foo'},
            "session_id": "herestring",
        },
        marker_dir=markers,
    )
    _assert_nudge_payload(res)


def test_bash_herestring_with_newline_not_misparsed_as_heredoc(tmp_path: Path) -> None:
    mod = _load_hook()
    stripped = mod._strip_literals("cat <<<EOF\nrg foo")
    assert "rg foo" in stripped


def test_unterminated_heredoc_does_not_swallow_command(tmp_path: Path) -> None:
    mod = _load_hook()
    repo = _make_indexed_repo(tmp_path / "repo")
    markers = tmp_path / "markers"
    markers.mkdir()

    cmd = "cat <<EOF\nrg foo"
    assert "rg foo" in mod._strip_literals(cmd)
    res = mod.run_hook(
        {
            "cwd": str(repo),
            "tool_name": "Bash",
            "tool_input": {"command": cmd},
            "session_id": "unterm",
        },
        marker_dir=markers,
    )
    _assert_nudge_payload(res)


def test_mismatched_heredoc_quotes_rejected() -> None:
    mod = _load_hook()
    cmd = "cat <<'EOF\"\nrg foo\nEOF"
    assert "rg foo" in mod._strip_literals(cmd)


def test_strip_literals_unclosed_escaped_double_quotes_is_linear() -> None:
    mod = _load_hook()
    payload = '"\\' * 10000
    start = time.monotonic()
    result = mod._strip_literals(payload)
    elapsed = time.monotonic() - start
    assert result == payload
    assert elapsed < 0.2


@pytest.mark.parametrize(
    "cmd",
    [
        'echo "don\'t" && rg foo && echo "can\'t"',
        "echo it\\'s && rg foo && echo can\\'t",
        'echo "line1\\\nrg x\nline2" && rg foo',
        "echo 'a\\' && rg foo",
        "# cat <<EOF\nrg foo\nEOF",
        'echo "unclosed && rg foo',
        "echo 'unclosed && rg foo",
    ],
)
def test_bash_quotes_escapes_and_commented_heredoc_still_nudge(tmp_path: Path, cmd: str) -> None:
    mod = _load_hook()
    repo = _make_indexed_repo(tmp_path / "repo")
    markers = tmp_path / "markers"
    markers.mkdir()

    res = mod.run_hook(
        {
            "cwd": str(repo),
            "tool_name": "Bash",
            "tool_input": {"command": cmd},
            "session_id": "quote-nudge",
        },
        marker_dir=markers,
    )
    _assert_nudge_payload(res)


@pytest.mark.parametrize(
    "cmd",
    [
        'echo "line1\nrg foo\nline2"',
        'echo "line1\\\nrg foo\nline2"',
        'echo "a\\\\" && echo "rg bar"',
        'echo "don\'t" && echo "grep foo"',
        "echo \\\\'rg foo'",
    ],
)
def test_bash_multiline_and_escaped_quotes_are_silent(tmp_path: Path, cmd: str) -> None:
    mod = _load_hook()
    repo = _make_indexed_repo(tmp_path / "repo")
    markers = tmp_path / "markers"
    markers.mkdir()

    res = mod.run_hook(
        {
            "cwd": str(repo),
            "tool_name": "Bash",
            "tool_input": {"command": cmd},
            "session_id": "quote-silent",
        },
        marker_dir=markers,
    )
    assert res is None
    assert list(markers.iterdir()) == []


@pytest.mark.parametrize(
    "raw_id",
    [
        "../victim",
        "/etc/passwd",
        "a/b",
        "..",
        ".",
        "x\x00y",
        "a" * 200,
        "café",
        "has space",
        "trail\n",
    ],
)
def test_session_id_traversal_payloads_stay_inside_marker_dir(tmp_path: Path, raw_id: str) -> None:
    mod = _load_hook()
    repo = _make_indexed_repo(tmp_path / "repo")
    markers = tmp_path / "markers"
    markers.mkdir()
    victim = tmp_path / "victim"
    victim.write_text("KEEP-INTACT", encoding="utf-8")

    expected_token = "h-" + hashlib.sha256(raw_id.encode("utf-8", "surrogatepass")).hexdigest()[:32]
    assert mod._safe_session_token(raw_id) == expected_token

    path = Path(mod._marker_path(raw_id, marker_dir=markers))
    assert path.parent == markers.resolve()
    assert path.name == f"graft-nudge-{expected_token}"

    res = mod.run_hook(
        {"cwd": str(repo), "tool_name": "Grep", "session_id": raw_id},
        marker_dir=markers,
    )
    _assert_nudge_payload(res)
    assert path.is_file()
    assert victim.read_text(encoding="utf-8") == "KEEP-INTACT"


def test_blank_and_special_session_ids_default_safely(tmp_path: Path) -> None:
    mod = _load_hook()
    for blank in (None, "", "   ", 0, False, []):
        assert mod._safe_session_token(blank) == "default"

    surrogate = "\ud800"
    tok = mod._safe_session_token(surrogate)
    assert tok == "h-" + hashlib.sha256(surrogate.encode("utf-8", "surrogatepass")).hexdigest()[:32]
    assert mod._safe_session_token("a" * 128) == "a" * 128
    assert mod._safe_session_token("a" * 129).startswith("h-")

    markers = tmp_path / "markers"
    markers.mkdir()
    assert Path(mod._marker_path("ok_1.2-3", marker_dir=markers)).name == "graft-nudge-ok_1.2-3"


def test_marker_path_rejects_escaped_token(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _load_hook()
    markers = tmp_path / "markers"
    markers.mkdir()
    monkeypatch.setattr(mod, "_safe_session_token", lambda _raw: "../escape")
    with pytest.raises(ValueError, match="escapes marker_dir"):
        mod._marker_path("ignored", marker_dir=markers)


def test_preexisting_symlink_is_not_followed_or_truncated(tmp_path: Path) -> None:
    mod = _load_hook()
    repo = _make_indexed_repo(tmp_path / "repo")
    markers = tmp_path / "markers"
    markers.mkdir()
    victim = tmp_path / "victim"
    victim.write_text("DO-NOT-TRUNCATE", encoding="utf-8")
    link = markers / "graft-nudge-sym"
    link.symlink_to(victim)

    res = mod.run_hook(
        {"cwd": str(repo), "tool_name": "Grep", "session_id": "sym"},
        marker_dir=markers,
    )
    assert res is None
    assert link.is_symlink()
    assert victim.read_text(encoding="utf-8") == "DO-NOT-TRUNCATE"


def test_dangling_symlink_suppresses_without_creating_target(tmp_path: Path) -> None:
    mod = _load_hook()
    repo = _make_indexed_repo(tmp_path / "repo")
    markers = tmp_path / "markers"
    markers.mkdir()
    target = tmp_path / "nonexistent-target"
    link = markers / "graft-nudge-dangling"
    link.symlink_to(target)

    res = mod.run_hook(
        {"cwd": str(repo), "tool_name": "Grep", "session_id": "dangling"},
        marker_dir=markers,
    )
    assert res is None
    assert not target.exists()


def test_unwritable_marker_dir_fails_open(tmp_path: Path) -> None:
    mod = _load_hook()
    repo = _make_indexed_repo(tmp_path / "repo")
    ro_markers = tmp_path / "ro-markers"
    ro_markers.mkdir()
    os.chmod(ro_markers, 0o555)
    try:
        res = mod.run_hook(
            {"cwd": str(repo), "tool_name": "Grep", "session_id": "ro"},
            marker_dir=ro_markers,
        )
        _assert_nudge_payload(res)
    finally:
        os.chmod(ro_markers, 0o755)

    missing_markers = tmp_path / "does-not-exist"
    res_missing = mod.run_hook(
        {"cwd": str(repo), "tool_name": "Grep", "session_id": "missing"},
        marker_dir=missing_markers,
    )
    _assert_nudge_payload(res_missing)


def test_missing_cwd_falls_back_cleanly(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _load_hook()
    repo = _make_indexed_repo(tmp_path / "repo")
    markers = tmp_path / "markers"
    markers.mkdir()
    monkeypatch.delenv("CLAUDE_PROJECT_DIR", raising=False)

    res = mod.run_hook(
        {"cwd": 123, "tool_name": "Grep", "session_id": "fb"},
        marker_dir=markers,
        fallback_cwd=repo,
    )
    _assert_nudge_payload(res)

    def _boom() -> str:
        raise OSError("getcwd failed")

    monkeypatch.setattr(os, "getcwd", _boom)
    assert mod.run_hook({"tool_name": "Grep", "session_id": "nocwd"}, marker_dir=markers) is None


@pytest.mark.parametrize(
    "payload",
    [
        [],
        None,
        "x",
        123,
        {"cwd": 123, "tool_name": "Grep"},
        {"cwd": [], "tool_name": "Grep"},
        {"cwd": "a\x00b", "tool_name": "Grep"},
    ],
)
def test_malformed_top_level_and_cwd_values_fail_open(tmp_path: Path, payload: object, monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _load_hook()
    unindexed = tmp_path / "unindexed"
    unindexed.mkdir()
    markers = tmp_path / "markers"
    markers.mkdir()
    monkeypatch.delenv("CLAUDE_PROJECT_DIR", raising=False)

    assert mod.run_hook(payload, marker_dir=markers, fallback_cwd=unindexed) is None

    proc = _run_cli(json.dumps(payload), marker_dir=markers, extra_env={"CLAUDE_PROJECT_DIR": str(unindexed)})
    assert proc.returncode == 0
    assert proc.stdout == ""
    assert proc.stderr == ""


@pytest.mark.parametrize(
    "bad_bash",
    [
        {"tool_name": "Bash", "tool_input": []},
        {"tool_name": "Bash", "tool_input": "str"},
        {"tool_name": "Bash", "tool_input": None},
        {"tool_name": "Bash", "tool_input": {"command": 123}},
        {"tool_name": "Bash", "tool_input": {"command": None}},
        {"tool_name": "Bash"},
    ],
)
def test_malformed_bash_tool_input_fails_open(tmp_path: Path, bad_bash: dict[str, object]) -> None:
    mod = _load_hook()
    repo = _make_indexed_repo(tmp_path / "repo")
    markers = tmp_path / "markers"
    markers.mkdir()
    event = {"cwd": str(repo), "session_id": "badbash", **bad_bash}

    assert mod.run_hook(event, marker_dir=markers) is None

    proc = _run_cli(json.dumps(event), marker_dir=markers)
    assert proc.returncode == 0
    assert proc.stdout == ""
    assert proc.stderr == ""


@pytest.mark.parametrize(
    "raw_stdin",
    [
        "",
        "{not json",
        "[]",
        "null",
        '"x"',
        "123",
        "[" * 2000 + "]" * 2000,
    ],
)
def test_cli_malformed_json_and_deep_nesting_exit_zero(tmp_path: Path, raw_stdin: str) -> None:
    markers = tmp_path / "markers"
    markers.mkdir()
    proc = _run_cli(raw_stdin, marker_dir=markers)
    assert proc.returncode == 0
    assert proc.stdout == ""
    assert proc.stderr == ""


def test_cli_roundtrip_nudges_once_and_respects_tmpdir(tmp_path: Path) -> None:
    repo = _make_indexed_repo(tmp_path / "repo")
    markers = tmp_path / "markers"
    markers.mkdir()
    event = json.dumps({"cwd": str(repo), "tool_name": "Bash", "tool_input": {"command": "rg symbol"}, "session_id": "cli1"})

    first = _run_cli(event, marker_dir=markers)
    assert first.returncode == 0
    assert first.stderr == ""
    _assert_nudge_payload(json.loads(first.stdout))

    second = _run_cli(event, marker_dir=markers)
    assert second.returncode == 0
    assert second.stdout == ""
    assert second.stderr == ""
