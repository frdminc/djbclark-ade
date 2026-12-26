"""Stage 0 dual-read wrapper paths and lookalike rejections for claude/hooks/bg_test_gate.py."""
import json
from pathlib import Path
import shlex
import subprocess
import sys

import pytest

GATE = Path(__file__).resolve().parents[1] / "claude/hooks/bg_test_gate.py"


def _run_gate(command: str, env: dict | None = None) -> subprocess.CompletedProcess:
    base_env = {k: v for k, v in __import__("os").environ.items() if k not in ("TENDCF_OPS_ROOT", "OPS_ROOT")}
    base_env["HOME"] = "/Users/me"
    if env:
        base_env.update(env)
    return subprocess.run(
        [sys.executable, str(GATE)],
        input=json.dumps({"tool_name": "Bash", "tool_input": {"command": command}}),
        capture_output=True,
        text=True,
        check=True,
        env=base_env,
    )


@pytest.mark.parametrize(
    "command",
    [
        "~/ops/site-private/bin/bg pytest tests/t.py",
        "~/ops/site-private/bin/bgrun pytest tests/t.py",
        "~/ops/site-private-djbclark/bin/bgrun pytest tests/t.py",
        "~/ops/site-public-djbclark/bin/bgrun pytest tests/t.py",
        "~/.local/bin/bgrun pytest tests/t.py",
        "~/.local/bin/bg pytest tests/t.py",
        "$HOME/.local/bin/bgrun pytest tests/t.py",
        '"$HOME/.local/bin/bgrun" pytest tests/t.py',
        "${HOME}/.local/bin/bgrun pytest tests/t.py",
        "/Users/me/.local/bin/bgrun pytest tests/t.py",
        "~/tendcf-ops/tendcf-public-djbclark/bin/bgrun pytest tests/t.py",
        "~/tendcf-ops/tendcf-private-djbclark/bin/bgrun pytest tests/t.py",
        "~/tendcf-ops/tendcf-public-djbclark-lab/bin/bg pytest tests/t.py",
        "/Users/me/tendcf-ops/tendcf-public-djbclark/bin/bgrun pytest tests/t.py",
        "timeout 600 ~/.local/bin/bgrun pytest tests/t.py",
        "echo 'pytest tests/t.py'",
    ],
)
def test_wrapper_aliases_allowed(command: str) -> None:
    result = _run_gate(command)
    assert not result.stdout, (command, result.stdout)


@pytest.mark.parametrize(
    "command",
    [
        "pytest tests/t.py",
        "bg pytest tests/t.py",
        "bgrun pytest tests/t.py",
        "/tmp/bgrun pytest tests/t.py",
        "~/ops/site-private/bin/bgrunner pytest tests/t.py",
        "~/tendcf-ops/tendcf-public-foo-wt/bin/bgrun pytest tests/t.py",
        "~/tendcf-ops/tendcf-private-foo-wt/bin/bgrun pytest tests/t.py",
        "~/tendcf-ops/tendcf-private/bin/bgrun pytest tests/t.py",
        "~/tendcf-ops/tendcf-public-Foo/bin/bgrun pytest tests/t.py",
        "~/tendcf-ops/site-private/bin/bgrun pytest tests/t.py",
        "~/.local/bin/bgrun pytest a.py; pytest b.py",
        "/tmp/evil/.local/bin/bgrun pytest tests/t.py",
        "/tmp/evil/ops/site-private/bin/bgrun pytest tests/t.py",
        "/tmp/evil/tendcf-ops/tendcf-public-djbclark/bin/bgrun pytest tests/t.py",
        "/Users/someone-else/.local/bin/bgrun pytest tests/t.py",
        "/Users/someone-else/ops/site-private/bin/bgrun pytest tests/t.py",
    ],
)
def test_bare_and_lookalike_wrappers_denied(command: str) -> None:
    result = _run_gate(command)
    assert result.stdout, f"expected deny for {command!r}"
    assert json.loads(result.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "bin/bgrun" in result.stdout


def test_deny_message_names_only_the_stable_bgrun_entry_point():
    """The deny text tells agents to run ~/.local/bin/bgrun, never a legacy site-private path."""
    out = json.loads(_run_gate("pytest tests/t.py").stdout)
    reason = out["hookSpecificOutput"]["permissionDecisionReason"]
    assert "~/.local/bin/bgrun" in reason
    assert "site-private" not in reason
    assert "legacy" not in reason


@pytest.mark.parametrize(
    "command",
    [
        'pytest -k "foo -h bar"',
        'pytest -k "foo --collect-only bar"',
        'pytest -k "not --collect-only"',
        "pytest -k -h",
        "pytest -k --collect-only",
        "pytest tests/t.py -- -h",
        'pytest -m "foo -h"',
        "pytest -m -h",
        "python3 -m pytest -k -h",
        'python3 -m pytest -m "not --collect-only"',
        'uv run pytest -k "foo -h bar"',
        "swift test -- -h",
    ],
)
def test_quoted_value_and_post_dd_safe_flag_bypasses_denied(command: str) -> None:
    result = _run_gate(command)
    assert result.stdout, f"expected deny for {command!r}"
    assert json.loads(result.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"


@pytest.mark.parametrize(
    "command",
    [
        "pytest --help",
        "pytest -h",
        "pytest --collect-only",
        "pytest --co",
        "pytest --version",
        "pytest -V",
        "python3 -m pytest --help",
        "python3 -W ignore -m pytest --help",
        "uv run pytest --collect-only",
        "uv run --with foo pytest --collect-only",
        "uv run --with pytest python3 -m pytest --help",
        "uv run -p 3.12 python3 -m pytest --help",
        "uv run --with foo -- pytest --help",
        "python3 --version pytest",
        "python3 -V -m pytest",
        "uv run --help pytest",
        "python3 -W ignore -m http.server",
        "uv run --with foo python3 -m http.server",
        "python3 -c \"print('pytest')\"",
        "pytest -q --collect-only tests/t.py",
        "python3 --version",
        "swift test --help",
        'env -S "pytest --help"',
        r'env -S "pytest --help\c"',
        r"env -S 'pytest --help\c'",
        'env -S "pytest#arg"',
        'env -S "pytest --help # comment"',
        'env -S \'echo "a\\_b"\'',
        r'env -S "FOO=1\_pytest\_--help"',
        r"env -S 'FOO=1\_pytest\_--help'",
        r'env -S "pytest\_--help"',
        r"env -S 'pytest\_--help'",
        'env -S "# pytest"',
        r'env -S "\c pytest"',
        r'env -S "pytest --help\\c"',
    ],
)
def test_genuine_safe_flags_allowed(command: str) -> None:
    result = _run_gate(command)
    assert not result.stdout, (command, result.stdout)


@pytest.mark.parametrize(
    "command",
    [
        'env -S "pytest -q tests/t.py"',
        "env -Spytest tests/t.py",
        'env --split-string="pytest -q tests/t.py"',
        'env --split-string "pytest -q tests/t.py"',
        "env -- pytest tests/t.py",
        "rtk -- pytest tests/t.py",
        'env -S "-i FOO=bar pytest -q tests/t.py"',
        'env -S "pytest -k -h"',
        "env -S \"pytest 'unclosed\"",
        "env -S \"env -S 'pytest -q tests/t.py'\"",
        'env -S "-S" pytest tests/t.py',
        'env -S "" pytest tests/t.py',
        "env -S '-S -S -S -S -S -S -S -S pytest'",
        "env -S '-S -S -S -S -S -S -S -S -S -S' pytest",
        'env -S "-S -S -S -S -S -S -S -S" -Spytest',
        'env -iS"pytest tests/t.py"',
        'env -vS"pytest tests/t.py"',
        "env -u FOO -iSpytest",
        'env -iS "pytest tests/t.py"',
        'env -S "pytest # --help"',
        'env -S "pytest # comment\n--help"',
        r'env -S "pytest\c --help"',
        r"env -S 'pytest\c --help'",
        r'env -S "pytest \\c --help"',
        r"env -S 'pytest --help\\c'",
        r'env -S "FOO=1\_pytest"',
        r"env -S 'FOO=1\_pytest'",
        'env -S "pytest \'\\# --help\'"',
        'env -S \'pytest "\\# --help"\'',
        r'env -S "pytest\_# --help"',
        'env -S "pytest \\"a\\_--help\\""',
        'env -S "pytest \'--help\'#x"',
        'env -S "pytest --help#x"',
    ],
)
def test_env_split_string_and_double_dash_denied(command: str) -> None:
    result = _run_gate(command)
    assert result.stdout, f"expected deny for {command!r}"
    assert json.loads(result.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"


@pytest.mark.parametrize(
    "command",
    [
        "python3 -W ignore -m pytest",
        "uv run --with foo pytest",
        "uv run -p 3.12 python3 -m pytest",
        "uv run --with foo -- pytest",
        "python3 -W ignore -m pytest -k --help",
        "uv run --with foo pytest -k --help",
        "uv run -p 3.12 python3 -m pytest -k --help",
        "uv run --with foo -- pytest -k --help",
        "uv run --with --help pytest",
        "uv run --with foo -- pytest -- -h",
    ],
)
def test_flag_value_commands_and_safe_flag_traps_denied(command: str) -> None:
    result = _run_gate(command)
    assert result.stdout, f"expected deny for {command!r}"
    assert json.loads(result.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_excessive_nested_env_s_fails_closed_quickly() -> None:
    """Excessive/self-referential env -S chains terminate quickly and fail closed."""
    nested = "echo ok"
    for _ in range(10):
        nested = f"env -S {shlex.quote(nested)}"
    result = subprocess.run(
        [sys.executable, str(GATE)],
        input=json.dumps({"tool_name": "Bash", "tool_input": {"command": nested}}),
        capture_output=True,
        text=True,
        check=True,
        timeout=5,
    )
    assert result.stdout, f"expected fail-closed deny for {nested!r}"
    assert json.loads(result.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"


@pytest.mark.parametrize(
    "command",
    [
        'env -S "~/.local/bin/bgrun pytest -q tests/t.py"',
        'env -vS"~/.local/bin/bgrun pytest tests/t.py"',
        'env --split-string="~/.local/bin/bgrun pytest -q tests/t.py"',
        "env -- ~/.local/bin/bgrun pytest tests/t.py",
        'env -S ""',
        'env -S "   "',
        "env -S",
        "env -S \"'unclosed\"",
        'env -S "-S foo"',
        'env -S "-S -S -S -S -S -S -S -S -S -S"',
        'env -uS "pytest tests/t.py"',
        'env -- -S "pytest tests/t.py"',
    ],
)
def test_env_split_string_bgrun_and_degenerate_allowed(command: str) -> None:
    result = _run_gate(command)
    assert not result.stdout, (command, result.stdout)


def _load_gate_module():
    import importlib.util  # noqa: PLC0415

    spec = importlib.util.spec_from_file_location("bg_test_gate", GATE)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.mark.parametrize(
    ("payload", "expected"),
    [
        ("pytest # --help", ["pytest"]),
        ("pytest # line1\n--help", ["pytest"]),
        ("pytest#arg", ["pytest#arg"]),
        ("pytest ''#arg", ["pytest", "#arg"]),
        ('pytest ""#arg', ["pytest", "#arg"]),
        (r"pytest \# --help", ["pytest", "#", "--help"]),
        (r"pytest\c --help", ["pytest"]),
        (r"pytest --help\c", ["pytest", "--help"]),
        (r"pytest\\c --help", [r"pytest\c", "--help"]),
        (r"FOO=1\_pytest", ["FOO=1", "pytest"]),
        (r"FOO=1\_pytest\_--help", ["FOO=1", "pytest", "--help"]),
        (r'echo "a\_b"', ["echo", "a b"]),
        (r"echo 'a\_b'", ["echo", r"a\_b"]),
        (r'""\_a', ["", "a"]),
        (r"echo 'a\'b' 'c\\d' 'e\nf'", ["echo", "a'b", r"c\d", r"e\nf"]),
        (r'echo "a\"b" "c\\d" "e\nf" "\#\$"', ["echo", 'a"b', r"c\d", "e\nf", "#$"]),
        (r"echo \f\n\r\t\v", ["echo", "\f\n\r\t\v"]),
        (r"echo \_ # comment", ["echo"]),
    ],
)
def test_split_env_s_matches_gnu_coreutils(payload: str, expected: list[str]) -> None:
    gate = _load_gate_module()
    assert gate._split_env_s(payload) == expected


@pytest.mark.parametrize(
    "payload",
    [
        "pytest 'unclosed",
        'pytest "unclosed',
        "pytest\\",
        'pytest "a\\cb"',
        r"pytest \x",
        r'pytest "a\xb"',
        "pytest 'a\\''b'",
    ],
)
def test_split_env_s_rejects_invalid_sequences(payload: str) -> None:
    gate = _load_gate_module()
    with pytest.raises(ValueError):
        gate._split_env_s(payload)
