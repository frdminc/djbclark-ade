"""Unit tests for skills/cspaper-review/scripts/setup-review.py hardening."""

from __future__ import annotations

import ast
import importlib.util
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
from uuid import uuid4

import pytest


ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = ROOT / "skills/cspaper-review/scripts/setup-review.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("cspaper_setup_review", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


mod = _load_module()


def _join(*parts: str) -> str:
    return "".join(parts)


def _assert_redacted(name: str, raw: str, forbidden: list[str]) -> str:
    once = mod.sanitize_diagnostic(raw, max_len=None)
    twice = mod.sanitize_diagnostic(once, max_len=None)
    for needle in forbidden:
        assert needle not in once, f"{name}: leaked {needle!r} in {once!r}"
    assert once == twice, f"{name}: not idempotent: {once!r} != {twice!r}"
    assert "]]" not in once, f"{name}: double closing bracket in {once!r}"
    return once


def test_python310_ast_future_annotations_and_no_prod_assert():
    source = SCRIPT_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source, feature_version=(3, 10))
    assert any(
        isinstance(node, ast.ImportFrom)
        and node.module == "__future__"
        and any(alias.name == "annotations" for alias in node.names)
        for node in tree.body
    )
    assert not any(isinstance(node, ast.Assert) for node in ast.walk(tree))


def test_keyboard_interrupt_returns_130_and_helpers_propagate(monkeypatch):
    def boom(_raw, **_kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(mod, "_safe_home", lambda: (_ for _ in ()).throw(KeyboardInterrupt()))
    monkeypatch.setattr(sys, "stdin", type("Tty", (), {"isatty": lambda self: True})())
    monkeypatch.setattr(mod, "_resolve_executable", lambda _name: "/usr/bin/true")
    assert mod.main([]) == 130

    monkeypatch.setattr(mod, "_validate_path_str", boom)
    with pytest.raises(KeyboardInterrupt):
        mod._read_regular_bytes("/tmp/unused")


def test_safe_io_and_home_validation(tmp_path, monkeypatch):
    good = tmp_path / "collector.py"
    good.write_bytes(b"print('ok')\n")
    assert mod._read_regular_bytes(good) == b"print('ok')\n"
    assert mod._verify_regular_file(good) == good

    link = tmp_path / "link.py"
    link.symlink_to(good)
    with pytest.raises(ValueError, match="symlink"):
        mod._read_regular_bytes(link)
    with pytest.raises(ValueError, match="symlink"):
        mod._verify_regular_file(link)

    with pytest.raises(ValueError, match="regular file"):
        mod._read_regular_bytes(tmp_path)
    with pytest.raises(ValueError, match="regular file"):
        mod._verify_regular_file(tmp_path)

    if hasattr(os, "mkfifo"):
        fifo = tmp_path / "pipe.py"
        os.mkfifo(fifo)
        with pytest.raises(ValueError, match="regular file"):
            mod._read_regular_bytes(fifo)
        with pytest.raises(ValueError, match="regular file"):
            mod._verify_regular_file(fifo)

    big = tmp_path / "big.py"
    big.write_bytes(b"x" * 128)
    with pytest.raises(ValueError, match="exceeds"):
        mod._read_regular_bytes(big, max_bytes=64)
    with pytest.raises(ValueError, match="exceeds"):
        mod._verify_regular_file(big, max_bytes=64)

    monkeypatch.setattr(os, "environ", {"HOME": str(tmp_path)})
    assert mod._safe_home() == tmp_path

    for bad_home in (
        None,
        "",
        "relative/home",
        "-leading",
        str(tmp_path / "a" / ".." / "b"),
        "/" + "a" * mod.MAX_HOME_LEN,
        "/" + "\u00e9" * (mod.MAX_HOME_LEN // 2 + 1),
        "/tmp/bad\x00dir",
        "/tmp/bad\ndir",
        "/tmp/bad\x1bdir",
        "/tmp/bad\u202edir",
        "/tmp/bad\ud800dir",
        "/tmp/bad\udfffdir",
    ):
        env = {} if bad_home is None else {"HOME": bad_home}
        monkeypatch.setattr(os, "environ", env)
        with pytest.raises(ValueError):
            mod._safe_home()


@pytest.mark.parametrize(
    "bad_path",
    [
        "",
        "-broker",
        "a/../b",
        "a" * (mod.MAX_PATH_LEN + 1),
        "\u00e9" * (mod.MAX_PATH_LEN // 2 + 1),
        "p\x00q",
        "p\nq",
        "p\u202eq",
        "p\ud800q",
        "p\udfffq",
    ],
)
def test_validate_path_str_rejects_unsafe(bad_path):
    with pytest.raises(ValueError):
        mod._validate_path_str(bad_path, label="path")


@pytest.mark.parametrize(
    "payload",
    [
        '{"a":1,"a":2}',
        '{"n":' + ("9" * (mod.MAX_JSON_INT_DIGITS + 1)) + "}",
        '{"n":1e500}',
        '{"n":NaN}',
        '{"n":Infinity}',
        '{"n":-Infinity}',
        "[" * 2000 + "]" * 2000,
        " " * (mod.MAX_JSON_BYTES + 1),
        '{"bad\\u0000key":1}',
        '{"bad\\u202ekey":1}',
        '{"bad\\ud800key":1}',
    ],
)
def test_load_json_strict_rejects_bad_payloads(payload):
    with pytest.raises(ValueError):
        mod._load_json_strict(payload)


def test_strict_int_rejects_bool():
    assert mod._is_strict_int(1) is True
    assert mod._is_strict_int(0) is True
    assert mod._is_strict_int(True) is False
    assert mod._is_strict_int(False) is False


def test_subprocess_guards_timeout_reap_devnull_truncation_and_replace(tmp_path):
    with pytest.raises(ValueError):
        mod._run_subprocess([sys.executable, "-c", "pass"], timeout=0)
    with pytest.raises(ValueError):
        mod._run_subprocess([sys.executable, "-c", "pass"], timeout=float("nan"))

    # Child reading stdin sees immediate EOF (DEVNULL), emits invalid UTF-8.
    rc, out, err, trunc = mod._run_subprocess(
        [
            sys.executable,
            "-c",
            "import sys; d = sys.stdin.read(); sys.stdout.buffer.write(b'ok:' + d.encode() + b'\\xff'); "
            "sys.stderr.buffer.write(b'e\\xfe')",
        ],
        timeout=5.0,
        capture_stdout=True,
        capture_stderr=True,
    )
    assert rc == 0
    assert out == "ok:\ufffd"
    assert err == "e\ufffd"
    assert trunc is False

    # Bounded output capture sets truncated=True.
    rc, out, _err, trunc = mod._run_subprocess(
        [sys.executable, "-c", "print('a' * 2048)"],
        timeout=5.0,
        capture_stdout=True,
        max_output_bytes=128,
    )
    assert rc == 0
    assert trunc is True
    assert len(out) <= 129

    # Timeout reaps entire process group including background grandchild.
    pid_file = tmp_path / "grandchild.pid"
    child_code = (
        "import subprocess, sys, time; "
        f"p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); "
        f"open({str(pid_file)!r}, 'w', encoding='utf-8').write(str(p.pid)); "
        "time.sleep(30)"
    )
    with pytest.raises(subprocess.TimeoutExpired):
        mod._run_subprocess([sys.executable, "-c", child_code], timeout=0.5)
    assert pid_file.exists()
    grandchild_pid = int(pid_file.read_text(encoding="utf-8").strip())
    deadline = time.monotonic() + 2.0
    alive = True
    while time.monotonic() < deadline:
        try:
            os.kill(grandchild_pid, 0)
        except ProcessLookupError:
            alive = False
            break
        time.sleep(0.05)
    if alive:
        try:
            os.kill(grandchild_pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    assert not alive, f"grandchild pid {grandchild_pid} survived killpg reap"


def test_main_links_nontty_and_sanitized_uuid_error(capsys):
    assert mod.main(["--links"]) == 0
    out = capsys.readouterr().out
    for line in mod.URLS:
        assert line in out

    with pytest.raises(SystemExit) as exc:
        mod.main(["--notify-agent", "bad\x1b[31m" + _join("to", "ken=zz99secret")])
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert "\x1b" not in err
    assert "zz99secret" not in err


def test_main_full_enrollment_and_notify_receipts(tmp_path, monkeypatch, capsys):
    agent_id = str(uuid4())
    successor_id = str(uuid4())
    collector = tmp_path / mod.COLLECTOR_RELPATH
    collector.parent.mkdir(parents=True)
    collector.write_text("#!/usr/bin/env python3\nimport sys\nsys.exit(0)\n", encoding="utf-8")

    broker = tmp_path / "broker"
    broker.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    broker.chmod(0o755)
    paseo = tmp_path / "paseo"
    paseo.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    paseo.chmod(0o755)

    env_map = {
        "HOME": str(tmp_path),
        "PATH": str(tmp_path),
        "PASEO_AGENT_ID": "caller-id",
        "PASEO_AGENT_CWD": "/tmp/caller",
        "PASEO_WORKSPACE_ID": "ws-id",
        mod.SECRET: _join("csp_live_", "should_be_stripped_123"),
    }
    monkeypatch.setattr(os, "environ", env_map)
    monkeypatch.setattr(sys, "stdin", type("Tty", (), {"isatty": lambda self: True})())
    monkeypatch.setattr(
        mod,
        "_resolve_executable",
        lambda name: str(broker) if name == "sudo-secretspec" else (str(paseo) if name == "paseo" else None),
    )

    calls: list[tuple[list[str], dict[str, str] | None]] = []
    verify_results = iter([1, 0])
    receipt_payload = json.dumps(
        {
            "agentId": successor_id,
            "status": "queued",
            "note": _join("ok \x1b[31m", "to", "ken=leak99val"),
        }
    )

    def fake_run(cmd, *, env=None, timeout=0, capture_stdout=False, capture_stderr=False, interactive=False, max_output_bytes=0):
        calls.append((cmd, env))
        if cmd[0] == str(broker):
            assert env is not None and mod.SECRET not in env
            assert not interactive
            return next(verify_results), "", "", False
        if len(cmd) > 2 and cmd[2] == str(collector):
            assert interactive is True
            assert env is not None and mod.SECRET not in env
            return 0, "", "", False
        assert cmd[0] == str(paseo)
        assert env is not None
        for stripped in mod._STRIPPED_PASEO_ENV:
            assert stripped not in env
        assert not interactive
        return 5, receipt_payload, _join("warn \x1b[32m", "Bea", "rer z9sec88tok"), False

    monkeypatch.setattr(mod, "_run_subprocess", fake_run)
    rc = mod.main(["--notify-agent", agent_id])
    assert rc == 0
    captured = capsys.readouterr()
    assert "\x1b" not in captured.out
    assert "\x1b" not in captured.err
    assert "leak99val" not in captured.out
    assert "z9sec88tok" not in captured.err
    assert successor_id in captured.out
    assert len(calls) == 4


def test_validate_receipt_edge_cases():
    uid = str(uuid4())
    ok, disp = mod._validate_receipt(json.dumps({"agentId": uid, "status": "sent"}), truncated=False)
    assert ok is True
    assert uid in disp

    sec = _join("Zz", "Secret", "99Val")
    ok, disp = mod._validate_receipt(
        json.dumps({"agentId": uid, "status": "queued", _join("api_", "key"): sec}),
        truncated=False,
    )
    assert ok is True
    assert sec not in disp

    for raw, trunc in (
        (json.dumps({"agentId": uid, "status": "sent"}), True),
        ('{"agentId":"' + uid + '","status":"sent","agentId":"' + uid + '"}', False),
        ('{"agentId":"not-a-uuid","status":"sent"}', False),
        (json.dumps({"agentId": uid, "status": "failed"}), False),
        (json.dumps({"agentId": uid, "status": True}), False),
        ("not-json \x1b[31m" + _join("to", "ken=", sec), False),
        ("[]", False),
    ):
        ok, disp = mod._validate_receipt(raw, truncated=trunc)
        assert ok is False
        assert "\x1b" not in disp
        assert sec not in disp


def test_verified_rejects_unsafe_broker_and_sanitizes_stderr(monkeypatch, capsys):
    with pytest.raises(ValueError):
        mod.verified("-bad-broker")

    monkeypatch.setattr(
        mod,
        "_run_subprocess",
        lambda *a, **kw: (1, "", _join("err \x1b[31m", "csp_live_", "abc123def456"), False),
    )
    assert mod.verified("/usr/bin/true") is False
    err = capsys.readouterr().err
    assert "\x1b" not in err
    assert "abc123def456" not in err

    monkeypatch.setattr(
        mod,
        "_run_subprocess",
        lambda *a, **kw: (_ for _ in ()).throw(subprocess.TimeoutExpired(["x"], 1)),
    )
    assert mod.verified("/usr/bin/true") is False
    assert "Timed out" in capsys.readouterr().err


def test_load_json_strict_handles_recursion_error(monkeypatch):
    def boom(*_args, **_kwargs):
        raise RecursionError("too deep")

    monkeypatch.setattr(json, "loads", boom)
    with pytest.raises(ValueError, match="nesting depth"):
        mod._load_json_strict("{}")



def test_sanitize_diagnostic_delegates_to_shared_redactor(monkeypatch):
    seen: list[tuple[object, int | None, bool]] = []

    def fake_shared(value: object, *, max_len: int | None = 512, single_line: bool = True) -> str:
        seen.append((value, max_len, single_line))
        return _join("out ", "csp_", "live_", "z9y8x7")

    monkeypatch.setattr(mod, "_shared_sanitize_diagnostic", fake_shared)
    assert mod.sanitize_diagnostic("raw", max_len=120) == "out [REDACTED]"
    assert seen == [("raw", 120, True)]
    assert mod.sanitize_diagnostic("raw") == "out [REDACTED]"
    assert seen[-1] == ("raw", mod.MAX_DIAGNOSTIC_LEN, True)
    assert mod.sanitize_diagnostic("raw", max_len=None) == "out [REDACTED]"
    assert seen[-1] == ("raw", None, True)


def test_sanitize_diagnostic_redacts_secret_classes_and_is_idempotent():
    sec = _join("S3cr", "etVal", "987654")
    sec2 = _join("AltS", "ecret", "445566")
    cases = [
        (
            "pem_rsa",
            _join("-----BE", "GIN RSA PRIVATE KEY-----\nabc123\n-----E", "ND RSA PRIVATE KEY-----"),
            ["abc123"],
        ),
        (
            "ppk_mac_hash",
            _join(
                "Private-",
                "Lines: 1\\n",
                sec,
                "\\nPrivate-",
                "MAC: ",
                "dead",
                "beef0123\\nPrivate-",
                "Hash: ",
                "cafe",
                "4567",
            ),
            [sec, _join("dead", "beef0123"), _join("cafe", "4567")],
        ),
        ("provider_sk", _join("s", "k-", "proj-", "AbCdEfGhIjKlMnOpQrStUvWx"), ["AbCdEfGhIjKlMnOpQrStUvWx"]),
        ("provider_ghp", _join("gh", "p_", "A" * 24), ["A" * 16]),
        ("provider_akia", _join("AK", "IA", "0123456789ABCDEF"), ["0123456789ABCDEF"]),
        ("jwt", _join("ey", "Jabcdefghij", ".", "ey", "Jklmnopqrst", ".", "vwxyz123456"), ["Jklmnopqrst"]),
        ("csp_live", _join("err \x1b[31m", "csp_", "live_", sec), [sec, "\x1b"]),
        ("csp_live_prefix_in_json", _join('{"msg":"', "csp_", "live_", sec, '"}'), [sec]),
        ("hdr_auth", _join("Authori", "zation: ", "Bea", "rer ", sec), [sec]),
        ("cli_user", _join("cu", "rl ", "-u ", "ali", "ce:", sec, " https://example.invalid"), [sec]),
        (
            "cli_header",
            _join("cu", "rl ", "-H ", '"Authori', "zation: ", "To", "ken ", sec, '" https://example.invalid'),
            [sec],
        ),
        ("url_userinfo", _join("https://", "ali", "ce:", sec, "@example.invalid/api"), [_join("ali", "ce"), sec]),
        ("slack_webhook", _join("https://hoo", "ks.sla", "ck.com", "/ser", "vices/T123/B456/", sec2), [sec2]),
        ("kv_env", _join("api_", "key=", sec), [sec]),
        (
            "ansi_bidi_surrogate",
            _join("\x1b]0;title\x07\x1b[31m\u202e\ud800", "hello", "\x1b[0m"),
            ["\x1b", "title", "\u202e", "\ud800"],
        ),
    ]
    for name, raw, forbidden in cases:
        _assert_redacted(name, raw, forbidden)

    for safe in (
        "The broker did not return a key with CSPaper's documented csp_live_ prefix.",
        "https://example.com/docs/@alice/guide?page=2",
        "contact alice@example.com for details",
        "python -u app.py",
        _join("to", "ken is missing"),
    ):
        assert mod.sanitize_diagnostic(safe, max_len=None) == safe
        assert mod.sanitize_diagnostic(safe, max_len=mod.MAX_DIAGNOSTIC_LEN) == safe

    # Truncation must not split [REDACTED] or leak CSPaper key characters.
    cut_red = mod.sanitize_diagnostic(_join("ab ", "to", "ken=", sec, " cd"), max_len=14)
    assert "[R" not in cut_red and cut_red.endswith("...")
    cut_csp = mod.sanitize_diagnostic(_join("x" * 498, "csp_", "live_", sec), max_len=512)
    assert sec[:4] not in cut_csp and len(cut_csp) <= 512 and cut_csp.endswith("...")
    assert mod.sanitize_diagnostic(_join("csp_", "live_", sec), max_len=0) == ""
    assert (
        mod.sanitize_diagnostic(b"bad \xff " + _join("csp_", "live_", sec).encode(), max_len=64)
        == "bad \ufffd [REDACTED]"
    )
    with pytest.raises(TypeError):
        mod.sanitize_diagnostic("hello", max_len=True)


def test_direct_isolated_invocation_resolves_shared_redactor():
    proc = subprocess.run(
        [sys.executable, "-I", str(SCRIPT_PATH), "--help"],
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    assert proc.returncode == 0, proc.stderr
    assert "--notify-agent" in proc.stdout
    assert "--links" in proc.stdout


def test_sanitize_diagnostic_50k_input_is_bounded():
    raw = _join("Bea", "rer ", "a" * 50_000)
    t0 = time.perf_counter()
    out = mod.sanitize_diagnostic(raw, max_len=mod.MAX_DIAGNOSTIC_LEN)
    elapsed = time.perf_counter() - t0
    assert out == _join("Bea", "rer ", "[REDACTED]")
    assert elapsed < 1.0


def test_copied_skill_install_runs_standalone_and_with_skill_everywhere_marker(tmp_path: Path):
    import shutil

    # 1. Completely isolated copy without repo lib/ runs --links without ModuleNotFoundError.
    iso_skill = tmp_path / "workflows" / "ade-cspaper-review"
    shutil.copytree(SCRIPT_PATH.parents[1], iso_skill)
    iso_script = iso_skill / "scripts" / "setup-review.py"
    proc = subprocess.run(
        [sys.executable, "-I", str(iso_script), "--links"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "ModuleNotFoundError" not in proc.stderr
    assert "https://cspaper.org/platform/settings" in proc.stdout

    # 2. Copied install with .skill-everywhere pointing to source skill dir loads shared ade_diag_redact.
    marked_skill = tmp_path / "workflows" / "ade-cspaper-review-marked"
    shutil.copytree(SCRIPT_PATH.parents[1], marked_skill)
    (marked_skill / ".skill-everywhere").write_text(f"source={SCRIPT_PATH.parents[1]}\n", encoding="utf-8")
    marked_mod = marked_skill / "scripts" / "setup-review.py"
    probe = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            (
                "import importlib.util; "
                f"sp = importlib.util.spec_from_file_location('sr_m', {str(marked_mod)!r}); "
                "m = importlib.util.module_from_spec(sp); sp.loader.exec_module(m); "
                "assert m._shared_sanitize_diagnostic is not m._fallback_sanitize_diagnostic; "
                "assert 'pppp9999' not in m.sanitize_diagnostic('https://alice:pppp9999@example.com'); "
                "print('SHARED_OK')"
            ),
        ],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert probe.returncode == 0, probe.stderr
    assert "SHARED_OK" in probe.stdout
