"""Tests for skills/model-routing/scripts/chains-check.py (issue #1285).

Covers HERMES_HOME / --hermes-home overrides, --litellm-config, missing-local guidance
on non-Hermes hosts, and argv-only SSH fallback via --hermes-host / HERMES_HOST.
All fixtures live in tmp_path with no dependency on the live $HOME or remote hosts.
"""
from __future__ import annotations

import errno
import importlib.util
import json
import os
import signal
import stat as stat_mod
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "skills" / "model-routing" / "scripts" / "chains-check.py"


def _load_mod():
    spec = importlib.util.spec_from_file_location("chains_check_mod", SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _write_clean_tree(
    hermes_home: Path,
    litellm_cfg: Path,
    *,
    fallbacks: list[dict[str, str]] | None = None,
    switch_refuses: bool = True,
) -> None:
    (hermes_home / "cron").mkdir(parents=True, exist_ok=True)
    (hermes_home / "scripts").mkdir(parents=True, exist_ok=True)
    litellm_cfg.parent.mkdir(parents=True, exist_ok=True)
    fb = (
        fallbacks
        if fallbacks is not None
        else [
            {"provider": "cline2", "model": "cline-pass/glm-5.3-flash"},
            {"provider": "claude-api", "model": "claude-sonnet-5-5"},
        ]
    )
    fb_lines = "\n".join(f"  - provider: {item['provider']}\n    model: {item['model']}" for item in fb)
    (hermes_home / "config.yaml").write_text(
        f"model:\n  provider: xai-oauth\n  default: grok-4.7\nfallback_providers:\n{fb_lines}\n"
        "moa:\n  enabled: false\n  presets: {}\n",
        encoding="utf-8",
    )
    (hermes_home / "cron" / "jobs.json").write_text(
        json.dumps({"jobs": [{"name": "ok-script", "no_agent": True, "model": None, "provider": None}]}),
        encoding="utf-8",
    )
    litellm_cfg.write_text(
        "model_list:\n"
        "  - model_name: a\n    litellm_params:\n      model: gemini/flash\n"
        "  - model_name: b\n    litellm_params:\n      model: clinepass/glm\n"
        "router_settings:\n  fallbacks:\n    - a: [b]\n",
        encoding="utf-8",
    )
    if switch_refuses:
        (hermes_home / "scripts" / "ai-model-switch.py").write_text(
            'def write_config():\n    raise RuntimeError("refuses to write")\n\ndef main():\n    pass\n',
            encoding="utf-8",
        )
    else:
        (hermes_home / "scripts" / "ai-model-switch.py").write_text(
            "def write_config():\n    os.replace('a', 'b')\n\ndef main():\n    pass\n",
            encoding="utf-8",
        )


def test_hermes_home_env_and_cli_override(tmp_path, monkeypatch, capsys):
    mod = _load_mod()
    hermes_home = tmp_path / "custom-hermes"
    litellm_cfg = tmp_path / "litellm" / "config.yaml"
    _write_clean_tree(hermes_home, litellm_cfg)

    def fail_launchctl(*_a, **_kw):
        raise AssertionError("local launchctl must not be queried for --hermes-home / HERMES_HOME override")

    monkeypatch.setattr(mod.subprocess, "run", fail_launchctl)
    monkeypatch.setenv("HERMES_HOME", str(hermes_home))
    monkeypatch.setenv("LITELLM_CONFIG", str(litellm_cfg))
    monkeypatch.delenv("HERMES_HOST", raising=False)

    rc = mod.main([])
    out = capsys.readouterr().out
    assert rc == 0, out
    assert "primary: xai-oauth / grok-4.7" in out
    assert "ai-model-switch loaded: unknown" in out
    assert "ai-model-switch loaded: False" not in out
    assert "--hermes-host" in out
    assert "none" in out

    # Explicit --hermes-home overrides HERMES_HOME env var.
    bad_home = tmp_path / "bad-hermes"
    _write_clean_tree(
        bad_home,
        litellm_cfg,
        fallbacks=[{"provider": "xai-oauth", "model": "grok-4.8"}],
    )
    rc_bad = mod.main(["--hermes-home", str(bad_home), "--litellm-config", str(litellm_cfg)])
    out_bad = capsys.readouterr().out
    assert rc_bad == 1
    assert "hermes same-vendor pair" in out_bad
    assert "ai-model-switch loaded: unknown" in out_bad



def test_missing_local_hermes_prints_remote_host_guidance(tmp_path):
    env = {
        k: v
        for k, v in os.environ.items()
        if k not in ("HERMES_HOME", "HERMES_HOST", "LITELLM_CONFIG")
    }
    env["HOME"] = str(tmp_path)
    cp = subprocess.run(
        [sys.executable, str(SCRIPT)],
        capture_output=True,
        text=True,
        check=False,
        env=env,
        timeout=30,
    )
    assert cp.returncode == 1
    assert "HERMES_HOME" in cp.stderr
    assert "--hermes-host" in cp.stderr


def test_ssh_fallback_reads_remote_hermes_host_with_argv_only(tmp_path, monkeypatch, capsys):
    mod = _load_mod()
    hermes_home = tmp_path / "remote-hermes"
    litellm_cfg = tmp_path / "remote-litellm" / "config.yaml"
    _write_clean_tree(hermes_home, litellm_cfg)

    files = {
        ".hermes/config.yaml": (hermes_home / "config.yaml").read_text(encoding="utf-8"),
        ".hermes/cron/jobs.json": (hermes_home / "cron" / "jobs.json").read_text(encoding="utf-8"),
        ".litellm/config.yaml": litellm_cfg.read_text(encoding="utf-8"),
        ".hermes/scripts/ai-model-switch.py": (hermes_home / "scripts" / "ai-model-switch.py").read_text(encoding="utf-8"),
    }
    seen_argvs: list[list[str]] = []

    def fake_run(argv, **kwargs):
        assert isinstance(argv, list)
        assert not kwargs.get("shell")
        seen_argvs.append(argv)
        assert argv[0] == "ssh"
        assert "--" in argv
        host_idx = argv.index("--") + 1
        assert argv[host_idx] == "bigmac"
        tail = argv[host_idx + 1:]
        if tail == ["launchctl", "list"]:
            return subprocess.CompletedProcess(argv, 0, "1\t0\tcom.other.job\n", "")
        if tail[0] == "cat" and len(tail) == 3 and tail[1] == "--":
            rel = tail[2]
            if rel in files:
                return subprocess.CompletedProcess(argv, 0, files[rel], "")
            return subprocess.CompletedProcess(argv, 1, "", "No such file")
        raise AssertionError(f"unexpected ssh command: {argv!r}")

    monkeypatch.setattr(mod.subprocess, "run", fake_run)
    rc = mod.main(["--hermes-host", "bigmac"])
    out = capsys.readouterr().out
    assert rc == 0, out
    assert "primary: xai-oauth / grok-4.7" in out
    assert any(a[-2:] == ["launchctl", "list"] for a in seen_argvs)
    assert len(seen_argvs) == 5


@pytest.mark.parametrize("bad_host", ["-oProxyCommand=id", "bigmac;id", "big mac", "$(whoami)", ""])
def test_ssh_fallback_rejects_unsafe_host(bad_host, monkeypatch):
    mod = _load_mod()
    called = False

    def fail_run(*_a, **_kw):
        nonlocal called
        called = True
        raise AssertionError("subprocess must not run on invalid host")

    monkeypatch.setattr(mod.subprocess, "run", fail_run)
    with pytest.raises(SystemExit) as exc:
        mod.main(["--hermes-host", bad_host])
    assert exc.value.code == 2
    assert not called


# ---------------------------------------------------------------------------
# Hardening tests (dual-scanner safe: synthetic secrets assembled via _join)
# ---------------------------------------------------------------------------


def _join(*parts: str) -> str:
    return "".join(parts)


class _StrSub(str):
    pass


class _IntSub(int):
    pass


class _FloatSub(float):
    pass


def test_non_dict_yaml_shapes_and_bad_url_do_not_crash(tmp_path, monkeypatch, capsys):
    mod = _load_mod()
    hermes_home = tmp_path / "h"
    litellm_cfg = tmp_path / "l" / "config.yaml"
    (hermes_home / "cron").mkdir(parents=True)
    (hermes_home / "scripts").mkdir(parents=True)
    litellm_cfg.parent.mkdir(parents=True)
    (hermes_home / "config.yaml").write_text(
        'model: "not-a-dict"\nfallback_providers: "not-a-list"\nmoa: 42\n',
        encoding="utf-8",
    )
    (hermes_home / "cron" / "jobs.json").write_text(json.dumps({"jobs": ["bad-entry"]}), encoding="utf-8")
    litellm_cfg.write_text(
        "model_list:\n"
        "  - model_name: a\n"
        '    litellm_params: "oops"\n'
        "router_settings:\n"
        '  fallbacks: "oops"\n',
        encoding="utf-8",
    )
    (hermes_home / "scripts" / "ai-model-switch.py").write_text(
        'def write_config():\n    raise RuntimeError("refuses to write")\n\ndef main():\n    pass\n',
        encoding="utf-8",
    )
    assert mod._host("http://[bad") == ""
    assert mod._host(_StrSub("https://opencode.ai")) == ""
    rc = mod.main(["--hermes-home", str(hermes_home), "--litellm-config", str(litellm_cfg)])
    out = capsys.readouterr().out
    assert rc == 0, out


def test_one_cycle_iterative_handles_deep_chain():
    mod = _load_mod()
    graph = {f"n{i}": [f"n{i + 1}"] for i in range(2500)}
    assert mod._one_cycle(graph) == []
    graph["n2499"] = ["n1200"]
    cyc = mod._one_cycle(graph)
    assert cyc[0] == "n1200" and cyc[-1] == "n1200"


def test_safe_read_text_rejects_symlinks_fifo_dir_oversize_utf8_nul_and_dotdot(tmp_path):
    mod = _load_mod()
    real = tmp_path / "real.yaml"
    real.write_text("ok: true\n", encoding="utf-8")
    assert mod._safe_read_text(real, max_bytes=1024) == "ok: true\n"

    # File with `a..b` name is allowed (not a `..` segment).
    dot_name = tmp_path / "a..b"
    dot_name.mkdir()
    dot_file = dot_name / "cfg.yaml"
    dot_file.write_text("ok: true\n", encoding="utf-8")
    assert mod._safe_read_text(dot_file, max_bytes=1024) == "ok: true\n"

    # Symlinked leaf rejected.
    sym_leaf = tmp_path / "sym.yaml"
    sym_leaf.symlink_to(real)
    with pytest.raises(OSError):
        mod._safe_read_text(sym_leaf, max_bytes=1024)

    # Hardlinked leaf rejected (`st_nlink != 1`).
    hard_src = tmp_path / "hard_src.yaml"
    hard_src.write_text("ok: true\n", encoding="utf-8")
    hard_leaf = tmp_path / "hard.yaml"
    os.link(hard_src, hard_leaf)
    with pytest.raises(OSError) as exc_hard:
        mod._safe_read_text(hard_leaf, max_bytes=1024)
    assert exc_hard.value.errno == errno.EMLINK

    # Symlinked parent directory rejected (even when optional=True).
    real_dir = tmp_path / "rdir"
    real_dir.mkdir()
    (real_dir / "f.py").write_text("x", encoding="utf-8")
    sym_dir = tmp_path / "sdir"
    sym_dir.symlink_to(real_dir)
    with pytest.raises(OSError):
        mod._safe_read_text(sym_dir / "f.py", max_bytes=1024, optional=True)

    # Directory target rejected.
    with pytest.raises(OSError):
        mod._safe_read_text(real_dir, max_bytes=1024)

    # FIFO rejected without blocking.
    fifo = tmp_path / "pipe.yaml"
    os.mkfifo(fifo)
    t0 = time.monotonic()
    with pytest.raises(OSError):
        mod._safe_read_text(fifo, max_bytes=1024)
    assert time.monotonic() - t0 < 2.0

    # Oversized file rejected.
    big = tmp_path / "big.yaml"
    big.write_bytes(b"a" * 2048)
    with pytest.raises(OSError) as exc_big:
        mod._safe_read_text(big, max_bytes=1024)
    assert exc_big.value.errno == errno.EFBIG

    # Invalid UTF-8 rejected.
    bad_utf8 = tmp_path / "bad.yaml"
    bad_utf8.write_bytes(b"\xff\xfe")
    with pytest.raises(ValueError, match="UTF-8"):
        mod._safe_read_text(bad_utf8, max_bytes=1024)

    # NUL byte rejected.
    nul_file = tmp_path / "nul.yaml"
    nul_file.write_bytes(b"a: 1\x00b: 2")
    with pytest.raises(ValueError, match="NUL"):
        mod._safe_read_text(nul_file, max_bytes=1024)

    # `..` segment rejected.
    with pytest.raises(ValueError, match="\\.\\."):
        mod._safe_read_text(tmp_path / ".." / real.name, max_bytes=1024)

    # Missing optional file returns "".
    assert mod._safe_read_text(tmp_path / "missing" / "ai-model-switch.py", max_bytes=1024, optional=True) == ""


def test_macos_root_alias_checks(monkeypatch):
    mod = _load_mod()
    closed: list[int] = []
    fstats = {
        10: SimpleNamespace(st_mode=stat_mod.S_IFDIR | 0o755),
        11: SimpleNamespace(st_mode=stat_mod.S_IFDIR | 0o1777),
    }
    state = {"lstat_uid": 0, "target": "private/tmp"}
    fake_os = SimpleNamespace(
        O_RDONLY=os.O_RDONLY,
        O_DIRECTORY=os.O_DIRECTORY,
        O_NOFOLLOW=os.O_NOFOLLOW,
        O_CLOEXEC=os.O_CLOEXEC,
        lstat=lambda _p: SimpleNamespace(st_mode=stat_mod.S_IFLNK | 0o777, st_uid=state["lstat_uid"]),
        readlink=lambda _p: state["target"],
        open=lambda path, _flags, dir_fd=None: 10 if path == "/private" else 11,
        fstat=lambda fd: fstats[fd],
        close=lambda fd: closed.append(fd),
    )
    monkeypatch.setattr(mod, "os", fake_os)
    assert mod._open_macos_root_alias("tmp") == 11
    assert closed == [10]

    # Non-root symlink owner rejected.
    state["lstat_uid"] = 501
    with pytest.raises(OSError):
        mod._open_macos_root_alias("tmp")

    # Unexpected symlink target rejected.
    state["lstat_uid"] = 0
    state["target"] = "/etc/evil"
    with pytest.raises(OSError):
        mod._open_macos_root_alias("tmp")

    # World-writable /private/var rejected.
    state["target"] = "private/var"
    fstats[11] = SimpleNamespace(st_mode=stat_mod.S_IFDIR | 0o777)
    with pytest.raises(OSError):
        mod._open_macos_root_alias("var")


@pytest.mark.parametrize(
    "payload",
    [
        "",
        "   ",
        '{"a":1,"a":2}',
        '{"a":1,"\\u0061":2}',
        '{"x":NaN}',
        '{"x":Infinity}',
        '{"x":-Infinity}',
        '{"x":1e999}',
        '{"x":1e-999}',
        '{"x":' + "9" * 200 + "}",
        '{"x":' + "9" * 4301 + "}",
        "[" * 200 + "]" * 200,
        '{"a":"\\uD800"}',
        '{"a":"\\uDC00"}',
        '{"a":"\\uD800x"}',
        '{"a":"\ud800"}',
        '{"a":"\udfff"}',
        '{"a":"\\x20"}',
        '{"a":1,}',
        '{"a":01}',
        '{"a":1} trailing',
        '"bare-string"',
        "123",
        "x" * (4 * 1024 * 1024 + 1),
    ],
)
def test_json_preparse_rejects_bad_inputs_without_calling_loads(payload, monkeypatch):
    mod = _load_mod()
    calls = 0

    def fail_loads(*_a, **_kw):
        nonlocal calls
        calls += 1
        raise AssertionError("json.loads must not be called for rejected input")

    monkeypatch.setattr(mod.json, "loads", fail_loads)
    with pytest.raises(ValueError):
        mod._parse_json(payload)
    assert calls == 0


def test_json_preparse_accepts_valid_surrogate_pair_and_rejects_subclass():
    mod = _load_mod()
    doc = mod._parse_json('{"jobs":[{"name":"ok-\\uD83D\\uDE00"}]}')
    assert doc["jobs"][0]["name"] == "ok-\U0001F600"
    with pytest.raises(ValueError):
        mod._parse_json(_StrSub('{"jobs":[]}'))


@pytest.mark.parametrize(
    "payload",
    [
        "a: &x [1, 2]\nb: *x\n",
        "a: &x\n  b: &y [*x, *x]\n",
        "a: !!python/object:os.system [id]\n",
        "a: !!binary YWJj\n",
        "a: 1\n---\nb: 2\n",
        "a: " + "[" * 200 + "]" * 200,
        "a: \ud800\n",
        "a: 1\x00b: 2\n",
        "a: 1\x07\n",
        "a: " + "x" * (2 * 1024 * 1024 + 1),
    ],
)
def test_yaml_preparse_rejects_bad_inputs_without_calling_load(payload, monkeypatch):
    mod = _load_mod()
    calls = 0

    def fail_load(*_a, **_kw):
        nonlocal calls
        calls += 1
        raise AssertionError("yaml.load must not be called for rejected input")

    monkeypatch.setattr(mod.yaml, "load", fail_load)
    with pytest.raises((ValueError, yaml.YAMLError)):
        mod._parse_yaml(payload)
    assert calls == 0


@pytest.mark.parametrize(
    "payload",
    [
        "a: 1\na: 2\n",
        "true: 1\n1: 2\n",
        "a: .nan\n",
        "a: .inf\n",
        "a: -.inf\n",
        "a: 1.0e+999\n",
        "a: " + "9" * 200 + "\n",
        "a: " + "9" * 4301 + "\n",
        "[1, 2]: bad\n",
        "<<: {a: 1}\n",
    ],
)
def test_yaml_strict_loader_rejects_dup_coerced_nonfinite_merge_and_huge_int(payload):
    mod = _load_mod()
    with pytest.raises((ValueError, yaml.YAMLError)):
        mod._parse_yaml(payload)


def test_yaml_strict_loader_canonical_bools_and_dates():
    mod = _load_mod()
    parsed = mod._parse_yaml("a: true\nb: false\nc: yes\nd: no\ne: on\nf: off\ng: 2026-10-10\n")
    assert parsed["a"] is True
    assert parsed["b"] is False
    for k in ("c", "d", "e", "f", "g"):
        assert type(parsed[k]) is str
    assert mod._parse_yaml("") == {}
    assert mod._parse_yaml("- a\n- b\n") == {}


def test_validate_timeout_and_killpg_guards(monkeypatch):
    mod = _load_mod()
    assert mod._validate_timeout(1) == 1.0
    assert mod._validate_timeout(15.0) == 15.0
    for bad in (True, False, _IntSub(5), _FloatSub(5.0), float("nan"), float("inf"), float("-inf"), 0, -1, 1e9, 10**400, "5", None):
        with pytest.raises(ValueError):
            mod._validate_timeout(bad)

    killed: list[tuple[int, int]] = []
    monkeypatch.setattr(mod.os, "killpg", lambda pid, sig: killed.append((pid, sig)))

    for bad_pid in (0, -1, 1, True, "123", None):
        fake_proc = SimpleNamespace(pid=bad_pid, poll=lambda: None, kill=lambda: None, wait=lambda timeout=None: 0)
        mod._terminate_process_group(fake_proc)
    assert killed == []

    good_proc = SimpleNamespace(pid=4242, poll=lambda: None, kill=lambda: None, wait=lambda timeout=None: 0)
    mod._terminate_process_group(good_proc)
    assert killed == [(4242, signal.SIGKILL)]


def test_bounded_subprocess_streaming_cap_timeout_and_env(tmp_path, monkeypatch):
    mod = _load_mod()
    fake_env = {
        "HOME": str(tmp_path),
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "USER": "tester",
        _join("ANTHROPIC_", "API_KEY"): _join("sk-", "ant-", "secretvalue12345"),
        _join("GH_", "TOKEN"): _join("ghp_", "A" * 24),
    }
    monkeypatch.setattr(mod.os, "environ", fake_env)
    built = mod._build_subprocess_env()
    assert _join("ANTHROPIC_", "API_KEY") not in built
    assert _join("GH_", "TOKEN") not in built
    assert built["HOME"] == str(tmp_path)

    # Real streaming Popen + selectors stdout/stderr capture.
    rc, out, err = mod._run_bounded_subprocess(
        [sys.executable, "-c", "import sys; sys.stdout.write('ok\\n'); sys.stderr.write('note\\n')"],
        timeout=5.0,
        max_stdout_bytes=1024,
        max_stderr_bytes=1024,
    )
    assert rc == 0 and out == "ok\n" and err == "note\n"

    # Stdout cap kills child and raises EFBIG.
    with pytest.raises(OSError) as exc_out:
        mod._run_bounded_subprocess(
            [sys.executable, "-c", "import sys; sys.stdout.write('A' * 4096)"],
            timeout=5.0,
            max_stdout_bytes=512,
        )
    assert exc_out.value.errno == errno.EFBIG

    # Stderr cap kills child and raises EFBIG.
    with pytest.raises(OSError) as exc_err:
        mod._run_bounded_subprocess(
            [sys.executable, "-c", "import sys; sys.stderr.write('E' * 4096)"],
            timeout=5.0,
            max_stdout_bytes=1024,
            max_stderr_bytes=512,
        )
    assert exc_err.value.errno == errno.EFBIG

    # Timeout kills child group and raises TimeoutExpired.
    with pytest.raises(subprocess.TimeoutExpired):
        mod._run_bounded_subprocess(
            [sys.executable, "-c", "import time; time.sleep(10)"],
            timeout=0.2,
            max_stdout_bytes=1024,
        )

    # Bad SSH_AUTH_SOCK rejected.
    monkeypatch.setattr(mod.os, "environ", {"HOME": str(tmp_path), "SSH_AUTH_SOCK": "../bad"})
    with pytest.raises(ValueError, match="SSH_AUTH_SOCK"):
        mod._build_subprocess_env()


def test_home_path_and_ssh_host_validation(tmp_path, monkeypatch):
    mod = _load_mod()
    assert mod._validate_home("/tmp/a..b") == Path("/tmp/a..b")
    for bad in (
        "",
        "relative/home",
        " /tmp/ok",
        "/tmp/ok ",
        "/tmp/bad\x00x",
        "/tmp/bad\x1b[31m",
        "/tmp/bad\x80",
        "/tmp/bad\x9b",
        "/tmp/bad\tx",
        "/tmp/bad\nx",
        "/tmp/bad\rx",
        "/tmp/bad\u200bx",
        "/tmp/bad\ud800x",
        "/tmp/bad\u2028x",
        "/tmp/bad\u2029x",
        "/tmp/../etc",
        "/" + "a" * 4100,
        _StrSub("/tmp/ok"),
        123,
    ):
        with pytest.raises(ValueError):
            mod._validate_home(bad)

    # Missing HOME falls back to pwd.getpwuid and validates it.
    monkeypatch.setattr(mod.os, "environ", {})
    monkeypatch.setattr(mod.pwd, "getpwuid", lambda _uid: SimpleNamespace(pw_dir=str(tmp_path)))
    assert mod._validated_home() == tmp_path

    # Unsafe SSH host shapes (incl. subclass and trailing newline).
    for bad_host in (_StrSub("bigmac"), "bigmac\n", "big..mac", "bigmac\x80"):
        with pytest.raises(ValueError):
            mod._validate_ssh_host(bad_host)


def test_ssh_read_text_rejects_bad_relpath_and_sanitizes_stderr(monkeypatch):
    mod = _load_mod()
    with pytest.raises(ValueError):
        mod._ssh_read_text("bigmac", "../etc/passwd")
    with pytest.raises(ValueError):
        mod._ssh_read_text("bigmac", "-f")

    seen_argvs: list[list[str]] = []

    def capture_ok(argv, **_kw):
        seen_argvs.append(argv)
        return 0, "ok", ""

    monkeypatch.setattr(mod, "_run_bounded_subprocess", capture_ok)
    assert mod._ssh_read_text("bigmac", ".hermes/config.yaml") == "ok"
    assert mod._ssh_read_text("bigmac", "dir/a;id") == "ok"
    assert seen_argvs[0][-3:] == ["cat", "--", ".hermes/config.yaml"]
    assert seen_argvs[1][-3:] == ["cat", "--", "'dir/a;id'"]

    secret_val = _join("sk-", "ant-", "api03-1234567890abcdef")
    auth_hdr = _join("Authorization: ", "Bear", "er ", secret_val)

    def fake_subproc(_argv, **_kw):
        return 255, "", _join("\x1b[31m", auth_hdr, "\n  extra_fold_secret\n")

    monkeypatch.setattr(mod, "_run_bounded_subprocess", fake_subproc)
    with pytest.raises(OSError) as exc:
        mod._ssh_read_text("bigmac", ".hermes/config.yaml")
    msg = str(exc.value)
    assert secret_val not in msg
    assert "extra_fold_secret" not in msg
    assert "\x1b" not in msg
    assert "[REDACTED]" in msg


def test_sanitizer_redacts_all_secret_classes_and_is_idempotent():
    mod = _load_mod()
    s = mod._sanitize_diagnostic

    tok_anth = _join("sk-", "ant-", "api03-ABCDEF1234567890")
    tok_oai = _join("sk-", "proj-", "ABCDEFGH12345678901234")
    tok_gh = _join("ghp_", "AbCdEfGhIjKlMnOpQrStUvWx")
    tok_gh_pat = _join("github_", "pat_", "11ABCDEFG1234567890abcde")
    tok_slk = _join("xox", "b-", "1234567890-abcdef")
    tok_gl = _join("glp", "at-", "abcdefgh1234567890")
    tok_hf = _join("hf_", "AbCdEfGhIjKlMnOpQrStUvWx")
    tok_npm = _join("npm_", "AbCdEfGhIjKlMnOpQrStUvWx")
    tok_pypi = _join("pypi-", "AbCdEfGhIjKlMnOpQrStUvWx")
    tok_aws = _join("AKIA", "IOSFODNN7EXAMPLE")
    tok_gcp = _join("AIza", "SyA1234567890abcdefghijk12345")
    tok_sg = _join("SG.", "1234567890abcdef", ".", "fedcba0987654321")
    tok_str = _join("sk_", "live_", "1234567890abcdefghij")
    tok_jwt = _join("eyJhbGciOi", "JIUzI1NiJ9", ".eyJzdWIiOi", "IxMjM0NTY3ODkwIn0", ".dozjgNryP4", "J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U")
    tok_disc = _join("MTIzNDU2Nzg5MDEyMzQ1Njc4", ".GabcDE.", "abcdefghijklmnopqrstuvwxyz1234")
    tok_disc19 = _join("M", "a" * 18, ".GabcDE.", "b" * 32)
    tok_mfa = _join("mfa.", "abcdefghijklmnopqrstuvwxyz1234")
    der_blob = _join("MIIE", "owIBAAKCAQEA", "0" * 32)
    slack_wh = _join("https://", "hooks.slack.com/", "services/", "T00000000/", "B00000000/", "XXXXXXXXXXXXXXXX")
    disc_wh = _join("https://", "discord.com/", "api/v10/", "webhooks/", "1234567890/", "AbCdEfGhIjKlMnOpQrStUvWx")
    pem_block = _join("-----BEGIN ", "PRIVATE KEY-----\nMIIEvgIBADAN\n-----END ", "PRIVATE KEY-----")
    pem_bare = _join("-----BEGIN ", "RSA PRIVATE KEY-----\nMIIEowIBAAK")
    pass_val = _join("sup3r", "S3cr3tVal")
    user_pass = _join("alice", ":", pass_val)
    pem_pgp_trunc = _join("-----BEGIN ", "PGP PRIVATE KEY BLOCK-----\nVersion: GnuPG v2\n\nlQOYBF", pass_val)
    ppk_v2 = _join(
        "PuTTY-User-",
        "Key-File-2: ssh-rsa\nEncryption: none\nComment: test\nPublic-Lines: 1\nAAAAB3Nza\n",
        "Private-",
        "Lines: 1\n",
        pass_val,
        "AAAA\nPrivate-",
        "MAC: ",
        "01234567",
        pass_val,
    )
    ppk_v3 = _join(
        "PuTTY-User-",
        "Key-File-3: ssh-ed25519\nEncryption: aes256-cbc\nKey-Derivation: Argon2id\n",
        "Argon2-",
        "Salt: ",
        "deadbeef",
        pass_val,
        "\nPublic-Lines: 1\nAAAAC3Nza\nPrivate-",
        "Lines: 1\n",
        pass_val,
        "BBBB\nPrivate-",
        "MAC: ",
        "fedcba98",
        pass_val,
    )
    ppk_trunc = _join("PuTTY-User-", "Key-File-2: ssh-rsa\nEncryption: none\nPrivate-", "Lines: 1\n", pass_val, "AAAA")
    ppk_json = _join('"PuTTY-User-', "Key-File-2: ssh-rsa\\nEncryption: none\\nPrivate-", "Lines: 1\\n", pass_val, "\\nPrivate-", "MAC: ", '0123"')
    ppk_standalone = _join("Private-", "Lines: 1\n", pass_val, "AAAA\nPrivate-", "MAC: ", "0123", pass_val)

    cases: list[tuple[str, str]] = [
        # ANSI / C1 / controls
        ("\x1b[31merr\x1b[0m\x9b32mok\x1b]0;title\x07\x1b/def\x80\u200b\u2028\u2029\x7f", "\x1b"),
        ("\x1bP1;2dcs\x1b\\after", "dcs"),
        # PEM / PGP / PuTTY PPK / DER
        (pem_block, "MIIEvgIBADAN"),
        (pem_bare, "MIIEowIBAAK"),
        (pem_pgp_trunc, pass_val),
        (ppk_v2, pass_val),
        (ppk_v3, pass_val),
        (ppk_trunc, pass_val),
        (ppk_json, pass_val),
        (ppk_standalone, pass_val),
        (der_blob, der_blob),
        (_join("key=", der_blob), der_blob),
        # HTTP headers (multi-space, obs-fold, multiline, CRLF, quoted, JSON-escaped)
        (_join("API  Key: ", pass_val), pass_val),
        (_join("Authorization: ", "Bear", "er ", tok_anth, "\r\n  ", pass_val), pass_val),
        (_join("x-goog-api-key: ", tok_gcp), tok_gcp),
        (_join("x-goog-signature: ", pass_val), pass_val),
        (_join("x-amz-signature: ", pass_val), pass_val),
        (_join("private-token: ", pass_val), pass_val),
        (_join("Cookie: sid=", pass_val), pass_val),
        (_join("curl -H \"API  Key: ", pass_val, "\" https://example.com"), pass_val),
        (_join("cu", "rl -H ", "X-API-Key:", pass_val, " https://example.com"), pass_val),
        (_join("{\\", '"Authorization": "Bea', "rer ", pass_val, '"}'), pass_val),
        (_join('\\"', 'Authorization\\"', ': \\"Bea', "rer ", pass_val, '\\"'), pass_val),
        (_join('msg="Authorization: Bea', "rer ", pass_val, "\\n  fold", pass_val, '\\nNext: ok"'), pass_val),
        # Standalone auth schemes
        (_join("Bea", "rer ", pass_val), pass_val),
        (_join("Ba", "sic ", "dXNlcjp", "wYXNz"), "wYXNz"),
        (_join('Digest username="alice", response="', pass_val, '"'), pass_val),
        (_join('Hawk id="a", mac="', pass_val, '"'), pass_val),
        (_join("AWS4-HMAC-SHA256 Credential=AKIA/2026, Signature=", pass_val), pass_val),
        # YAML keys & block scalars (incl. api_token)
        (_join("api_", "token: ", pass_val), pass_val),
        (_join("auth:\n  api_", "token: ", pass_val, "\n  provider: ok"), pass_val),
        (_join("api_", "token: |\n  ", pass_val, "\nprovider: ok\n"), pass_val),
        (_join("api_key: |\n  ", pass_val, "\n  more_secret\nprovider: ok\n"), pass_val),
        (_join("api_key: |-\n  ", pass_val, "\nprovider: ok\n"), pass_val),
        (_join("api_key: |+\n  ", pass_val, "\nprovider: ok\n"), pass_val),
        (_join("secret: >\n  ", pass_val, "\nprovider: ok\n"), pass_val),
        (_join("secret: >-\n  ", pass_val, "\nprovider: ok\n"), pass_val),
        (_join("secret: >+\n  ", pass_val, "\nprovider: ok\n"), pass_val),
        # Query / matrix / fragment / bare params
        (_join("https://example.com/cb?otp=", pass_val, "&totp=", pass_val), pass_val),
        (_join("https://example.com/cb?auth_code=", pass_val, "&hmac=", pass_val), pass_val),
        (_join("https://example.com/cb?x_goog_sig=", pass_val), pass_val),
        (_join("https://example.com/cb?code=", pass_val), pass_val),
        (_join("https://example.com/cb?key=", pass_val), pass_val),
        (_join("url=https://example.com/auth?otp=", pass_val), pass_val),
        (_join("url=https://example.com/auth?token=", pass_val), pass_val),
        (_join("https://example.com/cb;jsessionid=", pass_val, "?a=1"), pass_val),
        (_join("https://example.com/cb;jsessionid=", pass_val, "#token=", pass_val), pass_val),
        (_join("https://example.com/cb?next=https://evil.example/", pass_val), pass_val),
        (_join("redirect=//", user_pass, "@example.com/p"), pass_val),
        (_join("redirect=\\/\\/", user_pass, "@example.com\\/p"), pass_val),
        (_join("redirect=%2f%2f", "alice%3a", pass_val, "%40example.com%2fp"), pass_val),
        (_join("redirect=%252f%252f", "alice%253a", pass_val, "%2540example.com%252fp"), pass_val),
        # URIs (raw, user-only, 1x/2x pct-encoded, backslash-escaped) and bare user:pass@host
        (_join("https://", user_pass, "@example.com/p"), pass_val),
        (_join("https://", "onlyuser", "@example.com/p"), "onlyuser"),
        (_join("https:\\/\\/", user_pass, "@example.com\\/p"), pass_val),
        (_join("https%3A%2F%2F", "alice%3A", pass_val, "%40example.com%2Fp"), pass_val),
        (_join("https%253A%252F%252F", "alice%253A", pass_val, "%2540example.com%252Fp"), pass_val),
        (_join("conn ", user_pass, "@db.internal:5432"), pass_val),
        # Bracket / [REDACTED] / slash / @/ smuggling (Wave 2 regressions)
        (_join("tok", "en=[[REDACTED]]", pass_val), pass_val),
        (_join("tok", "en=[[[REDACTED]]]", pass_val), pass_val),
        (_join("tok", "en=[[REDACTED]] ", pass_val), pass_val),
        (_join("tok", "en=[[REDACTED]", pass_val), pass_val),
        (_join("https://[REDACTED]:", pass_val, "@example.com/"), pass_val),
        (_join("https://[REDACTED]", pass_val, "@example.com/a"), pass_val),
        (_join("https://[REDACTED]/", pass_val, "@example.com/a"), pass_val),
        (_join("https://[REDACTED]//", pass_val, "@example.com/a"), pass_val),
        (_join("https://[REDACTED]", pass_val, "%40example.com/a"), pass_val),
        (_join("https%3A%2F%2F[REDACTED]", pass_val, "%40example.com%2Fa"), pass_val),
        (_join("https://%5BREDACTED%5D/", pass_val, "@example.com/a"), pass_val),
        (_join("https%3A%2F%2F%5BREDACTED%5D%2F", pass_val, "%40example.com%2Fa"), pass_val),
        (_join("tok", "en=[REDACTED] ", pass_val), pass_val),
        (_join("tok", "en=[REDACTED]  ", pass_val), pass_val),
        (_join("https://example.com/?tok", "en=[REDACTED] ", pass_val), pass_val),
        (_join("https://example.com/?tok", "en=[REDACTED] ", pass_val, "&x=1"), pass_val),
        (_join("https://[REDACTED] ", pass_val, "@example.com/a"), pass_val),
        (_join("https://[REDACTED]  ", pass_val, "@example.com/a"), pass_val),
        (_join("//[REDACTED] ", pass_val, "@example.com/a"), pass_val),
        (_join("// [REDACTED] ", pass_val, "@example.com/a"), pass_val),
        (_join("//[REDACTED] ", pass_val), pass_val),
        (_join("// [REDACTED] ", pass_val), pass_val),
        (_join("https://[REDACTED] ", pass_val), pass_val),
        (_join("url=//[REDACTED] ", pass_val, "@example.com/a"), pass_val),
        (_join("tok", "en=//[REDACTED] ", pass_val), pass_val),
        (_join("tok", "en=//[REDACTED]  ", pass_val), pass_val),
        (_join("tok", "en=//[REDACTED]", pass_val), pass_val),
        (_join("tok", "en=// [REDACTED] ", pass_val), pass_val),
        (_join("tok", "en=//  [REDACTED]  ", pass_val), pass_val),
        (_join("tok", "en=// [REDACTED]", pass_val), pass_val),
        (_join("tok", "en=%2F%2F%20[REDACTED]%20", pass_val), pass_val),
        (_join("tok", "en=%2F%2F [REDACTED] ", pass_val), pass_val),
        (_join("tok", "en=%252F%252F [REDACTED] ", pass_val), pass_val),
        (_join("tok", "en=\\/\\/ [REDACTED] ", pass_val), pass_val),
        (_join("tok", "en=// %5BREDACTED%5D ", pass_val), pass_val),
        (_join("tok", "en=// [[REDACTED]] ", pass_val), pass_val),
        (_join("tok", "en=// [[REDACTED] ", pass_val), pass_val),
        (_join("tok", "en=[REDACTED] [REDACTED] ", pass_val), pass_val),
        (_join("tok", "en=[redacted] ", pass_val), pass_val),
        (_join("https://example.com/?tok", "en=// [REDACTED] ", pass_val, "&x=1"), pass_val),
        (_join("https://example.com/cb;jsession", "id=// [REDACTED] ", pass_val, "?a=1"), pass_val),
        (_join("https://", pass_val, ":/@example.com/a"), pass_val),
        (_join("https://alice:/", pass_val, "@example.com/a"), pass_val),
        (_join("https:///", pass_val, "@example.com/a"), pass_val),
        (_join("alice:/", pass_val, "@example.com"), pass_val),
        (_join(pass_val, ":/@example.com"), pass_val),
        (_join("https://alice@/", pass_val, "@example.com/a"), pass_val),
        (_join("alice@/", pass_val, "@example.com"), pass_val),
        (_join("[REDACTED]:", pass_val, "@example.com"), pass_val),
        (_join("[REDACTED]@/", pass_val, "@example.com"), pass_val),
        (_join("Bea", "rer [REDACTED]", pass_val), pass_val),
        (_join("Bea", "rer [[REDACTED]]", pass_val), pass_val),
        ("[[REDACTED]]", "[[REDACTED]]"),
        ("[[[REDACTED]]]", "[[REDACTED]]"),
        # CLI flags (incl. --oauth2-bearer= and leading-flag form)
        (_join("tool --tok", "en ", pass_val), pass_val),
        (_join("tool --bear", "er=", pass_val), pass_val),
        (_join("cu", "rl --oauth2-", "bearer=", pass_val, " https://example.com"), pass_val),
        (_join("cu", "rl --oauth2-", "bearer ", pass_val, " https://example.com"), pass_val),
        (_join("--oauth2-", "bearer=", pass_val), pass_val),
        (_join('["cu', 'rl", "--oauth2-', "bearer=", pass_val, '"]'), pass_val),
        (_join("tool --api-", "key ", pass_val), pass_val),
        (_join("tool --pass", "word ", pass_val), pass_val),
        (_join("tool --us", "er ", user_pass), pass_val),
        (_join("tool --proxy-", "user ", user_pass), pass_val),
        (_join("cu", "rl -u ", user_pass, " https://example.com"), pass_val),
        (_join("cu", "rl -sS -U ", user_pass, " https://example.com"), pass_val),
        (_join("cu", "rl -u", user_pass, " https://example.com"), pass_val),
        (_join("tool -u", user_pass, " https://example.com"), pass_val),
        # Token prefixes
        (tok_anth, tok_anth),
        (tok_oai, tok_oai),
        (tok_gh, tok_gh),
        (tok_gh_pat, tok_gh_pat),
        (tok_slk, tok_slk),
        (tok_gl, tok_gl),
        (tok_hf, tok_hf),
        (tok_npm, tok_npm),
        (tok_pypi, tok_pypi),
        (tok_aws, tok_aws),
        (tok_gcp, tok_gcp),
        (tok_sg, tok_sg),
        (tok_str, tok_str),
        (tok_jwt, tok_jwt),
        (tok_disc, tok_disc),
        (tok_disc19, tok_disc19),
        (tok_mfa, tok_mfa),
        (slack_wh, "XXXXXXXXXXXXXXXX"),
        (disc_wh, "AbCdEfGhIjKlMnOpQrStUvWx"),
    ]

    for raw, forbidden in cases:
        once = s(raw)
        twice = s(once)
        assert forbidden not in once, f"leaked {forbidden!r} in {once!r}"
        assert once == twice, f"not idempotent: {once!r} != {twice!r}"

    # Verify ANSI / escaped / YAML sibling / exact-bracket outputs.
    assert "/def" in s("\x1b/def")
    assert "provider: ok" in s(_join("api_key: |\n  ", pass_val, "\nprovider: ok\n"))
    assert "provider: ok" in s(_join("auth:\n  api_", "token: ", pass_val, "\n  provider: ok"))
    assert s("[[REDACTED]]") == "[REDACTED]"
    exact_cases: list[tuple[str, str]] = [
        (_join("tok", "en=[[REDACTED]]", pass_val), _join("tok", "en=[REDACTED]")),
        (_join("tok", "en=//[REDACTED] ", pass_val), _join("tok", "en=[REDACTED]")),
        (_join("tok", "en=// [REDACTED] ", pass_val), _join("tok", "en=[REDACTED]")),
        (_join("tok", "en=%2F%2F%20[REDACTED]%20", pass_val), _join("tok", "en=[REDACTED]")),
        (_join("tok", "en=%2F%2F [REDACTED] ", pass_val), _join("tok", "en=[REDACTED]")),
        (_join("tok", "en=// %5BREDACTED%5D ", pass_val), _join("tok", "en=[REDACTED]")),
        (_join("tok", "en=// [[REDACTED] ", pass_val), _join("tok", "en=[REDACTED]")),
        (_join("tok", "en=[REDACTED] [REDACTED] ", pass_val), _join("tok", "en=[REDACTED]")),
        (_join("tok", "en=//[REDACTED] ", "ok"), _join("tok", "en=[REDACTED] ", "ok")),
        (_join("tok", "en=// [REDACTED] ", "ok"), _join("tok", "en=[REDACTED] ", "ok")),
        (_join("tok", "en=[REDACTED] ", "[REDACTED]"), _join("tok", "en=[REDACTED] ", "[REDACTED]")),
        (_join("[tok", "en=// [REDACTED] ", pass_val, "]"), _join("[tok", "en=[REDACTED]]")),
        (_join("[tok", "en=[REDACTED] ", "[REDACTED]]"), _join("[tok", "en=[REDACTED] ", "[REDACTED]]")),
        (
            _join("https://example.com/?tok", "en=// [REDACTED] ", pass_val, "&x=1"),
            _join("https://example.com/?tok", "en=[REDACTED]&x=1"),
        ),
        (
            _join("https://example.com/cb;jsession", "id=// [REDACTED] ", pass_val, "?a=1"),
            _join("https://example.com/cb;jsession", "id=[REDACTED]?a=1"),
        ),
        (_join("https://alice@/", pass_val, "@example.com/a"), "https://[REDACTED]@example.com/a"),
        (_join("[REDACTED]:", pass_val, "@example.com"), "[REDACTED]@example.com"),
        (_join("https://example.com/cb;jsessionid=", pass_val, "?a=1"), "https://example.com/cb;jsessionid=[REDACTED]?a=1"),
    ]
    for raw, expected in exact_cases:
        once = s(raw)
        twice = s(once)
        assert once == expected, f"unexpected output for {raw!r}: {once!r} != {expected!r}"
        assert once == twice, f"not idempotent for {raw!r}: {once!r} != {twice!r}"


def test_sanitizer_preserves_benign_strings():
    mod = _load_mod()
    s = mod._sanitize_diagnostic
    benign = [
        "git@github.com:owner/repo.git",
        "https://example.com/clean/path",
        "https://example.com/@alice/post",
        "https://example.com:8080/@alice/post",
        "https:\\/\\/example.com\\/@alice\\/post",
        "mailto:alice@example.com",
        "ghcr.io/org/image@sha256:0123456789abcdef0123456789abcdef",
        "exit code=0 status=ok",
        "python -u script.py",
        "python3.12 -u script.py",
        "adb --user 0",
        "[REDACTED]",
        '["[REDACTED]"]',
        "// [REDACTED]",
        "url=//[REDACTED]",
        "url=// [REDACTED]",
        "url=//[REDACTED] ok",
        "Digest sha256:abcdef0123456789",
        "error using Bearer [REDACTED] for call",
        "got Basic [REDACTED] failure",
        "token=[REDACTED] for call",
        "token=[REDACTED] status=ok",
        _join("tok", "en=[REDACTED] ", "ok"),
        _join("tok", "en=[REDACTED] ", "[REDACTED]"),
        "https://[REDACTED]/clean/path",
        "https://[REDACTED]@example.com/a",
        "file:///etc/hosts",
        "file:///@alice/file",
        "xai-oauth / grok-4.7",
        "cline2 / cline-pass/glm-5.3-flash",
    ]
    for sample in benign:
        assert s(sample) == sample, f"altered benign string: {sample!r} -> {s(sample)!r}"
        assert s(s(sample)) == sample


def test_sanitizer_linear_time_probes():
    mod = _load_mod()
    s = mod._sanitize_diagnostic
    probes: dict[str, str] = {
        "50k_basic": _join("Ba", "sic ", "A" * 50_000),
        "100k_basic": _join("Ba", "sic ", "A" * 100_000),
        "Basic*8k": _join("Ba", "sic ") * 8_000,
        "50k_json_esc": _join('{"x":"', '\\"' * 25_000, '"}'),
        "50k_query": _join("?", "a=1&" * 12_500),
        "50k_eq": "a=" * 25_000,
        "50k_colon": "a:" * 25_000,
        "50k_cli_u": _join("cu", "rl ", "-u " * 16_666),
        "enc_https_bare_at_50k": _join("https%3A%2F%2F", "a" * 50_000, "@"),
        "enc_https_bare_at_100k": _join("https%3A%2F%2F", "a" * 100_000, "@"),
        "enc_https_bare_at_red_50k": _join("https%3A%2F%2F", "[REDACTED]" * 5_000, "%40"),
        "enc2_https_bare_at_50k": _join("https%253A%252F%252F", "a" * 50_000, "@"),
        "https_ats_up_4k": _join("https://", _join("u", ":", "p", "@") * 4_000, "example.com/p"),
        "https_ats_up_8k": _join("https://", _join("u", ":", "p", "@") * 8_000, "example.com/p"),
        "http_ats_up_4k": _join("http://", _join("u", ":", "p", "@") * 4_000, "example.com/p"),
        "http_ats_up_8k": _join("http://", _join("u", ":", "p", "@") * 8_000, "example.com/p"),
        "paren_dbl_slash_4k": _join("(//" * 4_000, "a@b"),
        "eq_dbl_open_50k": _join("k=", "[" * 50_000, "REDACTED]]"),
        "50k_red_smug": _join("https://[REDACTED] " * 2_500, "@"),
        "50k_tok_dbl_slash_sp": _join("tok", "en=//", " " * 50_000, "ok"),
        "50k_tok_red_decoy": _join("tok", "en=[REDACTED] ", "[REDACTED] " * 4_000, "ok"),
        "nested_uri_bomb": _join("https://a.example/?u=" * 500, "https://", _join("u", ":", "p"), "@b.example/"),
        "nested_uri_repeat": _join("https://" * 1_000, _join("u", ":", "p"), "@b.example/"),
        "nested_uri_pct": _join("https%3A%2F%2F" * 1_000, "u%3Ap%40b.example"),
    }
    for name, probe in probes.items():
        t0 = time.perf_counter()
        out = s(probe)
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.06, f"{name} took {elapsed:.4f}s (limit 0.06s)"
        assert s(out) == out, f"{name} not idempotent"


def test_cli_sanitizes_emitted_output_and_stderr(tmp_path):
    hermes_home = tmp_path / "hermes"
    litellm_cfg = tmp_path / "litellm" / "config.yaml"
    _write_clean_tree(hermes_home, litellm_cfg)
    secret_val = _join("sk-", "ant-", "cliSecretValue123456")
    orig_cfg = (hermes_home / "config.yaml").read_text(encoding="utf-8")
    (hermes_home / "config.yaml").write_text(
        orig_cfg.replace("grok-4.7", _join("grok-4.7-", secret_val)),
        encoding="utf-8",
    )

    env = {k: v for k, v in os.environ.items() if k not in ("HERMES_HOME", "HERMES_HOST", "LITELLM_CONFIG")}
    env["HOME"] = str(tmp_path)
    cp = subprocess.run(
        [sys.executable, str(SCRIPT), "--hermes-home", str(hermes_home), "--litellm-config", str(litellm_cfg)],
        capture_output=True,
        text=True,
        check=False,
        env=env,
        timeout=30,
    )
    assert cp.returncode == 0
    assert secret_val not in cp.stdout
    assert "[REDACTED]" in cp.stdout

    # Raw ANSI escape byte in YAML fails closed with exit 1.
    (hermes_home / "config.yaml").write_text(
        orig_cfg.replace("grok-4.7", "grok-4.7-\x1b[31mred"),
        encoding="utf-8",
    )
    cp_ctrl = subprocess.run(
        [sys.executable, str(SCRIPT), "--hermes-home", str(hermes_home), "--litellm-config", str(litellm_cfg)],
        capture_output=True,
        text=True,
        check=False,
        env=env,
        timeout=30,
    )
    assert cp_ctrl.returncode == 1
    assert "\x1b" not in cp_ctrl.stderr
    (hermes_home / "config.yaml").write_text(orig_cfg, encoding="utf-8")

    # Invalid JSON with embedded secret exits 1 with sanitized stderr.
    (hermes_home / "cron" / "jobs.json").write_text(_join('{"bad": ', secret_val, "}"), encoding="utf-8")
    cp_bad = subprocess.run(
        [sys.executable, str(SCRIPT), "--hermes-home", str(hermes_home), "--litellm-config", str(litellm_cfg)],
        capture_output=True,
        text=True,
        check=False,
        env=env,
        timeout=30,
    )
    assert cp_bad.returncode == 1
    assert secret_val not in cp_bad.stderr
