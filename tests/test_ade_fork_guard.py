"""Unit tests for bin/ade_fork_guard.py npm package normalization and @getpaseo/cli protection."""
from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
BIN_DIR = REPO / "bin"
DROPIN_DIR = REPO / "libexec" / "ade-updates.d"
FORKS_TOML = REPO / "config" / "forks.toml"

if str(BIN_DIR) not in sys.path:
    sys.path.insert(0, str(BIN_DIR))

import ade_fork_guard  # noqa: E402


def _load_script_module(name: str, path: Path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    loader.exec_module(mod)
    return mod


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("@getpaseo/cli", "@getpaseo/cli"),
        ("@getpaseo/cli@0.21.1", "@getpaseo/cli"),
        ("@getpaseo/cli@latest", "@getpaseo/cli"),
        ("@GetPaseo/CLI@^0.21.1-rc.1", "@getpaseo/cli"),
        ("  @scope/pkg@1.2.3  ", "@scope/pkg"),
        ("@scope/pkg@>=1.0.0 <2.0.0", "@scope/pkg"),
        ("npm:@getpaseo/cli@0.21.1", "@getpaseo/cli"),
        ("NPM:@GetPaseo/CLI", "@getpaseo/cli"),
        ("npm:pi-goal@0.1.8", "pi-goal"),
        ("pi-goal@0.1.8", "pi-goal"),
        ("paseo", "paseo"),
        ("  Paseo  ", "paseo"),
        # Malformed or non-registry specs must reduce to "" so callers fail closed.
        ("paseo@1.0.0@extra", ""),
        ("@scope/", ""),
        ("@scope/@1.0.0", ""),
        ("@/pkg", ""),
        ("@onlyscope", ""),
        ("@1.0.0", ""),
        ("", ""),
        ("   ", ""),
        ("npm:", ""),
        ("npm:   ", ""),
        ("npm: @getpaseo/cli", ""),
        ("npm:npm:@getpaseo/cli", ""),
        ("npm:@scope/", ""),
        ("npm:@scope/@1.0.0", ""),
        ("npm:@scope/pkg@", ""),
        ("npm:foo@", ""),
        ("npm:https://example.com/paseo.tgz", ""),
        ("npm:https://registry.npmjs.org/@getpaseo/cli/-/cli-0.21.1.tgz", ""),
        ("npm:foo@npm:@getpaseo/cli@1", ""),
        ("npm:@scope/foo@npm:@getpaseo/cli@1", ""),
        ("npm:foo@npm:paseo", ""),
        ("npm:github:frdminc/paseo", ""),
        ("npm:frdminc/paseo", ""),
        ("npm:git+https://github.com/frdminc/paseo.git", ""),
        ("npm:file:../paseo", ""),
        ("npm:paseo.tgz", ""),
        ("npm:paseo.tar.gz", ""),
        ("npm:foo@.", ""),
        ("npm:foo@..", ""),
    ],
)
def test_npm_pkg_name_normalization(raw: str, expected: str) -> None:
    assert ade_fork_guard._npm_pkg_name(raw) == expected


@pytest.mark.parametrize(
    "spec",
    [
        "@getpaseo/cli",
        "@getpaseo/cli@0.21.1",
        "@GetPaseo/CLI",
        "@GetPaseo/CLI@0.21.1",
        "  @getpaseo/cli@latest  ",
        "@getpaseo/cli@^0.21.1",
        "npm:@getpaseo/cli",
        "npm:@getpaseo/cli@0.21.1",
        "paseo",
        "paseo@0.21.1",
        "hermes@1.0.0",
        "hermes-agent@2.3.4",
        "pi-goal@0.1.8",
    ],
)
def test_is_protected_app_blocks_paseo_npm_cli_and_versioned_specs(spec: str) -> None:
    cat = ade_fork_guard.load_fork_catalog(FORKS_TOML)
    assert "@getpaseo/cli" in ade_fork_guard.PROTECTED_APP_IDS
    assert "@getpaseo/cli" in cat.npm_packages

    is_prot, reason = ade_fork_guard.is_protected_app(spec, cat)
    assert is_prot is True, f"expected {spec!r} to be protected"
    assert reason


@pytest.mark.parametrize(
    "spec",
    [
        "codex",
        "codex@1.0.0",
        "@getpaseo/other",
        "@getpaseo/cli-plugin",
        "@getpaseo/cli-plugin@0.21.1",
        "@earendil-works/pi-coding-agent",
        "@earendil-works/pi-coding-agent@1.7.0",
    ],
)
def test_is_protected_app_allows_non_protected_specs(spec: str) -> None:
    cat = ade_fork_guard.load_fork_catalog(FORKS_TOML)
    assert ade_fork_guard.is_protected_app(spec, cat) == (False, "")


@pytest.mark.parametrize(
    "spec",
    [
        "",
        "   ",
        "@1.0.0",
        "@getpaseo/",
        "@getpaseo/@0.21.1",
        "@onlyscope",
        "npm:",
        "npm:@scope/",
        "npm:@scope/@1.0.0",
        "npm:https://example.com/paseo.tgz",
        "npm:foo@npm:@getpaseo/cli@1",
        "npm:@scope/foo@npm:@getpaseo/cli@1",
        "npm:foo@npm:paseo",
        "npm:github:frdminc/paseo",
        "https://example.com/paseo.tgz",
        "foo@npm:@getpaseo/cli@1",
        "github:frdminc/paseo",
        "paseo@1.0.0@extra",
    ],
)
def test_is_protected_app_fails_closed_on_malformed_and_unparseable_specs(spec: str) -> None:
    cat = ade_fork_guard.load_fork_catalog(FORKS_TOML)
    is_prot, reason = ade_fork_guard.is_protected_app(spec, cat)
    assert is_prot is True, f"expected {spec!r} to fail closed as protected"
    assert reason


def test_is_protected_app_honors_forks_toml_npm_packages_without_hardcoded_apps(tmp_path: Path) -> None:
    forks = tmp_path / "forks.toml"
    forks.write_text(
        'schema_version = 1\n'
        '[[component]]\n'
        'id = "custom-fork"\n'
        'owner = "djbclark-ade"\n'
        'upstream = "https://github.com/upstream/custom"\n'
        'fork = "https://github.com/frdminc/custom"\n'
        'channel = "stable"\n'
        'strategy = "merge"\n'
        'compatibility_group = "custom-runtime"\n'
        'catalog_ids = ["custom-cat"]\n'
        'npm_packages = ["@getpaseo/cli", "custom-npm-pkg"]\n'
        'required_features = ["f1"]\n',
        encoding="utf-8",
    )
    loaded = ade_fork_guard.load_fork_catalog(forks)
    cat = ade_fork_guard.ForkCatalog(
        component_ids=loaded.component_ids,
        catalog_ids=loaded.catalog_ids,
        github_slugs=loaded.github_slugs,
        npm_packages=loaded.npm_packages,
        owned_orgs=loaded.owned_orgs,
        protected_apps=frozenset(),
    )

    for spec in ("@getpaseo/cli", "@getpaseo/cli@0.21.1", "custom-npm-pkg", "custom-npm-pkg@3.0.0", "custom-cat@1.0.0"):
        is_prot, reason = ade_fork_guard.is_protected_app(spec, cat)
        assert is_prot is True, f"expected {spec!r} to be protected from forks.toml"
        assert "config/forks.toml" in reason


@pytest.mark.parametrize(
    "bad_npm_packages",
    [
        '"@getpaseo/cli"',
        "123",
        "true",
        '{ pkg = "@getpaseo/cli" }',
        "[123]",
        "[true]",
        '[""]',
        '["   "]',
        '["@scope/"]',
        '["@scope/@1.0.0"]',
        '["@onlyscope"]',
        '["@scope/../evil"]',
        '["npm:"]',
        '["https://example.com/paseo.tgz"]',
        '["foo@npm:@getpaseo/cli@1"]',
        '["github:frdminc/paseo"]',
    ],
)
def test_load_fork_catalog_rejects_invalid_npm_packages(tmp_path: Path, bad_npm_packages: str) -> None:
    forks = tmp_path / "forks.toml"
    forks.write_text(
        'schema_version = 1\n'
        '[[component]]\n'
        'id = "custom-fork"\n'
        'owner = "djbclark-ade"\n'
        'upstream = "https://github.com/upstream/custom"\n'
        'fork = "https://github.com/frdminc/custom"\n'
        'channel = "stable"\n'
        'strategy = "merge"\n'
        'compatibility_group = "custom-runtime"\n'
        'catalog_ids = []\n'
        f"npm_packages = {bad_npm_packages}\n"
        'required_features = ["f1"]\n',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="npm_packages"):
        ade_fork_guard.load_fork_catalog(forks)


def test_is_fork_pi_extension_blocks_paseo_npm_cli() -> None:
    cat = ade_fork_guard.load_fork_catalog(FORKS_TOML)
    assert ade_fork_guard.is_fork_pi_extension("npm:@getpaseo/cli", cat)[0] is True
    assert ade_fork_guard.is_fork_pi_extension("npm:@getpaseo/cli@0.21.1", cat)[0] is True
    assert ade_fork_guard.is_fork_pi_extension("npm:@netandreus/pi-cursor-provider@1.0.0", cat) == (False, "")


@pytest.mark.parametrize(
    "spec",
    [
        "npm:",
        "npm:   ",
        "npm:@scope/",
        "npm:@scope/@1.0.0",
        "npm:@onlyscope",
        "npm:@/pkg",
        "npm:https://example.com/paseo.tgz",
        "npm:https://registry.npmjs.org/@getpaseo/cli/-/cli-0.21.1.tgz",
        "npm:foo@npm:@getpaseo/cli@1",
        "npm:@scope/foo@npm:@getpaseo/cli@1",
        "npm:foo@npm:paseo",
        "npm:github:frdminc/paseo",
        "npm:github:someone/pi-ext",
        "npm:frdminc/paseo",
        "npm:git+https://github.com/someone/pi-ext.git",
        "npm:file:../local-ext",
        "npm:local-ext.tgz",
        "npm:local-ext.tar.gz",
        "npm:npm:@getpaseo/cli",
        "npm:foo@",
    ],
)
def test_is_fork_pi_extension_fails_closed_on_unparseable_npm_specs(spec: str) -> None:
    cat = ade_fork_guard.load_fork_catalog(FORKS_TOML)
    is_fork, reason = ade_fork_guard.is_fork_pi_extension(spec, cat)
    assert is_fork is True, f"expected {spec!r} to fail closed"
    assert "unparseable npm spec" in reason


def test_dropin_10_npm_agents_skips_getpaseo_cli_and_malformed_specs(tmp_path: Path, monkeypatch, capsys) -> None:
    prefix = tmp_path / ".local"
    (prefix / "lib" / "node_modules").mkdir(parents=True)
    monkeypatch.setenv("ADE_NPM_USER_PREFIX", str(prefix))
    monkeypatch.setenv("ADE_FORKS_TOML", str(FORKS_TOML))
    monkeypatch.setenv("ADE_DRY_RUN", "0")

    mod = _load_script_module("dropin_10_npm_agents_paseo_guard", DROPIN_DIR / "10-npm-agents")
    monkeypatch.setattr(mod.shutil, "which", lambda name: "/usr/bin/npm" if name == "npm" else None)

    calls: list[list[str]] = []
    outdated = {
        "@getpaseo/cli": {"current": "0.21.0", "latest": "0.21.1"},
        "@scope/": {"current": "0.1.0", "latest": "0.2.0"},
        "pi-acp": {"current": "0.1.0", "latest": "0.2.0"},
    }

    def fake_run(argv: list[str], timeout: int = 300):
        calls.append(argv)
        if "outdated" in argv:
            return subprocess.CompletedProcess(args=argv, returncode=1, stdout=json.dumps(outdated), stderr="")
        return subprocess.CompletedProcess(args=argv, returncode=0, stdout="added 1 package", stderr="")

    monkeypatch.setattr(mod, "run", fake_run)
    assert mod.main() == 0
    out = capsys.readouterr().out
    assert "SKIPPED npm:@getpaseo/cli" in out
    assert "SKIPPED npm:@scope/ (unparseable npm spec (@scope/))" in out
    assert "UPDATED npm:pi-acp (0.1.0 -> 0.2.0)" in out
    assert len(calls) == 2
    assert "pi-acp@latest" in calls[1]
    assert not any("@getpaseo/cli" in arg or "@scope/" in arg for arg in calls[1])


def test_dropin_20_pi_extensions_skips_and_logs_unparseable_npm_specs(tmp_path: Path, monkeypatch, capsys) -> None:
    settings_path = tmp_path / "settings.json"
    unparseable = [
        "npm:https://example.com/paseo.tgz",
        "npm:foo@npm:@getpaseo/cli@1",
        "npm:github:frdminc/paseo",
        "npm:@scope/",
    ]
    settings_path.write_text(
        json.dumps(
            {
                "packages": [
                    *unparseable,
                    "npm:@juicesharp/rpiv-ask-user-question",
                ]
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("PI_SETTINGS_PATH", str(settings_path))
    monkeypatch.setenv("ADE_FORKS_TOML", str(FORKS_TOML))
    monkeypatch.setenv("ADE_ROOT", str(REPO))
    monkeypatch.setenv("ADE_DRY_RUN", "0")

    mod = _load_script_module("dropin_20_pi_extensions_fail_closed", DROPIN_DIR / "20-pi-extensions")
    monkeypatch.setattr(mod.shutil, "which", lambda name: "/usr/bin/pi" if name == "pi" else None)

    calls: list[list[str]] = []

    def fake_run(argv: list[str], timeout: int = 240):
        calls.append(argv)
        return subprocess.CompletedProcess(args=argv, returncode=0, stdout="ok", stderr="")

    monkeypatch.setattr(mod, "run", fake_run)
    assert mod.main() == 0
    out = capsys.readouterr().out
    for spec in unparseable:
        assert f"SKIPPED pi-extension {spec} (unparseable npm spec ({spec}))" in out
    updated_exts = [argv[-1] for argv in calls if "--extension" in argv]
    assert updated_exts == ["npm:@juicesharp/rpiv-ask-user-question"]


# --- Hardening regression tests ----------------------------------------------------


@pytest.mark.parametrize("bad_timeout", [True, False, 0, -1, -0.1, float("nan"), float("inf"), float("-inf"), "5"])
def test_run_safe_and_terminate_reject_invalid_timeouts(bad_timeout) -> None:
    with pytest.raises(ValueError, match="timeout"):
        ade_fork_guard.run_safe([sys.executable, "-c", "pass"], timeout=bad_timeout)
    with pytest.raises(ValueError, match="grace_sec"):
        ade_fork_guard.terminate_process_group(object(), grace_sec=bad_timeout)


def test_run_safe_devnull_replace_and_oserror_isolation(monkeypatch) -> None:
    res = ade_fork_guard.run_safe(
        [sys.executable, "-c", "import sys; data=sys.stdin.read(); sys.stdout.buffer.write(b'ok:' + data.encode() + b'\\xff')"],
        timeout=10,
    )
    assert res.returncode == 0
    assert res.stdout == "ok:\ufffd"

    # Popen OSError returns 127 cleanly with sanitized stderr.
    def boom_popen(*args, **kwargs):
        raise OSError("\x1b[31mbad https://u:p/w@example.com/repo\x00")

    monkeypatch.setattr(ade_fork_guard.subprocess, "Popen", boom_popen)
    err_res = ade_fork_guard.run_safe(["missing-bin"], timeout=5)
    assert err_res.returncode == 127
    assert "\x1b" not in err_res.stderr
    assert "\x00" not in err_res.stderr
    assert "p/w" not in err_res.stderr
    assert "[REDACTED]@example.com/repo" in err_res.stderr

    # communicate OSError terminates the group and returns 127.
    terminated: list[object] = []

    class FakeProc:
        pid = 12345
        returncode = None
        stdin = None
        stdout = None
        stderr = None

        def communicate(self, input=None, timeout=None):
            raise OSError("broken \x1b[31mpipe")

    monkeypatch.setattr(ade_fork_guard.subprocess, "Popen", lambda *a, **kw: FakeProc())
    monkeypatch.setattr(ade_fork_guard, "_terminate_pg", lambda p: (terminated.append(p) or ("", "drained")))
    comm_res = ade_fork_guard.run_safe(["cmd"], timeout=5)
    assert len(terminated) == 1
    assert comm_res.returncode == 127
    assert "drained" in comm_res.stderr
    assert "broken pipe" in comm_res.stderr


@pytest.mark.parametrize(
    ("stderr", "stdout", "expected"),
    [
        ("\x1b[31mred error\x1b[0m\nsecond", "", "red error"),
        ("\x1b]0;window title\x07actual failure", "", "actual failure"),
        ("\x1b]52;c;abc\x1b\\osc st failure", "", "osc st failure"),
        ("\x1bP1+q436f\x1b\\dcs failure", "", "dcs failure"),
        ("\x1b(Bbare \x1bMesc\u202e\u200b\ud800\u2028ignored", "", "bare esc"),
        ("\x1b[31m\x1b[0m\n   \nfirst real line", "", "first real line"),
        ("\x1b[0m\n", "stdout fallback", "stdout fallback"),
        ("", "", "exit 7"),
        (
            "fatal: https://user:secret@github.com/org/repo.git failed",
            "",
            "fatal: https://[REDACTED]@github.com/org/repo.git failed",
        ),
        (
            "fatal: https://tok123@github.com/org/repo.git failed",
            "",
            "fatal: https://[REDACTED]@github.com/org/repo.git failed",
        ),
        (
            "fatal: https://user:p@ss@github.com/org/repo.git failed",
            "",
            "fatal: https://[REDACTED]@github.com/org/repo.git failed",
        ),
        (
            "fatal: https://user:pa/ss@github.com/org/repo.git failed",
            "",
            "fatal: https://[REDACTED]@github.com/org/repo.git failed",
        ),
        (
            "fatal: https://user:pass/@github.com/org/repo.git failed",
            "",
            "fatal: https://[REDACTED]@github.com/org/repo.git failed",
        ),
        (
            "fatal: https://user:1234/5678@github.com/org/repo.git failed",
            "",
            "fatal: https://[REDACTED]@github.com/org/repo.git failed",
        ),
        (
            "fatal: https://user:pa/ss@github.com/@alice/post failed",
            "",
            "fatal: https://[REDACTED]@github.com/@alice/post failed",
        ),
        (
            "see https://medium.com/@alice/post",
            "",
            "see https://medium.com/@alice/post",
        ),
        (
            "see https://example.com:8443/@alice/post",
            "",
            "see https://example.com:8443/@alice/post",
        ),
        (
            "see https://example.com:8443/v1/@alice/post",
            "",
            "see https://example.com:8443/v1/@alice/post",
        ),
        (
            "see https://registry.npmjs.org/@getpaseo/cli",
            "",
            "see https://registry.npmjs.org/@getpaseo/cli",
        ),
    ],
)
def test_first_detail_line_sanitizes_ansi_unicode_and_url_creds(stderr: str, stdout: str, expected: str) -> None:
    proc = subprocess.CompletedProcess(args=["cmd"], returncode=7, stdout=stdout, stderr=stderr)
    assert ade_fork_guard.first_detail_line(proc) == expected


@pytest.mark.parametrize("bad_limit", [True, False, 0, -5, 1.5, "10"])
def test_first_detail_line_rejects_invalid_limit(bad_limit) -> None:
    proc = subprocess.CompletedProcess(args=["cmd"], returncode=1, stdout="", stderr="err")
    with pytest.raises(ValueError, match="limit"):
        ade_fork_guard.first_detail_line(proc, limit=bad_limit)


@pytest.mark.parametrize(
    "bad_val",
    [
        "   ",
        " forks.toml",
        "forks.toml ",
        "dir/file\x00.toml",
        "dir/file\n.toml",
        "dir/file\x1b.toml",
        "dir/file\u200b.toml",
        "dir/file\u202e.toml",
        "dir/file\ud800.toml",
        "dir/file\u2028.toml",
        "dir/file\u2029.toml",
        "~otheruser/forks.toml",
        "~//forks.toml",
        "~/\\forks.toml",
        "a/../forks.toml",
    ],
)
def test_default_forks_toml_rejects_bad_env_paths(monkeypatch, bad_val: str) -> None:
    monkeypatch.setattr(ade_fork_guard.os, "environ", {"ADE_FORKS_TOML": bad_val})
    with pytest.raises(ValueError):
        ade_fork_guard.default_forks_toml()

    monkeypatch.setattr(ade_fork_guard.os, "environ", {"ADE_ROOT": bad_val})
    with pytest.raises(ValueError):
        ade_fork_guard.default_forks_toml()


def test_default_forks_toml_trailing_sep_and_home_validation(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.delenv("ADE_ROOT", raising=False)
    monkeypatch.setenv("ADE_FORKS_TOML", str(tmp_path) + "/")
    with pytest.raises(ValueError, match="file"):
        ade_fork_guard.default_forks_toml()

    # Empty env vars fall through to default path.
    monkeypatch.setenv("ADE_FORKS_TOML", "")
    monkeypatch.setenv("ADE_ROOT", "")
    assert ade_fork_guard.default_forks_toml() == FORKS_TOML

    # Trailing slash on ADE_ROOT is allowed.
    monkeypatch.setenv("ADE_ROOT", str(tmp_path) + "/")
    assert ade_fork_guard.default_forks_toml() == tmp_path / "config" / "forks.toml"

    # Valid ~/ expansion works; invalid HOME fails closed.
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("ADE_FORKS_TOML", "~/config/forks.toml")
    assert ade_fork_guard.default_forks_toml() == tmp_path / "config" / "forks.toml"

    for bad_home in ("", "relative/home", f" {tmp_path}", f"{tmp_path}\x00", f"{tmp_path}\ud800"):
        monkeypatch.setattr(
            ade_fork_guard.os,
            "environ",
            {"ADE_FORKS_TOML": "~/config/forks.toml", "HOME": bad_home},
        )
        with pytest.raises(ValueError, match="HOME|absolute"):
            ade_fork_guard.default_forks_toml()

    monkeypatch.delenv("ADE_FORKS_TOML", raising=False)
    with pytest.raises(ValueError, match="ade_root"):
        ade_fork_guard.default_forks_toml(123)


def test_load_fork_catalog_refuses_symlinks_dirs_fifo_and_oversize(tmp_path: Path, monkeypatch) -> None:
    real_file = tmp_path / "real.toml"
    real_file.write_text("schema_version = 1\ncomponent = []\n", encoding="utf-8")

    # Symlinked leaf file.
    link_file = tmp_path / "link.toml"
    link_file.symlink_to(real_file)
    with pytest.raises(ValueError, match="symlink"):
        ade_fork_guard.load_fork_catalog(link_file)

    # Symlinked ancestor directory.
    real_dir = tmp_path / "realdir"
    real_dir.mkdir()
    (real_dir / "forks.toml").write_text("schema_version = 1\ncomponent = []\n", encoding="utf-8")
    link_dir = tmp_path / "linkdir"
    link_dir.symlink_to(real_dir)
    with pytest.raises(ValueError, match="symlink"):
        ade_fork_guard.load_fork_catalog(link_dir / "forks.toml")

    # Directory path instead of regular file.
    with pytest.raises(ValueError, match="non-regular"):
        ade_fork_guard.load_fork_catalog(real_dir)

    # FIFO must not block and must be refused.
    fifo = tmp_path / "pipe.toml"
    import os
    os.mkfifo(fifo)
    with pytest.raises(ValueError, match="non-regular"):
        ade_fork_guard.load_fork_catalog(fifo)

    # Oversized file refused before reading whole payload.
    monkeypatch.setattr(ade_fork_guard, "_MAX_POLICY_BYTES", 16)
    with pytest.raises(ValueError, match="maximum size"):
        ade_fork_guard.load_fork_catalog(real_file)


def test_read_regular_bytes_closes_fd_if_fdopen_fails(tmp_path: Path, monkeypatch) -> None:
    import os

    target = tmp_path / "forks.toml"
    target.write_text("schema_version = 1\ncomponent = []\n", encoding="utf-8")
    closed: list[int] = []
    real_close = os.close

    def track_close(fd: int) -> None:
        closed.append(fd)
        real_close(fd)

    def boom_fdopen(fd: int, mode: str):
        raise RuntimeError("fdopen failed")

    monkeypatch.setattr(ade_fork_guard.os, "close", track_close)
    monkeypatch.setattr(ade_fork_guard.os, "fdopen", boom_fdopen)
    with pytest.raises(RuntimeError, match="fdopen failed"):
        ade_fork_guard._read_regular_bytes(target, label="forks.toml")
    assert len(closed) >= 2


def test_open_dir_step_darwin_root_alias_policy(monkeypatch) -> None:
    import errno
    import os
    import stat

    monkeypatch.setattr(ade_fork_guard.sys, "platform", "darwin")
    closed: list[int] = []
    real_fstat = os.fstat
    real_close = os.close

    class FakeStat:
        def __init__(self, mode: int, uid: int) -> None:
            self.st_mode = mode
            self.st_uid = uid

    def fake_close(fd: int) -> None:
        if fd in (10, 20, 30):
            closed.append(fd)
            return
        real_close(fd)

    def make_open(fail_uid: bool = False):
        def fake_open(path: str, flags: int, dir_fd: int | None = None) -> int:
            if path == "var" and dir_fd == 10:
                raise OSError(errno.ELOOP, "symlink")
            if path == "private" and dir_fd == 10:
                return 20
            if path == "var" and dir_fd == 20:
                return 30
            raise AssertionError(f"unexpected open({path!r}, dir_fd={dir_fd!r})")

        def fake_fstat(fd: int):
            if fd in (10, 20, 30):
                uid = 501 if fail_uid and fd == 30 else 0
                return FakeStat(stat.S_IFDIR | 0o755, uid)
            return real_fstat(fd)

        return fake_open, fake_fstat

    monkeypatch.setattr(ade_fork_guard.os, "lstat", lambda p, dir_fd=None: FakeStat(stat.S_IFLNK | 0o777, 0))
    monkeypatch.setattr(ade_fork_guard.os, "readlink", lambda p, dir_fd=None: "private/var")
    monkeypatch.setattr(ade_fork_guard.os, "close", fake_close)

    fake_open, fake_fstat = make_open(fail_uid=False)
    monkeypatch.setattr(ade_fork_guard.os, "open", fake_open)
    monkeypatch.setattr(ade_fork_guard.os, "fstat", fake_fstat)
    assert ade_fork_guard._open_dir_step(10, "var", 0, "forks.toml") == 30
    assert closed == [20]

    # Non-root /private/var rejected and both descriptors closed.
    closed.clear()
    fake_open, fake_fstat = make_open(fail_uid=True)
    monkeypatch.setattr(ade_fork_guard.os, "open", fake_open)
    monkeypatch.setattr(ade_fork_guard.os, "fstat", fake_fstat)
    with pytest.raises(ValueError, match="non-root"):
        ade_fork_guard._open_dir_step(10, "var", 0, "forks.toml")
    assert set(closed) == {20, 30}

    # Unexpected symlink target rejected.
    monkeypatch.setattr(ade_fork_guard.os, "readlink", lambda p, dir_fd=None: "other/var")
    with pytest.raises(ValueError, match="symlinked"):
        ade_fork_guard._open_dir_step(10, "var", 0, "forks.toml")

    # Non-darwin rejects even root-owned alias.
    monkeypatch.setattr(ade_fork_guard.sys, "platform", "linux")
    monkeypatch.setattr(ade_fork_guard.os, "readlink", lambda p, dir_fd=None: "private/var")
    with pytest.raises(ValueError, match="symlink"):
        ade_fork_guard._open_dir_step(10, "var", 0, "forks.toml")


@pytest.mark.parametrize(
    "raw_bytes",
    [
        b"\xff\xfeinvalid",
        b"schema_version = 1\x00\n",
        b"schema_version = [unclosed",
        b"schema_version = 1\nschema_version = 1\n",
        b"schema_version = true\n",
        b"schema_version = 2\n",
        b'schema_version = "1"\n',
        b"schema_version = 1\ncomponent = {}\n",
        b'schema_version = 1\ncomponent = ["bad"]\n',
        b"schema_version = 1\n[[component]]\nid = 123\n",
        b'schema_version = 1\n[[component]]\nid = "ok"\ncatalog_ids = "bad"\n',
        b'schema_version = 1\n[[component]]\nid = "ok"\ncatalog_ids = [true]\n',
        b'schema_version = 1\n[[component]]\nid = "ok"\nfork = 42\n',
        b'schema_version = 1\n[[component]]\nid = "ok"\nupstream = "https://github.com/a/b\\u202e"\n',
        b'schema_version = 1\n[[component]]\nid = "ok"\nnpm_packages = ["bad\\u001b"]\n',
        b"schema_version = 1\nval = nan\n",
    ],
)
def test_load_fork_catalog_rejects_invalid_toml_and_schema(tmp_path: Path, raw_bytes: bytes) -> None:
    forks = tmp_path / "forks.toml"
    forks.write_bytes(raw_bytes)
    with pytest.raises(ValueError):
        ade_fork_guard.load_fork_catalog(forks)


def test_parse_toml_bounded_rejects_recursion_depth_nodes_and_surrogates(monkeypatch) -> None:
    def raise_recursion(_text: str):
        raise RecursionError("too deep")

    monkeypatch.setattr(ade_fork_guard.tomllib, "loads", raise_recursion)
    with pytest.raises(ValueError, match="invalid TOML"):
        ade_fork_guard._parse_toml_bounded(b"a = 1\n", "forks.toml")

    nested: dict = {}
    cur = nested
    for _ in range(ade_fork_guard._MAX_TOML_DEPTH + 2):
        nxt: dict = {}
        cur["k"] = nxt
        cur = nxt
    monkeypatch.setattr(ade_fork_guard.tomllib, "loads", lambda _t: nested)
    with pytest.raises(ValueError, match="depth limit"):
        ade_fork_guard._parse_toml_bounded(b"a = 1\n", "forks.toml")

    monkeypatch.setattr(ade_fork_guard.tomllib, "loads", lambda _t: {"k": [1] * (ade_fork_guard._MAX_TOML_NODES + 1)})
    with pytest.raises(ValueError, match="node limit"):
        ade_fork_guard._parse_toml_bounded(b"a = 1\n", "forks.toml")

    monkeypatch.setattr(ade_fork_guard.tomllib, "loads", lambda _t: {"k": "bad\ud800"})
    with pytest.raises(ValueError, match="invalid string character"):
        ade_fork_guard._parse_toml_bounded(b"a = 1\n", "forks.toml")


def test_load_paseo_protected_ids_validates_manifest(monkeypatch) -> None:
    import ade_paseo_plugins

    ids = ade_fork_guard.load_paseo_protected_ids()
    assert "pr-radar" in ids
    assert "ade-claim" in ids

    monkeypatch.setattr(ade_paseo_plugins, "load_manifest", lambda _raw: "not-a-list")
    with pytest.raises(ValueError, match="list"):
        ade_fork_guard.load_paseo_protected_ids()

    monkeypatch.setattr(ade_paseo_plugins, "load_manifest", lambda _raw: [{"id": "x", "kind": "ade", "fork": "yes"}])
    with pytest.raises(ValueError, match="invalid kind or fork"):
        ade_fork_guard.load_paseo_protected_ids()


def test_input_validation_across_all_predicates() -> None:
    cat = ade_fork_guard.load_fork_catalog(FORKS_TOML)
    bad_inputs = [
        None,
        True,
        False,
        123,
        ["x"],
        {"x": 1},
        "bad\x00val",
        "bad\x1b[31mval",
        "bad\u200bval",
        "bad\u202eval",
        "bad\ud800val",
        "bad\u2028val",
        "bad\u2029val",
        "a" * 5000,
    ]

    for val in bad_inputs:
        assert ade_fork_guard.normalize_github_slug(val) is None
        assert ade_fork_guard.is_local_source(val) is False
        assert ade_fork_guard._npm_pkg_name(val) == ""
        assert ade_fork_guard.is_pi_goal_source(val) is False

        prot, reason = ade_fork_guard.is_protected_app(val, cat)
        assert prot is True and reason and "\x1b" not in reason and "\x00" not in reason

        fg, reason = ade_fork_guard.is_fork_git_source(val, cat)
        assert fg is True and reason

        fpi, reason = ade_fork_guard.is_fork_pi_extension(val, cat)
        assert fpi is True and reason and "\x1b" not in reason and "\x00" not in reason

        fcm, reason = ade_fork_guard.is_fork_claude_marketplace(val, {}, cat)
        assert fcm is True and reason

        fcp, reason = ade_fork_guard.is_fork_claude_plugin(val, set(), cat)
        assert fcp is True and reason

    # Extra URL edge cases in normalize_github_slug and URL-cred scrubbing in unparseable npm reasons.
    assert ade_fork_guard.normalize_github_slug("https://github.com/[::1") is None
    assert ade_fork_guard.normalize_github_slug("https://github.com/../etc") is None
    assert ade_fork_guard.normalize_github_slug("git@github.com:../evil.git") is None
    assert ade_fork_guard.normalize_github_slug("https://github.com./FRDMInc/Paseo.git") == "frdminc/paseo"
    assert ade_fork_guard.is_fork_git_source("", cat) == (False, "")

    is_fork, reason = ade_fork_guard.is_fork_pi_extension("npm:https://user:pa/ss@example.com/pkg.tgz", cat)
    assert is_fork is True
    assert "pa/ss" not in reason
    assert "[REDACTED]@example.com/pkg.tgz" in reason

    # is_fork_paseo_plugin fails closed on malformed containers and inspects installation identity.
    for bad_plugin in (
        None,
        "bad",
        True,
        {"id": 123},
        {"id": "ok\x00"},
        {"id": "ok", "outcome": 99},
        {"id": "ok", "current": "not-dict"},
        {"id": "ok", "current": {"identity": "not-dict"}},
        {"id": "ok", "current": {"identity": {"kind": 123}}},
        {"id": "ok", "current": {"identity": {"remote": 123}}},
        {"id": "ok", "current": {"identity": {"registry": "bad"}}},
        {"id": "ok", "current": {"identity": {"registry": {"id": "../evil"}}}},
        {"id": "ok", "remote": 123},
        {
            "id": "benign",
            "current": {"identity": {"kind": "git", "remote": "https://github.com/other/repo.git"}},
            "installation": {"identity": {"kind": "directory", "path": "plugins/local"}},
        },
    ):
        assert ade_fork_guard.is_fork_paseo_plugin(bad_plugin, cat, frozenset())[0] is True

    # is_fork_claude_marketplace fails closed on non-dict meta / malformed source / empty name.
    for bad_name, bad_meta in (
        ("", {}),
        ("ok", None),
        ("ok", []),
        ("ok", "str"),
        ("ok", {"source": "directory"}),
        ("ok", {"source": {"source": 123}}),
        ("ok", {"source": {"repo": 123}}),
        ("ok", {"source": {"url": "bad\x1b[31m"}}),
    ):
        assert ade_fork_guard.is_fork_claude_marketplace(bad_name, bad_meta, cat)[0] is True

    # is_fork_claude_plugin rejects non-set marketplaces and multi-@ IDs, handles case.
    assert ade_fork_guard.is_fork_claude_plugin("foo@bar", ["bar"], cat)[0] is True
    assert ade_fork_guard.is_fork_claude_plugin("foo@bar@local", set(), cat)[0] is True
    assert ade_fork_guard.is_fork_claude_plugin("foo@Custom", {"custom"}, cat)[0] is True
