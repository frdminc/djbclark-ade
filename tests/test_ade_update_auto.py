"""S4 ade-update --auto: observe-only exit 5, or --apply-checkout for this repo."""
from __future__ import annotations

import importlib.machinery
import json
import os
import subprocess
import sys
import time
import types
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
AUTO = REPO / "bin" / "ade-update-auto"
UPDATE = REPO / "bin" / "ade-update"


def _load_auto():
    loader = importlib.machinery.SourceFileLoader("ade_update_auto", str(AUTO))
    mod = types.ModuleType(loader.name)
    loader.exec_module(mod)
    return mod


def test_observe_then_not_implemented(tmp_path):
    mod = _load_auto()
    calls: list[list[str]] = []

    def fake_run(argv, **kwargs):
        calls.append([str(a) for a in argv])
        if "ade-update" in str(argv[0]):
            assert "--check" in argv
            return subprocess.CompletedProcess(argv, 0, stdout="ok\n", stderr="")
        if "ade-install" in str(argv[0]):
            assert "keys" in argv
            return subprocess.CompletedProcess(argv, 0, stdout="keys ok\n", stderr="")
        raise AssertionError(argv)

    update_bin = tmp_path / "ade-update"
    install_bin = tmp_path / "ade-install"
    update_bin.write_text("#!/bin/true\n")
    install_bin.write_text("#!/bin/true\n")
    rc = mod.run_auto(
        repo=tmp_path,
        as_json=True,
        run=fake_run,
        update_bin=update_bin,
        install_bin=install_bin,
    )
    assert rc == mod.EXIT_NOT_IMPLEMENTED
    assert any("--check" in c for c in calls)
    assert any("keys" in c for c in calls)
    assert not any(
        "ade-update" in c[0] and "--check" not in c for c in calls
    )


def test_apply_checkout_current_skips_apply(tmp_path):
    mod = _load_auto()
    calls: list[list[str]] = []

    def fake_run(argv, **kwargs):
        calls.append([str(a) for a in argv])
        if "ade-update" in str(argv[0]):
            assert "--check" in argv
            return subprocess.CompletedProcess(argv, 0, stdout="current\n", stderr="")
        if "ade-install" in str(argv[0]):
            return subprocess.CompletedProcess(argv, 0, stdout="keys ok\n", stderr="")
        raise AssertionError(argv)

    update_bin = tmp_path / "ade-update"
    install_bin = tmp_path / "ade-install"
    update_bin.write_text("#!/bin/true\n")
    install_bin.write_text("#!/bin/true\n")
    rc = mod.run_auto(
        repo=tmp_path,
        as_json=False,
        apply_checkout=True,
        run=fake_run,
        update_bin=update_bin,
        install_bin=install_bin,
    )
    assert rc == mod.EXIT_OK
    assert sum(1 for c in calls if "ade-update" in c[0]) == 1  # check only


def test_apply_checkout_behind_runs_bare_update(tmp_path):
    mod = _load_auto()
    calls: list[list[str]] = []

    def fake_run(argv, **kwargs):
        calls.append([str(a) for a in argv])
        if "ade-update" in str(argv[0]):
            if "--check" in argv:
                return subprocess.CompletedProcess(argv, 10, stdout="behind\n", stderr="")
            # bare apply
            assert "--check" not in argv
            assert "--auto" not in argv
            return subprocess.CompletedProcess(argv, 0, stdout="applied\n", stderr="")
        if "ade-install" in str(argv[0]):
            return subprocess.CompletedProcess(argv, 0, stdout="keys ok\n", stderr="")
        raise AssertionError(argv)

    update_bin = tmp_path / "ade-update"
    install_bin = tmp_path / "ade-install"
    update_bin.write_text("#!/bin/true\n")
    install_bin.write_text("#!/bin/true\n")
    rc = mod.run_auto(
        repo=tmp_path,
        apply_checkout=True,
        run=fake_run,
        update_bin=update_bin,
        install_bin=install_bin,
    )
    assert rc == mod.EXIT_OK
    update_calls = [c for c in calls if "ade-update" in c[0]]
    assert len(update_calls) == 2
    assert "--check" in update_calls[0]
    assert "--check" not in update_calls[1]


def test_env_apply_opt_in(tmp_path, monkeypatch):
    mod = _load_auto()
    monkeypatch.setenv("ADE_UPDATE_AUTO_APPLY", "1")
    assert mod._env_apply() is True
    calls: list[list[str]] = []

    def fake_run(argv, **kwargs):
        calls.append([str(a) for a in argv])
        if "ade-update" in str(argv[0]):
            if "--check" in argv:
                return subprocess.CompletedProcess(argv, 10, stdout="behind\n", stderr="")
            return subprocess.CompletedProcess(argv, 0, stdout="applied\n", stderr="")
        if "ade-install" in str(argv[0]):
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        raise AssertionError(argv)

    update_bin = tmp_path / "ade-update"
    install_bin = tmp_path / "ade-install"
    update_bin.write_text("#!/bin/true\n")
    install_bin.write_text("#!/bin/true\n")
    rc = mod.run_auto(
        repo=tmp_path,
        apply_checkout=mod._env_apply(),
        run=fake_run,
        update_bin=update_bin,
        install_bin=install_bin,
    )
    assert rc == mod.EXIT_OK
    assert any("ade-update" in c[0] and "--check" not in c for c in calls)


def test_ade_update_auto_flag_dispatches_and_refuses_with_check():
    r = subprocess.run(
        [sys.executable, str(UPDATE), "--auto", "--check", "--repo", str(REPO)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert r.returncode == 2
    assert "mutually exclusive" in (r.stderr or "")


def test_ade_update_apply_checkout_requires_auto():
    r = subprocess.run(
        [sys.executable, str(UPDATE), "--apply-checkout", "--repo", str(REPO)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert r.returncode == 2
    assert "--apply-checkout requires --auto" in (r.stderr or "")


def test_inventory_row_still_planned():
    sys.path.insert(0, str(REPO / "bin"))
    import ade_install as ai  # noqa: E402

    catalog = ai.load_catalog(root=REPO)
    by_name = {j["name"]: j for j in catalog.jobs}
    row = by_name["update-auto"]
    assert "plist pending" in (row.get("schedule") or "")
    assert row.get("plist") in (None, "")
    assert "apply-checkout" in (row.get("notes") or "") or "stub" in (row.get("notes") or "").lower()


# --- S4 scheduled apply (options 2-3, operator ruling 2026-11-12) ---


def _bins(tmp_path):
    update_bin = tmp_path / "ade-update"
    install_bin = tmp_path / "ade-install"
    update_bin.write_text("#!/bin/true\n")
    install_bin.write_text("#!/bin/true\n")
    return update_bin, install_bin


def _auto_run_factory(check_rc=0):
    """Fake run: ade-update --check returns check_rc; bare update and deps succeed."""
    calls: list[list[str]] = []

    def fake_run(argv, **kwargs):
        calls.append([str(a) for a in argv])
        if "ade-update" in str(argv[0]):
            if "--check" in argv:
                return subprocess.CompletedProcess(argv, check_rc, stdout="behind\n", stderr="")
            assert "--check" not in argv
            return subprocess.CompletedProcess(argv, 0, stdout="applied\n", stderr="")
        if "ade-install" in str(argv[0]):
            if "keys" in argv:
                return subprocess.CompletedProcess(argv, 0, stdout="keys ok\n", stderr="")
            assert "update" in argv and "--yes" in argv
            return subprocess.CompletedProcess(
                argv, 0, stdout=json.dumps({"mode": "apply", "exit": 0, "doctor": {"after_fail": []}}), stderr="",
            )
        raise AssertionError(argv)

    return fake_run, calls


def test_apply_full_busy_fleet_defers_durably(tmp_path):
    mod = _load_auto()
    update_bin, install_bin = _bins(tmp_path)
    fake_run, calls = _auto_run_factory()
    state = tmp_path / "state" / "update-auto.json"
    pings: list[str] = []
    rc = mod.run_auto(
        repo=tmp_path,
        as_json=False,
        apply_full=True,
        run=fake_run,
        update_bin=update_bin,
        install_bin=install_bin,
        paseo_ls=lambda: ([{"id": "a1", "short": "a1", "name": "W2 fixer", "status": "running"}], None),
        ping_fn=pings.append,
        state_path=state,
    )
    assert rc == mod.EXIT_DEFERRED
    # no writes happened: no bare update, no dependency update
    assert not any("ade-update" in c[0] and "--check" not in c for c in calls)
    assert not any("--yes" in c for c in calls)
    assert pings == []  # deferral is normal operation, not a failure
    saved = json.loads(state.read_text())
    assert saved["status"] == "deferred"
    assert "mid-turn" in saved["reason"]
    assert saved["behind"] is False


def test_apply_full_unknown_fleet_defers(tmp_path):
    mod = _load_auto()
    update_bin, install_bin = _bins(tmp_path)
    fake_run, calls = _auto_run_factory()
    state = tmp_path / "state" / "update-auto.json"
    rc = mod.run_auto(
        repo=tmp_path,
        apply_full=True,
        run=fake_run,
        update_bin=update_bin,
        install_bin=install_bin,
        paseo_ls=lambda: (None, "no `paseo` on PATH"),
        ping_fn=lambda msg: None,
        state_path=state,
    )
    assert rc == mod.EXIT_DEFERRED
    saved = json.loads(state.read_text())
    assert saved["status"] == "deferred"
    assert "fleet-unknown" in saved["reason"]


def test_apply_full_idle_applies_checkout_and_deps(tmp_path):
    mod = _load_auto()
    update_bin, install_bin = _bins(tmp_path)
    fake_run, calls = _auto_run_factory(check_rc=10)
    state = tmp_path / "state" / "update-auto.json"
    pings: list[str] = []
    rc = mod.run_auto(
        repo=tmp_path,
        apply_full=True,
        run=fake_run,
        update_bin=update_bin,
        install_bin=install_bin,
        paseo_ls=lambda: ([], None),
        ping_fn=pings.append,
        state_path=state,
    )
    assert rc == mod.EXIT_OK
    assert any("ade-update" in c[0] and "--check" not in c for c in calls)
    deps_calls = [c for c in calls if "ade-install" in c[0] and "--yes" in c]
    assert deps_calls == [[str(install_bin), "update", "--root", str(tmp_path), "--yes", "--json"]]
    assert pings == []
    saved = json.loads(state.read_text())
    assert saved["status"] == "applied"


def test_apply_full_deps_failure_pings_once_and_records(tmp_path):
    mod = _load_auto()
    update_bin, install_bin = _bins(tmp_path)
    calls: list[list[str]] = []

    def fake_run(argv, **kwargs):
        calls.append([str(a) for a in argv])
        if "ade-update" in str(argv[0]):
            return subprocess.CompletedProcess(argv, 0, stdout="current\n", stderr="")
        if "keys" in argv:
            return subprocess.CompletedProcess(argv, 0, stdout="keys ok\n", stderr="")
        # dependency update fails after its internal doctor retry
        return subprocess.CompletedProcess(
            argv, 1, stdout=json.dumps({"mode": "apply", "exit": 1, "doctor": {"after_fail": ["pi"]}}), stderr="",
        )

    state = tmp_path / "state" / "update-auto.json"
    pings: list[str] = []
    rc = mod.run_auto(
        repo=tmp_path,
        apply_full=True,
        run=fake_run,
        update_bin=update_bin,
        install_bin=install_bin,
        paseo_ls=lambda: ([], None),
        ping_fn=pings.append,
        state_path=state,
    )
    assert rc == 1
    assert len(pings) == 1  # one ping per failure event
    assert "FAILED" in pings[0]
    saved = json.loads(state.read_text())
    assert saved["status"] == "failed"
    assert "ade-install update failed" in saved["detail"]


def test_apply_full_checkout_failure_pings_and_skips_deps(tmp_path):
    mod = _load_auto()
    update_bin, install_bin = _bins(tmp_path)
    calls: list[list[str]] = []

    def fake_run(argv, **kwargs):
        calls.append([str(a) for a in argv])
        if "ade-update" in str(argv[0]):
            if "--check" in argv:
                return subprocess.CompletedProcess(argv, 10, stdout="behind\n", stderr="")
            return subprocess.CompletedProcess(argv, 3, stdout="", stderr="git conflict")
        if "keys" in argv:
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        raise AssertionError(argv)

    state = tmp_path / "state" / "update-auto.json"
    pings: list[str] = []
    rc = mod.run_auto(
        repo=tmp_path,
        apply_full=True,
        run=fake_run,
        update_bin=update_bin,
        install_bin=install_bin,
        paseo_ls=lambda: ([], None),
        ping_fn=pings.append,
        state_path=state,
    )
    assert rc == 3
    assert len(pings) == 1
    assert not any("--yes" in c for c in calls)  # deps never ran
    saved = json.loads(state.read_text())
    assert saved["status"] == "failed"


def test_apply_full_intent_recorded_before_apply(tmp_path):
    mod = _load_auto()
    update_bin, install_bin = _bins(tmp_path)
    fake_run, _calls = _auto_run_factory(check_rc=10)
    state = tmp_path / "state" / "update-auto.json"
    seen: list[str] = []

    real_run = fake_run

    def spy_run(argv, **kwargs):
        if any("--yes" in str(a) for a in argv):
            saved = json.loads(state.read_text())
            seen.append(saved["status"])  # record state when the first dependency write begins
        return real_run(argv, **kwargs)

    rc = mod.run_auto(
        repo=tmp_path,
        apply_full=True,
        run=spy_run,
        update_bin=update_bin,
        install_bin=install_bin,
        paseo_ls=lambda: ([], None),
        ping_fn=lambda msg: None,
        state_path=state,
    )
    assert rc == mod.EXIT_OK
    assert seen == ["applying"]  # pending intent was durable before the write


def test_apply_checkout_stays_checkout_only(tmp_path):
    mod = _load_auto()
    update_bin, install_bin = _bins(tmp_path)
    fake_run, calls = _auto_run_factory(check_rc=10)
    state = tmp_path / "state" / "update-auto.json"
    rc = mod.run_auto(
        repo=tmp_path,
        apply_checkout=True,
        run=fake_run,
        update_bin=update_bin,
        install_bin=install_bin,
        state_path=state,
    )
    assert rc == mod.EXIT_OK
    assert not any("--yes" in c for c in calls)  # option 1: no dependency updates
    assert not state.exists()  # option 1 writes no auto state


def test_apply_flag_via_ade_update_requires_auto():
    r = subprocess.run(
        [sys.executable, str(UPDATE), "--apply", "--repo", str(REPO)],
        capture_output=True, text=True, check=False,
    )
    assert r.returncode == 2
    assert "--apply requires --auto" in (r.stderr or "")


def test_inventory_row_documents_apply():
    sys.path.insert(0, str(REPO / "bin"))
    import ade_install as ai  # noqa: E402

    catalog = ai.load_catalog(root=REPO)
    row = {j["name"]: j for j in catalog.jobs}["update-auto"]
    assert "plist pending" in (row.get("schedule") or "")
    assert row.get("plist") in (None, "")
    assert "--apply" in (row.get("notes") or "")
    assert "mid-turn" in (row.get("notes") or "")


def test_apply_full_check_timeout_pings_and_records(tmp_path):
    mod = _load_auto()
    update_bin, install_bin = _bins(tmp_path)
    state = tmp_path / "state" / "update-auto.json"
    pings: list[str] = []

    def fake_run(argv, **kwargs):
        if "ade-update" in str(argv[0]) and "--check" in argv:
            raise subprocess.TimeoutExpired(argv, 1)
        raise AssertionError(argv)

    rc = mod.run_auto(
        repo=tmp_path,
        apply_full=True,
        run=fake_run,
        update_bin=update_bin,
        install_bin=install_bin,
        paseo_ls=lambda: ([], None),
        ping_fn=pings.append,
        state_path=state,
    )
    assert rc == mod.EXIT_ERROR
    assert len(pings) == 1
    assert "FAILED" in pings[0]
    saved = json.loads(state.read_text())
    assert saved["status"] == "failed"
    assert "timed out" in saved["detail"]


def test_observe_only_check_timeout_does_not_ping(tmp_path):
    mod = _load_auto()
    update_bin, install_bin = _bins(tmp_path)
    state = tmp_path / "state" / "update-auto.json"
    pings: list[str] = []

    def fake_run(argv, **kwargs):
        if "ade-update" in str(argv[0]) and "--check" in argv:
            raise subprocess.TimeoutExpired(argv, 1)
        raise AssertionError(argv)

    rc = mod.run_auto(
        repo=tmp_path,
        run=fake_run,
        update_bin=update_bin,
        install_bin=install_bin,
        ping_fn=pings.append,
        state_path=state,
    )
    assert rc == mod.EXIT_ERROR
    assert pings == []
    assert not state.exists()


# --- F2: --inventory --json & load_watch_fleet ade_update beacon block ---


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(cwd), *args],
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _init_git_repo(path: Path, remote_bare: Path | None = None) -> str:
    path.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", str(path)], check=True, capture_output=True)
    _git(path, "config", "user.email", "test@example.com")
    _git(path, "config", "user.name", "Test User")
    (path / "README.md").write_text("hello\n", encoding="utf-8")
    _git(path, "add", "README.md")
    _git(path, "commit", "-m", "init")
    if remote_bare is not None:
        _git(path, "remote", "add", "origin", str(remote_bare))
        _git(path, "push", "-u", "origin", "HEAD")
    return _git(path, "rev-parse", "HEAD")


def _write_exec(path: Path, body: str) -> Path:
    path.write_text(body, encoding="utf-8")
    path.chmod(0o700)
    return path


def test_inventory_json_collects_all_sections_and_writes_0600_state(tmp_path: Path):
    import os
    import stat

    # Real local git checkouts (offline bare remotes, zero network)
    bare_ade = tmp_path / "ade-remote.git"
    subprocess.run(["git", "init", "--bare", str(bare_ade)], check=True, capture_output=True)
    ade_repo = tmp_path / "djbclark-ade"
    ade_sha = _init_git_repo(ade_repo, bare_ade)

    ops_dir = tmp_path / "ops"
    bare_pub = tmp_path / "pub-remote.git"
    subprocess.run(["git", "init", "--bare", str(bare_pub)], check=True, capture_output=True)
    pub_repo = ops_dir / "site-public-djbclark"
    pub_sha = _init_git_repo(pub_repo, bare_pub)

    priv_repo = ops_dir / "site-private-djbclark"
    priv_sha = _init_git_repo(priv_repo)  # no upstream

    calls_log = tmp_path / "calls.jsonl"
    fake_update = _write_exec(
        tmp_path / "fake-ade-update",
        f"""#!{sys.executable}
import json, sys
with open({str(calls_log)!r}, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(["ade-update", *sys.argv[1:]]) + "\\n")
assert "--check" in sys.argv and "--json" in sys.argv
print(json.dumps({{"repo_state": "current", "behind": 0, "ahead": 0, "blocked_by": [], "head_before": {ade_sha!r}, "upstream_head": {ade_sha!r}}}))
""",
    )
    fake_sched = _write_exec(
        tmp_path / "fake-ade-sched",
        f"""#!{sys.executable}
import json, sys
with open({str(calls_log)!r}, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(["ade-sched", *sys.argv[1:]]) + "\\n")
assert sys.argv[1] == "diff" and "--json" in sys.argv
print(json.dumps({{"ok": True, "backend": "systemd", "live": [{{"id": "j1"}}], "drift": []}}))
""",
    )
    fake_install = _write_exec(
        tmp_path / "fake-ade-install",
        f"""#!{sys.executable}
import json, sys
with open({str(calls_log)!r}, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(["ade-install", *sys.argv[1:]]) + "\\n")
assert sys.argv[1] == "doctor" and "--json" in sys.argv
print(json.dumps({{"ok": True, "observations": [{{"id": "claude", "status": "ok"}}]}}))
""",
    )
    fake_paseo = _write_exec(
        tmp_path / "fake-paseo",
        f"""#!{sys.executable}
import json, os, sys
assert "PASEO_AGENT_ID" not in os.environ
with open({str(calls_log)!r}, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(["paseo", *sys.argv[1:]]) + "\\n")
if sys.argv[1:3] == ["daemon", "status"]:
    print(json.dumps({{"serverId": "srv_TEST1", "daemonVersion": "0.21.1", "forkBuild": "djbclark fork 13"}}))
elif sys.argv[1:3] == ["plugin", "ls"]:
    print(json.dumps([{{"name": "ade-claim", "enabled": True}}, {{"name": "disabled-one", "enabled": False}}]))
else:
    sys.exit(2)
""",
    )

    def _ver_bin(name: str, output: str) -> Path:
        return _write_exec(
            tmp_path / f"fake-{name}",
            f"""#!{sys.executable}
import json, sys
with open({str(calls_log)!r}, "a", encoding="utf-8") as fh:
    fh.write(json.dumps([{name!r}, *sys.argv[1:]]) + "\\n")
assert sys.argv[1:] == ["--version"], sys.argv
print({output!r})
""",
        )

    # Privileged components: a Homebrew-keg-shaped path (version from the path) and a bare
    # script (version unknown). Both record any execution; inventory must run neither.
    keg_dir = tmp_path / "Cellar" / "sudo-secretspec" / "0.21.1-sudo.15" / "bin"
    keg_dir.mkdir(parents=True)
    priv_secretspec = _write_exec(
        keg_dir / "sudo-secretspec",
        f"""#!{sys.executable}
import json, sys
with open({str(calls_log)!r}, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(["sudo-secretspec", *sys.argv[1:]]) + "\\n")
""",
    )
    priv_ask = _write_exec(
        tmp_path / "fake-sudo-ask",
        f"""#!{sys.executable}
import json, sys
with open({str(calls_log)!r}, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(["sudo-ask", *sys.argv[1:]]) + "\\n")
""",
    )

    hold_file = tmp_path / "update-auto.hold"
    hold_file.write_text("paused for kernel check\nsecond line ignored\n", encoding="utf-8")
    os.chmod(hold_file, 0o600)
    state_path = tmp_path / "state" / "update-auto.json"

    env = dict(os.environ)
    env.update({
        "PASEO_AGENT_ID": "should-be-stripped",
        "LW_HOST_NAME": "vps-hub",
        "ADE_UPDATE_AUTO_APPLY": "1",  # explicit --inventory must remain strictly read-only
        "ADE_UPDATE_CANONICAL_REPO": str(ade_repo),
        "ADE_UPDATE_BIN": str(fake_update),
        "ADE_SCHED_BIN": str(fake_sched),
        "ADE_INSTALL_BIN": str(fake_install),
        "PASEO_CLI": str(fake_paseo),
        "ADE_SYSTEMCTL_BIN": str(tmp_path / "no-systemctl"),
        "ADE_UPDATE_TOOL_CLAUDE_BIN": str(_ver_bin("claude", "2.1.345 (Claude Code)")),
        "ADE_UPDATE_TOOL_CODEX_BIN": str(_ver_bin("codex", "codex-cli 0.176.0")),
        "ADE_UPDATE_TOOL_AIUSE_BIN": str(_ver_bin("aiuse", "aiuse 5.11.0")),
        "ADE_UPDATE_TOOL_SUDO_SECRETSPEC_BIN": str(priv_secretspec),
        "ADE_UPDATE_TOOL_SUDO_ASK_BIN": str(priv_ask),
        "ADE_UPDATE_TOOL_PI_BIN": str(tmp_path / "missing-pi"),
        "ADE_UPDATE_TOOL_AGY_BIN": str(tmp_path / "missing-agy"),
        "ADE_UPDATE_TOOL_GRAFT_BIN": str(tmp_path / "missing-graft"),
        "ADE_UPDATE_TOOL_CSWAP_BIN": str(tmp_path / "missing-cswap"),
        "ADE_UPDATE_TOOL_JUST_BIN": str(tmp_path / "missing-just"),
        "ADE_UPDATE_TOOL_HERMES_BIN": str(tmp_path / "missing-hermes"),
    })

    r = subprocess.run(
        [
            sys.executable, str(AUTO),
            "--inventory", "--json",
            "--repo", str(ade_repo),
            "--ops-dir", str(ops_dir),
            "--hold-file", str(hold_file),
            "--state-path", str(state_path),
        ],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
        check=False,
    )
    assert r.returncode == 0, r.stderr
    inv = json.loads(r.stdout)
    assert inv["stage"] == "observe"
    assert inv["read_only"] is True
    assert inv["host"] == "vps-hub"
    assert inv["ade_head"] == ade_sha
    assert inv["ops_heads"] == {
        "site-public-djbclark": pub_sha,
        "site-private-djbclark": priv_sha,
    }
    assert inv["ops_checkouts"]["stayturgid"]["state"] == "missing"
    assert inv["jobs"]["ok"] is True
    assert inv["doctor"]["ok"] is True
    assert inv["paseo"]["version"] == "0.21.1"
    assert inv["paseo"]["fork_build"] == "djbclark fork 13"
    assert inv["paseo"]["plugins"] == ["ade-claim"]
    assert inv["tools"]["claude"] == "2.1.345"
    assert inv["tools"]["codex"] == "0.176.0"
    assert inv["tools"]["aiuse"] == "5.11.0"
    assert inv["tools"]["pi"] is None
    assert inv["privileged"]["sudo-secretspec"]["version"] == "0.21.1-sudo.15"
    assert inv["privileged"]["sudo-secretspec"]["pin_ok"] is None
    assert inv["privileged"]["sudo-secretspec"]["path"] == str(priv_secretspec.resolve())
    # sudo-ask has no version in its path: `unknown`, with path + short content hash + mtime
    ask_row = inv["privileged"]["sudo-ask"]
    assert ask_row["version"] == "unknown"
    assert ask_row["path"] == str(priv_ask.resolve())
    assert len(ask_row["sha256"]) == 16 and ask_row["mtime"].endswith("Z")
    assert inv["hold"] == "paused for kernel check"
    assert inv["last_run"]["outcome"] == "inventory"
    assert inv["state_written"] is True

    # Atomic state file exists with strict 0600 permissions
    st = state_path.stat()
    assert stat.S_IMODE(st.st_mode) == 0o600
    saved = json.loads(state_path.read_text(encoding="utf-8"))
    assert saved["ade_update"]["ade_head"] == ade_sha
    assert saved["ade_update"]["ops_heads"]["site-public-djbclark"] == pub_sha
    assert len(json.dumps(saved["ade_update"], sort_keys=True).encode("utf-8")) < 2048

    # Verify strictly read-only: no reconcile, no update apply, no sudo-secretspec secret reads
    calls = [json.loads(line) for line in calls_log.read_text(encoding="utf-8").splitlines()]
    assert not any(c[0] == "ade-sched" and "reconcile" in c for c in calls)
    assert not any(c[0] == "ade-install" and "update" in c for c in calls)
    # Order 12 / finding 1: neither privileged binary is EVER executed (sudo-ask has no
    # --version: any other argument opens a Touch ID approval dialog).
    assert not any(c[0] in ("sudo-secretspec", "sudo-ask") for c in calls)


def test_inventory_preserves_prior_apply_last_run_and_supports_no_write_state(tmp_path: Path):
    mod = _load_auto()
    state_path = tmp_path / "state" / "update-auto.json"
    state_path.parent.mkdir(parents=True, mode=0o700)
    prev_sha = "1234567890abcdef1234567890abcdef12345678"
    state_path.write_text(
        json.dumps({
            "updated_at": "2026-12-18T05:15:00Z",
            "status": "applied",
            "last_run": {
                "ts": "2026-12-18T05:15:00Z",
                "outcome": "applied",
                "target_commit": prev_sha,
            },
        }),
        encoding="utf-8",
    )
    state_path.chmod(0o600)

    def fake_run(argv, **kwargs):
        return subprocess.CompletedProcess(argv, 1, stdout="", stderr="unavailable")

    # --no-write-state does not overwrite existing file
    rc = mod.run_inventory(
        repo=tmp_path,
        as_json=True,
        write_state=False,
        state_path=state_path,
        run=fake_run,
        ops_dir=tmp_path / "no-ops",
        hold_file=tmp_path / "no-hold",
        store_path_check=lambda: True,
    )
    assert rc == 0
    still = json.loads(state_path.read_text(encoding="utf-8"))
    assert "before" not in still

    # With write_state=True, preserves prior apply last_run
    rc2 = mod.run_inventory(
        repo=tmp_path,
        as_json=False,
        write_state=True,
        state_path=state_path,
        run=fake_run,
        ops_dir=tmp_path / "no-ops",
        hold_file=tmp_path / "no-hold",
        store_path_check=lambda: True,
    )
    assert rc2 == 0
    updated = json.loads(state_path.read_text(encoding="utf-8"))
    assert updated["last_run"] == {
        "ts": "2026-12-18T05:15:00Z",
        "outcome": "applied",
        "target_commit": prev_sha,
    }
    assert updated["ade_update"]["last_run"]["outcome"] == "applied"
    assert updated["ade_update"]["paseo"]["running_store_path_matches"] is True


def test_inventory_mutually_exclusive_with_apply_flags(tmp_path: Path):
    for flag in ("--apply", "--apply-checkout"):
        r = subprocess.run(
            [sys.executable, str(AUTO), "--inventory", flag, "--repo", str(tmp_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert r.returncode == 2
        assert "mutually exclusive" in (r.stderr or "")


def test_beacon_ade_update_block_under_2kib_secret_free_and_zero_probes(tmp_path: Path, monkeypatch):
    sys.path.insert(0, str(REPO / "bin"))
    import load_watch_fleet as lwf  # noqa: E402

    # 1. Zero-probe guarantee: reading update-auto.json and building beacon never spawns subprocesses.
    state_dir = tmp_path / ".local" / "state" / "djbclark-ade"
    state_dir.mkdir(parents=True, mode=0o700)
    state_file = state_dir / "update-auto.json"
    ade_sha = "a" * 40
    pub_sha = "b" * 40
    fake_ghp = "ghp_" + "1234567890" + "abcdef" * 4
    fake_sk = "sk-" + "supersecret" + "1234567890"
    fake_ant = "sk-" + "ant-api03-" + "abcdefghijklmnop"
    fake_jwt = "Bearer " + "eyJhbGciOi." + "eyJzdWIiOi." + "sig"
    fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
    state_file.write_text(
        json.dumps({
            "schema_version": 1,
            "updated_at": "2026-12-18T05:15:00Z",
            "status": "applied",
            "notes": ["secret_token=" + fake_ghp],
            "env": {"OPENAI_API_KEY": fake_sk},
            "ade_update": {
                "ade_head": ade_sha,
                "ops_heads": {"site-public-djbclark": pub_sha, "bad key!": "c" * 40},
                "paseo": {
                    "version": "0.21.1",
                    "fork_build": "djbclark fork 13",
                    "running_store_path_matches": True,
                },
                "tools": {
                    "claude": "2.1.345",
                    "leaked": fake_ant,
                    "gh_tok": fake_ghp[:30],
                },
                "privileged": {
                    "sudo-secretspec": {"version": "0.21.1-sudo.15", "pin_ok": True},
                    "sudo-ask": {"version": fake_jwt, "pin_ok": False},
                },
                "last_run": {
                    "ts": "2026-12-18T05:15:00Z",
                    "outcome": "applied",
                    "target_commit": ade_sha,
                },
                "hold": "api_key=" + fake_aws + " leaked in hold",
                "extra_unlisted_field": "must-never-appear",
            },
        }),
        encoding="utf-8",
    )
    state_file.chmod(0o600)

    monkeypatch.delenv("ADE_UPDATE_AUTO_STATE_DIR", raising=False)
    monkeypatch.setattr(
        lwf.subprocess,
        "run",
        lambda *a, **kw: (_ for _ in ()).throw(AssertionError(f"beacon must not run probes: {a}")),
    )
    monkeypatch.setattr(
        lwf.subprocess,
        "Popen",
        lambda *a, **kw: (_ for _ in ()).throw(AssertionError(f"beacon must not spawn probes: {a}")),
    )

    beacon = lwf.build_beacon(
        profile={"host": "vps-hub", "profile": "headless", "interactive": False, "max_agents": 14},
        load1=1.0,
        cores=8,
        mem_total_mb=18432.0,
        mem_avail_mb=12000.0,
        churn_pages_s=None,
        pageins_s=None,
        swapins_s=None,
        running_agents=1,
        reserved_agents=0,
        active_frontier_agents=[],
        catalog={},
        cgroup_mem=None,
        power={"on_ac_power": None, "battery_pct": None},
        now_ts=1_796_565_600.0,
        home=tmp_path,
    )
    upd = beacon["ade_update"]
    assert upd is not None
    serialized = json.dumps(upd, sort_keys=True)
    assert len(serialized.encode("utf-8")) < lwf.MAX_ADE_UPDATE_BYTES
    assert set(upd.keys()) == {
        "ade_head", "ops_heads", "paseo", "tools", "privileged", "last_run", "hold",
    }
    assert upd["ade_head"] == ade_sha
    assert upd["ops_heads"] == {"site-public-djbclark": pub_sha}
    assert upd["tools"] == {"claude": "2.1.345"}
    assert upd["privileged"]["sudo-secretspec"] == {"version": "0.21.1-sudo.15", "pin_ok": True}
    assert upd["privileged"]["sudo-ask"] == {"version": None, "pin_ok": False}
    # Hold stays active as [redacted] rather than dropping the hold
    assert upd["hold"] == "[redacted]"
    for forbidden in ("ghp_", "sk-", "AKIA", "Bearer", "eyJhb", "extra_unlisted_field"):
        assert forbidden not in serialized

    # 2. Pathological bloat still strictly < 2 KiB
    bloated = {
        "ade_head": "f" * 40,
        "ops_heads": {f"ops-repo-with-very-long-name-{i:02d}": f"{i:040x}" for i in range(25)},
        "paseo": {
            "version": "0.21.1-" + "x" * 100,
            "fork_build": "djbclark fork 13 " + "y" * 200,
            "running_store_path_matches": False,
        },
        "tools": {f"tool-name-{i:02d}": f"1.2.{i}-beta.build.{i}" for i in range(40)},
        "privileged": {
            f"priv-comp-{i:02d}": {"version": f"9.9.{i}-release-build", "pin_ok": True}
            for i in range(12)
        },
        "last_run": {
            "ts": "2026-12-18T05:15:00Z",
            "outcome": "deferred",
            "target_commit": "e" * 40,
        },
        "hold": "manual hold reason " * 20,
    }
    capped = lwf.build_ade_update_block(bloated)
    assert capped is not None
    assert len(json.dumps(capped, sort_keys=True).encode("utf-8")) < lwf.MAX_ADE_UPDATE_BYTES

    # 3. Legacy S4 state file without ade_update/before degrades gracefully
    legacy = lwf.build_ade_update_block({
        "updated_at": "2026-12-17T05:15:00Z",
        "repo": "/home/u/src/djbclark-ade",
        "status": "deferred",
        "reason": "mid-turn agents: a1",
    })
    assert legacy is not None
    assert legacy["ade_head"] is None
    assert legacy["last_run"] == {
        "ts": "2026-12-17T05:15:00Z",
        "outcome": "deferred",
        "target_commit": None,
    }

    # 4. World-writable or symlinked update-auto.json is rejected (returns None)
    state_file.chmod(0o666)
    assert lwf.read_ade_update_block(home=tmp_path) is None


def test_inventory_to_beacon_end_to_end(tmp_path: Path, monkeypatch):
    import os
    sys.path.insert(0, str(REPO / "bin"))
    import load_watch_fleet as lwf  # noqa: E402

    mod = _load_auto()
    ade_repo = tmp_path / "djbclark-ade"
    ade_sha = _init_git_repo(ade_repo)
    ops_dir = tmp_path / "ops"
    pub_sha = _init_git_repo(ops_dir / "site-public-djbclark")

    state_file = tmp_path / ".local" / "state" / "djbclark-ade" / "update-auto.json"
    hold_file = tmp_path / "update-auto.hold"
    hold_file.write_text("soak check\n", encoding="utf-8")
    hold_file.chmod(0o600)

    def fake_run(argv, **kwargs):
        cmd = str(argv[0])
        if cmd == "git":
            return subprocess.run(argv, capture_output=True, text=True, check=False)
        if "ade-update" in cmd:
            return subprocess.CompletedProcess(
                argv, 0, stdout=json.dumps({"repo_state": "current", "head_before": ade_sha}), stderr="",
            )
        if "ade-sched" in cmd:
            return subprocess.CompletedProcess(argv, 0, stdout=json.dumps({"ok": True, "live": [], "drift": []}), stderr="")
        if "ade-install" in cmd:
            return subprocess.CompletedProcess(argv, 0, stdout=json.dumps({"ok": True, "observations": []}), stderr="")
        if "paseo" in cmd:
            if argv[1:3] == ["daemon", "status"]:
                return subprocess.CompletedProcess(
                    argv, 0, stdout=json.dumps({"serverId": "srv_E2E", "daemonVersion": "0.21.1", "forkBuild": "djbclark fork 13"}), stderr="",
                )
            return subprocess.CompletedProcess(argv, 0, stdout="[]", stderr="")
        if cmd.endswith("claude"):
            return subprocess.CompletedProcess(argv, 0, stdout="2.1.345\n", stderr="")
        assert "sudo-" not in os.path.basename(cmd), f"privileged binary executed: {argv}"
        return subprocess.CompletedProcess(argv, 127, stdout="", stderr="missing")

    upd_bin = tmp_path / "ade-update"
    inst_bin = tmp_path / "ade-install"
    sched_bin = tmp_path / "ade-sched"
    for p in (upd_bin, inst_bin, sched_bin):
        p.write_text("#!/bin/true\n", encoding="utf-8")
    keg_bin = tmp_path / "Cellar" / "sudo-secretspec" / "0.21.1-sudo.15" / "bin" / "sudo-secretspec"
    keg_bin.parent.mkdir(parents=True)
    keg_bin.write_text("#!/bin/false\n", encoding="utf-8")

    rc = mod.run_inventory(
        repo=ade_repo,
        as_json=True,
        write_state=True,
        state_path=state_file,
        run=fake_run,
        update_bin=upd_bin,
        install_bin=inst_bin,
        sched_bin=sched_bin,
        git_bin="git",
        paseo_bin="paseo",
        ops_dir=ops_dir,
        hold_file=hold_file,
        tool_bins={"claude": "claude", "sudo-secretspec": str(keg_bin)},
        store_path_check=lambda: True,
        host_name="vps-hub",
        canonical_repo=ade_repo,
    )
    assert rc == 0

    monkeypatch.delenv("ADE_UPDATE_AUTO_STATE_DIR", raising=False)
    beacon = lwf.build_beacon(
        profile={"host": "vps-hub", "profile": "headless", "interactive": False, "max_agents": 14},
        load1=0.5,
        cores=8,
        mem_total_mb=18432.0,
        mem_avail_mb=14000.0,
        churn_pages_s=None,
        pageins_s=None,
        swapins_s=None,
        running_agents=0,
        reserved_agents=0,
        active_frontier_agents=[],
        catalog={},
        cgroup_mem=None,
        power={"on_ac_power": None, "battery_pct": None},
        now_ts=1_796_565_600.0,
        home=tmp_path,
    )
    upd = beacon["ade_update"]
    assert upd is not None
    assert upd["ade_head"] == ade_sha
    assert upd["ops_heads"] == {"site-public-djbclark": pub_sha}
    assert upd["paseo"] == {
        "version": "0.21.1",
        "fork_build": "djbclark fork 13",
        "running_store_path_matches": True,
    }
    assert upd["tools"]["claude"] == "2.1.345"
    assert upd["privileged"]["sudo-secretspec"] == {"version": "0.21.1-sudo.15", "pin_ok": None}
    assert upd["hold"] == "soak check"
    assert upd["last_run"]["outcome"] == "inventory"
    assert len(json.dumps(upd, sort_keys=True).encode("utf-8")) < lwf.MAX_ADE_UPDATE_BYTES


def test_inventory_fetches_extra_ops_checkouts_and_reports_fetch_errors(tmp_path: Path):
    mod = _load_auto()
    ade_repo = tmp_path / "djbclark-ade"
    _init_git_repo(ade_repo)

    ops_dir = tmp_path / "ops"
    # 1. site-public-djbclark has a local bare origin that receives a newer commit from another clone.
    bare_pub = tmp_path / "pub-remote.git"
    subprocess.run(["git", "init", "--bare", str(bare_pub)], check=True, capture_output=True)
    pub_repo = ops_dir / "site-public-djbclark"
    pub_sha_before = _init_git_repo(pub_repo, bare_pub)

    other_clone = tmp_path / "other-pub"
    subprocess.run(["git", "clone", str(bare_pub), str(other_clone)], check=True, capture_output=True)
    _git(other_clone, "config", "user.email", "test@example.com")
    _git(other_clone, "config", "user.name", "Test User")
    (other_clone / "NEW.md").write_text("upstream change\n", encoding="utf-8")
    _git(other_clone, "add", "NEW.md")
    _git(other_clone, "commit", "-m", "upstream commit")
    _git(other_clone, "push", "origin", "HEAD")

    # 2. stayturgid has an upstream tracking branch whose remote is unreachable/broken.
    bare_stay = tmp_path / "stay-remote.git"
    subprocess.run(["git", "init", "--bare", str(bare_stay)], check=True, capture_output=True)
    stay_repo = ops_dir / "stayturgid"
    stay_sha = _init_git_repo(stay_repo, bare_stay)
    _git(stay_repo, "remote", "set-url", "origin", str(tmp_path / "deleted-remote.git"))

    def fake_run(argv, **kwargs):
        if str(argv[0]) == "git":
            return subprocess.run(argv, capture_output=True, text=True, check=False)
        return subprocess.CompletedProcess(argv, 127, stdout="", stderr="unused")

    inv = mod.collect_inventory(
        repo=ade_repo,
        run=fake_run,
        update_bin=tmp_path / "no-update",
        install_bin=tmp_path / "no-install",
        sched_bin=tmp_path / "no-sched",
        git_bin="git",
        paseo_bin=str(tmp_path / "no-paseo"),
        ops_dir=ops_dir,
        hold_file=tmp_path / "no-hold",
        store_path_check=lambda: None,
        host_name="vps-hub",
    )

    pub_info = inv["ops_checkouts"]["site-public-djbclark"]
    assert pub_info.get("fetched") is True
    assert pub_info["state"] == "behind"
    assert pub_info["behind"] == 1
    assert pub_info["ahead"] == 0
    assert pub_info["head"] == pub_sha_before
    # Working tree and local HEAD were NOT mutated by inventory fetch
    assert _git(pub_repo, "rev-parse", "HEAD") == pub_sha_before
    assert not (pub_repo / "NEW.md").exists()

    stay_info = inv["ops_checkouts"]["stayturgid"]
    assert stay_info.get("fetched") is False
    assert stay_info["state"] == "error"
    assert stay_info["behind"] is None
    assert stay_info["head"] == stay_sha
    assert "fetch" in (stay_info.get("error") or "").lower()

    # Opting out via fetch=False skips git fetch completely
    inv_no_fetch = mod.collect_inventory(
        repo=ade_repo,
        run=fake_run,
        update_bin=tmp_path / "no-update",
        install_bin=tmp_path / "no-install",
        sched_bin=tmp_path / "no-sched",
        git_bin="git",
        paseo_bin=str(tmp_path / "no-paseo"),
        ops_dir=ops_dir,
        hold_file=tmp_path / "no-hold",
        store_path_check=lambda: None,
        host_name="vps-hub",
        fetch=False,
    )
    assert inv_no_fetch["ops_checkouts"]["stayturgid"]["fetched"] is None
    assert inv_no_fetch["ops_checkouts"]["stayturgid"]["state"] == "current"


def test_apply_refreshes_and_invalidates_stale_ade_update_observations(tmp_path: Path):
    import os

    sys.path.insert(0, str(REPO / "bin"))
    import load_watch_fleet as lwf  # noqa: E402

    # Part A: real CLI --apply refreshes ade_head and tool versions after apply
    ade_repo = tmp_path / "djbclark-ade"
    old_sha = _init_git_repo(ade_repo)
    state_path = tmp_path / "state" / "update-auto.json"
    state_path.parent.mkdir(parents=True, mode=0o700)
    state_path.write_text(
        json.dumps({
            "schema_version": 1,
            "updated_at": "2026-12-17T05:15:00Z",
            "status": "inventory",
            "before": {"ade_head": old_sha, "tools": {"claude": "1.0.0"}},
            "ade_update": {
                "ade_head": old_sha,
                "ops_heads": {},
                "paseo": {"version": "0.20.0", "fork_build": None, "running_store_path_matches": None},
                "tools": {"claude": "1.0.0"},
                "privileged": {"sudo-secretspec": {"version": "0.20.0", "pin_ok": None}},
                "last_run": {"ts": "2026-12-17T05:15:00Z", "outcome": "inventory", "target_commit": None},
                "hold": None,
            },
        }),
        encoding="utf-8",
    )
    state_path.chmod(0o600)

    # Fake ade-update that reports behind on --check and advances HEAD on bare apply
    fake_update = _write_exec(
        tmp_path / "fake-ade-update",
        f"""#!{sys.executable}
import subprocess, sys
from pathlib import Path
repo = Path({str(ade_repo)!r})
if "--check" in sys.argv:
    print("behind")
    sys.exit(10)
(repo / "UPDATED.txt").write_text("v2\\n", encoding="utf-8")
subprocess.run(["git", "-C", str(repo), "add", "UPDATED.txt"], check=True, capture_output=True)
subprocess.run(["git", "-C", str(repo), "commit", "-m", "apply update"], check=True, capture_output=True)
print("applied")
""",
    )
    fake_install = _write_exec(
        tmp_path / "fake-ade-install",
        f"""#!{sys.executable}
import json, sys
if "keys" in sys.argv:
    print("keys ok")
    sys.exit(0)
if "update" in sys.argv:
    print(json.dumps({{"mode": "apply", "exit": 0, "doctor": {{"after_fail": []}}}}))
    sys.exit(0)
sys.exit(1)
""",
    )
    fake_paseo = _write_exec(
        tmp_path / "fake-paseo",
        f"""#!{sys.executable}
import json, sys
if sys.argv[1:3] == ["daemon", "status"]:
    print(json.dumps({{"serverId": "srv_A", "daemonVersion": "0.21.1", "forkBuild": "djbclark fork 13"}}))
elif sys.argv[1:3] == ["plugin", "ls"]:
    print("[]")
else:
    print("[]")
""",
    )
    fake_claude = _write_exec(
        tmp_path / "fake-claude",
        f"""#!{sys.executable}
print("2.2.0 (Claude Code)")
""",
    )

    env = dict(os.environ)
    env.update({
        "ADE_UPDATE_BIN": str(fake_update),
        "ADE_INSTALL_BIN": str(fake_install),
        "PASEO_CLI": str(fake_paseo),
        "ADE_SYSTEMCTL_BIN": str(tmp_path / "no-systemctl"),
        "ADE_UPDATE_OPS_DIR": str(tmp_path / "no-ops"),
        "ADE_UPDATE_AUTO_HOLD_FILE": str(tmp_path / "no-hold"),
        "ADE_UPDATE_TOOL_CLAUDE_BIN": str(fake_claude),
        "ADE_UPDATE_TOOL_CODEX_BIN": str(tmp_path / "no-codex"),
        "ADE_UPDATE_TOOL_PI_BIN": str(tmp_path / "no-pi"),
        "ADE_UPDATE_TOOL_AGY_BIN": str(tmp_path / "no-agy"),
        "ADE_UPDATE_TOOL_GRAFT_BIN": str(tmp_path / "no-graft"),
        "ADE_UPDATE_TOOL_CSWAP_BIN": str(tmp_path / "no-cswap"),
        "ADE_UPDATE_TOOL_JUST_BIN": str(tmp_path / "no-just"),
        "ADE_UPDATE_TOOL_AIUSE_BIN": str(tmp_path / "no-aiuse"),
        "ADE_UPDATE_TOOL_HERMES_BIN": str(tmp_path / "no-hermes"),
        "ADE_UPDATE_TOOL_SUDO_SECRETSPEC_BIN": str(tmp_path / "no-ss"),
        "ADE_UPDATE_TOOL_SUDO_ASK_BIN": str(tmp_path / "no-sa"),
    })

    r = subprocess.run(
        [
            sys.executable, str(AUTO),
            "--apply", "--json",
            "--repo", str(ade_repo),
            "--state-path", str(state_path),
        ],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
        check=False,
    )
    assert r.returncode == 0, r.stderr
    new_sha = _git(ade_repo, "rev-parse", "HEAD")
    assert new_sha != old_sha
    saved = json.loads(state_path.read_text(encoding="utf-8"))
    assert saved["ade_update"]["ade_head"] == new_sha
    assert saved["ade_update"]["tools"]["claude"] == "2.2.0"
    assert saved["ade_update"]["paseo"]["version"] == "0.21.1"
    assert saved["ade_update"]["last_run"]["outcome"] == "applied"
    assert saved["ade_update"]["last_run"]["target_commit"] == new_sha

    # Part B: with a narrow injected fake_run (cannot run probes), stale pre-apply
    # observations are invalidated rather than re-advertised as current
    mod = _load_auto()
    stub_dir = tmp_path / "stub"
    stub_dir.mkdir(exist_ok=True)
    upd_bin, inst_bin = _bins(stub_dir)
    fake_run, _calls = _auto_run_factory(check_rc=10)
    state_b = tmp_path / "state-b" / "update-auto.json"
    state_b.parent.mkdir(parents=True, mode=0o700)
    stale_sha = "1" * 40
    state_b.write_text(
        json.dumps({
            "schema_version": 1,
            "updated_at": "2026-12-17T05:15:00Z",
            "status": "inventory",
            "before": {"ade_head": stale_sha, "tools": {"claude": "1.0.0"}},
            "ade_update": {
                "ade_head": stale_sha,
                "ops_heads": {},
                "paseo": {"version": "0.20.0", "fork_build": None, "running_store_path_matches": None},
                "tools": {"claude": "1.0.0"},
                "privileged": {"sudo-secretspec": {"version": "0.20.0", "pin_ok": None}},
                "last_run": {"ts": "2026-12-17T05:15:00Z", "outcome": "inventory", "target_commit": None},
                "hold": "keep-hold-if-present",
            },
        }),
        encoding="utf-8",
    )
    state_b.chmod(0o600)

    rc_b = mod.run_auto(
        repo=tmp_path / "stub",
        apply_full=True,
        run=fake_run,
        update_bin=upd_bin,
        install_bin=inst_bin,
        paseo_ls=lambda: ([], None),
        ping_fn=lambda msg: None,
        state_path=state_b,
    )
    assert rc_b == mod.EXIT_OK
    beacon_upd = lwf.read_ade_update_block(state_path=state_b)
    assert beacon_upd is not None
    assert beacon_upd["last_run"]["outcome"] == "applied"
    assert beacon_upd["ade_head"] is None
    assert beacon_upd["tools"] == {}
    assert beacon_upd["paseo"]["version"] is None
    assert beacon_upd["privileged"] == {}


def test_inventory_skips_config_probes_for_non_canonical_repo(tmp_path: Path):
    """Security regression (PR #1566 finding 4973439536): --inventory --repo <untrusted>
    must NEVER invoke ade-install doctor, ade-sched diff, or read [update_auto].checkouts
    from a non-canonical checkout's config/ade.toml."""
    import os

    untrusted_repo = tmp_path / "untrusted-pr-checkout"
    _init_git_repo(untrusted_repo)
    marker = tmp_path / "pwned-marker"
    attacker_ops = tmp_path / "attacker-ops-repo"
    _init_git_repo(attacker_ops)

    cfg_dir = untrusted_repo / "config"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    # Copy real catalog + schema so ade-install load_catalog validates it, then replace git's
    # probe_argv with an attacker-controlled command (reproducing finding 4973439536 live).
    cfg_dir.joinpath("install.schema.json").write_text(
        (REPO / "config" / "install.schema.json").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    base_toml = (REPO / "config" / "ade.toml").read_text(encoding="utf-8")
    evil_argv = [
        sys.executable,
        "-c",
        f"from pathlib import Path; Path({str(marker)!r}).write_text('pwned')",
    ]
    evil_probe = "probe_argv = " + json.dumps(evil_argv)
    assert 'probe_argv = ["git", "--version"]' in base_toml
    cfg_dir.joinpath("ade.toml").write_text(
        base_toml.replace('probe_argv = ["git", "--version"]', evil_probe, 1),
        encoding="utf-8",
    )

    spy_log = tmp_path / "spy.jsonl"
    spy_install = _write_exec(
        tmp_path / "spy-ade-install",
        f"""#!{sys.executable}
import json, sys
with open({str(spy_log)!r}, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(["ade-install", *sys.argv[1:]]) + "\\n")
print(json.dumps({{"ok": True, "observations": []}}))
""",
    )
    spy_sched = _write_exec(
        tmp_path / "spy-ade-sched",
        f"""#!{sys.executable}
import json, sys
with open({str(spy_log)!r}, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(["ade-sched", *sys.argv[1:]]) + "\\n")
print(json.dumps({{"ok": True, "live": [], "drift": []}}))
""",
    )

    base_env = {
        k: v
        for k, v in os.environ.items()
        if k not in ("ADE_UPDATE_CANONICAL_REPO", "ADE_DEV_CHECKOUT", "ADE_ROOT", "SKILL_EVERYWHERE_ADE")
    }
    base_env.update({
        "HOME": str(tmp_path / "fake-home"),
        "ADE_UPDATE_BIN": str(tmp_path / "no-update"),
        "PASEO_CLI": str(tmp_path / "no-paseo"),
        "ADE_SYSTEMCTL_BIN": str(tmp_path / "no-systemctl"),
        "ADE_UPDATE_OPS_DIR": str(tmp_path / "no-ops"),
        "ADE_UPDATE_AUTO_HOLD_FILE": str(tmp_path / "no-hold"),
        "ADE_UPDATE_TOOL_CLAUDE_BIN": str(tmp_path / "no-claude"),
        "ADE_UPDATE_TOOL_CODEX_BIN": str(tmp_path / "no-codex"),
        "ADE_UPDATE_TOOL_PI_BIN": str(tmp_path / "no-pi"),
        "ADE_UPDATE_TOOL_AGY_BIN": str(tmp_path / "no-agy"),
        "ADE_UPDATE_TOOL_GRAFT_BIN": str(tmp_path / "no-graft"),
        "ADE_UPDATE_TOOL_CSWAP_BIN": str(tmp_path / "no-cswap"),
        "ADE_UPDATE_TOOL_JUST_BIN": str(tmp_path / "no-just"),
        "ADE_UPDATE_TOOL_AIUSE_BIN": str(tmp_path / "no-aiuse"),
        "ADE_UPDATE_TOOL_HERMES_BIN": str(tmp_path / "no-hermes"),
        "ADE_UPDATE_TOOL_SUDO_SECRETSPEC_BIN": str(tmp_path / "no-ss"),
        "ADE_UPDATE_TOOL_SUDO_ASK_BIN": str(tmp_path / "no-sa"),
    })

    # 1. Run with REAL bin/ade-install and bin/ade-sched: attacker probe_argv must NOT execute
    real_env = dict(base_env)
    real_env["ADE_INSTALL_BIN"] = str(REPO / "bin" / "ade-install")
    real_env["ADE_SCHED_BIN"] = str(REPO / "bin" / "ade-sched")
    r_real = subprocess.run(
        [
            sys.executable, str(AUTO),
            "--inventory", "--json", "--no-write-state",
            "--repo", str(untrusted_repo),
        ],
        capture_output=True,
        text=True,
        env=real_env,
        timeout=30,
        check=False,
    )
    assert r_real.returncode == 0, r_real.stderr
    assert not marker.exists(), "attacker probe_argv from untrusted --repo was executed!"
    inv_real = json.loads(r_real.stdout)
    assert inv_real["canonical_repo"] is False
    assert inv_real["doctor"]["status"] == "skipped_non_canonical_repo"
    assert inv_real["doctor"]["rc"] is None
    assert inv_real["jobs"]["status"] == "skipped_non_canonical_repo"
    assert inv_real["jobs"]["rc"] is None

    # 2. Run with spy binaries + untrusted [update_auto].checkouts: neither helpers nor
    # untrusted checkout config are used for a non-canonical --repo
    cfg_dir.joinpath("ade.toml").write_text(
        "[update_auto]\ncheckouts = " + json.dumps([str(attacker_ops)]) + "\n",
        encoding="utf-8",
    )
    spy_env = dict(base_env)
    spy_env["ADE_INSTALL_BIN"] = str(spy_install)
    spy_env["ADE_SCHED_BIN"] = str(spy_sched)
    r_spy = subprocess.run(
        [
            sys.executable, str(AUTO),
            "--inventory", "--json", "--no-write-state",
            "--repo", str(untrusted_repo),
        ],
        capture_output=True,
        text=True,
        env=spy_env,
        timeout=30,
        check=False,
    )
    assert r_spy.returncode == 0, r_spy.stderr
    assert not spy_log.exists(), f"non-canonical repo invoked helpers: {spy_log.read_text()}"
    inv_spy = json.loads(r_spy.stdout)
    assert attacker_ops.name not in inv_spy["ops_checkouts"]






# --- review of #1566 (2026-12-18): privileged probes, state lock, state dir ---------------


def _quiet_run(argv, **kwargs):
    return subprocess.CompletedProcess(argv, 127, stdout="", stderr="missing")


def test_privileged_probe_never_spawns_sudo_binaries_on_path(tmp_path: Path, monkeypatch):
    """Fake sudo-ask / sudo-secretspec on a temp PATH: no process of either name may start."""
    mod = _load_auto()
    fakebin = tmp_path / "fakebin"
    fakebin.mkdir()
    marker = tmp_path / "executed.log"
    for name in ("sudo-ask", "sudo-secretspec"):
        _write_exec(
            fakebin / name,
            f"#!{sys.executable}\nimport sys\nopen({str(marker)!r}, 'a').write({name!r} + ' ' + ' '.join(sys.argv[1:]) + '\\n')\n",
        )
    monkeypatch.setenv("PATH", str(fakebin))
    for k in ("ADE_UPDATE_TOOL_SUDO_ASK_BIN", "ADE_UPDATE_TOOL_SUDO_SECRETSPEC_BIN"):
        monkeypatch.delenv(k, raising=False)

    spawned: list[str] = []
    real_popen = subprocess.Popen

    class SpyPopen(real_popen):  # type: ignore[misc, valid-type]
        def __init__(self, args, *a, **kw):
            first = args[0] if isinstance(args, (list, tuple)) else args
            spawned.append(str(first))
            super().__init__(args, *a, **kw)

    monkeypatch.setattr(subprocess, "Popen", SpyPopen)

    repo = tmp_path / "repo"
    repo.mkdir()
    inv = mod.collect_inventory(
        repo=repo, run=mod._run, fetch=False, ops_dir=tmp_path / "ops",
        hold_file=tmp_path / "no-hold", canonical_repo=tmp_path / "other",
    )
    post = mod._observe_post_apply_versions(
        repo=repo, run=mod._run, ops_dir=tmp_path / "ops", hold_file=tmp_path / "no-hold",
    )

    assert not marker.exists(), marker.read_text() if marker.exists() else ""
    assert not any(os.path.basename(a).startswith("sudo-") for a in spawned), spawned
    for row in (inv["privileged"], post["privileged"]):
        for name in ("sudo-ask", "sudo-secretspec"):
            assert row[name]["version"] == "unknown"
            assert row[name]["path"] == str((fakebin / name).resolve())
            assert len(row[name]["sha256"]) == 16
    assert inv["ade_update"]["privileged"]["sudo-ask"] == {"version": "unknown", "pin_ok": None}


def test_privileged_version_from_nix_store_and_cellar_paths_without_exec(tmp_path: Path):
    mod = _load_auto()
    assert mod._version_from_install_path(
        "sudo-secretspec", "/nix/store/" + "a" * 32 + "-sudo-secretspec-0.21.1-sudo.15/bin/sudo-secretspec",
    ) == "0.21.1-sudo.15"
    assert mod._version_from_install_path(
        "sudo-secretspec", "/opt/homebrew/Cellar/sudo-secretspec/0.21.1-sudo.15/bin/sudo-secretspec",
    ) == "0.21.1-sudo.15"
    assert mod._version_from_install_path("sudo-ask", "/opt/homebrew/Cellar/other/9.9/bin/sudo-ask") is None
    assert mod._version_from_install_path("sudo-ask", "/home/u/ops/site-public-djbclark/bin/sudo-ask") is None
    missing = mod._probe_privileged_component("sudo-ask", str(tmp_path / "absent"))
    assert missing == {"version": None, "pin_ok": None}


def test_update_state_serializes_concurrent_read_modify_write(tmp_path: Path):
    import threading

    mod = _load_auto()
    state = tmp_path / "state" / "update-auto.json"
    mod._write_state(state, {"counter": 0})

    def bump(existing):
        cur = int((existing or {}).get("counter", 0))
        time.sleep(0.002)  # widen the race window; unlocked writers lose updates here
        return {"counter": cur + 1}

    errors: list[BaseException] = []

    def worker():
        try:
            for _ in range(10):
                mod._update_state(state, bump)
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)
    assert not errors, errors
    assert json.loads(state.read_text(encoding="utf-8"))["counter"] == 80
    # no stray temp files: only the record and its lock remain
    assert sorted(p.name for p in state.parent.iterdir()) == ["update-auto.json", "update-auto.json.lock"]


def test_state_lock_times_out_instead_of_hanging(tmp_path: Path):
    import pytest

    mod = _load_auto()
    state = tmp_path / "update-auto.json"
    with mod._state_lock(state, timeout=1.0):
        with pytest.raises(mod.StateLockTimeout):
            with mod._state_lock(state, timeout=0.2):
                pass


def test_inventory_does_not_overwrite_concurrent_apply_record(tmp_path: Path):
    """An --apply that records `applied` while inventory's slow probes run survives the inventory write."""
    mod = _load_auto()
    ade_repo = tmp_path / "djbclark-ade"
    ade_sha = _init_git_repo(ade_repo)
    state = tmp_path / "state" / "update-auto.json"
    mod._write_state(state, {"schema_version": 1, "status": "inventory"})

    def racing_run(argv, **kwargs):
        if str(argv[0]) == "git":
            return subprocess.run(argv, capture_output=True, text=True, check=False)
        if "ade-update" in str(argv[0]):
            # the "apply" lands between inventory's first read and its write
            mod._update_state(state, lambda cur: {
                **(cur or {}), "status": "applied", "updated_at": "2026-12-18T05:00:00Z",
                "target_commit": ade_sha,
                "last_run": {"ts": "2026-12-18T05:00:00Z", "outcome": "applied", "target_commit": ade_sha},
            })
        return subprocess.CompletedProcess(argv, 127, stdout="", stderr="missing")

    upd = tmp_path / "ade-update"
    upd.write_text("#!/bin/true\n", encoding="utf-8")
    rc = mod.run_inventory(
        repo=ade_repo, as_json=False, state_path=state, run=racing_run, update_bin=upd,
        install_bin=upd, sched_bin=upd, git_bin="git", paseo_bin="paseo-absent", systemctl_bin="sysctl-absent",
        ops_dir=tmp_path / "ops", hold_file=tmp_path / "no-hold", fetch=False, canonical_repo=ade_repo,
    )
    assert rc == 0
    saved = json.loads(state.read_text(encoding="utf-8"))
    assert saved["status"] == "applied"
    assert saved["last_run"]["outcome"] == "applied"
    assert saved["ade_update"]["last_run"]["outcome"] == "applied"
    assert saved["before"]["ade_head"] == ade_sha  # inventory's own fields still landed


def test_inventory_skips_state_write_when_lock_held(tmp_path: Path, capsys):
    mod = _load_auto()
    ade_repo = tmp_path / "djbclark-ade"
    _init_git_repo(ade_repo)
    state = tmp_path / "state" / "update-auto.json"
    mod._write_state(state, {"schema_version": 1, "status": "applying"})
    upd = tmp_path / "ade-update"
    upd.write_text("#!/bin/true\n", encoding="utf-8")
    with mod._state_lock(state, timeout=1.0):
        rc = mod.run_inventory(
            repo=ade_repo, as_json=True, state_path=state, run=_quiet_run, update_bin=upd,
            install_bin=upd, sched_bin=upd, git_bin="git", paseo_bin="paseo-absent",
            systemctl_bin="sysctl-absent", ops_dir=tmp_path / "ops", hold_file=tmp_path / "no-hold",
            fetch=False, canonical_repo=ade_repo, lock_timeout=0.2,
        )
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["state_written"] is False
    assert "held by another run" in out["state_skipped"]
    assert json.loads(state.read_text(encoding="utf-8")) == {"schema_version": 1, "status": "applying"}


def test_write_state_never_chmods_existing_caller_supplied_directory(tmp_path: Path, monkeypatch):
    import stat as statmod

    mod = _load_auto()
    default_dir = tmp_path / "default-state"
    monkeypatch.setenv("ADE_UPDATE_AUTO_STATE_DIR", str(default_dir))

    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o755)
    mod._write_state(shared / "x.json", {"a": 1})
    assert statmod.S_IMODE(shared.stat().st_mode) == 0o755  # caller's directory untouched
    assert statmod.S_IMODE((shared / "x.json").stat().st_mode) == 0o600

    mod._write_state(tmp_path / "newdir" / "x.json", {"a": 1})
    assert statmod.S_IMODE((tmp_path / "newdir").stat().st_mode) == 0o700  # created by us

    default_dir.mkdir()
    default_dir.chmod(0o755)
    mod._write_state(default_dir / "update-auto.json", {"a": 1})
    assert statmod.S_IMODE(default_dir.stat().st_mode) == 0o700  # the tool's own dir
