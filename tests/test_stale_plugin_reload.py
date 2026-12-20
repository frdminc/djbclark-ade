"""Tests for stale Paseo directory plugin reload (ade-update / ade-update-auto)
and stale-plugin detection in ade-install doctor.

All tests use real temporary git repositories and fake `paseo` / `ps` runners;
the live Paseo daemon is never touched.
"""
from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
ADE_UPDATE = REPO / "bin" / "ade-update"
ADE_UPDATE_AUTO = REPO / "bin" / "ade-update-auto"
CHANGELOG_FOLD = REPO / "bin" / "changelog-fold"

sys.path.insert(0, str(REPO / "bin"))
import ade_install as ai  # noqa: E402


def _load_script_module(name: str, path: Path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    loader.exec_module(mod)
    return mod


def _sh(*argv: str, cwd: Path | None = None, env: dict[str, str] | None = None) -> str:
    r = subprocess.run(list(argv), cwd=cwd, env=env, capture_output=True, text=True, check=False)
    assert r.returncode == 0, f"{argv} failed (rc={r.returncode}): {r.stderr or r.stdout}"
    return r.stdout.strip()


def _commit(
    repo: Path,
    message: str,
    files: dict[str, str],
    *,
    commit_date: str | None = None,
) -> str:
    for rel, content in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        _sh("git", "add", str(p), cwd=repo)
    env = dict(os.environ)
    if commit_date is not None:
        env["GIT_AUTHOR_DATE"] = commit_date
        env["GIT_COMMITTER_DATE"] = commit_date
    _sh(
        "git", "-c", "user.name=tester", "-c", "user.email=tester@example.com",
        "commit", "-q", "-m", message,
        cwd=repo, env=env,
    )
    return _sh("git", "rev-parse", "HEAD", cwd=repo)


FAKE_SKILL_EVERYWHERE = """#!{python}
import sys
args = sys.argv[1:]
if args and args[0] == "--check":
    for name in args[1:]:
        print("== " + name)
        print("  claude        linked")
    print("== end")
sys.exit(0)
"""

FAKE_PASEO = """#!{python}
import json, os, sys
cfg = json.load(open(os.environ["FAKE_PASEO_CFG"]))
with open(os.environ["FAKE_PASEO_LOG"], "a") as fh:
    fh.write(json.dumps(sys.argv[1:]) + "\\n")
args = sys.argv[1:]
if args == ["plugin", "ls", "--json"]:
    rc = cfg.get("ls_rc", 0)
    if rc != 0:
        sys.stderr.write(cfg.get("ls_err", "Error: daemon is not running (ECONNREFUSED)\\n"))
        sys.exit(rc)
    print(json.dumps(cfg.get("plugins", [])))
    sys.exit(0)
if len(args) == 3 and args[0] == "plugin" and args[1] in ("disable", "enable"):
    action, pid = args[1], args[2]
    key = f"{{action}}_fail"
    if pid in cfg.get(key, {{}}):
        sys.stderr.write(cfg[key][pid] + "\\n")
        sys.exit(1)
    print(json.dumps({{"ok": True, "id": pid, "action": action}}))
    sys.exit(0)
sys.stderr.write(f"unexpected fake paseo args: {{args!r}}\\n")
sys.exit(2)
"""


class UpdateFixture:
    def __init__(self, tmp_path: Path):
        self.tmp = tmp_path
        self.origin = tmp_path / "origin.git"
        self.seed = tmp_path / "seed"
        self.machine = tmp_path / "machine"
        self.outside = tmp_path / "outside"
        self.home = tmp_path / "home"
        self.state = tmp_path / "state" / "applied"
        self.bin_dir = tmp_path / "trusted" / "bin"
        self.paseo_cfg = tmp_path / "paseo-cfg.json"
        self.paseo_log = tmp_path / "paseo.log"

        self.home.mkdir(parents=True)
        self.bin_dir.mkdir(parents=True)
        (self.outside / "plugins" / "ade-coord").mkdir(parents=True)
        shutil.copy(ADE_UPDATE, self.bin_dir / "ade-update")
        shutil.copy(CHANGELOG_FOLD, self.bin_dir / "changelog-fold")

        se = self.bin_dir / "skill-everywhere"
        se.write_text(FAKE_SKILL_EVERYWHERE.format(python=sys.executable), encoding="utf-8")
        se.chmod(se.stat().st_mode | stat.S_IXUSR)

        self.fake_paseo = tmp_path / "fake-paseo"
        self.fake_paseo.write_text(FAKE_PASEO.format(python=sys.executable), encoding="utf-8")
        self.fake_paseo.chmod(self.fake_paseo.stat().st_mode | stat.S_IXUSR)
        self.paseo_log.write_text("", encoding="utf-8")
        self.paseo_cfg.write_text("{}", encoding="utf-8")

        _sh("git", "init", "-q", "--bare", "-b", "master", str(self.origin))
        _sh("git", "clone", "-q", str(self.origin), str(self.seed))
        _sh("git", "checkout", "-q", "-b", "master", cwd=self.seed)
        _commit(
            self.seed,
            "initial",
            {
                "AGENTS.md": "# agents\n",
                "CHANGELOG.md": "# Changelog\n\n## Unreleased\n\n### Added\n\n- Init (#1).\n",
                "skills/alpha/SKILL.md": "---\nname: alpha\n---\n",
                "plugins/ade-yolo/paseo-plugin.json": '{"id":"ade-yolo"}\n',
                "plugins/ade-yolo/server/index.mjs": "export const v = 1;\n",
                "plugins/ade-claim/paseo-plugin.json": '{"id":"ade-claim"}\n',
                "plugins/ade-claim/server/index.mjs": "export const v = 1;\n",
                "plugins/ade-disabled/paseo-plugin.json": '{"id":"ade-disabled"}\n',
                "plugins/ade-disabled/server/index.mjs": "export const v = 1;\n",
            },
        )
        os.symlink("AGENTS.md", self.seed / "CLAUDE.md")
        _sh("git", "add", "CLAUDE.md", cwd=self.seed)
        _sh(
            "git", "-c", "user.name=tester", "-c", "user.email=tester@example.com",
            "commit", "-q", "-m", "claude symlink",
            cwd=self.seed,
        )
        _sh("git", "push", "-q", "origin", "master", cwd=self.seed)
        _sh("git", "clone", "-q", str(self.origin), str(self.machine))
        self.first = _sh("git", "rev-parse", "HEAD", cwd=self.machine)

    def publish(self, files: dict[str, str], message: str = "update") -> str:
        sha = _commit(self.seed, message, files)
        _sh("git", "push", "-q", "origin", "master", cwd=self.seed)
        return sha

    def set_paseo(self, cfg: dict) -> None:
        self.paseo_cfg.write_text(json.dumps(cfg), encoding="utf-8")

    def paseo_calls(self) -> list[list[str]]:
        text = self.paseo_log.read_text(encoding="utf-8").strip()
        return [json.loads(line) for line in text.splitlines()] if text else []

    def clear_paseo_log(self) -> None:
        self.paseo_log.write_text("", encoding="utf-8")

    def run_update(
        self,
        *extra_args: str,
        repo: Path | None = None,
        paseo_cli: str | None = None,
    ) -> subprocess.CompletedProcess[str]:
        target_repo = repo or self.machine
        env = dict(os.environ)
        env["HOME"] = str(self.home)
        env["SKILL_EVERYWHERE_ADE"] = str(self.machine / "skills")
        env["ADE_DEV_CHECKOUT"] = str(self.machine.resolve())
        env.pop("ADE_ROOT", None)
        env["ADE_GUI_BUILD"] = "0"
        env["FAKE_PASEO_CFG"] = str(self.paseo_cfg)
        env["FAKE_PASEO_LOG"] = str(self.paseo_log)
        env["PASEO_CLI"] = str(self.fake_paseo) if paseo_cli is None else paseo_cli
        return subprocess.run(
            [
                sys.executable,
                str(self.bin_dir / "ade-update"),
                "--repo", str(target_repo),
                "--state", str(self.state),
                *extra_args,
            ],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )


def _sample_plugins(repo: Path, outside: Path) -> list[dict]:
    yolo = str((repo / "plugins" / "ade-yolo").resolve())
    claim = str((repo / "plugins" / "ade-claim").resolve())
    disabled = str((repo / "plugins" / "ade-disabled").resolve())
    coord = str((outside / "plugins" / "ade-coord").resolve())
    return [
        {
            "id": "ade-yolo",
            "path": yolo,
            "enabled": True,
            "status": "running",
            "installation": {"identity": {"kind": "directory", "path": yolo}},
        },
        {
            "id": "ade-claim",
            "path": claim,
            "enabled": True,
            "status": "running",
            "installation": {"identity": {"kind": "directory", "path": claim}},
        },
        {
            "id": "ade-disabled",
            "path": disabled,
            "enabled": False,
            "status": "disabled",
            "installation": {"identity": {"kind": "directory", "path": disabled}},
        },
        {
            "id": "ade-coord",
            "path": coord,
            "enabled": True,
            "status": "running",
            "installation": {"identity": {"kind": "directory", "path": coord}},
        },
        {
            "id": "better-paseo",
            "path": str(outside / "git-plugins" / "better-paseo"),
            "enabled": True,
            "status": "running",
            "source": "git",
            "remote": "https://github.com/frdminc/better-paseo.git",
            "installation": {
                "identity": {
                    "kind": "git",
                    "remote": "https://github.com/frdminc/better-paseo.git",
                    "pluginPath": ".",
                }
            },
        },
    ]


# --- Part 1: bin/ade-update + bin/ade-update-auto -----------------------------------------

def test_apply_reloads_only_changed_enabled_directory_plugins_in_checkout(tmp_path: Path):
    fx = UpdateFixture(tmp_path)
    fx.set_paseo({"plugins": _sample_plugins(fx.machine, fx.outside)})
    fx.publish({
        "plugins/ade-yolo/server/index.mjs": "export const v = 2;\n",
        "plugins/ade-disabled/server/index.mjs": "export const v = 2;\n",
    })

    r = fx.run_update("--json")
    assert r.returncode == 0, r.stdout + r.stderr
    data = json.loads(r.stdout)
    pr = data["plugin_reloads"]
    assert pr["mode"] == "apply"
    assert pr["state"] == "ok"
    assert [row["id"] for row in pr["reloaded"]] == ["ade-yolo"]
    assert pr["reloaded"][0]["dir"] == "plugins/ade-yolo"
    assert pr["reloaded"][0]["changed_files"] == ["plugins/ade-yolo/server/index.mjs"]
    assert [row["id"] for row in pr["unchanged"]] == ["ade-claim"]
    assert pr["failed"] == []
    assert fx.paseo_calls() == [
        ["plugin", "ls", "--json"],
        ["plugin", "disable", "ade-yolo"],
        ["plugin", "enable", "ade-yolo"],
    ]


def test_apply_human_output_reports_reload(tmp_path: Path):
    fx = UpdateFixture(tmp_path)
    fx.set_paseo({"plugins": _sample_plugins(fx.machine, fx.outside)})
    fx.publish({"plugins/ade-yolo/server/index.mjs": "export const v = 2;\n"})

    r = fx.run_update()
    assert r.returncode == 0, r.stdout + r.stderr
    assert "paseo plugins: reloaded 1 changed directory plugin(s): ade-yolo (plugins/ade-yolo)" in r.stdout
    assert "reloaded: ade-yolo (plugins/ade-yolo, 1 file(s) changed)" in r.stdout


def test_check_mode_reports_would_reload_without_mutating_paseo(tmp_path: Path):
    fx = UpdateFixture(tmp_path)
    fx.set_paseo({"plugins": _sample_plugins(fx.machine, fx.outside)})
    fx.publish({"plugins/ade-yolo/server/index.mjs": "export const v = 2;\n"})

    r_human = fx.run_update("--check")
    assert r_human.returncode == 10
    assert "would reload 1 changed directory plugin(s): ade-yolo (plugins/ade-yolo)" in r_human.stdout
    assert "would run: paseo plugin disable ade-yolo && paseo plugin enable ade-yolo" in r_human.stdout
    assert fx.paseo_calls() == [["plugin", "ls", "--json"]]

    fx.clear_paseo_log()
    r_json = fx.run_update("--check", "--json")
    assert r_json.returncode == 10
    data = json.loads(r_json.stdout)
    pr = data["plugin_reloads"]
    assert pr["mode"] == "check"
    assert pr["state"] == "would_reload"
    assert [row["id"] for row in pr["would_reload"]] == ["ade-yolo"]
    assert pr["reloaded"] == []
    assert fx.paseo_calls() == [["plugin", "ls", "--json"]]


def test_enable_failure_after_disable_is_loud_error_naming_plugin_and_reenable_cmd(tmp_path: Path):
    fx = UpdateFixture(tmp_path)
    fx.set_paseo({
        "plugins": _sample_plugins(fx.machine, fx.outside),
        "enable_fail": {"ade-yolo": "plugin failed to start: syntax error"},
    })
    fx.publish({"plugins/ade-yolo/server/index.mjs": "export const v = 2;\n"})

    r = fx.run_update("--json")
    assert r.returncode == 4, r.stdout + r.stderr
    data = json.loads(r.stdout)
    assert data["exit"] == 4
    assert "ade-yolo" in data["error"]
    assert "paseo plugin enable ade-yolo" in data["error"]
    pr = data["plugin_reloads"]
    assert pr["state"] == "error"
    assert len(pr["failed"]) == 1
    fail = pr["failed"][0]
    assert fail["id"] == "ade-yolo"
    assert fail["stage"] == "enable"
    assert fail["disabled_left_off"] is True
    assert fail["re_enable_cmd"] == "paseo plugin enable ade-yolo"
    assert fx.paseo_calls() == [
        ["plugin", "ls", "--json"],
        ["plugin", "disable", "ade-yolo"],
        ["plugin", "enable", "ade-yolo"],
    ]


def test_disable_failure_does_not_call_enable_and_exits_error(tmp_path: Path):
    fx = UpdateFixture(tmp_path)
    fx.set_paseo({
        "plugins": _sample_plugins(fx.machine, fx.outside),
        "disable_fail": {"ade-yolo": "daemon busy"},
    })
    fx.publish({"plugins/ade-yolo/server/index.mjs": "export const v = 2;\n"})

    r = fx.run_update("--json")
    assert r.returncode == 4
    data = json.loads(r.stdout)
    pr = data["plugin_reloads"]
    assert pr["state"] == "error"
    assert pr["failed"][0]["stage"] == "disable"
    assert pr["failed"][0]["disabled_left_off"] is False
    assert fx.paseo_calls() == [
        ["plugin", "ls", "--json"],
        ["plugin", "disable", "ade-yolo"],
    ]


def test_missing_paseo_skips_quietly_with_note(tmp_path: Path):
    fx = UpdateFixture(tmp_path)
    fx.publish({"plugins/ade-yolo/server/index.mjs": "export const v = 2;\n"})

    r = fx.run_update("--json", paseo_cli=str(tmp_path / "no-such-paseo"))
    assert r.returncode == 0, r.stdout + r.stderr
    data = json.loads(r.stdout)
    pr = data["plugin_reloads"]
    assert pr["state"] == "skipped"
    assert "not found" in pr["reason"]
    assert pr["reloaded"] == []


def test_unreachable_daemon_skips_quietly_with_note(tmp_path: Path):
    fx = UpdateFixture(tmp_path)
    fx.set_paseo({"ls_rc": 1, "ls_err": "Error: connect ECONNREFUSED 127.0.0.1:7263\n"})
    fx.publish({"plugins/ade-yolo/server/index.mjs": "export const v = 2;\n"})

    r = fx.run_update()
    assert r.returncode == 0, r.stdout + r.stderr
    assert "paseo plugins: skipped (paseo daemon unreachable:" in r.stdout
    assert fx.paseo_calls() == [["plugin", "ls", "--json"]]


def test_non_canonical_repo_never_reloads_plugins(tmp_path: Path):
    fx = UpdateFixture(tmp_path)
    other = tmp_path / "other-clone"
    _sh("git", "clone", "-q", str(fx.origin), str(other))
    fx.set_paseo({"plugins": _sample_plugins(other, fx.outside)})
    fx.publish({"plugins/ade-yolo/server/index.mjs": "export const v = 2;\n"})

    r = fx.run_update("--json", repo=other)
    assert r.returncode == 0, r.stdout + r.stderr
    data = json.loads(r.stdout)
    assert data["plugin_reloads"]["mode"] == "report-only"
    assert data["plugin_reloads"]["state"] == "skipped"
    assert fx.paseo_calls() == []


def test_plugin_reload_from_reloads_on_detached_rollback_and_unhold(tmp_path: Path):
    fx = UpdateFixture(tmp_path)
    fx.set_paseo({"plugins": _sample_plugins(fx.machine, fx.outside)})
    c1 = fx.publish({"plugins/ade-yolo/server/index.mjs": "export const v = 2;\n"}, "v2")
    _sh("git", "fetch", "-q", "origin", cwd=fx.machine)
    _sh("git", "merge", "--ff-only", c1, cwd=fx.machine)

    # Simulate rollback: checkout already detached back to fx.first before ade-update runs.
    _sh("git", "checkout", "-q", "--detach", fx.first, cwd=fx.machine)
    r = fx.run_update("--to", fx.first, "--allow-detached", "--plugin-reload-from", c1, "--json")
    assert r.returncode == 0, r.stdout + r.stderr
    data = json.loads(r.stdout)
    assert [row["id"] for row in data["plugin_reloads"]["reloaded"]] == ["ade-yolo"]
    assert fx.paseo_calls() == [
        ["plugin", "ls", "--json"],
        ["plugin", "disable", "ade-yolo"],
        ["plugin", "enable", "ade-yolo"],
    ]


def test_ade_update_auto_passes_plugin_reload_from_on_rollback_and_unhold(
    tmp_path: Path, monkeypatch, capsys,
):
    mod = _load_script_module("ade_update_auto_stale_test", ADE_UPDATE_AUTO)
    claims_lib = _load_script_module("ade_claims_stale_test", REPO / "bin" / "ade_claims.py")
    monkeypatch.setenv("ADE_CLAIMS_DIR", str(tmp_path / "claims"))

    origin = tmp_path / "origin.git"
    seed = tmp_path / "seed"
    work = tmp_path / "work"
    _sh("git", "init", "-q", "--bare", "-b", "master", str(origin))
    _sh("git", "clone", "-q", str(origin), str(seed))
    _sh("git", "checkout", "-q", "-b", "master", cwd=seed)
    c0 = _commit(seed, "c0", {"plugins/ade-yolo/index.mjs": "v0\n"})
    _sh("git", "push", "-q", "origin", "master", cwd=seed)
    _sh("git", "clone", "-q", str(origin), str(work))
    _sh("git", "remote", "set-head", "origin", "master", cwd=work)

    c1 = _commit(seed, "c1", {"plugins/ade-yolo/index.mjs": "v1\n"})
    _sh("git", "push", "-q", "origin", "master", cwd=seed)

    calls_log = tmp_path / "upd-calls.jsonl"
    calls_log.write_text("", encoding="utf-8")
    fake_upd = tmp_path / "fake-ade-update"
    fake_upd.write_text(
        f"""#!{sys.executable}
import json, subprocess, sys
with open({str(calls_log)!r}, "a") as fh:
    fh.write(json.dumps(sys.argv[1:]) + "\\n")
args = sys.argv[1:]
repo = args[args.index("--repo") + 1]
to_sha = args[args.index("--to") + 1]
if "--check" in args:
    head = subprocess.run(["git", "-C", repo, "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    sys.exit(0 if head == to_sha else 10)
if "--allow-detached" in args:
    sys.exit(0)
subprocess.run(["git", "-C", repo, "merge", "--ff-only", to_sha], check=True, capture_output=True)
sys.exit(0)
""",
        encoding="utf-8",
    )
    fake_upd.chmod(fake_upd.stat().st_mode | stat.S_IXUSR)

    state = tmp_path / "state" / "update-auto.json"
    hold_file = tmp_path / "cfg" / "update-auto.hold"
    t0 = 1_800_000_000.0
    mod._write_state(state, {"schema_version": 1, "first_seen": {"djbclark-ade": {c1: mod._format_utc(t0 - 15 * 3600)}}})

    # Promote moves c0 -> c1, fails smoke check -> rolls back to c0 and calls ade-update --allow-detached --plugin-reload-from c1.
    rc = mod.run_promote(
        repo=work, as_json=True, state_path=state, hold_file=hold_file, ring=0, soak_hours=12.0,
        now_epoch=t0, update_bin=fake_upd, ping_fn=lambda _: None, claims_mod=claims_lib,
        host_name="vps-hub", include_ops=False, paseo_ls=lambda: ([], None),
        smoke_checks={"djbclark-ade": [[sys.executable, "-c", "import sys; sys.exit(2)"]]},
    )
    assert rc == mod.EXIT_ERROR
    capsys.readouterr()

    recorded = [json.loads(ln) for ln in calls_log.read_text(encoding="utf-8").splitlines()]
    rb_calls = [argv for argv in recorded if "--allow-detached" in argv]
    assert len(rb_calls) == 1
    assert "--plugin-reload-from" in rb_calls[0]
    assert rb_calls[0][rb_calls[0].index("--plugin-reload-from") + 1] == c1

    # Publish soaked fix c2 and run_unhold -> must pass --plugin-reload-from c0.
    c2 = _commit(seed, "c2", {"plugins/ade-yolo/index.mjs": "v2\n"})
    _sh("git", "push", "-q", "origin", "master", cwd=seed)
    rc_s = mod.run_unhold(
        repo=work, as_json=True, state_path=state, hold_file=hold_file, ring=0, soak_hours=12.0,
        now_epoch=t0 + 1 * 3600, update_bin=fake_upd, ping_fn=lambda _: None, claims_mod=claims_lib,
        host_name="vps-hub",
    )
    assert rc_s == mod.EXIT_DEFERRED
    capsys.readouterr()

    calls_log.write_text("", encoding="utf-8")
    rc_u = mod.run_unhold(
        repo=work, as_json=True, state_path=state, hold_file=hold_file, ring=0, soak_hours=12.0,
        now_epoch=t0 + 15 * 3600, update_bin=fake_upd, ping_fn=lambda _: None, claims_mod=claims_lib,
        host_name="vps-hub",
    )
    assert rc_u == mod.EXIT_OK
    capsys.readouterr()

    uh_calls = [json.loads(ln) for ln in calls_log.read_text(encoding="utf-8").splitlines()]
    apply_calls = [argv for argv in uh_calls if "--check" not in argv]
    assert len(apply_calls) == 1
    assert "--plugin-reload-from" in apply_calls[0]
    assert apply_calls[0][apply_calls[0].index("--plugin-reload-from") + 1] == c0


# --- Part 2: bin/ade-install doctor stale-plugin check ------------------------------------

def _make_doctor_git_repo(tmp_path: Path) -> tuple[Path, Path]:
    repo = tmp_path / "ade"
    outside = tmp_path / "outside"
    repo.mkdir()
    (outside / "plugins" / "ade-coord").mkdir(parents=True)
    _sh("git", "init", "-q", "-b", "master", str(repo))
    _commit(
        repo,
        "older claim commit",
        {"plugins/ade-claim/server/index.mjs": "export const claim = 1;\n"},
        commit_date="2026-12-13T19:43:03Z",
    )
    _commit(
        repo,
        "newer yolo commit",
        {
            "plugins/ade-yolo/server/index.mjs": "export const yolo = 2;\n",
            "plugins/ade-disabled/server/index.mjs": "export const dis = 2;\n",
        },
        commit_date="2026-12-16T22:12:15Z",
    )
    return repo, outside


def test_doctor_flags_stale_plugin_using_daemon_startedAt(tmp_path: Path):
    repo, outside = _make_doctor_git_repo(tmp_path)
    plugins = _sample_plugins(repo, outside)
    seen_argv: list[list[str]] = []

    def runner(argv: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
        seen_argv.append(list(argv))
        if argv == ["paseo", "plugin", "ls", "--json"]:
            return subprocess.CompletedProcess(argv, 0, json.dumps(plugins), "")
        if argv == ["paseo", "daemon", "status", "--json"]:
            return subprocess.CompletedProcess(
                argv, 0,
                json.dumps({"startedAt": "2026-12-16T18:40:41.402Z", "pid": 1402938, "workerPid": 1403038}),
                "",
            )
        if argv[0] == "git":
            return subprocess.run(argv, cwd=cwd, capture_output=True, text=True, check=False)
        raise AssertionError(f"unexpected command: {argv}")

    rows = ai.observe_stale_checkout_plugins(repo, runner=runner)
    by_id = {row.id: row for row in rows}
    assert set(by_id) == {"ade-claim", "ade-yolo"}

    assert by_id["ade-yolo"].kind == "paseo-plugin"
    assert by_id["ade-yolo"].status == "warn"
    assert "paseo daemon status (startedAt)" in by_id["ade-yolo"].detail
    assert "paseo plugin disable ade-yolo && paseo plugin enable ade-yolo" in by_id["ade-yolo"].detail

    assert by_id["ade-claim"].status == "ok"
    assert "paseo daemon status (startedAt)" in by_id["ade-claim"].detail
    # Never invokes ps when startedAt is present.
    assert not any(a[0] == "ps" for a in seen_argv)


def test_doctor_falls_back_to_ps_start_time_when_startedAt_absent(tmp_path: Path):
    repo, outside = _make_doctor_git_repo(tmp_path)
    plugins = _sample_plugins(repo, outside)
    seen_argv: list[list[str]] = []

    def runner(argv: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
        seen_argv.append(list(argv))
        if argv == ["paseo", "plugin", "ls", "--json"]:
            return subprocess.CompletedProcess(argv, 0, json.dumps(plugins), "")
        if argv == ["paseo", "daemon", "status", "--json"]:
            return subprocess.CompletedProcess(argv, 0, json.dumps({"pid": 4242, "workerPid": 4243}), "")
        if argv == ["ps", "-o", "lstart=", "-p", "4243"]:
            return subprocess.CompletedProcess(argv, 0, "Wed Dec 16 18:40:41 2026\n", "")
        if argv[0] == "git":
            return subprocess.run(argv, cwd=cwd, capture_output=True, text=True, check=False)
        raise AssertionError(f"unexpected command: {argv}")

    rows = ai.observe_stale_checkout_plugins(repo, runner=runner)
    by_id = {row.id: row for row in rows}
    assert set(by_id) == {"ade-claim", "ade-yolo"}
    assert by_id["ade-yolo"].status == "warn"
    assert "process start time (ps pid 4243)" in by_id["ade-yolo"].detail
    assert "paseo plugin disable ade-yolo && paseo plugin enable ade-yolo" in by_id["ade-yolo"].detail
    assert by_id["ade-claim"].status == "ok"
    assert "process start time (ps pid 4243)" in by_id["ade-claim"].detail
    assert ["ps", "-o", "lstart=", "-p", "4243"] in seen_argv


def test_doctor_warns_when_daemon_start_time_unavailable(tmp_path: Path):
    repo, outside = _make_doctor_git_repo(tmp_path)
    plugins = _sample_plugins(repo, outside)

    def runner(argv: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
        if argv == ["paseo", "plugin", "ls", "--json"]:
            return subprocess.CompletedProcess(argv, 0, json.dumps(plugins), "")
        if argv == ["paseo", "daemon", "status", "--json"]:
            return subprocess.CompletedProcess(argv, 1, "", "daemon status failed")
        raise AssertionError(f"unexpected command: {argv}")

    rows = ai.observe_stale_checkout_plugins(repo, runner=runner)
    assert len(rows) == 1
    assert rows[0].kind == "paseo-plugin"
    assert rows[0].id == "checkout-plugins"
    assert rows[0].status == "warn"
    assert "ade-yolo" in rows[0].detail


def test_doctor_integration_surfaces_stale_plugin_row_without_failing_exit(tmp_path: Path):
    repo, outside = _make_doctor_git_repo(tmp_path)
    (repo / "config").mkdir(exist_ok=True)
    (repo / "config" / "install.schema.json").write_text(
        (REPO / "config" / "install.schema.json").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    (repo / "config" / "install.toml").write_text(
        'schema_version = 1\n'
        '[[component]]\n'
        'id = "ade-claim"\n'
        'class = "optional"\n'
        'chosen = true\n'
        'paseo_plugin = "ade-claim"\n'
        'install = "operator paseo plugin install only"\n',
        encoding="utf-8",
    )
    plugins = _sample_plugins(repo, outside)
    fake_home = tmp_path / "fake-home"
    fake_home.mkdir()

    def runner(argv: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
        if argv == ["paseo", "plugin", "ls", "--json"]:
            return subprocess.CompletedProcess(argv, 0, json.dumps(plugins), "")
        if argv == ["paseo", "daemon", "status", "--json"]:
            return subprocess.CompletedProcess(
                argv, 0,
                json.dumps({"startedAt": "2026-12-16T18:40:41.402Z", "pid": 100, "workerPid": 101}),
                "",
            )
        if argv[0] == "git":
            return subprocess.run(argv, cwd=cwd, capture_output=True, text=True, check=False)
        return subprocess.CompletedProcess(argv, 0, "", "")

    catalog = ai.load_catalog(root=repo)
    obs, rc = ai.doctor(
        catalog,
        runner=runner,
        skip_jobs=True,
        skip_credential_bak=True,
        wiring_home=fake_home,
    )
    assert rc == 0
    plugin_rows = [o for o in obs if o.kind == "paseo-plugin"]
    by_id = {o.id: o for o in plugin_rows}
    assert by_id["ade-yolo"].status == "warn"
    assert "paseo plugin disable ade-yolo && paseo plugin enable ade-yolo" in by_id["ade-yolo"].detail
    assert by_id["ade-claim"].status == "ok"
