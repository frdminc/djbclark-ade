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
cfg_path = os.environ["FAKE_PASEO_CFG"]
cfg = json.load(open(cfg_path))
with open(os.environ["FAKE_PASEO_LOG"], "a") as fh:
    fh.write(json.dumps(sys.argv[1:]) + "\\n")
env_log = os.environ.get("FAKE_PASEO_ENV_LOG")
if env_log:
    with open(env_log, "a") as fh:
        fh.write(json.dumps({{
            k: os.environ.get(k) for k in ("PASEO_HOST", "PASEO_AGENT_ID", "PASEO_AGENT_CWD")
        }}) + "\\n")
args = sys.argv[1:]
if args == ["plugin", "ls", "--json"]:
    if cfg.get("ls_fail_after_first") and cfg.get("_ls_count", 0) >= 1:
        sys.stderr.write("Error: daemon timed out\\n")
        sys.exit(124)
    cfg["_ls_count"] = cfg.get("_ls_count", 0) + 1
    json.dump(cfg, open(cfg_path, "w"))
    rc = cfg.get("ls_rc", 0)
    if rc != 0:
        sys.stderr.write(cfg.get("ls_err", "Error: daemon is not running (ECONNREFUSED)\\n"))
        sys.exit(rc)
    print(json.dumps(cfg.get("plugins", [])))
    sys.exit(0)
if len(args) == 3 and args[0] == "plugin" and args[1] in ("disable", "enable"):
    action, pid = args[1], args[2]
    rc_map = cfg.get(f"{{action}}_rc", {{}})
    fail_map = cfg.get(f"{{action}}_fail", {{}})
    if action == "disable" and cfg.get("disable_actually_disables_on_fail") and pid in (fail_map or rc_map):
        for row in cfg.get("plugins", []):
            if row.get("id") == pid:
                row["enabled"] = False
                row["status"] = "disabled"
        json.dump(cfg, open(cfg_path, "w"))
    if pid in fail_map or pid in rc_map:
        msg = fail_map.get(pid, "timed out")
        code = int(rc_map.get(pid, 1))
        if cfg.get("enable_fail_once") and action == "enable":
            fail_map.pop(pid, None)
            rc_map.pop(pid, None)
            json.dump(cfg, open(cfg_path, "w"))
        sys.stderr.write(msg + "\\n")
        sys.exit(code)
    if cfg.get("stateful"):
        for row in cfg.get("plugins", []):
            if row.get("id") == pid:
                row["enabled"] = (action == "enable")
                row["status"] = "running" if action == "enable" else "disabled"
        json.dump(cfg, open(cfg_path, "w"))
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
        self.reload_state = tmp_path / "state" / "plugin-reloads.json"
        self.bin_dir = tmp_path / "trusted" / "bin"
        self.paseo_cfg = tmp_path / "paseo-cfg.json"
        self.paseo_log = tmp_path / "paseo.log"
        self.paseo_env_log = tmp_path / "paseo-env.log"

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
        self.paseo_env_log.write_text("", encoding="utf-8")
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
        _sh("git", "remote", "set-head", "origin", "master", cwd=self.machine)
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
        extra_env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        target_repo = repo or self.machine
        env = dict(os.environ)
        env["HOME"] = str(self.home)
        env["SKILL_EVERYWHERE_ADE"] = str(self.machine / "skills")
        env["ADE_DEV_CHECKOUT"] = str(self.machine.resolve())
        env.pop("ADE_ROOT", None)
        env["ADE_GUI_BUILD"] = "0"
        env["ADE_PLUGIN_RELOAD_STATE"] = str(self.reload_state)
        env["FAKE_PASEO_CFG"] = str(self.paseo_cfg)
        env["FAKE_PASEO_LOG"] = str(self.paseo_log)
        env["FAKE_PASEO_ENV_LOG"] = str(self.paseo_env_log)
        env["PASEO_CLI"] = str(self.fake_paseo) if paseo_cli is None else paseo_cli
        if extra_env:
            env.update(extra_env)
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
    # Durable marker persisted for doctor and subsequent recovery.
    persisted = json.loads(fx.reload_state.read_text(encoding="utf-8"))
    repo_entry = persisted["repos"][str(fx.machine.resolve())]
    assert "ade-yolo" in repo_entry["disabled_plugins"]
    assert repo_entry["disabled_plugins"]["ade-yolo"]["re_enable_cmd"] == "paseo plugin enable ade-yolo"


def test_enable_timeout_rc124_reports_disabled_and_reenable_cmd(tmp_path: Path):
    fx = UpdateFixture(tmp_path)
    fx.set_paseo({
        "plugins": _sample_plugins(fx.machine, fx.outside),
        "enable_rc": {"ade-yolo": 124},
        "enable_fail": {"ade-yolo": "timed out after 30s"},
    })
    fx.publish({"plugins/ade-yolo/server/index.mjs": "export const v = 2;\n"})

    r = fx.run_update("--json")
    assert r.returncode == 4
    data = json.loads(r.stdout)
    fail = data["plugin_reloads"]["failed"][0]
    assert fail["stage"] == "enable"
    assert fail["disabled_left_off"] is True
    assert fail["re_enable_cmd"] == "paseo plugin enable ade-yolo"
    assert "paseo plugin enable ade-yolo" in data["error"]


def test_disable_failure_probes_real_state_enabled_vs_disabled_vs_unknown(tmp_path: Path):
    # Case A: disable fails and follow-up ls confirms plugin stayed enabled.
    fx_a = UpdateFixture(tmp_path / "a")
    fx_a.set_paseo({
        "plugins": _sample_plugins(fx_a.machine, fx_a.outside),
        "disable_fail": {"ade-yolo": "daemon busy"},
    })
    fx_a.publish({"plugins/ade-yolo/server/index.mjs": "export const v = 2;\n"})
    ra = fx_a.run_update("--json")
    assert ra.returncode == 4
    fa = json.loads(ra.stdout)["plugin_reloads"]["failed"][0]
    assert fa["stage"] == "disable"
    assert fa["plugin_state"] == "enabled"
    assert fa["disabled_left_off"] is False
    assert fx_a.paseo_calls() == [
        ["plugin", "ls", "--json"],
        ["plugin", "disable", "ade-yolo"],
        ["plugin", "ls", "--json"],
    ]

    # Case B: disable times out (rc 124), daemon actually disabled it, follow-up ls catches it.
    fx_b = UpdateFixture(tmp_path / "b")
    fx_b.set_paseo({
        "plugins": _sample_plugins(fx_b.machine, fx_b.outside),
        "disable_rc": {"ade-yolo": 124},
        "disable_fail": {"ade-yolo": "timed out after 30s"},
        "disable_actually_disables_on_fail": True,
    })
    fx_b.publish({"plugins/ade-yolo/server/index.mjs": "export const v = 2;\n"})
    rb = fx_b.run_update("--json")
    assert rb.returncode == 4
    db = json.loads(rb.stdout)
    fb = db["plugin_reloads"]["failed"][0]
    assert fb["plugin_state"] == "disabled"
    assert fb["disabled_left_off"] is True
    assert fb["re_enable_cmd"] == "paseo plugin enable ade-yolo"
    assert "paseo plugin enable ade-yolo" in db["error"]

    # Case C: disable times out (rc 124) and follow-up ls fails -> state is UNKNOWN, never False!
    fx_c = UpdateFixture(tmp_path / "c")
    fx_c.set_paseo({
        "plugins": _sample_plugins(fx_c.machine, fx_c.outside),
        "disable_rc": {"ade-yolo": 124},
        "disable_fail": {"ade-yolo": "timed out after 30s"},
        "ls_fail_after_first": True,
    })
    fx_c.publish({"plugins/ade-yolo/server/index.mjs": "export const v = 2;\n"})
    rc = fx_c.run_update("--json")
    assert rc.returncode == 4
    dc = json.loads(rc.stdout)
    fc = dc["plugin_reloads"]["failed"][0]
    assert fc["plugin_state"] == "unknown"
    assert fc["disabled_left_off"] is None
    assert fc["re_enable_cmd"] == "paseo plugin enable ade-yolo"
    assert "UNKNOWN" in dc["error"]
    assert "paseo plugin enable ade-yolo" in dc["error"]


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


def test_unreachable_daemon_skips_quietly_and_persists_pending_retry(tmp_path: Path):
    fx = UpdateFixture(tmp_path)
    fx.set_paseo({"ls_rc": 1, "ls_err": "Error: connect ECONNREFUSED 127.0.0.1:7263\n"})
    fx.publish({"plugins/ade-yolo/server/index.mjs": "export const v = 2;\n"})

    r1 = fx.run_update()
    assert r1.returncode == 0, r1.stdout + r1.stderr
    assert "paseo plugins: skipped (paseo daemon unreachable:" in r1.stdout
    assert fx.paseo_calls() == [["plugin", "ls", "--json"]]

    # Daemon comes back; checkout is already current, yet next apply retries the missed reload!
    fx.clear_paseo_log()
    fx.set_paseo({"plugins": _sample_plugins(fx.machine, fx.outside)})
    r2 = fx.run_update("--json")
    assert r2.returncode == 0, r2.stdout + r2.stderr
    d2 = json.loads(r2.stdout)
    assert [row["id"] for row in d2["plugin_reloads"]["reloaded"]] == ["ade-yolo"]
    assert d2["plugin_reloads"]["pending_from_rev"] is None
    assert fx.paseo_calls() == [
        ["plugin", "ls", "--json"],
        ["plugin", "disable", "ade-yolo"],
        ["plugin", "enable", "ade-yolo"],
    ]


def test_manual_git_merge_followed_by_plain_ade_update_reloads_changed_plugin(tmp_path: Path):
    fx = UpdateFixture(tmp_path)
    fx.set_paseo({"plugins": _sample_plugins(fx.machine, fx.outside)})
    fx.publish({"plugins/ade-claim/server/index.mjs": "export const v = 2;\n"}, "c1")
    r1 = fx.run_update("--json")
    assert r1.returncode == 0
    fx.clear_paseo_log()

    # Manual fast-forward outside ade-update touches ade-yolo.
    c2 = fx.publish({"plugins/ade-yolo/server/index.mjs": "export const v = 2;\n"}, "c2")
    _sh("git", "fetch", "-q", "origin", cwd=fx.machine)
    _sh("git", "merge", "--ff-only", c2, cwd=fx.machine)

    # Plain ade-update sees HEAD == new_head but diffs from last_reloaded_rev and reloads ade-yolo!
    r2 = fx.run_update("--json")
    assert r2.returncode == 0, r2.stdout + r2.stderr
    d2 = json.loads(r2.stdout)
    assert [row["id"] for row in d2["plugin_reloads"]["reloaded"]] == ["ade-yolo"]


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


def test_containment_rejects_sibling_prefix_dotdot_and_escaping_symlink(tmp_path: Path):
    fx = UpdateFixture(tmp_path)
    sibling = tmp_path / "machine-other" / "plugins" / "ade-sibling"
    sibling.mkdir(parents=True)
    outside_target = tmp_path / "escaped-outside"
    outside_target.mkdir()
    escape_link = fx.machine / "plugins" / "ade-escape"
    escape_link.symlink_to(outside_target, target_is_directory=True)
    dotdot_path = str(fx.machine / "plugins" / ".." / ".." / "machine-other" / "plugins" / "ade-sibling")

    plugins = [
        {
            "id": "ade-sibling",
            "path": str(sibling),
            "enabled": True,
            "status": "running",
            "installation": {"identity": {"kind": "directory", "path": str(sibling)}},
        },
        {
            "id": "ade-dotdot",
            "path": dotdot_path,
            "enabled": True,
            "status": "running",
            "installation": {"identity": {"kind": "directory", "path": dotdot_path}},
        },
        {
            "id": "ade-escape",
            "path": str(escape_link),
            "enabled": True,
            "status": "running",
            "installation": {"identity": {"kind": "directory", "path": str(escape_link)}},
        },
    ]
    fx.set_paseo({"plugins": plugins})
    fx.publish({"plugins/ade-yolo/server/index.mjs": "export const v = 2;\n"})

    r = fx.run_update("--json")
    assert r.returncode == 0, r.stdout + r.stderr
    data = json.loads(r.stdout)
    assert data["plugin_reloads"]["reloaded"] == []
    assert fx.paseo_calls() == [["plugin", "ls", "--json"]]


def test_paseo_env_scrubs_host_and_agent_id(tmp_path: Path):
    fx = UpdateFixture(tmp_path)
    fx.set_paseo({"plugins": _sample_plugins(fx.machine, fx.outside)})
    fx.publish({"plugins/ade-yolo/server/index.mjs": "export const v = 2;\n"})

    r = fx.run_update(
        "--json",
        extra_env={"PASEO_HOST": "remote.example:7263", "PASEO_AGENT_ID": "agent-123", "PASEO_AGENT_CWD": "/elsewhere"},
    )
    assert r.returncode == 0, r.stdout + r.stderr
    env_rows = [json.loads(ln) for ln in fx.paseo_env_log.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(env_rows) == 3
    for row in env_rows:
        assert row["PASEO_HOST"] is None
        assert row["PASEO_AGENT_ID"] is None
        assert row["PASEO_AGENT_CWD"] is None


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


def test_promote_surfaces_disabled_plugin_in_row_hold_ping_and_rollback_and_doctor(
    tmp_path: Path, monkeypatch, capsys,
):
    """Adversary R1 blocking finding #1: promote with enable failure must never hide a
    disabled plugin behind a 200-char prefix, rollback must attempt re-enable, and doctor
    must fail (error) while the plugin remains left disabled."""
    mod = _load_script_module("ade_update_auto_blocking_test", ADE_UPDATE_AUTO)
    claims_lib = _load_script_module("ade_claims_blocking_test", REPO / "bin" / "ade_claims.py")
    monkeypatch.setenv("ADE_CLAIMS_DIR", str(tmp_path / "claims"))

    fx = UpdateFixture(tmp_path)
    c1 = fx.publish({"plugins/ade-yolo/server/index.mjs": "export const v = 2;\n"}, "v2")

    # Configure stateful fake paseo where enable fails persistently (even on rollback).
    fx.set_paseo({
        "stateful": True,
        "plugins": _sample_plugins(fx.machine, fx.outside),
        "enable_fail": {"ade-yolo": "plugin failed to start: bad export"},
    })
    monkeypatch.setenv("HOME", str(fx.home))
    monkeypatch.setenv("SKILL_EVERYWHERE_ADE", str(fx.machine / "skills"))
    monkeypatch.setenv("ADE_DEV_CHECKOUT", str(fx.machine.resolve()))
    monkeypatch.setenv("ADE_UPDATE_CANONICAL_REPO", str(fx.machine.resolve()))
    monkeypatch.delenv("ADE_ROOT", raising=False)
    monkeypatch.setenv("ADE_GUI_BUILD", "0")
    monkeypatch.setenv("ADE_PLUGIN_RELOAD_STATE", str(fx.reload_state))
    monkeypatch.setenv("FAKE_PASEO_CFG", str(fx.paseo_cfg))
    monkeypatch.setenv("FAKE_PASEO_LOG", str(fx.paseo_log))
    monkeypatch.setenv("PASEO_CLI", str(fx.fake_paseo))

    state = tmp_path / "state" / "update-auto.json"
    hold_file = tmp_path / "cfg" / "update-auto.hold"
    pings: list[str] = []
    t0 = 1_800_000_000.0
    mod._write_state(state, {"schema_version": 1, "first_seen": {"djbclark-ade": {c1: mod._format_utc(t0 - 15 * 3600)}}})

    rc = mod.run_promote(
        repo=fx.machine,
        as_json=True,
        state_path=state,
        hold_file=hold_file,
        ring=0,
        soak_hours=12.0,
        now_epoch=t0,
        update_bin=fx.bin_dir / "ade-update",
        ping_fn=pings.append,
        claims_mod=claims_lib,
        host_name="vps-hub",
        include_ops=False,
        paseo_ls=lambda: ([], None),
    )
    assert rc == mod.EXIT_ERROR
    out = json.loads(capsys.readouterr().out)
    row = out["checkouts"]["djbclark-ade"]
    assert row["outcome"] == "rolled_back"
    assert any(f["id"] == "ade-yolo" and f["re_enable_cmd"] == "paseo plugin enable ade-yolo" for f in row["plugin_reload_failures"])
    assert "paseo plugin enable ade-yolo" in row["detail"]

    # Hold record and hermes-ping both carry the full uncut plugin id and recovery command!
    assert hold_file.is_file()
    hold_text = hold_file.read_text(encoding="utf-8")
    assert "paseo plugin enable ade-yolo" in hold_text
    assert any("paseo plugin enable ade-yolo" in p for p in pings)

    # Rollback relink attempted to re-enable ade-yolo (even though it was disabled!).
    assert fx.paseo_calls().count(["plugin", "enable", "ade-yolo"]) == 2

    # Doctor sees the still-disabled plugin and fails with status="error" + re-enable command!
    paseo_cfg_now = json.loads(fx.paseo_cfg.read_text(encoding="utf-8"))

    def doc_runner(argv: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
        if argv == ["paseo", "plugin", "ls", "--json"]:
            return subprocess.CompletedProcess(argv, 0, json.dumps(paseo_cfg_now["plugins"]), "")
        if argv == ["paseo", "daemon", "status", "--json"]:
            return subprocess.CompletedProcess(argv, 0, json.dumps({"startedAt": "2026-12-16T18:40:41.402Z"}), "")
        if argv[0] == "git":
            return subprocess.run(argv, cwd=cwd, capture_output=True, text=True, check=False)
        return subprocess.CompletedProcess(argv, 0, "", "")

    doc_rows = ai.observe_stale_checkout_plugins(
        fx.machine, runner=doc_runner, reload_state_path=fx.reload_state,
    )
    by_id = {o.id: o for o in doc_rows}
    assert by_id["ade-yolo"].status == "error"
    assert "paseo plugin enable ade-yolo" in by_id["ade-yolo"].detail


def test_promote_rollback_recovers_disabled_plugin_when_enable_succeeds_on_rollback(
    tmp_path: Path, monkeypatch, capsys,
):
    mod = _load_script_module("ade_update_auto_recover_test", ADE_UPDATE_AUTO)
    claims_lib = _load_script_module("ade_claims_recover_test", REPO / "bin" / "ade_claims.py")
    monkeypatch.setenv("ADE_CLAIMS_DIR", str(tmp_path / "claims"))

    fx = UpdateFixture(tmp_path)
    c1 = fx.publish({"plugins/ade-yolo/server/index.mjs": "export const v = 2;\n"}, "v2")

    # Enable fails ONCE on broken c1, then succeeds after rollback restores c0.
    fx.set_paseo({
        "stateful": True,
        "enable_fail_once": True,
        "plugins": _sample_plugins(fx.machine, fx.outside),
        "enable_fail": {"ade-yolo": "broken v2 syntax"},
    })
    monkeypatch.setenv("HOME", str(fx.home))
    monkeypatch.setenv("SKILL_EVERYWHERE_ADE", str(fx.machine / "skills"))
    monkeypatch.setenv("ADE_DEV_CHECKOUT", str(fx.machine.resolve()))
    monkeypatch.setenv("ADE_UPDATE_CANONICAL_REPO", str(fx.machine.resolve()))
    monkeypatch.delenv("ADE_ROOT", raising=False)
    monkeypatch.setenv("ADE_GUI_BUILD", "0")
    monkeypatch.setenv("ADE_PLUGIN_RELOAD_STATE", str(fx.reload_state))
    monkeypatch.setenv("FAKE_PASEO_CFG", str(fx.paseo_cfg))
    monkeypatch.setenv("FAKE_PASEO_LOG", str(fx.paseo_log))
    monkeypatch.setenv("PASEO_CLI", str(fx.fake_paseo))

    state = tmp_path / "state" / "update-auto.json"
    hold_file = tmp_path / "cfg" / "update-auto.hold"
    t0 = 1_800_000_000.0
    mod._write_state(state, {"schema_version": 1, "first_seen": {"djbclark-ade": {c1: mod._format_utc(t0 - 15 * 3600)}}})

    rc = mod.run_promote(
        repo=fx.machine,
        as_json=True,
        state_path=state,
        hold_file=hold_file,
        ring=0,
        soak_hours=12.0,
        now_epoch=t0,
        update_bin=fx.bin_dir / "ade-update",
        ping_fn=lambda _: None,
        claims_mod=claims_lib,
        host_name="vps-hub",
        include_ops=False,
        paseo_ls=lambda: ([], None),
    )
    assert rc == mod.EXIT_ERROR
    out = json.loads(capsys.readouterr().out)
    row = out["checkouts"]["djbclark-ade"]
    assert row["rollback_recovered_plugins"] == ["ade-yolo"]
    # Plugin is now back to enabled=True and disabled_plugins marker cleared!
    paseo_cfg_now = json.loads(fx.paseo_cfg.read_text(encoding="utf-8"))
    yolo_row = next(p for p in paseo_cfg_now["plugins"] if p["id"] == "ade-yolo")
    assert yolo_row["enabled"] is True
    persisted = json.loads(fx.reload_state.read_text(encoding="utf-8"))
    assert persisted["repos"][str(fx.machine.resolve())]["disabled_plugins"] == {}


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

    _commit(seed, "c2", {"plugins/ade-yolo/index.mjs": "v2\n"})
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

    rows = ai.observe_stale_checkout_plugins(
        repo, runner=runner, reload_state_path=tmp_path / "no-state.json",
    )
    by_id = {row.id: row for row in rows}
    assert set(by_id) == {"ade-claim", "ade-disabled", "ade-yolo"}

    assert by_id["ade-yolo"].kind == "paseo-plugin"
    assert by_id["ade-yolo"].status == "warn"
    assert "paseo daemon status (startedAt)" in by_id["ade-yolo"].detail
    assert "paseo plugin disable ade-yolo && paseo plugin enable ade-yolo" in by_id["ade-yolo"].detail

    assert by_id["ade-claim"].status == "ok"
    assert "paseo daemon status (startedAt)" in by_id["ade-claim"].detail

    assert by_id["ade-disabled"].status == "warn"
    assert "paseo plugin enable ade-disabled" in by_id["ade-disabled"].detail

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

    rows = ai.observe_stale_checkout_plugins(
        repo, runner=runner, reload_state_path=tmp_path / "no-state.json",
    )
    by_id = {row.id: row for row in rows}
    assert set(by_id) == {"ade-claim", "ade-disabled", "ade-yolo"}
    assert by_id["ade-yolo"].status == "warn"
    assert "process start time (ps pid 4243)" in by_id["ade-yolo"].detail
    assert "paseo plugin disable ade-yolo && paseo plugin enable ade-yolo" in by_id["ade-yolo"].detail
    assert by_id["ade-claim"].status == "ok"
    assert "process start time (ps pid 4243)" in by_id["ade-claim"].detail
    assert ["ps", "-o", "lstart=", "-p", "4243"] in seen_argv


def test_doctor_clears_warning_after_ade_update_reload_marker(tmp_path: Path):
    repo, outside = _make_doctor_git_repo(tmp_path)
    head_sha = _sh("git", "rev-parse", "HEAD", cwd=repo)
    plugins = _sample_plugins(repo, outside)
    state_file = tmp_path / "plugin-reloads.json"
    state_file.write_text(json.dumps({
        "version": 1,
        "repos": {
            str(repo.resolve()): {
                "disabled_plugins": {},
                "reloaded_at": {
                    "ade-yolo": {"rev": head_sha, "at": "2026-12-16T22:15:00Z"},
                },
            }
        },
    }), encoding="utf-8")

    def runner(argv: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
        if argv == ["paseo", "plugin", "ls", "--json"]:
            return subprocess.CompletedProcess(argv, 0, json.dumps(plugins), "")
        if argv == ["paseo", "daemon", "status", "--json"]:
            return subprocess.CompletedProcess(argv, 0, json.dumps({"startedAt": "2026-12-16T18:40:41.402Z"}), "")
        if argv[0] == "git":
            return subprocess.run(argv, cwd=cwd, capture_output=True, text=True, check=False)
        raise AssertionError(f"unexpected command: {argv}")

    rows = ai.observe_stale_checkout_plugins(repo, runner=runner, reload_state_path=state_file)
    by_id = {row.id: row for row in rows}
    assert by_id["ade-yolo"].status == "ok"
    assert "reloaded by ade-update" in by_id["ade-yolo"].detail

    # A subsequent commit to plugins/ade-yolo after the reload rev triggers warn again!
    _commit(repo, "post-reload yolo edit", {"plugins/ade-yolo/server/index.mjs": "export const yolo = 3;\n"})
    rows2 = ai.observe_stale_checkout_plugins(repo, runner=runner, reload_state_path=state_file)
    by_id2 = {row.id: row for row in rows2}
    assert by_id2["ade-yolo"].status == "warn"
    assert "changed since ade-update reload" in by_id2["ade-yolo"].detail


def test_doctor_catches_late_pull_of_older_commit_via_reflog(tmp_path: Path):
    repo = tmp_path / "ade"
    outside = tmp_path / "outside"
    repo.mkdir()
    (outside / "plugins" / "ade-coord").mkdir(parents=True)
    _sh("git", "init", "-q", "-b", "master", str(repo))
    c0 = _commit(
        repo, "base",
        {"plugins/ade-yolo/server/index.mjs": "export const v = 1;\n"},
        commit_date="2026-12-10T00:00:00Z",
    )
    # Second commit has a committer date BEFORE daemon start (Dec 16 18:40Z),
    # simulating an older PR commit fast-forwarded into the checkout AFTER daemon start.
    _commit(
        repo, "older-dated commit pulled late",
        {"plugins/ade-yolo/server/index.mjs": "export const v = 2;\n"},
        commit_date="2026-12-15T12:00:00Z",
    )
    plugins = [p for p in _sample_plugins(repo, outside) if p["id"] == "ade-yolo"]

    def runner(argv: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
        if argv == ["paseo", "plugin", "ls", "--json"]:
            return subprocess.CompletedProcess(argv, 0, json.dumps(plugins), "")
        if argv == ["paseo", "daemon", "status", "--json"]:
            return subprocess.CompletedProcess(argv, 0, json.dumps({"startedAt": "2026-12-16T18:40:41Z"}), "")
        if argv[:5] == ["git", "--no-optional-locks", "-C", str(repo.resolve()), "rev-parse"] and argv[-1].startswith("HEAD@{"):
            # Simulate reflog saying checkout was at c0 when daemon started.
            return subprocess.CompletedProcess(argv, 0, c0 + "\n", "")
        if argv[0] == "git":
            return subprocess.run(argv, cwd=cwd, capture_output=True, text=True, check=False)
        raise AssertionError(f"unexpected command: {argv}")

    rows = ai.observe_stale_checkout_plugins(
        repo, runner=runner, reload_state_path=tmp_path / "no-state.json",
    )
    assert len(rows) == 1
    assert rows[0].id == "ade-yolo"
    assert rows[0].status == "warn"
    assert "reflog" in rows[0].detail
    assert "paseo plugin disable ade-yolo && paseo plugin enable ade-yolo" in rows[0].detail


def test_doctor_warns_when_daemon_start_time_unavailable(tmp_path: Path):
    repo, outside = _make_doctor_git_repo(tmp_path)
    plugins = [p for p in _sample_plugins(repo, outside) if p["enabled"]]

    def runner(argv: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
        if argv == ["paseo", "plugin", "ls", "--json"]:
            return subprocess.CompletedProcess(argv, 0, json.dumps(plugins), "")
        if argv == ["paseo", "daemon", "status", "--json"]:
            return subprocess.CompletedProcess(argv, 1, "", "daemon status failed")
        raise AssertionError(f"unexpected command: {argv}")

    rows = ai.observe_stale_checkout_plugins(
        repo, runner=runner, reload_state_path=tmp_path / "no-state.json",
    )
    assert len(rows) == 1
    assert rows[0].kind == "paseo-plugin"
    assert rows[0].id == "checkout-plugins"
    assert rows[0].status == "warn"
    assert "ade-yolo" in rows[0].detail


def test_doctor_integration_fails_on_ade_update_disabled_plugin_and_stays_zero_on_warn(
    tmp_path: Path, monkeypatch,
):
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
    state_file = tmp_path / "plugin-reloads.json"
    monkeypatch.setenv("ADE_PLUGIN_RELOAD_STATE", str(state_file))
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setattr(
        ai.shutil, "which",
        lambda name: "/usr/bin/paseo" if name == "paseo" else None,
    )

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
        settings_path=fake_home / ".claude" / "settings.json",
    )
    assert rc == 0, [(o.kind, o.id, o.status, o.detail) for o in obs if o.status not in ("ok", "warn")]
    plugin_rows = [o for o in obs if o.kind == "paseo-plugin"]
    by_id = {o.id: o for o in plugin_rows}
    assert by_id["ade-yolo"].status == "warn"
    assert "paseo plugin disable ade-yolo && paseo plugin enable ade-yolo" in by_id["ade-yolo"].detail
    assert by_id["ade-claim"].status == "ok"

    # Now record ade-disabled as left disabled by ade-update -> doctor must exit 1 (error)!
    state_file.write_text(json.dumps({
        "version": 1,
        "repos": {
            str(repo.resolve()): {
                "disabled_plugins": {
                    "ade-disabled": {
                        "dir": "plugins/ade-disabled",
                        "stage": "enable",
                        "error": "enable failed",
                        "re_enable_cmd": "paseo plugin enable ade-disabled",
                        "at": "2026-12-20T19:00:00Z",
                    }
                },
                "reloaded_at": {},
            }
        },
    }), encoding="utf-8")
    obs2, rc2 = ai.doctor(
        catalog,
        runner=runner,
        skip_jobs=True,
        skip_credential_bak=True,
        wiring_home=fake_home,
        settings_path=fake_home / ".claude" / "settings.json",
    )
    assert rc2 == 1
    by_id2 = {o.id: o for o in obs2 if o.kind == "paseo-plugin"}
    assert by_id2["ade-disabled"].status == "error"
    assert "paseo plugin enable ade-disabled" in by_id2["ade-disabled"].detail


def test_persistent_failure_on_one_plugin_does_not_recycle_healthy_plugin(tmp_path: Path):
    """Probe P1: while one plugin's enable keeps failing, subsequent runs do not re-cycle
    healthy plugins already reloaded at the target rev, and diff from each plugin's own
    reloaded_at rev when HEAD advances further."""
    fx = UpdateFixture(tmp_path)
    c0 = _sh("git", "rev-parse", "HEAD", cwd=fx.machine)
    fx.set_paseo({
        "stateful": True,
        "plugins": _sample_plugins(fx.machine, fx.outside),
        "enable_fail": {"ade-yolo": "broken plugin code"},
    })
    c1 = fx.publish({
        "plugins/ade-yolo/server/index.mjs": "export const v = 2;\n",
        "plugins/ade-claim/server/index.mjs": "export const v = 2;\n",
    })

    # Run 1: ade-claim reloads cleanly, ade-yolo fails enable (exit 4).
    r1 = fx.run_update("--json")
    assert r1.returncode == 4, r1.stdout + r1.stderr
    d1 = json.loads(r1.stdout)
    assert [row["id"] for row in d1["plugin_reloads"]["reloaded"]] == ["ade-claim"]
    assert [row["id"] for row in d1["plugin_reloads"]["failed"]] == ["ade-yolo"]
    assert fx.paseo_calls() == [
        ["plugin", "ls", "--json"],
        ["plugin", "disable", "ade-claim"],
        ["plugin", "enable", "ade-claim"],
        ["plugin", "disable", "ade-yolo"],
        ["plugin", "enable", "ade-yolo"],
    ]
    st1 = json.loads(fx.reload_state.read_text(encoding="utf-8"))["repos"][str(fx.machine.resolve())]
    assert st1["pending_from_rev"] == c0
    assert st1["reloaded_at"]["ade-claim"]["rev"] == c1

    # Check mode on retry: only ade-yolo should appear in would_reload, not ade-claim.
    fx.clear_paseo_log()
    rc_chk = fx.run_update("--check", "--json")
    assert rc_chk.returncode == 0, rc_chk.stdout + rc_chk.stderr
    d_chk = json.loads(rc_chk.stdout)
    assert [row["id"] for row in d_chk["plugin_reloads"]["would_reload"]] == ["ade-yolo"]
    assert fx.paseo_calls() == [["plugin", "ls", "--json"]]

    # Run 2 (no HEAD movement): retries enable ade-yolo only; ade-claim is NOT cycled again.
    fx.clear_paseo_log()
    r2 = fx.run_update("--json")
    assert r2.returncode == 4, r2.stdout + r2.stderr
    d2 = json.loads(r2.stdout)
    assert d2["plugin_reloads"]["reloaded"] == []
    assert [row["id"] for row in d2["plugin_reloads"]["failed"]] == ["ade-yolo"]
    assert fx.paseo_calls() == [
        ["plugin", "ls", "--json"],
        ["plugin", "enable", "ade-yolo"],
    ]

    # Run 3: HEAD advances c1 -> c2 touching only ade-yolo; ade-claim diffs c1..c2 and is NOT cycled.
    fx.clear_paseo_log()
    fx.publish({"plugins/ade-yolo/server/index.mjs": "export const v = 3;\n"})
    r3 = fx.run_update("--json")
    assert r3.returncode == 4, r3.stdout + r3.stderr
    assert fx.paseo_calls() == [
        ["plugin", "ls", "--json"],
        ["plugin", "enable", "ade-yolo"],
    ]

    # Run 4: HEAD advances c2 -> c3 touching ade-claim; ade-claim diffs c1..c3 and DOES reload.
    fx.clear_paseo_log()
    c3 = fx.publish({"plugins/ade-claim/server/index.mjs": "export const v = 3;\n"})
    r4 = fx.run_update("--json")
    assert r4.returncode == 4, r4.stdout + r4.stderr
    d4 = json.loads(r4.stdout)
    assert [row["id"] for row in d4["plugin_reloads"]["reloaded"]] == ["ade-claim"]
    assert fx.paseo_calls() == [
        ["plugin", "ls", "--json"],
        ["plugin", "enable", "ade-yolo"],
        ["plugin", "disable", "ade-claim"],
        ["plugin", "enable", "ade-claim"],
    ]

    # Run 5: ade-yolo is fixed; enable succeeds, ade-claim is already at c3, pending_from_rev clears.
    cfg = json.loads(fx.paseo_cfg.read_text(encoding="utf-8"))
    cfg["enable_fail"] = {}
    fx.set_paseo(cfg)
    fx.clear_paseo_log()
    r5 = fx.run_update("--json")
    assert r5.returncode == 0, r5.stdout + r5.stderr
    d5 = json.loads(r5.stdout)
    assert [row["id"] for row in d5["plugin_reloads"]["reloaded"]] == ["ade-yolo"]
    assert fx.paseo_calls() == [
        ["plugin", "ls", "--json"],
        ["plugin", "enable", "ade-yolo"],
    ]
    st5 = json.loads(fx.reload_state.read_text(encoding="utf-8"))["repos"][str(fx.machine.resolve())]
    assert st5["pending_from_rev"] is None
    assert st5["last_reloaded_rev"] == c3
    assert st5["disabled_plugins"] == {}


def test_wrong_typed_plugin_reload_state_does_not_crash_ade_update(tmp_path: Path):
    """Probe P2: malformed field types in plugin-reloads.json must not crash ade-update
    with TypeError/AttributeError or break JSON output and disabled-marker persistence."""
    # Case A: non-string pending_from_rev / last_reloaded_rev.
    fx_a = UpdateFixture(tmp_path / "a")
    fx_a.set_paseo({"plugins": _sample_plugins(fx_a.machine, fx_a.outside)})
    fx_a.reload_state.parent.mkdir(parents=True, exist_ok=True)
    fx_a.reload_state.write_text(
        json.dumps({
            "version": 1,
            "repos": {
                str(fx_a.machine.resolve()): {
                    "pending_from_rev": 123,
                    "last_reloaded_rev": ["bad"],
                    "disabled_plugins": {},
                    "reloaded_at": {},
                }
            },
        }),
        encoding="utf-8",
    )
    ra = fx_a.run_update("--json")
    assert ra.returncode == 0, ra.stdout + ra.stderr
    da = json.loads(ra.stdout)
    assert da["exit"] == 0

    # Case B: non-dict disabled_plugins / reloaded_at with an enable failure still emits JSON
    # and persists the disabled_plugins marker cleanly.
    fx_b = UpdateFixture(tmp_path / "b")
    fx_b.set_paseo({
        "plugins": _sample_plugins(fx_b.machine, fx_b.outside),
        "enable_fail": {"ade-yolo": "boom"},
    })
    fx_b.reload_state.parent.mkdir(parents=True, exist_ok=True)
    fx_b.reload_state.write_text(
        json.dumps({
            "version": 1,
            "repos": {
                str(fx_b.machine.resolve()): {
                    "pending_from_rev": 999,
                    "disabled_plugins": [],
                    "reloaded_at": "not-a-dict",
                }
            },
        }),
        encoding="utf-8",
    )
    fx_b.publish({"plugins/ade-yolo/server/index.mjs": "export const v = 2;\n"})
    rb = fx_b.run_update("--json")
    assert rb.returncode == 4, rb.stdout + rb.stderr
    db = json.loads(rb.stdout)
    assert db["exit"] == 4
    assert db["plugin_reloads"]["failed"][0]["id"] == "ade-yolo"
    st_b = json.loads(fx_b.reload_state.read_text(encoding="utf-8"))["repos"][str(fx_b.machine.resolve())]
    assert isinstance(st_b["disabled_plugins"], dict)
    assert "ade-yolo" in st_b["disabled_plugins"]
    assert isinstance(st_b["reloaded_at"], dict)

    # Case C: non-dict repo entry under repos[key].
    fx_c = UpdateFixture(tmp_path / "c")
    fx_c.set_paseo({"plugins": _sample_plugins(fx_c.machine, fx_c.outside)})
    fx_c.reload_state.parent.mkdir(parents=True, exist_ok=True)
    fx_c.reload_state.write_text(
        json.dumps({"version": 1, "repos": {str(fx_c.machine.resolve()): ["corrupt"]}}),
        encoding="utf-8",
    )
    rc = fx_c.run_update("--json")
    assert rc.returncode == 0, rc.stdout + rc.stderr
    assert json.loads(rc.stdout)["exit"] == 0


def test_rollback_reloads_plugin_even_when_prior_reloaded_at_matches_rollback_target(tmp_path: Path):
    """Adversary r3 A/B probe: if ade-yolo was reloaded at N, then moved N -> S while the
    daemon was down (daemon later restarts and loads S), rolling back to N via
    `--to N --allow-detached --plugin-reload-from S` MUST reload ade-yolo (the per-plugin
    `reloaded_at` skip applies only during an active pending-retry episode)."""
    fx = UpdateFixture(tmp_path)
    fx.set_paseo({"plugins": _sample_plugins(fx.machine, fx.outside)})

    # 1. Move c0 -> N touching ade-yolo; ade-yolo reloads and records reloaded_at[ade-yolo].rev = N.
    n_rev = fx.publish({"plugins/ade-yolo/server/index.mjs": "export const v = 'N';\n"})
    r1 = fx.run_update("--json")
    assert r1.returncode == 0, r1.stdout + r1.stderr
    assert [row["id"] for row in json.loads(r1.stdout)["plugin_reloads"]["reloaded"]] == ["ade-yolo"]
    st1 = json.loads(fx.reload_state.read_text(encoding="utf-8"))["repos"][str(fx.machine.resolve())]
    assert st1["reloaded_at"]["ade-yolo"]["rev"] == n_rev

    # 2. Move N -> S touching ade-yolo while daemon is unreachable -> sets pending_from_rev = N.
    fx.set_paseo({"plugins": _sample_plugins(fx.machine, fx.outside), "ls_rc": 1})
    s_rev = fx.publish({"plugins/ade-yolo/server/index.mjs": "export const v = 'S';\n"})
    r2 = fx.run_update("--json")
    assert r2.returncode == 0, r2.stdout + r2.stderr
    st2 = json.loads(fx.reload_state.read_text(encoding="utf-8"))["repos"][str(fx.machine.resolve())]
    assert st2["pending_from_rev"] == n_rev

    # 3. Daemon comes back (now running S), and rollback runs back to N with --plugin-reload-from S.
    fx.set_paseo({"plugins": _sample_plugins(fx.machine, fx.outside)})
    fx.clear_paseo_log()
    _sh("git", "checkout", "-q", "--detach", n_rev, cwd=fx.machine)
    r3 = fx.run_update("--to", n_rev, "--allow-detached", "--plugin-reload-from", s_rev, "--json")
    assert r3.returncode == 0, r3.stdout + r3.stderr
    d3 = json.loads(r3.stdout)
    assert [row["id"] for row in d3["plugin_reloads"]["reloaded"]] == ["ade-yolo"]
    assert fx.paseo_calls() == [
        ["plugin", "ls", "--json"],
        ["plugin", "disable", "ade-yolo"],
        ["plugin", "enable", "ade-yolo"],
    ]
    st3 = json.loads(fx.reload_state.read_text(encoding="utf-8"))["repos"][str(fx.machine.resolve())]
    assert st3["pending_from_rev"] is None


def test_rollback_with_carried_pending_rev_unions_plugin_reload_from_diff(tmp_path: Path):
    """Adversary r4 probe: during a carried pending episode (A -> B while daemon was down,
    setting pending_from_rev = A), a subsequent move B -> C changes ade-claim (reloaded at C)
    and ade-yolo (enable fails, rc 4, keeping pending_from_rev = A). Rolling back to B with
    `--to B --allow-detached --plugin-reload-from C` MUST reload ade-claim (changed only in
    B..C) in addition to recovering ade-yolo, and `--check` must report it too."""
    fx = UpdateFixture(tmp_path)
    rev_a = _sh("git", "rev-parse", "HEAD", cwd=fx.machine)

    # 1. Promote A -> B touching only ade-yolo while daemon is unreachable -> sets pending_from_rev = A.
    fx.set_paseo({"stateful": True, "plugins": _sample_plugins(fx.machine, fx.outside), "ls_rc": 1})
    rev_b = fx.publish({"plugins/ade-yolo/server/index.mjs": "export const v = 'B';\n"})
    r1 = fx.run_update("--json")
    assert r1.returncode == 0, r1.stdout + r1.stderr
    st1 = json.loads(fx.reload_state.read_text(encoding="utf-8"))["repos"][str(fx.machine.resolve())]
    assert st1["pending_from_rev"] == rev_a

    # 2. Daemon comes back; promote B -> C touching both ade-claim (changed ONLY in B..C) and ade-yolo.
    #    ade-claim reloads at C; ade-yolo enable fails (rc 4) so pending_from_rev stays A.
    fx.set_paseo({
        "stateful": True,
        "plugins": _sample_plugins(fx.machine, fx.outside),
        "enable_fail": {"ade-yolo": "broken in C"},
    })
    rev_c = fx.publish({
        "plugins/ade-claim/server/index.mjs": "export const v = 'C';\n",
        "plugins/ade-yolo/server/index.mjs": "export const v = 'C';\n",
    })
    r2 = fx.run_update("--json")
    assert r2.returncode == 4, r2.stdout + r2.stderr
    d2 = json.loads(r2.stdout)
    assert [row["id"] for row in d2["plugin_reloads"]["reloaded"]] == ["ade-claim"]
    assert [row["id"] for row in d2["plugin_reloads"]["failed"]] == ["ade-yolo"]
    st2 = json.loads(fx.reload_state.read_text(encoding="utf-8"))["repos"][str(fx.machine.resolve())]
    assert st2["pending_from_rev"] == rev_a
    assert st2["reloaded_at"]["ade-claim"]["rev"] == rev_c

    # 3. Roll back checkout to B (ade-yolo fixed in B) and run --to B --allow-detached --plugin-reload-from C.
    cfg = json.loads(fx.paseo_cfg.read_text(encoding="utf-8"))
    cfg["enable_fail"] = {}
    fx.set_paseo(cfg)
    _sh("git", "checkout", "-q", "--detach", rev_b, cwd=fx.machine)

    # First verify --check consistency on the detached rollback target (rec_rev=C is off A..B).
    fx.clear_paseo_log()
    r_chk = fx.run_update("--check", "--to", rev_b, "--allow-detached", "--json")
    assert r_chk.returncode == 0, r_chk.stdout + r_chk.stderr
    d_chk = json.loads(r_chk.stdout)
    would_ids = {row["id"] for row in d_chk["plugin_reloads"]["would_reload"]}
    assert {"ade-claim", "ade-yolo"}.issubset(would_ids), d_chk["plugin_reloads"]

    # Now apply rollback: must recover ade-yolo AND reload ade-claim back to B.
    fx.clear_paseo_log()
    r3 = fx.run_update("--to", rev_b, "--allow-detached", "--plugin-reload-from", rev_c, "--json")
    assert r3.returncode == 0, r3.stdout + r3.stderr
    d3 = json.loads(r3.stdout)
    reloaded_ids = [row["id"] for row in d3["plugin_reloads"]["reloaded"]]
    assert "ade-claim" in reloaded_ids, d3["plugin_reloads"]
    assert "ade-yolo" in reloaded_ids, d3["plugin_reloads"]
    assert ["plugin", "disable", "ade-claim"] in fx.paseo_calls()
    assert ["plugin", "enable", "ade-claim"] in fx.paseo_calls()
    st3 = json.loads(fx.reload_state.read_text(encoding="utf-8"))["repos"][str(fx.machine.resolve())]
    assert st3["pending_from_rev"] is None


def test_rollback_with_carried_pending_rev_unions_old_rev_even_without_reloaded_at_marker(tmp_path: Path):
    """Even when a plugin has no `reloaded_at` record (e.g. daemon restarted at C),
    rolling back C -> B while pending_from_rev = A still diffs C..B via `--plugin-reload-from C`."""
    fx = UpdateFixture(tmp_path)
    rev_a = _sh("git", "rev-parse", "HEAD", cwd=fx.machine)
    fx.set_paseo({"plugins": _sample_plugins(fx.machine, fx.outside), "ls_rc": 1})
    rev_b = fx.publish({"plugins/ade-yolo/server/index.mjs": "export const v = 'B';\n"})
    assert fx.run_update("--json").returncode == 0
    rev_c = fx.publish({"plugins/ade-claim/server/index.mjs": "export const v = 'C';\n"})
    assert fx.run_update("--json").returncode == 0
    st = json.loads(fx.reload_state.read_text(encoding="utf-8"))["repos"][str(fx.machine.resolve())]
    assert st["pending_from_rev"] == rev_a
    assert "ade-claim" not in st.get("reloaded_at", {})

    fx.set_paseo({"plugins": _sample_plugins(fx.machine, fx.outside)})
    fx.clear_paseo_log()
    _sh("git", "checkout", "-q", "--detach", rev_b, cwd=fx.machine)
    r3 = fx.run_update("--to", rev_b, "--allow-detached", "--plugin-reload-from", rev_c, "--json")
    assert r3.returncode == 0, r3.stdout + r3.stderr
    reloaded_ids = [row["id"] for row in json.loads(r3.stdout)["plugin_reloads"]["reloaded"]]
    assert "ade-claim" in reloaded_ids
    assert "ade-yolo" in reloaded_ids
