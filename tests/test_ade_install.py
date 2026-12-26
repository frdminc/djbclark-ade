"""ade-install catalog / plan / doctor / bounded apply."""
from __future__ import annotations

import datetime
import json
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
BIN = REPO / "bin"
FIX = REPO / "tests" / "fixtures" / "install_catalog"
LEGACY_INSTALL = REPO / "tests" / "fixtures" / "config" / "legacy" / "config" / "install.toml"
sys.path.insert(0, str(BIN))
import ade_install as ai  # noqa: E402
import ade_user_install as aui  # noqa: E402


@pytest.fixture(autouse=True)
def _hermetic_home(tmp_path_factory, monkeypatch):
    """Never read the operator's real HOME: ``doctor`` defaults reach the credential-bak vault
    (a real one, inside its delete-after window, made two doctor tests exit 1 on the operator's Mac
    and not in CI), the TUI config files and the skill links."""
    home = tmp_path_factory.mktemp("home")
    monkeypatch.setenv("HOME", str(home))
    for var in ("CODEX_HOME", "HERMES_HOME", "OPS_ROOT"):
        monkeypatch.delenv(var, raising=False)


def _run(*args: str, root: Path | None = None) -> subprocess.CompletedProcess:
    argv = [sys.executable, "-I", "-B", str(BIN / "ade-install"), *args]
    if root is not None:
        argv[4:4] = ["--root", str(root)]
    return subprocess.run(argv, capture_output=True, text=True, cwd=str(REPO), check=False)


def _fixture_root(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    (root / "config").mkdir(parents=True)
    (root / "config" / "install.toml").write_text((FIX / "minimal.toml").read_text())
    (root / "config" / "install.schema.json").write_text(
        (REPO / "config" / "install.schema.json").read_text()
    )
    return root


def test_repo_install_toml_checks_clean():
    catalog = ai.load_catalog(root=REPO)
    assert catalog.data["schema_version"] == 1
    assert len(catalog.components) >= 20
    assert len(catalog.keys) >= 6
    assert len(catalog.logins) >= 4
    ids = [c["id"] for c in catalog.components]
    assert len(ids) == len(set(ids))
    assert "pi" in ids and "sudo-secretspec" in ids
    by_id = {c["id"]: c for c in catalog.components}
    assert by_id["just"].get("install_argv")
    assert by_id["uv"].get("install_argv")
    assert by_id["git"].get("needs_system") is True
    assert by_id["git"].get("system_argv")
    assert by_id["git"].get("system_argv_darwin") == ["brew", "install", "git"]
    assert by_id["aiuse"].get("install_argv")
    assert by_id["sudo-secretspec"].get("needs_system") is True
    assert by_id["sudo-secretspec"].get("system_argv_darwin") == [
        "brew",
        "install",
        "frdminc/sudo-secretspec/sudo-secretspec",
    ]
    assert by_id["sudo-secretspec"].get("probe_argv") == ["sudo-secretspec", "doctor"]
    # Linux: multi-step helper via install_argv; no single system_argv / no pinned URL.
    assert by_id["sudo-secretspec"].get("system_argv") is None
    assert by_id["sudo-secretspec"].get("install_argv") == [
        "{bin}/ade-user-install",
        "sudo-secretspec",
        "--prefix",
        "{prefix}",
    ]
    assert "ade-user-install" in (by_id["sudo-secretspec"].get("install") or "")
    assert by_id["claude-code"].get("install_argv") == [
        "npm",
        "install",
        "-g",
        "@anthropic-ai/claude-code",
    ]
    assert by_id["codex"].get("install_argv") == ["npm", "install", "-g", "@openai/codex"]
    assert by_id["node"].get("probe_argv") == ["node", "--version"]
    assert by_id["node"].get("system_argv") == ["apt-get", "install", "-y", "nodejs", "npm"]
    assert by_id["npm"].get("needs_system") is True
    assert by_id["npm"].get("system_argv") == ["apt-get", "install", "-y", "nodejs", "npm"]
    assert by_id["npm"].get("system_argv_darwin") == ["brew", "install", "node"]
    assert by_id["npm"].get("probe_argv") == ["npm", "--version"]
    assert by_id["npm"].get("presence") == "npm"
    assert by_id["cursor-cli"].get("presence") == "agent"
    assert by_id["cursor-cli"].get("probe_argv") == ["agent", "--version"]
    assert by_id["cursor-cli"].get("update_argv") == ["agent", "update"]
    assert by_id["cursor-cli"].get("install_argv") == [
        "{bin}/ade-user-install",
        "cursor-cli",
        "--prefix",
        "{prefix}",
    ]
    assert by_id["hermes"].get("chosen") is True
    assert by_id["hermes"].get("probe_argv") == ["hermes", "doctor"]
    assert by_id["hermes"].get("update_argv") == ["hermes", "update"]
    assert by_id["hermes"].get("install_argv") == ["{bin}/ade-user-install", "hermes"]
    assert by_id["peer-link"].get("install_argv") is None  # private; prose only
    assert by_id["litellm"].get("install_argv") is None  # fork/role; prose only
    assert by_id["grok-bot-setup"].get("install_argv") == [
        "npm",
        "install",
        "-g",
        "--ignore-scripts",
        "grok-bot-setup",
    ]
    assert by_id["grok-bot-setup"].get("probe_argv") == ["adapters", "help"]
    assert by_id["1password"].get("needs_system") is True
    assert by_id["1password"].get("system_argv_darwin") == [
        "brew",
        "install",
        "--cask",
        "1password",
        "1password-cli",
    ]
    assert by_id["omp"]["class"] == "never"
    assert by_id["opencode"]["class"] == "never"
    assert by_id["crush"]["class"] == "never"
    assert by_id["paseo-plugin-session-guard"]["class"] == "offered"
    assert by_id["paseo-plugin-session-guard"]["chosen"] is True
    assert by_id["paseo-plugin-tell-agent"]["chosen"] is True

    assert by_id["graft"]["class"] == "hard"
    assert by_id["graft"].get("probe_argv") == ["graft", "--version"]
    assert by_id["ade-claim"].get("paseo_plugin") == "ade-claim"
    assert by_id["ade-claim"].get("chosen") is False
    assert by_id["ade-claim"].get("install_argv") is None
    assert by_id["ade-yolo"].get("paseo_plugin") == "ade-yolo"
    assert by_id["ade-yolo"].get("chosen") is False
    assert by_id["ade-yolo"].get("install_argv") is None
    proc = _run("check", "--json", root=REPO)
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["ok"] is True


def _paseo_plugin_catalog(tmp_path: Path, *, chosen: bool = False) -> Path:
    root = tmp_path / "repo"
    (root / "config").mkdir(parents=True)
    (root / "config" / "install.schema.json").write_text(
        (REPO / "config" / "install.schema.json").read_text()
    )
    (root / "config" / "install.toml").write_text(
        "schema_version = 1\n"
        "[[component]]\n"
        'id = "ade-claim"\n'
        'class = "optional"\n'
        f"chosen = {'true' if chosen else 'false'}\n"
        'paseo_plugin = "ade-claim"\n'
        'install = "operator paseo plugin install only"\n'
    )
    return root


def test_doctor_default_home_is_hermetic_regression(tmp_path):
    """A credential-bak vault in the (fake) HOME is what fails doctor; the real one must never be read."""
    vault = Path.home() / ".local" / "state" / "ade" / "credential-bak"
    assert not vault.exists() and str(Path.home()).startswith(str(tmp_path.parent.parent))
    obs, _ = ai.doctor(ai.load_catalog(root=_paseo_plugin_catalog(tmp_path)))
    assert {o.status for o in obs if o.id == "credential-bak"} == {"ok"}


def test_paseo_plugin_missing_when_paseo_absent(tmp_path, monkeypatch):
    root = _paseo_plugin_catalog(tmp_path)
    catalog = ai.load_catalog(root=root)
    monkeypatch.setattr(ai.shutil, "which", lambda name: None)
    o = ai.observe_component(catalog.components[0], root=catalog.root)
    assert o.status == "missing"
    assert "paseo not on PATH" in o.detail
    assert "never install" in o.detail
    obs, rc = ai.doctor(catalog)
    by_id = {x.id: x for x in obs if x.kind == "component"}
    assert by_id["ade-claim"].status == "missing"
    assert rc == 0  # unchosen: visible, not a doctor failure


def test_paseo_plugin_disabled_and_ok(tmp_path, monkeypatch):
    root = _paseo_plugin_catalog(tmp_path)
    catalog = ai.load_catalog(root=root)
    monkeypatch.setattr(
        ai.shutil, "which",
        lambda name: "/usr/bin/paseo" if name == "paseo" else None,
    )

    def runner_disabled(argv, cwd):
        assert argv == ["paseo", "plugin", "ls", "--json"]
        body = json.dumps([
            {"id": "other", "status": "running", "enabled": True},
            {"id": "ade-claim", "status": "disabled", "enabled": False},
        ])
        return subprocess.CompletedProcess(argv, 0, stdout=body, stderr="")

    o = ai.observe_component(catalog.components[0], root=catalog.root, runner=runner_disabled)
    assert o.status == "disabled"
    assert "never enable" in o.detail

    def runner_ok(argv, cwd):
        body = json.dumps({"plugins": [{"id": "ade-claim", "status": "running", "enabled": True}]})
        return subprocess.CompletedProcess(argv, 0, stdout=body, stderr="")

    o = ai.observe_component(catalog.components[0], root=catalog.root, runner=runner_ok)
    assert o.status == "ok"
    assert "running" in o.detail

    def runner_absent(argv, cwd):
        body = json.dumps([{"id": "session-guard", "status": "running"}])
        return subprocess.CompletedProcess(argv, 0, stdout=body, stderr="")

    o = ai.observe_component(catalog.components[0], root=catalog.root, runner=runner_absent)
    assert o.status == "missing"
    assert "not installed" in o.detail


def test_paseo_plugin_chosen_disabled_fails_doctor(tmp_path, monkeypatch):
    root = _paseo_plugin_catalog(tmp_path, chosen=True)
    catalog = ai.load_catalog(root=root)
    monkeypatch.setattr(
        ai.shutil, "which",
        lambda name: "/usr/bin/paseo" if name == "paseo" else None,
    )

    def runner(argv, cwd):
        body = json.dumps([{"id": "ade-claim", "enabled": False, "status": "disabled"}])
        return subprocess.CompletedProcess(argv, 0, stdout=body, stderr="")

    obs, rc = ai.doctor(catalog, runner=runner)
    by_id = {x.id: x for x in obs if x.kind == "component"}
    assert by_id["ade-claim"].status == "disabled"
    assert rc == 1


def test_paseo_plugin_apply_never_installs(tmp_path):
    root = _paseo_plugin_catalog(tmp_path, chosen=True)
    catalog = ai.load_catalog(root=root)
    results, rc = ai.apply(catalog, dry_run=True, ids={"ade-claim"})
    assert results[0]["action"] == "blocked"
    assert "never installs or enables" in results[0]["reason"]
    assert rc == 1
    # unchosen → skip
    root2 = _paseo_plugin_catalog(tmp_path / "unchosen", chosen=False)
    catalog2 = ai.load_catalog(root=root2)
    results, rc = ai.apply(catalog2, dry_run=True, ids={"ade-claim"})
    assert results[0]["action"] == "skip"
    assert rc == 0


def test_paseo_plugin_rejects_install_argv(tmp_path):
    root = tmp_path / "repo"
    (root / "config").mkdir(parents=True)
    (root / "config" / "install.schema.json").write_text(
        (REPO / "config" / "install.schema.json").read_text()
    )
    (root / "config" / "install.toml").write_text(
        "schema_version = 1\n"
        "[[component]]\n"
        'id = "ade-claim"\n'
        'class = "optional"\n'
        "chosen = false\n"
        'paseo_plugin = "ade-claim"\n'
        'install_argv = ["paseo", "plugin", "install", "x"]\n'
    )
    with pytest.raises(ai.InstallError, match="install_argv"):
        ai.load_catalog(root=root)


def _hermes_catalog(root):
    catalog = ai.load_catalog(root=root)
    catalog.data["component"].append({
        "id": "hermes", "class": "offered", "chosen": True,
        "probe_argv": ["hermes", "doctor"], "install_argv": ["true"],
    })
    return catalog


def _hermes_ok_runner(argv, cwd):
    return subprocess.CompletedProcess(argv, 0, stdout="hermes healthy\n", stderr="")


def test_hermes_choice_skip_keeps_doctor_quiet(tmp_path):
    """A recorded skip overrides catalog chosen=true: no probe, exit 0."""
    root = _fixture_root(tmp_path)
    catalog = _hermes_catalog(root)
    record = {"choice": "skip"}
    obs, rc = ai.doctor(
        catalog, component_ids=["hermes"], hermes_choice=record,
        runner=_hermes_ok_runner, skip_credential_bak=True,
    )
    hermes = [o for o in obs if o.id == "hermes"]
    assert len(hermes) == 1
    assert hermes[0].status == "unchosen"
    assert not any(o.kind == "hermes-item" for o in obs)
    assert rc == 0


def test_hermes_choice_self_runs_checklist(tmp_path, monkeypatch):
    """self expects Hermes; a passing catalog probe then checks the checklist."""
    monkeypatch.setattr(ai, "_probe_executable_missing", lambda _: False)
    root = _fixture_root(tmp_path)
    catalog = _hermes_catalog(root)
    home = tmp_path / "home"
    (home / ".hermes").mkdir(parents=True)
    (home / ".hermes" / "config.yaml").write_text("model: local\n")
    skills = home / ".local" / "share" / "skill-everywhere" / "skills"
    skills.mkdir(parents=True)
    collab = home / ".hermes" / "skills" / "autonomous-ai-agents" / "claude-collaboration"
    collab.mkdir(parents=True)
    (collab / "SKILL.md").write_text("# claude-collaboration\n")

    def runner(argv, cwd):
        if argv[:2] == ["claude", "mcp"]:
            return subprocess.CompletedProcess(argv, 0, stdout="hermes: connected\n", stderr="")
        return _hermes_ok_runner(argv, cwd)

    obs, rc = ai.doctor(
        catalog, component_ids=["hermes"], hermes_choice={"choice": "self"},
        runner=runner, hermes_home=home, skip_credential_bak=True,
    )
    by_id = {o.id: o for o in obs}
    assert by_id["hermes"].status == "ok"
    for item in (
        "hermes-config", "hermes-skills-root", "hermes-claude-collaboration", "hermes-mcp-bridge",
    ):
        assert by_id[item].status == "ok", item
    # tell_chief_of_staff is optional: absent still ok, and never fails doctor.
    assert by_id["hermes-tell-chief"].status == "ok"
    assert "optional" in by_id["hermes-tell-chief"].detail
    assert rc == 0


def test_hermes_checklist_missing_item_fails_scoped_doctor(tmp_path, monkeypatch):
    monkeypatch.setattr(ai, "_probe_executable_missing", lambda _: False)
    root = _fixture_root(tmp_path)
    catalog = _hermes_catalog(root)
    obs, rc = ai.doctor(
        catalog, component_ids=["hermes"], hermes_choice={"choice": "ai"},
        runner=_hermes_ok_runner, hermes_home=tmp_path / "empty-home",
        skip_credential_bak=True,
    )
    by_id = {o.id: o for o in obs}
    assert by_id["hermes"].status == "ok"
    assert by_id["hermes-config"].status == "missing"
    assert rc == 1


def test_hermes_choice_roundtrip_and_refuse(tmp_path):
    path = ai.save_hermes_choice("skip", state_dir=tmp_path)
    assert path == tmp_path / "hermes-choice.json"
    assert ai.load_hermes_choice(tmp_path)["choice"] == "skip"
    with pytest.raises(ai.InstallError):
        ai.save_hermes_choice("later", state_dir=tmp_path)
    path.write_text("{not json")
    with pytest.raises(ai.InstallError):
        ai.load_hermes_choice(tmp_path)


@pytest.mark.parametrize("choice,chosen", [("skip", True), ("self", False), ("ai", False)])
def test_hermes_choice_controls_apply(tmp_path, monkeypatch, choice, chosen):
    root = _fixture_root(tmp_path)
    catalog = _hermes_catalog(root)
    hermes = next(row for row in catalog.components if row["id"] == "hermes")
    hermes["chosen"] = chosen
    hermes["install_argv"] = ["true"]
    ai.save_hermes_choice(choice, state_dir=tmp_path / "state")
    monkeypatch.setattr(ai, "observe_component", lambda *a, **k: ai.Observation("component", "hermes", "missing", "fixture"))
    results, rc = ai.apply(catalog, ids={"hermes"}, state_dir=tmp_path / "state")
    assert rc == 0
    assert results[0]["action"] == ("skip" if choice == "skip" else "would-install")
    assert hermes["chosen"] == chosen  # overlay must not mutate catalog metadata


def test_hermes_choice_enables_unchosen_doctor(tmp_path, monkeypatch):
    root = _fixture_root(tmp_path)
    catalog = _hermes_catalog(root)
    next(row for row in catalog.components if row["id"] == "hermes")["chosen"] = False
    monkeypatch.setattr(ai, "_probe_executable_missing", lambda _: True)
    obs, rc = ai.doctor(catalog, component_ids=["hermes"], hermes_choice={"choice": "self"})
    assert next(o for o in obs if o.id == "hermes").status == "missing"
    assert rc == 1


def test_hermes_choice_cli_records_without_install(tmp_path):
    proc = _run("hermes-choice", "ai", "--state-dir", str(tmp_path), "--json")
    assert proc.returncode == 0, proc.stderr
    body = json.loads(proc.stdout)
    assert body["choice"] == "ai"
    assert "hermes-setup" in body["next"]
    assert ai.load_hermes_choice(tmp_path)["choice"] == "ai"


def test_fixture_doctor_missing_vs_unchosen(tmp_path):
    root = _fixture_root(tmp_path)
    catalog = ai.load_catalog(root=root)
    obs, rc = ai.doctor(catalog, skip_credential_bak=True)
    by_id = {o.id: o for o in obs if o.kind == "component"}
    assert by_id["tool-a"].status == "ok"
    assert "probe ok" in by_id["tool-a"].detail
    assert by_id["tool-b"].status == "unchosen"
    assert by_id["tool-c"].status == "missing"
    assert rc == 1  # chosen optional missing counts
    key_obs = [o for o in obs if o.kind == "key"]
    assert key_obs and key_obs[0].status == "unknown"


def test_doctor_probe_argv_fail_is_error(tmp_path):
    root = _fixture_root(tmp_path)
    catalog = ai.load_catalog(root=root)
    # Force tool-a probe to fail via injected runner.
    def runner(argv, cwd):
        return subprocess.CompletedProcess(argv, 7, stdout="", stderr="boom\n")

    # Replace tool-a's observation path by applying runner to all probes.
    # tool-c has no probe_argv → still missing via presence.
    obs, rc = ai.doctor(catalog, runner=runner, skip_credential_bak=True)
    by_id = {o.id: o for o in obs if o.kind == "component"}
    assert by_id["tool-a"].status == "error"
    assert "boom" in by_id["tool-a"].detail
    assert rc == 1


def test_observe_credential_bak_absent_ok(tmp_path):
    vault = tmp_path / "credential-bak"
    o = ai.observe_credential_bak(
        today=datetime.date(2026, 11, 25),
        path=vault,
        exists_fn=lambda p: False,
    )
    assert o.kind == "vault" and o.id == "credential-bak"
    assert o.status == "ok"
    assert "absent" in o.detail
    assert "never deletes" in o.detail
    assert "2026-11-19" in o.detail


def test_observe_credential_bak_early_present_ok(tmp_path):
    vault = tmp_path / "credential-bak"
    vault.mkdir()
    o = ai.observe_credential_bak(
        today=datetime.date(2026, 10, 20),
        path=vault,
    )
    assert o.status == "ok"
    assert "present" in o.detail
    assert "never deletes" in o.detail


def test_observe_credential_bak_approaching_is_warn(tmp_path):
    vault = tmp_path / "credential-bak"
    vault.mkdir()
    # 9 days before delete-after (within 14-day lead).
    o = ai.observe_credential_bak(
        today=datetime.date(2026, 11, 10),
        path=vault,
    )
    assert o.status == "warn"
    assert "in 9 day(s)" in o.detail
    assert "never deletes" in o.detail
    assert "rm" not in o.detail.lower()
    assert "unlink" not in o.detail.lower()


def test_observe_credential_bak_past_is_error(tmp_path):
    vault = tmp_path / "credential-bak"
    vault.mkdir()
    o = ai.observe_credential_bak(
        today=datetime.date(2026, 11, 19),
        path=vault,
    )
    assert o.status == "error"
    assert "on/after delete-after" in o.detail
    assert "operator yes" in o.detail
    assert "never deletes" in o.detail


def test_observe_credential_bak_never_calls_delete(tmp_path):
    """Guard: injected exists_fn must be the only filesystem touch for presence."""
    vault = tmp_path / "credential-bak"
    vault.mkdir()
    marker = tmp_path / "secret.txt"
    marker.write_text("do-not-read", encoding="utf-8")
    calls: list[Path] = []

    def exists_fn(p: Path) -> bool:
        calls.append(p)
        return True

    o = ai.observe_credential_bak(
        today=datetime.date(2026, 11, 20),
        path=vault,
        exists_fn=exists_fn,
    )
    assert o.status == "error"
    assert calls == [vault]
    # Vault and marker untouched.
    assert vault.is_dir()
    assert marker.read_text(encoding="utf-8") == "do-not-read"


def test_doctor_credential_bak_warn_fails_exit(tmp_path):
    root = tmp_path / "repo"
    (root / "config").mkdir(parents=True)
    (root / "config" / "install.schema.json").write_text(
        (REPO / "config" / "install.schema.json").read_text()
    )
    (root / "config" / "install.toml").write_text(
        "schema_version = 1\n"
        "[[component]]\n"
        'id = "tool-a"\n'
        'class = "hard"\n'
        'probe_argv = ["true"]\n'
        'presence = "true"\n'
    )
    catalog = ai.load_catalog(root=root)
    warn = ai.Observation(
        "vault",
        "credential-bak",
        "warn",
        "credential-bak still present; doctor never deletes",
    )
    obs, rc = ai.doctor(catalog, credential_bak=warn)
    assert rc == 1
    bak = [o for o in obs if o.kind == "vault" and o.id == "credential-bak"]
    assert len(bak) == 1 and bak[0].status == "warn"
    obs_ok, rc_ok = ai.doctor(
        catalog,
        credential_bak=ai.Observation(
            "vault",
            "credential-bak",
            "ok",
            "credential-bak absent; doctor never deletes",
        ),
    )
    assert rc_ok == 0
    assert any(o.status == "ok" for o in obs_ok if o.kind == "vault")


def test_doctor_credential_bak_error_fails_exit(tmp_path):
    root = tmp_path / "repo"
    (root / "config").mkdir(parents=True)
    (root / "config" / "install.schema.json").write_text(
        (REPO / "config" / "install.schema.json").read_text()
    )
    (root / "config" / "install.toml").write_text(
        "schema_version = 1\n"
        "[[component]]\n"
        'id = "tool-a"\n'
        'class = "hard"\n'
        'probe_argv = ["true"]\n'
        'presence = "true"\n'
    )
    catalog = ai.load_catalog(root=root)
    err = ai.Observation(
        "vault",
        "credential-bak",
        "error",
        "credential-bak still present on/after delete-after; doctor never deletes",
    )
    obs, rc = ai.doctor(catalog, credential_bak=err)
    assert rc == 1
    bak = [o for o in obs if o.kind == "vault" and o.id == "credential-bak"]
    assert len(bak) == 1 and bak[0].status == "error"


def test_doctor_probe_binary_missing(tmp_path):
    root = tmp_path / "repo"
    (root / "config").mkdir(parents=True)
    (root / "config" / "install.schema.json").write_text(
        (REPO / "config" / "install.schema.json").read_text()
    )
    (root / "config" / "install.toml").write_text(
        "schema_version = 1\n"
        "[[component]]\n"
        'id = "gone"\n'
        'class = "hard"\n'
        'probe_argv = ["definitely-not-a-real-bin-xyz", "--version"]\n'
        'presence = "definitely-not-a-real-bin-xyz"\n'
    )
    catalog = ai.load_catalog(root=root)
    o = ai.observe_component(catalog.components[0], root=catalog.root)
    assert o.status == "missing"
    assert "probe binary not found" in o.detail


def test_plan_blocks_unknown_install(tmp_path):
    root = _fixture_root(tmp_path)
    steps = ai.plan(ai.load_catalog(root=root))
    by_id = {s["id"]: s for s in steps}
    assert by_id["tool-a"]["action"] == "blocked"
    assert by_id["tool-b"]["action"] == "skip"
    assert by_id["tool-c"]["action"] == "would-install"
    assert by_id["tool-c"]["argv"] == ["true"]
    assert by_id["tool-d"]["action"] == "needs-system"
    assert by_id["tool-d"]["needs_system"] is True


def test_refuses_when_ade_toml_present(tmp_path):
    root = tmp_path / "repo"
    (root / "config").mkdir(parents=True)
    (root / "config" / "ade.toml").write_text("schema_version = 1\n")
    (root / "config" / "install.toml").write_text((FIX / "minimal.toml").read_text())
    (root / "config" / "install.schema.json").write_text(
        (REPO / "config" / "install.schema.json").read_text()
    )
    with pytest.raises(ai.InstallError, match="refuse transitional"):
        ai.load_catalog(root=root)


def test_duplicate_component_id_rejected(tmp_path):
    root = tmp_path / "repo"
    (root / "config").mkdir(parents=True)
    (root / "config" / "install.schema.json").write_text(
        (REPO / "config" / "install.schema.json").read_text()
    )
    (root / "config" / "install.toml").write_text(
        "schema_version = 1\n"
        "[[component]]\nid = \"x\"\nclass = \"hard\"\n"
        "[[component]]\nid = \"x\"\nclass = \"hard\"\n"
    )
    with pytest.raises(ai.InstallError, match="duplicate"):
        ai.load_catalog(root=root)


def test_offered_requires_chosen(tmp_path):
    root = tmp_path / "repo"
    (root / "config").mkdir(parents=True)
    (root / "config" / "install.schema.json").write_text(
        (REPO / "config" / "install.schema.json").read_text()
    )
    (root / "config" / "install.toml").write_text(
        "schema_version = 1\n[[component]]\nid = \"h\"\nclass = \"offered\"\n"
    )
    with pytest.raises(ai.InstallError, match="chosen"):
        ai.load_catalog(root=root)


def test_cli_catalog_and_plan_json(tmp_path):
    root = _fixture_root(tmp_path)
    c = _run("catalog", "--json", root=root)
    assert c.returncode == 0, c.stderr
    assert len(json.loads(c.stdout)["component"]) == 4
    p = _run("plan", "--json", root=root)
    assert p.returncode == 0, p.stderr
    assert "apply" in json.loads(p.stdout)["note"]


def test_commands_make_no_writes(tmp_path):
    root = _fixture_root(tmp_path)
    dest = root / "config" / "install.toml"
    before = dest.read_bytes()
    mtime = dest.stat().st_mtime_ns
    for cmd in ("check", "catalog", "plan", "doctor"):
        _run(cmd, "--json", root=root)
    # dry-run apply also must not mutate the catalog
    _run("apply", "--dry-run", "--json", root=root)
    assert dest.read_bytes() == before
    assert dest.stat().st_mtime_ns == mtime


def test_expand_argv_tokens(tmp_path):
    root = tmp_path / "repo"
    prefix = tmp_path / "prefix"
    out = ai.expand_argv(
        ["{bin}/ade-user-install", "just", "--prefix", "{prefix}"],
        root=root,
        prefix=prefix,
    )
    assert out[0] == str(root.resolve() / "bin" / "ade-user-install")
    assert out[-1] == str(prefix.resolve())
    with pytest.raises(ai.InstallError, match="braces"):
        ai.expand_argv(["{unknown}/x"], root=root)


def test_pick_system_argv_darwin_vs_linux():
    row = {
        "system_argv": ["apt-get", "install", "-y", "git"],
        "system_argv_darwin": ["brew", "install", "git"],
        "system_argv_arch": ["pacman", "-S", "--noconfirm", "--needed", "git"],
    }
    assert ai.pick_system_argv(row, system="Linux", distro_family="") == ["apt-get", "install", "-y", "git"]
    assert ai.pick_system_argv(row, system="Linux", distro_family="arch") == [
        "pacman", "-S", "--noconfirm", "--needed", "git",
    ]
    assert ai.pick_system_argv({"system_argv": ["apt-get", "x"]}, system="Linux", distro_family="arch") == [
        "apt-get", "x",
    ]
    assert ai.pick_system_argv(row, system="Darwin") == ["brew", "install", "git"]
    assert ai.pick_system_argv({"system_argv": ["apt-get", "x"]}, system="Darwin") == ["apt-get", "x"]
    assert ai.pick_system_argv({}, system="Linux", distro_family="arch") is None


def test_linux_distro_family_detects_arch_and_omarchy(tmp_path):
    os_rel = tmp_path / "os-release"
    os_rel.write_text('ID=omarchy\nID_LIKE="arch"\nPRETTY_NAME="Omarchy"\n')
    assert ai.linux_distro_family(os_rel) == "arch"

    os_rel.write_text("ID=arch\n")
    assert ai.linux_distro_family(os_rel) == "arch"

    os_rel.write_text("ID=ubuntu\nID_LIKE=debian\n")
    assert ai.linux_distro_family(os_rel) is None

    assert ai.linux_distro_family(tmp_path / "missing") is None


def test_catalog_has_arch_pacman_recipes_for_core_linux_tools():
    cat = ai.load_catalog()
    by_id = {c["id"]: c for c in cat.components}
    assert by_id["git"].get("system_argv_arch") == ["pacman", "-S", "--noconfirm", "--needed", "git"]
    assert by_id["gh"].get("system_argv_arch") == ["pacman", "-S", "--noconfirm", "--needed", "github-cli"]
    assert by_id["node"].get("system_argv_arch") == ["pacman", "-S", "--noconfirm", "--needed", "nodejs", "npm"]
    assert by_id["npm"].get("system_argv_arch") == ["pacman", "-S", "--noconfirm", "--needed", "nodejs", "npm"]


def test_apply_dry_run_default_and_system_preview(tmp_path):
    root = _fixture_root(tmp_path)
    catalog = ai.load_catalog(root=root)
    results, rc = ai.apply(catalog, dry_run=True, ids={"tool-c"})
    assert rc == 0
    assert results[0]["action"] == "would-install"
    assert results[0]["argv"] == ["true"]

    results, rc = ai.apply(catalog, dry_run=True, ids={"tool-d"})
    assert results[0]["action"] == "refuse-system"
    assert rc == 1

    results, rc = ai.apply(catalog, dry_run=True, ids={"tool-d"}, allow_system=True)
    assert rc == 0
    assert results[0]["action"] == "would-system-install"
    assert results[0]["argv"] == ["apt-get", "install", "-y", "tool-d"]

    results, rc = ai.apply(catalog, dry_run=False, ids={"tool-d"}, allow_system=True)
    assert rc == 2
    assert results[0]["action"] == "refuse-system-exec"


def test_apply_yes_runs_argv_and_writes_ledger(tmp_path):
    root = _fixture_root(tmp_path)
    catalog = ai.load_catalog(root=root)
    state = tmp_path / "state"
    calls: list[list[str]] = []

    def runner(argv: list[str], cwd: Path):
        calls.append(list(argv))
        assert cwd == catalog.root
        return subprocess.CompletedProcess(argv, 0, stdout="ok\n", stderr="")

    results, rc = ai.apply(
        catalog,
        dry_run=False,
        ids={"tool-c"},
        state_dir=state,
        runner=runner,
    )
    assert rc == 0, results
    assert results[0]["action"] == "installed"
    assert calls == [["true"]]
    ledger = json.loads((state / "ledger.json").read_text())
    assert ledger["schema_version"] == 1
    assert ledger["entries"]["tool-c"]["status"] == "installed"


def test_apply_skips_present_unless_force(tmp_path):
    root = _fixture_root(tmp_path)
    catalog = ai.load_catalog(root=root)
    results, rc = ai.apply(catalog, dry_run=True, ids={"tool-a"})
    assert rc == 0
    assert results[0]["action"] == "skip"
    # force with blocked (no argv) still blocked
    results, _ = ai.apply(catalog, dry_run=True, ids={"tool-a"}, force=True)
    assert results[0]["action"] == "blocked"


def test_cli_apply_dry_run_json(tmp_path):
    root = _fixture_root(tmp_path)
    proc = _run("apply", "--dry-run", "--json", "--id", "tool-c", root=root)
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["mode"] == "dry-run"
    assert payload["results"][0]["action"] == "would-install"


def test_cli_apply_system_dry_run_and_yes_refused(tmp_path):
    root = _fixture_root(tmp_path)
    dry = _run("apply", "--dry-run", "--system", "--json", "--id", "tool-d", root=root)
    assert dry.returncode == 0, dry.stderr
    payload = json.loads(dry.stdout)
    assert payload["results"][0]["action"] == "would-system-install"
    yes = _run("apply", "--yes", "--system", "--json", "--id", "tool-d", root=root)
    assert yes.returncode == 2
    assert json.loads(yes.stdout)["results"][0]["action"] == "refuse-system-exec"


def test_collect_and_cli_print_system_argv(tmp_path):
    root = _fixture_root(tmp_path)
    catalog = ai.load_catalog(root=root)
    rows = ai.collect_system_argv(catalog, ids={"tool-d"})
    assert len(rows) == 1
    assert rows[0]["ok"] is True
    assert rows[0]["action"] == "print-system-argv"
    assert rows[0]["argv"] == ["apt-get", "install", "-y", "tool-d"]

    missing = ai.collect_system_argv(catalog, ids={"tool-c"})
    assert missing[0]["ok"] is False
    assert missing[0]["action"] == "skip"

    proc = _run("apply", "--print-system-argv", "--json", "--id", "tool-d", root=root)
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["mode"] == "print-system-argv"
    assert payload["results"][0]["argv"] == ["apt-get", "install", "-y", "tool-d"]

    bad = _run(
        "apply", "--print-system-argv", "--yes", "--json", "--id", "tool-d", root=root,
    )
    assert bad.returncode == 2


def test_apply_system_opt_in_runs_with_mock_runner(tmp_path):
    """Live system_argv only with apply_system; runner is injected — never real apt."""
    root = _fixture_root(tmp_path)
    catalog = ai.load_catalog(root=root)
    state = tmp_path / "state"
    calls: list[list[str]] = []

    def runner(argv: list[str], cwd: Path):
        calls.append(list(argv))
        # Refuse accidental real package managers in tests.
        assert argv[0] not in ("apt-get", "brew", "sudo")
        return subprocess.CompletedProcess(argv, 0, stdout="ok\n", stderr="")

    # Without apply_system: still refuse (and never call runner).
    results, rc = ai.apply(
        catalog,
        dry_run=False,
        ids={"tool-d"},
        allow_system=True,
        apply_system=False,
        state_dir=state,
        runner=runner,
    )
    assert rc == 2
    assert results[0]["action"] == "refuse-system-exec"
    assert calls == []

    # apply_system without allow_system refused at API.
    with pytest.raises(ai.InstallError, match="requires --system"):
        ai.apply(
            catalog,
            dry_run=False,
            ids={"tool-d"},
            allow_system=False,
            apply_system=True,
            state_dir=state,
            runner=runner,
        )

    # Opt-in path: rewrite fixture argv through expand is apt-get — use a custom
    # catalog row by monkeypatching pick via a runner that accepts the argv list
    # but we assert argv is a list and shell is never used (runner contract).
    def system_runner(argv: list[str], cwd: Path):
        calls.append(list(argv))
        assert isinstance(argv, list) and all(isinstance(x, str) for x in argv)
        assert cwd == catalog.root
        return subprocess.CompletedProcess(argv, 0, stdout="ok\n", stderr="")

    calls.clear()
    results, rc = ai.apply(
        catalog,
        dry_run=False,
        ids={"tool-d"},
        allow_system=True,
        apply_system=True,
        state_dir=state,
        runner=system_runner,
    )
    assert rc == 0, results
    assert results[0]["action"] == "installed"
    assert results[0]["reason"] == "system_argv completed"
    assert calls == [["apt-get", "install", "-y", "tool-d"]]
    ledger = json.loads((state / "ledger.json").read_text())
    assert ledger["entries"]["tool-d"]["status"] == "installed"
    assert ledger["entries"]["tool-d"]["kind"] == "system_argv"


def test_cli_apply_system_requires_yes_and_opt_in(tmp_path):
    root = _fixture_root(tmp_path)
    no_yes = _run(
        "apply", "--apply-system", "--system", "--json", "--id", "tool-d", root=root,
    )
    assert no_yes.returncode == 2
    assert "--apply-system requires --yes" in no_yes.stderr

    # --yes --system without --apply-system still refused (no mock needed: no exec).
    refused = _run(
        "apply", "--yes", "--system", "--json", "--id", "tool-d", root=root,
    )
    assert refused.returncode == 2
    assert json.loads(refused.stdout)["results"][0]["action"] == "refuse-system-exec"


def test_user_install_link_dry_run(tmp_path):
    root = tmp_path / "repo"
    (root / "bin").mkdir(parents=True)
    tool = root / "bin" / "demo-tool"
    tool.write_text("#!/bin/sh\necho ok\n")
    tool.chmod(0o755)
    prefix = tmp_path / "prefix"
    result = aui.link_repo_bin("demo-tool", root=root, prefix=prefix, dry_run=True)
    assert result["action"] == "would-link"
    assert not prefix.exists()
    result = aui.link_repo_bin("demo-tool", root=root, prefix=prefix, dry_run=False)
    assert result["action"] == "linked"
    assert (prefix / "demo-tool").resolve() == tool.resolve()


def test_user_install_uv_url_linux_x86():
    # Pure URL construction; no network.
    url = aui.uv_download_url("linux", "x86_64")
    assert url.endswith("uv-x86_64-unknown-linux-gnu.tar.gz")
    jurl = aui.just_download_url("linux", "x86_64", "1.40.0")
    assert "just-1.40.0-x86_64-unknown-linux-musl.tar.gz" in jurl


def _nudge_settings(*, events: dict[str, str]) -> dict:
    """Minimal Claude settings with context_size_nudge under the named events."""
    hooks: dict = {}
    for event, cmd in events.items():
        hooks[event] = [{"matcher": "*", "hooks": [{"type": "command", "command": cmd}]}]
    return {"hooks": hooks}


def test_observe_context_size_nudge_skips_without_template(tmp_path):
    assert ai.observe_context_size_nudge(root=tmp_path) is None


def test_observe_context_size_nudge_ok_and_missing(tmp_path):
    root = tmp_path / "repo"
    tmpl = root / ai.CLAUDE_SETTINGS_TMPL
    tmpl.parent.mkdir(parents=True)
    # Real template has PostToolUse + UserPromptSubmit; copy it so expectations match.
    real = REPO / ai.CLAUDE_SETTINGS_TMPL
    tmpl.write_text(real.read_text())
    live = tmp_path / "settings.json"

    missing = ai.observe_context_size_nudge(root=root, settings_path=live)
    assert missing is not None
    assert missing.kind == "settings"
    assert missing.id == "context_size_nudge"
    assert missing.status == "missing"
    assert "PostToolUse" in missing.detail
    assert "UserPromptSubmit" in missing.detail
    assert "Apply by hand" in missing.detail
    assert "never mutates" in missing.detail

    live.write_text(json.dumps(_nudge_settings(events={
        "PostToolUse": f'hook-deadline 2 "$HOME"/.claude/hooks/{ai.CONTEXT_SIZE_NUDGE}',
    })))
    partial = ai.observe_context_size_nudge(root=root, settings_path=live)
    assert partial is not None and partial.status == "missing"
    assert "UserPromptSubmit" in partial.detail
    assert "PostToolUse" in partial.detail  # expected set still named

    live.write_text(json.dumps(_nudge_settings(events={
        "PostToolUse": f'hook-deadline 2 "$HOME"/.claude/hooks/{ai.CONTEXT_SIZE_NUDGE}',
        "UserPromptSubmit": f'hook-deadline 4 "$HOME"/.claude/hooks/{ai.CONTEXT_SIZE_NUDGE}',
    })))
    ok = ai.observe_context_size_nudge(root=root, settings_path=live)
    assert ok is not None and ok.status == "ok"
    assert "PostToolUse" in ok.detail and "UserPromptSubmit" in ok.detail


def test_doctor_includes_context_size_nudge_check(tmp_path):
    root = _fixture_root(tmp_path)
    # No template beside the fixture catalog → nudge skipped; doctor still fails on tool-c.
    obs, rc = ai.doctor(catalog=ai.load_catalog(root=root), settings_path=tmp_path / "absent.json", skip_credential_bak=True)
    assert not any(o.kind == "settings" for o in obs)
    assert rc == 1

    tmpl = root / ai.CLAUDE_SETTINGS_TMPL
    tmpl.parent.mkdir(parents=True)
    tmpl.write_text((REPO / ai.CLAUDE_SETTINGS_TMPL).read_text())
    live = tmp_path / "live-settings.json"
    live.write_text("{}")
    obs, rc = ai.doctor(catalog=ai.load_catalog(root=root), settings_path=live, skip_credential_bak=True)
    nudge = [o for o in obs if o.kind == "settings" and o.id == "context_size_nudge"]
    assert len(nudge) == 1 and nudge[0].status == "missing"
    assert rc == 1

    live.write_text(json.dumps(_nudge_settings(events={
        "PostToolUse": f".../{ai.CONTEXT_SIZE_NUDGE}",
        "UserPromptSubmit": f".../{ai.CONTEXT_SIZE_NUDGE}",
    })))
    # Force components healthy so only the settings check could fail; tool-c is still missing.
    # Assert the nudge itself is ok when both events are registered.
    nudge_only = ai.observe_context_size_nudge(root=root, settings_path=live)
    assert nudge_only is not None and nudge_only.status == "ok"


def test_repo_template_registers_context_size_nudge_events():
    events = ai._hook_events_registering(
        ai.load_claude_settings_json(REPO / ai.CLAUDE_SETTINGS_TMPL, template=True),
        ai.CONTEXT_SIZE_NUDGE,
    )
    assert events == {"PostToolUse", "UserPromptSubmit"}


def _force_secretspec_present():
    real_missing = ai._probe_executable_missing

    def not_missing(argv0: str) -> bool:
        if argv0 == "sudo-secretspec":
            return False
        return real_missing(argv0)

    return real_missing, not_missing


def test_keys_observe_missing_binary_is_unknown(tmp_path, monkeypatch):
    root = _fixture_root(tmp_path)
    catalog = ai.load_catalog(root=root)
    state = tmp_path / "keys.json"
    monkeypatch.setattr(ai.shutil, "which", lambda _name: None)
    obs, rc = ai.keys_observe(catalog, keys_state_path=state)
    assert rc == 0
    by = {(o.kind, o.id): o for o in obs}
    assert by[("secretspec", "check")].status == "unknown"
    assert "not on PATH" in by[("secretspec", "check")].detail
    assert any(o.kind == "key" for o in obs)
    assert state.is_file()
    saved = json.loads(state.read_text())
    assert "values" not in saved
    assert "hash" not in json.dumps(saved).lower()
    for entry in saved["keys"].values():
        assert set(entry) <= {"status", "detail"}
    assert saved["keys"]["EXAMPLE_API_KEY"]["status"] == "unknown"


def test_keys_observe_check_fail_exits_1(tmp_path):
    root = _fixture_root(tmp_path)
    catalog = ai.load_catalog(root=root)
    state = tmp_path / "keys.json"

    def runner(argv, cwd):
        assert argv[:2] == ["sudo-secretspec", "check"]
        assert "--reason" in argv
        return subprocess.CompletedProcess(argv, 1, stdout="", stderr="missing ANTHROPIC_API_KEY\n")

    real_missing, not_missing = _force_secretspec_present()
    ai._probe_executable_missing = not_missing  # type: ignore[assignment]
    try:
        obs, rc = ai.keys_observe(catalog, runner=runner, keys_state_path=state)
    finally:
        ai._probe_executable_missing = real_missing  # type: ignore[assignment]
    assert rc == 1
    check = next(o for o in obs if o.kind == "secretspec")
    assert check.status == "missing"
    assert "missing ANTHROPIC_API_KEY" in check.detail


def test_keys_verify_under_secretspec_run_ok(tmp_path):
    root = tmp_path / "repo"
    (root / "config").mkdir(parents=True)
    (root / "config" / "install.schema.json").write_text(
        (REPO / "config" / "install.schema.json").read_text()
    )
    (root / "config" / "install.toml").write_text(
        "schema_version = 1\n"
        "[[component]]\n"
        'id = "tool-a"\n'
        'class = "hard"\n'
        'presence = "python3"\n'
        "[[key]]\n"
        'name = "EXAMPLE_API_KEY"\n'
        'verify = "fixture"\n'
        'verify_argv = ["true"]\n'
    )
    catalog = ai.load_catalog(root=root)
    state = tmp_path / "keys.json"
    seen: list[list[str]] = []

    def runner(argv, cwd):
        seen.append(list(argv))
        if argv[:2] == ["sudo-secretspec", "check"]:
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        assert argv[:2] == ["sudo-secretspec", "run"]
        assert "--reason" in argv
        reason = argv[argv.index("--reason") + 1]
        assert reason == "ade-install keys verify EXAMPLE_API_KEY"
        assert "--" in argv
        assert argv[argv.index("--") + 1 :] == ["true"]
        # Deliberate fake secret in stdout: must never appear in observations.
        return subprocess.CompletedProcess(
            argv, 0, stdout="SECRET_VALUE_SHOULD_NOT_LEAK\n", stderr=""
        )

    real_missing, not_missing = _force_secretspec_present()
    ai._probe_executable_missing = not_missing  # type: ignore[assignment]
    try:
        obs, rc = ai.keys_observe(catalog, runner=runner, keys_state_path=state)
    finally:
        ai._probe_executable_missing = real_missing  # type: ignore[assignment]
    assert rc == 0
    key = next(o for o in obs if o.kind == "key")
    assert key.status == "ok"
    assert "SECRET_VALUE_SHOULD_NOT_LEAK" not in key.detail
    assert "no value read" in key.detail
    blob = state.read_text()
    assert "SECRET_VALUE_SHOULD_NOT_LEAK" not in blob
    saved = json.loads(blob)
    assert saved["keys"]["EXAMPLE_API_KEY"]["status"] == "ok"
    assert any(a[:2] == ["sudo-secretspec", "run"] for a in seen)


def test_keys_verify_invalid_exits_1_and_hides_bodies(tmp_path):
    root = tmp_path / "repo"
    (root / "config").mkdir(parents=True)
    (root / "config" / "install.schema.json").write_text(
        (REPO / "config" / "install.schema.json").read_text()
    )
    (root / "config" / "install.toml").write_text(
        "schema_version = 1\n"
        "[[component]]\n"
        'id = "tool-a"\n'
        'class = "hard"\n'
        'presence = "python3"\n'
        "[[key]]\n"
        'name = "EXAMPLE_API_KEY"\n'
        'verify_argv = ["probe-bin"]\n'
    )
    catalog = ai.load_catalog(root=root)
    state = tmp_path / "keys.json"

    def runner(argv, cwd):
        if argv[:2] == ["sudo-secretspec", "check"]:
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        return subprocess.CompletedProcess(
            argv,
            ai.VERIFY_EXIT_INVALID,
            stdout="token=sk-leak-me\n",
            stderr="ADE_KEY_VERIFY:invalid\nbad body sk-leak-me\n",
        )

    real_missing, not_missing = _force_secretspec_present()
    ai._probe_executable_missing = not_missing  # type: ignore[assignment]
    try:
        obs, rc = ai.keys_observe(catalog, runner=runner, keys_state_path=state)
    finally:
        ai._probe_executable_missing = real_missing  # type: ignore[assignment]
    assert rc == 1
    key = next(o for o in obs if o.kind == "key")
    assert key.status == "invalid"
    assert "sk-leak-me" not in key.detail
    assert "sk-leak-me" not in state.read_text()


def test_keys_verify_expiring_marker(tmp_path):
    root = tmp_path / "repo"
    (root / "config").mkdir(parents=True)
    (root / "config" / "install.schema.json").write_text(
        (REPO / "config" / "install.schema.json").read_text()
    )
    (root / "config" / "install.toml").write_text(
        "schema_version = 1\n"
        "[[component]]\n"
        'id = "tool-a"\n'
        'class = "hard"\n'
        'presence = "python3"\n'
        "[[key]]\n"
        'name = "EXAMPLE_API_KEY"\n'
        'verify_argv = ["probe-bin"]\n'
    )
    catalog = ai.load_catalog(root=root)
    state = tmp_path / "keys.json"

    def runner(argv, cwd):
        if argv[:2] == ["sudo-secretspec", "check"]:
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        return subprocess.CompletedProcess(
            argv,
            ai.VERIFY_EXIT_EXPIRING,
            stdout="",
            stderr="ADE_KEY_VERIFY:expiring:2026-12-01\n",
        )

    real_missing, not_missing = _force_secretspec_present()
    ai._probe_executable_missing = not_missing  # type: ignore[assignment]
    try:
        obs, rc = ai.keys_observe(catalog, runner=runner, keys_state_path=state)
    finally:
        ai._probe_executable_missing = real_missing  # type: ignore[assignment]
    assert rc == 0  # expiring is advisory, not VERIFY_FAIL_STATUSES
    key = next(o for o in obs if o.kind == "key")
    assert key.status == "expiring"
    assert "2026-12-01" in key.detail


def test_classify_verify_expiring_date_must_be_iso_calendar_day():
    status, detail = ai.classify_verify_result(
        ai.VERIFY_EXIT_OK,
        stderr="ADE_KEY_VERIFY:expiring:sk-leakMe1234567890abcdef\n",
    )
    assert status == "expiring"
    assert "sk-leakMe" not in detail
    assert "leak" not in detail
    assert detail == "verify expiring (no value read)"

    status, detail = ai.classify_verify_result(
        ai.VERIFY_EXIT_OK,
        stderr="ADE_KEY_VERIFY:expiring:2026-12-01T00:00:00Z\n",
    )
    assert status == "expiring"
    assert "2026-12-01T" not in detail
    assert detail == "verify expiring (no value read)"

    status, detail = ai.classify_verify_result(
        ai.VERIFY_EXIT_OK,
        stderr="ADE_KEY_VERIFY:expiring:2026-12-01\n",
    )
    assert status == "expiring"
    assert detail == "verify expiring 2026-12-01 (no value read)"


def test_classify_verify_keeps_failure_when_expiring_marker_present():
    for code, want in (
        (ai.VERIFY_EXIT_INVALID, "invalid"),
        (ai.VERIFY_EXIT_NO_QUOTA, "no-quota"),
        (ai.VERIFY_EXIT_UNREACHABLE, "unreachable"),
        (ai.VERIFY_EXIT_MISSING, "missing"),
    ):
        status, detail = ai.classify_verify_result(
            code,
            stderr="ADE_KEY_VERIFY:expiring:2026-12-01\n",
        )
        assert status == want, (code, status, detail)
        assert "expiring" not in status
        assert "2026-12-01" not in detail


def test_keys_verify_argv_validated(tmp_path):
    root = tmp_path / "repo"
    (root / "config").mkdir(parents=True)
    (root / "config" / "install.schema.json").write_text(
        (REPO / "config" / "install.schema.json").read_text()
    )
    (root / "config" / "install.toml").write_text(
        "schema_version = 1\n"
        "[[component]]\n"
        'id = "tool-a"\n'
        'class = "hard"\n'
        'presence = "python3"\n'
        "[[key]]\n"
        'name = "BAD"\n'
        "verify_argv = []\n"
    )
    try:
        ai.load_catalog(root=root)
        raise AssertionError("expected InstallError")
    except ai.InstallError as e:
        assert "verify_argv" in str(e)


def test_cli_keys_json(tmp_path, monkeypatch):
    root = _fixture_root(tmp_path)
    state = tmp_path / "keys-cli.json"
    monkeypatch.setattr(ai.shutil, "which", lambda _name: None)
    proc = _run("keys", "--json", "--keys-state", str(state), root=root)
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["ok"] is True
    assert "no get/export" in payload["note"]
    assert "verify_argv" in payload["note"]
    kinds = {o["kind"] for o in payload["observations"]}
    assert "secretspec" in kinds
    assert state.is_file()


def test_graft_hard_dep_missing_probe_fails_doctor(tmp_path):
    """Hard-dep graft: missing ``graft --version`` binary fails doctor (exit 1)."""
    root = tmp_path / "repo"
    (root / "config").mkdir(parents=True)
    (root / "config" / "install.schema.json").write_text(
        (REPO / "config" / "install.schema.json").read_text()
    )
    (root / "config" / "install.toml").write_text(
        "schema_version = 1\n"
        "[[component]]\n"
        'id = "graft"\n'
        'class = "hard"\n'
        'probe_argv = ["definitely-not-graft-xyz", "--version"]\n'
        'presence = "definitely-not-graft-xyz"\n'
    )
    catalog = ai.load_catalog(root=root)
    obs, rc = ai.doctor(catalog)
    by_id = {o.id: o for o in obs if o.kind == "component"}
    assert by_id["graft"].status == "missing"
    assert "probe binary not found" in by_id["graft"].detail
    assert rc == 1
    # No acceptance file under fixture root → no pools advisory.
    assert not any(o.kind == "pools" for o in obs)


def test_observe_pi_pools_skips_without_acceptance_file(tmp_path):
    assert ai.observe_pi_pools(root=tmp_path) is None


def test_observe_pi_pools_warns_unaccepted_quiet_on_accepted(tmp_path):
    """WARN names UNACCEPTED pools; accepted Cursor/Z.ai stay out of the detail."""
    root = tmp_path / "repo"
    path = root / "config" / "pi-pool-acceptance.toml"
    path.parent.mkdir(parents=True)
    path.write_text(
        "[pools.anthropic]\naccepted = true\n"
        "[pools.cursor]\naccepted = true\n"
        "[pools.zai]\naccepted = true\n"
        "[pools.grok]\naccepted = false\n"
        "[pools.go]\naccepted = false\n"
    )
    before = path.read_bytes()
    mtime = path.stat().st_mtime_ns
    o = ai.observe_pi_pools(root=root, acceptance_path=path)
    assert o is not None
    assert o.kind == "pools" and o.id == "ade-pi-pools"
    assert o.status == "warn"
    assert "grok" in o.detail and "go" in o.detail
    assert "UNACCEPTED" in o.detail
    assert "never writes accepted=true" in o.detail
    # Accepted shortlist stays quiet in the warn text.
    assert "anthropic" not in o.detail.lower()
    assert "cursor" not in o.detail.lower()
    assert "zai" not in o.detail.lower()
    assert path.read_bytes() == before
    assert path.stat().st_mtime_ns == mtime


def test_observe_pi_pools_ok_when_all_accepted(tmp_path):
    root = tmp_path / "repo"
    path = root / "config" / "pi-pool-acceptance.toml"
    path.parent.mkdir(parents=True)
    # Cover every routing Pi service so status_rows has no unaccepted routing gap.
    path.write_text(
        "[pools.anthropic]\naccepted = true\n"
        "[pools.cursor]\naccepted = true\n"
        "[pools.zai]\naccepted = true\n"
        "[pools.clinepass]\naccepted = true\n"
        "[pools.go]\naccepted = true\n"
    )
    o = ai.observe_pi_pools(root=root, acceptance_path=path)
    assert o is not None and o.status == "ok"
    assert "accepted" in o.detail


def test_doctor_pi_pools_advisory_warn_keeps_exit_zero(tmp_path):
    """Pools warn is advisory: exit 0 when hard components are healthy."""
    root = tmp_path / "repo"
    (root / "config").mkdir(parents=True)
    (root / "config" / "install.schema.json").write_text(
        (REPO / "config" / "install.schema.json").read_text()
    )
    (root / "config" / "install.toml").write_text(
        "schema_version = 1\n"
        "[[component]]\n"
        'id = "tool-a"\n'
        'class = "hard"\n'
        'probe_argv = ["true"]\n'
        'presence = "true"\n'
    )
    accept = root / "config" / "pi-pool-acceptance.toml"
    accept.write_text(
        "[pools.cursor]\naccepted = true\n"
        "[pools.zai]\naccepted = true\n"
        "[pools.grok]\naccepted = false\n"
    )
    before = accept.read_bytes()

    def runner(argv, cwd):
        return subprocess.CompletedProcess(argv, 0, stdout="ok\n", stderr="")

    obs, rc = ai.doctor(
        ai.load_catalog(root=root),
        runner=runner,
        pi_pool_acceptance_path=accept,
    )
    pools = [o for o in obs if o.kind == "pools" and o.id == "ade-pi-pools"]
    assert len(pools) == 1 and pools[0].status == "warn"
    assert "grok" in pools[0].detail
    assert rc == 0  # advisory only
    assert accept.read_bytes() == before


def test_shipped_acceptance_warns_checklist_quiet_on_cursor_zai():
    path = REPO / "config" / "pi-pool-acceptance.toml"
    before = path.read_bytes()
    o = ai.observe_pi_pools(root=REPO, acceptance_path=path)
    assert o is not None and o.status == "warn"
    for name in ("grok", "sipb", "go"):  # antigravity accepted 2026-11-19
        assert name in o.detail
    assert "anthropic" not in o.detail.lower()
    assert "cursor" not in o.detail.lower()
    assert "zai" not in o.detail.lower()
    assert path.read_bytes() == before

def test_secretspec_linux_urls_are_versioned_not_pinned():
    meta = aui.secretspec_linux_download_urls("0.21.1-sudo.5")
    assert meta["tag"] == "v0.21.1-sudo.5"
    assert meta["tarball_name"] == (
        "sudo-secretspec-0.21.1-sudo.5-x86_64-unknown-linux-gnu.tar.gz"
    )
    assert meta["tarball_url"].endswith(
        "/releases/download/v0.21.1-sudo.5/"
        "sudo-secretspec-0.21.1-sudo.5-x86_64-unknown-linux-gnu.tar.gz"
    )
    assert meta["sha256_url"].endswith(".tar.gz.sha256")
    assert meta["latest_page"].endswith("/releases/latest")
    # Must not invent a fixed tag in the download path without a resolved version.
    assert "/download/latest/" not in meta["tarball_url"]


def test_secretspec_linux_dry_run_uses_fake_resolver(monkeypatch, tmp_path):
    monkeypatch.setattr(aui, "host_triplet", lambda: ("linux", "x86_64"))
    prefix = tmp_path / "bin"
    result = aui.install_sudo_secretspec(
        prefix=prefix,
        dry_run=True,
        resolve_tag=lambda owner, repo: "0.21.1-sudo.5",
    )
    assert result["action"] == "would-fetch-extract"
    assert result["version"] == "0.21.1-sudo.5"
    assert "0.21.1-sudo.5" in result["tarball_url"]
    assert result["libexec_install_argv"][0] == "sudo"
    assert result["libexec_install_argv"][2:4] == ["install", "--declarations"]
    # Placeholder path only — never a secret value.
    assert result["libexec_install_argv"][-1] == "/path/secretspec.toml"
    assert not any("sk-" in a or "secret=" in a.lower() for a in result["libexec_install_argv"])
    assert not (tmp_path / "lib").exists()


def _fake_secretspec_media_blobs(version: str = "0.21.1-sudo.5"):
    import hashlib
    import io
    import tarfile

    root_name = f"sudo-secretspec-{version}-x86_64-unknown-linux-gnu"
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        # libexec installer stub
        data = b"#!/bin/sh\necho staged\n"
        info = tarfile.TarInfo(name=f"{root_name}/libexec/sudo-secretspec")
        info.size = len(data)
        info.mode = 0o755
        tar.addfile(info, io.BytesIO(data))
        readme = b"media\n"
        rinfo = tarfile.TarInfo(name=f"{root_name}/README.md")
        rinfo.size = len(readme)
        tar.addfile(rinfo, io.BytesIO(readme))
    blob = buf.getvalue()
    digest = hashlib.sha256(blob).hexdigest()
    tarball = f"{root_name}.tar.gz"
    sha_text = f"{digest}  {tarball}\n".encode()
    return blob, sha_text, tarball


def test_secretspec_linux_stage_with_fakes(monkeypatch, tmp_path):
    monkeypatch.setattr(aui, "host_triplet", lambda: ("linux", "x86_64"))
    blob, sha_text, tarball = _fake_secretspec_media_blobs()
    urls = aui.secretspec_linux_download_urls("0.21.1-sudo.5")

    def fake_urlopen(url: str) -> bytes:
        if url == urls["tarball_url"]:
            return blob
        if url == urls["sha256_url"]:
            return sha_text
        raise AssertionError(f"unexpected URL {url!r} (tests must not hit network)")

    prefix = tmp_path / "bin"
    prefix.mkdir()
    result = aui.install_sudo_secretspec(
        prefix=prefix,
        dry_run=False,
        resolve_tag=lambda o, r: "0.21.1-sudo.5",
        urlopen=fake_urlopen,
    )
    assert result["action"] == "staged"
    assert result["run_install"] is False
    media = Path(result["media_dir"])
    assert (media / "libexec" / "sudo-secretspec").is_file()
    assert result["libexec_install_argv"][0] == "sudo"
    assert "--declarations" in result["libexec_install_argv"]
    # No secret-looking argv tokens.
    joined = " ".join(result["libexec_install_argv"])
    assert "API_KEY" not in joined and "password" not in joined.lower()


def test_secretspec_run_install_opt_in_with_fake_runner(monkeypatch, tmp_path):
    monkeypatch.setattr(aui, "host_triplet", lambda: ("linux", "x86_64"))
    blob, sha_text, _ = _fake_secretspec_media_blobs()
    aui.secretspec_linux_download_urls("0.21.1-sudo.5")

    def fake_urlopen(url: str) -> bytes:
        if url.endswith(".sha256"):
            return sha_text
        if url.endswith(".tar.gz"):
            return blob
        raise AssertionError(url)

    decl = tmp_path / "secretspec.toml"
    decl.write_text("[protocols]\n")
    seen: list[list[str]] = []

    def fake_runner(argv, cwd):
        seen.append(list(argv))
        return subprocess.CompletedProcess(argv, 0, stdout="ok\n", stderr="")

    result = aui.install_sudo_secretspec(
        prefix=tmp_path / "bin",
        dry_run=False,
        declarations=decl,
        run_install=True,
        resolve_tag=lambda o, r: "0.21.1-sudo.5",
        urlopen=fake_urlopen,
        runner=fake_runner,
    )
    assert result["action"] == "installed"
    assert len(seen) == 1
    assert seen[0][0] == "sudo"
    assert seen[0][2:] == ["install", "--declarations", str(decl.resolve())]
    assert all(a != "" for a in seen[0])


def test_plan_and_apply_linux_secretspec_uses_install_argv(monkeypatch, tmp_path):
    # On Linux (no brew system_argv), needs_system rows with install_argv fall through.
    monkeypatch.setattr(ai.platform, "system", lambda: "Linux")
    root = tmp_path / "repo"
    (root / "config").mkdir(parents=True)
    (root / "bin").mkdir()
    (root / "bin" / "ade-user-install").write_text("#!/bin/sh\n")
    (root / "config" / "install.schema.json").write_text(
        (REPO / "config" / "install.schema.json").read_text()
    )
    (root / "config" / "install.toml").write_text(
        "schema_version = 1\n"
        "[[component]]\n"
        'id = "sudo-secretspec"\n'
        'class = "hard"\n'
        "needs_system = true\n"
        "install_argv = "
        '["{bin}/ade-user-install", "sudo-secretspec", "--prefix", "{prefix}"]\n'
        'system_argv_darwin = ["brew", "install", "frdminc/sudo-secretspec/sudo-secretspec"]\n'
        'probe_argv = ["true"]\n'
        'presence = "true"\n'
    )
    catalog = ai.load_catalog(root=root)
    steps = ai.plan(catalog)
    by_id = {s["id"]: s for s in steps}
    assert by_id["sudo-secretspec"]["action"] == "would-install"
    assert by_id["sudo-secretspec"]["argv"][1] == "sudo-secretspec"
    assert by_id["sudo-secretspec"]["needs_system"] is True

    apply_steps = ai.build_apply_steps(catalog, force=True, allow_system=False)
    assert apply_steps[0].action == "would-install"
    assert apply_steps[0].argv is not None
    assert apply_steps[0].argv[1] == "sudo-secretspec"

    # Darwin still prefers brew system_argv when --system is set.
    monkeypatch.setattr(ai.platform, "system", lambda: "Darwin")
    darwin_steps = ai.build_apply_steps(catalog, force=True, allow_system=True)
    assert darwin_steps[0].action == "would-system-install"
    assert darwin_steps[0].argv[:2] == ["brew", "install"]


def test_safe_extract_refuses_path_traversal(tmp_path):
    import io
    import tarfile

    bad = io.BytesIO()
    with tarfile.open(fileobj=bad, mode="w:gz") as tar:
        info = tarfile.TarInfo(name="../escape")
        payload = b"x"
        info.size = 1
        tar.addfile(info, io.BytesIO(payload))
    with pytest.raises(aui.UserInstallError, match="unsafe|escapes"):
        aui._safe_extract_tar_gz(bad.getvalue(), tmp_path / "bad")


def test_hermes_and_cursor_dry_run(monkeypatch, tmp_path):
    monkeypatch.setattr(
        aui,
        "_resolve_cursor_version",
        lambda: "2026.11.05-86047df",
    )
    prefix = tmp_path / "bin"
    result = aui.install_cursor_cli(prefix=prefix, share=tmp_path / "share", dry_run=True)
    assert result["action"] == "would-fetch"
    assert "2026.11.05-86047df" in result["url"]
    assert result["dest"] == str(prefix / "agent")
    assert result["trust"] == aui.VENDOR_TRUST_ENV
    assert not prefix.exists()

    h = aui.install_hermes(dry_run=True)
    assert h["action"] == "would-run-script"
    assert h["url"] == aui.HERMES_INSTALL_SCRIPT
    assert h["argv"][-1] == "--non-interactive"
    assert h["trust"] == aui.VENDOR_TRUST_ENV


def test_vendor_install_refuses_without_trust_env(monkeypatch, tmp_path):
    monkeypatch.delenv(aui.VENDOR_TRUST_ENV, raising=False)
    monkeypatch.setattr(aui, "_resolve_cursor_version", lambda: "2026.11.05-86047df")
    with pytest.raises(aui.UserInstallError, match=aui.VENDOR_TRUST_ENV):
        aui.install_cursor_cli(prefix=tmp_path / "bin", share=tmp_path / "share", dry_run=False)
    with pytest.raises(aui.UserInstallError, match=aui.VENDOR_TRUST_ENV):
        aui.install_hermes(dry_run=False)


def test_labeled_ade_sched_job_names_from_repo():
    catalog = ai.load_catalog(root=REPO)
    names = ai.labeled_ade_sched_job_names(catalog)
    assert "keys-check" in names
    assert "harden-check" in names
    assert "ade-update-check" in names
    assert "deadline-sweep" in names
    assert "update-auto" not in names  # no plist yet


def test_apply_skips_reconcile_when_id_filter(monkeypatch, tmp_path):
    called: list[int] = []

    def boom(*_a, **_k):
        called.append(1)
        return [], 0

    monkeypatch.setattr(ai, "apply_sched_reconcile", boom)
    root = _fixture_root(tmp_path)
    catalog = ai.load_catalog(root=root)
    results, rc = ai.apply(catalog, dry_run=True, ids={"tool-c"})
    assert rc == 0
    assert called == []
    assert not any(r.get("category") == "sched" for r in results)


def test_apply_full_runs_reconcile_sched(monkeypatch, tmp_path):
    called: list[bool] = []

    def fake(_catalog, *, dry_run=True, **_k):
        called.append(dry_run)
        return ([{
            "id": "keys-check",
            "action": "would-install",
            "reason": "plan",
            "ok": True,
            "category": "sched",
        }], 0)

    monkeypatch.setattr(ai, "apply_sched_reconcile", fake)
    root = _fixture_root(tmp_path)
    catalog = ai.load_catalog(root=root)
    # Force reconcile even with --id (default would skip when ids is set).
    results, rc = ai.apply(catalog, dry_run=True, ids={"tool-c"}, reconcile_sched=True)
    assert rc == 0, results
    assert called == [True]
    assert any(r.get("category") == "sched" and r["id"] == "keys-check" for r in results)


def test_apply_sched_reconcile_skips_non_write_backend(monkeypatch, tmp_path):
    import ade_sched as sched

    class B:
        # Host backend outside RECONCILE_WRITE_BACKENDS (launchd/cron/systemd write; paseo is orthogonal).
        name = "paseo"

    monkeypatch.setattr(sched, "detect", lambda *_a, **_k: B())
    root = _fixture_root(tmp_path)
    # Point catalog jobs at a labeled ADE row.
    (root / "config" / "install.toml").write_text(
        (LEGACY_INSTALL).read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    catalog = ai.load_catalog(root=root)
    rows, rc = ai.apply_sched_reconcile(catalog, dry_run=False, names={"keys-check"})
    assert rc == 0
    assert rows and rows[0]["action"] == "skip-reconcile-backend"
    assert rows[0]["ok"] is True


def test_apply_sched_reconcile_refuses_linked_worktree_root(monkeypatch, tmp_path):
    """Full apply must not pin timers at an ephemeral linked worktree (Codex P1 on #516)."""
    import ade_sched as sched

    class B:
        name = "systemd"

    monkeypatch.setattr(sched, "detect", lambda *_a, **_k: B())
    monkeypatch.setattr(sched, "RECONCILE_WRITE_BACKEND", "systemd", raising=False)
    monkeypatch.setattr(sched, "RECONCILE_WRITE_BACKENDS", frozenset({"systemd"}), raising=False)
    monkeypatch.setattr(sched, "is_linked_worktree", lambda _p: True)
    called: list[dict] = []

    def fake_reconcile(*_a, **kwargs):
        called.append(kwargs)
        return [], 0

    monkeypatch.setattr(sched, "reconcile", fake_reconcile)
    root = _fixture_root(tmp_path)
    (root / "config" / "install.toml").write_text(
        (LEGACY_INSTALL).read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    catalog = ai.load_catalog(root=root)
    for dry_run in (False, True):
        called.clear()
        rows, rc = ai.apply_sched_reconcile(
            catalog, dry_run=dry_run, names={"keys-check"},
        )
        assert rc == 1, dry_run
        assert not called, dry_run
        assert rows and rows[0]["action"] == "blocked", dry_run
        assert "worktree" in rows[0]["reason"], dry_run
        assert rows[0]["ok"] is False, dry_run


def test_apply_sched_reconcile_passes_implicit_ade(monkeypatch, tmp_path):
    """ade=None keeps Job.from_* worktree refuse; ade=root would bypass it."""
    import ade_sched as sched

    class B:
        name = "systemd"

    monkeypatch.setattr(sched, "detect", lambda *_a, **_k: B())
    monkeypatch.setattr(sched, "RECONCILE_WRITE_BACKEND", "systemd", raising=False)
    monkeypatch.setattr(sched, "RECONCILE_WRITE_BACKENDS", frozenset({"systemd"}), raising=False)
    monkeypatch.setattr(sched, "is_linked_worktree", lambda _p: False)
    seen: list[object] = []

    def fake_reconcile(*_a, **kwargs):
        seen.append(kwargs.get("ade"))
        return [{"name": "keys-check", "action": "unchanged", "ok": True}], 0

    monkeypatch.setattr(sched, "reconcile", fake_reconcile)
    root = _fixture_root(tmp_path)
    (root / "config" / "install.toml").write_text(
        (LEGACY_INSTALL).read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    catalog = ai.load_catalog(root=root)
    rows, rc = ai.apply_sched_reconcile(catalog, dry_run=False, names={"keys-check"})
    assert rc == 0
    assert seen == [None]
    assert rows and rows[0]["id"] == "keys-check"



# --- S4: ade-install update (execute dependency update_argv with evidence) ---


def _update_run_spy(rc_by_call: list[int] | None = None):
    """Fake run callable: records argv calls, returns CompletedProcess per rc list."""
    calls: list[list[str]] = []

    def run(argv):
        calls.append([str(a) for a in argv])
        rc = 0
        if rc_by_call:
            rc = rc_by_call.pop(0) if len(rc_by_call) > 1 else rc_by_call[0]
        return subprocess.CompletedProcess(argv, rc, stdout=f"out {len(calls)}\n", stderr="")

    return run, calls


def test_update_dry_run_runs_nothing_writes_nothing(tmp_path):
    root = _fixture_root(tmp_path)
    catalog = ai.load_catalog(root=root)
    run, calls = _update_run_spy()
    report, rc = ai.apply_updates(
        catalog, dry_run=True, run=run, state_path=tmp_path / "state" / "updates.json",
    )
    assert rc == 0
    assert calls == []
    assert report["mode"] == "dry-run"
    entries = {e["id"]: e for e in report["components"]}
    assert entries["tool-a"]["action"] == "would-update"
    assert entries["tool-a"]["argv"] == ["true"]
    assert entries["tool-a"]["pre"]["status"] == "ok"
    assert not (tmp_path / "state" / "updates.json").exists()
    # unchosen/blocked rows never become candidates
    assert set(entries) == {"tool-a"}


def test_update_yes_executes_and_writes_evidence(tmp_path):
    root = _fixture_root(tmp_path)
    catalog = ai.load_catalog(root=root)
    run, calls = _update_run_spy()
    state = tmp_path / "state" / "updates.json"
    report, rc = ai.apply_updates(
        catalog, dry_run=False, run=run, state_path=state,
    )
    assert rc == 0
    assert calls == [["true"]]
    entry = {e["id"]: e for e in report["components"]}["tool-a"]
    assert entry["action"] == "updated"
    assert entry["rc"] == 0
    assert entry["doctor"] == "ok"
    assert entry["retried"] is False
    saved = json.loads(state.read_text())
    assert saved["mode"] == "apply"
    assert saved["exit"] == 0
    assert saved["components"][0]["id"] == "tool-a"


def test_update_yes_skips_missing_prestate(tmp_path):
    root = _fixture_root(tmp_path)
    # Make tool-a's probe binary absent so pre-observation is missing.
    catalog = ai.load_catalog(root=root)
    row = {c["id"]: c for c in catalog.components}["tool-a"]
    row["probe_argv"] = ["definitely-not-a-binary-xyz", "--version"]
    run, calls = _update_run_spy()
    report, rc = ai.apply_updates(
        catalog, dry_run=False, run=run, state_path=tmp_path / "updates.json",
    )
    assert rc == 0
    assert calls == []  # never ran the update for an absent binary
    entry = {e["id"]: e for e in report["components"]}["tool-a"]
    assert entry["action"] == "skip-not-installed"
    assert "doctor" not in entry


def test_update_doctor_fail_retries_once_then_reports(tmp_path):
    root = _fixture_root(tmp_path)
    catalog = ai.load_catalog(root=root)
    run, calls = _update_run_spy()

    obs_fail = ai.Observation("component", "tool-a", "missing", "doctor: absent after update")
    obs_ok = ai.Observation("component", "tool-a", "ok", "doctor: probe ok")
    doctor_calls: list[list[str]] = []

    def doctor_fn(_catalog, *, component_ids=None, probe_timeout_s=15.0):
        doctor_calls.append(list(component_ids or []))
        # first scoped doctor fails; after the retry it passes
        if len(doctor_calls) == 1:
            return [obs_fail], 1
        return [obs_ok], 0

    state = tmp_path / "updates.json"
    report, rc = ai.apply_updates(
        catalog, dry_run=False, run=run, doctor_fn=doctor_fn, state_path=state,
    )
    assert rc == 0  # healthy after the one retry
    assert calls == [["true"], ["true"]]  # initial run + exactly one retry
    assert doctor_calls == [["tool-a"], ["tool-a"]]
    entry = {e["id"]: e for e in report["components"]}["tool-a"]
    assert entry["retried"] is True
    assert entry["retry_rc"] == 0
    assert entry["doctor"] == "ok"
    assert report["doctor"]["before_fail"] == ["tool-a"]
    assert report["doctor"]["retried"] == ["tool-a"]
    assert report["doctor"]["after_fail"] == []


def test_update_doctor_still_failing_after_retry_exits_1_no_rollback(tmp_path):
    root = _fixture_root(tmp_path)
    catalog = ai.load_catalog(root=root)
    run, calls = _update_run_spy()

    obs_fail = ai.Observation("component", "tool-a", "error", "doctor: still broken")
    doctor_calls: list[list[str]] = []

    def doctor_fn(_catalog, *, component_ids=None, probe_timeout_s=15.0):
        doctor_calls.append(list(component_ids or []))
        return [obs_fail], 1

    report, rc = ai.apply_updates(
        catalog, dry_run=False, run=run, doctor_fn=doctor_fn, state_path=tmp_path / "updates.json",
    )
    assert rc == 1
    assert calls == [["true"], ["true"]]  # one retry, then reported
    entry = {e["id"]: e for e in report["components"]}["tool-a"]
    assert entry["doctor"] == "fail"
    assert entry["action"] == "updated"  # evidence recorded; never rolled back
    assert report["doctor"]["after_fail"] == ["tool-a"]


def test_update_failed_update_command_exits_1(tmp_path):
    root = _fixture_root(tmp_path)
    catalog = ai.load_catalog(root=root)
    run, calls = _update_run_spy(rc_by_call=[3])

    obs_ok = ai.Observation("component", "tool-a", "ok", "doctor: probe ok")

    def doctor_fn(_catalog, *, component_ids=None, probe_timeout_s=15.0):
        return [obs_ok], 0

    report, rc = ai.apply_updates(
        catalog, dry_run=False, run=run, doctor_fn=doctor_fn, state_path=tmp_path / "updates.json",
    )
    assert rc == 1  # update_argv exited 3; doctor ok does not hide it
    entry = {e["id"]: e for e in report["components"]}["tool-a"]
    assert entry["action"] == "update-failed"
    assert entry["rc"] == 3
    assert entry["doctor"] == "ok"


def test_update_id_filter_and_unknown_id(tmp_path):
    root = _fixture_root(tmp_path)
    catalog = ai.load_catalog(root=root)
    run, calls = _update_run_spy()
    report, rc = ai.apply_updates(
        catalog, dry_run=True, ids={"tool-a"}, run=run, state_path=tmp_path / "u.json",
    )
    assert rc == 0
    assert [e["id"] for e in report["components"]] == ["tool-a"]
    with pytest.raises(ai.InstallError, match="unknown update component"):
        ai.apply_updates(catalog, dry_run=True, ids={"no-such"}, run=run)


def test_update_cli_dry_run_and_yes(tmp_path):
    root = _fixture_root(tmp_path)
    dry = _run("update", root=root)
    assert dry.returncode == 0
    assert "would-update" in dry.stdout
    state = tmp_path / "state"
    yes = _run("update", "--yes", "--state", str(state / "updates.json"), root=root)
    assert yes.returncode == 0
    assert "updated" in yes.stdout
    assert "evidence:" in yes.stdout
    saved = json.loads((state / "updates.json").read_text())
    assert saved["exit"] == 0
    # refuse both flags
    both = _run("update", "--yes", "--dry-run", root=root)
    assert both.returncode == 2


def test_update_cli_json_reports_state(tmp_path):
    root = _fixture_root(tmp_path)
    state = tmp_path / "updates.json"
    out = _run("update", "--yes", "--json", "--state", str(state), root=root)
    assert out.returncode == 0
    payload = json.loads(out.stdout)
    assert payload["ok"] is True
    assert payload["mode"] == "apply"
    assert payload["exit"] == 0


def test_update_timeout_is_failed_even_when_doctor_ok(tmp_path):
    root = _fixture_root(tmp_path)
    catalog = ai.load_catalog(root=root)

    def run(_argv):
        raise subprocess.TimeoutExpired(_argv, 1)

    obs_ok = ai.Observation("component", "tool-a", "ok", "doctor: probe ok")

    def doctor_fn(_catalog, *, component_ids=None, probe_timeout_s=15.0):
        return [obs_ok], 0

    report, rc = ai.apply_updates(
        catalog, dry_run=False, run=run, doctor_fn=doctor_fn, state_path=tmp_path / "updates.json",
    )
    assert rc == 1
    entry = {e["id"]: e for e in report["components"]}["tool-a"]
    assert entry["action"] == "update-failed"
    assert entry["rc"] is None
    assert entry["doctor"] == "ok"


def test_update_retry_timeout_is_failed_even_when_doctor_ok(tmp_path):
    root = _fixture_root(tmp_path)
    catalog = ai.load_catalog(root=root)
    calls = {"n": 0}

    def run(_argv):
        calls["n"] += 1
        if calls["n"] == 1:
            return subprocess.CompletedProcess(_argv, 0, stdout="first\n", stderr="")
        raise subprocess.TimeoutExpired(_argv, 1)

    obs_fail = ai.Observation("component", "tool-a", "missing", "doctor: absent")
    obs_ok = ai.Observation("component", "tool-a", "ok", "doctor: probe ok")
    doctor_calls = {"n": 0}

    def doctor_fn(_catalog, *, component_ids=None, probe_timeout_s=15.0):
        doctor_calls["n"] += 1
        if doctor_calls["n"] == 1:
            return [obs_fail], 1
        return [obs_ok], 0

    report, rc = ai.apply_updates(
        catalog, dry_run=False, run=run, doctor_fn=doctor_fn, state_path=tmp_path / "updates.json",
    )
    assert rc == 1
    assert calls["n"] == 2
    entry = {e["id"]: e for e in report["components"]}["tool-a"]
    assert entry["retried"] is True
    assert entry["rc"] == 0
    assert entry["retry_rc"] is None
    assert entry["doctor"] == "ok"



@pytest.mark.parametrize("choice", [None, "skip", "self", "ai"])
def test_hermes_choice_never_stays_unselected(choice):
    record = None if choice is None else {"choice": choice}
    assert ai.hermes_choice_effective({"id": "hermes", "class": "never"}, record) is False


def test_hermes_checklist_test_has_docstring():
    assert test_hermes_choice_self_runs_checklist.__doc__


# --- probe_warn_exit / probe_summary_re (advisory sub-doctor exits) ---

SUMMARY_RE = r"Found \d+ issue"
HERMES_ADVISORY = (FIX / "hermes-doctor-advisory.txt").read_text()


def _probe_row(**extra):
    row = {
        "id": "hermes", "class": "offered", "chosen": True,
        "probe_argv": ["hermes", "doctor"], "install_argv": ["true"],
    }
    row.update(extra)
    return row


def _probe_runner(code, out="", err=""):
    return lambda argv, cwd: subprocess.CompletedProcess(argv, code, stdout=out, stderr=err)


@pytest.fixture
def probe_present(monkeypatch):
    monkeypatch.setattr(ai, "_probe_executable_missing", lambda _: False)


def test_repo_hermes_row_declares_advisory_exit():
    row = next(c for c in ai.load_catalog(root=REPO).components if c["id"] == "hermes")
    assert row["probe_warn_exit"] == [1]
    assert row["probe_summary_re"] == r"^Found \d+ issue"


def test_hermes_advisory_exit_is_warn_with_summary_detail(tmp_path, probe_present):
    row = _probe_row(probe_warn_exit=[1], probe_summary_re=SUMMARY_RE)
    o = ai.observe_component(row, root=tmp_path, runner=_probe_runner(1, HERMES_ADVISORY))
    assert o.status == "warn"
    assert o.detail.endswith("Found 8 issue(s) to address:")
    assert "┌" not in o.detail and "─" not in o.detail


def test_advisory_exit_keeps_doctor_exit_zero(tmp_path, probe_present, monkeypatch):
    monkeypatch.setattr(ai, "observe_hermes_checklist", lambda **kw: [
        ai.Observation("hermes-item", "sentinel", "ok", "checklist ran for a warn component")])
    root = _fixture_root(tmp_path)
    catalog = ai.load_catalog(root=root)
    catalog.data["component"].append(_probe_row(probe_warn_exit=[1], probe_summary_re=SUMMARY_RE))
    obs, rc = ai.doctor(
        catalog, component_ids=["hermes"], runner=_probe_runner(1, HERMES_ADVISORY),
        skip_credential_bak=True,
    )
    assert [o.status for o in obs if o.id == "hermes"] == ["warn"]
    assert rc == 0
    assert any(o.id == "sentinel" for o in obs)  # a warn Hermes still gets its checklist
    # Same exit without the row opting in: doctor fails.
    catalog.data["component"][-1].pop("probe_warn_exit")
    obs, rc = ai.doctor(
        catalog, component_ids=["hermes"], runner=_probe_runner(1, HERMES_ADVISORY),
        skip_credential_bak=True,
    )
    assert [o.status for o in obs if o.id == "hermes"] == ["error"]
    assert rc == 1


@pytest.mark.parametrize("code,out,err", [
    (2, HERMES_ADVISORY, ""),          # an unlisted exit stays an error
    (1, "", ""),                       # a listed exit with no output stays an error
    (1, "  \n", "\n"),                 # whitespace is no output
    (127, "", "not found"),
])
def test_unlisted_or_silent_exit_stays_error(tmp_path, probe_present, code, out, err):
    row = _probe_row(probe_warn_exit=[1], probe_summary_re=SUMMARY_RE)
    o = ai.observe_component(row, root=tmp_path, runner=_probe_runner(code, out, err))
    assert o.status == "error"


def test_timeout_and_exec_error_stay_error_despite_warn_exit(tmp_path, probe_present):
    row = _probe_row(probe_warn_exit=[1], probe_summary_re=SUMMARY_RE)

    def boom(argv, cwd):
        raise subprocess.TimeoutExpired(argv, 1)

    def nope(argv, cwd):
        raise OSError("exec format error")

    assert ai.observe_component(row, root=tmp_path, runner=boom).status == "error"
    assert ai.observe_component(row, root=tmp_path, runner=nope).status == "error"


def test_without_warn_exit_nonzero_is_still_error_and_detail_skips_borders(tmp_path, probe_present):
    o = ai.observe_component(_probe_row(), root=tmp_path, runner=_probe_runner(1, HERMES_ADVISORY))
    assert o.status == "error"
    assert o.detail.endswith("Hermes Doctor")  # first line with a letter, border trimmed


def test_ok_path_skips_rule_lines(tmp_path, probe_present):
    out = "┌────┐\n└────┘\n\n  tool 1.2.3\nmore\n"
    o = ai.observe_component(_probe_row(), root=tmp_path, runner=_probe_runner(0, out))
    assert o.status == "ok" and o.detail.endswith(": tool 1.2.3")


def test_warn_needs_summary_line_on_stdout_so_a_crash_stays_error(tmp_path, probe_present):
    row = _probe_row(probe_warn_exit=[1], probe_summary_re=SUMMARY_RE)
    trace = "Traceback (most recent call last):\n  File x\nValueError: boom\n"
    assert ai.observe_component(row, root=tmp_path, runner=_probe_runner(1, "", trace)).status == "error"
    assert ai.observe_component(row, root=tmp_path, runner=_probe_runner(1, "", "hermes: config.yaml unreadable")).status == "error"
    # The summary text on stderr is not evidence either; stdout is.
    assert ai.observe_component(row, root=tmp_path, runner=_probe_runner(1, "", "Found 3 issue(s)")).status == "error"
    # A stray newline on stderr does not hide a real stdout report.
    assert ai.observe_component(row, root=tmp_path, runner=_probe_runner(1, HERMES_ADVISORY, "\n")).status == "warn"


def test_bad_runtime_regex_matches_nothing_instead_of_crashing(tmp_path, probe_present):
    row = _probe_row(probe_warn_exit=[1], probe_summary_re="(")
    o = ai.observe_component(row, root=tmp_path, runner=_probe_runner(1, HERMES_ADVISORY))
    assert o.status == "error" and o.detail.endswith("Hermes Doctor")


def test_summary_detail_is_capped(tmp_path, probe_present):
    row = _probe_row(probe_warn_exit=[1], probe_summary_re="x")
    o = ai.observe_component(row, root=tmp_path, runner=_probe_runner(1, "x" * 900 + "\n"))
    assert o.status == "warn"
    assert o.detail.endswith("x" * 200) and "x" * 201 not in o.detail


def test_apply_treats_warn_component_as_present(tmp_path, monkeypatch, probe_present):
    monkeypatch.setattr(ai, "_default_runner", lambda a, cwd, **kw: subprocess.CompletedProcess(
        a, 1, stdout=HERMES_ADVISORY, stderr=""))
    root = _fixture_root(tmp_path)
    catalog = ai.load_catalog(root=root)
    catalog.data["component"].append(_probe_row(probe_warn_exit=[1], probe_summary_re=SUMMARY_RE))
    steps = ai.build_apply_steps(catalog, ids={"hermes"})
    assert [(s.id, s.action) for s in steps] == [("hermes", "skip")]


@pytest.mark.parametrize("field,value,match", [
    ("probe_warn_exit", [0], "exit codes 1-255"),
    ("probe_warn_exit", [True], "must be integer"),
    ("probe_warn_exit", [256], "exit codes 1-255"),
    ("probe_warn_exit", ["1"], "must be integer"),
    ("probe_warn_exit", [], "exit codes 1-255"),
    ("probe_warn_exit", 1, "must be array"),
    ("probe_summary_re", "", "too short"),
    ("probe_summary_re", "(", "valid regex"),
    ("probe_summary_re", 5, "must be string"),
])
def test_probe_output_fields_validated(tmp_path, field, value, match):
    root = _fixture_root(tmp_path)
    toml = (root / "config" / "install.toml").read_text()
    import json as _json
    lit = _json.dumps(value)
    (root / "config" / "install.toml").write_text(
        toml + f'\n[[component]]\nid = "p"\nclass = "optional"\nchosen = false\n'
        f'probe_argv = ["true"]\n{field} = {lit}\n'
    )
    with pytest.raises(ai.InstallError, match=match):
        ai.load_catalog(root=root)


def test_probe_output_fields_need_probe_argv(tmp_path):
    root = _fixture_root(tmp_path)
    toml = (root / "config" / "install.toml").read_text()
    (root / "config" / "install.toml").write_text(
        toml + '\n[[component]]\nid = "p"\nclass = "optional"\nchosen = false\n'
        "probe_warn_exit = [1]\n"
    )
    with pytest.raises(ai.InstallError, match="requires probe_summary_re"):
        ai.load_catalog(root=root)
    (root / "config" / "install.toml").write_text(
        toml + '\n[[component]]\nid = "p"\nclass = "optional"\nchosen = false\n'
        'probe_summary_re = "x"\n'
    )
    with pytest.raises(ai.InstallError, match="require probe_argv"):
        ai.load_catalog(root=root)


# --- per-row probe_timeout_s ---


def _capture_timeouts(monkeypatch):
    seen = []

    def fake(argv, cwd, **kw):
        seen.append(kw.get("timeout_s"))
        return subprocess.CompletedProcess(argv, 0, stdout="ok\n", stderr="")

    monkeypatch.setattr(ai, "_default_runner", fake)
    return seen


def test_row_probe_timeout_overrides_default_for_that_row_only(tmp_path, monkeypatch, probe_present):
    seen = _capture_timeouts(monkeypatch)
    slow = _probe_row(probe_timeout_s=75)
    plain = _probe_row(id="other")
    assert ai.observe_component(slow, root=tmp_path).status == "ok"
    assert ai.observe_component(plain, root=tmp_path).status == "ok"
    assert seen == [75.0, 15.0]


def test_row_probe_timeout_replaces_an_explicit_caller_default(tmp_path, monkeypatch, probe_present):
    seen = _capture_timeouts(monkeypatch)
    ai.observe_component(_probe_row(probe_timeout_s=60), root=tmp_path, probe_timeout_s=5.0)
    ai.observe_component(_probe_row(id="other"), root=tmp_path, probe_timeout_s=5.0)
    assert seen == [60.0, 5.0]


def test_row_probe_timeout_expiry_stays_error_and_names_row_value(tmp_path, monkeypatch, probe_present):
    def boom(argv, cwd, **kw):
        raise subprocess.TimeoutExpired(argv, kw["timeout_s"])

    monkeypatch.setattr(ai, "_default_runner", boom)
    o = ai.observe_component(_probe_row(probe_timeout_s=90), root=tmp_path)
    assert o.status == "error" and "timed out after 90.0s" in o.detail


def test_hermes_row_in_shipped_catalog_has_longer_probe_timeout():
    catalog = ai.load_catalog(root=REPO)
    rows = {r["id"]: r for r in catalog.data["component"]}
    assert rows["hermes"]["probe_timeout_s"] > 15
    others = [r["id"] for r in rows.values() if r["id"] != "hermes" and "probe_timeout_s" in r]
    assert others == []


@pytest.mark.parametrize("value,match", [
    ("0", "positive number of seconds"),
    ("-5", "positive number of seconds"),
    ("0.0", "positive number of seconds"),
    ("3601", "at most 3600"),
    ('"60"', "must be number"),
    ("true", "must be number"),
    ("[60]", "must be number"),
    ("nan", "must be number"),
    ("inf", "must be number"),
])
def test_probe_timeout_s_invalid_refused(tmp_path, value, match):
    root = _fixture_root(tmp_path)
    toml = (root / "config" / "install.toml").read_text()
    (root / "config" / "install.toml").write_text(
        toml + '\n[[component]]\nid = "p"\nclass = "optional"\nchosen = false\n'
        f'probe_argv = ["true"]\nprobe_timeout_s = {value}\n'
    )
    with pytest.raises(ai.InstallError, match=match):
        ai.load_catalog(root=root)


@pytest.mark.parametrize("value", [True, False, float("nan"), float("inf"), -1, 0, 3601, "60", 10**400, [60]])
def test_validate_catalog_semantics_refuses_bad_probe_timeout_without_schema(value):
    from ade_install_catalog import CatalogValidationError, validate_catalog_semantics
    row = {"id": "p", "class": "optional", "chosen": False, "probe_argv": ["true"], "probe_timeout_s": value}
    with pytest.raises(CatalogValidationError, match="probe_timeout_s"):
        validate_catalog_semantics({"component": [row]}, path=Path("x.toml"))


def test_probe_timeout_s_valid_loads(tmp_path):
    root = _fixture_root(tmp_path)
    toml = (root / "config" / "install.toml").read_text()
    (root / "config" / "install.toml").write_text(
        toml + '\n[[component]]\nid = "p"\nclass = "optional"\nchosen = false\n'
        'probe_argv = ["true"]\nprobe_timeout_s = 45.5\n'
    )
    rows = {r["id"]: r for r in ai.load_catalog(root=root).data["component"]}
    assert rows["p"]["probe_timeout_s"] == 45.5


def test_doctor_missing_pi_extension_fails_and_scoped_doctor_skips_it(tmp_path):
    root = _fixture_root(tmp_path)
    home = tmp_path / "pi-home"
    settings = home / ".pi/agent/settings.json"
    settings.parent.mkdir(parents=True)
    missing = home / "removed-task-wt/index.mjs"
    settings.write_text(json.dumps({"extensions": [str(missing)]}))
    catalog = ai.load_catalog(root=root)
    obs, rc = ai.doctor(catalog, runner=lambda argv, cwd: subprocess.CompletedProcess(argv, 0, "", ""),
                        skip_jobs=True, skip_credential_bak=True, wiring_home=home)
    assert rc == 1
    assert any(o.id == "pi-extension-paths" and o.status == "missing" for o in obs)
    obs, _ = ai.doctor(catalog, component_ids=[catalog.components[0]["id"]],
                       runner=lambda argv, cwd: subprocess.CompletedProcess(argv, 0, "", ""),
                       wiring_home=home)
    assert not any(o.id == "pi-extension-paths" for o in obs)


@pytest.mark.parametrize(
    ("system", "platforms", "cls", "expected"),
    [
        ("Darwin", ["mac"], "offered", True),
        ("Linux", ["mac"], "offered", False),
        ("Linux", ["mac"], "hard", False),
        ("Linux", ["mac", "linux"], "hard", True),
        ("Linux", [], "offered", True),
        ("Darwin", ["linux"], "offered", False),
    ],
)
def test_expected_on_host_honours_platforms(monkeypatch, system, platforms, cls, expected):
    """A component whose `platforms` excludes this OS is never expected (so never a doctor gap)."""
    monkeypatch.setattr(ai.platform, "system", lambda: system)
    row = {"id": "x", "class": cls, "chosen": True, "platforms": platforms}
    assert ai.expected_on_host(row) is expected


def test_absent_platforms_key_is_unrestricted(monkeypatch):
    monkeypatch.setattr(ai.platform, "system", lambda: "Linux")
    assert ai.expected_on_host({"id": "x", "class": "offered", "chosen": True}) is True


def test_mac_only_rows_do_not_fail_doctor_on_linux(monkeypatch):
    """The Rex rows are chosen and mac-only: on Linux they are not probed and not required."""
    monkeypatch.setattr(ai.platform, "system", lambda: "Linux")
    by_id = {c["id"]: c for c in ai.load_catalog(root=REPO).components}
    for cid in ("rex", "rex-server", "antigravity-cli"):
        row = by_id[cid]
        assert row["platforms"] == ["mac"]
        assert not ai.expected_on_host(row)
        obs = ai.observe_component(row, root=REPO)
        assert obs.status == "unchosen"
        assert "platforms=['mac']" in obs.detail
    monkeypatch.setattr(ai.platform, "system", lambda: "Darwin")
    assert ai.expected_on_host(by_id["rex"]) and ai.expected_on_host(by_id["rex-server"])
    # update-plan is catalog policy only: it still lists the chosen rows on any OS.
    monkeypatch.setattr(ai.platform, "system", lambda: "Linux")
    assert ai.expected_installed(by_id["rex"])
    plan = {s["id"]: s for s in ai.plan(ai.load_catalog(root=REPO))}
    assert plan["rex"]["action"] == "skip" and "excludes this machine" in plan["rex"]["reason"]


def test_update_yes_skips_platform_excluded_row(tmp_path, monkeypatch):
    """A row whose platforms excludes this OS must never get its update_argv run (adversary, #1300)."""
    monkeypatch.setattr(ai.platform, "system", lambda: "Linux")
    root = _fixture_root(tmp_path)
    catalog = ai.load_catalog(root=root)
    row = {c["id"]: c for c in catalog.components}["tool-a"]
    row["platforms"] = ["mac"]
    row["probe_argv"] = ["definitely-not-a-binary-xyz", "--version"]
    run, calls = _update_run_spy()
    report, rc = ai.apply_updates(catalog, dry_run=False, run=run, state_path=tmp_path / "updates.json")
    assert rc == 0
    assert calls == []
    entry = {e["id"]: e for e in report["components"]}["tool-a"]
    assert entry["action"] == "skip-not-installed"
    assert "excludes this machine" in entry["reason"]


def test_unrecognised_host_does_not_skip_every_component(monkeypatch):
    monkeypatch.setattr(ai.platform, "system", lambda: "FreeBSD")
    assert ai.expected_on_host({"id": "x", "class": "hard", "platforms": ["mac", "linux"]}) is True


@pytest.mark.parametrize("bad", [["Mac"], ["macos"], ["darwin"], ["Linux"], ["mac", "windows"]])
def test_catalog_rejects_unknown_platform_names(tmp_path, bad):
    root = _fixture_root(tmp_path)
    path = root / "config" / "install.toml"
    text = path.read_text().replace('platforms = ["mac", "linux"]', f"platforms = {json.dumps(bad)}", 1)
    path.write_text(text)
    with pytest.raises(Exception, match="platforms must be drawn from"):
        ai.load_catalog(root=root)


@pytest.mark.parametrize("bundled_text", ["canonical", "upstream update", None])
def test_progress_integration_observes_daemon_selected_skill(tmp_path, monkeypatch, bundled_text):
    root = tmp_path / "repo"
    plugin = tmp_path / "selected-plugin"
    canonical = root / "skills/ade-paseo-progress/SKILL.md"
    canonical.parent.mkdir(parents=True)
    canonical_text = (
        "---\nname: ade-paseo-progress\n---\n"
        "<!-- ade-progress-policy:start -->\n"
        "Local question policy.\n"
        "<!-- ade-progress-policy:end -->\n\n"
        "canonical"
    )
    canonical.write_text(canonical_text)
    bundled = plugin / "skills/paseo-progress/SKILL.md"
    if bundled_text is not None:
        bundled.parent.mkdir(parents=True)
        bundled.write_text(f"---\nname: paseo-progress\n---\n{bundled_text}")

    monkeypatch.setattr(ai, "_probe_executable_missing", lambda name: False)
    monkeypatch.setattr(ai.shutil, "which", lambda name: None)

    def run(argv, cwd):
        assert argv == ["paseo", "plugin", "ls", "progress", "--json"]
        assert cwd == root
        return subprocess.CompletedProcess(
            argv, 0, json.dumps([{"id": "progress", "path": str(plugin)}]), "",
        )

    skill, command = ai.observe_progress_integration(root, runner=run, probe_timeout_s=1)
    if bundled_text == "canonical":
        assert skill.status == "ok"
    else:
        assert skill.status == "warn"
        assert ("drift" if bundled_text else "bundled skill missing") in skill.detail
    assert command.status == "warn"
    assert skill.id == "ade-paseo-progress"
    assert command.id == "paseo-progress"
    assert canonical.read_text() == canonical_text


def _aui_join(*parts: str) -> str:
    return "".join(parts)


def test_aui_read_regular_bytes_guards(tmp_path):
    import os

    reg = tmp_path / "ok.txt"
    reg.write_bytes(b"hello")
    assert aui._read_regular_bytes(reg, max_bytes=16, label="test file") == b"hello"

    with pytest.raises(aui.UserInstallError, match="exceeds"):
        aui._read_regular_bytes(reg, max_bytes=4, label="test file")

    link = tmp_path / "link.txt"
    link.symlink_to(reg)
    with pytest.raises(aui.UserInstallError, match="symlink"):
        aui._read_regular_bytes(link, max_bytes=16, label="test file")

    with pytest.raises(aui.UserInstallError, match="regular file"):
        aui._read_regular_bytes(tmp_path, max_bytes=16, label="test dir")

    fifo = tmp_path / "pipe"
    if hasattr(os, "mkfifo"):
        os.mkfifo(fifo)
        with pytest.raises(aui.UserInstallError, match="regular file"):
            aui._read_regular_bytes(fifo, max_bytes=16, label="test fifo")

    for bad in ("a\x00b", "a\x1fb", "a\u202eb", "../escape", "-flag", ""):
        with pytest.raises(aui.UserInstallError):
            aui._read_regular_bytes(bad, max_bytes=16, label="bad path")


def test_aui_atomic_write_and_symlink_guards(tmp_path, monkeypatch):
    import os
    import stat

    dest = tmp_path / "sub" / "bin-tool"
    aui._atomic_write_bytes(dest, b"#!/bin/sh\n", mode=0o4755)
    assert dest.read_bytes() == b"#!/bin/sh\n"
    assert stat.S_IMODE(dest.lstat().st_mode) == 0o755
    assert [p.name for p in dest.parent.iterdir()] == ["bin-tool"]

    real_replace = os.replace

    def fail_replace(*_a, **_k):
        raise OSError("boom")

    monkeypatch.setattr(os, "replace", fail_replace)
    with pytest.raises(OSError, match="boom"):
        aui._atomic_write_bytes(dest, b"new", mode=0o600)
    monkeypatch.setattr(os, "replace", real_replace)
    assert dest.read_bytes() == b"#!/bin/sh\n"
    assert [p.name for p in dest.parent.iterdir()] == ["bin-tool"]

    target_a = tmp_path / "a"
    target_b = tmp_path / "b"
    target_a.write_bytes(b"a")
    target_b.write_bytes(b"b")
    prefix = tmp_path / "prefix"
    assert aui._atomic_symlink("tool", target_a, prefix) == "linked"
    assert aui._atomic_symlink("tool", target_a, prefix) == "unchanged"
    assert aui._atomic_symlink("tool", target_b, prefix) == "linked"
    assert (prefix / "tool").resolve() == target_b.resolve()
    assert sorted(p.name for p in prefix.iterdir()) == ["tool"]

    existing_dir = prefix / "dir-entry"
    existing_dir.mkdir()
    with pytest.raises(aui.UserInstallError, match="directory"):
        aui._atomic_symlink("dir-entry", target_a, prefix)


def test_aui_home_tilde_and_path_validation():
    import os
    from unittest import mock

    with mock.patch.dict(os.environ, {"HOME": ""}):
        with pytest.raises(aui.UserInstallError, match="HOME"):
            aui._safe_home()
        with pytest.raises(aui.UserInstallError, match="HOME"):
            aui._expand_and_validate_path("~/bin", label="prefix")
        with pytest.raises(aui.UserInstallError, match="HOME"):
            aui._expand_and_validate_path("~", label="home")

    with mock.patch.dict(os.environ, {}, clear=False):
        os.environ.pop("HOME", None)
        with pytest.raises(aui.UserInstallError, match="HOME"):
            aui._safe_home()

    for bad_home in ("relative/dir", "/bad\x1bdir", "/bad/../dir", "/bad\u202edir"):
        with mock.patch.dict(os.environ, {"HOME": bad_home}):
            with pytest.raises(aui.UserInstallError):
                aui._safe_home()
    with pytest.raises(aui.UserInstallError):
        aui._validate_path_str("/bad\x00dir", label="HOME", max_len=aui.MAX_HOME_LEN, require_abs=True)

    with pytest.raises(aui.UserInstallError, match="unexpanded"):
        aui._expand_and_validate_path("~nonexistent_user_ade_test_999/bin", label="prefix")

    for bad_ver in ("", "../1.0", "1.0/2", "1.0\\2", ".hidden", "1.0\x00", "-1.0"):
        with pytest.raises(aui.UserInstallError):
            aui._validate_version(bad_ver, label="version")

    for bad_slug in ("", ".", "..", "a/b", "a..b", "-bad", "bad\x00"):
        with pytest.raises(aui.UserInstallError):
            aui._validate_slug(bad_slug, label="slug")


def test_aui_strict_json_and_url_guards(monkeypatch):
    for bad_json in (
        '{"v": NaN}',
        '{"v": Infinity}',
        '{"v": -Infinity}',
        '{"a": 1, "a": 2}',
        '{"bad\\u0000": 1}',
        '{"n": ' + "9" * (aui.MAX_JSON_INT_DIGITS + 1) + "}",
        "[" * (aui.MAX_JSON_DEPTH + 1) + "]" * (aui.MAX_JSON_DEPTH + 1),
    ):
        with pytest.raises(ValueError):
            aui._load_json_strict(bad_json)

    def boom(*_a, **_k):
        raise RecursionError("too deep")

    monkeypatch.setattr(json, "loads", boom)
    with pytest.raises(ValueError, match="nesting depth"):
        aui._load_json_strict("{}")
    monkeypatch.undo()

    monkeypatch.setattr(aui, "_urlopen", lambda *_a, **_k: b'["not-a-dict"]')
    with pytest.raises(aui.UserInstallError, match="object"):
        aui._github_latest_tag("owner", "repo")

    monkeypatch.setattr(aui, "_urlopen", lambda *_a, **_k: b'{"tag_name": "../evil"}')
    with pytest.raises(aui.UserInstallError, match="refusing"):
        aui._github_latest_tag("owner", "repo")

    with pytest.raises(aui.UserInstallError, match="non-https"):
        aui._validate_https_url("http://example.com/file")

    handler = aui._HttpsOnlyRedirectHandler()
    import urllib.request

    req = urllib.request.Request("https://example.com/a")
    with pytest.raises(aui.UserInstallError, match="non-https"):
        handler.redirect_request(req, None, 302, "Found", {}, "http://example.com/b")
    with pytest.raises(aui.UserInstallError, match="non-https"):
        handler.redirect_request(req, None, 302, "Found", {}, "file:///etc/passwd")

    import io

    with pytest.raises(aui.UserInstallError, match="exceeds"):
        aui._read_stream_bounded(io.BytesIO(b"abcdef"), max_bytes=4, label="stream")


def test_aui_archive_and_installer_guards(monkeypatch, tmp_path):
    import hashlib
    import io
    import stat
    import tarfile

    def make_tar(entries):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            for info, data in entries:
                tar.addfile(info, io.BytesIO(data) if data is not None else None)
        return buf.getvalue()

    sym = tarfile.TarInfo(name="pkg/evil")
    sym.type = tarfile.SYMTYPE
    sym.linkname = "/etc/passwd"
    with pytest.raises(aui.UserInstallError, match="unsafe"):
        aui._extract_tar_gz_root(make_tar([(sym, None)]), tmp_path / "root-sym")

    bad_bs = tarfile.TarInfo(name="pkg\\evil")
    bad_bs.size = 1
    with pytest.raises(aui.UserInstallError, match="unsafe"):
        aui._safe_extract_tar_gz(make_tar([(bad_bs, b"x")]), tmp_path / "bad-bs")

    good_mode = tarfile.TarInfo(name="dist-package/tool")
    good_mode.size = 3
    good_mode.mode = 0o4777
    extract_dir = tmp_path / "extract-mode"
    aui._safe_extract_tar_gz(make_tar([(good_mode, b"abc")]), extract_dir)
    assert (extract_dir / "tool").read_bytes() == b"abc"
    assert stat.S_IMODE((extract_dir / "tool").lstat().st_mode) == 0o755

    sym_skip = tarfile.TarInfo(name="dist-package/skipme")
    sym_skip.type = tarfile.SYMTYPE
    sym_skip.linkname = "/etc/passwd"
    aui._safe_extract_tar_gz(make_tar([(sym_skip, None)]), extract_dir)
    assert not (extract_dir / "skipme").exists()

    dest_sym = tmp_path / "dest-sym"
    dest_sym.symlink_to(tmp_path)
    with pytest.raises(aui.UserInstallError, match="symlink"):
        aui._safe_extract_tar_gz(make_tar([(good_mode, b"abc")]), dest_sym)

    named = tarfile.TarInfo(name="pkg/mybin")
    named.size = 2
    named.mode = 0o644
    bin_dest = tmp_path / "out" / "mybin"
    aui._extract_named_binary(make_tar([(named, b"ok")]), name="mybin", dest=bin_dest)
    assert stat.S_IMODE(bin_dest.lstat().st_mode) == 0o755

    # Cursor version validation guards against traversal from monkeypatched resolver.
    monkeypatch.setattr(aui, "_resolve_cursor_version", lambda: "../evil")
    with pytest.raises(aui.UserInstallError, match="refusing"):
        aui.install_cursor_cli(prefix=tmp_path / "bin", share=tmp_path / "share", dry_run=True)

    # sudo-secretspec rejects symlinked stage_root and sanitizes runner output.
    monkeypatch.setattr(aui, "host_triplet", lambda: ("linux", "x86_64"))
    blob, sha_text, _ = _fake_secretspec_media_blobs("0.21.1-sudo.5")
    prefix = tmp_path / "prefix" / "bin"
    prefix.mkdir(parents=True)
    stage_link = prefix.parent / "lib" / "sudo-secretspec" / "0.21.1-sudo.5"
    stage_link.parent.mkdir(parents=True)
    stage_link.symlink_to(tmp_path)
    with pytest.raises(aui.UserInstallError, match="symlink|escapes"):
        aui.install_sudo_secretspec(
            prefix=prefix,
            resolve_tag=lambda _o, _r: "0.21.1-sudo.5",
            urlopen=lambda u: sha_text if u.endswith(".sha256") else blob,
        )
    stage_link.unlink()

    bad_sidecar = (hashlib.sha256(blob).hexdigest() + "  other.tar.gz\n").encode()
    with pytest.raises(aui.UserInstallError, match="missing entry"):
        aui.install_sudo_secretspec(
            prefix=prefix,
            resolve_tag=lambda _o, _r: "0.21.1-sudo.5",
            urlopen=lambda u: bad_sidecar if u.endswith(".sha256") else blob,
        )

    fake_sec = _aui_join("s", "k-", "proj-", "AbCdEfGhIjKlMnOpQrStUv1234")
    decl = tmp_path / "decl.toml"
    decl.write_text("[protocols]\n")
    with pytest.raises(aui.UserInstallError) as exc_info:
        aui.install_sudo_secretspec(
            prefix=prefix,
            declarations=decl,
            run_install=True,
            resolve_tag=lambda _o, _r: "0.21.1-sudo.5",
            urlopen=lambda u: sha_text if u.endswith(".sha256") else blob,
            runner=lambda a, _c: subprocess.CompletedProcess(a, 1, stdout="", stderr=f"bad {fake_sec}"),
        )
    assert fake_sec not in str(exc_info.value)
    assert "[REDACTED]" in str(exc_info.value)


def test_aui_subprocess_bounded_timeout_and_hermes_sanitized(monkeypatch, capsys):
    import os
    from unittest import mock

    proc, truncated = aui._run_subprocess_bounded(
        [sys.executable, "-c", "import sys; print('x'*200); assert sys.stdin.read()==''"],
        timeout=5.0,
        max_output_bytes=50,
    )
    assert proc.returncode == 0
    assert truncated is True
    assert len(proc.stdout) <= 51

    with pytest.raises(subprocess.TimeoutExpired):
        aui._run_subprocess_bounded(
            [sys.executable, "-c", "import time; time.sleep(5)"],
            timeout=0.2,
            max_output_bytes=1024,
        )

    fake_sec = _aui_join("gl", "pat-", "AbCdEfGhIjKlMnOpQrSt12")
    with mock.patch.dict(os.environ, {aui.VENDOR_TRUST_ENV: "1"}):
        monkeypatch.setattr(aui, "_urlopen", lambda *_a, **_k: b"")
        with pytest.raises(aui.UserInstallError, match="empty"):
            aui.install_hermes(dry_run=False)

        monkeypatch.setattr(
            aui,
            "_urlopen",
            lambda *_a, **_k: f"echo {fake_sec}\nexit 3\n".encode(),
        )
        with pytest.raises(aui.UserInstallError, match="exited 3"):
            aui.install_hermes(dry_run=False)
        captured = capsys.readouterr()
        assert fake_sec not in captured.err
        assert "[REDACTED]" in captured.err


def test_aui_main_keyboard_interrupt_and_empty_flags(monkeypatch, capsys):
    def raise_interrupt(*_a, **_k):
        raise KeyboardInterrupt()

    monkeypatch.setattr(aui, "run_tool", raise_interrupt)
    assert aui.main(["uv", "--dry-run"]) == 130

    monkeypatch.undo()
    assert aui.main(["uv", "--dry-run", "--prefix", ""]) == 2
    assert "invalid prefix" in capsys.readouterr().err


def test_aui_sanitize_diagnostic_all_secret_classes_and_idempotency():
    red = "[REDACTED]"
    sec = _aui_join("S3c", "Ret", "Val", "9876543210")

    cases = [
        ("openai_sk", _aui_join("s", "k-", "proj-", "AbCdEfGhIjKlMnOpQrStUv1234"), ["AbCdEfGhIjKlMnOpQrStUv1234"]),
        ("google_aiza", _aui_join("AI", "za", "SyAbCdEfGhIjKlMnOpQrStUvWxYz1234567"), ["SyAbCdEfGhIjKlMnOpQrStUvWxYz1234567"]),
        ("gitlab_pat", _aui_join("gl", "pat-", "AbCdEfGhIjKlMnOpQrSt12"), ["AbCdEfGhIjKlMnOpQrSt12"]),
        ("hf_tok", _aui_join("h", "f_", "AbCdEfGhIjKlMnOpQrStUvWx"), ["AbCdEfGhIjKlMnOpQrStUvWx"]),
        ("jwt", _aui_join("ey", "JhbGciOiJIUzI1NiJ9.", "eyJzdWIiOiIxMjM0NTY3ODkwIn0.", "AbCdEfGhIjKlMnOpQrStUvWxYz"), ["eyJzdWIiOiIxMjM0NTY3ODkwIn0"]),
        ("cookie_hdr", _aui_join("Coo", "kie: sid=", sec, "; theme=dark"), [sec]),
        ("set_cookie_hdr", _aui_join("Set-Coo", "kie: sid=", sec, "; HttpOnly"), [sec]),
        ("pem_pgp", _aui_join("-----BE", "GIN PGP PRIVATE ", "KEY BLOCK-----\n", sec, "\n-----E", "ND PGP PRIVATE ", "KEY BLOCK-----"), [sec]),
        ("ppk_hash_only", _aui_join("Private-", "Hash: ", "0123456789abcdef0123456789abcdef"), ["0123456789abcdef0123456789abcdef"]),
        ("ppk_headerless_esc", _aui_join('{"k":"Private-', 'Lines: 1\\n', 'QUJDREVGR0hJSktMTU5PUFFSU1RVVldY\\n', 'Private-', 'MAC: deadbeef01234567"}'), ["Private-Lines", "QUJDREVGR0hJSktMTU5PUFFSU1RVVldY", "deadbeef01234567"]),
        ("ppk_mac_only_esc", _aui_join('{"k":"AAAA', 'BBBBCCCCDDDDEEEE\\n', 'Private-', 'MAC: deadbeef01234567"}'), ["deadbeef01234567", "AAAABBBBCCCCDDDDEEEE"]),
        ("age_secret_upper", _aui_join("AGE-", "SECRET-", "KEY-1", "QPZRY9X8", "GF2TVDW0", "S3JN54KHCE6M"), [_aui_join("QPZRY9X8", "GF2TVDW0", "S3JN54KHCE6M")]),
        ("age_secret_lower", _aui_join("age-", "secret-", "key-1", "qpzry9x8", "gf2tvdw0", "s3jn54khce6m"), [_aui_join("qpzry9x8", "gf2tvdw0", "s3jn54khce6m")]),
        ("age_secret_20", _aui_join("age-", "secret-", "key-1", "a" * 20), ["a" * 20]),
        ("der_pkcs8_80", _aui_join("key=", "MIIE", "AAAA", "A" * 72), ["MIIE"]),
        ("http_userinfo_pct", _aui_join("https://alice:", sec, "%40example.com/path"), [sec]),
        ("at_slash_bare_pct_uri", _aui_join("https://%40%2f", sec, "%2frest"), [sec]),
        ("enc1_mixed_colon_at", _aui_join("https%3A%2F%2Falice%3A", sec, "@example.com/p"), [sec]),
        ("enc2_mixed_raw_colon", _aui_join("https%253A%252F%252Falice:", sec, "%2540example.com/p"), [sec]),
        ("enc2_mixed_raw_at", _aui_join("https%253A%252F%252Falice%253A", sec, "@example.com/p"), [sec]),
        ("enc2_bare_mixed", _aui_join("alice:", sec, "%2540example.com/p"), [sec]),
        ("digest_hdr", _aui_join("Authori", "zation: Di", "gest user", 'name="alice", response="', sec, '"'), [sec]),
        ("discord_1", _aui_join("https://dis", "cord.com/api/web", "hooks/1/tok_", sec), [sec]),
        ("discord_22", _aui_join("https://ptb.dis", "cord.com/api/v10/web", "hooks/", "1" * 22, "/tok_", sec), [sec]),
        ("slack_short", _aui_join("https://hoo", "ks.sla", "ck.com/ser", "vices/T1/B2/", sec), [sec]),
        ("slack_gov", _aui_join("https://hoo", "ks.sla", "ck-gov.com/ser", "vices/T1/B2/", sec), [sec]),
        ("ovh_consumer_key", _aui_join("OVH_CONSU", "MER_KEY=", sec), [sec]),
        ("ovh_cons_key_q", _aui_join('{"consu', 'merKey":"', sec, '"}'), [sec]),
        ("ovh_app_key", _aui_join("OVH_APPLI", "CATION_KEY=", sec), [sec]),
        ("ovh_app_key_q", _aui_join('{"appli', 'cationKey":"', sec, '"}'), [sec]),
        ("ovh_app_key_esc", _aui_join('{\\"appli', 'cationKey\\":\\"', sec, '\\"}'), [sec]),
        ("ovh_app_key_yaml", _aui_join("ovh_appli", "cation_key: ", sec), [sec]),
        ("ovh_app_key_query", _aui_join("https://example.com?ovh_appli", "cation_key=", sec), [sec]),
        ("red_smug_pct_slash", _aui_join("https://", red, "%2f", sec, "@example.com/p"), [sec]),
        ("red_smug_at_slash_sp", _aui_join("https://", red, "@ /", sec, "@example.com/p"), [sec]),
        ("red_smug_at_slash_rev", _aui_join(sec, " @/ ", red), [sec]),
        ("eq_dbl_slash_red_red_sp", _aui_join("url=//", red, " ", red, " ", sec, "@example.com/p"), [sec]),
        ("dbl_slash_eq_red_sp", _aui_join("//=", red, " ", sec, "@example.com"), [sec]),
        ("dbl_slash_eq_sp_red_red_sp", _aui_join("url=//= ", red, " ", red, " ", sec, "@example.com/p"), [sec]),
        ("slash_only_pw_bare", _aui_join("alice :/@db"), ["alice"]),
        ("slash_only_pw_bare2", _aui_join("alice:://@host"), ["alice"]),
        ("slash_only_pw_bare3", _aui_join("alice: / @db"), ["alice"]),
        ("slash_only_pw_bare4", _aui_join("alice:/@", sec), ["alice", sec]),
        ("slash_only_pw_bare5", _aui_join("alice://@db"), ["alice"]),
        ("red_at_bare_tok", _aui_join(red, " ", sec, " @example.com"), [sec]),
        ("red_at_bare_tok_chain", _aui_join(red, " @ ", sec, " @example.com"), [sec]),
        ("json_esc_1", _aui_join('{\\"to', 'ken\\":\\"', sec, '\\"}'), [sec]),
        ("query_sig", _aui_join("https://example.com?sig=", sec), [sec]),
        ("prose_auth_pw", _aui_join("auth pass", "word is ", sec), [sec]),
        ("prose_auth_passwd", _aui_join("auth pass", "wd is ", sec), [sec]),
    ]
    for name, inp, forbidden in cases:
        once = aui.sanitize_diagnostic(inp, max_len=None)
        twice = aui.sanitize_diagnostic(once, max_len=None)
        for bad in forbidden:
            assert bad not in once, f"{name} leaked {bad!r}: {once!r}"
        assert twice == once, f"{name} not idempotent: {once!r} != {twice!r}"

    for name, raw, expected in (
        ("tc_brack", _aui_join("[cu", "rl -u alice:", sec, "]"), f"[curl -u {red}]"),
        ("tc_bare_comma", _aui_join("cu", "rl -u ", sec, ", ok"), f"curl -u {red}, ok"),
        ("tc_bare_semi", _aui_join("cu", "rl -u ", sec, "; ok"), f"curl -u {red}; ok"),
        ("tc_bare_dot", _aui_join("cu", "rl -u ", sec, ". ok"), f"curl -u {red}. ok"),
        ("tc_bare_paren", _aui_join("(cu", "rl -u ", sec, ")"), f"(curl -u {red})"),
        ("tc_eq_brack", _aui_join("[cu", "rl --user=alice:", sec, "]"), f"[curl --user={red}]"),
        ("tc_bearer_brack", _aui_join("[Bea", "rer ", red, "]"), f"[Bearer {red}]"),
    ):
        once = aui.sanitize_diagnostic(raw, max_len=None)
        assert once == expected, f"{name}: {once!r} != {expected!r}"
        assert aui.sanitize_diagnostic(once, max_len=None) == expected

    dirty = (
        "\x1b]0;evil\x07\x1bP1;dcs\x1b\\\x1b[31m\x1b(B\x1b$(C\x9b32m\x9dosc\x9c"
        "\u061c\u200b\u200c\u200d\u200e\u200f\u202e\u2060\u2066\u2069\ufeff"
        "\ud800\udfff\x00\x07\x7f"
        "clean"
    )
    assert aui.sanitize_diagnostic(dirty, max_len=None) == "clean"

    for safe in (
        "from huggingface_hub import hf_hub_download; hf_api()",
        _aui_join("Bea", "rer ", red, " good news arrived"),
        _aui_join("the to", "ken ", red, " is 42 items"),
        _aui_join("the to", "ken count is 42 items"),
        _aui_join("to", "ken_ttl=3600"),
        "git push -u origin main",
        "X-Ovh-Timestamp: 1700000000",
        _aui_join("OVH_APPLI", "CATION_KEY_NAME=keep"),
        "https://example.com/docs/@alice/guide?page=2",
        "contact alice@example.com for details",
        _aui_join("key=", "MIIE", "AAAA", "A" * 71),
        _aui_join("//= ", red, " ok"),
    ):
        assert aui.sanitize_diagnostic(safe, max_len=None) == safe

    anchored = aui.sanitize_diagnostic(_aui_join(red, " harmless https://", red, "%2f", sec, "@example.com/p"), max_len=None)
    assert "harmless" in anchored and sec not in anchored
    assert aui.sanitize_diagnostic(anchored, max_len=None) == anchored

    cut_red = aui._truncate_safe("ab " + red + " cd", 8)
    assert "[R" not in cut_red and cut_red.endswith("...")
    assert aui._truncate_safe("ae\u0301e\u0301x", 5) == "a..."


def test_aui_sanitize_diagnostic_50k_timings_and_linear_scaling():
    import statistics
    import time

    def med_time(payload: str) -> float:
        samples = []
        for _ in range(3):
            t0 = time.perf_counter()
            aui.sanitize_diagnostic(payload, max_len=None)
            samples.append(time.perf_counter() - t0)
        return statistics.median(samples)

    probes = {
        "https_slashes": "https://" + "/" * 50000,
        "slashes_at": "/" * 50000 + "@example.com",
        "https_slashes_at": "https://" + "/" * 50000 + "@example.com",
        "plain": "a" * 50000,
        "lbrackets": "[" * 50000,
        "ats": "@" * 50000,
        "dbl_slash": "//" * 25000,
        "https_ats_sp": "https://@ " * 5000,
        "https_bare_at": "https://a" * 5555 + "@",
        "enc2_https": "https%253A%252F%252F" * 2630,
        "cli_u_100k": _aui_join("cu", "rl -u ") * 12500,
        "cookie_rep": _aui_join("Coo", "kie: a=1; b=2\r\n") * 2777,
        "eq_dbl_red": "=//[REDACTED] [REDACTED] " * 2000,
        "red_smug_sp": _aui_join("to", "ken=[REDACTED] ") + "[REDACTED] " * 4500,
        "red_slash_at": "[REDACTED]/a/" * 3800 + "@",
        "iso2022_sp": "\x1b$(" + " " * 50000 + "C",
        "pub_lines": _aui_join("Public-", "Lines: 1\n") * 3300,
        "priv_mac": _aui_join("Private-", "MAC: ") * 3800,
        "surrogate": "\ud800" * 50000,
        "tok_lbrack": _aui_join("to", "ken=[") * 7142,
        "qs_rep": "a=1&" * 12500,
    }
    slow: list[str] = []
    for name, payload in probes.items():
        med = med_time(payload)
        if med >= 0.30:
            med = med_time(payload)
        if med >= 0.30:
            slow.append(f"{name}={med:.4f}s")
    assert not slow, f"50k probes exceeded 0.30s: {', '.join(slow)}"

    scaling_probes = [
        ("https_slashes", "https://", "/", 12500, 50000),
        ("slashes_at", "", "/", 12500, 50000),
        ("https_ats_sp", "", "https://@ ", 1250, 5000),
        ("cookie_rep", "", _aui_join("Coo", "kie: a=1; b=2\r\n"), 694, 2777),
        ("eq_dbl_red", "", "=//[REDACTED] [REDACTED] ", 500, 2000),
        ("cli_u", "", _aui_join("cu", "rl -u "), 3125, 12500),
    ]
    nonlinear: list[str] = []
    for name, prefix, unit, n_lo, n_hi in scaling_probes:
        suffix = "@example.com" if name == "slashes_at" else ""
        t_lo = med_time(prefix + unit * n_lo + suffix)
        t_hi = med_time(prefix + unit * n_hi + suffix)
        ratio = t_hi / max(t_lo, 0.005)
        if ratio >= 7.5:
            t_lo = med_time(prefix + unit * n_lo + suffix)
            t_hi = med_time(prefix + unit * n_hi + suffix)
            ratio = t_hi / max(t_lo, 0.005)
        if ratio >= 7.5:
            nonlinear.append(f"{name}={t_lo:.4f}s->{t_hi:.4f}s({ratio:.2f}x)")
    assert not nonlinear, f"probes scaled nonlinearly for 4x input: {', '.join(nonlinear)}"


def test_aui_sanitize_diagnostic_wave2_leaks_and_preservations():
    red = "[REDACTED]"
    sec = _aui_join("S3c", "Ret", "Val", "9876543210")

    cases = [
        ("sc_ovh_app_key_eq", _aui_join("OVH_APP_", "KEY=", sec), [sec]),
        ("ovh_cons_key_q", _aui_join("ovh_cons_", "key='", sec, "'"), [sec]),
        ("ovh_cons_key_dq", _aui_join("ovh_cons_", 'key="', sec, '"'), [sec]),
        ("ovh_cons_key_eq", _aui_join("OVH_CONS_", "KEY=", sec), [sec]),
        ("ovh_app_key_q", _aui_join("ovh_app_", "key='", sec, "'"), [sec]),
        ("ovh_app_key_json", _aui_join('{"ovh_app_', 'key":"', sec, '"}'), [sec]),
        ("ovh_cons_key_json", _aui_join('{"ovh_cons_', 'key":"', sec, '"}'), [sec]),
        ("ovh_x_app", _aui_join("X-Ovh-App: ", sec), [sec]),
        ("ovh_x_cons", _aui_join("X-Ovh-Cons: ", sec), [sec]),
        ("enc1_tok_q", _aui_join("https://example.com/?to", "ken%3D", sec), [sec]),
        ("enc1_tok_bare", _aui_join("to", "ken%3D", sec), [sec]),
        ("enc1_tok_lower", _aui_join("to", "ken%3d", sec, "%26a=1"), [sec]),
        ("enc2_tok_q", _aui_join("https://example.com/?to", "ken%253D", sec), [sec]),
        ("enc2_tok_amp", _aui_join("a=1%2526to", "ken%253D", sec), [sec]),
        ("enc2_tok_bare", _aui_join("to", "ken%253D", sec), [sec]),
        ("enc1_bearer", _aui_join("Authori", "zation%3A%20Bea", "rer%20", sec), [sec]),
        ("enc2_bearer", _aui_join("Authori", "zation%253A%2520Bea", "rer%2520", sec), [sec]),
        ("enc1_cookie", _aui_join("Coo", "kie%3A%20sid%3D", sec), [sec]),
        ("enc1_cookie_eq", _aui_join("Coo", "kie%3A%20sid=", sec), [sec]),
        ("enc2_cookie", _aui_join("Coo", "kie%253A%2520sid%253D", sec), [sec]),
        ("sc_auth_enc1_bearer_red_sp", _aui_join("Authori", "zation%3A%20Bea", "rer%20", red, " ", sec), [sec]),
        ("sc_auth_enc1_bearer_red_pct20", _aui_join("Authori", "zation%3A%20Bea", "rer%20", red, "%20", sec), [sec]),
        ("sc_auth_enc2_bearer_red_sp", _aui_join("Authori", "zation%253A%2520Bea", "rer%2520", red, " ", sec), [sec]),
        ("slash_only_pw_bare_u_sl", _aui_join("u/", sec, "@example.com/p"), [sec]),
        ("slash_only_pw_bare_sl_at", _aui_join(sec, "/@example.com/p"), [sec]),
        ("slash_only_pw_bare_sp_sl", _aui_join(sec, " /@example.com/p"), [sec]),
        ("slash_only_pw_bare_sl_sp", _aui_join(sec, "/ @example.com/p"), [sec]),
        ("slash_only_pw_bare_alice_sl", "alice/@db", ["alice"]),
        ("slash_only_pw_bare_alice_dblsl", _aui_join("alice://", sec, "@db"), ["alice", sec]),
        ("slash_only_pw_bare_colon1_red", _aui_join("u/", sec, ":", red, "@example.com/p"), [sec]),
        ("slash_only_pw_bare_colon1_pw", _aui_join("u/", sec, ":pw@example.com/p"), [sec]),
        ("slash_only_pw_bare_colon1_enc1", _aui_join("alice%2F", sec, "%3A", red, "%40db"), [sec]),
        ("slash_only_pw_bare_colon2_x", _aui_join("u:", sec, "/x@example.com/p"), [sec]),
        ("slash_only_pw_bare_colon2_red", _aui_join("u:", sec, "/", red, "@example.com/p"), [sec]),
        ("slash_only_pw_bare_colon2_bare", _aui_join("u:", sec, "/@example.com/p"), [sec]),
        ("https_colon1_red", _aui_join("https://alice/", sec, ":", red, "@example.com/p"), [sec]),
        ("https_colon2_x", _aui_join("https://alice:", sec, "/x@example.com/p"), [sec]),
        ("bare_u_col_sp_at", "u: @example.com/p", ["u:"]),
        ("der_b64_sec1", _aui_join("MHc", "CAQEE", "I", "A" * 60), [_aui_join("MHc", "CAQEE")]),
        ("der_b64_ed25519", _aui_join("MC4", "CAQAw", "B" * 55), [_aui_join("MC4", "CAQAw")]),
        ("at_slash_bare_uri", _aui_join("@", sec, "/example.com/p"), [sec]),
        ("at_slash_bare_pct_uri", _aui_join("%40", sec, "%2Fexample.com/p"), [sec]),
        ("at_slash_bare_u", _aui_join("u@", sec, "/example.com/p"), [sec]),
        ("at_slash_bare_u_pct", _aui_join("u%40", sec, "%2Fexample.com/p"), [sec]),
        ("at_slash_bare_xy", _aui_join("x@", sec, "/y"), [sec]),
        ("teams_webhook", _aui_join("https://org.webhook.off", "ice.com/webhookb2/aaa@bbb/IncomingWebhook/ccc/", sec), [sec]),
        ("teams_webhook_outlook", _aui_join("https://outlook.off", "ice.com/webhook/aaa@bbb/IncomingWebhook/ccc/", sec), [sec]),
        ("telegram_bot", _aui_join("https://api.tele", "gram.org/bot123456789:", "AA", "B" * 33, "/sendMessage"), ["123456789", "B" * 33]),
        ("telegram_bot_bare", _aui_join("bot123456789:", "AA", "B" * 33), ["123456789", "B" * 33]),
        ("aws4_sig", _aui_join("Authori", "zation: AWS4-HMAC-SHA256 Credential=AKIA1234/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=", sec), [sec, "AKIA1234"]),
        ("cli_bearer_dbl_slash_red_red", _aui_join("cu", "rl -H 'Authori", "zation: Bea", "rer //", red, " ", red, " ", sec, "'"), [sec]),
        ("digest_hdr", _aui_join("Authori", "zation: Di", "gest user", 'name="alice", response="', sec, '"'), [sec]),
        ("digest_standalone", _aui_join("Di", "gest user", 'name="alice", nonce="n1", response="', sec, '"'), [sec, "n1"]),
        ("crlf_hdr", _aui_join("Authori", "zation: Bea", "rer ", sec, "\r\nX-Ok: 1"), [sec]),
        ("crlf_hdr_enc1", _aui_join("Authori", "zation%3A%20Bea", "rer%20", sec, "%0d%0aX-Ok%3A%201"), [sec]),
    ]
    for name, inp, forbidden in cases:
        once = aui.sanitize_diagnostic(inp, max_len=None)
        twice = aui.sanitize_diagnostic(once, max_len=None)
        for bad in forbidden:
            assert bad not in once, f"{name} leaked {bad!r}: {once!r}"
        assert twice == once, f"{name} not idempotent: {once!r} != {twice!r}"

    for safe in (
        "https://example.com/@alice/guide?page=2",
        "https://example.com/docs/alice@example.com",
        "contact: alice@example.com",
        "alice@example.com/guide",
        "packages/@scope/pkg",
        "git@github.com:org/repo.git",
        _aui_join("Di", "gest ", red, " X-Ok: 1"),
        _aui_join("Authori", "zation: Bea", "rer ", red, " X-Ok: 1"),
        _aui_join("Authori", "zation%3A%20Bea", "rer%20", red, "%20X-Ok%3A%201"),
        _aui_join("cli --to", "ken=", red, " ok"),
    ):
        assert aui.sanitize_diagnostic(safe, max_len=None) == safe

    for name, raw, expected in (
        ("tc_dq", _aui_join("cu", 'rl -u "alice:', sec, '"'), f'curl -u "{red}"'),
        ("tc_sq", _aui_join("cu", "rl -u 'alice:", sec, "'"), f"curl -u '{red}'"),
    ):
        once = aui.sanitize_diagnostic(raw, max_len=None)
        assert once == expected, f"{name}: {once!r} != {expected!r}"
        assert aui.sanitize_diagnostic(once, max_len=None) == expected


def test_aui_sanitize_diagnostic_wave2_redos_fork_guarded():
    import os
    import re
    import select
    import signal
    import time

    try:
        import re._parser as re_parser
    except ImportError:
        import sre_parse as re_parser

    def has_nested_q(nodes, under_q=False):
        hits = []
        for op, av in nodes:
            op_name = str(op)
            if op_name in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT"):
                lo, hi, sub = av
                is_unbounded = hi == re_parser.MAXREPEAT or hi > 1
                if under_q and is_unbounded and (hi == re_parser.MAXREPEAT or hi > 2):
                    hits.append((op_name, lo, hi))
                hits.extend(has_nested_q(sub, under_q=under_q or is_unbounded))
            elif op_name == "SUBPATTERN":
                hits.extend(has_nested_q(av[3], under_q=under_q))
            elif op_name == "BRANCH":
                for branch in av[1]:
                    hits.extend(has_nested_q(branch, under_q=under_q))
        return hits

    nested = []
    for attr in sorted(dir(aui)):
        obj = getattr(aui, attr)
        if isinstance(obj, re.Pattern) and has_nested_q(re_parser.parse(obj.pattern)):
            nested.append(attr)
    assert not nested, f"nested quantifiers remain in: {nested}"

    def run_fork_timed(payload: str, timeout: float = 1.0) -> tuple[float, str]:
        r_fd, w_fd = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.close(r_fd)
            t0 = time.perf_counter()
            out = aui.sanitize_diagnostic(payload, max_len=None)
            dt = time.perf_counter() - t0
            os.write(w_fd, f"{dt:.6f}|{out[:120]}".encode("utf-8", "replace"))
            os.close(w_fd)
            os._exit(0)
        os.close(w_fd)
        deadline = time.monotonic() + timeout
        chunks = []
        try:
            while True:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    os.kill(pid, signal.SIGKILL)
                    os.waitpid(pid, 0)
                    raise AssertionError(f"ReDoS timeout ({timeout}s) for payload len={len(payload)}")
                rd, _, _ = select.select([r_fd], [], [], rem)
                if rd:
                    chunk = os.read(r_fd, 4096)
                    if not chunk:
                        break
                    chunks.append(chunk)
        finally:
            os.close(r_fd)
        os.waitpid(pid, 0)
        dt_s, out = b"".join(chunks).decode("utf-8", "replace").split("|", 1)
        return float(dt_s), out

    red = "[REDACTED]"
    sec = _aui_join("S3c", "Ret", "Val", "9876543210")
    redos_cases = [
        ("aws4_auth_1000", _aui_join("Authori", "zation: AWS4-HMAC-SHA256 ") + "a" * 1000 + "'"),
        ("aws4_auth_50k", _aui_join("Authori", "zation: AWS4-HMAC-SHA256 ") + "a" * 50000 + "'"),
        ("auth_bearer_red_50", _aui_join("Authori", "zation: Bea", "rer ") + ("//" + red + " ") * 50 + "'"),
        ("cli_bearer_dbl_slash_red_red_50", _aui_join("cu", "rl -H 'Authori", "zation: Bea", "rer ") + ("//" + red + " ") * 50 + sec + "'"),
        ("digest_hdr_50k", _aui_join("Authori", "zation: Di", "gest ") + 'username="alice", ' * 2700 + _aui_join('response="', sec, '"')),
        ("digest_standalone_50k", _aui_join("Di", "gest ") + 'username="alice", ' * 2700 + _aui_join('response="', sec, '"')),
    ]
    if hasattr(os, "fork"):
        for label, payload in redos_cases:
            dt, out = run_fork_timed(payload)
            assert dt < 0.05, f"{label} took {dt:.4f}s (expected <0.05s)"
            assert sec not in out, f"{label} leaked secret"
    else:
        for label, payload in redos_cases:
            out = aui.sanitize_diagnostic(payload, max_len=None)
            assert sec not in out, f"{label} leaked secret"
