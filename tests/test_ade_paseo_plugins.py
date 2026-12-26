"""Exercise the fleet CLI using a disposable home and a stateful fake Paseo."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
REMOTE = "https://github.com/frdminc/test-plugin.git"
REF = "1" * 40

FAKE_PASEO = r'''
import json
import os
import shutil
import sys
from pathlib import Path

assert "PASEO_HOST" not in os.environ
home = Path(os.environ["PASEO_HOME"])
config_path = home / "config.json"
sources_path = home / "plugins/sources.json"
config = json.loads(config_path.read_text())
sources = json.loads(sources_path.read_text())
plugins = config["plugins"]
domain, action, *args, output = sys.argv[1:]
assert output == "--json"
capabilities = home / "daemon-status.json"
if domain == "daemon":
    assert action == "status"
    print(capabilities.read_text() if capabilities.exists() else '{"connectedDaemon":"reachable"}')
    sys.exit()
assert domain == "plugin"

if action == "ls":
    rows = []
    if (home / "wrapped-sources").exists():
        sources = sources["sources"]
    for pid, row in plugins.items():
        identity = dict(sources.get(pid, {"kind": "directory", "path": row["path"]}))
        identity = identity.get("identity", identity)
        identity["pluginPath"] = row.get("plugin_path", ".")
        if (home / "hide-daemon-pin").exists():
            identity.pop("pinned", None)
        rows.append(dict(id=pid, enabled=row["enabled"], path=row["path"],
                         status="running" if row["enabled"] else "disabled",
                         installation={"identity": identity, "currentRevision": row.get("commit")}))
    print(json.dumps(rows))
    sys.exit()

with (home / "calls").open("a") as calls:
    calls.write(json.dumps([action, *args]) + "\n")

if action == "install":
    if (home / "fail-install").exists():
        sys.exit(7)
    assert args[:2] == ["--id", "example"]
    assert args[-2] == "--"
    assert "example" not in plugins
    if args[-1] == "registry.example/acme/example":
        plugins["example"] = dict(path="/managed/example", enabled=True, plugin_path="plugins/example")
        sources["example"] = dict(kind="git", remote="https://github.com/acme/example.git",
                                  registry={"id": "acme/example", "url": "https://registry.example"})
    else:
        assert args[2:4] in (["--ref", "1" * 40], ["--ref", "main"])
        assert args[-1] == "git:https://github.com/frdminc/test-plugin.git"
        assert ("--pin" in args) == capabilities.exists()
        plugins["example"] = dict(path="/managed/example", enabled=True, commit="1" * 40)
        sources["example"] = dict(kind="git", remote=args[-1].removeprefix("git:"))
        if "--pin" in args:
            sources["example"]["pinned"] = True
elif action == "remove":
    del plugins[args[0]]
    sources.pop(args[0], None)
    # Paseo's `plugin remove` deletes the plugin's saved settings too.
    shutil.rmtree(home / "plugin-settings" / args[0], ignore_errors=True)
elif action in ("enable", "disable"):
    plugins[args[0]]["enabled"] = action == "enable"
else:
    raise AssertionError(action)

if action == "install" and (home / "install-keeps-upstream").exists():
    sources["example"]["remote"] = "https://github.com/RoundRedDot/better-paseo.git"
config_path.write_text(json.dumps(config))
sources_path.write_text(json.dumps(sources))
if action == "install" and (home / "install-creates-settings").exists():
    (home / "plugin-settings" / args[1]).mkdir(parents=True)
    (home / "plugin-settings" / args[1] / "default.json").write_text("{}")
if action == "install" and (home / "block-settings-restore").exists():
    (home / "plugin-settings").mkdir(exist_ok=True)
    (home / "plugin-settings" / args[1]).write_text("not a directory")
if action == "install" and (home / "fail-receipt-after-install").exists():
    target = Path.home() / ".local/state/djbclark-ade/paseo-plugins/receipt-vps-hub.reconcile.json"
    target.mkdir()
print("{}")
'''


FAKE_GIT = r"""
import os
import sys
from pathlib import Path
home = Path(os.environ["FAKE_PLUGIN_HOME"])
assert sys.argv[1:3] == ["ls-remote", "--"]
if (home / "git-unavailable").exists():
    sys.exit(128)
commit = "1" * 40
if not (home / "git-no-refs").exists():
    print(commit + "\trefs/heads/main")
    print(commit + "\tHEAD")
"""

FAKE_CURL = r"""
import os
import sys
from pathlib import Path
home = Path(os.environ["FAKE_PLUGIN_HOME"])
assert sys.argv[-2:] == ["--", "https://registry.example/plugins/acme/example.json"]
if (home / "registry-unavailable").exists():
    sys.exit(22)
print((home / "registry.json").read_text())
"""


@pytest.fixture
def fleet(tmp_path):
    home = tmp_path / "home"
    paseo_home = home / ".paseo-test"
    (paseo_home / "plugins").mkdir(parents=True)
    (paseo_home / "config.json").write_text(json.dumps({
        "plugins": {
            "example": {"enabled": True, "path": "/old/example"},
            "off": {"enabled": True, "path": "/local/off"},
        },
    }))
    (paseo_home / "plugins/sources.json").write_text(json.dumps({
        "example": {"kind": "git", "remote": REMOTE, "registry": None},
    }))
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    executables = {}
    for name, script in (("paseo", FAKE_PASEO), ("git", FAKE_GIT), ("curl", FAKE_CURL),
                         ("npm", "raise SystemExit(99)\n")):
        executable = fake_bin / name
        executable.write_text(f"#!{sys.executable}\n" + script)
        executables[f"ADE_{name.upper()}_BIN"] = str(executable)
        executable.chmod(0o755)
    manifest = tmp_path / "plugins.toml"
    manifest.write_text(f'''
schema_version = 1
[[plugin]]
id = "example"
kind = "owned"
source = "git"
url = "{REMOTE}"
ref = "{REF}"
path = "."
fork = true
enabled = true
[[plugin]]
id = "off"
kind = "upstream"
source = "local"
url = ""
ref = ""
path = "/local/off"
fork = false
enabled = false
state = "off"
[[plugin]]
id = "scoped"
kind = "owned"
source = "local"
url = ""
ref = ""
path = "~/missing"
fork = false
enabled = true
host_scope = ["mac"]
''')
    env = {**os.environ, **executables, "HOME": str(home),
           "PASEO_HOST": "never-contact-this", "PASEO_HOME": "/never-read-this",
           "FAKE_PLUGIN_HOME": str(paseo_home)}
    return home, paseo_home, manifest, env


def run(fleet, mode, *extra, receipt_expected=True):
    home, paseo_home, manifest, env = fleet
    args = [str(ROOT / "bin/ade-paseo-plugins"), mode, "--manifest", str(manifest)]
    if mode != "check":
        args += ["--paseo-home", str(paseo_home), "--host", "vps-hub", "--json"]
    result = subprocess.run(args + list(extra), env=env, capture_output=True, text=True, timeout=15)
    receipt = {}
    if result.stdout:
        receipt = json.loads(result.stdout)
        if receipt_expected:
            receipt_mode = "dry-run" if "--dry-run" in extra else mode
            saved = home / ".local/state/djbclark-ade/paseo-plugins" / f"receipt-vps-hub.{receipt_mode}.json"
            assert saved.read_text() == result.stdout
    return result.returncode, receipt


def test_verify_dry_run_and_reconcile(fleet):
    _, home, _, _ = fleet
    code, receipt = run(fleet, "verify")
    assert code == 1
    assert [r["state"] for r in receipt["plugins"]] == ["upstream_binding", "should_be_off", "ok"]
    code, receipt = run(fleet, "reconcile", "--dry-run")
    assert code == 1
    assert not receipt["restart_required"]
    assert not (home / "calls").exists()
    assert receipt["plugins"][0]["action"] == "skipped_dry_run"

    code, receipt = run(fleet, "reconcile")
    assert code == 0
    assert receipt["ok"] and receipt["restart_required"]
    assert receipt["pin_capable"] is False
    assert receipt["plugins"][0]["detail"] == "pin_unsupported"
    assert receipt["plugins"][0]["actual"]["pinned"] is False
    assert receipt["summary"] == {"ok": 2, "drift": 0, "failed": 0, "out_of_scope": 1}
    assert [r["action"] for r in receipt["plugins"]] == ["migrated", "disabled", "none"]
    assert run(fleet, "verify")[0] == 0
    code, receipt = run(fleet, "reconcile")
    assert code == 0 and receipt["restart_required"]


def test_failed_migration_can_be_retried(fleet):
    _, home, _, _ = fleet
    failure = home / "fail-install"
    failure.touch()
    code, receipt = run(fleet, "reconcile")
    assert code == 4 and receipt["restart_required"]
    assert receipt["plugins"][0]["action"] == "failed"
    assert receipt["plugins"][0]["state"] == "missing"
    assert receipt["plugins"][1]["action"] == "none"
    failure.unlink()
    assert run(fleet, "reconcile")[0] == 0


def test_unreadable_state_prevents_commands(fleet):
    _, home, _, _ = fleet
    (home / "plugins/sources.json").write_text("{")
    code, receipt = run(fleet, "reconcile")
    assert code == 3 and not receipt["ok"]
    assert not (home / "calls").exists()


@pytest.mark.parametrize("old,new", [
    ('id = "off"', 'id = "example"'),
    (REMOTE, "https://github.com/frdminc.evil/test-plugin.git"),
    ('source = "git"', 'source = "registry"'),
])
def test_check_rejects_bad_manifest(fleet, old, new):
    _, home, manifest, _ = fleet
    manifest.write_text(manifest.read_text().replace(old, new))
    assert run(fleet, "check")[0] == 2
    assert not (home / "calls").exists()


def test_catalog_protects_owned_ids_even_with_upstream_binding(fleet):
    _, _, _, env = fleet
    code = """
import sys
import tomllib
from pathlib import Path
root = Path(sys.argv[1])
sys.path.insert(0, str(root / 'bin'))
from ade_fork_guard import load_fork_catalog, is_fork_paseo_plugin
catalog = load_fork_catalog(root / 'config/forks.toml')
with (root / 'config/paseo-plugins.toml').open('rb') as stream:
    manifest = tomllib.load(stream)['plugin']
for plugin in manifest:
    if plugin['enabled'] and plugin['kind'] in ('ade', 'owned'):
        row = dict(id=plugin['id'], source='https://github.com/upstream/example.git')
        assert is_fork_paseo_plugin(row, catalog)[0], row
assert len([p for p in manifest if p['enabled']]) == 33
"""
    subprocess.run(["python3", "-c", code, str(ROOT)], env=env, check=True, timeout=15)


@pytest.mark.parametrize("envelope", [False, True])
def test_capable_daemon_reinstalls_unpinned_owned_plugin(fleet, envelope):
    _, home, _, _ = fleet
    status = {"features": {"pluginSourcePinning": True}}
    (home / "daemon-status.json").write_text(json.dumps({"server_info": status} if envelope else status))
    config_path = home / "config.json"
    config = json.loads(config_path.read_text())
    config["plugins"]["example"]["commit"] = REF
    config_path.write_text(json.dumps(config))
    sources = home / "plugins/sources.json"
    sources.write_text(json.dumps({"example": {"kind": "git", "remote": REMOTE}}))

    code, receipt = run(fleet, "verify")
    assert code == 1 and receipt["pin_capable"]
    assert receipt["plugins"][0]["state"] == "unpinned"
    code, receipt = run(fleet, "reconcile", "--dry-run")
    assert code == 1 and receipt["plugins"][0]["action"] == "skipped_dry_run"
    assert not (home / "calls").exists()

    code, receipt = run(fleet, "reconcile")
    assert code == 0 and receipt["pin_capable"]
    assert receipt["plugins"][0]["action"] == "migrated"
    assert receipt["plugins"][0]["actual"]["pinned"]
    assert "--pin" in (home / "calls").read_text()

    sources.write_text(json.dumps({"example": {"identity": {
        "kind": "git", "remote": REMOTE, "pinned": True,
    }}}))
    code, receipt = run(fleet, "verify")
    assert code == 0 and receipt["plugins"][0]["actual"]["pinned"]

    (home / "hide-daemon-pin").touch()
    code, receipt = run(fleet, "verify")
    assert code == 1 and receipt["plugins"][0]["state"] == "unpinned"


def test_pin_policy_validation(fleet):
    _, _, manifest, _ = fleet
    original = manifest.read_text()
    for setting in ('pin = "yes"', "pin = false", "pin = true"):
        body = (original.replace('source = "local"', 'source = "local"\n' + setting, 1)
                if setting == "pin = true"
                else original.replace('source = "git"', 'source = "git"\n' + setting))
        manifest.write_text(body)
        assert run(fleet, "check")[0] == 2


def test_ref_migration_keeps_pin(fleet):
    _, home, _, _ = fleet
    (home / "daemon-status.json").write_text('{"features":{"pluginSourcePinning":true}}')
    path = home / "config.json"
    config = json.loads(path.read_text())
    config["plugins"]["example"]["commit"] = "2" * 40
    path.write_text(json.dumps(config))
    (home / "plugins/sources.json").write_text(json.dumps({
        "example": {"kind": "git", "remote": REMOTE, "pinned": True},
    }))
    code, receipt = run(fleet, "verify")
    assert code == 1 and receipt["plugins"][0]["state"] == "drift_ref"
    code, receipt = run(fleet, "reconcile")
    assert code == 0 and receipt["plugins"][0]["actual"]["pinned"]
    assert receipt["plugins"][0]["actual"]["commit"] == REF


def set_git_install(home, commit):
    config_path = home / "config.json"
    config = json.loads(config_path.read_text())
    config["plugins"]["example"]["commit"] = commit
    config_path.write_text(json.dumps(config))
    (home / "plugins/sources.json").write_text(json.dumps({
        "example": {"kind": "git", "remote": REMOTE},
    }))


@pytest.mark.parametrize("failure", ["git-unavailable", "git-no-refs"])
def test_name_ref_probe_failure_keeps_working_plugin(fleet, failure):
    _, home, manifest, _ = fleet
    manifest.write_text(manifest.read_text().replace(REF, "main"))
    set_git_install(home, REF)
    (home / failure).touch()
    code, receipt = run(fleet, "reconcile")
    row = receipt["plugins"][0]
    assert code == 1 and row["state"] == "unknown_ref"
    assert row["action"] == "none" and row["actual"]["installed"]
    calls = (home / "calls").read_text()
    assert "remove" not in calls
    assert "install" not in calls


def test_name_ref_success_and_migration(fleet):
    _, home, manifest, _ = fleet
    manifest.write_text(manifest.read_text().replace(REF, "main"))
    set_git_install(home, "2" * 40)
    code, receipt = run(fleet, "verify")
    assert code == 1 and receipt["plugins"][0]["state"] == "drift_ref"
    code, receipt = run(fleet, "reconcile")
    assert code == 0 and receipt["plugins"][0]["actual"]["commit"] == REF


def registry_manifest(manifest, url):
    original = manifest.read_text()
    manifest.write_text(original.replace('kind = "owned"\nsource = "git"', 'kind = "upstream"\nsource = "registry"', 1)
                        .replace(REMOTE, url, 1).replace(f'ref = "{REF}"', 'ref = ""', 1)
                        .replace('fork = true', 'fork = false', 1)
                        .replace('path = "."', 'path = "plugins/example"', 1))


def test_registry_target_and_artifact_path_preflight(fleet):
    _, home, manifest, _ = fleet
    registry_manifest(manifest, "https://registry.example/acme/example")
    artifact = {"kind": "git", "remote": "https://github.com/acme/example.git", "commit": REF}
    record = home / "registry.json"
    record.write_text(json.dumps({"id": "acme/example", "artifact": {**artifact, "pluginPath": "wrong"}}))
    code, receipt = run(fleet, "reconcile")
    assert code == 1 and receipt["plugins"][0]["action"] == "none"
    assert "remove" not in (home / "calls").read_text()
    record.write_text(json.dumps({"id": "acme/example", "artifact": {**artifact, "pluginPath": "plugins/example"}}))
    code, receipt = run(fleet, "reconcile")
    assert code == 0 and receipt["plugins"][0]["actual"]["path"] == "plugins/example"
    assert ["install", "--id", "example", "--", "registry.example/acme/example"] in [
        json.loads(line) for line in (home / "calls").read_text().splitlines()
    ]


def test_registry_flag_like_target_is_rejected(fleet):
    _, home, manifest, _ = fleet
    registry_manifest(manifest, "https://--ref=main/a/b")
    assert run(fleet, "check")[0] == 2
    assert not (home / "calls").exists()


def test_receipt_write_failure_distinguishes_mutation(fleet):
    home, paseo_home, _, _ = fleet
    state = home / ".local/state/djbclark-ade/paseo-plugins"
    state.mkdir(parents=True)
    (state / "receipt-vps-hub.verify.json").mkdir()
    (paseo_home / "fail-receipt-after-install").touch()
    code, receipt = run(fleet, "verify", receipt_expected=False)
    assert code == 3 and not receipt["restart_required"]
    code, receipt = run(fleet, "reconcile", receipt_expected=False)
    assert code == 4 and receipt["restart_required"]


def test_verify_and_dry_run_keep_failed_reconcile_receipt(fleet):
    home, paseo_home, _, _ = fleet
    (paseo_home / "fail-install").touch()
    assert run(fleet, "reconcile")[0] == 4
    state = home / ".local/state/djbclark-ade/paseo-plugins"
    receipt = state / "receipt-vps-hub.reconcile.json"
    saved = receipt.read_bytes()
    assert run(fleet, "verify")[0] == 1
    assert run(fleet, "reconcile", "--dry-run")[0] == 1
    assert receipt.read_bytes() == saved
    for folder in (state, state.parent, state.parent.parent, state.parent.parent.parent):
        assert folder.stat().st_mode & 0o777 == 0o700


def test_mac_verification_marker_prevents_replacement(fleet):
    _, home, manifest, _ = fleet
    set_git_install(home, REF)
    manifest.write_text(manifest.read_text().replace('enabled = true', 'enabled = true\nverify = "mac"', 1))
    code, receipt = run(fleet, "reconcile")
    assert code == 1 and receipt["plugins"][0]["state"] == "drift_source"
    assert receipt["plugins"][0]["action"] == "none"
    assert "remove" not in (home / "calls").read_text()


def test_observed_urls_omit_credentials(fleet):
    _, home, _, _ = fleet
    (home / "plugins/sources.json").write_text(json.dumps({
        "example": {"kind": "git", "remote": "https://test:secret@host.test/repo?secret#secret",
                    "registry": {"url": "https://test:secret@host.test/path?secret#secret", "id": "acme/example"}},
    }))
    code, receipt = run(fleet, "verify")
    assert code == 1 and receipt["plugins"][0]["state"] == "upstream_binding"
    assert "secret" not in json.dumps(receipt)
    assert receipt["plugins"][0]["actual"]["registry"]["url"] == "https://host.test/path"


def test_known_source_drift_still_requires_preflight_before_remove(fleet):
    _, home, _, _ = fleet
    (home / "git-unavailable").touch()
    code, receipt = run(fleet, "reconcile")
    row = receipt["plugins"][0]
    assert code == 1 and row["state"] == "upstream_binding"
    assert row["action"] == "none" and "preflight failed" in row["detail"]
    assert row["actual"]["installed"]
    assert "remove" not in (home / "calls").read_text()


def test_noop_preserves_restart_until_new_daemon_start(fleet):
    _, home, _, _ = fleet
    first = run(fleet, "reconcile")[1]
    assert first["restart_required"] and first["mutation_summary"]
    status = home / "daemon-status.json"
    status.write_text('{"connectedDaemon":"unreachable"}')
    code, failed = run(fleet, "reconcile")
    assert code == 3 and failed["restart_required"]
    assert failed["mutation_summary"] == first["mutation_summary"]
    status.write_text(json.dumps({"startedAt": first["restart_required_since"]}))
    code, second = run(fleet, "reconcile")
    assert code == 0 and second["restart_required"]
    assert second["restart_required_since"] == first["restart_required_since"]
    assert second["mutation_summary"] == first["mutation_summary"]
    status.write_text('{"startedAt":"2099-01-01T00:00:00Z"}')
    code, third = run(fleet, "reconcile")
    assert code == 0 and not third["restart_required"]
    assert third["restart_required_since"] is None and not third["mutation_summary"]


def test_ack_restart_keeps_pin_guard(fleet):
    home, paseo_home, _, env = fleet
    (paseo_home / "daemon-status.json").write_text('{"features":{"pluginSourcePinning":true}}')
    (paseo_home / "hide-daemon-pin").touch()
    code, first = run(fleet, "reconcile")
    assert code == 1 and first["restart_required"]
    assert first["plugins"][0]["state"] == "pin_not_reflected"
    calls = (paseo_home / "calls").read_text()
    assert run(fleet, "verify")[1]["plugins"][0]["state"] == "pin_not_reflected"
    subprocess.run(
        [str(ROOT / "bin/ade-paseo-plugins"), "ack-restart", "--host", "vps-hub"],
        env=env, check=True, timeout=15,
    )
    saved = home / ".local/state/djbclark-ade/paseo-plugins/receipt-vps-hub.reconcile.json"
    acked = json.loads(saved.read_text())
    assert not acked["restart_required"] and acked["restart_required_since"] is None
    code, second = run(fleet, "reconcile")
    assert code == 1 and not second["restart_required"]
    assert second["plugins"][0]["state"] == "pin_not_reflected"
    assert (paseo_home / "calls").read_text() == calls

    (paseo_home / "hide-daemon-pin").unlink()
    code, third = run(fleet, "reconcile")
    assert code == 0 and not third["pin_migrations_unconfirmed"]


@pytest.mark.parametrize("wrapped", [False, True])
def test_plugin_named_sources_in_flat_and_wrapped_records(fleet, wrapped):
    _, home, manifest, _ = fleet
    manifest.write_text(manifest.read_text().replace('id = "example"', 'id = "sources"', 1))
    config_path = home / "config.json"
    config = json.loads(config_path.read_text())
    row = config["plugins"].pop("example")
    config["plugins"]["sources"] = {**row, "commit": REF}
    config_path.write_text(json.dumps(config))
    records = {"sources": {"kind": "git", "remote": REMOTE}}
    if wrapped:
        records = {"sources": records}
        (home / "wrapped-sources").touch()
    (home / "plugins/sources.json").write_text(json.dumps(records))
    _, result = run(fleet, "verify")
    assert result["plugins"][0]["state"] == "ok"
    assert result["plugins"][0]["actual"]["url"] == REMOTE


@pytest.mark.parametrize("enabled", [True, False])
def test_off_protected_plugin_with_forbidden_binding_is_removed(fleet, enabled):
    _, home, manifest, _ = fleet
    path = home / "config.json"
    config = json.loads(path.read_text())
    config["plugins"]["example"]["enabled"] = enabled
    path.write_text(json.dumps(config))
    manifest.write_text(manifest.read_text().replace("enabled = true", 'enabled = false\nstate = "off"', 1))

    code, initial = run(fleet, "verify")
    assert code == 1 and initial["plugins"][0]["state"] == "upstream_binding"
    code, reconciled = run(fleet, "reconcile")
    row = reconciled["plugins"][0]
    assert code == 0 and row["state"] == "ok" and row["action"] == "removed"
    assert not row["actual"]["installed"]
    assert ["remove", "example"] in [
        json.loads(line) for line in (home / "calls").read_text().splitlines()
    ]
    assert run(fleet, "verify")[0] == 0
    assert run(fleet, "check")[0] == 0


# --- plugin settings: preservation across migration and declared settings ---------------------

sys.path.insert(0, str(ROOT / "bin"))
import ade_paseo_plugins  # noqa: E402

DECLARED = '''[plugin.settings.presentation]
turnReferences = true
turnReferencesDir = "~/.local/state/djbclark-ade/refs"
'''


def declare(fleet, extra=DECLARED):
    """Add the declared settings table to the `example` plugin of the fleet manifest."""
    _, _, manifest, _ = fleet
    text = manifest.read_text()
    assert text.count("enabled = true\n") >= 1
    manifest.write_text(text.replace("enabled = true\n", "enabled = true\n" + extra, 1))


def converge(fleet):
    """Make `example` match the manifest and `off` stay off, with no Paseo call needed."""
    _, paseo_home, _, _ = fleet
    config = json.loads((paseo_home / "config.json").read_text())
    config["plugins"]["example"] = {"enabled": True, "path": "/managed/example", "commit": REF}
    config["plugins"]["off"]["enabled"] = False
    (paseo_home / "config.json").write_text(json.dumps(config))
    (paseo_home / "plugins/sources.json").write_text(json.dumps({
        "example": {"kind": "git", "remote": REMOTE},
    }))


def example_row(receipt):
    return next(row for row in receipt["plugins"] if row["id"] == "example")


def saved_settings(fleet, name="presentation"):
    _, paseo_home, _, _ = fleet
    return json.loads((paseo_home / "plugin-settings/example" / f"{name}.json").read_text())


def seed_settings(fleet, values, name="presentation", mode=0o600, **envelope):
    _, paseo_home, _, _ = fleet
    directory = paseo_home / "plugin-settings/example"
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{name}.json"
    path.write_text(json.dumps({"version": 1, "values": values, **envelope}))
    path.chmod(mode)
    return path


def mode_of(path):
    return path.stat().st_mode & 0o777


def calls_of(paseo_home):
    path = paseo_home / "calls"
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


@pytest.fixture
def private_tmp(fleet, tmp_path):
    scratch = tmp_path / "scratch-tmp"
    scratch.mkdir()
    fleet[3]["TMPDIR"] = str(scratch)
    return scratch


def test_migration_preserves_plugin_settings(fleet, private_tmp):
    _, paseo_home, _, _ = fleet
    path = seed_settings(fleet, {"accent": "host", "codeFontSize": None})
    (paseo_home / "plugin-settings/example/notes.txt").write_text("keep me")
    code, receipt = run(fleet, "reconcile")
    assert code == 0
    row = example_row(receipt)
    assert row["action"] == "migrated" and "plugin settings preserved" in row["detail"]
    assert ["remove", "example"] in calls_of(paseo_home)
    assert json.loads(path.read_text()) == {"version": 1, "values": {"accent": "host", "codeFontSize": None}}
    assert mode_of(path) == 0o600
    assert (paseo_home / "plugin-settings/example/notes.txt").read_text() == "keep me"
    assert list(private_tmp.iterdir()) == []  # the backup is deleted once restored
    assert not any(p.name.startswith(".example") for p in (paseo_home / "plugin-settings").iterdir())


def test_migration_restore_merges_into_a_dir_the_install_created(fleet, private_tmp):
    _, paseo_home, _, _ = fleet
    (paseo_home / "install-creates-settings").touch()
    path = seed_settings(fleet, {"accent": "host"})
    code, receipt = run(fleet, "reconcile")
    assert code == 0 and example_row(receipt)["action"] == "migrated"
    assert json.loads(path.read_text())["values"] == {"accent": "host"}
    assert (path.parent / "default.json").read_text() == "{}"
    assert mode_of(path) == 0o600


def test_migration_without_saved_settings_makes_no_backup(fleet, private_tmp):
    _, paseo_home, _, _ = fleet
    code, receipt = run(fleet, "reconcile")
    assert code == 0 and example_row(receipt)["detail"] == "pin_unsupported"
    assert not (paseo_home / "plugin-settings").exists() and list(private_tmp.iterdir()) == []


def test_failed_install_restores_settings_and_a_retry_keeps_them(fleet, private_tmp):
    _, paseo_home, _, _ = fleet
    path = seed_settings(fleet, {"accent": "host"})
    (paseo_home / "fail-install").touch()
    code, receipt = run(fleet, "reconcile")
    assert code == 4
    row = example_row(receipt)
    assert row["action"] == "failed" and "install failed" in row["detail"]
    assert "plugin settings restored" in row["detail"]
    assert json.loads(path.read_text())["values"] == {"accent": "host"}
    assert list(private_tmp.iterdir()) == []
    (paseo_home / "fail-install").unlink()
    code, receipt = run(fleet, "reconcile")
    assert code == 0 and example_row(receipt)["action"] == "installed"
    assert json.loads(path.read_text())["values"] == {"accent": "host"}


def test_failed_restore_fails_closed_and_keeps_the_backup(fleet, private_tmp):
    _, paseo_home, _, _ = fleet
    seed_settings(fleet, {"accent": "host"})
    (paseo_home / "block-settings-restore").touch()
    code, receipt = run(fleet, "reconcile")
    assert code == 4
    row = example_row(receipt)
    assert row["action"] == "failed" and "settings restore failed" in row["detail"]
    kept = [p for p in private_tmp.iterdir()]
    assert len(kept) == 1 and f"backup kept at {kept[0]}" in row["detail"]
    assert mode_of(kept[0]) == 0o700
    saved = json.loads((kept[0] / "example/presentation.json").read_text())
    assert saved["values"] == {"accent": "host"}


def test_failed_backup_never_removes_the_plugin(fleet, private_tmp):
    _, paseo_home, _, _ = fleet
    real = paseo_home / "elsewhere"
    real.mkdir()
    (paseo_home / "plugin-settings").mkdir()
    (paseo_home / "plugin-settings/example").symlink_to(real)
    code, receipt = run(fleet, "reconcile")
    assert code == 4
    row = example_row(receipt)
    assert row["action"] == "failed" and "settings backup failed" in row["detail"]
    assert calls_of(paseo_home) == []
    assert list(private_tmp.iterdir()) == []


def test_dry_run_migration_touches_no_settings(fleet, private_tmp):
    _, paseo_home, _, _ = fleet
    path = seed_settings(fleet, {"accent": "host"})
    before = path.read_bytes()
    code, receipt = run(fleet, "reconcile", "--dry-run")
    assert code == 1 and not receipt["restart_required"]
    row = example_row(receipt)
    assert row["action"] == "skipped_dry_run" and "plugin settings would be preserved" in row["detail"]
    assert path.read_bytes() == before and calls_of(paseo_home) == []
    assert list(private_tmp.iterdir()) == []


def test_declared_settings_drift_and_dry_run_write_nothing(fleet):
    _, paseo_home, _, _ = fleet
    converge(fleet)
    assert run(fleet, "verify")[0] == 0
    declare(fleet)
    code, receipt = run(fleet, "verify")
    row = example_row(receipt)
    assert code == 1 and row["state"] == "settings_drift"
    assert "presentation.turnReferences" in row["detail"] and "presentation.turnReferencesDir" in row["detail"]
    code, receipt = run(fleet, "reconcile", "--dry-run")
    row = example_row(receipt)
    assert code == 1 and row["action"] == "skipped_dry_run" and "would apply settings" in row["detail"]
    assert not receipt["restart_required"]
    assert not (paseo_home / "plugin-settings").exists() and calls_of(paseo_home) == []


def test_reconcile_creates_settings_expanded_private_and_needs_no_restart(fleet):
    home, paseo_home, _, _ = fleet
    converge(fleet)
    declare(fleet)
    code, receipt = run(fleet, "reconcile")
    row = example_row(receipt)
    assert code == 0 and row["state"] == "ok" and row["action"] == "settings_applied"
    assert not receipt["restart_required"] and receipt["mutation_summary"][0]["action"] == "settings_applied"
    assert calls_of(paseo_home) == []
    refs = str(home / ".local/state/djbclark-ade/refs")
    assert os.path.isabs(refs)
    assert row["settings"] == {"presentation": {"turnReferences": True, "turnReferencesDir": refs}}
    path = paseo_home / "plugin-settings/example/presentation.json"
    assert json.loads(path.read_text()) == {
        "version": 1, "values": {"turnReferences": True, "turnReferencesDir": refs},
    }
    assert mode_of(path) == 0o600 and mode_of(path.parent) == 0o700
    assert run(fleet, "verify")[0] == 0
    before = path.read_bytes()
    code, receipt = run(fleet, "reconcile")
    assert code == 0 and example_row(receipt)["action"] == "none" and path.read_bytes() == before


def test_reconcile_settings_merge_keeps_other_values_and_tightens_mode(fleet):
    home, _, _, _ = fleet
    converge(fleet)
    declare(fleet)
    path = seed_settings(
        fleet, {"turnReferences": False, "turnReferencesDir": "/elsewhere", "accent": "host", "size": None},
        mode=0o644, note="kept",
    )
    code, receipt = run(fleet, "reconcile")
    assert code == 0 and example_row(receipt)["action"] == "settings_applied"
    saved = json.loads(path.read_text())
    assert saved["note"] == "kept" and saved["version"] == 1
    assert saved["values"] == {
        "turnReferences": True, "accent": "host", "size": None,
        "turnReferencesDir": str(home / ".local/state/djbclark-ade/refs"),
    }
    assert mode_of(path) == 0o600
    assert [p.name for p in path.parent.iterdir()] == ["presentation.json"]


def test_settings_comparison_is_type_strict(fleet):
    converge(fleet)
    declare(fleet, "[plugin.settings.presentation]\nturnReferences = true\n")
    seed_settings(fleet, {"turnReferences": 1})
    code, receipt = run(fleet, "verify")
    assert code == 1 and example_row(receipt)["state"] == "settings_drift"
    assert run(fleet, "reconcile")[0] == 0
    assert saved_settings(fleet)["values"]["turnReferences"] is True


@pytest.mark.parametrize("content", [
    json.dumps({"version": 2, "values": {}}), json.dumps({"values": {}}), json.dumps([]),
    json.dumps({"version": 1, "values": []}), "{",
])
def test_unknown_or_unreadable_settings_are_refused(fleet, content):
    _, paseo_home, _, _ = fleet
    converge(fleet)
    declare(fleet)
    path = paseo_home / "plugin-settings/example/presentation.json"
    path.parent.mkdir(parents=True)
    path.write_text(content)
    code, receipt = run(fleet, "verify")
    assert code == 1 and example_row(receipt)["state"] == "settings_drift"
    code, receipt = run(fleet, "reconcile")
    row = example_row(receipt)
    assert code == 4 and row["action"] == "failed" and "settings failed" in row["detail"]
    assert path.read_text() == content
    assert [p.name for p in path.parent.iterdir()] == ["presentation.json"]


def test_refused_envelope_writes_none_of_the_declared_files(fleet):
    _, paseo_home, _, _ = fleet
    converge(fleet)
    declare(fleet, DECLARED + "[plugin.settings.other]\nflag = true\n")
    seed_settings(fleet, {}, name="other", version=2)
    assert run(fleet, "reconcile")[0] == 4
    assert not (paseo_home / "plugin-settings/example/presentation.json").exists()


def test_migration_restores_then_applies_declared_settings(fleet, private_tmp):
    _, paseo_home, _, _ = fleet
    declare(fleet)
    seed_settings(fleet, {"accent": "host", "turnReferences": False})
    code, receipt = run(fleet, "reconcile")
    row = example_row(receipt)
    assert code == 0 and row["action"] == "migrated" and row["state"] == "ok"
    assert "plugin settings preserved" in row["detail"] and "settings applied" in row["detail"]
    values = saved_settings(fleet)["values"]
    assert values["accent"] == "host" and values["turnReferences"] is True
    assert os.path.isabs(values["turnReferencesDir"])
    assert list(private_tmp.iterdir()) == []


def test_settings_are_not_applied_to_a_plugin_that_failed_to_install(fleet):
    _, paseo_home, _, _ = fleet
    declare(fleet)
    (paseo_home / "fail-install").touch()
    code, receipt = run(fleet, "reconcile")
    assert code == 4 and example_row(receipt)["action"] == "failed"
    assert not (paseo_home / "plugin-settings").exists()


def test_settings_apply_only_in_host_scope(fleet):
    _, paseo_home, _, _ = fleet
    converge(fleet)
    declare(fleet, 'host_scope = ["mac"]\n' + DECLARED)
    code, receipt = run(fleet, "reconcile")
    row = example_row(receipt)
    assert code == 0 and not row["in_scope"] and "settings" not in row
    assert not (paseo_home / "plugin-settings").exists()


@pytest.mark.parametrize("extra, message", [
    ("[plugin.settings.presentation]\nlist = [1]\n", "expected a boolean"),
    ("[plugin.settings.presentation]\nnested = { a = 1 }\n", "expected a boolean"),
    ("[plugin.settings.presentation]\ndir = \"~root/x\"\n", "only ~ and ~/ expand"),
    ("[plugin.settings.Bad_Id]\nkey = 1\n", "invalid settings id"),
    ("[plugin.settings.presentation]\n", "non-empty table"),
])
def test_manifest_rejects_malformed_settings(fleet, extra, message):
    declare(fleet, extra)
    code, _ = run(fleet, "check", receipt_expected=False)
    assert code == 2
    _, _, manifest, _ = fleet
    with pytest.raises(ValueError, match=message):
        ade_paseo_plugins.load_manifest(manifest.read_bytes())


def test_manifest_rejects_settings_on_a_disabled_plugin(fleet):
    _, _, manifest, _ = fleet
    manifest.write_text(manifest.read_text().replace(
        'state = "off"\n', 'state = "off"\n[plugin.settings.presentation]\nkey = 1\n', 1))
    with pytest.raises(ValueError, match="require an enabled plugin"):
        ade_paseo_plugins.load_manifest(manifest.read_bytes())


def test_repo_manifest_declares_better_paseo_turn_references():
    rows = ade_paseo_plugins.load_manifest((ROOT / "config/paseo-plugins.toml").read_bytes())
    row = next(r for r in rows if r["id"] == "better-paseo")
    assert row["url"] == "https://github.com/frdminc/better-paseo.git" and row["ref"] == ""
    assert row["settings"] == {"presentation": {
        "turnReferences": True, "turnReferencesDir": "~/.local/state/djbclark-ade/refs",
    }}
    expanded = ade_paseo_plugins.expand_settings(row["settings"])
    refs = expanded["presentation"]["turnReferencesDir"]
    assert os.path.isabs(refs) and refs.endswith("/.local/state/djbclark-ade/refs") and "~" not in refs


# --- the declared-settings write is gated on a fresh, running install of the manifest source ----

def seed_off(fleet):
    """Saved settings that must survive untouched: turnReferences explicitly false."""
    return seed_settings(fleet, {"turnReferences": False, "accent": "host"})


def test_failed_install_keeps_turn_references_off_and_verify_reports_drift(fleet):
    _, paseo_home, _, _ = fleet
    declare(fleet)
    path = seed_off(fleet)
    before = path.read_bytes()
    (paseo_home / "fail-install").touch()
    code, receipt = run(fleet, "reconcile")
    row = example_row(receipt)
    assert code == 4 and row["action"] == "failed" and row["state"] == "missing"
    assert row["settings_state"] == "blocked_missing" and "settings_blocked_missing" in row["detail"]
    assert path.read_bytes() == before
    code, receipt = run(fleet, "verify")
    row = example_row(receipt)
    assert code == 1 and row["state"] == "missing" and row["settings_state"] == "blocked_missing"
    assert json.loads(path.read_text())["values"]["turnReferences"] is False


def test_failed_source_preflight_keeps_upstream_and_settings_untouched(fleet):
    _, paseo_home, _, _ = fleet
    declare(fleet)
    path = seed_off(fleet)
    before = path.read_bytes()
    (paseo_home / "git-unavailable").touch()
    code, receipt = run(fleet, "reconcile")
    row = example_row(receipt)
    assert code == 1 and row["state"] == "upstream_binding"
    assert "source preflight failed" in row["detail"]
    assert row["settings_state"] == "blocked_upstream_binding"
    assert "settings_blocked_upstream_binding" in row["detail"]
    assert calls_of(paseo_home) == [["disable", "off"]]  # only the unrelated off plugin
    assert path.read_bytes() == before
    code, receipt = run(fleet, "verify")
    assert code == 1 and example_row(receipt)["state"] == "upstream_binding"
    assert json.loads(path.read_text())["values"]["turnReferences"] is False


def test_migration_that_leaves_an_upstream_source_never_enables_turn_references(fleet, private_tmp):
    _, paseo_home, _, _ = fleet
    declare(fleet)
    path = seed_off(fleet)
    (paseo_home / "install-keeps-upstream").touch()
    code, receipt = run(fleet, "reconcile")
    row = example_row(receipt)
    assert code == 1 and row["action"] == "migrated" and row["state"] == "upstream_binding"
    assert row["settings_state"] == "blocked_upstream_binding"
    assert "plugin settings preserved" in row["detail"]
    assert json.loads(path.read_text()) == {"version": 1, "values": {"turnReferences": False, "accent": "host"}}
    assert list(private_tmp.iterdir()) == []


def test_runtime_disabled_install_does_not_activate_settings(fleet):
    _, paseo_home, _, _ = fleet
    converge(fleet)
    config = json.loads((paseo_home / "config.json").read_text())
    config["pluginsEnabled"] = False  # like dann today: right source, daemon not running plugins
    (paseo_home / "config.json").write_text(json.dumps(config))
    declare(fleet)
    path = seed_off(fleet)
    before = path.read_bytes()
    code, receipt = run(fleet, "verify")
    row = example_row(receipt)
    assert code == 1 and row["state"] == "errored" and row["settings_state"] == "blocked_errored"
    assert "settings_blocked_errored" in row["detail"]
    code, receipt = run(fleet, "reconcile")
    row = example_row(receipt)
    assert code == 1 and row["state"] == "errored" and row["action"] == "none"
    assert path.read_bytes() == before and calls_of(paseo_home) == []
    assert not receipt["restart_required"]


def test_disabled_plugin_gets_settings_only_after_it_is_enabled(fleet):
    _, paseo_home, _, _ = fleet
    converge(fleet)
    config = json.loads((paseo_home / "config.json").read_text())
    config["plugins"]["example"]["enabled"] = False
    (paseo_home / "config.json").write_text(json.dumps(config))
    declare(fleet)
    path = seed_off(fleet)
    code, receipt = run(fleet, "verify")
    row = example_row(receipt)
    assert code == 1 and row["state"] == "disabled" and row["settings_state"] == "blocked_disabled"
    code, receipt = run(fleet, "reconcile", "--dry-run")
    assert example_row(receipt)["action"] == "skipped_dry_run"
    assert json.loads(path.read_text())["values"]["turnReferences"] is False
    code, receipt = run(fleet, "reconcile")
    row = example_row(receipt)
    assert code == 0 and row["state"] == "ok" and row["settings_state"] == "ok"
    assert row["action"] == "enabled" and "settings applied" in row["detail"]
    assert ["enable", "example"] in calls_of(paseo_home)
    assert json.loads(path.read_text())["values"]["turnReferences"] is True
    assert receipt["restart_required"]
