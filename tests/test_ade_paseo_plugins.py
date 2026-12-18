"""Exercise the fleet CLI using a disposable home and a stateful fake Paseo."""
import json
import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
REMOTE = "https://github.com/frdminc/test-plugin.git"
REF = "1" * 40

FAKE_PASEO = r'''
import json
import os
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
    for pid, row in plugins.items():
        identity = dict(sources.get(pid, {"kind": "directory", "path": row["path"]}))
        identity = identity.get("identity", identity)
        identity["pluginPath"] = "."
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
    assert args[2:4] == ["--ref", "1" * 40]
    assert args[-1] == "git:https://github.com/frdminc/test-plugin.git"
    assert ("--pin" in args) == capabilities.exists()
    assert "example" not in plugins
    plugins["example"] = dict(path="/managed/example", enabled=True, commit=args[3])
    sources["example"] = dict(kind="git", remote=args[-1].removeprefix("git:"))
    if "--pin" in args:
        sources["example"]["pinned"] = True
elif action == "remove":
    del plugins[args[0]]
    sources.pop(args[0], None)
elif action in ("enable", "disable"):
    plugins[args[0]]["enabled"] = action == "enable"
else:
    raise AssertionError(action)

config_path.write_text(json.dumps(config))
sources_path.write_text(json.dumps(sources))
print("{}")
'''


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
    paseo = fake_bin / "paseo"
    paseo.write_text("#!/usr/bin/env python3\n" + FAKE_PASEO)
    paseo.chmod(0o755)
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
    env = {**os.environ, "HOME": str(home), "PATH": f"{fake_bin}:{os.environ['PATH']}",
           "PASEO_HOST": "never-contact-this", "PASEO_HOME": "/never-read-this"}
    return home, paseo_home, manifest, env


def run(fleet, mode, *extra):
    home, paseo_home, manifest, env = fleet
    args = [str(ROOT / "bin/ade-paseo-plugins"), mode, "--manifest", str(manifest)]
    if mode != "check":
        args += ["--paseo-home", str(paseo_home), "--host", "vps-hub", "--json"]
    result = subprocess.run(args + list(extra), env=env, capture_output=True, text=True, timeout=15)
    receipt = {}
    if result.stdout:
        receipt = json.loads(result.stdout)
        saved = home / ".local/state/djbclark-ade/paseo-plugins/receipt-vps-hub.json"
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
    assert code == 0 and not receipt["restart_required"]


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
assert len([p for p in manifest if p['enabled']]) == 32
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
