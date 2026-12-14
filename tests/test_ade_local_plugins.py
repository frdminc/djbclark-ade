"""Fixture-only proof for observing local directory plugins."""

import copy
import json
import os
import runpy
import subprocess
from pathlib import Path

import pytest

from test_ade_update import env, sh  # noqa: F401

MODULE = Path(__file__).resolve().parents[1] / "bin/ade_local_plugins.py"
LOCAL = runpy.run_path(str(MODULE))
WINDOW_NAME = "ade-window-name"
SCHEME = LOCAL["SCHEME"]
PLUGIN = Path("plugins") / WINDOW_NAME
HELPER = Path("bin/ade_ws_names.py")


def commit(repo):
    sh("git", "add", "-A", cwd=repo)
    sh("git", "-c", "user.name=test", "-c", "user.email=test@example.invalid",
       "commit", "-qm", "deploy inputs", cwd=repo)


class Harness:
    def __init__(self, tmp_path):
        self.repo = tmp_path / "canonical"
        self.home = tmp_path / "home"
        self.profile = self.home / ".paseo"
        self.repo.mkdir()
        self.home.mkdir()
        sh("git", "init", "-qb", "master", cwd=self.repo)
        self.write(PLUGIN / "paseo-plugin.json", '{"id":"ade-window-name","server":"index.server.ts"}')
        self.write(PLUGIN / "index.server.ts", 'export { boot } from "./server/impl.mjs";\n')
        self.write(PLUGIN / "server/impl.mjs", "export const boot = () => 1;\n")
        self.write(PLUGIN / "README.md", "one\n")
        self.write("bin/ade_ws_autoname.py", "import ade_ws_names\n")
        self.write(HELPER, "version = 1\n")
        self.write(".gitignore", "*.ignored\n")
        commit(self.repo)
        self.source = str(self.repo / PLUGIN)
        self.status = {"serverId": "srv_fixture", "startedAt": 123456, "pid": 200,
                       "workerPid": 201, "localDaemon": "running", "connectedDaemon": "reachable",
                       "home": str(self.profile)}
        self.row = self.directory(WINDOW_NAME, self.source)
        self.other_rows = []
        self.calls = []
        self.status_readings = []

    @property
    def epoch(self):
        return {k: self.status[k] for k in ("serverId", "startedAt", "pid", "workerPid")} | {"profile": str(self.profile)}

    @staticmethod
    def directory(pid, source):
        return {"id": pid, "path": source, "enabled": True, "status": "running",
                "installation": {"identity": {"kind": "directory", "path": source}}}

    def write(self, relative, data):
        path = self.repo / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(data)
        return path

    def digest(self, plugin=WINDOW_NAME):
        return LOCAL["fingerprint"](self.repo, os.environ, plugin, "HEAD")

    def call(self, profile, *argv):
        assert profile == self.profile
        self.calls.append(argv[:2])
        if argv == ("daemon", "status"):
            return self.status_readings.pop(0) if self.status_readings else copy.deepcopy(self.status)
        if argv == ("plugin", "ls"):
            return copy.deepcopy([self.row, *self.other_rows])
        pytest.fail(f"unexpected observer command: {argv}")

    def run(self, call=None):
        report = {}
        ok = LOCAL["run_local_plugins"](report, self.repo, git_env=os.environ, call=call or self.call)
        return ok, report


@pytest.fixture
def machine(tmp_path, monkeypatch):
    fixture = Harness(tmp_path)
    monkeypatch.setenv("HOME", str(fixture.home))
    monkeypatch.delenv("PASEO_HOME", raising=False)
    monkeypatch.delenv("PASEO_HOST", raising=False)
    return fixture


def test_current_checkout_reports_source_without_loaded_digest(machine):
    ok, report = machine.run()
    assert ok
    row, = report["plugins"]
    assert row["checkout_fingerprint"] == machine.digest()
    assert row["loaded_digest"] is None
    assert report["plugin_daemon_epoch"] == machine.epoch
    assert report["plugin_fingerprint_scheme"] == SCHEME
    assert machine.calls == [("daemon", "status"), ("plugin", "ls"), ("daemon", "status")]
    assert not list(machine.home.iterdir())


@pytest.mark.parametrize("condition", ["unreachable", "worker-replaced"])
def test_unstable_daemon_epoch_degrades_to_unknown(machine, condition):
    after = {**machine.status, "workerPid": 202}
    if condition == "unreachable":
        after["connectedDaemon"] = "unreachable"
    machine.status_readings = [machine.status, after]
    ok, report = machine.run()
    assert ok and report["plugin_daemon_epoch"] is None
    assert report["plugins"][0]["checkout_fingerprint"] == machine.digest()
    assert report["plugins"][0]["loaded_digest"] is None


def test_ignored_documentation_and_committed_transitive_changes(machine):
    original = machine.digest()
    machine.write(PLUGIN / "README.md", "documentation edits\n")
    machine.write(PLUGIN / "server/impl.test.mjs", "a local test\n")
    machine.write(PLUGIN / ".cache/cache.ignored", "cache\n")
    assert machine.digest() == original
    commit(machine.repo)
    assert machine.digest() == original
    machine.write(HELPER, "version = 2\n")
    commit(machine.repo)
    assert machine.digest() != original
    second = machine.digest()
    (machine.repo / HELPER).chmod(0o755)
    commit(machine.repo)
    assert machine.digest() != second


@pytest.mark.parametrize("mode", ["dirty", "ignored", "untracked", "escaping-link", "missing", "chmod"])
def test_unsafe_inputs_withhold_checkout_fingerprint(machine, mode):
    if mode == "dirty":
        machine.write(HELPER, "version = 2\n")
    elif mode == "ignored":
        machine.write(PLUGIN / "server/dynamic.ignored", "unverified\n")
    elif mode == "untracked":
        machine.write(PLUGIN / "server/dynamic.mjs", "export default 7;\n")
    elif mode == "escaping-link":
        machine.write(PLUGIN / "server/dynamic.mjs", "").unlink()
        (machine.repo / PLUGIN / "server/dynamic.mjs").symlink_to(machine.home)
        commit(machine.repo)
    elif mode == "missing":
        (machine.repo / HELPER).unlink()
    else:
        (machine.repo / HELPER).chmod(0o755)

    ok, report = machine.run()
    assert ok and report["plugins"][0]["checkout_fingerprint"] is None
    assert report["plugins"][0]["fingerprint_issue"]


def seed_deploy_inputs(machine, plugin):
    machine.write(f"plugins/{plugin}/paseo-plugin.json", json.dumps({"id": plugin}))
    directories = {"libexec/agent-bin", "libexec/git-hooks", "lib/ade-coord", "lib/ade-sign"}
    for path in LOCAL["INPUTS"][plugin]:
        machine.write(f"{path}/fixture" if path in directories else path, "fixture\n")
    for name in ("gh", "paseo"):
        machine.write(f"libexec/agent-bin/{name}", "shim\n")
    (machine.repo / "libexec/agent-bin/git").symlink_to("../../bin/ade-git-guard")
    commit(machine.repo)


@pytest.mark.parametrize(("plugin", "path"), [
    ("ade-coord", "bin/ade_coord.py"),
    ("ade-coord", "bin/ade-paseo-guard"),
    ("ade-coord", "bin/ade_send_guard.py"),
    ("ade-coord", "lib/ade-sign/index.js"),
    ("ade-claim", "libexec/agent-bin/gh"),
    ("ade-claim", "libexec/agent-bin/paseo"),
    ("ade-claim", "bin/ade-gh-guard"),
    ("ade-claim", "bin/ade-paseo-guard"),
    ("ade-claim", "bin/ade_send_guard.py"),
    ("ade-claim", "bin/adversary_marker.py"),
    ("ade-claim", "bin/ade_gh_cache.py"),
    ("ade-claim", "bin/ade_lead_of.py"),
    ("ade-coord", "bin/ade_paseo_client.py"),
    ("ade-coord", "bin/ade_ws_names.py"),
])
def test_committed_coord_and_agent_shim_inputs_change_fingerprint(machine, plugin, path):
    if path == "lib/ade-sign/index.js":
        machine.write(path, "initial\n")
    seed_deploy_inputs(machine, plugin)
    before = machine.digest(plugin)
    machine.write(path, "changed\n")
    commit(machine.repo)
    assert machine.digest(plugin) != before


@pytest.mark.parametrize("direct_link_scope", [False, True])
def test_known_git_link_requires_real_parent(machine, monkeypatch, direct_link_scope):
    plugin = "ade-claim"
    seed_deploy_inputs(machine, plugin)
    if direct_link_scope:
        monkeypatch.setitem(LOCAL["INPUTS"], plugin, ("libexec/agent-bin/git", "bin/ade-git-guard"))
    assert LOCAL["is_digest"](machine.digest(plugin))
    # The allowlisted link still points at the original in-tree guard. Only its
    # parent became a symlink to an otherwise byte-identical directory.
    parent = machine.repo / "libexec/agent-bin"
    replacement = parent.with_name("moved-shims")
    parent.rename(replacement)
    parent.symlink_to(replacement.name, target_is_directory=True)
    with pytest.raises(LOCAL["Unverified"], match="symlinked"):
        machine.digest(plugin)


def test_decode_failure_is_reported_as_an_observation_error(machine):
    def bad_listing(profile, *argv):
        if argv == ("plugin", "ls"):
            b"\xff".decode("utf-8")
        return machine.call(profile, *argv)

    ok, report = machine.run(call=bad_listing)
    assert not ok
    assert report["plugin_observation_error"] == "local plugin evidence unavailable"
    assert report["plugins"] == [] and report["plugin_daemon_epoch"] is None


@pytest.mark.parametrize("use_current", [False, True])
def test_directory_inventory_uses_safe_fields_and_recognizes_coord_archive(machine, use_current):
    digest = "b" * 64
    release = machine.home / ".local/share/djbclark-ade/coord/releases" / ("a" * 12 + "-" + digest[:12])
    coord = release / "plugins/ade-coord"
    coord.mkdir(parents=True)
    (release / ".archive-sha256").write_text(digest + "\n")
    current = release.parent.parent / "current"
    if use_current:
        current.symlink_to(Path("releases") / release.name)
        coord = current / "plugins/ade-coord"
    machine.other_rows = [
        machine.directory("foreign", str(machine.home / "other")),
        machine.directory("ade-coord", str(coord)),
        {"id": "managed", "path": "/managed", "installation": {"identity": {"kind": "npm"}}},
    ]
    machine.row["error"] = "do not echo arbitrary daemon payloads"
    _, report = machine.run()
    rows = {row["id"]: row for row in report["plugins"]}
    assert set(rows) == {"foreign", "ade-coord", WINDOW_NAME}
    assert rows["foreign"]["checkout_fingerprint"] is None
    assert rows["ade-coord"]["dependency_artifact"] == digest
    assert "arbitrary daemon payloads" not in json.dumps(report)
    if use_current:
        current.unlink()
        current.symlink_to(release)
        row = next(row for row in machine.run()[1]["plugins"] if row["id"] == "ade-coord")
        assert row["dependency_artifact"] is None
        assert row["loaded_digest"] is None


def test_update_cli_check_is_observation_only(env):
    (env.bin / MODULE.name).write_bytes(MODULE.read_bytes())
    fake = env.bin / "paseo"
    fake.write_text(f"""#!{os.sys.executable}
import json, sys
args = sys.argv[1:]
with open({str(env.tmp / "paseo-argv")!r}, "a") as log:
    log.write(json.dumps(args) + "\\n")
if args[2:] == ["daemon", "status", "--json"]:
    print(json.dumps({{"home": args[1], "connectedDaemon": "unreachable"}}))
elif args[2:] == ["plugin", "ls", "--json"]:
    print(json.dumps([{{"id":"foreign", "path":"/local/foreign", "source":"directory",
                        "enabled":False, "status":"disabled"}}]))
else:
    sys.exit(75)
""")
    fake.chmod(0o755)
    base = env.run("--check", "--json", extra_env={"PASEO_HOST": "", "PASEO_HOME": ""})
    report = json.loads(base.stdout)
    assert base.returncode == report["exit"] in (0, 10)
    row, = report["plugins"]
    assert report["plugin_schema"] == 1
    assert row["id"] == "foreign" and not row["enabled"] and row["loaded_digest"] is None
    calls = [json.loads(line)[2:] for line in (env.tmp / "paseo-argv").read_text().splitlines()]
    assert calls == [["daemon", "status", "--json"], ["plugin", "ls", "--json"], ["daemon", "status", "--json"]]
    assert not env.state.exists()


@pytest.mark.parametrize("malformed_stdout", [False, True])
def test_paseo_json_uses_utf8_replacement_and_null_stdin(machine, monkeypatch, malformed_stdout):
    raw = b"\xff" if malformed_stdout else b"[]"
    executable = machine.home / "paseo"
    executable.write_text(
        f"#!{os.sys.executable}\nimport sys\n"
        f"sys.stdout.buffer.write({raw!r})\nsys.stderr.buffer.write(b'\\xfe')\n"
    )
    executable.chmod(0o755)
    real_run = subprocess.run

    def run(argv, **kwargs):
        if argv[0] == "paseo":
            assert kwargs["stdin"] == subprocess.DEVNULL
            assert kwargs["encoding"] == "utf-8" and kwargs["errors"] == "replace"
            argv = [str(executable), *argv[1:]]
        return real_run(argv, **kwargs)

    monkeypatch.setattr(subprocess, "run", run)

    def call(profile, *argv):
        return LOCAL["paseo_json"](profile, *argv) if argv == ("plugin", "ls") else machine.call(profile, *argv)

    ok, report = machine.run(call=call)
    assert ok == (not malformed_stdout)
    assert report["plugin_observation_error"] == ("Paseo response is not JSON" if malformed_stdout else None)
