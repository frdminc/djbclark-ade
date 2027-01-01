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


@pytest.mark.parametrize("bad_timeout", [False, True, 0, -1, float("nan"), float("inf"), float("-inf"), "8", None])
def test_subprocess_rejects_invalid_timeout(machine, bad_timeout):
    with pytest.raises(LOCAL["Unverified"], match="timeout"):
        LOCAL["git_bytes"](machine.repo, os.environ, "rev-parse", "HEAD", timeout=bad_timeout)
    with pytest.raises(LOCAL["Unverified"], match="timeout"):
        LOCAL["paseo_json"](machine.profile, "plugin", "ls", timeout=bad_timeout)


@pytest.mark.parametrize("bad_text", [
    "a\x00b",
    "a\nb",
    "a\x1bb",
    "a\u202eb",
    "a\ud800b",
    "a\u2028b",
    "a\u2029b",
])
def test_subprocess_and_revision_reject_unsafe_chars(machine, bad_text):
    with pytest.raises(LOCAL["Unverified"]):
        LOCAL["git_bytes"](machine.repo, os.environ, bad_text)
    with pytest.raises(LOCAL["Unverified"]):
        LOCAL["paseo_json"](machine.profile, bad_text)
    with pytest.raises(LOCAL["Unverified"]):
        LOCAL["paseo_json"](bad_text, "plugin", "ls")
    with pytest.raises(LOCAL["Unverified"]):
        LOCAL["fingerprint"](machine.repo, os.environ, WINDOW_NAME, bad_text)


def test_option_injection_rejected_and_git_uses_double_dash(machine, monkeypatch):
    with pytest.raises(LOCAL["Unverified"]):
        LOCAL["paseo_json"](machine.profile, "--evil")
    with pytest.raises(LOCAL["Unverified"]):
        LOCAL["paseo_json"]("-bad-profile", "plugin", "ls")
    with pytest.raises(LOCAL["Unverified"], match="revision"):
        LOCAL["fingerprint"](machine.repo, os.environ, WINDOW_NAME, "--output=evil")

    seen = []
    real_run = subprocess.run

    def spy_run(argv, **kwargs):
        if argv[0] == "git":
            seen.append((argv, kwargs.get("stdin")))
        return real_run(argv, **kwargs)

    monkeypatch.setattr(subprocess, "run", spy_run)
    assert LOCAL["is_digest"](machine.digest())
    ls_calls = [entry for entry in seen if "ls-tree" in entry[0]]
    assert ls_calls
    argv, stdin = ls_calls[0]
    assert stdin == subprocess.DEVNULL
    assert "--" in argv
    assert argv.index("--") < argv.index(str(PLUGIN))


def test_error_sanitization_and_output_bounds(machine, monkeypatch):
    raw_error = (
        "\x1b]0;title\x07\x1bP1$qdcs\x1b\\\x1b[31merr\x1b[0m\x1bM\x1b "
        "a\u202eb\u2028c\u2029d\ud800e "
        "https://user:pa/ss@example.org/org/repo "
        "https://user:pa/ss/@example.org/org/repo "
        "https://user:123/abc@example.org/org/repo "
        "https://user:p@ss@example.org/org/repo "
        "https://user:pa/ss@example.org/@alice/post "
        "https://example.org/@alice/post "
        "https://example.org:8080/@alice/post "
        "https://example.org:8080/pkg/@scope/name "
        "https://[::1]:8080/@alice/post "
        "https://example.org/a:b/c@d "
        "https://example.org/p?e=a@b.org"
    )
    sanitized = LOCAL["_sanitize_error_text"](raw_error, limit=1000)
    assert "\x1b" not in sanitized
    assert "\x07" not in sanitized
    assert "\u202e" not in sanitized
    assert "\u2028" not in sanitized
    assert "\u2029" not in sanitized
    assert "\ud800" not in sanitized
    assert "title" not in sanitized and "dcs" not in sanitized
    assert "pa/ss" not in sanitized and "123/abc" not in sanitized and "p@ss" not in sanitized
    assert "https://[REDACTED]@example.org/org/repo" in sanitized
    assert "https://[REDACTED]@example.org/@alice/post" in sanitized
    assert "https://example.org/@alice/post" in sanitized
    assert "https://example.org:8080/@alice/post" in sanitized
    assert "https://example.org:8080/pkg/@scope/name" in sanitized
    assert "https://[::1]:8080/@alice/post" in sanitized
    assert "https://example.org/a:b/c@d" in sanitized
    assert "https://example.org/p?e=a@b.org" in sanitized

    def fake_run(argv, **kwargs):
        if argv[0] == "git":
            return subprocess.CompletedProcess(
                argv, 1, stdout=b"", stderr=b"x" * (LOCAL["MAX_STDERR_BYTES"] + 1)
            )
        return subprocess.CompletedProcess(
            argv, 0, stdout=" " * (LOCAL["MAX_PASEO_STDOUT_BYTES"] + 1), stderr=""
        )

    monkeypatch.setattr(subprocess, "run", fake_run)
    with pytest.raises(LOCAL["Unverified"], match="size limit"):
        LOCAL["git_bytes"](machine.repo, os.environ, "rev-parse", "HEAD")
    with pytest.raises(LOCAL["Unverified"], match="size limit"):
        LOCAL["paseo_json"](machine.profile, "plugin", "ls")

    def fake_git_fail(argv, **kwargs):
        return subprocess.CompletedProcess(
            argv, 1, stdout=b"", stderr=b"\x1b[31mhttps://u:p/w@example.org/r\x1b[0m"
        )

    monkeypatch.setattr(subprocess, "run", fake_git_fail)
    with pytest.raises(LOCAL["Unverified"]) as exc_info:
        LOCAL["git_bytes"](machine.repo, os.environ, "rev-parse", "HEAD")
    msg = str(exc_info.value)
    assert "\x1b" not in msg and "u:p/w" not in msg and "[REDACTED]" in msg


def test_read_input_fd_guards_and_caps(tmp_path, monkeypatch):
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    fifo_entry = fifo.lstat()
    fdopen_called = []
    closed_fds = []
    open_flags = []
    real_open = os.open
    real_close = os.close
    real_fdopen = os.fdopen

    def spy_open(path, flags, *args, **kwargs):
        open_flags.append(flags)
        return real_open(path, flags, *args, **kwargs)

    def spy_close(fd):
        closed_fds.append(fd)
        return real_close(fd)

    def spy_fdopen(*args, **kwargs):
        fdopen_called.append(args[0])
        return real_fdopen(*args, **kwargs)

    monkeypatch.setattr(os, "open", spy_open)
    monkeypatch.setattr(os, "close", spy_close)
    monkeypatch.setattr(os, "fdopen", spy_fdopen)
    with pytest.raises(LOCAL["Unverified"], match="changed"):
        LOCAL["read_input"](fifo, fifo_entry)
    assert open_flags and (open_flags[0] & os.O_CLOEXEC) == os.O_CLOEXEC
    assert not fdopen_called
    assert len(closed_fds) == 1

    regular = tmp_path / "data.bin"
    regular.write_bytes(b"0123456789")
    reg_entry = regular.lstat()
    closed_fds.clear()

    def failing_fdopen(*args, **kwargs):
        raise OSError("fdopen failed")

    monkeypatch.setattr(os, "fdopen", failing_fdopen)
    with pytest.raises(OSError, match="fdopen failed"):
        LOCAL["read_input"](regular, reg_entry)
    assert len(closed_fds) == 1

    monkeypatch.setattr(os, "fdopen", real_fdopen)
    with pytest.raises(LOCAL["Unverified"], match="size limit"):
        LOCAL["read_input"](regular, reg_entry, max_bytes=5)


def test_walk_inputs_enforces_depth_entries_and_no_dir_symlink_follow(tmp_path):
    root = tmp_path / "scope"
    nested = root / "a" / "b"
    nested.mkdir(parents=True)
    (nested / "file.txt").write_text("ok\n")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("nope\n")
    (root / "linkdir").symlink_to(outside, target_is_directory=True)

    with pytest.raises(LOCAL["Unverified"], match="nesting"):
        list(LOCAL["walk_inputs"](root, max_depth=1))
    with pytest.raises(LOCAL["Unverified"], match="entry count"):
        list(LOCAL["walk_inputs"](root, max_entries=1))
    walked = [p.name for p in LOCAL["walk_inputs"](root, max_depth=4, max_entries=20)]
    assert "file.txt" in walked
    assert "secret.txt" not in walked


def test_coord_artifact_guards_and_darwin_root_aliases(machine, monkeypatch):
    digest = "c" * 64
    release_name = "d" * 12 + "-" + digest[:12]
    release = machine.home / ".local/share/djbclark-ade/coord/releases" / release_name
    coord = release / "plugins/ade-coord"
    coord.mkdir(parents=True)
    sha_file = release / ".archive-sha256"
    sha_file.write_text(digest + "\n")

    assert LOCAL["coord_artifact"](str(coord), machine.profile) == digest

    # Oversized archive digest is rejected.
    sha_file.write_text(digest + " " * 10)
    assert LOCAL["coord_artifact"](str(coord), machine.profile) is None
    sha_file.write_text(digest + "\n")

    # FIFO archive digest is rejected before os.fdopen and fd is closed.
    sha_file.unlink()
    os.mkfifo(sha_file)
    fdopen_called = []
    real_fdopen = os.fdopen
    monkeypatch.setattr(os, "fdopen", lambda *a, **kw: (fdopen_called.append(a[0]), real_fdopen(*a, **kw))[1])
    assert LOCAL["coord_artifact"](str(coord), machine.profile) is None
    assert not fdopen_called

    # os.fdopen failure still closes the opened descriptor.
    sha_file.unlink()
    sha_file.write_text(digest + "\n")
    closed = []
    real_close = os.close
    monkeypatch.setattr(os, "close", lambda fd: (closed.append(fd), real_close(fd))[1])

    def boom_fdopen(*args, **kwargs):
        raise OSError("boom")

    monkeypatch.setattr(os, "fdopen", boom_fdopen)
    assert LOCAL["coord_artifact"](str(coord), machine.profile) is None
    assert closed
    monkeypatch.setattr(os, "fdopen", real_fdopen)
    monkeypatch.setattr(os, "close", real_close)

    # Symlinked coord parent returns None.
    moved = release.with_name(release.name + "-real")
    release.rename(moved)
    release.symlink_to(moved, target_is_directory=True)
    assert LOCAL["coord_artifact"](str(coord), machine.profile) is None

    # Root-owned macOS system root alias is accepted only on darwin.
    import types

    real_lstat = os.lstat
    real_readlink = os.readlink
    monkeypatch.setattr(
        os,
        "lstat",
        lambda p, *a, **kw: types.SimpleNamespace(st_mode=0o120755, st_uid=0) if p == "/var" else real_lstat(p, *a, **kw),
    )
    monkeypatch.setattr(os, "readlink", lambda p, *a, **kw: "private/var" if p == "/var" else real_readlink(p, *a, **kw))
    assert LOCAL["_canonicalize_darwin_root"]("/var/folders/x", platform="darwin") == "/private/var/folders/x"
    assert LOCAL["_canonicalize_darwin_root"]("/var/folders/x", platform="linux") == "/var/folders/x"
    monkeypatch.setattr(
        os,
        "lstat",
        lambda p, *a, **kw: types.SimpleNamespace(st_mode=0o120755, st_uid=501) if p == "/var" else real_lstat(p, *a, **kw),
    )
    assert LOCAL["_canonicalize_darwin_root"]("/var/folders/x", platform="darwin") == "/var/folders/x"


@pytest.mark.parametrize("payload", [
    '{"id":"ade-window-name","v":NaN}',
    '{"id":"ade-window-name","v":Infinity}',
    '{"id":"ade-window-name","v":-Infinity}',
    '{"id":"ade-window-name","v":1e500}',
    '{"id":"other","id":"ade-window-name"}',
    '{"id":"ade-window-name","nested":{"k":1,"k":2}}',
    '{"id":"ade-window-name","bad":"\\uD800"}',
    '{"\\uD800":"x","id":"ade-window-name"}',
    '"scalar"',
    "123",
    "null",
    "true",
])
def test_strict_json_rejects_malformed_inputs(machine, monkeypatch, payload):
    with pytest.raises(LOCAL["Unverified"]):
        data = LOCAL["_strict_json_loads"](payload, max_bytes=1024)
        if not isinstance(data, (dict, list)):
            raise LOCAL["Unverified"]("shape")

    def fake_run(argv, **kwargs):
        return subprocess.CompletedProcess(argv, 0, stdout=payload, stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    with pytest.raises(LOCAL["Unverified"], match="not JSON"):
        LOCAL["paseo_json"](machine.profile, "plugin", "ls")


def test_strict_json_depth_node_and_byte_caps(machine):
    deep = "[" * (LOCAL["MAX_JSON_DEPTH"] + 2) + "]" * (LOCAL["MAX_JSON_DEPTH"] + 2)
    with pytest.raises(LOCAL["Unverified"]):
        LOCAL["_strict_json_loads"](deep, max_bytes=10_000)

    very_deep = "[" * 2000 + "]" * 2000
    with pytest.raises(LOCAL["Unverified"]):
        LOCAL["_strict_json_loads"](very_deep, max_bytes=10_000)

    wide = json.dumps(list(range(LOCAL["MAX_JSON_NODES"] + 1)))
    with pytest.raises(LOCAL["Unverified"]):
        LOCAL["_strict_json_loads"](wide, max_bytes=1_000_000)

    multibyte = json.dumps({"s": "\u00e9" * 100})
    with pytest.raises(LOCAL["Unverified"]):
        LOCAL["_strict_json_loads"](multibyte, max_bytes=150)

    manifest = machine.repo / PLUGIN / "paseo-plugin.json"
    manifest.write_text('{"id":"other","id":"ade-window-name"}')
    commit(machine.repo)
    with pytest.raises(LOCAL["Unverified"], match="malformed"):
        machine.digest()

    manifest.write_text('["ade-window-name"]')
    commit(machine.repo)
    with pytest.raises(LOCAL["Unverified"], match="identity"):
        machine.digest()


@pytest.mark.parametrize("bad_home", [
    "",
    "   ",
    " relative",
    "relative/home",
    "/bad\x00home",
    "/bad\nhome",
    "/bad\u202ehome",
    "/bad\ud800home",
    "/bad\u2028home",
    "/bad\u2029home",
    "~other",
    "~//dir",
    "~/\\dir",
])
def test_invalid_home_env_rejected(machine, monkeypatch, bad_home):
    if "\x00" in bad_home or "\ud800" in bad_home:
        monkeypatch.setattr(os, "environ", {**os.environ, "HOME": bad_home})
    else:
        monkeypatch.setenv("HOME", bad_home)
    ok, report = machine.run()
    assert not ok
    assert report["plugin_observation_error"] == "invalid HOME"


@pytest.mark.parametrize("bad_paseo_home", [
    "   ",
    " ~/.paseo",
    "~/.paseo ",
    ".paseo",
    "/bad\x00paseo",
    "/bad\npaseo",
    "/bad\u202epaseo",
    "/bad\ud800paseo",
    "/bad\u2028paseo",
    "/bad\u2029paseo",
    "~other/.paseo",
    "~//.paseo",
    "~/\\.paseo",
])
def test_invalid_paseo_home_env_rejected(machine, monkeypatch, bad_paseo_home):
    if "\x00" in bad_paseo_home or "\ud800" in bad_paseo_home:
        monkeypatch.setattr(os, "environ", {**os.environ, "PASEO_HOME": bad_paseo_home})
    else:
        monkeypatch.setenv("PASEO_HOME", bad_paseo_home)
    ok, report = machine.run()
    assert not ok
    assert report["plugin_observation_error"] == "invalid PASEO_HOME"


def test_valid_tilde_paseo_home_and_mocked_path_home(machine, monkeypatch):
    monkeypatch.setenv("PASEO_HOME", "~/.paseo")
    ok, report = machine.run()
    assert ok and report["plugin_observation_error"] is None

    monkeypatch.delenv("HOME", raising=False)
    monkeypatch.delenv("PASEO_HOME", raising=False)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: machine.home))
    ok, report = machine.run()
    assert ok and report["plugin_observation_error"] is None

    linked_home = machine.home.with_name("linked-home")
    linked_home.symlink_to(machine.home, target_is_directory=True)
    monkeypatch.setenv("HOME", str(linked_home))
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: linked_home))
    ok, report = machine.run()
    assert not ok and report["plugin_observation_error"] == "default Paseo profile is symlinked"
