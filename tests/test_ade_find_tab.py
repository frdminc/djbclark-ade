"""Exercise history, identities and the read-only finder entry point."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

AGENT = "6bb40703-df18-402e-9a4a-bf7ee528eb22"
OTHER = "511dfc61-2be7-450e-ad20-9d40cd9aca2f"
BIN = Path(__file__).resolve().parents[1] / "bin"
sys.path.insert(0, str(BIN))

import ade_find_tab as finder


@pytest.fixture
def inventory(monkeypatch, tmp_path):
    mirror = tmp_path / "mirror.jsonl"
    monkeypatch.setenv("ADE_NAME_HISTORY_FILE", str(mirror))
    monkeypatch.delenv("ADE_COORD_CONFIG", raising=False)
    monkeypatch.setenv("ADE_COORD_ENROLLMENT_MARKER", str(tmp_path / "unconfigured"))
    monkeypatch.delenv("PASEO_HOST", raising=False)
    agents = [
        {"id": AGENT, "workspaceId": "wks_a", "title": "Lead\x1b\u202e tab", "cwd": "/repo\r",
         "nameHistory": ["First tab", {"name": "Second tab"}, {"title": "Third tab"}, {}]},
        {"agentId": AGENT, "serverId": "srv_b", "workspaceId": "wks_a", "name": "Second host"},
        {"id": OTHER, "workspaceId": "wks_b", "name": "Archived tab", "archivedAt": "stamp"},
    ]
    windows = [
        {"id": "wks_a", "title": "Current window", "nameHistory": [{"title": "Old window"}]},
        {"workspaceId": "wks_a", "serverId": "srv_b", "name": "Remote window"},
    ]
    monkeypatch.setattr(finder, "snapshots", lambda *args: ("srv_a", agents, windows))
    return mirror


@pytest.mark.parametrize(("query", "server", "name", "source"), [
    ("LEAD TA", "srv_a", "Lead tab", "current"),
    ("current WINDOW", "srv_a", "Current window", "current"),
    ("FIRST tab", "srv_a", "First tab", "nameHistory"),
    ("Second TAB", "srv_a", "Second tab", "nameHistory"),
    ("third tab", "srv_a", "Third tab", "nameHistory"),
    ("OLD WINDOW", "srv_a", "Old window", "nameHistory"),
    ("Remote window", "srv_b", "Remote window", "current"),
])
def test_current_and_previous_names(inventory, capsys, query, server, name, source):
    assert finder.main([query, "--json", "--server", server]) == 0
    [match] = json.loads(capsys.readouterr().out)
    assert match["agentId"] == AGENT
    assert match["workspaceId"] == "wks_a"
    assert match["serverId"] == server
    assert match["matchedName"] == name and match["matchedIn"] == source
    assert match["archived"] is False
    if server == "srv_a":
        assert match["currentTitle"] == "Lead tab"
        assert match["cwd"] == "/repo"


def test_mirror_is_server_scoped_and_aliases_come_from_registry(inventory, monkeypatch, tmp_path, capsys):
    mirror = inventory
    mirror.write_text("\n".join([
        "unparseable",
        json.dumps({"serverId": "srv_c", "agentId": AGENT, "name": "Original tab"}),
        json.dumps({"serverId": "srv_b", "agentId": AGENT, "name": "Original\u2066 tab"}),
    ]))
    config = tmp_path / "config.json"
    generation = tmp_path / "generation.json"
    generation.write_text(json.dumps({"generation": "g1", "reconciled": True}))
    config.write_text(json.dumps({"generation": "g1", "generation_manifest": str(generation),
                                  "state_dir": str(tmp_path), "aliases": {}}))
    (tmp_path / "enrolled_registry.json").write_text(json.dumps({
        "version": 1, "generation": "g1", "aliases": {AGENT: "project_lead"},
    }))
    marker = tmp_path / "enrollment.json"
    marker.write_text(json.dumps({"config": str(config)}))
    monkeypatch.setenv("ADE_COORD_ENROLLMENT_MARKER", str(marker))
    assert finder.main(["original tab", "--exact", "--json"]) == 0
    [row] = json.loads(capsys.readouterr().out)
    assert row["serverId"] == "srv_b" and row["matchedIn"] == "mirror"
    assert row["matchedName"] == "Original tab"
    assert row["roleId"] == "project_lead" and row["alias"] == f"ade.v1.alias.{AGENT}"


def test_archived_exact_and_empty_results(inventory, capsys):
    assert finder.main(["archived", "--json"]) == 1
    assert json.loads(capsys.readouterr().out) == []
    assert finder.main(["archived", "--archived", "--exact"]) == 1
    assert finder.main(["Archived TAB", "--archived", "--exact", "--json"]) == 0
    [row] = json.loads(capsys.readouterr().out)
    assert row["archived"] is True
    with pytest.raises(SystemExit) as error:
        finder.main(["\x1b\u202e"])
    assert error.value.code == 2


def test_mirror_rejects_large_files_symlinks_and_fifos(inventory, tmp_path, monkeypatch):
    inventory.write_bytes(b" " * (finder.MIRROR_LIMIT + 1))
    assert finder.read_mirror() == {}
    link = tmp_path / "link"
    link.symlink_to(inventory)
    monkeypatch.setenv("ADE_NAME_HISTORY_FILE", str(link))
    assert finder.read_mirror() == {}
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    monkeypatch.setenv("ADE_NAME_HISTORY_FILE", str(fifo))
    assert finder.read_mirror() == {}


def test_0181_websocket_snapshots_with_no_history(monkeypatch, tmp_path, capsys):
    class Connection:
        server_info = {"serverId": "srv_old"}

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return None

        def fetch_agents(self, **filters):
            assert filters == {"include_background": True, "include_archived": False}
            return [{"id": AGENT, "title": "Old version", "workspaceId": "wks_old"}]

        def fetch_workspaces(self, **filters):
            assert filters == {"include_background": True}
            return [{"id": "wks_old", "title": "Old window"}]

    class Client:
        def __init__(self, *, url):
            assert url == "http://127.0.0.1:7263"

        def _ws(self):
            return Connection()

    monkeypatch.setattr(finder.paseo, "PaseoClient", Client)
    monkeypatch.delenv("ADE_COORD_CONFIG", raising=False)
    monkeypatch.setenv("ADE_COORD_ENROLLMENT_MARKER", str(tmp_path / "absent"))
    monkeypatch.setenv("ADE_NAME_HISTORY_FILE", str(tmp_path / "absent"))
    assert finder.main(["old window", "--server", "srv_old", "--host", "127.0.0.1:7263", "--json"]) == 0
    [row] = json.loads(capsys.readouterr().out)
    assert row["matchedIn"] == "current" and row["currentTitle"] == "Old version"
    assert row["roleId"] is None and row["alias"] is None


def test_cli_launcher_is_executable_and_usage_exit_is_2():
    result = subprocess.run([str(BIN / "ade-find-tab")], capture_output=True, text=True, check=False)
    assert result.returncode == 2, result.stderr
    assert "query" in result.stderr


def test_explicit_remote_host_reads_build9_inspect_history(monkeypatch, tmp_path, capsys):
    monkeypatch.delenv("ADE_COORD_CONFIG", raising=False)
    monkeypatch.setenv("ADE_COORD_ENROLLMENT_MARKER", str(tmp_path / "absent"))
    monkeypatch.setenv("ADE_NAME_HISTORY_FILE", str(tmp_path / "absent"))
    entries = {
        ("status",): {"serverId": "srv_remote"},
        ("ls", "-g", "--background"): [{"id": OTHER, "name": "Live remote", "workspaceId": "wks_remote"}],
        ("ls", "-g", "--background", "-a"): [{"id": AGENT, "name": "New name", "workspaceId": "wks_remote"}],
        ("workspace", "ls", "--background"): [{"workspaceId": "wks_remote", "name": "New window"}],
        ("agent", "inspect", "--", OTHER): {"Id": OTHER, "NameHistory": [], "Archived": False},
        ("agent", "inspect", "--", AGENT): {"Id": AGENT, "NameHistory": [{"name": "Old remote title"}],
                                           "Archived": True},
    }
    host = "remote.example:7263"
    seen = []

    def run(argv, **kwargs):
        assert argv[:3] == ["paseo", f"--host={host}", "--json"]
        seen.append(tuple(argv[3:]))
        return subprocess.CompletedProcess(argv, 0, json.dumps(entries[tuple(argv[3:])]), "")

    monkeypatch.setattr(finder.subprocess, "run", run)
    # Without --archived: never pass -a, never inspect archived agents.
    assert finder.main(["live remote", "--host", host, "--server", "srv_remote", "--json"]) == 0
    [live_row] = json.loads(capsys.readouterr().out)
    assert live_row["agentId"] == OTHER and live_row["archived"] is False
    assert ("ls", "-g", "--background") in seen
    assert ("ls", "-g", "--background", "-a") not in seen
    assert ("agent", "inspect", "--", AGENT) not in seen

    # With --archived: pass -a and inspect archived agent history.
    assert finder.main(["old remote", "--host", host, "--server", "srv_remote", "--archived", "--json"]) == 0
    [row] = json.loads(capsys.readouterr().out)
    assert row["matchedIn"] == "nameHistory" and row["archived"] is True


def test_fetch_workspaces_follows_next_cursor_and_rejects_loops():
    class FakeConn(finder.paseo.WsClient):
        def __init__(self, responses):
            self._responses = list(responses)
            self.requests = []

        def rpc(self, req, *, expected_type, timeout=None):
            assert expected_type == "fetch_workspaces_response"
            self.requests.append(req)
            return self._responses.pop(0), None

    conn = FakeConn([
        {"entries": [{"id": "wks_1", "title": "First"}], "pageInfo": {"nextCursor": "cur_2"}},
        {"entries": [{"workspace": {"id": "wks_2", "title": "Second"}}], "pageInfo": {"nextCursor": None}},
    ])
    got = conn.fetch_workspaces(include_background=True)
    assert [w["id"] for w in got] == ["wks_1", "wks_2"]
    assert "page" not in conn.requests[0]
    assert conn.requests[1]["page"] == {"cursor": "cur_2"}

    looping = FakeConn([
        {"entries": [{"id": "wks_1"}], "pageInfo": {"nextCursor": "dup"}},
        {"entries": [{"id": "wks_2"}], "pageInfo": {"nextCursor": "dup"}},
    ])
    with pytest.raises(finder.paseo.DaemonError, match="cursor loop"):
        looping.fetch_workspaces()


def test_read_bounded_rejects_symlink_fifo_oversized_and_negative_limit(tmp_path, monkeypatch):
    regular = tmp_path / "data.json"
    regular.write_bytes(b"hello")
    assert finder.read_bounded(regular, 5) == b"hello"
    assert finder.read_bounded(regular, 4) == b""
    assert finder.read_bounded(regular, -1) == b""

    link = tmp_path / "link.json"
    link.symlink_to(regular)
    assert finder.read_bounded(link, 100) == b""

    fifo = tmp_path / "pipe.json"
    os.mkfifo(fifo)
    assert finder.read_bounded(fifo, 100) == b""

    real_close = finder.os.close

    def flaky_close(fd):
        real_close(fd)
        raise OSError("close failed")

    monkeypatch.setattr(finder.os, "close", flaky_close)
    assert finder.read_bounded(regular, 10) == b"hello"


@pytest.mark.parametrize("payload", [
    b'{"a": 1, "a": 2}',
    b'{"a": NaN}',
    b'{"a": Infinity}',
    b'{"a": -Infinity}',
    b'{"a": 1e999}',
    b'{"a": -1e999}',
    b'{"a": {"b": 1, "b": 2}}',
    b"\xff\xfe",
    b"[1, 2]",
])
def test_parse_rejects_duplicate_nonfinite_and_invalid_json(payload):
    assert finder.parse(payload) == {}


def test_parse_handles_recursion_error_and_non_bytes(monkeypatch):
    assert finder.parse(None) == {}  # type: ignore[arg-type]

    def boom(*args, **kwargs):
        raise RecursionError("too deep")

    monkeypatch.setattr(finder.json, "loads", boom)
    assert finder.parse(b"{}") == {}


@pytest.mark.parametrize("home_value", [None, "", "   ", "/bad\nhome", "/bad\x1bhome", "relative/home"])
def test_default_state_helpers_guard_home_env(monkeypatch, home_value):
    monkeypatch.delenv("ADE_NAME_HISTORY_FILE", raising=False)
    monkeypatch.delenv("ADE_COORD_ENROLLMENT_MARKER", raising=False)
    monkeypatch.delenv("ADE_COORD_CONFIG", raising=False)
    if home_value is None:
        monkeypatch.delenv("HOME", raising=False)
    else:
        monkeypatch.setenv("HOME", home_value)
    assert finder.read_mirror() == {}
    assert finder.read_aliases() == {}


def test_env_path_helpers_reject_blank_and_ctrl(monkeypatch):
    monkeypatch.setenv("ADE_NAME_HISTORY_FILE", "   ")
    assert finder.read_mirror() == {}
    monkeypatch.setenv("ADE_NAME_HISTORY_FILE", "mirror\x1b.jsonl")
    assert finder.read_mirror() == {}
    monkeypatch.setenv("ADE_COORD_CONFIG", "   ")
    assert finder.read_aliases() == {}
    monkeypatch.setenv("ADE_COORD_CONFIG", "cfg\n.json")
    assert finder.read_aliases() == {}
    assert finder._safe_path("mirror\x00.jsonl") is None


def test_coordination_identity_guards_types():
    assert finder.coordination_identity(None, {AGENT: "lead"}) == (None, None)  # type: ignore[arg-type]
    assert finder.coordination_identity(123, {AGENT: "lead"}) == (None, None)  # type: ignore[arg-type]
    assert finder.coordination_identity("not-a-uuid", {AGENT: "lead"}) == (None, None)
    assert finder.coordination_identity(AGENT, ["not-a-dict"]) == (None, None)  # type: ignore[arg-type]
    assert finder.coordination_identity(AGENT, {AGENT: "lead"}) == ("lead", f"ade.v1.alias.{AGENT}")


@pytest.mark.parametrize("bad_host", ["", "-flag", "--exec=x", "bad host", "bad\thost", "bad\nhost", "h\x1b", "h\x85", 42])
def test_cli_json_rejects_invalid_host(monkeypatch, bad_host):
    called = False

    def fail_run(*args, **kwargs):
        nonlocal called
        called = True
        raise AssertionError("subprocess.run must not be called")

    monkeypatch.setattr(finder.subprocess, "run", fail_run)
    with pytest.raises(finder.paseo.DaemonError, match="invalid Paseo host"):
        finder.cli_json(bad_host, "status")  # type: ignore[arg-type]
    assert not called


def test_cli_json_subprocess_options_and_error_guards(monkeypatch):
    seen_kwargs = {}

    def ok_run(argv, **kwargs):
        seen_kwargs.update(kwargs)
        return subprocess.CompletedProcess(argv, 0, '{"serverId": "srv_ok"}', "")

    monkeypatch.setattr(finder.subprocess, "run", ok_run)
    assert finder.cli_json("remote.example:7263", "status") == {"serverId": "srv_ok"}
    assert seen_kwargs["stdin"] is subprocess.DEVNULL
    assert seen_kwargs["encoding"] == "utf-8"
    assert seen_kwargs["errors"] == "replace"
    assert seen_kwargs["check"] is False

    for bad_rc in (False, True, 1, None):
        monkeypatch.setattr(
            finder.subprocess,
            "run",
            lambda argv, rc=bad_rc, **kwargs: subprocess.CompletedProcess(argv, rc, "{}", ""),
        )
        with pytest.raises(finder.paseo.DaemonError, match="exited"):
            finder.cli_json("remote.example:7263", "status")

    for exc in (OSError("missing binary"), OverflowError("bad timeout"), subprocess.TimeoutExpired("paseo", 15)):
        def raise_exc(*args, error=exc, **kwargs):
            raise error

        monkeypatch.setattr(finder.subprocess, "run", raise_exc)
        with pytest.raises(finder.paseo.DaemonError):
            finder.cli_json("remote.example:7263", "status")

    monkeypatch.setattr(finder, "_MAX_CLI_JSON_BYTES", 10)
    for oversized in ('{"a":"éé"}', "x" * 11):
        monkeypatch.setattr(
            finder.subprocess,
            "run",
            lambda argv, out=oversized, **kwargs: subprocess.CompletedProcess(argv, 0, out, ""),
        )
        with pytest.raises(finder.paseo.DaemonError, match="size limit"):
            finder.cli_json("remote.example:7263", "status")


@pytest.mark.parametrize("bad_stdout", [
    "not json",
    '{"a": 1, "a": 2}',
    '{"a": NaN}',
    '{"a": Infinity}',
    '{"a": 1e999}',
])
def test_cli_json_rejects_bad_nonfinite_and_duplicate_json(monkeypatch, bad_stdout):
    monkeypatch.setattr(
        finder.subprocess,
        "run",
        lambda argv, **kwargs: subprocess.CompletedProcess(argv, 0, bad_stdout, ""),
    )
    with pytest.raises(finder.paseo.DaemonError, match="invalid JSON"):
        finder.cli_json("remote.example:7263", "status")


@pytest.mark.parametrize("flag_args", [
    ["--host", ""],
    ["--host", "   "],
    ["--host", "bad host"],
    ["--host", "bad\x1bhost"],
    ["--server", ""],
    ["--server", "   "],
    ["--server", "bad server"],
    ["--server", "bad\nserver"],
])
def test_main_rejects_invalid_explicit_host_and_server(inventory, flag_args):
    with pytest.raises(SystemExit) as error:
        finder.main(["lead", *flag_args])
    assert error.value.code == 2


def test_main_json_allow_nan_false_and_tsv_sanitization_and_sigint(inventory, monkeypatch, capsys):
    captured = {}
    real_dumps = finder.json.dumps

    def spy_dumps(obj, **kwargs):
        captured.update(kwargs)
        return real_dumps(obj, **kwargs)

    monkeypatch.setattr(finder.json, "dumps", spy_dumps)
    assert finder.main(["lead", "--json"]) == 0
    assert captured["allow_nan"] is False
    capsys.readouterr()

    monkeypatch.setattr(
        finder,
        "matches",
        lambda *args, **kwargs: [{"agentId": "bad\tid\n\x1b\u202e", "roleId": None, "archived": False}],
    )
    assert finder.main(["lead"]) == 0
    assert capsys.readouterr().out == "badid\t-\tFalse\n"

    monkeypatch.setattr(
        finder,
        "matches",
        lambda *args, **kwargs: [{"score": float("nan")}],
    )
    assert finder.main(["lead", "--json"]) == 1
    assert "ade-find-tab:" in capsys.readouterr().err

    def interrupt(*args, **kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(finder, "snapshots", interrupt)
    assert finder.main(["lead"]) == 130


@pytest.mark.parametrize("bad_args", [
    ("agent", "inspect", "--", "bad\x00id"),
    ("status", 123),
    (None,),
    (b"status",),
])
def test_cli_json_rejects_nul_and_non_str_args(monkeypatch, bad_args):
    called = False

    def fail_run(*args, **kwargs):
        nonlocal called
        called = True
        raise AssertionError("subprocess.run must not be called")

    monkeypatch.setattr(finder.subprocess, "run", fail_run)
    with pytest.raises(finder.paseo.DaemonError, match="invalid Paseo argument"):
        finder.cli_json("remote.example:7263", *bad_args)
    assert not called


def test_cli_json_wraps_subprocess_value_error(monkeypatch):
    def raise_value_error(*args, **kwargs):
        raise ValueError("embedded\x1b null byte")

    monkeypatch.setattr(finder.subprocess, "run", raise_value_error)
    with pytest.raises(finder.paseo.DaemonError, match="failed:") as exc_info:
        finder.cli_json("remote.example:7263", "status")
    assert "\x1b" not in str(exc_info.value)


def test_remote_snapshots_rejects_nul_agent_id(monkeypatch):
    def fake_run(argv, **kwargs):
        sub = tuple(argv[3:])
        if sub == ("status",):
            return subprocess.CompletedProcess(argv, 0, json.dumps({"serverId": "srv_remote"}), "")
        if sub == ("ls", "-g", "--background"):
            return subprocess.CompletedProcess(argv, 0, json.dumps([{"id": "bad\x00id"}]), "")
        if sub == ("workspace", "ls", "--background"):
            return subprocess.CompletedProcess(argv, 0, "[]", "")
        raise AssertionError(f"unexpected subprocess call: {argv}")

    monkeypatch.setattr(finder.subprocess, "run", fake_run)
    with pytest.raises(finder.paseo.DaemonError, match="invalid Paseo argument"):
        finder.remote_snapshots("remote.example:7263", include_archived=False)


def test_cli_json_sanitizes_non_int_returncode(monkeypatch):
    monkeypatch.setattr(
        finder.subprocess,
        "run",
        lambda argv, **kwargs: subprocess.CompletedProcess(argv, "\x1b[31m1\u202e", "{}", ""),
    )
    with pytest.raises(finder.paseo.DaemonError, match="exited") as exc_info:
        finder.cli_json("remote.example:7263", "status")
    message = str(exc_info.value)
    assert "\x1b" not in message
    assert "\u202e" not in message
    assert "[31m1" in message


@pytest.mark.parametrize("ch", ["\u202e", "\u2028", "\u2029"])
def test_has_ctrl_and_cli_json_reject_unicode_bidi_and_separators(monkeypatch, ch):
    assert finder._has_ctrl(f"a{ch}b") is True
    called = False

    def fail_run(*args, **kwargs):
        nonlocal called
        called = True
        raise AssertionError("subprocess.run must not be called")

    monkeypatch.setattr(finder.subprocess, "run", fail_run)
    with pytest.raises(finder.paseo.DaemonError, match="invalid Paseo host"):
        finder.cli_json(f"foo{ch}bar", "status")
    assert not called


@pytest.mark.parametrize("home_value", [" /virtual/home", "/virtual/home ", " /virtual/home "])
def test_safe_home_rejects_outer_whitespace(monkeypatch, home_value):
    monkeypatch.setenv("HOME", home_value)
    assert finder._safe_home() is None


def test_read_bounded_rejects_bool_limit_and_invalid_path_type(tmp_path):
    one_byte = tmp_path / "one.bin"
    one_byte.write_bytes(b"x")
    assert finder.read_bounded(one_byte, 1) == b"x"
    assert finder.read_bounded(one_byte, True) == b""
    assert finder.read_bounded(one_byte, False) == b""
    assert finder.read_bounded(None, 10) == b""  # type: ignore[arg-type]
