"""Test the pin sweep entry point without starting a daemon or replacing PATH."""
from __future__ import annotations

from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader
from pathlib import Path
import subprocess
import sys

import pytest

BIN = Path(__file__).resolve().parents[1] / "bin"
SCRIPT = BIN / "ade-pin-workspaces"


@pytest.fixture
def pin(monkeypatch, tmp_path):
    monkeypatch.delenv("ADE_PASEO_PIN_BACKEND", raising=False)
    monkeypatch.delenv("ADE_PASEO_TRANSPORT", raising=False)
    monkeypatch.delenv("ADE_PASEO_URL", raising=False)
    monkeypatch.delenv("PASEO_HOST", raising=False)
    monkeypatch.delenv("PASEO_HOME", raising=False)
    monkeypatch.setenv("ADE_LEAD_PINS_STATE", str(tmp_path / "lead-pins.json"))
    monkeypatch.syspath_prepend(str(BIN))
    loader = SourceFileLoader("_ade_pin_workspaces_test", str(SCRIPT))
    module = module_from_spec(spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


@pytest.fixture
def client(pin, monkeypatch):
    class Client:
        calls = []
        failures = set()

        def list_workspaces(self, *, include_pin_state):
            assert include_pin_state is True
            return [
                {"id": "lead", "title": "LEAD ade", "name": "WORKER overridden"},
                {"id": "custom", "title": None, "name": "custom window"},
                {"id": "bad-name", "name": 123},
                {"id": "pinned", "title": "OTHER ade", "pinnedAt": "stamp"},
                {"id": "worker", "title": "WORKER ade"},
                {"id": "workers", "name": "WORKERS ade"},
                {"id": "retired", "title": "RETIRED ade"},
                {"id": "watch", "title": "WATCH all"},
                {"id": "archiving", "archivingAt": "stamp"},
                {"id": "archived", "archivedAt": "stamp"},
                {"id": "background", "background": True},
            ]

        def set_workspace_pinned(self, workspace_id, pinned=True):
            self.calls.append(workspace_id)
            if workspace_id in self.failures:
                raise pin.pc.DaemonError("denied")

    instance = Client()
    monkeypatch.setattr(pin.pc, "PaseoClient", lambda: instance)
    instance.real_pin_cli = pin.pin_cli
    monkeypatch.setattr(pin, "pin_cli", instance.set_workspace_pinned)
    monkeypatch.setattr(pin, "pin_legacy", lambda _: pytest.fail("unexpected legacy process"))
    return instance


def test_check_and_apply(pin, client, capsys):
    assert pin.main(["pin", "--check"]) == 0
    assert client.calls == []
    assert capsys.readouterr().out.splitlines() == [
        "would-pin lead  LEAD ade",
        "would-pin custom  custom window",
        "would-pin bad-name  ",
        "already-pinned pinned  OTHER ade",
        "would-pin worker  WORKER ade",
        "would-pin workers  WORKERS ade",
        "would-pin retired  RETIRED ade",
        "would-pin watch  WATCH all",
        "7/8 window(s) to pin",
    ]
    assert pin.main(["pin"]) == 0
    assert client.calls == ["lead", "custom", "bad-name", "worker", "workers", "retired", "watch"]
    assert capsys.readouterr().out.endswith("pinned 7/7 window(s)\n")


def test_pin_failure_keeps_sweeping(pin, client, capsys):
    client.failures.add("lead")
    assert pin.main(["pin"]) == 1
    assert client.calls == ["lead", "custom", "bad-name", "worker", "workers", "retired", "watch"]
    out, err = capsys.readouterr()
    assert out.endswith("pinned 6/7 window(s)\n")
    assert err == "pin failed lead: denied\n"


def test_daemon_failure_never_falls_back(pin, client, monkeypatch, capsys):
    def unavailable(**kwargs):
        raise pin.pc.DaemonError("unavailable")

    monkeypatch.setattr(client, "list_workspaces", unavailable)
    assert pin.main(["pin"]) == 1
    assert client.calls == []
    assert "unavailable" in capsys.readouterr().err


def test_explicit_cli_preserves_helper_argv_and_exit(pin, monkeypatch, tmp_path):
    helper = tmp_path / "helper"
    helper.write_text("#!/bin/sh\nexit 0\n")
    helper.chmod(0o700)
    monkeypatch.setenv("ADE_PASEO_TRANSPORT", "cli")
    monkeypatch.setenv("PASEO_SET_MODEL_HELPER", str(helper))
    monkeypatch.setenv("PASEO_SET_MODEL_CLI_DIST", str(tmp_path))

    def run(argv, *, env, check):
        assert argv == [str(helper), "--disable-warning=DEP0040",
                        str(BIN / "ade-pin-workspaces.mjs"), "pin", "--check"]
        assert env["ELECTRON_RUN_AS_NODE"] == "1"
        assert env["PASEO_SET_MODEL_CLI_DIST"] == str(tmp_path)
        assert check is False
        return subprocess.CompletedProcess(argv, 1)

    monkeypatch.setattr(pin.subprocess, "run", run)
    assert pin.main(["pin", "--check"]) == 1
    helper.unlink()
    assert pin.main(["pin"]) == 69


def test_explicit_url_takes_precedence_over_cli(pin, client, monkeypatch):
    monkeypatch.setenv("ADE_PASEO_TRANSPORT", "cli")
    monkeypatch.setenv("ADE_PASEO_URL", "ws://127.0.0.1:7263/ws")
    assert pin.main(["pin", "--check"]) == 0
    assert client.calls == []


def test_isolated_entry_point_through_symlink(tmp_path):
    script = tmp_path / "ade-pin-workspaces"
    script.symlink_to(SCRIPT)
    result = subprocess.run([sys.executable, "-I", str(script), "--help"], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert "ade-pin-workspaces pin [--check]" in result.stdout
    result = subprocess.run([sys.executable, "-I", str(script), "pin", "--bad"], capture_output=True, text=True)
    assert result.returncode == 2, result.stderr


@pytest.mark.parametrize("host, url", [
    ("localhost:8888", "http://localhost:8888"),
    ("ws://127.0.0.1:8888/ws", "ws://127.0.0.1:8888/ws"),
    ("/tmp/paseo.sock", "unix:///tmp/paseo.sock"),
])
def test_explicit_local_host(pin, client, monkeypatch, host, url):
    monkeypatch.setenv("PASEO_HOST", host)

    def connect(*, url: str):
        assert url == expected_url
        return client

    expected_url = url
    monkeypatch.setattr(pin.pc, "PaseoClient", connect)
    assert pin.main(["pin", "--check"]) == 0
    assert client.calls == []


@pytest.mark.parametrize("host, home, error", [
    ("example.com:8888", "", "must specify a local endpoint"),
    ("127.0.0.1:8888", "/tmp/paseo-home", "PASEO_HOME and PASEO_HOST are both set"),
    ("http://[invalid", "", "must specify a local endpoint"),
])
def test_unsupported_host_never_pins_default(pin, client, monkeypatch, capsys, host, home, error):
    monkeypatch.setenv("PASEO_HOST", host)
    if home:
        monkeypatch.setenv("PASEO_HOME", home)
    monkeypatch.setattr(pin.pc, "PaseoClient", lambda **kwargs: pytest.fail("unexpected daemon lookup"))
    assert pin.main(["pin"]) == 1
    assert error in capsys.readouterr().err


def test_human_renamed_windows_use_structured_registry_metadata(pin, monkeypatch, tmp_path, capsys):
    lead_id = "8cd86203-d33b-49db-abde-9baba52bcf61"
    state_dir = tmp_path / "wr-state"
    state_dir.mkdir()
    pin.wsn.write_window_registry(
        state_dir / f"{lead_id}.windows.json",
        {"wks_w1", "wks_o1"},
        {
            "wks_w1": {"windowId": "wks_w1", "box": "WORKER", "repo": "djbclark-ade", "lead": lead_id},
            "wks_o1": {"windowId": "wks_o1", "box": "OTHER", "repo": "djbclark-ade", "lead": lead_id},
        },
    )
    monkeypatch.setenv("ADE_WORKER_RUN_STATE", str(state_dir))

    class Client:
        calls = []

        def list_workspaces(self, *, include_pin_state):
            return [
                {"id": "wks_w1", "title": "Daniel debugging Venice"},
                {"id": "wks_o1", "title": "WORKER notes for Daniel"},
                {"id": "wks_l1", "title": "My custom lead window"},
            ]

        def set_workspace_pinned(self, workspace_id, pinned=True):
            self.calls.append(workspace_id)

    inst = Client()
    monkeypatch.setattr(pin.pc, "PaseoClient", lambda: inst)
    monkeypatch.setattr(pin, "pin_cli", inst.set_workspace_pinned)
    assert pin.main(["pin"]) == 0
    # wks_w1 is structurally WORKER so skipped despite custom human title; wks_o1 is structurally OTHER so pinned despite `WORKER ` title.
    assert inst.calls == ["wks_o1", "wks_l1"]


def test_node_and_python_registry_validation_aligned(pin, tmp_path):
    """P2 Round 2: bin/ade-pin-workspaces.mjs matches bin/ade_ws_names.py on UUID filenames,
    windows-membership checks, invalid box/null entries rejection, symlinks, and FIFOs."""
    import json
    import os
    import shutil

    node = shutil.which("node")
    if not node:
        pytest.skip("node not available")
    state_dir = tmp_path / "wr-state"
    state_dir.mkdir()
    lead_ok = "8cd86203-d33b-49db-abde-9baba52bcf61"
    lead_bad_box = "11111111-2222-3333-4444-555555555555"
    lead_orphan = "22222222-2222-3333-4444-555555555555"
    lead_null = "33333333-2222-3333-4444-555555555555"
    lead_sym = "44444444-2222-3333-4444-555555555555"
    lead_fifo = "55555555-2222-3333-4444-555555555555"

    # Valid UUID registry
    pin.wsn.write_window_registry(
        state_dir / f"{lead_ok}.windows.json",
        {"wks_w1", "wks_o1"},
        {
            "wks_w1": {"windowId": "wks_w1", "box": "WORKER"},
            "wks_o1": {"windowId": "wks_o1", "box": "OTHER"},
        },
    )
    # Non-UUID filename must be skipped by both Python and Node
    (state_dir / "not-a-uuid.windows.json").write_text(
        json.dumps({"windows": ["wks_nonuuid"], "entries": {"wks_nonuuid": {"windowId": "wks_nonuuid", "box": "WORKER"}}}),
        encoding="utf-8",
    )
    # Invalid explicit box must reject the file
    (state_dir / f"{lead_bad_box}.windows.json").write_text(
        json.dumps({"windows": ["wks_badbox"], "entries": {"wks_badbox": {"windowId": "wks_badbox", "box": "GARBAGE"}}}),
        encoding="utf-8",
    )
    # Orphan entry absent from windows list must reject the file
    (state_dir / f"{lead_orphan}.windows.json").write_text(
        json.dumps({"windows": ["wks_present"], "entries": {"wks_orphan": {"windowId": "wks_orphan", "box": "WORKER"}}}),
        encoding="utf-8",
    )
    # Explicit null entries must reject the file
    (state_dir / f"{lead_null}.windows.json").write_text(
        json.dumps({"windows": ["wks_null"], "entries": None}),
        encoding="utf-8",
    )
    # Symlink registry must be rejected (not followed)
    target = tmp_path / "outside.json"
    target.write_text(
        json.dumps({"windows": ["wks_sym"], "entries": {"wks_sym": {"windowId": "wks_sym", "box": "WORKER"}}}),
        encoding="utf-8",
    )
    (state_dir / f"{lead_sym}.windows.json").symlink_to(target)
    # FIFO must not hang and must be skipped
    os.mkfifo(state_dir / f"{lead_fifo}.windows.json")
    # Malformed UTF-8 bytes must be rejected fatally by BOTH Python and Node
    lead_utf8 = "66666666-2222-3333-4444-555555555555"
    (state_dir / f"{lead_utf8}.windows.json").write_bytes(
        b'{"windows":["wks_badutf8"],"entries":{"wks_badutf8":{"windowId":"wks_badutf8","box":"WORKER","work":"\xff"}}}'
    )
    # Trailing-newline IDs must be rejected by BOTH Python and Node
    lead_nl_wks = "77777777-2222-3333-4444-555555555555"
    (state_dir / f"{lead_nl_wks}.windows.json").write_text(
        json.dumps({"windows": ["wks_nl\n"], "entries": {"wks_nl\n": {"windowId": "wks_nl\n", "box": "WORKER"}}}),
        encoding="utf-8",
    )
    lead_nl_lead = "88888888-2222-3333-4444-555555555555"
    (state_dir / f"{lead_nl_lead}.windows.json").write_text(
        json.dumps({
            "windows": ["wks_nllead"],
            "entries": {"wks_nllead": {"windowId": "wks_nllead", "box": "WORKER", "lead": f"{lead_ok}\n"}},
        }),
        encoding="utf-8",
    )

    # Python side
    py_reg = pin.wsn.all_registered_windows(state_dir)
    assert set(py_reg) == {"wks_w1", "wks_o1"}

    # Node side via mock CLI dist (no daemon, no PATH mutation)
    dist = tmp_path / "dist"
    (dist / "utils").mkdir(parents=True)
    pinned_log = tmp_path / "pinned.json"
    (dist / "utils" / "daemon-target.js").write_text("export function selectDaemonTarget() { return {}; }\n", encoding="utf-8")
    (dist / "utils" / "client.js").write_text(
        "import { writeFileSync } from 'node:fs';\n"
        f"const pinned = [];\n"
        "export async function connectToDaemon() {\n"
        "  return {\n"
        "    async fetchWorkspaces() {\n"
        "      return { entries: [\n"
        "        { id: 'wks_w1', title: 'Daniel debugging Venice' },\n"
        "        { id: 'wks_o1', title: 'WORKER notes' },\n"
        "        { id: 'wks_nonuuid', title: 'WORKER notes' },\n"
        "        { id: 'wks_orphan', title: 'Custom orphan' },\n"
        "        { id: 'wks_sym', title: 'RETIRED still live' },\n"
        "        { id: 'wks_watch', title: 'WATCH all' },\n"
        "        { id: 'wks_archived', title: 'WATCH all', archivedAt: 'stamp' },\n"
        "        { id: 'wks_badutf8', title: 'Custom bad utf8' },\n"
        "        { id: 'wks_nl\\n', title: 'Custom nl wks' },\n"
        "        { id: 'wks_nllead', title: 'Custom nl lead' },\n"
        "      ] };\n"
        "    },\n"
        "    async setWorkspacePinned(id) { pinned.push(id); },\n"
        f"    async close() {{ writeFileSync({str(pinned_log)!r}, JSON.stringify(pinned)); }},\n"
        "  };\n"
        "}\n",
        encoding="utf-8",
    )
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(tmp_path),
        "PASEO_SET_MODEL_CLI_DIST": str(dist),
        "ADE_WORKER_RUN_STATE": str(state_dir),
    }
    res = subprocess.run([node, str(BIN / "ade-pin-workspaces.mjs"), "pin"], capture_output=True, text=True, env=env, timeout=15)
    assert res.returncode == 0, res.stderr
    # Neither Python nor Node classifies unregistered windows by display title (wks_nonuuid and wks_sym
    # lack valid registry entries / agent records); wks_w1 is excluded via structured WORKER box, while
    # wks_o1 is explicitly OTHER so pinned despite `WORKER ` title.
    assert json.loads(pinned_log.read_text(encoding="utf-8")) == [
        "wks_o1", "wks_nonuuid", "wks_orphan", "wks_sym", "wks_watch", "wks_badutf8", "wks_nl\n", "wks_nllead",
    ]


def test_legacy_id_only_registry_and_parented_worker_windows_never_pinned(pin, monkeypatch, tmp_path):
    """Legacy ID-only `.windows.json` entries (no `box`) and unregistered worker/child agent windows
    (even with custom human titles) must never be pinned by either Python or Node backends; explicit
    OTHER placement/box and display-title-only unregistered windows remain eligible."""
    import json
    import os
    import shutil

    state_dir = tmp_path / "wr-state"
    state_dir.mkdir()
    lead_legacy = "99999999-2222-3333-4444-555555555555"
    (state_dir / f"{lead_legacy}.windows.json").write_text(
        json.dumps({"windows": ["wks_legacy1"]}),
        encoding="utf-8",
    )
    paseo_home = tmp_path / "paseo-home"
    proj_dir = paseo_home / "agents" / "proj1"
    proj_dir.mkdir(parents=True)
    # Unregistered workspace whose only agents are parented children/workers (custom title!)
    (proj_dir / "11111111-1111-4111-8111-111111111111.json").write_text(
        json.dumps({
            "id": "11111111-1111-4111-8111-111111111111",
            "workspaceId": "wks_parented1",
            "archivedAt": "2026-11-30T05:47:22Z",
            "labels": {"paseo.parent-agent-id": lead_legacy},
        }),
        encoding="utf-8",
    )
    # Unregistered workspace with a top-level lead agent (even if titled `WORKER scratch`)
    (proj_dir / "22222222-2222-4222-8222-222222222222.json").write_text(
        json.dumps({
            "id": "22222222-2222-4222-8222-222222222222",
            "workspaceId": "wks_toplead1",
            "labels": {"ade.box": "LEAD"},
        }),
        encoding="utf-8",
    )
    # Unregistered workspace with explicit OTHER box alongside ade.lead (must be pinned!)
    (proj_dir / "33333333-3333-4333-8333-333333333333.json").write_text(
        json.dumps({
            "id": "33333333-3333-4333-8333-333333333333",
            "workspaceId": "wks_otherbox1",
            "labels": {"ade.box": "OTHER", "ade.lead": lead_legacy},
        }),
        encoding="utf-8",
    )
    # Unregistered workspace with explicit ade.placement=other alongside ade.lead (must be pinned!)
    (proj_dir / "44444444-4444-4444-8444-444444444444.json").write_text(
        json.dumps({
            "id": "44444444-4444-4444-8444-444444444444",
            "workspaceId": "wks_otherplace1",
            "labels": {"ade.placement": "other", "ade.lead": lead_legacy},
        }),
        encoding="utf-8",
    )
    monkeypatch.setenv("ADE_WORKER_RUN_STATE", str(state_dir))
    monkeypatch.setenv("PASEO_HOME", str(paseo_home))

    entries = [
        {"id": "wks_legacy1", "title": "Custom legacy worker title"},
        {"id": "wks_parented1", "title": "Custom handqa worker title"},
        {"id": "wks_otherbox1", "title": "OTHER interactive pane"},
        {"id": "wks_otherplace1", "title": "OTHER placement pane"},
        {"id": "wks_unreg1", "title": "WORKERS paseo"},
        {"id": "wks_toplead1", "title": "WORKER scratch lead"},
        {"id": "wks_plainlead1", "title": "LEAD ade"},
    ]

    class Client:
        calls = []

        def list_workspaces(self, *, include_pin_state):
            return entries

        def set_workspace_pinned(self, workspace_id, pinned=True):
            self.calls.append(workspace_id)

    inst = Client()
    monkeypatch.setattr(pin.pc, "PaseoClient", lambda: inst)
    monkeypatch.setattr(pin, "pin_cli", inst.set_workspace_pinned)
    assert pin.main(["pin"]) == 0
    assert inst.calls == ["wks_otherbox1", "wks_otherplace1", "wks_unreg1", "wks_toplead1", "wks_plainlead1"]

    node = shutil.which("node")
    if not node:
        return
    dist = tmp_path / "dist"
    (dist / "utils").mkdir(parents=True)
    pinned_log = tmp_path / "pinned-node.json"
    (dist / "utils" / "daemon-target.js").write_text("export function selectDaemonTarget() { return {}; }\n", encoding="utf-8")
    (dist / "utils" / "client.js").write_text(
        "import { writeFileSync } from 'node:fs';\n"
        "const pinned = [];\n"
        "export async function connectToDaemon() {\n"
        "  return {\n"
        f"    async fetchWorkspaces() {{ return {{ entries: {json.dumps(entries)} }}; }},\n"
        "    async setWorkspacePinned(id) { pinned.push(id); },\n"
        f"    async close() {{ writeFileSync({str(pinned_log)!r}, JSON.stringify(pinned)); }},\n"
        "  };\n"
        "}\n",
        encoding="utf-8",
    )
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(tmp_path),
        "PASEO_HOME": str(paseo_home),
        "PASEO_SET_MODEL_CLI_DIST": str(dist),
        "ADE_WORKER_RUN_STATE": str(state_dir),
    }
    res = subprocess.run([node, str(BIN / "ade-pin-workspaces.mjs"), "pin"], capture_output=True, text=True, env=env, timeout=15)
    assert res.returncode == 0, res.stderr
    assert json.loads(pinned_log.read_text(encoding="utf-8")) == [
        "wks_otherbox1", "wks_otherplace1", "wks_unreg1", "wks_toplead1", "wks_plainlead1",
    ]


@pytest.mark.parametrize("failure", [
    "error: unknown command 'pin'",
    "COMPAT(workspacePinning)",
    '{"error":{"code":"DAEMON_UPDATE_REQUIRED","message":"Update the host to pin workspaces."}}',
])
def test_auto_falls_back_to_ws_then_shim_on_incompatible_cli(pin, client, monkeypatch, failure):
    monkeypatch.setattr(pin, "pin_cli", client.real_pin_cli)
    attempts = []

    def run(argv, **kwargs):
        attempts.append(argv)
        return subprocess.CompletedProcess(argv, 1, "", failure)

    monkeypatch.setattr(pin.subprocess, "run", run)
    # First fallback is the already-connected WebSocket daemon client (works on headless Linux without Electron).
    assert pin.main(["pin"]) == 0
    assert attempts == [["paseo", "workspace", "pin", "lead", "--json"]]
    assert client.calls == ["lead", "custom", "bad-name", "worker", "workers", "retired", "watch"]

    # When both native CLI and WebSocket RPC fail on the first target, fall back to the Electron shim.
    attempts.clear()
    client.calls.clear()
    client.failures.add("lead")
    shim = []
    monkeypatch.setattr(pin, "pin_legacy", lambda argv: shim.append(argv) or 0)
    assert pin.main(["pin"]) == 0
    assert attempts == [["paseo", "workspace", "pin", "lead", "--json"]]
    assert shim == [["pin"]]


def test_native_cli_unpins_with_build9_and_dry_run_never_calls_cli(pin, monkeypatch, capsys):
    class Client:
        def list_workspaces(self, **kwargs):
            return [{"id": "wks_lead", "pinnedAt": "stamp"}, {"id": "wks_unpinned"}]

    calls = []

    def run(argv, **kwargs):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, '{"workspaceId":"wks_lead","pinned":false}', "")

    monkeypatch.setattr(pin.pc, "PaseoClient", Client)
    monkeypatch.setattr(pin.subprocess, "run", run)
    assert pin.main(["pin", "--unpin", "--dry-run"]) == 0
    assert "would-unpin wks_lead" in capsys.readouterr().out
    assert not calls
    assert pin.main(["pin", "--unpin"]) == 0
    assert calls == [["paseo", "workspace", "pin", "wks_lead", "--json", "--unpin"]]


def test_native_write_failure_does_not_invoke_shim(pin, monkeypatch, capsys):
    class Client:
        def list_workspaces(self, **kwargs):
            return [{"id": "wks_lead"}]

    monkeypatch.setattr(pin.pc, "PaseoClient", Client)
    monkeypatch.setattr(pin, "pin_legacy", lambda _: pytest.fail("unsafe fallback"))
    monkeypatch.setattr(pin.subprocess, "run", lambda a, **kw: subprocess.CompletedProcess(a, 1, "", "connection lost"))
    assert pin.main(["pin"]) == 1
    assert "connection lost" in capsys.readouterr().err


def test_sync_lead_pins_lead_windows_and_unpins_when_lead_leaves_name(pin, monkeypatch, tmp_path, capsys):
    state_file = tmp_path / "lead-pins.json"
    monkeypatch.setenv("ADE_LEAD_PINS_STATE", str(state_file))
    workspaces = [
        {"id": "wks_lead1", "title": "LEAD ade", "pinnedAt": None},
        {"id": "wks_custom_lead", "title": "My LEAD desk", "pinnedAt": None},
        {"id": "wks_worker", "title": "WORKERS ade", "pinnedAt": None},
        {"id": "wks_manual", "title": "Operator notes", "pinnedAt": "2026-12-20T00:00:00Z"},
        {"id": "wks_watch", "title": "WATCH all", "pinnedAt": "2026-12-20T00:00:00Z"},
    ]
    calls = []

    class Client:
        def list_workspaces(self, *, include_pin_state):
            assert include_pin_state is True
            return [dict(w) for w in workspaces]

        def set_workspace_pinned(self, wid, pinned=True):
            calls.append((wid, pinned))
            for w in workspaces:
                if w["id"] == wid:
                    w["pinnedAt"] = "2026-12-21T00:00:00Z" if pinned else None
            return "2026-12-21T00:00:00Z" if pinned else None

    inst = Client()
    monkeypatch.setattr(pin.pc, "PaseoClient", lambda: inst)
    monkeypatch.setattr(pin, "pin_cli", inst.set_workspace_pinned)

    # Dry-run checks what would be pinned without mutating.
    assert pin.main(["sync-lead", "--dry-run"]) == 0
    out = capsys.readouterr().out
    assert "would-pin wks_lead1" in out and "would-pin wks_custom_lead" in out
    assert calls == []

    # Apply pins both LEAD windows and leaves manual pin / WATCH all alone.
    assert pin.main(["sync-lead"]) == 0
    assert calls == [("wks_lead1", True), ("wks_custom_lead", True)]
    calls.clear()

    # Now LEAD leaves wks_custom_lead's name -> sync-lead unpins it, and `pin` does NOT re-pin it.
    workspaces[1]["title"] = "Old desk notes"
    assert pin.main(["sync-lead"]) == 0
    assert calls == [("wks_custom_lead", False)]
    calls.clear()

    # Running `pin` afterwards respects the unpinned-from-lead tombstone.
    assert pin.main(["pin"]) == 0
    assert ("wks_custom_lead", True) not in calls
    calls.clear()

    # If LEAD returns to the name, sync-lead pins it again.
    workspaces[1]["title"] = "Back to LEAD desk"
    assert pin.main(["sync-lead"]) == 0
    assert calls == [("wks_custom_lead", True)]


def test_sync_lead_all_hosts_reports_unreachable_without_failing(pin, monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("ADE_LEAD_PINS_STATE", str(tmp_path / "lead-pins.json"))
    calls = []

    class FakeConn:
        def __init__(self, rows):
            self._rows = rows

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return False

        def fetch_workspaces(self, *, include_background=False):
            return [dict(r) for r in self._rows]

        def set_workspace_pinned(self, wid, pinned=True):
            calls.append((wid, pinned))
            return "2026-12-21T00:00:00Z" if pinned else None

    class FakeFleet:
        def __init__(self, _client):
            self.local_server = "srv_local"
            self.hosts = {
                "srv_ok": {"label": "bigmac", "status": "online"},
                "srv_down": {"label": "mac", "status": "offline"},
            }

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return False

        def host_name(self, sid):
            return {"srv_local": "vps-hub", "srv_ok": "bigmac", "srv_down": "mac"}.get(sid, sid)

        def connect(self, sid):
            if sid == "srv_local":
                return FakeConn([{"id": "wks_l1", "title": "LEAD local", "pinnedAt": None}])
            if sid == "srv_ok":
                return FakeConn([{"id": "wks_r1", "title": "LEAD remote", "pinnedAt": None}])
            raise pin.pc.DaemonError("unreachable")

    monkeypatch.setattr(pin.pc, "PaseoClient", lambda: object())
    monkeypatch.setattr(pin.fleet, "Fleet", FakeFleet)
    assert pin.main(["sync-lead", "--all-hosts"]) == 0
    assert calls == [("wks_l1", True), ("wks_r1", True)]
    assert "unreachable host mac (srv_down)" in capsys.readouterr().err
