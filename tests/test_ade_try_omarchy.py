"""Unit tests for bin/ade_try_omarchy.py and bin/ade-try-omarchy-status (no live VM launches)."""
from __future__ import annotations

import json
import socket
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "bin"))
import ade_try_omarchy as ato


def _fake_completed(returncode: int = 0, stdout: str = "", stderr: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(args=["fake"], returncode=returncode, stdout=stdout, stderr=stderr)


def test_parse_ps_output_matches_bundled_try_omarchy_runtime_and_handles_spaces():
    launcher_only = (
        "  123 /Applications/Try Omarchy.app/Contents/MacOS/omarchy-vm-helper\n"
        "  456 /bin/bash\n"
        "  457 /Applications/Try Omarchy.app/Contents/\n"
    )
    res = ato.parse_ps_output(launcher_only)
    assert res["launcher_running"] is True
    assert res["vm_running"] is False
    assert res["helper_pids"] == [123]
    assert res["vm_pids"] == []

    # Try Omarchy runs its patched QEMU binary at Contents/Resources/runtime/bin/Try Omarchy.
    with_vm = (
        launcher_only
        + "  789 /Volumes/External Drive/Applications/Try Omarchy.app/Contents/Resources/runtime/bin/Try Omarchy\n"
        + "  999 /opt/homebrew/bin/qemu-system-aarch64\n"
    )
    res2 = ato.parse_ps_output(with_vm)
    assert res2["vm_running"] is True
    assert res2["vm_pids"] == [789]
    assert res2["helper_pids"] == [123]


def test_inspect_settings_reads_upstream_try_omarchy_preference_schema(tmp_path):
    support = tmp_path / "Try Omarchy"
    vm_dir = tmp_path / "custom-vm"
    v1_dir = vm_dir / "VM" / "v1"
    support.mkdir()
    v1_dir.mkdir(parents=True)
    (support / "storage-location.json").write_text(
        json.dumps(
            {
                "schemaVersion": 1,
                "settings": {
                    "storageLocationPreferences": {
                        "schemaVersion": 1,
                        "containerPath": str(vm_dir),
                    }
                },
            }
        )
    )
    (v1_dir / "settings.json").write_text(
        json.dumps(
            {
                "schemaVersion": 1,
                "settings": {
                    "networkPreferences": {
                        "version": 1,
                        "preferences": {"mode": "nat", "interface": "", "bridgedSSH": False},
                    },
                    "portForwardingPreferences": {
                        "schemaVersion": 1,
                        "mappings": [
                            {"hostPort": 2221, "guestPort": 22, "protocol": "udp"},
                            {"hostPort": 8080, "guestPort": 80, "protocol": "tcp"},
                            {"hostPort": 2229, "guestPort": 22, "protocol": "tcp"},
                        ],
                    },
                },
            }
        )
    )
    info = ato.inspect_settings(support)
    assert info["support_dir_present"] is True
    assert info["storage_dir"] == str(v1_dir)
    assert info["ssh_forward_port"] == 2229
    assert info["network_mode"] == "nat"
    assert info["note"] is None


def test_inspect_settings_refuses_symlinks_oversized_and_preserves_both_notes(tmp_path):
    support = tmp_path / "Try Omarchy"
    support.mkdir()
    secret = tmp_path / "secret.json"
    secret.write_text('{"storageRoot": "/etc"}')
    (support / "storage-location.json").symlink_to(secret)
    (support / "settings.json").write_bytes(b"{" + b" " * (ato.MAX_SETTINGS_BYTES + 10) + b"}")

    info = ato.inspect_settings(support)
    assert "storage-location.json: refused symlink" in (info["note"] or "")
    assert "settings.json: exceeds" in (info["note"] or "")

    sym_support = tmp_path / "sym-support"
    sym_support.symlink_to(support)
    info_sym = ato.inspect_settings(sym_support)
    assert info_sym["support_dir_present"] is False
    assert "refused symlink" in (info_sym["note"] or "")


def test_probe_status_ready_with_real_loopback_listener_and_hardened_ssh(tmp_path):
    app = tmp_path / "Try Omarchy.app"
    app.mkdir()
    support = tmp_path / "support"
    support.mkdir()

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]

        def fake_runner(argv, **kwargs):
            assert kwargs.get("shell") is not True
            if argv[0].endswith("ps"):
                assert argv[1:] == ["-axo", "pid=,comm="]
                return _fake_completed(
                    0,
                    stdout=(
                        "101 /Applications/Try Omarchy.app/Contents/MacOS/omarchy-vm-helper\n"
                        "102 /Applications/Try Omarchy.app/Contents/Resources/runtime/bin/Try Omarchy\n"
                    ),
                )
            if "-G" in argv:
                return _fake_completed(0, stdout=f"hostname 127.0.0.1\nport {port}\n")
            for required in (
                "-T",
                "BatchMode=yes",
                "StrictHostKeyChecking=yes",
                "ClearAllForwardings=yes",
                "ForwardAgent=no",
                "ForwardX11=no",
                "PermitLocalCommand=no",
                "ControlMaster=no",
                "ControlPath=none",
            ):
                assert required in argv
            assert "-p" in argv and str(port) in argv
            return _fake_completed(0)

        res = ato.probe_status(
            app_path=app,
            support_dir=support,
            host=" 127.0.0.1 ",
            port=None,
            timeout=1.0,
            ssh_check=True,
            ssh_target="omarchy",
            platform_name="darwin",
            runner=fake_runner,
            ps_bin="/bin/ps",
            ssh_bin="/usr/bin/ssh",
        )
        assert res["ready"] is True
        assert res["host"] == "127.0.0.1"
        assert res["port"] == port
        assert res["vm_running"] is True
        assert res["tcp_reachable"] is True
        assert res["ssh"]["ok"] is True


def test_probe_status_uses_resolved_ssh_target_hostname_for_bridged_tcp_probe(tmp_path):
    app = tmp_path / "Try Omarchy.app"
    app.mkdir()
    seen_tcp: list[tuple[str, int]] = []

    def fake_runner(argv, **kwargs):
        if argv[0].endswith("ps"):
            return _fake_completed(
                0,
                stdout="202 /Applications/Try Omarchy.app/Contents/Resources/runtime/bin/Try Omarchy\n",
            )
        if "-G" in argv:
            return _fake_completed(0, stdout="hostname 192.168.1.50\nport 22\n")
        return _fake_completed(0)

    def fake_tcp(h, p, t):
        seen_tcp.append((h, p))
        return True, "ok"

    res = ato.probe_status(
        app_path=app,
        support_dir=tmp_path / "absent",
        allow_non_loopback=True,
        ssh_check=True,
        ssh_target="omarchy-bridged",
        platform_name="darwin",
        runner=fake_runner,
        ps_bin="/bin/ps",
        ssh_bin="/usr/bin/ssh",
        tcp_probe=fake_tcp,
    )
    assert res["ready"] is True
    assert seen_tcp == [("192.168.1.50", 22)]
    assert res["host"] == "192.168.1.50"
    assert res["port"] == 22


def test_probe_tcp_unbrackets_ipv6_loopback():
    try:
        srv = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    except OSError:
        pytest.skip("IPv6 unavailable")
    with srv:
        try:
            srv.bind(("::1", 0))
            srv.listen(1)
        except OSError:
            pytest.skip("IPv6 loopback unavailable")
        port = srv.getsockname()[1]
        ok, detail = ato.probe_tcp("[::1]", port, timeout=1.0)
        assert ok is True, detail


def test_probe_status_non_default_app_path_and_ps_error_notes(tmp_path):
    res_alt = ato.probe_status(
        app_path=tmp_path / "missing" / "Try Omarchy.app",
        support_dir=tmp_path / "absent",
        host="127.0.0.1",
        port=2222,
        platform_name="darwin",
        runner=lambda argv, **kw: _fake_completed(
            0,
            stdout="202 /Users/me/Applications/Try Omarchy.app/Contents/Resources/runtime/bin/Try Omarchy\n",
        ),
        ps_bin="/bin/ps",
        tcp_probe=lambda h, p, t: (True, "ok"),
    )
    assert res_alt["ready"] is True
    assert "running and reachable" in res_alt["reason"]

    res_ps_fail = ato.probe_status(
        app_path=tmp_path / "missing" / "Try Omarchy.app",
        support_dir=tmp_path / "absent",
        platform_name="darwin",
        runner=lambda argv, **kw: _fake_completed(1, stderr="ps error"),
        ps_bin="/bin/ps",
    )
    assert res_ps_fail["ready"] is False
    assert res_ps_fail["process_note"] == "ps exited 1"
    assert "ps exited 1" in res_ps_fail["reason"]


def test_probe_status_non_darwin_and_closed_port_return_not_ready(tmp_path):
    res_linux = ato.probe_status(app_path=tmp_path / "none", platform_name="linux")
    assert res_linux["ready"] is False
    assert res_linux["installed"] is False
    assert res_linux["vm_running"] is False

    app = tmp_path / "Try Omarchy.app"
    app.mkdir()
    res_closed = ato.probe_status(
        app_path=app,
        support_dir=tmp_path / "absent",
        host="127.0.0.1",
        port=2222,
        platform_name="darwin",
        runner=lambda argv, **kw: _fake_completed(
            0,
            stdout="202 /Applications/Try Omarchy.app/Contents/Resources/runtime/bin/Try Omarchy\n",
        ),
        ps_bin="/bin/ps",
        tcp_probe=lambda h, p, t: (False, "Connection refused"),
    )
    assert res_closed["ready"] is False
    assert res_closed["vm_running"] is True
    assert res_closed["tcp_reachable"] is False


def test_probe_ssh_classifies_after_long_banner_and_enforces_loopback_on_target():
    long_banner = ("Welcome to Omarchy banner line! " * 10) + "\nHost key verification failed.\n"
    res = ato.probe_ssh(
        host="127.0.0.1",
        port=2222,
        target="omarchy",
        runner=lambda argv, **kw: _fake_completed(255, stderr=long_banner),
        ssh_bin="/usr/bin/ssh",
    )
    assert res["ok"] is False
    assert res["status"] == "host-key-unknown"

    with pytest.raises(ValueError, match="non-loopback"):
        ato.probe_status(
            ssh_check=True,
            ssh_target="prod.example.com",
            platform_name="darwin",
            runner=lambda argv, **kw: _fake_completed(0, stdout="hostname 192.168.1.50\nport 22\n"),
            ssh_bin="/usr/bin/ssh",
        )

    with pytest.raises(ValueError, match="unsafe ssh target"):
        ato.validate_ssh_target("-oProxyCommand=id")

    with pytest.raises(ValueError, match="unsafe host"):
        ato.validate_host("ssh://127.0.0.1")

    assert "\x9b" not in ato._sanitize("a\x9bb\u202ec")
    assert "\u202e" not in ato._sanitize("a\x9bb\u202ec")


def test_cli_wrapper_refuses_non_loopback_with_exit_2():
    r = subprocess.run(
        [sys.executable, str(REPO / "bin" / "ade-try-omarchy-status"), "--host", "10.0.0.5"],
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )
    assert r.returncode == 2
    assert "non-loopback" in r.stderr
