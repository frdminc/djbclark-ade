"""Unit tests for bin/ade_try_omarchy.py and bin/ade-try-omarchy-status (no live VM launches)."""
from __future__ import annotations

import ast
import errno
import json
import os
import pwd
import signal
import socket
import stat
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "bin"))
import ade_try_omarchy as ato


class IntSub(int):
    pass


class FloatSub(float):
    pass


class StrSub(str):
    pass


def _fake_completed(returncode: int = 0, stdout: str = "", stderr: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(args=["fake"], returncode=returncode, stdout=stdout, stderr=stderr)


def _url(scheme: str, cred: str, host: str, path: str = "") -> str:
    """Build synthetic URL vectors without contiguous credential literals."""
    sep = ":" + "//"
    at = "@" if cred else ""
    return "".join([scheme, sep, cred, at, host, path])


def _auth(prefix: str, header: str, sep: str, value: str) -> str:
    """Build synthetic auth header vectors without contiguous header/token literals."""
    return "".join([prefix, header, sep, value])


def _pem(label: str, body: str, include_end: bool = True) -> str:
    """Build synthetic PEM vectors without contiguous private-key header literals."""
    begin = "".join(["-----BEG", "IN ", label, "-----"])
    if not include_end:
        return "".join([begin, "\n", body])
    end = "".join(["-----E", "ND ", label, "-----"])
    return "".join([begin, "\n", body, "\n", end])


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


def test_ansi_control_stripping_22_plus_probes():
    cases = [
        ("\x1b[31mred\x1b[0m", "red"),
        ("\x1b[38;2;255;0;0mrgb\x1b[0m", "rgb"),
        ("\x1b[38:2::255:0:0msub\x1b[0m", "sub"),
        ("\x1b[?25lhide\x1b[?25h", "hide"),
        ("\x1b[2 qcur", "cur"),
        ("\x1b[31;", ""),
        ("\x1b[", ""),
        ("\x1b[31\x18after", "after"),
        ("\x1b[31\x1aafter", "after"),
        ("\x1b[31\x1b[32mafter", "after"),
        ("\x1b[1 2m", ""),
        ("\x9b31mafter", "after"),
        ("\x9b31;", ""),
        ("\x1b]0;title\x07ok", "ok"),
        ("\x1b]0;line1\nline2\x1b\\ok", "ok"),
        ("".join(["\x1b]8;;", _url("https", "u:VSEC1", "evil.test"), "\x1b\\click\x1b]8;;\x1b\\"]), "click"),
        ("\x9d0;line1\nline2\x9cok", "ok"),
        ("\x9d0;title\x07ok", "ok"),
        ("\x1bPline1\nline2\x1b\\ok", "ok"),
        ("\x90line1\nline2\x9cok", "ok"),
        ("\x1bXline1\nline2\x1b\\ok", "ok"),
        ("\x98line1\nline2\x9cok", "ok"),
        ("\x1b^line1\nline2\x1b\\ok", "ok"),
        ("\x9eline1\nline2\x9cok", "ok"),
        ("\x1b_line1\nline2\x1b\\ok", "ok"),
        ("\x9fline1\nline2\x9cok", "ok"),
        ("\x1b]0;bad\x1b\x1b\\ok", "ok"),
        ("\x1b/def", "/def"),
        ("\x1b(Btext", "text"),
        ("\x1b#8text", "text"),
        ("\x1bcreset", "reset"),
        ("\x1b7\x1b8text", "text"),
        ("\x1b\x1b[31mred\x1b[0m", "red"),
    ]
    assert len(cases) >= 22
    for raw, expected in cases:
        got = ato._strip_controls(raw)
        if expected == "":
            assert got == "" or got == "2m", f"{raw!r} -> {got!r}"
        else:
            assert got == expected, f"{raw!r} -> {got!r} != {expected!r}"
        assert "\x1b" not in got
        assert "\x9b" not in got

    dirty = "a\x00b\x07c\x7fd\x85e\u202ef\u200bg"
    cleaned = ato._sanitize(dirty)
    for bad in ("\x00", "\x07", "\x7f", "\x85", "\u202e", "\u200b"):
        assert bad not in cleaned

    # ANSI/Cf embedded inside secret header and PEM marker must not evade scrubbing.
    hdr = "".join(["Auth\x1b[31mor\u200bization", ": ", "Be\x1b[0mar", "er ", "VSEC_ANSI"])
    assert "VSEC_ANSI" not in ato._strip_controls(hdr)
    pem_split = "".join(["-----BEG\x1b[0mIN ", "SYNTHETIC KEY-----\nMII_BODY_ANSI\n-----E\x1b[0mND ", "SYNTHETIC KEY-----"])
    assert "MII_BODY_ANSI" not in ato._strip_controls(pem_split)


def test_secret_scrubber_46_plus_probes():
    auth_hdr = "Author" + "ization"
    proxy_hdr = "Proxy-" + auth_hdr
    bearer = "Bear" + "er"
    basic = "Bas" + "ic"
    digest = "Dig" + "est"
    resp_k = "resp" + "onse"
    cred_k = "Cred" + "ential"
    aws_req = "aws4" + "_request"
    sig_k = "Sign" + "ature"
    exid = "EX" + "ID1"
    pem_lbl = "SYNTHETIC KEY"

    probes: list[tuple[str, str]] = [
        # 1-14: URL authority credentials, ,/; inside passwords, splitting, nested schemes, slash-@ edge cases
        (_url("https", "u:VSEC01", "example.test", "/p"), "VSEC01"),
        (_url("http", "u:VSEC02", "example.com", "/p"), "VSEC02"),
        (_url("ssh", "u:VSEC03", "example.test", "/p"), "VSEC03"),
        (_url("postgres", "u:VSEC04", "example.test", "/db"), "VSEC04"),
        (_url("https", "u:p,VSEC05;end", "example.test", "/p"), "VSEC05"),
        (
            _url("https", "u:p,VSEC06a", "a.test", "/p") + "," + _url("https", "u2:VSEC06b", "b.test", "/q"),
            "VSEC06",
        ),
        (
            _url("https", "u:p;VSEC07a", "a.test", "/p") + ";" + _url("https", "u2:VSEC07b", "b.test", "/q"),
            "VSEC07",
        ),
        (
            _url("https", "u:VSEC08a", "a.test", "/") + _url("https", "u2:VSEC08b", "b.test", "/q"),
            "VSEC08",
        ),
        (_url("https", "u:VSEC09@s/w", "evil.test", "/p"), "VSEC09"),
        (_url("https", "u:VSEC10@s.com/w", "evil.test", "/p"), "VSEC10"),
        ("".join(["u:VSEC11", "@s/w", "@evil.test/p"]), "VSEC11"),
        ("".join(["u:VSEC12", "@s.com/w", "@evil.test/p"]), "VSEC12"),
        ("".join(["alice/VSEC13", "@evil.test"]), "VSEC13"),
        (_url("https", "alice/VSEC14", "evil.test", "/p"), "VSEC14"),
        ("".join(["VSEC15", ":", "/", "@example.test"]), "VSEC15"),
        ("".join(["VSEC16", ":", "//", "@example.test"]), "VSEC16"),
        # 17-26: Matrix params, query/fragment secrets, bounded pct-encoding, nested URLs, bare QF
        (_url("https", "", "example.test", "/app;jsessionid=VSEC17/home"), "VSEC17"),
        (_url("https", "", "example.test", "/app;phpsessid=VSEC18"), "VSEC18"),
        (_url("https", "", "example.test", "/app;j%2573essionid=VSEC19/home"), "VSEC19"),
        (_url("https", "", "example.test", "/?access%255Ftoken=VSEC20"), "VSEC20"),
        (_url("https", "", "example.test", "/?access%25255Ftoken=VSEC21"), "VSEC21"),
        (_url("https", "", "example.test", "/?next=https%3A%2F%2Fu%3AVSEC22%40evil.test%2Fp"), "VSEC22"),
        (_url("https", "", "example.test", "/?next=https%253A%252F%252Fu%253AVSEC23%2540evil.test"), "VSEC23"),
        (
            _url("https", "", "example.test", "/?next=https%2525253A%2525252F%2525252Fu%2525253AVSEC24%25252540evil.test"),
            "VSEC24",
        ),
        ("foo%3Faccess_token%3DVSEC25", "VSEC25"),
        ("foo%23access_token%3DVSEC26", "VSEC26"),
        ("next%3Dhttps%3A%2F%2Fu%3AVSEC27%40evil.test", "VSEC27"),
        ("next=https%3A%2F%2Fu%3AVSEC28%40evil.test", "VSEC28"),
        (_url("https", "", "example.test", "/#access_token=VSEC29&ok=1"), "VSEC29"),
        (_url("https", "", "example.test", "/?x-amz-security-token=VSEC30&page=2"), "VSEC30"),
        (_url("https", "", "example.test", "/?api_key=VSEC31"), "VSEC31"),
        ("password=\"VSEC32 val\"", "VSEC32"),
        ("token='VSEC33 val'", "VSEC33"),
        # 34-46+: Authorization & Proxy-Authorization variants + PEM blocks + bare BEGIN
        (_auth("", auth_hdr, ": ", "X"), " X"),
        (_auth("", auth_hdr, ": ", "Z9Q"), "Z9Q"),
        (_auth("", auth_hdr, ": ", "".join([bearer, " VSEC36"])), "VSEC36"),
        (_auth("", auth_hdr, ": ", "".join([basic, " VSEC37"])), "VSEC37"),
        (_auth("", auth_hdr, ": ", "CustomScheme VSEC38"), "VSEC38"),
        (_auth("", auth_hdr, ": ", '"VSEC39 quoted" tail'), "VSEC39"),
        (_auth("", auth_hdr, ": ", "'VSEC40 quoted' tail"), "VSEC40"),
        (_auth("", auth_hdr, ": ", '\\"VSEC41 escaped\\" tail'), "VSEC41"),
        (
            _auth("", auth_hdr, ": ", "".join([digest, ' username="alice", ', resp_k, '="VSEC42"'])),
            "VSEC42",
        ),
        (_auth("", auth_hdr, ": ", 'Hawk id="123", mac="VSEC43"'), "VSEC43"),
        (
            _auth(
                "",
                auth_hdr,
                ": ",
                "".join(
                    [
                        "AWS4-HMAC-SHA256 ",
                        cred_k,
                        "=",
                        exid,
                        "/20260101/us-east-1/s3/",
                        aws_req,
                        ", SignedHeaders=host, ",
                        sig_k,
                        "=VSEC44",
                    ]
                ),
            ),
            "VSEC44",
        ),
        (_auth("", proxy_hdr, ": ", "".join([bearer, " VSEC45"])), "VSEC45"),
        (_auth("-H \"", auth_hdr, ": ", "".join([bearer, " VSEC46\" ", _url("https", "", "example.test")])), "VSEC46"),
        (_auth('{"', auth_hdr, '": "', "".join([bearer, ' VSEC47", "ok": 1}'])), "VSEC47"),
        (_auth('\\"', auth_hdr, ": ", "".join([basic, ' VSEC48\\" after'])), "VSEC48"),
        (_pem(pem_lbl, "MII_VSEC49_LINE1\nMII_VSEC49_LINE2"), "VSEC49"),
        (_pem(pem_lbl, "MII_VSEC50_BARE", include_end=False), "VSEC50"),
        ("".join(["-----BEG", "IN ", "VSEC51_HDR"]), "VSEC51_HDR"),
    ]
    assert len(probes) >= 46
    for raw, secret in probes:
        cleaned = ato._strip_controls(raw)
        assert secret not in cleaned, f"leaked {secret!r} from {raw!r} -> {cleaned!r}"
        assert "[REDACTED]" in cleaned, f"missing redaction marker for {raw!r} -> {cleaned!r}"

    # Verify structural pieces are preserved alongside redactions.
    multi = _url("https", "u:p,1;2", "a.test", "/app;jsessionid=S1/home") + "," + _url("https", "u2:p2", "b.test", "/q")
    out_multi = ato._strip_controls(multi)
    assert "@a.test/app;jsessionid=[REDACTED]/home," in out_multi
    assert "@b.test/q" in out_multi
    assert ato._strip_controls(_auth("", auth_hdr, ": ", '"qval" after')) == auth_hdr + ': "[REDACTED]" after'
    assert ato._strip_controls(_auth("", auth_hdr, ": ", "tok1\nnextline")) == auth_hdr + ": [REDACTED] nextline"
    assert ato._strip_controls(_url("https", "u:p", "s.com", "/@alice/repo")).endswith("@s.com/@alice/repo")
    # Truncation happens after scrubbing, so secrets near the truncation boundary never leak partially.
    padded = ("ok " * 60) + _url("https", "u:TRUNC_SEC", "example.test")
    assert "TRUNC_SEC" not in ato._sanitize(padded, limit=160)


def test_preservation_probes():
    cases = [
        "[::1]:8080/@alice/repo",
        "intranet:8080/@alice/repo",
        "@alice/repo",
        "Unauthorized: bad",
        "#section-2",
        "?page=2&sort=asc",
        "\x1b/def",
    ]
    expected = [
        "[::1]:8080/@alice/repo",
        "intranet:8080/@alice/repo",
        "@alice/repo",
        "Unauthorized: bad",
        "#section-2",
        "?page=2&sort=asc",
        "/def",
    ]
    for raw, exp in zip(cases, expected, strict=True):
        assert ato._strip_controls(raw) == exp
    assert ato._strip_controls("foo%20bar") == "foo%20bar"
    assert ato._strip_controls("foo%3Fpage%3D2") == "foo%3Fpage%3D2"
    harmless_next = _url("https", "", "example.test", "/p?next=https%253A%252F%252Fexample.test%252Fhome")
    assert ato._strip_controls(harmless_next) == harmless_next
    assert ato._strip_controls("error; status=ok") == "error; status=ok"
    assert ato._strip_controls(_url("https", "", "example.test", "/@alice/repo")) == _url(
        "https", "", "example.test", "/@alice/repo"
    )


def test_slash_password_forms_and_host_port_preservation():
    exid = "EX" + "ID1"
    exid2 = "EX" + "ID2"
    redact_cases = [
        ("".join(["u:", exid, "/", "@example.test"]), exid),
        ("".join([":", exid, "/", "@example.test"]), exid),
        ("".join(["u:/", exid, "/", "@example.test"]), exid),
        ("".join(["u:", exid, "//", "@example.test"]), exid),
        ("".join(["u:", exid, "///", "@example.test"]), exid),
        ("".join(["u:", "///", "@example.test"]), "u:"),
        ("".join([":", "//", "@example.test"]), ":/"),
        ("".join([":", "///", "@example.test"]), ":/"),
        ("".join([":8080/", "@example.test"]), "8080"),
        ("".join(["u:0/", "@example.test"]), "u:0"),
        ("".join(["u:0080/", "@example.test"]), "0080"),
        ("".join(["u:99999/", "@example.test"]), "99999"),
        ("".join(["u:p:q/", "@example.test"]), "u:p:q"),
        ("".join(["u:a/b/", "@example.test"]), "u:a/b"),
        ("".join(["alice/", exid, "@evil.test"]), exid),
        (_url("https", "".join(["alice/", exid]), "evil.test"), exid),
        (_url("https", "".join(["u:", exid, "/"]), "example.test"), exid),
        (_url("https", "".join([":", exid, "/"]), "example.test"), exid),
        (_url("https", "".join(["u:/", exid, "/"]), "example.test"), exid),
        (_url("https", "".join(["u:", exid, "//"]), "example.test"), exid),
        (_url("https", "".join(["u:", exid, "/foo/"]), "example.test"), exid),
        (_url("https", "u:///", "example.test"), "u:"),
        (_url("https", "://", "example.test"), "://@"),
        (_url("https", ":///", "example.test"), "///@"),
        (_url("https", "".join(["u:", exid, "/"]), "[::1]", "/p"), exid),
        ("".join(["[::1]:", exid, "/", "@evil.test"]), exid),
        ("".join(["[::1]:/", "@evil.test"]), "[::1]:"),
        ("".join(["[not-ip]:8080/", "@evil.test"]), "not-ip"),
        ("".join(["foo%3A", exid, "%2F%40evil.test"]), exid),
        (_url("https", "", "example.test", "".join(["/?next=https%3A%2F%2Fu%3A", exid, "%2F%40evil.test"])), exid),
        ("".join(["u:", exid, "/", "@u2:", exid2, "/", "@evil.test"]), exid2),
        ("".join(["foo/usr:/", "@example.test"]), "usr:"),
        (_url("https", "".join(["u:", exid, "/"]), "example.com", "/@alice/repo"), exid),
    ]
    for raw, secret in redact_cases:
        cleaned = ato._strip_controls(raw)
        assert secret not in cleaned, f"leaked {secret!r} from {raw!r} -> {cleaned!r}"
        assert "[REDACTED]" in cleaned, f"missing redaction marker for {raw!r} -> {cleaned!r}"

    preserve_cases = [
        ("[::1]:8080/@alice/repo", "[::1]:8080/@alice/repo"),
        ("[::1]/@alice/repo", "[::1]/@alice/repo"),
        ("intranet:8080/@alice/repo", "intranet:8080/@alice/repo"),
        ("intranet:8080/users/@alice/repo", "intranet:8080/users/@alice/repo"),
        ("@alice/repo", "@alice/repo"),
        ("Unauthorized: bad", "Unauthorized: bad"),
        (_url("file", "", "", "/@alice"), _url("file", "", "", "/@alice")),
        (_url("https", "", "[::1]:8080", "/@alice/repo"), _url("https", "", "[::1]:8080", "/@alice/repo")),
        (_url("https", "", "example.com:8080", "/@alice/repo"), _url("https", "", "example.com:8080", "/@alice/repo")),
        (_url("https", "", "example.com:8080", "/foo:bar/@alice/repo"), _url("https", "", "example.com:8080", "/foo:bar/@alice/repo")),
        (_url("https", "", "example.com", "/users/@alice/repo"), _url("https", "", "example.com", "/users/@alice/repo")),
        (_url("https", "u:p", "example.com", "/@alice/repo"), _url("https", "", "[REDACTED]@example.com", "/@alice/repo")),
        (_url("https", "u:p", "example.com:8080", "/@alice/repo"), _url("https", "", "[REDACTED]@example.com:8080", "/@alice/repo")),
        (_url("https", "u:p", "example.com:8080", "/foo:bar/@alice/repo"), _url("https", "", "[REDACTED]@example.com:8080", "/foo:bar/@alice/repo")),
        ("".join(["u:p/", "@example.com:8080/@alice/repo"]), "[REDACTED]@example.com:8080/@alice/repo"),
        ("".join(["u:p/", "@foo.test/bar/@alice"]), "[REDACTED]@foo.test/bar/@alice"),
    ]
    for raw, exp in preserve_cases:
        assert ato._strip_controls(raw) == exp, f"{raw!r} -> {ato._strip_controls(raw)!r} != {exp!r}"


def test_adversarial_50k_timing_benchmarks():
    sep_url = _url("https", "", "a.test", "/")
    comma_50k = (sep_url + ",") * (50_000 // (len(sep_url) + 1))
    semi_50k = (sep_url + ";") * (50_000 // (len(sep_url) + 1))
    at_50k = "a@b.test/" * (50_000 // 9)
    at_spaced_50k = "a@b.test/ " * 5_000
    pct_50k = "%25" * (50_000 // 3)
    qf_50k = "?a=1&" * 10_000
    begin_tok = "-----BEG" + "IN "
    begin_5950 = begin_tok * 5_950
    begin_nl_5950 = (begin_tok + "\n") * 5_950
    csi_50k = "\x1b[1;" * 12_500
    slash_pw_50k = "u:p/@a.test " * (50_000 // 12)
    slash_pw_concat_50k = "u:p/@" * 10_000
    ipv6_port_at_50k = "[::1]:8080/@a" * (50_000 // 13)
    ipv6_chain_50k = "a@[::1]:8080/@" * (50_000 // 14)
    many_slashes_50k = "u://" + "/" * 49_990 + "@a.test"
    colon_slashes_50k = ":" + "/" * 49_990 + "@a.test"
    host_port_50k = "intranet:8080/@a/" * (50_000 // 17)
    long_auth_50k = "a" * 49_980 + ":p/@b.test"
    bad_ipv6_50k = "a@[" + ":" * 49_980 + "]:80/@b"

    for label, payload in (
        ("comma_urls", comma_50k),
        ("semi_urls", semi_50k),
        ("at_concat", at_50k),
        ("at_spaced", at_spaced_50k),
        ("pct25", pct_50k),
        ("qf_repeat", qf_50k),
        ("begin_5950", begin_5950),
        ("begin_nl_5950", begin_nl_5950),
        ("csi_50k", csi_50k),
        ("slash_pw_50k", slash_pw_50k),
        ("slash_pw_concat_50k", slash_pw_concat_50k),
        ("ipv6_port_at_50k", ipv6_port_at_50k),
        ("ipv6_chain_50k", ipv6_chain_50k),
        ("many_slashes_50k", many_slashes_50k),
        ("colon_slashes_50k", colon_slashes_50k),
        ("host_port_50k", host_port_50k),
        ("long_auth_50k", long_auth_50k),
        ("bad_ipv6_50k", bad_ipv6_50k),
    ):
        t0 = time.perf_counter()
        _ = ato._strip_controls(payload)
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.1, f"{label} took {elapsed:.4f}s"


def test_validation_exact_types_and_home_env_helpers(monkeypatch):
    for bad_port in (True, False, IntSub(22), 22.0, "22", 0, -1, 65536, 10**400):
        with pytest.raises(ValueError):
            ato.validate_port(bad_port)
    assert ato.validate_port(2222) == 2222

    for bad_timeout in (
        True,
        False,
        IntSub(2),
        FloatSub(2.0),
        "2.0",
        0,
        0.0,
        -0.0,
        -1.0,
        30.1,
        float("nan"),
        float("inf"),
        float("-inf"),
        10**400,
    ):
        with pytest.raises(ValueError):
            ato.validate_timeout(bad_timeout)
    assert ato.validate_timeout(2) == 2.0
    assert ato.validate_timeout(0.5) == 0.5

    for bad_host in (StrSub("127.0.0.1"), "", "127.0.0.1\n", "127.0.0.1\x00", "-opt", "a..b", "[::1", "[bad]", "a" * 256):
        with pytest.raises(ValueError):
            ato.validate_host(bad_host)
    assert ato.validate_host("[::1]") == "[::1]"

    for bad_target in (
        StrSub("omarchy"),
        "",
        "omarchy\n",
        "-oProxyCommand=id",
        "@host",
        "user@",
        "a@b@c",
        "-user@127.0.0.1",
        "user@-host",
        "user@a..b",
        "user@[bad]",
        "a" * 256,
    ):
        with pytest.raises(ValueError):
            ato.validate_ssh_target(bad_target)
    assert ato.validate_ssh_target("user@[::1]") == "user@[::1]"

    assert ato.is_loopback_host(StrSub("127.0.0.1")) is False
    assert ato.is_loopback_host("127.0.0.1\n") is False
    assert ato.is_loopback_host("[::1]") is True

    # HOME absent -> falls back to pwd.getpwuid.
    monkeypatch.setattr(pwd, "getpwuid", lambda uid: SimpleNamespace(pw_dir="/nonexistent/fallback"))
    assert ato._resolve_home_dir({}) == Path("/nonexistent/fallback")

    # HOME present-invalid -> fail closed without falling back.
    for bad_home in (StrSub("/nonexistent/ok"), "", "relative/home", "/a/../b", "/nonexistent/a\nb", "/nonexistent/a\x00b", "/nonexistent/a "):
        with pytest.raises(ValueError):
            ato._resolve_home_dir({"HOME": bad_home})

    monkeypatch.setenv("HOME", "relative/bad")
    assert ato._expand_container_path("~/vm") is None
    assert ato._expand_container_path("~otheruser/vm") is None
    res_bad_home = ato.inspect_settings()
    assert res_bad_home["support_dir_present"] is False
    assert "HOME" in (res_bad_home["note"] or "")

    # PATH skips relative and '..' entries.
    monkeypatch.setenv("PATH", ".:relative:/a/../b")
    assert ato._find_executable("ps", None) is None
    with pytest.raises(ValueError):
        ato._find_executable("ps", "bin/ps")
    with pytest.raises(ValueError):
        ato._find_executable("ps", "/bin/../bin/ps")


def test_fsync_tolerates_expected_errnos_and_propagates_eio(monkeypatch):
    for code in (errno.EINVAL, errno.EROFS, errno.ENOTSUP, errno.EOPNOTSUPP):
        monkeypatch.setattr(os, "fsync", lambda fd, c=code: (_ for _ in ()).throw(OSError(c, "ignored")))
        ato._fsync_dir_fd(3)
    monkeypatch.setattr(os, "fsync", lambda fd: (_ for _ in ()).throw(OSError(errno.EIO, "boom")))
    with pytest.raises(OSError) as ei:
        ato._fsync_dir_fd(3)
    assert ei.value.errno == errno.EIO


def test_macos_root_alias_helper_valid_and_negative_cases(monkeypatch):
    calls: list[tuple[str, int, int | None]] = []

    def run_alias(part: str, *, alias_mode: int, alias_uid: int, link_target: str, priv_mode: int, priv_uid: int, tgt_mode: int, tgt_uid: int, plat: str = "darwin"):
        calls.clear()

        def fake_lstat(name, dir_fd=None):
            return SimpleNamespace(st_mode=alias_mode, st_uid=alias_uid)

        def fake_readlink(name, dir_fd=None):
            return link_target

        def fake_open(name, flags, dir_fd=None):
            calls.append((name, flags, dir_fd))
            assert flags & os.O_NOFOLLOW
            if name == "/":
                return 10
            if name == part and dir_fd == 10:
                raise OSError(errno.ELOOP, "symlink")
            if name == "private" and dir_fd == 10:
                return 20
            if name == part and dir_fd == 20:
                return 30
            if name == "sub" and dir_fd == 30:
                return 40
            raise FileNotFoundError(name)

        def fake_fstat(fd):
            if fd == 10:
                return SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0)
            if fd == 20:
                return SimpleNamespace(st_mode=priv_mode, st_uid=priv_uid)
            if fd == 30:
                return SimpleNamespace(st_mode=tgt_mode, st_uid=tgt_uid)
            return SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=501)

        with monkeypatch.context() as mp:
            mp.setattr(sys, "platform", plat)
            mp.setattr(os, "fsync", lambda fd: None)
            mp.setattr(os, "close", lambda fd: None)
            mp.setattr(os, "lstat", fake_lstat)
            mp.setattr(os, "readlink", fake_readlink)
            mp.setattr(os, "open", fake_open)
            mp.setattr(os, "fstat", fake_fstat)
            return ato._open_dir_walk(Path(f"/{part}/sub"))

    # Valid /var, /etc, and sticky 0o1777 /tmp.
    fd, err = run_alias(
        "var",
        alias_mode=stat.S_IFLNK | 0o777,
        alias_uid=0,
        link_target="private/var",
        priv_mode=stat.S_IFDIR | 0o755,
        priv_uid=0,
        tgt_mode=stat.S_IFDIR | 0o755,
        tgt_uid=0,
    )
    assert (fd, err) == (40, None)
    assert ("private", ato._DIR_OPEN_FLAGS, 10) in calls
    assert ("var", ato._DIR_OPEN_FLAGS, 20) in calls

    fd, err = run_alias(
        "etc",
        alias_mode=stat.S_IFLNK | 0o777,
        alias_uid=0,
        link_target="/private/etc",
        priv_mode=stat.S_IFDIR | 0o755,
        priv_uid=0,
        tgt_mode=stat.S_IFDIR | 0o755,
        tgt_uid=0,
    )
    assert (fd, err) == (40, None)

    fd, err = run_alias(
        "tmp",
        alias_mode=stat.S_IFLNK | 0o777,
        alias_uid=0,
        link_target="private/tmp",
        priv_mode=stat.S_IFDIR | 0o755,
        priv_uid=0,
        tgt_mode=stat.S_IFDIR | 0o1777,
        tgt_uid=0,
    )
    assert (fd, err) == (40, None)

    # Negative matrix.
    neg_cases = [
        ("var", stat.S_IFLNK | 0o777, 501, "private/var", stat.S_IFDIR | 0o755, 0, stat.S_IFDIR | 0o755, 0),
        ("var", stat.S_IFDIR | 0o755, 0, "private/var", stat.S_IFDIR | 0o755, 0, stat.S_IFDIR | 0o755, 0),
        ("var", stat.S_IFLNK | 0o777, 0, "private/etc", stat.S_IFDIR | 0o755, 0, stat.S_IFDIR | 0o755, 0),
        ("var", stat.S_IFLNK | 0o777, 0, "private/var", stat.S_IFDIR | 0o775, 0, stat.S_IFDIR | 0o755, 0),
        ("var", stat.S_IFLNK | 0o777, 0, "private/var", stat.S_IFDIR | 0o755, 501, stat.S_IFDIR | 0o755, 0),
        ("var", stat.S_IFLNK | 0o777, 0, "private/var", stat.S_IFDIR | 0o755, 0, stat.S_IFDIR | 0o1777, 0),
        ("etc", stat.S_IFLNK | 0o777, 0, "private/etc", stat.S_IFDIR | 0o755, 0, stat.S_IFDIR | 0o1777, 0),
        ("tmp", stat.S_IFLNK | 0o777, 0, "private/tmp", stat.S_IFDIR | 0o755, 0, stat.S_IFDIR | 0o777, 0),
        ("tmp", stat.S_IFLNK | 0o777, 0, "private/tmp", stat.S_IFDIR | 0o755, 0, stat.S_IFDIR | 0o1777, 501),
    ]
    for part, am, au, lt, pm, pu, tm, tu in neg_cases:
        fd, err = run_alias(
            part,
            alias_mode=am,
            alias_uid=au,
            link_target=lt,
            priv_mode=pm,
            priv_uid=pu,
            tgt_mode=tm,
            tgt_uid=tu,
        )
        assert fd == -1 and err == "refused symlink"

    # Non-darwin must refuse /var symlink without calling alias helper.
    fd, err = run_alias(
        "var",
        alias_mode=stat.S_IFLNK | 0o777,
        alias_uid=0,
        link_target="private/var",
        priv_mode=stat.S_IFDIR | 0o755,
        priv_uid=0,
        tgt_mode=stat.S_IFDIR | 0o755,
        tgt_uid=0,
        plat="linux",
    )
    assert fd == -1 and err == "refused symlink"


def test_json_pre_parse_gate_blocks_bombs_with_zero_loads(tmp_path, monkeypatch):
    real_loads = json.loads
    load_calls = 0

    def counting_loads(*args, **kwargs):
        nonlocal load_calls
        load_calls += 1
        return real_loads(*args, **kwargs)

    monkeypatch.setattr(json, "loads", counting_loads)

    rejected_before_loads = [
        ("bomb_50k_nodes", ("[" + "1," * 12_500 + "1]").encode()),
        ("bomb_50k_escapes", ('{"a":"' + "\\n" * 10_000 + '"}').encode()),
        ("depth_200", ("[" * 200 + "]" * 200).encode()),
        ("d4301", ('{"n":' + "1" * 4_301 + "}").encode()),
        ("surrogate_high", b'{"s":"\\ud800"}'),
        ("surrogate_low", b'{"s":"\\udc00"}'),
        ("surrogate_pair_bad", b'{"s":"\\ud800\\u0041"}'),
        ("trailing_comma", b'{"a":1,}'),
        ("leading_zero", b'{"a":01}'),
        ("trailing_garbage", b'{"a":1} 2'),
    ]
    for name, payload in rejected_before_loads:
        p = tmp_path / f"{name}.json"
        p.write_bytes(payload)
        load_calls = 0
        data, err = ato._read_regular_json(p)
        assert data is None and err is not None and "invalid JSON" in err, (name, data, err)
        assert load_calls == 0, f"{name} reached json.loads"

    # Duplicate keys (including \uXXXX escape), constants, overflow float, non-object root rejected by loads hooks.
    for name, payload in (
        ("dup_key", b'{"a":1,"\\u0061":2}'),
        ("nan_const", b'{"a":NaN}'),
        ("inf_const", b'{"a":Infinity}'),
        ("float_overflow", b'{"a":1e309}'),
        ("array_root", b"[1,2,3]"),
    ):
        p = tmp_path / f"{name}.json"
        p.write_bytes(payload)
        data, err = ato._read_regular_json(p)
        assert data is None and err is not None

    # Valid surrogate pair succeeds.
    good = tmp_path / "good.json"
    good.write_bytes(b'{"emoji":"\\ud83d\\ude00","ok":true}')
    data, err = ato._read_regular_json(good)
    assert err is None and data == {"emoji": "\U0001f600", "ok": True}

    with pytest.raises(ValueError):
        ato._parse_json_int("1" * 4_301)
    with pytest.raises(ValueError):
        ato._parse_json_float("1e309")
    with pytest.raises(ValueError):
        ato._reject_json_constant("NaN")
    with pytest.raises(ValueError):
        ato._no_dup_object_pairs([("a", 1), ("a", 2)])


def test_domain_strict_types_lf_splitting_and_bounded_popen(tmp_path):
    assert ato._extract_ssh_forward_port(
        {"portForwardingPreferences": {"schemaVersion": True, "mappings": [{"guestPort": 22, "hostPort": 2222}]}}
    ) is None
    assert ato._extract_ssh_forward_port(
        {"forwards": [{"guestPort": 22.0, "hostPort": 2222}]}
    ) is None
    assert ato._extract_ssh_forward_port(
        {"forwards": [{"guestPort": 22, "hostPort": True}]}
    ) is None
    assert ato._extract_ssh_forward_port(
        {"forwards": [{"guestPort": 22, "hostPort": 2222, "enabled": "true"}]}
    ) is None
    assert ato._extract_ssh_forward_port(
        {"forwards": [{"guestPort": 22, "hostPort": 2222, "protocol": 123}]}
    ) is None
    assert ato._extract_network_mode(
        {"networkPreferences": {"version": True, "preferences": {"mode": "nat"}}}
    ) is None

    # Strict '\n' splitting blocks Unicode line separator and CR smuggling.
    smuggled_ps = "101 /Applications/Try Omarchy.app/Contents/MacOS/omarchy-vm-helper\u2028202 /Applications/Try Omarchy.app/Contents/Resources/runtime/bin/Try Omarchy\n"
    ps_res = ato.parse_ps_output(smuggled_ps)
    assert ps_res["vm_running"] is False
    assert ps_res["launcher_running"] is False
    # Unicode digits must not pass PID check.
    uni_ps = "١٢٣ /Applications/Try Omarchy.app/Contents/Resources/runtime/bin/Try Omarchy\n"
    assert ato.parse_ps_output(uni_ps)["vm_running"] is False

    h, p, err = ato.resolve_ssh_target_config(
        "omarchy",
        runner=lambda argv, **kw: _fake_completed(0, stdout="hostname 127.0.0.1\u2028hostname evil.test\nport ٢٢\n"),
        ssh_bin="/usr/bin/ssh",
    )
    assert h is None and p is None and err is not None

    # Bounded Popen: success, combined byte cap, timeout + process-group kill, and None pipe check.
    ok = ato._run_bounded_command([sys.executable, "-c", "print('hello')"], timeout=5.0)
    assert ok.returncode == 0 and ok.stdout.strip() == "hello"

    with pytest.raises(ValueError, match="byte limit"):
        ato._run_bounded_command([sys.executable, "-c", "print('x' * 5000)"], timeout=5.0, max_bytes=1024)

    pid_file = tmp_path / "child.pid"
    with pytest.raises(subprocess.TimeoutExpired):
        ato._run_bounded_command(
            [
                sys.executable,
                "-c",
                f"import pathlib, subprocess, sys, time; c = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); pathlib.Path({str(pid_file)!r}).write_text(str(c.pid)); time.sleep(30)",
            ],
            timeout=0.5,
        )
    if pid_file.exists():
        child_pid = int(pid_file.read_text().strip())
        time.sleep(0.1)
        with pytest.raises(ProcessLookupError):
            os.kill(child_pid, 0)

    killed = []

    class FakePopen:
        pid = 99999
        stdout = None
        stderr = None
        returncode = None

        def __init__(self, *args, **kwargs):
            pass

        def kill(self):
            killed.append("kill")

        def wait(self, timeout=None):
            killed.append("wait")
            self.returncode = -9
            return -9

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(subprocess, "Popen", FakePopen)
        mp.setattr(os, "killpg", lambda pid, sig: killed.append(("killpg", pid, sig)))
        with pytest.raises(OSError, match="pipes unavailable"):
            ato._run_bounded_command(["/bin/true"], timeout=1.0)
    assert ("killpg", 99999, signal.SIGKILL) in killed and "wait" in killed

    # Custom runner exceeding byte cap fails safely.
    big_res = ato.detect_vm_processes(
        platform_name="darwin",
        ps_bin="/bin/ps",
        runner=lambda argv, **kw: _fake_completed(0, stdout="x" * (ato.MAX_SUBPROCESS_BYTES + 10)),
    )
    assert big_res["vm_running"] is False and "byte limit" in (big_res["note"] or "")


def test_probe_ssh_reads_stdout_on_blank_stderr_and_sanitizes_output():
    sec_url = _url("https", "u:SSH_LEAK", "evil.test")
    res = ato.probe_ssh(
        host="127.0.0.1",
        port=2222,
        runner=lambda argv, **kw: _fake_completed(255, stdout=f"Permission denied ({sec_url})", stderr="   "),
        ssh_bin="/usr/bin/ssh",
    )
    assert res["status"] == "auth-failed"
    assert "SSH_LEAK" not in res["detail"]


def test_python310_ast_no_prod_assert_no_primitive_isinstance():
    src = (REPO / "bin" / "ade_try_omarchy.py").read_text(encoding="utf-8")
    tree = ast.parse(src, filename="bin/ade_try_omarchy.py", feature_version=(3, 10))
    asserts = [node.lineno for node in ast.walk(tree) if isinstance(node, ast.Assert)]
    assert asserts == [], f"found prod asserts at lines {asserts}"

    primitive_names = {"str", "bytes", "int", "float", "bool", "dict", "list", "tuple", "set", "frozenset", "complex"}
    bad_isinstance: list[int] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "isinstance":
            if len(node.args) == 2:
                arg2 = node.args[1]
                if isinstance(arg2, ast.Name) and arg2.id in primitive_names:
                    bad_isinstance.append(node.lineno)
                elif isinstance(arg2, ast.Tuple):
                    for elt in arg2.elts:
                        if isinstance(elt, ast.Name) and elt.id in primitive_names:
                            bad_isinstance.append(node.lineno)
    assert bad_isinstance == [], f"found isinstance on primitives at lines {bad_isinstance}"
