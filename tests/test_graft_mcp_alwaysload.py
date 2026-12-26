"""Tests for claude/hooks/graft_mcp_alwaysload.py."""
from __future__ import annotations

import importlib.util
import io
import json
import os
import stat
import statistics
import subprocess
import time
from pathlib import Path
from typing import Any

import pytest

HOOK_PATH = Path(__file__).resolve().parents[1] / "claude" / "hooks" / "graft_mcp_alwaysload.py"


def _join(*parts: str) -> str:
    return "".join(parts)


def _load_hook() -> Any:
    spec = importlib.util.spec_from_file_location("graft_mcp_alwaysload_under_test", HOOK_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


HOOK = _load_hook()


def _write_mcp(directory: Path, doc: Any, mode: int = 0o644) -> Path:
    path = directory / ".mcp.json"
    path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    os.chmod(path, mode)
    return path


def test_hook_is_executable_and_disables_bytecode() -> None:
    st = os.stat(HOOK_PATH)
    assert st.st_mode & stat.S_IXUSR
    assert HOOK.sys.dont_write_bytecode is True


def test_restores_always_load_and_preserves_siblings_and_mode(tmp_path: Path) -> None:
    path = _write_mcp(
        tmp_path,
        {
            "mcpServers": {
                "graft": {"command": "graft", "args": ["mcp"]},
                "other": {"command": "other", "alwaysLoad": False},
            },
            "meta": {"keep": 42},
        },
        mode=0o640,
    )
    out = io.StringIO()
    rc = HOOK.main(
        stdin=io.StringIO(json.dumps({"cwd": str(tmp_path)})),
        environ={},
        stdout=out,
    )
    assert rc == 0
    payload = json.loads(out.getvalue())
    assert payload["hookSpecificOutput"]["hookEventName"] == "SessionStart"
    assert "alwaysLoad:true" in payload["hookSpecificOutput"]["additionalContext"]

    updated = json.loads(path.read_text(encoding="utf-8"))
    assert updated["mcpServers"]["graft"]["alwaysLoad"] is True
    assert updated["mcpServers"]["graft"]["args"] == ["mcp"]
    assert updated["mcpServers"]["other"]["alwaysLoad"] is False
    assert updated["meta"] == {"keep": 42}
    assert path.read_text(encoding="utf-8").endswith("\n")
    assert (os.stat(path).st_mode & 0o777) == 0o640
    assert list(tmp_path.iterdir()) == [path]


@pytest.mark.parametrize("bad_value", [False, None, 1, "true", 0])
def test_restores_non_boolean_true_always_load(tmp_path: Path, bad_value: Any) -> None:
    path = _write_mcp(
        tmp_path,
        {"mcpServers": {"graft": {"command": "graft", "alwaysLoad": bad_value}}},
    )
    out = io.StringIO()
    rc = HOOK.main(stdin=io.StringIO(json.dumps({"cwd": str(tmp_path)})), environ={}, stdout=out)
    assert rc == 0
    assert out.getvalue() != ""
    assert json.loads(path.read_text(encoding="utf-8"))["mcpServers"]["graft"]["alwaysLoad"] is True


def test_noop_when_already_true_or_absent(tmp_path: Path) -> None:
    path = _write_mcp(
        tmp_path,
        {"mcpServers": {"graft": {"command": "graft", "alwaysLoad": True}}},
    )
    before_bytes = path.read_bytes()
    before_ino = os.stat(path).st_ino
    out = io.StringIO()
    rc = HOOK.main(stdin=io.StringIO(json.dumps({"cwd": str(tmp_path)})), environ={}, stdout=out)
    assert rc == 0
    assert out.getvalue() == ""
    assert path.read_bytes() == before_bytes
    assert os.stat(path).st_ino == before_ino

    other_dir = tmp_path / "empty"
    other_dir.mkdir()
    out2 = io.StringIO()
    assert HOOK.main(stdin=io.StringIO(json.dumps({"cwd": str(other_dir)})), environ={}, stdout=out2) == 0
    assert out2.getvalue() == ""

    for doc in ([], {"mcpServers": "nope"}, {"mcpServers": {}}, {"mcpServers": {"graft": "nope"}}):
        d = tmp_path / f"case_{hash(str(doc)) & 0xFFFF}"
        d.mkdir()
        p = _write_mcp(d, doc)
        raw_before = p.read_bytes()
        o = io.StringIO()
        assert HOOK.main(stdin=io.StringIO(json.dumps({"cwd": str(d)})), environ={}, stdout=o) == 0
        assert o.getvalue() == ""
        assert p.read_bytes() == raw_before


def test_stdin_bounds_and_strict_json(tmp_path: Path) -> None:
    path = _write_mcp(tmp_path, {"mcpServers": {"graft": {"command": "graft"}}})
    original = path.read_bytes()

    pad = " " * (HOOK.MAX_STDIN_BYTES + 1)
    bad_inputs: list[tuple[str, Any]] = [
        ("empty", io.StringIO("")),
        ("whitespace", io.StringIO("   ")),
        ("invalid_json", io.StringIO("{not json")),
        ("trailing_garbage", io.StringIO("{}{}")),
        ("list_root", io.StringIO("[]")),
        ("str_root", io.StringIO('"str"')),
        ("int_root", io.StringIO("123")),
        ("bool_root", io.StringIO("true")),
        ("null_root", io.StringIO("null")),
        ("nan", io.StringIO('{"cwd": "' + str(tmp_path) + '", "x": NaN}')),
        ("inf", io.StringIO('{"cwd": "' + str(tmp_path) + '", "x": Infinity}')),
        ("neg_inf", io.StringIO('{"cwd": "' + str(tmp_path) + '", "x": -Infinity}')),
        ("dup_key", io.StringIO('{"cwd": "' + str(tmp_path) + '", "cwd": "' + str(tmp_path) + '"}')),
        ("deep_nest", io.StringIO('{"a":' * 2000 + "1" + "}" * 2000)),
        ("deep_nest_arr", io.StringIO("[" * 2000 + "1" + "]" * 2000)),
        ("depth_33_obj", io.StringIO('{"a":' * (HOOK.MAX_JSON_DEPTH + 1) + "1" + "}" * (HOOK.MAX_JSON_DEPTH + 1))),
        ("depth_33_arr", io.StringIO("[" * (HOOK.MAX_JSON_DEPTH + 1) + "1" + "]" * (HOOK.MAX_JSON_DEPTH + 1))),
        ("over_cap_str", io.StringIO(json.dumps({"cwd": str(tmp_path)}) + pad)),
        ("over_cap_utf8", io.StringIO('{"cwd": "' + str(tmp_path) + '", "e": "' + ("\U0001f600" * (HOOK.MAX_STDIN_BYTES // 3)) + '"}')),
        ("lone_surrogate", io.StringIO('{"cwd": "' + str(tmp_path) + '", "s": "\ud800"}')),
        ("bad_utf8_bytes", io.BytesIO(b"\xff\xfe")),
        ("bad_utf8_wrapper", io.TextIOWrapper(io.BytesIO(b"\xff\xfe"), encoding="utf-8")),
        ("over_cap_bytes", io.BytesIO(json.dumps({"cwd": str(tmp_path)}).encode("utf-8") + b" " * (HOOK.MAX_STDIN_BYTES + 1))),
    ]
    for label, stream in bad_inputs:
        out = io.StringIO()
        assert HOOK.main(stdin=stream, environ={}, stdout=out) == 0, label
        assert out.getvalue() == "", label
        assert path.read_bytes() == original, label

    closed = io.StringIO("{}")
    closed.close()
    assert HOOK.main(stdin=closed, environ={}, stdout=io.StringIO()) == 0
    assert path.read_bytes() == original

    # Valid nested MCP JSON at exactly MAX_JSON_DEPTH (with escaped quotes and braces inside strings) succeeds.
    nested: Any = "leaf"
    for _ in range(HOOK.MAX_JSON_DEPTH - 1):
        nested = {"n": nested}
    payload_at_cap = {
        "cwd": str(tmp_path),
        "meta": nested,
        "braces": 'escaped \\"quote\\" ' + ("{" * 50) + ("[" * 50),
    }
    out_cap = io.StringIO()
    assert HOOK.main(stdin=io.StringIO(json.dumps(payload_at_cap)), environ={}, stdout=out_cap) == 0
    assert out_cap.getvalue() != ""
    assert json.loads(path.read_text(encoding="utf-8"))["mcpServers"]["graft"]["alwaysLoad"] is True

    # Reset for BytesIO/TextIOWrapper smoke check.
    path = _write_mcp(tmp_path, {"mcpServers": {"graft": {"command": "graft"}}})

    # Valid BytesIO and TextIOWrapper inputs succeed.
    wrapped = io.TextIOWrapper(io.BytesIO(json.dumps({"cwd": str(tmp_path)}).encode("utf-8")), encoding="utf-8")
    out_ok = io.StringIO()
    assert HOOK.main(stdin=wrapped, environ={}, stdout=out_ok) == 0
    assert out_ok.getvalue() != ""
    assert json.loads(path.read_text(encoding="utf-8"))["mcpServers"]["graft"]["alwaysLoad"] is True


def test_path_validation_and_fallbacks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    proj = tmp_path / "proj"
    proj.mkdir()
    path = _write_mcp(proj, {"mcpServers": {"graft": {"command": "graft"}}})
    original = path.read_bytes()

    # Invalid cwd must reject without falling back to CLAUDE_PROJECT_DIR.
    invalid_cwds: list[Any] = [
        123, ["x"], {}, "   ", f"{proj}\x00", f"{proj}\n", f"{proj}\x7f", f"{proj}\ud800",
        f"{proj}\u200b", f"{proj}\u202e", f"{proj}\u2028", f"{proj}\u2029",
        "~/sub", "~other/sub",
    ]
    for bad in invalid_cwds:
        out = io.StringIO()
        rc = HOOK.main(
            stdin=io.StringIO(json.dumps({"cwd": bad})),
            environ={"CLAUDE_PROJECT_DIR": str(proj)},
            stdout=out,
        )
        assert rc == 0
        assert out.getvalue() == ""
        assert path.read_bytes() == original

    # Unexpanded ~ rejected when HOME is blank, relative, ~, or contains control/format/separator chars.
    for bad_home in (
        "", "   ", "relative/home", "~/nested", f"{tmp_path}\x00bad", f"{tmp_path}\nbad",
        f"{tmp_path}\u200bbad", f"{tmp_path}\u2028bad", f"{tmp_path}\u2029bad",
    ):
        out = io.StringIO()
        rc = HOOK.main(
            stdin=io.StringIO(json.dumps({"cwd": "~/proj"})),
            environ={"HOME": bad_home},
            stdout=out,
        )
        assert rc == 0
        assert out.getvalue() == ""
        assert path.read_bytes() == original

    # Missing HOME rejects ~ expansion.
    assert HOOK.main(stdin=io.StringIO(json.dumps({"cwd": "~/proj"})), environ={}, stdout=io.StringIO()) == 0
    assert path.read_bytes() == original

    # os.getcwd() OSError falls back safely.
    def _boom() -> str:
        raise OSError("deleted cwd")

    monkeypatch.setattr(HOOK.os, "getcwd", _boom)
    assert HOOK.main(stdin=io.StringIO("{}"), environ={}, stdout=io.StringIO()) == 0
    assert path.read_bytes() == original

    # Valid CLAUDE_PROJECT_DIR works when cwd absent or empty.
    out_env = io.StringIO()
    assert HOOK.main(
        stdin=io.StringIO(json.dumps({"cwd": ""})),
        environ={"CLAUDE_PROJECT_DIR": str(proj)},
        stdout=out_env,
    ) == 0
    assert out_env.getvalue() != ""
    assert json.loads(path.read_text(encoding="utf-8"))["mcpServers"]["graft"]["alwaysLoad"] is True

    # Valid ~/proj expands against HOME.
    home_proj = tmp_path / "home" / "proj2"
    home_proj.mkdir(parents=True)
    p2 = _write_mcp(home_proj, {"mcpServers": {"graft": {"command": "graft"}}})
    out_home = io.StringIO()
    assert HOOK.main(
        stdin=io.StringIO(json.dumps({"cwd": "~/proj2"})),
        environ={"HOME": str(tmp_path / "home")},
        stdout=out_home,
    ) == 0
    assert out_home.getvalue() != ""
    assert json.loads(p2.read_text(encoding="utf-8"))["mcpServers"]["graft"]["alwaysLoad"] is True


def test_symlink_and_special_file_guards(tmp_path: Path) -> None:
    real_dir = tmp_path / "real"
    real_dir.mkdir()
    real_mcp = _write_mcp(real_dir, {"mcpServers": {"graft": {"command": "graft"}}})
    real_bytes = real_mcp.read_bytes()

    # Symlinked parent directory is rejected (O_NOFOLLOW).
    link_dir = tmp_path / "link_dir"
    link_dir.symlink_to(real_dir)
    out = io.StringIO()
    assert HOOK.main(stdin=io.StringIO(json.dumps({"cwd": str(link_dir)})), environ={}, stdout=out) == 0
    assert out.getvalue() == ""
    assert real_mcp.read_bytes() == real_bytes

    # Symlinked .mcp.json is rejected (O_NOFOLLOW).
    sym_dir = tmp_path / "sym_file"
    sym_dir.mkdir()
    (sym_dir / ".mcp.json").symlink_to(real_mcp)
    out2 = io.StringIO()
    assert HOOK.main(stdin=io.StringIO(json.dumps({"cwd": str(sym_dir)})), environ={}, stdout=out2) == 0
    assert out2.getvalue() == ""
    assert real_mcp.read_bytes() == real_bytes

    # FIFO .mcp.json does not block and is rejected.
    fifo_dir = tmp_path / "fifo"
    fifo_dir.mkdir()
    os.mkfifo(fifo_dir / ".mcp.json")
    t0 = time.monotonic()
    out3 = io.StringIO()
    assert HOOK.main(stdin=io.StringIO(json.dumps({"cwd": str(fifo_dir)})), environ={}, stdout=out3) == 0
    assert time.monotonic() - t0 < 1.0
    assert out3.getvalue() == ""

    # Predictable .mcp.json.tmp symlink is ignored and victim stays untouched.
    victim = tmp_path / "victim.txt"
    victim.write_text("KEEP", encoding="utf-8")
    tmp_link = real_dir / ".mcp.json.tmp"
    tmp_link.symlink_to(victim)
    out4 = io.StringIO()
    assert HOOK.main(stdin=io.StringIO(json.dumps({"cwd": str(real_dir)})), environ={}, stdout=out4) == 0
    assert out4.getvalue() != ""
    assert victim.read_text(encoding="utf-8") == "KEEP"
    assert tmp_link.is_symlink()
    assert json.loads(real_mcp.read_text(encoding="utf-8"))["mcpServers"]["graft"]["alwaysLoad"] is True
    assert sorted(p.name for p in real_dir.iterdir()) == [".mcp.json", ".mcp.json.tmp"]


def test_mcp_json_strict_validation_and_size_bounds(tmp_path: Path) -> None:
    bad_payloads = [
        b'{"mcpServers": {"graft": {"command": "graft", "x": NaN}}}',
        b'{"mcpServers": {"graft": {"command": "graft", "x": Infinity}}}',
        b'{"mcpServers": {"graft": {"command": "graft"}}, "mcpServers": {"graft": {"alwaysLoad": true}}}',
        b'{"a":' * 2000 + b"1" + b"}" * 2000,
        b'{"a":' * (HOOK.MAX_JSON_DEPTH + 1) + b"1" + b"}" * (HOOK.MAX_JSON_DEPTH + 1),
        b"[" * (HOOK.MAX_JSON_DEPTH + 1) + b"1" + b"]" * (HOOK.MAX_JSON_DEPTH + 1),
        b"\xff\xfe",
        b"[]",
        b"{" + b" " * (HOOK.MAX_MCP_JSON_BYTES + 10),
    ]
    for idx, raw in enumerate(bad_payloads):
        d = tmp_path / f"bad_{idx}"
        d.mkdir()
        p = d / ".mcp.json"
        p.write_bytes(raw)
        out = io.StringIO()
        assert HOOK.main(stdin=io.StringIO(json.dumps({"cwd": str(d)})), environ={}, stdout=out) == 0
        assert out.getvalue() == ""
        assert p.read_bytes() == raw

    # File just under MAX_MCP_JSON_BYTES whose updated payload would exceed the bound is skipped safely.
    d_edge = tmp_path / "edge"
    d_edge.mkdir()
    base = '{"mcpServers":{"graft":{"command":"graft"}},"pad":"'
    pad_len = HOOK.MAX_MCP_JSON_BYTES - len(base) - len('"}')
    edge_text = base + ("x" * pad_len) + '"}'
    assert len(edge_text.encode("utf-8")) == HOOK.MAX_MCP_JSON_BYTES
    edge_path = d_edge / ".mcp.json"
    edge_path.write_text(edge_text, encoding="utf-8")
    out_edge = io.StringIO()
    assert HOOK.main(stdin=io.StringIO(json.dumps({"cwd": str(d_edge)})), environ={}, stdout=out_edge) == 0
    assert out_edge.getvalue() == ""
    assert edge_path.read_text(encoding="utf-8") == edge_text


def test_atomic_write_fsync_toctou_cleanup_and_keyboard_interrupt(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = _write_mcp(tmp_path, {"mcpServers": {"graft": {"command": "graft"}}})
    original = path.read_bytes()

    # Spy on fchmod and fsync call order for both file and parent dir_fd.
    events: list[tuple[str, int]] = []
    real_fchmod = HOOK.os.fchmod
    real_fsync = HOOK.os.fsync

    def _spy_fchmod(fd: int, mode: int) -> None:
        events.append(("fchmod", fd))
        real_fchmod(fd, mode)

    def _spy_fsync(fd: int) -> None:
        events.append(("fsync", fd))
        real_fsync(fd)

    monkeypatch.setattr(HOOK.os, "fchmod", _spy_fchmod)
    monkeypatch.setattr(HOOK.os, "fsync", _spy_fsync)
    out = io.StringIO()
    assert HOOK.main(stdin=io.StringIO(json.dumps({"cwd": str(tmp_path)})), environ={}, stdout=out) == 0
    assert [ev[0] for ev in events] == ["fchmod", "fsync", "fsync"]
    assert events[0][1] == events[1][1]
    assert out.getvalue() != ""

    # Reset and simulate target swapped to symlink before os.replace.
    path.write_bytes(original)
    victim = tmp_path / "victim.json"
    victim.write_text("{}", encoding="utf-8")
    real_replace = HOOK.os.replace
    verify_calls = {"n": 0}
    real_verify = HOOK._verify_target_unchanged

    def _swap_before_replace(dir_fd: int, orig_dev: int, orig_ino: int) -> bool:
        verify_calls["n"] += 1
        if verify_calls["n"] == 2:
            path.unlink()
            path.symlink_to(victim)
        return real_verify(dir_fd, orig_dev, orig_ino)

    monkeypatch.setattr(HOOK, "_verify_target_unchanged", _swap_before_replace)
    monkeypatch.setattr(HOOK.os, "replace", real_replace)
    out_swap = io.StringIO()
    assert HOOK.main(stdin=io.StringIO(json.dumps({"cwd": str(tmp_path)})), environ={}, stdout=out_swap) == 0
    assert out_swap.getvalue() == ""
    assert path.is_symlink()
    assert victim.read_text(encoding="utf-8") == "{}"
    assert sorted(p.name for p in tmp_path.iterdir()) == [".mcp.json", "victim.json"]

    # Simulate os.replace OSError -> temp file unlinked and original intact.
    path.unlink()
    path.write_bytes(original)
    monkeypatch.setattr(HOOK, "_verify_target_unchanged", real_verify)

    def _fail_replace(*args: Any, **kwargs: Any) -> None:
        raise OSError("rename blocked")

    monkeypatch.setattr(HOOK.os, "replace", _fail_replace)
    out_err = io.StringIO()
    assert HOOK.main(stdin=io.StringIO(json.dumps({"cwd": str(tmp_path)})), environ={}, stdout=out_err) == 0
    assert out_err.getvalue() == ""
    assert path.read_bytes() == original
    assert sorted(p.name for p in tmp_path.iterdir()) == [".mcp.json", "victim.json"]

    # Simulate KeyboardInterrupt during replace -> temp file unlinked and exit 130.
    def _interrupt_replace(*args: Any, **kwargs: Any) -> None:
        raise KeyboardInterrupt()

    monkeypatch.setattr(HOOK.os, "replace", _interrupt_replace)
    rc = HOOK.main(stdin=io.StringIO(json.dumps({"cwd": str(tmp_path)})), environ={}, stdout=io.StringIO())
    assert rc == 130
    assert path.read_bytes() == original
    assert sorted(p.name for p in tmp_path.iterdir()) == [".mcp.json", "victim.json"]


def test_executable_subprocess_smoke(tmp_path: Path) -> None:
    path = _write_mcp(tmp_path, {"mcpServers": {"graft": {"command": "graft"}}})
    proc = subprocess.run(
        [str(HOOK_PATH)],
        input=json.dumps({"cwd": str(tmp_path)}),
        text=True,
        capture_output=True,
        check=False,
    )
    assert proc.returncode == 0
    assert proc.stderr == ""
    assert json.loads(proc.stdout)["hookSpecificOutput"]["hookEventName"] == "SessionStart"
    assert json.loads(path.read_text(encoding="utf-8"))["mcpServers"]["graft"]["alwaysLoad"] is True


def test_sanitize_diagnostic_core_webhook_ovh_and_extra_probes() -> None:
    s = HOOK.sanitize_diagnostic
    probes = {
        "openai_sk": (
            _join("sk-", "proj-", "AbCdEf", "123456", "7890", "xyzW"),
            _join("AbCdEf", "123456", "7890", "xyzW"),
        ),
        "openai_legacy": (
            _join("sk-", "123456", "7890ab", "cdefgh", "ij123456"),
            _join("123456", "7890ab", "cdefgh", "ij123456"),
        ),
        "google_aiza": (
            _join("AI", "za", "SyAbCd", "EfGhIj", "KlMnOp", "QrStUv", "WxYz12345"),
            _join("SyAbCd", "EfGhIj", "KlMnOp", "QrStUv", "WxYz12345"),
        ),
        "gitlab_pat": (
            _join("gl", "pat-", "AbCdEf", "123456", "7890", "xyzW"),
            _join("AbCdEf", "123456", "7890", "xyzW"),
        ),
        "hf_tok": (
            _join("hf_", "AbCdEf", "GhIjKl", "MnOpQr", "StUvWxYz"),
            _join("AbCdEf", "GhIjKl", "MnOpQr", "StUvWxYz"),
        ),
        "jwt": (
            _join("eyJ", "hbGciO", "iJIUzI", "1NiJ9.", "eyJzdW", "IiOiIx", "MjM0NTY3", "ODkwIn0.", "SflKxw", "RJSMeK", "KF2QT4", "fwpMeJ", "f36POk6y"),
            _join("SflKxw", "RJSMeK", "KF2QT4", "fwpMeJ", "f36POk6y"),
        ),
        "cookie_hdr": (_join("Coo", "kie: ", "sid=", "abc123", "secret", "; other=xyz"), _join("abc123", "secret")),
        "set_cookie_hdr": (_join("Set-Coo", "kie: ", "sess=", "topsec", "ret99", "; HttpOnly"), _join("topsec", "ret99")),
        "cookie_json": (_join('{"Coo', 'kie": ', '"sid=', "abc123", 'secret"', ', "ok": true}'), _join("abc123", "secret")),
        "age_secret_upper": (
            _join("AGE-", "SECRET-", "KEY-1", "ABCDEF", "GHJKLM", "NPQRST", "UVWXYZ", "23456789"),
            _join("ABCDEF", "GHJKLM", "NPQRST", "UVWXYZ", "23456789"),
        ),
        "age_secret_lower": (
            _join("age-", "secret-", "key-1", "abcdef", "ghjklm", "npqrst", "uvwxyz", "23456789"),
            _join("abcdef", "ghjklm", "npqrst", "uvwxyz", "23456789"),
        ),
        "age_secret_20": (
            _join("age-", "secret-", "key-", "abcd12", "34efgh", "5678ijkl"),
            _join("abcd12", "34efgh", "5678ijkl"),
        ),
        "pem": (
            _join("-----BEG", "IN OPENSSH ", "PRIVATE KEY-----\n", "b3Blbn", "NzaC1r", "ZXktdj", "EAAAAABG5vbmU=\n", "-----E", "ND OPENSSH ", "PRIVATE KEY-----"),
            _join("b3Blbn", "NzaC1r", "ZXktdjE"),
        ),
        "ppk_full": (
            _join("PuTTY-User-", "Key-File-3: ", "ssh-ed25519\n", "Encryption: none\n", "Private-Lines: 1\n", "AAAAC3", "NzaC1l", "ZDI1NTE5AAAA\n", "Private-MAC: ", "deadbeef", "01234567"),
            _join("deadbeef", "01234567"),
        ),
        "ppk_hdrless_esc": (
            _join("Public-Lines: 1\\n", "AAAAC3", "NzaC1l", "ZDI1NTE5AAAA\\n", "Private-Lines: 1\\n", "BBBBBBBB", "CCCCCCCC", "DDDDDDDD\\n", "Private-MAC: ", "01234567", "89abcdef"),
            _join("BBBBBBBB", "CCCCCCCC"),
        ),
        "ppk_mac_only": (
            _join("Private-", "MAC: ", "01234567", "89abcdef", "01234567", "89abcdef"),
            _join("01234567", "89abcdef"),
        ),
        "der_pkcs8": (
            _join("MIIE", "vQIBAD", "ANBgkq", "hkiG9w", "0BAQEF", "AASCBK", "cwggSj", "AgEAAo", "IBAQC7" * 6),
            _join("Bgkq", "hkiG9w0"),
        ),
        "http_userinfo_pct": (_join("https://", "user%40corp", ":", "p%40ss", "%2Fword", "@example.com/api"), _join("p%40ss", "%2Fword")),
        "at_slash_bare_pct_uri": (_join("usr%3A", "s3cr3t", "%2Fpw", "@example.com/path"), _join("s3cr3t", "%2Fpw")),
        "enc1_kv": (_join("https://x.test/cb?pass", "word%3D", "mysec", "ret123", "%26ok%3D1"), _join("mysec", "ret123")),
        "enc2_kv": (_join("https://x.test/cb?pass", "word%253D", "mysec", "ret456", "%2526ok%253D1"), _join("mysec", "ret456")),
        "enc1_auth": (_join("authoriz", "ation%3A%20", "bearer%20", "myjwt", "secret123"), _join("myjwt", "secret123")),
        "enc2_auth": (_join("authoriz", "ation%253A%2520", "bearer%2520", "myjwt", "secret456"), _join("myjwt", "secret456")),
        "digest_hdr": (_join("Authoriz", 'ation: Digest username="alice", realm="r", nonce="n123", response="', "dead", 'beef"'), _join("dead", "beef")),
        "digest_bare": (_join('Digest username="alice", realm="r", nonce="n123", response="', "cafe", 'babe"'), _join("cafe", "babe")),
        "red_smug_tok_sp": (_join("tok", "en=[REDACTED]\u200b ", "s3cr3t", "88 next"), _join("s3cr3t", "88")),
        "red_smug_tok_sp_plain": (_join("tok", "en=[REDACTED] ", "s3cr3t", "89 next"), _join("s3cr3t", "89")),
        "red_smug_tok_sp_ctrl": (_join("tok", "en=[REDACTED]\x08 ", "s3cr3t", "90"), _join("s3cr3t", "90")),
        "red_smug_tok_sp_uri": (_join("https://[REDACTED] ", "s3cr3t", "91@example.com/a"), _join("s3cr3t", "91")),
        "red_smug_tok_sp_uri_user": (_join("https://user:[REDACTED] ", "s3cr3t", "92@example.com/a"), _join("s3cr3t", "92")),
        "red_smug_slash": (_join("tok", "en=[REDACTED]\u200b/", "s3cr3t", "77"), _join("s3cr3t", "77")),
        "red_smug_slash_plain": (_join("https://[REDACTED]/", "s3cr3t", "78"), _join("s3cr3t", "78")),
        "red_smug_at_slash": (_join("[REDACTED]@/", "s3cr3t", "76"), _join("s3cr3t", "76")),
        "red_smug_at_slash_zwsp": (_join("[REDACTED] \u200b @/ ", "s3cr3t", "75"), _join("s3cr3t", "75")),
        "eq_dbl_slash_red_red_sp": (_join("url=//[REDACTED] [REDACTED] ", "s3cr3t", "66"), _join("s3cr3t", "66")),
        "dbl_slash_eq_red_sp": (_join("//tok", "en=[REDACTED] ", "s3cr3t", "65"), _join("s3cr3t", "65")),
        "dbl_slash_eq_bare": (_join("//=[REDACTED] ", "s3cr3t", "64"), _join("s3cr3t", "64")),
        "cli_bearer_dbl_slash_red_red": (_join("curl --bea", "rer //[REDACTED] [REDACTED] ", "s3cr3t", "63"), _join("s3cr3t", "63")),
        "cli_bearer_dbl_slash_eq": (_join("cmd --bea", "rer=//[REDACTED] [REDACTED] ", "s3cr3t", "62"), _join("s3cr3t", "62")),
        "slash_only_pw_bare": (_join("///", "s3cr3t", "44", "@example.com/path"), _join("s3cr3t", "44")),
        "slash_only_pw_bare2": (_join("user:/", "s3cr3t", "33", "@example.com/path"), _join("s3cr3t", "33")),
        "at_slash_bare_uri": (_join("https://example.com/u:", "s3cr3t", "51@host"), _join("s3cr3t", "51")),
        "at_slash_bare_uri_at": (_join("https://u:p@/", "s3cr3t", "52"), _join("s3cr3t", "52")),
        "at_slash_bare_pct_uri_http": (_join("http_u%2F", "s3cr3t", "53@host/path"), _join("s3cr3t", "53")),
        "at_slash_bare_pct_uri_at": (_join("https://u%40/", "s3cr3t", "54"), _join("s3cr3t", "54")),
        "at_slash_bare_raw_dot": (_join("user.name/", "s3cr3t", "55@example.com/path"), _join("s3cr3t", "55")),
        "at_slash_bare_raw_at": (_join("u@/", "s3cr3t", "56"), _join("s3cr3t", "56")),
        "query_sig": (_join("https://x.test/f?sig=", "s3cr3t", "57&ok=1"), _join("s3cr3t", "57")),
        "query_signature": (_join("https://x.test/f?X-Amz-Signature=", "s3cr3t", "58&ok=1"), _join("s3cr3t", "58")),
        "cli_u_attached": (_join("curl -u", "alice:", "s3cr3t", "59 https://x.test"), _join("s3cr3t", "59")),
        "cli_u_attached_combo": (_join("curl -sSLu", "alice:", "s3cr3t", "60 https://x.test"), _join("s3cr3t", "60")),
        "prose_auth_pw": (_join("authenticated with pass", "word ", "s3cr3t", "61"), _join("s3cr3t", "61")),
        "prose_auth_pw_is": (_join("pass", "word is ", "s3cr3t", "67"), _join("s3cr3t", "67")),
        "red_at_bare_tok": (_join("[REDACTED]@", "s3cr3t", "22"), _join("s3cr3t", "22")),
        "red_at_bare_tok2": (_join("tok", "en=[REDACTED]@", "s3cr3t", "11"), _join("s3cr3t", "11")),
        "wh_slack": (_join("https://hooks.", "slack.", "com/services/", "T12345/", "B67890/", "secretXYZ"), _join("secret", "XYZ")),
        "wh_slack_short": (_join("hooks.", "slack.", "com/services/", "T1/", "B2/", "x9"), "/x9"),
        "wh_slack_gov": (_join("https://hooks.", "slack-gov.", "com/services/", "T1/", "B2/", "govsec9"), _join("gov", "sec9")),
        "wh_discord_short": (_join("https://dis", "cord.", "com/api/", "webhooks/", "1/", "shorttok"), _join("short", "tok")),
        "wh_discord_22": (_join("https://canary.dis", "cord.", "com/api/v10/", "webhooks/", "1234567890123456789012/", "tok_abc"), _join("tok_", "abc")),
        "ovh_env": (_join("OVH_CON", "SUMER_", "KEY=", "ovhsec", "ret123"), _join("ovhsec", "ret123")),
        "ovh_json": (_join('{"consu', 'mer', 'Key": "', "ovhjs", 'on456"}'), _join("ovhjs", "on456")),
        "ovh_esc_json": (_join('{\\"consu', 'mer', 'Key\\": \\"', "ovh_esc", '_sec\\"}'), _join("ovh_esc", "_sec")),
        "ovh_hdr": (_join("X-Ovh-", "Consu", "mer: ", "ovhhd", "r789"), _join("ovhhd", "r789")),
    }
    for name, (payload, secret) in probes.items():
        cleaned = s(payload)
        assert secret not in cleaned, f"leak in {name}: {cleaned!r}"
        assert s(cleaned) == cleaned, f"non-idempotent {name}: {cleaned!r} -> {s(cleaned)!r}"

    # Encoded https userinfo emits a single [REDACTED] and is idempotent.
    for enc_payload in (
        _join("https%3A%2F%2F", "usr%3A", "pw123", "%40example.com%2Fapi"),
        _join("https%253A%252F%252F", "usr%253A", "pw123", "%2540example.com%252Fapi"),
    ):
        cleaned = s(enc_payload)
        assert "[REDACTED][REDACTED]" not in cleaned, cleaned
        assert "pw123" not in cleaned, cleaned
        assert s(cleaned) == cleaned, f"{cleaned!r} -> {s(cleaned)!r}"

    # Flattened CRLF headers preserve the following header (` X-Ok: 1`) across repeated passes.
    for hdr_payload in (
        _join("Authoriz", "ation: Bea", "rer tok", "123\r\nX-Ok: 1"),
        _join("Coo", "kie: sid=abc", "123\r\nX-Ok: 1"),
        _join("Set-Coo", "kie: sid=abc", "123\r\nX-Ok: 1"),
    ):
        cleaned = s(hdr_payload)
        assert " X-Ok: 1" in cleaned, cleaned
        assert "123" not in cleaned, cleaned
        assert s(cleaned) == cleaned, f"{cleaned!r} -> {s(cleaned)!r}"

    # Quoted curl headers keep their closing quote and following URL intact.
    assert s(_join('curl -H "Authoriz', 'ation: Bearer tok123456" https://example.com/api')) == (
        'curl -H "Authorization: Bearer [REDACTED]" https://example.com/api'
    )
    assert s(_join('curl -H "Coo', 'kie: sid=cookietok99" https://example.com/api')) == (
        'curl -H "Cookie: [REDACTED]" https://example.com/api'
    )

    # Short DER value below 80 chars stays untouched.
    short_der = _join("MIIE", "short12345")
    assert s(short_der) == short_der
    assert s(None) == ""
    assert s(12345) == "12345"
    assert s("abcdef", limit=3) == "abc"


def test_sanitize_diagnostic_cli_ansi_and_preservation() -> None:
    s = HOOK.sanitize_diagnostic

    cli_probes = [
        (_join("cmd --tok", "en abc123"), "abc123"),
        (_join("cmd --pass", "word=s3cr3t"), "s3cr3t"),
        (_join("cmd --api-", "key 'k 1 2'"), "k 1 2"),
        (_join("cmd --sec", 'ret "s 9"'), "s 9"),
        (_join("cmd --client-", "secret cs99"), "cs99"),
        (_join("curl -u ", "alice:pw99 https://x.test"), "pw99"),
        (_join("curl -b ", "sid=ck99 https://x.test"), "ck99"),
    ]
    for payload, secret in cli_probes:
        cleaned = s(payload)
        assert secret not in cleaned
        assert s(cleaned) == cleaned

    # Trailing period in CLI flag value is preserved (tc_dot).
    tc_dot = s(_join("cmd --tok", "en s3cr3t."))
    assert tc_dot == "cmd --token [REDACTED]."
    assert s(tc_dot) == tc_dot

    ansi_probes = [
        "a\x1b[31mb", "a\x1b[38;5;196mb", "a\x1b[2Jb", "a\x1b[?25lb",
        "a\x1b[31", "a\x9b31mb", "a\x1b]0;title\x07b", "a\x1b]8;;https://evil\x1b\\b\x1b]8;;\x1b\\",
        "a\x9d0;title\x9cb", "a\x1bP1;2;3\x1b\\b", "a\x1b_app\x07b", "a\x1b$Bb\x1b(B",
        "a\x1b$(Db", "a\x1b%Gb", "a\x1bcb", "a\x0eb\x0f",
        "a\x00b", "a\x08b", "a\x7fb", "a\u200bb",
        "a\u202eb", "a\u061cb", "\ufeffab", "a\U000e0041b",
        "a\ud800b",
    ]
    forbidden = set("\x1b\x9b\x9d\x00\x07\x08\x0e\x0f\x7f\u200b\u202e\u061c\ufeff\U000e0041\ud800")
    for payload in ansi_probes:
        cleaned = s(payload)
        assert not (set(cleaned) & forbidden), f"control/ansi leaked from {payload!r}: {cleaned!r}"
        assert s(cleaned) == cleaned

    pres_probes = [
        "Authorization header uses Bearer token scheme",
        "The token was expired and must be refreshed",
        "token_ttl=3600 token_type=bearer max_tokens=4096",
        "git push -u origin master",
        "git@github.com:org/repo.git",
        "contact alice@example.com for help",
        "mailto:alice@example.com",
        "https://medium.com/@alice/post",
        "https://example.com/docs/intro",
    ]
    for payload in pres_probes:
        assert s(payload) == payload


def test_sanitize_diagnostic_linear_performance() -> None:
    s = HOOK.sanitize_diagnostic

    def _median_time(payload: str) -> float:
        s(payload)
        samples: list[float] = []
        for _ in range(3):
            t0 = time.perf_counter()
            s(payload)
            samples.append(time.perf_counter() - t0)
        return statistics.median(samples)

    builders = [
        lambda n: ("ordinary diagnostic message without secrets. " * (n // 45 + 1))[:n],
        lambda n: (_join("tok", "en=x ") * (n // 8 + 1))[:n],
        lambda n: ("[REDACTED]@" * (n // 11 + 1))[:n],
        lambda n: ("a@" * (n // 2 + 1))[:n],
        lambda n: ("[REDACTED]\u200b " * (n // 12 + 1))[:n],
        lambda n: ("//[REDACTED] " * (n // 13 + 1))[:n],
        lambda n: (_join("tok", "en=[REDACTED] ") * (n // 17 + 1))[:n],
        lambda n: ("curl -u " * (n // 8 + 1))[:n],
    ]
    for make in builders:
        t_50k = _median_time(make(50_000))
        t_100k = _median_time(make(100_000))
        t_200k = _median_time(make(200_000))
        assert t_50k < 0.30, f"50k took {t_50k:.4f}s"
        assert t_100k < 0.30, f"100k took {t_100k:.4f}s"
        ratio = t_200k / max(t_50k, 1e-6)
        assert ratio < 10.0, f"non-linear 4x ratio {ratio:.2f}x (50k={t_50k:.4f}s, 200k={t_200k:.4f}s)"
