"""Tests for hardened Claude session-finder adapter and diagnostic sanitizer."""
from __future__ import annotations

import base64
from contextlib import closing
import importlib.util
import json
import os
from pathlib import Path
import sys
import time
from unittest.mock import patch

import pytest

ADAPTER_DIR = Path(__file__).resolve().parents[1] / "skills/session-finder"
JSONL_HELPER = ADAPTER_DIR / "jsonl_session.py"
CLAUDE_ADAPTER = ADAPTER_DIR / "adapters/claude.py"


def _join(*parts: str) -> str:
    return "".join(parts)


def _load_claude(module_name: str = "test_claude_adapter_mod"):
    if "jsonl_session" not in sys.modules:
        spec_j = importlib.util.spec_from_file_location("jsonl_session", JSONL_HELPER)
        mod_j = importlib.util.module_from_spec(spec_j)
        sys.modules["jsonl_session"] = mod_j
        spec_j.loader.exec_module(mod_j)
    spec = importlib.util.spec_from_file_location(module_name, CLAUDE_ADAPTER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _count_open_fds() -> int:
    fd_dir = Path("/proc/self/fd")
    if fd_dir.is_dir():
        return len(list(fd_dir.iterdir()))
    return -1


@pytest.fixture
def claude():
    return _load_claude()


def test_default_root_fallback_when_home_raises(monkeypatch):
    def boom():
        raise RuntimeError("no home")

    with patch.object(Path, "home", staticmethod(boom)):
        mod = _load_claude("test_claude_no_home")
    assert mod.ROOT is None
    assert mod.PASEO_ROOT is None
    with patch.dict(os.environ, {}, clear=False):
        os.environ.pop("CLAUDE_PROJECTS_DIR", None)
        os.environ.pop("PASEO_AGENTS_DIR", None)
        assert list(mod.sessions()) == []


def test_directory_rejects_nul_and_uses_cloexec(claude, tmp_path):
    with pytest.raises(ValueError, match="NUL"):
        with claude._directory(str(tmp_path) + "\x00bad"):
            pass

    captured_flags = []
    real_open = os.open

    def spy_open(path, flags, *args, **kwargs):
        captured_flags.append(flags)
        return real_open(path, flags, *args, **kwargs)

    with patch.object(os, "open", side_effect=spy_open):
        with claude._directory(tmp_path) as fd:
            assert fd >= 0
    if hasattr(os, "O_CLOEXEC"):
        assert captured_flags and (captured_flags[0] & os.O_CLOEXEC)


def test_directory_safe_close_on_oserror(claude, tmp_path):
    real_close = os.close
    fd_box = []

    def bad_close(fd):
        real_close(fd)
        fd_box.append(fd)
        raise OSError("already closed")

    with patch.object(os, "close", side_effect=bad_close):
        with claude._directory(tmp_path) as fd:
            assert fd >= 0
    assert fd_box


def test_source_files_handles_errors_budgets_and_early_close(claude, tmp_path, monkeypatch):
    # Missing, non-directory, NUL, and symlink roots return cleanly.
    assert list(claude._source_files(tmp_path / "missing", ".jsonl")) == []
    reg = tmp_path / "plain.txt"
    reg.write_text("hi")
    assert list(claude._source_files(reg, ".jsonl")) == []
    assert list(claude._source_files(str(tmp_path) + "\x00x", ".jsonl")) == []
    link_root = tmp_path / "link_root"
    link_root.symlink_to(tmp_path, target_is_directory=True)
    assert list(claude._source_files(link_root, ".jsonl")) == []

    # PermissionError on root is swallowed cleanly.
    def deny(*args, **kwargs):
        raise PermissionError("denied")

    with patch.object(os, "open", side_effect=deny):
        assert list(claude._source_files(tmp_path, ".jsonl")) == []

    # Bucket and file budgets bound scanning.
    root = tmp_path / "projects"
    b1 = root / "b1"
    b2 = root / "b2"
    b1.mkdir(parents=True)
    b2.mkdir(parents=True)
    (b1 / "one.jsonl").write_text("{}\n")
    (b1 / "two.jsonl").write_text("{}\n")
    (b2 / "three.jsonl").write_text("{}\n")

    with monkeypatch.context() as mc:
        mc.setattr(claude, "MAX_BUCKETS", 1)
        with pytest.raises(ValueError, match="bucket scan budget"):
            list(claude._source_files(root, ".jsonl"))

    with monkeypatch.context() as mc:
        mc.setattr(claude, "MAX_SCAN_FILES", 1)
        with pytest.raises(ValueError, match="file scan budget"):
            list(claude._source_files(root, ".jsonl"))

    # Early generator close leaks zero file descriptors.
    before = _count_open_fds()
    for _ in range(10):
        with closing(claude._source_files(root, ".jsonl")) as gen:
            item = next(gen)
            assert item[0].suffix == ".jsonl"
    after = _count_open_fds()
    if before >= 0:
        assert after == before


def test_agents_strict_json_and_ranking(claude, tmp_path):
    project = tmp_path / "p"
    project.mkdir()
    sid = "11111111-1111-4111-8111-111111111111"
    low_id = "22222222-2222-4222-8222-222222222222"
    high_id = "33333333-3333-4333-8333-333333333333"
    (project / "nan.json").write_text(
        '{"id":"' + high_id + '","provider":"claude","updatedAt":"2026-12-99",'
        '"runtimeInfo":{"sessionId":"' + sid + '"},"extra":NaN}'
    )
    (project / "inf.json").write_text(
        '{"id":"' + high_id + '","provider":"claude","updatedAt":"2026-12-99",'
        '"runtimeInfo":{"sessionId":"' + sid + '"},"extra":Infinity}'
    )
    (project / "bad_utf8.json").write_bytes(b"\xff\xfe\x00")
    (project / "deep.json").write_text("[" * 5000 + "]" * 5000)
    (project / "big.json").write_text(" " * (claude.METADATA_BYTES + 5))
    (project / "falsy_title.json").write_text(json.dumps({
        "id": high_id, "provider": "claude", "updatedAt": "2026-12-20",
        "title": False, "runtimeInfo": {"sessionId": sid},
    }))
    (project / "low.json").write_text(json.dumps({
        "id": low_id, "provider": "claude", "updatedAt": "2026-11-01",
        "title": "Low", "cwd": "/low", "runtimeInfo": {"sessionId": sid},
    }))
    (project / "high.json").write_text(json.dumps({
        "id": high_id, "provider": "claude", "updatedAt": "2026-11-02",
        "title": "High", "cwd": "/high", "persistence": {"sessionId": sid},
    }))
    assert claude._agents(tmp_path) == {sid: ("2026-11-02", high_id, "High", "/high")}


def test_read_strict_json_recursion_redaction_and_missing_stat(claude, tmp_path):
    root = tmp_path / "projects"
    bucket = root / "b"
    bucket.mkdir(parents=True)
    sid = "11111111-1111-4111-8111-111111111111"
    log = bucket / f"{sid}.jsonl"

    # Reject NaN and Infinity.
    for const in ("NaN", "Infinity", "-Infinity"):
        log.write_text('{"type":"user","x":' + const + '}\n')
        snap = log.stat()
        with log.open("rb") as fh:
            with pytest.raises(ValueError, match="invalid JSON"):
                claude._read(log, fh, ("", "", "", ""), snap)

    # RecursionError converts to ValueError cleanly across Python versions.
    log.write_text('{"a": 1}\n')
    snap = log.stat()
    with log.open("rb") as fh:
        with patch.object(json, "loads", side_effect=RecursionError("max depth")):
            with pytest.raises(ValueError, match="nesting limit"):
                claude._read(log, fh, ("", "", "", ""), snap)

    # Invalid JSON containing a synthetic secret redacts it in the raised error message.
    fake_tok = _join("gh", "p_", "AbCd", "EfGh", "IjKl", "MnOp", "123456")
    log.write_text('{"bad": ' + fake_tok + '}\n')
    snap = log.stat()
    with log.open("rb") as fh:
        with patch.object(json, "loads", side_effect=ValueError(f"bad near {fake_tok}")):
            with pytest.raises(ValueError) as exc_info:
                claude._read(log, fh, ("", "", "", ""), snap)
    assert _join("AbCd", "EfGh", "IjKl") not in str(exc_info.value)

    # Non-UTF-8 record raises ValueError.
    log.write_bytes(b"\xff\xfe\n")
    snap = log.stat()
    with log.open("rb") as fh:
        with pytest.raises(ValueError, match="valid UTF-8"):
            claude._read(log, fh, ("", "", "", ""), snap)

    # Unlinked transcript during refresh triggers OSError -> ValueError("moved during refresh").
    log.write_text(json.dumps({"type": "user", "message": {"content": "hello"}}) + "\n")
    snap = log.stat()
    with log.open("rb") as fh:
        log.unlink()
        with pytest.raises(ValueError, match="moved during refresh"):
            claude._read(log, fh, ("", "", "", ""), snap)

    # Control text inside indexed messages is preserved verbatim for downstream escaping.
    ctrl_msg = "needle \u009b31m"
    log.write_text(json.dumps({"type": "user", "message": {"content": ctrl_msg}}) + "\n")
    snap = log.stat()
    with log.open("rb") as fh:
        _, _, messages = claude._read(log, fh, ("", "", "", ""), snap)
    assert messages == [("user", ctrl_msg)]


def test_sessions_env_validation_fallback_and_schema(claude, tmp_path):
    root = tmp_path / "projects"
    bucket = root / "b"
    bucket.mkdir(parents=True)
    sid = "11111111-1111-4111-8111-111111111111"
    (bucket / f"{sid}.jsonl").write_text(
        json.dumps({"type": "user", "message": {"content": "ok"}}) + "\n"
    )
    # Empty env vars fall back to module ROOT / PASEO_ROOT.
    with patch.object(claude, "ROOT", root), patch.object(claude, "PASEO_ROOT", tmp_path / "absent"):
        with patch.dict(os.environ, {"CLAUDE_PROJECTS_DIR": "", "PASEO_AGENTS_DIR": ""}, clear=False):
            with closing(claude.sessions()) as gen:
                entry = next(gen)
    assert set(entry.keys()) == {"key", "sid", "fp", "mtime", "paseo_id", "paseo_updated", "load"}
    assert entry["sid"] == sid

    # Reject NUL (simulated via plain dict since POSIX environ forbids NUL), control chars, and blank HOME ~.
    for env_key in ("CLAUDE_PROJECTS_DIR", "PASEO_AGENTS_DIR"):
        fake_env = dict(os.environ)
        fake_env[env_key] = "/tmp/a\x00b"
        with patch.object(claude.os, "environ", fake_env):
            with pytest.raises(ValueError, match="control character"):
                list(claude.sessions())
        for bad_val in ("/tmp/a\nb", "/tmp/a\x1b[31mb", "/tmp/a\x9bb"):
            with patch.dict(os.environ, {env_key: bad_val}, clear=False):
                with pytest.raises(ValueError, match="control character"):
                    list(claude.sessions())
        with patch.dict(os.environ, {env_key: "~/projects", "HOME": ""}, clear=False):
            with pytest.raises(ValueError, match="empty HOME"):
                list(claude.sessions())
        with patch.dict(os.environ, {env_key: "~no_such_user_ade_xyz/projects"}, clear=False):
            with pytest.raises(ValueError, match="could not expand"):
                list(claude.sessions())

    # Fingerprint rejects non-finite values via allow_nan=False.
    with patch.object(claude, "ROOT", root), patch.object(claude, "PASEO_ROOT", tmp_path / "absent"):
        with patch.dict(os.environ, {"CLAUDE_PROJECTS_DIR": str(root), "PASEO_AGENTS_DIR": ""}, clear=False):
            real_dumps = json.dumps
            seen_kwargs = []

            def spy_dumps(obj, **kwargs):
                seen_kwargs.append(kwargs)
                return real_dumps(obj, **kwargs)

            with patch.object(json, "dumps", side_effect=spy_dumps):
                with closing(claude.sessions()) as gen:
                    next(gen)
    assert seen_kwargs and seen_kwargs[0].get("allow_nan") is False


def test_sanitize_diagnostic_ansi_and_controls(claude):
    san = claude.sanitize_diagnostic
    probes = [
        "\x1b[31mhello\x1b[0m",
        "\x1b[38;2;255;0;0mred\x1b[0m",
        "\x1b[38;5;196mred\x1b[0m",
        "\x1b[2J\x1b[Hok",
        "\x1b[?25lhide\x1b[?25h",
        "\x1b[31;42",
        "\x9b31mhi\x9b0m",
        "\x1b]0;evil\x07safe",
        "\x1b]52;c;abcd\x1b\\safe",
        "\x9d0;evil\x9csafe",
        "\x1b]8;;https://evil.example\x1b\\link\x1b]8;;\x1b\\",
        "\x1b]0;spoof",
        "\x1bP1$r0\x1b\\ok",
        "\x90dcs\x9cok",
        "\x1b_Gabc\x1b\\ok",
        "\x9fapc\x9cok",
        "\x1b^priv\x1b\\ok",
        "\x9epm\x9cok",
        "\x1bXsos\x1b\\ok",
        "\x98sos\x9cok",
        "\x1bcok\x1b(B",
        "ok\x1b",
        "ab\u200bcd\u200cef\u200dgh\ufeff",
        "a\u202eb\u2066c\u2069d\u200e\u200fe\u061c",
        "a\x00\x07\x08\x0b\x0c\x1f\x7f\x80\x85\x9cb",
        "a\u2028b\u2029c\r\nd\ne\tf",
        "ok\ud800bad\udfffend",
    ]
    assert len(probes) >= 25
    for probe in probes:
        out = san(probe)
        assert out == san(out)
        assert not any(
            ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F or 0xD800 <= ord(ch) <= 0xDFFF
            or ch in "\u200b\u200c\u200d\u200e\u200f\u2028\u2029\u202a\u202e\u2066\u2069\ufeff\u061c"
            for ch in out
        )
        for bad_word in ("evil", "spoof", "dcs", "apc"):
            assert bad_word not in out


def test_sanitize_diagnostic_preservation(claude):
    san = claude.sanitize_diagnostic
    samples = [
        "Invalid bearer token provided; bearer authentication required",
        "Unexpected token count exceeded; tokenization failed",
        "token_ttl=3600 max_tokens=2048 token_type=bearer",
        "git push -u origin cloud/feature-branch",
        "see https://example.com and run git push -u origin main",
        "session 11111111-1111-4111-8111-111111111111 missing",
        "https://github.com/frdminc/djbclark-ade/pull/1234?page=2&limit=50",
        "Expecting value: line 1 column 1 (char 0)",
        "curl --user-agent myagent --basic https://example.com",
        "100% done; https://example.com/a?note=50%25&token_ttl%3D3600",
        "Digest authentication is required for this endpoint",
        "contact mailto:alice@example.com for help",
        "https://example.com/@alice/post",
        "git@github.com:frdminc/djbclark-ade.git",
        "/services/Team/Billing/info",
    ]
    for sample in samples:
        out = san(sample)
        assert out == sample
        assert san(out) == out


def test_sanitize_diagnostic_secrets_and_idempotence(claude):
    san = claude.sanitize_diagnostic
    sec = _join("S3CR", "3T_V", "AL_998877")
    tok24 = _join("AbCd", "EfGh", "IjKl", "MnOp", "QrSt", "1234")
    tok_mid = tok24[:12]
    hex32 = _join("0123", "4567", "89ab", "cdef") * 2
    hex16 = hex32[:16]
    b64der = base64.b64encode(b"\x30\x82\x02\x00" + b"Q" * 70).decode()
    b64der_ec = base64.b64encode(b"\x30\x81\x99" + b"R" * 70).decode()
    b64der_ed25519 = base64.b64encode(
        b"\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20" + b"S" * 32
    ).decode()
    b64der_ed25519_long = base64.b64encode(
        b"\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20" + b"S" * 60
    ).decode()
    probes = [
        # trail_cli (7+)
        (_join("cmd --to", "ken ", sec), sec),
        (_join("cmd --to", "ken=", sec), sec),
        (_join("cmd --pass", "word \"my sp ", sec, "\""), sec),
        (_join("cmd --pass", "word \"", sec), sec),
        (_join("cmd --api-", "key ", sec), sec),
        (_join("curl -u bob:", sec), sec),
        (_join("curl -ubob:", sec), sec),
        (_join("curl -H \"Auth", "orization: Bea", "rer ", sec, "\""), sec),
        (_join("mysql -u root -p", sec), sec),
        (_join("redis-cli -a ", sec), sec),
        (_join("sshpass -p ", sec, " ssh host"), sec),
        # OVH (3+)
        (_join("OVH_CONSUMER_", "KEY=", sec), sec),
        (_join("{\"consu", "merKey\": \"", sec, "\"}"), sec),
        (_join("ovh_app_", "secret=", sec), sec),
        (_join("X-Ovh-Sig", "nature: $1$", "a1b2c3d4" * 5), "a1b2c3d4" * 5),
        (_join("ovh_s", "ig=", sec), sec),
        # age (>=20)
        (_join("AGE-SECRET-", "KEY-1", "Q" * 20), "Q" * 20),
        (_join("AGE-SECRET-", "KEY-1", _join("QPZR", "Y9X8", "GF2T", "VDW0") * 4), _join("QPZR", "Y9X8")),
        # discord short & rel
        (_join("https://discord.com/api/web", "hooks/12345/", sec), sec),
        (_join("https://discord.com/api/web", "hooks/12345/", sec), "12345"),
        (_join("/api/v10/web", "hooks/7/", sec), sec),
        (_join("/web", "hooks/1/", sec), sec),
        (_join("https://ptb.discordapp.com/api/web", "hooks/", "9" * 22, "/", sec), "9" * 22),
        # slack short & gov
        (_join("https://hooks.sl", "ack.com/services/T1/B2/", sec), sec),
        (_join("https://hooks.slack-", "gov.com/services/T123/B456/", sec), sec),
        (_join("/services/T12/B34/", sec), sec),
        # headerless escaped PPK (3 variants + MAC-only + headered)
        (_join("PuTTY-User-Key-", "File-3: ssh-ed25519\\nEncryp", "tion: none\\nPublic-Lines: 1\\nAAAA", "BBBB\\nPrivate-Lines: 1\\n", "ZZZZYYYYXXXX", "\\nPrivate-MAC: deadbeef0123456789"), "ZZZZYYYYXXXX"),
        (_join("Encryp", "tion: aes256-cbc\\nPublic-Lines: 1\\nAAAA", "BBBB\\nPrivate-Lines: 1\\n", "SECR3TBODY12345", "\\nPrivate-MAC: deadbeef0123456789"), "SECR3TBODY12345"),
        (_join("Public-Lines: 1\\nAAAA", "BBBB\\nPrivate-Lines: 1\\n", "SECR3TBODY12345", "\\nPrivate-MAC: deadbeef0123456789"), "SECR3TBODY12345"),
        (_join("Private-Lines: 1\\n", "SECR3TBODY12345", "\\/AAAA"), "SECR3TBODY12345"),
        (_join("Private-Lines: 1\\\\n", "SECR3TBODY12345", "\\\\nPrivate-MAC: deadbeef0123456789"), "SECR3TBODY12345"),
        (_join("Private-Lines: 2\\r\\n", "SECR3TBODY12345", "\\r\\n", "PART2BODY67890"), "PART2BODY67890"),
        (_join("Private-", "MAC: deadbeef0123456789abcdef"), "deadbeef0123456789"),
        (_join("Private-", "Hash: cafebabe0123456789abcdef"), "cafebabe0123456789"),
        (_join("Argon2-", "Salt: ", hex32), hex16),
        # PEM closed & unclosed
        (_join("-----BEG", "IN RSA PRIVATE KEY-----\n", "MIIE", "FAKEBODY\n", "-----E", "ND RSA PRIVATE KEY----- ok"), "FAKEBODY"),
        (_join("-----BEG", "IN OPENSSH PRIVATE KEY-----\n", "b3BlbnNzaC", "FAKEBODY"), "FAKEBODY"),
        # DER PKCS#8 (>=80 and Ed25519 MC4CAQAw >=64)
        (b64der, b64der[:30]),
        (b64der_ec, b64der_ec[:30]),
        (_join("key=", b64der), b64der[:30]),
        (b64der_ed25519, b64der_ed25519[:20]),
        (b64der_ed25519_long, b64der_ed25519_long[:20]),
        (_join("key=", b64der_ed25519), b64der_ed25519[:20]),
        (_join("MC4", "CAQAw", "Q\\/R" * 19), _join("MC4", "CAQAw")),
        (b64der_ed25519.replace("+", "%2B").replace("/", "%2F").replace("=", "%3D"), b64der_ed25519[:20]),
        # URIs
        (_join("https://user:p%40ss%2F", sec, "@example.com/path"), sec),
        (_join("user:p%2F", sec, "@/var/run/app.sock"), sec),
        (_join("user:p%40", sec, "@db.internal/app"), sec),
        (_join("user:pa", "ss@host%2Fpath"), _join("pa", "ss")),
        (_join("user%3Ap%2F", sec, "%40host%2Fdb"), sec),
        (_join("//user:p%40", sec, "@example.com/x"), sec),
        # enc1 / enc2
        (_join("https%3A%2F%2Fuser%3A", sec, "%40example.com%2Fapi"), sec),
        (_join("https%253A%252F%252Fuser%253A", sec, "%2540example.com%252Fapi"), sec),
        (_join("api_", "key%3D", sec), sec),
        (_join("api_", "key%253D", sec), sec),
        (_join("Auth", "orization%3A%20Bea", "rer%20", sec), sec),
        (_join("Auth", "orization%253A%2520Bea", "rer%2520", sec), sec),
        (_join("gh", "p%5F", tok24), tok_mid),
        (_join("gh", "p%255F", tok24), tok_mid),
        # digest / digest_standalone
        (_join("Auth", "orization: Dig", "est username=\"bob\", nonce=\"", sec, "\", response=\"deadbeef1234\""), sec),
        (_join("Dig", "est username=\"bob\", realm=\"api\", nonce=\"", sec, "\", response=\"deadbeef1234\""), sec),
        (_join("Dig", "est ", hex32), hex16),
        (_join("dig", "est=", sec), sec),
        # 30+ extra token formats
        (_join("sk-", "ant-", "api03-", tok24), tok_mid),
        (_join("sk-", "proj-", tok24), tok_mid),
        (_join("sk-", "or-v1-", hex32), hex16),
        (_join("gh", "p_", tok24), tok_mid),
        (_join("github_", "pat_", tok24), tok_mid),
        (_join("gl", "pat-", tok24), tok_mid),
        (_join("AK", "IA", "IOSF", "ODNN", "7EXA", "MPLE"), _join("IOSF", "ODNN", "7EXA")),
        (_join("AI", "za", "SyA1", tok24), tok_mid),
        (_join("ya", "29.", tok24), tok_mid),
        (_join("GOC", "SPX-", tok24), tok_mid),
        (_join("sk_", "live_", tok24), tok_mid),
        (_join("wh", "sec_", tok24), tok_mid),
        (_join("xo", "xb-", "12345-67890-abcdef"), "abcdef"),
        (_join("xo", "xe.xoxp-", "1-12345-67890-abcdef"), "abcdef"),
        (_join("xa", "pp-1-A12345-67890-abcdef"), "abcdef"),
        (_join("np", "m_", tok24), tok_mid),
        (_join("py", "pi-", "AgEI", tok24), tok_mid),
        (_join("h", "f_", tok24), tok_mid),
        (_join("r", "8_", tok24), tok_mid),
        (_join("gs", "k_", tok24), tok_mid),
        (_join("xa", "i-", tok24), tok_mid),
        (_join("pp", "lx-", tok24), tok_mid),
        (_join("S", "G.", tok24, ".", tok24), tok_mid),
        (_join("ke", "y-", hex32), hex16),
        (_join("shp", "at_", hex32), hex16),
        (_join("lin_", "api_", tok24), tok_mid),
        (_join("nt", "n_", tok24), tok_mid),
        (_join("da", "pi", hex32), hex16),
        (_join("hv", "s.", tok24), tok_mid),
        (_join("do", "p_v1_", hex32, hex16), hex16),
        (_join("cf", "ut_", tok24), tok_mid),
        (_join("vc", "p_", tok24), tok_mid),
        (_join("sb", "p_", hex32), hex16),
        (_join("dckr_", "pat_", tok24), tok_mid),
        (_join("eyJ", "hbGci", "OiJIUzI1NiJ9.", "eyJ", "zdWIi", "OiIxMjM0NTYifQ.", tok24), tok_mid),
        (_join("123456789:", "AA", tok24, "abcd"), tok_mid),
        (_join("tskey-", "auth-", "k1234", "5CNT", "RL-", tok24), tok_mid),
        (_join("f", "c-", hex32), hex16),
        (_join("r", "e_", tok24), tok_mid),
        (_join("S", "K", hex32), hex16),
        (_join(hex32, "-us14"), hex16),
        (_join("dp.", "pt.", tok24), tok_mid),
        (_join("pu", "l-", hex32), hex16),
        (_join("gl", "sa_", tok24), tok_mid),
        (_join("sntr", "ys_", tok24), tok_mid),
        (_join("pscale_", "tkn_", tok24), tok_mid),
        (_join("fig", "d_", tok24), tok_mid),
        (_join("nf", "p_", tok24), tok_mid),
        (_join("sha", "256~", tok24), tok_mid),
        (_join("M", "T" * 24, ".", "AbCdEf", ".", "X" * 28), "X" * 16),
        (_join("mf", "a.", tok24), tok_mid),
        # Split with invisible / ANSI controls
        (_join("gh", "p_\u200b", tok24), tok_mid),
        (_join("sk-\x1b[31m", "ant-", tok24), tok_mid),
        (_join("AI", "za\u202e", "SyA1", tok24), tok_mid),
    ]
    for probe, marker in probes:
        out = san(probe)
        assert marker not in out, f"leaked {marker!r} in {out!r}"
        assert out == san(out), f"not idempotent: {out!r}"

    # Truncation with max_len never leaves a split placeholder.
    trunc = san(_join("prefix ", "gh", "p_", "AbCdEfGhIjKlMnOp123456"), max_len=10)
    assert "[RED" not in trunc


def test_sanitize_diagnostic_linear_time_and_scaling(claude):
    san = claude.sanitize_diagnostic

    def best_time(payload: str) -> float:
        samples = []
        for _ in range(3):
            t0 = time.perf_counter()
            san(payload)
            samples.append(time.perf_counter() - t0)
        return min(samples)

    # Verify 4x linear scaling ratio stays well below quadratic (16x) before
    # running the heavy 100k burst loop.
    for unit in (
        "a:b@",
        "a%20",
        _join("pass", "word=abc123 "),
        "--token ",
        "https%253A%252F%252F",
        "https://a@ ",
        '\\"to' + 'ken\\":\\"',
        "=//[REDACTED] ",
        "https://[REDACTED] a ",
    ):
        small = unit * 1_000
        large = small * 4
        t_small = max(best_time(small), 1e-4)
        t_large = best_time(large)
        assert t_large / t_small < 8.0

    adversarial_100k = [
        "a" * 100_000,
        "sk-" * 33_000,
        "MII" * 33_000,
        "https://" * 12_500,
        "Private-Lines: 1\n" * 6_000,
        "\x1b[" * 50_000,
        "\x1bP" * 50_000,
        "%" * 100_000,
        "a%20" * 25_000,
        "Bearer " * 14_000,
        "--token " * 12_500,
        _join("pass", "word=") * 11_000,
        _join("-----BEG", "IN PRIVATE KEY-----") * 3_500,
        "a:b@" * 25_000 + "x/y",
        '--token "' + "a" * 100_000,
        "https%253A%252F%252F" * 2_630,
        "https://a@ " * 4_545,
        "a%20b%40c%2f" * 4_166,
        "https://" + "a@" * 25_000,
        '{\\"a\\":\\"b\\"}' * 4_166,
        "//a=" * 12_500 + "[REDACTED]",
        "=//" * 16_666 + "[REDACTED]",
        "=//[REDACTED] " * 3_571,
        "url=//[REDACTED] [REDACTED] " * 1_850,
        "[REDACTED] " * 4_545,
        "https://[REDACTED] " * 2_631,
        "https://[REDACTED] a " * 2_380 + "@example.com",
        "M" * 100_000,
        "MC4" * 33_333,
        _join("MC4", "CAQAw") * 12_500,
        "a@/" * 16_666,
        "token=[REDACTED] " * 2_900,
        "curl -u " * 12_500,
    ]
    for payload in adversarial_100k:
        assert best_time(payload) < 0.30


def test_sanitize_diagnostic_smuggling_json_esc_prose_and_delims(claude):
    san = claude.sanitize_diagnostic
    sec = _join("S3CR", "3T_V", "AL_998877")
    probes = [
        _join("to", "ken=[REDACTED] ", sec),
        _join("to", "ken: [REDACTED] ", sec),
        _join("to", "ken=[REDACTED] ", sec, "@example.com/p"),
        _join("to", "ken=[REDACTED] https://[REDACTED]/", sec, "@example.com/p"),
        _join("to", "ken=[REDACTED] https://[REDACTED]/", sec, "/p"),
        _join("to", "ken=[REDACTED] //", sec, "@example.com/p"),
        _join("to", "ken=[REDACTED] https://u:", sec, "@example.com/p"),
        _join("to", "ken=[REDACTED] to", "ken=[REDACTED] ", sec),
        _join("https://[REDACTED]/", sec, "/x@example.com/p"),
        _join("https://[REDACTED]/", sec, "/[REDACTED]@example.com/p"),
        _join("https://[REDACTED]@", sec, "/p"),
        _join("https://[REDACTED]@/", sec, "/p"),
        _join("https://[REDACTED]%2f", sec, "%40example.com/p"),
        _join("https://[REDACTED]/", sec, "%40example.com/p"),
        _join("https://[REDACTED]%40", sec, "/p"),
        _join("https://[REDACTED]%252f", sec, "%2540example.com/p"),
        _join("https://[REDACTED] ", sec, "@example.com/p"),
        _join("https://[REDACTED] ", sec, " @example.com/p"),
        _join("https://[REDACTED]", sec, " @example.com/p"),
        _join("https://[REDACTED]/", sec, " @example.com/p"),
        _join("https://[REDACTED]:", sec, " @example.com/p"),
        _join("https://[REDACTED] ", sec, " [REDACTED]@example.com/p"),
        _join("https://[REDACTED] ", sec, " %40example.com/p"),
        _join("https://[REDACTED] ", sec, " %2540example.com/p"),
        _join("https://[REDACTED] ", sec, " @/", sec, "/p"),
        _join("https://user:[REDACTED] ", sec, "@example.com/p"),
        _join("//[REDACTED] ", sec, "@example.com/p"),
        _join("//[REDACTED]", sec, " @example.com/p"),
        _join("[REDACTED]", sec, " @example.com/p"),
        _join("[REDACTED] ", sec, "@example.com/p"),
        _join("[REDACTED] ", sec, " @example.com/p"),
        _join("to", "ken=[REDACTED] https://[REDACTED] ", sec, "@example.com/p"),
        _join("https://[REDACTED] [REDACTED] ", sec),
        _join("https://[REDACTED] [REDACTED] ", sec, "@example.com/p"),
        _join("https://[REDACTED] ", sec, "@example.com/@alice/post"),
        _join("to", "ken=//[REDACTED] [REDACTED] ", sec),
        _join("to", "ken=[REDACTED]//[REDACTED] ", sec),
        _join("to", "ken=[REDACTED] [REDACTED] ", sec),
        _join("to", "ken=[REDACTED] a=//[REDACTED] [REDACTED] ", sec),
        _join("//= [REDACTED] ", sec, "@example.com/p"),
        _join("=//[REDACTED] [REDACTED] ", sec),
        _join("url=//[REDACTED] [REDACTED] ", sec),
        _join("x=//[REDACTED] [REDACTED] ", sec),
        _join("https://a/b=//[REDACTED] [REDACTED] ", sec),
        _join("https://example.com/p?q=//[REDACTED] [REDACTED] ", sec),
        _join("url=//[REDACTED] ", sec),
        _join("url=//[REDACTED] [REDACTED] ", sec, "@example.com/p"),
        _join("url=//[REDACTED] [REDACTED] ", sec, " @example.com/p"),
        _join("url=//[REDACTED] [REDACTED] ", sec, ","),
        _join("url= //[REDACTED] [REDACTED] ", sec),
        _join("url=// [REDACTED] [REDACTED] ", sec),
        _join("https://x=[REDACTED] ", sec, "@example.com/p"),
        _join("https://x=//[REDACTED] [REDACTED] ", sec, "@example.com/p"),
        _join("/", sec, "@example.com/p"),
        _join("//", sec, "@example.com/p"),
        _join("/:", sec, "@example.com/p"),
        _join(":/", sec, "@example.com/p"),
        _join("/", sec, ":@example.com/p"),
        _join("/u:", sec, "@example.com/p"),
        _join("/:", sec, ":@example.com/p"),
        _join("//u/", sec, ":@example.com/p"),
        _join("[REDACTED]@", sec),
        _join("[REDACTED]@", sec, "/p"),
        _join("[REDACTED]%40", sec),
        _join("cmd --bea", "rer //[REDACTED] [REDACTED] ", sec),
        _join("cmd --oauth2-bea", "rer //[REDACTED] [REDACTED] ", sec),
        _join("Auth", "orization: Bea", "rer //[REDACTED] [REDACTED] ", sec),
        _join("Auth", "orization: Bea", "rer [REDACTED] [REDACTED] ", sec),
        _join("Auth", "orization: Bea", "rer [REDACTED]//[REDACTED] ", sec),
        _join("https://example.com/", sec, "@/p"),
        _join("https://example.com/", sec, "%40%2fp"),
        _join("https://example.com/", sec, "%2540%252fp"),
        _join(sec, "@/p"),
        _join("/", sec, "@/p"),
        _join(sec, "%40%2fp"),
        _join('{\\"to', 'ken\\":\\"', sec, '\\"}'),
        _join('{\\\\"to', 'ken\\\\":\\\\"', sec, '\\\\"}'),
        _join('{\\"to', 'ken\\": \\"', sec, '\\",\\"ok\\":true}'),
        _join('\\"to', 'ken\\":\\"', sec),
        _join('\\"to', 'ken\\":', sec),
        _join('{\\"pass', 'word\\":\\"', sec, '\\"}'),
        _join('{\\"pass', 'word\\":\\"my pass ', sec, '\\"}'),
        _join('{\\"Auth', 'orization\\":\\"Bea', 'rer ', sec, '\\"}'),
        _join("the pass", "word is ", sec),
        _join("auth pass", "word is ", sec),
        _join("auth failed, pass", "word was ", sec, "."),
        _join("the pass", "word for admin is ", sec),
        _join("the pass", "word is '", sec, "'"),
        _join("the pass", "word is \"", sec, "\""),
    ]
    for probe in probes:
        out = san(probe)
        assert sec not in out, f"leaked in {out!r}"
        assert out == san(out), f"not idempotent: {out!r}"

    # CLI trailing delimiter preservation (7/7) and idempotence.
    trail_cases = [
        (_join("curl -u bob:", sec), "curl -u [REDACTED]"),
        (_join("curl -u bob:", sec, ","), "curl -u [REDACTED],"),
        (_join("curl -u bob:", sec, "; done"), "curl -u [REDACTED]; done"),
        (_join("curl -u bob:", sec, "."), "curl -u [REDACTED]."),
        (_join("(curl -u bob:", sec, ")"), "(curl -u [REDACTED])"),
        (_join('curl -u "bob:', sec, '"'), 'curl -u "[REDACTED]"'),
        (_join("curl -u 'bob:", sec, "'"), "curl -u '[REDACTED]'"),
    ]
    for probe, expected in trail_cases:
        out = san(probe)
        assert out == expected
        assert san(out) == out

    # CRLF header collapse preserves trailing header and stays idempotent.
    crlf = san(_join("ok Auth", "orization: Bea", "rer ", sec, "\r\nX-Ok: 1"))
    assert crlf == "ok Authorization: Bearer [REDACTED] X-Ok: 1"
    assert san(crlf) == crlf

    # //= [REDACTED]@host and =//[REDACTED] [REDACTED] collapse once and stay idempotent.
    dseq = san("//= [REDACTED]@example.com/p")
    assert dseq == "//[REDACTED]@example.com/p"
    assert san(dseq) == dseq
    assert san(_join("=//[REDACTED] [REDACTED] ", sec)) == "=//[REDACTED]"
    assert san(_join("to", "ken=//[REDACTED] [REDACTED] ", sec)) == "token=[REDACTED]"
    assert san(_join("https://[REDACTED] ", sec, " @example.com/p")) == "https://[REDACTED]@example.com/p"
    assert san(_join("https://[REDACTED] ", sec, "@example.com/@alice/post")) == "https://[REDACTED]@example.com/@alice/post"

    # Additional benign preservation samples.
    preserved = [
        "hf_download_file_helper",
        "bearer good news arrived",
        "http://[REDACTED]@example.com/p",
        "https://[REDACTED]@example.com/@alice/post",
        "https://[REDACTED]@db.internal:5432/app",
        "https://[REDACTED] see alice@example.com",
        "https://[REDACTED] example.com/@alice/post",
        "https://[REDACTED] failed; contact alice@example.com",
        "https://[REDACTED] GET /api/v1",
        "url=//[REDACTED] expired",
        "url=//[REDACTED] --verbose",
        "token=[REDACTED] expired",
        "token=[REDACTED] see https://example.com/docs",
        "the password is required",
        "the password is not configured",
        "Authorization: Bearer [REDACTED] X-Ok: 1",
        '{\\"token\\":\\"bearer\\",\\"ok\\":true}',
    ]
    for sample in preserved:
        out = san(sample)
        assert out == sample
        assert san(out) == out


def test_read_join_content_blocks_incremental_budget(claude, tmp_path):
    join = claude._join_content_blocks
    assert join(
        [{"type": "text", "text": "  hi "}, {"type": "text", "text": "  "}, {"type": "text", "text": " there  "}],
        max_chars=100,
    ) == "hi \n  \n there"
    assert join(
        [{"type": "text", "text": "   "}, {"type": "text", "text": "hi"}, {"type": "text", "text": "   "}],
        max_chars=100,
    ) == "hi"
    assert join(
        [{"type": "text", "text": "a"}, {"type": "text", "text": ""}, {"type": "text", "text": "b"}],
        max_chars=4,
    ) == "a\n\nb"
    assert join([{"type": "text", "text": " " * 50}], max_chars=10) == ""
    assert join([{"type": "text", "text": "a" * 5}, {"type": "text", "text": " " * 50}], max_chars=10) == "a" * 5

    # Exceeding budget across blocks raises before joining all blocks.
    with pytest.raises(ValueError, match="indexed text budget"):
        join([{"type": "text", "text": "a" * 6}, {"type": "text", "text": "b" * 6}], max_chars=10)
    with pytest.raises(ValueError, match="indexed text budget"):
        join(
            [{"type": "text", "text": "a" * 5}, {"type": "text", "text": " " * 50}, {"type": "text", "text": "x"}],
            max_chars=10,
        )

    # _read enforces MESSAGE_CHARS and remaining TRANSCRIPT_CHARS across content blocks.
    log = tmp_path / "11111111-1111-4111-8111-111111111111.jsonl"
    rec = {"type": "user", "message": {"content": [
        {"type": "text", "text": "a" * 200_000},
        {"type": "text", "text": "b" * 100_000},
    ]}}
    log.write_text(json.dumps(rec) + "\n")
    snap = log.stat()
    with log.open("rb") as fh:
        with pytest.raises(ValueError, match="indexed text budget"):
            claude._read(log, fh, ("", "", "", ""), snap)
    rec_ok = {"type": "user", "message": {"content": [
        {"type": "text", "text": "  hello "},
        {"type": "image", "source": "ignored"},
        {"type": "text", "text": "world  "},
    ]}}
    log.write_text(json.dumps(rec_ok) + "\n")
    snap = log.stat()
    with log.open("rb") as fh:
        _, _, messages = claude._read(log, fh, ("", "", "", ""), snap)
    assert messages == [("user", "hello \nworld")]
