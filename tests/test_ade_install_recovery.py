"""Hardening tests for bin/ade_install_recovery.py (safe I/O, JSON, validation, sanitizer)."""
from __future__ import annotations

import errno
import json
import os
from pathlib import Path
import stat
import sys
import time

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "bin"))
import ade_install as ai
import ade_install_recovery as rec


def _join(*parts: str) -> str:
    return "".join(parts)


class _StrSub(str):
    pass


class _IntSub(int):
    pass


class _FloatSub(float):
    pass


class _BoolLike:
    def __bool__(self) -> bool:
        return True


def _write_ledger(state: Path, data: dict) -> Path:
    path = state / "ledger.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


# ---------------------------------------------------------------------------
# Safe I/O & atomic write tests
# ---------------------------------------------------------------------------


def test_read_regular_file_bounded_guards(tmp_path: Path) -> None:
    regular = tmp_path / "ok.txt"
    regular.write_text("hello", encoding="utf-8")
    assert rec._read_regular_file_bounded(str(regular), limit=10) == b"hello"

    with pytest.raises(ValueError, match="size limit"):
        rec._read_regular_file_bounded(str(regular), limit=4)

    with pytest.raises(ValueError, match="exact int"):
        rec._read_regular_file_bounded(str(regular), limit=_IntSub(10))

    with pytest.raises(ValueError, match="exact int"):
        rec._read_regular_file_bounded(str(regular), limit=True)

    link = tmp_path / "link.txt"
    link.symlink_to(regular)
    with pytest.raises(OSError):
        rec._read_regular_file_bounded(str(link), limit=100)

    hard = tmp_path / "hard.txt"
    os.link(regular, hard)
    with pytest.raises(OSError):
        rec._read_regular_file_bounded(str(regular), limit=100)
    hard.unlink()

    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    with pytest.raises(OSError):
        rec._read_regular_file_bounded(str(fifo), limit=100)

    bad_utf8 = tmp_path / "bad.bin"
    bad_utf8.write_bytes(b"\xff\xfe")
    raw = rec._read_regular_file_bounded(str(bad_utf8), limit=100)
    with pytest.raises(ValueError, match="UTF-8"):
        rec._decode_strict_utf8(raw)


def test_atomic_write_mode_and_fsync_errnos(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / "state" / "ledger.json"
    calls: list[str] = []
    real_fchmod = os.fchmod
    real_fsync = os.fsync
    real_replace = os.replace

    def track_fchmod(fd: int, mode: int) -> None:
        calls.append(f"fchmod:{oct(mode)}")
        real_fchmod(fd, mode)

    def track_fsync(fd: int) -> None:
        is_dir = stat.S_ISDIR(os.fstat(fd).st_mode)
        calls.append("fsync:dir" if is_dir else "fsync:file")
        real_fsync(fd)

    def track_replace(src: Path, dst: Path) -> None:
        calls.append("replace")
        real_replace(src, dst)

    monkeypatch.setattr(os, "fchmod", track_fchmod)
    monkeypatch.setattr(os, "fsync", track_fsync)
    monkeypatch.setattr(os, "replace", track_replace)
    rec._atomic_write_bytes(target, b"{}\n")
    assert target.read_bytes() == b"{}\n"
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert calls == ["fchmod:0o600", "fsync:file", "replace", "fsync:dir"]

    # Ignored dir fsync errnos succeed.
    for code in (errno.EINVAL, errno.EROFS, errno.EBADF, errno.ENOTSUP, errno.EOPNOTSUPP):
        def _ignore_dir_fsync(fd: int, _code: int = code) -> None:
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                raise OSError(_code, "unsupported")
            real_fsync(fd)

        monkeypatch.setattr(os, "fsync", _ignore_dir_fsync)
        rec._atomic_write_bytes(target, b'{"ok":true}\n')
        assert target.read_bytes() == b'{"ok":true}\n'

    # EIO and ENOSPC on dir fsync and file fsync MUST raise.
    for code in (errno.EIO, errno.ENOSPC):
        def _fail_dir_fsync(fd: int, _code: int = code) -> None:
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                raise OSError(_code, "fatal dir")
            real_fsync(fd)

        monkeypatch.setattr(os, "fsync", _fail_dir_fsync)
        with pytest.raises(OSError) as exc_info:
            rec._atomic_write_bytes(target, b'{"fail":1}\n')
        assert exc_info.value.errno == code

        def _fail_file_fsync(fd: int, _code: int = code) -> None:
            if not stat.S_ISDIR(os.fstat(fd).st_mode):
                raise OSError(_code, "fatal file")
            real_fsync(fd)

        monkeypatch.setattr(os, "fsync", _fail_file_fsync)
        with pytest.raises(OSError) as exc_info:
            rec._atomic_write_bytes(target, b'{"fail":2}\n')
        assert exc_info.value.errno == code
        assert not [p for p in target.parent.iterdir() if p.name.endswith(".tmp")]


def test_lock_state_and_scan_refuse_symlinks_and_hardlinks(tmp_path: Path) -> None:
    state = tmp_path / "state"
    state.mkdir()
    real_lock = tmp_path / "real.lock"
    real_lock.write_text("", encoding="utf-8")
    os.link(real_lock, state / "ledger.lock")
    assert rec.lock_state(state) == "held"
    assert [(f.kind, f.status) for f in rec.scan(state)] == [("state-file", "corrupt")]

    linked_state = tmp_path / "state-link"
    linked_state.symlink_to(state)
    assert rec.lock_state(linked_state) == "held"
    assert [(f.kind, f.status) for f in rec.scan(linked_state)] == [("state-file", "corrupt")]
    report, rc = rec.recover(linked_state, yes=True)
    assert rc == 1 and report["status"] == "refused"


def test_quarantine_no_clobber_and_unsafe_temp_refusal(tmp_path: Path) -> None:
    state = tmp_path / "state"
    state.mkdir()
    temp_name = "ledger.json.999999999.unknown.abc1.tmp"
    temp_path = state / temp_name
    temp_path.write_text("first", encoding="utf-8")
    stamp = "20261221T000000Z"
    qdir = state / rec.QUARANTINE_DIR
    qdir.mkdir()
    existing = qdir / f"{stamp}-{temp_name}"
    existing.write_text("precious", encoding="utf-8")

    with pytest.raises(ai.InstallError, match="already exists"):
        rec._quarantine(state, temp_name, stamp)
    assert existing.read_text(encoding="utf-8") == "precious"
    assert temp_path.exists()

    # Hardlinked temp file is reported corrupt and never moved.
    existing.unlink()
    hard_other = tmp_path / "other.tmp"
    os.link(temp_path, hard_other)
    findings = rec.scan(state)
    assert [(f.kind, f.status) for f in findings] == [("state-file", "corrupt")]
    report, rc = rec.recover(state, yes=True)
    assert rc == 1 and report["status"] == "refused"
    assert temp_path.exists()


def test_append_recovery_evidence_dir_fsync_raises_eio(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    state = tmp_path / "state"
    state.mkdir()
    real_fsync = os.fsync

    def _fail_dir(fd: int) -> None:
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError(errno.EIO, "dir io error")
        real_fsync(fd)

    monkeypatch.setattr(os, "fsync", _fail_dir)
    with pytest.raises(OSError) as exc_info:
        rec._append_recovery_evidence(state, {"event": "test"})
    assert exc_info.value.errno == errno.EIO


# ---------------------------------------------------------------------------
# Strict iterative JSON pre-parse tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "payload",
    [
        "",
        '{"a": 1, "a": 2}',
        '{"a": 1, "\\u0061": 2}',
        '{"a": NaN}',
        '{"a": Infinity}',
        '{"a": -Infinity}',
        '{"a": 1e309}',
        '{"a": "\\uD800"}',
        '{"a": "\\ud800"}',
        '{"a": "\\uDC00"}',
        '{"a": "\\uD83D\\uD83D"}',
        '{"a": "\\uD83D\\uDE00\\uDC00"}',
        '{"a": "\\\\\\uD800"}',
        '{"\\uD800": "v"}',
        '{"a": "\ud800"}',
        '{"a": "bad\x01ctrl"}',
        '{"a": ' + ("9" * 100) + "}",
        "[" * 40 + "]" * 40,
        "[" * 100_000 + "]" * 100_000,
        "{" * 10 + "1",
        "]",
        '{"a": "unterminated',
        '{"a": 1} trailing',
    ],
)
def test_parse_json_strict_rejects_malformed_inputs(payload: str) -> None:
    with pytest.raises(ValueError):
        rec._parse_json_strict(payload)


def test_parse_json_strict_accepts_valid_edge_cases() -> None:
    assert rec._parse_json_strict('{"a":"\\uD83D\\uDE00"}') == {"a": "\U0001f600"}
    assert rec._parse_json_strict('{"a":"\\\\uD800"}') == {"a": r"\uD800"}
    assert rec._parse_json_strict('{"pid": 1000000000000, "start": 1}') == {"pid": 10**12, "start": 1}
    with pytest.raises(ValueError, match="node count"):
        rec._parse_json_strict("[1,2,3,4,5]", max_nodes=4)
    with pytest.raises(ValueError, match="bytes"):
        rec._parse_json_strict('{"a":"123456"}', max_bytes=8)


def test_corrupt_ledger_variants_flagged_and_untouched(tmp_path: Path) -> None:
    state = tmp_path / "state"
    state.mkdir()
    for body in (
        '{"schema_version": 1, "entries": {"x": 1, "x": 2}}',
        '{"schema_version": 1, "entries": {"x": NaN}}',
        '{"schema_version": 1, "entries": {"x": "\\uD800"}}',
        '{"schema_version": true, "entries": {}}',
        "[]",
    ):
        (state / "ledger.json").write_text(body, encoding="utf-8")
        found = rec.scan(state)
        assert [("ledger", "corrupt")] == [(f.kind, f.status) for f in found]
        assert (state / "ledger.json").read_text(encoding="utf-8") == body

    # Huge digit pid in temp filename never crashes or hangs.
    huge = state / f"ledger.json.{'9' * 100}.unknown.abc.tmp"
    (state / "ledger.json").unlink()
    huge.write_text("{}", encoding="utf-8")
    assert [(f.kind, f.status) for f in rec.scan(state)] == [("temp-file", "orphaned")]


# ---------------------------------------------------------------------------
# Validation tests (exact types, controls, HOME)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_home",
    [
        None,
        "",
        "   ",
        "relative/dir",
        "~/home",
        "/tmp/bad\x00dir",
        "/tmp/bad\ndir",
        "/tmp/bad\x1b[31m",
        "/tmp/bad\u200bdir",
        "/tmp/bad\ud800dir",
        "/tmp/bad\u2028dir",
        "/tmp/../etc",
        "/..",
        "/a/b/..",
        " /tmp/ok",
        "/tmp/ok ",
        _StrSub("/tmp/ok"),
        123,
    ],
)
def test_validate_home_rejects_bad_values(bad_home: object, monkeypatch: pytest.MonkeyPatch) -> None:
    if bad_home is None:
        monkeypatch.delenv("HOME", raising=False)
        with pytest.raises(ValueError):
            rec._validate_home()
    else:
        with pytest.raises(ValueError):
            rec._validate_home(bad_home)


def test_validate_home_accepts_valid_absolute_and_double_dot_segment() -> None:
    assert rec._validate_home("/tmp/safe-user") == "/tmp/safe-user"
    assert rec._validate_home("/tmp/a..b/home") == "/tmp/a..b/home"


def test_exact_type_and_control_validation(tmp_path: Path) -> None:
    for bad_state in (
        str(tmp_path),
        tmp_path / ".." / tmp_path.name,
        Path(str(tmp_path) + "\x1b[31m"),
        Path(str(tmp_path) + "\u202e"),
        Path(str(tmp_path) + "\x00"),
    ):
        with pytest.raises(ai.InstallError):
            rec.scan(bad_state)

    for bad_now in (True, False, _IntSub(1), _FloatSub(1.0), float("nan"), float("inf"), float("-inf"), "1"):
        with pytest.raises(ValueError):
            rec.scan(tmp_path, now=bad_now)

    for bad_euid in (True, _IntSub(1000), -1, 1.0, "1000"):
        with pytest.raises(ValueError):
            rec.recover(tmp_path, euid=bad_euid)

    for bad_yes in (1, 0, "yes", _BoolLike()):
        with pytest.raises(ValueError):
            rec.recover(tmp_path, yes=bad_yes)

    with pytest.raises(ValueError):
        rec._validate_exact_str(_StrSub("ok"), "x")
    for bad_s in ("", "a\x00b", "a\x1b[31mb", "a\u200bb", "a\ud800b", "a\u2028b", "a\u2029b", "a\x7fb"):
        with pytest.raises(ValueError):
            rec._validate_exact_str(bad_s, "x")


def test_recover_sanitizes_json_report_secrets(tmp_path: Path) -> None:
    state = tmp_path / "state"
    state.mkdir()
    secret_tok = _join("gh", "p_", "AbCdEf1234567890abcd")
    _write_ledger(
        state,
        {
            "schema_version": 1,
            "entries": {
                "tool": {
                    "status": "pending",
                    "at": f"token={secret_tok}",
                    "owner": {"pid": 999999999, "start": 1},
                }
            },
        },
    )
    report, rc = rec.recover(state, yes=False)
    assert rc == 0
    dumped = json.dumps(report)
    assert "AbCdEf1234567890abcd" not in dumped
    assert "[REDACTED]" in dumped


# ---------------------------------------------------------------------------
# Day-1 O(N) diagnostic sanitizer tests (core + extra + ANSI + idem + pres)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "raw", "forbidden", "expected"),
    [
        # PEM
        ("pem_rsa", _join("-----BE", "GIN ", "RSA PRIVATE KEY-----\nMII", "Ebody\n-----E", "ND RSA PRIVATE KEY-----"), [_join("MII", "Ebody")], "[REDACTED]"),
        ("pem_trunc", _join("pre -----BE", "GIN ", "PRIVATE KEY-----\nsecret", "body"), [_join("secret", "body")], "pre [REDACTED]"),
        # Auth headers & schemes
        ("hdr_bearer", _join("Authori", "zation: Be", "arer tok_abc123"), ["tok_abc123"], "Authorization: [REDACTED]"),
        ("hdr_proxy", _join("Proxy-Authori", "zation: Ba", "sic dXNlcjpwYXNz"), ["dXNlcjpwYXNz"], "Proxy-Authorization: [REDACTED]"),
        ("hdr_basic", _join("Authori", "zation: Ba", "sic ", "abc:def"), ["abc:def"], "Authorization: [REDACTED]"),
        ("hdr_digest", _join("Authori", "zation: Di", "gest username=\"u\", response=\"r99\""), ["r99"], "Authorization: [REDACTED]"),
        ("st_hawk", _join("Ha", "wk id=\"dh37\", ts=\"1353\", nonce=\"j4h\", mac=\"macval99\""), ["macval99", "dh37"], "Hawk [REDACTED]"),
        ("hdr_custom", _join("Authori", "zation: CustomScheme ", "cs_tok99"), ["cs_tok99"], "Authorization: [REDACTED]"),
        ("auth_quoted", _join("Authori", "zation: \"Be", "arer qtok99\""), ["qtok99"], 'Authorization: "[REDACTED]"'),
        ("auth_json_esc", _join("{\\\"Authori", "zation\\\": \\\"Be", "arer jetok99\\\"}"), ["jetok99"], '{\\"Authorization\\": \\"[REDACTED]\\"}'),
        ("cookie_hdr", _join("Coo", "kie: sid=cval1; csrf=cval2"), ["cval1", "cval2"], "Cookie: [REDACTED]"),
        ("set_cookie_hdr", _join("Set-Coo", "kie: sid=scval1; HttpOnly; Path=/"), ["scval1"], "Set-Cookie: [REDACTED]"),
        ("x_api_key", _join("X-API-", "Key: xak_val1"), ["xak_val1"], "X-API-Key: [REDACTED]"),
        ("x_auth_token", _join("X-Auth-", "Token: xat_val1"), ["xat_val1"], "X-Auth-Token: [REDACTED]"),
        ("private_token_hdr", _join("Private-", "Token: pt_9911"), ["pt_9911"], "Private-Token: [REDACTED]"),
        ("x_amz_sec_tok", _join("X-Amz-Security-", "Token: amz_8822"), ["amz_8822"], "X-Amz-Security-Token: [REDACTED]"),
        ("standalone_sigv4", _join("AWS4-HMAC-SHA256 ", "Credential=", "AK", "IAIOSFODNN7EXAMPLE/20261221/us-east-1/s3/aws4_request, Signature=", "sig9988"), ["sig9988", "IOSFODNN7EXAMPLE"], "AWS4-HMAC-SHA256 [REDACTED]"),
        ("bearer_dquote_tok", _join("Be", "arer \"dqtok_123\""), ["dqtok_123"], 'Bearer "[REDACTED]"'),
        ("bearer_nl_folded", _join("Be", "arer\n  fbtok_123\nnext"), ["fbtok_123"], "Bearer [REDACTED]\nnext"),
        # YAML & JSON keys
        ("yaml_secret", _join("sec", "ret: ysec_99"), ["ysec_99"], "secret: [REDACTED]"),
        ("yaml_pw", _join("pass", "word: ypw_99"), ["ypw_99"], "password: [REDACTED]"),
        ("yaml_block", _join("sec", "ret: |\n  line1_sec\n  line2_sec\nok: 1"), ["line1_sec", "line2_sec"], "secret: [REDACTED]\nok: 1"),
        ("json_token", _join("{\"tok", "en\": \"jtok_99\", \"ok\": 1}"), ["jtok_99"], '{"token": "[REDACTED]", "ok": 1}'),
        ("json_apikey", _join("{\"api_", "key\": \"jak_99\", \"ok\": 1}"), ["jak_99"], '{"api_key": "[REDACTED]", "ok": 1}'),
        ("json_pw", _join("{\"pass", "word\": \"jpw_99\", \"ok\": 1}"), ["jpw_99"], '{"password": "[REDACTED]", "ok": 1}'),
        # Query, encoded query, matrix, eq
        ("q_key", "https://example.com/v1?key=" + _join("qk_", "11") + "&page=1", [_join("qk_", "11")], "https://example.com/v1?key=[REDACTED]&page=1"),
        ("q_code", "https://example.com/cb?code=" + _join("oa_", "code9") + "&state=ok", [_join("oa_", "code9")], "https://example.com/cb?code=[REDACTED]&state=ok"),
        ("q_code_pct", "https://example.com/cb%3Fcode%3D" + _join("oa_", "pc9") + "%26state%3Dok", [_join("oa_", "pc9")], "https://example.com/cb%3Fcode%3D[REDACTED]%26state%3Dok"),
        ("uri_q_sig", "https://example.com/o?X-Amz-Signature=" + _join("sig_", "aa11") + "&ok=1", [_join("sig_", "aa11")], "https://example.com/o?X-Amz-Signature=[REDACTED]&ok=1"),
        ("q_next_pct1", "https://example.com/o?token=" + _join("qp1_", "aa") + "%26next=ok", [_join("qp1_", "aa")], "https://example.com/o?token=[REDACTED]%26next=ok"),
        ("q_next_pct2", "https://example.com/o?token=" + _join("qp2_", "aa") + "%2526next=ok", [_join("qp2_", "aa")], "https://example.com/o?token=[REDACTED]%2526next=ok"),
        ("bare_q_enc_1", _join("tok", "en%3D", "bqe1_aa", "%26x%3D1"), ["bqe1_aa"], "token%3D[REDACTED]%26x%3D1"),
        ("bare_q_acc_pct", _join("access_", "token%3D", "bqap_aa", "%26x%3D1"), ["bqap_aa"], "access_token%3D[REDACTED]%26x%3D1"),
        ("matrix_jsess", "https://example.com/app;jsessionid=" + _join("JSESS", "99") + "/home", [_join("JSESS", "99")], "https://example.com/app;jsessionid=[REDACTED]/home"),
        ("bare_pct23", _join("tok", "en=", "bp23_aa", "%23frag"), ["bp23_aa"], "token=[REDACTED]%23frag"),
        ("bare_pct2523", _join("tok", "en=", "bp2523_aa", "%2523frag"), ["bp2523_aa"], "token=[REDACTED]%2523frag"),
        ("eq_dbl_slash_tok", _join("tok", "en=//", "eds_tok99"), ["eds_tok99"], "token=[REDACTED]"),
        ("eq_dbl_slash_red", _join("next=//", "[REDACTED] ", "eds_smug"), ["eds_smug"], "next=//[REDACTED]"),
        # URIs (raw, slash passwords, bare @/, bare user:pass@host, proto-rel, encoded)
        ("uri_user_pass", _join("http", "s://", "alice", ":", "pw_1", "@example.com/p"), ["pw_1"], "https://[REDACTED]@example.com/p"),
        ("slash_only_pw", _join("http", "s://", "alice", ":/", "pw_sl", "@example.com/p"), ["pw_sl"], "https://[REDACTED]@example.com/p"),
        ("empty_user_slash_pw", _join("http", "s://", ":/", "pw_es", "@example.com/p"), ["pw_es"], "https://[REDACTED]@example.com/p"),
        ("slash_in_pw", _join("http", "s://", "alice", ":", "p/w_sl", "@example.com/p"), ["p/w_sl"], "https://[REDACTED]@example.com/p"),
        ("at_slash_bare", _join("alice:", "pw_at", "@/path"), ["pw_at"], "[REDACTED]@/path"),
        ("bare_u_p_host", _join("alice", ":", "pw99", "@", "db.example.com", ":5432/app"), ["pw99"], "[REDACTED]@db.example.com:5432/app"),
        ("uri_proto_rel", _join("//", "alice", ":", "pw_pr", "@example.com/p"), ["pw_pr"], "//[REDACTED]@example.com/p"),
        ("enc_uri_pct1", _join("https%3A%2F%2F", "alice", "%3A", "ep1", "%40", "example.com%2Fpath"), ["ep1"], "https%3A%2F%2F[REDACTED]%40example.com%2Fpath"),
        ("enc_uri_pct2", _join("https%253A%252F%252F", "alice", "%253A", "ep2", "%2540", "example.com%252Fpath"), ["ep2"], "https%253A%252F%252F[REDACTED]%2540example.com%252Fpath"),
        ("enc_uri_mixed", _join("https://", "alice", ":", "em1", "%40", "example.com/path"), ["em1"], "https://[REDACTED]%40example.com/path"),
        # Token prefixes, Stripe, JWT, Discord, Slack hooks
        ("pfx_ghp", _join("gh", "p_", "AbCdEf1234567890abcd"), ["AbCdEf1234567890abcd"], "[REDACTED]"),
        ("pfx_ghpat", _join("github", "_pat_", "AbCdEf1234567890abcd"), ["AbCdEf1234567890abcd"], "[REDACTED]"),
        ("pfx_sk_proj", _join("sk-", "proj-", "AbCdEf1234567890"), ["AbCdEf1234567890"], "[REDACTED]"),
        ("pfx_sk_ant", _join("sk-", "ant-", "api03-AbCdEf1234567890"), ["AbCdEf1234567890"], "[REDACTED]"),
        ("pfx_xai", _join("xa", "i-", "AbCdEf1234567890abcd"), ["AbCdEf1234567890abcd"], "[REDACTED]"),
        ("pfx_glpat", _join("gl", "pat-", "AbCdEf1234567890abcd"), ["AbCdEf1234567890abcd"], "[REDACTED]"),
        ("pfx_ya29", _join("ya", "29.", "a0AbCdEf1234567890-xyz.1"), ["a0AbCdEf1234567890"], "[REDACTED]"),
        ("pfx_hf", _join("hf", "_", "AbCdEf1234567890abcd"), ["AbCdEf1234567890abcd"], "[REDACTED]"),
        ("pfx_npm", _join("np", "m_", "AbCdEf1234567890abcd"), ["AbCdEf1234567890abcd"], "[REDACTED]"),
        ("pfx_discord", _join("MTA", "xMjM0NTY3ODkwMTIzNDU2N", "A.GaBcDe.1234567890abcdef1234567890abc"), ["1234567890abcdef1234567890abc"], "[REDACTED]"),
        ("pfx_xoxb", _join("xo", "xb-", "1234567890-abcdef1234"), ["1234567890-abcdef1234"], "[REDACTED]"),
        ("pfx_akia", _join("AK", "IA", "IOSFODNN7EXAMPLE"), ["IOSFODNN7EXAMPLE"], "[REDACTED]"),
        ("pfx_asia", _join("AS", "IA", "IOSFODNN7EXAMPLE"), ["IOSFODNN7EXAMPLE"], "[REDACTED]"),
        ("st_sk_live", _join("sk_", "live_", "AbCdEf1234567890abcd"), ["AbCdEf1234567890abcd"], "[REDACTED]"),
        ("jwt_tok", _join("ey", "JhbGciOiJIUzI1NiJ9.", "ey", "JzdWIiOiIxMjM0NTYifQ.", "SflKxwRJSMeKKF2QT4"), ["SflKxwRJSMeKKF2QT4"], "[REDACTED]"),
        ("slk_hook_st", _join("http", "s://", "hooks.", "slack.com/", "services/", "T0000/", "B0000/", "X0000"), ["T0000", "B0000", "X0000"], "https://hooks.slack.com/services/[REDACTED]"),
        # CLI flags
        ("cli_token_flag", _join("curl --tok", "en ", "sval123"), ["sval123"], "curl --token [REDACTED]"),
        ("cli_token_eq", _join("curl --tok", "en=", "sval123"), ["sval123"], "curl --token=[REDACTED]"),
        ("cli_token_eq_q", _join('curl --tok', 'en="', "sval123", '"'), ["sval123"], 'curl --token="[REDACTED]"'),
        ("cli_api_key_flag", _join("curl --api-", "key ", "sval123"), ["sval123"], "curl --api-key [REDACTED]"),
        ("cli_api_key_eq", _join("curl --api-", "key=", "sval123"), ["sval123"], "curl --api-key=[REDACTED]"),
        ("cli_password_flag", _join("cmd --pass", "word ", "sval123"), ["sval123"], "cmd --password [REDACTED]"),
        ("cli_u_pw", _join("curl -u ", "u1:p1", " https://api.example.com"), ["u1", "p1"], "curl -u [REDACTED] https://api.example.com"),
        ("cli_u_pw_attached", _join("curl -u", "u1:p1", " https://api.example.com"), ["u1", "p1"], "curl -u[REDACTED] https://api.example.com"),
        ("cli_u_pw_quoted", _join('curl -u "', "u1:p1", '" https://api.example.com'), ["u1", "p1"], 'curl -u "[REDACTED]" https://api.example.com'),
        ("cli_user_pw", _join("curl --user ", "u1:p1", " https://api.example.com"), ["u1", "p1"], "curl --user [REDACTED] https://api.example.com"),
        ("cli_user_eq_pw", _join("curl --user=", "u1:p1", " https://api.example.com"), ["u1", "p1"], "curl --user=[REDACTED] https://api.example.com"),
        ("cli_proxy_user_pw", _join("curl --proxy-user ", "u1:p1", " https://api.example.com"), ["u1", "p1"], "curl --proxy-user [REDACTED] https://api.example.com"),
        # Smuggling, double-brackets, obs-fold, multiline, CRLF
        ("red_smug_auth_quote", _join("Authori", "zation: \"[REDACTED]\" smug99"), ["smug99"], "Authorization: [REDACTED]"),
        ("red_smug_auth_in_quote", _join("Authori", "zation: \"[REDACTED] smug99\""), ["smug99"], 'Authorization: "[REDACTED]"'),
        ("red_smug_at_slash", _join("http", "s://[REDACTED]/", "smug99", "@example.com/p"), ["smug99"], "https://[REDACTED]@example.com/p"),
        ("red_smug_at_slash_lower", _join("http", "s://[redacted]/", "smug99", "@example.com/p"), ["smug99"], "https://[REDACTED]@example.com/p"),
        ("red_smug_dbl_slash", _join("http", "s://example.com//[REDACTED] ", "smug99", "@host/p"), ["smug99"], "https://[REDACTED]@host/p"),
        ("dbl_slash_red_sp", _join("http", "s://[REDACTED] ", "smugsp", "@example.com/p"), ["smugsp"], "https://[REDACTED]@example.com/p"),
        ("dbl_slash_red_sp_bare", _join("http", "s://[REDACTED] ", "smugns"), ["smugns"], "https://[REDACTED]"),
        ("dbl_slash_inner_sp", _join("http", "s://example.com// [REDACTED] ", "smugins", "@host/p"), ["smugins"], "https://example.com// [REDACTED]@host/p"),
        ("dbl_brack_tok", _join("tok", "en=[[", "brack_sec99", "]] ok=1"), ["brack_sec99"], "token=[REDACTED] ok=1"),
        ("obs_fold_auth", _join("Authori", "zation:\n  Be", "arer of_auth9\nX-Ok: 1"), ["of_auth9"], "Authorization: [REDACTED]\nX-Ok: 1"),
        ("obs_fold_auth_empty", _join("Authori", "zation:\n  \nX-Ok: 1"), [], "Authorization:\nX-Ok: 1"),
        ("obs_fold_cookie", _join("Coo", "kie:\n  sid=of_cook9\nX-Ok: 1"), ["of_cook9"], "Cookie: [REDACTED]\nX-Ok: 1"),
        ("multiline_hdr", _join("Authori", "zation: Be", "arer s1\n  s2\nX-API-", "Key: k1\n\tk2\nOk: yes"), ["s1", "s2", "k1", "k2"], "Authorization: [REDACTED]\nX-API-Key: [REDACTED]\nOk: yes"),
        ("crlf_hdr", _join("Authori", "zation: Be", "arer s1\r\n  s2\r\nX-Auth-", "Token: t1\r\nOk: yes"), ["s1", "s2", "t1"], "Authorization: [REDACTED]\nX-Auth-Token: [REDACTED]\nOk: yes"),
        # Pre-redacted uppercase preservation & idempotency
        ("pre_uri_upper", "https://[REDACTED]@api.example.com/v1", [], "https://[REDACTED]@api.example.com/v1"),
        ("pre_uri_enc_upper", "https%3A%2F%2F[REDACTED]%40api.example.com%2Fv1", [], "https%3A%2F%2F[REDACTED]%40api.example.com%2Fv1"),
        ("pre_uri_enc_br_upper", "https%3A%2F%2F%5BREDACTED%5D%40api.example.com%2Fv1", [], "https%3A%2F%2F[REDACTED]%40api.example.com%2Fv1"),
        ("pre_auth_upper", "Authorization: [REDACTED]", [], "Authorization: [REDACTED]"),
        ("pre_auth_lower", "Authorization: [redacted]", [], "Authorization: [redacted]"),
        ("pre_bearer_upper", "Bearer [REDACTED]", [], "Bearer [REDACTED]"),
        ("pre_cookie_upper", "Cookie: [REDACTED] session=[REDACTED]", [], "Cookie: [REDACTED]"),
        ("pre_kv_upper", "token=[REDACTED]", [], "token=[REDACTED]"),
        ("pre_yaml_upper", "secret: [REDACTED]\npassword: [REDACTED]", [], "secret: [REDACTED]\npassword: [REDACTED]"),
        ("pre_cli_upper", "curl --token [REDACTED] --api-key=[REDACTED] -u [REDACTED]", [], "curl --token [REDACTED] --api-key=[REDACTED] -u [REDACTED]"),
        ("pre_obs_fold_auth", "Authorization: Bearer [REDACTED]; X-Ok: 1", [], "Authorization: [REDACTED]"),
        # Benign preservation (9/9 + extras)
        ("preserves_git_ssh", "git@github.com:org/repo.git", [], "git@github.com:org/repo.git"),
        ("preserves_https_clean", "https://api.example.com/v1/items?page=2&limit=50", [], "https://api.example.com/v1/items?page=2&limit=50"),
        ("preserves_profile", "https://example.com/@alice", [], "https://example.com/@alice"),
        ("preserves_port", "https://localhost:3000/@vite/client", [], "https://localhost:3000/@vite/client"),
        ("preserves_enc_profile", "https%3A%2F%2Fexample.com%2F%40alice", [], "https%3A%2F%2Fexample.com%2F%40alice"),
        ("preserves_enc_port", "https%3A%2F%2Flocalhost%3A3000%2F%40vite%2Fclient", [], "https%3A%2F%2Flocalhost%3A3000%2F%40vite%2Fclient"),
        ("preserves_mailto", "mailto:alice@example.com", [], "mailto:alice@example.com"),
        ("preserves_digest", "registry:5000/app:1.0@sha256:abcdef123456", [], "registry:5000/app:1.0@sha256:abcdef123456"),
        ("preserves_prose_key", "object key=notsecret", [], "object key=notsecret"),
        ("preserves_exit_code", "exit code=0", [], "exit code=0"),
        ("preserves_git_push_u", "git push -u origin main", [], "git push -u origin main"),
        ("preserves_curl_user_only", "curl --user alice https://api.example.com", [], "curl --user alice https://api.example.com"),
        ("preserves_curl_url_flag", "curl -url=https://api.example.com/v1", [], "curl -url=https://api.example.com/v1"),
        ("preserves_hf_sym", "hf_model_config_path_value", [], "hf_model_config_path_value"),
        ("preserves_npm_sym", "npm_package_version_number", [], "npm_package_version_number"),
        ("preserves_nextline", "Authorization: [REDACTED]\nnextline", [], "Authorization: [REDACTED]\nnextline"),
    ],
)
def test_sanitize_diag_cases_and_idempotency(name: str, raw: str, forbidden: list[str], expected: str) -> None:
    once = rec._sanitize_diag(raw, limit=None)
    twice = rec._sanitize_diag(once, limit=None)
    for bad in forbidden:
        assert bad not in once, f"{name}: leaked {bad!r} in {once!r}"
    assert once == expected, f"{name}: got {once!r}, want {expected!r}"
    assert once == twice, f"{name}: not idempotent: {once!r} != {twice!r}"


@pytest.mark.parametrize(
    ("name", "raw"),
    [
        ("sgr", "\x1b[31mred\x1b[0m"),
        ("sgr_256", "\x1b[1;38;5;196mred\x1b[0m"),
        ("osc_bel", "\x1b]0;title\x07ok"),
        ("osc_st", "\x1b]8;;https://example.com\x1b\\ok\x1b]8;;\x1b\\"),
        ("osc_c1_st", "\x1b]0;title\x9cok"),
        ("dcs_st", "\x1bPfoo\x1b\\ok"),
        ("apc_c1", "\x1b_foo\x9cok"),
        ("pm_st", "\x1b^foo\x1b\\ok"),
        ("sos_st", "\x1bXfoo\x1b\\ok"),
        ("c1_csi", "\x9b31mok"),
        ("c1_osc", "\x9d0;title\x9cok"),
        ("c1_dcs", "\x90foo\x9cok"),
        ("nf_charset", "\x1b(Bok"),
        ("fp_reset", "\x1bcok"),
        ("esc_lone", "ok\x1b"),
        ("nul", "o\x00k"),
        ("bel", "o\x07k"),
        ("bs", "o\x08k"),
        ("del", "o\x7fk"),
        ("zwsp", "o\u200bk"),
        ("bidi", "o\u202ek"),
        ("zl_zp", "o\u2028\u2029k"),
        ("surrogate", "o\ud800k"),
    ],
)
def test_sanitize_diag_strips_ansi_and_controls(name: str, raw: str) -> None:
    out = rec._sanitize_diag(raw, limit=None)
    assert out == "ok" or out == "red", f"{name}: got {out!r}"
    assert "\x1b" not in out and "\x00" not in out


@pytest.mark.parametrize(
    ("name", "payload"),
    [
        ("https_bare_at_50k", _join("http", "s://") + "@" * 50_000),
        ("https_bare_at_100k", _join("http", "s://") + "@" * 100_000),
        ("https_a_at_50k", _join("http", "s://") + "a@" * 25_000),
        ("https_ats_up_8k", _join("http", "s://") + (_join("u", ":", "p", "@") * 2000) + "host/path"),
        ("enc_https_bare_at_50k", _join("http", "s%3A%2F%2F") + "%40" * 16_666),
        ("enc_https_bare_at_100k", _join("http", "s%3A%2F%2F") + "%40" * 33_333),
        ("enc2_https_bare_at_50k", _join("http", "s%253A%252F%252F") + "%2540" * 10_000),
        ("enc2_https_bare_at_100k", _join("http", "s%253A%252F%252F") + "%2540" * 20_000),
        ("auth_red_2700", _join("Authori", "zation: ") + ("[redacted] " * 2700)),
        ("token_eq_5000", _join("tok", "en=") * 5000),
        ("50k_pem_hdr", (_join("-----BE", "GIN ", "CERT", "-----") + "\n") * 2200),
        ("50k_query", _join("http", "s://example.com/?") + ("a=1&" * 12_500)),
        ("100k_query", _join("http", "s://example.com/?") + ("a=1&" * 25_000)),
        ("50k_eq", "a=1&" * 12_500),
        ("100k_eq", "a=1&" * 25_000),
        ("50k_colon", "a:1 " * 12_500),
        ("100k_colon", "a:1 " * 25_000),
        ("50k_auth_nl", _join("Authori", "zation:\n") * 3300),
        ("50k_cookie", _join("Coo", "kie: ") + ("a=1; " * 10_000)),
        ("100k_cookie", _join("Coo", "kie: ") + ("a=1; " * 20_000)),
        ("50k_brack", _join("tok", "en=") + "[" * 25_000 + "]" * 25_000),
        ("50k_eyj", _join("ey", "J") * 16_666),
        ("50k_https_red_sp", _join("http", "s://") + "[REDACTED] " * 4500),
        ("50k_cli_u", "-u " * 16_666),
        ("50k_bare_at", _join("u", ":", "p", "@") * 12_500),
        ("50k_ansi", "\x1b[31ma\x1b[0m" * 5000),
        ("50k_json_esc", '\\"' * 25_000),
        ("50k_basic", _join("Ba", "sic ") + "a" * 50_000),
    ],
)
def test_sanitize_diag_linear_time(name: str, payload: str) -> None:
    t0 = time.perf_counter()
    rec._sanitize_diag(payload, limit=None)
    elapsed = time.perf_counter() - t0
    limit = 0.06 if "100k" not in name else 0.12
    assert elapsed < limit, f"{name}: took {elapsed:.4f}s (limit {limit:.2f}s)"
