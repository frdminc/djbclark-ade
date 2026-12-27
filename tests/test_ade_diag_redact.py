"""Unit tests for lib/ade_diag_redact.py."""

from __future__ import annotations

import array
import json
import sys
import time
from pathlib import Path

import pytest

_LIB_DIR = str(Path(__file__).resolve().parents[1] / "lib")
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)

import ade_diag_redact
from ade_diag_redact import DEFAULT_MAX_LEN, REDACTED, sanitize_diagnostic


def _join(*parts: str) -> str:
    return "".join(parts)


class _HostileStr:
    def __init__(self, exc: Exception) -> None:
        self._exc = exc

    def __str__(self) -> str:
        raise self._exc


def test_public_exports_and_defaults() -> None:
    assert ade_diag_redact.__all__ == ["DEFAULT_MAX_LEN", "REDACTED", "sanitize_diagnostic"]
    assert DEFAULT_MAX_LEN == 512
    assert REDACTED == "[REDACTED]"


def test_coercion_and_zero_limits() -> None:
    assert sanitize_diagnostic(None) == ""
    assert sanitize_diagnostic(b"ok \xff status") == "ok \ufffd status"
    assert sanitize_diagnostic(bytearray(b"hello world")) == "hello world"
    assert sanitize_diagnostic(memoryview(b"view data")) == "view data"
    released = memoryview(bytearray(b"secret"))
    released.release()
    assert sanitize_diagnostic(released) == "<unprintable>"
    ints = memoryview(array.array("I", [0x41424344] * 100_000))
    expected_ints = "DCBAD..." if sys.byteorder == "little" else "ABCDA..."
    assert sanitize_diagnostic(ints, max_len=8) == expected_ints
    strided = memoryview(b"aXbXcXdX")[::2]
    assert sanitize_diagnostic(strided) == "abcd"
    strided_ints = memoryview(array.array("I", [0x41414141, 0x42424242] * 50_000))[::2]
    assert len(sanitize_diagnostic(strided_ints, max_len=6)) == 6
    grid = memoryview(bytearray(b"abcdef" * 60_000)).cast("B", (3600, 100))
    assert sanitize_diagnostic(grid, max_len=9) == "abcdef..."
    assert sanitize_diagnostic(404) == "404"
    for exc in (
        ValueError("boom"),
        TypeError("bad"),
        RuntimeError("loop"),
        AttributeError("missing"),
        LookupError("idx"),
        OSError("io"),
        ArithmeticError("div0"),
        BufferError("buf"),
        EOFError("eof"),
    ):
        assert sanitize_diagnostic(_HostileStr(exc)) == "<unprintable>"
    assert sanitize_diagnostic(_HostileStr(ValueError("boom")), max_len=5) == "<u..."
    assert sanitize_diagnostic("hello", max_len=0) == ""
    assert sanitize_diagnostic("hello", max_len=-3) == ""
    assert sanitize_diagnostic("hello", max_bytes=0) == ""
    assert sanitize_diagnostic("hello", max_bytes=-1) == ""
    with pytest.raises(TypeError):
        sanitize_diagnostic("hello", max_len=True)
    with pytest.raises(TypeError):
        sanitize_diagnostic("hello", max_bytes=False)
    assert sanitize_diagnostic(b"a" * 70_000 + b"tail", max_len=10) == "aaaaaaa..."
    big = "x" * 70_000
    assert len(sanitize_diagnostic(big, max_len=None, max_bytes=None)) == 70_000


def test_terminal_and_unicode_scrubbing() -> None:
    raw = _join(
        "\x1b[31;1mred\x1b[0m ",
        "\x1b\u200b[33myellow\x1b\u200c[0m",
        "\x1b]0;window title\x07",
        "\x1b]8;;https://example.invalid\x1b\\link\x1b]8;;\x1b\\",
        "\x1bP1;2qdcs\x1b\\",
        "\x1b_apc\x1b\\",
        "\x1b^pm\x1b\\",
        "\x1bXsos\x1b\\",
        "\x1bM",
        "\x1b(B\x1b)0\x1b$B\x1b$(B",
        "\x9b32mgreen\x9b0m",
        "\x9d0;c1osc\x9c",
        "\x9d0;c1bell\x07",
        "\x9d0;c1st\x1b\\",
        "\x90c1dcs\x9c\x98c1sos\x9c\x9ec1pm\x9c\x9fc1apc\x9c",
        " a\r\nb\rc\u2028d\u2029e",
        "\x00\x08\x0b\x0c\x0e\x1f\x7f\x85\x9a",
        "\u202a\u202b\u202c\u202d\u202e",
        "\u2066\u2067\u2068\u2069",
        "\u200e\u200f\u061c",
        "\u200b\u200c\u200d\u2060\ufeff\u00ad\u034f\u180e",
        "\ud800\udfff",
        "\tok",
    )
    out = sanitize_diagnostic(raw, single_line=False)
    assert out == "red yellowlinkgreen a\nb\nc\nd\ne\tok"
    assert sanitize_diagnostic(out, single_line=False) == out
    assert sanitize_diagnostic(raw, single_line=True) == "red yellowlinkgreen a b c d e ok"

    unterminated = _join(
        "\x1b]0;leakedTitle\n",
        "\x9d0;leakedC1Osc\n",
        "\x90leakedC1Dcs\n",
        "\x9fleakedC1Apc\n",
        "\x1b]0;beforeCsi\x1b[31mkept",
    )
    assert sanitize_diagnostic(unterminated, single_line=True) == "kept"
    assert sanitize_diagnostic("\x1b]0;eofOsc", single_line=False) == ""


def test_pem_and_ppk_private_keys_redacted_public_keys_preserved() -> None:
    rsa_begin = _join("-----BEGIN ", "RSA PRIVATE KEY-----")
    rsa_end = _join("-----END ", "RSA PRIVATE KEY-----")
    pem = _join("before\n", rsa_begin, "\nMIIEfakeBody12345\n", rsa_end, "\nafter")
    out = sanitize_diagnostic(pem, single_line=False)
    assert out == f"before\n{REDACTED}\nafter"
    assert "MIIEfakeBody12345" not in out
    assert sanitize_diagnostic(out, single_line=False) == out

    openssh_begin = _join("-----BEGIN ", "OPENSSH PRIVATE KEY-----")
    pub_begin = _join("-----BEGIN ", "PUBLIC KEY-----")
    pub_end = _join("-----END ", "PUBLIC KEY-----")
    truncated = _join(
        openssh_begin,
        "\nsecretLineOne\nsecretLineTwo\n",
        pub_begin,
        "\nMIIBIjANfakePublic\n",
        pub_end,
    )
    trunc_out = sanitize_diagnostic(truncated, single_line=False)
    assert "secretLineOne" not in trunc_out
    assert "secretLineTwo" not in trunc_out
    assert pub_begin in trunc_out
    assert "MIIBIjANfakePublic" in trunc_out
    assert sanitize_diagnostic(trunc_out, single_line=False) == trunc_out

    ssh_pub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIfakePublicKey user@host"
    assert sanitize_diagnostic(ssh_pub) == ssh_pub
    ssh_rsa = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABfakePublicKey user@host"
    assert sanitize_diagnostic(ssh_rsa) == ssh_rsa

    ppk = _join(
        "PuTTY-User-Key-File-3: ssh-ed25519\n",
        "Public-Lines: 1\n",
        "AAAAB3publicLine\n",
        "Private-Lines: 2\n",
        "fakePrivateLineA\n",
        "fakePrivateLineB\n",
        _join("Private-", "Hash: ", "cafe", "babe1234\n"),
        _join("Private-", "MAC: ", "dead", "beef0123456789\n"),
        "done",
    )
    ppk_out = sanitize_diagnostic(ppk, single_line=False)
    assert "AAAAB3publicLine" in ppk_out
    assert "fakePrivateLineA" not in ppk_out
    assert "fakePrivateLineB" not in ppk_out
    assert _join("cafe", "babe1234") not in ppk_out
    assert _join("dead", "beef0123456789") not in ppk_out
    assert f"Private-Lines: {REDACTED}" in ppk_out
    assert f"Private-Hash: {REDACTED}" in ppk_out
    assert f"Private-MAC: {REDACTED}" in ppk_out
    assert "done" in ppk_out
    assert sanitize_diagnostic(ppk_out, single_line=False) == ppk_out

    escaped_ppk = _join(
        "PuTTY-User-Key-File-3: ssh-ed25519",
        r"\nPrivate-Lines: 2\n",
        "escPrivOne",
        r"\n",
        "escPrivTwo",
        _join(r"\nPrivate-", "Hash: ", "esc", "Hash99", r"\nPrivate-", "MAC: ", "esc", "Mac88", r"\ndone"),
    )
    esc_out = sanitize_diagnostic(escaped_ppk, single_line=True)
    assert "escPrivOne" not in esc_out
    assert "escPrivTwo" not in esc_out
    assert "escHash99" not in esc_out
    assert "escMac88" not in esc_out
    assert f"Private-Hash: {REDACTED}" in esc_out
    assert f"Private-MAC: {REDACTED}" in esc_out
    assert "done" in esc_out
    assert sanitize_diagnostic(esc_out, single_line=True) == esc_out

    inline_ppk = _join("Private-", "Lines: 1 ", "PRIV", "INLINE\nafter")
    inline_out = sanitize_diagnostic(inline_ppk, single_line=False)
    assert "PRIVINLINE" not in inline_out
    assert inline_out == f"Private-Lines: {REDACTED}\nafter"
    assert sanitize_diagnostic(inline_out, single_line=False) == inline_out


@pytest.mark.parametrize(
    "secret",
    [
        _join("sk-", "proj-", "AbCdEf123456"),
        _join("sk-", "svcacct-", "AbCdEf123456"),
        _join("sk-", "admin-", "AbCdEf123456"),
        _join("sk-", "ant-", "AbCdEf123456"),
        _join("sk-", "or-v1-", "AbCdEf123456"),
        _join("sk-", "live-", "AbCdEf123456"),
        _join("sk-", "test-", "AbCdEf123456"),
        _join("sk-", "1234567890", "abcdefghij"),
        _join("ghp", "_", "1234567890abcdefghij"),
        _join("gho", "_", "1234567890abcdefghij"),
        _join("ghu", "_", "1234567890abcdefghij"),
        _join("ghs", "_", "1234567890abcdefghij"),
        _join("ghr", "_", "1234567890abcdefghij"),
        _join("github_", "pat_", "1234567890abcdefghij"),
        _join("AI", "za", "0123456789abcdef_-XY"),
        _join("ya29", ".", "0123456789.abc_def-X"),
        _join("GOC", "SPX-", "0123456789abcdefghij"),
        _join("AK", "IA", "0123456789ABCDEF"),
        _join("AS", "IA", "ABCDEF0123456789"),
        _join("xox", "b-", "12345-abcde"),
        _join("xox", "a-", "12345-abcde"),
        _join("xox", "p-", "12345-abcde"),
        _join("xox", "r-", "12345-abcde"),
        _join("xox", "s-", "12345-abcde"),
        _join("rk_", "live_", "0123456789abcdef"),
        _join("pk_", "test_", "0123456789abcdef"),
        _join("sk_", "live_", "0123456789abcdef"),
        _join("eyJ", "hbGciOiJ", ".", "eyJ", "zdWIiOiJ", ".", "sig12345"),
        _join("npm", "_", "0123456789abcdefghij"),
        _join("pypi", "-", "0123456789abcdef_-XY"),
        _join("hf", "_", "0123456789abcdefghij"),
        _join("123456789", ":", "AA", "a" * 30),
    ],
)
def test_token_prefixes_redacted_and_idempotent(secret: str) -> None:
    msg = f"err token={secret} done"
    out = sanitize_diagnostic(msg)
    assert secret not in out
    assert out == f"err token={REDACTED} done"
    assert sanitize_diagnostic(out) == out


def test_telegram_bot_url_token_redacted() -> None:
    tok = _join("123456789", ":", "AA", "b" * 32)
    raw = _join("https://example.invalid/bot", tok, "/sendMessage")
    out = sanitize_diagnostic(raw)
    assert out == f"https://example.invalid/bot{REDACTED}/sendMessage"
    assert tok not in out
    assert sanitize_diagnostic(out) == out


def test_benign_prefixes_not_redacted() -> None:
    assert sanitize_diagnostic("task-12345678901234567890") == "task-12345678901234567890"
    sk_ph = _join("sk-", "redacted-", "12345678901234567890")
    assert sanitize_diagnostic(sk_ph) == sk_ph
    assert sanitize_diagnostic("Basic authentication failed") == "Basic authentication failed"
    assert sanitize_diagnostic("Missing Bearer token") == "Missing Bearer token"


def test_webhook_paths_redacted_without_host_checks() -> None:
    cases = [
        (
            _join("https://example.invalid", "/services/", "T01AB/", "B02CD/", "secTail99"),
            f"https://example.invalid{_join('/services/', 'T01AB/', 'B02CD/')}{REDACTED}",
        ),
        (
            _join("https://example.invalid/api/webhooks/123456/", "wh_tok-1.2"),
            f"https://example.invalid/api/webhooks/123456/{REDACTED}",
        ),
        (
            _join("https://example.invalid/api/v10/webhooks/123456/", "wh_v10_tok"),
            f"https://example.invalid/api/v10/webhooks/123456/{REDACTED}",
        ),
        (
            _join("https://example.invalid/webhooks/98765/", "wh_short_tok"),
            f"https://example.invalid/webhooks/98765/{REDACTED}",
        ),
        (
            _join("https://example.invalid/hooks/catch/42/", "catch_tok.9-a"),
            f"https://example.invalid/hooks/catch/42/{REDACTED}",
        ),
    ]
    for raw, expected in cases:
        out = sanitize_diagnostic(raw)
        assert out == expected
        assert sanitize_diagnostic(out) == out


def test_url_userinfo_and_email_preservation() -> None:
    pw = _join("s3cr", "3t_pw")
    url = _join("https://", "alice", ":", pw, "@example.invalid/repo.git")
    out = sanitize_diagnostic(url)
    assert out == f"https://{REDACTED}@example.invalid/repo.git"
    assert pw not in out
    assert sanitize_diagnostic(out) == out

    at_pw = _join("p@ss", "1@tail2")
    at_url = _join("https://", "alice", ":", at_pw, "@example.invalid/repo?email=bob@example.invalid")
    at_out = sanitize_diagnostic(at_url)
    assert at_out == f"https://{REDACTED}@example.invalid/repo?email=bob@example.invalid"
    assert "tail2" not in at_out
    assert sanitize_diagnostic(at_out) == at_out

    leak_pw = _join("Leak", "Pw99")
    bracket_url = _join("https://", REDACTED, ":", leak_pw, "@example.invalid/")
    bracket_out = sanitize_diagnostic(bracket_url)
    assert bracket_out == f"https://{REDACTED}@example.invalid/"
    assert leak_pw not in bracket_out
    assert sanitize_diagnostic(bracket_out) == bracket_out

    email = "alice@example.invalid"
    assert sanitize_diagnostic(email) == email
    no_creds = "https://example.invalid/users/alice@example.invalid"
    assert sanitize_diagnostic(no_creds) == no_creds
    query_email = "https://example.invalid?email=alice@example.invalid"
    assert sanitize_diagnostic(query_email) == query_email


def test_headers_and_standalone_auth_schemes() -> None:
    tok = _join("tok_", "98765", "xyz")
    b64 = _join("dXNlc", "jpwYXNz")
    lines = [
        (f"Authorization: Bearer {tok}", f"Authorization: Bearer {REDACTED}"),
        (f"Proxy-Authorization: Basic {b64}", f"Proxy-Authorization: Basic {REDACTED}"),
        (f"Authorization: {tok}", f"Authorization: {REDACTED}"),
        (
            f'Authorization: Digest username="bob", response="{tok}"',
            f"Authorization: Digest {REDACTED}",
        ),
        (f"Cookie: sid={tok}; theme=dark", f"Cookie: {REDACTED}"),
        (f"Set-Cookie: sid={tok}; HttpOnly; Path=/", f"Set-Cookie: {REDACTED}"),
        (f"X-Api-Key: {tok}", f"X-Api-Key: {REDACTED}"),
        (f"X-Auth-Token: {tok}", f"X-Auth-Token: {REDACTED}"),
        (f"X-Access-Token: {tok}", f"X-Access-Token: {REDACTED}"),
        (f"Private-Token: {tok}", f"Private-Token: {REDACTED}"),
        (f"X-CSRF-Token: {tok}", f"X-CSRF-Token: {REDACTED}"),
        (f"X-Session-Token: {tok}", f"X-Session-Token: {REDACTED}"),
        (
            f'git -c http.extraheader="AUTHORIZATION: basic {b64}" fetch',
            f'git -c http.extraheader="{REDACTED}" fetch',
        ),
        (
            f"git -c http.extraheader=Cookie: sid={tok}, ok",
            f"git -c http.extraheader={REDACTED}, ok",
        ),
        (
            f"git -c http.extraheader=Cookie: sid={tok} --quiet",
            f"git -c http.extraheader={REDACTED} --quiet",
        ),
        (
            f'{_join("curl ", "-H")} "{_join("Auth", "orization")}: Bearer {tok}" https://example.invalid',
            f'{_join("curl ", "-H")} "{_join("Auth", "orization")}: Bearer {REDACTED}" https://example.invalid',
        ),
        (
            f'{{"Authorization": "Bearer {tok}", "ok": true}}',
            f'{{"Authorization": "Bearer {REDACTED}", "ok": true}}',
        ),
        (
            json.dumps({"hdr": json.dumps({"Authorization": f"Bearer {tok}"})}),
            json.dumps({"hdr": json.dumps({"Authorization": f"Bearer {REDACTED}"})}),
        ),
        (f"saw Bearer {tok} in log", f"saw Bearer {REDACTED} in log"),
        (f"saw Basic {b64} in log", f"saw Basic {REDACTED} in log"),
    ]
    for raw, expected in lines:
        out = sanitize_diagnostic(raw)
        assert out == expected
        assert tok not in out
        assert b64 not in out
        assert sanitize_diagnostic(out) == out


def test_cli_auth_flags_and_user_flag() -> None:
    pw = _join("pa", "ss_", "9911")
    hdr_sec = _join("CliHdr", "Sec6")
    list_sec = _join("CliList", "Sec4")
    json_sec = _join("CliJson", "Sec5")
    cases = [
        (f"cli --token={pw} run", f"cli --token={REDACTED} run"),
        (f"cli --token = {pw} run", f"cli --token = {REDACTED} run"),
        (f"cli --token {pw} run", f"cli --token {REDACTED} run"),
        (f'cli --api-key="{pw} extra" run', f'cli --api-key="{REDACTED}" run'),
        (f"cli --api_key={pw} run", f"cli --api_key={REDACTED} run"),
        (f"cli --oauth2-bearer {pw} run", f"cli --oauth2-bearer {REDACTED} run"),
        (f"cli --password '{pw}' run", f"cli --password '{REDACTED}' run"),
        (f"cli --secret={pw}", f"cli --secret={REDACTED}"),
        (f"cli --auth {pw}", f"cli --auth {REDACTED}"),
        (f"cli --bearer={pw}", f"cli --bearer={REDACTED}"),
        (f"['tool', '--secret', '{list_sec}']", f"['tool', '--secret', '{REDACTED}']"),
        (f'["tool", "--token", "{json_sec}"]', f'["tool", "--token", "{REDACTED}"]'),
        (f'["{_join("cu", "rl")}", "{_join("-", "H")}", "X-Custom: {hdr_sec}"]', f'["{_join("cu", "rl")}", "{_join("-", "H")}", "{REDACTED}"]'),
        (f'cli --header "X-Custom: {pw}" ok', f'cli --header "{REDACTED}" ok'),
        (f"cli --header=X-Custom: {hdr_sec} --silent", f"cli --header={REDACTED} --silent"),
        (f"cli --header=X-Custom: {hdr_sec}, ok", f"cli --header={REDACTED}, ok"),
        (f'{_join("curl ", "-H")} X-Custom: {hdr_sec} --fail', f'{_join("curl ", "-H")} {REDACTED} --fail'),
        (f'{_join("curl ", "-H")}"X-Custom: {hdr_sec}" --fail', f'{_join("curl ", "-H")}"{REDACTED}" --fail'),
        (
            f'cli --header "Authorization: Bearer {pw}" ok',
            f'cli --header "Authorization: Bearer {REDACTED}" ok',
        ),
        (f'{_join("curl ", "-u")} {_join("alice", ":")}{pw} https://example.invalid', f'{_join("curl ", "-u")} {_join("alice", ":")}{REDACTED} https://example.invalid'),
        (f'{_join("curl ", "-u")}{_join("alice", ":")}{pw} https://example.invalid', f'{_join("curl ", "-u")}{_join("alice", ":")}{REDACTED} https://example.invalid'),
        (f"['{_join('cu', 'rl')}', '{_join('-', 'u')}', '{_join('alice', ':')}{pw}']", f"['{_join('cu', 'rl')}', '{_join('-', 'u')}', '{_join('alice', ':')}{REDACTED}']"),
        (
            f'{_join("curl ", "--user")}={_join("alice", ":")}{pw} https://example.invalid',
            f'{_join("curl ", "--user")}={_join("alice", ":")}{REDACTED} https://example.invalid',
        ),
        (
            f'{_join("curl ", "--user")} = {_join("alice", ":")}{pw} https://example.invalid',
            f'{_join("curl ", "--user")} = {_join("alice", ":")}{REDACTED} https://example.invalid',
        ),
        (
            f'{_join("curl ", "-u")} "{_join("alice", ":")}{pw} space" https://example.invalid',
            f'{_join("curl ", "-u")} "{_join("alice", ":")}{REDACTED}" https://example.invalid',
        ),
        (f'{_join("curl ", "-u")} alice https://example.invalid', f'{_join("curl ", "-u")} alice https://example.invalid'),
        (f'{_join("curl ", "--user")} alice https://example.invalid', f'{_join("curl ", "--user")} alice https://example.invalid'),
        ("cli --token --verbose", "cli --token --verbose"),
        ('echo "--token" is a flag', 'echo "--token" is a flag'),
        ('echo "-H" is a flag', 'echo "-H" is a flag'),
        ('echo "-u" is a:b', 'echo "-u" is a:b'),
    ]
    for raw, expected in cases:
        out = sanitize_diagnostic(raw)
        assert out == expected
        assert pw not in out
        assert hdr_sec not in out
        assert list_sec not in out
        assert json_sec not in out
        assert sanitize_diagnostic(out) == out


def test_kv_json_env_assignments_and_placeholders() -> None:
    val = _join("val_", "sec_", "7788")
    keys = (
        "password",
        "passwd",
        "passphrase",
        "pwd",
        "secret",
        "token",
        "api_key",
        "api-key",
        "apikey",
        "access_key",
        "accessKey",
        "secret_key",
        "client_secret",
        "clientSecret",
        "dbPassword",
        "private_key",
        "privateKey",
        "auth_token",
        "authToken",
        "refresh_token",
        "refreshToken",
        "session_id",
        "session_token",
        "sessionToken",
        "cookie",
        "credential",
        "credentials",
        "signing_key",
        "signingKey",
        "webhook_secret",
        "webhookSecret",
        "webhook_url",
        "consumer_key",
        "consumerKey",
        "ovh_app_key",
        "ovh_consumer",
        "ovh_application",
        "ovh_signature",
        "bearer",
        "x-api-key",
    )
    for key in keys:
        out_eq = sanitize_diagnostic(f"{key}={val}")
        assert out_eq == f"{key}={REDACTED}"
        assert sanitize_diagnostic(out_eq) == out_eq

        out_json = sanitize_diagnostic(f'{{"{key.upper()}": "{val}", "ok": 1}}')
        assert out_json == f'{{"{key.upper()}": "{REDACTED}", "ok": 1}}'
        assert sanitize_diagnostic(out_json) == out_json

    assert sanitize_diagnostic(f'export OPENAI_API_KEY="{val}"') == f'export OPENAI_API_KEY="{REDACTED}"'
    assert sanitize_diagnostic(f'password="a\\"{val}" ok') == f'password="{REDACTED}" ok'

    nested_json = json.dumps({"inner": json.dumps({"api_key": val, "ok": 1})})
    nested_expected = json.dumps({"inner": json.dumps({"api_key": REDACTED, "ok": 1})})
    assert sanitize_diagnostic(nested_json) == nested_expected
    assert sanitize_diagnostic(nested_expected) == nested_expected

    nested_q = json.dumps({"inner": json.dumps({"api_key": f'a"{val}', "ok": 1})})
    assert sanitize_diagnostic(nested_q) == nested_expected

    placeholders = (
        f"password={REDACTED}",
        "token=<redacted>",
        "secret=***",
        "api_key=none",
        "api_key=null",
        'token="true"',
        "passwd=false",
        'secret=""',
        "secret=''",
        "api_key=${API_KEY}",
        'api_key="${API_KEY}"',
        '{"api_key": "${API_KEY}"}',
    )
    for sample in placeholders:
        assert sanitize_diagnostic(sample) == sample

    assert sanitize_diagnostic(f"api_key=${{API_KEY:-{val}}}") == f"api_key={REDACTED}"
    assert sanitize_diagnostic(f"api_key=${{API_KEY}}{val}") == f"api_key={REDACTED}"


def test_unclosed_quote_single_line_idempotency() -> None:
    sec = _join("unclosed", "Sec99")
    for q in ('"', "'"):
        cases = (
            (f"password={q}{sec}\nstatus=ok", f"password={q}{REDACTED}{q} status=ok"),
            (f"{q}Authorization: Bearer {sec}\nstatus=ok", f"{q}Authorization: Bearer {REDACTED}{q} status=ok"),
            (
                f"{{{q}Authorization{q}: {q}Bearer {sec}\nstatus=ok",
                f"{{{q}Authorization{q}: {q}Bearer {REDACTED}{q} status=ok",
            ),
            (f"Authorization: {q}Bearer {sec}\nstatus=ok", f"Authorization: {q}Bearer {REDACTED}{q} status=ok"),
            (f"cli --token {q}{sec}\nstatus=ok", f"cli --token {q}{REDACTED}{q} status=ok"),
            (f"cli --header {q}X-Custom: {sec}\nstatus=ok", f"cli --header {q}{REDACTED}{q} status=ok"),
            (f'{_join("curl ", "-u")} {q}{_join("alice", ":")}{sec}\nstatus=ok', f'{_join("curl ", "-u")} {q}{_join("alice", ":")}{REDACTED}{q} status=ok'),
        )
        for raw, expected in cases:
            p1 = sanitize_diagnostic(raw, single_line=True)
            assert p1 == expected
            assert sec not in p1
            assert sanitize_diagnostic(p1, single_line=True) == p1
            m1 = sanitize_diagnostic(raw, single_line=False)
            assert sec not in m1
            assert sanitize_diagnostic(m1, single_line=False) == m1


def test_truncation_utf8_and_redacted_boundaries() -> None:
    assert sanitize_diagnostic(f"ok {REDACTED} tail", max_len=10) == "ok ..."
    assert sanitize_diagnostic(f"ok {REDACTED} tail", max_len=16) == f"ok {REDACTED}..."
    assert sanitize_diagnostic(REDACTED, max_len=5) == "..."
    assert sanitize_diagnostic(REDACTED, max_len=2) == ""
    assert sanitize_diagnostic("abcdef", max_len=3) == "..."
    assert sanitize_diagnostic("abcdef", max_len=2) == "ab"
    assert sanitize_diagnostic("\u00e9\u00e9\u00e9", max_bytes=5) == "\u00e9..."
    assert sanitize_diagnostic("\u00e9\u00e9\u00e9", max_bytes=4) == "..."
    assert sanitize_diagnostic("\U0001f600\U0001f600", max_bytes=5) == "..."
    both = sanitize_diagnostic("a" * 20, max_len=12, max_bytes=10)
    assert both == "aaaaaaa..."
    assert len(both.encode("utf-8")) <= 10


def test_re_review_i1_ppk_huge_lines() -> None:
    sec_a = _join("SEC", "RET_BIG")
    huge = _join("Private-Lines: ", "9" * 5_000, "\n", sec_a, "\n")
    p1 = sanitize_diagnostic(huge, single_line=False)
    p2 = sanitize_diagnostic(p1, single_line=False)
    p3 = sanitize_diagnostic(p2, single_line=False)
    assert sec_a not in p1
    assert p1 == f"Private-Lines: {REDACTED}\n"
    assert p1 == p2 == p3

    sec_b = _join("SEC", "RET_PAD")
    zero_pad = _join("Private-Lines: ", "0" * 5_000, "1\n", sec_b, "\nafter")
    z1 = sanitize_diagnostic(zero_pad, single_line=False)
    z2 = sanitize_diagnostic(z1, single_line=False)
    z3 = sanitize_diagnostic(z2, single_line=False)
    assert sec_b not in z1
    assert z1 == f"Private-Lines: {REDACTED}\nafter"
    assert z1 == z2 == z3


def test_re_review_i2_multiline_unquoted_headers_idempotency() -> None:
    tok = _join("hdr_", "sec_", "4242")
    b64 = _join("dXNlc", "jpwYXNz")
    cases = [
        (f"Cookie: sid={tok}\nstatus=ok", f'Cookie: "{REDACTED}" status=ok', f"Cookie: {REDACTED}\nstatus=ok"),
        (
            f"Set-Cookie: sid={tok}\nstatus=ok",
            f'Set-Cookie: "{REDACTED}" status=ok',
            f"Set-Cookie: {REDACTED}\nstatus=ok",
        ),
        ("Cookie: \nstatus=ok", 'Cookie: "" status=ok', "Cookie: \nstatus=ok"),
        ("Cookie: none\nstatus=ok", 'Cookie: "none" status=ok', "Cookie: none\nstatus=ok"),
        ("X-Api-Key: none\nstatus=ok", 'X-Api-Key: "none" status=ok', "X-Api-Key: none\nstatus=ok"),
        ("Authorization: none\nstatus=ok", 'Authorization: "none" status=ok', "Authorization: none\nstatus=ok"),
        ("Authorization: \nstatus=ok", 'Authorization: "" status=ok', "Authorization: \nstatus=ok"),
        (
            f"Authorization: Bearer {tok}\nstatus=ok",
            f'Authorization: Bearer "{REDACTED}" status=ok',
            f"Authorization: Bearer {REDACTED}\nstatus=ok",
        ),
        (
            f"Proxy-Authorization: Basic {b64}\nstatus=ok",
            f'Proxy-Authorization: Basic "{REDACTED}" status=ok',
            f"Proxy-Authorization: Basic {REDACTED}\nstatus=ok",
        ),
        (
            f"git -c http.extraheader=Cookie: sid={tok}\nstatus=ok",
            f'git -c http.extraheader="{REDACTED}" status=ok',
            f"git -c http.extraheader={REDACTED}\nstatus=ok",
        ),
        (
            "git -c http.extraheader=none\nstatus=ok",
            'git -c http.extraheader="none" status=ok',
            "git -c http.extraheader=none\nstatus=ok",
        ),
        (
            "git -c http.extraheader=\nstatus=ok",
            'git -c http.extraheader="" status=ok',
            "git -c http.extraheader=\nstatus=ok",
        ),
        (
            f"cli --header=X-Custom: {tok}\nstatus=ok",
            f'cli --header="{REDACTED}" status=ok',
            f"cli --header={REDACTED}\nstatus=ok",
        ),
        (
            f"cli --header=X-Custom: {tok}   \nstatus=ok",
            f'cli --header="{REDACTED}" status=ok',
            f"cli --header={REDACTED}   \nstatus=ok",
        ),
        ("cli --header=none\nstatus=ok", 'cli --header="none" status=ok', "cli --header=none\nstatus=ok"),
        ("cli --header=\nstatus=ok", 'cli --header="" status=ok', "cli --header=\nstatus=ok"),
        (
            f'{_join("curl ", "-H")} X-Custom: {tok}\nstatus=ok',
            f'{_join("curl ", "-H")} "{REDACTED}" status=ok',
            f'{_join("curl ", "-H")} {REDACTED}\nstatus=ok',
        ),
        (f'{_join("curl ", "-H")} none\nstatus=ok', f'{_join("curl ", "-H")} "none" status=ok', f'{_join("curl ", "-H")} none\nstatus=ok'),
        (f'{_join("curl ", "-H")} \nstatus=ok', f'{_join("curl ", "-H")} "" status=ok', f'{_join("curl ", "-H")} \nstatus=ok'),
        (
            f"X-Api-Key: none\nAuthorization: Bearer {tok}\nstatus=ok",
            f'X-Api-Key: "none" Authorization: Bearer "{REDACTED}" status=ok',
            f"X-Api-Key: none\nAuthorization: Bearer {REDACTED}\nstatus=ok",
        ),
        (
            f"Cookie: sid={tok}\n   ",
            f"Cookie: {REDACTED}",
            f"Cookie: {REDACTED}\n   ",
        ),
    ]
    for raw, exp_single, exp_multi in cases:
        p1 = sanitize_diagnostic(raw, single_line=True)
        p2 = sanitize_diagnostic(p1, single_line=True)
        p3 = sanitize_diagnostic(p2, single_line=True)
        assert p1 == exp_single
        assert tok not in p1
        assert b64 not in p1
        assert p1 == p2 == p3

        m1 = sanitize_diagnostic(raw, single_line=False)
        m2 = sanitize_diagnostic(m1, single_line=False)
        m3 = sanitize_diagnostic(m2, single_line=False)
        assert m1 == exp_multi
        assert tok not in m1
        assert b64 not in m1
        assert m1 == m2 == m3

    # Flag-as-value, nested header flag, and quoted cookie edge cases stay idempotent and fail closed.
    for raw, exp_single in (
        ("cli --header --verbose\nstatus=ok", "cli --header --verbose status=ok"),
        (f'Cookie: "none"=1; sid={tok}', f"Cookie: {REDACTED}"),
        (f'Cookie: "none"; sid={tok}', f"Cookie: {REDACTED}"),
        (f'Authorization: Bearer "{REDACTED}"leak\nstatus=ok', f'Authorization: Bearer "{REDACTED}" status=ok'),
    ):
        p1 = sanitize_diagnostic(raw, single_line=True)
        p2 = sanitize_diagnostic(p1, single_line=True)
        p3 = sanitize_diagnostic(p2, single_line=True)
        assert p1 == exp_single
        assert tok not in p1
        assert p1 == p2 == p3

    for raw in (
        f'{_join("curl ", "-H")} {_join("Auth", "orization")}: Bearer {tok}\nstatus=ok',
        f"cli --header=Authorization: Bearer {REDACTED}\nstatus=ok",
    ):
        p1 = sanitize_diagnostic(raw, single_line=True)
        p2 = sanitize_diagnostic(p1, single_line=True)
        p3 = sanitize_diagnostic(p2, single_line=True)
        assert tok not in p1
        assert "status=ok" in p1
        assert p1 == p2 == p3


def test_re_review_i3_kv_multi_segment_and_url_in_kv() -> None:
    leaks = (
        _join("leak", "Dbl99"),
        _join("leak", "Pre99"),
        _join("leak", "Uni99"),
        _join("sec", "EnvDbl99"),
        _join("sec", "PreEnv99"),
        _join("sec", "Nest99"),
        _join("sec", "Brace99"),
        _join("UrlIn", "KvPw1"),
    )
    cases = [
        (_join("token=", REDACTED, REDACTED, leaks[0]), f"token={REDACTED}"),
        (_join("token=pre", REDACTED, leaks[1]), f"token={REDACTED}"),
        (_join("token=\u0130", REDACTED, leaks[2]), f"token={REDACTED}"),
        (_join("token=${A}${B}", leaks[3]), f"token={REDACTED}"),
        (_join("token=pre${API_TOKEN}", leaks[4]), f"token={REDACTED}"),
        (_join("token=${A:-${B}}", leaks[5]), f"token={REDACTED}"),
        (_join("token=${A:-{x}}", leaks[6]), f"token={REDACTED}"),
        (_join("token=", "https://", "alice", ":", leaks[7], "@example.invalid/a"), f"token={REDACTED}"),
        (_join("token=", REDACTED, "]"), f"token={REDACTED}]"),
        ("token=${API_KEY}", "token=${API_KEY}"),
    ]
    for raw, expected in cases:
        p1 = sanitize_diagnostic(raw)
        p2 = sanitize_diagnostic(p1)
        p3 = sanitize_diagnostic(p2)
        assert p1 == expected
        assert p1 == p2 == p3
        for leak in leaks:
            assert leak not in p1


def test_re_review_i4_ppk_quoted_tags_and_consecutive_private_lines() -> None:
    hash_v = _join("cafe", "babe1234")
    mac_v = _join("dead", "beef1234")
    esc_v = _join("esc", "Hash99")
    leak_a = _join("LEAK", "BODY99")
    leak_b = _join("LEAK", "TWO99")
    mac_tail = _join("mac", "99")
    cases = [
        (f'{_join("Private-", "Hash: ")}"{hash_v}"', f'{_join("Private-", "Hash: ")}"{REDACTED}"', True),
        (f"{_join('Private-', 'MAC: ')}'{mac_v}'", f"{_join('Private-', 'MAC: ')}'{REDACTED}'", True),
        (f'{_join("Private-", "Hash: ")}\\"{esc_v}\\"', f'{_join("Private-", "Hash: ")}\\"{REDACTED}\\"', True),
        (
            f"Private-Lines: 1\nPrivate-Lines: 1\n{leak_a}\nPrivate-MAC: {mac_tail}",
            f"Private-Lines: {REDACTED}\nPrivate-Lines: {REDACTED}\nPrivate-MAC: {REDACTED}",
            False,
        ),
        (
            f"Private-Lines: 2\nPrivate-Lines: 1\n{leak_a}\n{leak_b}\nPrivate-MAC: {mac_tail}",
            f"Private-Lines: {REDACTED}\nPrivate-Lines: {REDACTED}\nPrivate-MAC: {REDACTED}",
            False,
        ),
        (
            f"Private-Lines: 1\nPrivate-Lines: 1\n{leak_a}\nafter",
            f"Private-Lines: {REDACTED}\nPrivate-Lines: {REDACTED}\nafter",
            False,
        ),
        (
            f"Private-Lines: 1\nPrivate-Lines: 0\n{leak_a}\nafter",
            f"Private-Lines: {REDACTED}\nPrivate-Lines: {REDACTED}\nafter",
            False,
        ),
    ]
    for raw, expected, sl in cases:
        p1 = sanitize_diagnostic(raw, single_line=sl)
        p2 = sanitize_diagnostic(p1, single_line=sl)
        p3 = sanitize_diagnostic(p2, single_line=sl)
        assert p1 == expected
        for secret in (hash_v, mac_v, esc_v, leak_a, leak_b, mac_tail):
            assert secret not in p1
        assert p1 == p2 == p3


def test_re_review_i5_nested_json_bs_eof_quote_and_osc_c1_st() -> None:
    for inner_val in (_join("foo", "99", "\\"), _join("foo", '\\"', "99"), _join("foo", "\\\\")):
        raw = json.dumps({"inner": json.dumps({"api_key": inner_val})}) + " after"
        expected = json.dumps({"inner": json.dumps({"api_key": REDACTED})}) + " after"
        p1 = sanitize_diagnostic(raw)
        p2 = sanitize_diagnostic(p1)
        p3 = sanitize_diagnostic(p2)
        assert p1 == expected
        assert "foo" not in p1
        assert p1 == p2 == p3

    uncl = _join("Uncl", "Bs2")
    raw_eof = _join('password="', uncl, '\\"')
    e1 = sanitize_diagnostic(raw_eof, single_line=True)
    e2 = sanitize_diagnostic(e1, single_line=True)
    e3 = sanitize_diagnostic(e2, single_line=True)
    assert e1 == f'password="{REDACTED}"'
    assert uncl not in e1
    assert e1 == e2 == e3

    hdr_uncl = _join("Uncl", "Hdr")
    raw_hdr_eof = _join('Authorization: "Bearer ', hdr_uncl, '\\"')
    h1 = sanitize_diagnostic(raw_hdr_eof, single_line=True)
    h2 = sanitize_diagnostic(h1, single_line=True)
    h3 = sanitize_diagnostic(h2, single_line=True)
    assert h1 == f'Authorization: "Bearer {REDACTED}"'
    assert hdr_uncl not in h1
    assert h1 == h2 == h3

    osc_kept = "\x1b]0;window title\x9ckept"
    o1 = sanitize_diagnostic(osc_kept, single_line=True)
    assert o1 == "kept"
    assert sanitize_diagnostic(o1, single_line=True) == o1

    osc_sec = _join("osc", "Sec99")
    osc_kv = _join("\x1b]0;title\x9cpassword=", osc_sec, "\x07")
    k1 = sanitize_diagnostic(osc_kv, single_line=True)
    k2 = sanitize_diagnostic(k1, single_line=True)
    assert k1 == f"password={REDACTED}"
    assert osc_sec not in k1
    assert k1 == k2


def test_bugbot_quoted_cookie_and_curl_flags() -> None:
    sec = _join("bugbot", "Sec", "4242")
    pw = _join("bugbot", "Pw", "9911")
    curl_h = _join("curl ", "-H")
    curl_sh = _join("curl ", "-sH")
    curl_sslh = _join("curl ", "-sSLH")
    curl_u = _join("curl ", "-u")
    curl_su = _join("curl ", "-su")
    curl_sslu = _join("curl ", "-sSLu")

    # 1. Quoted Cookie / Set-Cookie header name with quoted fragment vs full JSON string value.
    cookie_cases = [
        (f'{{"Cookie": "a"=1; sid={sec}}}', f'{{"Cookie": {REDACTED}', f'{{"Cookie": {REDACTED}'),
        (f'{{"Cookie": "none"=1; sid={sec}}}', f'{{"Cookie": {REDACTED}', f'{{"Cookie": {REDACTED}'),
        (f'{{"Cookie": "none"; sid={sec}, "ok": 1}}', f'{{"Cookie": {REDACTED}', f'{{"Cookie": {REDACTED}'),
        (f'{{"Cookie": ""=1; sid={sec}}}', f'{{"Cookie": {REDACTED}', f'{{"Cookie": {REDACTED}'),
        (f'{{"Cookie": "{REDACTED}"=1; sid={sec}}}', f'{{"Cookie": {REDACTED}', f'{{"Cookie": {REDACTED}'),
        (f'{{"Cookie": "a", sid={sec}}}', f'{{"Cookie": {REDACTED}', f'{{"Cookie": {REDACTED}'),
        (f'{{"Cookie": "a", "sid={sec}"}}', f'{{"Cookie": {REDACTED}', f'{{"Cookie": {REDACTED}'),
        (f'{{"Set-Cookie": "a"=1; sid={sec}}}', f'{{"Set-Cookie": {REDACTED}', f'{{"Set-Cookie": {REDACTED}'),
        (
            f'{{"Cookie": "a"=1; sid={sec}\nstatus=ok',
            f'{{"Cookie": "{REDACTED}" status=ok',
            f'{{"Cookie": {REDACTED}\nstatus=ok',
        ),
        (
            f'{{"Cookie": "none"=1; sid={sec}\nstatus=ok',
            f'{{"Cookie": "{REDACTED}" status=ok',
            f'{{"Cookie": {REDACTED}\nstatus=ok',
        ),
        (f'Cookie": "a"=1; sid={sec}', f'Cookie": {REDACTED}', f'Cookie": {REDACTED}'),
        (f'{{"Cookie": "a=1; sid={sec}", "ok": 1}}', f'{{"Cookie": "{REDACTED}", "ok": 1}}', f'{{"Cookie": "{REDACTED}", "ok": 1}}'),
        (f'{{"Set-Cookie": "sid={sec}; HttpOnly", "ok": 1}}', f'{{"Set-Cookie": "{REDACTED}", "ok": 1}}', f'{{"Set-Cookie": "{REDACTED}", "ok": 1}}'),
        (f'{{"Cookie": "a=1; sid={sec}"}}', f'{{"Cookie": "{REDACTED}"}}', f'{{"Cookie": "{REDACTED}"}}'),
        ('{"Cookie": "none", "ok": 1}', '{"Cookie": "none", "ok": 1}', '{"Cookie": "none", "ok": 1}'),
        (
            json.dumps({"hdr": json.dumps({"Cookie": f'"none"=1; sid={sec}', "ok": 1})}),
            json.dumps({"hdr": json.dumps({"Cookie": REDACTED, "ok": 1})}),
            json.dumps({"hdr": json.dumps({"Cookie": REDACTED, "ok": 1})}),
        ),
        (
            f'{{"hdr": "{{\\"Cookie\\": \\"a\\"=1; sid={sec}}}"}}',
            f'{{"hdr": "{{\\"Cookie\\": {REDACTED}',
            f'{{"hdr": "{{\\"Cookie\\": {REDACTED}',
        ),
    ]
    for raw, exp_single, exp_multi in cookie_cases:
        p1 = sanitize_diagnostic(raw, single_line=True)
        p2 = sanitize_diagnostic(p1, single_line=True)
        p3 = sanitize_diagnostic(p2, single_line=True)
        assert p1 == exp_single, raw
        assert sec not in p1, raw
        assert p1 == p2 == p3, raw

        m1 = sanitize_diagnostic(raw, single_line=False)
        m2 = sanitize_diagnostic(m1, single_line=False)
        m3 = sanitize_diagnostic(m2, single_line=False)
        assert m1 == exp_multi, raw
        assert sec not in m1, raw
        assert m1 == m2 == m3, raw

    # 2 & 3. Attached unquoted curl -H headers and clustered curl -sH / -su flags.
    curl_cases = [
        (f"{curl_h}X-Api-Key:{sec}", f"{curl_h}{REDACTED}", f"{curl_h}{REDACTED}"),
        (f"{curl_h}X-Api-Key:{sec} --fail", f"{curl_h}{REDACTED} --fail", f"{curl_h}{REDACTED} --fail"),
        (f"{curl_h}X-Custom:{sec}", f"{curl_h}{REDACTED}", f"{curl_h}{REDACTED}"),
        (f"{curl_h}X-Api-Key:{sec}\nstatus=ok", f'{curl_h}"{REDACTED}" status=ok', f"{curl_h}{REDACTED}\nstatus=ok"),
        (f'["curl", "-HX-Api-Key:{sec}"]', f'["curl", "-H{REDACTED}"]', f'["curl", "-H{REDACTED}"]'),
        (
            f"{curl_h}Authorization:Bearer {sec}",
            f"{curl_h}Authorization:Bearer {REDACTED}",
            f"{curl_h}Authorization:Bearer {REDACTED}",
        ),
        (
            f"{curl_h}Authorization:Bearer {sec}\nstatus=ok",
            f'{curl_h}"Authorization:Bearer {REDACTED}" status=ok',
            f"{curl_h}Authorization:Bearer {REDACTED}\nstatus=ok",
        ),
        (f'{curl_sh} "X-Custom: {sec}" --fail', f'{curl_sh} "{REDACTED}" --fail', f'{curl_sh} "{REDACTED}" --fail'),
        (f'{curl_sh}"X-Custom: {sec}" --fail', f'{curl_sh}"{REDACTED}" --fail', f'{curl_sh}"{REDACTED}" --fail'),
        (f"{curl_sh} X-Custom: {sec} --fail", f"{curl_sh} {REDACTED} --fail", f"{curl_sh} {REDACTED} --fail"),
        (f"{curl_sh}X-Api-Key:{sec} --fail", f"{curl_sh}{REDACTED} --fail", f"{curl_sh}{REDACTED} --fail"),
        (f"{curl_sslh}X-Api-Key:{sec}", f"{curl_sslh}{REDACTED}", f"{curl_sslh}{REDACTED}"),
        (f'["curl", "-sH", "X-Custom: {sec}"]', f'["curl", "-sH", "{REDACTED}"]', f'["curl", "-sH", "{REDACTED}"]'),
        (
            f'{curl_sh} "Authorization: Bearer {sec}"',
            f'{curl_sh} "Authorization: Bearer {REDACTED}"',
            f'{curl_sh} "Authorization: Bearer {REDACTED}"',
        ),
        (f"{curl_sh} X-Custom: {sec}\nstatus=ok", f'{curl_sh} "{REDACTED}" status=ok', f"{curl_sh} {REDACTED}\nstatus=ok"),
        (f'{curl_u}"alice:{pw}" https://example.invalid', f'{curl_u}"alice:{REDACTED}" https://example.invalid', f'{curl_u}"alice:{REDACTED}" https://example.invalid'),
        (f'["curl", "-ualice:{pw}"]', f'["curl", "-ualice:{REDACTED}"]', f'["curl", "-ualice:{REDACTED}"]'),
        (f"{curl_su} alice:{pw} https://example.invalid", f"{curl_su} alice:{REDACTED} https://example.invalid", f"{curl_su} alice:{REDACTED} https://example.invalid"),
        (f"{curl_su}alice:{pw} https://example.invalid", f"{curl_su}alice:{REDACTED} https://example.invalid", f"{curl_su}alice:{REDACTED} https://example.invalid"),
        (f'{curl_su}"alice:{pw} space" https://example.invalid', f'{curl_su}"alice:{REDACTED}" https://example.invalid', f'{curl_su}"alice:{REDACTED}" https://example.invalid'),
        (f"{curl_sslu} alice:{pw}", f"{curl_sslu} alice:{REDACTED}", f"{curl_sslu} alice:{REDACTED}"),
        (f'["curl", "-su", "alice:{pw}"]', f'["curl", "-su", "alice:{REDACTED}"]', f'["curl", "-su", "alice:{REDACTED}"]'),
        (f'["curl", "-sualice:{pw}"]', f'["curl", "-sualice:{REDACTED}"]', f'["curl", "-sualice:{REDACTED}"]'),
        (f"{curl_su} alice https://example.invalid", f"{curl_su} alice https://example.invalid", f"{curl_su} alice https://example.invalid"),
        ('echo "-sH" is a flag', 'echo "-sH" is a flag', 'echo "-sH" is a flag'),
        ('echo "-su" is a:b', 'echo "-su" is a:b', 'echo "-su" is a:b'),
        (r'echo \"-u\" is a:b', r'echo \"-u\" is a:b', r'echo \"-u\" is a:b'),
        ("curl -sH --verbose", "curl -sH --verbose", "curl -sH --verbose"),
        ("ls -lH foo bar", "ls -lH foo bar", "ls -lH foo bar"),
        ("grep -rH pattern file", "grep -rH pattern file", "grep -rH pattern file"),
        ("cli -quiet:true", "cli -quiet:true", "cli -quiet:true"),
        (f'"Cookie: \\"none\\"=1; sid={sec}" status=ok', f'"Cookie: {REDACTED}" status=ok', f'"Cookie: {REDACTED}" status=ok'),
    ]
    for raw, exp_single, exp_multi in curl_cases:
        p1 = sanitize_diagnostic(raw, single_line=True)
        p2 = sanitize_diagnostic(p1, single_line=True)
        p3 = sanitize_diagnostic(p2, single_line=True)
        assert p1 == exp_single, raw
        assert sec not in p1, raw
        assert pw not in p1, raw
        assert p1 == p2 == p3, raw

        m1 = sanitize_diagnostic(raw, single_line=False)
        m2 = sanitize_diagnostic(m1, single_line=False)
        m3 = sanitize_diagnostic(m2, single_line=False)
        assert m1 == exp_multi, raw
        assert sec not in m1, raw
        assert pw not in m1, raw
        assert m1 == m2 == m3, raw

    # Repeated -H / -sH / -su without colons stays linear and leaves output stable.
    repeat_h = "-H" * 10_000
    assert sanitize_diagnostic(repeat_h, max_len=None, max_bytes=None) == repeat_h
    repeat_sh = "-sH" * 6_000
    assert sanitize_diagnostic(repeat_sh, max_len=None, max_bytes=None) == repeat_sh


def test_linear_scaling_process_time() -> None:
    unit = _join(
        "\x1b[31m",
        "eyJ",
        "aaaaaaaa ",
        "https://example.invalid ",
        "sk-",
        "proj-",
        "0123456789ab ",
        "ok\n",
    )
    rsa_begin = _join("-----BEGIN ", "RSA PRIVATE KEY-----\n")
    samples = {size: (unit * (size // len(unit) + 1))[:size] for size in (1_000, 4_000, 16_000)}
    pem_samples = {count: rsa_begin * count for count in (125, 500, 2_000)}
    distinct_pem_samples = {
        count: "".join(_join("-----BEGIN ", f"KEY{i:04d} PRIVATE KEY-----\n") for i in range(count))
        for count in (125, 500, 2_000)
    }
    ppk_samples = {count: "Private-Lines: 1\n" * count for count in (125, 500, 2_000)}
    for corpus, marker in (
        (samples, "0123456789ab"),
        (pem_samples, "RSA PRIVATE KEY"),
        (distinct_pem_samples, "PRIVATE KEY"),
        (ppk_samples, "Private-Lines: 1"),
    ):
        sizes = tuple(corpus.keys())
        sanitize_diagnostic(corpus[sizes[0]], max_len=None, max_bytes=None)
        times: dict[int, float] = {}
        for size, payload in corpus.items():
            start = time.process_time()
            for _ in range(4):
                out = sanitize_diagnostic(payload, max_len=None, max_bytes=None)
            elapsed = time.process_time() - start
            assert out
            assert marker not in out
            times[size] = elapsed
        assert times[sizes[2]] / max(times[sizes[1]], 1e-4) < 12.0
        assert times[sizes[2]] / max(times[sizes[0]], 1e-4) < 48.0
