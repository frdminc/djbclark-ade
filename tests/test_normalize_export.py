"""Hardening tests for skills/ingest-web-ai/scripts/normalize_export.py.

Covers safe dir_fd I/O, atomic 0600 writes, iterative strict RFC 8259 JSON
pre-parsing, exact-type and control-character validation, and the O(N)
idempotent diagnostic sanitizer.
"""
from __future__ import annotations

import errno
import importlib.util
import json
import os
import stat
import statistics
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "skills" / "ingest-web-ai" / "scripts" / "normalize_export.py"


def _join(*parts: str) -> str:
    return "".join(parts)


def _load_mod() -> Any:
    spec = importlib.util.spec_from_file_location("normalize_export_hardened", SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _run_cli(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    env = {
        k: v
        for k, v in os.environ.items()
        if k not in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY")
    }
    env["NO_PROXY"] = "*"
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        cwd=str(cwd or REPO),
        env=env,
        text=True,
        capture_output=True,
        timeout=30,
    )


def _write_min_export(path: Path) -> None:
    payload = {
        "conversations": [
            {
                "id": "conv-1",
                "title": "Sample",
                "created_at": "2026-10-01T00:00:00Z",
                "messages": [
                    {"id": "m-1", "role": "user", "text": "hello\nworld\tok"},
                    {"id": "m-2", "role": "assistant", "text": "hi"},
                ],
            }
        ]
    }
    path.write_text(json.dumps(payload), encoding="utf-8")


# ---------------------------------------------------------------------------
# 1. Safe I/O: dir_fd reads, symlink/hardlink/FIFO/traversal guards, atomic writes
# ---------------------------------------------------------------------------


def test_accepts_double_dot_inside_names_and_sets_0600_mode(tmp_path: Path) -> None:
    sub = tmp_path / "dir..with..dots"
    sub.mkdir()
    inp = sub / "export..v1.json"
    out = sub / "out..v1.jsonl"
    _write_min_export(inp)

    cp = _run_cli("--input", str(inp), "--producer", "gemini-web", "--output", str(out))
    assert cp.returncode == 0, cp.stderr
    assert out.is_file()
    assert stat.S_IMODE(out.stat().st_mode) == 0o600
    summary = json.loads(cp.stdout.strip())
    assert summary["event_count"] == 2
    assert summary["output"] == str(out)


def test_relative_paths_work_without_dotdot(tmp_path: Path) -> None:
    sub = tmp_path / "nested"
    sub.mkdir()
    inp = sub / "sample.json"
    _write_min_export(inp)
    cp = _run_cli("--input", "nested/sample.json", "--producer", "vesti", cwd=tmp_path)
    assert cp.returncode == 0, cp.stderr
    out = sub / "sample.events.jsonl"
    assert out.is_file()
    assert stat.S_IMODE(out.stat().st_mode) == 0o600


def test_default_output_path_accepts_a_dotdot_b_and_rejects_traversal() -> None:
    mod = _load_mod()
    assert mod.default_output_path(Path("/tmp/a..b/c..d.json")) == Path("/tmp/a..b/c..d.events.jsonl")
    for bad in (
        Path("/tmp/a/../b.json"),
        Path("../escape.json"),
        Path("/tmp/bad\x00.json"),
        Path("/tmp/bad\n.json"),
        Path("/tmp/bad\t.json"),
        Path("/tmp/bad\r.json"),
    ):
        with pytest.raises(SystemExit) as ei:
            mod.default_output_path(bad)
        assert ei.value.code == 2


def test_read_bounded_rejects_symlink_leaf_and_parent(tmp_path: Path) -> None:
    mod = _load_mod()
    real_dir = tmp_path / "real"
    real_dir.mkdir()
    real_file = real_dir / "export.json"
    _write_min_export(real_file)

    link_file = tmp_path / "link.json"
    link_file.symlink_to(real_file)
    with pytest.raises(SystemExit) as ei:
        mod.read_bounded(link_file)
    assert ei.value.code == 2

    link_dir = tmp_path / "linkdir"
    link_dir.symlink_to(real_dir)
    with pytest.raises(SystemExit) as ei:
        mod.read_bounded(link_dir / "export.json")
    assert ei.value.code == 2

    dangling = tmp_path / "dangling.json"
    dangling.symlink_to(tmp_path / "missing.json")
    with pytest.raises(SystemExit) as ei:
        mod.read_bounded(dangling)
    assert ei.value.code == 2


def test_read_bounded_rejects_hardlink_fifo_and_dir(tmp_path: Path) -> None:
    mod = _load_mod()
    src = tmp_path / "orig.json"
    _write_min_export(src)
    hard = tmp_path / "hard.json"
    os.link(src, hard)
    with pytest.raises(SystemExit) as ei:
        mod.read_bounded(hard)
    assert ei.value.code == 2

    fifo = tmp_path / "pipe.json"
    os.mkfifo(fifo)
    t0 = time.monotonic()
    with pytest.raises(SystemExit) as ei:
        mod.read_bounded(fifo)
    assert ei.value.code == 2
    assert time.monotonic() - t0 < 2.0

    with pytest.raises(SystemExit) as ei:
        mod.read_bounded(tmp_path)
    assert ei.value.code == 2


def test_read_bounded_validates_limit_exact_int(tmp_path: Path) -> None:
    mod = _load_mod()
    p = tmp_path / "ok.json"
    p.write_bytes(b"{}")
    for bad_limit in (True, False, 0, -1, 1.5, "10", mod.MAX_INPUT_BYTES + 1):
        with pytest.raises(SystemExit) as ei:
            mod.read_bounded(p, limit=bad_limit)
        assert ei.value.code == 2


def test_atomic_write_rejects_symlink_fifo_dir_and_hardlink_targets(tmp_path: Path) -> None:
    mod = _load_mod()
    victim = tmp_path / "victim.txt"
    victim.write_bytes(b"original")

    sym = tmp_path / "sym.jsonl"
    sym.symlink_to(victim)
    with pytest.raises(OSError):
        mod._atomic_write_bytes(sym, b"new\n")
    assert victim.read_bytes() == b"original"

    dangling = tmp_path / "dangling.jsonl"
    dangling.symlink_to(tmp_path / "never.jsonl")
    with pytest.raises(OSError):
        mod._atomic_write_bytes(dangling, b"new\n")
    assert not (tmp_path / "never.jsonl").exists()

    real_dir = tmp_path / "real_out"
    real_dir.mkdir()
    sym_dir = tmp_path / "sym_out"
    sym_dir.symlink_to(real_dir)
    with pytest.raises(OSError):
        mod._atomic_write_bytes(sym_dir / "out.jsonl", b"new\n")

    fifo = tmp_path / "out.fifo"
    os.mkfifo(fifo)
    with pytest.raises(OSError):
        mod._atomic_write_bytes(fifo, b"new\n")

    with pytest.raises(OSError):
        mod._atomic_write_bytes(real_dir, b"new\n")

    h1 = tmp_path / "h1.jsonl"
    h1.write_bytes(b"keep")
    h2 = tmp_path / "h2.jsonl"
    os.link(h1, h2)
    with pytest.raises(OSError):
        mod._atomic_write_bytes(h2, b"new\n")
    assert h1.read_bytes() == b"keep"


def test_atomic_write_dir_fsync_errno_policy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _load_mod()
    real_fsync = os.fsync

    # Ignorable dir_fd fsync errnos succeed.
    for ignorable in (errno.EINVAL, errno.EROFS, errno.EBADF, errno.ENOTSUP, errno.EOPNOTSUPP):
        out = tmp_path / f"ign_{ignorable}.jsonl"
        calls: list[int] = []

        def fake_fsync(fd: int, _err: int = ignorable, _calls: list[int] = calls) -> None:
            _calls.append(fd)
            if len(_calls) == 2:
                raise OSError(_err, "dir fsync unsupported")
            real_fsync(fd)

        monkeypatch.setattr(mod.os, "fsync", fake_fsync)
        mod._atomic_write_bytes(out, b'{"ok":true}\n')
        assert out.read_bytes() == b'{"ok":true}\n'
        assert stat.S_IMODE(out.stat().st_mode) == 0o600

    # Fatal dir_fd fsync errnos (EIO, ENOSPC) MUST re-raise.
    for fatal in (errno.EIO, errno.ENOSPC):
        out = tmp_path / f"fatal_{fatal}.jsonl"
        calls = []

        def fake_fatal_fsync(fd: int, _err: int = fatal, _calls: list[int] = calls) -> None:
            _calls.append(fd)
            if len(_calls) == 2:
                raise OSError(_err, "dir fsync failure")
            real_fsync(fd)

        monkeypatch.setattr(mod.os, "fsync", fake_fatal_fsync)
        with pytest.raises(OSError) as ei:
            mod._atomic_write_bytes(out, b'{"ok":true}\n')
        assert ei.value.errno == fatal


def test_atomic_write_cleans_up_temp_file_on_write_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _load_mod()
    out = tmp_path / "failed.jsonl"

    def fail_fsync(fd: int) -> None:
        raise OSError(errno.EIO, "disk failure")

    monkeypatch.setattr(mod.os, "fsync", fail_fsync)
    with pytest.raises(OSError):
        mod._atomic_write_bytes(out, b"data\n")
    assert not out.exists()
    assert list(tmp_path.glob("*.tmp")) == []


# ---------------------------------------------------------------------------
# 2. Strict iterative O(N) JSON pre-parse
# ---------------------------------------------------------------------------


def test_json_strict_accepts_valid_surrogate_pair_and_escaped_backslash() -> None:
    mod = _load_mod()
    doc = mod._parse_json_strict(b'{"emoji":"\\uD83D\\uDE00","lit":"\\\\uD800","n":123,"f":1.5e-10}')
    assert doc["emoji"] == "\U0001f600"
    assert doc["lit"] == "\\uD800"
    assert doc["n"] == 123


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"   \t\r\n  ",
        b"\xef\xbb\xbf{}",
        b"\xff\xfe",
        b"\xed\xa0\x80",
        b'{"a":1,"a":2}',
        b'{"a":1,"\\u0061":2}',
        '{"\\uD83D\\uDE00":1,"\U0001f600":2}'.encode("utf-8"),
        b'{"k":"\\uD800"}',
        b'{"k":"\\uD800a"}',
        b'{"k":"\\uD800\\u0041"}',
        b'{"k":"\\uD800\\uD800"}',
        b'{"k":"\\uDC00"}',
        b'{"k":NaN}',
        b'{"k":Infinity}',
        b'{"k":-Infinity}',
        b'{"k":1e999}',
        b'{"k":-1e999}',
        b'{"k":1e309}',
        b'{"k":1.8e308}',
        b'{"k":0e999}',
        b'{"k":1e00000000001}',
        b'{"k":' + b"1" + b"0" * 64 + b"}",
        b'{"k":0.' + b"1" * 257 + b"}",
        b'{"k":01}',
        b'{"k":-01}',
        b'{"k":1.}',
        b'{"k":.5}',
        b'{"k":1,}',
        b"[1,]",
        b"{}{}",
        b'{"k":"raw\nctrl"}',
        b'{"k":"raw\tctrl"}',
        b'{"k":"raw\x00ctrl"}',
        b'{"k":"\\x41"}',
    ],
)
def test_json_strict_rejects_malformed_and_hostile_payloads(raw: bytes) -> None:
    mod = _load_mod()
    with pytest.raises((UnicodeDecodeError, ValueError, json.JSONDecodeError)):
        mod._parse_json_strict(raw)


def test_json_strict_rejects_raw_surrogates_and_depth_node_byte_bombs() -> None:
    mod = _load_mod()
    for ch in ("\ud800", "\udbff", "\udc00", "\udfff"):
        with pytest.raises(ValueError):
            mod._prescan_json_strict('{"k":"' + ch + '"}')

    # Iterative depth guard (must not hit Python RecursionError even at 5000 nesting).
    deep = "[" * 5000 + "]" * 5000
    with pytest.raises(ValueError, match="depth"):
        mod._prescan_json_strict(deep)

    # Just over default MAX_JSON_DEPTH.
    over_depth = "[" * (mod.MAX_JSON_DEPTH + 1) + "]" * (mod.MAX_JSON_DEPTH + 1)
    with pytest.raises(ValueError, match="depth"):
        mod._prescan_json_strict(over_depth)

    # Node count guard.
    many = "[" + ",".join(["0"] * 200) + "]"
    with pytest.raises(ValueError, match="node"):
        mod._prescan_json_strict(many, max_nodes=100)

    # Byte size guard.
    with pytest.raises(ValueError, match="larger"):
        mod._parse_json_strict(b'{"a":"' + b"x" * 100 + b'"}', max_bytes=32)


def test_cli_exits_2_on_dup_key_nan_and_surrogate_json(tmp_path: Path) -> None:
    for idx, payload in enumerate(
        (
            b'{"conversations":[],"conversations":[]}',
            b'{"id":"c1","messages":[{"role":"user","text":"hi","ts":NaN}]}',
            b'{"id":"c1","messages":[{"role":"user","text":"\\uD800"}]}',
            b'{"id":"c1","messages":[{"role":"user","text":"ok","ts":1e999}]}',
        )
    ):
        p = tmp_path / f"bad_{idx}.json"
        p.write_bytes(payload)
        cp = _run_cli("--input", str(p), "--producer", "unknown-web")
        assert cp.returncode == 2
        assert "normalize_export:" in cp.stderr
        assert cp.stdout == ""


# ---------------------------------------------------------------------------
# 3. Exact-type and control-character validation
# ---------------------------------------------------------------------------


class _StrSub(str):
    pass


class _IntSub(int):
    pass


@pytest.mark.parametrize(
    "bad_char",
    [
        "\x00",
        "\t",
        "\n",
        "\r",
        "\x1b",
        "\x7f",
        "\x85",
        "\x9b",
        "\u200b",
        "\u202e",
        "\ud800",
        "\u2028",
        "\u2029",
    ],
)
def test_control_characters_rejected_in_paths_and_metadata(bad_char: str) -> None:
    mod = _load_mod()
    assert mod._has_forbidden_control(f"abc{bad_char}def")

    with pytest.raises(SystemExit) as ei:
        mod._validate_fs_path(f"/tmp/file{bad_char}name.json")
    assert ei.value.code == 2

    conv = {
        "id": f"conv{bad_char}1",
        "messages": [{"role": "user", "text": "ok"}],
    }
    with pytest.raises(SystemExit) as ei:
        mod.normalize_conversation(conv, producer="unknown-web", source_path="/tmp/in.json")
    assert ei.value.code == 2

    conv_title = {
        "id": "conv-1",
        "title": f"title{bad_char}x",
        "messages": [{"role": "user", "text": "ok"}],
    }
    with pytest.raises(SystemExit) as ei:
        mod.normalize_conversation(conv_title, producer="unknown-web", source_path="/tmp/in.json")
    assert ei.value.code == 2

    conv_ts = {
        "id": "conv-1",
        "messages": [{"role": "user", "text": "ok", "ts": f"2026{bad_char}01"}],
    }
    with pytest.raises(SystemExit) as ei:
        mod.normalize_conversation(conv_ts, producer="unknown-web", source_path="/tmp/in.json")
    assert ei.value.code == 2


def test_exact_type_checks_reject_bool_and_subclasses() -> None:
    mod = _load_mod()
    valid_conv = {"id": "c1", "messages": [{"role": "user", "text": "hi"}]}

    for bad_ordinal in (True, False, -1, _IntSub(0), "0", 1.0):
        with pytest.raises(SystemExit) as ei:
            mod.normalize_conversation(
                valid_conv,
                producer="unknown-web",
                source_path="/tmp/in.json",
                ordinal=bad_ordinal,
            )
        assert ei.value.code == 2

    for bad_prod in (_StrSub("unknown-web"), "bogus", 123, True):
        with pytest.raises(SystemExit) as ei:
            mod.normalize_conversation(
                valid_conv,
                producer=bad_prod,
                source_path="/tmp/in.json",
            )
        assert ei.value.code == 2

    for bad_ts in (True, False, float("nan"), float("inf"), float("-inf"), {"s": 1}, [1]):
        with pytest.raises(SystemExit) as ei:
            mod.normalize_conversation(
                {"id": "c1", "messages": [{"role": "user", "text": "hi", "ts": bad_ts}]},
                producer="unknown-web",
                source_path="/tmp/in.json",
            )
        assert ei.value.code == 2

    # Message text allows \n and \t, rejects NUL and lone surrogates.
    evs = mod.normalize_conversation(
        {"id": "c1", "messages": [{"role": "user", "text": "line1\n\tline2"}]},
        producer="unknown-web",
        source_path="/tmp/in.json",
    )
    assert evs[0]["text"] == "line1\n\tline2"

    for bad_text in ("hi\x00there", "hi\ud800there"):
        with pytest.raises(SystemExit) as ei:
            mod.normalize_conversation(
                {"id": "c1", "messages": [{"role": "user", "text": bad_text}]},
                producer="unknown-web",
                source_path="/tmp/in.json",
            )
        assert ei.value.code == 2


# ---------------------------------------------------------------------------
# 4. Day-1 O(N) idempotent diagnostic sanitizer
# ---------------------------------------------------------------------------


def _assert_sanitized_idempotent(san: Any, raw: str, secret: str) -> str:
    out1 = san(raw)
    out2 = san(out1)
    assert out1 == out2, f"not idempotent:\n  1: {out1!r}\n  2: {out2!r}"
    assert secret not in out1, f"leaked {secret!r} in {out1!r}"
    assert "[REDACTED]" in out1, f"missing [REDACTED] in {out1!r}"
    return out1


def test_sanitizer_ansi_c1_and_controls() -> None:
    mod = _load_mod()
    san = mod._sanitize_diag
    assert san("\x1b[31merr\x1b[0m\x1b]0;title\x07\x1bPignored\x1b\\ ok") == "err ok"
    assert san("\x1b/def") == "/def"
    assert san("a\x00b\x07c\x7fd\x85e\u200bf\u202eg\u2028h\u2029i\n\tj") == "abcdefghi\n\tj"
    assert san("line1\r\nline2") == "line1\nline2"


def test_sanitizer_pem_ppk_and_der() -> None:
    mod = _load_mod()
    san = mod._sanitize_diag
    b64_line = _join("MI", "IEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC7")

    # pem_pkcs8 (0 chars before key label -> {0,64})
    pem_pkcs8 = _join(
        "-----BEG", "IN PRI", "VATE KEY-----\n",
        b64_line, "\n",
        "-----E", "ND PRI", "VATE KEY-----",
    )
    assert _assert_sanitized_idempotent(san, f"err: {pem_pkcs8} done", b64_line) == "err: [REDACTED] done"

    # pem_trunc (no END marker, preserves unrelated trailing prose line)
    pem_trunc = _join(
        "-----BEG", "IN RSA PRI", "VATE KEY-----\n",
        "Proc-Type: 4,ENCRYPTED\n",
        "DEK-Info: AES-128-CBC,00112233\n",
        b64_line, "\n",
        "trailing status ok",
    )
    out_trunc = _assert_sanitized_idempotent(san, pem_trunc, b64_line)
    assert "trailing status ok" in out_trunc

    # pem_pgp
    pgp_body = _join("lQOY", "BF8xYZABCAD0123456789abcdefghijklmnopqrstuvwxyz")
    pem_pgp = _join(
        "-----BEG", "IN PGP PRI", "VATE KEY BLOCK-----\n",
        "Version: GnuPG v2\n\n",
        pgp_body, "\n=abcd\n",
        "-----E", "ND PGP PRI", "VATE KEY BLOCK-----",
    )
    _assert_sanitized_idempotent(san, pem_pgp, pgp_body)

    # putty_ppk
    ppk_priv = _join("AAAA", "b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHI=")
    ppk = _join(
        "PuTTY-", "User-Key-", "File-3: ssh-ed25519\n",
        "Encryption: none\n",
        "Public-Lines: 1\n",
        "AAAAC3NzaC1lZDI1NTE5AAAA\n",
        "Private-Lines: 1\n",
        ppk_priv, "\n",
        "Private-MAC: 0123456789abcdef0123456789abcdef\n",
        "after ppk",
    )
    out_ppk = _assert_sanitized_idempotent(san, ppk, ppk_priv)
    assert "after ppk" in out_ppk

    # der_b64_pkcs8 standalone and right after '='
    der_blob = _join("MI", "IEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC")
    _assert_sanitized_idempotent(san, f"blob={der_blob} ok", der_blob)
    der_ec = _join("MHc", "CAQEEI", "1234567890abcdefghijklmnopqrstuvwxyzABCD")
    _assert_sanitized_idempotent(san, f"ec={der_ec}", der_ec)
    der_ed = _join("MC4", "CAQAwBQYDK2VwBCIEI", "1234567890abcdefghijklmnopqr")
    _assert_sanitized_idempotent(san, f"ed={der_ed}", der_ed)


def test_sanitizer_http_headers_and_standalone_auth() -> None:
    mod = _load_mod()
    san = mod._sanitize_diag
    sec = _join("tok_", "s3cr3t_", "xyz987")

    # Standard, x-goog, x-amz, private-token, api-key, multi-space API  Key
    for hdr in (
        f"Authorization: {_join('Bear', 'er')} {sec}",
        f"X-Goog-Api-Key: {sec}",
        f"X-Goog-Signature: {sec}",
        f"X-Amz-Signature: {sec}",
        f"Private-Token: {sec}",
        f"Api-Key: {sec}",
        f"API  Key: {sec}",
    ):
        _assert_sanitized_idempotent(san, hdr, sec)

    # Quoted -H preserves trailing URL
    cmd_dq = _join("cu", "rl -H \"X-Goog-Api-Key: ", sec, "\" https://example.com/v1")
    out_dq = _assert_sanitized_idempotent(san, cmd_dq, sec)
    assert "https://example.com/v1" in out_dq

    cmd_sq = _join("cu", "rl -H 'Private-Token: ", sec, "' https://example.com/v2")
    out_sq = _assert_sanitized_idempotent(san, cmd_sq, sec)
    assert "https://example.com/v2" in out_sq

    # Obs-fold + CRLF + multiline
    folded = f"Authorization: {_join('Bear', 'er')} part1\r\n  {sec}\r\n\tpart3\r\nHost: example.com"
    out_fold = _assert_sanitized_idempotent(san, folded, sec)
    assert "Host: example.com" in out_fold
    assert "part3" not in out_fold

    # JSON-escaped headers
    jesc = '{"h":"Authorization: ' + _join("Bear", "er ") + sec + '\\r\\nHost: example.com"}'
    out_jesc = _assert_sanitized_idempotent(san, jesc, sec)
    assert "Host: example.com" in out_jesc

    # Standalone auth schemes (Bearer, Basic, Digest, Hawk, AWS4-HMAC-SHA256)
    _assert_sanitized_idempotent(san, f"failed {_join('Bear', 'er')} {sec} retrying", sec)
    b64_cred = _join("dXNlcjp", "wYXNz", "d29yZDEyMw==")
    _assert_sanitized_idempotent(san, f"failed {_join('Bas', 'ic')} {b64_cred} retrying", b64_cred)
    _assert_sanitized_idempotent(
        san,
        f'Digest username="alice", realm="app", response="{sec}" ok',
        sec,
    )
    _assert_sanitized_idempotent(
        san,
        f'Hawk id="dh37fgj492je", ts="1353832234", mac="{sec}" ok',
        sec,
    )
    aws_hdr = _join(
        "AWS4", "-HMAC-", "SHA256 Credential=AK", "IAIOSFODNN7EXAMPLE/20260101/us-east-1/s3/",
        "aws4_", "request, SignedHeaders=host, Signature=", sec,
    )
    _assert_sanitized_idempotent(san, aws_hdr, sec)


def test_sanitizer_yaml_json_and_params() -> None:
    mod = _load_mod()
    san = mod._sanitize_diag
    sec = _join("val_", "hidden_", "9911")

    # JSON & 1x JSON-escaped secrets
    _assert_sanitized_idempotent(san, f'{{"api_token": "{sec}", "ok": true}}', sec)
    _assert_sanitized_idempotent(san, f'{{\\"api_token\\": \\"{sec}\\", \\"ok\\": true}}', sec)

    # YAML inline & block scalars
    yaml_block = f"api_token: |-\n  {sec}\n  second-line-secret\nstatus: ok\n"
    out_yaml = _assert_sanitized_idempotent(san, yaml_block, sec)
    assert "second-line-secret" not in out_yaml
    assert "status: ok" in out_yaml

    # Query, matrix, fragment, bare params
    for sample in (
        f"https://example.com/a?key={sec}&page=1",
        f"https://example.com/app;jsessionid={sec}?ok=1",
        f"https://example.com/cb#access_token={sec}&state=1",
        f"otp={sec} ok",
        f"totp={sec} ok",
        f"auth_code={sec} ok",
        f"hmac={sec} ok",
        f"x_goog_sig={sec} ok",
        f"https://example.com/login?next={sec}",
        f"https://example.com/cb?code={sec}&ok=1",
        f"authorization={_join('Bear', 'er')} {sec}",
        f"foo=//{_join('alice', ':', sec, '@')}example.com/cb",
        f"token=//{sec}",
    ):
        _assert_sanitized_idempotent(san, sample, sec)


def test_sanitizer_uri_userinfo_smuggling_cli_and_tokens() -> None:
    mod = _load_mod()
    san = mod._sanitize_diag
    sec = _join("pw_", "s3cr3t_", "7722")

    # URI userinfo: raw, user-only, slash-only-pw, at-slash-bare, backslash, 1x/2x pct, bare
    for sample in (
        f"https://{_join('alice', ':', sec, '@')}example.com/p",
        f"https://{sec}@example.com/p",
        f"https://alice:/@{sec}.example.com",  # slash_only_pw -> redacts alice:/
        f"https://alice:///@example.com/{sec}",
        f"https://{_join('alice', ':', sec, '@/')}path",
        f"https://{sec}@/path",
        f"{_join('alice', ':', sec, '@/')}",
        f"https:\\/\\/{_join('alice', ':', sec, '@')}example.com/p",
        f"https%3A%2F%2Falice%3A{sec}%40example.com",
        f"https%253A%252F%252Falice%253A{sec}%2540example.com",
        f"{_join('alice', ':', sec, '@')}example.com",
    ):
        out = san(sample)
        assert san(out) == out
        assert "[REDACTED]" in out
        if "alice:/@" not in sample and "alice:///@" not in sample:
            assert sec not in out

    # Verify slash_only_pw redacts username + slashes cleanly
    assert san("https://alice:/@example.com") == "https://[REDACTED]@example.com"
    assert san("https://alice:///@example.com") == "https://[REDACTED]@example.com"
    assert san("https%3A%2F%2Falice%3A%2F%40example.com") == "https%3A%2F%2F[REDACTED]%40example.com"

    # [REDACTED] / [[REDACTED]] collapsing BEFORE param redaction & smuggling
    assert san("[[REDACTED]]") == "[REDACTED]"
    assert san("token=[[REDACTED]]") == "token=[REDACTED]"
    assert san(san("token=[[REDACTED]]")) == "token=[REDACTED]"
    _assert_sanitized_idempotent(san, f"https://[REDACTED]/@{sec}@example.com", sec)
    _assert_sanitized_idempotent(san, f"https://[REDACTED]/{sec}@example.com", sec)
    _assert_sanitized_idempotent(san, f"https://[REDACTED]@/{sec}@example.com", sec)
    _assert_sanitized_idempotent(san, f"https://[REDACTED]%40{sec}@example.com", sec)
    _assert_sanitized_idempotent(san, f"https://{sec}@[REDACTED]", sec)
    _assert_sanitized_idempotent(san, f"https://{sec}:[REDACTED]@example.com", sec)
    _assert_sanitized_idempotent(san, f"alice:{sec}@[REDACTED]", sec)
    _assert_sanitized_idempotent(san, f"Authorization: {_join('Bear', 'er')} [REDACTED] {sec}", sec)
    _assert_sanitized_idempotent(san, f"{_join('Bear', 'er')} [REDACTED]{sec}", sec)

    # Multi-command line: preserve python -u while redacting following credential command -u.
    multi = f"python -u script.py && {_join('cu', 'rl')} -u {_join('alice', ':', sec)} https://example.com"
    out_multi = _assert_sanitized_idempotent(san, multi, sec)
    assert "python -u script.py" in out_multi

    # CLI flags
    for sample in (
        f"tool --token {sec}",
        f"tool --bearer {sec}",
        f"tool --oauth2-bearer {sec}",
        f"tool --api-key={sec}",
        f"tool --password {sec}",
        f"{_join('cu', 'rl')} --user {_join('alice', ':', sec)} https://example.com",
        f"{_join('cu', 'rl')} --proxy-user {_join('alice', ':', sec)} https://example.com",
        f"{_join('cu', 'rl')} -u {_join('alice', ':', sec)} https://example.com",
        f"{_join('cu', 'rl')} -U {_join('alice', ':', sec)} https://example.com",
        f"{_join('cu', 'rl')} -u{_join('alice', ':', sec)} https://example.com",
        f'tool --token "[REDACTED] {sec}"',
    ):
        _assert_sanitized_idempotent(san, sample, sec)

    # Token prefixes, webhooks, JWTs
    tokens = [
        _join("py", "pi-", "AgEIcHlwaS5vcmcCJD1234567890abcdef"),
        _join("S", "G.", "1234567890abcdefghij", ".", "klmnopqrstuvwxyz1234567890"),
        _join("M", "TIzNDU2Nzg5MDEyMzQ1Njc4", ".", "AbCdEf", ".", "1234567890abcdefghijklmnopqr"),
        _join("mfa.", "1234567890abcdefghijklmnopqrstuvwxyz"),
        _join("https://hooks", ".slack.com/services/", "T00000000/B00000000/XXXXXXXXXXXXXXXXXXXX"),
        _join("https://discord", ".com/api/web", "hooks/123456789012345678/abcdefghijklmnopqrstuvwxyz012345"),
        _join("ey", "JhbGciOiJIUzI1NiJ9", ".", "ey", "JzdWIiOiIxMjM0NTY3ODkwIn0", ".", "signaturepart12345"),
        _join("gh", "p_", "1234567890abcdefghijklmno"),
        _join("A", "KIA", "IOSFODNN7EXAMPLE"),
        _join("s", "k-ant-", "api03-1234567890abcdefghijkl"),
        _join("model-s", "k-ant-", "api03-1234567890abcdefghijkl"),
    ]
    for tok in tokens:
        out = san(f"leak {tok} end")
        assert san(out) == out
        assert tok not in out
        assert "[REDACTED]" in out


def test_sanitizer_extra_smuggling_nocolon_and_slash_pw_regressions() -> None:
    mod = _load_mod()
    san = mod._sanitize_diag
    sec = _join("s3cr", "3tZ9", "xQ7m", "K2p")

    # 1. at_slash_bare_uri (pass-1 leak + idempotency), pct-encoded, and raw variants.
    at_slash_vectors = [
        _join("https://", "alice@/", sec, "@example.com/a"),
        _join("https://", "alice@///", sec, "@example.com/a"),
        _join("https://", "@/", sec, "@example.com/a"),
        _join("https%3A%2F%2F", "alice%40%2F", sec, "%40example.com/a"),
        _join("https%3a%2f%2f", "alice%40%2f", sec, "%40example.com/a"),
        _join("https://", "alice%40/", sec, "@example.com/a"),
        _join("https://", "alice@%2f", sec, "@example.com/a"),
        _join("https%253a%252f%252f", "alice%2540%252f", sec, "%2540example.com/a"),
        _join("alice@/", sec, "@example.com"),
        _join("alice@//", sec, "@example.com"),
        _join("alice%40/", sec, "@example.com"),
        _join("alice@%2f", sec, "%40example.com"),
    ]
    for sample in at_slash_vectors:
        _assert_sanitized_idempotent(san, sample, sec)
    assert san(_join("https://", "alice@/", sec, "@example.com/a")) == "https://[REDACTED]@example.com/a"

    # 2. [REDACTED] / [[REDACTED]] smuggled tails (params, URIs, Bearer/Basic, //, =//, YAML, CLI).
    smug_vectors = [
        _join("tok", "en=[REDACTED] ", sec),
        _join("tok", "en=[[REDACTED]] ", sec),
        _join("https://example.com/a?", "tok", "en=[REDACTED] ", sec),
        _join("https://", "[REDACTED] ", sec, "@example.com/a"),
        _join("https://", "[REDACTED] ", sec),
        _join("https%3A%2F%2F", "[REDACTED]%2F", sec, "%40example.com/a"),
        _join("https%3A%2F%2F", "%5BREDACTED%5D%40", sec, "%40example.com/a"),
        _join("https%3A%2F%2F", "[REDACTED]%20", sec, "%40example.com/a"),
        _join("Bear", "er [[REDACTED]] ", sec),
        _join("Bear", "er [REDACTED] ", sec),
        _join("Bas", "ic [REDACTED] ", sec),
        _join("// ", "[REDACTED] ", sec),
        _join("//", "[REDACTED] ", sec),
        _join("tok", "en: // [REDACTED] ", sec),
        _join("tok", "en: //[REDACTED] ", sec),
        _join("tok", "en:// [REDACTED] ", sec),
        _join("tok", "en://[REDACTED] ", sec),
        _join("Authoriz", "ation: // [REDACTED] ", sec),
        _join("Authoriz", "ation: //[REDACTED] ", sec),
        _join("tok", "en=// [REDACTED] ", sec),
        _join("tok", "en=//[REDACTED] ", sec),
        _join("tok", "en=// [[REDACTED]] ", sec),
        _join("tool --", "tok", "en [REDACTED] ", sec),
        _join("cu", "rl -u [REDACTED] ", sec),
    ]
    for sample in smug_vectors:
        _assert_sanitized_idempotent(san, sample, sec)
    assert san(_join("tok", "en=// [REDACTED] ", sec)) == "token=[REDACTED]"
    assert san(_join("tok", "en=//[REDACTED] ", sec)) == "token=[REDACTED]"
    assert san(_join("Bear", "er [[REDACTED]] ", sec)) == _join("Bear", "er [REDACTED]")

    # 3. slash_only_pw empty-user / empty-host / empty-pw / encoded / bare variants.
    slash_pw_vectors = [
        _join("https:///", sec, "@example.com/a"),
        _join("https:////", sec, "@example.com/a"),
        _join("https:///", sec, "@/"),
        _join("https://:", sec, "/@example.com/a"),
        _join("https://:", sec, "//@example.com/a"),
        _join("https://", "alice:", sec, "/@example.com/a"),
        _join("https://", "alice:/", sec, "/@example.com/a"),
        _join("https://:/", sec, "/@example.com/a"),
        _join("https:///", sec, ":/@example.com"),
        _join("https://", sec, "://a@example.com/a"),
        _join("https://", sec, ":/\\@example.com"),
        _join("https://", "alice:%2f/", sec, "@example.com"),
        _join("https%3A%2F%2F%2F", sec, "%40example.com"),
        _join("https%3A%2F%2F", "alice%3A%2F", sec, "%40example.com"),
        _join("https%3A%2F%2F%3A", sec, "%2F%40example.com"),
        _join("https%253A%252F%252F%252F", sec, "%2540example.com"),
        _join("https%253A%252F%252F", "alice%253A%252F", sec, "%2540example.com"),
        _join("///", sec, "@example.com"),
        _join("//:", sec, "/@example.com"),
        _join(sec, ":/@"),
        _join(sec, ":/%40"),
        _join(sec, "://@example.com"),
        _join(sec, ":///@example.com"),
        _join(":", sec, "@example.com"),
        _join(":", sec, "@"),
        _join(sec, ":@example.com"),
        _join(sec, ":@"),
        _join("alice:///", sec, "@example.com"),
        _join("alice:", sec, "//@example.com"),
        _join("https://", "alice:/@/", sec, "@example.com"),
    ]
    for sample in slash_pw_vectors:
        _assert_sanitized_idempotent(san, sample, sec)

    # 4. No-colon API-key header variants.
    nocolon_vectors = [
        _join("Api-", "Key ", sec),
        _join("Api", "Key ", sec),
        _join("X-API-", "Key ", sec),
        _join("X-Goog-", "Api-Key ", sec),
        _join("cu", 'rl -H "X-API-', "Key ", sec, '" https://example.com'),
        _join("Api-", "Key [REDACTED] ", sec),
        _join("X-API-", "Key [[REDACTED]] ", sec),
    ]
    for sample in nocolon_vectors:
        _assert_sanitized_idempotent(san, sample, sec)
    assert "https://example.com" in san(_join("cu", 'rl -H "X-API-', "Key ", sec, '" https://example.com'))


def test_sanitizer_preserves_benign_strings() -> None:
    mod = _load_mod()
    san = mod._sanitize_diag
    sec = _join("s3cr", "3tZ9", "xQ7m", "K2p")
    benign = [
        "git@github.com:org/repo.git",
        "https://example.com/path?page=1&sort=asc",
        "https://example.com/@alice/post",
        "https://example.com:8443/@alice/post",
        "https://[2001:db8::1]/@alice/post",
        "file:///tmp/@alice/post",
        "mailto:alice@example.com",
        "@scope/pkg@1.2.3",
        "exit code=0 status=ok",
        "python -u script.py",
        "python3.12 -u script.py",
        "git push -u origin main",
        "adb --user 0",
        _join("cu", "rl -url=https://example.com"),
        f"error using {_join('Bear', 'er')} [REDACTED] for call",
        f"got {_join('Bas', 'ic')} [REDACTED] failure",
        _join("cu", "rl -u [REDACTED] https://example.com"),
        _join("cu", "rl -u[REDACTED] https://example.com"),
        _join("cu", "rl -U [REDACTED] https://example.com"),
        _join("cu", "rl --oauth2-bearer=[REDACTED] https://example.com"),
        _join("cu", "rl --oauth2-bearer [REDACTED] https://example.com"),
        _join("tok", "en=[REDACTED] https://example.com"),
        _join("tok", "en=[REDACTED] ok"),
        _join("Api-", "Key [REDACTED] ok"),
        "[REDACTED]",
    ]
    for text in benign:
        assert san(text) == text, f"benign altered: {text!r} -> {san(text)!r}"
        assert san(san(text)) == text

    # Verify CLI credential redaction preserves trailing benign URLs across passes 1 & 2.
    for cmd, expected in (
        (_join("cu", "rl -u alice:", sec, " https://example.com"), _join("cu", "rl -u [REDACTED] https://example.com")),
        (_join("cu", "rl -ualice:", sec, " https://example.com"), _join("cu", "rl -u[REDACTED] https://example.com")),
        (_join("cu", "rl --oauth2-bearer=", sec, " https://example.com"), _join("cu", "rl --oauth2-bearer=[REDACTED] https://example.com")),
    ):
        out1 = san(cmd)
        assert out1 == expected
        assert san(out1) == expected


def test_sanitizer_linear_time_probes_under_60ms() -> None:
    mod = _load_mod()
    san = mod._sanitize_diag
    probes = {
        "50k_cli_u": _join("cu", "rl ") + _join("-", "u a:b ") * 7200,
        "100k_cli_u": _join("cu", "rl ") + _join("-", "u a:b ") * 14500,
        "50k_basic": _join("Bas", "ic ") + "A" * 50_000,
        "100k_basic": _join("Bas", "ic ") + "A" * 100_000,
        "Basic*8k": _join("Bas", "ic ") * 8_000,
        "50k_json_esc": '{"api_token": "' + '\\"' * 25_000 + '"}',
        "50k_query": "?" + "&".join(["k=v"] * 12_500),
        "enc_https_bare_at_50k": "https%3A%2F%2F" + "a" * 50_000 + "@host",
        "enc_https_bare_at_100k": "https%3A%2F%2F" + "a" * 100_000 + "@host",
        "enc_https_bare_at_red_50k": "https%3A%2F%2F" + "[REDACTED]" * 5_000 + "@host",
        "enc2_https_bare_at_50k": "https%253A%252F%252F" + "a%2540" * 8_333 + "example.com",
        "enc2_lower_50k": "https%253a%252f%252f" + "a%2540" * 8_333 + "example.com",
        "https_ats_up_4k": "https://" + _join("u", ":", "p", "@") * 4_000 + "example.com",
        "https_ats_up_8k": "https://" + _join("u", ":", "p", "@") * 8_000 + "example.com",
        "http_ats_up_4k": "http://" + _join("u", ":", "p", "@") * 4_000 + "example.com",
        "http_ats_up_8k": "http://" + _join("u", ":", "p", "@") * 8_000 + "example.com",
        "https_ats_sp_4k": _join("https://", "a", "@", "b ") * 4_000,
        "50k_red_smug": _join("tok", "en=[REDACTED] ") * 3_000,
        "apikey_nocolon_8k": _join("Api-", "Key ") * 8_000,
        "dbl_slash_red_8k": _join("// ", "[REDACTED] ok ") * 3_000,
        "red_slash_bomb_4k": _join("https://", "[REDACTED]/") * 2_000 + " @",
        "enc_red_slash_bomb_4k": _join("https%3A%2F%2F", "[REDACTED]%2F") * 2_000 + " @",
        "dbl_bracket_red": "[[REDACTED]] token=[[REDACTED]] [[[REDACTED]]]",
        "eq_dbl_open_50k": "x=//" + "a" * 50_000,
        "eq_dbl_open_50k_at": "x=//" * 12_500 + "@",
        "nested_uri_bomb": "https://" * 4_000 + _join("u", ":", "p", "@") + "example.com",
    }
    # Warm up regex/import caches once.
    san("warmup")
    for name, payload in probes.items():
        t0 = time.perf_counter()
        out1 = san(payload)
        dt = time.perf_counter() - t0
        out2 = san(out1)
        assert out1 == out2, f"{name} not idempotent"
        assert dt < 0.06, f"{name} exceeded 0.06s: {dt:.4f}s"

    # Explicit linear scaling check on https_ats_sp_4k vs https_ats_sp_8k (guards against O(N^2) %40 rescan).
    for label, unit in (
        ("https_ats_sp", _join("https://", "a", "@", "b ")),
        ("https_ats_sp_up", _join("https://", "u", ":", "p", "@ ")),
    ):
        p4 = unit * 4_000
        p8 = unit * 8_000
        t4_samples: list[float] = []
        t8_samples: list[float] = []
        out4 = ""
        out8 = ""
        for _ in range(3):
            t0 = time.perf_counter()
            out4 = san(p4)
            t4_samples.append(time.perf_counter() - t0)
            t0 = time.perf_counter()
            out8 = san(p8)
            t8_samples.append(time.perf_counter() - t0)
        assert san(out4) == out4, f"{label}_4k not idempotent"
        assert san(out8) == out8, f"{label}_8k not idempotent"
        med4 = statistics.median(t4_samples)
        med8 = statistics.median(t8_samples)
        assert med4 < 0.06, f"{label}_4k too slow: {med4:.4f}s"
        assert med8 < 0.12, f"{label}_8k too slow: {med8:.4f}s"
        assert med8 / max(med4, 1e-6) < 2.8, f"{label} non-linear scaling: {med4:.4f}s -> {med8:.4f}s"


def test_cli_diagnostics_sanitize_secrets_and_ansi_in_stderr(tmp_path: Path) -> None:
    sec = _join("gh", "p_", "1234567890abcdefghijklmnop")
    bad_arg = f"/nonexistent/{sec}/export.json"
    cp = _run_cli("--input", bad_arg)
    assert cp.returncode == 2
    assert "normalize_export:" in cp.stderr
    assert sec not in cp.stderr
    assert "[REDACTED]" in cp.stderr

    # Argparse invalid choice error also goes through sanitizer.
    cp2 = _run_cli("--input", str(tmp_path / "x.json"), "--producer", f"bad-{sec}")
    assert cp2.returncode == 2
    assert "normalize_export:" in cp2.stderr
    assert sec not in cp2.stderr
    assert "[REDACTED]" in cp2.stderr
