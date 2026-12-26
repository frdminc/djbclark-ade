"""Unit and security-hardening tests for skills/session-finder/adapters/omp.py."""
from __future__ import annotations

import base64
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import time
from types import SimpleNamespace

import pytest

ADAPTER_PATH = Path(__file__).resolve().parents[1] / "skills/session-finder/adapters/omp.py"


def _join(*parts: str) -> str:
    return "".join(parts)


def _load_omp(module_name: str = "omp_adapter_under_test"):
    spec = importlib.util.spec_from_file_location(module_name, ADAPTER_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


omp = _load_omp()


def _write_jsonl(path: Path, records: list[dict | bytes]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    chunks = []
    for rec in records:
        if isinstance(rec, bytes):
            chunks.append(rec)
        else:
            chunks.append((json.dumps(rec) + "\n").encode("utf-8"))
    path.write_bytes(b"".join(chunks))
    return path


def _median_elapsed(fn, repeats: int = 3) -> float:
    samples = []
    for _ in range(repeats):
        start = time.perf_counter()
        fn()
        samples.append(time.perf_counter() - start)
    samples.sort()
    return samples[len(samples) // 2]


def test_sys_path_insertion_is_idempotent():
    shared = str(ADAPTER_PATH.resolve().parent.parent)
    before = sys.path.count(shared)
    _load_omp("omp_reload_check_1")
    _load_omp("omp_reload_check_2")
    assert sys.path.count(shared) == before


def test_default_config_fallback_when_home_fails(monkeypatch):
    def boom():
        raise RuntimeError("home unavailable")

    monkeypatch.setattr(Path, "home", staticmethod(boom))
    fallback = omp._default_config()
    assert fallback.is_absolute()
    assert fallback.name == ".omp"
    assert isinstance(omp.CONFIG, Path)
    assert isinstance(omp.ROOT, Path)


def test_resume_contract_and_validation(tmp_path, monkeypatch):
    root = tmp_path / "agent" / "sessions"
    root.mkdir(parents=True)
    monkeypatch.setattr(omp, "ROOT", root)
    sid = "11111111-1111-4111-8111-111111111111"
    canonical = root / "proj" / f"2026-11-03T15-25-31-559Z_{sid}.jsonl"
    assert omp.RESUME(f"omp:{canonical}", "/unused") == f"omp --resume={sid}"

    profile_file = tmp_path / "profiles" / "work" / "agent" / "sessions" / "proj" / f"2026-11-03T15-25-31-559Z_{sid}.jsonl"
    assert omp.RESUME(f"omp:{profile_file}", "/unused") == f"omp --resume={profile_file}"

    noncanonical = root / "proj" / "daily.jsonl"
    assert omp.RESUME(f"omp:{noncanonical}", "/unused") == f"omp --resume={noncanonical}"

    for bad in (
        None,
        123,
        b"omp:/a",
        "",
        "pi:/a",
        f"omp:{canonical}\x00",
        f"omp:{canonical}\n",
        f"omp:{canonical}\ud800",
        f"omp:{canonical}\x9b",
        f"omp:{canonical}\u200b",
        f"omp:{canonical}\u202e",
        f"omp:{canonical}\u2066",
        f"omp:{canonical}\u061c",
        f"omp:{canonical}\u2028",
        f"omp:{canonical}\u2029",
    ):
        assert omp.RESUME(bad, "/unused") == ""

    def bad_resolve(self):
        raise OSError("resolve failed")

    monkeypatch.setattr(Path, "resolve", bad_resolve)
    assert omp.RESUME(f"omp:{canonical}", "/unused") == f"omp --resume={canonical}"


def test_read_preserves_content_and_validates_bounds_and_structure(tmp_path, monkeypatch):
    fake_tok = _join("gh", "p_", "a" * 24)
    log = _write_jsonl(
        tmp_path / "proj" / "s.jsonl",
        [
            {"type": "title", "title": "  My Title  "},
            {"type": "session", "id": "sid-1", "cwd": "/work"},
            {"type": "message", "message": {"role": "user", "content": [{"type": "text", "text": f"keep {fake_tok}"}, {"type": "thinking", "text": "skip"}]}},
            {"type": "message", "message": {"role": "assistant", "content": "ok"}},
            {"type": "message", "message": {"role": "assistant", "content": "assistant reply"}},
        ],
    )
    cwd, title, msgs = omp._read(log)
    assert cwd == "/work"
    assert title == "My Title"
    assert msgs == [("user", f"keep {fake_tok}"), ("assistant", "assistant reply")]

    # Fallback title from first user message when no title record.
    no_title = _write_jsonl(
        tmp_path / "proj" / "notitle.jsonl",
        [{"type": "message", "message": {"role": "user", "content": "hello   world from user"}}],
    )
    assert omp._read(no_title)[1] == "hello world from user"

    # Invalid paths.
    for bad_path in (None, 123, b"/tmp/x", "", "/tmp/bad\x00.jsonl", ".", ".."):
        with pytest.raises(ValueError):
            omp._read(bad_path)

    # Non-dict, non-str type, non-finite constant, invalid UTF-8, recursion error.
    for payload in (
        b"7\n",
        b'{"type": 123}\n',
        b'{"type": "message", "val": NaN}\n',
        b'{"type": "message", "val": Infinity}\n',
        b'{"type": "message", "text": "bad\xff"}\n',
        b"[" * 2500 + b"]" * 2500 + b"\n",
    ):
        bad = tmp_path / "proj" / "bad.jsonl"
        bad.write_bytes(payload)
        with pytest.raises(ValueError):
            omp._read(bad)

    # Diagnostic sanitization inside error message (no raw ANSI or secret leak).
    err_tok = _join("ZQXERR", "1234567890abcdef")
    bad_diag = tmp_path / "proj" / "bad_diag.jsonl"
    bad_diag.write_bytes(b'{"unfinished":\x1b[31m' + err_tok.encode() + b"\n")
    with pytest.raises(ValueError) as exc_info:
        omp._read(bad_diag)
    assert "\x1b" not in str(exc_info.value)

    # Bounds enforcement.
    with monkeypatch.context() as mp:
        mp.setattr(omp, "TRANSCRIPT_RECORDS", 2)
        with pytest.raises(ValueError, match="record or byte budget"):
            omp._read(log)
    with monkeypatch.context() as mp:
        mp.setattr(omp, "MESSAGE_CHARS", 8)
        with pytest.raises(ValueError, match="character budget"):
            omp._read(log)
    with monkeypatch.context() as mp:
        mp.setattr(omp, "TRANSCRIPT_CHARS", 10)
        with pytest.raises(ValueError, match="indexed text budget"):
            omp._read(log)
    with monkeypatch.context() as mp:
        mp.setattr(omp, "RECORD_BYTES", 20)
        with pytest.raises(ValueError, match="record or byte budget"):
            omp._read(log)
    with monkeypatch.context() as mp:
        mp.setattr(omp, "TRANSCRIPT_BYTES", 20)
        with pytest.raises(ValueError, match="byte budget"):
            omp._read(log)

    # Symlink file and symlink parent rejected.
    sym_file = tmp_path / "proj" / "sym.jsonl"
    sym_file.symlink_to(log)
    with pytest.raises(OSError):
        omp._read(sym_file)
    sym_dir = tmp_path / "sym_proj"
    sym_dir.symlink_to(tmp_path / "proj", target_is_directory=True)
    with pytest.raises(OSError):
        omp._read(sym_dir / "s.jsonl")

    if hasattr(os, "mkfifo"):
        fifo = tmp_path / "proj" / "pipe.jsonl"
        os.mkfifo(fifo)
        assert not stat.S_ISREG(fifo.lstat().st_mode)
        with pytest.raises(OSError):
            omp._read(fifo)


def test_stores_and_sessions_security_schema_caps_and_dedup(tmp_path, monkeypatch):
    config = tmp_path / ".omp"
    default_root = config / "agent" / "sessions"
    prof_a = config / "profiles" / "alpha" / "agent" / "sessions"
    prof_b = config / "profiles" / "beta" / "agent" / "sessions"
    outside = tmp_path / "outside"
    outside.mkdir()
    outside_log = _write_jsonl(outside / "2026-11-03T15-25-31-559Z_out.jsonl", [{"type": "session", "id": "out"}])

    monkeypatch.setattr(omp, "CONFIG", config)
    monkeypatch.setattr(omp, "ROOT", default_root)

    sid1 = "11111111-1111-4111-8111-111111111111"
    sid2 = "22222222-2222-4222-8222-222222222222"
    canon = _write_jsonl(
        default_root / "proj1" / f"2026-11-03T15-25-31-559Z_{sid1}.jsonl",
        [{"type": "message", "message": {"role": "user", "content": "default session message"}}],
    )
    noncanon = _write_jsonl(
        prof_a / "proj2" / "daily.jsonl",
        [
            {"type": "title", "title": "Daily"},
            {"type": "session", "id": sid2, "cwd": "/daily"},
            {"type": "message", "message": {"role": "user", "content": "daily profile message"}},
        ],
    )
    _write_jsonl(
        prof_b / "proj3" / f"2026-11-03T15-25-31-559Z_{sid1}.jsonl",
        [{"type": "message", "message": {"role": "user", "content": "beta session message"}}],
    )

    # Symlinked profile, symlinked agent, symlinked sessions, symlinked bucket, symlinked file, dir named .jsonl, FIFO.
    (config / "profiles" / "symprof").symlink_to(outside, target_is_directory=True)
    (config / "profiles" / "symagent").mkdir(parents=True)
    (config / "profiles" / "symagent" / "agent").symlink_to(outside, target_is_directory=True)
    (config / "profiles" / "symsess" / "agent").mkdir(parents=True)
    (config / "profiles" / "symsess" / "agent" / "sessions").symlink_to(outside, target_is_directory=True)
    (default_root / "symbucket").symlink_to(outside, target_is_directory=True)
    (default_root / "proj1" / "2026-11-03T15-25-31-559Z_symfile.jsonl").symlink_to(outside_log)
    (default_root / "proj1" / "2026-11-03T15-25-31-559Z_dirfile.jsonl").mkdir()
    if hasattr(os, "mkfifo"):
        os.mkfifo(default_root / "proj1" / "2026-11-03T15-25-31-559Z_fifo.jsonl")

    stores = omp._stores()
    assert stores == [default_root, prof_a, prof_b]

    rows = list(omp.sessions())
    assert len(rows) == 3
    for row in rows:
        assert set(row.keys()) == {"key", "sid", "supersedes", "fp", "mtime", "load"}
        assert callable(row["load"])

    by_key = {row["key"]: row for row in rows}
    canon_row = by_key[f"omp:{canon.resolve()}"]
    assert canon_row["sid"] == sid1
    assert canon_row["supersedes"] == [f"omp:{sid1}"]
    assert canon_row["load"]()[2] == [("user", "default session message")]

    noncanon_row = by_key[f"omp:{noncanon.resolve()}"]
    assert noncanon_row["sid"] == sid2
    assert noncanon_row["supersedes"] == [f"omp:{sid2}", ("omp:daily", "daily")]

    # Deduplication across overlapping stores.
    monkeypatch.setattr(omp, "_stores", lambda: [default_root, default_root])
    assert len(list(omp.sessions())) == 1

    # Caps enforcement.
    monkeypatch.undo()
    monkeypatch.setattr(omp, "CONFIG", config)
    monkeypatch.setattr(omp, "ROOT", default_root)
    with monkeypatch.context() as mp:
        mp.setattr(omp, "MAX_PROFILES", 1)
        assert len(omp._stores()) <= 2
    with monkeypatch.context() as mp:
        mp.setattr(omp, "MAX_TOTAL_FILES", 1)
        assert len(list(omp.sessions())) <= 1
    with monkeypatch.context() as mp:
        mp.setattr(omp, "MAX_FILES_PER_BUCKET", 0)
        assert list(omp.sessions()) == []
    with monkeypatch.context() as mp:
        mp.setattr(omp, "MAX_BUCKETS_PER_STORE", 0)
        assert list(omp.sessions()) == []


def test_live_among_validation_isolation_and_strict_json(monkeypatch):
    calls = []

    def fail_if_called(*args, **kwargs):
        calls.append((args, kwargs))
        raise AssertionError("subprocess.run should not be called")

    monkeypatch.setattr(subprocess, "run", fail_if_called)
    for bad_input in ("sid1", b"sid1", bytearray(b"sid1"), memoryview(b"sid1"), {"sid1": 1}, None, 42):
        assert omp.live_among(bad_input) == (set(), set())
    assert calls == []

    # Invalid IDs with NUL/control/lone surrogate are isolated as unknown so valid batch succeeds.
    seen_calls = []

    def fake_ok(cmd, **kwargs):
        seen_calls.append((cmd, kwargs))
        ids = cmd[cmd.index("--") + 1:]
        return SimpleNamespace(returncode=0, stdout=json.dumps({"held": [ids[0]], "unknown": [ids[-1], "unsolicited"]}))

    monkeypatch.setattr(subprocess, "run", fake_ok)
    valid_ids = [f"s{i}" for i in range(199)]
    bad_ids = [
        "bad\x00id",
        "bad\nid",
        "bad\x1bid",
        "bad\ud800id",
        "bad\u200bid",
        "bad\u202eid",
        "bad\u2066id",
        "bad\u061cid",
        "bad\u2028id",
        "bad\u2029id",
    ]
    held, unknown = omp.live_among([*valid_ids, *bad_ids, {"unhashable": 1}, "", 99, valid_ids[0]])
    assert len(seen_calls) == 1
    cmd, kwargs = seen_calls[0]
    assert cmd[cmd.index("--") + 1:] == valid_ids
    assert kwargs["encoding"] == "utf-8"
    assert kwargs["errors"] == "replace"
    assert kwargs["check"] is False
    assert kwargs["stdin"] is subprocess.DEVNULL
    assert held == {"s0"}
    assert unknown == {"s198", *bad_ids}

    # Fail-closed on nonzero exit, oversized stdout, non-str stdout, non-finite JSON, non-dict, bad lists, errors.
    bad_responses = [
        SimpleNamespace(returncode=1, stdout='{"held":["a"],"unknown":[]}'),
        SimpleNamespace(returncode=0, stdout="x" * (omp.MAX_LEASE_STDOUT_BYTES + 1)),
        SimpleNamespace(returncode=0, stdout=None),
        SimpleNamespace(returncode=0, stdout='{"held":[NaN],"unknown":[]}'),
        SimpleNamespace(returncode=0, stdout='{"held":[Infinity],"unknown":[]}'),
        SimpleNamespace(returncode=0, stdout="[]"),
        SimpleNamespace(returncode=0, stdout='"text"'),
        SimpleNamespace(returncode=0, stdout="null"),
        SimpleNamespace(returncode=0, stdout='{"held":"a","unknown":[]}'),
        SimpleNamespace(returncode=0, stdout='{"held":[1],"unknown":[]}'),
        SimpleNamespace(returncode=0, stdout='{"held":[]}'),
    ]
    for resp in bad_responses:
        monkeypatch.setattr(subprocess, "run", lambda *a, r=resp, **kw: r)
        assert omp.live_among(["a", "b"]) == (set(), {"a", "b"})

    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **kw: (_ for _ in ()).throw(subprocess.TimeoutExpired(["omp"], 10)),
    )
    assert omp.live_among(["a"]) == (set(), {"a"})

    # Held takes precedence over unknown if both appear.
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **kw: SimpleNamespace(returncode=0, stdout='{"held":["a"],"unknown":["a","b"]}'),
    )
    assert omp.live_among(["a", "b"]) == ({"a"}, {"b"})


def test_sanitize_diagnostic_ansi_preservation_secrets_and_idempotency():
    san = omp.sanitize_diagnostic

    ansi_probes = [
        "\x1b[31merr\x1b[0m",
        "\x1b[38;5;196mred\x1b[0m",
        "\x1b[38;2;255;0;0mrgb\x1b[0m",
        "\x1b[?25lhide\x1b[?25h",
        "\x9b31mred\x9b0m",
        "\x1b]0;evil\x07ok",
        "\x1b]8;;https://example.invalid\x1b\\click\x1b]8;;\x1b\\",
        "\x9d0;title\x9cok",
        "\x1bP1$q\x1b\\ok",
        "\x90payload\x9cok",
        "\x1b_Gi=1;AAAA\x1b\\ok",
        "\x9fpayload\x9cok",
        "\x1b^pmdata\x1b\\ok",
        "\x9epmdata\x9cok",
        "\x1bXsosdata\x1b\\ok",
        "\x98sosdata\x9cok",
        "a\x1b\\b",
        "\x1b(Btext",
        "\x1bctext",
        "a\u200bb",
        "a\u200c\u200db",
        "a\u202e\u202cb",
        "a\u2066\u2069b",
        "a\x00\x07\x08\x0b\x0c\x1f\x7f\x80\x85\x9cb",
        "a\ud800\udfffb",
        "line1\r\nline2\tline3\u2028line4\u2029line5",
        "\ufeffa\u061c\u00ad\u180eb",
    ]
    for probe in ansi_probes:
        out = san(probe)
        out.encode("utf-8")
        assert san(out) == out
        assert not any(
            ord(c) < 32 or 0x7F <= ord(c) <= 0x9F or 0xD800 <= ord(c) <= 0xDFFF
            or c in "\u200b\u200c\u200d\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2060\u2066\u2067\u2068\u2069\ufeff\u061c\u00ad\u180e\u2028\u2029"
            for c in out
        )

    preserve_probes = [
        "use bearer token for API requests",
        "invalid Bearer authentication header",
        "API token expired before refresh",
        "token_ttl=3600",
        "git push -u origin main",
        "ssh -p 22 host.example",
        "SHA-256 digest verification failed",
        "contact: alice@example.com",
        "session_id=11111111-1111-4111-8111-111111111111",
    ]
    for probe in preserve_probes:
        assert san(probe) == probe

    def sec(tag: str) -> str:
        return _join("ZQX", tag, "9876543210abcdef")

    ppk_b64 = "AAAAB3NzaC1yc2EAAAADAQABAAABAQ" + "Z" * 16
    ppk_mac = "0123456789abcdef" * 3
    der1 = base64.b64encode(b"\x30\x82\x04\xbe\x02\x01\x00\x30" + b"\x42" * 64).decode()
    der2 = base64.b64encode(b"\x30\x81\x90\x02\x01\x00\x30" + b"\x55" * 64).decode()
    der3 = base64.b64encode(b"\x30\x51\x02\x01\x00\x30" + b"\x33" * 64).decode()
    ovh_sig = "$1$" + "a1b2c3d4" * 5
    dresp = "f0e1d2c3" * 4

    leak_cases = [
        (_join("cmd --tok", "en=", sec("T1")), sec("T1")),
        (_join("cmd --tok", "en ", sec("T2")), sec("T2")),
        (_join("cmd --api-", 'key "', sec("T3"), '"'), sec("T3")),
        (_join("cmd --sec", "ret=", sec("T4")), sec("T4")),
        (_join("cmd --pass", "word ", sec("T5")), sec("T5")),
        (_join("curl -s -u alice:", sec("T6")), sec("T6")),
        (_join("sshpass -p ", sec("T7")), sec("T7")),
        (_join("mysql -p", sec("T8")), sec("T8")),
        (_join('curl -H "', "Author", "ization: Bearer ", sec("T9"), '"'), sec("T9")),
        (_join("failed running curl -u bob:", sec("T10"), " https://example.invalid"), sec("T10")),
        (_join("Cook", "ie: sid=", sec("CK1"), "; a=1"), sec("CK1")),
        (_join("Set-Cook", "ie: sid=", sec("CK2"), "; HttpOnly"), sec("CK2")),
        (_join("Proxy-Author", "ization: Basic ", sec("PA1")), sec("PA1")),
        (_join('{\\"tok', 'en\\":\\"', sec("EJ1"), '\\"}'), sec("EJ1")),
        (_join("OVH_CON", "SUMER_KEY=", sec("O1")), sec("O1")),
        (_join('{"consu', 'merKey": "', sec("O2"), '"}'), sec("O2")),
        (_join("ovh_app_", "secret=", sec("O3")), sec("O3")),
        (_join("ovh_", "sig=", ovh_sig), ovh_sig),
        (_join("err ", ovh_sig, " end"), ovh_sig),
        (_join("AGE-SECRET-", "KEY-1", "a" * 20), "a" * 20),
        (_join("age-secret-", "k", "ey-1", "qpzry", "9x8gf", "2tvdw", "0s3jn"), _join("qpzry", "9x8gf", "2tvdw", "0s3jn")),
        (_join("https://dis", "cord.com/api/web", "hooks/12/", "dTok12345678"), "dTok12345678"),
        (_join("/api/v10/web", "hooks/7/", "dTok12345678"), "dTok12345678"),
        (_join("web", "hooks/" + "1" * 22 + "/", "dTok12345678"), "dTok12345678"),
        (_join("https://hooks.sl", "ack.com/services/T1/B2/", "x9y8z7w6"), "x9y8z7w6"),
        (_join("https://hooks.sl", "ack-gov.com/services/T1/B2/", "x9y8z7w6"), "x9y8z7w6"),
        (_join("Private-", "Lines: 2\\n", ppk_b64, "\\nPrivate-", "MAC: ", ppk_mac), "Z" * 16),
        (_join("Private-", "Lines: 2\\n", ppk_b64), "Z" * 16),
        (_join("Public-", "Lines: 1\\nPUBBBB1234\\nPrivate-", "Lines: 1\\n", ppk_b64, "\\nPrivate-", "MAC: ", ppk_mac), "Z" * 16),
        (_join("err Private-", "MAC: ", ppk_mac), ppk_mac),
        (_join("Key-Der", "ivation: Argon2id\\nArgon2-Salt: ", ppk_mac), ppk_mac),
        (der1, der1[12:30]),
        (der2, der2[12:30]),
        (der3, der3[12:30]),
        ("308204be020100" + "ab" * 40, "ab" * 20),
        (_join("https://al", "ice:", "s%40cr%2Fet123", "@example.invalid/x"), "cr%2Fet123"),
        (_join("https://al", "ice%3A", "s3cr3t999", "@example.invalid/x"), "s3cr3t999"),
        (_join("https%3A%2F%2Fal", "ice%3A", "s3cr3t888", "%40example.invalid%2Fx"), "s3cr3t888"),
        (_join("https%253A%252F%252Fal", "ice%253A", "s3cr3t777", "%2540example.invalid%252Fx"), "s3cr3t777"),
        (_join("al", "ice%3A", "s3cr3t666", "%40/api/v1"), "s3cr3t666"),
        (_join("al", "ice:", "s3cr3t555", "@/api/v1"), "s3cr3t555"),
        (_join("al", "ice:", "s3cr3t444", "@host.invalid/path"), "s3cr3t444"),
        (_join("enc1:", sec("E1")), sec("E1")),
        (_join("enc2=", sec("E2")), sec("E2")),
        (_join("ENC[AES256_GCM,data:", sec("E3"), ",iv:abc,tag:def,type:str]"), sec("E3")),
        (_join("Author", "ization%3A%20Bearer%20", sec("E4")), sec("E4")),
        (_join("Author", "ization%253A%2520Bearer%2520", sec("E5")), sec("E5")),
        (_join("api_k", "ey%3D", sec("E6")), sec("E6")),
        (_join("api_k", "ey%253D", sec("E7")), sec("E7")),
        (_join("Author", "ization: Digest username=\"u\", realm=\"r\", nonce=\"n1\", response=\"", dresp, "\""), dresp),
        (_join("Digest username=\"u\", realm=\"r\", nonce=\"n2\", response=\"", dresp, "\""), dresp),
        (_join("gh", "p_\u200b", "a" * 12, "\x1b[31m", "a" * 12), "a" * 12),
        (_join("-----", "BEGIN RSA ", "PRIVATE", " KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0123\nAAAABBBB\n-----", "END RSA ", "PRIVATE", " KEY-----"), "AAAABBBB"),
    ]

    extra_tokens = [
        _join("gh", "p_", "a" * 24),
        _join("github_", "pat_", "a" * 24),
        _join("gl", "pat-", "a" * 20),
        _join("sk-", "ant-api03-", "a" * 20),
        _join("sk-", "proj-", "a" * 20),
        _join("sk-", "or-v1-", "a" * 32),
        _join("sk-", "B" * 24),
        _join("xox", "b-12345-67890-abcdef"),
        _join("xapp", "-1-A123-456-abc"),
        _join("AK", "IA", "ABCDEFGHIJKLMNOP"),
        _join("AI", "za", "A" * 35),
        _join("ya", "29.", "A" * 24),
        _join("GOC", "SPX-", "A" * 20),
        _join("1/", "/", "A" * 24),
        _join("sk_", "live_", "A" * 20),
        _join("wh", "sec_", "A" * 20),
        _join("hf", "_", "A" * 24),
        _join("npm", "_", "A" * 24),
        _join("py", "pi-", "A" * 24),
        _join("ruby", "gems_", "a" * 32),
        _join("do", "p_v1_", "a" * 32),
        _join("SK", "a" * 32),
        _join("SG", ".", "A" * 18, ".", "B" * 18),
        _join("lin_", "api_", "A" * 24),
        _join("ntn", "_", "A" * 24),
        _join("da", "pi", "a" * 24),
        _join("hv", "s.", "A" * 24),
        _join("dp", ".st.", "A" * 24),
        _join("pscale_", "tkn_", "A" * 24),
        _join("sbp", "_", "a" * 24),
        _join("cf", "at_", "A" * 24),
        _join("tskey", "-auth-", "A" * 16),
        _join("xai", "-", "A" * 24),
        _join("gsk", "_", "A" * 24),
        _join("shp", "at_", "a" * 24),
        _join("eyJ", "abcdef12.eyJabcdef12.sigabcdef12"),
        _join("123456789", ":AA", "A" * 32),
    ]
    leak_cases.extend((f"err {tok} tail", tok[-16:]) for tok in extra_tokens)

    for inp, marker in leak_cases:
        out = san(inp)
        assert marker not in out, (inp, out)
        assert san(out) == out, (out, san(out))

    # Bytes and arbitrary object input support.
    assert san(b"ok\x1b[31m\xff") == "ok\ufffd"
    assert san(12345) == "12345"


def test_sanitize_diagnostic_linear_scaling_and_latency():
    san = omp.sanitize_diagnostic
    probes = [
        lambda n: ("plain diagnostic text line with status=200 token_ttl=3600\n" * (n // 50 + 1))[:n],
        lambda n: (("\x1b[31m" + "a" * 40 + "\u200b" + "k=" + "b" * 20 + " ") * (n // 70 + 1))[:n],
        lambda n: ("\x1b]" * (n // 2 + 1))[:n],
        lambda n: ("\x1b[" * (n // 2 + 1))[:n],
        lambda n: ("Private-Lines: 1\\n" * (n // 17 + 1))[:n],
    ]
    for make in probes:
        small = make(25_000)
        large = make(100_000)
        san(small)
        ratio = float("inf")
        t_small = t_large = 0.0
        for _ in range(3):
            t_small = _median_elapsed(lambda s=small: san(s))
            t_large = _median_elapsed(lambda s=large: san(s))
            ratio = t_large / max(t_small, 1e-6)
            if t_large < 0.30 and ratio < 8.0:
                break
        assert t_large < 0.30, (t_small, t_large, ratio)
        assert ratio < 8.0, (t_small, t_large, ratio)


def test_text_incremental_message_char_bounding():
    cases = [
        [{"type": "text", "text": "  hello  "}],
        [{"type": "text", "text": "   "}, {"type": "text", "text": "  abc  "}, {"type": "text", "text": "   "}],
        [{"type": "text", "text": "a"}, {"type": "text", "text": ""}, {"type": "text", "text": "b"}],
        [{"type": "text", "text": "a"}, {"type": "text", "text": " "}, {"type": "text", "text": "b"}],
        [{"type": "text", "text": "  a  "}, {"type": "text", "text": "  b  "}],
        [{"type": "text", "text": "  "}, {"type": "text", "text": ""}],
    ]
    for blocks in cases:
        expected = "\n".join(b["text"] for b in blocks).strip()
        assert omp._text(blocks, 100) == expected

    # Leading/trailing whitespace blocks must not falsely trip the stripped budget.
    padded = [{"type": "text", "text": " " * 40}, {"type": "text", "text": "ok"}, {"type": "text", "text": " " * 40}]
    assert omp._text(padded, 2) == "ok"
    assert omp._text([{"type": "text", "text": "abc"}, {"type": "text", "text": "def"}], 7) == "abc\ndef"
    with pytest.raises(ValueError, match="character budget"):
        omp._text([{"type": "text", "text": "abc"}, {"type": "text", "text": "def"}], 6)
    with pytest.raises(ValueError, match="character budget"):
        omp._text("x" * 9, 8)
    # Must stop on early budget overflow rather than accepting oversized block lists.
    with pytest.raises(ValueError, match="character budget"):
        omp._text([{"type": "text", "text": "a" * 50} for _ in range(100)], 200)


def test_sanitize_diagnostic_wave2_ppk_smuggling_and_quoted_cli():
    san = omp.sanitize_diagnostic
    s = _join("s3cr", "3tZ9", "xQ7m", "K2p")
    red = _join("[", "REDAC", "TED]")
    ppk_b64 = "AAAAB3NzaC1yc2EAAAADAQABAAABAQ" + "Z" * 16
    ppk_mac = "0123456789abcdef" * 3

    wave2_leaks = [
        # 5 PPK leaks + escaped separator/hash edge cases
        (
            _join(
                "PuTTY-User-", "Key-File-2: ssh-rsa\nEncryption: none\nComment: t\n",
                "Public-Lines: 1\nPUBDATA123456\nPrivate-Lines: 1\n", ppk_b64,
                "\nPrivate-", "MAC: ", ppk_mac,
            ),
            ("Z" * 16, ppk_mac, "-MAC:"),
        ),
        (
            _join(
                "PuTTY-User-", "Key-File-3: ssh-ed25519\nEncryption: aes256-cbc\n",
                "Key-Der", "ivation: Argon2id\nArgon2-Memory: 8192\nArgon2-Passes: 13\n",
                "Argon2-Parallelism: 1\nArgon2-Salt: ", ppk_mac,
                "\nPublic-Lines: 1\nPUBDATA123456\nPrivate-Lines: 1\n", ppk_b64,
                "\nPrivate-", "MAC: ", ppk_mac,
            ),
            ("Z" * 16, ppk_mac, "-MAC:"),
        ),
        (
            _join(
                "Public-Lines: 1\nPUBDATA123456\nPrivate-Lines: 1\n", ppk_b64,
                "\nPrivate-", "MAC: ", ppk_mac,
            ),
            ("Z" * 16, ppk_mac, "-MAC:"),
        ),
        (
            _join(
                "Public-Lines: 1\\nPUBDATA123456\\nPrivate-Lines: 1\\n", ppk_b64,
                "\\nPrivate-", "MAC: ", ppk_mac,
            ),
            ("Z" * 16, ppk_mac, "-MAC:"),
        ),
        (
            _join("Private-Lines: 1\\n", ppk_b64, "\\nPrivate-", "MAC: ", ppk_mac),
            ("Z" * 16, ppk_mac, "-MAC:"),
        ),
        (_join("err\\nPrivate-", "MAC: ", ppk_mac), (ppk_mac,)),
        (_join("err Private-", "Hash: ", ppk_mac), (ppk_mac,)),
        # 12 extra smuggling/bare/prose leaks + mixed encodings
        (_join("tok", "en=", red, " ", s), (s,)),
        (_join("tok", "en=", red, " https://", s, "@example.com/p"), (s,)),
        (_join("tok", "en=", red, " ", s, "@example.com/p"), (s,)),
        (_join("https://", red, " ", s, "@example.com/p"), (s,)),
        (_join("https://tok", "en=", red, " ", s, "@example.com/p"), (s,)),
        (_join("https://", red, "/", s, "@example.com/p"), (s,)),
        (_join("https://", red, "/", s, "/", red, "@example.com/p"), (s,)),
        (_join("https://", red, "@/", s, "@example.com/p"), (s,)),
        (_join("https://", red, "@", s, "/p"), (s,)),
        (_join("https://", red, "@/", s, "/p"), (s,)),
        (_join("tok", "en=// ", red, " ", red, " ", s), (s,)),
        (_join("tok", "en=", red, "] ", s), (s,)),
        (_join("tok", "en=[", red, " ", red, " ", s), (s,)),
        (_join("//= ", red, " ", s, "@example.com/p"), (s,)),
        (_join("tok", "en=//= ", red, " ", s), (s,)),
        (_join("https:///", s, "@example.com/p"), (s,)),
        (_join("///", s, "@example.com/p"), (s,)),
        (_join("https:///:", s, "@example.com/p"), (s,)),
        (_join("https://user:/", s, "@example.com/p"), (s,)),
        (_join("///:", s, "@example.com/p"), (s,)),
        (_join("/:", s, "@example.com/p"), (s,)),
        (_join("https:///:u:", s, "@example.com/p"), (s,)),
        (_join("https:///", s, ":pw@example.com/p"), (s,)),
        (_join("///:u:", s, "@example.com/p"), (s,)),
        (_join(red, "@", s), (s,)),
        (_join('--header "Author', 'ization: Bearer // ', red, " ", red, " ", s, '"'), (s,)),
        (_join("--bea", "rer=// ", red, " ", red, " ", s), (s,)),
        (_join("--bea", "rer // ", red, " ", red, " ", s), (s,)),
        (_join("--oauth2-bea", "rer=// ", red, " ", red, " ", s), (s,)),
        (_join("--oauth2-bea", "rer=", s), (s,)),
        (_join("--tok", "en=// ", red, " ", red, " ", s), (s,)),
        (_join("Bea", "rer // ", red, " ", red, " ", s), (s,)),
        (_join("auth pass", "word is ", s), (s,)),
        (_join("the auth pass", "word is ", s), (s,)),
        (_join("my pass", "word is: ", s), (s,)),
        (_join("pass", 'word was "', s, '"'), (s,)),
        (_join("https%3A%2F%2Falice:", s, "@example.com/p"), (s,)),
        (_join("https%253A%252F%252Falice:", s, "@example.com/p"), (s,)),
        (_join("https%3A%2F%2Falice%3A", s, "%40example.com%2Fp"), (s,)),
        (_join("https%253A%252F%252Falice%253A", s, "%2540example.com%252Fp"), (s,)),
        (_join("curl -u alice: ", s, " https://example.com"), (s,)),
        (_join('curl -u"alice: ', s, '"'), (s,)),
        (_join("curl -u'alice: ", s, "'"), (s,)),
        (_join('curl --user="alice: ', s, '"'), (s,)),
        (_join('cmd="curl -u alice:', s, '"'), (s,)),
    ]
    for inp, markers in wave2_leaks:
        out = san(inp)
        for marker in markers:
            assert marker not in out, (inp, marker, out)
        assert san(out) == out, (inp, out, san(out))

    # Quoted CLI userinfo + delimiter preservation + benign preservation.
    exact_cases = [
        (_join('"curl -u alice:', s, '"'), f'"curl -u {red}"'),
        (_join("'curl -u alice:", s, "'"), f"'curl -u {red}'"),
        (_join('curl -u "alice:', s, '"'), f'curl -u "{red}"'),
        (_join("curl -u 'alice:", s, "'"), f"curl -u '{red}'"),
        (_join("curl -u alice:", s, ", ok"), f"curl -u {red}, ok"),
        (_join("curl -u alice:", s, ". ok"), f"curl -u {red}. ok"),
        (_join("(curl -u alice:", s, ")"), f"(curl -u {red})"),
        (_join("curl -u alice:", s, "; ok"), f"curl -u {red}; ok"),
        (_join("tok", "en=", red, " ", s, " end"), f"token={red} end"),
        (_join("tok", "en=", red, " ok"), f"token={red} ok"),
        (_join("//= ", red, " ", s, "@example.com/p"), f"//{red}@example.com/p"),
        (_join("https://tok", "en=", red, " ", s, "@example.com/p"), f"https://{red}@example.com/p"),
        ("https://example.com/@alice", "https://example.com/@alice"),
        ("https://example.com/users/alice@example.org", "https://example.com/users/alice@example.org"),
        ("https://example.com:8443/users/alice@example.org", "https://example.com:8443/users/alice@example.org"),
        (f"https://{red}@example.com/@alice", f"https://{red}@example.com/@alice"),
        ("ssh://git@github.com/org/repo", "ssh://git@github.com/org/repo"),
        ("the password is required", "the password is required"),
        ("token is invalid", "token is invalid"),
        ("hf_download_file_helper", "hf_download_file_helper"),
    ]
    for inp, expected in exact_cases:
        out = san(inp)
        assert out == expected, (inp, out, expected)
        assert san(out) == out, (out, san(out))


def test_sanitize_diagnostic_pct_mixed_four_point_ladder():
    san = omp.sanitize_diagnostic
    ladders = (
        ("pct_mixed", lambda n: "https://" + "%252f%2540" * n + "example.com", (625, 1250, 2500, 5000)),
        ("pct_mix_3a_20", lambda n: "a%3a%20b" * n, (800, 1600, 3200, 6400)),
        ("pct_mix_colon_at", lambda n: "%253a%2540" * n, (625, 1250, 2500, 5000)),
        ("brack_at", lambda n: ("[" * n + "@") * 2, (1000, 2000, 4000, 8000)),
        ("https_bare_at", lambda n: "https://" + "a@" * n + "example.com", (3125, 6250, 12500, 25000)),
        ("https_ats_sp", lambda n: "https://" + "a@ " * n + "example.com", (2000, 4000, 8000, 16000)),
    )
    for name, make, points in ladders:
        samples = [make(n) for n in points]
        san(samples[0])
        timings = []
        ratio = float("inf")
        for _ in range(3):
            timings = [_median_elapsed(lambda s=sample: san(s)) for sample in samples]
            ratio = timings[-1] / max(timings[0], 1e-6)
            if timings[-1] < 0.30 and ratio < 16.0:
                break
        assert timings[-1] < 0.30, (name, points, timings)
        assert ratio < 16.0, (name, points, timings, ratio)


def test_sanitize_diagnostic_wave3_residuals_and_eq_dbl_ladder():
    san = omp.sanitize_diagnostic
    s = _join("s3cr", "3tZ9", "xQ7m", "K2p")
    red = _join("[", "REDAC", "TED]")

    wave3_leaks = [
        # 1. eq_dbl_slash_red_red_sp: =//[REDACTED] [REDACTED] <S>
        (_join("=//", red, " ", red, " ", s), (s,)),
        (_join("x=//", red, " ", red, " ", s), (s,)),
        (_join("url=//", red, " ", red, " ", s), (s,)),
        (_join("foo=//", red, " ", red, " ", s), (s,)),
        (_join("foo= // ", red, " ", red, " ", s), (s,)),
        (_join("=// ", red, " ", red, " ", s), (s,)),
        (_join("=//[", red, " ", red, " ", s), (s,)),
        (_join("=//", red, " ", s), (s,)),
        (_join("=//", red, " ", red, " ", s, " end"), (s,)),
        (_join("=//", red, " ", red, " ", s, "@example.com/p"), (s,)),
        (_join("tok", "en=//", red, " ", red, " ", s), (s,)),
        # 2. dbl_slash_eq_red_sp: //...=[REDACTED] <S>
        (_join("//=", red, " ", s), (s,)),
        (_join("//= ", red, " ", s), (s,)),
        (_join("//foo=", red, " ", s), (s,)),
        (_join("//foo= ", red, " ", s), (s,)),
        (_join("//foo =", red, " ", s), (s,)),
        (_join("//foo = ", red, " ", s), (s,)),
        (_join("//foo=", red, " ", red, " ", s), (s,)),
        (_join("//a/b=", red, " ", s), (s,)),
        (_join("//a/b?k=", red, " ", s), (s,)),
        (_join("https://foo=", red, " ", s), (s,)),
        (_join("https://a/b?k=", red, " ", s), (s,)),
        (_join("//foo=", red, "&bar=", red, " ", s), (s,)),
        (_join("//foo=", red, " ", s, "@example.com/p"), (s,)),
        (_join("// ", red, " ", red, " ", s), (s,)),
        (_join("//tok", "en=", red, " ", s), (s,)),
        # 3. slash_only_pw_bare_colon2: bare u:<S>/x@example.com/p
        (_join("u:", s, "/x@example.com/p"), (s,)),
        (_join("/u:", s, "/x@example.com/p"), (s,)),
        (_join("user:", s, "/path@example.com/p"), (s,)),
        (_join("u%3A", s, "%2Fx%40example.com%2Fp"), (s,)),
        (_join("u:", s, "/a/b@example.com/p"), (s,)),
        (_join("u:", s, "/@example.com/p"), (s,)),
        (_join("u:", s, "/git@github.com/org/repo"), (s,)),
        (_join("u:", s, "/x@/api/v1"), (s,)),
        (_join("https://example.com/u:", s, "/x@example.com/p"), (s,)),
        (_join("https://example.com:8443/u:", s, "/x@example.com/p"), (s,)),
        (_join(":", s, "/x@example.com/p"), (s,)),
    ]
    for inp, markers in wave3_leaks:
        out = san(inp)
        for marker in markers:
            assert marker not in out, (inp, marker, out)
        assert san(out) == out, (inp, out, san(out))

    exact_wave3 = [
        (_join("=//", red, " ", red, " ", s), "=//" + red),
        (_join("=//", red, " ", red, " ", s, " end"), "=//" + red + " end"),
        (_join("//foo=", red, " ", s), f"//foo={red}"),
        (_join("tok", "en=//", red, " ", red, " ", s), f"token={red}"),
        (_join("u:", s, "/x@example.com/p"), f"{red}@example.com/p"),
        (_join("/u:", s, "/x@example.com/p"), f"/{red}@example.com/p"),
        (_join("u:", s, "/x@example.com/@alice"), f"{red}@example.com/@alice"),
        ("from:alice/x@example.com/p", "from:alice/x@example.com/p"),
        ("path:/var/log/alice@example.com", "path:/var/log/alice@example.com"),
        ("https://example.com:8443/users/alice@example.org", "https://example.com:8443/users/alice@example.org"),
        ("=//" + red + " ok", "=//" + red + " ok"),
        (f"//foo={red} ok", f"//foo={red} ok"),
        (f"//foo= {red} ok", f"//foo= {red} ok"),
        (f"url=//{red}@example.com/p", f"url=//{red}@example.com/p"),
        (f"https://{red}@example.com/@alice", f"https://{red}@example.com/@alice"),
        ("see //path/to/file ok", "see //path/to/file ok"),
    ]
    for inp, expected in exact_wave3:
        out = san(inp)
        assert out == expected, (inp, out, expected)
        assert san(out) == out, (out, san(out))

    ladders = (
        ("eq_dbl_open", lambda n: "=//" + "[" * n, (6250, 12500, 25000, 50000)),
        ("eq_dbl_open_red", lambda n: "=//" + "[" * n + red, (6250, 12500, 25000, 50000)),
        ("dbl_no_slash_eq_red", lambda n: "a" * n + _join("=", red) * 200, (6250, 12500, 25000, 50000)),
    )
    for name, make, points in ladders:
        samples = [make(n) for n in points]
        san(samples[0])
        timings = []
        ratio = float("inf")
        for _ in range(3):
            timings = [_median_elapsed(lambda sample=sample: san(sample)) for sample in samples]
            ratio = timings[-1] / max(timings[0], 1e-6)
            if timings[-1] < 0.30 and ratio < 16.0:
                break
        assert timings[-1] < 0.30, (name, points, timings)
        assert ratio < 16.0, (name, points, timings, ratio)


def test_sanitize_diagnostic_wave4_ovh_pct_bearer_and_bare_slash():
    san = omp.sanitize_diagnostic
    s = _join("s3cr", "3tZ9", "xQ7m", "K2p")
    red = _join("[", "REDAC", "TED]")
    auth_pct = _join("Auth", "oriz", "ation", "%3A%20", "Bear", "er%20")
    auth_pct2 = _join("Auth", "oriz", "ation", "%253A", "%2520", "Bear", "er%2520")
    auth_hdr_pct = _join("Auth", "oriz", "ation", "%3A%20")
    auth_hdr_pct2 = _join("Auth", "oriz", "ation", "%253A", "%2520")
    auth_hdr_sp = _join("Auth", "oriz", "ation", "%3A ")
    proxy_basic_pct = _join("Prox", "y-Au", "thor", "izat", "ion", "%3A%20", "Bas", "ic%20")
    x_api_pct = _join("x-ap", "i-ke", "y%3A%20")
    ovh_app_u = _join("OVH_", "APP_", "KEY")
    ovh_app_l = _join("ovh_", "app_", "key")
    ovh_cons_u = _join("OVH_", "CONS_", "KEY")
    ovh_cons_l = _join("ovh_", "cons_", "key")

    wave4_leaks = [
        # 1. OVH_APP_KEY / ovh_app_key / ovh_cons_key KV and env redaction
        (_join(ovh_app_u, "=", s), s),
        (_join(ovh_app_l, "=", s), s),
        (_join("OVH-", "APP-", "KEY=", s), s),
        (_join("PROD_", ovh_app_u, "=", s), s),
        (_join(ovh_app_u, '="', s, '"'), s),
        (_join(ovh_app_l, "%3D", s), s),
        (_join(ovh_app_u, "=", red, " ", s), s),
        (_join(ovh_cons_u, "=", s), s),
        (_join(ovh_cons_l, "=", s), s),
        (_join("PROD_", ovh_cons_u, "=", s), s),
        (_join(ovh_cons_u, "=", red, " ", s), s),
        # 2. Percent-encoded Bearer/header [REDACTED] <S> smuggling collapse
        (_join(auth_pct, red, " ", s), s),
        (_join(auth_pct2, red, " ", s), s),
        (_join(auth_pct, red, "%20", s), s),
        (_join(auth_pct2, red, "%2520", s), s),
        (_join(auth_pct, red, " ", red, " ", s), s),
        (_join(auth_pct, red, " ", s, " ok"), s),
        (_join("Auth", "oriz", "ation", "%3A%20", "Bear", "er ", red, " ", s), s),
        (_join("Auth", "oriz", "ation", "%3A", "Bear", "er%20", red, " ", s), s),
        (_join(auth_hdr_pct, red, " ", s), s),
        (_join(auth_hdr_pct2, red, " ", s), s),
        (_join(auth_hdr_sp, red, " ", s), s),
        (_join(proxy_basic_pct, red, " ", s), s),
        (_join(x_api_pct, red, " ", s), s),
        (_join("Bear", "er%20", red, " ", s), s),
        (_join("Bear", "er%2520", red, " ", s), s),
        # 3. Bare single-slash userinfo: u/<S>@example.com/p
        (_join("u/", s, "@example.com/p"), s),
        (_join("u/", s, "@example.com/p ok"), s),
        (_join("u/", s, "@example.com/@alice"), s),
        (_join("u%2F", s, "%40example.com%2Fp"), s),
        (_join("u%252F", s, "%2540example.com%252Fp"), s),
        (_join("u/a:", s, "@example.com/p"), s),
        (_join("u/:", s, "@example.com/p"), s),
        (_join("user/", s, "@example.com/p"), s),
        (_join("url=u/", s, "@example.com/p"), s),
    ]
    for inp, marker in wave4_leaks:
        out = san(inp)
        assert marker not in out, (inp, marker, out)
        assert san(out) == out, (inp, out, san(out))

    exact_wave4 = [
        (_join(auth_pct, red, " ", s), _join(auth_pct, red)),
        (_join(auth_pct, red, " ", s, " ok"), _join(auth_pct, red, " ok")),
        (_join(auth_pct, red, " ok"), _join(auth_pct, red, " ok")),
        (_join(auth_pct2, red, " ok"), _join(auth_pct2, red, " ok")),
        (_join(auth_pct, red, "%20ok"), _join(auth_pct, red, "%20ok")),
        (_join(auth_pct, red, "%20", s), _join(auth_pct, red)),
        (_join(auth_hdr_pct, red, " ok"), _join(auth_hdr_pct, red, " ok")),
        (_join(auth_hdr_sp, red, " ok"), _join(auth_hdr_sp, red, " ok")),
        (_join("Bear", "er%20", red, " ok"), _join("Bear", "er%20", red, " ok")),
        (_join("Bear", "er%20", red, " ", s), _join("Bear", "er%20", red)),
        (_join("u/", s, "@example.com/p"), f"u/{red}@example.com/p"),
        (_join("u/", s, "@example.com/@alice"), f"u/{red}@example.com/@alice"),
        (_join("u%2F", s, "%40example.com%2Fp"), f"u%2F{red}@example.com%2Fp"),
        ("u/git@github.com/org/repo", "u/git@github.com/org/repo"),
        ("u/alice@example.com/p", "u/alice@example.com/p"),
        ("from/alice_smith@example.com", "from/alice_smith@example.com"),
        ("from:alice/alice_smith@example.com", "from:alice/alice_smith@example.com"),
        ("example.com/alice_smith@example.org", "example.com/alice_smith@example.org"),
    ]
    for inp, expected in exact_wave4:
        out = san(inp)
        assert out == expected, (inp, out, expected)
        assert san(out) == out, (inp, out, san(out))

    # Guard slash_at linear scaling alongside existing ladders.
    for name, make, points in (
        ("slash_at", lambda n: "/" + "a@" * n + "example.com", (3125, 6250, 12500, 25000)),
        ("slash_at_rep", lambda n: ("u/a@" * n) + "example.com", (2000, 4000, 8000, 16000)),
    ):
        samples = [make(n) for n in points]
        san(samples[0])
        timings = []
        ratio = float("inf")
        for _ in range(3):
            timings = [_median_elapsed(lambda sample=sample: san(sample)) for sample in samples]
            ratio = timings[-1] / max(timings[0], 1e-6)
            if timings[-1] < 0.30 and ratio < 16.0:
                break
        assert timings[-1] < 0.30, (name, points, timings)
        assert ratio < 16.0, (name, points, timings, ratio)
