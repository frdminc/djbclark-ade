"""Security hardening and regression tests for skills/session-finder/adapters/pi.py."""
from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import statistics
import sys
import time
from unittest.mock import patch

import pytest

ADAPTER_PATH = Path(__file__).resolve().parents[1] / "skills" / "session-finder" / "adapters" / "pi.py"


def _join(*parts: str) -> str:
    return "".join(parts)


def _load_adapter(name: str = "pi_adapter_test"):
    spec = importlib.util.spec_from_file_location(name, ADAPTER_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


pi = _load_adapter()


def _write_session(path: Path, sid: str, records: list[dict]) -> None:
    path.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")


def _median_elapsed(fn, repeats: int = 3) -> float:
    samples = []
    for _ in range(repeats):
        start = time.perf_counter()
        fn()
        samples.append(time.perf_counter() - start)
    return statistics.median(samples)


def _min_elapsed(fn, repeats: int = 5) -> float:
    samples = []
    for _ in range(repeats):
        start = time.perf_counter()
        fn()
        samples.append(time.perf_counter() - start)
    return min(samples)


def test_import_sys_path_idempotent_and_root_fallback():
    parent = str(ADAPTER_PATH.resolve().parent.parent)
    before_count = sys.path.count(parent)
    _load_adapter("pi_adapter_reload_1")
    _load_adapter("pi_adapter_reload_2")
    assert sys.path.count(parent) == max(before_count, 1)

    for exc_type in (RuntimeError, KeyError, OSError):
        with patch.object(Path, "home", side_effect=exc_type("no home")):
            mod = _load_adapter(f"pi_adapter_nohome_{exc_type.__name__}")
            assert hasattr(mod, "ROOT")
            assert mod.ROOT is None
            with patch.dict(os.environ, {}, clear=False):
                os.environ.pop("PI_CODING_AGENT_DIR", None)
                os.environ.pop("PI_CODING_AGENT_SESSION_DIR", None)
                assert list(mod.sessions()) == []


@pytest.mark.parametrize(
    "bad_key",
    [
        None,
        123,
        b"pi:/tmp/s.jsonl",
        "",
        "pi:relative.jsonl",
        "omp:/tmp/s.jsonl",
        "pi:/tmp/a\x00b.jsonl",
        "pi:/tmp/a\nb.jsonl",
        "pi:/tmp/a\rb.jsonl",
        "pi:/tmp/a\x1b[31mb.jsonl",
        "pi:/tmp/a\x7fb.jsonl",
        "pi:/tmp/a\x9bb.jsonl",
        "pi:/tmp/a\u202eb.jsonl",
        "pi:/tmp/a\u200bb.jsonl",
        "pi:/tmp/a\ud800b.jsonl",
    ],
)
def test_resume_rejects_invalid_keys(bad_key):
    assert pi.RESUME(bad_key, "/ignored") == ""


def test_resume_valid_key():
    assert pi.RESUME("pi:/tmp/my dir/s.jsonl", "/other") == "pi --session '/tmp/my dir/s.jsonl'"


@pytest.mark.parametrize(
    "bad_path",
    [None, 42, b"/tmp/x.jsonl", "", "/tmp/bad\x00.jsonl", Path("/tmp/bad\x00.jsonl")],
)
def test_read_rejects_invalid_paths(bad_path):
    with pytest.raises(ValueError, match="invalid Pi session path"):
        pi._read(bad_path)


def test_read_preserves_transcript_and_handles_edge_types(tmp_path):
    secret_like = _join("gh", "p_", "A1b2C3d4E5f6G7h8I9j0K1l2")
    log = tmp_path / "s.jsonl"
    raw_lines = [
        "",
        json.dumps({"type": "session", "id": "abc", "cwd": "/work"}),
        json.dumps({"type": "session", "cwd": 123}),
        json.dumps({"type": "session_info", "name": "First Title"}),
        json.dumps({"type": "session_info", "name": 99}),
        json.dumps({"type": "session_info", "name": "   "}),
        json.dumps({"type": "message", "message": "not-a-dict"}),
        json.dumps({"type": "message", "message": {"role": 5, "content": "skip"}}),
        json.dumps({"type": "message", "message": {"role": "tool", "content": "skip"}}),
        json.dumps({"type": "message", "message": {"role": "user", "content": 77}}),
        json.dumps({
            "type": "message",
            "message": {
                "role": "user",
                "content": [
                    "not-a-block",
                    {"type": "thinking", "text": "hidden"},
                    {"type": "text", "text": 123},
                    {"type": "text", "text": f"kept verbatim {secret_like}"},
                ],
            },
        }),
        json.dumps({"type": "message", "message": {"role": "assistant", "content": "reply ok"}}),
        json.dumps({"type": 123, "extra": "ignored"}),
    ]
    log.write_text("\n".join(raw_lines) + "\n", encoding="utf-8")
    cwd, title, messages = pi._read(log)
    assert cwd == "/work"
    assert title.startswith("kept verbatim ")
    assert messages == [
        ("user", f"kept verbatim {secret_like}"),
        ("assistant", "reply ok"),
    ]


def test_read_handles_recursion_non_dict_and_sanitizes_errors(tmp_path):
    deep = tmp_path / "deep.jsonl"
    deep.write_text("[" * 5000 + "]" * 5000 + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="invalid Pi session record|not a JSON object"):
        pi._read(deep)

    rec = tmp_path / "rec.jsonl"
    rec.write_text('{"type":"session"}\n', encoding="utf-8")
    with patch.object(pi.json, "loads", side_effect=RecursionError("max depth")):
        with pytest.raises(ValueError, match="invalid Pi session record"):
            pi._read(rec)

    nondict = tmp_path / "nondict.jsonl"
    nondict.write_text("42\n", encoding="utf-8")
    with pytest.raises(ValueError, match="not a JSON object"):
        pi._read(nondict)

    tok = _join("gh", "p_", "Z9y8X7w6V5u4T3s2R1q0P9o8")
    bad_dir = tmp_path / f"dir_{tok}"
    bad_dir.mkdir()
    bad_file = bad_dir / "bad.jsonl"
    bad_file.write_text("{unfinished\n", encoding="utf-8")
    with pytest.raises(ValueError) as exc_info:
        pi._read(bad_file)
    assert tok not in str(exc_info.value)
    assert "[REDACTED:token]" in str(exc_info.value)


def test_read_enforces_transcript_bounds(tmp_path, monkeypatch):
    log = tmp_path / "bounded.jsonl"

    monkeypatch.setattr(pi, "TRANSCRIPT_RECORDS", 2)
    _write_session(log, "s1", [
        {"type": "session", "id": "s1"},
        {"type": "message", "message": {"role": "user", "content": "one"}},
        {"type": "message", "message": {"role": "user", "content": "two"}},
    ])
    with pytest.raises(ValueError, match="record or byte budget"):
        pi._read(log)

    monkeypatch.setattr(pi, "TRANSCRIPT_RECORDS", 100_000)
    monkeypatch.setattr(pi, "MESSAGE_CHARS", 10)
    _write_session(log, "s2", [
        {"type": "message", "message": {"role": "user", "content": "a" * 11}},
    ])
    with pytest.raises(ValueError, match="message character budget"):
        pi._read(log)

    monkeypatch.setattr(pi, "MESSAGE_CHARS", 256 * 1024)
    monkeypatch.setattr(pi, "TRANSCRIPT_CHARS", 15)
    _write_session(log, "s3", [
        {"type": "message", "message": {"role": "user", "content": "a" * 10}},
        {"type": "message", "message": {"role": "assistant", "content": "b" * 10}},
    ])
    with pytest.raises(ValueError, match="total character budget"):
        pi._read(log)


def test_sessions_env_validation(tmp_path, monkeypatch):
    monkeypatch.setattr(pi, "ROOT", tmp_path / "absent")
    for var in ("PI_CODING_AGENT_DIR", "PI_CODING_AGENT_SESSION_DIR"):
        with patch.object(os, "environ", {var: "/tmp/bad\x00dir"}):
            with pytest.raises(ValueError, match=var):
                list(pi.sessions())
        with patch.dict(os.environ, {var: "/tmp/bad\x1bdir"}, clear=False):
            with pytest.raises(ValueError, match=var):
                list(pi.sessions())
        with patch.dict(os.environ, {var: "~/custom", "HOME": "   "}, clear=False):
            with pytest.raises(ValueError, match=var):
                list(pi.sessions())
        with patch.dict(os.environ, {var: "~", "HOME": ""}, clear=False):
            with pytest.raises(ValueError, match=var):
                list(pi.sessions())
        with patch.dict(os.environ, {var: "~definitely_no_such_user_9f8e7d/pi"}, clear=False):
            with pytest.raises(ValueError, match=var):
                list(pi.sessions())

    # Unset and empty env vars fall back to ROOT.
    sid = "11111111-1111-4111-8111-111111111111"
    root = tmp_path / "fallback"
    root.mkdir()
    _write_session(root / f"2026-11-08T00-00-00Z_{sid}.jsonl", sid, [
        {"type": "session", "id": sid, "cwd": "/fallback"},
        {"type": "message", "message": {"role": "user", "content": "hello"}},
    ])
    monkeypatch.setattr(pi, "ROOT", root)
    with patch.dict(os.environ, {"PI_CODING_AGENT_DIR": "", "PI_CODING_AGENT_SESSION_DIR": ""}, clear=False):
        got = list(pi.sessions())
        assert len(got) == 1
        assert set(got[0].keys()) == {"key", "sid", "supersedes", "fp", "mtime", "load"}
        assert got[0]["sid"] == sid
        assert got[0]["supersedes"] == [f"pi:{sid}"]


def test_sessions_symlinks_loops_fifo_caps_and_toctou(tmp_path, monkeypatch):
    root = tmp_path / "sessions"
    outside = tmp_path / "outside"
    bucket = root / "proj"
    bucket.mkdir(parents=True)
    outside.mkdir()

    sid_ok = "11111111-1111-4111-8111-111111111111"
    sid_out = "22222222-2222-4222-8222-222222222222"
    sid_top = "33333333-3333-4333-8333-333333333333"
    ok_file = bucket / f"2026-11-08T00-00-00Z_{sid_ok}.jsonl"
    top_file = root / "daily.jsonl"
    out_file = outside / f"2026-11-08T00-00-00Z_{sid_out}.jsonl"
    for target, sid in ((ok_file, sid_ok), (top_file, sid_top), (out_file, sid_out)):
        _write_session(target, sid, [
            {"type": "session", "id": sid, "cwd": "/proj"},
            {"type": "message", "message": {"role": "user", "content": f"msg {sid}"}},
        ])

    # Symlink file, symlink bucket, and symlink loop back to root.
    (bucket / f"2026-11-08T00-00-01Z_{sid_out}.jsonl").symlink_to(out_file)
    (root / "linked_bucket").symlink_to(outside, target_is_directory=True)
    (root / "loop_bucket").symlink_to(root, target_is_directory=True)
    if hasattr(os, "mkfifo"):
        os.mkfifo(bucket / "pipe.jsonl")
        os.mkfifo(bucket / "2026-11-08T00-00-02Z_44444444-4444-4444-8444-444444444444.jsonl")

    monkeypatch.setattr(pi, "ROOT", root)
    with patch.dict(os.environ, {}, clear=False):
        os.environ.pop("PI_CODING_AGENT_DIR", None)
        os.environ.pop("PI_CODING_AGENT_SESSION_DIR", None)
        entries = list(pi.sessions())
        assert {e["sid"] for e in entries} == {sid_ok, sid_top}

        # Non-dir files must not crowd out real buckets.
        for idx in range(5):
            (root / f"note_{idx}.txt").write_text("x", encoding="utf-8")
        monkeypatch.setattr(pi, "MAX_SCAN_BUCKETS", 1)
        assert {e["sid"] for e in pi.sessions()} == {sid_ok, sid_top}

        # MAX_SCAN_FILES caps scanned JSONL entries cleanly.
        monkeypatch.setattr(pi, "MAX_SCAN_FILES", 1)
        assert len(list(pi.sessions())) == 1
        monkeypatch.setattr(pi, "MAX_SCAN_FILES", 30_000)
        monkeypatch.setattr(pi, "MAX_SCAN_BUCKETS", 4_096)

        # Symlinked root itself is rejected cleanly.
        sym_root = tmp_path / "sym_root"
        sym_root.symlink_to(root, target_is_directory=True)
        monkeypatch.setattr(pi, "ROOT", sym_root)
        assert list(pi.sessions()) == []

        # TOCTOU: swapping bucket with symlink after sessions() raises OSError/ValueError.
        monkeypatch.setattr(pi, "ROOT", root)
        bucket_entry = next(e for e in pi.sessions() if e["sid"] == sid_ok)
        backup = root / "proj_real"
        bucket.rename(backup)
        bucket.symlink_to(outside, target_is_directory=True)
        with pytest.raises((OSError, ValueError)):
            bucket_entry["load"]()
        bucket.unlink()
        backup.rename(bucket)


def test_sanitize_ansi_controls_25_of_25():
    tok = _join("gh", "p_", "AbCdEfGhIjKlMnOpQrStUvWx")
    probes = [
        ("csi_sgr", "\x1b[31merr\x1b[0m", "err"),
        ("csi_256", "\x1b[38;5;196mhot\x1b[m", "hot"),
        ("csi_rgb", "\x1b[38;2;1;2;3mrgb\x1b[0m", "rgb"),
        ("csi_priv", "\x1b[?25lhide\x1b[?25h", "hide"),
        ("csi_da2", "\x1b[>0;1;0cinfo", "info"),
        ("csi_8bit", "\x9b31mred\x9b0m", "red"),
        ("csi_trunc", "ok\x1b[31", "ok"),
        ("osc_bel", "\x1b]0;title\x07body", "body"),
        ("osc_st", "\x1b]8;;https://example.com\x1b\\link\x1b]8;;\x1b\\", "link"),
        ("osc_52", "\x1b]52;c;QUJD\x07clip", "clip"),
        ("osc_8bit", "\x9d0;t\x9cmsg", "msg"),
        ("dcs_7bit", "\x1bP+q41\x1b\\after", "after"),
        ("dcs_8bit", "\x90qdata\x9cdone", "done"),
        ("apc_7bit", "\x1b_Ga=T\x1b\\pic", "pic"),
        ("apc_8bit", "\x9fapp\x9cval", "val"),
        ("pm_7bit", "\x1b^priv\x1b\\ok", "ok"),
        ("sos_7bit", "\x1bXstr\x1b\\ok", "ok"),
        ("st_lone", "\x1b\\x\x9cy", "xy"),
        ("ris", "\x1bcreboot", "reboot"),
        ("charset", "\x1b(Btext", "text"),
        ("dec_save", "\x1b7a\x1b8b", "ab"),
        ("zwsp", "a\u200bb\u200cc\u200dd", "abcd"),
        ("bidi", "x\u202ey\u2066z\u2069w\u200f", "xyzw"),
        ("c0_c1_del", "a\x00b\x07c\x08d\x0be\x0cf\x7fg\x85h", "abcdefgh"),
        ("lone_surrogate", "hi\ud800there\udfff!", "hithere!"),
    ]
    assert len(probes) == 25
    for name, raw, expected in probes:
        out = pi.sanitize_diagnostic(raw)
        assert out == expected, f"{name}: got {out!r}, want {expected!r}"
        assert pi.sanitize_diagnostic(out) == out, f"non-idempotent on {name}"

    # Controls injected inside a token must not bypass redaction.
    split_tok = tok[:3] + "\x1b[31m\u200b\ud800" + tok[3:]
    scrubbed = pi.sanitize_diagnostic(f"err {split_tok} end")
    assert tok not in scrubbed and "[REDACTED:token]" in scrubbed
    assert pi.sanitize_diagnostic(scrubbed) == scrubbed


def test_sanitize_preservation_9_of_9():
    cases = [
        ("prose_bearer", "the bearer of bad news arrived"),
        ("prose_tok", "token expired before validation finished"),
        ("token_ttl", "token_ttl=3600 and token-ttl: 60"),
        ("git_push_u", "git push -u origin main"),
        ("plain_url", "https://github.com/org/repo/blob/main/README.md"),
        ("at_path", "https://example.com/@alice/post"),
        ("email", "contact alice@example.com for access"),
        ("git_sha", "commit 0123456789abcdef0123456789abcdef01234567"),
        ("uuid_path", "/tmp/sessions/2026-11-08T00-00-00Z_11111111-1111-4111-8111-111111111111.jsonl:12"),
    ]
    assert len(cases) == 9
    for name, sample in cases:
        out = pi.sanitize_diagnostic(sample)
        assert out == sample, f"{name}: modified {sample!r} -> {out!r}"
        assert pi.sanitize_diagnostic(out) == out


def test_sanitize_trail_cli_7_of_7():
    s1 = _join("al", "ice", ":", "s3cr", "3t99")
    s2 = _join("tok", "_cli_", "987654")
    s3 = _join("my", "pass", "word42")
    s4 = _join("key", "_cli_", "abcdef")
    s5 = _join("sec", "_cli_", "xyz789")
    s6 = _join("br", "_oauth_", "12345")
    s7 = _join("hdr", "_tok_", "67890")
    probes = [
        (_join("curl ", "-u ", s1, " https://example.com"), s1),
        (_join("curl ", "-u", s1), s1),
        (_join("curl ", "--user=", s1), s1),
        (_join("cli ", "--tok", "en ", s2), s2),
        (_join("cli ", "--pass", "word ", s3), s3),
        (_join("cli ", "--api-", "key=", s4, ")"), s4),
        (_join("cli ", "--sec", "ret ", s5, " --oauth2-bearer ", s6, " -H ", '"', _join("Author", "ization"), ": ", _join("Bear", "er "), s7, '"'), s5),
    ]
    assert len(probes) == 7
    for raw, leak in probes:
        out = pi.sanitize_diagnostic(raw)
        assert leak not in out, f"leak in {raw!r} -> {out!r}"
        assert s6 not in out or s6 not in raw
        assert s7 not in out or s7 not in raw
        assert pi.sanitize_diagnostic(out) == out

    # Non-secret short flags stay untouched.
    for safe in (
        "git push -u origin main",
        "mkdir -p /tmp/a/b",
        "ssh -p 22 host.example",
        "docker run -p 8080:80 app",
        "cli --token-ttl 3600",
    ):
        assert pi.sanitize_diagnostic(safe) == safe

    # Context-sensitive CLI secret flags are scrubbed.
    for raw, leak in (
        (_join("sshpass ", "-p ", s3, " ssh host"), s3),
        (_join("docker login ", "-p ", s3, " reg"), s3),
        (_join("mysql ", "-p", s3, " db"), s3),
        (_join("redis-cli ", "-a ", s3), s3),
    ):
        out = pi.sanitize_diagnostic(raw)
        assert leak not in out
        assert pi.sanitize_diagnostic(out) == out


def test_sanitize_adversarial_categories():
    # OVH (all 3 probes).
    ovh_ck = _join("ck", "9988776655443322")
    ovh_as = _join("as", "1122334455667788")
    ovh_hex = _join("0123456789abcdef", "0123456789abcdef", "01234567")
    ovh_sig = _join("$", "1", "$", ovh_hex)
    for raw, leak in (
        (_join("OVH_CONSUMER_", "KEY=", ovh_ck), ovh_ck),
        (_join('{"consumer', 'Key":"', ovh_ck, '"}'), ovh_ck),
        (_join("ovh_app_", "secret=", ovh_as), ovh_as),
        (_join("ovh_", "sig=", ovh_sig), ovh_hex),
        (_join("sig failed ", ovh_sig), ovh_hex),
    ):
        out = pi.sanitize_diagnostic(raw)
        assert leak not in out, f"OVH leak: {out!r}"
        assert pi.sanitize_diagnostic(out) == out

    # age_secret {20,} boundary.
    age20 = _join("AGE-SEC", "RET-", "KEY-1", "Q" * 20)
    age_lower_tail = _join("qpzry", "9x8gf", "2tvdw", "0s3jn")
    age_lower = _join("age-sec", "ret-", "ke", "y-1", age_lower_tail)
    age19 = _join("AGE-SEC", "RET-", "KEY-1", "Q" * 19)
    for raw, leak in ((age20, "Q" * 20), (age_lower, age_lower_tail)):
        out = pi.sanitize_diagnostic(raw)
        assert leak not in out and "[REDACTED:token]" in out
        assert pi.sanitize_diagnostic(out) == out
    assert pi.sanitize_diagnostic(age19) == age19

    # Discord short_id / rel_short [0-9]{1,22}.
    for disc_id in ("1", "987654321", "1" * 22):
        dtok = _join("Dtok", "AbCdEf", "123456")
        full = _join("https://discord.com/api/v10/", "web", "hooks/", disc_id, "/", dtok, ".")
        rel = _join("/web", "hooks/", disc_id, "/", dtok)
        out_full = pi.sanitize_diagnostic(full)
        out_rel = pi.sanitize_diagnostic(rel)
        assert dtok not in out_full and out_full.endswith(".")
        assert dtok not in out_rel
        assert f"/{disc_id}/" not in out_full and f"/{disc_id}/" not in out_rel
        assert pi.sanitize_diagnostic(out_full) == out_full
        assert pi.sanitize_diagnostic(out_rel) == out_rel

    # Slack short and gov webhooks.
    sl_tok = _join("sL", "tok", "9876")
    for raw in (
        _join("https://hooks.slack.com/", "services/", "T1", "/B2/", sl_tok),
        _join("https://hooks.slack-gov.com/", "services/", "T12", "/B34/", sl_tok),
        _join("/services/", "T9", "/B8/", sl_tok),
    ):
        out = pi.sanitize_diagnostic(raw)
        assert sl_tok not in out and "T1" not in out and "T9" not in out
        assert pi.sanitize_diagnostic(out) == out

    # Headerless escaped PPK (all 3 variants + MAC-only).
    b64_a = _join("AAAAB3NzaC", "1yc2EAAAAD", "AQABAAABgQ")
    b64_b = _join("CCCCD4E5F6", "G7H8I9\\/J0", "K1L2M3N4O5")
    mac_hex = _join("deadbeef", "01234567", "89abcdef", "cafebabe")
    ppk_cases = [
        (_join("Private", "-Lines: 1\\n", b64_a, "\\nPrivate", "-MAC: ", mac_hex), (b64_a, mac_hex)),
        (_join("Private", "-Lines: 2\\r\\n", b64_a, "\\r\\n", b64_b), (b64_a, b64_b)),
        (_join("Public", "-Lines: 1\\n", b64_a, "\\nPrivate", "-Lines: 1\\n", b64_b, "\\nPrivate", "-MAC: ", mac_hex), (b64_a, b64_b, mac_hex)),
        (_join("Private", "-MAC: ", mac_hex), (mac_hex,)),
        (_join("Private", "-Hash: ", mac_hex), (mac_hex,)),
        (_join("PuTTY-User-", "Key-File-3: ssh-ed25519\\n", "Encryption: none\\nPublic", "-Lines: 1\\n", b64_a, "\\nPrivate", "-Lines: 1\\n", b64_b, "\\nPrivate", "-MAC: ", mac_hex), (b64_a, b64_b, mac_hex)),
    ]
    for raw, leaks in ppk_cases:
        out = pi.sanitize_diagnostic(raw)
        for leak in leaks:
            assert leak not in out, f"PPK leak {leak!r} in {out!r}"
        assert pi.sanitize_diagnostic(out) == out

    # PEM block.
    pem_body = _join("MIIE", "fakekeymaterial", "1234567890")
    pem = _join("-----", "BEGIN", " PRIVATE ", "KEY-----\\n", pem_body, "\\n-----", "END", " PRIVATE ", "KEY-----")
    out_pem = pi.sanitize_diagnostic(pem)
    assert pem_body not in out_pem and "[REDACTED:private-key]" in out_pem
    assert pi.sanitize_diagnostic(out_pem) == out_pem

    # DER PKCS#8 (>=80 exact boundary).
    der80 = _join("MII", "A" * 77)
    der79 = _join("MII", "B" * 76)
    der_mig80 = _join("MIG", "C" * 77)
    der_ed = _join("MC4CAQAw", "D" * 40)
    for raw, leak in ((der80, "A" * 77), (der_mig80, "C" * 77), (der_ed, "D" * 40)):
        out = pi.sanitize_diagnostic(raw)
        assert leak not in out and "[REDACTED:der-key]" in out
        assert pi.sanitize_diagnostic(out) == out
    assert pi.sanitize_diagnostic(der79) == der79

    # http_userinfo_pct and at_slash_bare_pct_uri.
    u_pct = _join("alice", ":", "p%40ss", "%3Aw0rd")
    uri_cases = [
        (_join("http://", u_pct, "@example.com/api?tok", "en=", "s3cr", "3t&token_ttl=3600"), ("p%40ss", "s3cr", "token_ttl=3600")),
        (_join("alice%3A", "p%40ss", "@host.example/v1"), ("p%40ss", None, None)),
        (_join("alice:", "p%2Fss", "@db.internal:5432/app"), ("p%2Fss", None, None)),
        (_join("//user%3A", "sec%40ret", "@host.example/x"), ("sec%40ret", None, None)),
    ]
    for raw, (leak1, leak2, keep) in uri_cases:
        out = pi.sanitize_diagnostic(raw)
        assert leak1 not in out, f"URI leak in {out!r}"
        if leak2:
            assert leak2 not in out
        if keep:
            assert keep in out
        assert pi.sanitize_diagnostic(out) == out

    # enc1 / enc2 (envelopes + single/double percent-encoded headers/kv).
    e_val = _join("Val", "Enc", "998877")
    enc_cases = [
        (_join("ENC[AES256_GCM,", e_val, "]"), e_val),
        (_join("enc1:", e_val, "abcd"), e_val),
        (_join("enc2:", e_val, "efgh"), e_val),
        (_join("enc:v1:", e_val, "ijkl"), e_val),
        (_join("Author", "ization%3A%20", "Bear", "er%20", e_val, "%26ok=1"), e_val),
        (_join("Author", "ization%253A%2520", "Bear", "er%2520", e_val, "%2526ok=1"), e_val),
        (_join("api_", "key%3D", e_val, "%26ok=1"), e_val),
        (_join("api_", "key%253D", e_val, "%2526ok=1"), e_val),
    ]
    for raw, leak in enc_cases:
        out = pi.sanitize_diagnostic(raw)
        assert leak not in out, f"enc leak in {out!r}"
        assert pi.sanitize_diagnostic(out) == out

    # digest / digest_standalone.
    d_resp = _join("deadbeef", "11223344", "55667788")
    d_hdr = _join("Author", "ization: ", "Dig", 'est username="adm", nonce="abc", response="', d_resp, '" next')
    d_alone = _join("Dig", 'est username="adm", realm="api", nonce="abc", response="', d_resp, '"')
    for raw in (d_hdr, d_alone):
        out = pi.sanitize_diagnostic(raw)
        assert d_resp not in out
        assert pi.sanitize_diagnostic(out) == out
    assert pi.sanitize_diagnostic("Digest of the morning log") == "Digest of the morning log"


def test_sanitize_extra_token_formats_30_plus():
    tail16 = "A1b2C3d4E5f6G7h8"
    tail24 = "A1b2C3d4E5f6G7h8I9j0K1l2"
    hex32 = _join("01234567", "89abcdef", "01234567", "89abcdef")
    hex40 = hex32 + _join("0123", "4567")
    tokens = [
        _join("gh", "p_", tail24),
        _join("gh", "o_", tail24),
        _join("github_", "pat_", tail24),
        _join("sk-", "ant-", tail24),
        _join("sk-", "proj-", tail24),
        _join("sk-or-", "v1-", tail24),
        _join("gs", "k_", tail24),
        _join("xa", "i-", tail24),
        _join("pp", "lx-", tail24),
        _join("h", "f_", tail24),
        _join("r", "8_", tail24),
        _join("cs", "k-", tail24),
        _join("AI", "za", tail24),
        _join("ya", "29.", tail24),
        _join("GOC", "SPX-", tail24),
        _join("AK", "IA", "ABCDEFGHIJ123456"),
        _join("AS", "IA", "ABCDEFGHIJ123456"),
        _join("xox", "b-", tail16),
        _join("xox", "p-", tail16),
        _join("xap", "p-", tail16),
        _join("rk_", "live_", tail24),
        _join("sk_", "live_", tail24),
        _join("wh", "sec_", tail24),
        _join("gl", "pat-", tail16),
        _join("np", "m_", tail16),
        _join("py", "pi-", tail16),
        _join("dop_", "v1_", tail16),
        _join("lin_", "api_", tail16),
        _join("fi", "gd_", tail16),
        _join("nt", "n_", tail16),
        _join("sb", "p_", tail16),
        _join("shp", "at_", tail16),
        _join("dp.", "pt.", tail16),
        _join("hv", "s.", tail16),
        _join("pscale_", "tkn_", tail16),
        _join("vc", "p_", tail16),
        _join("dckr_", "pat_", tail16),
        _join("sn", "yk_", tail16),
        _join("SG", ".", tail16, ".", tail16),
        _join("pc", "sk_", tail16),
        _join("tv", "ly-", tail16),
        _join("tskey-", "auth-", tail16),
        _join("S", "U", "A" * 54),
        _join("eyJ", "aaaaaaaa", ".", "eyJ", "bbbbbbbb", ".", "cccccc"),
        _join("da", "pi", hex32),
        _join("pu", "l-", hex32),
        _join("fc", "-", hex32),
        _join("key", "-", hex32),
        _join("AC", hex32),
        _join("xkey", "sib-", hex40, "-", "AbCdEfGhIjKl"),
        _join("123456789", ":AA", "AbCdEfGhIjKlMnOpQrStUvWxYz123"),
        _join("M", "AbCdEfGhIjKlMnOpQrStUvWx", ".", "AbCdEf", ".", "AbCdEfGhIjKlMnOpQrStUvWxYz1"),
        _join("nf", "p_", tail16),
        _join("nap", "i_", tail16),
        _join("ops_", "eyJ", tail24),
    ]
    assert len(tokens) >= 30
    for tok in tokens:
        out = pi.sanitize_diagnostic(f"err {tok} end")
        assert tok not in out, f"leaked token format: {tok[:8]}... -> {out!r}"
        assert "[REDACTED:token]" in out, f"missing marker for {tok[:8]}... -> {out!r}"
        assert pi.sanitize_diagnostic(out) == out


def test_sanitize_marker_spoof_and_brackets_idempotent():
    spoof = _join("api_", "key=[REDACTED]_REAL_", "987654")
    out = pi.sanitize_diagnostic(spoof)
    assert "REAL_" not in out
    assert pi.sanitize_diagnostic(out) == out

    bracketed = _join("dict[api_", "key=s3cr", "3t99]")
    out_b = pi.sanitize_diagnostic(bracketed)
    assert "s3cr" not in out_b
    assert out_b == "dict[api_key=[REDACTED]]"
    assert pi.sanitize_diagnostic(out_b) == out_b

    auth_spoof = _join("Author", "ization: Bear", "er [REDACTED]_REAL_", "9988")
    out_a = pi.sanitize_diagnostic(auth_spoof)
    assert "REAL_" not in out_a
    assert pi.sanitize_diagnostic(out_a) == out_a


def test_sanitize_linear_performance_and_redos_guards():
    n1 = 25_000
    n4 = 100_000
    adversarial_templates = [
        lambda n: "a" * n,
        lambda n: "%ab" * (n // 3),
        lambda n: "a@" * (n // 2),
        lambda n: ("-" * 5 + "BEGIN PRIVATE KEY" + "-" * 5 + " ") * (n // 30),
        lambda n: ("Bear" + "er ") * (n // 7),
        lambda n: "Private-Lines: 1\\n" * (n // 18),
        lambda n: "-u foo " * (n // 7),
        lambda n: "\x1b]" * (n // 2),
        lambda n: "tok" + "en=" + "a" + ")" * n,
        lambda n: "MII" * (n // 3),
        lambda n: "https%253A%252F%252F" * max(1, n // 38),
        lambda n: "https://a@ b " * max(1, n // 26),
        lambda n: "a%2fb%3ac@" * max(1, n // 20),
        lambda n: "https://e.com/?" + "a=b&" * max(1, n // 8),
        lambda n: "https://a/" * max(1, n // 20),
    ]
    for idx, builder in enumerate(adversarial_templates):
        s1 = builder(n1)
        s4 = builder(n4)
        t4 = _min_elapsed(lambda s=s4: pi.sanitize_diagnostic(s))
        assert t4 < 0.30, f"probe {idx} exceeded 0.30s at 100k: {t4:.4f}s"
        t1 = _min_elapsed(lambda s=s1: pi.sanitize_diagnostic(s))
        # Allow jitter on fast sub-ms runs while still catching quadratic blow-up (16x).
        ratio = t4 / max(t1, 0.002)
        assert ratio < 8.0, f"probe {idx} nonlinear scaling: t1={t1:.4f}s t4={t4:.4f}s ratio={ratio:.2f}"


def test_sanitize_wave2_regressions():
    sec = _join("s3cr3t", "Val", "9988")
    sec_low = _join("myfake", "sec", "tok")

    # 1. Mixed-encoded and double-encoded URI core leaks + query.
    enc_uri_cases = [
        (_join("https%3A%2F%2Falice:", sec, "@example.com/path"), sec),
        (_join("https%3A%2F%2Falice:", sec, "@example.com%2Fpath%3Ftok", "en%3D", sec_low), sec),
        (_join("https%253A%252F%252Falice%253A", sec, "%2540example.com%252Fpath"), sec),
        (_join("https%253A%252F%252Falice:", sec, "@example.com/path"), sec),
        (_join("https%253A%252F%252Fexample.com%252Fp%253Ftok", "en%253D", sec, "%2526ok%253D1"), sec),
    ]
    for raw, leak in enc_uri_cases:
        out = pi.sanitize_diagnostic(raw)
        assert leak not in out, f"encoded URI leak in {raw!r} -> {out!r}"
        assert pi.sanitize_diagnostic(out) == out

    # 2. OVH application/app key variants.
    for raw in (
        _join("OVH_APPLICATION_", "KEY=", sec),
        _join("OVH_APP_", "KEY=", sec),
        _join('{"application', 'Key":"', sec, '"}'),
        _join('{"app', 'Key":"', sec, '"}'),
        _join("X-Ovh-", "Application: ", sec),
        _join("https://example.com/?ovh_app_", "key=", sec, "&ok=1"),
    ):
        out = pi.sanitize_diagnostic(raw)
        assert sec not in out, f"OVH app key leak in {raw!r} -> {out!r}"
        assert pi.sanitize_diagnostic(out) == out

    # 3. hf_helper preservation and hf_ token redaction.
    for safe in (
        "hf_download_file_helper",
        "call hf_download_file_helper_v2 now",
        "https://[REDACTED]@example.com/p",
        "[REDACTED]@example.com",
        _join("tok", "en=[REDACTED] ok=1"),
        _join("tok", "en=[REDACTED] X-Ok: 1"),
        _join("tok", "en=[REDACTED] expired"),
        _join("the pass", "word is missing"),
        _join("the pass", "word is too short"),
        "email:alice@example.com",
    ):
        out = pi.sanitize_diagnostic(safe)
        assert out == safe, f"over-redacted {safe!r} -> {out!r}"
        assert pi.sanitize_diagnostic(out) == out

    for hf_tail in ("AbCdEfGhIjKlMnOpQrStUvWxYz12345678", "abcdefghijklmnopqrstuvwxyz012345", "AbCdEf123456"):
        hf_tok = _join("h", "f_", hf_tail)
        out = pi.sanitize_diagnostic(f"err {hf_tok} end")
        assert hf_tail not in out and "[REDACTED:token]" in out
        assert pi.sanitize_diagnostic(out) == out

    # 4. All 16 extra smuggling/bare/prose regressions + edge variants.
    extra_cases = [
        (_join("tok", "en=[REDACTED] ", sec), sec),
        (_join("tok", "en=[REDACTED] ", sec_low), sec_low),
        (_join("dict[tok", "en=[REDACTED] ", sec, "]"), sec),
        (_join("tok", "en=[REDACTED] ", sec, "@example.com/p"), sec),
        (_join("tok", "en=[REDACTED] ", sec, " https://example.com/p"), sec),
        (_join("https://[REDACTED] ", sec, "@example.com/p"), sec),
        (_join("https://[REDACTED]:[REDACTED] ", sec, "@example.com/p"), sec),
        (_join("https://[REDACTED]/", sec, "/[REDACTED]@example.com/p"), sec),
        (_join("https://[REDACTED]@", sec, "/p"), sec),
        (_join("https://[REDACTED]@/", sec, "/p"), sec),
        (_join("https://[REDACTED]@[REDACTED]/", sec, "/p"), sec),
        (_join("https://[REDACTED]%2f", sec, "@example.com/a"), sec),
        (_join("https://[REDACTED]%2f", sec, "%40example.com/p"), sec),
        (_join("https%3A%2F%2F[REDACTED]%2F", sec, "%40example.com%2Fp"), sec),
        (_join("https%253A%252F%252F[REDACTED]%252F", sec, "%2540example.com%252Fp"), sec),
        (_join("tok", "en=//[REDACTED][REDACTED] ", sec), sec),
        (_join("tok", "en=//[REDACTED] [REDACTED] ", sec), sec),
        (_join("tok", "en=[REDACTED][REDACTED] ", sec), sec),
        (_join("tok", "en=// [REDACTED] ", sec), sec),
        (_join("//= [REDACTED] ", sec, "@example.com/p"), sec),
        (_join("//=[REDACTED] ", sec, "@example.com/p"), sec),
        (_join("//= [REDACTED] ", sec), sec),
        (_join("user/", sec, "@example.com/p"), sec),
        (_join("//", sec, "@example.com/p"), sec),
        (_join("user/", sec, "@example.com:8080"), sec),
        (_join(":/", sec, "@example.com"), sec),
        (_join("user:pw/", sec, "@example.com:8080"), sec),
        (_join("alice:", sec, "@example.com:8080"), sec),
        (_join("[REDACTED]@", sec), sec),
        (_join("[REDACTED]@", sec, "/p"), sec),
        (_join("[REDACTED] @", sec), sec),
        (_join('--header "Author', 'ization: Bear', 'er //[REDACTED][REDACTED] ', sec, '"'), sec),
        (_join("curl --oauth2-bearer //[REDACTED][REDACTED] ", sec), sec),
        (_join("Bear", "er //[REDACTED][REDACTED] ", sec), sec),
        (_join("https://alice@/", sec, "@example.com/a"), sec),
        (_join("https://alice@/", sec, "/p"), sec),
        (_join("https://example.com/", sec, "%40%2fp"), sec),
        (_join("https://alice@%2f", sec, "%40example.com/a"), sec),
        (_join("alice@/", sec, "@example.com"), sec),
        (_join("alice@/", sec, "/p"), sec),
        (_join(sec, "@/p"), sec),
        (_join("the pass", "word is ", sec), sec),
        (_join("the pass", "word is ", sec_low), sec_low),
        (_join("failed with pass", "word ", sec), sec),
    ]
    for raw, leak in extra_cases:
        out = pi.sanitize_diagnostic(raw)
        assert leak not in out, f"Wave 2 leak in {raw!r} -> {out!r}"
        assert pi.sanitize_diagnostic(out) == out, f"non-idempotent on {raw!r}: {out!r} -> {pi.sanitize_diagnostic(out)!r}"

    assert pi.sanitize_diagnostic(_join("dict[tok", "en=[REDACTED] ", sec, "]")) == "dict[token=[REDACTED]]"
    crlf_out = pi.sanitize_diagnostic(_join("Author", "ization: Bear", "er ", sec, "\r\nX-Ok: 1"))
    assert sec not in crlf_out and "X-Ok: 1" in crlf_out
    assert pi.sanitize_diagnostic(crlf_out) == crlf_out


def test_sanitize_wave3_regressions():
    sec = _join("s3cr3t", "Val", "9988")
    sec_low = _join("myfake", "sec", "tok")
    cred = _join("al", "ice", ":", "s3cr", "3t99")

    # 1. eq_dbl_slash_red_red_sp and repeated/adjacent [REDACTED] smuggling.
    eq_cases = [
        (_join("url=//[REDACTED] [REDACTED] ", sec), "url=//[REDACTED]"),
        (_join("url=//[REDACTED] [REDACTED] ", sec_low), "url=//[REDACTED]"),
        (_join("url=//[REDACTED] [REDACTED] ", sec, " extra"), "url=//[REDACTED] extra"),
        (_join("url=//[REDACTED] [REDACTED] ", sec, " ok=1"), "url=//[REDACTED] ok=1"),
        (_join("url=//[REDACTED] [REDACTED] ", sec, ")"), "url=//[REDACTED])"),
        (_join("url=//[REDACTED] [REDACTED] ", sec, "@example.com/p"), "url=//[REDACTED]@example.com/p"),
        (_join("url=//[REDACTED] [REDACTED] [REDACTED] ", sec), "url=//[REDACTED]"),
        (_join("url=//[REDACTED]   [REDACTED]   ", sec), "url=//[REDACTED]"),
        (_join("url=//[REDACTED][REDACTED] ", sec), "url=//[REDACTED]"),
        (_join("url=//[REDACTED]:[REDACTED] ", sec), "url=//[REDACTED]"),
        (_join("url=//[REDACTED]/[REDACTED] ", sec), "url=//[REDACTED]"),
        (_join("url=//[REDACTED] [REDACTED]:[REDACTED] ", sec), "url=//[REDACTED]"),
        (_join("url=// [REDACTED] [REDACTED] ", sec), "url=//[REDACTED]"),
        (_join("=//[REDACTED] [REDACTED] ", sec), "=//[REDACTED]"),
        (_join("url=//[REDACTED] [REDACTED] ", sec, " https://example.com/p"), "url=//[REDACTED] https://example.com/p"),
        ("url=//[REDACTED] [REDACTED]", "url=//[REDACTED]"),
        ("url=//[REDACTED][REDACTED]", "url=//[REDACTED]"),
        ("url=//[REDACTED] [REDACTED] expired", "url=//[REDACTED] expired"),
        ("url=//[REDACTED][REDACTED] ok=1", "url=//[REDACTED] ok=1"),
        ("url=//[REDACTED] ok=1", "url=//[REDACTED] ok=1"),
        ("url=//[REDACTED] expired", "url=//[REDACTED] expired"),
        (_join("url=//[redacted] [redacted] ", sec), "url=//[REDACTED]"),
    ]
    for raw, expected in eq_cases:
        p1 = pi.sanitize_diagnostic(raw)
        p2 = pi.sanitize_diagnostic(p1)
        assert sec not in p1 and sec_low not in p1, f"leak in {raw!r} -> {p1!r}"
        assert p1 == expected, f"unexpected output for {raw!r}: got {p1!r}, want {expected!r}"
        assert p2 == p1, f"non-idempotent on {raw!r}: {p1!r} -> {p2!r}"

    # 2. Preserve quotes on curl -u "..." / '...' (tc_dq, tc_sq).
    for q in ('"', "'"):
        raw = _join("curl ", "-u ", q, cred, q, " https://example.com")
        want = _join("curl ", "-u ", q, "[REDACTED]", q, " https://example.com")
        p1 = pi.sanitize_diagnostic(raw)
        p2 = pi.sanitize_diagnostic(p1)
        assert cred not in p1 and p1 == want, f"got {p1!r}, want {want!r}"
        assert p2 == p1

    # 3. Linear 50k scaling for eq_dbl_open_50k and slash-separated marker runs.
    n1, n4 = 12_500, 50_000
    builders = [
        lambda n: "=//" + "[" * n,
        lambda n: "=//" + "[REDACTED]//" * max(1, n // 12),
        lambda n: "://" + "[REDACTED]//" * max(1, n // 12),
        lambda n: "://" + "[" * n,
        lambda n: "https://e.com/?" + "a=b&" * max(1, n // 4),
        lambda n: "https://a/" * max(1, n // 10),
    ]
    for idx, builder in enumerate(builders):
        s1 = builder(n1)
        s4 = builder(n4)
        t4 = _median_elapsed(lambda s=s4: pi.sanitize_diagnostic(s))
        assert t4 < 0.25, f"wave3 50k probe {idx} too slow: {t4:.4f}s"
        t1 = _median_elapsed(lambda s=s1: pi.sanitize_diagnostic(s))
        ratio = t4 / max(t1, 0.002)
        assert ratio < 8.0, f"wave3 50k probe {idx} nonlinear: t1={t1:.4f}s t4={t4:.4f}s ratio={ratio:.2f}"


def test_sanitize_wave4_regressions():
    sec = _join("s3cr3t", "Val", "9988")
    sec2 = _join("oth3r", "Tok", "7766")
    sec_low = _join("myfake", "sec", "tok")

    # 1. http_userinfo_pct with encoded slash/at inside userinfo (raw & encoded schemes).
    pct_userinfo_cases = [
        (_join("https://user%2Fname:", sec, "@example.com/p"), "https://[REDACTED]@example.com/p", sec),
        (_join("https://user%2F:", sec, "@example.com/p"), "https://[REDACTED]@example.com/p", sec),
        (_join("https://user%252Fname:", sec, "@example.com/p"), "https://[REDACTED]@example.com/p", sec),
        (_join("https://user%2Ffoo%2Fbar:", sec, "@example.com/p"), "https://[REDACTED]@example.com/p", sec),
        (_join("https://alice.bob%2Ffoo:", sec, "@example.com/p"), "https://[REDACTED]@example.com/p", sec),
        (_join("https://user%2Fname:", sec, "@Example.COM/p"), "https://[REDACTED]@Example.COM/p", sec),
        (_join("https://user%2Fname:", sec, "@example.com/p?tok", "en=", sec2, "&token_ttl=3600"), "https://[REDACTED]@example.com/p?token=[REDACTED]&token_ttl=3600", sec),
        (_join("https://user%2F:", sec, "@", sec2, "/p"), "https://[REDACTED]/p", sec2),
        (_join("https://[REDACTED]%2Fname:", sec, "@example.com/p"), "https://[REDACTED]@example.com/p", sec),
        (_join("https://alice@%2f", sec, "/p"), "https://[REDACTED]/p", sec),
        (_join("https%3A%2F%2Fuser%2Fname:", sec, "@example.com/p"), "https%3A%2F%2F[REDACTED]@example.com/p", sec),
        (_join("https%3A%2F%2Fuser%2Fname%3A", sec, "%40example.com%2Fp"), "https%3A%2F%2F[REDACTED]%40example.com%2Fp", sec),
        (_join("https%3A%2F%2Fuser%2F%3A", sec, "%40example.com%2Fp"), "https%3A%2F%2F[REDACTED]%40example.com%2Fp", sec),
        (_join("https%253A%252F%252Fuser%252Fname%253A", sec, "%2540example.com%252Fp"), "https%253A%252F%252F[REDACTED]%2540example.com%252Fp", sec),
        (_join("https%3A%2F%2Fuser%2F", sec, "%40example.com%2Fp"), "https%3A%2F%2F[REDACTED]%40example.com%2Fp", sec),
        (_join("https%3A%2F%2Fuser%2Ffoo%2Fname:", sec, "@example.com%2Fp"), "https%3A%2F%2F[REDACTED]@example.com%2Fp", sec),
    ]
    for raw, expected, leak in pct_userinfo_cases:
        p1 = pi.sanitize_diagnostic(raw)
        p2 = pi.sanitize_diagnostic(p1)
        assert sec not in p1 and leak not in p1, f"http_userinfo_pct leak in {raw!r} -> {p1!r}"
        assert p1 == expected, f"{raw!r}: got {p1!r}, want {expected!r}"
        assert p2 == p1, f"non-idempotent on {raw!r}: {p1!r} -> {p2!r}"

    # 2. Percent-encoded auth header smuggling + KV percent-encoded spaces.
    enc_auth_cases = [
        (_join("Author", "ization%3A%20", "Bear", "er%20[REDACTED] ", sec), "Authorization%3A%20[REDACTED]", sec),
        (_join("Author", "ization%253A%2520", "Bear", "er%2520[REDACTED] ", sec), "Authorization%253A%2520[REDACTED]", sec),
        (_join("Author", "ization%3A%20", "Bear", "er%20[REDACTED] ", sec_low), "Authorization%3A%20[REDACTED]", sec_low),
        (_join("Author", "ization%3A%20", "Bear", "er%20[REDACTED] ", sec, " ok=1"), "Authorization%3A%20[REDACTED] ok=1", sec),
        (_join("Author", "ization%3A%20", "Bear", "er%20[REDACTED]%20", sec), "Authorization%3A%20[REDACTED]", sec),
        (_join("Author", "ization%3A%20%20", "Bear", "er%20[REDACTED] ", sec), "Authorization%3A%20%20[REDACTED]", sec),
        (_join("Author", "ization%3A%20", "Bear", "er%20[REDACTED][REDACTED] ", sec), "Authorization%3A%20[REDACTED]", sec),
        (_join("Author", "ization%3A%20", "Bear", "er%20[REDACTED]%26ok=1"), "Authorization%3A%20[REDACTED]%26ok=1", sec),
        (_join("Author", "ization%3A%20", "Bas", "ic%20[REDACTED] ", sec), "Authorization%3A%20[REDACTED]", sec),
        (_join("Author", "ization%3A%20", "Tok", "en%20[REDACTED] ", sec), "Authorization%3A%20[REDACTED]", sec),
        (_join("Author", "ization%3A%20", "OAu", "th%20[REDACTED] ", sec), "Authorization%3A%20[REDACTED]", sec),
        (_join("Proxy-Author", "ization%3A%20", "Bear", "er%20[REDACTED] ", sec), "Proxy-Authorization%3A%20[REDACTED]", sec),
        (_join("api_", "key%3D%20", sec), "api_key%3D%20[REDACTED]", sec),
        ("api_key%3D%20[REDACTED]", "api_key%3D%20[REDACTED]", sec),
    ]
    for raw, expected, leak in enc_auth_cases:
        p1 = pi.sanitize_diagnostic(raw)
        p2 = pi.sanitize_diagnostic(p1)
        assert leak not in p1, f"enc auth leak in {raw!r} -> {p1!r}"
        assert p1 == expected, f"{raw!r}: got {p1!r}, want {expected!r}"
        assert p2 == p1, f"non-idempotent on {raw!r}: {p1!r} -> {p2!r}"

    # 3. ovh_cons_key_q and related OVH consumer key aliases.
    for raw, expected in (
        (_join("ovh_cons_", "key='", sec, "'"), "ovh_cons_key='[REDACTED]'"),
        (_join("OVH_CONS_", "KEY=", sec), "OVH_CONS_KEY=[REDACTED]"),
        (_join('{"ovhCons', 'Key":"', sec, '"}'), '{"ovhConsKey":"[REDACTED]"}'),
    ):
        p1 = pi.sanitize_diagnostic(raw)
        assert sec not in p1 and p1 == expected
        assert pi.sanitize_diagnostic(p1) == p1

    # 4. Bare at_slash_bare_* and scheme-prefixed unsafe host forms.
    at_slash_cases = [
        (_join("@", sec, "/host"), "[REDACTED]/host"),
        (_join("%40", sec, "%2Fhost"), "[REDACTED]%2Fhost"),
        (_join("%2540", sec, "%252Fhost"), "[REDACTED]%252Fhost"),
        (_join("u@", sec, "/host"), "[REDACTED]/host"),
        (_join("u@", sec, "/example.com/p"), "[REDACTED]/example.com/p"),
        (_join("u%40", sec, "%2Fexample.com/p"), "[REDACTED]%2Fexample.com/p"),
        (_join("x@", sec, "/y"), "[REDACTED]/y"),
        (_join("https://@", sec, "/host"), "https://[REDACTED]/host"),
        (_join("https://%40", sec, "%2Fhost"), "https://[REDACTED]%2Fhost"),
        (_join("https://u@", sec, "/host"), "https://[REDACTED]/host"),
        (_join("https://u%40", sec, "%2Fhost"), "https://[REDACTED]%2Fhost"),
        (_join("https%3A%2F%2F%40", sec, "%2Fp"), "https%3A%2F%2F[REDACTED]%2Fp"),
        (_join("https%3A%2F%2Fu%40", sec, "%2Fp"), "https%3A%2F%2F[REDACTED]%2Fp"),
        (_join("https%3A%2F%2Fu%40", sec, "%2Fexample.com%2Fp"), "https%3A%2F%2F[REDACTED]%2Fexample.com%2Fp"),
    ]
    for raw, expected in at_slash_cases:
        p1 = pi.sanitize_diagnostic(raw)
        p2 = pi.sanitize_diagnostic(p1)
        assert sec not in p1, f"at_slash leak in {raw!r} -> {p1!r}"
        assert p1 == expected, f"{raw!r}: got {p1!r}, want {expected!r}"
        assert p2 == p1, f"non-idempotent on {raw!r}: {p1!r} -> {p2!r}"

    # Preserve legitimate safe hosts, handles, SCP git remotes, and metadata keys.
    for safe in (
        "https://example.com/@alice/post",
        "https%3A%2F%2Fexample.com%2F%40alice%2Fpost",
        "https%3A%2F%2Fexample.com%2Femail:alice@example.com",
        "git@github.com:org/repo.git",
        "alice@example.com/p",
        "alice@Example.COM/p",
        "https://@example.com/p",
        "https://%40example.com%2Fpath",
        "https://[REDACTED]%40example.com%2Fpath",
        "u@localhost:8080/api",
        "u@127.0.0.1/api",
        "ovh_cons_key_ttl=3600",
        "iconskey=12345",
    ):
        out = pi.sanitize_diagnostic(safe)
        assert out == safe, f"over-redacted {safe!r} -> {out!r}"
        assert pi.sanitize_diagnostic(out) == out

    # 5. Expanded Teams webhooks / workflows and Telegram bot URL tokens.
    wh_tok = _join("Incoming", "Webhook/", "ccc", "/ddd")
    wf_id = _join("wf", "Id", "987654")
    teams_cases = [
        (_join("https://contoso.webhook.office.com/webhookb2/aaa@bbb/", wh_tok), wh_tok),
        (_join("https://outlook.office.com/webhook/aaa@bbb/", wh_tok), wh_tok),
        (_join("https://outlook.office.com/webhookb2/aaa@bbb/", wh_tok), wh_tok),
        (_join("https://contoso.webhook.office365.com/webhookb2/aaa@bbb/", wh_tok), wh_tok),
        (_join("https://prod-01.westus.logic.azure.com/workflows/", wf_id, "/triggers/manual/paths/invoke?sig=", sec), wf_id),
        (_join("https://prod-01.westus.logic.azure.com:443/workflows/", wf_id, "/triggers/manual/paths/invoke?sig=", sec), wf_id),
        (_join("https://default123.environment.api.powerplatform.com/powerautomate/automations/direct/workflows/", wf_id, "/triggers/manual/paths/invoke"), wf_id),
    ]
    for raw, leak in teams_cases:
        p1 = pi.sanitize_diagnostic(raw)
        assert leak not in p1 and sec not in p1, f"teams leak in {raw!r} -> {p1!r}"
        assert pi.sanitize_diagnostic(p1) == p1

    tg_tail = _join("AbCdEfGhIj", "KlMnOpQrSt", "UvWxYz123456")
    tg_short = _join("AbCdEfGhIj", "KlMnOpQrSt")
    tg_cases = [
        (_join("https://api.telegram.org/bot", "123456789", ":AA", tg_tail, "/getMe"), tg_tail),
        (_join("https://api.telegram.org/file/bot", "123456789", ":AA", tg_tail, "/photo.jpg"), tg_tail),
        (_join("bot", "123456789", ":AA", tg_tail), tg_tail),
        (_join("1234567", ":AA", tg_tail), tg_tail),
        (_join("123456789", ":AA", tg_short), tg_short),
    ]
    for raw, leak in tg_cases:
        p1 = pi.sanitize_diagnostic(raw)
        assert leak not in p1 and "[REDACTED:token]" in p1, f"telegram leak in {raw!r} -> {p1!r}"
        assert pi.sanitize_diagnostic(p1) == p1

    # 6. 4-point linear scaling guard for brack_at up to 200k (<0.05s at 50k).
    brack_builders = [
        ("brack_at", lambda n: "[" * n + "@"),
        ("brack_a_at_b", lambda n: "[" * n + "a@b"),
        ("brack_cred_at", lambda n: "[" * n + "a:b@example.com/p"),
        ("brack_red_at", lambda n: "[" * n + "[REDACTED]@example.com"),
    ]
    sizes = (25_000, 50_000, 100_000, 200_000)
    for label, builder in brack_builders:
        timings = []
        for n in sizes:
            sample = builder(n)
            timings.append(_min_elapsed(lambda s=sample: pi.sanitize_diagnostic(s)))
        t25, t50, t100, t200 = timings
        assert t50 < 0.05, f"{label} exceeded 0.05s at 50k: {t50:.4f}s ({timings})"
        assert t100 / max(t25, 0.002) < 8.0, f"{label} nonlinear 25k->100k: {timings}"
        assert t200 / max(t50, 0.002) < 8.0, f"{label} nonlinear 50k->200k: {timings}"
