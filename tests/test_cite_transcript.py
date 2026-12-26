"""Unit and hardening tests for skills/dialogue/scripts/cite_transcript.py."""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import stat
import statistics
import subprocess
import sys
import time
from pathlib import Path
from unittest import mock

import pytest

SCRIPT_PATH = Path(__file__).resolve().parents[1] / "skills" / "dialogue" / "scripts" / "cite_transcript.py"


def _join(*parts: str) -> str:
    return "".join(parts)


def _load_module():
    spec = importlib.util.spec_from_file_location("cite_transcript_mod", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["cite_transcript_mod"] = mod
    spec.loader.exec_module(mod)
    return mod


CT = _load_module()

RED = "[REDACTED]"
SCH = _join("ht", "tps://")
SCH_HTTP = _join("ht", "tp://")
FAKE_USER = _join("alice", "acct")
FAKE_HOST = _join("example", ".invalid")
FAKE_SECRET = _join("synth", "Val_", "987654", "xyz")
PW_KEY = _join("pass", "word")
DB_PW_KEY = _join("data", "base_", PW_KEY)
TOK_KEY = _join("to", "ken")
PEM_START = _join("-----", "BEG", "IN ", "PRI", "VATE ", "KEY-----")
PEM_END = _join("-----", "E", "ND ", "PRI", "VATE ", "KEY-----")
PGP_START = _join("-----", "BEG", "IN ", "PGP ", "PRI", "VATE ", "KEY ", "BLOCK-----")
PGP_END = _join("-----", "E", "ND ", "PGP ", "PRI", "VATE ", "KEY ", "BLOCK-----")
PGP_PUB_START = _join("-----", "BEG", "IN ", "PGP ", "PUB", "LIC ", "KEY ", "BLOCK-----")
PGP_PUB_END = _join("-----", "E", "ND ", "PGP ", "PUB", "LIC ", "KEY ", "BLOCK-----")
PPK_HDR_2 = _join("PuTTY-User-", "Key-File-2: ", "ssh-rsa")
PPK_HDR_3 = _join("PuTTY-User-", "Key-File-3: ", "ssh-ed25519")
PPK_PRIV_LINES = _join("Private-", "Lines")
PPK_PRIV_MAC = _join("Private-", "MAC")
PPK_PRIV_HASH = _join("Private-", "Hash")
PPK_ARGON_SALT = _join("Argon2-", "Salt")
HDR_AUTH = _join("Author", "ization")
HDR_XAUTH = _join("X-Auth-", "To", "ken")
HDR_OVH_APP = _join("X-Ovh-", "Appli", "cation")
HDR_OVH_APP_KEY = _join("X-Ovh-", "App-", "Key")
HDR_OVH_APP_SEC = _join("X-Ovh-", "App-", "Sec", "ret")
HDR_OVH_CONS = _join("X-Ovh-", "Consu", "mer")
HDR_OVH_SIG = _join("X-Ovh-", "Signa", "ture")
HDR_OVH_SEC = _join("X-Ovh-", "Sec", "ret")
HDR_OVH_TOK = _join("X-Ovh-", "To", "ken")
SYNTH_DER = _join("M", "II", "AbCdEf01" * 10, "==")
SYNTH_AGE_UPPER = _join("AGE-", "SEC", "RET-", "KEY-1", "Q" * 58)
SYNTH_AGE_LOWER = _join("age-", "sec", "ret-", "key-1", "q" * 58)
_BECH32_UNIT = _join("QPZR", "Y9X8")
SYNTH_AGE_41 = _join("AGE-", "SEC", "RET-", "KEY-1", (_BECH32_UNIT * 6)[:41])
SYNTH_AGE_59 = _join("AGE-", "SEC", "RET-", "KEY-1", (_BECH32_UNIT * 8)[:59])
SYNTH_AGE_41_LOW = _join("age-", "sec", "ret-", "key-1", (_BECH32_UNIT.lower() * 6)[:41])
SYNTH_AGE_59_LOW = _join("age-", "sec", "ret-", "key-1", (_BECH32_UNIT.lower() * 8)[:59])
SYNTH_SLACK_SHORT = _join("T12345678", "/", "B87654321", "/", "shortTok99")
SYNTH_SLACK_BARE = _join("hooks.", "sla", "ck.com", "/services/", "T12345678/B87654321/abc12345")
SYNTH_SLACK_GOV = _join("ht", "tps://hooks.", "sla", "ck-gov.com", "/services/", "T12345678/B87654321/govTok99")
SYNTH_DISCORD_V = _join("ht", "tps://disc", "ord.com/api/v10/", "web", "hooks/123456789/discTok_123")
SYNTH_DISCORD_NOV = _join("ht", "tps://disc", "ordapp.com/api/", "web", "hooks/123456789/discTok_456")
SYNTH_DISCORD_REL = _join("/v10/", "web", "hooks/123456789/relTok_789")
SYNTH_DISCORD_REL_SHORT = _join("/api/v9/", "web", "hooks/12345/shortRel_99")
SYNTH_DISCORD_SHORT_ID = _join("ht", "tps://disc", "ord.com/api/", "web", "hooks/12345/shortId_99")
SYNTH_GHP = _join("gh", "p_", "A1b2C3d4E5f6G7h8I9j0K1")
SYNTH_GH_FG = _join("git", "hub_pat_", "A1b2C3d4E5f6G7h8I9j0K1")
SYNTH_GLPAT = _join("gl", "pat-", "A1b2C3d4E5f6G7h8I9j0K1")
SYNTH_GLPAT_ROUTABLE = _join("gl", "pat-", "A1b2C3d4E5f6G7h8I9j0", ".01.0w1234567")
SYNTH_HF = _join("hf", "_", "A1b2C3d4E5f6G7h8I9j0K1L2M3N4O5")
SYNTH_AKIA = _join("AK", "IA", "0123456789ABCDEF")
SYNTH_XOX = _join("xo", "xb-", "1234567890-abcdef1234")
SYNTH_XOXE = _join("xo", "xe.xo", "xp-", "1234567890-abcdef1234")
SYNTH_SK = _join("s", "k-", "proj-", "AbCdEfGhIjKlMnOpQrStUv12")
SYNTH_AIZA = _join("AI", "za", "0123456789abcdefghijABCDEFGHIJ_-12")
SYNTH_NKEY = _join("S", "A", "A" * 54)
SYNTH_JWT = _join("ey", "J", "abcdefghij", ".", "ey", "J", "klmnopqrst", ".", "uvwxyz12")
CLI_TOOL = _join("cu", "rl ")
CLI_U = _join("-", "u")
DIGEST_WORD = _join("Di", "gest")
BEARER_WORD = _join("Bea", "rer")
CLI_BEARER_FLAG = _join("--oauth2-", "bearer")
COOKIE_WORD = _join("Coo", "kie")
SET_COOKIE_WORD = _join("Set-", COOKIE_WORD)
SYNTH_ED25519 = _join("MC4", "CAQAw", "BQYDK2VwBCIEI", "AbCdEf01" * 5, "ABC")
SYNTH_ED25519_SHORT = _join("MC4", "CAQAw", "AbCdEf01" * 4)
SYNTH_ED25519_PAD = _join("MC4", "CAQAw", "BQYDK2VwBCIEI", "AbCdEf01" * 3, "==")


def _write_evidence(path: Path, rows: list[dict]) -> None:
    content = "\n".join(json.dumps(r) for r in rows) + "\n"
    path.write_text(content, encoding="utf-8")


def test_python_310_ast_and_stdlib_only():
    source = SCRIPT_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(SCRIPT_PATH), feature_version=(3, 10))
    assert tree is not None
    # Guard against production assert statements.
    assert not any(isinstance(node, ast.Assert) for node in ast.walk(tree))


def test_convert_report_and_idempotency(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    evidence = tmp_path / "evidence.jsonl"
    transcript = tmp_path / "transcript.md"
    _write_evidence(
        evidence,
        [
            {"id": "E0001", "claim": "First claim", "title": "Paper A", "locator": "p.1", "url": SCH + FAKE_HOST + "/1"},
            {"id": "E0002", "claim": "Second claim", "title": "Paper B", "locator": "p.2", "url": SCH + FAKE_HOST + "/2"},
            {"id": "E0003", "claim": "Third claim", "title": "Paper C", "locator": "p.3", "url": SCH + FAKE_HOST + "/3"},
        ],
    )
    transcript.write_text(
        "Intro [E0002] [E0001] middle <sup>[9](#E0003)</sup> tail [E0002][E0003].\n\n"
        "## Citation footnotes\n\n"
        '1. <a id="E0003"></a>E0003 — stale\n',
        encoding="utf-8",
    )

    with pytest.raises(SystemExit) as exc1:
        CT.main([str(transcript), str(evidence)])
    assert exc1.value.code == 0
    out1 = capsys.readouterr().out
    assert "token_check=PASS" in out1
    assert "wrote=" in out1
    assert "targets=5 (acceptance: targets > 0)" in out1

    mode = stat.S_IMODE(transcript.stat().st_mode)
    assert mode == 0o600
    assert not list(tmp_path.glob(".cite_transcript.*.tmp"))

    after = transcript.read_text(encoding="utf-8")
    assert "<sup>[1](#E0002) [2](#E0001)</sup>" in after
    assert "<sup>[3](#E0003)</sup>" in after
    assert "<sup>[1](#E0002) [3](#E0003)</sup>" in after
    assert after.count("## Citation footnotes") == 1

    # Also verify comma+space run conversion preserves existing convert() behavior.
    cs_out, cs_stats = CT.convert("A [E0001], [E0002].\n", CT.load_rows(evidence))
    assert cs_stats["markers_converted"] == 2
    assert "<sup>[1](#E0001) [2](#E0002)</sup>" in cs_out

    # Second run is idempotent and leaves file unchanged.
    with pytest.raises(SystemExit) as exc2:
        CT.main([str(transcript), str(evidence)])
    assert exc2.value.code == 0
    out2 = capsys.readouterr().out
    assert "unchanged" in out2
    assert transcript.read_text(encoding="utf-8") == after


def test_allow_empty_and_unknown_marker(tmp_path: Path):
    evidence = tmp_path / "evidence.jsonl"
    transcript = tmp_path / "transcript.md"
    _write_evidence(evidence, [{"id": "E0001", "claim": "One"}])
    transcript.write_text("Nothing cited here.\n", encoding="utf-8")

    with pytest.raises(SystemExit) as exc_fail:
        CT.main([str(transcript), str(evidence)])
    assert exc_fail.value.code == 2

    with pytest.raises(SystemExit) as exc_ok:
        CT.main([str(transcript), str(evidence), "--allow-empty"])
    assert exc_ok.value.code == 0

    transcript.write_text("Missing [E9999] marker.\n", encoding="utf-8")
    after, stats = CT.convert(transcript.read_text(encoding="utf-8"), CT.load_rows(evidence))
    assert stats["unknown_ids"] == ["E9999"]
    assert stats["markers_left"] == 1
    assert "[E9999]" in after


def test_subprocess_isolated_mode_zero_resource_warning(tmp_path: Path):
    evidence = tmp_path / "evidence.jsonl"
    transcript = tmp_path / "transcript.md"
    _write_evidence(evidence, [{"id": "E0010", "claim": "Ok"}])
    transcript.write_text("Check [E0010].\n", encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, "-I", "-W", "error::ResourceWarning", str(SCRIPT_PATH), str(transcript), str(evidence)],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert proc.returncode == 0
    assert "ResourceWarning" not in proc.stderr
    assert "targets=1" in proc.stdout


def test_safe_io_rejects_symlinks_dirs_fifos_and_bounds(tmp_path: Path):
    real_file = tmp_path / "real.jsonl"
    _write_evidence(real_file, [{"id": "E0001"}])
    sym = tmp_path / "sym.jsonl"
    sym.symlink_to(real_file)

    with pytest.raises(OSError):
        CT.load_rows(sym)

    with pytest.raises(OSError):
        CT._safe_read_bytes(tmp_path, max_bytes=1024, label="dir")

    fifo = tmp_path / "pipe.jsonl"
    os.mkfifo(fifo)
    with pytest.raises(OSError):
        CT.load_rows(fifo)

    with pytest.raises(OSError):
        CT._safe_read_bytes(real_file, max_bytes=2, label="tiny")

    target = tmp_path / "out.md"
    with pytest.raises(OSError):
        CT._atomic_write_text(target, "x" * 20, max_bytes=5)
    assert not target.exists()
    assert not list(tmp_path.glob(".cite_transcript.*.tmp"))

    # Atomic write refuses to replace an existing symlink target.
    sym_out = tmp_path / "sym_out.md"
    sym_out.symlink_to(real_file)
    with pytest.raises(OSError):
        CT._atomic_write_text(sym_out, "hello", max_bytes=1024)
    assert not list(tmp_path.glob(".cite_transcript.*.tmp"))


def test_strict_json_guards(tmp_path: Path):
    bad_cases = [
        '{"id": "E0001", "id": "E0002"}',
        '{"id": "E0001", "nested": {"a": 1, "a": 2}}',
        '{"id": "E0001", "n": ' + ("9" * (CT.MAX_JSON_INT_DIGITS + 1)) + "}",
        '{"id": "E0001", "f": 1e500}',
        '{"id": "E0001", "f": NaN}',
        '{"id": "E0001", "f": Infinity}',
        '{"id": "E0001", "deep": ' + ("[" * (CT.MAX_JSON_DEPTH + 2)) + ("]" * (CT.MAX_JSON_DEPTH + 2)) + "}",
        '{"id": "E0001", "\\ud800": 1}',
        '{"id": true}',
        '{"id": 123}',
        '{"id": "E0001\\u0000"}',
        '{"id": "E0001\\u202e"}',
        '["not-an-object"]',
    ]
    for idx, line in enumerate(bad_cases):
        ev = tmp_path / f"bad_{idx}.jsonl"
        ev.write_text(line + "\n", encoding="utf-8")
        with pytest.raises(CT.InputValidationError):
            CT.load_rows(ev)

    # Oversized line cap and line count cap.
    big_line = tmp_path / "big_line.jsonl"
    big_line.write_text('{"id":"E0001","claim":"' + ("a" * (CT.MAX_JSON_LINE_BYTES + 10)) + '"}\n', encoding="utf-8")
    with pytest.raises(CT.InputValidationError):
        CT.load_rows(big_line)

    many_lines = tmp_path / "many.jsonl"
    many_lines.write_text("\n" * (CT.MAX_EVIDENCE_LINES + 1), encoding="utf-8")
    with pytest.raises(CT.InputValidationError):
        CT.load_rows(many_lines)

    # U+2028 inside a JSON string must not split the JSONL line.
    u2028 = tmp_path / "u2028.jsonl"
    u2028.write_text('{"id": "E0001", "claim": "a\u2028b"}\n', encoding="utf-8")
    loaded = CT.load_rows(u2028)
    assert loaded["E0001"]["claim"] == "a\u2028b"

    # RecursionError from json.loads is converted cleanly to InputValidationError.
    with mock.patch.object(CT.json, "loads", side_effect=RecursionError("too deep")):
        with pytest.raises(CT.InputValidationError):
            CT._parse_json_object('{"id": "E0001"}', line_no=1)

    # Reject bool for strict int in footnote() and guard huge cite numbers.
    with pytest.raises(CT.InputValidationError):
        CT.footnote(True, "E0001", {"claim": "c"})
    huge = "9" * (CT.MAX_CITE_NUM_DIGITS + 5)
    assert CT._cite_num_str(huge) == huge
    with pytest.raises(CT.InputValidationError):
        CT.report(f"<sup>[{huge}](#E0001)</sup>\n\n## Citation footnotes\n\n", {})


def test_input_path_home_truncation_and_interrupt(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    # validate_home checks chars, UTF-8 byte length, controls, bidi, and surrogates.
    assert CT.validate_home("/valid/path") == "/valid/path"
    for bad in ("", "a" * (CT.MAX_HOME_LEN + 1), "é" * 2049, "/a\x00b", "/a\x1bb", "/a\x9bb", "/a\u202eb", "/a\ud800b", "/a\udfffb"):
        with pytest.raises(CT.InputValidationError):
            CT.validate_home(bad)

    for bad_path in ("", ".", "..", "a\x00b", "a\u2066b", "a\ud800b", "é" * 2049):
        with pytest.raises(CT.InputValidationError):
            CT.validate_path_arg(bad_path, label="transcript")

    with pytest.raises(CT.InputValidationError):
        CT.convert("bad\x00text", {})
    with pytest.raises(CT.InputValidationError):
        CT.convert("bad\ud800text", {})

    # Non-splitting UTF-8 truncation and avoiding clipped [REDACTED prefix.
    truncated = CT._truncate_utf8("abécd", 3)
    assert truncated == "ab"
    assert truncated.encode("utf-8") == b"ab"
    assert CT._truncate_utf8("err " + RED, 7) == "err "

    # KeyboardInterrupt exits 130.
    with mock.patch.object(CT, "load_rows", side_effect=KeyboardInterrupt):
        with pytest.raises(SystemExit) as exc_kb:
            CT.main([str(tmp_path / "t.md"), str(tmp_path / "e.jsonl")])
        assert exc_kb.value.code == 130

    # Diagnostics on invalid JSON / paths scrub ANSI and secrets.
    bad_ev = tmp_path / "bad.jsonl"
    bad_ev.write_text('{"id": "E0001", "k": ' + SYNTH_GHP + "\n", encoding="utf-8")
    with pytest.raises(SystemExit) as exc_bad:
        CT.main([str(tmp_path / "t.md"), str(bad_ev)])
    assert exc_bad.value.code == 1
    err = capsys.readouterr().err
    assert "\x1b" not in err
    assert SYNTH_GHP not in err

    bad_arg = _join("bad\x1b[31m", SYNTH_GHP, ".md")
    with pytest.raises(SystemExit) as exc_arg:
        CT.main([bad_arg, str(bad_ev)])
    assert exc_arg.value.code == 1
    err_arg = capsys.readouterr().err
    assert "\x1b" not in err_arg
    assert SYNTH_GHP not in err_arg


def test_sanitize_diagnostic_classes_and_idempotency():
    cases: list[tuple[str, list[str], list[str]]] = [
        # ANSI / OSC / DCS / CSI / C1 / bidi / control / surrogate
        (
            _join("\x1b]0;title\x07\x1bP1$r\x1b\\\x9b31m", "gh", "p_", "A1b2C3d4E5f6G7h8I9j0", "\u202e\ud800\udfff\x00\u2028ok"),
            [RED, "ok"],
            ["\x1b", "\x07", "\x9b", "\u202e", "\u2028", "\ud800", "\udfff", "\x00", "A1b2C3d4E5f6G7h8I9j0"],
        ),
        # PEM/PGP raw, escaped, CRLF, truncated, and public-key preservation
        (
            _join("err ", PEM_START, "\nSECRETBODYLINE\n", PEM_END, " tail"),
            [RED, "tail"],
            ["SECRETBODYLINE", PEM_START],
        ),
        (
            _join("err ", PEM_START, "\\nTRUNCATEDSECRET"),
            [RED],
            ["TRUNCATEDSECRET", PEM_START],
        ),
        (
            _join("err ", PGP_START, "\nVersion: GnuPG\n\nPGPBODYSECRET\n=ABCD\n", PGP_END, " tail"),
            [_join("err ", RED, " tail")],
            ["PGPBODYSECRET", "Version: GnuPG", "=ABCD", PGP_START, PGP_END],
        ),
        (
            _join("err ", PGP_START, "\\nVersion: GnuPG\\n\\nESCPGPBODY\\n", PGP_END, " tail"),
            [_join("err ", RED, " tail")],
            ["ESCPGPBODY", "Version: GnuPG", PGP_START, PGP_END],
        ),
        (
            _join("err ", PGP_START, "\r\nVersion: GnuPG\r\n\r\nCRLFPGPBODY\r\n", PGP_END, " tail"),
            [_join("err ", RED, " tail")],
            ["CRLFPGPBODY", "Version: GnuPG", PGP_START, PGP_END],
        ),
        (
            _join("err ", PGP_START, "\\nTRUNCPGPSECRET"),
            [_join("err ", RED)],
            ["TRUNCPGPSECRET", PGP_START],
        ),
        (
            _join("ok ", PGP_PUB_START, "\nPUBKEYBODY\n", PGP_PUB_END, " tail"),
            [_join("ok ", PGP_PUB_START, "\nPUBKEYBODY\n", PGP_PUB_END, " tail")],
            [RED],
        ),
        # PuTTY PPK escaped v2 with bad_tail, headerless bad_tail, and v3 raw CR
        (
            _join(PPK_HDR_2, "\\n", PPK_PRIV_LINES, ": 2\\nAAASEC1\\n!!badtail!\\n", PPK_PRIV_MAC, ": deadbeef"),
            [RED],
            ["AAASEC1", "badtail", "deadbeef"],
        ),
        (
            _join(PPK_PRIV_LINES, ": 2\rHDRLESS1\r!!badtail!\r", PPK_PRIV_MAC, ": cafe0123"),
            [RED],
            ["HDRLESS1", "badtail", "cafe0123"],
        ),
        (
            _join(PPK_HDR_3, "\r", PPK_ARGON_SALT, ": aabbcc\r", PPK_PRIV_LINES, ": 1\rV3SECRET\r", PPK_PRIV_HASH, ": 112233\rok"),
            [RED, "ok"],
            ["aabbcc", "V3SECRET", "112233"],
        ),
        (
            _join(PPK_PRIV_LINES, ": 1\t\\x\nRAWSEC99\n", PPK_PRIV_MAC, ": 445566"),
            [RED],
            ["RAWSEC99", "445566"],
        ),
        (
            _join('err "', PPK_PRIV_MAC, ": ", FAKE_SECRET, '\\r"'),
            [RED],
            [FAKE_SECRET],
        ),
        # der_b64_pkcs8_80 with '=' before MII (excluded from lookbehind)
        (
            _join("blob=", SYNTH_DER, " end"),
            [_join("blob=", RED, " end")],
            [SYNTH_DER],
        ),
        # age_secret (41, 58, 59 chars; arbitrary & bech32; upper & lower)
        (_join("age=", SYNTH_AGE_UPPER, " ok"), [RED, "ok"], [SYNTH_AGE_UPPER]),
        (_join("age=", SYNTH_AGE_LOWER, " ok"), [RED, "ok"], [SYNTH_AGE_LOWER]),
        (_join("age=", SYNTH_AGE_41, " ok"), [RED, "ok"], [SYNTH_AGE_41]),
        (_join("age=", SYNTH_AGE_59, " ok"), [RED, "ok"], [SYNTH_AGE_59]),
        (_join("age=", SYNTH_AGE_41_LOW, " ok"), [RED, "ok"], [SYNTH_AGE_41_LOW]),
        (_join("age=", SYNTH_AGE_59_LOW, " ok"), [RED, "ok"], [SYNTH_AGE_59_LOW]),
        # Slack short / bare / gov / tokens
        (SYNTH_SLACK_SHORT, [RED], ["shortTok99"]),
        (SYNTH_SLACK_BARE, [RED], ["abc12345"]),
        (SYNTH_SLACK_GOV, [RED], ["govTok99"]),
        (SYNTH_XOX, [RED], [SYNTH_XOX]),
        (SYNTH_XOXE, [RED], [SYNTH_XOXE]),
        # Discord full (vN, no vN, short ID) and relative (incl. 5-digit ID)
        (SYNTH_DISCORD_V, [RED], ["discTok_123"]),
        (SYNTH_DISCORD_NOV, [RED], ["discTok_456"]),
        (SYNTH_DISCORD_REL, [RED], ["relTok_789"]),
        (SYNTH_DISCORD_REL_SHORT, [RED], ["shortRel_99"]),
        (SYNTH_DISCORD_SHORT_ID, [RED], ["shortId_99"]),
        # GH PAT, GitLab PAT, Hugging Face, AWS AKIA, sk-, Google key, NKey seed, JWT
        (SYNTH_GHP, [RED], [SYNTH_GHP]),
        (SYNTH_GH_FG, [RED], [SYNTH_GH_FG]),
        (SYNTH_GLPAT, [RED], [SYNTH_GLPAT]),
        (SYNTH_GLPAT_ROUTABLE, [RED], [SYNTH_GLPAT_ROUTABLE, "0w1234567"]),
        (_join(SYNTH_GLPAT, ". Next"), [_join(RED, ". Next")], [SYNTH_GLPAT]),
        (_join("gl", "pat-", "short"), [_join("gl", "pat-", "short")], [RED]),
        (SYNTH_HF, [RED], [SYNTH_HF]),
        (_join(SYNTH_HF, ". Next"), [_join(RED, ". Next")], [SYNTH_HF]),
        (_join("hf", "_", "transformers_cache"), [_join("hf", "_", "transformers_cache")], [RED]),
        (SYNTH_AKIA, [RED], [SYNTH_AKIA]),
        (SYNTH_SK, [RED], [SYNTH_SK]),
        (SYNTH_AIZA, [RED], [SYNTH_AIZA]),
        (SYNTH_NKEY, [RED], [SYNTH_NKEY]),
        (SYNTH_JWT, [RED], [SYNTH_JWT]),
        # digest (in header), digest_standalone (raw + escaped), dbl_bracket_digest
        (
            _join(HDR_AUTH, ": ", DIGEST_WORD, ' username="u", response="abc123"'),
            [RED],
            ["abc123"],
        ),
        (
            _join(DIGEST_WORD, ' username="u", realm="r", nonce="n", response="resp99". done'),
            [_join(DIGEST_WORD, " ", RED, ". done")],
            ["resp99", "nonce"],
        ),
        (
            _join(DIGEST_WORD, ' username=\\"u\\", response=\\"resp88\\" ok'),
            [_join(DIGEST_WORD, " ", RED, " ok")],
            ["resp88"],
        ),
        (_join("[[sha256:", "a1b2c3d4" * 8, "]]"), [RED], ["a1b2c3d4"]),
        (_join("[[", "f0e1d2c3" * 8, "]]"), [RED], ["f0e1d2c3"]),
        # env_tok / env_export_tok / quoted export / yaml_pw / json_tok / json_pw / json_esc_kv
        (_join("API_", "TO", "KEN=", FAKE_SECRET), [_join("API_TO", "KEN=", RED)], [FAKE_SECRET]),
        (_join("exp", "ort AUTH_", "TO", "KEN=", FAKE_SECRET), [_join("AUTH_TO", "KEN=", RED)], [FAKE_SECRET]),
        (_join("exp", 'ort "AUTH_', "TO", "KEN=", FAKE_SECRET, '"'), [_join('"AUTH_TO', "KEN=", RED, '"')], [FAKE_SECRET]),
        (_join("exp", "ort 'AUTH_", "TO", "KEN=", FAKE_SECRET, "'"), [_join("'AUTH_TO", "KEN=", RED, "'")], [FAKE_SECRET]),
        (_join(DB_PW_KEY, ": ", FAKE_SECRET), [RED], [FAKE_SECRET]),
        (_join('{"access_', TOK_KEY, '": "', FAKE_SECRET, '"}'), [RED], [FAKE_SECRET]),
        (_join('{"', PW_KEY, '": "', FAKE_SECRET, '"}'), [RED], [FAKE_SECRET]),
        (_join('\\"', PW_KEY, '\\": \\"abc\\\\\\"', FAKE_SECRET, '\\" next'), [RED, "next"], [FAKE_SECRET]),
        (_join(PW_KEY, "_required: true"), ["true"], [RED]),
        (_join(TOK_KEY, "_ttl=3600"), [_join(TOK_KEY, "_ttl=3600")], [RED]),
        # cli_u / cli_u_spaced / cli_u_quoted / trail_cli (7/7) + non-secret flags preserved
        (_join(CLI_TOOL, CLI_U, FAKE_USER, ":", FAKE_SECRET, " ", SCH, FAKE_HOST), [_join(CLI_U, " ", RED)], [FAKE_SECRET]),
        (_join(CLI_TOOL, CLI_U, " ", FAKE_USER, ":", FAKE_SECRET, " ", SCH, FAKE_HOST), [_join(CLI_U, " ", RED)], [FAKE_SECRET]),
        (_join(CLI_TOOL, CLI_U, ' "', FAKE_USER, ":", FAKE_SECRET, '" ', SCH, FAKE_HOST), [_join(CLI_U, ' "', RED, '"')], [FAKE_SECRET]),
        (_join(CLI_TOOL, CLI_U, " '", FAKE_USER, ":", FAKE_SECRET, "' ", SCH, FAKE_HOST), [_join(CLI_U, " '", RED, "'")], [FAKE_SECRET]),
        (_join(CLI_TOOL, CLI_U, " ", FAKE_SECRET, " ", SCH, FAKE_HOST), [_join(CLI_U, " ", RED, " ", SCH, FAKE_HOST)], [FAKE_SECRET]),
        (_join(CLI_TOOL, CLI_U, " ", FAKE_USER, " : ", FAKE_SECRET, " ", SCH, FAKE_HOST), [_join(CLI_U, " ", RED, " ", SCH, FAKE_HOST)], [FAKE_SECRET]),
        (_join(CLI_TOOL, CLI_U, " ", FAKE_USER, ": ", FAKE_SECRET, " ", SCH, FAKE_HOST), [_join(CLI_U, " ", RED, " ", SCH, FAKE_HOST)], [FAKE_SECRET]),
        (_join('"', CLI_TOOL, CLI_U, " ", FAKE_USER, ":", FAKE_SECRET, '"'), [_join('"', CLI_TOOL, CLI_U, " ", RED, '"')], [FAKE_SECRET]),
        (_join("'", CLI_TOOL, CLI_U, " ", FAKE_USER, ":", FAKE_SECRET, "'"), [_join("'", CLI_TOOL, CLI_U, " ", RED, "'")], [FAKE_SECRET]),
        (_join("(", CLI_TOOL, CLI_U, " ", FAKE_USER, ":", FAKE_SECRET, ")"), [_join("(", CLI_TOOL, CLI_U, " ", RED, ")")], [FAKE_SECRET]),
        (_join("[", CLI_TOOL, CLI_U, " ", FAKE_USER, ":", FAKE_SECRET, "]"), [_join("[", CLI_TOOL, CLI_U, " ", RED, "]")], [FAKE_SECRET]),
        (_join(CLI_TOOL, CLI_U, " ", FAKE_USER, ":", FAKE_SECRET, ","), [_join(CLI_U, " ", RED, ",")], [FAKE_SECRET]),
        (_join(CLI_TOOL, CLI_U, " ", FAKE_USER, ":", FAKE_SECRET, ";"), [_join(CLI_U, " ", RED, ";")], [FAKE_SECRET]),
        (_join(CLI_TOOL, CLI_U, " ", FAKE_USER, ":", FAKE_SECRET, "."), [_join(CLI_U, " ", RED, ".")], [FAKE_SECRET]),
        (_join("py", "thon3 ", CLI_U, " script.py"), [_join("py", "thon3 ", CLI_U, " script.py")], [RED]),
        (_join("g", "it push ", CLI_U, " origin main"), [_join("g", "it push ", CLI_U, " origin main")], [RED]),
        # crlf_hdr, all OVH headers, hdr_x_auth_token_nocolon
        (
            _join("x\r\n", HDR_AUTH, ": ", BEARER_WORD, " ", FAKE_SECRET, "\r", HDR_OVH_SIG, ": ovhsig99"),
            [RED],
            [FAKE_SECRET, "ovhsig99"],
        ),
        (
            _join("x%0d%0a", HDR_OVH_APP, ": app99\\r\\n", HDR_OVH_CONS, ": cons99"),
            [RED],
            ["app99", "cons99"],
        ),
        (
            _join(HDR_OVH_APP_KEY, " k99 ", HDR_OVH_APP_SEC, " s99 ", HDR_OVH_SEC, " x99 ", HDR_OVH_TOK, " t99"),
            [RED],
            ["k99", "s99", "x99", "t99"],
        ),
        (
            _join(HDR_XAUTH, " ", FAKE_SECRET, ". next"),
            [_join(HDR_XAUTH, " ", RED, ". next")],
            [FAKE_SECRET],
        ),
        (
            _join("Coo", "kie: a=\"1\"; sid=\"", FAKE_SECRET, "\""),
            [RED],
            [FAKE_SECRET],
        ),
        (
            _join('{"', HDR_AUTH, '": "', BEARER_WORD, " ", FAKE_SECRET, '"}'),
            [_join('"', RED, '"')],
            [FAKE_SECRET],
        ),
        (
            _join(CLI_TOOL, '-H "', HDR_AUTH, ": ", BEARER_WORD, " ", FAKE_SECRET, '" ', SCH, FAKE_HOST),
            [_join(RED, '" ', SCH, FAKE_HOST)],
            [FAKE_SECRET],
        ),
        # prose_bearer / prose_tok and stopword / prose preservation
        (_join("invalid ", BEARER_WORD, " ", FAKE_SECRET, ". done"), [RED, ". done"], [FAKE_SECRET]),
        (_join(TOK_KEY, " is ", FAKE_SECRET, ". done"), [RED, ". done"], [FAKE_SECRET]),
        (_join(BEARER_WORD, " ", TOK_KEY, " missing"), ["missing"], [RED]),
        (_join("bea", "rer of good news arrived"), [_join("bea", "rer of good news arrived")], [RED]),
        (_join("the ", TOK_KEY, " count is 42 items"), [_join("the ", TOK_KEY, " count is 42 items")], [RED]),
        # trail_q_dot_space
        (_join(TOK_KEY, '="', FAKE_SECRET, '". Next'), [_join('"', RED, '". Next')], [FAKE_SECRET]),
        (_join(SCH, FAKE_HOST, "/p?", TOK_KEY, "=", FAKE_SECRET, "?. Next"), [_join(RED, "?. Next")], [FAKE_SECRET]),
        # red_smug_* / dbl_slash_eq_red_sp / eq_dbl_slash_red_red_sp / red_at_bare_tok / https_sp_at
        (_join(SCH, RED, "@/", FAKE_SECRET), [_join(SCH, RED, "@/", RED)], [FAKE_SECRET]),
        (_join(RED, "@/", FAKE_SECRET), [_join(RED, "@/", RED)], [FAKE_SECRET]),
        (_join(SCH, RED, "/", FAKE_SECRET, "@", FAKE_HOST, "/p"), [_join(SCH, RED, "@", FAKE_HOST, "/p")], [FAKE_SECRET]),
        (_join(SCH, RED, "%2f", FAKE_SECRET, "%40", FAKE_HOST, "/p"), [_join(SCH, RED, "%40", FAKE_HOST, "/p")], [FAKE_SECRET]),
        (_join(SCH, FAKE_SECRET, "/", RED, "@", FAKE_HOST, "/p"), [_join(SCH, RED, "@", FAKE_HOST, "/p")], [FAKE_SECRET]),
        (_join(RED, " ", FAKE_SECRET, "@", FAKE_HOST), [_join(RED, "@", FAKE_HOST)], [FAKE_SECRET]),
        (_join(SCH, RED, " ", FAKE_SECRET, "@", FAKE_HOST, "/p"), [_join(SCH, RED, "@", FAKE_HOST, "/p")], [FAKE_SECRET]),
        (_join(SCH, FAKE_SECRET, " ", RED, "@", FAKE_HOST, "/p"), [_join(SCH, RED, "@", FAKE_HOST, "/p")], [FAKE_SECRET]),
        (_join(SCH, "x=", RED, " ", FAKE_SECRET, "@", FAKE_HOST, "/p"), [_join(SCH, RED, "@", FAKE_HOST, "/p")], [FAKE_SECRET]),
        (_join(SCH, "x=", FAKE_SECRET, " ", RED, "@", FAKE_HOST, "/p"), [_join(SCH, RED, "@", FAKE_HOST, "/p")], [FAKE_SECRET]),
        (_join("x=//", RED, RED, " ", FAKE_SECRET, "@", FAKE_HOST, "/p"), [_join("x=//", RED, "@", FAKE_HOST, "/p")], [FAKE_SECRET]),
        (_join("x=//", RED, " ", RED, " ", FAKE_SECRET, "@", FAKE_HOST, "/p"), [_join("x=//", RED, "@", FAKE_HOST, "/p")], [FAKE_SECRET]),
        (_join(SCH, "=", FAKE_SECRET, " @", FAKE_HOST), [_join("=", RED, " @", FAKE_HOST)], [FAKE_SECRET]),
        (_join(SCH, "=", RED, " @", FAKE_HOST), [_join("=", RED, " @", FAKE_HOST)], []),
        (_join(SCH, RED, "@", FAKE_HOST), [_join(RED, "@", FAKE_HOST)], [_join(RED, "@", RED)]),
        (_join(RED, "@", FAKE_SECRET), [_join(RED, "@", RED)], [FAKE_SECRET]),
        (_join(SCH, RED, "@", FAKE_SECRET), [_join(SCH, RED, "@", RED)], [FAKE_SECRET]),
        (_join(SCH, RED, "@", FAKE_SECRET, "@", FAKE_HOST), [_join(RED, "@", RED, "@", FAKE_HOST)], [FAKE_SECRET]),
        (_join(SCH, " ", FAKE_USER, ":", FAKE_SECRET, "@", FAKE_HOST), [_join(SCH, " ", RED, "@", FAKE_HOST)], [FAKE_SECRET]),
        (_join(SCH, " ", FAKE_SECRET, "@", FAKE_HOST, "/p"), [_join(SCH, " ", RED, "@", FAKE_HOST, "/p")], [FAKE_SECRET]),
        (_join(SCH, " @", FAKE_SECRET), [_join(SCH, " @", RED)], [FAKE_SECRET]),
        # red_smug_tok_sp (token=[REDACTED] <S>) and safe-tail preservation
        (_join(TOK_KEY, "=", RED, " ", FAKE_SECRET), [_join(TOK_KEY, "=", RED)], [FAKE_SECRET]),
        (_join(TOK_KEY, "=", RED, " ", "abc123"), [_join(TOK_KEY, "=", RED)], ["abc123"]),
        (_join(TOK_KEY, "=", RED, " ", "mysecret"), [_join(TOK_KEY, "=", RED)], ["mysecret"]),
        (_join(TOK_KEY, "=", RED, " ", RED, " ", FAKE_SECRET), [_join(TOK_KEY, "=", RED)], [FAKE_SECRET]),
        (_join(TOK_KEY, "=[", RED, "] ", FAKE_SECRET), [_join(TOK_KEY, "=", RED)], [FAKE_SECRET]),
        (_join(TOK_KEY, "=", RED, " ", RED, FAKE_SECRET), [_join(TOK_KEY, "=", RED)], [FAKE_SECRET]),
        (_join(TOK_KEY, ": ", RED, " ", FAKE_SECRET), [_join(TOK_KEY, ": ", RED)], [FAKE_SECRET]),
        (_join("API_", TOK_KEY.upper(), "=", RED, " ", FAKE_SECRET), [_join("API_", TOK_KEY.upper(), "=", RED)], [FAKE_SECRET]),
        (_join(BEARER_WORD, " ", RED, " ", FAKE_SECRET), [_join(BEARER_WORD, " ", RED)], [FAKE_SECRET]),
        (_join(TOK_KEY, "=", RED, " ", FAKE_SECRET, ". Next"), [_join(TOK_KEY, "=", RED, ". Next")], [FAKE_SECRET]),
        (_join(TOK_KEY, "=", RED, " ", FAKE_SECRET, " FOO=bar"), [_join(TOK_KEY, "=", RED, " FOO=bar")], [FAKE_SECRET]),
        (_join(TOK_KEY, "=", RED, " ", "abcd1234=="), [_join(TOK_KEY, "=", RED)], ["abcd1234=="]),
        (_join(TOK_KEY, "=", RED, " ", FAKE_SECRET, "@", FAKE_HOST), [_join(TOK_KEY, "=", RED)], [FAKE_SECRET]),
        (_join(TOK_KEY, "=", RED, " missing"), [_join(TOK_KEY, "=", RED, " missing")], []),
        (_join(TOK_KEY, "=", RED, " ok"), [_join(TOK_KEY, "=", RED, " ok")], []),
        (_join(TOK_KEY, "=", RED, " ", RED), [_join(TOK_KEY, "=", RED, " ", RED)], []),
        (_join(TOK_KEY, "=", RED, " --verbose"), [_join(TOK_KEY, "=", RED, " --verbose")], []),
        (_join(TOK_KEY, "=", RED, " ", SCH, FAKE_HOST, "/ok"), [_join(TOK_KEY, "=", RED, " ", SCH, FAKE_HOST, "/ok")], []),
        (_join("items=[", TOK_KEY, "=[", RED, "]]"), [_join("items=[", TOK_KEY, "=", RED, "]")], []),
        # enc2_userinfo_pw / _upper / http_userinfo_pct
        (_join(SCH, FAKE_USER, "%253a", FAKE_SECRET, "%2540", FAKE_HOST), [_join(RED, "%2540", FAKE_HOST)], [FAKE_SECRET]),
        (_join(SCH, FAKE_USER, "%253A", FAKE_SECRET, "%2540", FAKE_HOST), [_join(RED, "%2540", FAKE_HOST)], [FAKE_SECRET]),
        (_join(SCH_HTTP, FAKE_USER, ":", FAKE_SECRET, "%2Fx@", FAKE_HOST, "/p"), [_join(SCH_HTTP, RED, "@", FAKE_HOST, "/p")], [FAKE_SECRET]),
        # slash_only_pw_bare / at_slash_bare*
        (_join(SCH, "/", FAKE_SECRET, "@", FAKE_HOST), [_join("///", RED, "@", FAKE_HOST)], [FAKE_SECRET]),
        (_join("///", FAKE_SECRET, "@", FAKE_HOST), [_join("///", RED, "@", FAKE_HOST)], [FAKE_SECRET]),
        (_join(SCH, FAKE_SECRET, "/@", FAKE_HOST, "/p"), [_join(SCH, RED, "@", FAKE_HOST, "/p")], [FAKE_SECRET]),
        (_join(FAKE_SECRET, "/@", FAKE_HOST, "/p"), [_join(RED, "@", FAKE_HOST, "/p")], [FAKE_SECRET]),
        (_join("@/", FAKE_SECRET), [_join("@/", RED)], [FAKE_SECRET]),
        (_join(FAKE_SECRET, "@/path"), [_join(RED, "@/", RED)], [FAKE_SECRET]),
        (_join(SCH, "@/", FAKE_SECRET), [_join(SCH, "@/", RED)], [FAKE_SECRET]),
        (_join(SCH, "%40%2f", FAKE_SECRET), [_join(SCH, "%40%2f", RED)], [FAKE_SECRET]),
        # benign email / URL / handle preservation
        (_join(FAKE_USER, "@", FAKE_HOST), [_join(FAKE_USER, "@", FAKE_HOST)], [RED]),
        (_join("mailto:", FAKE_USER, "@", FAKE_HOST), [_join("mailto:", FAKE_USER, "@", FAKE_HOST)], [RED]),
        (_join(SCH, FAKE_HOST, "/users/", FAKE_USER, "@", FAKE_HOST), [_join(SCH, FAKE_HOST, "/users/", FAKE_USER, "@", FAKE_HOST)], [RED]),
        (_join(SCH, FAKE_HOST, "/@channel"), [_join(SCH, FAKE_HOST, "/@channel")], [RED]),
        (_join("see ", SCH, FAKE_HOST, " ", FAKE_USER, "@", FAKE_HOST), [_join(FAKE_USER, "@", FAKE_HOST)], [RED]),
        # deferred bracket collapse
        (_join("[[[", RED, "]]]"), [RED], [_join("[[", RED, "]]")]),
        (_join("items=[[", "RED", "ACTED], ok]"), [_join("items=[[", "RED", "ACTED], ok]")], []),
        # eq_dbl_slash_red_red_sp (without @) and safe-tail preservation
        (_join("x=//", RED, " ", RED, " ", FAKE_SECRET), [_join("x=//", RED)], [FAKE_SECRET]),
        (_join("x=//", RED, " ", RED, " ", FAKE_SECRET, "/p"), [_join("x=//", RED)], [FAKE_SECRET]),
        (_join("x=//", RED, " ", RED, " ", FAKE_SECRET, ". Next"), [_join("x=//", RED, ". Next")], [FAKE_SECRET]),
        (_join("x=//=", RED, " ", RED, " ", FAKE_SECRET), [_join("x=//=", RED)], [FAKE_SECRET]),
        (_join(SCH, RED, " ", RED, " ", FAKE_SECRET), [_join(SCH, RED)], [FAKE_SECRET]),
        (_join("x=//[[[", RED, "]]] [[[", RED, "]]] ", FAKE_SECRET), [_join("x=//", RED)], [FAKE_SECRET]),
        (_join(TOK_KEY, "=//", RED, " ", RED, " ", FAKE_SECRET), [_join(TOK_KEY, "=", RED)], [FAKE_SECRET]),
        (_join("x=//", RED, RED, FAKE_SECRET), [_join("x=//", RED)], [FAKE_SECRET]),
        (_join("x=//", RED, " ", RED, " ok"), [_join("x=//", RED, " ", RED, " ok")], []),
        (_join(SCH, RED, " foo"), [_join(SCH, RED, " foo")], []),
        # cli_bearer_dbl_slash_red_red
        (_join(CLI_TOOL, CLI_BEARER_FLAG, " //", RED, " ", RED, " ", FAKE_SECRET, " ", SCH, FAKE_HOST), [_join(CLI_BEARER_FLAG, " ", RED, " ", SCH, FAKE_HOST)], [FAKE_SECRET]),
        (_join(CLI_TOOL, CLI_BEARER_FLAG, "=//", RED, " ", RED, " ", FAKE_SECRET, " ", SCH, FAKE_HOST), [_join(CLI_BEARER_FLAG, "=", RED, " ", SCH, FAKE_HOST)], [FAKE_SECRET]),
        (_join(CLI_TOOL, CLI_BEARER_FLAG, " //", RED, RED, " ", FAKE_SECRET), [_join(CLI_BEARER_FLAG, " ", RED)], [FAKE_SECRET]),
        (_join(CLI_TOOL, CLI_BEARER_FLAG, " // ", RED, " ", RED, " ", FAKE_SECRET), [_join(CLI_BEARER_FLAG, " ", RED)], [FAKE_SECRET]),
        (_join(BEARER_WORD, " //", RED, " ", RED, " ", FAKE_SECRET), [_join(BEARER_WORD, " ", RED)], [FAKE_SECRET]),
        (_join(BEARER_WORD, " //", RED, " ", RED, " ", FAKE_SECRET, " ok"), [_join(BEARER_WORD, " ", RED, " ok")], [FAKE_SECRET]),
        # der_b64_ed25519 (RFC 8410 PKCS#8 base64, short, padded, and bare-prefix preservation)
        (SYNTH_ED25519, [RED], [SYNTH_ED25519]),
        (_join("blob=", SYNTH_ED25519, " end"), [_join("blob=", RED, " end")], [SYNTH_ED25519]),
        (SYNTH_ED25519_SHORT, [RED], [SYNTH_ED25519_SHORT]),
        (SYNTH_ED25519_PAD, [RED], [SYNTH_ED25519_PAD]),
        (_join("MC4", "CAQAw"), [_join("MC4", "CAQAw")], [RED]),
        # enc1/enc2 percent-encoded KV, Bearer, and Cookie forms
        (_join(TOK_KEY, "%3D", FAKE_SECRET, "%26x%3D1"), [_join(TOK_KEY, "%3D", RED, "%26x%3D1")], [FAKE_SECRET]),
        (_join("x%3f", TOK_KEY, "%3D", FAKE_SECRET, "%26a%3D1"), [_join("x%3f", TOK_KEY, "%3D", RED, "%26a%3D1")], [FAKE_SECRET]),
        (_join("%3Fkey%3D", FAKE_SECRET, "%26a%3D1"), [_join("%3Fkey%3D", RED, "%26a%3D1")], [FAKE_SECRET]),
        (_join(TOK_KEY, "%3A%20", FAKE_SECRET), [_join(TOK_KEY, "%3A%20", RED)], [FAKE_SECRET]),
        (_join(TOK_KEY, "%3D", BEARER_WORD, "%20", FAKE_SECRET), [_join(TOK_KEY, "%3D", BEARER_WORD, "%20", RED)], [FAKE_SECRET]),
        (_join(TOK_KEY, "%3D", RED, "%20", FAKE_SECRET), [_join(TOK_KEY, "%3D", RED)], [FAKE_SECRET]),
        (_join(TOK_KEY, "%253D", FAKE_SECRET, "%2526x%253D1"), [_join(TOK_KEY, "%253D", RED, "%2526x%253D1")], [FAKE_SECRET]),
        (_join("%253f", TOK_KEY, "%253D", FAKE_SECRET, "%2526a%253D1"), [_join("%253f", TOK_KEY, "%253D", RED, "%2526a%253D1")], [FAKE_SECRET]),
        (_join(TOK_KEY, "%253D", RED, "%2520", FAKE_SECRET), [_join(TOK_KEY, "%253D", RED)], [FAKE_SECRET]),
        (_join(HDR_AUTH, "%3A%20", BEARER_WORD, "%20", FAKE_SECRET, "%0d%0aHost%3A%20", FAKE_HOST), [_join(HDR_AUTH, "%3A%20", RED, "%0d%0aHost%3A%20", FAKE_HOST)], [FAKE_SECRET]),
        (_join(BEARER_WORD, "%20", FAKE_SECRET), [_join(BEARER_WORD, "%20", RED)], [FAKE_SECRET]),
        (_join(BEARER_WORD, "+", FAKE_SECRET, "%26x%3D1"), [_join(BEARER_WORD, "+", RED, "%26x%3D1")], [FAKE_SECRET]),
        (_join(BEARER_WORD, "%20", RED, "%20", FAKE_SECRET), [_join(BEARER_WORD, "%20", RED)], [FAKE_SECRET]),
        (_join(HDR_AUTH, "%253A%2520", BEARER_WORD, "%2520", FAKE_SECRET, "%250d%250a"), [_join(HDR_AUTH, "%253A%2520", RED, "%250d%250a")], [FAKE_SECRET]),
        (_join(BEARER_WORD, "%2520", FAKE_SECRET), [_join(BEARER_WORD, "%2520", RED)], [FAKE_SECRET]),
        (_join(BEARER_WORD, "%2520", RED, "%2520", FAKE_SECRET), [_join(BEARER_WORD, "%2520", RED)], [FAKE_SECRET]),
        (_join(COOKIE_WORD, "%3A%20sid%3D", FAKE_SECRET, "%3B%20HttpOnly"), [_join(COOKIE_WORD, "%3A%20", RED)], [FAKE_SECRET]),
        (_join(SET_COOKIE_WORD, "%3A%20session%3D", FAKE_SECRET, "%3B%20HttpOnly"), [_join(SET_COOKIE_WORD, "%3A%20", RED)], [FAKE_SECRET]),
        (_join("cu", "rl%20-H%20%22", COOKIE_WORD, "%3A%20sid%3D", FAKE_SECRET, "%22%20", "ht", "tps%3A%2F%2F", FAKE_HOST), [_join(COOKIE_WORD, "%3A%20", RED, "%22")], [FAKE_SECRET]),
        (_join(COOKIE_WORD, "%253A%2520sid%253D", FAKE_SECRET), [_join(COOKIE_WORD, "%253A%2520", RED)], [FAKE_SECRET]),
        (_join(TOK_KEY, "%3Dfalse%26page%3D1"), [_join(TOK_KEY, "%3Dfalse%26page%3D1")], [RED]),
        (_join(BEARER_WORD, "%20of%20good%20news"), [_join(BEARER_WORD, "%20of%20good%20news")], [RED]),
        (_join(TOK_KEY, "%3D", RED, "%20ok"), [_join(TOK_KEY, "%3D", RED, "%20ok")], []),
        # slash_only_pw_bare_colon1 / multi-component parent path idempotency
        (_join("///a/b:", FAKE_SECRET, "@", FAKE_HOST), [_join("///", RED, "@", FAKE_HOST)], [FAKE_SECRET]),
        (_join("///", FAKE_SECRET, "/:", FAKE_SECRET, "@", FAKE_HOST), [_join("///", RED, "@", FAKE_HOST)], [FAKE_SECRET]),
        (_join(SCH, "/", FAKE_SECRET, "/:1@", FAKE_HOST), [_join(SCH, "/", RED, "@", FAKE_HOST)], [FAKE_SECRET]),
        (_join("x:/ :", FAKE_SECRET, "@", FAKE_HOST), [_join("x:/ ", RED, "@", FAKE_HOST)], [FAKE_SECRET]),
        (_join(SCH, FAKE_HOST, "/users/alice:pw@", FAKE_HOST), [_join(SCH, FAKE_HOST, "/", RED, "@", FAKE_HOST)], ["alice:pw"]),
    ]
    for raw, must_have, must_not in cases:
        once = CT.sanitize_diagnostic(raw, max_bytes=4096)
        twice = CT.sanitize_diagnostic(once, max_bytes=4096)
        assert twice == once, f"non-idempotent on {raw!r}: {once!r} -> {twice!r}"
        for needle in must_have:
            assert needle in once, f"missing {needle!r} in {once!r} (from {raw!r})"
        for banned in must_not:
            assert banned not in once, f"leaked {banned!r} in {once!r} (from {raw!r})"


def test_sanitize_diagnostic_50k_timings_linear():
    n = 50_000
    payloads = {
        "open_brackets": "[" * n,
        "wrapped_redacted": ("[" * 24_995) + RED + ("]" * 24_995),
        "at_runs": "@" * n,
        "pct40_runs": "%40" * (n // 3),
        "pct2540_runs": "%2540" * (n // 5),
        "scheme_runs": SCH * (n // len(SCH)),
        "colon_at_runs": "a:b@" * (n // 4),
        "colon_no_at": "a:" * (n // 2),
        "mii_runs": _join("M", "II") * (n // 3),
        "age_runs": _join("AGE-", "SEC", "RET-") * (n // 11),
        "digest_runs": _join(DIGEST_WORD, " ") * (n // 7),
        "digest_param_runs": _join(DIGEST_WORD, " username=a,") * (n // 18),
        "ppk_esc_runs": _join(PPK_PRIV_LINES, ": 1\\n") * (n // 20),
        "ppk_hdr_runs": _join(PPK_HDR_2, "\\n") * (n // 30),
        "ppk_v3_r_runs": _join(PPK_HDR_3, "\r", PPK_PRIV_LINES, ": 1\r") * 1000,
        "ppk_headerless_r_runs": _join(PPK_PRIV_LINES, ": 1\r") * 2500,
        "kv_esc_quotes": _join('\\"', PW_KEY, '\\": \\"') + ('\\\\"' * 10_000),
        "bearer_runs": _join(BEARER_WORD, " ") * (n // 7),
        "xauth_runs": _join(HDR_XAUTH, " ") * (n // 13),
        "hdr_crlf_runs": _join("\r\n", HDR_XAUTH, " ") * 3000,
        "export_runs": _join("exp", "ort A=") * (n // 9),
        "csi_runs": "\x1b[31m" * (n // 5),
        "osc_unclosed": "\x1b]" * (n // 2),
        "eq_runs": "a=" * (n // 2),
        "pem_unclosed": PEM_START + ("A" * n),
        "dbl_bracket_hex": ("[" * 25_000) + ("a" * 64) + "]]",
        "slash_at_runs": "/@" * (n // 2),
        "ui_stop_runs": " a@b " * (n // 5),
        "tok_lbrack_sp": _join(TOK_KEY, " [") * (n // 7),
        "tok_lbrack_run": _join(TOK_KEY, " ") + ("[" * n),
        "tok_lbrack_eq": _join(TOK_KEY, "=") + ("[" * n),
        "https_ats_sp": SCH + ("@ " * (n // 2)),
        "https_bare_at": _join(SCH, "@") * (n // 9),
        "pct_mixed": "%40%2f%3a%2540%253a" * 2700,
        "cli_u_100k": _join(CLI_U, " ") * 33_333,
        "enc2_https_rep": _join(SCH, "a%253ab%2540", FAKE_HOST, " ") * 2630,
        "glpat_runs": _join("gl", "pat-") * (n // 6),
        "glpat_dots": _join("gl", "pat-", "a") + ("a." * (n // 2)),
        "glpat_spaced": _join(" ", "gl", "pat-") * (n // 7),
        "glpat_dot_flood": _join("gl", "pat-") + ("." * n),
        "hf_runs": _join(" ", "hf", "_") * (n // 4),
        "tok_red_sp_runs": _join(TOK_KEY, "=", RED, " ") * (n // 17),
        "tok_red_x_runs": _join(TOK_KEY, "=", RED) + (" x" * (n // 2)),
        "tok_red_dup_runs": _join(TOK_KEY, "=", RED, " ") + (RED + " ") * (n // 11),
        "eq_dbl_slash_red_runs": _join("x=//", RED, " ") * (n // 15),
        "bearer_dbl_slash_runs": _join(BEARER_WORD, " //", RED, " ") * (n // 20),
        "ed25519_runs": _join(" MC4", "CAQAw") * (n // 9),
        "pct_tok_red_runs": _join(TOK_KEY, "%3D", RED, "%20") * (n // 21),
        "pct_tok_sp_flood": _join("tok", "%20" * 500) * (n // 1503) + "%3d",
        "pct_hdr_sp_flood": _join(COOKIE_WORD.lower(), "%20" * 500) * (n // 1506) + "%3a",
        "pct_bearer_sp_flood": _join(BEARER_WORD.lower(), "%20" * 500) * (n // 1506) + "%20",
        "parent_walk_runs": _join(SCH, "/", "a/" * (n // 2), ":1@", FAKE_HOST),
    }
    for name, payload in payloads.items():
        t1s: list[float] = []
        t2s: list[float] = []
        out = ""
        for _ in range(3):
            t0 = time.perf_counter()
            out = CT.sanitize_diagnostic(payload, max_bytes=len(payload) + 64)
            t1s.append(time.perf_counter() - t0)
            t1 = time.perf_counter()
            out2 = CT.sanitize_diagnostic(out, max_bytes=len(out) + 64)
            t2s.append(time.perf_counter() - t1)
            assert out2 == out, f"{name} not idempotent"
        med1 = statistics.median(t1s)
        med2 = statistics.median(t2s)
        assert med1 < 0.30, f"{name} median took {med1:.4f}s (>=0.30s)"
        assert med2 < 0.30, f"{name} pass 2 median took {med2:.4f}s (>=0.30s)"

    # Verify O(N) scaling ratios (50k -> 100k) with median-of-3 to avoid GC/jitter flakes.
    ratio_cases = {
        "https_ats_sp": lambda sz: SCH + ("@ " * (sz // 2)),
        "https_bare_at": lambda sz: _join(SCH, "@") * (sz // 9),
        "glpat_dots": lambda sz: _join("gl", "pat-", "a") + ("a." * (sz // 2)),
        "tok_red_sp_runs": lambda sz: _join(TOK_KEY, "=", RED, " ") * (sz // 17),
        "tok_red_dup_runs": lambda sz: _join(TOK_KEY, "=", RED, " ") + (RED + " ") * (sz // 11),
        "pct_tok_red_runs": lambda sz: _join(TOK_KEY, "%3D", RED, "%20") * (sz // 21),
        "eq_dbl_slash_red_runs": lambda sz: _join("x=//", RED, " ") * (sz // 15),
        "parent_walk_runs": lambda sz: _join(SCH, "/", "a/" * (sz // 2), ":1@", FAKE_HOST),
    }
    for name, build in ratio_cases.items():
        p50 = build(50_000)
        p100 = build(100_000)
        t50 = statistics.median(
            _time_sanitize(p50) for _ in range(3)
        )
        t100 = statistics.median(
            _time_sanitize(p100) for _ in range(3)
        )
        cap = max(t50 * 4.0, 0.05)
        assert t100 < cap, f"{name} scaling superlinear: 50k={t50:.4f}s, 100k={t100:.4f}s (cap={cap:.4f}s)"


def _time_sanitize(payload: str) -> float:
    t0 = time.perf_counter()
    CT.sanitize_diagnostic(payload, max_bytes=len(payload) + 64)
    return time.perf_counter() - t0
