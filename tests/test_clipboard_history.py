"""Hermetic unit tests for skills/clipboard-history/scripts/clipboard_history.py.

Never touches the operator's real CopyClip/OctoClip databases or live clipboard.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import sqlite3
import stat
from pathlib import Path

import pytest

SCRIPT = (
    Path(__file__).resolve().parent.parent
    / "skills"
    / "clipboard-history"
    / "scripts"
    / "clipboard_history.py"
)
SPEC = importlib.util.spec_from_file_location("clipboard_history", SCRIPT)
assert SPEC and SPEC.loader
mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)


def _make_copyclip_db(path: Path, rows: list[tuple[int, float, str, str, str]]) -> Path:
    con = sqlite3.connect(str(path))
    con.execute("CREATE TABLE ZSOURCEAPP (Z_PK INTEGER PRIMARY KEY, ZNAME VARCHAR)")
    con.execute(
        "CREATE TABLE ZCLIPPING ("
        "Z_PK INTEGER PRIMARY KEY, ZSOURCE INTEGER, ZDATERECORDED TIMESTAMP, "
        "ZCONTENTS VARCHAR, ZDISPLAYNAME VARCHAR, ZTYPE VARCHAR)"
    )
    apps: dict[str, int] = {}
    for pk, ts_unix, app_name, ctype, content in rows:
        if app_name not in apps:
            apps[app_name] = len(apps) + 1
            con.execute("INSERT INTO ZSOURCEAPP (Z_PK, ZNAME) VALUES (?, ?)", (apps[app_name], app_name))
        con.execute(
            "INSERT INTO ZCLIPPING (Z_PK, ZSOURCE, ZDATERECORDED, ZCONTENTS, ZDISPLAYNAME, ZTYPE) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (pk, apps[app_name], ts_unix - mod.COREDATA_EPOCH_OFFSET, content, content[:40], ctype),
        )
    con.commit()
    con.close()
    return path


def _make_octoclip_store(
    base: Path,
    rows: list[tuple[str, int, str, str]],
    *,
    extra_types: dict[str, list[str]] | None = None,
) -> Path:
    base.mkdir(parents=True, exist_ok=True)
    db = base / "clips.db"
    con = sqlite3.connect(str(db))
    con.execute("CREATE TABLE clip_apps (id TEXT PRIMARY KEY, macos TEXT)")
    con.execute(
        "CREATE TABLE history_index ("
        "id TEXT PRIMARY KEY, type TEXT, created_at BIGINT, source_app_id TEXT, "
        "preview_type TEXT, byte_size BIGINT)"
    )
    apps_seen: set[str] = set()
    extra_types = extra_types or {}
    for cid, created_ms, app_name, text in rows:
        aid = "app-" + app_name.lower()
        if aid not in apps_seen:
            apps_seen.add(aid)
            con.execute("INSERT INTO clip_apps (id, macos) VALUES (?, ?)", (aid, app_name))
        raw = text.encode("utf-8")
        con.execute(
            "INSERT INTO history_index (id, type, created_at, source_app_id, preview_type, byte_size) "
            "VALUES (?, 'clip', ?, ?, 'text', ?)",
            (cid, created_ms, aid, len(raw)),
        )
        bundle = base / "assets" / "clips" / f"{cid}.clipbundle"
        items_dir = bundle / "items"
        items_dir.mkdir(parents=True, exist_ok=True)
        item_id = hashlib.sha256(raw).hexdigest()
        (items_dir / f"{item_id}.clipdata").write_bytes(raw)
        entries = [
            {
                "data": {
                    "inner": {
                        "id": item_id,
                        "descriptor": {"type": "public.utf8-plain-text"},
                        "size": len(raw),
                    }
                }
            }
        ]
        for etype in extra_types.get(cid, ()):
            entries.append({"data": {"inner": {"id": "0" * 64, "descriptor": {"type": etype}, "size": 0}}})
        summary = {"id": cid, "content": {"items": [{"entries": entries}]}}
        (bundle / "info.clipsummary").write_text(json.dumps(summary), encoding="utf-8")
    con.commit()
    con.close()
    return base


@pytest.fixture
def isolated_stores(tmp_path, monkeypatch):
    fake_ghp = "ghp" + "_1234567890abcdefghijklmnopQRSTUV"
    fake_pem = "-----BEGIN OPENSSH " + "PRIVATE KEY-----\nabc\n-----END OPENSSH " + "PRIVATE KEY-----"
    cc_db = _make_copyclip_db(
        tmp_path / "copyclip.sqlite",
        [
            (1, 1795970000.0, "Orion", "text", "https://example.com/paper-notes"),
            (2, 1795970100.0, "Terminal", "text", fake_ghp),
        ],
    )
    oc_id_plain = "a" * 64
    oc_id_secret = "b" * 64
    oc_id_concealed = "c" * 64
    oc_dir = _make_octoclip_store(
        tmp_path / "octoclip",
        [
            (oc_id_plain, 1795969000_000, "Safari", "Archived release checklist paragraph"),
            (oc_id_secret, 1795970200_000, "1Password", fake_pem),
            (oc_id_concealed, 1795970300_000, "Notes", "ordinary looking concealed phrase"),
        ],
        extra_types={oc_id_concealed: ["org.nspasteboard.ConcealedType"]},
    )
    monkeypatch.setenv("COPYCLIP_DB_PATH", str(cc_db))
    monkeypatch.setenv("OCTOCLIP_APP_SUPPORT_DIR", str(oc_dir))
    return cc_db, oc_dir, oc_id_plain, oc_id_secret, oc_id_concealed


@pytest.mark.parametrize(
    "text,source_app,concealed,expected",
    [
        # F1 bypass classes — ALL MUST be flagged True (constructed dynamically so push-protection / gitleaks ignore test fixtures)
        ('{"password": "' + 'hunter2hunter2"}', None, False, True),
        ('{"api_key": "' + 'abc123def456"}', None, False, True),
        ('{"client_secret":"' + 'GOCSPX' + '-1234567890abcdef"}', None, False, True),
        ("wJalrXUtnFEMI/" + "K7MDENG/bPxRfiCYEXAMPLEKEY", None, False, True),
        ("Xk9#mQ2!" + "vL7@pR4z", None, False, True),
        ("a1b2c3d4e5f60718" + "293a4b5c6d7e8f90", None, False, True),
        ("glpat" + "-1234567890abcdefghij", None, False, True),
        ("sk_" + "live_51H1234567890abcdef", None, False, True),
        ("rk_" + "live_51H1234567890abcdef", None, False, True),
        ("GOCSPX" + "-1234567890abcdefgh", None, False, True),
        ("hf" + "_abcdefghijklmnopqrstuvwxyz1234", None, False, True),
        ("npm" + "_abcdefghijklmnopqrstuvwxyz1234", None, False, True),
        ("xoxe" + "-1-1234567890abcdef", None, False, True),
        ("export HF_" + "TOKEN=hf" + "_1234567890abcdefghij", None, False, True),
        ("export MY_" + "TOKEN=not-so-short-value", None, False, True),
        ("just a normal phrase", "1Password", False, True),
        ("just a normal phrase", '{"name":"Bitwarden","bundle_id":"com.bitwarden.desktop"}', False, True),
        ("just a normal phrase", "Safari", True, True),
        # Safe non-secret values — MUST stay False
        ("https://example.com/paper-notes", "Orion", False, False),
        ("/Users/djbclark/src/djbclark-ade/README.md", "Terminal", False, False),
        ("Archived release checklist paragraph", "Safari", False, False),
        ("app-1.example.com", "Terminal", False, False),
        ("some_snake_case_identifier", "Terminal", False, False),
    ],
)
def test_looks_secret_table(text, source_app, concealed, expected):
    assert mod.looks_secret(text, source_app=source_app, concealed=concealed) is expected


def test_list_and_find_emit_metadata_only_and_find_skips_secrets_by_default(isolated_stores, capsys):
    _, _, oc_id_plain, oc_id_secret, oc_id_concealed = isolated_stores
    rc = mod.main(["list", "--source", "auto", "--limit", "10"])
    assert rc == 0
    out = capsys.readouterr().out
    for forbidden in ("example.com/paper-notes", "ghp_1234567890", "Archived release checklist", "OPENSSH", "concealed phrase"):
        assert forbidden not in out
    data = json.loads(out)
    assert data["count"] == 5
    by_key = {(i["source"], i["id"]): i for i in data["items"]}
    assert by_key[("copyclip", "1")]["looks_secret"] is False
    assert by_key[("copyclip", "2")]["looks_secret"] is True
    assert by_key[("octoclip", oc_id_plain)]["looks_secret"] is False
    assert by_key[("octoclip", oc_id_secret)]["looks_secret"] is True
    assert by_key[("octoclip", oc_id_concealed)]["looks_secret"] is True

    # Default find matches non-secret entries via --contains and --regex, never printing text
    rc2 = mod.main(["find", "--source", "auto", "--contains", "checklist"])
    assert rc2 == 0
    out2 = capsys.readouterr().out
    assert "Archived release checklist" not in out2
    found = json.loads(out2)
    assert found["count"] == 1
    assert found["skipped_secret_count"] == 3
    assert found["items"][0]["id"] == oc_id_plain

    rc3 = mod.main(["find", "--source", "auto", "--regex", r"paper-notes$"])
    assert rc3 == 0
    found3 = json.loads(capsys.readouterr().out)
    assert found3["count"] == 1
    assert found3["items"][0]["id"] == "1"

    # F4 + Codex Security P2: find MUST NEVER content-search secret entries (no override flag)
    rc4 = mod.main(["find", "--source", "copyclip", "--regex", r"^ghp_123"])
    assert rc4 == 0
    found4 = json.loads(capsys.readouterr().out)
    assert found4["count"] == 0
    assert found4["skipped_secret_count"] == 1

    with pytest.raises(SystemExit) as excinfo:
        mod.main(["find", "--source", "copyclip", "--regex", r"^ghp_123", "--include-secret"])
    assert excinfo.value.code == 2


def test_get_returns_nonsecret_refuses_secrets_and_enforces_max_bytes(isolated_stores, capsys):
    _, _, oc_id_plain, oc_id_secret, oc_id_concealed = isolated_stores
    assert mod.main(["get", "--source", "copyclip", "--id", "1"]) == 0
    assert capsys.readouterr().out == "https://example.com/paper-notes"

    assert mod.main(["get", "--source", "octoclip", "--id", oc_id_plain]) == 0
    assert capsys.readouterr().out == "Archived release checklist paragraph"

    # Secret and concealed entries MUST be refused with exit 3, ZERO stdout, and NO payload in stderr
    for src, cid in (("copyclip", "2"), ("octoclip", oc_id_secret), ("octoclip", oc_id_concealed)):
        rc_refused = mod.main(["get", "--source", src, "--id", cid])
        assert rc_refused == 3
        cap = capsys.readouterr()
        assert cap.out == ""
        assert "looks like a secret" in cap.err
        for secret_frag in ("ghp_", "OPENSSH", "concealed phrase"):
            assert secret_frag not in cap.err

    # --max-bytes refusal prints no payload to stdout or stderr
    rc_big = mod.main(["get", "--source", "octoclip", "--id", oc_id_plain, "--max-bytes", "5"])
    assert rc_big == 2
    cap_big = capsys.readouterr()
    assert cap_big.out == ""
    assert "--max-bytes" in cap_big.err
    assert "Archived" not in cap_big.err


def test_restore_clipboard_symlink_parent_clobber_guard_and_symlink_target(
    isolated_stores, tmp_path, monkeypatch, capsys
):
    _, _, _, oc_id_secret, _ = isolated_stores
    sink = tmp_path / "captured-clip.bin"
    fake_clip = tmp_path / "fake-clip.py"
    fake_clip.write_text(
        f"#!/usr/bin/env python3\nimport pathlib, sys\npathlib.Path({str(sink)!r}).write_bytes(sys.stdin.buffer.read())\n"
    )
    fake_clip.chmod(0o755)
    monkeypatch.setenv("CLIPBOARD_HISTORY_CLIP_BIN", str(fake_clip))

    # Restore secret entry to clipboard: zero value in stdout
    rc = mod.main(["restore", "--source", "copyclip", "--id", "2", "--to-clipboard"])
    assert rc == 0
    out = capsys.readouterr().out
    assert ("ghp" + "_1234567890") not in out
    assert json.loads(out)["action"] == "restored_to_clipboard"
    assert sink.read_text(encoding="utf-8") == ("ghp" + "_1234567890abcdefghijklmnopQRSTUV")

    # F2: restore --to-file works when parent directory is a symlink (e.g., macOS /tmp -> private/tmp)
    real_dir = tmp_path / "private_tmp"
    real_dir.mkdir()
    sym_dir = tmp_path / "tmp_link"
    sym_dir.symlink_to(real_dir, target_is_directory=True)
    target = sym_dir / "out-secret.txt"
    rc2 = mod.main(["restore", "--source", "octoclip", "--id", oc_id_secret, "--to-file", str(target)])
    assert rc2 == 0
    out2 = capsys.readouterr().out
    assert "OPENSSH" not in out2
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert "BEGIN OPENSSH PRIVATE KEY" in target.read_text(encoding="utf-8")

    # F5: existing regular file is NOT clobbered without --force
    rc_clobber = mod.main(["restore", "--source", "copyclip", "--id", "1", "--to-file", str(target)])
    assert rc_clobber == 2
    err_clobber = capsys.readouterr().err
    assert "--force" in err_clobber
    assert "example.com" not in err_clobber
    assert "BEGIN OPENSSH PRIVATE KEY" in target.read_text(encoding="utf-8")

    # --force overwrites an existing regular file atomically with 0600
    rc_force = mod.main(["restore", "--source", "copyclip", "--id", "1", "--to-file", str(target), "--force"])
    assert rc_force == 0
    capsys.readouterr()
    assert target.read_text(encoding="utf-8") == "https://example.com/paper-notes"
    assert stat.S_IMODE(target.stat().st_mode) == 0o600

    # Symlink target is ALWAYS refused even with --force
    sym = tmp_path / "sym-target.txt"
    sym.symlink_to(target)
    rc_sym = mod.main(["restore", "--source", "copyclip", "--id", "1", "--to-file", str(sym), "--force"])
    assert rc_sym == 2
    assert "symlink" in capsys.readouterr().err


def test_octoclip_rejects_traversal_id_and_symlinked_items_dir(isolated_stores, tmp_path, capsys):
    _, oc_dir, oc_id_plain, _, _ = isolated_stores
    rc = mod.main(["get", "--source", "octoclip", "--id", "../../secrets/master"])
    assert rc == 2
    assert "invalid OctoClip id" in capsys.readouterr().err

    # F8: a symlinked `items/` directory inside a clipbundle pointing to secrets/ MUST be refused
    secrets_dir = oc_dir / "secrets"
    secrets_dir.mkdir(exist_ok=True)
    bundle = oc_dir / "assets" / "clips" / f"{oc_id_plain}.clipbundle"
    items_dir = bundle / "items"
    for f in items_dir.iterdir():
        (secrets_dir / f.name).write_bytes(f.read_bytes())
        f.unlink()
    items_dir.rmdir()
    items_dir.symlink_to(secrets_dir, target_is_directory=True)

    rc_esc = mod.main(["get", "--source", "octoclip", "--id", oc_id_plain])
    assert rc_esc == 4
    cap = capsys.readouterr()
    assert cap.out == ""
    assert "Archived" not in cap.err


def _join(*parts: str) -> str:
    return "".join(parts)


# ---------------------------------------------------------------- Safe I/O hardening


def test_read_regular_bounded_rejects_symlink_dir_fifo_and_oversize(tmp_path):
    good = tmp_path / "good.txt"
    good.write_bytes(b"hello")
    assert mod._read_regular_bounded(good, 10) == b"hello"

    with pytest.raises(ValueError, match="non-negative"):
        mod._read_regular_bounded(good, -1)

    with pytest.raises(ValueError, match="byte limit"):
        mod._read_regular_bounded(good, 4)

    sym = tmp_path / "sym.txt"
    sym.symlink_to(good)
    with pytest.raises(ValueError, match="symlink"):
        mod._read_regular_bounded(sym, 100)

    d = tmp_path / "subdir"
    d.mkdir()
    with pytest.raises(ValueError, match="regular file"):
        mod._read_regular_bounded(d, 100)

    import os

    fifo = tmp_path / "pipe.fifo"
    os.mkfifo(fifo)
    with pytest.raises(ValueError, match="regular file"):
        mod._read_regular_bounded(fifo, 100)


def test_connect_ro_rejects_symlink_and_enforces_query_only(tmp_path):
    db = _make_copyclip_db(
        tmp_path / "cc.sqlite",
        [(1, 1795970000.0, "Safari", "text", "plain note")],
    )
    con = mod._connect_ro(db)
    try:
        with pytest.raises(sqlite3.OperationalError):
            con.execute("DELETE FROM ZCLIPPING")
    finally:
        con.close()

    sym_db = tmp_path / "sym.sqlite"
    sym_db.symlink_to(db)
    with pytest.raises(ValueError, match="symlink"):
        mod._connect_ro(sym_db)

    with pytest.raises(FileNotFoundError, match="database not found"):
        mod._connect_ro(tmp_path / "missing.sqlite")

    d = tmp_path / "dir.sqlite"
    d.mkdir()
    with pytest.raises(ValueError, match="regular file"):
        mod._connect_ro(d)


def test_octoclip_bundle_strict_utf8_symlinks_and_malformed_summary(tmp_path, monkeypatch, capsys):
    cid_bad_utf8 = "d" * 64
    cid_bad_json = "e" * 64
    cid_sym_item = "f" * 64
    cid_sym_bundle = "1" * 64
    cid_bad_shape = "2" * 64
    oc_dir = _make_octoclip_store(
        tmp_path / "oc",
        [
            (cid_bad_utf8, 1795970000_000, "Safari", "placeholder"),
            (cid_bad_json, 1795970001_000, "Safari", "placeholder"),
            (cid_sym_item, 1795970002_000, "Safari", "placeholder"),
            (cid_sym_bundle, 1795970003_000, "Safari", "placeholder"),
            (cid_bad_shape, 1795970004_000, "Safari", "placeholder"),
        ],
    )
    monkeypatch.setenv("OCTOCLIP_APP_SUPPORT_DIR", str(oc_dir))

    # Strict UTF-8 on .clipdata payload
    b_utf8 = oc_dir / "assets" / "clips" / f"{cid_bad_utf8}.clipbundle" / "items"
    for f in b_utf8.iterdir():
        f.write_bytes(b"\xff\xfe\x00\x01")
    with pytest.raises(UnicodeDecodeError):
        mod._octoclip_read_bundle(oc_dir, cid_bad_utf8)
    assert mod.main(["get", "--source", "octoclip", "--id", cid_bad_utf8]) == 4
    assert capsys.readouterr().out == ""

    # Duplicate key in info.clipsummary
    b_json = oc_dir / "assets" / "clips" / f"{cid_bad_json}.clipbundle" / "info.clipsummary"
    b_json.write_text('{"id":"x","id":"y","content":{"items":[]}}', encoding="utf-8")
    with pytest.raises(ValueError, match="dup_key"):
        mod._octoclip_read_bundle(oc_dir, cid_bad_json)
    assert mod.main(["get", "--source", "octoclip", "--id", cid_bad_json]) == 4

    # Symlinked .clipdata must fail immediately and never fall through to .txt
    b_sym_items = oc_dir / "assets" / "clips" / f"{cid_sym_item}.clipbundle" / "items"
    orig_item = next(b_sym_items.iterdir())
    outside = tmp_path / "outside.txt"
    outside.write_text("outside secret", encoding="utf-8")
    txt_fallback = orig_item.with_suffix(".txt")
    txt_fallback.write_text("fallback text", encoding="utf-8")
    orig_item.unlink()
    orig_item.symlink_to(outside)
    with pytest.raises(ValueError, match="symlink"):
        mod._octoclip_read_bundle(oc_dir, cid_sym_item)

    # Symlinked bundle directory
    b_sym_dir = oc_dir / "assets" / "clips" / f"{cid_sym_bundle}.clipbundle"
    real_bundle = tmp_path / "external.clipbundle"
    b_sym_dir.rename(real_bundle)
    b_sym_dir.symlink_to(real_bundle, target_is_directory=True)
    with pytest.raises(ValueError, match="symlink"):
        mod._octoclip_read_bundle(oc_dir, cid_sym_bundle)

    # Malformed content.items type
    b_shape = oc_dir / "assets" / "clips" / f"{cid_bad_shape}.clipbundle" / "info.clipsummary"
    b_shape.write_text('{"content":{"items":"not-a-list"}}', encoding="utf-8")
    with pytest.raises(ValueError, match="must be a list"):
        mod._octoclip_read_bundle(oc_dir, cid_bad_shape)

    # Malformed non-object root
    b_shape.write_text('["not-an-object"]', encoding="utf-8")
    with pytest.raises(ValueError, match="JSON object"):
        mod._octoclip_read_bundle(oc_dir, cid_bad_shape)


def test_write_atomic_0600_private_dirs_and_cleanup(tmp_path, monkeypatch):
    import os

    nested = tmp_path / "priv_a" / "priv_b" / "out.bin"
    payload = b"exact utf-8 \xc3\xa9\n"
    mod._write_atomic_0600(nested, payload, force=False)
    assert nested.read_bytes() == payload
    assert stat.S_IMODE(nested.stat().st_mode) == 0o600
    assert stat.S_IMODE((tmp_path / "priv_a").stat().st_mode) == 0o700
    assert stat.S_IMODE((tmp_path / "priv_a" / "priv_b").stat().st_mode) == 0o700

    # Existing regular file refused without force
    with pytest.raises(ValueError, match="--force"):
        mod._write_atomic_0600(nested, b"overwrite", force=False)
    assert nested.read_bytes() == payload

    # Directory and FIFO targets refused even with force
    d = tmp_path / "dir_target"
    d.mkdir()
    with pytest.raises(ValueError, match="non-regular"):
        mod._write_atomic_0600(d, b"x", force=True)

    fifo = tmp_path / "fifo_target"
    os.mkfifo(fifo)
    with pytest.raises(ValueError, match="non-regular"):
        mod._write_atomic_0600(fifo, b"x", force=True)

    # Invalid paths rejected
    with pytest.raises(ValueError, match="invalid"):
        mod._write_atomic_0600(Path("bad\x1b[31mpath"), b"x")

    # Temp file cleaned up on replace failure
    fail_dir = tmp_path / "cleanup_dir"
    fail_dir.mkdir()
    fail_target = fail_dir / "item.txt"

    def _boom(*_args, **_kwargs):
        raise OSError("simulated replace failure")

    monkeypatch.setattr(mod.os, "link", _boom)
    with pytest.raises(OSError, match="simulated replace failure"):
        mod._write_atomic_0600(fail_target, b"temp-data", force=False)
    assert list(fail_dir.iterdir()) == []


def test_copyclip_id_like_escaping_and_since_minutes_bounds(tmp_path, monkeypatch, capsys):
    db = _make_copyclip_db(
        tmp_path / "cc.sqlite",
        [
            (1, 1795970000.0, "App_One", "text", "note one"),
            (2, 1795970100.0, "AppXOne", "text", "note two"),
            (3, 1795970200.0, "100%", "text", "note three"),
        ],
    )
    monkeypatch.setenv("COPYCLIP_DB_PATH", str(db))
    monkeypatch.setenv("OCTOCLIP_APP_SUPPORT_DIR", str(tmp_path / "no-oc"))

    # Wildcard `_` and `%` must match literally
    assert mod.main(["list", "--source", "copyclip", "--app", "App_One"]) == 0
    items = json.loads(capsys.readouterr().out)["items"]
    assert [i["id"] for i in items] == ["1"]

    assert mod.main(["list", "--source", "copyclip", "--app", "%"]) == 0
    items2 = json.loads(capsys.readouterr().out)["items"]
    assert [i["id"] for i in items2] == ["3"]

    # Reject non-canonical IDs
    for bad_id in ("0", "-1", "+1", " 1 ", "1_0", "\u0661", "1;DROP"):
        assert mod.main(["get", "--source", "copyclip", "--id", bad_id]) == 2
        capsys.readouterr()

    # Reject non-finite or non-positive --since-minutes
    for bad_min in ("nan", "inf", "-inf", "0", "-5"):
        assert mod.main(["list", "--source", "copyclip", f"--since-minutes={bad_min}"]) == 2
        capsys.readouterr()

    # Reject trailing slash in --to-file
    assert mod.main(["restore", "--source", "copyclip", "--id", "1", "--to-file", str(tmp_path) + "/"]) == 2
    assert "invalid --to-file" in capsys.readouterr().err


# ---------------------------------------------------------------- JSON pre-parse gate


def test_parse_json_strict_bounds_and_dup_key():
    assert mod._parse_json_strict(b'{"a": [1, true, null, "hi\\u0021"]}') == {"a": [1, True, None, "hi!"]}

    # Size limit
    with pytest.raises(ValueError, match="byte limit"):
        mod._parse_json_strict('{"a":"' + "x" * 100 + '"}', max_bytes=32)

    # Depth limit (iterative: 10,000 nested brackets never causes RecursionError)
    assert mod._parse_json_strict("[" * 32 + "]" * 32)
    with pytest.raises(ValueError, match="depth limit"):
        mod._parse_json_strict("[" * 33 + "]" * 33)
    with pytest.raises(ValueError, match="depth limit"):
        mod._parse_json_strict("[" * 10_000 + "]" * 10_000)

    # Node limit
    with pytest.raises(ValueError, match="node limit"):
        mod._parse_json_strict("[" + ",".join(["1"] * 50) + "]", max_nodes=20)

    # Huge numeric scalar
    with pytest.raises(ValueError, match="scalar"):
        mod._parse_json_strict("[" + "9" * (mod.MAX_JSON_SCALAR_CHARS + 1) + "]")

    # Duplicate keys: top-level, nested, and unicode-escaped
    for dup in (
        '{"a": 1, "a": 2}',
        '{"outer": {"k": 1, "k": 2}}',
        '{"a": 1, "\\u0061": 2}',
    ):
        with pytest.raises(ValueError, match="dup_key"):
            mod._parse_json_strict(dup)

    # Non-standard constants
    for bad in ("NaN", "Infinity", "-Infinity", '{"x": NaN}'):
        with pytest.raises(ValueError, match="constant"):
            mod._parse_json_strict(bad)

    # Strict UTF-8, lone surrogates, and malformed syntax
    with pytest.raises(UnicodeDecodeError):
        mod._parse_json_strict(b'{"a":"\xff"}')
    with pytest.raises(UnicodeEncodeError):
        mod._parse_json_strict('{"a":"\ud800"}')
    for esc_surr in (
        b'{"a":"\\uD800"}',
        '{"a":"\\uDFFF"}',
        b'{"\\uD800":1}',
        b'["\\uDC00"]',
        b'"\\uD83D"',
    ):
        with pytest.raises(ValueError, match="surrogate"):
            mod._parse_json_strict(esc_surr)
    assert mod._parse_json_strict(b'{"a":"\\uD83D\\uDE00"}') == {"a": "\U0001f600"}
    for bad in ("", "   ", "{]", "[1", '"unterm', "[1,2"):
        with pytest.raises(ValueError):
            mod._parse_json_strict(bad)
    with pytest.raises(ValueError, match="bytes or str"):
        mod._parse_json_strict(123)


# ---------------------------------------------------------------- Subprocess & HOME hardening


class _StrSub(str):
    pass


@pytest.mark.parametrize(
    "bad_home",
    [
        "",
        "relative/path",
        "/tmp/bad\x00home",
        "/tmp/bad\x1b[31mhome",
        "/tmp/bad\u200bhome",
        "/tmp/bad\ud800home",
        "/tmp/bad\u2028home",
        "/tmp/bad\u2029home",
        "/tmp/bad\nhome",
        _StrSub("/tmp/subclass-home"),
        None,
    ],
)
def test_home_control_chars_rejected(isolated_stores, monkeypatch, capsys, bad_home):
    import os

    if bad_home is None or type(bad_home) is not str or "\x00" in bad_home or "\ud800" in bad_home:
        monkeypatch.setattr(mod.os, "environ", {**os.environ, "HOME": bad_home})
    else:
        monkeypatch.setenv("HOME", bad_home)
    with pytest.raises(ValueError, match="HOME"):
        mod._validated_home()
    with pytest.raises(ValueError, match="HOME"):
        mod._build_subprocess_env()
    rc = mod.main(["restore", "--source", "copyclip", "--id", "1", "--to-clipboard"])
    assert rc == 2
    err = capsys.readouterr().err
    assert "HOME" in err
    assert "\x1b" not in err
    assert "\n" not in err.strip()
    assert "\u2028" not in err


def test_clip_argv_and_env_allowlist(tmp_path, monkeypatch):
    # Relative path rejected
    monkeypatch.setenv("CLIPBOARD_HISTORY_CLIP_BIN", "./relative-clip")
    with pytest.raises(ValueError, match="invalid"):
        mod._clip_argv()

    # Control char in env rejected (even trailing newline)
    exe = tmp_path / "ok-clip"
    exe.write_text("#!/bin/sh\ncat >/dev/null\n", encoding="utf-8")
    exe.chmod(0o755)
    monkeypatch.setenv("CLIPBOARD_HISTORY_CLIP_BIN", str(exe) + "\n")
    with pytest.raises(ValueError, match="CLIPBOARD_HISTORY_CLIP_BIN"):
        mod._clip_argv()

    # Non-executable file rejected
    noexec = tmp_path / "noexec"
    noexec.write_text("hi", encoding="utf-8")
    noexec.chmod(0o644)
    monkeypatch.setenv("CLIPBOARD_HISTORY_CLIP_BIN", str(noexec))
    with pytest.raises(ValueError, match="executable"):
        mod._clip_argv()

    # Valid executable accepted
    monkeypatch.setenv("CLIPBOARD_HISTORY_CLIP_BIN", str(exe))
    assert mod._clip_argv() == [str(exe)]

    # Env allowlist strips loader/shell injection variables
    monkeypatch.setenv("LD_PRELOAD", "/evil.so")
    monkeypatch.setenv("DYLD_INSERT_LIBRARIES", "/evil.dylib")
    monkeypatch.setenv("BASH_ENV", "/evil.sh")
    monkeypatch.setenv("IFS", ":")
    monkeypatch.setenv("PYTHONPATH", "/evil")
    env = mod._build_subprocess_env()
    assert env["LC_CTYPE"] == "UTF-8"
    for bad_var in ("LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "BASH_ENV", "IFS", "PYTHONPATH"):
        assert bad_var not in env


def test_subprocess_timeout_output_limit_nonzero_and_broken_pipe(isolated_stores, tmp_path, monkeypatch, capsys):
    # Timeout child
    slow = tmp_path / "slow.py"
    slow.write_text("#!/usr/bin/env python3\nimport time\ntime.sleep(5)\n", encoding="utf-8")
    slow.chmod(0o755)
    with pytest.raises(mod.subprocess.TimeoutExpired) as exc_to:
        mod._run_bounded_subprocess(
            [str(slow)], input_bytes=b"secret-payload", env=mod._build_subprocess_env(), timeout=0.15
        )
    assert not exc_to.value.output
    assert not exc_to.value.stderr

    # Overly noisy child killed cleanly when output exceeds max_output_bytes
    noisy = tmp_path / "noisy.py"
    noisy.write_text("#!/usr/bin/env python3\nimport sys\nsys.stdout.buffer.write(b'x' * 200000)\n", encoding="utf-8")
    noisy.chmod(0o755)
    with pytest.raises(ValueError, match="output exceeded limit"):
        mod._run_bounded_subprocess(
            [str(noisy)],
            input_bytes=b"",
            env=mod._build_subprocess_env(),
            timeout=5.0,
            max_output_bytes=1024,
        )

    # Non-zero exit code reported without echoing child stdout/stderr
    failer = tmp_path / "failer.py"
    failer.write_text(
        "#!/usr/bin/env python3\nimport sys\ndata = sys.stdin.read()\nsys.stderr.write(data)\nsys.exit(7)\n",
        encoding="utf-8",
    )
    failer.chmod(0o755)
    monkeypatch.setenv("CLIPBOARD_HISTORY_CLIP_BIN", str(failer))
    rc = mod.main(["restore", "--source", "copyclip", "--id", "2", "--to-clipboard"])
    assert rc == 2
    cap = capsys.readouterr()
    assert "exited 7" in cap.err
    assert cap.out == ""
    assert _join("gh", "p_1234567890") not in cap.err

    # Child exits immediately without reading stdin (broken pipe handling)
    early = tmp_path / "early.py"
    early.write_text("#!/usr/bin/env python3\nimport sys\nsys.exit(0)\n", encoding="utf-8")
    early.chmod(0o755)
    rc_e, out_e, err_e = mod._run_bounded_subprocess(
        [str(early)], input_bytes=b"a" * 200_000, env=mod._build_subprocess_env(), timeout=5.0
    )
    assert rc_e == 0
    assert out_e == b""
    assert err_e == b""

    # CLI timeout handling
    monkeypatch.setattr(mod, "CLIP_SUBPROCESS_TIMEOUT", 0.15)
    monkeypatch.setenv("CLIPBOARD_HISTORY_CLIP_BIN", str(slow))
    assert mod.main(["restore", "--source", "copyclip", "--id", "1", "--to-clipboard"]) == 2
    assert "timed out" in capsys.readouterr().err

    # Invalid argv/bounds rejected
    with pytest.raises(ValueError):
        mod._run_bounded_subprocess([], input_bytes=b"", env={})
    with pytest.raises(ValueError):
        mod._run_bounded_subprocess(["relative"], input_bytes=b"", env={})
    with pytest.raises(ValueError):
        mod._run_bounded_subprocess([str(early)], input_bytes=b"", env={}, timeout=float("nan"))


# ---------------------------------------------------------------- Day-1 sanitizer vectors


def _build_sanitizer_vectors() -> list[tuple[str, str, str]]:
    """Return (case_name, raw_input, forbidden_secret) constructed dynamically."""
    s = "S3cr3tVal" + "98765XYZ"
    s2 = "OtherSec" + "43210ABC"
    tok_gh = _join("gh", "p_", "AbCdEfGhIjKlMnOpQrSt12")
    tok_ghp = _join("github_", "pat_", "11ABCDEFG0123456789xyz")
    tok_gl = _join("gl", "pat-", "AbCdEfGhIjKlMnOp1234")
    tok_sk = _join("s", "k-", "AbCdEfGhIjKlMnOp1234")
    tok_st = _join("s", "k_live_", "51AbCdEf12345678")
    tok_wh = _join("wh", "sec_", "AbCdEfGhIjKlMnOp12")
    tok_gc = _join("GOC", "SPX-", "AbCdEfGhIjKlMnOp12")
    tok_hf = _join("h", "f_", "abcdefgh", "ijklmnop", "123456")
    tok_np = _join("np", "m_", "abcdefgh", "ijklmnop", "123456")
    tok_py = _join("py", "pi-", "abcdefgh", "ijklmnop", "123456")
    tok_sl = _join("xo", "xb-", "12345678", "90-abcdef")
    tok_sg = _join("SG", ".abcdef", "ghijkl", ".mnopqr", "stuvwx")
    tok_sb = _join("sb", "p_", "abcdefgh", "ijklmnop", "123456")
    tok_do = _join("dop_", "v1_", "abcdefgh", "ijklmnop", "123456")
    tok_li = _join("lin_", "ap", "i_", "abcdefgh", "ijklmnop", "123456")
    tok_sh = _join("shp", "at_", "abcdefgh", "ijklmnop", "123456")
    tok_aws = _join("AK", "IA", "01234567", "89ABCDEF")
    tok_aws2 = _join("AS", "IA", "01234567", "89ABCDEF")
    tok_gcp = _join("AI", "za", "01234567", "89abcdef", "GHIJKLMN", "OPQRSTUV")
    tok_jwt = _join("ey", "JhbGciOi", "JIUzI1NiJ9", ".", "ey", "JzdWIi", "OiIxMjM0NTY3ODkwIn0", ".", "SflKxwRJ", "SMeKKF2QT4", "fwpMeJf36POk6y")
    pem_hdr = _join("-----BEGIN ", "RSA PRIVATE ", "KEY-----")
    pem_ftr = _join("-----END ", "RSA PRIVATE ", "KEY-----")
    pem_open = _join("-----BEGIN ", "OPENSSH PRIVATE ", "KEY-----")
    slack_wh = _join("https://hooks", ".slack.com", "/services/", "T00/B00/", s)
    aws_scheme = _join("AWS4-", "HMAC-SHA256")
    cred_lbl = _join("Cred", "ential", "=")
    sig_lbl = _join("Sign", "ature", "=")
    pw_eq = _join("pass", "word", "=")

    return [
        ("ansi_csi_split_bearer", f"Be\x1b[31marer {s}", s),
        ("ansi_osc_title", f"\x1b]0;title\x07Authorization: Bearer {s}", s),
        ("ansi_dcs_c1", f"\x1bP1$r\x1b\\\x9b32mBearer {s}", s),
        ("ctrl_zwsp_split", f"pass\u200bword={s}", s),
        ("ctrl_nul_bidi", f"to\x00ken\u202e={s}", s),
        ("ctrl_bare_cr", f"Bearer\r{s}", s),
        ("ctrl_vtab_ff", f"Bearer\x0b{s}", s),
        ("ctrl_zl_smug", f"Authorization: Bearer {s}\u2028{s2}", s2),
        ("ctrl_zp_smug", f"Authorization: Bearer {s}\u2029{s2}", s2),
        ("ctrl_nel_smug", f"Authorization: Bearer {s}\x85{s2}", s2),
        ("auth_bearer", f"Authorization: Bearer {s}", s),
        ("auth_basic", f"Authorization: Basic {s}", s),
        ("auth_digest", f'Authorization: Digest username="u", response="{s}"', s),
        ("auth_hawk", f'Authorization: Hawk id="id1", mac="{s}"', s),
        ("auth_aws4", f"Authorization: {aws_scheme} {cred_lbl}{s}, {sig_lbl}{s2}", s),
        ("auth_custom", f"Authorization: CustomScheme {s}", s),
        ("auth_proxy", f"Proxy-Authorization: Negotiate {s}", s),
        ("auth_folded", f"Authorization:\n  Bearer {s}\nHost: example.com", s),
        ("auth_quoted_val", f'Authorization: "Bearer {s}"', s),
        ("auth_quoted_json", f'{{"Authorization": "Bearer {s}", "ok": 1}}', s),
        ("auth_quoted_single", f"{{'Authorization': 'Basic {s}'}}", s),
        ("auth_json_esc", f'{{\\"Authorization\\": \\"Bearer {s}\\\\\\"{s2}\\", \\"ok\\": 1}}', s2),
        ("auth_json_esc_plain", f'{{\\"Authorization\\": \\"Bearer {s}\\", \\"ok\\": 1}}', s),
        ("standalone_bearer", f"err Bearer {s}", s),
        ("standalone_digest", f'got Digest username="u", response="{s}"', s),
        ("standalone_hawk", f'got Hawk id="i", mac="{s}"', s),
        ("hdr_cookie", f"Cookie: session={s}", s),
        ("hdr_set_cookie", f"Set-Cookie: sid={s}; HttpOnly", s),
        ("hdr_x_api_key", f"X-Api-Key: {s}", s),
        ("hdr_x_custom_secret", f"X-Custom-Secret: {s}", s),
        ("hdr_private_token", f"Private-Token: {s}", s),
        ("url_userinfo", _join("https://", "alice", ":", s, "@example.com/path"), s),
        ("url_multi_at", _join("https://", "a@", s, "@example.com/path"), s),
        ("url_empty_host_at", _join("https://", s, "@/path"), s),
        ("at_slash_bare_tok", f"{s}@/bare/path", s),
        ("at_slash_bare_pair", f"alice:{s}@/bare/path", s),
        ("at_bare_user_pass", f"alice:{s}@example.com/api", s),
        ("at_bare_pct3a", f"alice%3a{s}@example.com/api", s),
        ("at_bare_pct253a", f"alice%253a{s}@example.com/api", s),
        ("eq_dbl_slash_userinfo", _join("url=//", "alice:", s, "@example.com/cb"), s),
        ("eq_dbl_slash_at_slash", f"next=//{s}@/cb", s),
        ("eq_dbl_slash_query", f"redirect=//example.com/cb?token={s}", s),
        ("eq_dbl_slash_pct23", f"redirect=//example.com/cb%23token={s}", s),
        ("q_pct5f", f"https://example.com/a?api%5fkey={s}&ok=1", s),
        ("q_pct5f_upper", f"https://example.com/a?access%5Ftoken={s}&ok=1", s),
        ("q_pct255f", f"https://example.com/a?api%255fkey={s}&ok=1", s),
        ("q_pct5f_pct3d", f"https://example.com/a?api%5fkey%3d{s}%26ok=1", s),
        ("matrix_jsess", f"https://example.com/app;jsessionid={s}/dashboard", s),
        ("matrix_jsess_upper", f"https://example.com/app;JSESSIONID={s};x=1", s),
        ("matrix_pct3b", f"https://example.com/app%3bjsessionid%3d{s}/next", s),
        ("bare_pct23", f"https://example.com/p%23token={s}", s),
        ("bare_pct2523", f"https://example.com/p%2523api%255fkey={s}%2526ok=1", s),
        ("red_smug_auth_quote_1", f'Authorization: "Bearer {s}" {s2}', s2),
        ("red_smug_auth_quote_2", f'Authorization: "Bearer [REDACTED]" "{s}"', s),
        ("red_smug_auth_quote_3", f'Authorization: \\"Bearer {s}\\" {s2}', s2),
        ("red_smug_auth_quote_4", f'token={s}"{s2}', s2),
        ("red_smug_dbl_brack_1", f"token=[[REDACTED]]{s}", s),
        ("red_smug_dbl_brack_2", f"Authorization: Bearer [[{s}]]{s2}", s2),
        ("red_smug_dbl_brack_3", f"Bearer [[{s}]]{s2}", s2),
        ("red_smug_marker_val", f"token=<REDACTED>{s}", s),
        ("red_smug_semi", f"Authorization: Bearer {s};tail={s2}", s2),
        ("red_smug_dup_scheme", f"Authorization: Bearer Bearer {s}", s),
        ("red_smug_crlf", f"Authorization: Bearer {s}\r\nX-Api-Key: {s2}", s2),
        ("pem_rsa", f"{pem_hdr}\n{s}\n{pem_ftr}", s),
        ("pem_unterminated", f"{pem_open}\n{s}\nmore", s),
        ("pem_truncated", _join("-----BEGIN ", "PRIVATE ", "KEY ", s), s),
        ("slack_webhook", slack_wh, s),
        ("kv_pw", f"{pw_eq}{s}", s),
        ("kv_oauth_code", f"https://example.com/cb?code={s}&state=ok", s),
        ("kv_url_key", f"https://example.com/map?key={s}", s),
        ("tok_gh", tok_gh, tok_gh),
        ("tok_ghp", tok_ghp, tok_ghp),
        ("tok_gl", tok_gl, tok_gl),
        ("tok_sk", tok_sk, tok_sk),
        ("tok_st", tok_st, tok_st),
        ("tok_wh", tok_wh, tok_wh),
        ("tok_gc", tok_gc, tok_gc),
        ("tok_hf", tok_hf, tok_hf),
        ("tok_np", tok_np, tok_np),
        ("tok_py", tok_py, tok_py),
        ("tok_sl", tok_sl, tok_sl),
        ("tok_sg", tok_sg, tok_sg),
        ("tok_sb", tok_sb, tok_sb),
        ("tok_do", tok_do, tok_do),
        ("tok_li", tok_li, tok_li),
        ("tok_sh", tok_sh, tok_sh),
        ("tok_aws", tok_aws, tok_aws),
        ("tok_aws2", tok_aws2, tok_aws2),
        ("tok_gcp", tok_gcp, tok_gcp),
        ("tok_jwt", tok_jwt, tok_jwt),
        # Wave 2 regression vectors (b73 findings)
        ("slash_only_pw", _join("https://", "user:", "/", "@", s, ".example.com"), "user:/"),
        ("slash_only_pw_val", _join("https://", "user:", "/", s, "@example.com"), s),
        ("empty_user_slash_pw", _join("https://", ":/", s, "@example.com"), s),
        ("slash_in_pw", _join("https://", "user:a/", s, "@example.com/path"), s),
        ("slash_in_pw_multi", _join("https://", "user:a/b/", s, "@example.com/path"), s),
        ("slash_in_pw_pct2f", _join("https://", "user:a%2f", s, "@example.com/path"), s),
        ("enc_uri_pct1", _join("https%3A%2F%2F", "user%3A", s, "%40example.com%2Fpath"), s),
        ("enc_uri_pct1_slash", _join("https%3A%2F%2F", "user%3Aa%2F", s, "%40example.com%2Fpath"), s),
        ("enc_uri_pct2", _join("https%253A%252F%252F", "user%253A", s, "%2540example.com%252Fpath"), s),
        ("enc_uri_pct2_slash", _join("https%253A%252F%252F", "user%253Aa%252F", s, "%2540example.com%252Fpath"), s),
        ("q_code_bare", _join("co", "de=", s), s),
        ("q_oauth_code", _join("https://example.com/cb?oauth_", "code=", s), s),
        ("bare_q_enc_1_key", _join("ke", "y%3D", s), s),
        ("bare_q_enc_1_code", _join("co", "de%3D", s), s),
        ("bare_q_enc_1_sig", _join("si", "g%3D", s), s),
        ("pfx_xai", _join("xa", "i-", "AbCdEfGh", "IjKlMnOp12"), _join("xa", "i-", "AbCdEfGh", "IjKlMnOp12")),
        (
            "pfx_ya29",
            _join("ya", "29.", "a0AfB_", "ABCDEFGH", "1234567890"),
            _join("ya", "29.", "a0AfB_", "ABCDEFGH", "1234567890"),
        ),
        (
            "pfx_discord",
            _join("MTAw", "MTIzNDU2Nzg5", "MDEyMzQ1Ng.", "AbCdEf.", "GhIjKlMnOp", "QrStUvWxYz0123456"),
            _join("MTAw", "MTIzNDU2Nzg5", "MDEyMzQ1Ng.", "AbCdEf.", "GhIjKlMnOp", "QrStUvWxYz0123456"),
        ),
        ("red_smug_next_at_bracket", _join("https://[REDACTED]@", s, "@example.com"), s),
        ("red_smug_next_at_angle", _join("https://<", "REDACTED>@", s, "@example.com"), s),
        ("red_smug_next_at_bare_pair", _join("user:[REDACTED]@", s, "@example.com"), s),
        ("red_smug_next_at_bare_red", _join("[REDACTED]@", s, "@example.com"), s),
        ("red_smug_next_at_slash", _join("https://[REDACTED]/", s, "@example.com"), s),
        ("red_smug_next_at_enc1", _join("https%3A%2F%2F[REDACTED]%40", s, "%40example.com"), s),
        ("red_smug_bare_auth_bracket", f"Bearer [REDACTED] {s}", s),
        ("red_smug_bare_auth_angle", f"Bearer <REDACTED> {s}", s),
        ("red_smug_bare_auth_colon", f"Bearer: {s}", s),
        ("red_smug_bare_auth_eq", f"Bearer={s}", s),
        ("red_smug_bare_auth_semi", f"Bearer <REDACTED>;{s}", s),
        ("cli_token_flag", f"cmd --token {s} --ok 1", s),
        ("cli_api_key_flag", f"cmd --api-key {s} --ok 1", s),
        ("cli_password_flag_quoted", f'cmd --password "{s}" --ok 1', s),
        ("bearer_nl_folded", f"Bearer\n  {s}", s),
        ("auth_bearer_nl_folded", f"Authorization: Bearer\n  {s}\nHost: example.com", s),
        ("yaml_secret", f"api_key: {s}\nother: ok", s),
        ("yaml_secret_quoted", f'api_key: "{s}"\nother: ok', s),
        ("yaml_pw", f"password: {s}\nother: ok", s),
    ]


@pytest.mark.parametrize("name,raw,forbidden", _build_sanitizer_vectors())
def test_sanitize_diag_vectors(name, raw, forbidden):
    out = mod._sanitize_diag(raw, max_len=None)
    assert forbidden not in out, f"{name} leaked secret: {out!r}"
    assert "\x1b" not in out
    assert "\x00" not in out
    assert "\u2028" not in out
    assert "\u2029" not in out
    assert "\n" not in out
    assert "<REDACTED>" in out, f"{name} missing redaction marker: {out!r}"
    assert mod._sanitize_diag(out, max_len=None) == out, f"{name} not idempotent: {out!r}"


def test_sanitize_diag_preserves_benign_context_and_sanitizes_stderr(isolated_stores, capsys):
    assert mod._sanitize_diag("alice@example.com") == "alice@example.com"
    assert mod._sanitize_diag("git@github.com:org/repo") == "git@github.com:org/repo"
    assert mod._sanitize_diag("mailto:alice@example.com") == "mailto:alice@example.com"
    assert mod._sanitize_diag("https://example.com/@scope/pkg") == "https://example.com/@scope/pkg"
    assert mod._sanitize_diag("https://example.com:8080/@scope/pkg") == "https://example.com:8080/@scope/pkg"
    assert mod._sanitize_diag("https%3A%2F%2Fexample.com%2F%40scope%2Fpkg") == (
        "https%3A%2F%2Fexample.com%2F%40scope%2Fpkg"
    )
    assert mod._sanitize_diag("https://[REDACTED]@example.com") == "https://[REDACTED]@example.com"
    assert mod._sanitize_diag("exit code=2 sort key=name") == "exit code=2 sort key=name"
    assert mod._sanitize_diag("error code=ENOENT") == "error code=ENOENT"
    assert mod._sanitize_diag("Digest of report; Hawk eye") == "Digest of report; Hawk eye"
    assert mod._sanitize_diag("https://example.com/a?page=2&ok=true") == "https://example.com/a?page=2&ok=true"
    assert mod._sanitize_diag("x=//example.com/path") == "x=//example.com/path"
    assert mod._sanitize_diag("cmd --token --verbose") == "cmd --token --verbose"

    # Matrix redaction preserves trailing path; JSON redaction preserves sibling field
    s = "S3cr3tVal99"
    assert mod._sanitize_diag(f"https://example.com/app;jsessionid={s}/home") == (
        "https://example.com/app;jsessionid=<REDACTED>/home"
    )
    assert mod._sanitize_diag(f'{{"Authorization": "Bearer {s}", "ok": 1}}') == (
        '{"Authorization": "<REDACTED>", "ok": 1}'
    )
    assert mod._sanitize_diag(f'{{\\"Authorization\\": \\"Bearer {s}\\", \\"ok\\": 1}}') == (
        '{\\"Authorization\\": \\"<REDACTED>\\", \\"ok\\": 1}'
    )
    assert mod._sanitize_diag(f"api_key: {s}\nother: ok") == "api_key: <REDACTED> other: ok"
    assert mod._sanitize_diag(f"password: {s}\nother: ok") == "password: <REDACTED> other: ok"
    assert mod._sanitize_diag(f"Authorization: Bearer\n  {s}\nHost: example.com") == (
        "Authorization: <REDACTED> Host: example.com"
    )
    assert mod._sanitize_diag(f"https://user:a/{s}@example.com/path/@alice") == (
        "https://<REDACTED>@example.com/path/@alice"
    )

    # CLI stderr redacts invalid regex containing ANSI + Bearer secret
    rc = mod.main(["find", "--source", "copyclip", "--regex", f"(\x1b[31mBearer {s}"])
    assert rc == 2
    err = capsys.readouterr().err
    assert s not in err
    assert "\x1b" not in err


def test_sanitizer_and_looks_secret_50k_linear_time():
    import time

    pem_prefix = "-----BEGIN "
    cases = [
        ("token_eq_x5000", "token=" * 5000),
        ("token_eq_50k", "token=" * 8333),
        ("50k_pem_hdr_repeat", pem_prefix * 4600),
        ("50k_pem_hdr_open", pem_prefix + "RSA PRIVATE " + "KEY-----\n" + "A" * 50_000),
        ("50k_pem_hdr_alpha", pem_prefix + "A" * 50_000),
        ("50k_query_benign", "?a=1&" * 10_000),
        ("50k_query_tok", "?token=a&" * 5600),
        ("50k_auth_nl_1", "Authorization:\n" * 3500),
        ("50k_auth_nl_2", "Authorization: Bearer\n" * 2400),
        ("50k_auth_nl_3", "Bearer\n" * 7500),
        ("50k_bearer_sp_nl", "Bearer \n  " * 5000),
        ("50k_auth_red_2700", "Bearer <REDACTED> " * 2700),
        ("50k_auth_long", "Authorization: " + "a" * 50_000),
        ("https_ats", "https://" + "@" * 50_000),
        ("https_a_ats", "https://" + "a@" * 25_000),
        ("enc_https_bare_at_50k", "https%3A%2F%2F%40" * 2941),
        ("50k_slash_pw_no_at", "https://a:b/" * 4166),
        ("50k_cli_flag", "--token " * 6250),
        ("50k_a_dash", "a-" * 25_000),
        ("50k_eq", "=" * 50_000),
        ("50k_at_bare", "a@/" * 16_666),
        ("50k_ansi", "\x1b[31m" * 10_000),
        ("50k_esc_unterm", "\x1b]" * 25_000),
        ("50k_dbl_brack", "token=" + "[[" * 12_500 + "]]" * 12_500),
    ]
    for label, payload in cases:
        t0 = time.perf_counter()
        mod._sanitize_diag(payload, max_len=None)
        dt = time.perf_counter() - t0
        assert dt < 0.1, f"_sanitize_diag slow on {label}: {dt:.4f}s"

    for label, payload in cases:
        t0 = time.perf_counter()
        mod.looks_secret(payload)
        dt = time.perf_counter() - t0
        assert dt < 0.1, f"looks_secret slow on {label}: {dt:.4f}s"
