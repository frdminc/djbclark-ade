"""Unit tests for bin/ade_fleet_state.py."""
from __future__ import annotations

import json
import os
import socket
import stat
import sys
import tempfile
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "bin"))

import ade_fleet_config as fc  # noqa: E402
import ade_fleet_state as fs  # noqa: E402


def _make_config(tmp_path: Path) -> fc.FleetConfig:
    ov = tmp_path / "fleet.toml"
    ov.write_text(
        """
schema_version = 1

[fleet]
default_interactive = "bigmac"

[[fleet.host]]
name = "bigmac"
server_id = "srv_1"
os = "macos"
arch = "arm64"
interactive_candidate = true

[[fleet.host]]
name = "mac"
server_id = "srv_2"
os = "macos"
arch = "arm64"
interactive_candidate = true

[[fleet.host]]
name = "vps-hub"
server_id = "srv_3"
os = "linux"
arch = "x86_64"
interactive_candidate = false
""",
        encoding="utf-8",
    )
    os.chmod(ov, 0o600)
    return fc.load_fleet_config(root=REPO, overlay_path=ov)


def _rec(
    interactive_host: str = "bigmac",
    *,
    previous_host: str = "none",
    nats_seq: int = 1,
    hlc_ms: int = 1000,
    writer_host: str = "bigmac",
    reason: str = "test",
) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "interactive_host": interactive_host,
        "previous_host": previous_host,
        "nats_seq": nats_seq,
        "hlc_ms": hlc_ms,
        "writer_host": writer_host,
        "updated_at": "2026-12-06T14:00:00Z",
        "updated_by": "djbclark@bigmac",
        "reason": reason,
    }


def test_total_order_comparator_and_hlc():
    a = _rec(nats_seq=1, hlc_ms=100, writer_host="bigmac")
    b = _rec(nats_seq=2, hlc_ms=100, writer_host="bigmac")
    c = _rec(nats_seq=0, hlc_ms=101, writer_host="bigmac")  # offline switch with newer HLC beats online seq=2
    d = _rec(nats_seq=1, hlc_ms=100, writer_host="mac")

    assert fs.state_order_key(a) == (100, 1, "bigmac")
    assert fs.is_newer(b, a) is True
    assert fs.is_newer(a, b) is False
    assert fs.is_newer(c, b) is True
    assert fs.is_newer(d, a) is True  # lexical tie-break "mac" > "bigmac"
    assert fs.is_newer(a, a) is False
    assert fs.is_newer(a, None) is True

    assert fs.next_hlc_ms(prev_hlc_ms=5000, wall_ms=4000) == 5001
    assert fs.next_hlc_ms(prev_hlc_ms=5000, wall_ms=6000) == 6000


def test_apply_mirror_atomic_permissions_and_ordering(tmp_path: Path):
    cfg = _make_config(tmp_path)
    sdir = tmp_path / "state"

    r1 = _rec("bigmac", nats_seq=5, hlc_ms=1000, writer_host="bigmac")
    res1 = fs.apply_mirror(r1, config=cfg, state_dir=sdir)
    assert res1["applied"] is True
    assert res1["status"] == "applied"

    mpath = sdir / "interactive-host.json"
    assert stat.S_IMODE(os.lstat(sdir).st_mode) == 0o700
    assert stat.S_IMODE(os.lstat(mpath).st_mode) == 0o600
    assert fs.read_mirror(state_dir=sdir) == r1

    # Equal record is rejected without overwriting
    res_eq = fs.apply_mirror(r1, config=cfg, state_dir=sdir)
    assert res_eq["applied"] is False
    assert res_eq["status"] == "already_current"

    # Older HLC record is refused without overwriting
    older = _rec("mac", nats_seq=9, hlc_ms=999, writer_host="mac")
    res_old = fs.apply_mirror(older, config=cfg, state_dir=sdir)
    assert res_old["applied"] is False
    assert res_old["status"] == "stale"
    assert fs.read_mirror(state_dir=sdir)["interactive_host"] == "bigmac"

    # force=True overwrites older
    res_force = fs.apply_mirror(older, config=cfg, state_dir=sdir, force=True)
    assert res_force["applied"] is True
    assert fs.read_mirror(state_dir=sdir)["interactive_host"] == "mac"

    # Invalid interactive_host refused
    bad = _rec("vps-hub", nats_seq=10, hlc_ms=2000)
    with pytest.raises(fs.FleetStateError, match="interactive_candidate"):
        fs.apply_mirror(bad, config=cfg, state_dir=sdir)

    # "none" is valid
    none_rec = _rec("none", nats_seq=11, hlc_ms=2001)
    res_none = fs.apply_mirror(none_rec, config=cfg, state_dir=sdir)
    assert res_none["applied"] is True
    assert fs.read_mirror(state_dir=sdir)["interactive_host"] == "none"


def test_read_mirror_refuses_symlink_and_writable_mode(tmp_path: Path):
    sdir = tmp_path / "state"
    sdir.mkdir(mode=0o700)
    real = tmp_path / "other.json"
    real.write_text(json.dumps(_rec()), encoding="utf-8")
    os.chmod(real, 0o600)
    (sdir / "interactive-host.json").symlink_to(real)
    with pytest.raises(fs.FleetStateError, match="symlink"):
        fs.read_mirror(state_dir=sdir)

    (sdir / "interactive-host.json").unlink()
    mpath = sdir / "interactive-host.json"
    mpath.write_text(json.dumps(_rec()), encoding="utf-8")
    os.chmod(mpath, 0o644)
    assert fs.read_mirror(state_dir=sdir)["interactive_host"] == "bigmac"
    os.chmod(mpath, 0o660)
    with pytest.raises(fs.FleetStateError, match="unsafe permissions"):
        fs.read_mirror(state_dir=sdir)


def _start_fake_coord_server(sock_path: Path, handler):
    sock_path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(sock_path))
    srv.listen(5)
    stop = threading.Event()

    def loop():
        srv.settimeout(0.1)
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            with conn:
                buf = b""
                while b"\n" not in buf:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    buf += chunk
                if not buf:
                    continue
                req = json.loads(buf.split(b"\n", 1)[0].decode("utf-8"))
                resp = handler(req)
                conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))

    t = threading.Thread(target=loop, daemon=True)
    t.start()
    return srv, stop, t


def test_coord_fleet_client_socket_and_degradation():
    with tempfile.TemporaryDirectory(prefix="af-", dir="/tmp") as short_dir:
        os.chmod(short_dir, 0o700)
        sock_path = Path(short_dir) / "coord.sock"

        # Absent socket degrades cleanly
        client = fs.CoordFleetClient(sock_path=sock_path)
        rec, err = client.get_interactive_state()
        assert rec is None
        assert err == "coord_unavailable"

        stored: dict[str, Any] = {"seq": 7, "record": _rec("mac", nats_seq=7, hlc_ms=2000)}

        seen_gens: list[Any] = []

        def handler(req: dict[str, Any]) -> dict[str, Any]:
            cmd = req["command"]
            inp = req["input"]
            seen_gens.append(inp.get("generation"))
            if cmd == "fleet state get":
                return {"ok": True, "result": {"nats_seq": stored["seq"], "record": stored["record"]}}
            if cmd == "fleet state cas":
                if inp.get("expected_seq") is not None and inp["expected_seq"] != stored["seq"]:
                    return {"ok": False, "error": {"code": "CAS_CONFLICT"}}
                stored["seq"] += 1
                rec_new = dict(inp["record"], nats_seq=stored["seq"])
                stored["record"] = rec_new
                return {"ok": True, "result": {"nats_seq": stored["seq"], "record": rec_new}}
            if cmd == "fleet health list":
                return {"ok": True, "result": {"beacons": {"mac": {"host": "mac", "ts": "2026-12-06T14:00:00Z"}}}}
            return {"ok": False, "error": {"code": "INVALID_COMMAND"}}

        cfg_file = Path(short_dir) / "coord-config.json"
        cfg_file.write_text(json.dumps({"generation": "nats779_abc123"}), encoding="utf-8")
        client = fs.CoordFleetClient(sock_path=sock_path, environ={"ADE_COORD_CONFIG": str(cfg_file)})
        srv, stop, thread = _start_fake_coord_server(sock_path, handler)
        try:
            got, err = client.get_interactive_state()
            assert err is None
            assert got["interactive_host"] == "mac"
            assert got["nats_seq"] == 7
            assert seen_gens[-1] == "nats779_abc123"

            cand = _rec("bigmac", previous_host="mac", nats_seq=0, hlc_ms=2001)
            updated, err = client.cas_interactive_state(cand, expected_seq=7)
            assert err is None
            assert updated["nats_seq"] == 8

            with pytest.raises(fs.FleetStateConflictError):
                client.cas_interactive_state(cand, expected_seq=7)

            beacons, err = client.list_beacons()
            assert err is None
            assert "mac" in beacons
        finally:
            stop.set()
            srv.close()
            thread.join(timeout=2)


def test_validate_beacon_bounds():
    now = datetime(2026, 12, 6, 14, 0, 0, tzinfo=timezone.utc)

    def b_at(delta_s: float) -> dict[str, Any]:
        ts = (now - timedelta(seconds=delta_s)).strftime("%Y-%m-%dT%H:%M:%SZ")
        return {"host": "bigmac", "ts": ts}

    assert fs.validate_beacon(b_at(0), now) == (True, "ok")
    assert fs.validate_beacon(b_at(90), now) == (True, "ok")
    assert fs.validate_beacon(b_at(-10), now) == (True, "ok")
    assert fs.validate_beacon(b_at(91), now) == (False, "stale_beacon")
    assert fs.validate_beacon(b_at(-11), now) == (False, "clock_skew")
    assert fs.validate_beacon({}, now) == (False, "missing_ts")
    assert fs.validate_beacon({"ts": "2026-12-06T14:00:00"}, now) == (False, "invalid_ts")
    assert fs.validate_beacon("bad", now) == (False, "invalid_beacon")


def test_safe_home_and_expand_user_path_guards(tmp_path: Path):
    bad_homes = [
        "",
        "   ",
        f" {tmp_path}",
        f"{tmp_path} ",
        "relative/home",
        f"{tmp_path}/\x00bad",
        f"{tmp_path}/\nbad",
        f"{tmp_path}/\u202ebad",
        f"{tmp_path}/\ud800bad",
        f"{tmp_path}/\u2028bad",
        f"{tmp_path}/\u2029bad",
    ]
    with pytest.raises(fs.FleetStateError, match="HOME is unset"):
        fs.default_state_dir(environ={})
    with pytest.raises(fs.FleetStateError, match="HOME is unset"):
        fs.default_lw_state_dir(environ={})
    with pytest.raises(fs.FleetStateError, match="HOME is unset"):
        fs.resolve_coord_sock(environ={})
    with pytest.raises(fs.FleetStateError, match="HOME is unset"):
        fs._resolve_coord_generation(environ={})

    for bad in bad_homes:
        env = {"HOME": bad}
        with pytest.raises(fs.FleetStateError):
            fs.default_state_dir(environ=env)
        with pytest.raises(fs.FleetStateError):
            fs.default_lw_state_dir(environ=env)
        with pytest.raises(fs.FleetStateError):
            fs.resolve_coord_sock(environ=env)
        with pytest.raises(fs.FleetStateError):
            fs._resolve_coord_generation(environ=env)

    base_env = {"HOME": str(tmp_path)}
    bad_overrides = ["~other/dir", "~//dir", "~/", "rel/dir", f" {tmp_path}", f"{tmp_path} ", f"{tmp_path}/\x00"]
    for bad in bad_overrides:
        with pytest.raises(fs.FleetStateError):
            fs.default_state_dir(environ={**base_env, "ADE_FLEET_STATE_DIR": bad})
        with pytest.raises(fs.FleetStateError):
            fs.default_lw_state_dir(environ={**base_env, "LW_STATE_DIR": bad})
        with pytest.raises(fs.FleetStateError):
            fs.resolve_coord_sock(environ={**base_env, "ADE_FLEET_COORD_SOCK": bad})

    assert fs.default_state_dir(home=tmp_path, environ={}) == tmp_path / ".local" / "state" / "djbclark-ade" / "fleet"
    assert fs.default_lw_state_dir(home=tmp_path, environ={}) == tmp_path / ".local" / "state" / "load-watch"
    assert fs.default_state_dir(environ={**base_env, "ADE_FLEET_STATE_DIR": "~/custom"}) == tmp_path / "custom"
    assert fs.default_lw_state_dir(home=tmp_path, environ={"LW_STATE_DIR": "~/lw"}) == tmp_path / "lw"


def test_loads_strict_json_guards(monkeypatch: pytest.MonkeyPatch):
    assert fs._loads_strict_json(b'{"a": "\\ud83d\\ude00"}', max_bytes=128) == {"a": "\U0001f600"}
    assert fs._loads_strict_json(b'{"ok": true, "s": "' + b"[" * 100 + b'"}', max_bytes=256) == {
        "ok": True,
        "s": "[" * 100,
    }
    assert fs._loads_strict_json(b'{"ok": true}', max_bytes=12) == {"ok": True}
    with pytest.raises(fs.FleetStateError, match="exceeds maximum size"):
        fs._loads_strict_json(b'{"ok": true}', max_bytes=11)
    for bad_max in (True, False, 0, -5):
        with pytest.raises(fs.FleetStateError, match="max_bytes"):
            fs._loads_strict_json(b"{}", max_bytes=bad_max)
    for bad_raw in (
        b'{"a": 1, "a": 2}',
        b'{"a": 1, "\\u0061": 2}',
        b'{"n": NaN}',
        b'{"n": Infinity}',
        b'{"n": -Infinity}',
        b'{"n": 1e999}',
        b'{"n": -1e999}',
        b'"\\ud800"',
        b'{"k": "\\udc00"}',
        b'{"\\ud800": 1}',
        b'["\\udfff"]',
        b"[" * 2000 + b"]" * 2000,
        b"\xff\xfe",
    ):
        with pytest.raises(fs.FleetStateError):
            fs._loads_strict_json(bad_raw, max_bytes=32768)

    def raise_recursion(*_args, **_kwargs):
        raise RecursionError("simulated deep recursion")

    monkeypatch.setattr(json, "loads", raise_recursion)
    with pytest.raises(fs.FleetStateError, match="invalid JSON"):
        fs._loads_strict_json(b"{}", max_bytes=128)


def test_read_private_json_and_coord_discovery_guards(tmp_path: Path):
    real_dir = tmp_path / "real"
    real_dir.mkdir(mode=0o700)
    sym_dir = tmp_path / "symdir"
    sym_dir.symlink_to(real_dir)
    real_file = real_dir / "cfg.json"
    real_file.write_text(json.dumps({"state_dir": str(real_dir), "generation": "gen_ok"}), encoding="utf-8")
    os.chmod(real_file, 0o600)

    # Symlink ancestor rejected
    with pytest.raises(fs.FleetStateError, match="symlink"):
        fs._read_private_json(sym_dir / "cfg.json", max_bytes=4096)

    # FIFO rejected without blocking
    fifo = real_dir / "pipe.json"
    os.mkfifo(fifo)
    with pytest.raises(fs.FleetStateError, match="regular file"):
        fs._read_private_json(fifo, max_bytes=4096)

    # Non-object JSON rejected
    arr = real_dir / "arr.json"
    arr.write_text("[]", encoding="utf-8")
    os.chmod(arr, 0o600)
    with pytest.raises(fs.FleetStateError, match="JSON object"):
        fs._read_private_json(arr, max_bytes=4096)

    # Valid marker -> cfg_path resolves state_dir and generation
    marker = real_dir / "enrollment.json"
    marker.write_text(json.dumps({"config": str(real_file)}), encoding="utf-8")
    os.chmod(marker, 0o600)
    env = {"HOME": str(tmp_path), "ADE_COORD_ENROLLMENT_MARKER": str(marker)}
    assert fs.resolve_coord_sock(environ=env) == real_dir / "coord.sock"
    assert fs._resolve_coord_generation(environ=env) == "gen_ok"

    # Symlinked marker / cfg_path and unsafe generation degrade to None
    sym_cfg = real_dir / "sym-cfg.json"
    sym_cfg.symlink_to(real_file)
    assert fs.resolve_coord_sock(environ={"HOME": str(tmp_path), "ADE_COORD_CONFIG": str(sym_cfg)}) is None
    assert fs._resolve_coord_generation(environ={"HOME": str(tmp_path), "ADE_COORD_CONFIG": str(sym_cfg)}) is None

    bad_gen = real_dir / "bad-gen.json"
    bad_gen.write_text(json.dumps({"generation": "bad\ngen"}), encoding="utf-8")
    os.chmod(bad_gen, 0o600)
    assert fs._resolve_coord_generation(environ={"HOME": str(tmp_path), "ADE_COORD_CONFIG": str(bad_gen)}) is None

    dup_cfg = real_dir / "dup-cfg.json"
    dup_cfg.write_text('{"state_dir": "' + str(real_dir) + '", "state_dir": "' + str(real_dir) + '"}', encoding="utf-8")
    os.chmod(dup_cfg, 0o600)
    assert fs.resolve_coord_sock(environ={"HOME": str(tmp_path), "ADE_COORD_CONFIG": str(dup_cfg)}) is None


def test_atomic_write_json_symlink_ancestors_and_cleanup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    real_dir = tmp_path / "real"
    real_dir.mkdir(mode=0o700)
    sym_dir = tmp_path / "sym"
    sym_dir.symlink_to(real_dir)

    # Must refuse symlinked ancestor BEFORE mkdir
    nested_under_sym = sym_dir / "new-subdir" / "state.json"
    with pytest.raises(fs.FleetStateError, match="symlink"):
        fs._atomic_write_json(nested_under_sym, {"ok": True})
    assert not (real_dir / "new-subdir").exists()

    # Non-finite JSON and lone surrogate refused without leaving temp files
    target = real_dir / "state.json"
    for bad_data in ({"x": float("nan")}, {"x": float("inf")}, {"x": "\ud800"}):
        with pytest.raises(fs.FleetStateError):
            fs._atomic_write_json(target, bad_data)
    assert list(real_dir.iterdir()) == []

    # Failed os.replace cleans up temp file via dir_fd
    def fail_replace(*_args, **_kwargs):
        raise OSError("simulated replace failure")

    monkeypatch.setattr(os, "replace", fail_replace)
    with pytest.raises(OSError, match="simulated replace failure"):
        fs._atomic_write_json(target, {"ok": True})
    assert list(real_dir.iterdir()) == []
    monkeypatch.undo()

    # Valid write preserves 0600 without post-replace os.chmod
    chmod_calls: list[Any] = []
    real_chmod = os.chmod

    def track_chmod(p, mode, *args, **kwargs):
        chmod_calls.append(p)
        return real_chmod(p, mode, *args, **kwargs)

    monkeypatch.setattr(os, "chmod", track_chmod)
    fs._atomic_write_json(target, {"ok": True})
    assert chmod_calls == []
    assert stat.S_IMODE(os.lstat(target).st_mode) == 0o600
    assert json.loads(target.read_text(encoding="utf-8")) == {"ok": True}


def test_state_lock_guards(tmp_path: Path):
    real_dir = tmp_path / "state"
    real_dir.mkdir(mode=0o700)
    sym_dir = tmp_path / "sym"
    sym_dir.symlink_to(real_dir)

    with pytest.raises(fs.FleetStateError, match="symlink"):
        with fs._state_lock(sym_dir):
            pass

    lock_path = real_dir / ".interactive-host.lock"
    other = tmp_path / "other"
    other.write_text("", encoding="utf-8")
    lock_path.symlink_to(other)
    with pytest.raises(fs.FleetStateError, match="symlink"):
        with fs._state_lock(real_dir):
            pass
    lock_path.unlink()

    os.mkfifo(lock_path)
    with pytest.raises(fs.FleetStateError, match="regular file"):
        with fs._state_lock(real_dir):
            pass
    lock_path.unlink()

    with pytest.raises(RuntimeError, match="boom"):
        with fs._state_lock(real_dir):
            assert stat.S_IMODE(os.lstat(lock_path).st_mode) == 0o600
            raise RuntimeError("boom")

    with fs._state_lock(real_dir):
        pass


def test_coord_fleet_client_hardening():
    for bad_timeout in (True, False, 0, 0.0, -1.0, float("nan"), float("inf"), 86_400.1, 10**400, "5"):
        with pytest.raises(fs.FleetStateError, match="timeout_s"):
            fs.CoordFleetClient(timeout_s=bad_timeout)

    with tempfile.TemporaryDirectory(prefix="af-") as short_dir:
        base = Path(short_dir)
        real_dir = base / "real"
        real_dir.mkdir(mode=0o700)
        sym_dir = base / "sym"
        sym_dir.symlink_to(real_dir)
        sock_path = real_dir / "coord.sock"

        # Symlinked ancestor on sock_path.parent rejected
        sym_client = fs.CoordFleetClient(sock_path=sym_dir / "coord.sock")
        assert sym_client._call("daemon stats", {}) == (None, "coord_socket_untrusted")

        raw_replies: list[bytes] = [
            b'{"ok": true, "ok": false, "result": {}}\n',
            b'{"ok": true, "result": NaN}\n',
            b'{"ok": true, "result": 1e999}\n',
            b'{"ok": true, "result": "\\ud800"}\n',
            b'{"ok": 1, "result": {}}\n',
            b'{"ok": false, "error": "not-a-dict"}\n',
            b'{"ok": false, "error": {"code": "BAD\\u001b\\u202e\\u2028\\u2029' + b"Z" * 100 + b'"}}\n',
            b"[" * 10000 + b"]" * 10000 + b"\n",
            b'{"ok": true, "result": {}}\nextra',
        ]
        idx = 0
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(sock_path))
        srv.listen(16)
        stop = threading.Event()

        def serve():
            nonlocal idx
            srv.settimeout(0.1)
            while not stop.is_set():
                try:
                    conn, _ = srv.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                with conn:
                    conn.recv(65536)
                    if idx < len(raw_replies):
                        conn.sendall(raw_replies[idx])
                        idx += 1

        t = threading.Thread(target=serve, daemon=True)
        t.start()
        try:
            client = fs.CoordFleetClient(sock_path=sock_path, environ={"ADE_COORD_CONFIG": str(base / "none.json")})
            for _ in range(5):
                assert client._call("daemon stats", {}) == (None, "coord_bad_response")
            assert client._call("daemon stats", {}) == (None, "coord_error:UNKNOWN")
            res, err = client._call("daemon stats", {})
            assert res is None
            assert err == "coord_error:" + ("BAD" + "Z" * 61)
            assert client._call("daemon stats", {}) == (None, "coord_bad_response")
            assert client._call("daemon stats", {}) == (None, "coord_bad_response")
        finally:
            stop.set()
            srv.close()
            t.join(timeout=2)


def test_validators_and_cached_beacons_hardening(tmp_path: Path):
    now = datetime(2026, 12, 6, 14, 0, 0, tzinfo=timezone.utc)

    # parse_utc_ts
    for bad_ts in ("2026-12-06T14:00:00Z\n", "2026-12-06T14:00:00Z\u202e", "0001-01-01T00:00:00+23:59", "9999-12-31T23:59:59-23:59"):
        with pytest.raises(ValueError):
            fs.parse_utc_ts(bad_ts)

    # next_hlc_ms
    for bad_wall in (True, False, 1.5, "100", -1):
        with pytest.raises(fs.FleetStateError):
            fs.next_hlc_ms(0, wall_ms=bad_wall)
    with pytest.raises(fs.FleetStateError):
        fs.next_hlc_ms(prev_hlc_ms=True)
    assert fs.next_hlc_ms(prev_hlc_ms=10**400, wall_ms=100) == 10**400 + 1

    # validate_state_record
    for patch in (
        {"schema_version": 1.0},
        {"schema_version": True},
        {"nats_seq": True},
        {"hlc_ms": False},
        {"previous_host": "bad\u202ehost"},
        {"updated_by": "bad\ud800user"},
        {"reason": "bad\x00reason"},
    ):
        with pytest.raises(fs.FleetStateError):
            fs.validate_state_record(dict(_rec(), **patch))
    assert fs.validate_state_record(dict(_rec(), nats_seq=10**400))["nats_seq"] == 10**400

    # validate_beacon & beacon_age_seconds
    valid_b = {"host": "bigmac", "ts": "2026-12-06T14:00:00Z"}
    for bad_param in (True, False, -1.0, float("nan"), float("inf"), 10**400):
        with pytest.raises(fs.FleetStateError):
            fs.validate_beacon(valid_b, now, stale_s=bad_param)
        with pytest.raises(fs.FleetStateError):
            fs.validate_beacon(valid_b, now, skew_s=bad_param)
    assert fs.validate_beacon({"host": "bad\x00", "ts": "2026-12-06T14:00:00Z"}, now) == (False, "invalid_beacon")
    assert fs.validate_beacon({"ts": "9999-12-31T23:59:59-23:59"}, now) == (False, "invalid_ts")
    assert fs.beacon_age_seconds({"ts": "9999-12-31T23:59:59-23:59"}, now) is None
    assert fs.beacon_age_seconds({"host": "bad\u202e", "ts": "2026-12-06T14:00:00Z"}, now) is None

    # build_lease_record & lease_counts_against_host
    for bad_kw in (
        {"now_ms": True},
        {"created_at_ms": False},
        {"spawned_at_ms": True},
        {"ttl_ms": True},
        {"phase": []},
        {"slice_name": "s\nname"},
        {"agent_id": "a\u202eid"},
        {"agent_id": " padded "},
        {"admit_reservation_id": "r\x001"},
        {"admit_reservation_id": " r1 "},
    ):
        kw = dict(lease_id="ls-1", host="vps-hub", caller_host="bigmac", slice_name="s1", phase="launching")
        kw.update(bad_kw)
        with pytest.raises(fs.FleetStateError):
            fs.build_lease_record(**kw)

    assert fs.lease_counts_against_host({"phase": "launching", "expires_at_ms": True}, None, 1000) is False
    assert fs.lease_counts_against_host({"phase": "launching", "expires_at_ms": float("inf")}, None, 1000) is False
    assert fs.lease_counts_against_host({"phase": "launching", "expires_at_ms": float("nan")}, None, 1000) is False
    assert fs.lease_counts_against_host({"phase": "launching", "expires_at_ms": 10**400}, None, 1000) is True
    assert fs.lease_counts_against_host({"phase": [], "expires_at_ms": 5000}, None, 1000) is False
    assert fs.lease_counts_against_host({"phase": "launching", "host": "bad\n", "expires_at_ms": 5000}, None, 1000) is False
    spawned = fs.build_lease_record(
        lease_id="ls-2", host="vps-hub", caller_host="bigmac", slice_name="s2", phase="spawned", now_ms=1000, spawned_at_ms=1000
    )
    assert fs.lease_counts_against_host(spawned, {"agent_census_ts_ms": float("inf")}, 1000) is True
    assert fs.lease_counts_against_host(spawned, {"agent_census_ts_ms": True}, 1000) is True
    with pytest.raises(fs.FleetStateError):
        fs.lease_counts_against_host(spawned, None, now_ms=True)
    with pytest.raises(fs.FleetStateError):
        fs.lease_counts_against_host(spawned, None, 1000, skew_ms=True)

    # read_cached_beacons
    sdir = tmp_path / "cache"
    bdir = sdir / "beacons"
    bdir.mkdir(parents=True, mode=0o700)
    good = bdir / "mac.json"
    good.write_text(json.dumps({"host": "mac", "ts": "2026-12-06T14:00:00Z"}), encoding="utf-8")
    os.chmod(good, 0o600)
    bad_host = bdir / "vps-hub.json"
    bad_host.write_text(json.dumps({"host": "bad\u202e", "ts": "2026-12-06T14:00:00Z"}), encoding="utf-8")
    os.chmod(bad_host, 0o600)
    bad_dup = bdir / "dup.json"
    bad_dup.write_text('{"ts": "2026-12-06T14:00:00Z", "ts": "2026-12-06T14:00:00Z"}', encoding="utf-8")
    os.chmod(bad_dup, 0o600)
    sym_b = bdir / "sym.json"
    sym_b.symlink_to(good)
    os.mkfifo(bdir / "fifo.json")
    assert list(fs.read_cached_beacons(state_dir=sdir).keys()) == ["mac"]

    sym_sdir = tmp_path / "symstate"
    sym_sdir.symlink_to(sdir)
    assert fs.read_cached_beacons(state_dir=sym_sdir) == {}
