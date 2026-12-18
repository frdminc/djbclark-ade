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
