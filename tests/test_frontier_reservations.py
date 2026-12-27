"""The shared frontier-capacity reservation ledger (bin/ade_frontier_reservations.py) and its use by `route_agent.py plan` /
`reserve` / `release` / `renew` / `attach` / `ls` (2026-12-05; docs/gates.md "Frontier reservations").

Nothing touches the real ledger: conftest points ADE_FRONTIER_RESERVATIONS at a per-test file, and these tests pass explicit paths.
Quota readings are canned (`IDLE`, `route_agent.load_snapshot` patched); the frontier gate is the all-closed code default (1 per pool).
"""
from __future__ import annotations

import contextlib
import io
import json
import subprocess
import sys
import textwrap
import time
from pathlib import Path
from typing import Any
from unittest import mock

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))
sys.path.insert(0, str(ROOT / "tests"))

import ade_frontier_reservations as led  # noqa: E402
import route_agent as r  # noqa: E402
from test_route_agent import IDLE  # noqa: E402

T0 = 1_800_000_000.0


@pytest.fixture
def path(tmp_path) -> Path:
    return tmp_path / "ledger" / "frontier-reservations.json"


def take(path, holder="A", pool="codex", now=T0, **kw):
    return led.reserve(pool=pool, holder=holder, peers=set(), estimate_pct=kw.pop("estimate_pct", 20.0),
                       now=now, path=path, **kw)


# -- the ledger module ----------------------------------------------------------------------------------------------

def test_reserve_records_parallel_rows(path):
    row = take(path, repo="tendcf", slice_="rev1", consumers=["agent-1"])
    assert row["state"] == "held" and row["consumers"] == ["agent-1"] and row["until"] == T0 + led.DEFAULT_TTL_S
    second = take(path, holder="B")
    assert [x["id"] for x in led.read_rows(path)] == [row["id"], second["id"]]



def test_concurrent_reservations_check_headroom_under_lock(path, tmp_path):
    """Six processes release at once on a go-file; the check and the write share the flock, so exactly two fit."""
    script = tmp_path / "racer.py"
    script.write_text(textwrap.dedent(f"""
        import sys, time
        from pathlib import Path
        sys.path.insert(0, {str(ROOT / "bin")!r})
        import ade_frontier_reservations as led
        go = Path(sys.argv[2])
        while not go.exists():
            pass
        try:
            led.reserve(pool="codex", holder=sys.argv[1], peers=set(), estimate_pct=1.0, path=Path(sys.argv[3]),
                        admit=lambda rows: "headroom" if sum(x["estimate_pct"] for x in rows) + 1 > 2 else None)
        except led.Refused:
            sys.exit(3)
        except led.LedgerError as exc:
            print(exc, file=sys.stderr); sys.exit(1)
        """))
    go = tmp_path / "go"
    procs = [subprocess.Popen([sys.executable, "-I", str(script), f"h{i}", str(go), str(path)], stderr=subprocess.PIPE, text=True)
             for i in range(6)]
    time.sleep(1.0)
    go.touch()
    codes = [p.wait(timeout=60) for p in procs]
    assert sorted(codes) == [0, 0, 3, 3, 3, 3], [p.stderr.read() for p in procs]
    assert len(led.read_rows(path)) == 2


def test_a_reservation_expires_at_its_ttl_and_the_slot_frees(path):
    take(path, ttl=60)
    assert len(led.view(now=T0 + 59, path=path).rows) == 1
    row = take(path, holder="B", now=T0 + 61)                 # expired: pruned on this write
    assert [x["holder"] for x in led.read_rows(path)] == ["B"] and row["holder"] == "B"
    assert led.view(now=T0 + 61 + led.DEFAULT_TTL_S + 1, path=path).rows == []


def test_release_frees_the_slot_but_the_estimate_counts_until_a_newer_reading(path):
    row = take(path, consumers=["c1"])
    rel = led.release(row["id"], now=T0 + 100, path=path)
    assert rel["state"] == "settling" and rel["released_at"] == T0 + 100 and rel["consumers"] == ["c1"]
    take(path, holder="B", now=T0 + 101)                      # the slot is free (cap counts held rows only)
    # still counted for headroom: a reading captured BEFORE the release does not reconcile it, unknown capture time does not
    assert [x["state"] for x in led.view(now=T0 + 101, reading_at=T0 + 50, path=path).rows] == ["settling", "held"]
    assert [x["state"] for x in led.view(now=T0 + 101, reading_at=None, path=path).rows] == ["settling", "held"]
    # a reading captured after the release reconciles it: gone from view, and a write past settle_until prunes it
    assert [x["state"] for x in led.view(now=T0 + 101, reading_at=T0 + 100, path=path).rows] == ["held"]
    # past SETTLE_MAX_S with NO newer reading: NEVER silently dropped! Still counted in view, and timed out -> reserve fails closed
    past = T0 + 100 + led.SETTLE_MAX_S + 1
    assert [x["state"] for x in led.view(now=past, reading_at=None, path=path).rows] == ["settling", "held"]
    assert led.is_settling_timed_out(rel, past, None) is True
    assert led.is_settling_timed_out(rel, past, T0 + 50) is True
    assert led.is_settling_timed_out(rel, past, T0 + 100) is False
    with pytest.raises(led.Refused, match=rf"timed out.*{row['id']}.*aiuse --available --live"):
        take(path, holder="C", now=past, reading_at=None)
    # once a verified post-release reading arrives past settle_until, view drops it and the next write prunes it
    assert [x["state"] for x in led.view(now=past, reading_at=T0 + 100, path=path).rows] == ["held"]
    take(path, holder="C", now=past, reading_at=T0 + 100)
    assert [x["state"] for x in led.read_rows(path)] == ["held", "held"]


def test_release_is_idempotent_unused_drops_and_unknown_is_none(path):
    row = take(path)
    first = led.release(row["id"], now=T0 + 10, path=path)
    again = led.release(row["id"], now=T0 + 20, path=path)
    assert again["released_at"] == first["released_at"] == T0 + 10
    assert led.release("fr-nope", now=T0, path=path) is None
    other = take(path, holder="B", pool="claude")
    assert led.release(other["id"], unused=True, now=T0 + 30, path=path)["id"] == other["id"]
    assert [x["id"] for x in led.read_rows(path)] == [row["id"]]


def test_unused_release_drops_only_a_held_row_never_one_already_released(path):
    """Adversary LOW-D: `release --unused` on a settling row (its consumer ran and spent) must not hide the spend."""
    row = take(path)
    led.release(row["id"], now=T0 + 10, path=path)
    assert led.release(row["id"], unused=True, now=T0 + 20, path=path) is None
    kept = led.read_rows(path)
    assert [x["state"] for x in kept] == ["settling"] and kept[0]["released_at"] == T0 + 10
    assert [x["id"] for x in led.view(now=T0 + 21, path=path).rows] == [row["id"]]      # the estimate still counts


def test_renew_extends_never_shortens_and_attach_adds_consumers(path):
    row = take(path, ttl=600)
    assert led.renew(row["id"], 60, now=T0 + 10, path=path)["until"] == T0 + 600
    assert led.renew(row["id"], 3600, now=T0 + 10, path=path)["until"] == T0 + 10 + 3600
    got = led.attach(row["id"], ["c2", "c1", "c2"], now=T0 + 20, path=path)
    assert got["consumers"] == ["c1", "c2"]
    led.release(row["id"], now=T0 + 30, path=path)
    assert led.renew(row["id"], 60, now=T0 + 31, path=path) is None     # a released reservation is not renewable
    assert led.attach("fr-nope", ["x"], now=T0, path=path) is None


@pytest.mark.parametrize("text", ["{bad", "", "[]", '{"schema": 1}', '{"schema": 2, "r": []}', '{"schema": 1, "r": [1]}',
                                  '{"schema": 1, "r": [{"id": "x"}]}'])
def test_a_corrupt_ledger_fails_closed_and_is_never_overwritten(path, text):
    path.parent.mkdir(parents=True)
    path.write_text(text)
    with pytest.raises(led.LedgerError):
        take(path)
    for call in (lambda: led.release("x", path=path), lambda: led.renew("x", 60, path=path),
                 lambda: led.attach("x", ["c"], path=path)):
        with pytest.raises(led.LedgerError):
            call()
    assert path.read_text() == text
    v = led.view(now=T0, path=path)
    assert v.error and v.rows == []


def test_a_duplicate_id_or_unwritable_directory_fails_closed(path, tmp_path):
    row = take(path)
    path.write_text(json.dumps({"schema": 1, "r": [row, row]}))
    with pytest.raises(led.LedgerError, match="repeats"):
        take(path, holder="B")
    blocked = tmp_path / "file"
    blocked.write_text("x")
    with pytest.raises(led.LedgerError):
        take(blocked / "sub" / "ledger.json")


def test_a_missing_ledger_is_empty_not_an_error(path):
    assert led.read_rows(path) == [] and led.view(now=T0, path=path).error is None


def test_admit_callback_refusal_records_nothing(path):
    with pytest.raises(led.Refused, match="headroom"):
        take(path, admit=lambda rows: "headroom: no")
    assert led.read_rows(path) == []


# -- plan -----------------------------------------------------------------------------------------------------------

def row_for(pool="codex", holder="OTHER", est=20.0, state="held"):
    x = {"id": f"fr-{pool}-{holder}", "kind": "frontier", "pool": pool, "holder": holder, "repo": "", "slice": "", "consumers": [],
         "estimate_pct": est, "created": T0, "until": T0 + 1e9, "state": state}
    if state == "settling":
        x.update(released_at=T0, settle_until=T0 + 1e9)
    return x


@pytest.fixture
def closed_gate():
    with mock.patch.object(r, "frontier_gate", return_value=dict(r.ade_gates.FRONTIER_DEFAULTS)), \
            mock.patch.object(r, "KEEPER_RESERVE", None):
        yield


def names(rows):
    return [c.service.name if c else None for _, c in rows]


def test_baseline_plan_takes_codex_then_claude(closed_gate):
    assert names(r.plan(["frontier", "frontier"], quota=IDLE)) == ["codex", "claude"]


def test_plan_does_not_offer_the_slot_another_holder_reserved(closed_gate):
    rows = r.plan(["frontier", "frontier"], quota=IDLE, reservations=[row_for("codex", "OTHER", est=60.0)], holder="ME")
    assert names(rows)[0] == "claude"


def test_plan_does_not_count_the_planning_holders_own_reservation(closed_gate):
    rows = r.plan(["frontier"], quota=IDLE, reservations=[row_for("codex", "ME")], holder="ME")
    assert names(rows) == ["codex"]


def test_plan_with_no_holder_counts_every_reservation(closed_gate):
    assert names(r.plan(["frontier"], quota=IDLE, reservations=[row_for("codex", "ME", est=60.0)])) == ["claude"]


def test_a_settling_reservation_frees_the_slot_but_still_subtracts_headroom(closed_gate):
    settling = row_for("codex", "OTHER", est=75.0, state="settling")
    quota = dict(IDLE, codex={"remaining": 100.0})
    assert names(r.plan(["frontier"], quota=quota, reservations=[settling], holder="ME")) == ["claude"]   # 25% left < the estimate floor
    assert names(r.plan(["frontier"], quota=quota, reservations=[], holder="ME")) == ["codex"]


def test_subtract_reservations_hits_remaining_windows_and_shared_peers_and_leaves_the_input_alone(closed_gate):
    quota = {"antigravity-neon": {"remaining": 50.0, "windows": {"5h": 40.0, "week": None}},
             "antigravity-carbon": {"remaining": 50.0, "windows": {"5h": 40.0}}, "codex": {"remaining": 90.0}}
    out = r.subtract_reservations(quota, [row_for("antigravity-neon", est=30.0), row_for("antigravity-neon", "B", est=30.0)])
    assert out["antigravity-neon"] == {"remaining": 0.0, "windows": {"5h": 0.0, "week": None}}
    assert out["antigravity-carbon"]["remaining"] == 0.0 and out["codex"] == {"remaining": 90.0}
    assert quota["antigravity-neon"]["remaining"] == 50.0


def test_an_unreadable_ledger_blocks_frontier_slices_only(closed_gate):
    refusals: list = []
    rows = r.plan(["frontier", "code"], quota=IDLE, reservations=[], reservation_error="boom", refusals=refusals)
    assert names(rows)[0] is None and names(rows)[1] is not None
    assert "failing closed: boom" in refusals[0] and refusals[1] is None


def test_plan_without_a_ledger_argument_is_unchanged(closed_gate):
    assert names(r.plan(["frontier"], quota=IDLE)) == ["codex"]


# -- the CLI --------------------------------------------------------------------------------------------------------

@pytest.fixture
def cli(closed_gate, path, monkeypatch):
    monkeypatch.setenv("ADE_FRONTIER_RESERVATIONS", str(path))
    monkeypatch.setenv("ADE_ROUTE_ADJUST_DIR", str(path.parent / "adjust"))
    monkeypatch.setenv("PASEO_AGENT_ID", "ME")
    agents_file = path.parent / "paseo-ls.json"
    agents_file.parent.mkdir(parents=True, exist_ok=True)
    agents_file.write_text("[]\n")
    monkeypatch.setenv("ROUTE_AGENT_PASEO_LS_JSON", str(agents_file))
    state = {"quota": IDLE, "age": 30.0, "agents_file": agents_file}
    monkeypatch.setattr(r, "load_snapshot", lambda bypass_memo=False: (state["quota"], state["age"]))

    def set_agents(rows):
        agents_file.write_text(json.dumps(rows))

    def run(*argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                rc = r.main(list(argv))
            except SystemExit as exc:
                rc = exc.code
        return rc, out.getvalue(), err.getvalue()
    run.state = state
    run.set_agents = set_agents
    return run


def test_frontier_window_history_debits_wave_and_reservation(cli, monkeypatch):
    neon = "antigravity-neon"
    monkeypatch.setattr(r, "kind_rows", lambda *_: [{"measured_usage_windows": {"weekly": 40.0}}] * 3)
    cli.state["quota"] = {neon: {"remaining": 99.0, "windows": {"weekly": 99.0}}}
    excluded = set(r.BY_NAME) - {neon}
    assert names(r.plan(["frontier"] * 2, quota=cli.state["quota"], exclude=excluded)) == [neon, None]
    rc, out, err = cli("reserve", "--kinds", "frontier", "--pool", neon, "--json")
    assert rc == 0, err
    assert json.loads(out)["estimate_pct"] == 40.0
    assert cli("reserve", "--kinds", "frontier", "--pool", neon)[0] == 75


@pytest.mark.parametrize(
    ("repo_cfg", "flags", "expected_mem"),
    [({}, [], "normal"), ({"memory_class": "heavy"}, [], "heavy"),
     ({"memory_class": "heavy"}, ["--mem", "normal"], "normal"),
     ({}, ["--mem", "heavy"], "heavy")],
)
def test_fleet_plan_moves_debit_when_placement_changes_pool(cli, monkeypatch, repo_cfg, flags, expected_mem):
    import ade_fleet_router as fleet

    neon = "antigravity-neon"
    cli.state["quota"] = {
        "codex": {"remaining": 100.0},
        "claude": {"remaining": 90.0, "sublimits": {"fable": 80.0}},
        neon: {"remaining": 75.0, "windows": {"weekly": 75.0}},
    }
    monkeypatch.setattr(r, "kind_rows", lambda svc, *_: [{"measured_usage_pct": 20.0}] * 3 if svc.name == neon else [])
    monkeypatch.setattr(fleet, "load_fleet_snapshot", lambda: {"settings": {"enabled": False}, "beacons": {}})
    monkeypatch.setattr(fleet, "load_repo_constraints", lambda _: repo_cfg)
    seen = []

    def select(**kwargs):
        assert kwargs["mem"] == expected_mem
        candidates = [candidate["service"] for candidate in kwargs["ranked_candidates"]]
        seen.append(candidates)
        selected = neon if neon in candidates else candidates[0]
        return fleet.HostPlacement("local", None, False, "local", "fixture", selected_service=selected)

    monkeypatch.setattr(fleet, "select_host_for_slice", select)
    rc, out, err = cli("plan", "--kinds", "frontier,frontier", "--local-only", "--json", *flags)
    assert rc == 0, err
    assert [row["service"] for row in json.loads(out)["slices"]] == [neon, "claude"]
    assert seen[0][0] == "codex" and neon in seen[0]
    assert neon not in seen[1]


def test_two_astra_reservations_fit_at_the_same_time(cli, monkeypatch):
    monkeypatch.setattr(r, "frontier_gate", lambda: dict(r.ade_gates.FRONTIER_DEFAULTS))
    monkeypatch.setattr(r, "kind_rows", lambda *a, **kw: [])
    for holder in ("first", "second"):
        rc, _, err = cli("reserve", "--kinds", "frontier", "--pool", "codex",
                         "--holder", holder, "--estimate", "20")
        assert rc == 0, err
    rows = json.loads(cli("ls", "--pool", "codex", "--json")[1])
    assert {row["holder"] for row in rows} == {"first", "second"}


def test_sequential_reserves_stop_at_the_floor(cli, monkeypatch):
    monkeypatch.setattr(r, "frontier_gate", lambda: dict(r.ade_gates.FRONTIER_DEFAULTS))
    monkeypatch.setattr(r, "kind_rows", lambda *a, **kw: [])
    cli.state["quota"] = dict(IDLE, codex={"remaining": 65.0})
    args = ("reserve", "--kinds", "frontier", "--pool", "codex", "--estimate", "2")
    assert [cli(*args, "--holder", str(i))[0] for i in range(4)] == [0, 0, 0, 75]


def test_default_astra_estimate_is_admitted_at_full_quota(cli, monkeypatch):
    monkeypatch.setattr(r, "kind_rows", lambda *a, **kw: [])
    rc, out, err = cli("reserve", "--kinds", "frontier", "--pool", "codex", "--json")
    assert rc == 0, err
    assert json.loads(out)["estimate_pct"] == 60.0


def test_override_accounts_for_a_settling_estimate(cli, tmp_path, monkeypatch):
    monkeypatch.setattr(r, "frontier_gate", lambda: dict(r.ade_gates.FRONTIER_DEFAULTS))
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setattr(r, "kind_rows", lambda *a, **kw: [])
    cli.state["quota"] = dict(IDLE, codex={"remaining": 80.0, "age_s": 30.0, "age_own": True})
    args = ("reserve", "--kinds", "frontier", "--pool", "codex", "--repo", "tendcf")
    rc, row, err = cli(*args, "--estimate", "25")
    assert rc == 0, err
    assert cli("release", row.strip())[0] == 0
    assert cli(*args, "--estimate", "10")[0] == 75
    assert cli(*args, "--estimate", "10", "--operator-override", "Operator approved")[0] == 0
    assert cli(*args, "--estimate", "50", "--operator-override", "Operator approved")[0] == 75


def test_override_audits_after_reservation_admission_and_rolls_back_on_failure(path):
    def audit(row):
        assert led.read_rows(path) == [row]
        with pytest.raises(led.Refused, match="awaiting override audit"):
            led.claim_launch(row["id"], holder=row["holder"], claim_token="token", path=path, now=T0)
        raise led.Refused("audit failed")

    with pytest.raises(led.Refused, match="audit failed"):
        take(path, audit_override=audit, override_gates=["frontier2_min_left"])
    assert led.read_rows(path) == []


def test_operator_override_bypasses_floor_and_writes_one_audit_line(cli, tmp_path, monkeypatch):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setattr(r, "kind_rows", lambda *a, **kw: [])
    monkeypatch.setattr(r, "frontier_gate", lambda: {**r.ade_gates.FRONTIER_DEFAULTS, "frontier2_min_left": 70})
    cli.state["quota"] = dict(IDLE, codex={"remaining": 65.0})
    args = ("reserve", "--kinds", "frontier", "--pool", "codex", "--estimate", "20", "--json")
    rc, _, err = cli(*args)
    assert rc == 75 and "frontier2_min_left" in err
    reason = 'Operator: "1. Yes, logged override (Recommended)"' + "x" * 1000
    rc, out, err = cli(*args, "--operator-override", reason)
    assert rc == 0, err
    row = json.loads(out)
    assert row["operator_override"] == ["frontier2_min_left"]
    audit = tmp_path / ".local/state/djbclark-ade/frontier-overrides.jsonl"
    record, = [json.loads(line) for line in audit.read_text().splitlines()]
    assert audit.stat().st_mode & 0o777 == 0o600
    assert record["utc"].endswith("+00:00") and record["holder"] == "ME"
    assert record["pool"] == "codex" and "astra" in record["model"]
    assert record["reservation"] == row["id"] and record["reason"].endswith("… [truncated]")
    assert record["reason"].startswith(reason[:100]) and len(record["reason"]) <= 500
    assert record["bypassed_gates"] == ["frontier2_min_left"]
    assert record["paseo_agent_id"] == "ME" and record["ppid"] > 0 and record["cwd"] == str(Path.cwd())


@pytest.mark.parametrize("failure", ["census", "quota", "ledger", "production-census-fixture", "stale", "blank"])
def test_operator_override_preserves_fail_closed_checks(cli, path, tmp_path, monkeypatch, failure):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    reason = "Operator authorized the floor bypass"
    if failure == "census":
        cli.state["agents_file"].write_text("{")
    elif failure == "quota":
        cli.state["quota"] = dict(IDLE, codex={"remaining": None, "unknown": "unreadable"})
    elif failure == "stale":
        cli.state["quota"] = dict(IDLE, codex={"remaining": 100.0, "age_s": r.STALE_SOFT + 1})
    elif failure == "ledger":
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("{")
    elif failure == "production-census-fixture":
        monkeypatch.delenv("ADE_FRONTIER_RESERVATIONS")
        monkeypatch.setattr(led, "DEFAULT_LEDGER_PATH", tmp_path / ".local/state/djbclark-ade/frontier-reservations.json")
    else:
        reason = " "
    rc, _, err = cli("reserve", "--kinds", "frontier", "--pool", "codex", "--operator-override", reason)
    if failure == "blank":
        assert rc == 2 and "non-empty reason" in err
    elif failure == "ledger":
        assert rc == 1 and "ledger unusable" in err
    elif failure == "quota":
        assert rc == 75 and "quota unreadable" in err
    elif failure == "stale":
        assert rc == 75 and "quota stale" in err
    else:
        assert rc == 75 and "census" in err
    assert not (tmp_path / ".local/state/djbclark-ade/frontier-overrides.jsonl").exists()


def test_override_audit_handles_deleted_cwd_and_rolls_back_pending_row(cli, path, tmp_path, monkeypatch):
    """LOW-8: deleted cwd during override audit raises Refused (not FileNotFoundError) and rolls back pending row;
    any non-Refused exception from audit_override also rolls back the pending row instead of leaking until TTL."""
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setattr(r, "kind_rows", lambda *a, **kw: [])
    monkeypatch.setattr(r, "frontier_gate", lambda: {**r.ade_gates.FRONTIER_DEFAULTS, "frontier2_min_left": 70})
    cli.state["quota"] = dict(IDLE, codex={"remaining": 65.0})
    monkeypatch.setattr(led.os, "getcwd", mock.Mock(side_effect=FileNotFoundError(2, "No such file or directory")))
    rc, _, err = cli("reserve", "--kinds", "frontier", "--pool", "codex", "--estimate", "20",
                     "--operator-override", "Operator approved")
    assert rc == 75 and "frontier override audit failed" in err
    assert led.read_rows(path) == []

    def boom(_row):
        raise RuntimeError("unexpected audit callback failure")

    with pytest.raises(RuntimeError, match="unexpected audit callback failure"):
        take(path, audit_override=boom, override_gates=["frontier2_min_left"])
    assert led.read_rows(path) == []


def test_override_audit_tightens_preexisting_dir_to_0700_and_refuses_symlink_dir(tmp_path, monkeypatch):
    """LOW-9: pre-existing audit directory is tightened to 0700 and symlink audit directories are refused."""
    home1 = tmp_path / "home1"
    audit_dir = home1 / ".local/state/djbclark-ade"
    audit_dir.mkdir(parents=True)
    audit_dir.chmod(0o755)
    assert (audit_dir.stat().st_mode & 0o777) == 0o755
    monkeypatch.setattr(Path, "home", lambda: home1)
    led.audit_operator_override(
        holder="ME", pool="codex", model="gpt-6.2-astra", gates=["frontier2_min_left"],
        reason="Operator approved", reservation="fr-1", operation="reserve",
    )
    audit_file = audit_dir / "frontier-overrides.jsonl"
    assert (audit_dir.stat().st_mode & 0o777) == 0o700
    assert (audit_file.stat().st_mode & 0o777) == 0o600

    home2 = tmp_path / "home2"
    real_target = tmp_path / "real-target"
    real_target.mkdir(mode=0o700)
    (home2 / ".local/state").mkdir(parents=True)
    (home2 / ".local/state/djbclark-ade").symlink_to(real_target)
    monkeypatch.setattr(Path, "home", lambda: home2)
    with pytest.raises(led.Refused, match="frontier override audit failed"):
        led.audit_operator_override(
            holder="ME", pool="codex", model="gpt-6.2-astra", gates=["frontier2_min_left"],
            reason="Operator approved", reservation="fr-2", operation="reserve",
        )
    assert not (real_target / "frontier-overrides.jsonl").exists()


def test_override_finalize_handles_renew_between_commit_and_finalize(path, tmp_path, monkeypatch):
    """LOW-9: renewing a pending override row between commit and finalize succeeds cleanly without leaking pending,
    and audit failure after a concurrent renew still deletes the pending row."""
    monkeypatch.setattr(Path, "home", lambda: tmp_path)

    def audit_with_renew(row):
        renewed = led.renew(row["id"], 7200.0, path=path, now=T0 + 10)
        assert renewed is not None and renewed["until"] == T0 + 7210.0
        led.audit_operator_override(
            holder=row["holder"], pool=row["pool"], model="gpt-6.2-astra",
            gates=row["operator_override"], reason="Operator approved",
            reservation=row["id"], operation="reserve",
        )

    finalized = take(path, ttl=100.0, audit_override=audit_with_renew, override_gates=["frontier2_min_left"])
    assert "override_pending" not in finalized
    assert finalized["until"] == T0 + 7210.0
    assert led.read_rows(path) == [finalized]

    # Also verify rollback cleans up cleanly if audit fails after a concurrent renew.
    path2 = tmp_path / "ledger2" / "frontier-reservations.json"

    def failing_audit_after_renew(row):
        led.renew(row["id"], 7200.0, path=path2, now=T0 + 10)
        raise led.Refused("simulated audit write failure")

    with pytest.raises(led.Refused, match="simulated audit write failure"):
        take(path2, ttl=100.0, audit_override=failing_audit_after_renew, override_gates=["frontier2_min_left"])
    assert led.read_rows(path2) == []


def test_multiprocess_race_through_real_route_agent_admit_path(tmp_path):
    """Issue #1623 test gap: real multi-process race through bin/route_agent.py reserve admit() path."""
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    agents_file = tmp_path / "paseo-ls.json"
    agents_file.write_text("[]\n")
    aiuse_file = tmp_path / "aiuse.json"
    aiuse_file.write_text(json.dumps({
        "fresh": True,
        "age_seconds": 10,
        "available": [{
            "provider": "codex",
            "pool_family": "default",
            "usable_now": True,
            "age_seconds": 10,
            "headroom_percent": 85.0,
            "windows": [
                {"label": "5-hour", "remaining_percent": 85.0},
                {"label": "weekly", "remaining_percent": 85.0},
            ],
        }],
    }))
    ledger_file = tmp_path / "ledger" / "frontier-reservations.json"
    racer = tmp_path / "real_admit_racer.py"
    racer.write_text(textwrap.dedent(f"""
        import sys
        from pathlib import Path
        go = Path(sys.argv[1])
        while not go.exists():
            pass
        sys.path.insert(0, {str(ROOT / "bin")!r})
        import route_agent as r
        sys.exit(r.main(sys.argv[2:]))
    """))
    env = {
        "PATH": "/usr/bin:/bin",
        "HOME": str(home),
        "ADE_FRONTIER_RESERVATIONS": str(ledger_file),
        "ROUTE_AGENT_AIUSE_JSON": str(aiuse_file),
        "ROUTE_AGENT_PASEO": "off",
        "ROUTE_AGENT_PASEO_LS_JSON": str(agents_file),
        "ADE_DISPATCH_OUTCOMES": str(tmp_path / "empty-outcomes.jsonl"),
    }
    go = tmp_path / "go-normal"
    procs = [
        subprocess.Popen(
            [sys.executable, "-I", str(racer), str(go),
             "reserve", "--kinds", "frontier", "--pool", "codex", "--repo", "tendcf",
             "--holder", f"h{i}", "--estimate", "20", "--json"],
            env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        for i in range(6)
    ]
    time.sleep(0.8)
    go.touch()
    results = [(p.wait(timeout=60), p.stdout.read(), p.stderr.read()) for p in procs]
    codes = sorted(rc for rc, _, _ in results)
    # 85% left, frontier2_min_left=60%: 1st takes 85->65, 2nd takes 65->45, 3rd..6th see 45<60 and refuse (exit 75).
    assert codes == [0, 0, 75, 75, 75, 75], results
    rows = led.read_rows(ledger_file)
    assert len(rows) == 2
    assert len({row["id"] for row in rows}) == 2
    assert len({row["holder"] for row in rows}) == 2
    assert sum(row["estimate_pct"] for row in rows) == 40.0

    # Second real multi-process race with --operator-override below floor (50% left, estimate 20% -> exactly 2 fit).
    aiuse_override = tmp_path / "aiuse-override.json"
    aiuse_override.write_text(json.dumps({
        "fresh": True,
        "age_seconds": 10,
        "available": [{
            "provider": "codex",
            "pool_family": "default",
            "usable_now": True,
            "age_seconds": 10,
            "headroom_percent": 50.0,
            "windows": [
                {"label": "5-hour", "remaining_percent": 50.0},
                {"label": "weekly", "remaining_percent": 50.0},
            ],
        }],
    }))
    ledger_override = tmp_path / "ledger-override" / "frontier-reservations.json"
    env_override = {**env, "ADE_FRONTIER_RESERVATIONS": str(ledger_override), "ROUTE_AGENT_AIUSE_JSON": str(aiuse_override)}
    go2 = tmp_path / "go-override"
    procs2 = [
        subprocess.Popen(
            [sys.executable, "-I", str(racer), str(go2),
             "reserve", "--kinds", "frontier", "--pool", "codex", "--repo", "tendcf",
             "--holder", f"ov{i}", "--estimate", "20", "--operator-override", "Operator approved", "--json"],
            env=env_override, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        for i in range(6)
    ]
    time.sleep(0.8)
    go2.touch()
    results2 = [(p.wait(timeout=60), p.stdout.read(), p.stderr.read()) for p in procs2]
    codes2 = sorted(rc for rc, _, _ in results2)
    assert codes2 == [0, 0, 75, 75, 75, 75], results2
    rows2 = led.read_rows(ledger_override)
    assert len(rows2) == 2
    assert all("override_pending" not in row for row in rows2)
    assert all(row.get("operator_override") == ["frontier2_min_left"] for row in rows2)
    audit_file = home / ".local/state/djbclark-ade/frontier-overrides.jsonl"
    audit_records = [json.loads(line) for line in audit_file.read_text().splitlines()]
    assert len(audit_records) == 2
    assert {rec["reservation"] for rec in audit_records} == {row["id"] for row in rows2}


def test_named_claude_operator_override_reserve_and_fail_closed_checks(cli, tmp_path, monkeypatch):
    """Issue #1623 test gap: named-Claude (claude-mit) operator override bypasses Claude floors, pins local server,
    audits the override, and still fails closed on Fable sublimit estimate fit."""
    from dataclasses import replace as dc_replace
    import ade_claude_account

    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setattr(r, "kind_rows", lambda *a, **kw: [])
    monkeypatch.setattr(r, "frontier_gate", lambda: dict(r.ade_gates.FRONTIER_DEFAULTS))

    mit = "claude-mit"
    acct = r._configured_claude_accounts()[mit]
    providers = {mit: ade_claude_account.provider_entry(acct)}
    svc = dc_replace(
        r.BY_NAME[mit],
        good_at={**r.BY_NAME[mit].good_at, "frontier": 1},
        models={**r.BY_NAME[mit].models, "frontier": "claude-fable-5-2 --effort high"},
    )
    monkeypatch.setattr(r, "BY_NAME", {**r.BY_NAME, mit: svc})
    monkeypatch.setattr(r, "SERVICES", tuple(svc if s.name == mit else s for s in r.SERVICES))
    monkeypatch.setattr(r, "active_claude_account", lambda: "active-max@example.test")
    monkeypatch.setattr(r, "_paseo_config_providers", lambda: providers)
    monkeypatch.setattr(r, "paseo_providers", lambda: {mit})
    monkeypatch.setattr(r, "_local_paseo_server_id", lambda: "srv-local-mit")
    monkeypatch.setattr(ade_claude_account, "status_row", lambda _acct, **_kw: {"ready": True})

    # Below BOTH frontier1_window_min_left (30%) and frontier1_min_left (15%), but enough for an 8% estimate.
    cli.state["quota"] = {
        mit: {
            "account": acct.email,
            "vendor": "anthropic",
            "pool_id": "anthropic:subscription",
            "remaining": 25.0,
            "windows": {"5-hour": 25.0, "weekly": 60.0},
            "sublimits": {"fable": 12.0},
            "sublimit_ages": {"fable": 30.0},
            "age_s": 30.0,
            "age_own": True,
        }
    }

    base_args = ("reserve", "--kinds", "frontier", "--pool", mit, "--estimate", "8", "--json")
    rc, _, err = cli(*base_args)
    assert rc == 75 and "frontier1_window_min_left" in err and "frontier1_min_left" in err

    reason = "Operator approved named-Claude MIT Fable override"
    rc, out, err = cli(*base_args, "--operator-override", reason)
    assert rc == 0, err
    row = json.loads(out)
    assert row["pool"] == mit
    assert row["operator_override"] == ["frontier1_window_min_left", "frontier1_min_left"]
    assert row["origin_server_id"] == "srv-local-mit" and row["target_server_id"] == "srv-local-mit"

    audit = tmp_path / ".local/state/djbclark-ade/frontier-overrides.jsonl"
    records = [json.loads(line) for line in audit.read_text().splitlines()]
    assert len(records) == 1
    assert records[0]["pool"] == mit and records[0]["model"] == "claude-fable-5-2"
    assert records[0]["bypassed_gates"] == ["frontier1_window_min_left", "frontier1_min_left"]
    assert records[0]["reservation"] == row["id"] and records[0]["operation"] == "reserve"

    # Second reservation exceeding remaining Fable sublimit (12 - 8 = 4% left) still fails closed even with override.
    rc2, _, err2 = cli("reserve", "--kinds", "frontier", "--pool", mit, "--estimate", "6",
                       "--operator-override", reason)
    assert rc2 == 75 and "Fable sublimit" in err2
    assert len(audit.read_text().splitlines()) == 1



def test_cli_reserve_release_ls_roundtrip(cli):
    rc, out, _ = cli("reserve", "--kinds", "frontier", "--pool", "codex", "--repo", "tendcf", "--slice", "rev1",
                     "--consumer", "agent-1", "--json")
    row = json.loads(out)
    assert rc == 0 and row["holder"] == "ME" and row["estimate_pct"] > 0 and row["consumers"] == ["agent-1"]
    rc, _, err = cli("reserve", "--kinds", "frontier", "--pool", "codex", "--holder", "OTHER", "--estimate", "100")
    assert rc == 75 and "headroom" in err
    rc, out, _ = cli("ls", "--pool", "codex", "--json")
    assert rc == 0 and [x["id"] for x in json.loads(out)] == [row["id"]]
    assert cli("attach", row["id"], "--consumer", "agent-2")[0] == 0
    rc, out, _ = cli("ls", "--json")
    assert json.loads(out)[0]["consumers"] == ["agent-1", "agent-2"]
    assert cli("renew", row["id"], "--ttl", "7200")[0] == 0
    assert cli("release", row["id"])[0] == 0
    assert cli("release", "fr-nope")[0] == 66


def test_cli_plan_skips_a_pool_another_lead_reserved_and_names_none_when_alone(cli):
    assert cli("reserve", "--kinds", "frontier", "--pool", "codex", "--holder", "OTHER")[0] == 0
    rc, out, _ = cli("plan", "--kinds", "frontier", "--json")
    assert rc == 0 and json.loads(out)["slices"][0]["service"] == "claude"
    rc, out, _ = cli("plan", "--kinds", "frontier", "--holder", "OTHER", "--json")
    assert json.loads(out)["slices"][0]["service"] == "codex"


def test_cli_a_released_estimate_holds_headroom_until_a_fresher_reading(cli, path):
    cli.state["quota"] = dict(IDLE, codex={"remaining": 80.0, "age_s": 600.0, "age_own": True})   # codex's own reading, 10 minutes old
    rc, out, _ = cli("reserve", "--kinds", "frontier", "--pool", "codex", "--holder", "OTHER", "--estimate", "30", "--json")
    assert rc == 0
    assert cli("release", json.loads(out)["id"])[0] == 0                      # released now, after that reading was captured
    rc, _, err = cli("reserve", "--kinds", "frontier", "--pool", "codex", "--holder", "ME")
    assert rc == 75 and "headroom" in err                                     # 80 - 30 = 50 left: under the 60% frontier estimate floor
    rc, out, _ = cli("plan", "--kinds", "frontier", "--json")
    assert json.loads(out)["slices"][0]["service"] != "codex"
    cli.state["quota"] = dict(IDLE, codex={"remaining": 80.0, "age_s": 0.0, "age_own": True})   # a reading of codex captured after the release
    rc, _, err = cli("reserve", "--kinds", "frontier", "--pool", "codex", "--holder", "ME")
    assert rc == 0, err


def test_cli_another_pools_fresh_reading_does_not_reconcile_a_stale_codex_row(cli):
    """Adversary MED-1: the payload can be fresh while one pool's own row is old; each release is judged by its OWN pool's reading."""
    cli.state["age"] = 0.0
    cli.state["quota"] = dict(IDLE, codex={"remaining": 80.0, "age_s": 900.0, "age_own": True},
                              claude={"remaining": 90.0, "age_s": 0.0, "age_own": True})
    rc, out, _ = cli("reserve", "--kinds", "frontier", "--pool", "codex", "--holder", "OTHER", "--estimate", "30", "--json")
    assert rc == 0 and cli("release", json.loads(out)["id"])[0] == 0
    assert cli("reserve", "--kinds", "frontier", "--pool", "codex", "--holder", "ME")[0] == 75
    cli.state["quota"] = dict(IDLE, codex={"remaining": 80.0})                # no per-pool age at all: unknown, never reconciled
    assert cli("reserve", "--kinds", "frontier", "--pool", "codex", "--holder", "ME")[0] == 75


def test_cli_plan_rereads_quota_past_the_memo_when_a_release_is_unsettled(cli):
    assert cli("reserve", "--kinds", "frontier", "--pool", "codex", "--holder", "OTHER")[0] == 0
    rid = json.loads(cli("ls", "--json")[1])[0]["id"]
    assert cli("release", rid)[0] == 0
    seen: list[bool] = []
    cli_state = cli.state

    def snapshot(bypass_memo=False):
        seen.append(bypass_memo)
        return cli_state["quota"], cli_state["age"]
    with mock.patch.object(r, "load_snapshot", snapshot):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            r.main(["plan", "--kinds", "frontier", "--json"])
    assert seen == [False, True]            # the normal read, then the fresh one the unreconciled release asks for


def test_cli_corrupt_ledger_fails_closed_everywhere(cli, path):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("{bad")
    rc, _, err = cli("reserve", "--kinds", "frontier", "--pool", "codex", "--holder", "A")
    assert rc == 1 and "failing closed" in err
    rc, out, _ = cli("plan", "--kinds", "frontier,code", "--json")
    slices = json.loads(out)["slices"]
    assert slices[0]["service"] is None and "failing closed" in slices[0]["why"] and slices[1]["service"] is not None
    assert cli("ls")[0] == 1 and cli("release", "x")[0] == 1
    assert path.read_text() == "{bad"


def test_cli_usage_errors(cli):
    assert cli("reserve", "--kinds", "code", "--pool", "codex", "--holder", "A")[0] == 2
    assert cli("reserve", "--kinds", "frontier", "--pool", "nope", "--holder", "A")[0] == 2
    assert cli("reserve", "--kinds", "frontier", "--pool", "codex", "--holder", "A", "--ttl", "0")[0] == 2


def test_cli_holder_guard_on_release_renew_attach(cli):
    rid = json.loads(cli("reserve", "--kinds", "frontier", "--pool", "codex", "--json")[1])["id"]     # holder ME
    for verb in (("release",), ("renew",), ("attach", "--consumer", "c")):
        assert cli(*verb[:1], rid, *verb[1:], "--holder", "OTHER")[0] == 66
    assert cli("release", rid, "--holder", "ME")[0] == 0


@pytest.mark.parametrize("bad", ["nan", "inf", "-1", "101", "500"])
def test_cli_estimate_must_be_a_finite_percentage(cli, bad):
    assert cli("reserve", "--kinds", "frontier", "--pool", "codex", "--holder", "A", "--estimate", bad)[0] == 2


# -- hostile or damaged ledger contents (adversary MED-2, LOW-1) ----------------------------------------------------

@pytest.mark.parametrize("bad", [float("nan"), float("inf"), -5.0, 150.0])
def test_reserve_refuses_a_non_finite_or_out_of_range_estimate(path, bad):
    with pytest.raises(ValueError, match="percentage"):
        take(path, estimate_pct=bad)


def test_rows_with_a_hostile_estimate_or_timestamp_fail_closed(path):
    good = take(path)
    for field, value in (("estimate_pct", -10), ("estimate_pct", 1e9), ("until", 1e300), ("created", -1), ("until", "x")):
        path.write_text(json.dumps({"schema": 1, "r": [{**good, field: value}]}))
        with pytest.raises(led.LedgerError, match="schema"):
            led.read_rows(path)
    path.write_text('{"schema": 1, "r": [{"id": "x", "estimate_pct": NaN}]}')
    with pytest.raises(led.LedgerError):
        led.read_rows(path)


@pytest.mark.parametrize("field", ["until", "created", "estimate_pct"])
def test_an_integer_too_big_for_a_float_is_a_ledger_error_not_an_overflow_traceback(path, field):
    """Adversary LOW-A / bugbot: math.isfinite(10**400) raises OverflowError; the ledger must still fail closed cleanly."""
    good = take(path)
    path.write_text(json.dumps({"schema": 1, "r": [{**good, field: 10 ** 400}]}))
    with pytest.raises(led.LedgerError, match="schema"):
        led.read_rows(path)
    assert led.view(now=T0, path=path).error is not None
    with pytest.raises(led.LedgerError):
        led.release(good["id"], path=path, now=T0)


def test_undecodable_and_deeply_nested_files_are_ledger_errors_not_tracebacks(path):
    path.parent.mkdir(parents=True)
    path.write_bytes(b"\xff\xfe\x00bad")
    with pytest.raises(led.LedgerError):
        led.read_rows(path)
    path.write_text("[" * 200000)
    with pytest.raises(led.LedgerError):
        led.read_rows(path)


def test_a_write_never_prunes_a_reconciled_settling_row_early(path):
    """Adversary MED-1, second half: a reading that reconciles one caller's view must not delete the row for everyone."""
    row = take(path)
    led.release(row["id"], now=T0 + 10, path=path)
    take(path, holder="B", pool="claude", now=T0 + 20, reading_at=T0 + 15)         # a reader that sees it reconciled writes
    assert [x["state"] for x in led.read_rows(path)] == ["settling", "held"]       # still there for a caller with an older reading
    assert led.view(now=T0 + 21, reading_at=T0 + 5, path=path).rows[0]["state"] == "settling"


def test_admit_sees_only_unreconciled_rows(path):
    row = take(path)
    led.release(row["id"], now=T0 + 10, path=path)
    seen = []
    take(path, holder="B", reading_at=lambda r: T0 + 50, now=T0 + 60,
         admit=lambda rows: seen.append(("admit", [x["id"] for x in rows])))
    assert seen == [("admit", [])]                                              # reconciled: admit does not count it


def test_release_renew_attach_with_the_wrong_holder_change_nothing(path):
    row = take(path)
    assert led.release(row["id"], holder="B", path=path, now=T0 + 1) is None
    assert led.renew(row["id"], 60, holder="B", path=path, now=T0 + 1) is None
    assert led.attach(row["id"], ["x"], holder="B", path=path, now=T0 + 1) is None
    assert led.read_rows(path)[0] == row
    assert led.release(row["id"], holder="A", path=path, now=T0 + 1)["state"] == "settling"


# -- bot-review and adversary follow-ups on PR 1334 (2026-12-05) ---------------------------------------------------

def test_cli_reserve_checks_the_requested_estimate_against_the_pool_headroom(cli):
    """Codex P2: `pool_usable` fits the planner's own estimate; a larger --estimate must fit the remaining headroom too."""
    cli.state["quota"] = dict(IDLE, codex={"remaining": 80.0, "windows": {"weekly": 75.0}, "age_s": 5.0, "age_own": True})
    rc, _, err = cli("reserve", "--kinds", "frontier", "--pool", "codex", "--holder", "A", "--estimate", "90")
    assert rc == 75 and "requested estimate of 90%" in err and "80.0% left" in err
    rc, _, err = cli("reserve", "--kinds", "frontier", "--pool", "codex", "--holder", "A", "--estimate", "78")
    assert rc == 75 and "75.0% left on weekly" in err                               # a measured window binds too
    assert cli("ls", "--json")[1].strip() == "[]"                                    # a refusal records nothing
    assert cli("reserve", "--kinds", "frontier", "--pool", "codex", "--holder", "A", "--estimate", "70")[0] == 0


def test_estimate_shortfall_is_none_without_a_reading_or_when_it_fits():
    assert r.estimate_shortfall({}, 99) is None and r.estimate_shortfall({"remaining": None, "windows": {"w": None}}, 99) is None
    assert r.estimate_shortfall({"remaining": 50.0}, 50.0) is None and "49.0% left" in r.estimate_shortfall({"remaining": 49.0}, 50.0)


def test_cli_adjust_does_not_offer_a_pool_another_lead_reserved(cli):
    """Bugbot: `adjust` planned with no ledger, so it could hand out the very frontier slot another lead held."""
    assert cli("reserve", "--kinds", "frontier", "--pool", "codex", "--holder", "OTHER")[0] == 0
    rc, out, _ = cli("adjust", "--kinds", "frontier", "--dry-run", "--json")
    assert rc == 0 and json.loads(out)["slices"][0]["service"] == "claude"
    rc, out, _ = cli("adjust", "--kinds", "frontier", "--dry-run", "--holder", "OTHER", "--json")
    assert json.loads(out)["slices"][0]["service"] == "codex"                        # its own reservation is not subtracted


def test_cli_adjust_fails_closed_on_an_unreadable_ledger_for_frontier_only(cli, path):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("{bad")
    rc, out, err = cli("adjust", "--kinds", "frontier,code", "--dry-run", "--json")
    slices = json.loads(out)["slices"]
    assert slices[0]["service"] is None and "failing closed" in json.dumps(slices[0]) and slices[1]["service"] is not None


def test_cli_a_huge_integer_in_the_ledger_is_a_clean_failure_everywhere(cli, path):
    """Bugbot "Huge integers skip fail closed": no OverflowError traceback from plan, ls, reserve or release."""
    good = take(path)
    path.write_text(json.dumps({"schema": 1, "r": [{**good, "until": 10 ** 400}]}))
    before = path.read_text()
    assert cli("ls")[0] == 1 and cli("release", good["id"])[0] == 1
    rc, _, err = cli("reserve", "--kinds", "frontier", "--pool", "codex", "--holder", "A")
    assert rc == 1 and "failing closed" in err
    rc, out, _ = cli("plan", "--kinds", "frontier,code", "--json")
    assert rc == 0 and json.loads(out)["slices"][0]["service"] is None
    assert path.read_text() == before


def test_cli_release_unused_on_a_released_row_changes_nothing(cli):
    rid = json.loads(cli("reserve", "--kinds", "frontier", "--pool", "codex", "--json")[1])["id"]
    assert cli("release", rid)[0] == 0
    rc, _, err = cli("release", rid, "--unused")
    assert rc == 66 and "only a held one" in err
    assert [x["state"] for x in json.loads(cli("ls", "--json")[1])] == ["settling"]


def test_a_payload_age_copied_into_a_row_is_not_that_pools_own_reading_age(tmp_path, monkeypatch):
    """Bugbot "Payload age reconciles stale pools": a fresh payload (age 5 s) with a zai row of its own age (600 s) and a claude
    row with none. `load_snapshot` marks the claude age as copied, and `reading_epoch` then proves nothing for claude."""
    payload = tmp_path / "aiuse.json"
    payload.write_text(json.dumps({"fresh": True, "age_seconds": 5, "available": [
        {"provider": "zai", "pool_family": None, "usable_now": True, "headroom_percent": 80.0, "age_seconds": 600},
        {"provider": "claude", "pool_family": "default", "usable_now": True, "headroom_percent": 70.0}]}))
    monkeypatch.setenv("ROUTE_AGENT_AIUSE_JSON", str(payload))
    monkeypatch.setenv("ROUTE_AGENT_PASEO", "off")
    monkeypatch.setenv("AIUSE_SNAPSHOT", str(tmp_path / "none.json"))
    quota, _ = r.load_snapshot()
    assert quota["zai"]["age_s"] == 600 and quota["zai"]["age_own"] is True
    assert quota["claude"]["age_s"] == 5 and quota["claude"]["age_own"] is False
    at = r.reading_epoch(quota, now=T0)
    assert at({"pool": "zai"}) == T0 - 600 and at({"pool": "claude"}) is None


def test_reading_epoch_trusts_only_an_age_marked_as_the_pools_own():
    at = r.reading_epoch({"codex": {"remaining": 80.0, "age_s": 10.0, "age_own": True},
                          "claude": {"remaining": 80.0, "age_s": 10.0},
                          "zai": {"remaining": 80.0, "age_s": 10.0, "age_own": False}}, now=T0)
    assert at({"pool": "codex"}) == T0 - 10 and at({"pool": "claude"}) is None and at({"pool": "zai"}) is None
    assert at({"pool": "nope"}) is None


def test_cli_the_reading_clock_is_taken_before_the_snapshot_load(cli, path, monkeypatch):
    """Bugbot "Reading clock lags the snapshot": the age is measured inside `load_snapshot`; taking the clock after it placed the
    capture too late, so a release made DURING the load looked reconciled. Fake clock: the load takes 100 s."""
    clock = {"t": T0}
    monkeypatch.setattr(time, "time", lambda: clock["t"])
    row = led.reserve(pool="codex", holder="OTHER", peers=set(), estimate_pct=30.0, now=T0, path=path)
    led.release(row["id"], now=T0 + 50, path=path)                          # released while the snapshot is loading

    def slow_load(bypass_memo=False):
        quota = dict(IDLE, codex={"remaining": 80.0, "age_s": 0.0, "age_own": True})      # measured at the load's start
        clock["t"] += 100.0
        return quota, 0.0
    monkeypatch.setattr(r, "load_snapshot", slow_load)
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        assert r.main(["ls", "--json"]) == 0
    assert [x["state"] for x in json.loads(out.getvalue())] == ["settling"]      # not reconciled: the reading predates the release


# -- CodeRabbit follow-ups on PR 1334 (2026-12-06) ------------------------------------------------------------------

def test_empty_consumer_id_is_rejected_without_corrupting_ledger(cli, path):
    rc, _, err = cli("reserve", "--kinds", "frontier", "--pool", "codex", "--consumer", "")
    assert rc == 2 and "consumer" in err and not path.exists()
    rc, out, _ = cli("reserve", "--kinds", "frontier", "--pool", "codex", "--consumer", "a1", "--consumer", "a1", "--json")
    assert rc == 0
    row = json.loads(out)
    assert row["consumers"] == ["a1"]
    before = path.read_text()
    rc, _, err = cli("attach", row["id"], "--consumer", "")
    assert rc == 2 and "consumer" in err and path.read_text() == before
    assert cli("attach", row["id"], "--consumer", "a2", "--consumer", "a1")[0] == 0
    assert json.loads(cli("ls", "--json")[1])[0]["consumers"] == ["a1", "a2"]


def test_clock_is_sampled_after_acquiring_the_ledger_lock(path, monkeypatch):
    clock = {"t": T0}
    monkeypatch.setattr(led.time, "time", lambda: clock["t"])
    real_locked = led._locked

    @contextlib.contextmanager
    def slow_lock(p):
        clock["t"] += 10.0
        with real_locked(p):
            yield

    monkeypatch.setattr(led, "_locked", slow_lock)
    row = led.reserve(pool="codex", holder="A", peers=set(), estimate_pct=10.0, ttl=100.0, path=path)
    assert row["created"] == T0 + 10.0 and row["until"] == T0 + 110.0
    rel = led.release(row["id"], path=path)
    assert rel is not None and rel["released_at"] == T0 + 20.0


def test_aiuse_memo_stamps_before_subprocess_runs(monkeypatch):
    r._reset_aiuse_cache()
    mono = {"t": 1000.0}
    monkeypatch.delenv("ROUTE_AGENT_AIUSE_JSON", raising=False)
    monkeypatch.setenv("ROUTE_AGENT_AIUSE_BIN", "/fake/aiuse")
    monkeypatch.setattr(r.time, "monotonic", lambda: mono["t"])
    payload = json.dumps({"fresh": True, "age_seconds": 5, "available": []}).encode()

    def slow_run(*args, **kwargs):
        mono["t"] += 4.0
        return mock.Mock(returncode=0, stdout=payload)

    monkeypatch.setattr(r.subprocess, "run", slow_run)
    first, _ = r.aiuse_available(bypass_memo=True)
    assert first is not None and first["age_seconds"] == 5
    mono["t"] += 2.0  # 6.0 s since subprocess started (4 s run + 2 s wait)
    second, _ = r.aiuse_available()
    assert second is not None and second["age_seconds"] == pytest.approx(11.0)
    r._reset_aiuse_cache()


def test_reading_epoch_requires_measured_remaining_and_respects_older_merged_windows():
    at = r.reading_epoch({
        "codex": {"remaining": None, "age_s": 5.0, "age_own": True},
        "claude": {"remaining": 0.0, "sublimits": {"fable": 0.0}, "sublimit_ages": {"fable": 5.0},
                   "age_s": 5.0, "age_own": True},
    }, now=T0)
    assert at({"pool": "codex"}) is None
    assert at({"pool": "claude"}) == T0 - 5.0

    # Merged pool: Paseo (age 5s, after release) sets scalar 75%, aiuse (age 100s, before release) sets weekly 85%
    merged: dict = {"codex": {"remaining": 80.0, "windows": {"weekly": 85.0}, "age_s": 100.0, "age_own": True}}
    r._merge_pool(merged, "codex", {"remaining": 75.0, "windows": {"5h": 75.0}, "age_s": 5.0, "age_own": True})
    at_merged = r.reading_epoch(merged, now=T0)
    assert at_merged({"pool": "codex"}) == T0 - 100.0


def test_plan_subtracts_holders_own_settling_row_matching_reserve(closed_gate):
    settling = row_for("codex", "ME", est=75.0, state="settling")
    quota = dict(IDLE, codex={"remaining": 100.0})
    assert names(r.plan(["frontier"], quota=quota, reservations=[settling], holder="ME")) == ["claude"]


def test_cli_release_unused_honors_json(cli):
    rid = json.loads(cli("reserve", "--kinds", "frontier", "--pool", "codex", "--json")[1])["id"]
    rc, out, _ = cli("release", rid, "--unused", "--json")
    assert rc == 0
    data = json.loads(out)
    assert data["id"] == rid and data["dropped"] is True and data["unused"] is True
    assert json.loads(cli("ls", "--json")[1]) == []


def test_cli_reserve_uses_nonzero_default_estimate_on_unfloored_pool(cli, monkeypatch):
    monkeypatch.setattr(r, "kind_rows", lambda *a, **kw: [])
    cli.state["quota"] = dict(IDLE, **{"antigravity-neon": {"remaining": 90.0, "age_s": 5.0, "age_own": True}})
    rc, out, _ = cli("reserve", "--kinds", "frontier", "--pool", "antigravity-neon", "--json")
    assert rc == 0
    row = json.loads(out)
    assert row["estimate_pct"] == 3.0
    assert cli("release", row["id"], "--unused")[0] == 0
    rc, out, _ = cli("reserve", "--kinds", "frontier", "--pool", "antigravity-neon", "--estimate", "0", "--json")
    assert rc == 0 and json.loads(out)["estimate_pct"] == 0.0


# -- Issue #1348: refreshed reconciliation persistence + fail-closed timeout + unreserved Paseo census --------------

def test_pruning_invariant_keeps_unreconciled_settling_past_timeout_and_prunes_only_when_both(path):
    """A write prunes a settling row ONLY when BOTH reconciled(row, reading_at) AND settle_until <= now."""
    row = take(path, pool="codex", holder="A", now=T0)
    led.release(row["id"], now=T0 + 10, path=path)
    before_timeout = T0 + 10 + led.SETTLE_MAX_S - 1
    after_timeout = T0 + 10 + led.SETTLE_MAX_S + 1

    # 1. Reconciled BEFORE settle_until -> still kept on write (not pruned early)
    take(path, pool="claude", holder="B", now=before_timeout, reading_at=T0 + 50)
    assert any(x["id"] == row["id"] for x in led.read_rows(path))

    # 2. Unreconciled AFTER settle_until -> NEVER pruned by a write on another pool or release/renew/attach
    other = take(path, pool="antigravity-neon", holder="C", now=after_timeout, reading_at=None)
    assert any(x["id"] == row["id"] for x in led.read_rows(path))
    assert led.attach(other["id"], ["c-1"], now=after_timeout + 1, path=path) is not None
    assert led.renew(other["id"], 600, now=after_timeout + 2, path=path) is not None
    # Bound consumer cannot use release --unused (Round-3 HIGH-1), and normal release does not prune timed-out row
    with pytest.raises(led.Refused, match="bound consumer"):
        led.release(other["id"], unused=True, now=after_timeout + 3, path=path)
    assert led.release(other["id"], now=after_timeout + 3, path=path) is not None
    # Unattached row dropped with release --unused still keeps timed-out settling row intact
    unattached = take(path, pool="antigravity-neon", holder="D", now=after_timeout + 4, reading_at=None)
    assert led.release(unattached["id"], unused=True, now=after_timeout + 5, path=path) is not None
    assert any(x["id"] == row["id"] for x in led.read_rows(path))
    # release --unused on the timed-out settling row still returns None and keeps it
    assert led.release(row["id"], unused=True, now=after_timeout + 6, path=path) is None
    assert any(x["id"] == row["id"] for x in led.read_rows(path))

    # 3. Reconciled AFTER settle_until -> pruned on the next write
    take(path, pool="codex", holder="D", now=after_timeout + 5, reading_at=T0 + 10)
    assert not any(x["id"] == row["id"] for x in led.read_rows(path))


def test_timed_out_unreconciled_settling_blocks_shared_pool_peers_not_other_pools(path):
    row = take(path, pool="antigravity-neon", holder="A", now=T0)
    led.release(row["id"], now=T0 + 10, path=path)
    past = T0 + 10 + led.SETTLE_MAX_S + 1
    with pytest.raises(led.Refused, match=rf"{row['id']}.*aiuse --available --live"):
        led.reserve(pool="antigravity-carbon", holder="B", peers={"antigravity-neon"},
                    estimate_pct=3.0, now=past, reading_at=None, path=path)
    # Different pool (claude) is not blocked, and does not prune the timed-out antigravity row
    cl = led.reserve(pool="claude", holder="B", peers=set(), estimate_pct=8.0,
                     now=past, reading_at=None, path=path)
    assert cl["pool"] == "claude"
    assert {x["id"] for x in led.read_rows(path)} == {row["id"], cl["id"]}


def test_cli_timed_out_unreconciled_settling_fails_closed_in_reserve_plan_adjust_and_recovers_on_fresh_reading(cli, path, monkeypatch):
    clock = {"t": T0}
    monkeypatch.setattr(time, "time", lambda: clock["t"])
    monkeypatch.setattr(led.time, "time", lambda: clock["t"])
    cli.state["quota"] = dict(IDLE, codex={"remaining": 90.0, "age_s": 60.0, "age_own": True},
                              claude={"remaining": 90.0, "age_s": 60.0, "age_own": True})
    rc, out, _ = cli("reserve", "--kinds", "frontier", "--pool", "codex", "--holder", "OTHER", "--estimate", "20", "--json")
    assert rc == 0
    rid = json.loads(out)["id"]
    clock["t"] = T0 + 100
    assert cli("release", rid)[0] == 0

    # Advance past SETTLE_MAX_S while codex reading is still pre-release (age_s=2000 -> captured before T0+100)
    clock["t"] = T0 + 100 + led.SETTLE_MAX_S + 5
    cli.state["quota"] = dict(IDLE, codex={"remaining": 90.0, "age_s": 2500.0, "age_own": True},
                              claude={"remaining": 90.0, "age_s": 5.0, "age_own": True})

    # 1. reserve on codex refuses with exit 75, naming the ID and `aiuse --available --live`
    rc, _, err = cli("reserve", "--kinds", "frontier", "--pool", "codex", "--holder", "ME")
    assert rc == 75 and rid in err and "aiuse --available --live" in err

    # 2. ls surfaces the timed-out unreconciled settling row clearly
    rc, out, _ = cli("ls", "--pool", "codex", "--json")
    assert rc == 0
    ls_rows = json.loads(out)
    assert len(ls_rows) == 1 and ls_rows[0]["id"] == rid and ls_rows[0]["timed_out"] is True
    rc, out_txt, _ = cli("ls", "--pool", "codex")
    assert rc == 0 and "TIMED OUT unreconciled" in out_txt and "aiuse --available --live" in out_txt

    # 3. plan unroutes codex (picks claude when healthy; when claude is excluded, unroutes frontier with exact reason)
    rc, out, _ = cli("plan", "--kinds", "frontier", "--json")
    assert rc == 0 and json.loads(out)["slices"][0]["service"] == "claude"
    rc, out, _ = cli("plan", "--kinds", "frontier,code", "--exclude", "claude", "--exclude-pool", "antigravity-neon",
                     "--exclude-pool", "cursor-grok", "--json")
    slices = json.loads(out)["slices"]
    assert slices[0]["service"] is None and rid in slices[0]["why"] and "aiuse --available --live" in slices[0]["why"]
    assert slices[1]["service"] is not None

    # 4. adjust unroutes codex the same way
    rc, out, _ = cli("adjust", "--kinds", "frontier", "--exclude", "claude", "--exclude-pool", "antigravity-neon",
                     "--exclude-pool", "cursor-grok", "--dry-run", "--json")
    adj_slice = json.loads(out)["slices"][0]
    assert adj_slice["service"] is None and rid in adj_slice["why"] and "aiuse --available --live" in adj_slice["why"]

    # 5. Once a verified post-release reading of codex arrives (age_s=5 -> captured after T0+100), everything clears & prunes
    cli.state["quota"] = dict(IDLE, codex={"remaining": 90.0, "age_s": 5.0, "age_own": True},
                              claude={"remaining": 90.0, "age_s": 5.0, "age_own": True})
    rc, out, _ = cli("plan", "--kinds", "frontier", "--json")
    assert rc == 0 and json.loads(out)["slices"][0]["service"] == "codex"
    rc, out, err = cli("reserve", "--kinds", "frontier", "--pool", "codex", "--holder", "ME", "--json")
    assert rc == 0, err
    new_id = json.loads(out)["id"]
    assert [x["id"] for x in led.read_rows(path)] == [new_id]


def test_plan_timed_out_settling_blocks_shared_pool_peers(closed_gate):
    stale = row_for("antigravity-neon", "OTHER", est=3.0, state="settling")
    stale["settle_until"] = T0 + 1800
    refusals: list = []
    q = {**IDLE, "codex": {"remaining": 0.0}, "claude": {"remaining": 0.0},
         "cursor": {"remaining": 0.0}, "cursor-grok": {"remaining": 0.0}}
    rows = r.plan(["frontier"], quota=q, reservations=[stale], holder="ME", refusals=refusals, now=T0 + 1801)
    assert names(rows) == [None]
    assert stale["id"] in refusals[0] and "antigravity-carbon" in refusals[0] and "aiuse --available --live" in refusals[0]


def test_unreserved_live_frontier_consumers_occupy_slot_subtract_headroom_and_surface_in_ls(cli, monkeypatch):
    monkeypatch.setattr(r, "kind_rows", lambda *a, **kw: [])
    # Live unreserved codex/gpt-6.2-astra (even without ade.kind label) + non-frontier/closed/archived noise
    cli.set_agents([
        {"id": "rogue-astra-1", "provider": "codex/gpt-6.2-astra", "status": "running", "archivedAt": None, "labels": {}},
        {"id": "closed-astra", "provider": "codex/gpt-6.2-astra", "status": "closed", "archivedAt": None,
         "labels": {"ade.kind": "frontier"}},
        {"id": "err-astra", "provider": "codex/gpt-6.2-astra", "status": "error", "archivedAt": None, "labels": {}},
        {"id": "arch-astra-ts", "provider": "codex/gpt-6.2-astra", "status": "idle",
         "archivedAt": "2026-12-06T00:00:00Z", "labels": {}},
        {"id": "arch-astra-bool", "provider": "codex/gpt-6.2-astra", "status": "idle", "archived": True, "labels": {}},
        {"id": "sol-judg", "provider": "codex/gpt-6.2-sol", "status": "running", "archivedAt": None,
         "labels": {"ade.kind": "judgment"}},
        {"id": "neon-code", "provider": "antigravity/gemini-4-neon", "status": "running", "archivedAt": None,
         "labels": {"ade.kind": "code"}},
        {"id": "neon-lead", "provider": "antigravity/gemini-4-neon", "status": "running", "archivedAt": None,
         "labels": {"ade.interactive": "1"}},
    ])

    # 1. reserve on codex charges the unreserved Astra estimate and refuses on headroom
    rc, _, err = cli("reserve", "--kinds", "frontier", "--pool", "codex", "--holder", "ME")
    assert rc == 75 and "headroom" in err

    # 2. plan and adjust skip codex and pick claude instead
    rc, out, _ = cli("plan", "--kinds", "frontier", "--json")
    assert rc == 0 and json.loads(out)["slices"][0]["service"] == "claude"
    rc, out, _ = cli("adjust", "--kinds", "frontier", "--dry-run", "--json")
    assert rc == 0 and json.loads(out)["slices"][0]["service"] == "claude"

    # 3. ls --pool codex --json surfaces the unreserved live consumer (and ignores closed/archived/sol/neon-code/neon-lead)
    rc, out, _ = cli("ls", "--pool", "codex", "--json")
    assert rc == 0
    rows = json.loads(out)
    assert len(rows) == 1
    assert rows[0]["id"] == "rogue-astra-1" and rows[0]["state"] == "unreserved" and rows[0]["unreserved"] is True
    assert rows[0]["pool"] == "codex" and rows[0]["consumers"] == ["rogue-astra-1"] and rows[0]["estimate_pct"] == 60.0
    rc, txt, _ = cli("ls", "--pool", "codex")
    assert rc == 0 and "rogue-astra-1" in txt and "unreserved" in txt and "bypassed reserve" in txt

    # 4. ls --pool antigravity-neon shows empty (neon-code and neon-lead are not frontier consumers)
    assert json.loads(cli("ls", "--pool", "antigravity-neon", "--json")[1]) == []


def test_unreserved_frontier_slice_model_blocks_shared_pool_peers_and_covered_consumer_is_not_double_counted(cli, monkeypatch):
    monkeypatch.setattr(r, "frontier_gate", lambda: dict(r.ade_gates.FRONTIER_DEFAULTS))
    monkeypatch.setattr(r, "kind_rows", lambda *a, **kw: [])
    # Unreserved antigravity/gemini-4-neon with ade.kind=frontier blocks BOTH antigravity-neon AND antigravity-carbon
    cli.set_agents([
        {"id": "rogue-neon-f", "provider": "antigravity/gemini-4-neon", "status": "running", "archivedAt": None,
         "labels": {"ade.kind": "frontier", "ade.repo": "tendcf", "slice": "rev-neon"}},
    ])
    cli.state["quota"] = dict(IDLE, **{"antigravity-carbon": {"remaining": 61.0}})
    rc, _, err = cli("reserve", "--kinds", "frontier", "--pool", "antigravity-carbon", "--holder", "ME")
    assert rc == 75 and "headroom" in err
    ls_carbon = json.loads(cli("ls", "--pool", "antigravity-carbon", "--json")[1])
    assert [x["id"] for x in ls_carbon] == ["rogue-neon-f"]

    # When a live frontier agent IS in an active held reservation's consumers list, it is NOT double-counted
    cli.set_agents([])
    gate = {**r.ade_gates.FRONTIER_DEFAULTS, "frontier1_judged": 1}
    with mock.patch.object(r, "frontier_gate", return_value=gate):
        cli.state["quota"] = dict(IDLE, claude={"remaining": 90.0, "sublimits": {"fable": 80.0},
                                                "sublimit_ages": {"fable": 5.0}, "age_s": 5.0, "age_own": True})
        rc, out, _ = cli("reserve", "--kinds", "frontier", "--pool", "claude", "--holder", "A",
                         "--consumer", "covered-fable-1", "--estimate", "8", "--json")
        assert rc == 0
        # Now covered-fable-1 is live in Paseo: 1 held + 0 unreserved = 1 < 2 -> second reserve succeeds!
        cli.set_agents([
            {"id": "covered-fable-1", "provider": "claude-mcp-graft/claude-fable-5-2", "status": "running",
             "archivedAt": None, "labels": {"ade.kind": "frontier"}},
        ])
        ls_cl = json.loads(cli("ls", "--pool", "claude", "--json")[1])
        assert [x["state"] for x in ls_cl] == ["held"]
        rc, _, err = cli("reserve", "--kinds", "frontier", "--pool", "claude", "--holder", "B", "--estimate", "8")
        assert rc == 0, err

        # Cross-pool guard: attaching a codex agent id to a claude reservation must NOT hide it from codex's census
        cli.set_agents([
            {"id": "covered-fable-1", "provider": "codex/gpt-6.2-astra", "status": "running", "archivedAt": None, "labels": {}},
        ])
        rc, _, err = cli("reserve", "--kinds", "frontier", "--pool", "codex", "--holder", "C")
        assert rc == 75 and "headroom" in err
        assert [x["id"] for x in json.loads(cli("ls", "--pool", "codex", "--json")[1])] == ["covered-fable-1"]


def test_unreserved_consumer_subtracts_headroom_even_when_slot_cap_has_room(cli, monkeypatch):
    monkeypatch.setattr(r, "kind_rows", lambda *a, **kw: [])
    gate = {**r.ade_gates.FRONTIER_DEFAULTS, "frontier1_window_min_left": 15.0}
    with mock.patch.object(r, "frontier_gate", return_value=gate):
        # claude has 25% remaining; 1 unreserved fable subtracts 8% -> 17% left; requesting 20% must fail headroom!
        cli.state["quota"] = dict(IDLE, claude={"remaining": 25.0, "sublimits": {"fable": 80.0},
                                                "sublimit_ages": {"fable": 5.0}, "age_s": 5.0, "age_own": True})
        cli.set_agents([
            {"id": "unres-fable-1", "provider": "claude/claude-fable-5-2", "status": "running", "archivedAt": None, "labels": {}},
        ])
        rc, _, err = cli("reserve", "--kinds", "frontier", "--pool", "claude", "--holder", "ME", "--estimate", "20")
        assert rc == 75 and "headroom" in err and "17.0% left" in err
        # Requesting 15% fits in 17% left
        rc, _, err = cli("reserve", "--kinds", "frontier", "--pool", "claude", "--holder", "ME", "--estimate", "15")
        assert rc == 0, err


@pytest.mark.parametrize("bad_env", [
    {"ROUTE_AGENT_PASEO_LS_JSON": "", "ROUTE_AGENT_PASEO": "off"},
    {"ROUTE_AGENT_PASEO_LS_JSON": "/nonexistent/paseo-ls.json"},
])
def test_unreadable_paseo_census_fails_closed_everywhere(cli, path, monkeypatch, bad_env):
    for k, v in bad_env.items():
        monkeypatch.setenv(k, v)
    r._reset_paseo_cache()
    rc, _, err = cli("reserve", "--kinds", "frontier", "--pool", "codex", "--holder", "ME")
    assert rc == 75 and "census unreadable, failing closed" in err
    assert not path.exists()
    rc, out, _ = cli("plan", "--kinds", "frontier,code", "--json")
    assert rc == 0
    slices = json.loads(out)["slices"]
    assert slices[0]["service"] is None and "census unreadable, failing closed" in slices[0]["why"]
    assert slices[1]["service"] is not None
    rc, out, _ = cli("adjust", "--kinds", "frontier,code", "--dry-run", "--json")
    adj = json.loads(out)["slices"]
    assert adj[0]["service"] is None and "census unreadable, failing closed" in adj[0]["why"]
    assert adj[1]["service"] is not None
    rc, _, err = cli("ls", "--pool", "codex")
    assert rc == 1 and "census unreadable, failing closed" in err


def test_malformed_paseo_census_payload_fails_closed(cli, tmp_path, monkeypatch):
    for name, body in (("not-array.json", '{"id": "x"}'), ("bad-entry.json", '["not-a-dict"]'),
                       ("missing-id.json", '[{"provider": "codex/gpt-6.2-astra", "status": "running"}]')):
        p = tmp_path / name
        p.write_text(body)
        monkeypatch.setenv("ROUTE_AGENT_PASEO_LS_JSON", str(p))
        rc, _, err = cli("reserve", "--kinds", "frontier", "--pool", "codex", "--holder", "ME")
        assert rc == 75 and "census unreadable, failing closed" in err, name
        rc, _, err = cli("ls", "--json")
        assert rc == 1 and "census unreadable, failing closed" in err, name


# -- Round-1 adversary regression tests (PR #1350: HIGH-1, MEDIUM-1..5, LOW-6) --------------------------------------

def test_single_held_row_credits_at_most_one_live_frontier_consumer_and_counts_excess_as_unreserved(cli, monkeypatch):
    """HIGH-1: manual attach / reserve --consumer adding multiple live IDs to 1 held row credits only 1; excess is unreserved."""
    monkeypatch.setattr(r, "kind_rows", lambda *a, **kw: [])
    gate = {**r.ade_gates.FRONTIER_DEFAULTS, "frontier1_judged": 1}
    with mock.patch.object(r, "frontier_gate", return_value=gate):
        cli.state["quota"] = dict(IDLE, claude={"remaining": 90.0, "sublimits": {"fable": 80.0},
                                                "sublimit_ages": {"fable": 5.0}, "age_s": 5.0, "age_own": True})
        rc, out, _ = cli("reserve", "--kinds", "frontier", "--pool", "claude", "--holder", "A",
                         "--consumer", "fable-1", "--consumer", "fable-2", "--estimate", "8", "--json")
        assert rc == 0
        cli.set_agents([
            {"id": "fable-1", "provider": "claude/claude-fable-5-2", "status": "running", "archivedAt": None, "labels": {}},
            {"id": "fable-2", "provider": "claude/claude-fable-5-2", "status": "running", "archivedAt": None, "labels": {}},
        ])
        # Both the reservation and the excess live agent consume Fable headroom.
        rc, _, err = cli("reserve", "--kinds", "frontier", "--pool", "claude", "--holder", "B", "--estimate", "75")
        assert rc == 75 and "headroom" in err
        ls_rows = json.loads(cli("ls", "--pool", "claude", "--json")[1])
        assert [(x["state"], x["id"]) for x in ls_rows] == [("held", json.loads(out)["id"]), ("unreserved", "fable-2")]


def test_claim_launch_is_atomic_across_processes_and_enforces_owner_and_single_use(path, tmp_path):
    """HIGH-1: atomic claim_launch under flock allows exactly 1 winner, enforces holder & pool, unclaim frees on definite fail."""
    row = take(path, pool="codex", holder="LEAD-A", now=T0)
    with pytest.raises(led.Refused, match="held by 'LEAD-A'"):
        led.claim_launch(row["id"], claim_token="tok-bad", allowed_holders={"LEAD-B"}, peers={"codex"}, now=T0 + 1, path=path)
    with pytest.raises(led.Refused, match="is for pool 'codex'"):
        led.claim_launch(row["id"], claim_token="tok-bad", allowed_holders={"LEAD-A"}, peers={"claude"}, now=T0 + 1, path=path)

    script = tmp_path / "claim_racer.py"
    script.write_text(textwrap.dedent(f"""
        import sys
        from pathlib import Path
        sys.path.insert(0, {str(ROOT / "bin")!r})
        import ade_frontier_reservations as led
        go = Path(sys.argv[2])
        while not go.exists():
            pass
        try:
            led.claim_launch(sys.argv[3], claim_token=sys.argv[1], allowed_holders={{"LEAD-A"}},
                             peers={{"codex"}}, now={T0 + 5!r}, path=Path(sys.argv[4]))
        except led.Refused:
            sys.exit(3)
        except Exception as exc:
            print(exc, file=sys.stderr); sys.exit(1)
        """))
    go = tmp_path / "go-claim"
    procs = [subprocess.Popen([sys.executable, "-I", str(script), f"tok-{i}", str(go), row["id"], str(path)],
                              stderr=subprocess.PIPE, text=True) for i in range(4)]
    time.sleep(0.8)
    go.touch()
    codes = [p.wait(timeout=60) for p in procs]
    assert sorted(codes) == [0, 3, 3, 3], [p.stderr.read() for p in procs]
    claimed = led.read_rows(path)[0]
    tok = claimed["launch_claim"]
    assert isinstance(tok, str) and tok.startswith("tok-")
    # unclaim_launch releases on definite pre-spawn failure so another launch can claim
    assert led.unclaim_launch(row["id"], claim_token="wrong-tok", now=T0 + 6, path=path) is False
    assert led.unclaim_launch(row["id"], claim_token=tok, now=T0 + 6, path=path) is True
    assert "launch_claim" not in led.read_rows(path)[0]
    led.claim_launch(row["id"], claim_token="tok-final", allowed_holders={"LEAD-A"}, peers={"codex"}, now=T0 + 7, path=path)
    assert led.attach(row["id"], ["agent-1"], claim_token="wrong-tok", now=T0 + 8, path=path) is None
    got = led.attach(row["id"], ["agent-1"], claim_token="tok-final", now=T0 + 8, path=path)
    assert got is not None and got["consumers"] == ["agent-1"]
    with pytest.raises(led.Refused, match="already claimed/assigned"):
        led.claim_launch(row["id"], claim_token="tok-second", allowed_holders={"LEAD-A"}, peers={"codex"}, now=T0 + 9, path=path)


@pytest.mark.parametrize("bad_row", [
    {"id": "a1", "provider": "codex/gpt-6.2-sol", "status": "running", "archived": "no", "labels": {}},
    {"id": "a1", "provider": "codex/gpt-6.2-sol", "status": "running", "archivedAt": "not-a-timestamp", "labels": {}},
    {"id": "a1", "provider": "codex/gpt-6.2-sol", "status": "running", "archivedAt": "2026-12-06T00:00:00", "labels": {}},
    {"id": "a1", "provider": "codex/gpt-6.2-sol", "status": "", "labels": {}},
    {"id": "a1", "provider": "codex/gpt-6.2-sol", "status": 123, "labels": {}},
    {"id": "a1", "provider": None, "status": "running", "labels": {}},
    {"id": "a1", "provider": 42, "status": "running", "labels": {}},
    {"id": "a1", "provider": "codex/gpt-6.2-sol", "model": 99, "status": "running", "labels": {}},
    {"id": "a1", "provider": "antigravity/gemini-4-neon", "status": "running"},
    {"id": "a1", "provider": "antigravity/gemini-4-neon", "status": "running", "labels": None},
    {"id": "a1", "provider": "antigravity/gemini-4-neon", "status": "running", "labels": ["ade.kind=frontier"]},
    {"id": "a1", "provider": "antigravity/gemini-4-neon", "status": "running", "labels": {"ade.kind": None}},
    {"id": "a1", "provider": "antigravity/gemini-4-neon", "status": "running", "labels": {"ade.kind": 1}},
])
def test_malformed_census_field_types_fail_closed_before_exclusion(cli, bad_row):
    """MEDIUM-1: invalid archived/archivedAt/status/provider/model/labels fail closed instead of being excluded."""
    cli.set_agents([bad_row])
    rc, _, err = cli("reserve", "--kinds", "frontier", "--pool", "codex", "--holder", "ME")
    assert rc == 75 and "census unreadable, failing closed" in err, bad_row
    rc, out, _ = cli("plan", "--kinds", "frontier,code", "--json")
    slices = json.loads(out)["slices"]
    assert slices[0]["service"] is None and "census unreadable, failing closed" in slices[0]["why"]
    assert slices[1]["service"] is not None
    rc, _, err = cli("ls", "--json")
    assert rc == 1 and "census unreadable, failing closed" in err


@pytest.mark.parametrize("agent_row", [
    {"id": "u1", "provider": "codex", "status": "running", "archivedAt": None, "labels": {}},
    {"id": "u2", "provider": "claude", "status": "running", "archivedAt": None, "labels": {}},
    {"id": "u3", "provider": "claude-mit/claude-fable-5-2", "status": "running", "archivedAt": None, "labels": {}},
    {"id": "u4", "provider": "claude-mit", "status": "running", "archivedAt": None, "labels": {}},
    {"id": "u5", "provider": "unknown-prov/gpt-6.2-astra", "status": "running", "archivedAt": None, "labels": {}},
    {"id": "u6", "provider": "unknown-prov/foo", "status": "running", "archivedAt": None, "labels": {"ade.kind": "frontier"}},
])
def test_unset_models_and_named_provider_profiles_fail_closed_in_census(cli, agent_row):
    """MEDIUM-2: unset models on frontier-capable providers and unmapped frontier profiles fail closed in census."""
    cli.set_agents([agent_row])
    rc, _, err = cli("reserve", "--kinds", "frontier", "--pool", "codex", "--holder", "ME")
    assert rc == 75 and "census unreadable, failing closed" in err, agent_row
    rc, _, err = cli("ls", "--json")
    assert rc == 1 and "census unreadable, failing closed" in err, agent_row


def test_explicit_non_frontier_model_on_named_profile_is_allowed_in_census(cli):
    """MEDIUM-2 positive control: claude-mit running an explicit non-frontier model is non-frontier."""
    cli.set_agents([
        {"id": "pro-sonnet", "provider": "claude-mit/claude-sonnet-5-5", "status": "running",
         "archivedAt": None, "labels": {"ade.kind": "code"}},
    ])
    assert json.loads(cli("ls", "--json")[1]) == []
    assert cli("reserve", "--kinds", "frontier", "--pool", "codex", "--holder", "ME")[0] == 0


def test_pruned_release_watermark_blocks_inflight_caller_with_older_or_unverified_reading(cli, path, monkeypatch):
    """MEDIUM-3: pruning a reconciled+timed-out settling row records a per-pool watermark that blocks older readers."""
    clock = {"t": T0}
    monkeypatch.setattr(time, "time", lambda: clock["t"])
    monkeypatch.setattr(led.time, "time", lambda: clock["t"])
    row = led.reserve(pool="codex", holder="A", peers=set(), estimate_pct=20.0, now=T0, path=path)
    led.release(row["id"], now=T0 + 100, path=path)
    past = T0 + 100 + led.SETTLE_MAX_S + 10
    clock["t"] = past

    # Caller B has a fresh post-release reading -> prunes codex row while reserving claude, recording codex watermark = T0 + 100
    led.reserve(pool="claude", holder="B", peers=set(), estimate_pct=8.0, now=past,
                reading_at=lambda r: T0 + 200, path=path)
    rows_after, wm = led.read_state(path)
    assert [x["pool"] for x in rows_after] == ["claude"] and wm == {"codex": T0 + 100}

    # In-flight Caller A still holds a PRE-release codex reading (age_s=2500 -> captured before T0+100)
    cli.state["quota"] = dict(IDLE, codex={"remaining": 90.0, "age_s": 2500.0, "age_own": True},
                              claude={"remaining": 90.0, "age_s": 5.0, "age_own": True})
    rc, _, err = cli("reserve", "--kinds", "frontier", "--pool", "codex", "--holder", "ME")
    assert rc == 75 and "watermark" in err and "aiuse --available --live" in err
    rc, out, _ = cli("plan", "--kinds", "frontier", "--exclude", "claude", "--exclude-pool", "antigravity-neon",
                     "--exclude-pool", "cursor-grok", "--json")
    sl = json.loads(out)["slices"][0]
    assert sl["service"] is None and "watermark" in sl["why"] and "aiuse --available --live" in sl["why"]

    # Once Caller A refreshes codex quota (age_s=5 -> captured after T0+100), reserve and plan succeed!
    cli.state["quota"] = dict(IDLE, codex={"remaining": 90.0, "age_s": 5.0, "age_own": True},
                              claude={"remaining": 90.0, "age_s": 5.0, "age_own": True})
    assert cli("reserve", "--kinds", "frontier", "--pool", "codex", "--holder", "ME")[0] == 0


def test_reserve_rechecks_settlement_deadline_against_post_census_clock(path, monkeypatch):
    """MEDIUM-3: a settling row crossing settle_until DURING the census callback still fails admission closed."""
    row = led.reserve(pool="codex", holder="A", peers=set(), estimate_pct=20.0, now=T0, path=path)
    rel = led.release(row["id"], now=T0 + 100, path=path)
    clock = {"t": rel["settle_until"] - 1.0}  # 1 s before timeout at lock acquisition
    monkeypatch.setattr(led.time, "time", lambda: clock["t"])

    def slow_census(keep):
        clock["t"] = rel["settle_until"] + 2.0  # crosses settlement deadline during census!
        return []

    with pytest.raises(led.Refused, match=rf"timed out.*{row['id']}"):
        led.reserve(pool="codex", holder="B", peers=set(), estimate_pct=20.0,
                    unreserved=slow_census, reading_at=None, path=path)
    assert [x["id"] for x in led.read_rows(path)] == [row["id"]]


def test_canned_paseo_ls_json_fails_closed_against_production_ledger(cli, tmp_path, monkeypatch):
    """MEDIUM-4: ROUTE_AGENT_PASEO_LS_JSON cannot substitute for the live census when using the production ledger."""
    empty = tmp_path / "empty-ls.json"
    empty.write_text("[]")
    monkeypatch.setenv("ROUTE_AGENT_PASEO_LS_JSON", str(empty))
    for ledger_val in (None, str(led.DEFAULT_LEDGER_PATH)):
        if ledger_val is None:
            monkeypatch.delenv("ADE_FRONTIER_RESERVATIONS", raising=False)
        else:
            monkeypatch.setenv("ADE_FRONTIER_RESERVATIONS", ledger_val)
        rows, why = r._read_live_paseo_rows()
        assert rows is None and "production frontier ledger" in why


def test_attach_refuses_settling_row(cli, path):
    """MEDIUM-5: attach requires active held state and refuses a released settling row (CLI exit 66)."""
    rc, out, _ = cli("reserve", "--kinds", "frontier", "--pool", "codex", "--json")
    assert rc == 0
    rid = json.loads(out)["id"]
    assert cli("release", rid)[0] == 0
    rc, _, err = cli("attach", rid, "--consumer", "late-agent")
    assert rc == 66 and "held" in err
    assert led.read_rows(path)[0]["consumers"] == []


def test_frontier_plan_dispatch_includes_reservation_placeholder_before_separator(cli, monkeypatch):
    """LOW-6: placed frontier Choice.dispatch includes `--reservation '<reservation>'` before `--`, cleared by --reservation ID."""
    lead = "8cd86203-d33b-49db-abde-9baba52bcf61"
    monkeypatch.setenv("PASEO_AGENT_ID", lead)
    rc, out, _ = cli("plan", "--kinds", "frontier", "--lead", lead, "--slice", "rev1", "--cwd", "/repo", "--json")
    assert rc == 0
    sl = json.loads(out)["slices"][0]
    assert "--reservation '<reservation>' -- --provider " in sl["dispatch"]
    assert any("no --reservation" in w for w in sl["dispatch_warnings"])
    rc, out, _ = cli("plan", "--kinds", "frontier", "--lead", lead, "--slice", "rev1", "--cwd", "/repo",
                     "--reservation", "fr-bound-9", "--json")
    assert rc == 0
    sl2 = json.loads(out)["slices"][0]
    assert "--reservation fr-bound-9 -- --provider " in sl2["dispatch"]
    assert sl2["dispatch_warnings"] == []


# -- Round-2 adversary & review-bot regression tests ---------------------------------------------------------------

def test_pending_launch_claim_blocks_release_and_survives_ttl_expiry(cli, path, monkeypatch):
    """Round-2 HIGH-1: pending launch_claim refuses release / release --unused and stays charged past TTL expiry."""
    clock = {"t": T0}
    monkeypatch.setattr(time, "time", lambda: clock["t"])
    monkeypatch.setattr(led.time, "time", lambda: clock["t"])
    row = led.reserve(pool="codex", holder="LEAD-A", peers=set(), estimate_pct=60.0, ttl=60.0, now=T0, path=path)
    led.claim_launch(row["id"], claim_token="tok-1", allowed_holders={"LEAD-A"}, peers={"codex"}, now=T0 + 5, path=path)

    # Both release and release --unused must refuse while launch_claim is pending (CLI exit 75)
    for unused in (False, True):
        with pytest.raises(led.Refused, match="pending launch claim"):
            led.release(row["id"], unused=unused, now=T0 + 10, path=path)
    rc, _, err = cli("release", row["id"])
    assert rc == 75 and "pending launch claim" in err
    rc, _, err = cli("release", row["id"], "--unused")
    assert rc == 75 and "pending launch claim" in err
    assert led.read_rows(path)[0].get("launch_claim") == "tok-1"

    # Past TTL expiry: row stays held/active and blocks competing reserve AND plan (never silently pruned)
    past = T0 + 120.0
    clock["t"] = past
    assert led.is_held(led.read_rows(path)[0], past) is True
    assert [x["id"] for x in led.view(now=past, path=path).rows] == [row["id"]]
    with pytest.raises(led.Refused, match="charged"):
        led.reserve(pool="codex", holder="LEAD-B", peers=set(), estimate_pct=20.0, now=past, path=path,
                    admit=lambda rows: "pending launch is charged" if rows else None)
    assert [x["id"] for x in led.read_rows(path)] == [row["id"]]
    # Even same-holder plan sees the pending launch claim as occupied
    rc, out, _ = cli("plan", "--kinds", "frontier", "--holder", "LEAD-A", "--exclude", "claude",
                     "--exclude-pool", "antigravity-neon", "--exclude-pool", "cursor-grok", "--json")
    assert rc == 0 and json.loads(out)["slices"][0]["service"] is None
    # Unexpired attach clears launch_claim atomically, after which release works cleanly
    clock["t"] = T0 + 20.0
    got = led.attach(row["id"], ["agent-real-1"], claim_token="tok-1", now=T0 + 20.0, path=path)
    assert got is not None and "launch_claim" not in got and got["consumers"] == ["agent-real-1"]
    rel = led.release(row["id"], now=T0 + 30.0, path=path)
    assert rel is not None and rel["state"] == "settling"


def test_attach_refuses_tokenless_when_claimed_and_enforces_strict_binding(cli, path):
    """Round-2 MEDIUM-5: tokenless attach fails on pending launch_claim; token attach rejects competing consumers and clears claim."""
    row = led.reserve(pool="codex", holder="LEAD-A", peers=set(), estimate_pct=20.0, ttl=600.0, now=T0, path=path)
    led.claim_launch(row["id"], claim_token="tok-1", allowed_holders={"LEAD-A"}, peers={"codex"}, now=T0 + 1, path=path)

    # Tokenless attach (API + CLI) must fail while launch_claim is pending
    assert led.attach(row["id"], ["rogue-agent"], now=T0 + 2, path=path) is None
    rc, _, _ = cli("attach", row["id"], "--consumer", "rogue-agent")
    assert rc == 66
    saved = led.read_rows(path)[0]
    assert saved["consumers"] == [] and saved["launch_claim"] == "tok-1"

    # Expired TTL also refuses token-authenticated attach (keeping launch_claim charged instead of reporting covered)
    assert led.attach(row["id"], ["agent-1"], claim_token="tok-1", now=T0 + 700.0, path=path) is None
    assert led.read_rows(path)[0]["launch_claim"] == "tok-1"

    # Competing consumer already on row refuses token-authenticated attach
    raw, wm = led.read_state(path)
    raw[0]["consumers"] = ["other-agent"]
    led._write_state(path, raw, wm)
    assert led.attach(row["id"], ["agent-1"], claim_token="tok-1", now=T0 + 5, path=path) is None
    assert led.read_rows(path)[0]["launch_claim"] == "tok-1"

    # Clean claimed row: token-authenticated attach binds consumer and atomically clears launch_claim
    raw[0]["consumers"] = []
    led._write_state(path, raw, wm)
    got = led.attach(row["id"], ["agent-1"], claim_token="tok-1", now=T0 + 6, path=path)
    assert got is not None and got["consumers"] == ["agent-1"] and "launch_claim" not in got
    assert "launch_claim" not in led.read_rows(path)[0]


def test_provider_ancestry_checks_full_profile_before_mcp_strip_and_uses_native_is_default():
    """Round-2 MEDIUM-2: registered full profile wins over -mcp-* stripping; only native models[].isDefault resolves defaults."""
    meta = {
        "codex-mcp-claude": {"extends": "claude"},
        "claude-mcp-chrome-devtools": {"extends": "claude", "label": "Claude (chrome)"},
        "claude-mcp-alt": {"extends": "claude", "env": {"CLAUDE_CONFIG_DIR": "/tmp/alt"}},
        "codex": {"defaultModel": "gpt-6.2-sol", "default_model": "gpt-6.2-sol", "model": "gpt-6.2-sol"},
        "codex-native-sol": {
            "extends": "codex",
            "models": [{"id": "gpt-6.2-sol", "label": "Sol", "isDefault": True}],
        },
        "codex-native-override": {
            "extends": "codex",
            "models": [{"id": "gpt-6.2-sol", "label": "Sol", "isDefault": True}],
            "additionalModels": [{"id": "gpt-6.2-astra", "label": "Astra", "isDefault": True}],
        },
        "codex-ambig": {
            "extends": "codex",
            "models": [
                {"id": "gpt-6.2-sol", "label": "Sol", "isDefault": True},
                {"id": "gpt-6.2-astra", "label": "Astra", "isDefault": True},
            ],
        },
    }
    # Full profile checked BEFORE -mcp-* strip: codex-mcp-claude extends claude, NOT codex!
    stem, root, is_named, dmod = r._resolve_provider_ancestry("codex-mcp-claude", provider_meta=meta)
    assert (stem, root, is_named, dmod) == ("codex-mcp-claude", "claude", True, "")
    assert r.classify_frontier_consumer("codex-mcp-claude", provider_meta=meta)[0] == "indeterminate"
    assert r.classify_frontier_consumer("codex-mcp-claude/gpt-6.2-astra", provider_meta=meta)[0] == "indeterminate"
    assert r.classify_frontier_consumer("codex-mcp-claude/fable", provider_meta=meta)[0] == "indeterminate"

    # Benign registered -mcp-* matching prefix without account-switching env shares claude pool
    assert r.classify_frontier_consumer("claude-mcp-chrome-devtools/claude-fable-5-2", provider_meta=meta) == ("frontier", "claude", None)
    # Account-switching env on -mcp-* fails closed on frontier
    assert r.classify_frontier_consumer("claude-mcp-alt/claude-fable-5-2", provider_meta=meta)[0] == "indeterminate"

    # Unverified scalar defaultModel/default_model/model keys are IGNORED -> codex unset model fails closed!
    assert r.classify_frontier_consumer("codex", provider_meta=meta)[0] == "indeterminate"
    # Native Paseo models[].isDefault works: non-frontier default -> non_frontier; additionalModels override -> frontier/indeterminate
    assert r.classify_frontier_consumer("codex-native-sol", provider_meta=meta) == ("non_frontier", None, None)
    assert r.classify_frontier_consumer("codex-native-override", provider_meta=meta)[0] == "indeterminate"
    assert r.classify_frontier_consumer("codex-ambig", provider_meta=meta)[0] == "indeterminate"
    # Native models[].isDefault directly on base codex resolves frontier default to codex pool
    base_meta = {"codex": {"models": [{"id": "gpt-6.2-astra", "label": "Astra", "isDefault": True}]}}
    assert r.classify_frontier_consumer("codex", provider_meta=base_meta) == ("frontier", "codex", None)


def test_adjust_recomputes_clock_after_lock_wait_and_on_lock_busy(cli, path, tmp_path, monkeypatch):
    """Round-2 MEDIUM-3: adjust samples a fresh clock AFTER acquiring or failing its 30s lock (both branches)."""
    import route_adjust as ra

    monkeypatch.setenv("ADE_ROUTE_ADJUST_DIR", str(tmp_path / "adj"))
    row = led.reserve(pool="codex", holder="A", peers=set(), estimate_pct=20.0, now=T0, path=path)
    rel = led.release(row["id"], now=T0 + 100, path=path)
    # Before lock wait: 5s before settlement deadline
    clock = {"t": rel["settle_until"] - 5.0}
    monkeypatch.setattr(time, "time", lambda: clock["t"])
    monkeypatch.setattr(led.time, "time", lambda: clock["t"])
    monkeypatch.setattr(ra.time, "time", lambda: clock["t"])
    cli.state["quota"] = dict(IDLE, codex={"remaining": 90.0, "age_s": 5000.0, "age_own": True})

    # Branch 1: lock acquired after waiting 15s (crosses settle_until during wait) -> codex must be unrouted!
    @contextlib.contextmanager
    def slow_lock(_directory):
        clock["t"] = rel["settle_until"] + 10.0
        yield

    monkeypatch.setattr(ra, "locked", slow_lock)
    rc, out, _ = cli("adjust", "--kinds", "frontier", "--exclude", "claude", "--exclude-pool", "antigravity-neon",
                     "--exclude-pool", "cursor-grok", "--json")
    assert rc == r.ADJUST_EXIT_REFUSED
    sl = json.loads(out)["slices"][0]
    assert sl["service"] is None and "timed out" in sl["why"] and row["id"] in sl["why"]

    # Branch 2: lock busy fallback after 30s timeout (crosses settle_until during wait) -> codex must STILL be unrouted!
    clock["t"] = rel["settle_until"] - 5.0

    @contextlib.contextmanager
    def busy_lock(_directory):
        clock["t"] = rel["settle_until"] + 25.0
        raise ra.LockBusy("lock busy for 30s")
        yield  # pragma: no cover

    monkeypatch.setattr(ra, "locked", busy_lock)
    rc, out, err = cli("adjust", "--kinds", "frontier", "--exclude", "claude", "--exclude-pool", "antigravity-neon",
                       "--exclude-pool", "cursor-grok", "--json")
    assert rc == r.ADJUST_EXIT_REFUSED and "lock busy" in err
    sl2 = json.loads(out)["slices"][0]
    assert sl2["service"] is None and "timed out" in sl2["why"] and row["id"] in sl2["why"]


def test_paseo_agent_rows_live_census_includes_background_flag(monkeypatch):
    """CodeRabbit #4816582916: live census passes --background (without -a) so background agents are counted."""
    monkeypatch.delenv("ROUTE_AGENT_PASEO_LS_JSON", raising=False)
    r._reset_paseo_cache()
    seen: list[list[str]] = []

    def fake_paseo_json(cmd):
        seen.append(list(cmd))
        return [], "ok"

    monkeypatch.setattr(r, "_paseo_json", fake_paseo_json)
    rows, why = r.paseo_agent_rows(include_archived=False, bypass_memo=True)
    assert rows == [] and why == "ok"
    assert seen == [["ls", "--background", "-g"]]
    rows2, _ = r.paseo_agent_rows(include_archived=True, bypass_memo=True)
    assert rows2 == [] and seen[-1] == ["ls", "-a", "-g"]


def test_retired_cursor_models_cannot_claim_frontier_slices():
    """CodeRabbit #4816582919: ade.kind=frontier marks cursor/auto as frontier without mischarging cursor-grok."""
    assert r.classify_frontier_consumer("cursor/auto", kind="frontier") == ("indeterminate", None, "cursor: never_route")
    assert r.classify_frontier_consumer("cursor/grok-4", kind="frontier") == ("indeterminate", None, "cursor: never_route")
    assert r.classify_frontier_consumer("cursor/grok-4", kind="code") == ("non_frontier", None, None)


def test_unreserved_consumer_estimate_is_conservative_against_repo_label(cli, monkeypatch):
    """Round-3 LOW-7: uncorroborated ade.repo label cannot lower unreserved consumer estimate below global floor."""
    monkeypatch.setattr(r, "kind_rows", lambda *a, **kw: [])
    cli.set_agents([
        {"id": "astra-tendcf", "provider": "codex/gpt-6.2-astra", "status": "running", "archivedAt": None,
         "labels": {"ade.repo": "tendcf"}},
        {"id": "astra-global", "provider": "codex/gpt-6.2-astra", "status": "running", "archivedAt": None,
         "labels": {}},
    ])
    rows = json.loads(cli("ls", "--pool", "codex", "--json")[1])
    by_id = {x["id"]: x["estimate_pct"] for x in rows}
    assert by_id == {"astra-tendcf": 60.0, "astra-global": 60.0}
    # If a repo override is HIGHER than global, max(global, repo) charges the higher conservative amount
    real_default = r.default_frontier_estimate
    monkeypatch.setattr(r, "default_frontier_estimate", lambda pool, q=None, repo=None: 85.0 if repo == "strict-repo" else real_default(pool, q, repo))
    cli.set_agents([
        {"id": "astra-strict", "provider": "codex/gpt-6.2-astra", "status": "running", "archivedAt": None,
         "labels": {"ade.repo": "strict-repo"}},
    ])
    rows2 = json.loads(cli("ls", "--pool", "codex", "--json")[1])
    assert rows2[0]["estimate_pct"] == 85.0


def test_claude_frontier_floor_uses_subtracted_headroom(cli, monkeypatch):
    """CodeRabbit #4816582943: Claude cap-2 check evaluates against subtracted quota headroom, not raw snapshot."""
    monkeypatch.setattr(r, "kind_rows", lambda *a, **kw: [])
    gate = {**r.ade_gates.FRONTIER_DEFAULTS, "frontier1_judged": 1,
                "frontier1_window_min_left": 30.0, "frontier1_min_left": 15.0}
    now_iso = r.ade_gates.iso(r.datetime.now(r.UTC))
    raw_state = {"checked_at": now_iso, "source": "aiuse", "remaining": 35.0, "fable_left": 50.0,
                 "windows": {"weekly": 35.0}, "unknown": None, "paseo_unknown": None}
    with mock.patch.object(r, "frontier_gate", return_value=gate), \
            mock.patch.object(r, "claude_quota_state", return_value=raw_state):
        # Raw Claude = 35% (>= 30% -> cap 2), 1 unreserved Fable subtracts 8% -> 27% (< 30% -> cap drops to 1!)
        cli.state["quota"] = dict(IDLE, claude={"remaining": 35.0, "windows": {"weekly": 35.0},
                                                "sublimits": {"fable": 50.0}, "sublimit_ages": {"fable": 5.0},
                                                "age_s": 5.0, "age_own": True})
        cli.set_agents([
            {"id": "unres-fable", "provider": "claude/claude-fable-5-2", "status": "running",
             "archivedAt": None, "labels": {}},
        ])
        rc, _, err = cli("reserve", "--kinds", "frontier", "--pool", "claude", "--holder", "ME", "--estimate", "8")
        assert rc == 75 and "frontier1_window_min_left" in err


# -- Round-3 adversary regression tests ---------------------------------------------------------------------------

def test_release_unused_refuses_held_row_with_bound_consumers(cli, path):
    """Round-3 HIGH-1: release --unused refuses (exit 75) whenever consumers is non-empty; normal release settles."""
    rc, out, _ = cli("reserve", "--kinds", "frontier", "--pool", "codex", "--holder", "ME",
                     "--consumer", "worker-1", "--json")
    assert rc == 0
    rid = json.loads(out)["id"]
    with pytest.raises(led.Refused, match="bound consumer"):
        led.release(rid, unused=True, path=path)
    rc, _, err = cli("release", rid, "--unused")
    assert rc == 75 and "bound consumer" in err
    assert led.read_rows(path)[0]["state"] == "held"
    # Normal settling release still works cleanly
    rc, out, _ = cli("release", rid, "--json")
    assert rc == 0 and json.loads(out)["state"] == "settling"


def test_recover_launch_handles_verified_consumer_and_settle_even_past_ttl(cli, path, monkeypatch):
    """Round-4 HIGH-1 & MEDIUM-3: recover requires verifiers, commits from post-verify clock, and --settle settles (never drops)."""
    clock = {"t": T0}
    monkeypatch.setattr(time, "time", lambda: clock["t"])
    monkeypatch.setattr(led.time, "time", lambda: clock["t"])

    # Python API: positive consumer recovery MUST require verify_consumer (Round-4 MEDIUM-3)
    with pytest.raises(ValueError, match="verify_consumer"):
        led.recover_launch("fr-x", holder="LEAD-A", consumer="a1", path=path)

    # Case 1: Stuck claim past original TTL where agent DID spawn with matching ade.launch_claim
    row = led.reserve(pool="codex", holder="LEAD-A", peers=set(), estimate_pct=20.0, ttl=60.0, now=T0, path=path)
    led.claim_launch(row["id"], claim_token="tok-spawn", allowed_holders={"LEAD-A"}, peers={"codex"}, now=T0 + 5, path=path)
    clock["t"] = T0 + 200.0  # past original until (T0 + 60)

    # Wrong holder refused
    cli.set_agents([
        {"id": "agent-spawned", "provider": "codex/gpt-6.2-astra", "status": "running", "archivedAt": None,
         "labels": {"ade.launch_claim": "tok-spawn"}},
    ])
    rc, _, err = cli("recover", row["id"], "--holder", "LEAD-B", "--consumer", "agent-spawned")
    assert rc == 75 and "held by 'LEAD-A'" in err

    # --settle without --operator-confirmed MUST refuse and state BOTH launcher-exited & daemon-in-flight preconditions (Round-5 HIGH-1, Round-7 MEDIUM-1)
    rc, _, err = cli("recover", row["id"], "--holder", "LEAD-A", "--settle")
    assert rc == 75 and "--operator-confirmed" in err
    assert "launcher has exited and cannot still submit" in err
    assert "no creation request is in flight on the daemon" in err
    assert led.read_rows(path)[0]["launch_claim"] == "tok-spawn"

    # CLI `recover --help` must also state BOTH launcher-exited & daemon-in-flight preconditions (Round-7 MEDIUM-1)
    rc_help, out_help, _ = cli("recover", "--help")
    help_flat = " ".join(out_help.split())
    assert rc_help == 0
    assert "launcher has exited and cannot still submit" in help_flat
    assert "no creation request is in flight on the Paseo daemon" in help_flat

    # --operator-confirmed with --consumer is a usage error (exit 2)
    rc, _, err = cli("recover", row["id"], "--holder", "LEAD-A", "--consumer", "agent-spawned", "--operator-confirmed")
    assert rc == 2 and "--operator-confirmed requires --settle" in err

    # --settle --operator-confirmed refused when matching LIVE agent exists in Paseo (prints shlex-quoted --consumer recovery hint!)
    rc, _, err = cli("recover", row["id"], "--holder", "LEAD-A", "--settle", "--operator-confirmed")
    assert rc == 75 and "agent-spawned" in err and "--consumer agent-spawned" in err
    assert led.read_rows(path)[0]["launch_claim"] == "tok-spawn"

    # --consumer with wrong/mismatched agent refused
    rc, _, err = cli("recover", row["id"], "--holder", "LEAD-A", "--consumer", "wrong-agent")
    assert rc == 75 and "not found in Paseo" in err

    # --consumer with verified matching ade.launch_claim succeeds even past original TTL, extends until from t_commit, clears claim
    rc, out, err = cli("recover", row["id"], "--holder", "LEAD-A", "--consumer", "agent-spawned", "--json")
    assert rc == 0, err
    rec = json.loads(out)
    assert rec["consumers"] == ["agent-spawned"] and "launch_claim" not in rec and rec["until"] > clock["t"]
    assert cli("release", row["id"], "--unused")[0] == 75
    assert cli("release", row["id"])[0] == 0

    # Case 2 (MEDIUM-3): Positive recovery where original TTL elapses DURING verification still commits unexpired hold from t_commit!
    clock["t"] = T0 + 300.0
    row_mid = led.reserve(pool="claude", holder="LEAD-A", peers=set(), estimate_pct=8.0, ttl=10.0, now=clock["t"], path=path)
    led.claim_launch(row_mid["id"], claim_token="tok-mid", allowed_holders={"LEAD-A"}, peers={"claude"}, now=clock["t"] + 1, path=path)

    def slow_verify(_row, _cid):
        clock["t"] += 25.0  # crosses original until (T0+310) while verifying!
        return None

    recovered = led.recover_launch(row_mid["id"], holder="LEAD-A", consumer="agent-mid",
                                   verify_consumer=slow_verify, ttl=120.0, path=path)
    assert recovered["consumers"] == ["agent-mid"] and "launch_claim" not in recovered
    assert recovered["until"] == pytest.approx(clock["t"] + 120.0) and recovered["until"] > clock["t"]
    assert led.release(row_mid["id"], now=clock["t"] + 1, path=path)["state"] == "settling"

    # Case 3 (Round-5 HIGH-1): --settle requires --operator-confirmed and transitions stuck pending claim to `settling` (NEVER drops!)
    clock["t"] = T0 + 500.0
    row2 = led.reserve(pool="antigravity-neon", holder="LEAD-A", peers=set(), estimate_pct=15.0, ttl=60.0, now=clock["t"], path=path)
    led.claim_launch(row2["id"], claim_token="tok-settle", allowed_holders={"LEAD-A"}, peers={"antigravity-neon"}, now=clock["t"] + 1, path=path)
    clock["t"] += 200.0  # past original until
    # Without --operator-confirmed, even with empty census, --settle MUST refuse and keep launch_claim charged!
    cli.set_agents([{"id": "unrelated", "provider": "codex/gpt-6.2-sol", "status": "idle", "archivedAt": None, "labels": {}}])
    rc, _, err = cli("recover", row2["id"], "--holder", "LEAD-A", "--settle")
    assert rc == 75 and "--operator-confirmed" in err
    assert led.read_rows(path)[-1].get("launch_claim") == "tok-settle"
    # Unreadable census fails closed even with --operator-confirmed
    saved_ls = r.os.environ["ROUTE_AGENT_PASEO_LS_JSON"]
    monkeypatch.setenv("ROUTE_AGENT_PASEO_LS_JSON", "/nonexistent/recover-ls.json")
    rc, _, err = cli("recover", row2["id"], "--holder", "LEAD-A", "--settle", "--operator-confirmed")
    assert rc == 75 and "census unreadable" in err
    # No live agent carries ade.launch_claim + --operator-confirmed -> transitions to `settling` at t_commit!
    monkeypatch.setenv("ROUTE_AGENT_PASEO_LS_JSON", saved_ls)
    cli.set_agents([{"id": "unrelated", "provider": "codex/gpt-6.2-sol", "status": "idle", "archivedAt": None, "labels": {}}])
    rc, out, err = cli("recover", row2["id"], "--holder", "LEAD-A", "--settle", "--operator-confirmed", "--json")
    assert rc == 0, err
    settled = json.loads(out)
    assert settled["state"] == "settling" and "launch_claim" not in settled
    assert settled["released_at"] == pytest.approx(clock["t"])
    assert settled["settle_until"] == pytest.approx(clock["t"] + led.SETTLE_MAX_S)
    # Row remains in ledger as settling until a verified post-release reading arrives!
    assert any(x["id"] == row2["id"] and x["state"] == "settling" for x in led.read_rows(path))


def test_symlink_ledger_and_lock_are_rejected_and_parent_dir_is_canonicalized(tmp_path, monkeypatch):
    """Round-4 HIGH-2: symlink ledger/lock paths fail closed with LedgerError; symlinked parent dirs canonicalize to one file/lock."""
    real_dir = tmp_path / "real"
    real_dir.mkdir()
    real_ledger = real_dir / "frontier-reservations.json"
    take(real_ledger, pool="codex", holder="A", now=T0)

    # 1. Symlink leaf ledger alias -> rejected everywhere and never treated as isolated
    alias = tmp_path / "alias-ledger.json"
    alias.symlink_to(real_ledger)
    monkeypatch.setenv("ADE_FRONTIER_RESERVATIONS", str(alias))
    assert led.is_isolated_ledger() is False
    with pytest.raises(led.LedgerError, match="symlink"):
        led.read_state(alias)
    assert led.view(path=alias).error and "symlink" in led.view(path=alias).error
    with pytest.raises(led.LedgerError, match="symlink"):
        take(alias, pool="claude", holder="B", now=T0 + 1)

    # 2. Symlinked .lock beside a regular ledger -> rejected with LedgerError
    locked_dir = tmp_path / "locktest"
    locked_dir.mkdir()
    target_lock = locked_dir / "decoy.lock"
    target_lock.write_text("")
    bad_ledger = locked_dir / "ledger.json"
    (locked_dir / "ledger.json.lock").symlink_to(target_lock)
    with pytest.raises(led.LedgerError, match="symlink"):
        take(bad_ledger, pool="codex", holder="A", now=T0)

    # 3. Symlinked parent directory canonicalizes to the exact same file & lock as real_dir
    dir_alias = tmp_path / "dir-alias"
    dir_alias.symlink_to(real_dir)
    via_alias = dir_alias / "frontier-reservations.json"
    row2 = take(via_alias, pool="claude", holder="B", now=T0 + 2)
    assert {x["id"] for x in led.read_rows(real_ledger)} >= {row2["id"]}
    assert not via_alias.is_symlink()


def test_claude_fable_sublimit_capture_age_blocks_reconciliation_and_watermark(path):
    """Round-3 & Round-4 MEDIUM-6: missing, borrowed, older, or stale Fable sublimit capture age blocks Claude reconciliation."""
    # Fresh Claude default row (age 5s) merged with OLDER (pre-release, non-stale) Fable cap row (age 600s)
    avail_old_fable = [
        {"provider": "claude", "pool_family": "default", "usable_now": True, "headroom_percent": 80.0,
         "binding_window": "weekly", "age_seconds": 5.0},
        {"provider": "claude", "pool_family": "fable", "usable_now": True, "headroom_percent": 60.0,
         "age_seconds": 600.0},
    ]
    pools_old = r._providers_from_available(avail_old_fable, age=5.0)
    assert pools_old["claude"]["sublimit_ages"]["fable"] == 600.0
    now = T0 + 500.0
    rel_at = T0 + 100.0
    read_old = r.reading_epoch(pools_old, now)
    assert read_old({"pool": "claude"}) == pytest.approx(now - 600.0)
    row = led.reserve(pool="claude", holder="A", peers=set(), estimate_pct=8.0, now=T0, path=path)
    rel = led.release(row["id"], now=rel_at, path=path)
    assert led.reconciled(rel, read_old) is False
    assert led.stale_watermarks_for({"claude": rel_at}, read_old) == {"claude": rel_at}

    # Nested model_sublimits entry WITHOUT its own age_seconds MUST NOT borrow parent pool age (Round-4 MEDIUM-6)
    avail_nested_no_age = [
        {"provider": "claude", "pool_family": "default", "usable_now": True, "headroom_percent": 80.0,
         "binding_window": "weekly", "age_seconds": 5.0,
         "model_sublimits": [{"pool_family": "fable", "usable_now": True, "headroom_percent": 60.0}]},
    ]
    pools_nested = r._providers_from_available(avail_nested_no_age, age=5.0)
    assert pools_nested["claude"]["sublimit_ages"].get("fable") is None
    assert r.reading_epoch(pools_nested, now)({"pool": "claude"}) is None

    # Claude reading with missing sublimits or missing sublimit_ages returns None (unreconciled)
    assert r.reading_epoch({"claude": {"remaining": 80.0, "age_s": 5.0, "age_own": True}}, now)({"pool": "claude"}) is None
    assert r.reading_epoch({"claude": {"remaining": 80.0, "sublimits": {"fable": 60.0}, "age_s": 5.0, "age_own": True}}, now)({"pool": "claude"}) is None

    # Stale Fable cap row (> STALE_SOFT -> sublimits["fable"] is None) -> reading_epoch returns None
    avail_stale_fable = [
        {"provider": "claude", "pool_family": "default", "usable_now": True, "headroom_percent": 80.0,
         "binding_window": "weekly", "age_seconds": 5.0},
        {"provider": "claude", "pool_family": "fable", "usable_now": True, "headroom_percent": 60.0,
         "age_seconds": 3000.0},
    ]
    pools_stale = r._providers_from_available(avail_stale_fable, age=5.0)
    assert pools_stale["claude"]["sublimits"]["fable"] is None
    assert r.reading_epoch(pools_stale, now)({"pool": "claude"}) is None

    # Fable cap row without own age (age_own=False) -> reading_epoch returns None
    avail_no_own_age = [
        {"provider": "claude", "pool_family": "default", "usable_now": True, "headroom_percent": 80.0,
         "binding_window": "weekly", "age_seconds": 5.0},
        {"provider": "claude", "pool_family": "fable", "usable_now": True, "headroom_percent": 60.0,
         "age_seconds": 5.0, "age_own": False},
    ]
    pools_unknown = r._providers_from_available(avail_no_own_age, age=5.0)
    assert pools_unknown["claude"]["sublimit_ages"]["fable"] is None
    assert r.reading_epoch(pools_unknown, now)({"pool": "claude"}) is None

    # Once BOTH default AND fable have fresh post-release capture ages (age 5s), Claude reconciles cleanly!
    avail_fresh = [
        {"provider": "claude", "pool_family": "default", "usable_now": True, "headroom_percent": 80.0,
         "binding_window": "weekly", "age_seconds": 5.0},
        {"provider": "claude", "pool_family": "fable", "usable_now": True, "headroom_percent": 60.0,
         "age_seconds": 5.0},
    ]
    pools_fresh = r._providers_from_available(avail_fresh, age=5.0)
    read_fresh = r.reading_epoch(pools_fresh, now)
    assert led.reconciled(rel, read_fresh) is True
    assert led.stale_watermarks_for({"claude": rel_at}, read_fresh) == {}


def test_adjust_rejects_invalid_reservation_cardinality_before_lock_or_state_write(cli, tmp_path, monkeypatch):
    """Round-4 LOW-7: adjust validates --reservation cardinality BEFORE acquiring ra.locked() or mutating state/events."""
    import route_adjust as ra

    adj_dir = tmp_path / "adj-r4"
    monkeypatch.setenv("ADE_ROUTE_ADJUST_DIR", str(adj_dir))
    lock_called = []

    @contextlib.contextmanager
    def forbid_lock(_directory):
        lock_called.append(True)
        yield

    monkeypatch.setattr(ra, "locked", forbid_lock)
    for bad_kinds in ("frontier,frontier", "code"):
        rc, _, err = cli("adjust", "--kinds", bad_kinds, "--reservation", "fr-bad")
        assert rc == 2 and "single-use frontier slot" in err
    assert lock_called == []
    assert not (adj_dir / "state.json").exists() and not (adj_dir / "events.jsonl").exists()


def test_coderabbit_round3_edge_cases(cli, path, monkeypatch):
    """CodeRabbit b9fc5fd2 edge cases: null reconciled_at, tilde ledger_path, single-frontier --reservation, assigned hold in plan."""
    # 1. Explicit null reconciled_at fails closed as LedgerError
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"schema": 1, "r": [], "reconciled_at": None}))
    with pytest.raises(led.LedgerError, match="reconciled_at"):
        led.read_state(path)
    path.unlink()

    # 2. ledger_path() expands '~' identically to is_isolated_ledger()
    monkeypatch.setenv("ADE_FRONTIER_RESERVATIONS", "~/.local/state/djbclark-ade/frontier-reservations.json")
    assert led.ledger_path() == led.DEFAULT_LEDGER_PATH and led.is_isolated_ledger() is False
    monkeypatch.setenv("ADE_FRONTIER_RESERVATIONS", str(path))

    # 3. --reservation in plan binds ONLY to the frontier slice and refuses multi-frontier or non-frontier plans
    lead = "8cd86203-d33b-49db-abde-9baba52bcf61"
    monkeypatch.setenv("PASEO_AGENT_ID", lead)
    rc, out, _ = cli("plan", "--kinds", "frontier,code", "--lead", lead, "--slice", "f1", "--slice", "c1",
                     "--cwd", "/repo", "--reservation", "fr-only", "--json")
    assert rc == 0
    sl_f, sl_c = json.loads(out)["slices"]
    assert "--reservation fr-only -- " in sl_f["dispatch"]
    assert "--reservation" not in sl_c["dispatch"]
    rc2, _, err2 = cli("plan", "--kinds", "frontier,frontier", "--lead", lead, "--reservation", "fr-only")
    assert rc2 == 2 and "single-use frontier slot" in err2

    # 4. Same-holder plan counts an already-assigned hold (non-empty consumers) against quota
    assigned = {**row_for("codex", "ME", est=60.0), "consumers": ["live-astra-1"]}
    rows = r.plan(["frontier"], quota=IDLE, reservations=[assigned], holder="ME",
                  exclude={"claude", "antigravity-neon", "antigravity-carbon", "cursor-grok"})
    assert rows[0][1] is None


def test_case_variant_and_same_directory_ledger_paths_are_never_isolated(tmp_path, monkeypatch):
    """Round-5 HIGH-2: APFS case-variant basenames and any file in DEFAULT_LEDGER_PATH.parent are NEVER isolated."""
    empty = tmp_path / "empty.json"
    empty.write_text("[]")
    monkeypatch.setenv("ROUTE_AGENT_PASEO_LS_JSON", str(empty))
    default_dir = led.DEFAULT_LEDGER_PATH.expanduser().parent
    for bad_path in (
        default_dir / "Frontier-Reservations.json",
        default_dir / "FRONTIER-RESERVATIONS.JSON",
        default_dir / "other-rehearsal.json",
    ):
        monkeypatch.setenv("ADE_FRONTIER_RESERVATIONS", str(bad_path))
        assert led.is_isolated_ledger() is False, bad_path
        rows, why = r._read_live_paseo_rows()
        assert rows is None and "production frontier ledger" in why, (bad_path, why)
        with pytest.raises(led.LedgerError, match="alternate frontier ledger path"):
            led.read_state()
    # Hardlinked ledger file fails closed with LedgerError (never splits lock/replace)
    iso_dir = tmp_path / "isolated"
    iso_dir.mkdir()
    real_iso = iso_dir / "frontier-reservations.json"
    take(real_iso, pool="codex", holder="A", now=T0)
    hardlink = tmp_path / "hardlinked-ledger.json"
    r.os.link(real_iso, hardlink)
    with pytest.raises(led.LedgerError, match="hardlinked"):
        led.read_state(hardlink)
    hardlink.unlink()
    # Distinct temp directory IS isolated
    monkeypatch.setenv("ADE_FRONTIER_RESERVATIONS", str(iso_dir / "frontier-reservations.json"))
    assert led.is_isolated_ledger() is True


def test_aged_copy_advances_nested_model_sublimits_age():
    """CodeRabbit #4817077315: _aged_copy advances nested model_sublimits[*].age_seconds on memo hits."""
    payload = {
        "age_seconds": 10.0,
        "available": [{
            "provider": "claude",
            "pool_family": "default",
            "age_seconds": 10.0,
            "model_sublimits": [{"pool_family": "fable", "age_seconds": 25.0, "headroom_percent": 60.0}],
        }],
    }
    aged, _ = r._aged_copy((payload, "aiuse"), 40.0)
    assert aged["age_seconds"] == pytest.approx(50.0)
    assert aged["available"][0]["age_seconds"] == pytest.approx(50.0)
    assert aged["available"][0]["model_sublimits"][0]["age_seconds"] == pytest.approx(65.0)
    # Cached source object must remain unmutated
    assert payload["available"][0]["model_sublimits"][0]["age_seconds"] == 25.0
    # Non-list malformed model_sublimits (e.g. int) must not crash _aged_copy (CodeRabbit #4817147679)
    malformed = {"age_seconds": 10.0, "available": [{"provider": "claude", "age_seconds": 10.0, "model_sublimits": 7}]}
    aged_bad, _ = r._aged_copy((malformed, "aiuse"), 5.0)
    assert aged_bad["available"][0]["age_seconds"] == pytest.approx(15.0)
    assert aged_bad["available"][0]["model_sublimits"] == 7


def test_production_ledger_pins_local_default_paseo_daemon_end_to_end(tmp_path, monkeypatch):
    """Round-5 MEDIUM-3: production ledger refuses non-default PASEO_HOME / target / binary overrides across census & recovery."""
    monkeypatch.delenv("ADE_FRONTIER_RESERVATIONS", raising=False)
    for var in (
        "PASEO_HOME", "PASEO_HOST", "PASEO_DAEMON_URL", "PASEO_TARGET",
        "ADE_WORKER_RUN_PASEO", "ADE_PASEO_BIN", "ROUTE_AGENT_PASEO", "ROUTE_AGENT_PASEO_BIN", "ROUTE_AGENT_PASEO_LS_JSON",
    ):
        monkeypatch.delenv(var, raising=False)
    assert led.production_daemon_error() is None
    # Explicit default ~/.paseo is allowed on production ledger
    monkeypatch.setenv("PASEO_HOME", str(Path.home() / ".paseo"))
    assert led.production_daemon_error() is None

    # Every non-default override fails closed on both _read_live_paseo_rows and _read_all_paseo_rows
    for var, bad_val in (
        ("PASEO_HOME", str(tmp_path / "alt-paseo-home")),
        ("PASEO_HOME", ""),
        ("PASEO_HOME", "   "),
        ("PASEO_HOME", f" {Path.home() / '.paseo'} "),
        ("PASEO_HOST", "http://127.0.0.1:19999"),
        ("PASEO_DAEMON_URL", "http://127.0.0.1:19999"),
        ("PASEO_TARGET", "remote-host"),
        ("ADE_WORKER_RUN_PASEO", "/tmp/fake-paseo"),
        ("ROUTE_AGENT_PASEO", "off"),
        ("ROUTE_AGENT_PASEO_BIN", "/tmp/fake-paseo"),
        ("ROUTE_AGENT_PASEO_LS_JSON", str(tmp_path / "ls.json")),
    ):
        monkeypatch.setenv(var, bad_val)
        err = led.production_daemon_error()
        assert err is not None and var in err, (var, bad_val, err)
        rows_live, why_live = r._read_live_paseo_rows()
        rows_all, why_all = r._read_all_paseo_rows()
        assert rows_live is None and var in why_live
        assert rows_all is None and var in why_all
        if var == "PASEO_HOME":
            monkeypatch.setenv("PASEO_HOME", str(Path.home() / ".paseo"))
        else:
            monkeypatch.delenv(var, raising=False)


def test_production_paseo_home_rejects_case_distinct_dir_and_pins_canonical_subprocess_env(tmp_path, monkeypatch):
    """Round-6 MEDIUM-1: no casefold bypass on case-sensitive paths, and production census passes canonical PASEO_HOME."""
    monkeypatch.delenv("ADE_FRONTIER_RESERVATIONS", raising=False)
    for var in (
        "PASEO_HOME", "PASEO_HOST", "PASEO_DAEMON_URL", "PASEO_TARGET",
        "ADE_WORKER_RUN_PASEO", "ADE_PASEO_BIN", "ROUTE_AGENT_PASEO", "ROUTE_AGENT_PASEO_BIN", "ROUTE_AGENT_PASEO_LS_JSON",
    ):
        monkeypatch.delenv(var, raising=False)

    # 1. Distinct case-variant path (non-existent, or distinct inode on case-sensitive FS) fails closed (no .casefold())
    fake_default = tmp_path / "case-check" / ".paseo"
    monkeypatch.setattr(led, "DEFAULT_PASEO_HOME", fake_default)
    monkeypatch.setenv("PASEO_HOME", str(tmp_path / "case-check" / ".PASEO"))
    err = led.production_daemon_error()
    assert err is not None and "PASEO_HOME" in err

    # 2. Same directory (or symlink pointing to it) passes and census forwards canonical PASEO_HOME to subprocess
    fake_default.mkdir(parents=True)
    symlink_home = tmp_path / "paseo-link"
    symlink_home.symlink_to(fake_default)
    monkeypatch.setenv("PASEO_HOME", str(symlink_home))
    assert led.production_daemon_error() is None

    seen_envs: list[dict[str, str] | None] = []

    def fake_run(cmd, *, env=None, capture_output=True, timeout=15, check=False):
        seen_envs.append(env)
        return mock.Mock(returncode=0, stdout=b"[]", stderr=b"")

    monkeypatch.setattr(r.shutil, "which", lambda _name: "/usr/local/bin/paseo")
    monkeypatch.setattr(r.subprocess, "run", fake_run)
    r._PASEO_LS_MEMO.clear()
    r._PASEO_LIVE_LS_MEMO.clear()
    rows_live, why_live = r._read_live_paseo_rows(bypass_memo=True)
    rows_all, why_all = r._read_all_paseo_rows(bypass_memo=True)
    assert rows_live == [] and why_live == "paseo ls --background -g --json"
    assert rows_all == [] and why_all == "paseo ls -a -g --json"
    assert len(seen_envs) == 2
    expected_home = str(fake_default.resolve())
    for sub_env in seen_envs:
        assert sub_env is not None and sub_env["PASEO_HOME"] == expected_home

    # 3. Round-8 MEDIUM-2, Round-9 MEDIUM-1 & Round-10 MEDIUM-1: native Paseo home expansion parity
    #    (`~`, `~/...`, `~//...`, `~///...` all stay under Path.home(); `~user` stays a literal relative path)
    tilde_home = tmp_path / "tilde-home"
    paseo_dir = tilde_home / ".paseo"
    paseo_dir.mkdir(parents=True)
    (paseo_dir / "config.json").write_text(json.dumps({
        "agents": {"providers": {"custom-astra": {"extends": "codex", "defaultModel": "gpt-6.2-astra"}}},
    }))
    monkeypatch.setenv("HOME", str(tilde_home))
    monkeypatch.setattr(led, "DEFAULT_PASEO_HOME", Path("~/.paseo"))
    assert led.resolve_paseo_home("~") == tilde_home
    assert led.resolve_paseo_home("~/") == tilde_home
    assert led.resolve_paseo_home("~//") == tilde_home
    assert led.resolve_paseo_home("~/.paseo") == paseo_dir
    assert led.resolve_paseo_home("~//.paseo") == paseo_dir
    assert led.resolve_paseo_home("~///.paseo") == paseo_dir
    for spell in ("~/.paseo", "~//.paseo", "~///.paseo"):
        monkeypatch.setenv("PASEO_HOME", spell)
        assert led.production_daemon_error() is None, spell
        provs = r._paseo_config_providers()
        assert provs.get("custom-astra", {}).get("defaultModel") == "gpt-6.2-astra", spell

    # 4a. Literal `~otheruser` directory stays a literal relative path matching native Paseo (never expands another user's home)
    lit_dir = tmp_path / "~otheruser"
    lit_dir.mkdir()
    (lit_dir / "config.json").write_text(json.dumps({
        "agents": {"providers": {"lit-fable": {"extends": "claude", "defaultModel": "claude-fable-5-2"}}},
    }))
    monkeypatch.chdir(tmp_path)
    assert led.resolve_paseo_home("~otheruser") == Path(r.os.getcwd()) / "~otheruser"
    monkeypatch.setenv("PASEO_HOME", "~otheruser")
    assert r._paseo_config_providers().get("lit-fable", {}).get("defaultModel") == "claude-fable-5-2"
    err_lit = led.production_daemon_error()
    assert err_lit is not None and "PASEO_HOME" in err_lit

    # 4b. Unresolvable `~no_such_user_xyz` never raises RuntimeError and fails closed on production guard
    assert led.resolve_paseo_home("~no_such_user_xyz") == Path(r.os.getcwd()) / "~no_such_user_xyz"
    monkeypatch.setenv("PASEO_HOME", "~no_such_user_xyz")
    assert r._paseo_config_providers() == {}
    err_nosuch = led.production_daemon_error()
    assert err_nosuch is not None and "PASEO_HOME" in err_nosuch


# -- auto-release of a held reservation whose consumers all finished (#1631) -----------------------------------------

def _agent(aid, status, *, archived_at=None, archived=None):
    row = {"id": aid, "provider": "codex/gpt-6.2-astra", "status": status, "archivedAt": archived_at, "labels": {}}
    if archived is not None:
        row["archived"] = archived
    return row


def _reserve_with(cli, *consumers, holder="OTHER", pool="codex", estimate="10"):
    argv = ["reserve", "--kinds", "frontier", "--pool", pool, "--holder", holder, "--estimate", estimate, "--json"]
    for c in consumers:
        argv += ["--consumer", c]
    rc, out, err = cli(*argv)
    assert rc == 0, err
    return json.loads(out)["id"]


def _ledger_row(path, rid):
    return next(x for x in led.read_rows(path) if x["id"] == rid)


def _audit_lines(path):
    audit = path.with_name(led.AUTO_RELEASE_AUDIT_NAME)
    return [json.loads(x) for x in audit.read_text().splitlines()] if audit.exists() else []


def test_auto_release_settles_a_held_row_when_every_consumer_is_closed_or_archived(cli, path):
    rid = _reserve_with(cli, "c-closed", "c-arch", "c-arch-bool")
    cli.set_agents([_agent("c-closed", "closed"), _agent("c-arch", "idle", archived_at="2026-12-18T00:00:00Z"),
                    _agent("c-arch-bool", "running", archived=True)])
    rc, out, err = cli("ls", "--json")
    assert rc == 0, err
    shown = json.loads(out)
    assert [x["state"] for x in shown] == ["settling"]
    row = _ledger_row(path, rid)
    assert row["state"] == "settling" and row["released_at"] > 0 and row["settle_until"] == row["released_at"] + led.SETTLE_MAX_S
    assert row["auto_released"]["consumers"] == {"c-closed": "closed", "c-arch": "archived", "c-arch-bool": "archived"}
    assert f"auto-released reservation {rid}" in err and "c-closed=closed" in err
    lines = _audit_lines(path)
    assert len(lines) == 1 and lines[0]["reservation"] == rid and lines[0]["operation"] == "auto-release"
    assert lines[0]["consumers"] == row["auto_released"]["consumers"]


def test_auto_release_matches_a_manual_release_and_is_idempotent(cli, path):
    rid = _reserve_with(cli, "c1")
    cli.set_agents([_agent("c1", "closed")])
    assert cli("ls")[0] == 0
    first = _ledger_row(path, rid)
    rc, _, err = cli("ls")
    assert rc == 0 and "auto-released" not in err
    cli("plan", "--kinds", "frontier", "--json")
    cli("reserve", "--kinds", "frontier", "--pool", "claude", "--holder", "ME", "--estimate", "5")
    assert _ledger_row(path, rid) == first                     # released_at and the audit record are not rewritten
    assert len(_audit_lines(path)) == 1
    # `release` after the auto-release is the usual idempotent no-op
    assert cli("release", rid)[0] == 0 and _ledger_row(path, rid) == first


def test_auto_release_keeps_the_slot_while_any_consumer_is_still_running_or_idle(cli, path):
    rid = _reserve_with(cli, "c-done", "c-live")
    for live in ("running", "idle", "initializing"):
        cli.set_agents([_agent("c-done", "closed"), _agent("c-live", live)])
        rc, _, err = cli("ls")
        assert rc == 0 and "auto-released" not in err and "left held" not in err      # a live consumer is the normal case: quiet
        assert _ledger_row(path, rid)["state"] == "held" and not _audit_lines(path)
    cli.set_agents([_agent("c-done", "closed"), _agent("c-live", "closed")])
    assert cli("plan", "--kinds", "frontier", "--json")[0] == 0           # plan reaches the same release path
    assert _ledger_row(path, rid)["state"] == "settling"


@pytest.mark.parametrize("census", ["missing", "unknown-status", "error-status", "bad-archived", "no-status", "duplicate",
                                    "unreadable", "not-an-array"])
def test_auto_release_fails_closed_when_the_consumer_census_is_incomplete(cli, path, census):
    rid = _reserve_with(cli, "c1", "c2")
    good = _agent("c1", "closed")
    if census == "unreadable":
        r.os.environ["ROUTE_AGENT_PASEO_LS_JSON"] = str(path.parent / "nope.json")
    elif census == "not-an-array":
        (path.parent / "paseo-ls.json").write_text("{}")
    else:
        cli.set_agents({
            "missing": [good],
            "unknown-status": [good, _agent("c2", "teleporting")],
            "error-status": [good, _agent("c2", "error")],
            "bad-archived": [good, {**_agent("c2", "closed"), "archived": "yes"}],
            "no-status": [good, {"id": "c2", "provider": "codex/gpt-6.2-astra", "labels": {}}],
            "duplicate": [good, _agent("c2", "closed"), _agent("c2", "closed")],
        }[census])
    cli("ls")
    cli("plan", "--kinds", "frontier", "--json")
    cli("reserve", "--kinds", "frontier", "--pool", "claude", "--holder", "ME", "--estimate", "5")
    row = _ledger_row(path, rid)
    assert row["state"] == "held" and "auto_released" not in row and not _audit_lines(path)


def test_auto_release_logs_why_an_incomplete_census_left_the_row_held(cli, path):
    rid = _reserve_with(cli, "c1", "c2")
    cli.set_agents([_agent("c1", "closed")])
    rc, _, err = cli("ls")
    assert rc == 0 and f"reservation {rid} left held" in err and "consumer 'c2' not found" in err
    cli.set_agents([_agent("c1", "closed"), _agent("c2", "teleporting")])
    assert "unknown consumer status: c2=teleporting" in cli("ls")[2]


def test_auto_release_never_touches_a_row_with_no_consumers(cli, path):
    rid = _reserve_with(cli)
    cli.set_agents([_agent("anything", "closed")])
    rc, _, err = cli("ls")
    assert rc == 0 and "auto-released" not in err
    assert _ledger_row(path, rid)["state"] == "held" and not _audit_lines(path)


def test_auto_release_skips_pending_launch_claims_and_expired_rows(path):
    pending = take(path, holder="A", consumers=["c1"])
    claimed = take(path, holder="B", consumers=[])
    led.claim_launch(claimed["id"], claim_token="tok", holder="B", path=path)
    calls: list[str] = []

    def census(row):
        calls.append(row["id"])
        return {c: "closed" for c in row["consumers"]}, None

    out = led.auto_release_terminal(census, now=T0 + 10, path=path)
    assert [d["id"] for d in out] == [pending["id"]] and calls == [pending["id"]]
    assert {x["id"]: x["state"] for x in led.read_rows(path)} == {pending["id"]: "settling", claimed["id"]: "held"}


def test_auto_release_ignores_an_expired_held_row_and_does_not_call_the_census(path):
    row = take(path, consumers=["c1"])
    calls: list[str] = []
    out = led.auto_release_terminal(lambda r_: calls.append(r_["id"]) or ({"c1": "closed"}, None),
                                    now=T0 + led.DEFAULT_TTL_S + 1, path=path)
    assert out == [] and calls == [] and led.read_rows(path)[0]["id"] == row["id"]


def test_auto_release_ledger_census_exception_or_bad_shape_keeps_the_row_held(path):
    row = take(path, consumers=["c1"])

    def boom(_row):
        raise RuntimeError("paseo exploded")

    out = led.auto_release_terminal(boom, now=T0 + 1, path=path)
    assert out[0]["released"] is False and out[0]["blocked"] == "incomplete" and "RuntimeError" in out[0]["reason"]
    for bad in (({}, None), (None, None), ({"c1": ""}, None), ({"c1": 3}, None), (None, "host offline")):
        got = led.auto_release_terminal(lambda _r, b=bad: b, now=T0 + 1, path=path)
        assert got[0]["released"] is False and got[0]["blocked"] == "incomplete"
    assert led.read_rows(path)[0]["state"] == "held" and led.read_rows(path)[0]["id"] == row["id"]
    ok = led.auto_release_terminal(lambda _r: ({"c1": "Closed "}, None), now=T0 + 2, path=path)
    assert ok[0]["released"] is True and led.read_rows(path)[0]["auto_released"]["consumers"] == {"c1": "closed"}


def test_auto_release_cross_host_consumers_use_the_peer_census_and_fail_closed(cli, path, monkeypatch):
    rid = _reserve_with(cli, "srv_peer:remote-1", "local-1")
    cli.set_agents([_agent("local-1", "closed")])
    seen: list[tuple[str, bool]] = []
    peer_rows: dict[str, Any] = {"v": (None, "target_server_id 'srv_peer' is not online (failing closed)")}

    def remote(server_id, include_archived=False):
        seen.append((server_id, include_archived))
        return peer_rows["v"]

    monkeypatch.setattr(r, "_read_remote_paseo_rows", remote)
    rc, _, err = cli("ls")
    assert rc == 0 and "Paseo census on srv_peer unreadable" in err and _ledger_row(path, rid)["state"] == "held"
    peer_rows["v"] = ([_agent("remote-1", "running")], "remote-paseo")
    assert cli("ls")[0] == 0 and _ledger_row(path, rid)["state"] == "held"
    peer_rows["v"] = ([_agent("remote-1", "closed")], "remote-paseo")
    assert cli("ls")[0] == 0
    row = _ledger_row(path, rid)
    assert row["state"] == "settling"
    assert row["auto_released"]["consumers"] == {"srv_peer:remote-1": "closed", "local-1": "closed"}
    assert seen and all(host == "srv_peer" and archived is True for host, archived in seen)


def test_auto_release_bare_consumer_on_a_targeted_row_needs_the_target_to_be_this_host(path, monkeypatch):
    row = take(path, consumers=["bare-1"], target_server_id="srv_me", origin_server_id="srv_me")
    cli_rows = ([_agent("bare-1", "closed")], "canned")
    monkeypatch.setattr(r, "_read_all_paseo_rows", lambda bypass_memo=False: cli_rows)
    # the target is the local daemon: the bare id is looked up in the local census (Codex P2 on #1643)
    monkeypatch.setattr(r, "_local_paseo_server_id", lambda: "srv_me")
    assert r._reservation_consumer_census(row, {}) == ({"bare-1": "closed"}, None)
    # the target is another host, or the local id cannot be read: fail closed, never the local census
    for local in ("srv_other", None):
        monkeypatch.setattr(r, "_local_paseo_server_id", lambda local=local: local)
        got = r._reservation_consumer_census(row, {})
        assert got[0] is None and "not verified to be this host" in got[1]


def test_auto_release_settles_a_bare_consumer_on_a_local_target_row_end_to_end(path, monkeypatch):
    row = take(path, consumers=["bare-1"], target_server_id="srv_me", origin_server_id="srv_me")
    monkeypatch.setattr(r, "_read_all_paseo_rows", lambda bypass_memo=False: ([_agent("bare-1", "archived", archived=True)], "c"))
    monkeypatch.setattr(r, "_local_paseo_server_id", lambda: "srv_me")
    cache: dict = {}
    out = led.auto_release_terminal(lambda x: r._reservation_consumer_census(x, cache), now=T0 + 1, path=path)
    assert out[0]["released"] is True and led.read_rows(path)[0]["state"] == "settling"
    assert row["id"] == led.read_rows(path)[0]["id"]


def test_auto_release_census_runs_outside_the_ledger_lock(path, monkeypatch):
    """#1643 MEDIUM: a slow `paseo ls` census must not make concurrent attach/renew/release/reserve fail with 'lock busy'."""
    monkeypatch.setattr(led, "LOCK_WAIT_S", 0.3)        # a census under the lock would make these raise LedgerError
    target = take(path, holder="A", consumers=["c1"])
    other = take(path, holder="B", consumers=["z"])
    seen: dict[str, Any] = {}

    def slow_census(row):
        if row["id"] == target["id"]:
            seen["attach"] = led.attach(other["id"], ["z2"], now=T0 + 1, path=path)
            seen["renew"] = led.renew(other["id"], 7200.0, now=T0 + 1, path=path)
            seen["reserve"] = take(path, holder="C", now=T0 + 1)
            seen["release"] = led.release(other["id"], now=T0 + 1, path=path)
        return {"c1": "closed"}, None

    out = led.auto_release_terminal(slow_census, now=T0 + 1, path=path)
    assert set(seen) == {"attach", "renew", "reserve", "release"} and all(v is not None for v in seen.values())
    by_id = {d["id"]: d for d in out}
    assert by_id[target["id"]]["released"] is True
    assert by_id[other["id"]]["released"] is False                  # its consumers were not all named by this census
    states = {x["id"]: x["state"] for x in led.read_rows(path)}
    assert states[target["id"]] == "settling" and states[other["id"]] == "settling"      # the latter by the manual release


@pytest.mark.parametrize("change", ["attach", "renew", "release"])
def test_auto_release_does_not_settle_a_row_that_changed_during_the_census(path, change):
    row = take(path, consumers=["c1"])

    def census(_row):
        if change == "attach":
            led.attach(row["id"], ["c2"], now=T0 + 1, path=path)
        elif change == "renew":
            led.renew(row["id"], 20000.0, now=T0 + 1, path=path)
        else:
            led.release(row["id"], now=T0 + 1, path=path)
        return {"c1": "closed"}, None

    out = led.auto_release_terminal(census, now=T0 + 1, path=path)
    assert out[0]["released"] is False and out[0]["blocked"] == "changed"
    now_row = led.read_rows(path)[0]
    assert "auto_released" not in now_row and not _audit_lines(path)
    assert now_row["state"] == ("settling" if change == "release" else "held")
    if change == "attach":                      # still eligible on the next pass, with the full consumer set
        again = led.auto_release_terminal(lambda x: ({c: "closed" for c in x["consumers"]}, None), now=T0 + 2, path=path)
        assert again[0]["released"] is True and led.read_rows(path)[0]["auto_released"]["consumers"] == {"c1": "closed", "c2": "closed"}


def test_auto_release_audit_file_is_mode_0600_even_with_a_loose_umask(path):
    import os
    take(path, consumers=["c1"])
    old = os.umask(0)
    try:
        led.auto_release_terminal(lambda _x: ({"c1": "closed"}, None), now=T0 + 1, path=path)
    finally:
        os.umask(old)
    audit = path.with_name(led.AUTO_RELEASE_AUDIT_NAME)
    assert audit.stat().st_mode & 0o777 == 0o600


def test_only_frontier_paths_run_the_auto_release_census(cli, monkeypatch):
    calls: list[str] = []
    monkeypatch.setattr(r, "_auto_release_finished_reservations", lambda reading_at, *, label: calls.append(label) or [])
    cli("plan", "--kinds", "code,judgment", "--json")
    cli("adjust", "--kinds", "code", "--dry-run", "--json")
    assert calls == []
    cli("plan", "--kinds", "frontier", "--json")
    cli("ls")
    cli("reserve", "--kinds", "frontier", "--pool", "codex", "--holder", "ME", "--estimate", "5")
    assert calls == ["plan", "ls", "reserve"]


def test_auto_release_ledger_unusable_is_a_note_not_a_failure(cli, path):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("{bad")
    assert r._auto_release_finished_reservations(None, label="ls") == []
    assert path.read_text() == "{bad"


def test_auto_released_row_keeps_charging_headroom_until_a_fresher_reading(cli, path):
    cli.state["quota"] = dict(IDLE, codex={"remaining": 80.0, "age_s": 600.0, "age_own": True})
    rid = _reserve_with(cli, "c1", pool="codex", estimate="30")
    cli.set_agents([_agent("c1", "closed")])
    rc, _, err = cli("reserve", "--kinds", "frontier", "--pool", "codex", "--holder", "ME")
    assert rc == 75 and "headroom" in err and _ledger_row(path, rid)["state"] == "settling"
    cli.state["quota"] = dict(IDLE, codex={"remaining": 80.0, "age_s": 0.0, "age_own": True})
    assert cli("reserve", "--kinds", "frontier", "--pool", "codex", "--holder", "ME")[0] == 0
