"""Tests for bin/ade_lead_of.py and bin/ade-lead-of (Carried #106 and #107)."""
from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))
import ade_lead_of as lead_of  # noqa: E402
import ade_ws_names as ws_names  # noqa: E402
from test_ade_lead_succession import A, B, C, D, write_link  # noqa: E402

E = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"
WKS_LEAD = "wks_1111111111111111"
WKS_WORKER = "wks_2222222222222222"
WKS_OTHER = "wks_3333333333333333"


def _inspect_map(agents: dict[str, dict]):
    def inspect(ident: str) -> dict:
        if ident not in agents:
            raise LookupError(ident)
        return dict(agents[ident])
    return inspect


def test_write_read_list_repo_leads_and_security_checks(tmp_path):
    state = tmp_path / "state"
    home = tmp_path / "paseo-home"
    home.mkdir()
    other_home = tmp_path / "other-home"
    other_home.mkdir()

    rec = lead_of.write_repo_lead(
        "djbclark-ade", A, source="finish", predecessor=B, cwd="/tmp/djbclark-ade",
        state_dir=state, home=home,
    )
    assert rec["repo"] == "djbclark-ade"
    assert rec["lead"] == A
    assert rec["source"] == "finish"
    path = lead_of.repo_record_path("djbclark-ade", state_dir=state)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600

    # Valid read for matching home, None for different home.
    assert lead_of.read_repo_lead("djbclark-ade", state_dir=state, home=home)["lead"] == A
    assert lead_of.read_repo_lead("djbclark-ade", state_dir=state, home=other_home) is None

    # List returns valid records only.
    lead_of.write_repo_lead("tendcf", B, source="manual", state_dir=state, home=home)
    listed = lead_of.list_repo_leads(state_dir=state, home=home)
    assert [r["repo"] for r in listed] == ["djbclark-ade", "tendcf"]

    # Group/world-writable file is rejected fail-closed.
    path.chmod(0o644)
    assert lead_of.read_repo_lead("djbclark-ade", state_dir=state, home=home)["lead"] == A
    path.chmod(0o666)
    assert lead_of.read_repo_lead("djbclark-ade", state_dir=state, home=home) is None
    path.chmod(0o600)

    # Symlink target is refused on both read and write.
    real_target = tmp_path / "real.json"
    real_target.write_text(path.read_text())
    sym = lead_of.repo_record_path("symrepo", state_dir=state)
    os.symlink(real_target, sym)
    assert lead_of.read_repo_lead("symrepo", state_dir=state, home=home) is None
    with pytest.raises(OSError, match="symlink"):
        lead_of.write_repo_lead("symrepo", A, state_dir=state, home=home)

    # Invalid repo names and UUIDs are rejected.
    for bad in ("", "..", "../x", "a/b", "has space", "-bad"):
        with pytest.raises(ValueError):
            lead_of.validate_repo(bad)
    with pytest.raises(ValueError):
        lead_of.write_repo_lead("goodrepo", "not-a-uuid", state_dir=state, home=home)


def test_resolve_verified_record_and_succession_chain(tmp_path):
    state = tmp_path / "state"
    home = tmp_path / "paseo-home"
    home.mkdir()
    lead_of.write_repo_lead("myrepo", A, source="manual", state_dir=state, home=home)

    # Direct live recorded lead -> verified: True, source: record.
    agents = {
        A: {"Id": A, "Archived": False, "Name": "LEAD myrepo", "WorkspaceId": WKS_LEAD},
    }
    ws = [{"workspaceId": WKS_LEAD, "name": "LEAD myrepo (wave 1)"}]
    res = lead_of.resolve_repo_lead(
        "myrepo",
        inspect=_inspect_map(agents),
        list_agents=lambda: [],
        list_workspaces=lambda: ws,
        state_dir=state,
        home=home,
    )
    assert res["verified"] is True
    assert res["lead"] == A
    assert res["source"] == "record"
    assert res["window"] == "LEAD myrepo (wave 1)"

    # Completed succession A -> B -> C resolves to live C with verified: True.
    write_link(state, home, A, B)
    write_link(state, home, B, C)
    agents = {
        A: {"Id": A, "Archived": True},
        B: {"Id": B, "Archived": True},
        C: {"Id": C, "Archived": False, "Name": "LEAD myrepo", "WorkspaceId": WKS_LEAD},
    }
    res2 = lead_of.resolve_repo_lead(
        "myrepo",
        inspect=_inspect_map(agents),
        list_agents=lambda: [],
        list_workspaces=lambda: ws,
        state_dir=state,
        home=home,
    )
    assert res2["verified"] is True
    assert res2["lead"] == C
    assert res2["source"] == "record+succession"

    # Paseo outage returns unverified record-unconfirmed rather than fabricating verified.
    def boom(_):
        raise OSError("daemon offline")

    res3 = lead_of.resolve_repo_lead(
        "myrepo", inspect=boom, list_agents=lambda: [], state_dir=state, home=home,
    )
    assert res3["verified"] is False
    assert res3["lead"] == C
    assert res3["source"] == "record-unconfirmed"


def test_discover_live_candidates_ranking_and_worker_exclusions(tmp_path):
    ws_state = tmp_path / "ws-state"
    ws_state.mkdir()
    ws_names.write_window_registry(
        ws_state / f"{B}.windows.json",
        {WKS_LEAD},
        {WKS_LEAD: {"windowId": WKS_LEAD, "box": "LEAD", "repo": "alpha", "lead": B}},
    )
    repo_dir = tmp_path / "alpha"
    repo_dir.mkdir()

    # Workers, archived agents, retired titles, and children must all be excluded.
    noise = [
        {"id": D, "archived": True, "cwd": str(repo_dir), "labels": {"ade.repo": "alpha", "ade.box": "LEAD"}},
        {"id": E, "archived": False, "cwd": str(repo_dir), "labels": {"ade.lead": A, "ade.repo": "alpha"}},
        {"id": C, "archived": False, "cwd": str(repo_dir), "parentAgentId": A, "title": "LEAD alpha"},
        {"id": "ffffffff-ffff-4fff-8fff-ffffffffffff", "archived": False, "cwd": str(repo_dir), "title": "RETIRED LEAD alpha"},
    ]

    # Tier 1 (`ade.repo` + `ade.box=LEAD`) beats Tier 2 (`registry:lead-window`).
    rows = [
        *noise,
        {"id": B, "archived": False, "workspaceId": WKS_LEAD, "cwd": str(repo_dir), "title": "Lead B"},
        {"id": A, "archived": False, "workspaceId": WKS_OTHER, "cwd": str(repo_dir),
         "labels": {"ade.repo": "alpha", "ade.box": "LEAD"}, "title": "Lead A"},
    ]
    cands = lead_of.discover_live_candidates(
        "alpha",
        list_agents=lambda: rows,
        list_workspaces=lambda: [{"workspaceId": WKS_LEAD, "name": "Renamed by human"}],
        ws_state_dir=ws_state,
    )
    assert [c["id"] for c in cands] == [A]
    assert cands[0]["reason"] == "label:ade.repo"

    # Without Tier 1, Tier 2 (registered LEAD window, even when renamed by human) wins.
    cands2 = lead_of.discover_live_candidates(
        "alpha",
        list_agents=lambda: [r for r in rows if r["id"] != A],
        list_workspaces=lambda: [{"workspaceId": WKS_LEAD, "name": "Renamed by human"}],
        ws_state_dir=ws_state,
    )
    assert [c["id"] for c in cands2] == [B]
    assert cands2[0]["reason"] == "registry:lead-window"

    # A legacy window title alone supplies no lead evidence.
    cands3 = lead_of.discover_live_candidates(
        "alpha",
        list_agents=lambda: [{"id": B, "archived": False, "workspaceId": WKS_OTHER, "cwd": str(repo_dir), "title": "tab"}],
        list_workspaces=lambda: [{"workspaceId": WKS_OTHER, "name": "MAIN alpha"}],
        ws_state_dir=tmp_path / "empty-ws",
    )
    assert cands3 == []

    # Two candidates in the same tier -> ambiguous in resolve_repo_lead.
    state, home = tmp_path / "st", tmp_path / "ph"
    home.mkdir()
    res = lead_of.resolve_repo_lead(
        "alpha",
        inspect=_inspect_map({}),
        list_agents=lambda: [
            {"id": A, "archived": False, "workspaceId": WKS_OTHER, "cwd": str(repo_dir), "labels": {"ade.chain": A}},
            {"id": B, "archived": False, "workspaceId": WKS_OTHER, "cwd": str(repo_dir), "labels": {"ade.chain": B}},
        ],
        list_workspaces=lambda: [],
        state_dir=state,
        home=home,
        ws_state_dir=tmp_path / "empty-ws",
    )
    assert res["verified"] is False
    assert res["lead"] is None
    assert res["source"] == "ambiguous"
    assert {c["id"] for c in res["candidates"]} == {A, B}


def test_stale_record_falls_back_to_unverified_candidate(tmp_path):
    state, home = tmp_path / "state", tmp_path / "home"
    home.mkdir()
    repo_dir = tmp_path / "beta"
    repo_dir.mkdir()
    lead_of.write_repo_lead("beta", A, source="finish", state_dir=state, home=home)

    agents = {A: {"Id": A, "Archived": True}}
    live_rows = [{"id": B, "archived": False, "workspaceId": WKS_LEAD, "cwd": str(repo_dir), "title": "LEAD beta", "labels": {"ade.box": "LEAD"}}]
    ws = [{"workspaceId": WKS_LEAD, "name": "LEAD beta (work)"}]

    res = lead_of.resolve_repo_lead(
        "beta",
        inspect=_inspect_map(agents),
        list_agents=lambda: live_rows,
        list_workspaces=lambda: ws,
        state_dir=state,
        home=home,
        ws_state_dir=tmp_path / "empty-ws",
    )
    assert res["verified"] is False
    assert res["lead"] == B
    assert res["stale_record"] == A
    assert res["source"] == "fallback:chain+cwd"


def test_discover_uses_watcher_role_and_reports_display_titles(tmp_path):
    """Live PaseoClient.list_workspaces() returns `title` (not `name`); the structured watcher role excludes B."""
    repo_dir = tmp_path / "djbclark-ade"
    repo_dir.mkdir()
    rows = [
        {"id": B, "archived": False, "workspaceId": WKS_OTHER, "cwd": str(repo_dir),
         "labels": {"ade.chain": B, "ade.role": "watch-all"}, "title": "Load watcher"},
        {"id": A, "archived": False, "workspaceId": WKS_LEAD, "cwd": str(repo_dir),
         "labels": {"ade.chain": A}, "title": "LEAD djbclark-ade"},
    ]
    ws = [
        {"id": WKS_OTHER, "title": "WATCH load"},
        {"id": WKS_LEAD, "title": "LEAD djbclark-ade (Wave 7)"},
    ]
    cands = lead_of.discover_live_candidates(
        "djbclark-ade",
        list_agents=lambda: rows,
        list_workspaces=lambda: ws,
        ws_state_dir=tmp_path / "empty-ws",
    )
    assert [c["id"] for c in cands] == [A]
    assert cands[0]["window"] == "LEAD djbclark-ade (Wave 7)"


def test_candidates_hint_for_refusal_formats_recorded_and_unverified(tmp_path):
    state, home = tmp_path / "state", tmp_path / "home"
    home.mkdir()
    repo_dir = tmp_path / "gamma"
    repo_dir.mkdir()

    target_rec = {"Id": A, "Archived": True, "Cwd": str(repo_dir)}

    # Unverified live candidate when no repo record exists.
    hint = lead_of.candidates_hint_for_refusal(
        target_rec,
        inspect=_inspect_map({A: target_rec}),
        list_agents=lambda: [{"id": B, "archived": False, "workspaceId": WKS_LEAD, "cwd": str(repo_dir), "title": "Lead B", "labels": {"ade.chain": B}}],
        list_workspaces=lambda: [{"workspaceId": WKS_LEAD, "name": "LEAD gamma (wave)"}],
        state_dir=state,
        home=home,
        ws_state_dir=tmp_path / "empty-ws",
    )
    assert f"{B[:7]} ({B})" in hint
    assert "not redirected" in hint
    assert "LEAD gamma (wave)" in hint

    # Verified recorded live lead includes ade-self-session link suggestion.
    lead_of.write_repo_lead("gamma", B, source="manual", state_dir=state, home=home)
    hint2 = lead_of.candidates_hint_for_refusal(
        target_rec,
        inspect=_inspect_map({A: target_rec, B: {"Id": B, "Archived": False, "Name": "Lead B", "WorkspaceId": WKS_LEAD}}),
        list_agents=lambda: [],
        list_workspaces=lambda: [{"workspaceId": WKS_LEAD, "name": "LEAD gamma (wave)"}],
        state_dir=state,
        home=home,
        ws_state_dir=tmp_path / "empty-ws",
    )
    assert f"{B[:7]} ({B})" in hint2
    assert "not auto-redirected" in hint2
    assert f"ade-self-session link --predecessor {A} --successor {B} --operator-attested" in hint2


def test_cli_end_to_end_get_set_list(tmp_path):
    state, home = tmp_path / "state", tmp_path / "paseo-home"
    home.mkdir()
    repo_dir = tmp_path / "delta"
    repo_dir.mkdir()
    fake_paseo = tmp_path / "fake-paseo"
    fake_paseo.write_text(f"""#!/usr/bin/env python3
import json, sys
a = sys.argv[1:]
if a[:2] == ["agent", "inspect"]:
    if a[2] == {A!r}:
        print(json.dumps({{"Id": {A!r}, "Archived": False, "Cwd": {str(repo_dir)!r}, "Name": "LEAD delta", "WorkspaceId": {WKS_LEAD!r}}}))
        sys.exit(0)
    if a[2] == {B!r}:
        print(json.dumps({{"Id": {B!r}, "Archived": True, "Cwd": {str(repo_dir)!r}}}))
        sys.exit(0)
    sys.stderr.write("Agent not found\\n")
    sys.exit(1)
if a[:2] == ["ls", "-g"]:
    print(json.dumps([{{"id": {C!r}, "archived": False, "workspaceId": {WKS_LEAD!r}, "cwd": {str(repo_dir)!r}, "title": "LEAD delta", "labels": {{"ade.box": "LEAD"}}}}]))
    sys.exit(0)
if a[:2] == ["workspace", "ls"]:
    print(json.dumps([{{"workspaceId": {WKS_LEAD!r}, "name": "LEAD delta (work)"}}]))
    sys.exit(0)
sys.exit(1)
""")
    fake_paseo.chmod(0o755)
    env = {
        **os.environ,
        "ADE_PASEO_TRANSPORT": "cli",
        "ADE_SELF_SESSION_STATE": str(state),
        "PASEO_HOME": str(home),
        "ADE_WORKER_RUN_STATE": str(tmp_path / "empty-ws"),
    }
    env.pop("ADE_REPO_LEADS_DIR", None)
    cli = str(ROOT / "bin" / "ade-lead-of")

    # Unverified fallback exits 3 by default, 0 with --allow-unverified.
    r1 = subprocess.run([cli, "--paseo", str(fake_paseo), "delta", "--json"],
                        capture_output=True, text=True, env=env, timeout=30)
    assert r1.returncode == lead_of.EXIT_UNVERIFIED, r1.stderr
    d1 = json.loads(r1.stdout)
    assert d1["verified"] is False and d1["lead"] == C

    r1b = subprocess.run([cli, "--paseo", str(fake_paseo), "delta", "--allow-unverified", "--json"],
                         capture_output=True, text=True, env=env, timeout=30)
    assert r1b.returncode == lead_of.EXIT_OK

    # `set` refuses archived agent, accepts live agent.
    r_arch = subprocess.run([cli, "--paseo", str(fake_paseo), "set", "delta", B],
                            capture_output=True, text=True, env=env, timeout=30)
    assert r_arch.returncode == lead_of.EXIT_NOT_FOUND
    assert "archived" in r_arch.stderr

    r_set = subprocess.run([cli, "--paseo", str(fake_paseo), "set", "delta", A, "--json"],
                           capture_output=True, text=True, env=env, timeout=30)
    assert r_set.returncode == lead_of.EXIT_OK, r_set.stderr
    assert json.loads(r_set.stdout)["lead"] == A

    # Shorthand `ade-lead-of delta --json` now exits 0 with verified: true.
    r2 = subprocess.run([cli, "--paseo", str(fake_paseo), "delta", "--json"],
                        capture_output=True, text=True, env=env, timeout=30)
    assert r2.returncode == lead_of.EXIT_OK, r2.stderr
    d2 = json.loads(r2.stdout)
    assert d2["verified"] is True and d2["lead"] == A and d2["source"] == "record"

    # `list` returns delta.
    r_ls = subprocess.run([cli, "--paseo", str(fake_paseo), "list", "--json"],
                          capture_output=True, text=True, env=env, timeout=30)
    assert r_ls.returncode == lead_of.EXIT_OK
    assert [row["repo"] for row in json.loads(r_ls.stdout)] == ["delta"]

    # Invalid repo -> exit 2.
    r_bad = subprocess.run([cli, "--paseo", str(fake_paseo), "get", "../bad"],
                           capture_output=True, text=True, env=env, timeout=30)
    assert r_bad.returncode == lead_of.EXIT_USAGE


def test_verified_lead_resolves_workspace_and_window_when_inspect_omits_workspace_id(tmp_path):
    """MED-1: real `snapshot_to_inspect_dict` and CLI `paseo agent inspect` omit WorkspaceId;
    resolve_repo_lead must still populate workspace_id and window via list_agents or daemon state file."""
    state, home = tmp_path / "state", tmp_path / "paseo-home"
    home.mkdir()
    lead_of.write_repo_lead("myrepo", A, source="finish", state_dir=state, home=home)
    ws = [{"id": WKS_LEAD, "title": "LEAD myrepo (wave 7)"}]

    # Case 1: inspect omits WorkspaceId; recovered via list_agents().
    res1 = lead_of.resolve_repo_lead(
        "myrepo",
        inspect=_inspect_map({A: {"Id": A, "Archived": False, "Name": "LEAD myrepo"}}),
        list_agents=lambda: [{"id": A, "workspaceId": WKS_LEAD, "archived": False}],
        list_workspaces=lambda: ws,
        state_dir=state,
        home=home,
    )
    assert res1["verified"] is True
    assert res1["workspace_id"] == WKS_LEAD
    assert res1["window"] == "LEAD myrepo (wave 7)"
    assert f"workspace 'LEAD myrepo (wave 7)' ({WKS_LEAD})" in lead_of._format_human(res1)

    # Case 2: list_agents() empty; recovered via <paseo-home>/agents/<proj>/<id>.json.
    agent_dir = home / "agents" / "proj1"
    agent_dir.mkdir(parents=True)
    (agent_dir / f"{A}.json").write_text(json.dumps({"id": A, "workspaceId": WKS_LEAD}))
    res2 = lead_of.resolve_repo_lead(
        "myrepo",
        inspect=_inspect_map({A: {"Id": A, "Archived": False, "Name": "LEAD myrepo"}}),
        list_agents=lambda: [],
        list_workspaces=lambda: ws,
        state_dir=state,
        home=home,
    )
    assert res2["verified"] is True
    assert res2["workspace_id"] == WKS_LEAD
    assert res2["window"] == "LEAD myrepo (wave 7)"
    assert f"workspace '?' ({WKS_LEAD})" in lead_of.format_designation(A, workspace_id=WKS_LEAD)


@pytest.mark.parametrize("full_available", [True, False])
def test_daemon_workspace_lookup_prefers_live_sidebar_name(monkeypatch, full_available):
    calls = []

    class Client:
        def list_workspaces(self, *, include_background, include_pin_state=False):
            calls.append(include_pin_state)
            assert include_background is False
            if include_pin_state:
                if not full_available:
                    raise lead_of.paseo_client.DaemonError("desktop descriptors unavailable")
                return [{"id": WKS_LEAD, "name": "main (myrepo)", "title": None}]
            return [{"id": WKS_LEAD, "title": None}]

    monkeypatch.setattr(lead_of.paseo_client, "transport_mode", lambda **kwargs: "daemon")
    monkeypatch.setattr(lead_of.paseo_client, "PaseoClient", lambda **kwargs: Client())
    lookup = lead_of.paseo_list_workspaces_fn()
    row, = lookup()
    assert row.get("name") == ("main (myrepo)" if full_available else None)
    assert calls == ([True] if full_available else [True, False])


def test_worker_exclusions_and_structured_identity_beats_display_title_renames(tmp_path):
    """MED-2 + Codex P1: daemon parent-label/background/internal agents are excluded, while
    structured lead metadata (ade.box=LEAD, registered LEAD window) survives human title renames."""
    ws_state = tmp_path / "ws-state"
    ws_state.mkdir()
    ws_names.write_window_registry(
        ws_state / f"{B}.windows.json",
        {WKS_LEAD},
        {WKS_LEAD: {"windowId": WKS_LEAD, "box": "LEAD", "repo": "alpha", "lead": B}},
    )
    repo_dir = tmp_path / "alpha"
    repo_dir.mkdir()

    # Daemon child (paseo.parent-agent-id), background, internal, and ade.internal must be excluded.
    excluded_rows = [
        {"id": C, "archived": False, "workspaceId": WKS_LEAD, "cwd": str(repo_dir),
         "labels": {"paseo.parent-agent-id": A}, "title": "Interactive child"},
        {"id": D, "archived": False, "workspaceId": WKS_LEAD, "cwd": str(repo_dir),
         "background": True, "title": "Background helper"},
        {"id": E, "archived": False, "workspaceId": WKS_LEAD, "cwd": str(repo_dir),
         "internal": True, "title": "Internal agent"},
        {"id": "ffffffff-ffff-4fff-8fff-ffffffffffff", "archived": False, "workspaceId": WKS_LEAD,
         "cwd": str(repo_dir), "labels": {"ade.internal": "1"}, "title": "ADE internal"},
    ]
    assert lead_of.discover_live_candidates(
        "alpha", list_agents=lambda: excluded_rows, list_workspaces=lambda: [], ws_state_dir=ws_state,
    ) == []

    # Structured ade.box=LEAD + ade.repo survives human rename to `RETIRED ...` or `worker ...`.
    renamed_labelled = {
        "id": A, "archived": False, "workspaceId": WKS_OTHER, "cwd": str(repo_dir),
        "labels": {"ade.repo": "alpha", "ade.box": "LEAD"}, "title": "RETIRED my custom note",
    }
    c1 = lead_of.discover_live_candidates(
        "alpha", list_agents=lambda: [*excluded_rows, renamed_labelled], list_workspaces=lambda: [], ws_state_dir=ws_state,
    )
    assert [c["id"] for c in c1] == [A]

    # Registered LEAD window survives human rename to `worker ...` or `RETIRED ...`.
    renamed_reg = {
        "id": B, "archived": False, "workspaceId": WKS_LEAD, "cwd": str(repo_dir),
        "title": "worker renamed-by-human",
    }
    c2 = lead_of.discover_live_candidates(
        "alpha", list_agents=lambda: [*excluded_rows, renamed_reg], list_workspaces=lambda: [], ws_state_dir=ws_state,
    )
    assert [c["id"] for c in c2] == [B]


def test_registered_non_lead_windows_env_ws_state_dir_and_legacy_main_repo_check(tmp_path):
    """MED-4 + LOW-3: registered WORKER/OTHER windows beat human renames to `LEAD <repo>`,
    resolve_repo_lead honors env['ADE_WORKER_RUN_STATE'], and `MAIN other-repo` never matches `alpha`."""
    ws_state = tmp_path / "ws-state"
    ws_state.mkdir()
    ws_names.write_window_registry(
        ws_state / f"{A}.windows.json",
        {WKS_WORKER},
        {WKS_WORKER: {"windowId": WKS_WORKER, "box": "WORKER", "repo": "alpha", "lead": A}},
    )
    repo_dir = tmp_path / "alpha"
    repo_dir.mkdir()
    state, home = tmp_path / "st", tmp_path / "ph"
    home.mkdir()

    # Worker window renamed by human to `LEAD alpha (notes)` must still be excluded via env['ADE_WORKER_RUN_STATE'].
    res = lead_of.resolve_repo_lead(
        "alpha",
        inspect=_inspect_map({}),
        list_agents=lambda: [
            {"id": B, "archived": False, "workspaceId": WKS_WORKER, "cwd": str(repo_dir),
             "labels": {"ade.chain": B}, "title": "LEAD alpha"},
        ],
        list_workspaces=lambda: [{"workspaceId": WKS_WORKER, "title": "LEAD alpha (notes)"}],
        state_dir=state,
        home=home,
        env={"ADE_WORKER_RUN_STATE": str(ws_state)},
    )
    assert res["lead"] is None and res["candidates"] == []

    # Legacy `MAIN other-repo` must NOT match `alpha` at Tier 4 even if cwd is `alpha`.
    cands = lead_of.discover_live_candidates(
        "alpha",
        list_agents=lambda: [
            {"id": B, "archived": False, "workspaceId": WKS_OTHER, "cwd": str(repo_dir), "title": "tab"},
            {"id": C, "archived": False, "workspaceId": WKS_LEAD, "cwd": str(repo_dir), "labels": {"ade.chain": C}},
        ],
        list_workspaces=lambda: [{"workspaceId": WKS_OTHER, "name": "MAIN other-repo"}],
        ws_state_dir=tmp_path / "empty-ws",
    )
    assert [c["id"] for c in cands] == [C]
    assert cands[0]["reason"] == "chain+cwd"


def test_refusal_hint_requires_repo_metadata(tmp_path):
    """A home-directory target with only a display title yields no hint."""
    rec = {"Id": A, "Archived": True, "Cwd": str(Path.home()), "Name": "LEAD notes"}
    assert lead_of.infer_repo_from_agent(rec) is None
    assert lead_of.infer_repo_from_agent(rec, allow_title_fallback=True) is None

    state, home = tmp_path / "st", tmp_path / "ph"
    home.mkdir()
    lead_of.write_repo_lead("notes", B, source="manual", state_dir=state, home=home)
    hint = lead_of.candidates_hint_for_refusal(
        rec,
        inspect=_inspect_map({A: rec, B: {"Id": B, "Archived": False, "Name": "Lead B"}}),
        list_agents=lambda: [],
        state_dir=state,
        home=home,
    )
    assert hint == ""
    rec["Labels"] = {"ade.repo": "notes"}
    hint = lead_of.candidates_hint_for_refusal(
        rec, inspect=_inspect_map({B: {"Id": B, "Archived": False}}),
        list_agents=lambda: [], state_dir=state, home=home,
    )
    assert hint and not hint.endswith(".")


def test_cli_paseo_home_forwarding_and_set_error_handling(tmp_path):
    """MED-3 + Codex P2 + LOW-2: `--paseo-home` is forwarded to live calls, and `set` handles
    malformed inspect JSON and symlink write failures cleanly without tracebacks."""
    state = tmp_path / "state"
    alt_home = tmp_path / "alt-paseo-home"
    alt_home.mkdir()
    default_home = tmp_path / "default-paseo-home"
    default_home.mkdir()
    repo_dir = tmp_path / "epsilon"
    repo_dir.mkdir()
    seen_homes = tmp_path / "seen-homes.txt"

    fake_paseo = tmp_path / "fake-paseo"
    fake_paseo.write_text(f"""#!/usr/bin/env python3
import json, os, sys
with open({str(seen_homes)!r}, "a") as fh:
    fh.write(os.environ.get("PASEO_HOME", "") + "\\n")
a = sys.argv[1:]
if a[:2] == ["agent", "inspect"] and a[2] == {A!r}:
    if os.environ.get("FAKE_BAD_JSON"):
        print("not-json")
        sys.exit(0)
    print(json.dumps({{"Id": {A!r}, "Archived": False, "Cwd": {str(repo_dir)!r}, "Name": "LEAD epsilon"}}))
    sys.exit(0)
if a[:2] == ["ls", "-g"]:
    print(json.dumps([{{"id": {A!r}, "archived": False, "workspaceId": {WKS_LEAD!r}, "cwd": {str(repo_dir)!r}}}]))
    sys.exit(0)
if a[:2] == ["workspace", "ls"]:
    print(json.dumps([{{"workspaceId": {WKS_LEAD!r}, "title": "LEAD epsilon (live)"}}]))
    sys.exit(0)
sys.exit(1)
""")
    fake_paseo.chmod(0o755)
    env = {
        **os.environ,
        "ADE_PASEO_TRANSPORT": "cli",
        "ADE_SELF_SESSION_STATE": str(state),
        "PASEO_HOME": str(default_home),
        "ADE_WORKER_RUN_STATE": str(tmp_path / "empty-ws"),
    }
    env.pop("ADE_REPO_LEADS_DIR", None)
    cli = str(ROOT / "bin" / "ade-lead-of")

    # --paseo-home must reach fake_paseo on both set and get (not default_home).
    r_set = subprocess.run([cli, "--paseo", str(fake_paseo), "--paseo-home", str(alt_home), "set", "epsilon", A],
                           capture_output=True, text=True, env=env, timeout=30)
    assert r_set.returncode == lead_of.EXIT_OK, r_set.stderr
    r_get = subprocess.run([cli, "--paseo", str(fake_paseo), "--paseo-home", str(alt_home), "epsilon", "--json"],
                           capture_output=True, text=True, env=env, timeout=30)
    assert r_get.returncode == lead_of.EXIT_OK, r_get.stderr
    d_get = json.loads(r_get.stdout)
    assert d_get["verified"] is True and d_get["workspace_id"] == WKS_LEAD and d_get["window"] == "LEAD epsilon (live)"
    recorded_homes = seen_homes.read_text().splitlines()
    assert recorded_homes and all(h == str(alt_home) for h in recorded_homes)

    # Malformed inspect JSON -> clean exit 1 (no Python traceback).
    r_badjson = subprocess.run([cli, "--paseo", str(fake_paseo), "--paseo-home", str(alt_home), "set", "epsilon", A],
                               capture_output=True, text=True, env={**env, "FAKE_BAD_JSON": "1"}, timeout=30)
    assert r_badjson.returncode == lead_of.EXIT_NOT_FOUND
    assert "Traceback" not in r_badjson.stderr and "cannot inspect" in r_badjson.stderr

    # Symlink target on `set --offline` -> clean exit 1 (no Python traceback).
    sym_path = lead_of.repo_record_path("symtarget", state_dir=state)
    sym_path.parent.mkdir(parents=True, exist_ok=True)
    os.symlink(tmp_path / "nowhere.json", sym_path)
    r_sym = subprocess.run([cli, "--paseo-home", str(alt_home), "set", "symtarget", A, "--offline"],
                           capture_output=True, text=True, env=env, timeout=30)
    assert r_sym.returncode == lead_of.EXIT_NOT_FOUND
    assert "Traceback" not in r_sym.stderr and "failed to write" in r_sym.stderr


class _FakeFleet:
    """Minimal injectable multi-host Fleet double for cross-host ade-lead-of tests."""

    def __init__(
        self,
        local_server: str,
        hosts: dict[str, dict],
        agents_by_server: dict[str, dict[str, dict]],
        workspaces_by_server: dict[str, list[dict]] | None = None,
        *,
        self_host: dict | None = None,
        failing_servers: set[str] | None = None,
    ):
        self.local_server = local_server
        self.self_host = self_host or {"serverId": local_server}
        self.hosts = hosts
        self.agents_by_server = agents_by_server
        self.workspaces_by_server = workspaces_by_server or {}
        self.failing_servers = set(failing_servers or ())
        self.unavailable: set[str] = set()

    def host_name(self, server_id: str) -> str | None:
        row = self.self_host if server_id == self.local_server else self.hosts.get(server_id)
        if isinstance(row, dict):
            for key in ("name", "label", "hostname", "displayName"):
                val = row.get(key)
                if isinstance(val, str) and val.strip() and val.strip() != server_id:
                    return val.strip()
        return None

    def _is_down(self, server_id: str) -> bool:
        if server_id in self.failing_servers:
            return True
        if server_id != self.local_server:
            return self.hosts.get(server_id, {}).get("status") in {"offline", "error", "connecting"}
        return False

    def inspect(self, agent_id: str, server: str | None = None) -> dict:
        servers = [server] if server else [self.local_server, *self.hosts]
        found = []
        unavailable = []
        for srv in servers:
            if self._is_down(srv):
                unavailable.append(srv)
                continue
            row = self.agents_by_server.get(srv, {}).get(agent_id)
            if row is not None:
                archived = bool(row.get("archived") or row.get("archivedAt"))
                found.append({
                    "Id": agent_id,
                    "Archived": archived,
                    "Status": row.get("status", "idle"),
                    "Name": row.get("title") or row.get("name"),
                    "Cwd": row.get("cwd"),
                    "WorkspaceId": row.get("workspaceId"),
                    "Labels": dict(row.get("labels") or {}),
                    "ServerId": srv,
                })
        self.unavailable.update(unavailable)
        if len(found) > 1:
            from ade_paseo_fleet import AmbiguousAgentError

            raise AmbiguousAgentError(f"agent {agent_id} exists on multiple registered hosts")
        if found:
            return found[0]
        if unavailable:
            raise lead_of.paseo_client.DaemonError("agent lookup incomplete: a registered host is unreachable")
        raise LookupError(agent_id)

    def agents(self, *, include_archived: bool = False) -> list[dict]:
        rows = []
        for srv in [self.local_server, *self.hosts]:
            if self._is_down(srv):
                self.unavailable.add(srv)
                continue
            for row in self.agents_by_server.get(srv, {}).values():
                archived = bool(row.get("archived") or row.get("archivedAt"))
                if not include_archived and archived:
                    continue
                rows.append({**row, "serverId": srv})
        return rows

    def workspaces(self) -> list[dict]:
        rows = []
        for srv in [self.local_server, *self.hosts]:
            if self._is_down(srv):
                self.unavailable.add(srv)
                continue
            for ws in self.workspaces_by_server.get(srv, []):
                rows.append({**ws, "serverId": srv, "workspaceId": ws.get("workspaceId") or ws.get("id")})
        return rows


def test_local_verified_lead_reports_host_and_server_id_in_json_and_human(tmp_path):
    """#1496: local verified lead includes host and server_id in both --json and human output."""
    state = tmp_path / "state"
    home = tmp_path / "paseo-home"
    home.mkdir()
    (home / "server-id").write_text("srv_vps_hub\n", encoding="utf-8")
    lead_of.write_repo_lead("tendcf", A, source="manual", state_dir=state, home=home)

    agents = {A: {"Id": A, "Archived": False, "Status": "idle", "Name": "LEAD tendcf", "WorkspaceId": WKS_LEAD}}
    ws = [{"workspaceId": WKS_LEAD, "name": "LEAD tendcf"}]
    res = lead_of.resolve_repo_lead(
        "tendcf",
        inspect=_inspect_map(agents),
        list_agents=lambda: [],
        list_workspaces=lambda: ws,
        state_dir=state,
        home=home,
        env={"HOME": str(tmp_path), "ADE_LOCAL_HOST": "vps-hub"},
    )
    assert res["verified"] is True
    assert res["lead"] == A
    assert res["host"] == "vps-hub"
    assert res["server_id"] == "srv_vps_hub"

    human = lead_of._format_human(res)
    assert "on vps-hub (srv_vps_hub) [verified]" in human

    # Fleet overlay maps server_id -> canonical host name even without ADE_LOCAL_HOST.
    overlay = tmp_path / "fleet.toml"
    overlay.write_text(
        '[[fleet.host]]\nname = "vps-hub"\nserver_id = "srv_vps_hub"\nos = "linux"\narch = "x86_64"\n',
        encoding="utf-8",
    )
    overlay.chmod(0o600)
    res_overlay = lead_of.resolve_repo_lead(
        "tendcf",
        inspect=_inspect_map(agents),
        list_agents=lambda: [],
        list_workspaces=lambda: ws,
        state_dir=state,
        home=home,
        env={"HOME": str(tmp_path), "ADE_FLEET_OVERLAY": str(overlay)},
    )
    assert res_overlay["host"] == "vps-hub"
    assert res_overlay["server_id"] == "srv_vps_hub"


def test_remote_transferred_lead_discovered_via_transferred_from_label_and_cwd(tmp_path, monkeypatch):
    """#1496: when local record is stale (archived or gone), find transferred lead on connected Paseo host."""
    state = tmp_path / "state"
    home = tmp_path / "paseo-home"
    home.mkdir()
    lead_of.write_repo_lead("tendcf", A, source="finish", state_dir=state, home=home)
    monkeypatch.setattr(lead_of._coord(), "message_owner_address", lambda *_a, **_k: None)

    remote_lead = {
        "id": B,
        "archived": False,
        "status": "running",
        "cwd": "/src/tendcf",
        "workspaceId": WKS_LEAD,
        "title": "tendcf lead",
        "labels": {"ade.transferred_from": f"srv_bigmac:{A}"},
    }
    remote_worker = {
        "id": C,
        "archived": False,
        "status": "running",
        "cwd": "/src/tendcf",
        "workspaceId": WKS_WORKER,
        "title": "tendcf worker",
        "labels": {"ade.transferred_from": f"srv_bigmac:{D}", "ade.lead": B},
    }
    ws_map = {"srv_vps_hub": [{"id": WKS_LEAD, "name": "LEAD tendcf"}]}
    hosts = {"srv_vps_hub": {"serverId": "srv_vps_hub", "name": "vps-hub", "enabled": True, "status": "online"}}

    # Case 1: local recorded lead A is archived; remote B carries ade.transferred_from -> verified succession.
    fleet_archived = _FakeFleet(
        "srv_bigmac",
        hosts,
        {
            "srv_bigmac": {A: {"id": A, "archived": True, "status": "closed", "cwd": "/src/tendcf", "labels": {}}},
            "srv_vps_hub": {B: remote_lead, C: remote_worker},
        },
        ws_map,
        self_host={"serverId": "srv_bigmac", "name": "bigmac"},
    )
    res1 = lead_of.resolve_repo_lead(
        "tendcf",
        inspect=fleet_archived.inspect,
        list_agents=fleet_archived.agents,
        list_workspaces=fleet_archived.workspaces,
        state_dir=state,
        home=home,
        ws_state_dir=tmp_path / "empty-ws",
        env={"HOME": str(tmp_path)},
        fleet=fleet_archived,
    )
    assert res1["verified"] is True
    assert res1["lead"] == B
    assert res1["source"] == "record+succession"
    assert res1["host"] == "vps-hub"
    assert res1["server_id"] == "srv_vps_hub"
    assert res1["window"] == "LEAD tendcf"
    assert "on vps-hub (srv_vps_hub) [verified]" in lead_of._format_human(res1)

    # Case 2: local recorded lead A is gone (LookupError); remote B carries ade.transferred_from=<srv>:<A>
    # and NO ade.box/ade.chain labels -> discovered as unverified candidate, worker C excluded.
    fleet_gone = _FakeFleet(
        "srv_bigmac",
        hosts,
        {"srv_bigmac": {}, "srv_vps_hub": {B: remote_lead, C: remote_worker}},
        ws_map,
        self_host={"serverId": "srv_bigmac", "name": "bigmac"},
    )
    res2 = lead_of.resolve_repo_lead(
        "tendcf",
        inspect=fleet_gone.inspect,
        list_agents=fleet_gone.agents,
        list_workspaces=fleet_gone.workspaces,
        state_dir=state,
        home=home,
        ws_state_dir=tmp_path / "empty-ws",
        env={"HOME": str(tmp_path)},
        fleet=fleet_gone,
    )
    assert res2["verified"] is False
    assert res2["lead"] == B
    assert res2["source"] == "fallback:label:ade.transferred_from"
    assert res2["host"] == "vps-hub"
    assert res2["server_id"] == "srv_vps_hub"
    assert res2["stale_record"] == A
    assert [c["id"] for c in res2["candidates"]] == [B]
    assert "on vps-hub (srv_vps_hub) [unverified (fallback:label:ade.transferred_from)]" in lead_of._format_human(res2)

    # Case 3: remote transferred lead came from another predecessor ID (drifted local record) with matching cwd.
    drifted_remote = {
        **remote_lead,
        "id": E,
        "labels": {"ade.transferred_from": f"srv_bigmac:{D}"},
    }
    fleet_drifted = _FakeFleet(
        "srv_bigmac",
        hosts,
        {
            "srv_bigmac": {A: {"id": A, "archived": True, "status": "closed", "cwd": "/src/tendcf", "labels": {}}},
            "srv_vps_hub": {E: drifted_remote, C: remote_worker},
        },
        ws_map,
        self_host={"serverId": "srv_bigmac", "name": "bigmac"},
    )
    res3 = lead_of.resolve_repo_lead(
        "tendcf",
        inspect=fleet_drifted.inspect,
        list_agents=fleet_drifted.agents,
        list_workspaces=fleet_drifted.workspaces,
        state_dir=state,
        home=home,
        ws_state_dir=tmp_path / "empty-ws",
        env={"HOME": str(tmp_path)},
        fleet=fleet_drifted,
    )
    assert res3["verified"] is False
    assert res3["lead"] == E
    assert res3["source"] == "fallback:transferred+cwd"
    assert res3["host"] == "vps-hub"
    assert res3["server_id"] == "srv_vps_hub"
    assert res3["stale_record"] == A


def test_remote_lead_discovered_via_role_record_and_fleet_lead_record(tmp_path, monkeypatch):
    """#1496: when local record is stale, check coord role `lead_<repo>` and ADE_FLEET_LEADS_V1 record."""
    state = tmp_path / "state"
    home = tmp_path / "paseo-home"
    home.mkdir()
    lead_of.write_repo_lead("tendcf", A, source="finish", state_dir=state, home=home)

    hosts = {"srv_vps_hub": {"serverId": "srv_vps_hub", "name": "vps-hub", "enabled": True, "status": "online"}}
    remote_lead = {
        "id": B,
        "archived": False,
        "status": "idle",
        "cwd": "/src/tendcf",
        "workspaceId": WKS_LEAD,
        "title": "LEAD tendcf",
        "labels": {},
    }
    fleet = _FakeFleet(
        "srv_bigmac",
        hosts,
        {
            "srv_bigmac": {A: {"id": A, "archived": True, "status": "closed", "cwd": "/src/tendcf", "labels": {}}},
            "srv_vps_hub": {B: remote_lead},
        },
        {"srv_vps_hub": [{"id": WKS_LEAD, "name": "LEAD tendcf"}]},
        self_host={"serverId": "srv_bigmac", "name": "bigmac"},
    )

    # Case 1: enrolled coordination role `lead_tendcf` (stale A itself is not aliased).
    def fake_owner(ident, *, allow_draining=True):
        if ident == "lead_tendcf":
            return {"host": "vps-hub", "server": "srv_vps_hub", "agent": B}
        return None

    monkeypatch.setattr(lead_of._coord(), "message_owner_address", fake_owner)
    res_role = lead_of.resolve_repo_lead(
        "tendcf",
        inspect=fleet.inspect,
        list_agents=fleet.agents,
        list_workspaces=fleet.workspaces,
        state_dir=state,
        home=home,
        ws_state_dir=tmp_path / "empty-ws",
        env={"HOME": str(tmp_path)},
        fleet=fleet,
    )
    assert res_role["verified"] is True
    assert res_role["lead"] == B
    assert res_role["source"] == "role-record"
    assert res_role["host"] == "vps-hub"
    assert res_role["server_id"] == "srv_vps_hub"
    assert "on vps-hub (srv_vps_hub) [verified]" in lead_of._format_human(res_role)

    # Case 2: ADE_FLEET_LEADS_V1 fleet lead record when coord role is not enrolled.
    monkeypatch.setattr(lead_of._coord(), "message_owner_address", lambda *_a, **_k: None)

    class _FakeFleetLeadClient:
        def get_lead(self, repo):
            assert repo == "tendcf"
            return 3, {
                "repo": "tendcf",
                "state": "active",
                "epoch": 2,
                "owner": {"agent_id": B, "host": "vps-hub", "server_id": "srv_vps_hub"},
            }, None

    res_fl = lead_of.resolve_repo_lead(
        "tendcf",
        inspect=fleet.inspect,
        list_agents=fleet.agents,
        list_workspaces=fleet.workspaces,
        state_dir=state,
        home=home,
        ws_state_dir=tmp_path / "empty-ws",
        env={"HOME": str(tmp_path)},
        fleet=fleet,
        fleet_lead_client=_FakeFleetLeadClient(),
    )
    assert res_fl["verified"] is True
    assert res_fl["lead"] == B
    assert res_fl["source"] == "fleet-lead-record"
    assert res_fl["host"] == "vps-hub"
    assert res_fl["server_id"] == "srv_vps_hub"


def test_unreachable_remote_host_falls_back_to_stale_record(tmp_path, monkeypatch):
    """#1496: unreachable remote host fails closed and falls back cleanly to stale record."""
    state = tmp_path / "state"
    home = tmp_path / "paseo-home"
    home.mkdir()
    lead_of.write_repo_lead("tendcf", A, source="finish", state_dir=state, home=home)
    monkeypatch.setattr(
        lead_of._coord(),
        "message_owner_address",
        lambda ident, **_k: {"host": "vps-hub", "server": "srv_vps_hub", "agent": B} if ident == "lead_tendcf" else None,
    )

    hosts = {"srv_vps_hub": {"serverId": "srv_vps_hub", "name": "vps-hub", "enabled": True, "status": "offline"}}

    # Case 1: local A is archived; remote vps-hub is offline.
    fleet_archived = _FakeFleet(
        "srv_bigmac",
        hosts,
        {
            "srv_bigmac": {A: {"id": A, "archived": True, "status": "closed", "cwd": "/src/tendcf", "labels": {}}},
            "srv_vps_hub": {B: {"id": B, "archived": False, "cwd": "/src/tendcf", "labels": {"ade.transferred_from": f"srv_bigmac:{A}"}}},
        },
        self_host={"serverId": "srv_bigmac", "name": "bigmac"},
    )
    res1 = lead_of.resolve_repo_lead(
        "tendcf",
        inspect=fleet_archived.inspect,
        list_agents=fleet_archived.agents,
        list_workspaces=fleet_archived.workspaces,
        state_dir=state,
        home=home,
        ws_state_dir=tmp_path / "empty-ws",
        env={"HOME": str(tmp_path)},
        fleet=fleet_archived,
    )
    assert res1["verified"] is False
    assert res1["lead"] is None
    assert res1["source"] == "none"
    assert res1["stale_record"] == A
    assert res1["unavailable_servers"] == ["srv_vps_hub"]
    human = lead_of._format_human(res1)
    assert f"stale record: {A}" in human
    assert "srv_vps_hub" in human

    # Case 2: local A is gone (not found locally), local daemon is healthy, remote vps-hub is offline.
    # Because A may still be alive on the unreachable host, stay record-unconfirmed (never mark stale).
    fleet_gone = _FakeFleet(
        "srv_bigmac",
        hosts,
        {"srv_bigmac": {}, "srv_vps_hub": {}},
        self_host={"serverId": "srv_bigmac", "name": "bigmac"},
    )
    res2 = lead_of.resolve_repo_lead(
        "tendcf",
        inspect=fleet_gone.inspect,
        list_agents=fleet_gone.agents,
        list_workspaces=fleet_gone.workspaces,
        state_dir=state,
        home=home,
        ws_state_dir=tmp_path / "empty-ws",
        env={"HOME": str(tmp_path)},
        fleet=fleet_gone,
    )
    assert res2["verified"] is False
    assert res2["lead"] == A
    assert res2["source"] == "record-unconfirmed"
    assert res2["stale_record"] is None
    assert res2["unavailable_servers"] == ["srv_vps_hub"]
    human2 = lead_of._format_human(res2)
    assert "record-unconfirmed" in human2
    assert "srv_vps_hub" in human2
    assert "stale record:" not in human2


def test_unreachable_remote_with_rival_candidate_stays_record_unconfirmed(tmp_path, monkeypatch):
    """#1496 (adversary M1): unreachable remote + rival local candidate must not return the rival as the lead."""
    state = tmp_path / "state"
    home = tmp_path / "paseo-home"
    home.mkdir()
    lead_of.write_repo_lead("tendcf", A, source="finish", state_dir=state, home=home)
    monkeypatch.setattr(lead_of._coord(), "message_owner_address", lambda *_a, **_k: None)

    hosts = {"srv_vps_hub": {"serverId": "srv_vps_hub", "name": "vps-hub", "enabled": True, "status": "offline"}}
    rival_local = {
        "id": C,
        "archived": False,
        "status": "idle",
        "cwd": "/src/tendcf",
        "workspaceId": WKS_LEAD,
        "title": "local tendcf",
        "labels": {"ade.repo": "tendcf", "ade.box": "LEAD"},
    }
    fleet = _FakeFleet(
        "srv_bigmac",
        hosts,
        {"srv_bigmac": {C: rival_local}, "srv_vps_hub": {}},
        self_host={"serverId": "srv_bigmac", "name": "bigmac"},
    )
    res = lead_of.resolve_repo_lead(
        "tendcf",
        inspect=fleet.inspect,
        list_agents=fleet.agents,
        list_workspaces=fleet.workspaces,
        state_dir=state,
        home=home,
        ws_state_dir=tmp_path / "empty-ws",
        env={"HOME": str(tmp_path)},
        fleet=fleet,
    )
    assert res["verified"] is False
    assert res["lead"] == A
    assert res["source"] == "record-unconfirmed"
    assert res["stale_record"] is None
    assert res["unavailable_servers"] == ["srv_vps_hub"]
    human = lead_of._format_human(res)
    assert "record-unconfirmed" in human
    assert "unreachable hosts: srv_vps_hub" in human
    assert C not in human

    # When A IS confirmed archived locally and a remote host is offline, human output must still surface
    # both stale_record and unavailable_servers on single-candidate and ambiguous branches.
    fleet_archived_single = _FakeFleet(
        "srv_bigmac",
        hosts,
        {
            "srv_bigmac": {
                A: {"id": A, "archived": True, "status": "closed", "cwd": "/src/tendcf", "labels": {}},
                C: rival_local,
            },
            "srv_vps_hub": {},
        },
        self_host={"serverId": "srv_bigmac", "name": "bigmac"},
    )
    res_single = lead_of.resolve_repo_lead(
        "tendcf",
        inspect=fleet_archived_single.inspect,
        list_agents=fleet_archived_single.agents,
        list_workspaces=fleet_archived_single.workspaces,
        state_dir=state,
        home=home,
        ws_state_dir=tmp_path / "empty-ws",
        env={"HOME": str(tmp_path)},
        fleet=fleet_archived_single,
    )
    assert res_single["lead"] == C
    assert res_single["stale_record"] == A
    assert res_single["unavailable_servers"] == ["srv_vps_hub"]
    human_single = lead_of._format_human(res_single)
    assert f"stale record: {A}" in human_single
    assert "unreachable hosts: srv_vps_hub" in human_single

    fleet_archived_ambig = _FakeFleet(
        "srv_bigmac",
        hosts,
        {
            "srv_bigmac": {
                A: {"id": A, "archived": True, "status": "closed", "cwd": "/src/tendcf", "labels": {}},
                C: rival_local,
                D: {**rival_local, "id": D, "title": "second tendcf"},
            },
            "srv_vps_hub": {},
        },
        self_host={"serverId": "srv_bigmac", "name": "bigmac"},
    )
    res_ambig = lead_of.resolve_repo_lead(
        "tendcf",
        inspect=fleet_archived_ambig.inspect,
        list_agents=fleet_archived_ambig.agents,
        list_workspaces=fleet_archived_ambig.workspaces,
        state_dir=state,
        home=home,
        ws_state_dir=tmp_path / "empty-ws",
        env={"HOME": str(tmp_path)},
        fleet=fleet_archived_ambig,
    )
    assert res_ambig["source"] == "ambiguous"
    human_ambig = lead_of._format_human(res_ambig)
    assert f"stale record: {A}" in human_ambig
    assert "unreachable hosts: srv_vps_hub" in human_ambig


def test_self_stamped_transferred_from_requires_repo_and_server_and_ranks_below_repo_lead(tmp_path, monkeypatch):
    """#1496 (adversary L2): self-stamped ade.transferred_from cannot beat ade.repo+LEAD or match wrong repo/server."""
    state = tmp_path / "state"
    home = tmp_path / "paseo-home"
    home.mkdir()
    lead_of.write_repo_lead("tendcf", A, source="finish", state_dir=state, home=home)
    monkeypatch.setattr(lead_of._coord(), "message_owner_address", lambda *_a, **_k: None)

    hosts = {"srv_vps_hub": {"serverId": "srv_vps_hub", "name": "vps-hub", "enabled": True, "status": "online"}}
    bogus_other_repo = {
        "id": D,
        "archived": False,
        "status": "running",
        "cwd": "/src/other-repo",
        "title": "unrelated",
        "labels": {"ade.transferred_from": f"srv_zzz:{A}"},
    }
    genuine_repo_lead = {
        "id": C,
        "archived": False,
        "status": "idle",
        "cwd": "/src/tendcf",
        "title": "LEAD tendcf",
        "labels": {"ade.repo": "tendcf", "ade.box": "LEAD"},
    }
    # Probe 1: wrong-repo + wrong-server self-stamped label must not beat genuine ade.repo+LEAD.
    fleet1 = _FakeFleet(
        "srv_bigmac",
        hosts,
        {
            "srv_bigmac": {
                A: {"id": A, "archived": True, "status": "closed", "cwd": "/src/tendcf", "labels": {}},
                C: genuine_repo_lead,
            },
            "srv_vps_hub": {D: bogus_other_repo},
        },
        self_host={"serverId": "srv_bigmac", "name": "bigmac"},
    )
    res1 = lead_of.resolve_repo_lead(
        "tendcf",
        inspect=fleet1.inspect,
        list_agents=fleet1.agents,
        list_workspaces=fleet1.workspaces,
        state_dir=state,
        home=home,
        ws_state_dir=tmp_path / "empty-ws",
        env={"HOME": str(tmp_path)},
        fleet=fleet1,
    )
    assert res1["lead"] == C
    assert res1["source"] == "fallback:label:ade.repo"

    # Probe 2: wrong-repo agent even with matching server:<A> must not match tendcf at all.
    fleet2 = _FakeFleet(
        "srv_bigmac",
        hosts,
        {
            "srv_bigmac": {},
            "srv_vps_hub": {D: {**bogus_other_repo, "labels": {"ade.transferred_from": f"srv_bigmac:{A}"}}},
        },
        self_host={"serverId": "srv_bigmac", "name": "bigmac"},
    )
    res2 = lead_of.resolve_repo_lead(
        "tendcf",
        inspect=fleet2.inspect,
        list_agents=fleet2.agents,
        list_workspaces=fleet2.workspaces,
        state_dir=state,
        home=home,
        ws_state_dir=tmp_path / "empty-ws",
        env={"HOME": str(tmp_path)},
        fleet=fleet2,
    )
    assert res2["lead"] is None
    assert res2["source"] == "none"

    # Probe 3: matching server (srv_bigmac:<A>) beats wrong server (srv_zzz:<A>) in the same repo cwd.
    fleet3 = _FakeFleet(
        "srv_bigmac",
        hosts,
        {
            "srv_bigmac": {},
            "srv_vps_hub": {
                D: {"id": D, "archived": False, "status": "running", "cwd": "/src/tendcf",
                    "labels": {"ade.transferred_from": f"srv_zzz:{A}"}},
                B: {"id": B, "archived": False, "status": "running", "cwd": "/src/tendcf",
                    "labels": {"ade.transferred_from": f"srv_bigmac:{A}"}},
            },
        },
        self_host={"serverId": "srv_bigmac", "name": "bigmac"},
    )
    res3 = lead_of.resolve_repo_lead(
        "tendcf",
        inspect=fleet3.inspect,
        list_agents=fleet3.agents,
        list_workspaces=fleet3.workspaces,
        state_dir=state,
        home=home,
        ws_state_dir=tmp_path / "empty-ws",
        env={"HOME": str(tmp_path)},
        fleet=fleet3,
    )
    assert res3["lead"] == B
    assert res3["source"] == "fallback:label:ade.transferred_from"


def test_cli_fleet_raises_ambiguous_agent_error_and_blocks_fallthrough(tmp_path, monkeypatch):
    """#1496 (adversary L3): _CliFleet.inspect raises AmbiguousAgentError and resolve_repo_lead does not fall through."""
    from ade_paseo_fleet import AmbiguousAgentError

    state = tmp_path / "state"
    home = tmp_path / "paseo-home"
    home.mkdir()
    lead_of.write_repo_lead("tendcf", A, source="finish", state_dir=state, home=home)
    monkeypatch.setattr(lead_of._coord(), "message_owner_address", lambda *_a, **_k: None)

    fake_paseo = tmp_path / "fake-paseo"
    fake_paseo.write_text(f"""#!/usr/bin/env python3
import json, sys
a = sys.argv[1:]
host = None
if len(a) >= 2 and a[0] == "--host":
    host = a[1]
    a = a[2:]
if host == "vps-hub:7263" and a[:2] == ["agent", "inspect"] and a[2] == {A!r}:
    print(json.dumps({{"Id": {A!r}, "Archived": False, "Status": "idle", "Cwd": "/src/tendcf", "Labels": {{}}}}))
    sys.exit(0)
if a[:1] == ["ls"]:
    print(json.dumps([{{"id": {C!r}, "archived": False, "status": "idle", "cwd": "/src/tendcf", "labels": {{"ade.repo": "tendcf", "ade.box": "LEAD"}}}}]))
    sys.exit(0)
sys.exit(1)
""")
    fake_paseo.chmod(0o755)

    cli_fleet = lead_of._CliFleet(
        paseo=str(fake_paseo),
        env={"HOME": str(tmp_path)},
        local_server="srv_bigmac",
        self_host={"serverId": "srv_bigmac", "name": "bigmac"},
        hosts={
            "srv_vps_hub": {"serverId": "srv_vps_hub", "name": "vps-hub", "enabled": True, "status": "online", "targetDescription": "vps-hub:7263"},
            "srv_offline": {"serverId": "srv_offline", "name": "mac", "enabled": True, "status": "offline", "targetDescription": "mac:7263"},
        },
        local_inspect=_inspect_map({A: {"Id": A, "Archived": False, "Status": "idle", "Cwd": "/src/tendcf", "Labels": {}}}),
    )
    with pytest.raises(AmbiguousAgentError):
        cli_fleet.inspect(A)

    res = lead_of.resolve_repo_lead(
        "tendcf",
        inspect=cli_fleet.inspect,
        list_agents=cli_fleet.agents,
        list_workspaces=cli_fleet.workspaces,
        state_dir=state,
        home=home,
        ws_state_dir=tmp_path / "empty-ws",
        env={"HOME": str(tmp_path)},
        fleet=cli_fleet,
    )
    assert res["verified"] is False
    assert res["lead"] == A
    assert res["source"] == "record-unconfirmed"
    assert res["stale_record"] is None
    assert "multiple registered hosts" in res["reason"]


def test_role_record_coordination_and_fleet_errors_fail_closed(tmp_path, monkeypatch):
    """#1496 (adversary L4): CoordinationError and fleet-lead transport/transferring errors fail closed instead of heuristic fallback."""
    state = tmp_path / "state"
    home = tmp_path / "paseo-home"
    home.mkdir()
    lead_of.write_repo_lead("tendcf", A, source="finish", state_dir=state, home=home)

    hosts = {"srv_vps_hub": {"serverId": "srv_vps_hub", "name": "vps-hub", "enabled": True, "status": "online"}}
    rival = {
        "id": C,
        "archived": False,
        "status": "idle",
        "cwd": "/src/tendcf",
        "labels": {"ade.repo": "tendcf", "ade.box": "LEAD"},
    }
    fleet = _FakeFleet(
        "srv_bigmac",
        hosts,
        {
            "srv_bigmac": {
                A: {"id": A, "archived": True, "status": "closed", "cwd": "/src/tendcf", "labels": {}},
                C: rival,
            },
            "srv_vps_hub": {},
        },
        self_host={"serverId": "srv_bigmac", "name": "bigmac"},
    )

    # Case 1: CoordinationError (ROLE_RETIRED) on lead_<repo> must fail closed, not return heuristic rival C.
    def raise_retired(ident, *, allow_draining=True):
        if ident == "lead_tendcf":
            raise lead_of._coord().CoordinationError("ROLE_RETIRED")
        return None

    monkeypatch.setattr(lead_of._coord(), "message_owner_address", raise_retired)
    res_retired = lead_of.resolve_repo_lead(
        "tendcf",
        inspect=fleet.inspect,
        list_agents=fleet.agents,
        list_workspaces=fleet.workspaces,
        state_dir=state,
        home=home,
        ws_state_dir=tmp_path / "empty-ws",
        env={"HOME": str(tmp_path)},
        fleet=fleet,
    )
    assert res_retired["verified"] is False
    assert res_retired["lead"] is None
    assert res_retired["source"] == "error"
    assert "ROLE_RETIRED" in res_retired["reason"]

    # Case 2: Fleet-lead transport error must fail closed.
    monkeypatch.setattr(lead_of._coord(), "message_owner_address", lambda *_a, **_k: None)

    class _ErrFleetLeadClient:
        def get_lead(self, repo):
            return 0, None, "fleet_coord_unavailable"

    res_ferr = lead_of.resolve_repo_lead(
        "tendcf",
        inspect=fleet.inspect,
        list_agents=fleet.agents,
        list_workspaces=fleet.workspaces,
        state_dir=state,
        home=home,
        ws_state_dir=tmp_path / "empty-ws",
        env={"HOME": str(tmp_path)},
        fleet=fleet,
        fleet_lead_client=_ErrFleetLeadClient(),
    )
    assert res_ferr["verified"] is False
    assert res_ferr["lead"] is None
    assert res_ferr["source"] == "error"
    assert "fleet_coord_unavailable" in res_ferr["reason"]

    # Case 3: Fleet-lead record in `transferring` state must fail closed.
    class _TransferringFleetLeadClient:
        def get_lead(self, repo):
            return 4, {"repo": repo, "state": "transferring", "owner": {"agent_id": A, "server_id": "srv_bigmac"}}, None

    res_xfer = lead_of.resolve_repo_lead(
        "tendcf",
        inspect=fleet.inspect,
        list_agents=fleet.agents,
        list_workspaces=fleet.workspaces,
        state_dir=state,
        home=home,
        ws_state_dir=tmp_path / "empty-ws",
        env={"HOME": str(tmp_path)},
        fleet=fleet,
        fleet_lead_client=_TransferringFleetLeadClient(),
    )
    assert res_xfer["verified"] is False
    assert res_xfer["lead"] is None
    assert res_xfer["source"] == "error"
    assert "transferring" in res_xfer["reason"]


def test_invalid_self_reported_host_dropped_and_config_fleet_preferred(tmp_path, monkeypatch):
    """#1496 (adversary L5): config/fleet host outranks self-reported owner.host, and invalid hosts are dropped."""
    state = tmp_path / "state"
    home = tmp_path / "paseo-home"
    home.mkdir()
    lead_of.write_repo_lead("tendcf", A, source="finish", state_dir=state, home=home)

    remote_lead = {
        "id": B,
        "archived": False,
        "status": "idle",
        "cwd": "/src/tendcf",
        "labels": {},
    }
    hosts = {
        "srv_vps_hub": {"serverId": "srv_vps_hub", "name": "vps-hub", "enabled": True, "status": "online"},
        "srv_unnamed": {"serverId": "srv_unnamed", "enabled": True, "status": "online"},
    }
    fleet = _FakeFleet(
        "srv_bigmac",
        hosts,
        {
            "srv_bigmac": {A: {"id": A, "archived": True, "status": "closed", "cwd": "/src/tendcf", "labels": {}}},
            "srv_vps_hub": {B: remote_lead},
            "srv_unnamed": {C: {**remote_lead, "id": C}},
        },
        self_host={"serverId": "srv_bigmac", "name": "bigmac"},
    )

    # Case 1: fleet/config name ("vps-hub") takes precedence over self-reported owner.host ("spoofed-host").
    monkeypatch.setattr(
        lead_of._coord(),
        "message_owner_address",
        lambda ident, **_k: {"host": "spoofed-host", "server": "srv_vps_hub", "agent": B} if ident == "lead_tendcf" else None,
    )
    res1 = lead_of.resolve_repo_lead(
        "tendcf",
        inspect=fleet.inspect,
        list_agents=fleet.agents,
        list_workspaces=fleet.workspaces,
        state_dir=state,
        home=home,
        ws_state_dir=tmp_path / "empty-ws",
        env={"HOME": str(tmp_path)},
        fleet=fleet,
    )
    assert res1["host"] == "vps-hub"
    assert res1["server_id"] == "srv_vps_hub"

    # Case 2: invalid self-reported owner.host (ANSI escape / control chars) is dropped when server has no config/fleet name.
    monkeypatch.setattr(
        lead_of._coord(),
        "message_owner_address",
        lambda ident, **_k: {"host": "evil\x1b[31mhost", "server": "srv_unnamed", "agent": C} if ident == "lead_tendcf" else None,
    )
    res2 = lead_of.resolve_repo_lead(
        "tendcf",
        inspect=fleet.inspect,
        list_agents=fleet.agents,
        list_workspaces=fleet.workspaces,
        state_dir=state,
        home=home,
        ws_state_dir=tmp_path / "empty-ws",
        env={"HOME": str(tmp_path)},
        fleet=fleet,
    )
    assert "host" not in res2
    assert res2["server_id"] == "srv_unnamed"
    human2 = lead_of._format_human(res2)
    assert "\x1b" not in human2
    assert "on srv_unnamed [verified]" in human2


def test_cli_end_to_end_remote_transferred_lead_and_host_output(tmp_path):
    """#1496: CLI mode (`--paseo`) finds a transferred lead on a connected host and prints host + server_id."""
    state, home = tmp_path / "state", tmp_path / "paseo-home"
    home.mkdir()
    (home / "server-id").write_text("srv_bigmac\n", encoding="utf-8")
    lead_of.write_repo_lead("tendcf", A, source="finish", state_dir=state, home=home)

    fake_paseo = tmp_path / "fake-paseo"
    fake_paseo.write_text(f"""#!/usr/bin/env python3
import json, sys
a = sys.argv[1:]
host = None
if len(a) >= 2 and a[0] == "--host":
    host = a[1]
    a = a[2:]
if a == ["status", "--json"]:
    print(json.dumps({{"serverId": "srv_bigmac", "name": "bigmac"}}))
    sys.exit(0)
if a == ["host", "ls", "--json"]:
    print(json.dumps([
        {{"serverId": "srv_vps_hub", "name": "vps-hub", "enabled": True, "status": "online", "targetDescription": "vps-hub:7263"}},
    ]))
    sys.exit(0)
if host is None:
    if a[:2] == ["agent", "inspect"] and a[2] == {A!r}:
        print(json.dumps({{"Id": {A!r}, "Archived": True, "Status": "closed", "Cwd": "/src/tendcf", "Labels": {{}}}}))
        sys.exit(0)
    if a[:1] == ["ls"]:
        print(json.dumps([]))
        sys.exit(0)
    if a[:2] == ["workspace", "ls"]:
        print(json.dumps([]))
        sys.exit(0)
elif host == "vps-hub:7263":
    if a[:2] == ["agent", "inspect"] and a[2] == {B!r}:
        print(json.dumps({{"Id": {B!r}, "Archived": False, "Status": "running", "Cwd": "/src/tendcf", "Name": "LEAD tendcf", "WorkspaceId": {WKS_LEAD!r}, "Labels": {{"ade.transferred_from": "srv_bigmac:{A}"}}}}))
        sys.exit(0)
    if a[:1] == ["ls"]:
        print(json.dumps([{{"id": {B!r}, "archived": False, "status": "running", "cwd": "/src/tendcf", "workspaceId": {WKS_LEAD!r}, "title": "LEAD tendcf", "labels": {{"ade.transferred_from": "srv_bigmac:{A}"}}}}]))
        sys.exit(0)
    if a[:2] == ["workspace", "ls"]:
        print(json.dumps([{{"workspaceId": {WKS_LEAD!r}, "name": "LEAD tendcf"}}]))
        sys.exit(0)
sys.stderr.write("Agent not found\\n")
sys.exit(1)
""")
    fake_paseo.chmod(0o755)
    env = {
        **os.environ,
        "HOME": str(tmp_path),
        "ADE_PASEO_TRANSPORT": "cli",
        "ADE_SELF_SESSION_STATE": str(state),
        "PASEO_HOME": str(home),
        "ADE_WORKER_RUN_STATE": str(tmp_path / "empty-ws"),
        "ADE_LOCAL_HOST": "bigmac",
    }
    env.pop("ADE_REPO_LEADS_DIR", None)
    cli = str(ROOT / "bin" / "ade-lead-of")

    r_json = subprocess.run([cli, "--paseo", str(fake_paseo), "get", "tendcf", "--json"],
                            capture_output=True, text=True, env=env, timeout=30)
    assert r_json.returncode == lead_of.EXIT_OK, r_json.stderr
    data = json.loads(r_json.stdout)
    assert data["verified"] is True
    assert data["lead"] == B
    assert data["host"] == "vps-hub"
    assert data["server_id"] == "srv_vps_hub"

    r_human = subprocess.run([cli, "--paseo", str(fake_paseo), "get", "tendcf"],
                             capture_output=True, text=True, env=env, timeout=30)
    assert r_human.returncode == lead_of.EXIT_OK, r_human.stderr
    assert "on vps-hub (srv_vps_hub) [verified]" in r_human.stdout


