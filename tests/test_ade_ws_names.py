"""Offline tests for bin/ade_ws_names.py: the `<KIND> <repo> (<work>)` builder/parser and the legacy forms."""
from pathlib import Path
import subprocess
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bin"))
import ade_ws_names as wsn  # noqa: E402

LEAD = "8cd86203-d33b-49db-abde-9baba52bcf61"


@pytest.mark.parametrize("kind", ["LEAD", "WORKER", "OTHER"])
def test_build_and_parse_round_trip(kind):
    name = wsn.build(kind, "djbclark-ade", "Wave 7")
    display = "WORKERS" if kind == "WORKER" else kind
    assert name == f"{display} djbclark-ade"
    assert wsn.parse(name) == (display, "djbclark-ade", "")
    assert wsn.parse(name).box == kind and wsn.parse(name).current is True


@pytest.mark.parametrize("kind,box", [("MAIN", "LEAD"), ("WORKERS", "WORKER"), ("USER", "OTHER")])
def test_parse_still_reads_the_2026_11_13_kinds_as_their_box(kind, box):
    n = wsn.parse(f"{kind} djbclark-ade (Wave 7)")
    assert n == (kind, "djbclark-ade", "Wave 7")
    assert n.box == box and n.current is False
    assert wsn.current_name(n) == wsn.build(box, "djbclark-ade")
    assert wsn.BOX_OF[kind] == box


@pytest.mark.parametrize("kind", ["MAIN", "WORKERS", "USER"])
def test_build_refuses_the_old_kinds(kind):
    with pytest.raises(ValueError):
        wsn.build(kind, "r", "w")


def test_current_name_leaves_a_current_name_alone():
    assert wsn.current_name(wsn.parse("WORKERS r")) == "WORKERS r"
    assert wsn.current_name(wsn.parse("WORKER r (w (x))")) == "WORKERS r"
    assert wsn.current_name(wsn.parse("MAIN r (fix (a) and (b))")) == "LEAD r"


def test_kind_tables_agree():
    assert wsn.KINDS == ("LEAD", "WORKER", "OTHER") and wsn.LEGACY_KINDS == ("MAIN", "WORKERS", "USER")
    assert set(wsn.BOX_OF) == set(wsn.KINDS) | set(wsn.LEGACY_KINDS)
    assert set(wsn.BOX_OF.values()) == set(wsn.KINDS)


def test_work_may_contain_parentheses():
    assert wsn.parse("LEAD r (fix (a) and (b))") == ("LEAD", "r", "fix (a) and (b)")


@pytest.mark.parametrize("bad", [("BOGUS", "r"), ("LEAD", "bad repo"), ("LEAD", ""), ("LEAD", "r" * 100)])
def test_build_refuses_bad_parts(bad):
    with pytest.raises(ValueError):
        wsn.build(*bad)


@pytest.mark.parametrize("name", ["main r (w)", "Workers r (w)", "lead r (w)", "Worker r (w)", "MAIN r w", "LEAD r (w) x", "MAIN  r (w)",
                                  "MAIN (w)", "OTHERS r (w)", f"workers m {LEAD}", "MAIN m", "", "WORKERS r ()", "WORKER r ()"])
def test_parse_rejects_everything_else(name):
    assert wsn.parse(name) is None


def test_parse_legacy_recognises_exactly_the_old_forms():
    assert wsn.parse_legacy(f"workers djbclark-ade Wave 7 {LEAD}") == ("WORKERS", "djbclark-ade Wave 7", LEAD)
    assert wsn.parse_legacy(f"WORKERS djbclark-ade Wave 7 {LEAD}") == ("WORKERS", "djbclark-ade Wave 7", LEAD)
    assert wsn.parse_legacy("MAIN djbclark-ade Wave 7") == ("MAIN", "djbclark-ade Wave 7", None)
    for name in ["MAIN djbclark-ade (Wave 7)", "WORKERS djbclark-ade (Wave 7)", f"Workers m {LEAD}", f"workers  {LEAD}",
                 "workers m not-a-uuid", "MAIN ", "master"]:
        assert wsn.parse_legacy(name) is None, name


def test_migrated_name_folds_a_repo_prefixed_middle():
    leg = wsn.parse_legacy(f"workers djbclark-ade Wave 7 {LEAD}")
    assert wsn.migrated_name(leg, "djbclark-ade") == "WORKERS djbclark-ade"
    assert wsn.migrated_name(leg, "other") == "WORKERS other"
    assert wsn.migrated_name(wsn.parse_legacy("MAIN djbclark-ade Wave 7"), "djbclark-ade") == "LEAD djbclark-ade"
    assert wsn.normalize_work("repo ", "repo") == "repo"  # nothing left after the prefix: keep the (stripped) middle


def test_repo_of_uses_the_main_checkout_and_falls_back_to_the_basename(tmp_path):
    main = tmp_path / "proj"
    main.mkdir()
    git = lambda *a: subprocess.run(["git", "-C", str(main), *a], check=True, capture_output=True)  # noqa: E731
    git("init", "-q")
    git("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "--allow-empty", "-m", "x")
    (main / "sub").mkdir()
    git("worktree", "add", "-q", "-b", "b", str(tmp_path / "proj-b-wt"))
    assert wsn.repo_of(str(main)) == "proj" and wsn.repo_of(str(main / "sub")) == "proj"
    assert wsn.repo_of(str(tmp_path / "proj-b-wt")) == "proj"
    plain = tmp_path / "not-a-repo"
    plain.mkdir()
    assert wsn.repo_of(str(plain)) == "not-a-repo" and wsn.repo_of(str(tmp_path / "missing")) == "missing"


def test_repo_of_ignores_inherited_git_environment(tmp_path, monkeypatch):  # F6
    main = tmp_path / "real-repo"
    main.mkdir()
    subprocess.run(["git", "-C", str(main), "init", "-q"], check=True, capture_output=True)
    other = tmp_path / "plain"
    other.mkdir()
    monkeypatch.setenv("GIT_DIR", str(main / ".git"))
    monkeypatch.setenv("GIT_COMMON_DIR", str(main / ".git"))
    assert wsn.repo_of(str(other)) == "plain"


def test_normalize_work_strips_what_the_repo_prefix_leaves():  # F8
    assert wsn.normalize_work("repo  Wave 7", "repo") == "Wave 7"
    assert wsn.migrated_name(wsn.parse_legacy("MAIN repo  Wave 7"), "repo") == "LEAD repo"


def test_tab_name_has_no_worktree_part_without_a_worktree():
    # Operator ruling 2026-11-25: lead ownership lives in `ade.lead` label, not the tab title.
    assert wsn.tab_name("WORKER", "s", LEAD) == "worker s"
    assert wsn.tab_name("WORKER", "s") == "worker s"
    assert wsn.tab_name("LEAD", "s", LEAD) == "worker s"  # a worker in the lead's window is still `worker ...`
    assert wsn.tab_name("OTHER", "s", LEAD) == "other s"
    assert wsn.tab_name("WORKER", "s", LEAD, None) == wsn.tab_name("WORKER", "s", LEAD, "")
    assert set(wsn.TAB_PREFIX) == set(wsn.KINDS)


def test_tab_name_names_the_worktree_directory():
    assert wsn.tab_name("WORKER", "s", LEAD, "/x/djbclark-ade-foo-wt") == "worker s [wt: djbclark-ade-foo-wt]"
    assert wsn.tab_name("WORKER", "s", LEAD, "/x/djbclark-ade-foo-wt/") == "worker s [wt: djbclark-ade-foo-wt]"
    assert wsn.tab_name("OTHER", "s", LEAD, "/x/y-wt") == "other s [wt: y-wt]"


def test_tab_name_shortens_an_overlong_worktree_name_with_a_tilde():
    name = wsn.tab_name("WORKER", "s", LEAD, "/x/" + "w" * 200)
    assert len(name) == wsn.NAME_LIMIT and name.endswith("~]") and name.startswith("worker s [wt: www")
    # a worktree name that only just fits is not shortened
    base = "worker s"
    room = wsn.NAME_LIMIT - len(base) - len(" [wt: ]")
    fits = "d" * room
    assert wsn.tab_name("WORKER", "s", LEAD, f"/x/{fits}") == f"{base} [wt: {fits}]"
    assert len(wsn.tab_name("WORKER", "s", LEAD, f"/x/{fits}d")) == wsn.NAME_LIMIT


@pytest.mark.parametrize(("raw", "topic"), [
    ("Please fix the login crash", "login crash"),
    ("Help me review the retry loop", "retry loop"),
    ("add-cache-expiry", "cache expiry"),
    ("query cache keys now please", "query cache keys now"),
    ("supercalifragilistic-expiry", "supercalifragilistic"),
    ("hello!", None),
    ("/steps", None),
])
def test_tab_topics_are_short(raw, topic):
    assert wsn.tab_topic(raw) == topic


def test_tab_name_trims_topic_and_strips_worktree_brackets():
    assert wsn.tab_name("WORKER", "s" * 100, LEAD, "/x/dir") == f"worker {'s' * 20} [wt: dir]"
    assert wsn.tab_name("WORKER", "s", LEAD, "/x/a[b]c") == "worker s [wt: abc]"


def test_window_registry_roundtrip_and_backward_compatibility(tmp_path):
    p = tmp_path / f"{LEAD}.windows.json"
    # Missing file -> empty
    assert wsn.read_window_registry(p) == (set(), {})
    # Legacy format without `entries` still loads cleanly
    p.write_text('{"windows": ["wks_old1"]}', encoding="utf-8")
    assert wsn.read_window_registry(p) == ({"wks_old1"}, {})
    # New format stores both `"windows"` and structured `"entries"` atomically
    wsn.write_window_registry(
        p,
        {"wks_w1", "wks_o1"},
        {
            "wks_w1": {"windowId": "wks_w1", "box": "WORKER", "repo": "djbclark-ade", "lead": LEAD, "work": "Wave 9"},
            "wks_o1": {"windowId": "wks_o1", "box": "OTHER", "repo": "tendcf", "lead": LEAD},
            "wks_dropped": {"windowId": "wks_dropped", "box": "WORKER"},
        },
    )
    ids, entries = wsn.read_window_registry(p)
    assert ids == {"wks_w1", "wks_o1"}
    assert entries["wks_w1"]["box"] == "WORKER" and entries["wks_w1"]["repo"] == "djbclark-ade"
    assert entries["wks_o1"]["box"] == "OTHER" and "wks_dropped" not in entries
    all_reg = wsn.all_registered_windows(tmp_path)
    assert all_reg["wks_w1"]["box"] == "WORKER" and all_reg["wks_w1"]["lead"] == LEAD


def test_window_registry_rejects_malformed_authority_symlinks_and_fifos(tmp_path):
    """P2 Round 2: strict validation fails closed on corrupt authority, symlinks (including dangling),
    FIFOs, and anchor escapes."""
    import os

    p = tmp_path / f"{LEAD}.windows.json"
    bad_payloads = [
        '{"windows": ["wks_w1"], "entries": null}',  # explicit null entries != legacy omitted entries
        '{"windows": ["wks_w1"], "entries": []}',
        '{"windows": ["wks_w1"], "entries": {"wks_w1": {"windowId": "wks_w1", "box": "GARBAGE"}}}',
        '{"windows": ["wks_w1"], "entries": {"wks_w1": {"windowId": "wks_w1", "box": ""}}}',
        '{"windows": ["wks_w1"], "entries": {"wks_w1": {"windowId": "wks_w1", "box": null}}}',
        '{"windows": ["wks_w1"], "entries": {"wks_w1": {"windowId": "wks_other", "box": "WORKER"}}}',
        '{"windows": ["wks_w1"], "entries": {"wks_orphan": {"windowId": "wks_orphan", "box": "WORKER"}}}',
    ]
    for raw in bad_payloads:
        p.write_text(raw, encoding="utf-8")
        with pytest.raises(ValueError):
            wsn.read_window_registry(p, anchor_dir=tmp_path)

    # Valid-target symlink must be rejected (ELOOP)
    real_file = tmp_path / "real.json"
    real_file.write_text('{"windows": ["wks_w1"]}', encoding="utf-8")
    p.unlink()
    p.symlink_to(real_file)
    with pytest.raises(OSError):
        wsn.read_window_registry(p, anchor_dir=tmp_path)

    # Dangling symlink must ALSO raise OSError (never silently treated as missing)
    p.unlink()
    p.symlink_to(tmp_path / "does-not-exist.json")
    with pytest.raises(OSError):
        wsn.read_window_registry(p, anchor_dir=tmp_path)

    # FIFO must fail immediately without hanging
    p.unlink()
    os.mkfifo(p)
    with pytest.raises(ValueError):
        wsn.read_window_registry(p, anchor_dir=tmp_path)

    # Anchor escape rejected
    other_dir = tmp_path / "other"
    other_dir.mkdir()
    outside = other_dir / f"{LEAD}.windows.json"
    outside.write_text('{"windows": ["wks_w1"]}', encoding="utf-8")
    with pytest.raises(ValueError):
        wsn.read_window_registry(outside, anchor_dir=tmp_path)


def test_has_lead_word_and_has_lead_prefix():
    for yes in ("LEAD", "LEAD djbclark-ade", "LEAD djbclark-ade (Wave 7)", "My LEAD window", "djbclark-ade LEAD", "LEAD-1"):
        assert wsn.has_lead_word(yes) is True, yes
    for no in ("", None, 42, "LEADER", "MISLEAD", "lead djbclark-ade", "Lead djbclark-ade", "WORKERS djbclark-ade"):
        assert wsn.has_lead_word(no) is False, no

    for yes in ("LEAD", "LEAD djbclark-ade", "LEAD djbclark-ade (Wave 7)"):
        assert wsn.has_lead_prefix(yes) is True, yes
    for no in ("", None, "My LEAD window", "LEADER djbclark-ade", "LEAD-1", "lead djbclark-ade", "Lead djbclark-ade", "worker s"):
        assert wsn.has_lead_prefix(no) is False, no


def test_lead_tab_name_always_starts_with_lead_and_fits_limit():
    assert wsn.lead_tab_name(None, repo="djbclark-ade") == "LEAD djbclark-ade"
    assert wsn.lead_tab_name("", repo="djbclark-ade") == "LEAD djbclark-ade"
    assert wsn.lead_tab_name(None) == "LEAD"
    assert wsn.lead_tab_name("LEAD djbclark-ade (Wave 7)", repo="djbclark-ade") == "LEAD djbclark-ade (Wave 7)"
    assert wsn.lead_tab_name("lead djbclark-ade", repo="djbclark-ade") == "LEAD djbclark-ade"
    assert wsn.lead_tab_name("Lead tendcf (cfengine)", repo="tendcf") == "LEAD tendcf (cfengine)"
    assert wsn.lead_tab_name("Wave 7", repo="djbclark-ade") == "LEAD djbclark-ade (Wave 7)"
    assert wsn.lead_tab_name("djbclark-ade", repo="djbclark-ade") == "LEAD djbclark-ade"
    assert wsn.lead_tab_name("djbclark-ade (Wave 7)", repo="djbclark-ade") == "LEAD djbclark-ade (Wave 7)"
    assert wsn.lead_tab_name("(Wave 7)", repo="djbclark-ade") == "LEAD djbclark-ade (Wave 7)"
    assert wsn.lead_tab_name("Fix login") == "LEAD Fix login"
    long_title = wsn.lead_tab_name("x" * 150, repo="djbclark-ade")
    assert long_title.startswith("LEAD djbclark-ade (") and long_title.endswith(")") and len(long_title) <= wsn.NAME_LIMIT
    # Workers still never receive the LEAD prefix
    assert wsn.tab_name("LEAD", "lead-pin-and-tab-names", LEAD).startswith("worker ")


def test_lead_pins_state_roundtrip_and_missing(tmp_path):
    p = tmp_path / "lead-pins.json"
    assert wsn.read_lead_pins(p) == {"pinned": {}, "unpinned": {}}
    state = {
        "pinned": {"wks_1": {"name": "LEAD repo", "pinnedAt": "2026-12-21T00:00:00Z"}},
        "unpinned": {"wks_2": {"fromName": "LEAD old", "name": "notes", "unpinnedAt": "2026-12-21T00:01:00Z"}},
    }
    wsn.write_lead_pins(state, p)
    assert (p.stat().st_mode & 0o777) == 0o600
    assert wsn.read_lead_pins(p) == state
