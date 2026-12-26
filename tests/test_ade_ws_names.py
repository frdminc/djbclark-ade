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


# --- Hardening test helpers (split literals to avoid secret-scanner false positives) ---


class _StrSub(str):
    pass


class _IntSub(int):
    pass


def _mk_url(scheme: str, auth: str, rest: str) -> str:
    parts = [scheme, ":", "/", "/"]
    if auth:
        parts.extend([auth, "@"])
    parts.append(rest)
    return "".join(parts)


def _mk_cred_pair(user: str, sec: str) -> str:
    return "".join([user, ":", sec])


def _mk_auth_line(value: str, *, proxy: bool = False, quoted: str = "") -> str:
    name = ("Proxy-" if proxy else "") + "Author" + "ization"
    if quoted:
        return "".join([quoted, name, quoted, ": ", quoted, value, quoted])
    return "".join([name, ": ", value])


def _mk_pem(label: str, body: str = "", *, closed: bool = True) -> str:
    hdr = "".join(["-----", "BEG", "IN ", label, "-----"])
    if not closed:
        return hdr + (("\n" + body) if body else "")
    ftr = "".join(["-----", "E", "ND ", label, "-----"])
    return "\n".join([hdr, body, ftr]) if body else "\n".join([hdr, ftr])


def _mk_bare_pem(label: str = "") -> str:
    return "".join(["-----", "BEG", "IN ", label])


# --- 1. Exact primitive checks, control chars, regex linearity ---


def test_exact_primitive_and_control_char_validation():
    s_lead = _StrSub("LEAD")
    s_repo = _StrSub("my-repo")
    s_work = _StrSub("Wave 7")
    s_wks = _StrSub("wks_abc1")
    s_role = _StrSub("watcher")
    s_path = _StrSub("/some/path")

    assert wsn.is_watcher_role(s_role) is False
    assert wsn.is_watcher_role("watcher\n") is False
    assert wsn.is_watcher_role("watcher\x1b[0m") is False
    assert wsn.is_watcher_role("watcher\u202e") is False
    assert wsn.is_watcher_role("  Watch-All  ") is True

    assert wsn.is_home(s_path) is False
    assert wsn.is_home("") is False
    assert wsn.is_home("   ") is False
    assert wsn.is_home("/example/a\x00b") is False
    assert wsn.is_home("/example/a\nb") is False

    for fn, args in [
        (wsn.check_repo, (s_repo,)),
        (wsn.check_repo, ("repo\n",)),
        (wsn.check_repo, ("repo\u2028",)),
        (wsn.check_work, (s_work,)),
        (wsn.check_work, ("ok\u200b",)),
        (wsn.check_work, ("ok\twork",)),
        (wsn.check_work, ("ok\x7f",)),
        (wsn.build, (s_lead, "repo")),
        (wsn.build, ("LEAD", s_repo)),
        (wsn.build, ("LEAD", "repo", s_work)),
        (wsn.build, ("LEAD", "repo", "w\n")),
        (wsn.normalize_work, (s_work, "repo")),
        (wsn.normalize_work, ("w", s_repo)),
        (wsn.normalize_work, ("w\x1b", "repo")),
        (wsn.tab_topic, (_StrSub("login crash"),)),
        (wsn.tab_name, (_StrSub("WORKER"), "slice")),
        (wsn.tab_name, ("WORKER", _StrSub("slice"))),
        (wsn.tab_name, ("WORKER", "slice", _StrSub(LEAD))),
        (wsn.tab_name, ("WORKER", "slice", LEAD, _StrSub("/x/wt"))),
        (wsn.tab_name, ("WORKER", "slice", LEAD, "/x/a\x00b")),
        (wsn.tab_name, ("BOGUS", "slice")),
        (wsn.migrated_name, (("MAIN", "m", None), "repo")),
        (wsn.current_name, (("LEAD", "repo", ""),)),
    ]:
        with pytest.raises(ValueError):
            fn(*args)

    assert wsn.parse(s_lead) is None
    assert wsn.parse("LEAD repo\n") is None
    assert wsn.parse("LEAD repo (w\x00)") is None
    assert wsn.parse("LEAD repo (w\x1b)") == ("LEAD", "repo", "w\x1b")
    assert wsn.parse("LEAD repo (w\u202e)") == ("LEAD", "repo", "w\u202e")
    assert wsn.parse_legacy(_StrSub("MAIN repo")) is None
    assert wsn.parse_legacy(f"workers m {LEAD}\n") is None
    assert wsn.parse_legacy("MAIN repo\n") is None
    assert wsn.parse_legacy("MAIN repo\u2028") is None

    # normalize_window_entry rejects StrSub keys/values and control chars
    with pytest.raises(ValueError):
        wsn.normalize_window_entry(s_wks, {"windowId": "wks_abc1"})
    with pytest.raises(ValueError):
        wsn.normalize_window_entry("wks_abc1", {_StrSub("box"): "WORKER"})
    with pytest.raises(ValueError):
        wsn.normalize_window_entry("wks_abc1", {"windowId": _StrSub("wks_abc1")})
    with pytest.raises(ValueError):
        wsn.normalize_window_entry("wks_abc1", {"box": _StrSub("WORKER")})
    with pytest.raises(ValueError):
        wsn.normalize_window_entry("wks_abc1", {"box": "WORKER\u202e"})
    with pytest.raises(ValueError):
        wsn.normalize_window_entry("wks_abc1", {"repo": "ok\x1b"})
    with pytest.raises(ValueError):
        wsn.normalize_window_entry("wks_abc1", {"lead": f"{LEAD}\u200b"})
    with pytest.raises(ValueError):
        wsn.normalize_window_entry("wks_abc1", {"cwd": "/a/b\t"})
    with pytest.raises(ValueError):
        wsn.normalize_window_entry("wks_abc1", {"work": "wave\x001"})

    # _depth rejects bool (IntSub / bool)
    assert wsn.primary_checkout_of("/nonexistent", _depth=True) == "/nonexistent"
    assert wsn.linked_worktree("/nonexistent", _depth=True) is False
    assert wsn.linked_worktree("/nonexistent", _depth=_IntSub(0)) is False

    # Tab topic strips ANSI before printing
    assert wsn.tab_topic("\x1b[31mPlease fix the login\x1b[0m") == "login"
    # Worktree name rejects control chars outright
    with pytest.raises(ValueError):
        wsn.tab_name("WORKER", "s", LEAD, "/x/wt\x1b[31m")


def test_regex_and_tab_topic_linear_time_50k():
    import time

    cases = [
        ("REPO_RE", lambda: wsn.REPO_RE.fullmatch("a" * 50_000 + "!")),
        ("UUID_PAT", lambda: wsn.UUID_PAT.fullmatch("0" * 50_000)),
        ("WKS_RE", lambda: wsn.WKS_RE.fullmatch("wks_" + "a" * 50_000 + "!")),
        ("_CURRENT_RE", lambda: wsn._CURRENT_RE.fullmatch("LEAD " + "a" * 50_000 + "!")),
        ("_OLD_RE", lambda: wsn._OLD_RE.fullmatch("LEAD " + "a" * 25_000 + " (" + "x" * 25_000)),
        ("_LEGACY_WORKERS_RE", lambda: wsn._LEGACY_WORKERS_RE.fullmatch("workers " + f" {LEAD}" * 1_400 + "!")),
        ("_LEGACY_MAIN_RE", lambda: wsn._LEGACY_MAIN_RE.fullmatch("MAIN " + "a" * 50_000 + "\n")),
        ("_FILLER_loop", lambda: wsn.tab_topic("please " * 8_000 + "bug")),
        ("_TRIVIAL", lambda: wsn._TRIVIAL.fullmatch("hello" + "!" * 50_000 + "x")),
    ]
    for label, fn in cases:
        t0 = time.perf_counter()
        fn()
        dt = time.perf_counter() - t0
        assert dt < 0.1, f"{label} took {dt:.4f}s"


# --- 2. Strict env, dir_fd walk, macOS root aliases, atomic write, JSON pre-parse gate ---


def test_strict_env_and_all_registered_windows(tmp_path, monkeypatch):
    # Absent ADE_WORKER_RUN_STATE falls back to HOME
    monkeypatch.delenv("ADE_WORKER_RUN_STATE", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    assert wsn.default_worker_run_state_dir() == tmp_path / ".local/state/ade/worker-run"

    # Present-but-invalid ADE_WORKER_RUN_STATE fails closed
    for bad in ("", "   ", "relative/dir", str(tmp_path) + "/a/../b", str(tmp_path) + "\n", str(tmp_path) + "\x1b"):
        monkeypatch.setenv("ADE_WORKER_RUN_STATE", bad)
        with pytest.raises(ValueError):
            wsn.default_worker_run_state_dir()
        with pytest.raises(ValueError):
            wsn.all_registered_windows()

    # Present-but-invalid HOME fails closed
    monkeypatch.delenv("ADE_WORKER_RUN_STATE", raising=False)
    for bad in ("", "relative/home", str(tmp_path) + "/x\x1b"):
        monkeypatch.setenv("HOME", bad)
        with pytest.raises(ValueError):
            wsn.default_worker_run_state_dir()
        with pytest.raises(ValueError):
            wsn.is_home(str(tmp_path))

    # Absent HOME falls back via Path.home()
    monkeypatch.delenv("HOME", raising=False)
    assert wsn.default_worker_run_state_dir().name == "worker-run"

    # Symlinked state_dir fails closed (not silently treated as empty)
    real_dir = tmp_path / "real-state"
    real_dir.mkdir()
    sym_dir = tmp_path / "sym-state"
    sym_dir.symlink_to(real_dir)
    with pytest.raises(OSError):
        wsn.all_registered_windows(sym_dir)

    # Missing state_dir returns empty dict
    assert wsn.all_registered_windows(tmp_path / "does-not-exist") == {}

    # Relative dotdot path rejected
    with pytest.raises(ValueError):
        wsn.all_registered_windows(tmp_path / "a" / ".." / "real-state")


def test_read_window_registry_rejects_dir_symlink_and_oversized(tmp_path):
    real_sub = tmp_path / "real"
    real_sub.mkdir()
    (real_sub / f"{LEAD}.windows.json").write_text('{"windows": ["wks_a"]}', encoding="utf-8")
    sym_sub = tmp_path / "sym"
    sym_sub.symlink_to(real_sub)
    with pytest.raises(OSError):
        wsn.read_window_registry(sym_sub / f"{LEAD}.windows.json")

    big = tmp_path / f"{LEAD}.windows.json"
    big.write_bytes(b" " * (wsn.MAX_REGISTRY_BYTES + 1))
    with pytest.raises(ValueError):
        wsn.read_window_registry(big, anchor_dir=tmp_path)

    # max_bytes bool rejected
    with pytest.raises(ValueError):
        wsn._read_regular_file(big, max_bytes=True)


def test_macos_root_alias_helper_security(monkeypatch):
    import errno as _errno
    import stat as _stat
    from types import SimpleNamespace

    monkeypatch.setattr(wsn.sys, "platform", "darwin")
    open_calls: list[tuple[str, int, int | None]] = []
    closed_fds: list[int] = []

    def _run_case(part: str, *, link_mode: int, link_uid: int, target: str, priv_mode: int, priv_uid: int, tgt_mode: int, tgt_uid: int):
        open_calls.clear()
        closed_fds.clear()
        next_fd = [100]

        def fake_stat(name, *, dir_fd=None, follow_symlinks=True):
            assert follow_symlinks is False
            return SimpleNamespace(st_mode=link_mode, st_uid=link_uid)

        def fake_readlink(name, *, dir_fd=None):
            return target

        def fake_open(name, flags, dir_fd=None):
            open_calls.append((name, flags, dir_fd))
            assert flags & wsn.os.O_NOFOLLOW
            fd = next_fd[0]
            next_fd[0] += 1
            return fd

        def fake_fstat(fd):
            if fd == 100:
                return SimpleNamespace(st_mode=priv_mode, st_uid=priv_uid)
            return SimpleNamespace(st_mode=tgt_mode, st_uid=tgt_uid)

        def fake_close(fd):
            closed_fds.append(fd)

        with monkeypatch.context() as mp:
            mp.setattr(wsn.os, "stat", fake_stat)
            mp.setattr(wsn.os, "readlink", fake_readlink)
            mp.setattr(wsn.os, "open", fake_open)
            mp.setattr(wsn.os, "fstat", fake_fstat)
            mp.setattr(wsn.os, "close", fake_close)
            return wsn._open_macos_root_alias(3, part, wsn._dir_open_flags())

    # Valid /private/var (0o755, uid 0)
    fd = _run_case(
        "var", link_mode=_stat.S_IFLNK | 0o777, link_uid=0, target="private/var",
        priv_mode=_stat.S_IFDIR | 0o755, priv_uid=0, tgt_mode=_stat.S_IFDIR | 0o755, tgt_uid=0,
    )
    assert fd == 101 and 100 in closed_fds
    assert [c[0] for c in open_calls] == ["private", "var"]
    assert open_calls[0][2] == 3 and open_calls[1][2] == 100

    # Valid /private/tmp with sticky 0o1777
    fd = _run_case(
        "tmp", link_mode=_stat.S_IFLNK | 0o777, link_uid=0, target="/private/tmp",
        priv_mode=_stat.S_IFDIR | 0o755, priv_uid=0, tgt_mode=_stat.S_IFDIR | 0o1777, tgt_uid=0,
    )
    assert fd == 101

    # Sticky 0o1777 REJECTED on private/var and private/etc
    for bad_part in ("var", "etc"):
        with pytest.raises(OSError) as ei:
            _run_case(
                bad_part, link_mode=_stat.S_IFLNK | 0o777, link_uid=0, target=f"private/{bad_part}",
                priv_mode=_stat.S_IFDIR | 0o755, priv_uid=0, tgt_mode=_stat.S_IFDIR | 0o1777, tgt_uid=0,
            )
        assert ei.value.errno == _errno.EPERM and 101 in closed_fds

    # World-writable without sticky REJECTED on private/tmp
    with pytest.raises(OSError) as ei:
        _run_case(
            "tmp", link_mode=_stat.S_IFLNK | 0o777, link_uid=0, target="private/tmp",
            priv_mode=_stat.S_IFDIR | 0o755, priv_uid=0, tgt_mode=_stat.S_IFDIR | 0o777, tgt_uid=0,
        )
    assert ei.value.errno == _errno.EPERM and 101 in closed_fds

    # Non-root symlink owner or wrong target rejected
    with pytest.raises(OSError) as ei:
        _run_case(
            "var", link_mode=_stat.S_IFLNK | 0o777, link_uid=501, target="private/var",
            priv_mode=_stat.S_IFDIR | 0o755, priv_uid=0, tgt_mode=_stat.S_IFDIR | 0o755, tgt_uid=0,
        )
    assert ei.value.errno == _errno.ELOOP
    with pytest.raises(OSError) as ei:
        _run_case(
            "var", link_mode=_stat.S_IFLNK | 0o777, link_uid=0, target="evil/var",
            priv_mode=_stat.S_IFDIR | 0o755, priv_uid=0, tgt_mode=_stat.S_IFDIR | 0o755, tgt_uid=0,
        )
    assert ei.value.errno == _errno.ELOOP

    # Writable /private or non-root /private rejected
    with pytest.raises(OSError) as ei:
        _run_case(
            "var", link_mode=_stat.S_IFLNK | 0o777, link_uid=0, target="private/var",
            priv_mode=_stat.S_IFDIR | 0o775, priv_uid=0, tgt_mode=_stat.S_IFDIR | 0o755, tgt_uid=0,
        )
    assert ei.value.errno == _errno.EPERM and 100 in closed_fds


def test_write_window_registry_atomic_order_and_fsync_tolerances(tmp_path, monkeypatch):
    import errno as _errno
    import stat as _stat

    events: list[str] = []
    real_fchmod = wsn.os.fchmod
    real_fsync = wsn.os.fsync
    real_replace = wsn.os.replace

    def track_fchmod(fd, mode):
        events.append(f"fchmod:{oct(mode)}")
        return real_fchmod(fd, mode)

    def track_fsync(fd):
        st = wsn.os.fstat(fd)
        if _stat.S_ISDIR(st.st_mode):
            events.append("fsync_dir")
            raise OSError(_errno.EINVAL, "dir fsync unsupported")
        events.append("fsync_file")
        return real_fsync(fd)

    def track_replace(src, dst, *, src_dir_fd=None, dst_dir_fd=None):
        assert src_dir_fd is not None and dst_dir_fd is not None and src_dir_fd == dst_dir_fd
        events.append("replace")
        return real_replace(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

    monkeypatch.setattr(wsn.os, "fchmod", track_fchmod)
    monkeypatch.setattr(wsn.os, "fsync", track_fsync)
    monkeypatch.setattr(wsn.os, "replace", track_replace)

    target = tmp_path / f"{LEAD}.windows.json"
    wsn.write_window_registry(target, {"wks_1"}, {"wks_1": {"windowId": "wks_1", "box": "WORKER"}})
    assert events == ["fchmod:0o600", "fsync_file", "replace", "fsync_dir"]
    assert _stat.S_IMODE(target.stat().st_mode) == 0o600

    # Other tolerated dir fsync errnos (EROFS, ENOTSUP, EOPNOTSUPP)
    for err in (_errno.EROFS, getattr(_errno, "ENOTSUP", _errno.EINVAL), getattr(_errno, "EOPNOTSUPP", _errno.EINVAL)):
        monkeypatch.setattr(wsn.os, "fsync", lambda fd, e=err: (_ for _ in ()).throw(OSError(e, "nope")))
        wsn._fsync_dir_fd(0)
    # Non-tolerated errno propagates
    monkeypatch.setattr(wsn.os, "fsync", lambda fd: (_ for _ in ()).throw(OSError(_errno.EIO, "disk err")))
    with pytest.raises(OSError) as ei:
        wsn._fsync_dir_fd(0)
    assert ei.value.errno == _errno.EIO

    # Reject bad collection / StrSub window id
    with pytest.raises(ValueError):
        wsn.write_window_registry(target, "wks_1")
    with pytest.raises(ValueError):
        wsn.write_window_registry(target, {_StrSub("wks_1")})


def test_json_preparse_gate_blocks_bombs_with_zero_loads(monkeypatch):
    calls = [0]
    real_loads = wsn.json.loads

    def spy_loads(*args, **kwargs):
        calls[0] += 1
        return real_loads(*args, **kwargs)

    monkeypatch.setattr(wsn.json, "loads", spy_loads)

    blocked = {
        "bomb_50k_arr": "[" * 50_000 + "]" * 50_000,
        "bomb_50k_items": "[" + "0," * 50_000 + "0]",
        "depth_200": '{"a":' * 200 + "{}" + "}" * 200,
        "d4301": '{"windows":[],"x":' + "9" * 4_301 + "}",
        "surrogate_high": '{"windows":["\\ud800"]}',
        "surrogate_low": '{"windows":["\\udc00"]}',
        "surrogate_raw": '{"windows":["\ud800"]}',
        "nan_const": '{"windows":[],"x":NaN}',
        "inf_const": '{"windows":[],"x":Infinity}',
        "huge_exp": '{"windows":[],"x":1e309}',
        "ctrl_char": '{"windows":["wks_\x00"]}',
    }
    for name, payload in blocked.items():
        calls[0] = 0
        with pytest.raises(ValueError, match="."):
            wsn._parse_registry_json(payload)
        assert calls[0] == 0, f"json.loads was called for {name}"

    # Duplicate key caught by object_pairs_hook
    with pytest.raises(ValueError, match="duplicate"):
        wsn._parse_registry_json('{"windows":[],"windows":["wks_1"]}')
    # Valid surrogate pair passes
    parsed = wsn._parse_registry_json('{"windows":[],"note":"\\uD83D\\uDE00"}')
    assert parsed["note"] == "\U0001f600"


# --- 3. Bounded subprocess & strict newline splitting ---


def test_bounded_subprocess_guards(monkeypatch):
    import signal as _signal

    # Explicit stdout/stderr None guard (no assert)
    class _NonePipeProc:
        pid = 99999
        stdout = None
        stderr = None
        returncode = None

        def terminate(self):
            pass

        def kill(self):
            pass

        def wait(self, timeout=None):
            return 0

    monkeypatch.setattr(wsn.subprocess, "Popen", lambda *a, **kw: _NonePipeProc())
    rc, out_b, err_b, hit = wsn._run_bounded_command(["git"], env={})
    assert rc is None and out_b == b"" and err_b == b"" and hit is True

    # Real subprocess exceeding byte cap is terminated and marked limit_hit
    monkeypatch.undo()
    rc, out_b, err_b, hit = wsn._run_bounded_command(
        [sys.executable, "-c", "import sys; sys.stdout.write('A' * 50000); sys.stdout.flush()"],
        env={},
        timeout=5.0,
        max_bytes=1024,
    )
    assert hit is True and len(out_b) + len(err_b) <= 1024

    # Real subprocess exceeding timeout is killed by process group and reaped
    killed = []
    real_killpg = wsn.os.killpg

    def spy_killpg(pid, sig):
        killed.append(sig)
        return real_killpg(pid, sig)

    monkeypatch.setattr(wsn.os, "killpg", spy_killpg)
    rc, _out_b, _err_b, hit = wsn._run_bounded_command(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        env={},
        timeout=0.15,
        max_bytes=4096,
    )
    assert hit is True and (_signal.SIGTERM in killed or _signal.SIGKILL in killed)

    # _git_with_diag sanitizes stderr diagnostics
    monkeypatch.setattr(
        wsn,
        "_run_bounded_command",
        lambda *a, **kw: (128, b"", ("\x1b[31mfatal: " + _mk_url("https", _mk_cred_pair("u", "TOPSECRET99"), "evil.test/r")).encode("utf-8"), False),
    )
    out, diag = wsn._git_with_diag("/example", "status")
    assert out == "" and "TOPSECRET99" not in diag and "\x1b" not in diag

    # primary_checkout_of uses strict '\n' splitting (ignores embedded '\r' / '\u2028' as line breaks)
    monkeypatch.setattr(
        wsn,
        "_git",
        lambda _p, *a: (
            "/example/common" if "--git-common-dir" in a
            else ("worktree /example/main\u2028worktree /example/evil\nbare" if "worktree" in a else "")
        ),
    )
    assert wsn.primary_checkout_of("/example/repo") == "/example/repo"


# --- 4. ANSI (22 probes), secrets (46 probes), preservation (7 probes), 50k timing ---


def test_ansi_control_stripper_22_probes():
    probes = [
        ("sgr_basic", "\x1b[31mhi\x1b[0m", "hi"),
        ("sgr_256", "\x1b[38;5;196mred\x1b[0m", "red"),
        ("sgr_truecolor", "\x1b[38;2;255;0;0mrgb\x1b[0m", "rgb"),
        ("csi_private", "\x1b[?25lcur\x1b[?25h", "cur"),
        ("csi_c1", "\x9b31;1mhi\x9b0m", "hi"),
        ("csi_unterminated_eof", "ok\x1b[31;1", "ok"),
        ("csi_unterminated_nl", "\x1b[31;1\nhello", "\nhello"),
        ("csi_aborted_esc", "\x1b[31\x1b[32mhi", "hi"),
        ("csi_aborted_can", "\x1b[31\x18hi", "hi"),
        ("csi_aborted_sub", "\x1b[31\x1ahi", "hi"),
        ("csi_bad_interm_param", "\x1b[3 1hi", "1hi"),
        ("osc_bel", "\x1b]0;title\x07hi", "hi"),
        ("osc_st_multiline", "\x1b]8;;url\nline2\x1b\\link", "link"),
        ("osc_c1_bel", "\x9d0;title\x07hi", "hi"),
        ("dcs_multiline", "\x1bP1$q\nbody\x1b\\ok", "ok"),
        ("dcs_c1_st", "\x90body\nmore\x9cok", "ok"),
        ("sos_multiline", "\x1bX\nsecret\x9cok", "ok"),
        ("pm_multiline", "\x1b^\nsecret\x1b\\ok", "ok"),
        ("apc_multiline", "\x1b_\nsecret\x1b\\ok", "ok"),
        ("esc_slash_preserved", "\x1b/def", "/def"),
        ("esc_charset", "\x1b(Bhi\x1b)0ok\x1b#8x", "hiokx"),
        ("c0_del_c1_controls", "a\x00\x07\x08\x0b\x0c\r\x1f\x7f\x80\x85\x9a\u202eb", "ab"),
    ]
    assert len(probes) == 22
    for label, raw, expected in probes:
        assert wsn._strip_ansi_controls(raw) == expected, label


def test_secret_sanitizer_46_probes():
    s = "SECVAL9"
    s2 = "SECVAL8"
    pw_comma = "p,1"
    pw_semi = "p;2"
    aws_val = "".join(["AWS4-HMAC-SHA256 Cred", "ential=", "EX", "ID1", "/20261220/us-east-1/s3/aws4", "_request, SignedHeaders=host, Sign", "ature=", s])
    dig_val = "".join(["Dig", "est user", 'name="alice", realm="r", resp', 'onse="', s, '"'])
    hawk_val = "".join(["Hawk id=", '"dh", ts="1", nonce="n", mac="', s, '"'])
    bear_val = "".join(["Bear", "er ", s])
    basic_val = "".join(["Bas", "ic ", s])

    probes = [
        ("url_user_pass", _mk_url("https", _mk_cred_pair("u", s), "example.test/p"), s),
        ("url_port", _mk_url("http", _mk_cred_pair("u", s), "example.test:8080/p"), s),
        ("url_token_only", _mk_url("https", s, "example.test/p"), s),
        ("url_comma_in_pw", _mk_url("https", _mk_cred_pair("u", pw_comma + s), "example.test/p"), s),
        ("url_semi_in_pw", _mk_url("https", _mk_cred_pair("u", pw_semi + s), "example.test/p"), s),
        ("url_comma_split_two", _mk_url("https", _mk_cred_pair("u", s), "a.test/") + "," + _mk_url("https", _mk_cred_pair("u2", s2), "b.test/"), s2),
        ("url_semi_split_two", _mk_url("https", _mk_cred_pair("u", s), "a.test/") + ";" + _mk_url("https", _mk_cred_pair("u2", s2), "b.test/"), s2),
        ("url_nested_path", _mk_url("https", "", "a.test/redir/") + _mk_url("https", _mk_cred_pair("u", s), "b.test/p"), s),
        ("url_slash_at_short", _mk_url("https", _mk_cred_pair("u", "p"), "s/" + s + "@evil.test/p"), s),
        ("url_slash_at_domain", _mk_url("https", _mk_cred_pair("u", "p"), "s.com/" + s + "@evil.test/p"), s),
        ("bare_slash_at_short", "".join(["u:p@s/", s, "@evil.test/p"]), s),
        ("bare_slash_at_domain", "".join(["u:p@s.com/", s, "@evil.test/p"]), s),
        ("bare_alice_sec_at", "".join(["alice/", s, "@evil.test"]), s),
        ("url_alice_sec_at", _mk_url("https", "", "alice/" + s + "@evil.test"), s),
        ("bare_usr_colon_slash_at", "".join(["usr:/", "@", "example.test"]), "usr:/"),
        ("bare_usr_scheme_at", "".join(["usr", ":", "/", "/", "@", "example.test"]), "usr"),
        ("url_usr_colon_slash_at", _mk_url("https", "", "usr:/@example.test"), "usr:/"),
        ("url_usr_scheme_at", _mk_url("https", "", "usr://@example.test"), "usr://"),
        ("bare_email_slash", "".join([s, "@b.test/"]), s),
        ("matrix_jsessionid", _mk_url("https", "", f"example.test/app;jsessionid={s}/home"), s),
        ("matrix_phpsessid", _mk_url("https", "", f"example.test/app;PHPSESSID={s}"), s),
        ("matrix_pct_key", _mk_url("https", "", f"example.test/app;js%65ssionid={s}"), s),
        ("query_token", _mk_url("https", "", f"example.test/p?token={s}"), s),
        ("query_access_token", _mk_url("https", "", f"example.test/p?access_token={s}&page=2"), s),
        ("query_api_key", _mk_url("https", "", f"example.test/p?api_key={s}"), s),
        ("query_client_secret", _mk_url("https", "", f"example.test/p?client_secret={s}"), s),
        ("query_pw", _mk_url("https", "", "example.test/p?pass" + f"word={s}"), s),
        ("query_sig", _mk_url("https", "", f"example.test/p?sig={s}"), s),
        ("frag_access_token", _mk_url("https", "", f"example.test/p#access_token={s}"), s),
        ("query_pct_key", _mk_url("https", "", f"example.test/p?t%6fken={s}"), s),
        ("query_next_url", _mk_url("https", "", f"example.test/p?next=https%3A%2F%2Fu%3A{s}%40evil.test%2Fp"), s),
        ("query_next_1x", _mk_url("https", "", f"example.test/p?next=%2Fp%3Ftoken%3D{s}"), s),
        ("query_next_2x", _mk_url("https", "", f"example.test/p?next=%252Fp%253Ftoken%253D{s}"), s),
        ("query_next_3x", _mk_url("https", "", f"example.test/p?next=%25252Fp%25253Ftoken%25253D{s}"), s),
        ("bare_pct_q", f"%3Ftoken%3D{s}", s),
        ("bare_pct_q_2x", f"%253Ftoken%253D{s}", s),
        ("bare_pct_hash", f"%23access_token%3D{s}", s),
        ("bare_pct_next", f"next%3Dhttps%3A%2F%2Fu%3A{s}%40evil.test%2Fp", s),
        ("auth_single_char", _mk_auth_line("Z"), "Z"),
        ("auth_three_char", _mk_auth_line("XYZ"), "XYZ"),
        ("auth_bearer", _mk_auth_line(bear_val), s),
        ("auth_basic", _mk_auth_line(basic_val), s),
        ("auth_custom_quoted_esc", _mk_auth_line(f'Custom "q\\"{s}"'), s),
        ("auth_digest_hawk_aws", "\n".join([_mk_auth_line(dig_val), _mk_auth_line(hawk_val), _mk_auth_line(aws_val)]), s),
        ("proxy_auth_bearer", _mk_auth_line(bear_val, proxy=True), s),
        ("pem_block_and_bare", "\n".join([_mk_pem("PRIV" + "ATE KEY", "MIIE" + s), _mk_bare_pem("RSA PRIV" + "ATE KEY")]), s),
    ]
    assert len(probes) == 46
    for label, raw, secret in probes:
        cleaned = wsn._sanitize_diagnostic(raw)
        assert secret not in cleaned, f"{label}: leaked {secret!r} in {cleaned!r}"

    # Verify comma/semicolon password keeps host intact and splits second URL cleanly
    two = _mk_url("https", _mk_cred_pair("u", pw_comma), "a.test/") + "," + _mk_url("https", _mk_cred_pair("u2", s2), "b.test/")
    cleaned_two = wsn._sanitize_diagnostic(two)
    assert "a.test/" in cleaned_two and "b.test/" in cleaned_two and pw_comma not in cleaned_two and s2 not in cleaned_two

    # Verify JSON-quoted auth preserves surrounding fields
    json_auth = "{" + _mk_auth_line(bear_val, quoted='"') + ', "ok": 1}'
    assert '"ok": 1' in wsn._sanitize_diagnostic(json_auth) and s not in wsn._sanitize_diagnostic(json_auth)

    # Verify multiline folded Digest continuation
    folded = _mk_auth_line("Dig" + 'est user="a",\n  resp' + f'onse="{s}"\nNext: ok')
    cleaned_folded = wsn._sanitize_diagnostic(folded)
    assert s not in cleaned_folded and "Next: ok" in cleaned_folded


def test_sanitizer_preservation_7_probes():
    preserve = [
        "[::1]:8080/@alice/repo",
        "intranet:8080/@alice/repo",
        "@alice/repo",
        "Un" + "authorized: bad",
        "#section-2",
        "?page=2&sort=asc",
        _mk_url("https", "", "example.test/@alice/repo?page=2&sort=asc#section-2"),
    ]
    assert len(preserve) == 7
    for raw in preserve:
        assert wsn._sanitize_diagnostic(raw) == raw


def test_sanitizer_adversarial_50k_benchmarks():
    import time

    u1 = _mk_url("https", _mk_cred_pair("u", "p"), "a.test/")
    u2 = _mk_url("https", _mk_cred_pair("u", "p"), "b.test/")
    cases = [
        ("urls_comma_50k", (u1 + "," + u2 + ",") * 1_600, 0.05),
        ("urls_semi_50k", (u1 + ";" + u2 + ";") * 1_600, 0.05),
        ("at_slash_50k", ("a" + "@" + "b.test/") * 5_600, 0.05),
        ("pct25_50k", "%25" * 16_700, 0.05),
        ("q_a1_amp_50k", "?a=1&" * 10_000, 0.05),
        ("pem_5950", _mk_bare_pem() * 5_950, 0.05),
        ("ansi_50k", ("\x1b[31;1m" + "a") * 6_300, 0.05),
    ]
    for label, payload, budget in cases:
        t0 = time.perf_counter()
        wsn._sanitize_diagnostic(payload)
        dt = time.perf_counter() - t0
        assert dt < budget, f"{label} ({len(payload)} chars) took {dt:.4f}s (budget {budget}s)"


def test_parse_preserves_historical_control_chars_while_writers_fail_closed():
    weird = "WORKER repo (Wave 7\x1b[31m\x07)"
    parsed = wsn.parse(weird)
    assert parsed == ("WORKER", "repo", "Wave 7\x1b[31m\x07")
    assert parsed.box == "WORKER" and parsed.current is False
    assert wsn.parse("WORKER repo\x1b[31m") is None
    assert wsn.parse("WORKER repo (Wave 7\x00)") is None
    assert wsn.parse("WORKER repo (Wave 7\n)") is None
    for fn, args in [
        (wsn.current_name, (parsed,)),
        (wsn.check_work, (parsed.work,)),
        (wsn.normalize_work, (parsed.work, parsed.repo)),
        (wsn.build, ("WORKER", "repo", parsed.work)),
        (wsn.normalize_window_entry, ("wks_b1", {"work": parsed.work})),
    ]:
        with pytest.raises(ValueError):
            fn(*args)


def test_primary_checkout_and_linked_worktree_propagate_real_control_char_primary(tmp_path, monkeypatch):
    import os

    main = tmp_path / "lib\tntech"
    wt = tmp_path / "plain-wt"
    try:
        main.mkdir()
    except OSError as exc:
        pytest.skip(f"filesystem refuses tab in directory name: {exc}")
    git = lambda *a: subprocess.run(["git", "-C", str(main), *a], check=True, capture_output=True)  # noqa: E731
    git("init", "-q")
    git("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "--allow-empty", "-m", "x")
    git("worktree", "add", "-q", "-b", "b", str(wt))

    assert wsn.primary_checkout_of(str(wt)) == os.path.realpath(main)
    assert wsn.linked_worktree(str(wt)) is True

    # Spoofed/nonexistent control-char `.git` common dir, NUL, and non-.git control-char common dir stay rejected
    real_parent = tmp_path / "clean-parent"
    real_parent.mkdir()
    monkeypatch.setattr(
        wsn,
        "_git",
        lambda _p, *a: str(tmp_path / "ghost\x1b[31m" / ".git") if "--git-common-dir" in a else "",
    )
    assert wsn.primary_checkout_of(str(real_parent)) == os.path.realpath(real_parent)
    monkeypatch.setattr(wsn, "_git", lambda _p, *a: str(real_parent / ".git\x00x") if "--git-common-dir" in a else "")
    assert wsn.primary_checkout_of(str(real_parent)) == os.path.realpath(real_parent)
    monkeypatch.setattr(wsn, "_git", lambda _p, *a: str(real_parent / ".git\x1b") if "--git-common-dir" in a else "")
    assert wsn.primary_checkout_of(str(real_parent)) == os.path.realpath(real_parent)
    # Existing parent directory without `.git` on disk must also be rejected when control chars are present
    (tmp_path / "fake\tparent").mkdir()
    other_gd = tmp_path / "other-gd"
    other_gd.mkdir()
    monkeypatch.setattr(
        wsn,
        "_git",
        lambda _p, *a: (
            str(tmp_path / "fake\tparent" / ".git") if "--git-common-dir" in a
            else (str(other_gd) if "--git-dir" in a else "")
        ),
    )
    assert wsn.primary_checkout_of(str(real_parent)) == os.path.realpath(real_parent)
    assert wsn.linked_worktree(str(real_parent)) is False
    # Relative control-char `.git` path must be rejected even if it exists under cwd
    (tmp_path / "rel\tdir" / ".git").mkdir(parents=True)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        wsn,
        "_git",
        lambda _p, *a: (
            "rel\tdir/.git" if "--git-common-dir" in a
            else (str(other_gd) if "--git-dir" in a else "")
        ),
    )
    assert wsn.primary_checkout_of(str(real_parent)) == os.path.realpath(real_parent)
    assert wsn.linked_worktree(str(real_parent)) is False
